"""
ctypes bridge to the native TLS backend (Go + uTLS, built from ``native/``).

The backend reproduces a real browser's TLS ClientHello (JA3/JA4) and HTTP/2
framing ("Akamai" fingerprint) byte-for-byte, which the stdlib ``ssl`` path
cannot do. The shared library is optional: when it is not built,
:func:`is_available` returns ``False`` and callers fall back to the pure-Python
path.
"""

from __future__ import annotations

import base64
import ctypes
import json
import math
import sys
import threading
import uuid
import weakref
from pathlib import Path

from gakido.errors import ConnectionError, GakidoError
from gakido.tls_context import Cert, Verify

_NATIVE_DIR = Path(__file__).resolve().parent / "_native"
_LIB_STEM = "libgakido_tls"


def _library_path() -> Path | None:
    if sys.platform == "win32":
        ext = "dll"
    elif sys.platform == "darwin":
        ext = "dylib"
    else:
        ext = "so"
    candidate = _NATIVE_DIR / f"{_LIB_STEM}.{ext}"
    return candidate if candidate.exists() else None


_lib: ctypes.CDLL | None = None
_lib_lock = threading.Lock()
_load_attempted = False


def _load() -> ctypes.CDLL | None:
    global _lib, _load_attempted
    if _lib is not None or _load_attempted:
        return _lib
    with _lib_lock:
        if _lib is not None or _load_attempted:
            return _lib
        path = _library_path()
        if path is None:
            _load_attempted = True
            return None
        try:
            lib = ctypes.CDLL(str(path))
            lib.GakidoRequest.argtypes = [ctypes.c_char_p]
            lib.GakidoRequest.restype = ctypes.c_void_p
            lib.GakidoFreeString.argtypes = [ctypes.c_void_p]
            lib.GakidoFreeString.restype = None
            # Optional: libraries built before GakidoProfiles existed lack it.
            if hasattr(lib, "GakidoProfiles"):
                lib.GakidoProfiles.argtypes = []
                lib.GakidoProfiles.restype = ctypes.c_void_p
            # Likewise for sessions and streaming.
            if hasattr(lib, "GakidoStreamOpen"):
                lib.GakidoCloseSession.argtypes = [ctypes.c_char_p]
                lib.GakidoCloseSession.restype = None
                lib.GakidoStreamOpen.argtypes = [ctypes.c_char_p]
                lib.GakidoStreamOpen.restype = ctypes.c_void_p
                lib.GakidoStreamRead.argtypes = [
                    ctypes.c_longlong,
                    ctypes.c_char_p,
                    ctypes.c_int,
                ]
                lib.GakidoStreamRead.restype = ctypes.c_int
                lib.GakidoStreamError.argtypes = [ctypes.c_longlong]
                lib.GakidoStreamError.restype = ctypes.c_void_p
                lib.GakidoStreamClose.argtypes = [ctypes.c_longlong]
                lib.GakidoStreamClose.restype = None
            _lib = lib
        except (OSError, AttributeError):
            _lib = None
        # Only now: a thread that sees this set does not wait for the lock, and
        # would take a library that is still loading for a missing one.
        _load_attempted = True
    return _lib


def is_available() -> bool:
    """Return True if the native backend shared library is loadable."""
    return _load() is not None


class NativeBackendError(GakidoError, RuntimeError):
    """
    Raised when the native backend reports an error for a request.

    Still a ``RuntimeError`` so existing ``except RuntimeError`` handlers keep
    working.
    """


class NativeConnectionError(NativeBackendError, ConnectionError):
    """
    Raised when the native backend fails at the network level before a
    response arrives (connect, TLS, proxy, timeout). A
    ``gakido.errors.ConnectionError``, so the default retry policy retries it.
    """


# Prefixes the Go backend (native/client.go) puts on errors that come from the
# network rather than from building the request. "read response body:" is left
# out on purpose: the server has already answered, so it may have acted on the
# request, and retrying could replay a non-idempotent one such as a POST.
_TRANSPORT_ERROR_PREFIXES = ("request failed:",)


def _error_from_message(message: str) -> NativeBackendError:
    """Map an error string from the native backend to an exception instance."""
    if message.startswith(_TRANSPORT_ERROR_PREFIXES):
        return NativeConnectionError(message)
    return NativeBackendError(message)


def request(spec: dict) -> dict:
    """
    Execute a single request through the native backend.

    ``spec`` matches the Go ``RequestSpec`` contract; the returned dict matches
    ``ResponseSpec`` with ``body`` decoded to bytes. Raises NativeBackendError
    if the backend is unavailable or reports an error.
    """
    lib = _load()
    if lib is None:
        raise NativeBackendError("native TLS backend is not available")

    payload = json.dumps(spec).encode("utf-8")
    ptr = lib.GakidoRequest(payload)
    if not ptr:
        raise NativeBackendError("native backend returned no response")
    try:
        raw = ctypes.cast(ptr, ctypes.c_char_p).value or b"{}"
    finally:
        lib.GakidoFreeString(ptr)

    result = json.loads(raw.decode("utf-8"))
    if result.get("error"):
        raise _error_from_message(result["error"])
    result["body"] = base64.b64decode(result.get("body_b64", "") or "")
    return result


def profile_names() -> list[str] | None:
    """
    Return the tls-client profile names the loaded native library knows, or
    None when the library is not available or predates this function.
    """
    lib = _load()
    if lib is None or not hasattr(lib, "GakidoProfiles"):
        return None
    ptr = lib.GakidoProfiles()
    if not ptr:
        return None
    try:
        raw = ctypes.cast(ptr, ctypes.c_char_p).value or b"[]"
    finally:
        lib.GakidoFreeString(ptr)
    return json.loads(raw.decode("utf-8"))


def supports_streaming() -> bool:
    """Return True if the loaded library has sessions and streaming."""
    lib = _load()
    return lib is not None and hasattr(lib, "GakidoStreamOpen")


def build_spec(
    profile: dict,
    method: str,
    url: str,
    headers: list[tuple[str, str]],
    body: bytes | None,
    *,
    proxy: str | None = None,
    timeout: float | None = None,
    verify: Verify = True,
    cert: Cert | None = None,
    force_http1: bool = False,
    auto_decompress: bool = True,
    session_id: str = "",
) -> dict:
    """Build the JSON request spec the native library takes."""
    timeout = timeout or 30
    cert_file, key_file = cert if isinstance(cert, tuple) else (cert or "", "")
    return {
        "method": method.upper(),
        "url": url,
        "headers": [[name, value] for name, value in headers],
        "header_order": [name for name, _ in headers],
        "body_b64": base64.b64encode(body).decode("ascii") if body else "",
        "profile": profile.get("tls_client_profile", "chrome_120"),
        "proxy": proxy or "",
        "timeout_ms": max(1, round(timeout * 1000)),
        # For libraries that predate timeout_ms. They read 0 as "use 30s".
        "timeout_seconds": math.ceil(timeout),
        "insecure_skip_verify": not verify,
        "force_http1": force_http1,
        "follow_redirects": False,
        "permute_extensions": profile.get("tls_permute_extensions", False),
        "session_id": session_id,
        "ja3": profile.get("ja3_str") or "",
        "akamai": profile.get("akamai_str") or "",
        "ca_file": verify if isinstance(verify, str) else "",
        "cert_file": cert_file,
        "key_file": key_file,
        "disable_decompression": not auto_decompress,
    }


def _close_session(session_id: str) -> None:
    if supports_streaming():
        lib = _load()
        assert lib is not None
        lib.GakidoCloseSession(session_id.encode("ascii"))


class NativeSession:
    """
    Names a set of pooled connections in the native library.

    Requests that carry the same ``id`` share connections. They are closed by
    :meth:`close`, or when this object is garbage collected.
    """

    def __init__(self) -> None:
        self._renew()

    def _renew(self) -> None:
        self.id = uuid.uuid4().hex
        self._finalizer = weakref.finalize(self, _close_session, self.id)

    def close(self) -> None:
        """Close the pooled connections. The session stays usable."""
        self._finalizer()
        self._renew()


class NativeStream:
    """Response whose body is read piece by piece from the native library."""

    def __init__(self, spec: dict) -> None:
        lib = _load()
        if lib is None or not supports_streaming():
            raise NativeBackendError("The native TLS library has no streaming support")
        self._lib = lib
        ptr = lib.GakidoStreamOpen(json.dumps(spec).encode("utf-8"))
        result = json.loads(_take_string(lib, ptr))
        if result.get("error"):
            raise _error_from_message(result["error"])
        self._id: int = result["stream_id"]
        self._finalizer = weakref.finalize(self, lib.GakidoStreamClose, self._id)
        self.status: int = result["status"]
        self.headers = [(name, value) for name, value in result.get("headers") or []]
        self.http_version = "2" if "2" in result.get("proto", "") else "1.1"

    def read(self, size: int) -> bytes:
        """Return up to ``size`` bytes, or ``b""`` at the end of the body."""
        buffer = ctypes.create_string_buffer(size)
        count = self._lib.GakidoStreamRead(self._id, buffer, size)
        if count < 0:
            message = _take_string(self._lib, self._lib.GakidoStreamError(self._id))
            raise _error_from_message(message)
        return buffer.raw[:count]

    def close(self) -> None:
        """Abort the response if it is unfinished and free it."""
        self._finalizer()


def _take_string(lib: ctypes.CDLL, ptr: int) -> str:
    """Copy a string returned by the library and release it."""
    if not ptr:
        raise NativeBackendError("Native TLS backend returned no response")
    try:
        raw = ctypes.cast(ptr, ctypes.c_char_p).value or b""
    finally:
        lib.GakidoFreeString(ptr)
    return raw.decode("utf-8")
