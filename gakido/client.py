from __future__ import annotations

import json as json_lib
import time
import urllib.parse
import warnings
from typing import Any, TypeVar

from gakido import native_tls
from gakido.compression import decode_body, get_accept_encoding
from gakido.headers import canonicalize_headers
from gakido.multipart import build_multipart
from gakido.impersonation import (
    get_profile,
    apply_ja3_overrides,
    apply_tls_configuration_options,
)
from gakido.models import Response, ResponseStatus
from gakido.options import Hooks, Params, Request, RequestDefaults
from gakido.proxy import add_proxy_authorization
from gakido.streaming import NativeStreamingResponse, StreamingResponse
from gakido.tls_context import Cert, Verify
from gakido.pool import ConnectionPool
from gakido.utils import parse_url
from gakido.backoff import retry_with_backoff
from gakido.rate_limit import TokenBucket, PerHostRateLimiter
from gakido.cache import CacheController, FileCache

_R = TypeVar("_R", bound=ResponseStatus)


def _resolve_tls_backend(tls_backend: str):
    """
    Decide whether to use the native TLS backend for this client.

    Returns the native_tls module when it should be used, or None to use the
    pure-Python path. Raises ValueError for an unknown mode and RuntimeError
    when "native" is required but the shared library is not built.
    """
    if tls_backend == "stdlib":
        return None
    if tls_backend not in ("auto", "native"):
        raise ValueError(
            f"tls_backend must be 'auto', 'native' or 'stdlib', got {tls_backend!r}"
        )
    if native_tls.is_available():
        return native_tls
    if tls_backend == "native":
        raise RuntimeError(
            "tls_backend='native' requires the native TLS library; build it with "
            "`make -C native build` (needs Go). Use tls_backend='auto' to fall "
            "back to the pure-Python path when it is not built."
        )
    return None


def _warn_ignored_fingerprint(profile: dict, native) -> None:
    """Warn that the pure-Python path cannot send a custom fingerprint."""
    ignored = [key for key in ("ja3_str", "akamai_str") if profile.get(key)]
    if ignored and native is None:
        warnings.warn(
            f"{' and '.join(ignored)} need the native TLS backend and are ignored",
            stacklevel=3,
        )


class Client:
    """
    Minimal synchronous client optimized for deterministic header/TLS behavior.

    Args:
        impersonate: Browser profile to impersonate (default: "chrome_120")
        timeout: Request timeout in seconds
        verify: Whether to verify SSL certificates, or the path of a CA bundle to
            verify them with
        max_per_host: Maximum connections per host
        proxies: List of proxy URLs
        ja3: Custom JA3 fingerprint overrides
        tls_configuration_options: Custom TLS options
        force_http1: Force HTTP/1.1 only (default: False, so ALPN negotiates h2
            like a real browser; set True to restrict to HTTP/1.1)
        tls_backend: TLS backend for HTTPS requests. "auto" (default) uses the
            native Go + uTLS backend for a browser-accurate JA3/JA4 ClientHello
            when its shared library is built, otherwise falls back to the
            pure-Python stdlib path; "native" requires the native backend;
            "stdlib" always uses the pure-Python path.
        auto_decompress: Automatically decompress gzip/deflate/br responses (default: True)
        rate_limit: Global rate limit (requests per second), None to disable
        rate_limit_capacity: Burst capacity for rate limiter (defaults to rate_limit)
        rate_limit_per_host: Per-host rate limit (requests per second), None to disable
        rate_limit_blocking: If True, wait when rate limited; if False, raise RateLimitExceeded
        cache: Enable HTTP response caching (bool or CacheBackend instance)
        cache_dir: Directory for file-based cache (default: ~/.cache/gakido)
        cache_ttl: Default cache TTL in seconds (default: 3600)
        base_url: Prefix for request URLs that are not absolute
        headers: Headers to send with every request
        params: Query parameters to add to every request
        cookies: Cookies to send with every request
        auth: (username, password) for Basic authentication on every request
        auth_bearer: Token for Bearer authentication on every request
        cert: Client certificate: a PEM file with certificate and key, or a
            (certificate, key) pair of paths
        hooks: Callables to run on every request, as {"request": ..., "response": ...}.
            Each value is a callable or a list of them. Request hooks get a
            Request they may change; response hooks get the response. A returned
            value replaces the argument
        trust_env: Use proxies from HTTP_PROXY, HTTPS_PROXY, ALL_PROXY and NO_PROXY
            when no proxy is configured (default: False)
    """

    def __init__(
        self,
        impersonate: str = "chrome_120",
        timeout: float = 10.0,
        verify: Verify = True,
        max_per_host: int = 4,
        proxies: list[str] | None = None,
        ja3: dict | None = None,
        tls_configuration_options: dict | None = None,
        force_http1: bool = False,
        tls_backend: str = "auto",
        auto_decompress: bool = True,
        max_retries: int = 0,
        retry_base_delay: float = 1.0,
        retry_max_delay: float = 60.0,
        retry_jitter: bool = True,
        rate_limit: float | None = None,
        rate_limit_capacity: float | None = None,
        rate_limit_per_host: float | None = None,
        rate_limit_blocking: bool = True,
        cache: bool | object = False,
        cache_dir: str | None = None,
        cache_ttl: int = 3600,
        base_url: str | None = None,
        headers: dict[str, str] | None = None,
        params: Params | None = None,
        cookies: dict[str, str] | None = None,
        auth: tuple[str, str] | None = None,
        auth_bearer: str | None = None,
        cert: Cert | None = None,
        hooks: Hooks | None = None,
        trust_env: bool = False,
    ) -> None:
        profile = get_profile(impersonate)
        if force_http1:
            profile.setdefault("tls", {})["alpn"] = ["http/1.1"]
            profile.setdefault("http2", {})["alpn"] = ["http/1.1"]
        profile = apply_tls_configuration_options(profile, tls_configuration_options)
        self.profile = apply_ja3_overrides(profile, ja3)
        self.pool = ConnectionPool(
            profile=self.profile,
            timeout=timeout,
            verify=verify,
            max_per_host=max_per_host,
            cert=cert,
        )
        self.timeout = timeout
        self.verify = verify
        self.force_http1 = force_http1
        # Native TLS backend (Go + uTLS) for browser-accurate JA3/JA4 on HTTPS.
        # "auto" uses it when the shared library is built, else falls back to the
        # stdlib path; "native" requires it; "stdlib" never uses it.
        self.tls_backend = tls_backend
        self._native_tls = _resolve_tls_backend(tls_backend)
        self._native_session = native_tls.NativeSession()
        _warn_ignored_fingerprint(self.profile, self._native_tls)
        self.cert = cert
        self._defaults = RequestDefaults(
            base_url=base_url,
            headers=headers,
            params=params,
            cookies=cookies,
            auth=auth,
            auth_bearer=auth_bearer,
            hooks=hooks,
            trust_env=trust_env,
        )
        self.proxies = proxies or []
        self.auto_decompress = auto_decompress
        # Retry configuration
        self.max_retries = max_retries
        self.retry_base_delay = retry_base_delay
        self.retry_max_delay = retry_max_delay
        self.retry_jitter = retry_jitter
        # Rate limiting configuration
        self._rate_limiter: TokenBucket | None = None
        self._per_host_limiter: PerHostRateLimiter | None = None
        if rate_limit is not None:
            self._rate_limiter = TokenBucket(
                rate=rate_limit,
                capacity=rate_limit_capacity,
                blocking=rate_limit_blocking,
            )
        if rate_limit_per_host is not None:
            self._per_host_limiter = PerHostRateLimiter(
                rate=rate_limit_per_host,
                capacity=rate_limit_capacity,
                blocking=rate_limit_blocking,
            )
        # Cache configuration
        self._cache: CacheController | None = None
        self._cache_ttl = cache_ttl
        if cache is True:
            # Enable file-based cache with default or custom directory
            cache_path = cache_dir or "~/.cache/gakido"
            self._cache = CacheController(FileCache(cache_path, default_ttl=cache_ttl))
        elif cache is not False:
            # Assume it's a custom cache backend
            from gakido.cache import CacheBackend

            if isinstance(cache, CacheBackend):
                self._cache = CacheController(cache)
            else:
                raise TypeError("cache must be bool or CacheBackend instance")

    def _make_request(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        data: bytes | str | dict[str, str] | None = None,
        json: object | None = None,
        files: dict[str, bytes | tuple[str, bytes, str | None]] | None = None,
        proxy: str | None = None,
        timeout: float | None = None,
    ) -> Response:
        timeout = timeout or self.timeout
        parsed, host, port, path = parse_url(url)
        body: bytes | None = None
        final_headers: dict[str, str] = {"Host": host}

        # Set Accept-Encoding based on profile and auto_decompress setting
        # User-provided headers can override this
        accept_encoding = get_accept_encoding(self.profile, self.auto_decompress)
        if accept_encoding:
            final_headers["Accept-Encoding"] = accept_encoding

        if files:
            ctype, body = build_multipart(
                data if isinstance(data, dict) else None, files
            )
            final_headers["Content-Type"] = ctype
            final_headers["Content-Length"] = str(len(body))
        elif json is not None:
            body = json_lib.dumps(json).encode("utf-8")
            final_headers.setdefault("Content-Type", "application/json")
            final_headers.setdefault("Content-Length", str(len(body)))
        elif data is not None:
            if isinstance(data, bytes):
                body = data
            elif isinstance(data, str):
                body = data.encode("utf-8")
            elif isinstance(data, dict):
                body = urllib.parse.urlencode(data).encode("utf-8")
                final_headers.setdefault(
                    "Content-Type", "application/x-www-form-urlencoded; charset=utf-8"
                )
            else:
                raise TypeError("Unsupported data type for request body")
            final_headers.setdefault("Content-Length", str(len(body)))
        else:
            final_headers.setdefault("Content-Length", "0") if method in (
                "POST",
                "PUT",
            ) else None

        default_headers = list(self.profile.get("headers", {}).get("default", []))
        order = self.profile.get("headers", {}).get("order", [])
        # Merge: defaults -> computed (host/content-length/etc) -> user overrides.
        merged_headers = canonicalize_headers(
            default_headers,
            {**final_headers, **(headers or {})},
            order=order,
        )
        # Ensure Connection keep-alive by default.
        seen_conn = any(name.lower() == "connection" for name, _ in merged_headers)
        if not seen_conn:
            merged_headers.insert(1, ("Connection", "keep-alive"))

        target_host, target_port, target_path, proxy_url = self._route(
            parsed.scheme, host, port, path, url, proxy, merged_headers
        )

        # The native TLS backend (Go + uTLS) manages its own TCP/TLS/HTTP2 and
        # reproduces a byte-accurate browser ClientHello, so route HTTPS through
        # it and bypass the pure-Python connection pool entirely.
        if self._native_tls is not None and parsed.scheme == "https":
            return self._native_request(
                method, url, merged_headers, body, proxy_url, timeout
            )

        conn = self.pool.acquire(
            parsed.scheme, target_host, target_port, proxy_url=proxy_url
        )
        conn.set_timeout(timeout)
        try:
            response = conn.request(method.upper(), target_path, merged_headers, body)
        except Exception:
            conn.close()
            raise

        if not conn.closed:
            self.pool.release(conn)
        return response

    def _route(
        self,
        scheme: str,
        host: str,
        port: int,
        path: str,
        url: str,
        proxy: str | None,
        headers: list[tuple[str, str]],
    ) -> tuple[str, int, str, str | None]:
        """
        Resolve the proxy for a request.

        Returns the host, port and request target for the pure-Python path, and
        the proxy URL. Adds proxy credentials to ``headers`` for plain HTTP; for
        HTTPS they only go into the CONNECT request.
        """
        if not proxy and not self.proxies:
            return host, port, path, None
        proxy_url = proxy or self.proxies[0]
        p = urllib.parse.urlparse(proxy_url)
        if p.scheme.lower() in ("socks5", "socks5h"):
            # Connection does the handshake; keep the target as the pool key.
            return host, port, path, proxy_url
        if p.scheme.lower() != "http":
            raise ValueError(f"Unsupported proxy scheme: {p.scheme}")
        if scheme == "https":
            # Connection opens a CONNECT tunnel to the target.
            return host, port, path, proxy_url
        # Plain HTTP: send the request to the proxy, in absolute form.
        add_proxy_authorization(headers, proxy_url)
        return p.hostname or "", p.port or 80, url, proxy_url

    def _native_spec(
        self,
        method: str,
        url: str,
        merged_headers: list[tuple[str, str]],
        body: bytes | None,
        proxy_url: str | None,
        timeout: float | None,
    ) -> dict:
        return native_tls.build_spec(
            self.profile,
            method,
            url,
            merged_headers,
            body,
            proxy=proxy_url,
            timeout=timeout or self.timeout,
            verify=self.verify,
            cert=self.cert,
            force_http1=self.force_http1,
            auto_decompress=self.auto_decompress,
            session_id=self._native_session.id,
        )

    def _native_request(
        self,
        method: str,
        url: str,
        merged_headers: list[tuple[str, str]],
        body: bytes | None,
        proxy_url: str | None,
        timeout: float | None = None,
    ) -> Response:
        """Perform an HTTPS request through the native TLS backend."""
        spec = self._native_spec(method, url, merged_headers, body, proxy_url, timeout)
        result = self._native_tls.request(spec)

        raw_headers = [(name, value) for name, value in result.get("headers", [])]
        raw_body = result["body"]
        if self.auto_decompress:
            content_encoding = ""
            for name, value in raw_headers:
                if name.lower() == "content-encoding":
                    content_encoding = value
                    break
            raw_body = decode_body(raw_body, content_encoding)

        proto = result.get("proto", "")
        version = "2" if "2" in proto else "1.1"
        return Response(result.get("status", 0), "", version, raw_headers, raw_body)

    def _prepare(self, *args: Any) -> Request:
        """Combine a request with the client's defaults and run request hooks."""
        request = self._defaults.run_hooks("request", self._defaults.build(*args))
        self._defaults.resolve_proxy(request, self.proxies)
        return request

    def _finish(self, response: _R, url: str, started: float) -> _R:
        """Record where a response came from and run response hooks."""
        response.url = url
        response.elapsed = time.perf_counter() - started
        return self._defaults.run_hooks("response", response)

    def request(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        data: bytes | str | dict[str, str] | None = None,
        json: object | None = None,
        files: dict[str, bytes | tuple[str, bytes, str | None]] | None = None,
        proxy: str | None = None,
        params: Params | None = None,
        cookies: dict[str, str] | None = None,
        auth: tuple[str, str] | None = None,
        auth_bearer: str | None = None,
        timeout: float | None = None,
    ) -> Response:
        """
        Make an HTTP request with optional retry logic and caching.

        Args:
            method: HTTP method (GET, POST, etc.)
            url: Request URL
            headers: Additional headers
            data: Request body
            json: JSON-serializable object to send as request body
            files: Multipart files
            proxy: Override proxy URL
            params: Query parameters to add to the URL
            cookies: Cookies to send, in addition to a Cookie header
            auth: (username, password) for Basic authentication
            auth_bearer: Token for Bearer authentication
            timeout: Timeout in seconds, instead of the client's

        Returns:
            Response object
        """
        request = self._prepare(
            method, url, headers, data, json, files, proxy,
            params, cookies, auth, auth_bearer,
        )  # fmt: skip
        method, url, headers = request.method, request.url, request.headers
        data, json, files = request.data, request.json, request.files
        proxy = request.proxy
        started = time.perf_counter()

        # Check cache for GET/HEAD requests (only if no request body)
        if (
            self._cache
            and method.upper() in ("GET", "HEAD")
            and not data
            and not json
            and not files
        ):
            cached_response = self._cache.get_cached_response(method, url, headers)
            if cached_response is not None:
                return self._finish(cached_response, url, started)

        # Apply rate limiting
        if self._rate_limiter is not None:
            self._rate_limiter.acquire()
        if self._per_host_limiter is not None:
            parsed, host, _, _ = parse_url(url)
            self._per_host_limiter.acquire(host)

        if self.max_retries <= 0:
            # No retries, call directly
            response = self._make_request(
                method, url, headers, data, json, files, proxy, timeout
            )
        else:
            # Apply retry decorator
            retry_decorator = retry_with_backoff(
                max_attempts=self.max_retries + 1,  # +1 for initial attempt
                base_delay=self.retry_base_delay,
                max_delay=self.retry_max_delay,
                jitter=self.retry_jitter,
            )
            response = retry_decorator(self._make_request)(
                method, url, headers, data, json, files, proxy, timeout
            )

        # Store in cache if enabled
        if self._cache:
            self._cache.cache_response(method, url, headers, response, self._cache_ttl)

        return self._finish(response, url, started)

    def stream(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        data: bytes | str | dict[str, str] | None = None,
        proxy: str | None = None,
        chunk_size: int = 8192,
        params: Params | None = None,
        cookies: dict[str, str] | None = None,
        auth: tuple[str, str] | None = None,
        auth_bearer: str | None = None,
        timeout: float | None = None,
    ) -> StreamingResponse:
        """
        Make a streaming HTTP request without loading entire body into memory.

        Args:
            method: HTTP method (GET, POST, etc.)
            url: Request URL
            headers: Additional headers
            data: Request body
            proxy: Override proxy URL
            chunk_size: Size of chunks to yield (default: 8192)
            params: Query parameters to add to the URL
            cookies: Cookies to send, in addition to a Cookie header
            auth: (username, password) for Basic authentication
            auth_bearer: Token for Bearer authentication
            timeout: Timeout in seconds for the headers and for each read, instead
                of the client's

        Returns:
            StreamingResponse object - must be closed after use

        Example:
            with client.stream("GET", url) as response:
                for chunk in response.iter_bytes():
                    process(chunk)
        """
        request = self._prepare(
            method, url, headers, data, None, None, proxy,
            params, cookies, auth, auth_bearer,
        )  # fmt: skip
        started = time.perf_counter()
        response = self._open_stream(request, chunk_size, timeout or self.timeout)
        return self._finish(response, request.url, started)

    def _open_stream(
        self, request: Request, chunk_size: int, timeout: float
    ) -> StreamingResponse:
        method, url, headers = request.method, request.url, request.headers
        data, proxy = request.data, request.proxy
        parsed, host, port, path = parse_url(url)
        body: bytes | None = None
        final_headers: dict[str, str] = {"Host": host}

        accept_encoding = get_accept_encoding(self.profile, self.auto_decompress)
        if accept_encoding:
            final_headers["Accept-Encoding"] = accept_encoding

        if data is not None:
            if isinstance(data, bytes):
                body = data
            elif isinstance(data, str):
                body = data.encode("utf-8")
            elif isinstance(data, dict):
                body = urllib.parse.urlencode(data).encode("utf-8")
                final_headers.setdefault(
                    "Content-Type", "application/x-www-form-urlencoded; charset=utf-8"
                )
            else:
                raise TypeError("Unsupported data type for request body")
            final_headers.setdefault("Content-Length", str(len(body)))
        else:
            final_headers.setdefault("Content-Length", "0") if method in (
                "POST",
                "PUT",
            ) else None

        default_headers = list(self.profile.get("headers", {}).get("default", []))
        order = self.profile.get("headers", {}).get("order", [])
        merged_headers = canonicalize_headers(
            default_headers,
            {**final_headers, **(headers or {})},
            order=order,
        )
        seen_conn = any(name.lower() == "connection" for name, _ in merged_headers)
        if not seen_conn:
            merged_headers.insert(1, ("Connection", "keep-alive"))

        target_host, target_port, target_path, proxy_url = self._route(
            parsed.scheme, host, port, path, url, proxy, merged_headers
        )

        if (
            self._native_tls is not None
            and parsed.scheme == "https"
            and native_tls.supports_streaming()
        ):
            return NativeStreamingResponse(
                native_tls.NativeStream(
                    self._native_spec(
                        method, url, merged_headers, body, proxy_url, timeout
                    )
                ),
                chunk_size=chunk_size,
            )

        from gakido.connection import Connection

        conn = Connection(
            target_host,
            target_port,
            parsed.scheme,
            self.profile,
            timeout,
            self.verify,
            proxy_url=proxy_url,
            cert=self.cert,
        )

        return conn.stream(
            method.upper(),
            target_path,
            merged_headers,
            body,
            auto_decompress=self.auto_decompress,
            chunk_size=chunk_size,
        )

    def get(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        proxy: str | None = None,
        **kwargs: Any,
    ) -> Response:
        return self.request(
            "GET", url, headers=headers, data=None, proxy=proxy, **kwargs
        )

    def post(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        data: bytes | str | dict[str, str] | None = None,
        json: object | None = None,
        proxy: str | None = None,
        **kwargs: Any,
    ) -> Response:
        return self.request(
            "POST", url, headers=headers, data=data, json=json, proxy=proxy, **kwargs
        )

    def put(self, url: str, **kwargs: Any) -> Response:
        """Send a PUT request. Takes the arguments of :meth:`request`."""
        return self.request("PUT", url, **kwargs)

    def patch(self, url: str, **kwargs: Any) -> Response:
        """Send a PATCH request. Takes the arguments of :meth:`request`."""
        return self.request("PATCH", url, **kwargs)

    def delete(self, url: str, **kwargs: Any) -> Response:
        """Send a DELETE request. Takes the arguments of :meth:`request`."""
        return self.request("DELETE", url, **kwargs)

    def head(self, url: str, **kwargs: Any) -> Response:
        """Send a HEAD request. Takes the arguments of :meth:`request`."""
        return self.request("HEAD", url, **kwargs)

    def options(self, url: str, **kwargs: Any) -> Response:
        """Send a OPTIONS request. Takes the arguments of :meth:`request`."""
        return self.request("OPTIONS", url, **kwargs)

    def close(self) -> None:
        self.pool.close()
        self._native_session.close()

    def clear_cache(self) -> None:
        """Clear all cached responses."""
        if self._cache:
            self._cache.clear()

    def __enter__(self) -> Client:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
