from __future__ import annotations

import asyncio
import json as json_lib
import ssl
import time
import urllib.parse
from collections.abc import Iterable
from typing import Any, TypeVar

import h2.config
import h2.connection
import h2.events

from gakido import native_tls
from gakido.client import _resolve_tls_backend, _warn_ignored_fingerprint
from gakido.compression import decode_body, get_accept_encoding
from gakido.errors import ConnectionError, ProtocolError
from gakido.headers import canonicalize_headers
from gakido.multipart import build_multipart
from gakido.impersonation import (
    get_profile,
    apply_ja3_overrides,
    apply_tls_configuration_options,
)
from gakido.models import Response, ResponseStatus, has_no_body
from gakido.options import Hooks, Params, Request, RequestDefaults
from gakido.proxy import (
    add_proxy_authorization,
    check_connect_response,
    connect_request,
)
from gakido.streaming import AsyncNativeStreamingResponse, AsyncStreamingResponse
from gakido.tls_context import Cert, Verify, create_context
from gakido.utils import parse_url
from gakido.backoff import aretry_with_backoff
from gakido.http3 import is_http3_available, HTTP3Protocol
from gakido.rate_limit import AsyncTokenBucket, AsyncPerHostRateLimiter
from gakido.cache import CacheController, FileCache

# Re-export for tests
__all__ = ["AsyncClient", "is_http3_available"]

_R = TypeVar("_R", bound=ResponseStatus)


class AsyncClient:
    """
    Async HTTP client with support for HTTP/1.1, HTTP/2, and HTTP/3.

    HTTP/3 support requires the optional `h3` extra: pip install gakido[h3]

    Args:
        impersonate: Browser profile to impersonate (default: "chrome_120")
        timeout: Request timeout in seconds
        verify: Whether to verify SSL certificates, or the path of a CA bundle to
            verify them with
        proxy_pool: List of proxy URLs for rotation
        ja3: Custom JA3 fingerprint overrides
        tls_configuration_options: Custom TLS options
        force_http1: Force HTTP/1.1 only (default: False, so ALPN negotiates h2
            like a real browser; set True to restrict to HTTP/1.1)
        tls_backend: TLS backend for HTTPS requests. "auto" (default) uses the
            native Go + uTLS backend for a browser-accurate JA3/JA4 ClientHello
            when its shared library is built, otherwise falls back to the
            pure-Python path; "native" requires it; "stdlib" never uses it.
            Does not apply to HTTP/3 requests.
        http3: Enable HTTP/3 for compatible targets (default: False)
        http3_fallback: Fall back to HTTP/1.1 or HTTP/2 if HTTP/3 fails (default: True)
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
        proxy_pool: Iterable[str] | None = None,
        ja3: dict | None = None,
        tls_configuration_options: dict | None = None,
        force_http1: bool = False,
        tls_backend: str = "auto",
        http3: bool = False,
        http3_fallback: bool = True,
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
        if force_http1 and not http3:
            profile.setdefault("tls", {})["alpn"] = ["http/1.1"]
            profile.setdefault("http2", {})["alpn"] = ["http/1.1"]
        profile = apply_tls_configuration_options(profile, tls_configuration_options)
        self.profile = apply_ja3_overrides(profile, ja3)
        self.timeout = timeout
        self.verify = verify
        self.force_http1 = force_http1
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
        self.proxy_pool = list(proxy_pool) if proxy_pool else []
        self.auto_decompress = auto_decompress
        # Retry configuration
        self.max_retries = max_retries
        self.retry_base_delay = retry_base_delay
        self.retry_max_delay = retry_max_delay
        self.retry_jitter = retry_jitter

        # HTTP/3 configuration
        self.http3_enabled = http3 and is_http3_available()
        self.http3_fallback = http3_fallback
        self._h3_protocols: dict[str, HTTP3Protocol] = {}  # Cache per host
        self._h3_failed_hosts: set[str] = set()  # Track hosts where H3 failed
        # Rate limiting configuration
        self._rate_limiter: AsyncTokenBucket | None = None
        self._per_host_limiter: AsyncPerHostRateLimiter | None = None
        if rate_limit is not None:
            self._rate_limiter = AsyncTokenBucket(
                rate=rate_limit,
                capacity=rate_limit_capacity,
                blocking=rate_limit_blocking,
            )
        if rate_limit_per_host is not None:
            self._per_host_limiter = AsyncPerHostRateLimiter(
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

    async def _make_request(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        data: bytes | str | dict[str, str] | None = None,
        json: object | None = None,
        files: dict[str, bytes | tuple[str, bytes, str | None]] | None = None,
        proxy: str | None = None,
        force_http3: bool | None = None,
        timeout: float | None = None,
    ) -> Response:
        """
        Send an HTTP request.

        Args:
            method: HTTP method (GET, POST, PUT, DELETE, etc.)
            url: Target URL
            headers: Optional request headers
            data: Optional request body (bytes, str, or dict for form data)
            files: Optional files for multipart upload
            proxy: Optional proxy URL (overrides proxy_pool)
            force_http3: Force HTTP/3 for this request (None uses client default)
            timeout: Timeout in seconds (None uses client default)

        Returns:
            Response object
        """
        timeout = timeout or self.timeout
        parsed, host, port, path = parse_url(url)
        body: bytes | None = None
        final_headers: dict[str, str] = {"Host": host}

        # Set Accept-Encoding based on profile and auto_decompress setting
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

        default_headers = list(self.profile.get("headers", {}).get("default", []))
        order = self.profile.get("headers", {}).get("order", [])
        merged_headers = canonicalize_headers(
            default_headers,
            {**final_headers, **(headers or {})},
            order=order,
        )

        # Determine if we should try HTTP/3
        use_http3 = force_http3 if force_http3 is not None else self.http3_enabled
        use_http3 = (
            use_http3
            and parsed.scheme == "https"
            and not proxy
            and not self.proxy_pool
            and not self.cert  # the HTTP/3 path has no client certificates
            and host not in self._h3_failed_hosts
        )

        # Try HTTP/3 first if enabled
        if use_http3:
            try:
                return await self._request_h3(
                    method, host, port, path, merged_headers, body
                )
            except Exception:
                if not self.http3_fallback:
                    raise
                # Mark this host as failed for HTTP/3 and fall back
                self._h3_failed_hosts.add(host)

        target_path, proxy_url = self._route(
            parsed.scheme, path, url, proxy, merged_headers
        )

        # Native TLS backend (Go + uTLS): run the synchronous request in a
        # thread executor so the event loop is not blocked. It owns its own
        # TLS/HTTP2/proxy, so route HTTPS to it and skip the asyncio path.
        if self._native_tls is not None and parsed.scheme == "https":
            return await self._native_request(
                method, url, merged_headers, body, proxy_url, timeout
            )

        reader, writer, negotiated_protocol = await self._open_connection(
            parsed.scheme, host, port, proxy_url, timeout
        )

        if negotiated_protocol == "h2":
            return await self._request_h2(
                reader, writer, method, host, target_path, merged_headers, body
            )

        # HTTP/1.1 path
        req_lines = [f"{method} {target_path} HTTP/1.1\r\n".encode("ascii")]
        for name, value in merged_headers:
            req_lines.append(f"{name}: {value}\r\n".encode("latin-1"))
        req_lines.append(b"\r\n")
        if body:
            req_lines.append(body)
        writer.writelines(req_lines)
        await writer.drain()

        status_line = await reader.readline()
        if not status_line:
            raise ProtocolError("Empty response")
        try:
            parts = status_line.decode("latin-1").strip().split(" ", 2)
            version = parts[0].split("/", 1)[1]
            status_code = int(parts[1])
            reason = parts[2] if len(parts) > 2 else ""
        except Exception as exc:
            raise ProtocolError(f"Malformed status line: {status_line!r}") from exc

        headers_list: list[tuple[str, str]] = []
        while True:
            line = await reader.readline()
            if line in (b"\r\n", b"\n", b""):
                break
            try:
                name, value = line.split(b":", 1)
            except ValueError as exc:
                raise ProtocolError(f"Malformed header line: {line!r}") from exc
            headers_list.append(
                (name.decode("latin-1").strip(), value.decode("latin-1").strip())
            )

        header_map = {k.lower(): v for k, v in headers_list}
        body_bytes: bytes
        if has_no_body(method, status_code):
            body_bytes = b""
        elif header_map.get("transfer-encoding", "").lower().endswith("chunked"):
            body_chunks: list[bytes] = []
            while True:
                line = await reader.readline()
                if not line:
                    break
                size = int(line.strip(), 16)
                if size == 0:
                    await reader.readline()
                    break
                body_chunks.append(await reader.readexactly(size))
                await reader.readexactly(2)
            body_bytes = b"".join(body_chunks)
        elif "content-length" in header_map:
            body_bytes = await reader.readexactly(int(header_map["content-length"]))
        else:
            body_bytes = await reader.read(-1)

        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

        # Decompress if auto_decompress is enabled
        if self.auto_decompress:
            content_encoding = header_map.get("content-encoding", "")
            body_bytes = decode_body(body_bytes, content_encoding)

        return Response(status_code, reason, version, headers_list, body_bytes)

    def _route(
        self,
        scheme: str,
        path: str,
        url: str,
        proxy: str | None,
        headers: list[tuple[str, str]],
    ) -> tuple[str, str | None]:
        """
        Resolve the proxy for a request.

        Returns the request target for the pure-Python path and the proxy URL.
        Adds proxy credentials to ``headers`` for plain HTTP; for HTTPS they only
        go into the CONNECT request.
        """
        if not proxy and not self.proxy_pool:
            return path, None
        proxy_url = proxy or self.proxy_pool[0]
        proxy_scheme = urllib.parse.urlparse(proxy_url).scheme.lower()
        if proxy_scheme in ("socks5", "socks5h"):
            return path, proxy_url
        if proxy_scheme != "http":
            raise ValueError(f"Unsupported proxy scheme: {proxy_scheme}")
        if scheme == "https":
            return path, proxy_url
        add_proxy_authorization(headers, proxy_url)
        return url, proxy_url  # absolute form

    async def _open_connection(
        self,
        scheme: str,
        host: str,
        port: int,
        proxy_url: str | None,
        timeout: float,
        alpn: bool = True,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, str | None]:
        """
        Connect to the target, through the proxy if there is one.

        Returns the streams and the protocol negotiated with ALPN, if any.
        """
        ssl_ctx = self._ssl_context(alpn) if scheme == "https" else None
        proxy = urllib.parse.urlparse(proxy_url) if proxy_url else None
        socks = proxy is not None and proxy.scheme.lower() in ("socks5", "socks5h")

        if proxy is not None and (socks or ssl_ctx):
            # Open a tunnel first, then start TLS inside it.
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    proxy.hostname, proxy.port or (1080 if socks else 80)
                ),
                timeout=timeout,
            )
            try:
                assert proxy_url is not None
                if socks:
                    from .asyncio_socks5 import socks5_handshake_async

                    await socks5_handshake_async(writer, reader, proxy_url, host, port)
                else:
                    writer.write(connect_request(proxy_url, host, port))
                    await writer.drain()
                    try:
                        head = await asyncio.wait_for(
                            reader.readuntil(b"\r\n\r\n"), timeout=timeout
                        )
                    except asyncio.IncompleteReadError as exc:
                        raise ConnectionError(
                            "Proxy closed the connection during CONNECT"
                        ) from exc
                    check_connect_response(head)
                if ssl_ctx:
                    await asyncio.wait_for(
                        writer.start_tls(ssl_ctx, server_hostname=host),
                        timeout=timeout,
                    )
            except BaseException:
                writer.close()
                raise
        else:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    proxy.hostname if proxy else host,
                    (proxy.port or 80) if proxy else port,
                    ssl=ssl_ctx,
                    server_hostname=host if ssl_ctx else None,
                ),
                timeout=timeout,
            )

        protocol: str | None = None
        if ssl_ctx:
            ssl_obj = writer.get_extra_info("ssl_object")
            if hasattr(ssl_obj, "selected_alpn_protocol"):
                protocol = ssl_obj.selected_alpn_protocol()
        return reader, writer, protocol

    def _ssl_context(self, alpn: bool) -> ssl.SSLContext:
        """Build the TLS context for the pure-Python path from the profile."""
        ssl_ctx = create_context(self.verify, self.cert)
        tls = self.profile.get("tls", {})
        ciphers = tls.get("ciphers")
        if ciphers:
            try:
                ssl_ctx.set_ciphers(ciphers)
            except ssl.SSLError:
                try:
                    ssl_ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
                except ssl.SSLError:
                    pass
        protocols = tls.get("alpn") or self.profile.get("http2", {}).get("alpn")
        if alpn and protocols:
            try:
                ssl_ctx.set_alpn_protocols(protocols)
            except NotImplementedError:
                pass
        return ssl_ctx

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

    async def _native_request(
        self,
        method: str,
        url: str,
        merged_headers: list[tuple[str, str]],
        body: bytes | None,
        proxy_url: str | None,
        timeout: float | None = None,
    ) -> Response:
        """Run the native TLS backend off-loop via a thread executor."""
        spec = self._native_spec(method, url, merged_headers, body, proxy_url, timeout)
        loop = asyncio.get_running_loop()
        result = await loop.run_in_executor(None, self._native_tls.request, spec)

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

    async def _request_h3(
        self,
        method: str,
        host: str,
        port: int,
        path: str,
        headers: Iterable[tuple[str, str]],
        body: bytes | None,
    ) -> Response:
        """Send request using HTTP/3 (QUIC)."""
        # Get or create HTTP/3 protocol for this host
        cache_key = f"{host}:{port}"
        if cache_key not in self._h3_protocols:
            proto = HTTP3Protocol(
                host=host,
                port=port,
                verify=self.verify,
                timeout=self.timeout,
                profile=self.profile,
            )
            await proto.connect()
            self._h3_protocols[cache_key] = proto

        proto = self._h3_protocols[cache_key]
        response = await proto.request(method, path, headers, body)

        # Decompress if auto_decompress is enabled
        if self.auto_decompress:
            content_encoding = response.headers.get("content-encoding", "")
            if content_encoding:
                decoded_body = decode_body(response.content, content_encoding)
                response = Response(
                    response.status_code,
                    response.reason,
                    response.http_version,
                    response.raw_headers,
                    decoded_body,
                )

        return response

    async def _prepare(self, *args: Any) -> Request:
        """Combine a request with the client's defaults and run request hooks."""
        request = await self._defaults.arun_hooks(
            "request", self._defaults.build(*args)
        )
        self._defaults.resolve_proxy(request, self.proxy_pool)
        return request

    async def _finish(self, response: _R, url: str, started: float) -> _R:
        """Record where a response came from and run response hooks."""
        response.url = url
        response.elapsed = time.perf_counter() - started
        return await self._defaults.arun_hooks("response", response)

    async def request(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        data: bytes | str | dict[str, str] | None = None,
        json: object | None = None,
        files: dict[str, bytes | tuple[str, bytes, str | None]] | None = None,
        proxy: str | None = None,
        force_http3: bool | None = None,
        params: Params | None = None,
        cookies: dict[str, str] | None = None,
        auth: tuple[str, str] | None = None,
        auth_bearer: str | None = None,
        timeout: float | None = None,
    ) -> Response:
        """
        Make an async HTTP request with optional retry logic and caching.

        Args:
            method: HTTP method
            url: Request URL
            headers: Additional headers
            data: Request body
            json: JSON-serializable object to send as request body
            files: Multipart files
            proxy: Override proxy URL
            force_http3: Force HTTP/3 if available
            params: Query parameters to add to the URL
            cookies: Cookies to send, in addition to a Cookie header
            auth: (username, password) for Basic authentication
            auth_bearer: Token for Bearer authentication
            timeout: Timeout in seconds, instead of the client's

        Returns:
            Response object
        """
        request = await self._prepare(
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
                return await self._finish(cached_response, url, started)

        # Apply rate limiting
        if self._rate_limiter is not None:
            await self._rate_limiter.acquire()
        if self._per_host_limiter is not None:
            parsed, host, _, _ = parse_url(url)
            await self._per_host_limiter.acquire(host)

        send = self._make_request
        if timeout and not (self._native_tls and url.lower().startswith("https:")):
            # The pure-Python path only bounds connecting; an explicit timeout
            # covers the whole request. The native backend applies it itself.
            async def send(*args: Any) -> Response:
                return await asyncio.wait_for(self._make_request(*args), timeout)

        if self.max_retries <= 0:
            # No retries, call directly
            response = await send(
                method, url, headers, data, json, files, proxy, force_http3, timeout
            )
        else:
            # Apply retry decorator
            retry_decorator = aretry_with_backoff(
                max_attempts=self.max_retries + 1,  # +1 for initial attempt
                base_delay=self.retry_base_delay,
                max_delay=self.retry_max_delay,
                jitter=self.retry_jitter,
            )
            response = await retry_decorator(send)(
                method, url, headers, data, json, files, proxy, force_http3, timeout
            )

        # Store in cache if enabled
        if self._cache:
            self._cache.cache_response(method, url, headers, response, self._cache_ttl)

        return await self._finish(response, url, started)

    async def _request_h2(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        method: str,
        authority: str,
        path: str,
        headers: Iterable[tuple[str, str]],
        body: bytes | None,
    ) -> Response:
        from .http2 import (
            apply_profile_settings,
            order_pseudo_headers,
            profile_window_increment,
        )

        h2conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=True)
        )
        # Drive SETTINGS / WINDOW_UPDATE / pseudo-header order from the profile so
        # the HTTP/2 ("Akamai") fingerprint matches the impersonated browser.
        apply_profile_settings(h2conn, self.profile)
        h2conn.initiate_connection()
        increment = profile_window_increment(self.profile)
        if increment:
            try:
                h2conn.increment_flow_control_window(increment)
            except (ValueError, TypeError):
                pass
        writer.write(h2conn.data_to_send())
        await writer.drain()

        stream_id = h2conn.get_next_available_stream_id()
        pseudo_headers = order_pseudo_headers(self.profile, method, authority, path)
        h2conn.send_headers(
            stream_id, pseudo_headers + list(headers), end_stream=body is None
        )
        if body:
            h2conn.send_data(stream_id, body, end_stream=True)
        writer.write(h2conn.data_to_send())
        await writer.drain()

        resp_headers: list[tuple[str, str]] = []
        resp_body = bytearray()
        status = 0
        reason = ""

        while True:
            data = await reader.read(65536)
            if not data:
                break
            events = h2conn.receive_data(data)
            writer.write(h2conn.data_to_send())
            await writer.drain()
            for event in events:
                if isinstance(event, h2.events.ResponseReceived):
                    status = int(event.headers[0][1]) if event.headers else 0
                    resp_headers.extend(
                        (
                            name.decode() if isinstance(name, bytes) else name,
                            value.decode() if isinstance(value, bytes) else value,
                        )
                        for name, value in event.headers
                        if not name.startswith(b":")
                    )
                elif isinstance(event, h2.events.DataReceived):
                    resp_body.extend(event.data)
                    h2conn.acknowledge_received_data(
                        event.flow_controlled_length, stream_id
                    )
                elif isinstance(event, h2.events.StreamEnded):
                    reason = "OK"
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass
                    body_bytes = bytes(resp_body)
                    # Decompress if auto_decompress is enabled
                    if self.auto_decompress:
                        h2_header_map = {k.lower(): v for k, v in resp_headers}
                        content_encoding = h2_header_map.get("content-encoding", "")
                        body_bytes = decode_body(body_bytes, content_encoding)
                    return Response(status, reason, "2", resp_headers, body_bytes)
                elif isinstance(event, h2.events.StreamReset):
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass
                    raise ProtocolError(f"Stream reset: {event.error_code}")
        raise ProtocolError("Connection closed before stream ended")

    async def get(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        proxy: str | None = None,
        **kwargs: Any,
    ) -> Response:
        return await self.request(
            "GET", url, headers=headers, data=None, proxy=proxy, **kwargs
        )

    async def post(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        data: bytes | str | dict[str, str] | None = None,
        json: object | None = None,
        files: dict[str, bytes | tuple[str, bytes, str | None]] | None = None,
        proxy: str | None = None,
        **kwargs: Any,
    ) -> Response:
        return await self.request(
            "POST", url, headers=headers, data=data, json=json, files=files, proxy=proxy, **kwargs
        )

    async def put(self, url: str, **kwargs: Any) -> Response:
        """Send a PUT request. Takes the arguments of :meth:`request`."""
        return await self.request("PUT", url, **kwargs)

    async def patch(self, url: str, **kwargs: Any) -> Response:
        """Send a PATCH request. Takes the arguments of :meth:`request`."""
        return await self.request("PATCH", url, **kwargs)

    async def delete(self, url: str, **kwargs: Any) -> Response:
        """Send a DELETE request. Takes the arguments of :meth:`request`."""
        return await self.request("DELETE", url, **kwargs)

    async def head(self, url: str, **kwargs: Any) -> Response:
        """Send a HEAD request. Takes the arguments of :meth:`request`."""
        return await self.request("HEAD", url, **kwargs)

    async def options(self, url: str, **kwargs: Any) -> Response:
        """Send a OPTIONS request. Takes the arguments of :meth:`request`."""
        return await self.request("OPTIONS", url, **kwargs)

    async def stream(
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
    ) -> AsyncStreamingResponse:
        """
        Make an async streaming HTTP request without loading entire body into memory.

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
            timeout: Timeout in seconds, instead of the client's. The native backend
                applies it to the headers and to each read, the pure-Python path
                to connecting

        Returns:
            AsyncStreamingResponse object - must be closed after use

        Example:
            async with client.stream("GET", url) as response:
                async for chunk in response.aiter_bytes():
                    process(chunk)
        """
        request = await self._prepare(
            method, url, headers, data, None, None, proxy,
            params, cookies, auth, auth_bearer,
        )  # fmt: skip
        started = time.perf_counter()
        response = await self._open_stream(
            request, chunk_size, timeout or self.timeout
        )
        return await self._finish(response, request.url, started)

    async def _open_stream(
        self, request: Request, chunk_size: int, timeout: float
    ) -> AsyncStreamingResponse:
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

        default_headers = list(self.profile.get("headers", {}).get("default", []))
        order = self.profile.get("headers", {}).get("order", [])
        merged_headers = canonicalize_headers(
            default_headers,
            {**final_headers, **(headers or {})},
            order=order,
        )

        target_path, proxy_url = self._route(
            parsed.scheme, path, url, proxy, merged_headers
        )

        if (
            self._native_tls is not None
            and parsed.scheme == "https"
            and native_tls.supports_streaming()
        ):
            spec = self._native_spec(
                method, url, merged_headers, body, proxy_url, timeout
            )
            return AsyncNativeStreamingResponse(
                await asyncio.to_thread(native_tls.NativeStream, spec),
                chunk_size=chunk_size,
            )

        # No ALPN, so the server speaks HTTP/1.1.
        reader, writer, _ = await self._open_connection(
            parsed.scheme, host, port, proxy_url, timeout, alpn=False
        )

        # Send HTTP/1.1 request
        req_lines = [f"{method} {target_path} HTTP/1.1\r\n".encode("ascii")]
        for name, value in merged_headers:
            req_lines.append(f"{name}: {value}\r\n".encode("latin-1"))
        req_lines.append(b"\r\n")
        if body:
            req_lines.append(body)
        writer.writelines(req_lines)
        await writer.drain()

        # Parse response headers
        status_line = await reader.readline()
        if not status_line:
            raise ProtocolError("Empty response")
        try:
            parts = status_line.decode("latin-1").strip().split(" ", 2)
            version = parts[0].split("/", 1)[1]
            status_code = int(parts[1])
            reason = parts[2] if len(parts) > 2 else ""
        except Exception as exc:
            raise ProtocolError(f"Malformed status line: {status_line!r}") from exc

        headers_list: list[tuple[str, str]] = []
        while True:
            line = await reader.readline()
            if line in (b"\r\n", b"\n", b""):
                break
            try:
                name, value = line.split(b":", 1)
            except ValueError as exc:
                raise ProtocolError(f"Malformed header line: {line!r}") from exc
            headers_list.append(
                (name.decode("latin-1").strip(), value.decode("latin-1").strip())
            )

        header_map = {k.lower(): v for k, v in headers_list}
        transfer_encoding = header_map.get("transfer-encoding", "").lower()
        chunked = "chunked" in transfer_encoding
        content_length: int | None = None
        if not chunked and "content-length" in header_map:
            try:
                content_length = int(header_map["content-length"])
            except ValueError:
                pass
        content_encoding = header_map.get("content-encoding", "")

        return AsyncStreamingResponse(
            status_code=status_code,
            reason=reason,
            http_version=version,
            headers=headers_list,
            reader=reader,
            writer=writer,
            content_length=content_length,
            chunked=chunked,
            content_encoding=content_encoding,
            auto_decompress=self.auto_decompress,
            chunk_size=chunk_size,
        )

    async def close(self) -> None:
        """Close pooled connections."""
        self._native_session.close()
        for proto in self._h3_protocols.values():
            try:
                await proto.close()
            except Exception:
                pass
        self._h3_protocols.clear()
        self._h3_failed_hosts.clear()

    def clear_cache(self) -> None:
        """Clear all cached responses."""
        if self._cache:
            self._cache.clear()

    async def __aenter__(self) -> AsyncClient:
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()
