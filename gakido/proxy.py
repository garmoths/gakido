from __future__ import annotations

import base64
import random
import urllib.parse
import urllib.request
from collections.abc import Iterable

from .errors import ConnectionError


# Undocumented, but what urllib itself uses for NO_PROXY; unlike proxy_bypass() it
# does not mix in the macOS and Windows system settings.
_proxy_bypass_environment = getattr(urllib.request, "proxy_bypass_environment")


class ProxyRotator:
    def __init__(self, proxies: Iterable[str]) -> None:
        self.proxies = list(proxies)

    def next(self) -> str | None:
        if not self.proxies:
            return None
        return random.choice(self.proxies)


def is_http_proxy(proxy_url: str | None) -> bool:
    return bool(proxy_url) and proxy_url.lower().startswith("http://")


def proxy_authorization(proxy_url: str) -> str | None:
    """Return the ``Proxy-Authorization`` value for the credentials in the URL."""
    parsed = urllib.parse.urlsplit(proxy_url)
    if parsed.username is None:
        return None
    username = urllib.parse.unquote(parsed.username)
    password = urllib.parse.unquote(parsed.password or "")
    token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    return f"Basic {token}"


def add_proxy_authorization(headers: list[tuple[str, str]], proxy_url: str) -> None:
    """Append the proxy's credentials unless the caller set the header."""
    authorization = proxy_authorization(proxy_url)
    if authorization and all(n.lower() != "proxy-authorization" for n, _ in headers):
        headers.append(("Proxy-Authorization", authorization))


def connect_request(proxy_url: str, host: str, port: int) -> bytes:
    """Build the ``CONNECT`` request that opens a tunnel to ``host:port``."""
    authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    lines = [f"CONNECT {authority} HTTP/1.1", f"Host: {authority}"]
    authorization = proxy_authorization(proxy_url)
    if authorization:
        lines.append(f"Proxy-Authorization: {authorization}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")


def check_connect_response(head: bytes) -> None:
    """Raise ``ConnectionError`` unless the proxy accepted the tunnel."""
    status_line = head.split(b"\r\n", 1)[0].decode("latin-1").strip()
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or not parts[1].isdigit():
        raise ConnectionError(f"Invalid proxy response to CONNECT: {status_line!r}")
    if not 200 <= int(parts[1]) < 300:
        raise ConnectionError(f"Proxy refused CONNECT: {' '.join(parts[1:])}")


def proxy_from_environment(url: str) -> str | None:
    """
    Return the proxy the environment sets for ``url``.

    Reads ``HTTP_PROXY``, ``HTTPS_PROXY``, ``ALL_PROXY`` and ``NO_PROXY`` (or
    their lowercase forms).
    """
    parsed = urllib.parse.urlsplit(url)
    proxies = urllib.request.getproxies_environment()
    proxy = proxies.get(parsed.scheme) or proxies.get("all")
    if not proxy or _proxy_bypass_environment(parsed.netloc, proxies):
        return None
    return proxy if "://" in proxy else f"http://{proxy}"
