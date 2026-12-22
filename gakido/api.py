"""One-off requests without creating a client."""

from __future__ import annotations

from typing import Any

from gakido.client import Client
from gakido.models import Response
from gakido.tls_context import Cert, Verify


def request(
    method: str,
    url: str,
    *,
    impersonate: str = "chrome_120",
    verify: Verify = True,
    cert: Cert | None = None,
    tls_backend: str = "auto",
    **kwargs: Any,
) -> Response:
    """
    Send one request with a temporary :class:`~gakido.Client`.

    Remaining keyword arguments go to :meth:`gakido.Client.request`. Use a
    client or session for several requests, so connections are reused.
    """
    with Client(
        impersonate=impersonate, verify=verify, cert=cert, tls_backend=tls_backend
    ) as client:
        return client.request(method, url, **kwargs)


def get(url: str, **kwargs: Any) -> Response:
    """Send a GET request. See :func:`request`."""
    return request("GET", url, **kwargs)


def post(url: str, **kwargs: Any) -> Response:
    """Send a POST request. See :func:`request`."""
    return request("POST", url, **kwargs)


def put(url: str, **kwargs: Any) -> Response:
    """Send a PUT request. See :func:`request`."""
    return request("PUT", url, **kwargs)


def patch(url: str, **kwargs: Any) -> Response:
    """Send a PATCH request. See :func:`request`."""
    return request("PATCH", url, **kwargs)


def delete(url: str, **kwargs: Any) -> Response:
    """Send a DELETE request. See :func:`request`."""
    return request("DELETE", url, **kwargs)


def head(url: str, **kwargs: Any) -> Response:
    """Send a HEAD request. See :func:`request`."""
    return request("HEAD", url, **kwargs)


def options(url: str, **kwargs: Any) -> Response:
    """Send an OPTIONS request. See :func:`request`."""
    return request("OPTIONS", url, **kwargs)
