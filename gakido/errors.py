import builtins


class GakidoError(Exception):
    """Base error for Gakido."""


class ConnectionError(GakidoError, builtins.ConnectionError):
    """
    Raised when a TCP/TLS connection fails.

    Also a builtin ``ConnectionError`` (and so an ``OSError``), so code catching
    the builtin, including the default retry policy, handles it.
    """


class TLSNegotiationError(ConnectionError):
    """Raised when TLS handshake does not meet expectations."""


class ProtocolError(GakidoError):
    """Raised when an HTTP protocol error occurs."""


class HTTPError(GakidoError):
    """Raised for HTTP-level issues."""


class HTTPStatusError(HTTPError):
    """Raised by ``raise_for_status()`` for 4xx and 5xx responses."""

    def __init__(self, message: str, response) -> None:
        super().__init__(message)
        self.response = response


class HTTP3NotAvailableError(GakidoError):
    """Raised when HTTP/3 is requested but aioquic is not installed."""
