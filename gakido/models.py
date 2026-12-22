from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from http import HTTPStatus

from .errors import HTTPStatusError


def has_no_body(method: str, status_code: int) -> bool:
    """Return True for responses that never have a body, whatever the headers say."""
    return method.upper() == "HEAD" or status_code in (204, 304)


class ResponseStatus:
    """What buffered and streaming responses share."""

    status_code: int
    reason: str
    raw_headers: list[tuple[str, str]]
    #: URL of the request, including query parameters added by the client.
    url: str = ""
    #: Seconds from sending the request until the client had the response; for a
    #: streaming response, until it had the headers. None if it was not sent by
    #: a client.
    elapsed: float | None = None

    @property
    def ok(self) -> bool:
        """True for status codes below 400."""
        return self.status_code < 400

    @property
    def cookies(self) -> dict[str, str]:
        """Cookies set by this response."""
        out: dict[str, str] = {}
        for name, value in self.raw_headers:
            if name.lower() == "set-cookie":
                key, sep, rest = value.partition("=")
                if sep:
                    out[key.strip()] = rest.split(";", 1)[0].strip()
        return out

    def raise_for_status(self) -> None:
        """Raise ``HTTPStatusError`` for a 4xx or 5xx status code."""
        if self.ok:
            return
        reason = self.reason
        if not reason:
            # HTTP/2 has no reason phrase.
            try:
                reason = HTTPStatus(self.status_code).phrase
            except ValueError:
                reason = ""
        message = " ".join(filter(None, (str(self.status_code), reason)))
        if self.url:
            message = f"{message} for {self.url}"
        raise HTTPStatusError(message, self)


class Response(ResponseStatus):
    """
    Lightweight HTTP response that preserves header order while
    exposing convenient helpers.
    """

    def __init__(
        self,
        status_code: int,
        reason: str,
        http_version: str,
        headers: Iterable[tuple[str, str]],
        body: bytes,
    ) -> None:
        self.status_code = status_code
        self.reason = reason
        self.http_version = http_version
        self.raw_headers: list[tuple[str, str]] = list(headers)
        self._body = body
        self._encoding: str | None = None

    @property
    def headers(self) -> dict[str, str]:
        # Last-write wins while keeping access case-insensitive for callers.
        out: dict[str, str] = {}
        for name, value in self.raw_headers:
            out[name.lower()] = value
        return out

    @property
    def content(self) -> bytes:
        return self._body

    @property
    def encoding(self) -> str:
        """Encoding used by ``text``: the header's charset, else UTF-8."""
        if self._encoding:
            return self._encoding
        encoding = "utf-8"
        ctype = self.headers.get("content-type")
        if ctype and "charset=" in ctype:
            encoding = ctype.split("charset=")[-1].split(";")[0].strip() or encoding
        return encoding.strip("\"'")

    @encoding.setter
    def encoding(self, value: str | None) -> None:
        self._encoding = value

    @property
    def text(self) -> str:
        try:
            return self._body.decode(self.encoding, errors="replace")
        except LookupError:
            return self._body.decode("utf-8", errors="replace")

    def iter_lines(self) -> Iterator[str]:
        """Iterate over the lines of ``text``, without line endings."""
        return iter(self.text.splitlines())

    def json(self) -> object:
        return json.loads(self.text)

    def __repr__(self) -> str:
        return f"<Response [{self.status_code}] {len(self._body)} bytes>"
