"""Request options shared by the sync and async clients."""

from __future__ import annotations

import base64
import urllib.parse
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, cast

from gakido.proxy import proxy_from_environment

Params = Mapping[str, Any] | Iterable[tuple[str, Any]]
Hooks = Mapping[str, Callable[..., Any] | Iterable[Callable[..., Any]]]

_HOOK_EVENTS = ("request", "response")


@dataclass
class Request:
    """
    A request about to be sent, as passed to ``request`` hooks.

    Hooks may change any attribute in place. ``url`` already includes
    ``base_url`` and ``params``; ``headers`` holds the caller's headers, without
    the ones the browser profile adds.
    """

    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    data: Any = None
    json: Any = None
    files: Any = None
    proxy: str | None = None


def join_url(base_url: str | None, url: str) -> str:
    """Append ``url`` to ``base_url`` unless it is already absolute."""
    if not base_url or urllib.parse.urlsplit(url).scheme:
        return url
    if not url:
        return base_url
    if url.startswith("?"):
        return base_url + url
    return f"{base_url.rstrip('/')}/{url.lstrip('/')}"


def _pairs(params: Params | None) -> list[tuple[str, Any]]:
    if not params:
        return []
    items = cast(
        "Iterable[tuple[str, Any]]",
        params.items() if isinstance(params, Mapping) else params,
    )
    out: list[tuple[str, Any]] = []
    for name, value in items:
        values: Iterable[Any] = value if isinstance(value, (list, tuple)) else (value,)
        for item in values:
            if item is None:
                continue
            if isinstance(item, bool):
                item = "true" if item else "false"
            out.append((name, item))
    return out


def add_params(url: str, *params: Params | None) -> str:
    """Append query parameters to ``url``, keeping its own query and fragment."""
    pairs = [pair for group in params for pair in _pairs(group)]
    if not pairs:
        return url
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.urlencode(pairs)
    if parts.query:
        query = f"{parts.query}&{query}"
    return urllib.parse.urlunsplit(parts._replace(query=query))


def basic_auth(username: str, password: str) -> str:
    """Return the value of a Basic ``Authorization`` header."""
    token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    return f"Basic {token}"


def _authorization(auth: tuple[str, str] | None, bearer: str | None) -> str | None:
    if auth is not None and bearer is not None:
        raise ValueError("Pass either auth or auth_bearer, not both")
    if auth is not None:
        return basic_auth(*auth)
    if bearer is not None:
        return f"Bearer {bearer}"
    return None


def _merge_headers(*groups: Mapping[str, str] | None) -> dict[str, str]:
    """Merge header mappings case-insensitively; later groups win."""
    merged: dict[str, tuple[str, str]] = {}
    for group in groups:
        for name, value in (group or {}).items():
            merged[name.lower()] = (name, value)
    return dict(merged.values())


class RequestDefaults:
    """
    Per-client defaults, and how one request's own options combine with them.

    Holds what the ``base_url``, ``headers``, ``params``, ``cookies``, ``auth``,
    ``auth_bearer``, ``hooks`` and ``trust_env`` client arguments set.
    """

    def __init__(
        self,
        base_url: str | None = None,
        headers: Mapping[str, str] | None = None,
        params: Params | None = None,
        cookies: Mapping[str, str] | None = None,
        auth: tuple[str, str] | None = None,
        auth_bearer: str | None = None,
        hooks: Hooks | None = None,
        trust_env: bool = False,
    ) -> None:
        self.base_url = base_url
        self.headers = dict(headers or {})
        self.params = _pairs(params)
        self.cookies = dict(cookies or {})
        self.authorization = _authorization(auth, auth_bearer)
        self.trust_env = trust_env
        self.hooks: dict[str, list[Callable[..., Any]]] = {e: [] for e in _HOOK_EVENTS}
        for event, callbacks in (hooks or {}).items():
            if event not in self.hooks:
                raise ValueError(
                    f"Unknown hook {event!r}, expected one of {_HOOK_EVENTS}"
                )
            if callable(callbacks):
                callbacks = [callbacks]
            self.hooks[event].extend(callbacks)

    def build(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str] | None = None,
        data: Any = None,
        json: Any = None,
        files: Any = None,
        proxy: str | None = None,
        params: Params | None = None,
        cookies: Mapping[str, str] | None = None,
        auth: tuple[str, str] | None = None,
        auth_bearer: str | None = None,
    ) -> Request:
        """
        Combine a request's options with the defaults.

        An explicit ``Authorization`` header wins over ``auth``, which wins over
        the client's defaults. ``cookies`` are added to a ``Cookie`` header.
        """
        merged = _merge_headers(self.headers, headers)
        names = {name.lower(): name for name in merged}
        explicit = {name.lower() for name in headers or {}}

        authorization = _authorization(auth, auth_bearer)
        if authorization is None and "authorization" not in names:
            authorization = self.authorization
        if authorization is not None and "authorization" not in explicit:
            merged[names.get("authorization", "Authorization")] = authorization

        all_cookies = {**self.cookies, **(cookies or {})}
        if all_cookies:
            pairs = [f"{name}={value}" for name, value in all_cookies.items()]
            cookie_name = names.get("cookie", "Cookie")
            if merged.get(cookie_name):
                pairs.insert(0, merged[cookie_name])
            merged[cookie_name] = "; ".join(pairs)

        return Request(
            method=method,
            url=add_params(join_url(self.base_url, url), self.params, params),
            headers=merged,
            data=data,
            json=json,
            files=files,
            proxy=proxy,
        )

    def resolve_proxy(self, request: Request, configured: list[str]) -> None:
        """Fill in the proxy from the environment when nothing else sets one."""
        if self.trust_env and not request.proxy and not configured:
            request.proxy = proxy_from_environment(request.url)

    def run_hooks(self, event: str, value: Any) -> Any:
        """Call the hooks for ``event``; one that returns a value replaces it."""
        for hook in self.hooks[event]:
            result = hook(value)
            if result is not None:
                value = result
        return value

    async def arun_hooks(self, event: str, value: Any) -> Any:
        """Like :meth:`run_hooks`, awaiting hooks that return an awaitable."""
        for hook in self.hooks[event]:
            result = hook(value)
            if hasattr(result, "__await__"):
                result = await result
            if result is not None:
                value = result
        return value
