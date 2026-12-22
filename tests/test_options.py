"""Tests for request options: params, auth, cookies, hooks, proxies and TLS."""

from __future__ import annotations

import asyncio
import inspect
import ssl
import threading
import warnings

import pytest

import gakido
from gakido import (
    AsyncClient,
    AsyncSession,
    Client,
    HTTPStatusError,
    Session,
    native_tls,
)
from gakido.errors import ConnectionError
from gakido.models import Response
from gakido.options import RequestDefaults, add_params, join_url
from gakido.proxy import (
    check_connect_response,
    connect_request,
    proxy_authorization,
    proxy_from_environment,
)
from tests.local_servers import (
    EchoHandler,
    ProxyHandler,
    SocksHandler,
    make_certificate,
    serve,
)

BACKENDS = [
    "stdlib",
    pytest.param(
        "native",
        marks=pytest.mark.skipif(
            not native_tls.supports_streaming(), reason="native library not built"
        ),
    ),
]
PROXY_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "REQUEST_METHOD")


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    return make_certificate(tmp_path_factory.mktemp("tls"))


@pytest.fixture(scope="module")
def http_url():
    with serve(EchoHandler) as server:
        yield f"http://127.0.0.1:{server.server_port}"


@pytest.fixture(scope="module")
def https_url(certificate):
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(*certificate)
    with serve(EchoHandler, context) as server:
        yield f"https://localhost:{server.server_port}"


@pytest.fixture
def proxy():
    with serve(ProxyHandler) as server:
        yield server


def proxy_url(server, credentials="alice:p%40ss@"):
    return f"http://{credentials}127.0.0.1:{server.server_port}"


class Runner:
    """Runs the same calls on the sync and the async client."""

    def __init__(self, is_async: bool) -> None:
        self.is_async = is_async

    def request(self, method, url, client=None, **kwargs):
        if not self.is_async:
            with Client(**(client or {})) as c:
                return c.request(method, url, **kwargs)

        async def run():
            async with AsyncClient(**(client or {})) as c:
                return await c.request(method, url, **kwargs)

        return asyncio.run(run())

    def stream(self, url, client=None, **kwargs):
        if not self.is_async:
            with Client(**(client or {})) as c, c.stream("GET", url, **kwargs) as r:
                return r, r.read()

        async def run():
            async with AsyncClient(**(client or {})) as c:
                async with await c.stream("GET", url, **kwargs) as r:
                    return r, await r.read()

        return asyncio.run(run())


@pytest.fixture(params=[False, True], ids=["sync", "async"])
def run(request):
    return Runner(request.param)


# -- URL, params and header merging ------------------------------------------


@pytest.mark.parametrize(
    "base, url, expected",
    [
        (None, "https://a.test/x", "https://a.test/x"),
        ("https://a.test/v1", "/users", "https://a.test/v1/users"),
        ("https://a.test/v1/", "users", "https://a.test/v1/users"),
        ("https://a.test/v1", "?q=1", "https://a.test/v1?q=1"),
        ("https://a.test/v1", "", "https://a.test/v1"),
        ("https://a.test/v1", "http://b.test/", "http://b.test/"),
    ],
)
def test_join_url(base, url, expected):
    assert join_url(base, url) == expected


@pytest.mark.parametrize(
    "url, params, expected",
    [
        ("https://a.test/", None, "https://a.test/"),
        ("https://a.test/", {"q": "a b&c"}, "https://a.test/?q=a+b%26c"),
        ("https://a.test/?x=1#top", {"y": 2}, "https://a.test/?x=1&y=2#top"),
        ("https://a.test/", {"t": [1, 2]}, "https://a.test/?t=1&t=2"),
        ("https://a.test/", {"a": None, "b": True}, "https://a.test/?b=true"),
        ("https://a.test/", [("k", 1), ("k", 2)], "https://a.test/?k=1&k=2"),
    ],
)
def test_add_params(url, params, expected):
    assert add_params(url, params) == expected


def test_request_options_override_defaults():
    defaults = RequestDefaults(
        headers={"X-A": "client", "X-B": "client"},
        params={"key": "k"},
        cookies={"a": "1", "b": "1"},
        auth=("user", "pass"),
    )
    request = defaults.build(
        "GET", "https://a.test/", headers={"x-a": "request", "Cookie": "z=0"},
        params={"q": 1}, cookies={"b": "2"}, auth_bearer="token",
    )  # fmt: skip
    assert request.url == "https://a.test/?key=k&q=1"
    assert request.headers == {
        "x-a": "request",
        "X-B": "client",
        "Cookie": "z=0; a=1; b=2",
        "Authorization": "Bearer token",
    }
    # The defaults themselves are not changed by a request.
    assert defaults.build("GET", "https://a.test/").headers == {
        "X-A": "client",
        "X-B": "client",
        "Cookie": "a=1; b=1",
        "Authorization": "Basic dXNlcjpwYXNz",
    }


def test_authorization_precedence():
    defaults = RequestDefaults(headers={"Authorization": "client"}, auth_bearer="t")
    assert defaults.build("GET", "u").headers == {"Authorization": "client"}
    build = defaults.build("GET", "u", auth=("a", "b"))
    assert build.headers == {"Authorization": "Basic YTpi"}
    build = defaults.build("GET", "u", {"authorization": "mine"}, auth=("a", "b"))
    assert build.headers == {"authorization": "mine"}
    with pytest.raises(ValueError, match="not both"):
        defaults.build("GET", "u", auth=("a", "b"), auth_bearer="t")


def test_unknown_hook_is_rejected():
    with pytest.raises(ValueError, match="Unknown hook"):
        Client(hooks={"respnse": print})


# -- Requests over a real socket ---------------------------------------------


def test_client_defaults_reach_the_server(run, http_url):
    response = run.request(
        "GET", "/items",
        client={
            "base_url": f"{http_url}/v1", "headers": {"X-Client": "1"},
            "params": {"key": "k"}, "cookies": {"a": "1"}, "auth": ("user", "pass"),
        },
        params={"q": "x"}, cookies={"b": "2"},
    )  # fmt: skip
    seen = response.json()
    assert seen["path"] == "/v1/items?key=k&q=x"
    assert seen["headers"]["x-client"] == "1"
    assert seen["headers"]["cookie"] == "a=1; b=2"
    assert seen["headers"]["authorization"] == "Basic dXNlcjpwYXNz"
    assert response.url == f"{http_url}/v1/items?key=k&q=x"
    assert response.elapsed > 0
    assert response.cookies == {"sid": "abc=1"}


@pytest.mark.parametrize("tls_backend", BACKENDS)
@pytest.mark.parametrize("method", ["put", "patch", "delete", "head", "options"])
def test_verbs(method, tls_backend, https_url, certificate):
    options = {"tls_backend": tls_backend, "verify": certificate[0]}

    def check(response):
        assert response.status_code == 200
        if method == "head":
            # It announces a length but has no body, which must not hang.
            assert response.content == b""
        else:
            assert response.json()["method"] == method.upper()

    with Client(**options) as client:
        check(getattr(client, method)(https_url))
    with Session(**options) as session:
        check(getattr(session, method)(https_url))
    check(getattr(gakido, method)(https_url, **options))

    async def run():
        async with AsyncClient(**options) as client:
            check(await getattr(client, method)(https_url))
        async with AsyncSession(**options) as session:
            check(await getattr(session, method)(https_url))

    asyncio.run(run())


def test_module_functions_send_a_body(http_url):
    seen = gakido.post(f"{http_url}/x", json={"a": 1}, params={"p": 1}).json()
    assert (seen["method"], seen["path"], seen["body"]) == (
        "POST",
        "/x?p=1",
        '{"a": 1}',
    )


def test_session_supports_base_url_and_keeps_cookies(http_url):
    with Session(base_url=http_url, cookies={"fixed": "1"}) as session:
        session.get("/first")
        seen = session.get("/second").json()
    assert "sid=abc=1" in seen["headers"]["cookie"]
    assert "fixed=1" in seen["headers"]["cookie"]
    assert seen["headers"]["referer"] == f"{http_url}/first"


@pytest.mark.parametrize("tls_backend", BACKENDS)
def test_sub_second_timeout(run, tls_backend, https_url, certificate):
    options = {"tls_backend": tls_backend, "verify": certificate[0], "timeout": 10}
    with pytest.raises((TimeoutError, ConnectionError)):
        run.request("GET", f"{https_url}/slow", client=options, timeout=0.3)


@pytest.mark.parametrize("tls_backend", BACKENDS)
def test_connections_are_reused(tls_backend, https_url, certificate):
    with Client(tls_backend=tls_backend, verify=certificate[0]) as client:
        ports = {client.get(https_url).json()["client"] for _ in range(3)}
        # A per-request timeout must not stick to the pooled connection.
        client.get(https_url, timeout=0.5)
        assert client.get(f"{https_url}/slow").status_code == 200
    assert len(ports) == 1


# -- Responses ---------------------------------------------------------------


def test_raise_for_status(run, http_url):
    run.request("GET", http_url).raise_for_status()
    response = run.request("GET", f"{http_url}/missing")
    assert not response.ok
    with pytest.raises(HTTPStatusError, match="404 Not Found for http://") as info:
        response.raise_for_status()
    assert info.value.response is response


def test_status_message_without_reason_phrase():
    with pytest.raises(HTTPStatusError, match="^503 Service Unavailable$"):
        Response(503, "", "2", [], b"").raise_for_status()
    with pytest.raises(HTTPStatusError, match="^599$"):
        Response(599, "", "2", [], b"").raise_for_status()


def test_response_encoding_can_be_changed():
    body = "çağ\nş".encode("iso-8859-9")
    response = Response(200, "OK", "1.1", [("Content-Type", "text/plain")], body)
    assert response.encoding == "utf-8"
    response.encoding = "iso-8859-9"
    assert list(response.iter_lines()) == ["çağ", "ş"]
    quoted = [("Content-Type", 'text/plain; charset="iso-8859-9"')]
    assert Response(200, "OK", "1.1", quoted, body).text == "çağ\nş"


# -- Hooks -------------------------------------------------------------------


def test_hooks(run, http_url):
    calls = []

    def sign(request):
        calls.append((request.method, request.url))
        request.headers["X-Signature"] = "s"

    def replace(response):
        calls.append(response.status_code)
        return Response(299, "", "1.1", [], response.content)

    response = run.request(
        "GET", http_url, params={"a": 1},
        client={"hooks": {"request": sign, "response": [calls.append, replace]}},
    )  # fmt: skip
    assert response.status_code == 299
    assert response.json()["headers"]["x-signature"] == "s"
    assert calls[0] == ("GET", f"{http_url}?a=1")
    assert calls[2] == 200


def test_async_hooks(http_url):
    async def token(request):
        await asyncio.sleep(0)
        request.headers["Authorization"] = "Bearer fresh"

    options = {"hooks": {"request": token}}
    seen = Runner(is_async=True).request("GET", http_url, client=options).json()
    assert seen["headers"]["authorization"] == "Bearer fresh"


# -- Proxies -----------------------------------------------------------------


def test_connect_request():
    assert connect_request("http://p:1", "a.test", 443) == (
        b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n"
    )
    assert connect_request("http://p:1", "::1", 443).startswith(b"CONNECT [::1]:443 ")
    assert proxy_authorization("http://alice:p%40ss@p:1") == "Basic YWxpY2U6cEBzcw=="
    assert proxy_authorization("http://p:1") is None


@pytest.mark.parametrize("head", [b"", b"garbage\r\n", b"HTTP/1.1 407 Auth\r\n"])
def test_connect_failure(head):
    with pytest.raises(ConnectionError):
        check_connect_response(head)


@pytest.mark.parametrize("tls_backend", BACKENDS)
def test_https_through_authenticated_proxy(
    run, tls_backend, https_url, certificate, proxy
):
    options = {"tls_backend": tls_backend, "verify": certificate[0]}
    response = run.request("GET", https_url, client=options, proxy=proxy_url(proxy))
    assert response.status_code == 200
    assert "proxy-authorization" not in response.json()["headers"]
    assert proxy.seen == [("CONNECT", https_url.removeprefix("https://"))]

    _, body = run.stream(https_url, client=options, proxy=proxy_url(proxy))
    assert b"proxy-authorization" not in body.lower()

    with pytest.raises(ConnectionError, match="407|Proxy Auth"):
        wrong = proxy_url(proxy, "alice:wrong@")
        run.request("GET", https_url, client=options, proxy=wrong)


@pytest.mark.parametrize("tls_backend", BACKENDS)
def test_https_through_socks5(run, tls_backend, https_url, certificate):
    options = {"tls_backend": tls_backend, "verify": certificate[0]}
    with serve(SocksHandler) as server:
        # socks5h leaves resolving the name to the proxy.
        url = f"socks5h://127.0.0.1:{server.server_port}"
        assert run.request("GET", https_url, client=options, proxy=url).ok
        assert run.stream(https_url, client=options, proxy=url)[0].ok
        port = int(https_url.rsplit(":", 1)[1])
        assert server.seen[0] == ("localhost", port)


def test_http_through_authenticated_proxy(run, proxy):
    response = run.request("GET", "http://a.test/x", proxy=proxy_url(proxy))
    assert response.text == "via proxy"
    assert proxy.seen == [("GET", "http://a.test/x")]
    assert (
        run.request("GET", "http://a.test/", proxy=proxy_url(proxy, "")).status_code
        == 407
    )


def test_proxy_from_environment(monkeypatch):
    for name in PROXY_VARS:
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    assert proxy_from_environment("https://a.test/") is None
    monkeypatch.setenv("HTTPS_PROXY", "http://secure:1")
    monkeypatch.setenv("ALL_PROXY", "any:2")
    monkeypatch.setenv("NO_PROXY", "internal.test,localhost")
    assert proxy_from_environment("https://a.test/") == "http://secure:1"
    assert proxy_from_environment("http://a.test/") == "http://any:2"
    assert proxy_from_environment("https://x.internal.test:8443/") is None


def test_trust_env_is_opt_in(run, http_url, proxy, monkeypatch):
    for name in PROXY_VARS:
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    monkeypatch.setenv("HTTP_PROXY", proxy_url(proxy))
    assert run.request("GET", http_url).json()["method"] == "GET"
    assert proxy.seen == []
    trusted = run.request("GET", http_url, client={"trust_env": True})
    assert trusted.text == "via proxy"


# -- TLS ---------------------------------------------------------------------


@pytest.mark.parametrize("tls_backend", BACKENDS)
def test_ca_bundle(run, tls_backend, https_url, certificate):
    with pytest.raises((ConnectionError, ssl.SSLError)):
        run.request("GET", https_url, client={"tls_backend": tls_backend})
    options = {"tls_backend": tls_backend, "verify": certificate[0]}
    assert run.request("GET", https_url, client=options).ok


@pytest.mark.parametrize("tls_backend", BACKENDS)
def test_client_certificate(run, tls_backend, certificate):
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile=certificate[0])
    context.load_cert_chain(*certificate)
    context.verify_mode = ssl.CERT_REQUIRED
    options = {"tls_backend": tls_backend, "verify": certificate[0]}
    with serve(EchoHandler, context) as server:
        url = f"https://localhost:{server.server_port}"
        with pytest.raises(Exception):
            run.request("GET", url, client=options)
        assert run.request("GET", url, client={**options, "cert": certificate}).ok


# -- Streaming ---------------------------------------------------------------


@pytest.mark.parametrize("tls_backend", BACKENDS)
def test_streaming_over_https(run, tls_backend, https_url, certificate):
    options = {"tls_backend": tls_backend, "verify": certificate[0]}
    response, body = run.stream(
        https_url, client=options, params={"a": 1}, auth_bearer="t", chunk_size=7
    )
    assert response.ok
    assert response.url == f"{https_url}?a=1"
    assert b'"authorization": "Bearer t"' in body


@pytest.mark.parametrize("tls_backend", BACKENDS)
def test_session_stream_shares_cookies(tls_backend, https_url, certificate):
    options = {"tls_backend": tls_backend, "verify": certificate[0]}
    with Session(**options) as session:
        with session.stream("GET", https_url) as response:
            response.read()
        assert "sid=abc=1" in session.get(https_url).json()["headers"]["cookie"]

    async def run():
        async with AsyncSession(**options) as session:
            async with await session.stream("GET", https_url) as response:
                await response.read()
            return (await session.get(https_url)).json()

    assert "sid=abc=1" in asyncio.run(run())["headers"]["cookie"]


@pytest.mark.skipif(not native_tls.supports_streaming(), reason="native not built")
def test_native_stream_reads_lines_and_closes(https_url, certificate):
    with Client(verify=certificate[0]) as client:
        response = client.stream("GET", https_url)
        assert "".join(response.iter_lines()).startswith("{")
        response.close()
        response.close()
        with pytest.raises(RuntimeError, match="closed"):
            response.read()
        with pytest.raises(native_tls.NativeConnectionError):
            client.stream("GET", f"{https_url}/slow", timeout=0.3)


# -- Native library ----------------------------------------------------------


def test_custom_fingerprint_reaches_the_native_spec():
    profile = {"ja3_str": "771,1,2,3,0", "akamai_str": "1:1|0|0|m,a,s,p"}
    spec = native_tls.build_spec(
        profile, "get", "https://a.test/", [], None, timeout=0.25
    )
    assert (spec["ja3"], spec["akamai"]) == ("771,1,2,3,0", "1:1|0|0|m,a,s,p")
    assert (spec["timeout_ms"], spec["timeout_seconds"]) == (250, 1)


@pytest.mark.parametrize("client_class", [Client, AsyncClient])
def test_custom_fingerprint_without_native_backend_warns(client_class):
    options = {"ja3_str": "771,1,2,3,0"}
    with pytest.warns(UserWarning, match="ja3_str need"):
        client_class(tls_backend="stdlib", tls_configuration_options=options)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        client_class(tls_backend="stdlib")


@pytest.mark.skipif(not native_tls.supports_streaming(), reason="native not built")
def test_invalid_fingerprint_is_reported():
    client = Client(tls_configuration_options={"ja3_str": "nonsense"})
    with pytest.raises(native_tls.NativeBackendError, match="invalid ja3"):
        client.get("https://127.0.0.1:1/")


def test_library_loading_does_not_race(monkeypatch):
    """A thread that arrives while the library loads must wait for it."""
    loading, finish = threading.Event(), threading.Event()

    class FakeLibrary:
        def __init__(self, path):
            loading.set()
            finish.wait(5)
            self.GakidoRequest = lambda spec: None
            self.GakidoFreeString = lambda ptr: None

    monkeypatch.setattr(native_tls, "_lib", None)
    monkeypatch.setattr(native_tls, "_load_attempted", False)
    monkeypatch.setattr(native_tls, "_library_path", lambda: "fake")
    monkeypatch.setattr(native_tls.ctypes, "CDLL", FakeLibrary)

    results = []
    threads = [
        threading.Thread(target=lambda: results.append(native_tls.is_available()))
        for _ in range(2)
    ]
    threads[0].start()
    assert loading.wait(5)
    threads[1].start()
    threads[1].join(0.2)
    finish.set()
    for thread in threads:
        thread.join(5)
    assert results == [True, True]


def test_sync_and_async_clients_take_the_same_new_options():
    new = {
        "base_url", "headers", "params", "cookies", "auth", "auth_bearer",
        "cert", "hooks", "trust_env",
    }  # fmt: skip
    per_request = {"params", "cookies", "auth", "auth_bearer", "timeout"}
    for cls in (Client, AsyncClient):
        assert new <= set(inspect.signature(cls).parameters)
        assert per_request <= set(inspect.signature(cls.request).parameters)
        assert per_request <= set(inspect.signature(cls.stream).parameters)
