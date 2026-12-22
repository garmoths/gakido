# User Guide

## Sync client

```python
from gakido import Client

with Client(impersonate="chrome_120") as c:
    r = c.get("https://httpbin.org/get", headers={"Accept-Encoding": "identity"})
    print(r.status_code, r.json())
```

`get`, `post`, `put`, `patch`, `delete`, `head` and `options` take the same options
as `request`. For a single request there are also module-level functions, which
open and close a client for you:

```python
import gakido

r = gakido.get("https://httpbin.org/get", params={"q": "x"}, impersonate="chrome_154")
```

## Request options

Options given to the client apply to every request. The ones given to a request are
added to them, or replace them where both set the same thing.

| Option | Client | Request | Description |
|--------|:------:|:-------:|-------------|
| `base_url` | ✅ | | Prefix for URLs that are not absolute |
| `headers` | ✅ | ✅ | Extra headers |
| `params` | ✅ | ✅ | Query parameters: a dict (values may be lists) or a list of pairs |
| `cookies` | ✅ | ✅ | Cookies to send |
| `auth` | ✅ | ✅ | `(username, password)` for Basic authentication |
| `auth_bearer` | ✅ | ✅ | Token for Bearer authentication |
| `timeout` | ✅ | ✅ | Seconds, fractions allowed |
| `verify` | ✅ | | `False`, or the path of a CA bundle |
| `cert` | ✅ | | Client certificate: a PEM path or `(certificate, key)` |
| `hooks` | ✅ | | Functions to run on every request or response |
| `trust_env` | ✅ | | Use `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` (default: off) |

```python
with Client(base_url="https://httpbin.org", auth_bearer="token") as c:
    r = c.get("/get", params={"page": 2, "tag": ["a", "b"]}, timeout=2.5)
    r.raise_for_status()        # HTTPStatusError on 4xx and 5xx
    print(r.url, r.elapsed, r.ok, r.cookies)
```

### Hooks

A request hook gets a `gakido.Request` it can change; a response hook gets the
response. What a hook returns, if anything, replaces its argument. `AsyncClient`
also accepts `async` functions.

```python
def sign(request):
    request.headers["X-Signature"] = make_signature(request.url)

with Client(hooks={"request": sign, "response": [log, check]}) as c:
    c.get("https://api.example.com/data")
```

Hooks run once per call: not again for retries, but also for cached responses.

## Cookie Persistence

Use `Session` for automatic cookie handling across requests with optional file persistence:

```python
from gakido import Session

# Persistent cookies across program restarts
with Session(cookie_file="~/.gakido/cookies.json") as session:
    # Login
    r = session.post("https://httpbin.org/post", json={"user": "john"})

    # Subsequent requests include cookies
    r = session.get("https://httpbin.org/cookies")
    print(r.json())
```

See [Cookie Persistence](cookies.md) for complete documentation.

## Response Caching

Enable HTTP response caching to improve performance for repeated requests:

```python
from gakido import Client

# Enable file-based caching with default settings
with Client(cache=True) as c:
    # First request hits the server
    r1 = c.get("https://api.example.com/data")

    # Second request served from cache (instant)
    r2 = c.get("https://api.example.com/data")
```

### Cache with Custom TTL

```python
from gakido import Client

# Cache responses for 30 minutes
with Client(cache=True, cache_ttl=1800) as c:
    r = c.get("https://api.example.com/data")
```

### Memory Cache (Non-Persistent)

```python
from gakido import Client, MemoryCache

# In-memory cache for short-lived scripts (faster than disk)
cache = MemoryCache(default_ttl=300)
with Client(cache=cache) as c:
    r = c.get("https://api.example.com/data")
```

See [HTTP Response Caching](caching.md) for complete documentation.

### POST / multipart upload

```python
files = {"file": ("test.txt", b"hello", "text/plain")}
data = {"foo": "bar"}
with Client() as c:
    r = c.post("https://httpbin.org/post", data=data, files=files)
    print(r.json())
```

## Async client

```python
import asyncio
from gakido.aio import AsyncClient

async def main():
    async with AsyncClient(impersonate="chrome_120") as c:
        r = await c.get("https://httpbin.org/get")
        print(r.status_code)

asyncio.run(main())
```

## Profiles & impersonation

```python
from gakido import Client

c = Client(impersonate="firefox_133")
r = c.get("https://tls.browserleaks.com/json")
print(r.json().get("ja3_hash"))
```

## Client Hints & Fingerprints

Chrome and Edge profiles automatically include Sec-CH-UA client hints for better impersonation:

```python
from gakido import Client
from gakido.impersonation import get_profile, get_client_hints_headers

# Client hints are sent automatically
with Client(impersonate="chrome_120") as c:
    r = c.get("https://httpbin.org/headers")
    # Headers include: Sec-CH-UA, Sec-CH-UA-Mobile, Sec-CH-UA-Platform

# Access client hints and fingerprint data
profile = get_profile("chrome_120")
hints = get_client_hints_headers(profile, include_high_entropy=True)
print(hints)
# {'Sec-CH-UA': '"Not_A Brand";v="8", ...', 'Sec-CH-UA-Platform': '"macOS"', ...}

# Access Canvas/WebGL fingerprint
from gakido.impersonation import get_canvas_webgl_fingerprint
fp = get_canvas_webgl_fingerprint(profile)
print(fp["webgl_renderer"])  # "ANGLE (Apple, ANGLE Metal Renderer: ...)"
```

See [Client Hints & Browser Fingerprints](client-hints.md) for full documentation.

## TLS overrides (JA3/Akamai style)

```python
from gakido import Client

# version,ciphers,extensions,curves,point formats
ja3_str = (
    "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,"
    "0-23-65281-10-11-35-16-5-13-18-51-45-43-27-21,29-23-24,0"
)
# settings|window update|priority|pseudo-header order
akamai_str = "1:65536;4:131072;5:16384|12517377|0|m,p,a,s"

with Client(
    impersonate="chrome_144",
    tls_configuration_options={"ja3_str": ja3_str, "akamai_str": akamai_str},
) as c:
    r = c.get("https://tls.peet.ws/api/all").json()
    print(r["tls"]["ja3"], r["http2"]["akamai_fingerprint"])
```

Both strings need the native TLS backend; without it gakido warns and ignores
them. A JA3 string only lists extension numbers, so their contents (signature
algorithms, key shares, ...) come from the impersonated profile. The `ja3` dict and
`extra_fp` adjust the pure-Python path only.

## WebSocket

```python
from gakido.websocket import WebSocket

ws = WebSocket.connect("echo.websocket.events", 443, "/", headers=[], tls=True)
ws.send_text("hello")
opcode, payload = ws.recv()
print(payload.decode())
ws.close()
```

## Compression

Gakido automatically handles response compression using profile-based content negotiation.

### Default Behavior (auto_decompress=True)

```python
from gakido import Client

# Uses profile's Accept-Encoding: "gzip, deflate, br"
# Automatically decompresses responses
with Client(impersonate="chrome_120") as c:
    r = c.get("https://httpbin.org/gzip")
    print(r.json())  # Already decompressed
```

### Disable Compression

```python
from gakido import Client

# Sends Accept-Encoding: identity
# Returns raw, uncompressed responses
with Client(auto_decompress=False) as c:
    r = c.get("https://example.com")
    print(r.content)  # Raw bytes
```

### Custom Accept-Encoding

```python
from gakido import Client

# Override Accept-Encoding per request
with Client() as c:
    r = c.get("https://example.com", headers={"Accept-Encoding": "gzip"})
```

### Supported Encodings

- **gzip** - GNU zip compression
- **deflate** - zlib/deflate compression
- **br** - Brotli compression (included via `brotli` package)

## HTTP/3 (QUIC)

HTTP/3 uses QUIC as the transport layer, providing improved performance for Cloudflare and CDN targets through 0-RTT connection establishment and multiplexed streams.

### Installation

```bash
pip install gakido[h3]
```

### Basic Usage

```python
import asyncio
from gakido import AsyncClient, is_http3_available

async def main():
    # Check if HTTP/3 is available
    if not is_http3_available():
        print("Install HTTP/3 support: pip install gakido[h3]")
        return

    async with AsyncClient(
        impersonate="chrome_120",
        http3=True,           # Enable HTTP/3
        http3_fallback=True,  # Fall back to H1/H2 if H3 fails
        force_http1=False,    # Allow H2 as fallback
    ) as client:
        response = await client.get("https://cloudflare.com/cdn-cgi/trace")
        print(f"HTTP/{response.http_version}: {response.status_code}")
        print(response.text)

asyncio.run(main())
```

### Force HTTP/3 for Specific Requests

```python
async with AsyncClient(http3=True) as client:
    # Use client default (HTTP/3 with fallback)
    r1 = await client.get("https://example.com")

    # Force HTTP/3 for this specific request (no fallback)
    r2 = await client.request("GET", "https://cloudflare.com", force_http3=True)
```

### HTTP/3 Benefits

- **0-RTT Connection**: Faster initial requests with QUIC's zero round-trip handshake
- **No Head-of-Line Blocking**: Multiplexed streams don't block each other
- **Connection Migration**: Survives network changes (WiFi to cellular)
- **Built-in Encryption**: TLS 1.3 integrated into the protocol
