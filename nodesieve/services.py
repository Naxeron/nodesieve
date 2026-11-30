"""Service availability probes (built-in checks and custom URLs) routed through a node's proxy.

Built-in availability, AI, and platform probes are adapted from ipregion (MIT, see THIRD_PARTY_NOTICES.md).
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import html
import json
import re
import ssl
from typing import Any, Awaitable, Callable, Mapping, Optional, Sequence
import urllib.parse

import aiohttp

from nodesieve.location import COUNTRIES

REQUEST_TIMEOUT = 6.0
PROBE_TIMEOUT = 15.0
REQUESTS_PER_NODE = 8
DEFAULT_MAX_BYTES = 256 * 1024
HTML_MAX_BYTES = 4 * 1024 * 1024
BROWSER_USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"

OPENAI_API_URL = "https://api.openai.com/v1/models"
OPENAI_REGION_BLOCKED_MARKER = "unsupported_country_region_territory"

ANTHROPIC_API_URL = "https://api.anthropic.com/v1/models"
ANTHROPIC_REGION_BLOCKED_MARKER = "Request not allowed"

GROK_API_URL = "https://api.x.ai/v1/models"
GROK_REGION_BLOCKED_MARKER = "not available in your region"

DEEPSEEK_API_URL = "https://api.deepseek.com/models"
QWEN_API_URL = "https://dashscope-intl.aliyuncs.com/compatible-mode/v1/models"
KIMI_API_URL = "https://api.moonshot.ai/v1/models"
GLM_API_URL = "https://api.z.ai/api/paas/v4/models"
MINIMAX_API_URL = "https://api.minimax.io/v1/models"

GOOGLE_REGION_URL = "https://accounts.google.com/v3/signin/identifier?flowName=GlifSetupAndroid"
_GOOGLE_REGION_RE = re.compile(r'name="region" value="([A-Z]{2})"')
GEMINI_WEB_REGIONS_URL = "https://support.google.com/gemini/answer/13575153?hl=en"
GEMINI_API_REGIONS_URL = "https://ai.google.dev/gemini-api/docs/available-regions.md.txt"
CLDR_TERRITORIES_URL = "https://cdn.jsdelivr.net/npm/cldr-localenames-full/main/en/territories.json"
_GEMINI_STOPWORDS = frozenset({"the", "of", "and", "republic", "island", "islands", "saint", "st"})
_GEMINI_EXTRA_CLDR_NAMES: Mapping[str, tuple[str, ...]] = {
    "CD": ("Democratic Republic of the Congo",),
    "MO": ("Macau",),
    "UM": ("United States Minor Outlying Islands",),
}
_GEMINI_FALLBACK_BLOCKED = frozenset({"RU", "BY", "CN", "HK", "MO", "IR", "KP", "SY", "CU"})

GOOGLE_SEARCH_URL = "https://www.google.com/search?q=cats"
GOOGLE_SEARCH_CAPTCHA_PATH = "/sorry/"
GOOGLE_SEARCH_NO_JS_MARKER = "enablejs"

YOUTUBE_INNERTUBE_BROWSE_URL = "https://www.youtube.com/youtubei/v1/browse"
YOUTUBE_PREMIUM_QUERY = {
    "context": {
        "client": {
            "clientName": "MWEB",
            "clientVersion": "2.20261020.00.00",
            "hl": "en",
            "gl": "US",
        }
    },
    "browseId": "SPunlimited",
}
YOUTUBE_PREMIUM_PURCHASE_MARKER = "premiumPurchaseButtonRenderer"

YOUTUBE_WATCH_URL = "https://www.youtube.com/watch?v=dQw4w9WgXcQ"
YOUTUBE_PLAYER_RESPONSE_MARKER = "ytInitialPlayerResponse"
YOUTUBE_VIDEO_AD_MARKER = "SLOT_TYPE_PLAYER_BYTES"

YOUTUBE_DATA_URL = "https://www.youtube.com/sw.js_data"
YOUTUBE_JSON_PREFIX = ")]}'"

SPOTIFY_URL = "https://spclient.wg.spotify.com/signup/public/v1/account/?validate=1&key=142b583129b2df829de3656f9eb484e6"
SPOTIFY_CLIENT_ID = "9a8d2f0ce77a4e248bb71fefcb557637"
_SPOTIFY_BLOCKED_STATUSES = frozenset({"120", "320"})

DISNEY_PLUS_URL = "https://disney.api.edge.bamgrid.com/graph/v1/device/graphql"
DISNEY_PLUS_API_KEY = "ZGlzbmV5JmFuZHJvaWQmMS4wLjA.bkeb0m230uUhv8qrAXuNu39tbE_mD5EEhM_NAcohjyA"
DISNEY_PLUS_QUERY = {
    "query": (
        "mutation registerDevice($registerDevice: RegisterDeviceInput!) "
        "{ registerDevice(registerDevice: $registerDevice) { __typename } }"
    ),
    "variables": {
        "registerDevice": {
            "applicationRuntime": "android",
            "attributes": {
                "operatingSystem": "Android",
                "operatingSystemVersion": "13",
            },
            "deviceFamily": "android",
            "deviceLanguage": "en",
            "deviceProfile": "phone",
            "devicePlatformId": "android",
        }
    },
    "operationName": "registerDevice",
}
DISNEY_PLUS_FORBIDDEN_MARKER = "Forbidden location"

REDDIT_URL = "https://www.reddit.com"

NETFLIX_TITLE_URLS = (
    "https://www.netflix.com/title/81280792",
    "https://www.netflix.com/title/70143836",
)

TIKTOK_URL = "https://www.tiktok.com/api/v1/web-cookie-privacy/config?appId=1988"

TWITCH_URL = "https://gql.twitch.tv/gql"
TWITCH_CLIENT_ID = "kimne78kx3ncx6brgo4mv6wki5h1ko"
TWITCH_QUERY = [
    {
        "operationName": "VerifyEmail_CurrentUser",
        "variables": {},
        "extensions": {
            "persistedQuery": {
                "version": 1,
                "sha256Hash": "f9e7dcdf7e99c314c82d8f7f725fab5f99d1df3d7359b53c9ae122deec590198",
            }
        },
    }
]

_WORD_RE = re.compile(r"[^\W\d_]+")
_LI_RE = re.compile(r"<li>([^<]+)</li>")
_ENTITY_RE = re.compile(r"&[a-zA-Z]+;")
_REQUEST_ERRORS = (asyncio.TimeoutError, TimeoutError, aiohttp.ClientError, OSError, ValueError, LookupError)
_SSL_CONTEXT: Optional[ssl.SSLContext] = None


def _ssl_context() -> ssl.SSLContext:
    global _SSL_CONTEXT
    if _SSL_CONTEXT is None:
        _SSL_CONTEXT = ssl.create_default_context()
    return _SSL_CONTEXT


@dataclass(frozen=True)
class HttpResponse:
    status: int
    body: str = ""
    headers: Mapping[str, str] = field(default_factory=dict)
    cookies: Mapping[str, str] = field(default_factory=dict)


async def _read_bounded(stream: aiohttp.StreamReader, max_bytes: int) -> bytes:
    """Read from an aiohttp StreamReader until EOF or max_bytes bytes have been collected."""
    if max_bytes <= 0:
        return b""
    chunks: list[bytes] = []
    remaining = max_bytes
    while remaining > 0:
        chunk = await stream.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


class ServiceClient:
    """Bounded concurrent HTTP requester routed through one local proxy."""

    def __init__(self, session: aiohttp.ClientSession, proxy: Optional[str]):
        self.session = session
        self.proxy = proxy
        self.slots = asyncio.Semaphore(REQUESTS_PER_NODE)

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[Mapping[str, str]] = None,
        json_body: Any = None,
        allow_redirects: bool = False,
        timeout: float = REQUEST_TIMEOUT,
        max_bytes: int = DEFAULT_MAX_BYTES,
    ) -> HttpResponse:
        req_timeout = aiohttp.ClientTimeout(total=timeout, connect=min(4.0, timeout))
        async with self.slots:
            async with self.session.request(
                method,
                url,
                proxy=self.proxy,
                headers=headers,
                json=json_body,
                allow_redirects=allow_redirects,
                timeout=req_timeout,
            ) as resp:
                raw = await _read_bounded(resp.content, max_bytes)
                try:
                    body = raw.decode(resp.charset or "utf-8", errors="replace")
                except LookupError:
                    body = raw.decode("utf-8", errors="replace")
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                cookies = {k: morsel.value for k, morsel in resp.cookies.items()}
                return HttpResponse(status=resp.status, body=body, headers=hdrs, cookies=cookies)


def _failure_reason(exc: BaseException) -> str:
    if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
        return "timeout"
    if isinstance(exc, aiohttp.ClientSSLError):
        return "TLS failed"
    return "connection failed"


async def _safe_request(
    client: Any,
    method: str,
    url: str,
    *,
    headers: Optional[Mapping[str, str]] = None,
    json_body: Any = None,
    allow_redirects: bool = False,
    timeout: float = REQUEST_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> tuple[Optional[HttpResponse], Optional[str]]:
    try:
        resp = await client.request(
            method,
            url,
            headers=headers,
            json_body=json_body,
            allow_redirects=allow_redirects,
            timeout=timeout,
            max_bytes=max_bytes,
        )
        return resp, None
    except _REQUEST_ERRORS as exc:
        return None, _failure_reason(exc)


def _http_block_or_error(status: int) -> Optional[str]:
    if status == 403:
        return "access denied (403)"
    if status == 429:
        return "rate limited (429)"
    if status == 451:
        return "region blocked (451)"
    if status == 407:
        return "proxy auth required (407)"
    if 500 <= status <= 599:
        return f"server error ({status})"
    return None


def _ok() -> tuple[bool, Optional[str]]:
    return True, None


def _fail(reason: str) -> tuple[bool, Optional[str]]:
    return False, reason


def _region_words(name: str) -> frozenset[str]:
    words = {w for w in _WORD_RE.findall(name.lower()) if w not in _GEMINI_STOPWORDS}
    return frozenset(words)


def _parse_gemini_web_regions(body: str) -> set[frozenset[str]]:
    marker = "Supported countries &amp; territories"
    if marker not in body:
        marker = "Supported countries & territories"
    if marker not in body:
        return set()
    section = body.split(marker, 1)[1]
    regions: set[frozenset[str]] = set()
    for match in _LI_RE.findall(section):
        cleaned = _ENTITY_RE.sub(" ", html.unescape(match))
        words = _region_words(cleaned)
        if words:
            regions.add(words)
    return regions


def _parse_gemini_api_regions(body: str) -> set[frozenset[str]]:
    regions: set[frozenset[str]] = set()
    for line in body.splitlines():
        if line.startswith("- "):
            words = _region_words(line[2:])
            if words:
                regions.add(words)
    return regions


def _parse_cldr_territories(body: str) -> dict[str, list[frozenset[str]]]:
    try:
        data = json.loads(body)
        territories = data["main"]["en"]["localeDisplayNames"]["territories"]
        if not isinstance(territories, dict):
            return {}
    except (ValueError, KeyError, TypeError):
        return {}
    mapping: dict[str, list[frozenset[str]]] = {}
    for key, val in territories.items():
        if not isinstance(key, str) or not isinstance(val, str):
            continue
        code = key.split("-", 1)[0]
        if code in COUNTRIES:
            words = _region_words(val)
            if words:
                mapping.setdefault(code, []).append(words)
    for code, extras in _GEMINI_EXTRA_CLDR_NAMES.items():
        for extra in extras:
            words = _region_words(extra)
            if words:
                mapping.setdefault(code, []).append(words)
    return mapping


class GeminiRegionCache:
    """Single-attempt cache for Gemini's supported-region tables with offline fallback."""

    def __init__(self) -> None:
        self._cldr_attempted = False
        self._cldr_territories: Optional[dict[str, list[frozenset[str]]]] = None
        self._regions_attempted: dict[str, bool] = {}
        self._regions: dict[str, Optional[set[frozenset[str]]]] = {}
        self._locks: dict[tuple[int, str], asyncio.Lock] = {}

    def _lock_for(self, key: str) -> asyncio.Lock:
        loop_id = id(asyncio.get_running_loop())
        lock_key = (loop_id, key)
        lock = self._locks.get(lock_key)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[lock_key] = lock
        return lock

    async def _get_cldr(self, client: Any) -> Optional[dict[str, list[frozenset[str]]]]:
        if not self._cldr_attempted:
            async with self._lock_for("cldr"):
                if not self._cldr_attempted:
                    self._cldr_attempted = True
                    resp, err = await _safe_request(client, "GET", CLDR_TERRITORIES_URL, max_bytes=HTML_MAX_BYTES)
                    if err is None and resp is not None and resp.status == 200:
                        parsed = _parse_cldr_territories(resp.body)
                        if parsed:
                            self._cldr_territories = parsed
        return self._cldr_territories

    async def _get_regions(self, client: Any, variant: str) -> Optional[set[frozenset[str]]]:
        if not self._regions_attempted.get(variant, False):
            async with self._lock_for(variant):
                if not self._regions_attempted.get(variant, False):
                    self._regions_attempted[variant] = True
                    url = GEMINI_WEB_REGIONS_URL if variant == "gemini" else GEMINI_API_REGIONS_URL
                    resp, err = await _safe_request(client, "GET", url, max_bytes=HTML_MAX_BYTES)
                    if err is None and resp is not None and resp.status == 200:
                        parsed = (
                            _parse_gemini_web_regions(resp.body)
                            if variant == "gemini"
                            else _parse_gemini_api_regions(resp.body)
                        )
                        if parsed:
                            self._regions[variant] = parsed
        return self._regions.get(variant)

    async def is_supported(self, client: Any, variant: str, country_code: str) -> bool:
        regions, cldr = await asyncio.gather(
            self._get_regions(client, variant),
            self._get_cldr(client),
        )
        if regions and cldr:
            candidates = cldr.get(country_code, [])
            if candidates:
                return any(words in regions for words in candidates)
        return country_code in COUNTRIES and country_code not in _GEMINI_FALLBACK_BLOCKED


@dataclass
class _ProbeContext:
    client: Any
    region_cache: GeminiRegionCache
    _google_region_task: Optional[asyncio.Task] = None

    async def google_region(self) -> tuple[Optional[str], Optional[str]]:
        if self._google_region_task is None:
            self._google_region_task = asyncio.create_task(self._fetch_google_region())
        return await self._google_region_task

    async def _fetch_google_region(self) -> tuple[Optional[str], Optional[str]]:
        resp, err = await _safe_request(
            self.client,
            "GET",
            GOOGLE_REGION_URL,
            headers={"User-Agent": BROWSER_USER_AGENT},
            max_bytes=HTML_MAX_BYTES,
        )
        if err is not None or resp is None:
            return None, err or "connection failed"
        if block := _http_block_or_error(resp.status):
            return None, block
        if resp.status == 200:
            match = _GOOGLE_REGION_RE.search(resp.body)
            if match and match.group(1) in COUNTRIES:
                return match.group(1), None
        return None, f"unexpected response ({resp.status})"

    def cancel_shared(self) -> list[asyncio.Task]:
        tasks: list[asyncio.Task] = []
        if self._google_region_task is not None and not self._google_region_task.done():
            self._google_region_task.cancel()
            tasks.append(self._google_region_task)
        return tasks


async def _probe_ai_api(
    ctx: _ProbeContext, url: str, region_blocked_marker: Optional[str] = None
) -> tuple[bool, Optional[str]]:
    resp, err = await _safe_request(ctx.client, "GET", url)
    if err is not None or resp is None:
        return _fail(err or "connection failed")
    if resp.status == 401:
        return _ok()
    if resp.status == 403:
        if region_blocked_marker and region_blocked_marker in resp.body:
            return _fail("region blocked")
        return _fail("IP blocked (403)")
    if resp.status == 429:
        return _fail("rate limited (429)")
    if 500 <= resp.status <= 599:
        return _fail(f"server error ({resp.status})")
    return _fail(f"unexpected response ({resp.status})")


async def _probe_gemini(ctx: _ProbeContext, variant: str) -> tuple[bool, Optional[str]]:
    country, err = await ctx.google_region()
    if err is not None or country is None:
        return _fail(err or "unexpected response")
    if await ctx.region_cache.is_supported(ctx.client, variant, country):
        return _ok()
    return _fail(f"region blocked ({country})")


async def _probe_google_search(ctx: _ProbeContext) -> tuple[bool, Optional[str]]:
    resp, err = await _safe_request(
        ctx.client,
        "GET",
        GOOGLE_SEARCH_URL,
        headers={
            "User-Agent": BROWSER_USER_AGENT,
            "Cookie": "SOCS=CAI",
            "Accept-Language": "en-US,en;q=0.9",
        },
        allow_redirects=False,
        max_bytes=HTML_MAX_BYTES,
    )
    if err is not None or resp is None:
        return _fail(err or "connection failed")
    location = resp.headers.get("location", "")
    if GOOGLE_SEARCH_CAPTCHA_PATH in location or resp.status == 429:
        return _fail("captcha")
    if resp.status == 200 and GOOGLE_SEARCH_NO_JS_MARKER in resp.body:
        return _ok()
    if block := _http_block_or_error(resp.status):
        return _fail(block)
    return _fail(f"unexpected response ({resp.status})")


async def _probe_youtube_premium(ctx: _ProbeContext) -> tuple[bool, Optional[str]]:
    resp, err = await _safe_request(
        ctx.client,
        "POST",
        YOUTUBE_INNERTUBE_BROWSE_URL,
        json_body=YOUTUBE_PREMIUM_QUERY,
        max_bytes=HTML_MAX_BYTES,
    )
    if err is not None or resp is None:
        return _fail(err or "connection failed")
    if block := _http_block_or_error(resp.status):
        return _fail(block)
    if resp.status == 200:
        if YOUTUBE_PREMIUM_PURCHASE_MARKER in resp.body:
            return _ok()
        return _fail("not available in region")
    return _fail(f"unexpected response ({resp.status})")


async def _probe_youtube_no_ads(ctx: _ProbeContext) -> tuple[bool, Optional[str]]:
    base_headers = {
        "User-Agent": BROWSER_USER_AGENT,
        "Cookie": "SOCS=CAI; PREF=hl=en",
        "Accept-Language": "en",
    }
    resp1, err = await _safe_request(
        ctx.client, "GET", YOUTUBE_WATCH_URL, headers=base_headers, max_bytes=HTML_MAX_BYTES
    )
    if err is not None or resp1 is None:
        return _fail(err or "connection failed")
    if block := _http_block_or_error(resp1.status):
        return _fail(block)
    cookies = {**resp1.cookies, "SOCS": "CAI", "PREF": "hl=en"}
    cookie_header = "; ".join(f"{k}={v}" for k, v in cookies.items())
    resp2, err = await _safe_request(
        ctx.client,
        "GET",
        YOUTUBE_WATCH_URL,
        headers={**base_headers, "Cookie": cookie_header},
        max_bytes=HTML_MAX_BYTES,
    )
    if err is not None or resp2 is None:
        return _fail(err or "connection failed")
    if block := _http_block_or_error(resp2.status):
        return _fail(block)
    if resp2.status == 200 and YOUTUBE_PLAYER_RESPONSE_MARKER in resp2.body:
        if YOUTUBE_VIDEO_AD_MARKER in resp2.body:
            return _fail("video ads")
        return _ok()
    return _fail(f"unexpected response ({resp2.status})")


async def _probe_youtube(ctx: _ProbeContext) -> tuple[bool, Optional[str]]:
    resp, err = await _safe_request(ctx.client, "GET", YOUTUBE_DATA_URL)
    if err is not None or resp is None:
        return _fail(err or "connection failed")
    if block := _http_block_or_error(resp.status):
        return _fail(block)
    if resp.status == 200:
        raw = resp.body
        if raw.startswith(YOUTUBE_JSON_PREFIX):
            raw = raw[len(YOUTUBE_JSON_PREFIX):]
        try:
            country = json.loads(raw)[0][2][0][0][1]
        except (ValueError, IndexError, TypeError, KeyError):
            country = None
        if isinstance(country, str) and country.strip().upper() in COUNTRIES:
            return _ok()
    return _fail(f"unexpected response ({resp.status})")


async def _probe_spotify(ctx: _ProbeContext) -> tuple[bool, Optional[str]]:
    resp, err = await _safe_request(
        ctx.client, "GET", SPOTIFY_URL, headers={"X-Client-Id": SPOTIFY_CLIENT_ID}
    )
    if err is not None or resp is None:
        return _fail(err or "connection failed")
    if block := _http_block_or_error(resp.status):
        return _fail(block)
    try:
        data = json.loads(resp.body)
    except ValueError:
        return _fail(f"unexpected response ({resp.status})")
    if isinstance(data, dict):
        if str(data.get("status", "")) in _SPOTIFY_BLOCKED_STATUSES:
            return _fail("signup blocked")
        launched = data.get("is_country_launched")
        if launched is True:
            return _ok()
        if launched is False:
            return _fail("not available in region")
    return _fail(f"unexpected response ({resp.status})")


async def _probe_disney_plus(ctx: _ProbeContext) -> tuple[bool, Optional[str]]:
    resp, err = await _safe_request(
        ctx.client,
        "POST",
        DISNEY_PLUS_URL,
        headers={"Authorization": f"Bearer {DISNEY_PLUS_API_KEY}"},
        json_body=DISNEY_PLUS_QUERY,
    )
    if err is not None or resp is None:
        return _fail(err or "connection failed")
    if block := _http_block_or_error(resp.status):
        return _fail(block)
    try:
        data = json.loads(resp.body)
    except ValueError:
        return _fail(f"unexpected response ({resp.status})")
    if isinstance(data, dict):
        extensions = data.get("extensions")
        sdk = extensions.get("sdk") if isinstance(extensions, dict) else None
        session = sdk.get("session") if isinstance(sdk, dict) else None
        supported = session.get("inSupportedLocation") if isinstance(session, dict) else None
        if supported is True:
            return _ok()
        if supported is False:
            return _fail("not available in region")
        errors = data.get("errors")
        if isinstance(errors, list) and errors and isinstance(errors[0], dict):
            msg = str(errors[0].get("message", ""))
            if DISNEY_PLUS_FORBIDDEN_MARKER in msg:
                return _fail("not available in region")
    return _fail(f"unexpected response ({resp.status})")


async def _probe_reddit(ctx: _ProbeContext) -> tuple[bool, Optional[str]]:
    resp, err = await _safe_request(
        ctx.client, "GET", REDDIT_URL, headers={"User-Agent": BROWSER_USER_AGENT}, max_bytes=8192
    )
    if err is not None or resp is None:
        return _fail(err or "connection failed")
    if resp.status == 200:
        return _ok()
    if resp.status == 403:
        return _fail("IP blocked (403)")
    if block := _http_block_or_error(resp.status):
        return _fail(block)
    return _fail(f"unexpected response ({resp.status})")


async def _probe_netflix(ctx: _ProbeContext) -> tuple[bool, Optional[str]]:
    saw_404 = False
    for url in NETFLIX_TITLE_URLS:
        resp, err = await _safe_request(
            ctx.client,
            "GET",
            url,
            headers={"User-Agent": BROWSER_USER_AGENT},
            allow_redirects=True,
            max_bytes=8192,
        )
        if err is not None or resp is None:
            return _fail(err or "connection failed")
        if resp.status == 200:
            return _ok()
        if resp.status == 403:
            return _fail("IP/region blocked (403)")
        if resp.status == 404:
            saw_404 = True
            continue
        if block := _http_block_or_error(resp.status):
            return _fail(block)
        return _fail(f"unexpected response ({resp.status})")
    if saw_404:
        return _fail("originals only / proxy detected")
    return _fail("unavailable")


async def _probe_tiktok(ctx: _ProbeContext) -> tuple[bool, Optional[str]]:
    resp, err = await _safe_request(ctx.client, "GET", TIKTOK_URL)
    if err is not None or resp is None:
        return _fail(err or "connection failed")
    if block := _http_block_or_error(resp.status):
        return _fail(block)
    if resp.status == 200:
        try:
            region = json.loads(resp.body)["body"]["appProps"]["region"]
        except (ValueError, KeyError, TypeError):
            region = None
        if isinstance(region, str) and region.strip().upper() in COUNTRIES:
            return _ok()
    return _fail(f"unexpected response ({resp.status})")


async def _probe_twitch(ctx: _ProbeContext) -> tuple[bool, Optional[str]]:
    resp, err = await _safe_request(
        ctx.client,
        "POST",
        TWITCH_URL,
        headers={"Client-Id": TWITCH_CLIENT_ID},
        json_body=TWITCH_QUERY,
    )
    if err is not None or resp is None:
        return _fail(err or "connection failed")
    if block := _http_block_or_error(resp.status):
        return _fail(block)
    if resp.status == 200:
        try:
            country = json.loads(resp.body)[0]["data"]["requestInfo"]["countryCode"]
        except (ValueError, IndexError, KeyError, TypeError):
            country = None
        if isinstance(country, str) and country.strip().upper() in COUNTRIES:
            return _ok()
    return _fail(f"unexpected response ({resp.status})")


async def _probe_custom_url(ctx: _ProbeContext, url: str) -> tuple[bool, Optional[str]]:
    resp, err = await _safe_request(
        ctx.client,
        "GET",
        url,
        headers={"User-Agent": BROWSER_USER_AGENT},
        allow_redirects=True,
        max_bytes=8192,
    )
    if err is not None or resp is None:
        return _fail(err or "connection failed")
    if resp.headers.get("cf-mitigated", "").lower() == "challenge":
        return _fail("challenge")
    if block := _http_block_or_error(resp.status):
        return _fail(block)
    if 200 <= resp.status < 400:
        return _ok()
    return _fail(f"HTTP {resp.status}")


@dataclass(frozen=True)
class ServiceSpec:
    id: str
    group: str
    description: str
    probe: Callable[[_ProbeContext], Awaitable[tuple[bool, Optional[str]]]]
    aliases: tuple[str, ...] = ()


BUILTIN_SERVICES: tuple[ServiceSpec, ...] = (
    # AI
    ServiceSpec("openai", "ai", "OpenAI API (region & IP block detection)",
                lambda ctx: _probe_ai_api(ctx, OPENAI_API_URL, OPENAI_REGION_BLOCKED_MARKER),
                aliases=("openai-api", "chatgpt")),
    ServiceSpec("claude", "ai", "Anthropic / Claude API (region & IP block detection)",
                lambda ctx: _probe_ai_api(ctx, ANTHROPIC_API_URL, ANTHROPIC_REGION_BLOCKED_MARKER),
                aliases=("anthropic", "anthropic-api")),
    ServiceSpec("gemini", "ai", "Google Gemini Web regional availability",
                lambda ctx: _probe_gemini(ctx, "gemini"),
                aliases=("gemini-web",)),
    ServiceSpec("gemini-api", "ai", "Google Gemini API regional availability",
                lambda ctx: _probe_gemini(ctx, "gemini-api")),
    ServiceSpec("grok", "ai", "xAI Grok API (region & IP block detection)",
                lambda ctx: _probe_ai_api(ctx, GROK_API_URL, GROK_REGION_BLOCKED_MARKER),
                aliases=("grok-api", "xai")),
    ServiceSpec("deepseek", "ai", "DeepSeek API reachability",
                lambda ctx: _probe_ai_api(ctx, DEEPSEEK_API_URL),
                aliases=("deepseek-api",)),
    ServiceSpec("qwen", "ai", "Qwen International API reachability",
                lambda ctx: _probe_ai_api(ctx, QWEN_API_URL),
                aliases=("qwen-api",)),
    ServiceSpec("kimi", "ai", "Kimi International API reachability",
                lambda ctx: _probe_ai_api(ctx, KIMI_API_URL),
                aliases=("kimi-api",)),
    ServiceSpec("glm", "ai", "GLM (Z.ai) International API reachability",
                lambda ctx: _probe_ai_api(ctx, GLM_API_URL),
                aliases=("glm-api",)),
    ServiceSpec("minimax", "ai", "MiniMax International API reachability",
                lambda ctx: _probe_ai_api(ctx, MINIMAX_API_URL),
                aliases=("minimax-api",)),
    # Availability
    ServiceSpec("google-search", "availability", "Google Search without CAPTCHA/sorry block",
                _probe_google_search, aliases=("google",)),
    ServiceSpec("youtube-premium", "availability", "YouTube Premium availability",
                _probe_youtube_premium),
    ServiceSpec("youtube-no-ads", "availability", "YouTube playback without video ads",
                _probe_youtube_no_ads),
    ServiceSpec("spotify", "availability", "Spotify availability and signup access",
                _probe_spotify, aliases=("spotify-signup",)),
    ServiceSpec("disney-plus", "availability", "Disney+ regional availability",
                _probe_disney_plus, aliases=("disney+", "disney")),
    ServiceSpec("reddit", "availability", "Reddit guest access (IP block detection)",
                _probe_reddit, aliases=("reddit-guest",)),
    # Streaming & platforms
    ServiceSpec("netflix", "platforms", "Netflix full library access (proxy/originals-only & block detection)",
                _probe_netflix),
    ServiceSpec("youtube", "platforms", "YouTube reachability", _probe_youtube),
    ServiceSpec("tiktok", "platforms", "TikTok web API reachability", _probe_tiktok),
    ServiceSpec("twitch", "platforms", "Twitch GraphQL API reachability", _probe_twitch),
)

_SERVICES_BY_ID: dict[str, ServiceSpec] = {spec.id: spec for spec in BUILTIN_SERVICES}
_SERVICE_ALIASES: dict[str, str] = {}
for _spec in BUILTIN_SERVICES:
    _SERVICE_ALIASES[_spec.id] = _spec.id
    for _alias in _spec.aliases:
        _SERVICE_ALIASES[_alias] = _spec.id


def is_service_url(value: str) -> bool:
    """Return True if value is a valid http:// or https:// URL with a hostname."""
    if not isinstance(value, str):
        return False
    raw = value.strip()
    if not raw or any(ch.isspace() or ord(ch) < 32 for ch in raw):
        return False
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        return False
    try:
        _ = parsed.port
    except ValueError:
        return False
    return True


def resolve_service(value: object) -> str:
    """Validate and canonicalize one service name or custom http(s):// URL."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Each required service must be a non-empty string")
    raw = value.strip()
    if "://" in raw:
        if not is_service_url(raw):
            raise ValueError(f"Invalid service URL '{raw}': expected an http:// or https:// URL with a host")
        scheme, rest = raw.split("://", 1)
        return f"{scheme.lower()}://{rest}"
    key = raw.lower().replace("_", "-").replace(" ", "-")
    canonical = _SERVICE_ALIASES.get(key)
    if canonical is None:
        raise ValueError(
            f"Unknown service '{raw}'. Run with --list-services to see built-in services, "
            "or pass an http(s):// URL."
        )
    return canonical


def normalize_services(raw: object) -> list[str]:
    """Validate and deduplicate a list of service names and/or custom URLs."""
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError("required_services must be a list of service names or URLs")
    return list(dict.fromkeys(resolve_service(item) for item in raw))


def format_service_list() -> str:
    """Return a human-readable listing of built-in services grouped by category."""
    groups = (
        ("ai", "AI"),
        ("availability", "Availability"),
        ("platforms", "Platforms"),
    )
    lines = ["Built-in service checks (pass via --services or required_services in config):"]
    for group_key, title in groups:
        lines.append(f"\n{title}:")
        for spec in BUILTIN_SERVICES:
            if spec.group != group_key:
                continue
            alias_note = f" (aliases: {', '.join(spec.aliases)})" if spec.aliases else ""
            lines.append(f"  {spec.id:<16} {spec.description}{alias_note}")
    lines.append("\nCustom URLs:")
    lines.append("  http(s)://...    Any URL; requires HTTP 2xx/3xx without 403/429/451 or challenge.")
    return "\n".join(lines)


async def _run_service_probe(ctx: _ProbeContext, service: str) -> tuple[str, bool, Optional[str]]:
    spec = _SERVICES_BY_ID.get(service)
    if spec is not None:
        ok, reason = await spec.probe(ctx)
        return service, ok, reason
    ok, reason = await _probe_custom_url(ctx, service)
    return service, ok, reason


async def probe_services(
    proxy: str,
    services: Sequence[str],
    *,
    timeout: float = PROBE_TIMEOUT,
    client: Any = None,
    region_cache: Optional[GeminiRegionCache] = None,
) -> dict[str, Any]:
    """Check all required services through proxy, failing fast on the first blocked/broken service."""
    normalized = normalize_services(list(services))
    if not normalized:
        return {"ok": True, "failed": [], "results": {}}

    cache = region_cache if region_cache is not None else GeminiRegionCache()
    results: dict[str, dict[str, Any]] = {}
    failed: list[dict[str, Any]] = []

    async def execute(active_client: Any) -> None:
        ctx = _ProbeContext(client=active_client, region_cache=cache)
        tasks = [asyncio.create_task(_run_service_probe(ctx, svc)) for svc in normalized]
        try:
            for finished in asyncio.as_completed(tasks):
                svc, ok, reason = await finished
                results[svc] = {"ok": ok, "reason": reason}
                if not ok:
                    failed.append({"service": svc, "reason": reason})
                    break
        finally:
            to_cancel = [t for t in tasks if not t.done()] + ctx.cancel_shared()
            for t in to_cancel:
                t.cancel()
            if to_cancel:
                await asyncio.gather(*to_cancel, return_exceptions=True)

    try:
        if client is not None:
            await asyncio.wait_for(execute(client), timeout=timeout)
        else:
            connector = aiohttp.TCPConnector(limit=REQUESTS_PER_NODE, ssl=_ssl_context())
            async with aiohttp.ClientSession(
                connector=connector,
                cookie_jar=aiohttp.DummyCookieJar(),
            ) as session:
                await asyncio.wait_for(execute(ServiceClient(session, proxy)), timeout=timeout)
    except (asyncio.TimeoutError, TimeoutError):
        for svc in normalized:
            if svc not in results:
                results[svc] = {"ok": False, "reason": "timeout"}
                failed.append({"service": svc, "reason": "timeout"})

    return {"ok": not failed, "failed": failed, "results": results}
