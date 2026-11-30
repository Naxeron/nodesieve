"""Unit and proxy-client tests for service availability probes and normalization."""

import asyncio
import json
from unittest.mock import MagicMock

import aiohttp
from aiohttp import web
from aiohttp.test_utils import TestServer
import pytest

from nodesieve import services
from nodesieve.services import (
    BUILTIN_SERVICES,
    GeminiRegionCache,
    HttpResponse,
    ServiceClient,
    format_service_list,
    is_service_url,
    normalize_services,
    probe_services,
    resolve_service,
)


class FakeServiceClient:
    def __init__(self, routes):
        self.routes = routes
        self.requests = []

    async def request(self, method, url, *, headers=None, json_body=None,
                      allow_redirects=False, timeout=6.0, max_bytes=65536):
        req = {
            "method": method,
            "url": url,
            "headers": dict(headers or {}),
            "json_body": json_body,
            "allow_redirects": allow_redirects,
            "timeout": timeout,
            "max_bytes": max_bytes,
        }
        self.requests.append(req)
        for key in sorted(self.routes, key=len, reverse=True):
            if key in url:
                target = self.routes[key]
                if callable(target):
                    target = target(req)
                if isinstance(target, BaseException):
                    raise target
                if isinstance(target, HttpResponse):
                    return target
                if isinstance(target, tuple):
                    return HttpResponse(*target)
                return HttpResponse(200, str(target))
        raise aiohttp.ClientConnectionError(f"unmatched url: {url}")

    def calls(self, part):
        return [r for r in self.requests if part in r["url"]]


def _probe(svc_list, routes, **kwargs):
    client = FakeServiceClient(routes)
    result = asyncio.run(probe_services("http://127.0.0.1:1", svc_list, client=client, **kwargs))
    return result, client


def test_normalize_and_resolve_services_aliases_urls_and_rejections():
    assert normalize_services(None) == []
    assert normalize_services([]) == []
    assert normalize_services([
        "OpenAI", "chatgpt", "Anthropic", "CLAUDE", "gemini_web", "Google",
        "Disney+", "spotify signup", "reddit-guest", "HTTPS://Example.COM/health?x=1",
        "https://Example.COM/health?x=1",
    ]) == [
        "openai", "claude", "gemini", "google-search",
        "disney-plus", "spotify", "reddit", "https://Example.COM/health?x=1",
    ]
    assert resolve_service("http://example.org:8080/ok") == "http://example.org:8080/ok"
    assert is_service_url("https://example.org/test") and not is_service_url("ftp://example.org")
    assert not is_service_url("https://example.org/has space")

    listing = format_service_list()
    for spec in BUILTIN_SERVICES:
        assert spec.id in listing
    assert "http(s)://..." in listing

    for bad in ("openai", 123, {}):
        with pytest.raises(ValueError):
            normalize_services(bad)

    for bad_item in ("", "   ", 42, "not-a-real-service", "ftp://example.com", "https://", "http://bad:999999/"):
        with pytest.raises(ValueError):
            resolve_service(bad_item)


@pytest.mark.parametrize("svc,url,marker", [
    ("openai", "api.openai.com/v1/models", services.OPENAI_REGION_BLOCKED_MARKER),
    ("claude", "api.anthropic.com/v1/models", services.ANTHROPIC_REGION_BLOCKED_MARKER),
    ("grok", "api.x.ai/v1/models", services.GROK_REGION_BLOCKED_MARKER),
])
def test_ai_api_region_and_ip_block_detection(svc, url, marker):
    res, _ = _probe([svc], {url: HttpResponse(401, '{"error":"missing key"}')})
    assert res["ok"] and res["failed"] == []

    res, _ = _probe([svc], {url: HttpResponse(403, f'{{"error":"{marker}"}}')})
    assert not res["ok"] and res["failed"] == [{"service": svc, "reason": "region blocked"}]

    res, _ = _probe([svc], {url: HttpResponse(403, "cloudflare challenge")})
    assert not res["ok"] and res["failed"] == [{"service": svc, "reason": "IP blocked (403)"}]

    res, _ = _probe([svc], {url: HttpResponse(429, "")})
    assert not res["ok"] and res["failed"] == [{"service": svc, "reason": "rate limited (429)"}]

    res, _ = _probe([svc], {url: HttpResponse(503, "")})
    assert not res["ok"] and res["failed"] == [{"service": svc, "reason": "server error (503)"}]


@pytest.mark.parametrize("svc,url", [
    ("deepseek", "api.deepseek.com/models"),
    ("qwen", "dashscope-intl.aliyuncs.com"),
    ("kimi", "api.moonshot.ai"),
    ("glm", "api.z.ai"),
    ("minimax", "api.minimax.io"),
])
def test_ai_reachability_services(svc, url):
    assert _probe([svc], {url: HttpResponse(401, "")})[0]["ok"]
    fail, _ = _probe([svc], {url: asyncio.TimeoutError()})
    assert not fail["ok"] and fail["failed"] == [{"service": svc, "reason": "timeout"}]
    ssl_fail, _ = _probe([svc], {url: aiohttp.ClientSSLError(MagicMock(), OSError())})
    assert not ssl_fail["ok"] and ssl_fail["failed"] == [{"service": svc, "reason": "TLS failed"}]


def test_gemini_live_region_matching_shared_google_query_and_single_attempt_cache():
    web_html = (
        "<h2>Supported countries &amp; territories</h2>"
        "<ul><li>United States</li><li>Bosnia &amp; Herzegovina</li><li>Macau</li></ul>"
    )
    api_md = "# Regions\n- United States\n- Germany\n"
    cldr = json.dumps({
        "main": {"en": {"localeDisplayNames": {"territories": {
            "US": "United States",
            "BA": "Bosnia & Herzegovina",
            "DE": "Germany",
            "RU": "Russia",
        }}}}
    })

    cache = GeminiRegionCache()
    routes = {
        "accounts.google.com": '<input name="region" value="US">',
        "support.google.com/gemini": web_html,
        "ai.google.dev/gemini-api": api_md,
        "cldr-localenames-full": cldr,
    }
    res, client = _probe(["gemini", "gemini-api"], routes, region_cache=cache)
    assert res["ok"]
    # Both Gemini variants share a single accounts.google.com call per node.
    assert len(client.calls("accounts.google.com")) == 1
    assert len(client.calls("cldr-localenames-full")) == 1

    # Second node reuses cached region tables without re-fetching metadata.
    res2, client2 = _probe(["gemini", "gemini-api"], {"accounts.google.com": '<input name="region" value="BA">'},
                           region_cache=cache)
    assert not res2["ok"]
    assert res2["results"]["gemini"]["ok"] is True
    assert res2["failed"] == [{"service": "gemini-api", "reason": "region blocked (BA)"}]
    assert client2.calls("cldr-localenames-full") == []
    assert client2.calls("support.google.com") == []

    # Extra CLDR name (MO -> Macau) matches Gemini Web.
    res_mo, _ = _probe(["gemini"], {"accounts.google.com": '<input name="region" value="MO">'}, region_cache=cache)
    assert res_mo["ok"]

    # Failed live metadata fetch is attempted only once and falls back to offline blocked set.
    offline_cache = GeminiRegionCache()
    dead_meta = {
        "accounts.google.com": '<input name="region" value="DE">',
        "support.google.com/gemini": aiohttp.ClientConnectionError("down"),
        "cldr-localenames-full": aiohttp.ClientConnectionError("down"),
    }
    ok_offline, c1 = _probe(["gemini"], dead_meta, region_cache=offline_cache)
    assert ok_offline["ok"]
    assert len(c1.calls("support.google.com/gemini")) == 1
    blocked_offline, c2 = _probe(["gemini"], {**dead_meta, "accounts.google.com": '<input name="region" value="RU">'},
                                 region_cache=offline_cache)
    assert not blocked_offline["ok"] and blocked_offline["failed"] == [{"service": "gemini", "reason": "region blocked (RU)"}]
    assert c2.calls("support.google.com/gemini") == [] and c2.calls("cldr-localenames-full") == []


def test_google_search_youtube_spotify_disney_reddit_netflix_and_platforms():
    # Google Search
    assert _probe(["google-search"], {"google.com/search": HttpResponse(200, "...enablejs...")})[0]["ok"]
    cap, client = _probe(["google-search"], {
        "google.com/search": HttpResponse(302, "", headers={"location": "https://www.google.com/sorry/index?continue=..."})
    })
    assert not cap["ok"] and cap["failed"] == [{"service": "google-search", "reason": "captcha"}]
    assert client.calls("google.com/search")[0]["allow_redirects"] is False
    assert _probe(["google-search"], {"google.com/search": HttpResponse(429, "")})[0]["failed"][0]["reason"] == "captcha"

    # YouTube Premium
    assert _probe(["youtube-premium"], {"youtubei/v1/browse": HttpResponse(200, '{"x":"premiumPurchaseButtonRenderer"}')})[0]["ok"]
    yt_no, _ = _probe(["youtube-premium"], {"youtubei/v1/browse": HttpResponse(200, '{"x":"none"}')})
    assert not yt_no["ok"] and yt_no["failed"][0]["reason"] == "not available in region"

    # YouTube No Ads carries cookies from first request into second request.
    seen_cookies = []

    def yt_watch(req):
        seen_cookies.append(req["headers"].get("Cookie", ""))
        if len(seen_cookies) == 1:
            return HttpResponse(200, "first", cookies={"VISITOR_INFO1_LIVE": "abc123"})
        return HttpResponse(200, "ytInitialPlayerResponse clean")

    ok_noads, _ = _probe(["youtube-no-ads"], {"youtube.com/watch": yt_watch})
    assert ok_noads["ok"] and "VISITOR_INFO1_LIVE=abc123" in seen_cookies[1] and "SOCS=CAI" in seen_cookies[1]

    ads_calls = [0]

    def yt_ads(req):
        ads_calls[0] += 1
        return HttpResponse(200, "ytInitialPlayerResponse SLOT_TYPE_PLAYER_BYTES")

    bad_ads, _ = _probe(["youtube-no-ads"], {"youtube.com/watch": yt_ads})
    assert not bad_ads["ok"] and bad_ads["failed"] == [{"service": "youtube-no-ads", "reason": "video ads"}]
    assert ads_calls[0] == 2

    # Spotify
    assert _probe(["spotify"], {"spclient.wg.spotify.com": HttpResponse(200, '{"is_country_launched": true}')})[0]["ok"]
    assert _probe(["spotify"], {"spclient.wg.spotify.com": HttpResponse(200, '{"status": 320}')})[0]["failed"][0]["reason"] == "signup blocked"
    assert _probe(["spotify"], {"spclient.wg.spotify.com": HttpResponse(200, '{"is_country_launched": false}')})[0]["failed"][0]["reason"] == "not available in region"

    # Disney+
    assert _probe(["disney-plus"], {
        "disney.api.edge.bamgrid.com": HttpResponse(200, '{"extensions":{"sdk":{"session":{"inSupportedLocation":true}}}}')
    })[0]["ok"]
    assert _probe(["disney-plus"], {
        "disney.api.edge.bamgrid.com": HttpResponse(
            200, '{"extensions":{"sdk":{"session":null}},"errors":[{"message":"Forbidden location"}]}'
        )
    })[0]["failed"][0]["reason"] == "not available in region"

    # Reddit
    assert _probe(["reddit"], {"www.reddit.com": HttpResponse(200, "ok")})[0]["ok"]
    assert _probe(["reddit"], {"www.reddit.com": HttpResponse(403, "blocked")})[0]["failed"][0]["reason"] == "IP blocked (403)"

    # Netflix: title 1 200 (1 call), title 1 404 + title 2 200, both 404 -> originals only, 403 -> blocked.
    nf_ok, nf_c = _probe(["netflix"], {"netflix.com/title/81280792": HttpResponse(200, "ok")})
    assert nf_ok["ok"] and len(nf_c.requests) == 1
    nf_fb, nf_c2 = _probe(["netflix"], {
        "netflix.com/title/81280792": HttpResponse(404, ""),
        "netflix.com/title/70143836": HttpResponse(200, "ok"),
    })
    assert nf_fb["ok"] and len(nf_c2.requests) == 2
    nf_orig, _ = _probe(["netflix"], {"netflix.com/title/": HttpResponse(404, "")})
    assert not nf_orig["ok"] and nf_orig["failed"][0]["reason"] == "originals only / proxy detected"
    nf_blk, _ = _probe(["netflix"], {"netflix.com/title/": HttpResponse(403, "")})
    assert not nf_blk["ok"] and nf_blk["failed"][0]["reason"] == "IP/region blocked (403)"

    # Platforms: youtube, tiktok, twitch
    assert _probe(["youtube"], {"youtube.com/sw.js_data": HttpResponse(200, ")]}'\n[[null,null,[[[\"x\",\"DE\"]]]]]")})[0]["ok"]
    assert not _probe(["youtube"], {"youtube.com/sw.js_data": HttpResponse(200, "not-json")})[0]["ok"]
    assert _probe(["tiktok"], {"tiktok.com/api": HttpResponse(200, '{"body":{"appProps":{"region":"US"}}}')})[0]["ok"]
    assert _probe(["twitch"], {"gql.twitch.tv": HttpResponse(200, '[{"data":{"requestInfo":{"countryCode":"NL"}}}]')})[0]["ok"]
    assert not _probe(["tiktok"], {"tiktok.com/api": HttpResponse(403, "")})[0]["ok"]


def test_custom_url_probe_accepts_2xx_3xx_and_drops_blocks_errors_and_challenges():
    url = "https://service.example/check"
    assert _probe([url], {url: HttpResponse(200, "ok")})[0]["ok"]
    assert _probe([url], {url: HttpResponse(204, "")})[0]["ok"]
    assert _probe([url], {url: HttpResponse(302, "")})[0]["ok"]

    for resp, expected in (
        (HttpResponse(403, ""), "access denied (403)"),
        (HttpResponse(429, ""), "rate limited (429)"),
        (HttpResponse(451, ""), "region blocked (451)"),
        (HttpResponse(502, ""), "server error (502)"),
        (HttpResponse(404, ""), "HTTP 404"),
        (HttpResponse(200, "cf", headers={"cf-mitigated": "challenge"}), "challenge"),
    ):
        res, _ = _probe([url], {url: resp})
        assert not res["ok"] and res["failed"] == [{"service": url, "reason": expected}]


def test_probe_services_fails_fast_and_handles_overall_timeout():
    cancelled = False

    class SlowAndFastClient:
        async def request(self, method, url, **kwargs):
            nonlocal cancelled
            if "openai" in url:
                return HttpResponse(403, services.OPENAI_REGION_BLOCKED_MARKER)
            try:
                await asyncio.sleep(10)
            except asyncio.CancelledError:
                cancelled = True
                raise
            return HttpResponse(401, "")

    res = asyncio.run(probe_services("http://127.0.0.1:1", ["openai", "claude"], client=SlowAndFastClient(), timeout=2.0))
    assert not res["ok"]
    assert res["failed"] == [{"service": "openai", "reason": "region blocked"}]
    assert cancelled

    class PartialHangClient:
        async def request(self, method, url, **kwargs):
            if "openai" in url:
                return HttpResponse(401, "")
            await asyncio.sleep(10)

    timed = asyncio.run(probe_services("http://127.0.0.1:1", ["openai", "claude"], client=PartialHangClient(), timeout=0.05))
    assert not timed["ok"]
    assert timed["results"]["openai"]["ok"] is True
    assert timed["failed"] == [{"service": "claude", "reason": "timeout"}]


def test_service_client_routes_through_proxy_reads_cookies_caps_body_and_times_out():
    seen = []

    async def proxy(request):
        seen.append((request.method, str(request.url), request.headers.get("X-Test")))
        if request.path == "/slow":
            await asyncio.sleep(1)
        if request.path == "/chunked":
            resp = web.StreamResponse(status=200, headers={"Content-Type": "text/html"})
            await resp.prepare(request)
            for i in range(4):
                await resp.write(f"chunk-{i}-".encode() + b"x" * 100)
                await asyncio.sleep(0.01)
            await resp.write(b'<input name="region" value="NL">')
            await resp.write_eof()
            return resp
        resp = web.Response(text="A" * 5000, headers={"X-Custom": "yes"})
        resp.set_cookie("sid", "tok123")
        return resp

    async def run():
        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", proxy)
        async with TestServer(app) as server:
            async with aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar()) as session:
                client = ServiceClient(session, f"http://127.0.0.1:{server.port}")
                ans = await client.request("GET", "http://service.invalid/check", headers={"X-Test": "1"}, max_bytes=100)
                chunked = await client.request("GET", "http://service.invalid/chunked", max_bytes=4096)
                capped = await client.request("GET", "http://service.invalid/chunked", max_bytes=150)
                with pytest.raises((asyncio.TimeoutError, TimeoutError)):
                    await client.request("GET", "http://service.invalid/slow", timeout=0.15)
                return ans, chunked, capped

    ans, chunked, capped = asyncio.run(run())
    assert ans.status == 200 and len(ans.body) == 100
    assert ans.headers["x-custom"] == "yes" and ans.cookies["sid"] == "tok123"
    assert seen[0] == ("GET", "http://service.invalid/check", "1")
    assert 'name="region" value="NL"' in chunked.body and len(chunked.body) > 400
    assert len(capped.body) == 150
