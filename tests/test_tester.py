"""Unit tests for NodeTester: TCP ping, IP trace resolution, Phase 1 check, and speedtest."""

import asyncio
import urllib.parse
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from nodesieve.core.tester import NodeTester


class _Ctx:
    def __init__(self, value, on_exit=None):
        self.value, self.on_exit = value, on_exit

    async def __aenter__(self):
        return self.value

    async def __aexit__(self, *args):
        if self.on_exit:
            self.on_exit()


def _tester(**overrides):
    return NodeTester({"allowed_countries": ["US", "DE"], "speedtest_timeout": 5, **overrides}, total_nodes=1)


def _run_speedtest(stream, timeout=45, clock=None, on_close=None):
    node = "vless://11111111-1111-4111-8111-111111111111@198.51.100.219:443?security=tls&sni=example.com#Speed"
    runner = AsyncMock(proxy_url="http://127.0.0.1:12345", port=12345)
    session = MagicMock()
    session.get.return_value = _Ctx(MagicMock(status=200, content=stream), on_exit=on_close)

    async def run():
        patches = [
            patch("nodesieve.core.tester.CoreRunner", return_value=_Ctx(runner)),
            patch("aiohttp.ClientSession", return_value=_Ctx(session)),
        ]
        if clock is not None:
            patches.append(patch("nodesieve.core.tester.time.perf_counter", side_effect=lambda: clock[0]))
        with patches[0], patches[1]:
            if len(patches) == 3:
                with patches[2]:
                    return await _tester().speedtest_node(1, node, timeout=timeout)
            return await _tester().speedtest_node(1, node, timeout=timeout)

    return asyncio.run(run()), runner, session


def _full_check(node, traces, tester=None, country_name="United States"):
    tester = tester or _tester()

    async def run():
        runner = AsyncMock(proxy_url="http://127.0.0.1:12345", port=12345)
        with patch("nodesieve.core.tester.CoreRunner", return_value=_Ctx(runner)), \
                patch.object(tester, "_fetch_ip", new=AsyncMock(side_effect=list(traces))), \
                patch("nodesieve.core.tester.GeolocationService.get_country_name", new=AsyncMock(return_value=country_name)):
            return await tester.test_node_full(1, node)

    return asyncio.run(run()), tester


def test_tcp_ping_rejects_headers_and_invalid_uris():
    t = _tester()
    assert asyncio.run(t.async_check_tcp_node("vless://uuid@1.2.3.4:443#Авто_Node")) is None
    assert asyncio.run(t.async_check_tcp_node("invalid://node")) is None


def test_excluded_emojis_filtered_before_tcp_and_xray_but_not_speedtest(monkeypatch):
    connect = AsyncMock()
    monkeypatch.setattr(asyncio, "open_connection", connect)
    t = _tester(excluded_emojis=["⭐", "⚡"])
    star_vless = "vless://uuid@1.2.3.4:443#%E2%AD%90%EF%B8%8F%20VIP"
    star_hy2 = "hy2://pw@1.2.3.4:443/#⭐%20Hy2"
    plain_hy2 = "hy2://pw@1.2.3.4:443/#Plain"

    assert asyncio.run(t.async_check_tcp_node(star_vless)) is None
    assert asyncio.run(t.async_check_tcp_node(star_hy2)) is None
    assert asyncio.run(t.async_check_tcp_node(plain_hy2)) == plain_hy2
    connect.assert_not_called()

    assert t.check_link(star_vless) is None
    assert t.check_link(star_hy2) is None
    assert t.check_link(plain_hy2) == plain_hy2

    with patch("nodesieve.core.tester.CoreRunner") as runner:
        assert asyncio.run(t.test_node_full(1, star_vless)) is None
        runner.assert_not_called()

    # Phase 2 speedtest_link runs on already-verified renamed nodes (which may include ⚡ or flags).
    renamed = "vless://uuid@1.2.3.4:443#[VLESS:%20Plain]%20%F0%9F%87%BA%F0%9F%87%B8%20United-States%20%7C%20%E2%9A%A1%2015.0%20MB/s"
    assert t.speedtest_link(renamed) == renamed


def test_fetch_ip_ipv4_ipv6_fidelity_and_retry():
    t = _tester()

    def session_for(responses):
        s = MagicMock()
        s.get.side_effect = [
            r if isinstance(r, BaseException) else _Ctx(MagicMock(status=200, text=AsyncMock(return_value=r)))
            for r in responses
        ]
        return s

    async def run():
        v4 = await t._fetch_ip("https://1.1.1.1/cdn-cgi/trace", "http://127.0.0.1:8080",
                               session=session_for(["ip=203.0.113.10\nloc=US\n"]))
        assert v4[:2] == ("203.0.113.10", "US") and v4[2] > 0

        v6 = await t._fetch_ip("https://[2606:4700:4700::1111]/cdn-cgi/trace", "http://127.0.0.1:8080",
                               session=session_for(["ip=2001:db8::1\nloc=DE\n"]))
        assert v6[:2] == ("2001:db8::1", "DE")

        # IPv6 URL must reject IPv4 trace response.
        bad = await t._fetch_ip("https://[2606:4700:4700::1111]/cdn-cgi/trace", "http://127.0.0.1:8080",
                                session=session_for(["ip=203.0.113.10\nloc=US\n"]))
        assert bad[0] is None

        # Retry resets latency on fallback URL.
        retry = await t._fetch_ip("https://1.1.1.1/cdn-cgi/trace", "http://127.0.0.1:8080",
                                  session=session_for([Exception("timeout"), "ip=203.0.113.10\nloc=US\n"]))
        assert retry[:2] == ("203.0.113.10", "US") and retry[2] < 5000.0

    asyncio.run(run())


def test_speedtest_sustained_warmup_early_stop_and_stall_penalty():
    chunk = b"0" * 131072  # 128 KiB

    class BasicStream:
        async def iter_chunked(self, size):
            for _ in range(20):
                yield chunk
                await asyncio.sleep(0.005)

    res, _, _ = _run_speedtest(BasicStream(), timeout=5)
    assert res and res[1] > 0 and "⚡" in urllib.parse.unquote(res[0])

    # Excludes 0.5 s warmup and 0.5 s teardown; measures 20 MiB over 1.0 s -> 20 MiB/s.
    clock = [0.0]

    class RampStream:
        async def iter_chunked(self, size):
            yield chunk
            clock[0] = 0.25
            yield chunk
            clock[0] = 0.50
            yield chunk
            for i in range(1, 161):
                clock[0] = 0.50 + i / 160.0
                yield chunk

    res, _, sess = _run_speedtest(RampStream(), clock=clock, on_close=lambda: clock.__setitem__(0, clock[0] + 0.5))
    assert res[1] / 1048576 == pytest.approx(20.0, abs=0.1)
    assert sess.get.call_args.args[0] == "https://speed.cloudflare.com/__down?bytes=100000000"
    assert sess.get.call_args.kwargs["timeout"].sock_read == 4.0

    # Early stop after 2.5 s steady-state sample at 25 MiB/s.
    clock = [0.0]

    class FastStream:
        async def iter_chunked(self, size):
            yield chunk
            while True:
                clock[0] += 0.005
                yield chunk

    res, _, _ = _run_speedtest(FastStream(), clock=clock)
    assert res[1] / 1048576 == pytest.approx(25.0, abs=0.2) and clock[0] < 3.5

    # Mid-stream stall penalized by wall-clock timeout and triggers ensure_alive().
    clock = [0.0]

    class StallingStream:
        async def iter_chunked(self, size):
            yield chunk
            for _ in range(4):
                clock[0] += 0.05
                yield chunk
            clock[0] += 4.0
            raise asyncio.TimeoutError()

    res, runner, _ = _run_speedtest(StallingStream(), clock=clock)
    assert res[1] / 1048576 == pytest.approx(0.5 / 4.2, abs=0.02)
    runner.ensure_alive.assert_awaited()


def test_speedtest_falls_back_through_urls_on_403_and_timeout():
    node = "vless://11111111-1111-4111-8111-111111111111@198.51.100.219:443?security=tls&sni=example.com#RU"
    chunk = b"0" * 131072
    clock = [0.0]

    class TimeoutStream:
        async def iter_chunked(self, size):
            if False:
                yield chunk
            raise asyncio.TimeoutError()

    class GoodStream:
        async def iter_chunked(self, size):
            yield chunk
            clock[0] = 0.50
            yield chunk
            for i in range(1, 81):
                clock[0] = 0.50 + i / 80.0
                yield chunk

    runner = AsyncMock(proxy_url="http://127.0.0.1:12345", port=12345)
    session = MagicMock()
    session.get.side_effect = [
        _Ctx(MagicMock(status=403, content=MagicMock())),
        _Ctx(MagicMock(status=200, content=TimeoutStream())),
        _Ctx(MagicMock(status=200, content=GoodStream())),
    ]

    async def run():
        with patch("nodesieve.core.tester.CoreRunner", return_value=_Ctx(runner)), \
                patch("aiohttp.ClientSession", return_value=_Ctx(session)), \
                patch("nodesieve.core.tester.time.perf_counter", side_effect=lambda: clock[0]):
            return await _tester().speedtest_node(1, node, timeout=45)

    res = asyncio.run(run())
    assert res is not None
    assert res[1] / 1048576 == pytest.approx(10.0, abs=0.2)
    assert [call.args[0] for call in session.get.call_args_list] == [
        "https://speed.cloudflare.com/__down?bytes=100000000",
        "http://proof.ovh.net/files/100Mb.dat",
        "https://speedtest.selectel.ru/100MB",
    ]


def test_full_check_qualifies_dual_stack_and_drops_dead_leaks_and_blocked():
    node = "vless://uuid@198.51.100.7:443#Primary"
    res, t = _full_check(node, [("203.0.113.10", "US", 25.0), (None, None, 99999.0)])
    survivor, latency, orig = res
    assert (latency, orig) == (25.0, node)
    assert urllib.parse.unquote(survivor.split("#", 1)[1]) == "[VLESS: Primary] 🇺🇸 United-States | 203.0.113.10"
    assert t.node_metadata[survivor] == {"country_code": "US", "country_name": "United States",
                                         "latency_ms": 25.0, "location": None}

    res, _ = _full_check(node, [("203.0.113.10", "DE", 40.0), ("2001:db8::1", "DE", 30.0)], country_name="Germany")
    assert res[1] == 30.0 and urllib.parse.unquote(res[0]).endswith("Germany | 203.0.113.10 | 2001:db8::1")

    # Dead node aborts without location probe.
    dead, t = _full_check(node, [(None, None, 99999.0), (None, None, 99999.0)])
    assert dead is None and t.node_metadata[node]["reason"] == "No outbound internet connectivity"

    # Leak drops node.
    leak_res, t_leak = _full_check(node, [("203.0.113.10", "US", 25.0), (None, None, 99999.0)],
                                   tester=NodeTester({"allowed_countries": ["US"]}, 1, "203.0.113.10"))
    assert leak_res is None and t_leak.node_metadata[node]["reason"] == "Proxy leaks real IP"

    # No regions are hardcoded-blocked when allowed_countries and excluded_countries are empty.
    ru_res, _ = _full_check(
        node,
        [("203.0.113.10", "RU", 25.0), (None, None, 99999.0)],
        tester=NodeTester({"allowed_countries": [], "speedtest_timeout": 5}, total_nodes=1),
        country_name="Russia",
    )
    assert ru_res is not None and urllib.parse.unquote(ru_res[0]).endswith("Russia | 203.0.113.10")

    # Configured excluded_countries and allowed_countries (including IPv6 excluded behind allowed IPv4).
    for traces, tester_override, reason in (
        ([("203.0.113.10", "RU", 25.0), (None, None, 99999.0)], {}, "Location not allowed (RU)"),
        ([("203.0.113.10", "FR", 25.0), (None, None, 99999.0)], {}, "Location not allowed (FR)"),
        ([("203.0.113.10", "US", 25.0), ("2001:db8::1", "CN", 30.0)],
         {"excluded_countries": ["cn"]}, "Location excluded (CN)"),
        ([("203.0.113.10", "RU", 25.0), (None, None, 99999.0)],
         {"allowed_countries": [], "excluded_countries": ["RU"]}, "Location excluded (RU)"),
        ([("198.51.100.1", None, 25.0), (None, None, 99999.0)], {}, "Could not determine node location"),
    ):
        r, t = _full_check(node, traces, tester=_tester(**tester_override))
        assert r is None and t.node_metadata[node]["reason"] == reason


def test_full_check_reports_specific_drop_diagnostics(capsys):
    hy2 = "hysteria2://pw@hy.example:443/#NL%20Hysteria2"
    vless = "vless://uuid@198.51.100.7:443#Primary"

    async def run_case(node, outbound_status, client_err=None):
        tester = _tester()
        runner = AsyncMock(proxy_url="http://127.0.0.1:12345", port=12345)
        runner.outbound_status = AsyncMock(return_value=outbound_status)

        async def fake_fetch(url, proxy, session=None, errors=None):
            if errors is not None and client_err is not None:
                errors.append(client_err)
            return None, None, 99999.0

        with patch("nodesieve.core.tester.CoreRunner", return_value=_Ctx(runner)), \
                patch.object(tester, "_fetch_ip", side_effect=fake_fetch):
            res = await tester.test_node_full(1, node)
        return res, tester.node_metadata[node]["reason"], capsys.readouterr().out

    for node, status, err, expected in (
        (hy2, ("error", "QUIC handshake timeout (no UDP response)"), "connection reset",
         "QUIC handshake timeout (no UDP response)"),
        (hy2, ("error", "Hysteria 2 auth failed code 404"), "connection reset",
         "Hysteria 2 auth failed code 404"),
        (hy2, ("dialing", None), "timeout",
         "QUIC handshake timeout (no UDP response)"),
        (vless, ("dialing", None), "timeout",
         "Proxy handshake timeout"),
        (hy2, ("tunneled", None), "connection reset",
         "No outbound internet (connection reset)"),
    ):
        res, reason, out = asyncio.run(run_case(node, status, err))
        assert res is None and reason == expected and f"Dropped ({expected})" in out


def test_full_check_service_filtering_in_speed_and_location_modes():
    node = "vless://uuid@198.51.100.7:443#Primary"

    async def run_speed(traces, service_res):
        tester = NodeTester({"allowed_countries": ["US"], "required_services": ["ChatGPT", "claude"]}, total_nodes=1)
        runner = AsyncMock(proxy_url="http://127.0.0.1:12345", port=12345)
        with patch("nodesieve.core.tester.CoreRunner", return_value=_Ctx(runner)), \
                patch.object(tester, "_fetch_ip", new=AsyncMock(side_effect=list(traces))), \
                patch.object(tester, "check_services", new=AsyncMock(return_value=service_res)) as check_svc, \
                patch("nodesieve.core.tester.GeolocationService.get_country_name", new=AsyncMock(return_value="United States")):
            res = await tester.test_node_full(1, node)
        return res, tester, check_svc, runner

    # Passing services keeps node and records metadata.
    ok_svc = {"ok": True, "failed": [], "results": {"openai": {"ok": True, "reason": None}, "claude": {"ok": True, "reason": None}}}
    res, tester, check_svc, _ = asyncio.run(run_speed([("203.0.113.10", "US", 25.0), (None, None, 99999.0)], ok_svc))
    assert res is not None and tester.node_metadata[res[0]]["services"] == ok_svc
    check_svc.assert_awaited_once_with(12345, ["openai", "claude"])

    # Failing service drops node with clear reason and verifies Xray is still alive.
    bad_svc = {"ok": False, "failed": [{"service": "openai", "reason": "region blocked"}], "results": {}}
    res, tester, check_svc, runner = asyncio.run(run_speed([("203.0.113.10", "US", 25.0), (None, None, 99999.0)], bad_svc))
    assert res is None
    assert tester.node_metadata[node]["dropped"] is True
    assert tester.node_metadata[node]["reason"] == "Service unavailable: openai (region blocked)"
    assert tester.node_metadata[node]["services"] == bad_svc
    runner.ensure_alive.assert_awaited()

    # Country failure skips service probing completely.
    res, tester, check_svc, _ = asyncio.run(run_speed([("203.0.113.10", "RU", 25.0), (None, None, 99999.0)], ok_svc))
    assert res is None and tester.node_metadata[node]["reason"] == "Location not allowed (RU)"
    check_svc.assert_not_awaited()

    # Location mode runs service checks after GeoIP consensus passes and skips when GeoIP fails.
    good_loc = {
        "source": "geoip", "status": "ok", "country": "DE", "score": 1.0, "votes": 3, "total": 3,
        "counts": {"DE": 3}, "tested_families": ["ipv4"], "ip_leak": False,
        "families": {"ipv4": {"country": "DE", "score": 1.0, "votes": 3, "total": 3, "counts": {"DE": 3}}},
    }
    bad_loc = {
        "source": "geoip", "status": "ok", "country": "RU", "score": 1.0, "votes": 3, "total": 3,
        "counts": {"RU": 3}, "tested_families": ["ipv4"], "ip_leak": False,
        "families": {"ipv4": {"country": "RU", "score": 1.0, "votes": 3, "total": 3, "counts": {"RU": 3}}},
    }

    async def run_location(loc, service_res):
        tester = NodeTester({"routing": {"enabled": True}, "required_services": ["openai"]}, total_nodes=1)
        runner = AsyncMock(proxy_url="http://127.0.0.1:23456", port=23456)
        with patch("nodesieve.core.tester.CoreRunner", return_value=_Ctx(runner)), \
                patch.object(tester, "_fetch_ip", new=AsyncMock(return_value=("203.0.113.10", "DE", 15.0))), \
                patch.object(tester, "fetch_location", new=AsyncMock(return_value=loc)), \
                patch.object(tester, "check_services", new=AsyncMock(return_value=service_res)) as check_svc, \
                patch("nodesieve.core.tester.GeolocationService.get_country_name", new=AsyncMock(return_value="Germany")):
            res = await tester.test_node_full(1, node)
        return res, tester, check_svc

    res, tester, check_svc = asyncio.run(run_location(good_loc, bad_svc))
    assert res is None
    assert tester.node_metadata[node]["dropped"] is True
    assert tester.node_metadata[node]["location"] == good_loc
    assert tester.node_metadata[node]["reason"] == "Service unavailable: openai (region blocked)"
    check_svc.assert_awaited_once_with(23456, ["openai"])

    res, tester, check_svc = asyncio.run(run_location(bad_loc, ok_svc))
    assert res is None
    check_svc.assert_not_awaited()


def test_check_services_routes_through_node_listener_with_shared_cache():
    tester = NodeTester({"required_services": ["gemini"]}, total_nodes=1)
    with patch("nodesieve.core.tester.probe_services", new=AsyncMock(return_value={"ok": True, "failed": [], "results": {}})) as probe_:
        asyncio.run(tester.check_services(23456, ["gemini"]))
    probe_.assert_awaited_once_with("http://127.0.0.1:23456", ["gemini"], region_cache=tester._gemini_region_cache)
