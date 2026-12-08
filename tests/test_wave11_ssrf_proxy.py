"""Wave 1.1 security tests: NAT64/DNS netguard, tenant domain proxy SSRF, Impersonate/Browser SSRF, proxy secret redaction."""

from __future__ import annotations

import os
import socket
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

os.environ.setdefault("WEBMONITOR_SKIP_BROWSER", "1")

from webmonitor import netguard  # noqa: E402
from webmonitor.config import ConfigError, Proxy, Watch, load_config  # noqa: E402
from webmonitor.engine import Monitor  # noqa: E402
from webmonitor.fetchers import BrowserFetcher, FetchError, ImpersonateFetcher  # noqa: E402
from webmonitor.tenants import QuotaError, TenantUser, validate_tenant_proxy  # noqa: E402


def _addrinfo(ip: str):
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    return [(fam, socket.SOCK_STREAM, 6, "", (ip, 0))]


class NetguardAndConfigTests(unittest.TestCase):
    def test_nat64_ips_are_blocked(self):
        self.assertFalse(netguard.is_public_ip("64:ff9b::127.0.0.1"))
        self.assertFalse(netguard.is_public_ip("64:ff9b::169.254.169.254"))
        self.assertFalse(netguard.is_public_ip("64:ff9b:1::10.0.0.1"))
        self.assertTrue(netguard.is_public_ip("93.184.216.34"))

    def test_proxy_parse_redacts_credentials_in_config_error(self):
        with self.assertRaises(ConfigError) as ctx1:
            Proxy.parse("http://alice:TopSecretPass99@1.2.3.4:badport", "watches[0].proxy")
        msg1 = str(ctx1.exception)
        self.assertNotIn("TopSecretPass99", msg1)
        self.assertNotIn("alice", msg1)
        self.assertIn("***@", msg1)

        with self.assertRaises(ConfigError) as ctx2:
            Proxy.parse({"server": "not-valid-scheme://", "username": "bob", "password": "HiddenPassword!"}, "proxy")
        msg2 = str(ctx2.exception)
        self.assertNotIn("HiddenPassword!", msg2)
        self.assertNotIn("bob", msg2)


class NetguardAsyncAndTenantProxyTests(unittest.IsolatedAsyncioTestCase):
    async def test_resolve_public_ips_separates_dns_oserror_from_unsafe_target(self):
        loop = MagicMock()
        loop.getaddrinfo = AsyncMock(side_effect=OSError("temporary DNS failure"))
        with patch("webmonitor.netguard.asyncio.get_running_loop", return_value=loop):
            with self.assertRaises(OSError):
                await netguard.resolve_public_ips("cdn.example.com")
            self.assertFalse(await netguard.is_public_host_strict("cdn.example.com"))

        loop.getaddrinfo = AsyncMock(return_value=_addrinfo("64:ff9b::127.0.0.1"))
        with patch("webmonitor.netguard.asyncio.get_running_loop", return_value=loop):
            with self.assertRaises(netguard.UnsafeTarget):
                await netguard.resolve_public_ips("nat64.example.com")
            self.assertFalse(await netguard.is_public_host_strict("nat64.example.com"))

        # IPv4 must be ordered before IPv6 for dual-stack targets
        loop.getaddrinfo = AsyncMock(return_value=_addrinfo("2606:4700::6810:85e5") + _addrinfo("93.184.216.34"))
        with patch("webmonitor.netguard.asyncio.get_running_loop", return_value=loop):
            ips = await netguard.resolve_public_ips("dual.example.com")
            self.assertEqual(ips, ["93.184.216.34", "2606:4700::6810:85e5"])

    async def test_tenant_domain_proxy_ssrf_blocked_on_register_and_fetch(self):
        tenant = TenantUser(
            user_id="2001",
            role="user",
            plan="pro",
            status="active",
            allow_proxy=True,
        )
        superadmin = TenantUser(
            user_id="1001",
            role="superadmin",
            plan="pro",
            status="active",
            allow_proxy=True,
        )
        for bad_ip in ("127.0.0.1", "169.254.169.254"):
            loop = MagicMock()
            loop.getaddrinfo = AsyncMock(return_value=_addrinfo(bad_ip))
            with patch("webmonitor.netguard.asyncio.get_running_loop", return_value=loop):
                with self.assertRaises(QuotaError):
                    await validate_tenant_proxy(tenant, "http://127.0.0.1.nip.io:8080")
                # Superadmins retain access to local/internal proxies (e.g. WARP)
                await validate_tenant_proxy(superadmin, "http://127.0.0.1.nip.io:8080")

        # Also blocked pre-connect in Monitor._fetch_parse
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "monitor-config.json"
            cfg_path.write_text('{"watches": []}', encoding="utf-8")
            cfg = load_config(cfg_path)
            cfg.data_dir = Path(tmp) / "data"
            mon = Monitor(cfg)
            try:
                w = Watch(
                    id="w_proxy",
                    name="ProxyTest",
                    url="https://example.com",
                    proxy=Proxy("http://127.0.0.1.nip.io:8080"),
                )
                loop = MagicMock()
                loop.getaddrinfo = AsyncMock(return_value=_addrinfo("169.254.169.254"))
                with patch("webmonitor.netguard.asyncio.get_running_loop", return_value=loop), \
                     patch.object(mon, "_is_superadmin_watch", return_value=False):
                    with self.assertRaises(FetchError) as ctx:
                        await mon._fetch_parse(w, w.url, lambda *a, **kw: None)
                    self.assertEqual(ctx.exception.kind, "unsafe")
                    with self.assertRaises(FetchError) as ctx_s:
                        await mon.screenshot(w)
                    self.assertEqual(ctx_s.exception.kind, "unsafe")
                    with self.assertRaises(FetchError) as ctx_d:
                        await mon.diagnose(w.url, base=w)
                    self.assertEqual(ctx_d.exception.kind, "unsafe")
            finally:
                mon.store.close()


class FetcherSsrfPinningTests(unittest.IsolatedAsyncioTestCase):
    async def test_impersonate_fetcher_pins_public_ip_and_blocks_private_before_connect(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "monitor-config.json"
            cfg_path.write_text('{"watches": []}', encoding="utf-8")
            cfg = load_config(cfg_path)
            cfg.data_dir = Path(tmp) / "data"
            fetcher = ImpersonateFetcher(cfg)
            if not fetcher.available:
                self.skipTest("curl_cffi not installed")
            watch = Watch(id="imp1", name="Imp", url="https://example.com/page")

            # 1) DNS failure -> retryable FetchError("network"), not "unsafe"
            with patch("webmonitor.fetchers.is_public_host", new=AsyncMock(return_value=True)), \
                 patch("webmonitor.fetchers.resolve_public_ips", new=AsyncMock(side_effect=OSError("dns down"))):
                with self.assertRaises(FetchError) as ctx:
                    await fetcher.fetch(watch.url, watch)
                self.assertEqual(ctx.exception.kind, "network")

            # 2) Rebind to 127.0.0.1 -> FetchError("unsafe") before session.request is called
            with patch("webmonitor.fetchers.is_public_host", new=AsyncMock(return_value=True)), \
                 patch("webmonitor.fetchers.resolve_public_ips", new=AsyncMock(side_effect=netguard.UnsafeTarget("rebound"))):
                with self.assertRaises(FetchError) as ctx:
                    await fetcher.fetch(watch.url, watch)
                self.assertEqual(ctx.exception.kind, "unsafe")

            # 3) Dual-stack -> IPv4 first + bracketed IPv6 in CurlOpt.RESOLVE, plus cookie preservation
            watch = Watch(id="imp1", name="Imp", url="https://example.com/page", persist_session=True)
            captured_curl_opts = []
            fake_resp = MagicMock()
            fake_resp.status_code = 200
            fake_resp.url = watch.url
            fake_resp.headers = {"content-type": "text/html"}
            fake_resp.primary_ip = "93.184.216.34"
            fake_resp.aclose = AsyncMock()

            async def _aiter(chunk_size=65536):
                yield b"<html>ok</html>"

            fake_resp.aiter_content = _aiter

            class _FakePinnedSession:
                def __init__(self, **kwargs):
                    captured_curl_opts.append(kwargs.get("curl_options"))
                    self.cookies = {}

                async def request(self, *args, **kwargs):
                    self.cookies["session_id"] = "xyz123"
                    return fake_resp

                async def close(self):
                    pass

            with patch("webmonitor.fetchers.is_public_host", new=AsyncMock(return_value=True)), \
                 patch("webmonitor.fetchers.resolve_public_ips",
                       new=AsyncMock(return_value=["93.184.216.34", "2606:4700::1"])), \
                 patch("curl_cffi.requests.AsyncSession", _FakePinnedSession):
                res = await fetcher.fetch(watch.url, watch)
            self.assertEqual(res.status, 200)
            self.assertTrue(captured_curl_opts)
            from curl_cffi import CurlOpt
            self.assertEqual(
                captured_curl_opts[0],
                {CurlOpt.RESOLVE: ["example.com:443:93.184.216.34,[2606:4700::1]"]},
            )
            cookie_file = cfg.data_dir / "sessions-impersonate" / "imp1.json"
            self.assertTrue(cookie_file.exists())
            self.assertIn("xyz123", cookie_file.read_text(encoding="utf-8"))

            # 4) IPv6-only target -> bracketed [ipv6]
            captured_curl_opts.clear()
            fake_resp.primary_ip = "2606:4700::1"
            with patch("webmonitor.fetchers.is_public_host", new=AsyncMock(return_value=True)), \
                 patch("webmonitor.fetchers.resolve_public_ips", new=AsyncMock(return_value=["2606:4700::1"])), \
                 patch("curl_cffi.requests.AsyncSession", _FakePinnedSession):
                await fetcher.fetch(watch.url, watch)
            self.assertEqual(captured_curl_opts[0], {CurlOpt.RESOLVE: ["example.com:443:[2606:4700::1]"]})

    async def test_browser_route_guard_fail_closed_and_verify_main_response(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "monitor-config.json"
            cfg_path.write_text('{"watches": []}', encoding="utf-8")
            cfg = load_config(cfg_path)
            cfg.data_dir = Path(tmp) / "data"
            bf = BrowserFetcher(cfg)

            handlers = []

            class _FakeContext:
                async def route(self, pattern, fn):
                    handlers.append(fn)

            page = SimpleNamespace(main_frame=object(), url="https://example.com/")
            unsafe_box: list[str] = []
            await bf._install_route_guard(_FakeContext(), page, strict=True, block_resources=False, unsafe_box=unsafe_box)
            handler = handlers[0]

            # DNS OSError must abort fail-closed with "failed"
            route = MagicMock()
            route.request = SimpleNamespace(url="https://cdn.example.com/app.js", resource_type="script",
                                            frame=object(), is_navigation_request=lambda: False)
            route.abort = AsyncMock()
            route.continue_ = AsyncMock()
            with patch("webmonitor.fetchers.ensure_public_browser_url", new=AsyncMock()), \
                 patch("webmonitor.fetchers.resolve_public_ips", new=AsyncMock(side_effect=OSError("dns timeout"))):
                await handler(route)
            route.abort.assert_awaited_once_with("failed")
            route.continue_.assert_not_awaited()

            # _verify_main_response: IPC error/cache must not false-positive UnsafeTarget, but non-public IP must
            watch = Watch(id="b1", name="B", url="https://example.com/")
            ipc_err_main = SimpleNamespace(server_addr=AsyncMock(side_effect=RuntimeError("cdp error")))
            with patch("webmonitor.fetchers.ensure_public_browser_url", new=AsyncMock()):
                await bf._verify_main_response(ipc_err_main, page, watch, strict=True)
                await bf._verify_main_response(None, SimpleNamespace(url="about:blank"), watch, strict=True)

            bad_ip_main = SimpleNamespace(server_addr=AsyncMock(return_value={"ipAddress": "127.0.0.1"}))
            with patch("webmonitor.fetchers.ensure_public_browser_url", new=AsyncMock()):
                with self.assertRaises(netguard.UnsafeTarget):
                    await bf._verify_main_response(bad_ip_main, page, watch, strict=True)

            # open_challenge must verify main response server_addr() via _verify_main_response
            fake_ctx = MagicMock()
            fake_ctx.new_page = AsyncMock(return_value=page)
            fake_ctx.close = AsyncMock()
            fake_browser = MagicMock()
            fake_browser.new_context = AsyncMock(return_value=fake_ctx)
            bad_main = SimpleNamespace(server_addr=AsyncMock(return_value={"ipAddress": "127.0.0.1"}))
            with patch.object(bf, "_ensure", new=AsyncMock(return_value=fake_browser)), \
                 patch.object(bf, "_install_route_guard", new=AsyncMock()), \
                 patch("webmonitor.fetchers.is_public_host", new=AsyncMock(return_value=True)), \
                 patch("webmonitor.fetchers.ensure_public_browser_url", new=AsyncMock()), \
                 patch("webmonitor.fetchers.ChallengeBrowser.goto_and_settle", new=AsyncMock(return_value=bad_main)):
                with self.assertRaises(FetchError) as ctx_ch:
                    await bf.open_challenge(watch.url, watch)
                self.assertEqual(ctx_ch.exception.kind, "unsafe")


if __name__ == "__main__":
    unittest.main()
