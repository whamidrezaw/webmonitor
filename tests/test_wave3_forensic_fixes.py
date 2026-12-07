"""Regression tests for Wave 3 forensic & click-wiring fixes (NEW-001, NEW-002, CLICK-001..007)."""

from __future__ import annotations

import asyncio
import re
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from webmonitor import miniapp_ui
from webmonitor.bot import AdminBot, _Callback
from webmonitor.config import CrawlConfig, Watch, parse_config
from webmonitor.engine import Monitor
from webmonitor.fetchers import FetchError, HttpFetcher


def _make_config(tmp: Path):
    return parse_config(
        {
            "timezone": "Asia/Tehran",
            "data_dir": str(tmp / "data"),
            "watches": [],
        },
        tmp / "monitor-config.json",
    )


class TestNew001CrawlBackoffAndStop(unittest.IsolatedAsyncioTestCase):
    async def test_crawl_loop_backs_off_on_skip_and_stops_immediately_on_shutdown(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_config(Path(td))
            mon = Monitor(cfg, dry_run=True)
            try:
                w = Watch(
                    id="blocked_site",
                    url="https://example.com/",
                    interval_seconds=60,
                    crawl=CrawlConfig(interval_seconds=900, max_pages=10, max_depth=1),
                )
                mon._crawl_wake[w.id] = asyncio.Event()
                mon._crawl_pending[w.id] = set()

                crawl_calls = 0
                observed_sleeps: list[float] = []

                async def fake_crawl(watch):
                    nonlocal crawl_calls
                    crawl_calls += 1
                    return "crawl skipped (start page failed)"

                real_sleep_or_stop = mon._sleep_or_stop

                async def spy_sleep_or_stop(seconds: float) -> bool:
                    observed_sleeps.append(seconds)
                    if len(observed_sleeps) == 1:
                        # Skip initial 10-20s startup delay quickly
                        return False
                    # On backoff wait (225s), trigger stop() after 0.05s and verify immediate exit!
                    asyncio.get_running_loop().call_later(0.05, mon.stop)
                    return await real_sleep_or_stop(seconds)

                mon.crawl = fake_crawl  # type: ignore[method-assign]
                mon._sleep_or_stop = spy_sleep_or_stop  # type: ignore[method-assign]

                t0 = time.monotonic()
                await asyncio.wait_for(mon._crawl_loop(w), timeout=2.0)
                elapsed = time.monotonic() - t0

                self.assertEqual(crawl_calls, 1)
                self.assertEqual(len(observed_sleeps), 2)
                self.assertGreaterEqual(observed_sleeps[1], 60.0)
                self.assertLessEqual(observed_sleeps[1], 300.0)
                self.assertLess(elapsed, 1.0)
            finally:
                await mon.close()


class TestNew002SocksProxyErrorMapping(unittest.IsolatedAsyncioTestCase):
    async def test_proxy_error_and_proxy_timeout_convert_to_fetch_error(self):
        class ProxyError(Exception):
            pass

        class ProxyTimeoutError(Exception):
            pass

        with tempfile.TemporaryDirectory() as td:
            cfg = _make_config(Path(td))
            hf = HttpFetcher(cfg)
            w = Watch(id="w1", url="http://127.0.0.1:8080/test", timeout_seconds=15)

            class FailingSession:
                def __init__(self, exc):
                    self.exc = exc

                def request(self, *args, **kwargs):
                    raise self.exc

            hf._session = FailingSession(ProxyError("Host unreachable"))  # type: ignore[assignment]
            with self.assertRaises(FetchError) as cm1:
                await hf.fetch(w.url, w)
            self.assertEqual(cm1.exception.kind, "network")
            self.assertIn("Host unreachable", str(cm1.exception))

            hf._session = FailingSession(ProxyTimeoutError("SOCKS timeout"))  # type: ignore[assignment]
            with self.assertRaises(FetchError) as cm2:
                await hf.fetch(w.url, w)
            self.assertEqual(cm2.exception.kind, "timeout")


class TestClick004And006BotCallbacksAndHelp(unittest.IsolatedAsyncioTestCase):
    async def test_unknown_callback_shows_expiry_alert_and_help_is_explicit(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_config(Path(td))
            mon = Monitor(cfg, dry_run=True)
            try:
                bot = AdminBot(mon)
                acked = []

                class DummyCtx:
                    async def ack(self, text: str = "", alert: bool = False):
                        acked.append((text, alert))

                await bot._handle_callback(DummyCtx(), "123", 1, "123", "nonexistent_btn:99")
                self.assertEqual(len(acked), 1)
                self.assertTrue(acked[0][1])
                self.assertIn("منقضی", acked[0][0])

                bot.show_help = mock.AsyncMock()  # type: ignore[method-assign]
                await bot._private_command("123", "123", bot._session("123"), "/help", "")
                bot.show_help.assert_awaited_once_with("123")
            finally:
                await mon.close()


class TestClick001002003005007MiniAppUiContracts(unittest.TestCase):
    def test_miniapp_ui_hardened_clicks_and_double_click_guards(self):
        html = miniapp_ui.MINIAPP_HTML

        # CLICK-001: askConfirm checks inTelegram + isVersionAtLeast("6.2") + try/catch fallback
        m_confirm = re.search(r"function askConfirm\([\s\S]*?\n\}", html)
        self.assertIsNotNone(m_confirm)
        assert m_confirm is not None
        self.assertIn('isVersionAtLeast("6.2")', m_confirm.group(0))
        self.assertIn("try {", m_confirm.group(0))
        self.assertIn("window.confirm(message)", m_confirm.group(0))

        # CLICK-002: downloadLiveShot uses _currentLiveShot (no inline filename injection), https check, cancel & chat fallback
        self.assertIn('onclick="downloadLiveShot(this)"', html)
        self.assertNotIn("downloadLiveShot('${escHtml(dlUrl)}'", html)
        m_shot = re.search(r"async function downloadLiveShot\([\s\S]*?\n\}", html)
        self.assertIsNotNone(m_shot)
        assert m_shot is not None
        self.assertIn('absUrl.startsWith("https://")', m_shot.group(0))
        self.assertIn("accepted === false", m_shot.group(0))
        self.assertIn("send_to_chat: true", m_shot.group(0))
        self.assertIn("finally {", m_shot.group(0))

        # CLICK-003: onWizardCityChange shows error toast & re-enables select (no silent catch)
        m_city = re.search(r"async function onWizardCityChange\([\s\S]*?\n\}", html)
        self.assertIsNotNone(m_city)
        assert m_city is not None
        self.assertNotIn("catch (_) {}", m_city.group(0))
        self.assertIn("toast(", m_city.group(0))
        self.assertIn("finally {", m_city.group(0))

        # CLICK-005: JSON import mobile fallback hint
        self.assertIn("فایل JSON را مستقیماً برای چت ربات بفرستید", html)

        # CLICK-007: saveSiteName & saveSiteUrl disable button inside try/finally
        self.assertIn('onclick="saveSiteName(this)"', html)
        self.assertIn('onclick="saveSiteUrl(this)"', html)
        for fn in ("saveSiteName", "saveSiteUrl"):
            m_fn = re.search(rf"async function {fn}\([\s\S]*?\n\}}", html)
            self.assertIsNotNone(m_fn)
            assert m_fn is not None
            self.assertIn("btn.disabled = true", m_fn.group(0))
            self.assertIn("finally {", m_fn.group(0))
            self.assertIn("btn.disabled = false", m_fn.group(0))


if __name__ == "__main__":
    unittest.main()
