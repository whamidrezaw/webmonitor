"""Regression tests for Wave 2B surgical fixes (SEC-004/005/006, BUG-016/017/018/019/020/021/022)."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from webmonitor import cli, miniapp_ui
from webmonitor.bot import SESSION_TTL, AdminBot, Session
from webmonitor.config import parse_config
from webmonitor.engine import Monitor
from webmonitor.logfmt import RedactingFormatter, redact_secrets
from webmonitor.notifier import NotifyError


def _make_config(tmp: Path, **overrides):
    raw = {
        "timezone": "Asia/Tehran",
        "data_dir": str(tmp / "data"),
        "watches": [],
        **overrides,
    }
    return parse_config(raw, tmp / "monitor-config.json")


class TestSec004AdminRevocation(unittest.IsolatedAsyncioTestCase):
    async def test_static_admin_immune_net_err_preserves_revoked_pruned_and_bot_none_safe(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_config(
                Path(td),
                telegram={
                    "token": "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ12345",
                    "chat_ids": ["-1001234567890"],
                    "admin_ids": ["111"],
                },
            )
            mon = Monitor(cfg, dry_run=True)
            try:
                mon.store.touch_admin("222", "ChannelAdmin")
                mon.store.touch_admin("333", "TempNetErrAdmin")

                # Case 1: bot is None (local/test mode) -> MiniApp auth works cleanly
                mon.bot = None
                self.assertTrue(mon.miniapp._is_authorized_user("111"))
                self.assertTrue(mon.miniapp._is_authorized_user("222"))

                bot = AdminBot(mon)
                mon.bot = bot

                # Case 2: static admin is ALWAYS immune
                bot.tg.call = mock.AsyncMock(return_value={"status": "left"})
                self.assertTrue(await bot.is_admin("111"))
                self.assertTrue(mon.miniapp._is_authorized_user("111"))

                # Case 3: network error fails closed for non-static admin while preserving admin in DB
                bot.tg.call = mock.AsyncMock(side_effect=NotifyError("timeout"))
                self.assertFalse(await bot.is_admin("333"))
                self.assertIn("333", mon.store.admin_ids())
                self.assertTrue(mon.miniapp._is_authorized_user("333"))

                # Case 4: definitive non-admin response prunes DB and revokes MiniApp access
                bot.tg.call = mock.AsyncMock(return_value={"status": "member"})
                self.assertFalse(await bot.is_admin("222"))
                self.assertNotIn("222", mon.store.admin_ids())
                self.assertFalse(mon.miniapp._is_authorized_user("222"))
            finally:
                await mon.close()


class TestSec005LogRedaction(unittest.TestCase):
    def test_redact_secrets_covers_socks4_and_tokens(self):
        sample = (
            "proxy=socks4://alice:supersecret@1.2.3.4:1080 "
            "socks4a://bob:pw2@5.6.7.8:1081 "
            "token=bot12345678:ABCDEFGH_1234567890abcdef"
        )
        redacted = redact_secrets(sample)
        self.assertNotIn("supersecret", redacted)
        self.assertNotIn("pw2", redacted)
        self.assertNotIn("ABCDEFGH_1234567890abcdef", redacted)
        self.assertIn("socks4://alice:<REDACTED>@1.2.3.4:1080", redacted)
        self.assertIn("socks4a://bob:<REDACTED>@5.6.7.8:1081", redacted)
        self.assertIn("<REDACTED_TOKEN>", redacted)

    def test_redacting_formatter_masks_args_and_exceptions_in_text_logs(self):
        fmt = RedactingFormatter("%(levelname)s %(message)s")
        try:
            raise RuntimeError("connect failed via socks4://user:topsecret@1.2.3.4:1080")
        except RuntimeError:
            import sys
            rec = logging.LogRecord(
                "webmonitor", logging.ERROR, __file__, 1,
                "bot token %s failed", ("987654321:SECRET_TOKEN_VALUE_1234567890",), sys.exc_info()
            )
        out = fmt.format(rec)
        self.assertNotIn("SECRET_TOKEN_VALUE_1234567890", out)
        self.assertNotIn("topsecret", out)
        self.assertIn("<REDACTED_TOKEN>", out)
        self.assertIn("<REDACTED>", out)

    def test_setup_logging_uses_redacting_formatter_for_console_and_file(self):
        with tempfile.TemporaryDirectory() as td:
            root = logging.getLogger()
            old_handlers = list(root.handlers)
            try:
                with mock.patch.dict("os.environ", {"JOURNAL_STREAM": "", "INVOCATION_ID": "", "WEBMONITOR_LOG_FORMAT": ""}):
                    cli.setup_logging(Path(td), verbose=False, to_file=True)
                text_formatters = [h.formatter for h in root.handlers if isinstance(h.formatter, RedactingFormatter)]
                self.assertEqual(len(text_formatters), 2)
                for h in list(root.handlers):
                    h.close()
            finally:
                root.handlers.clear()
                root.handlers.extend(old_handlers)


class TestBug018And022AndSec006ExportRedaction(unittest.IsolatedAsyncioTestCase):
    async def test_bot_export_and_engine_bundle_redact_proxy_and_sensitive_headers(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_config(Path(td))
            mon = Monitor(cfg, dry_run=True)
            try:
                mon.registry.add({
                    "name": "Secret Site",
                    "url": "https://example.com/private",
                    "proxy": "http://user:pw@1.2.3.4:8080",
                    "headers": {
                        "Authorization": "Bearer secret-jwt",
                        "cookie": "sid=xyz",
                        "Proxy-Authorization": "Basic abc",
                        "X-API-Key": "k-999",
                        "Accept-Language": "fa-IR",
                    },
                }, created_by="test")

                # Engine bundle
                _, bundle_bytes, count = mon._export_watches_bundle()
                self.assertEqual(count, 1)
                w_eng = json.loads(bundle_bytes.decode("utf-8"))["watches"][0]
                self.assertNotIn("proxy", w_eng)
                self.assertEqual(w_eng["headers"]["Authorization"], "REDACTED")
                self.assertEqual(w_eng["headers"]["cookie"], "REDACTED")
                self.assertEqual(w_eng["headers"]["Proxy-Authorization"], "REDACTED")
                self.assertEqual(w_eng["headers"]["X-API-Key"], "REDACTED")
                self.assertEqual(w_eng["headers"]["Accept-Language"], "fa-IR")

                # Bot /export
                bot = AdminBot(mon)
                sent_docs = []

                async def fake_send_doc(chat_id, filename, data, caption, **kwargs):
                    sent_docs.append(data)

                bot.tg.send_document = fake_send_doc  # type: ignore[method-assign]
                await bot.export("123")
                self.assertEqual(len(sent_docs), 1)
                w_bot = json.loads(sent_docs[0].decode("utf-8"))["watches"][0]
                self.assertNotIn("proxy", w_bot)
                self.assertEqual(w_bot["headers"]["Authorization"], "REDACTED")
                self.assertEqual(w_bot["headers"]["Accept-Language"], "fa-IR")
            finally:
                await mon.close()

    def test_cli_redacted_config_redacts_watch_and_default_headers_and_package_sh_excludes_live_config(self):
        with tempfile.TemporaryDirectory() as td:
            cfg_file = Path(td) / "monitor-config.json"
            cfg_file.write_text(json.dumps({
                "defaults": {
                    "proxy": "http://u:p@1.2.3.4:8080",
                    "headers": {"X-Api-Key": "def-key", "User-Agent": "Custom"},
                },
                "watches": [{
                    "id": "w1",
                    "url": "https://example.com",
                    "proxy": "socks5://u:p@1.2.3.4:1080",
                    "headers": {"Authorization": "Bearer 123", "Accept": "text/html"},
                }],
            }), encoding="utf-8")
            redacted = json.loads(cli._redacted_config_bytes(cfg_file).decode("utf-8"))
            self.assertIsNone(redacted["defaults"]["proxy"])
            self.assertEqual(redacted["defaults"]["headers"]["X-Api-Key"], "REDACTED")
            self.assertEqual(redacted["defaults"]["headers"]["User-Agent"], "Custom")
            self.assertIsNone(redacted["watches"][0]["proxy"])
            self.assertEqual(redacted["watches"][0]["headers"]["Authorization"], "REDACTED")
            self.assertEqual(redacted["watches"][0]["headers"]["Accept"], "text/html")

        sh_text = (Path(__file__).resolve().parent.parent / "deploy" / "package_full.sh").read_text(encoding="utf-8")
        self.assertIn("--exclude='monitor-config.json'", sh_text)
        self.assertIn("monitor-config.example.json", sh_text)
        self.assertNotRegex(sh_text, r"deploy\s+monitor-config\.json\b")


class TestBug016BotCachePruning(unittest.IsolatedAsyncioTestCase):
    async def test_prune_caches_drops_expired_entries_but_preserves_active_lock(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_config(Path(td))
            mon = Monitor(cfg, dry_run=True)
            try:
                bot = AdminBot(mon)
                now = time.time()
                bot._admin_cache["old"] = (False, now - 10)
                bot._admin_cache["fresh"] = (True, now + 600)
                bot._denied["old_d"] = now - 700
                bot._denied["fresh_d"] = now - 10
                bot._sessions["stale_u"] = Session(touched=now - SESSION_TTL - 5)
                bot._sessions["active_u"] = Session(touched=now)
                idle_lock = bot._lock("stale_u")
                busy_lock = bot._lock("busy_u")
                await busy_lock.acquire()
                try:
                    bot._prune_caches(now)
                    self.assertNotIn("old", bot._admin_cache)
                    self.assertIn("fresh", bot._admin_cache)
                    self.assertNotIn("old_d", bot._denied)
                    self.assertIn("fresh_d", bot._denied)
                    self.assertNotIn("stale_u", bot._sessions)
                    self.assertIn("active_u", bot._sessions)
                    self.assertNotIn("stale_u", bot._locks)
                    self.assertIs(bot._locks.get("busy_u"), busy_lock)
                    self.assertFalse(idle_lock.locked())
                finally:
                    busy_lock.release()
            finally:
                await mon.close()


class TestBug017019020021UiAndCopy(unittest.TestCase):
    def test_quiet_hours_copy_and_miniapp_polling_and_tab_preservation(self):
        bot_src = (Path(__file__).resolve().parent.parent / "webmonitor" / "bot.py").read_text(encoding="utf-8")
        ui_html = miniapp_ui.MINIAPP_HTML

        # BUG-017 & BUG-019: 23:00 to 07:00 aligned with engine.py
        self.assertIn("۲۳:۰۰ تا ۰۷:۰۰", bot_src)
        self.assertNotIn("۰۰:۰۰ تا ۰۷:۰۰", bot_src)
        self.assertIn("۲۳:۰۰ تا ۰۷:۰۰", ui_html)
        self.assertNotIn("۰۰:۰۰ تا ۰۷:۰۰", ui_html)

        # BUG-020: document.hidden guard, visibilitychange refresh, 401/403 polling stop
        self.assertIn("!document.hidden", ui_html)
        self.assertIn("visibilitychange", ui_html)
        self.assertIn("err.status === 401 || err.status === 403", ui_html)
        self.assertIn("clearInterval(pollTimer)", ui_html)

        # BUG-021: keepTab=true in saveSiteName, saveSiteUrl, applySelectedPreset
        for fn_name in ("saveSiteName", "saveSiteUrl", "applySelectedPreset"):
            m = re.search(rf"async function {fn_name}\([\s\S]*?\n\}}", ui_html)
            self.assertIsNotNone(m, f"{fn_name} not found")
            assert m is not None
            self.assertIn("openSite(currentSiteData.site.key, true)", m.group(0))


if __name__ == "__main__":
    unittest.main()
