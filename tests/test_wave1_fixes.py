"""Regression tests for Wave 1 surgical P1 fixes:
PROD-001, BUG-003, BUG-007, BUG-011, BUG-013, SEC-003, BUG-014, XSS-001.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from webmonitor.bot import AdminBot, Draft, _Callback
from webmonitor.challenge import ChallengeManager
from webmonitor.config import TelegramConfig, parse_config
from webmonitor.engine import Monitor
from webmonitor.miniapp import MiniApp
from webmonitor.miniapp_ui import MINIAPP_HTML
from webmonitor.notifier import TelegramApiError, TelegramNotifier, utf16_len


def _make_config(tmp: Path, *, token: str = "123456:ABCDEF1234567890abcdef1234", chats=None):
    return parse_config(
        {
            "data_dir": str(tmp),
            "telegram": {"token": token, "chat_ids": chats or ["-100111", "-100222"], "commands": False},
            "challenge_port": 0,
            "watches": [
                {"id": "site1", "name": "Site <One> & Co", "url": "https://example.com/page?a=1&b=2"},
            ],
        },
        tmp / "monitor-config.json",
    )


class TestProd001CaptionAndFallback(unittest.IsolatedAsyncioTestCase):
    def test_shot_caption_never_slices_inside_anchor_tag(self):
        watch = SimpleNamespace(label="MediaMarkt DE")
        # Construct an HTML header > 950 chars ending with an <a href="..."> jump link (exact prod failure shape)
        filler = "📌 بخش‌های درگیر: " + ("بخش آزمایشی طولانی · " * 38)
        anchor = '🔗 <a href="https://www.mediamarkt.de/de/product/some-long-slug-12345.html#section">پرش به بخش «section»</a>'
        header = f"🔔 <b>تغییر در «MediaMarkt DE»</b>\n🕒 ۱۴۰۵/۰۹/۱۵\n{filler}\n{anchor}"
        caption = Monitor._shot_caption(watch, {"header": header})
        self.assertLessEqual(utf16_len(caption), 1024)
        self.assertEqual(caption.count("<a "), caption.count("</a>"))
        self.assertEqual(caption.count("<b>"), caption.count("</b>"))

    async def test_send_photo_falls_back_to_plain_caption_on_parse_error(self):
        notifier = TelegramNotifier(TelegramConfig(token="123456:ABCDEF1234567890abcdef1234", chat_ids=["1"]))
        calls = []

        async def fake_call(method, payload=None, *, files=None, timeout=30):
            calls.append((method, dict(payload or {})))
            if len(calls) == 1:
                raise TelegramApiError(400, "Bad Request: can't parse entities: Can't find end tag corresponding to start tag \"a\"")
            return {"message_id": 1}

        notifier.call = fake_call
        await notifier.send_photo("1", "shot.jpg", b"JPG", '<b>Broken</b> <a href="https://example.com">unclosed')
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0][0], "sendPhoto")
        self.assertEqual(calls[0][1].get("parse_mode"), "HTML")
        self.assertEqual(calls[1][0], "sendPhoto")
        self.assertNotIn("parse_mode", calls[1][1])
        self.assertIn("Broken", calls[1][1]["caption"])

    async def test_send_photo_keeps_document_fallback_for_dimension_errors(self):
        notifier = TelegramNotifier(TelegramConfig(token="123456:ABCDEF1234567890abcdef1234", chat_ids=["1"]))
        calls = []

        async def fake_call(method, payload=None, *, files=None, timeout=30):
            calls.append((method, dict(payload or {})))
            if method == "sendPhoto":
                raise TelegramApiError(400, "Bad Request: PHOTO_INVALID_DIMENSIONS")
            return {"message_id": 2}

        notifier.call = fake_call
        await notifier.send_photo("1", "shot.jpg", b"JPG", "<b>Tall image</b>")
        self.assertEqual([m for m, _ in calls], ["sendPhoto", "sendDocument"])

    async def test_send_document_falls_back_to_plain_caption_on_parse_error(self):
        notifier = TelegramNotifier(TelegramConfig(token="123456:ABCDEF1234567890abcdef1234", chat_ids=["1"]))
        calls = []

        async def fake_call(method, payload=None, *, files=None, timeout=30):
            calls.append((method, dict(payload or {})))
            if len(calls) == 1:
                raise TelegramApiError(400, "Bad Request: can't parse entities: Unclosed start tag at byte offset 10")
            return {"message_id": 3}

        notifier.call = fake_call
        await notifier.send_document("1", "r.html", b"<html></html>", "<b>Unclosed")
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[1][0], "sendDocument")
        self.assertNotIn("parse_mode", calls[1][1])


class TestBug003ChallengeExpiryCleanup(unittest.IsolatedAsyncioTestCase):
    async def test_get_on_expired_session_invokes_cancel_fn_and_resolves_watcher(self):
        mgr = ChallengeManager(ttl_seconds=0.01)
        sess = mgr.create(watch_id="w1", watch_label="Site 1", url="https://example.com")
        cancelled = []

        async def cancel_fn():
            cancelled.append(True)

        sess.cancel_fn = cancel_fn
        fut = mgr.await_result(sess.token)
        await asyncio.sleep(0.03)
        # Calling get() on an expired session must return None AND schedule cancel() (never silently drop)
        self.assertIsNone(mgr.get(sess.token))
        await asyncio.sleep(0.02)
        self.assertEqual(cancelled, [True])
        self.assertTrue(fut.done())
        self.assertEqual(fut.result(), ("cancelled", None))
        self.assertEqual(mgr.count(), 0)


class TestBug007DeliveredSomewhere(unittest.IsolatedAsyncioTestCase):
    async def test_screenshot_only_all_shot_targets_failed_not_marked_sent(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_config(Path(td), chats=["-100111", "-100222"])
            m = Monitor(cfg)
            m.store.touch_admin("999", "Admin")
            digest = m._save_shot("site1", b"\xff\xd8\xff\xd9")
            payload = {
                "header": "<b>Change</b>",
                "blocks": ["line"],
                "deliver_mode": "screenshot",
                "screenshot_audience": "admins",
                "shots": [{"digest": digest, "filename": "site1.jpg"}],
            }
            ev_id = m.store.add_event("site1", "https://example.com", "change", "sum", payload)
            row = m.store.get_event(ev_id)
            m.notifier.send_photo = AsyncMock(side_effect=TelegramApiError(403, "Forbidden: bot was blocked by the user"))
            w = cfg.watches[0]
            try:
                ok = await m._deliver([row], w)
                self.assertFalse(ok)
                updated = m.store.get_event(ev_id)
                self.assertNotEqual(updated["status"], "sent")
            finally:
                m.store.close()


class TestBug011NoTokenInStartupLog(unittest.IsolatedAsyncioTestCase):
    async def test_startup_does_not_log_miniapp_admin_token(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_config(Path(td))
            m = Monitor(cfg, dry_run=True)
            records = []

            class Cap(logging.Handler):
                def emit(self, record):
                    records.append(record.getMessage())

            handler = Cap()
            logger = logging.getLogger("webmonitor")
            logger.addHandler(handler)
            try:
                await m.start()
            finally:
                logger.removeHandler(handler)
                await m.close()
            self.assertFalse(any("#t=" in msg for msg in records), f"Token leaked in startup logs: {records}")


class TestBug013MiniAppScreenshotCaptionEscaping(unittest.IsolatedAsyncioTestCase):
    async def test_miniapp_screenshot_caption_escapes_html(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_config(Path(td))
            m = Monitor(cfg)
            m.registry.sync_from_config()
            m.store.touch_admin("555", "Admin")
            rec = m.registry.records()[0]
            digest = m._save_shot(rec.id, b"\xff\xd8\xff\xd9")
            sent = []

            async def fake_send_photo(chat_id, filename, data, caption):
                sent.append((chat_id, caption))

            m.notifier.send_photo = fake_send_photo
            app = MiniApp(m)
            req = MagicMock()
            req.method = "POST"
            req.headers = {}
            req.match_info = {"key": str(rec.key)}
            req.text = AsyncMock(return_value=json.dumps({"digest": digest, "send_to_chat": True}))
            app._require_auth = MagicMock(return_value=None)
            app._authenticate = MagicMock(return_value=(True, "555"))
            try:
                resp = await app.handle_site_screenshot(req)
                self.assertEqual(resp.status, 200)
                self.assertEqual(len(sent), 1)
                self.assertIn("Site &lt;One&gt; &amp; Co", sent[0][1])
                self.assertIn("a=1&amp;b=2", sent[0][1])
            finally:
                m.store.close()


class TestSec003AndBug014BotHardening(unittest.IsolatedAsyncioTestCase):
    async def test_bot_receive_import_blocks_private_urls_and_enforces_200_cap(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_config(Path(td))
            m = Monitor(cfg)
            bot = AdminBot(m)
            sent_texts = []
            bot.tg.send_text = AsyncMock(side_effect=lambda cid, txt, **kw: sent_texts.append(txt))

            # 1) >200 watches rejected
            big_bundle = json.dumps({"watches": [{"url": f"https://example.com/{i}"} for i in range(201)]}).encode()
            bot.tg.download_file = AsyncMock(return_value=big_bundle)
            await bot._receive_import("1", "1", {"file_name": "watches.json", "file_id": "f1"})
            self.assertTrue(any("۲۰۰" in t for t in sent_texts))

            # 2) Private URLs rejected, public URL accepted
            sent_texts.clear()
            mixed = json.dumps({
                "watches": [
                    {"url": "http://127.0.0.1:8899/health"},
                    {"url": "http://169.254.169.254/latest/meta-data/"},
                    {"url": "https://example.com/ok", "link": "http://127.0.0.1/secret"},
                    {"url": "https://example.com/public"},
                ]
            }).encode()
            bot.tg.download_file = AsyncMock(return_value=mixed)
            with patch("webmonitor.bot.is_public_host", new=AsyncMock(side_effect=lambda h: h == "example.com")):
                await bot._receive_import("1", "1", {"file_name": "watches.json", "file_id": "f2"})
            pending = bot._session("1").pending_import
            self.assertEqual(len(pending), 1)
            self.assertEqual(pending[0]["url"], "https://example.com/public")
            m.store.close()

    async def test_bot_choose_feed_blocks_private_url(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_config(Path(td))
            m = Monitor(cfg)
            bot = AdminBot(m)
            bot._show_options = AsyncMock()
            m.http.fetch = AsyncMock()
            draft = Draft(
                input_url="https://example.com",
                analysis=SimpleNamespace(final_url="https://example.com", protected=False),
                choices=[],
                name="Ex",
                interval=120,
            )
            with patch("webmonitor.bot.is_public_host", new=AsyncMock(return_value=False)):
                await bot._choose("1", draft, {"type": "feed", "url": "http://127.0.0.1:8899/rss.xml"})
            m.http.fetch.assert_not_called()
            bot._show_options.assert_awaited_once()
            m.store.close()

    async def test_malformed_callback_args_do_not_crash(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_config(Path(td))
            m = Monitor(cfg)
            bot = AdminBot(m)
            bot.tg.answer_callback = AsyncMock()
            bot.tg.send_text = AsyncMock()
            ctx = _Callback(bot.tg, "q1")
            for payload in ("ei:1", "ei:1:notanint", "ef:1", "eb:1", "im"):
                await bot._handle_callback(ctx, "1", None, "1", payload)
            # Also test _draft_action with malformed ai args
            bot._session("1").draft = Draft(
                input_url="https://example.com",
                analysis=SimpleNamespace(final_url="https://example.com"),
                choices=[],
                name="Ex",
                interval=120,
                choice={"type": "page"},
            )
            await bot._draft_action(ctx, "1", None, "1", "ai", [])
            await bot._draft_action(ctx, "1", None, "1", "ai", ["bad"])
            m.store.close()


class TestXss001MiniAppSanitization(unittest.TestCase):
    def test_sanitizers_and_safe_href_wired_in_miniapp_ui(self):
        self.assertIn("function safeHref(u)", MINIAPP_HTML)
        self.assertIn("function safeImageDataUrl(u)", MINIAPP_HTML)
        self.assertIn("function sanitizeTelegramHtml(raw)", MINIAPP_HTML)
        # Ensure all 4 raw HTML diff slots use sanitizeTelegramHtml
        self.assertNotIn("<div>${ev.header_html}</div>", MINIAPP_HTML)
        self.assertNotIn('<div class="diff-block">${ev.header_html}</div>', MINIAPP_HTML)
        self.assertIn("sanitizeTelegramHtml(ev.header_html)", MINIAPP_HTML)
        self.assertIn("sanitizeTelegramHtml(formatDiffHtml(b))", MINIAPP_HTML)
        # Ensure image_data_url uses safeImageDataUrl
        self.assertIn('src="${safeImageDataUrl(res.image_data_url)}"', MINIAPP_HTML)
        # Ensure no raw escHtml in href attributes for dynamic URLs
        self.assertEqual(len(re.findall(r'href="\$\{escHtml\((?:ev\.url|s\.page_url|p\.url)\)\}"', MINIAPP_HTML)), 0)
        self.assertGreaterEqual(MINIAPP_HTML.count("safeHref("), 5)


if __name__ == "__main__":
    unittest.main()
