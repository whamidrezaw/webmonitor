"""v3.1.0 Phase C tests: On-Demand AI analysis, ai_analyses cache/prune/cleanup, anti-IDOR, streaming truncation, channel publish, and Bot UI."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import aiohttp

from webmonitor.ai_gemini import AiResult, AiUserConfig, analyze_site_snapshot
from webmonitor.bot import AdminBot
from webmonitor.config import parse_config
from webmonitor.engine import Monitor
from webmonitor.miniapp import make_admin_token, make_download_token, miniapp_secret
from webmonitor.storage import Store


class _DummyTg:
    def __init__(self) -> None:
        self.texts: list[tuple[str, str, object]] = []
        self.edits: list[tuple[str, int, str, object]] = []
        self.docs: list[tuple[str, str, bytes]] = []
        self.acks: list[str] = []

    async def send_text(self, chat_id, text, reply_markup=None, **kwargs):
        self.texts.append((str(chat_id), text, reply_markup))
        return {"message_id": 1}

    async def edit_text(self, chat_id, message_id, text, reply_markup=None, **kwargs):
        self.edits.append((str(chat_id), message_id, text, reply_markup))
        return True

    async def send_document(self, chat_id, filename, data, caption="", **kwargs):
        self.docs.append((str(chat_id), filename, data))
        return {"message_id": 2}

    async def answer_callback(self, callback_id, text="", show_alert=False):
        self.acks.append(text)
        return True

    async def call(self, method, params=None):
        return True


def _cb(uid: str, data: str) -> dict:
    return {
        "callback_query": {
            "id": "cb1",
            "from": {"id": int(uid), "first_name": "Tester"},
            "message": {"message_id": 42, "chat": {"id": int(uid), "type": "private"}},
            "data": data,
        }
    }


class PhaseCCacheAndStreamingTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self._tmp.name) / "monitor.db")

    def tearDown(self):
        self.store.close()
        self._tmp.cleanup()

    # 1. Cache auto-pruning at 50 + isolated cleanup in clear_all_cache_and_history & factory_reset_panel
    def test_ai_analyses_prune_50_and_isolated_cleanup(self):
        for i in range(55):
            self.store.save_ai_analysis(
                "1001", "event", str(i), fingerprint=f"fp{i}",
                title=f"T{i}", model="gemini-2.5-flash", markdown=f"md{i}", telegram_html=f"<b>md{i}</b>",
                max_keep=50,
            )
        cnt_a = self.store.conn.execute("SELECT COUNT(*) FROM ai_analyses WHERE owner_id = '1001'").fetchone()[0]
        self.assertEqual(cnt_a, 50)

        # Add one analysis for User B
        row_b = self.store.save_ai_analysis(
            "2002", "event", "99", fingerprint="fpb",
            title="Bob", model="gemini-2.5-flash", markdown="bob", telegram_html="bob",
        )
        # Anti-IDOR at Store layer
        self.assertIsNone(self.store.get_ai_analysis(row_b["id"], owner_id="1001"))
        self.assertIsNotNone(self.store.get_ai_analysis(row_b["id"], owner_id="2002"))

        # clear_all_cache_and_history wipes User A's ai_analyses but leaves User B intact
        self.store.clear_all_cache_and_history(owner_id="1001")
        self.assertEqual(self.store.conn.execute("SELECT COUNT(*) FROM ai_analyses WHERE owner_id = '1001'").fetchone()[0], 0)
        self.assertEqual(self.store.conn.execute("SELECT COUNT(*) FROM ai_analyses WHERE owner_id = '2002'").fetchone()[0], 1)

        # factory_reset_panel wipes User B's ai_analyses
        self.store.factory_reset_panel(owner_id="2002")
        self.assertEqual(self.store.conn.execute("SELECT COUNT(*) FROM ai_analyses WHERE owner_id = '2002'").fetchone()[0], 0)

    # 3. Streaming site analysis stops at MAX_SITE_INPUT_CHARS and reports pages_included / pages_total
    async def test_analyze_site_snapshot_streams_and_truncates(self):
        big_text = "خط طولانی محتوای سایت برای تست برش هوشمند.\n" * 400  # ~17KB per page
        pages = [(f"https://example.com/p{i}", f"Page {i}", big_text, float(i)) for i in range(10)]
        watch = SimpleNamespace(id="w1", label="Big Site", url="https://example.com", page_url="https://example.com")
        cfg = AiUserConfig(api_key="AIzaSyD_StreamTestKey1234567890", model="gemini-2.5-flash")

        with patch("webmonitor.ai_gemini.call_gemini", new_callable=AsyncMock) as mock_call:
            mock_call.return_value = AiResult(ok=True, markdown="ok", telegram_html="ok", model="gemini-2.5-flash")
            res = await analyze_site_snapshot(None, cfg, watch=watch, pages_iter=iter(pages), total_pages=10)
            self.assertTrue(res.ok)
            self.assertTrue(res.truncated)
            self.assertGreaterEqual(res.pages_included, 1)
            self.assertLess(res.pages_included, 10)
            self.assertEqual(res.pages_total, 10)


class PhaseCMiniAppAndBotTests(unittest.IsolatedAsyncioTestCase):
    BOT_TOKEN = "999999:TEST_PHASEC_V31_SECRET"
    SUPER_UID = "1001"
    USER_A = "2001"
    USER_B = "2002"

    async def asyncSetUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        root = Path(self._tmpdir.name)
        cfg = parse_config(
            {
                "data_dir": str(root / "data"),
                "challenge_port": 0,
                "telegram": {
                    "token": self.BOT_TOKEN,
                    "chat_ids": [self.SUPER_UID],
                    "admin_ids": [self.SUPER_UID],
                },
                "watches": [],
            },
            root / "monitor-config.json",
        )
        self.mon = Monitor(cfg, dry_run=True)
        await self.mon.start()
        self.store = self.mon.store
        self.port = self.mon.challenge._site._server.sockets[0].getsockname()[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.secret = miniapp_secret(self.store)

        self.store.upsert_user(self.SUPER_UID, role="superadmin", status="active", plan="superadmin", name="Admin")
        self.store.upsert_user(self.USER_A, role="user", status="active", plan="free", name="Alice")
        self.store.upsert_user(self.USER_B, role="user", status="active", plan="free", name="Bob")
        self.store.save_user_ai_config(self.USER_A, self.secret, api_key="AIzaSyD_AliceKey_1111222233334444")
        self.store.save_user_ai_config(self.USER_B, self.secret, api_key="AIzaSyD_BobKey_5555666677778888")

        self.site_a = self.mon.registry.add(
            {"id": "site_a", "name": "Site A", "url": "https://a.example.com", "interval_seconds": 300},
            owner_id=self.USER_A,
        )
        self.site_b = self.mon.registry.add(
            {"id": "site_b", "name": "Site B", "url": "https://b.example.com", "interval_seconds": 300},
            owner_id=self.USER_B,
        )
        self.store.record_page(self.site_a.id, "https://a.example.com", title="Home A", digest="d1", snapshot="محتوای صفحه الف")
        self.store.record_page(self.site_b.id, "https://b.example.com", title="Home B", digest="d2", snapshot="محتوای صفحه ب")
        self.ev_a = self.store.add_event(
            self.site_a.id, "https://a.example.com", "change", "تغییر الف",
            {"header": "<b>تغییر الف</b>", "blocks": ["خط جدید الف"]}, owner_id=self.USER_A,
        )
        self.ev_b = self.store.add_event(
            self.site_b.id, "https://b.example.com", "change", "تغییر ب",
            {"header": "<b>تغییر ب</b>", "blocks": ["خط جدید ب"]}, owner_id=self.USER_B,
        )
        self.ch_a = self.store.upsert_user_channel(self.USER_A, "-100111222333", title="Alice Chan")
        self.ch_b = self.store.upsert_user_channel(self.USER_B, "-100444555666", title="Bob Chan")
        self.client = aiohttp.ClientSession()

    async def asyncTearDown(self):
        await self.client.close()
        await self.mon.close()
        self._tmpdir.cleanup()

    def _hdr(self, uid: str) -> dict[str, str]:
        return {"X-Admin-Token": make_admin_token(self.secret, uid), "Origin": self.base}

    # 2 & 4. Full Anti-IDOR matrix, caching/force_refresh, downloads, and channel publish chunking + fallback
    async def test_miniapp_ondemand_ai_cache_anti_idor_download_and_publish(self):
        hdr_a = self._hdr(self.USER_A)
        hdr_b = self._hdr(self.USER_B)

        big_md = "\n".join(f"- **بند {i}**: توضیح مفصل تغییر سایت برای تست تکه‌بندی تلگرام" for i in range(110))
        fake_res = AiResult(
            ok=True, markdown=big_md,
            telegram_html="\n".join(f"• <b>بند {i}</b>: توضیح مفصل تغییر سایت برای تست تکه‌بندی تلگرام" for i in range(110)),
            model="gemini-2.5-flash", elapsed_s=0.5,
        )

        # 1. Analyze own event -> fresh (cached=False), second call -> cached=True, force_refresh -> cached=False
        with patch("webmonitor.miniapp.analyze_event", new_callable=AsyncMock, return_value=fake_res) as mock_ev:
            async with self.client.post(f"{self.base}/api/app/ai/analyze-event/{self.ev_a}", headers=hdr_a, json={}) as r1:
                self.assertEqual(r1.status, 200)
                an1 = (await r1.json())["analysis"]
                self.assertFalse(an1["cached"])
            async with self.client.post(f"{self.base}/api/app/ai/analyze-event/{self.ev_a}", headers=hdr_a, json={}) as r2:
                self.assertEqual(r2.status, 200)
                an2 = (await r2.json())["analysis"]
                self.assertTrue(an2["cached"])
                self.assertEqual(an2["id"], an1["id"])
            self.assertEqual(mock_ev.await_count, 1)

            async with self.client.post(f"{self.base}/api/app/ai/analyze-event/{self.ev_a}", headers=hdr_a, json={"force_refresh": True}) as r3:
                self.assertEqual(r3.status, 200)
                an3 = (await r3.json())["analysis"]
                self.assertFalse(an3["cached"])
            self.assertEqual(mock_ev.await_count, 2)
            aid_a = an3["id"]

        # 2. Download HTML and MD via signed owner-bound token
        async with self.client.get(f"{self.base}{an3['download_html_url']}") as r_html:
            self.assertEqual(r_html.status, 200)
            self.assertIn("dir=\"rtl\"", await r_html.text())
        async with self.client.get(f"{self.base}{an3['download_md_url']}") as r_md:
            self.assertEqual(r_md.status, 200)
            self.assertIn("**بند 0**", await r_md.text())

        # 3. Anti-IDOR matrix: User B CANNOT analyze User A's event/site, download, send-file, or publish Alice's analysis
        async with self.client.post(f"{self.base}/api/app/ai/analyze-event/{self.ev_a}", headers=hdr_b, json={}) as r:
            self.assertEqual(r.status, 404)
        async with self.client.post(f"{self.base}/api/app/ai/analyze-site/{self.site_a.key}", headers=hdr_b, json={}) as r:
            self.assertEqual(r.status, 404)
        forged_tok = make_download_token(self.secret, self.USER_B, f"ai_analysis:{aid_a}:html")
        async with self.client.get(f"{self.base}/api/app/ai/analyses/{aid_a}/download?format=html&t={forged_tok}") as r:
            self.assertEqual(r.status, 404)
        async with self.client.post(f"{self.base}/api/app/ai/analyses/{aid_a}/send-file", headers=hdr_b, json={"format": "html"}) as r:
            self.assertEqual(r.status, 404)
        async with self.client.post(f"{self.base}/api/app/ai/analyses/{aid_a}/publish", headers=hdr_b, json={"target": "self"}) as r:
            self.assertEqual(r.status, 404)

        # User A CANNOT publish to User B's channel (403)
        async with self.client.post(f"{self.base}/api/app/ai/analyses/{aid_a}/publish", headers=hdr_a, json={"target": "-100444555666"}) as r:
            self.assertEqual(r.status, 403)

        # 4. Publish to User A's own channel -> chunks > 4096 + fallback plain text on 400 parse entities
        sent_calls: list[tuple] = []
        fail_first = {"done": False}

        async def fake_send_text(cid, txt, **kw):
            if not fail_first["done"] and kw.get("parse_mode", "HTML") is not None:
                fail_first["done"] = True
                raise RuntimeError("Bad Request: 400 can't parse entities")
            sent_calls.append((cid, txt, kw.get("parse_mode", "HTML")))
            return True

        self.mon.notifier.send_text = fake_send_text
        async with self.client.post(f"{self.base}/api/app/ai/analyses/{aid_a}/publish", headers=hdr_a, json={"target": "-100111222333"}) as r_pub:
            self.assertEqual(r_pub.status, 200)
            pub = await r_pub.json()
            self.assertGreaterEqual(pub["chunks_sent"], 2)
        self.assertGreaterEqual(len(sent_calls), 2)
        self.assertTrue(all(cid == "-100111222333" for cid, _, _ in sent_calls))
        # First chunk retried with parse_mode=None after 400 parse entities
        self.assertIsNone(sent_calls[0][2])

    # 5. Bot On-Demand AI (aie, ais, aidh, aidm, aipm, aip) + callback_data <= 64 bytes
    async def test_bot_ondemand_ai_download_publish_and_callback_sizes(self):
        bot = AdminBot(self.mon)
        bot.tg = _DummyTg()
        fake_res = AiResult(
            ok=True, markdown="## خلاصه\n- تغییر مهم", telegram_html="<b>خلاصه</b>\n• تغییر مهم",
            model="gemini-2.5-flash", pages_included=1, pages_total=1,
        )

        with patch("webmonitor.ai_gemini.analyze_site_snapshot", new_callable=AsyncMock, return_value=fake_res):
            await bot.handle_update(_cb(self.USER_A, f"ais:{self.site_a.key}"))
        self.assertTrue(any("تغییر مهم" in txt for _, txt, _ in bot.tg.texts))

        saved = self.store.get_latest_ai_analysis(self.USER_A, "site", self.site_a.id)
        self.assertIsNotNone(saved)
        aid = saved["id"]

        # Download HTML & MD via bot
        await bot.handle_update(_cb(self.USER_A, f"aidh:{aid}"))
        await bot.handle_update(_cb(self.USER_A, f"aidm:{aid}"))
        self.assertEqual([fn for _, fn, _ in bot.tg.docs], [f"ai-report-{aid}.html", f"ai-report-{aid}.md"])

        # Channel picker + publish to Alice's channel
        await bot.handle_update(_cb(self.USER_A, f"aipm:{aid}"))
        await bot.handle_update(_cb(self.USER_A, f"aip:{aid}:{self.ch_a['id']}"))
        self.assertTrue(any(cid == "-100111222333" and "تغییر مهم" in txt for cid, txt, _ in bot.tg.texts))

        # Verify all callback_data <= 64 UTF-8 bytes
        for _, _, mk in bot.tg.texts:
            if isinstance(mk, dict):
                for row in mk.get("inline_keyboard", []):
                    for btn in row:
                        cb = btn.get("callback_data", "")
                        self.assertLessEqual(len(cb.encode("utf-8")), 64)
        for _, _, _, mk in bot.tg.edits:
            if isinstance(mk, dict):
                for row in mk.get("inline_keyboard", []):
                    for btn in row:
                        cb = btn.get("callback_data", "")
                        self.assertLessEqual(len(cb.encode("utf-8")), 64)


if __name__ == "__main__":
    unittest.main()
