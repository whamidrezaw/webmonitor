"""v3.1.2 Wave 1 regression tests for all 8 forensic audit fixes (ISSUE-01..06, 10, 11)."""
from __future__ import annotations

import asyncio
import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import aiohttp

import webmonitor
from webmonitor.ai_gemini import (
    MAX_AUTO_CURATE_INPUT_CHARS,
    AiUserConfig,
    analyze_event,
    call_gemini,
)
from webmonitor.config import parse_config
from webmonitor.engine import Monitor
from webmonitor.extract import is_crawler_trap_url
from webmonitor.health import build_health
from webmonitor.miniapp import MiniApp, make_admin_token, miniapp_secret
from webmonitor.notifier import (
    TelegramNotifier,
    build_parts,
    ensure_balanced_telegram_html,
)
from webmonitor.storage import Store


class _FakeGeminiResp:
    def __init__(self, status: int, body: dict | str):
        self.status = status
        self._body = body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def text(self):
        return self._body if isinstance(self._body, str) else json.dumps(self._body)

    async def json(self, content_type=None):
        return json.loads(self._body) if isinstance(self._body, str) else self._body


class V312AuditHardeningTests(unittest.IsolatedAsyncioTestCase):
    BOT_TOKEN = "777777:TEST_V312_AUDIT_HARDENING_SECRET"
    ADMIN_UID = "1001"

    async def asyncSetUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self._tmpdir.name)
        cfg = parse_config(
            {
                "data_dir": str(self.root / "data"),
                "challenge_port": 0,
                "telegram": {
                    "token": self.BOT_TOKEN,
                    "chat_ids": [self.ADMIN_UID],
                    "admin_ids": [self.ADMIN_UID],
                },
                "watches": [],
            },
            self.root / "monitor-config.json",
        )
        self.mon = Monitor(cfg, dry_run=True)
        await self.mon.start()
        self.store = self.mon.store
        self.port = self.mon.challenge._site._server.sockets[0].getsockname()[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.secret = miniapp_secret(self.store)
        self.store.upsert_user(self.ADMIN_UID, role="superadmin", status="active", plan="superadmin", name="Admin")
        self.site = self.mon.registry.add(
            {
                "id": "demo_crawl",
                "name": "Demo Crawl",
                "url": "https://portal.example.org/news",
                "interval_seconds": 300,
                "crawl": {"enabled": True, "max_pages": 50, "max_depth": 2},
            },
            owner_id=self.ADMIN_UID,
        )
        self.client = aiohttp.ClientSession()

    async def asyncTearDown(self):
        await self.client.close()
        await self.mon.close()
        self._tmpdir.cleanup()

    def _headers(self) -> dict[str, str]:
        return {
            "X-Admin-Token": make_admin_token(self.secret, self.ADMIN_UID),
            "Origin": self.base,
        }

    # ISSUE-01: Non-blocking manual check avoids Nginx 504 on slow crawl sites
    async def test_issue01_manual_check_returns_202_background_when_slow(self):
        started_ev = asyncio.Event()
        release_ev = asyncio.Event()

        async def slow_check(watch):
            started_ev.set()
            await release_ev.wait()
            return "no change"

        with patch.object(MiniApp, "CHECK_SYNC_WAIT_S", 0.08), patch.object(self.mon, "check_watch", side_effect=slow_check):
            t0 = time.monotonic()
            resp = await self.client.post(f"{self.base}/api/app/site/{self.site.key}/check", headers=self._headers())
            elapsed = time.monotonic() - t0
            self.assertEqual(resp.status, 202)
            body = await resp.json()
            self.assertTrue(body["ok"])
            self.assertTrue(body["background"])
            self.assertTrue(body["started"])
            self.assertLess(elapsed, 2.0)
            await asyncio.wait_for(started_ev.wait(), timeout=1.0)
            release_ev.set()
            await asyncio.sleep(0.05)

    # ISSUE-02: Per-chat_id pacing (3.2s channels, 1.0s private) without cross-chat blocking
    async def test_issue02_per_chat_pacing_and_no_cross_chat_blocking(self):
        tg_cfg = SimpleNamespace(token="123:abc", api_base="https://api.telegram.org", proxy=None)
        notifier = TelegramNotifier(tg_cfg)
        self.assertGreaterEqual(notifier.channel_min_interval, 3.2)
        self.assertGreaterEqual(notifier.private_min_interval, 1.0)

        # Scale intervals via retry_delay for fast deterministic timing test
        notifier.retry_delay = 0.05  # channel => 0.16s, private => 0.05s
        sent_times: list[tuple[str, float]] = []

        async def fake_call(method, payload=None, **kwargs):
            sent_times.append((str(payload["chat_id"]), time.monotonic()))
            return {"message_id": 1}

        notifier.call = fake_call

        t_start = time.monotonic()
        # Send 2 messages to channel A and concurrently 1 message to private user B
        async def send_chan_twice():
            await notifier.send_text("-100111222333", "msg 1")
            await notifier.send_text("-100111222333", "msg 2")

        async def send_private_once():
            await asyncio.sleep(0.02)
            await notifier.send_text("999001", "private hello")

        await asyncio.gather(send_chan_twice(), send_private_once())
        chan_ts = [t for cid, t in sent_times if cid == "-100111222333"]
        priv_ts = [t for cid, t in sent_times if cid == "999001"]
        self.assertEqual(len(chan_ts), 2)
        self.assertEqual(len(priv_ts), 1)
        # Channel messages spaced by at least ~0.14s (0.16s nominal)
        self.assertGreaterEqual(chan_ts[1] - chan_ts[0], 0.13)
        # Private chat was NOT blocked behind channel A's second message
        self.assertLess(priv_ts[0] - t_start, 0.12)

    # ISSUE-03: Gemini 1x retry ONLY on 502/503/504 (never on 429) + compact auto-curate input cap
    async def test_issue03_gemini_503_single_retry_no_429_retry_and_compact_cap(self):
        cfg = AiUserConfig(api_key="AIzaSyD_TestKey_1234567890", model="gemini-2.5-flash")
        self.assertEqual(MAX_AUTO_CURATE_INPUT_CHARS, 14_000)

        # 503 then 200 -> succeeds on retry 1
        seq_503 = [
            _FakeGeminiResp(503, {"error": {"message": "overloaded"}}),
            _FakeGeminiResp(200, {"candidates": [{"content": {"parts": [{"text": "خلاصه موفق"}]}}]}),
        ]
        calls_503 = 0

        class _Sess503:
            def post(self, *a, **kw):
                nonlocal calls_503
                calls_503 += 1
                return seq_503[calls_503 - 1]

        res_ok = await call_gemini(_Sess503(), cfg, system_text="sys", user_content="hi", transient_retry_delay_s=0.0)
        self.assertTrue(res_ok.ok)
        self.assertEqual(calls_503, 2)

        # 429 -> NEVER retried (exactly 1 attempt)
        calls_429 = 0

        class _Sess429:
            def post(self, *a, **kw):
                nonlocal calls_429
                calls_429 += 1
                return _FakeGeminiResp(429, {"error": {"message": "quota"}})

        res_429 = await call_gemini(_Sess429(), cfg, system_text="sys", user_content="hi", transient_retry_delay_s=0.0)
        self.assertFalse(res_429.ok)
        self.assertEqual(res_429.error_code, "quota")
        self.assertEqual(calls_429, 1)

        # analyze_event respects custom max_input_chars (14_000 for auto-curate)
        captured_user_text = ""

        async def fake_call_gemini(session, c, *, system_text, user_content, **kw):
            nonlocal captured_user_text
            captured_user_text = user_content
            return SimpleNamespace(ok=True, markdown="ok", telegram_html="ok", model=c.model, truncated=kw.get("truncated", False))

        huge_payload = {"header": "H", "blocks": ["A" * 20_000]}
        with patch("webmonitor.ai_gemini.call_gemini", side_effect=fake_call_gemini):
            await analyze_event(
                None, cfg,
                event={"summary": "big", "url": "https://example.org", "payload": huge_payload},
                max_input_chars=MAX_AUTO_CURATE_INPUT_CHARS,
            )
        self.assertLessEqual(len(captured_user_text), MAX_AUTO_CURATE_INPUT_CHARS + 200)

    # ISSUE-04: record_check_ok and update_watch(consecutive_errors=0) clear stale last_error
    def test_issue04_last_error_cleared_on_recovery(self):
        wid = self.site.id
        self.store.record_check_error(wid, "HTTP 400")
        st1 = self.store.watch_state(wid)
        self.assertEqual(st1["consecutive_errors"], 1)
        self.assertEqual(st1["last_error"], "HTTP 400")

        self.store.record_check_ok(wid)
        st2 = self.store.watch_state(wid)
        self.assertEqual(st2["consecutive_errors"], 0)
        self.assertEqual(st2["last_error"], "")

        # Also test direct update_watch(consecutive_errors=0)
        self.store.record_check_error(wid, "HTTP 503")
        self.store.update_watch(wid, consecutive_errors=0)
        st3 = self.store.watch_state(wid)
        self.assertEqual(st3["consecutive_errors"], 0)
        self.assertEqual(st3["last_error"], "")

    # ISSUE-05: Generic anti-crawler-trap filter blocks nested URL traps while preserving pagination/filters
    def test_issue05_anti_crawler_trap_filter_and_pagination_preserved(self):
        traps = [
            "https://portal.example.org/barrierefreiheit-kontakt-formular?url=/news/123&pageId=999",
            "https://portal.example.org/contact?return_url=https://portal.example.org/home",
            "https://portal.example.org/login?next=/dashboard/settings",
            "https://portal.example.org/article/5?replytocom=42",
            "https://portal.example.org/article/5?share=twitter",
            "https://portal.example.org/article/5?print=1",
        ]
        for u in traps:
            self.assertTrue(is_crawler_trap_url(u), f"Expected trap: {u}")
            self.assertIsNone(self.mon._crawl_kind(self.site.watch, u))

        legit = [
            "https://portal.example.org/news?page=2",
            "https://portal.example.org/news?p=3&lang=de",
            "https://portal.example.org/news/item?id=12345",
            "https://portal.example.org/news/appointments",
        ]
        for u in legit:
            self.assertFalse(is_crawler_trap_url(u), f"Should NOT be trap: {u}")
            self.assertEqual(self.mon._crawl_kind(self.site.watch, u), "page")

    # ISSUE-06: Automatic backup pruning caps auto backups at 7 while preserving manual pre-v* backups
    def test_issue06_prune_backups_caps_auto_and_preserves_manual(self):
        bdir = self.root / "backups_test"
        bdir.mkdir(parents=True, exist_ok=True)
        for i in range(10):
            (bdir / f"monitor-20261201-0000{i:02d}-000000.db").write_bytes(b"db")
            (bdir / f"monitor-20261201-0000{i:02d}-000000.db.zip").write_bytes(b"zip")
        manual1 = bdir / "pre-v3.1.0-20261207.db"
        manual2 = bdir / "pre-v3.1.2-20261208.db"
        manual1.write_bytes(b"manual1")
        manual2.write_bytes(b"manual2")

        removed = Store.prune_backups(bdir, keep_auto=7)
        self.assertEqual(removed, 6)  # 3 .db + 3 .db.zip removed
        self.assertEqual(len(list(bdir.glob("monitor-*.db"))), 7)
        self.assertEqual(len(list(bdir.glob("monitor-*.db.zip"))), 7)
        self.assertTrue(manual1.exists())
        self.assertTrue(manual2.exists())

    # ISSUE-10: Standard HTML balancer closes unclosed tags and protects against mismatched tags
    def test_issue10_standard_html_balance_guard(self):
        fixed = ensure_balanced_telegram_html("<b>تیتر مهم\n<i>متن ناتمام")
        self.assertTrue(fixed.endswith("</i></b>"))

        mismatched = ensure_balanced_telegram_html("<b>متن <i>خراب</b></i>")
        self.assertNotIn("<b>", mismatched)
        self.assertIn("متن خراب", mismatched)

        parts = build_parts({"header": "<b>هدر باز", "blocks": ["<code>بلوک باز"]})
        for kind, content in parts:
            if kind == "text":
                self.assertEqual(content.count("<b>"), content.count("</b>"))
                self.assertEqual(content.count("<code>"), content.count("</code>"))

    # ISSUE-11: Version sync to 3.1.2 in __version__ and health()
    def test_issue11_version_synced_to_312(self):
        self.assertEqual(webmonitor.__version__, "3.1.2")
        health_report = build_health(self.mon)
        self.assertEqual(health_report["version"], "3.1.2")


if __name__ == "__main__":
    unittest.main()
