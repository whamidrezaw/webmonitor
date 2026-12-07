"""v3.1.0 Phase D tests: Auto-AI Curated Posting tri-state, Fail-Safe matrix, non-blocking outbox, and UI/Bot persistence."""
from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import aiohttp

from webmonitor.ai_gemini import AiResult
from webmonitor.bot import AdminBot
from webmonitor.config import parse_config
from webmonitor.engine import Monitor, watch_fingerprint
from webmonitor.extract import Snapshot
from webmonitor.miniapp import make_admin_token, miniapp_secret
from webmonitor.notifier import NotifyError, TelegramNotifier


class _DummyTg:
    def __init__(self) -> None:
        self.texts: list[tuple[str, str, object]] = []
        self.edits: list[tuple[str, int, str, object]] = []
        self.acks: list[str] = []

    async def send_text(self, chat_id, text, reply_markup=None, **kwargs):
        self.texts.append((str(chat_id), text, reply_markup))
        return {"message_id": 1}

    async def edit_text(self, chat_id, message_id, text, reply_markup=None, **kwargs):
        self.edits.append((str(chat_id), message_id, text, reply_markup))
        return True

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


def _fake_result(url: str):
    return SimpleNamespace(final_url=url, engine="http", etag="", last_modified="", text="ok")


def _make_snap(lines: list[str], title: str = "Page"):
    return Snapshot(lines=lines, links={}, title=title, headings=[], anchors={})


class PhaseDAutoCurateTests(unittest.IsolatedAsyncioTestCase):
    BOT_TOKEN = "999999:TEST_PHASED_V31_SECRET"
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
        self.store.save_user_ai_config(
            self.USER_A, self.secret,
            api_key="AIzaSyD_AliceAutoCurateKey_111122223333",
            auto_curate_enabled=True,
        )
        self.store.save_user_ai_config(
            self.USER_B, self.secret,
            api_key="AIzaSyD_BobAutoCurateKey_444455556666",
            auto_curate_enabled=False,
        )
        self.ch_a = self.store.upsert_user_channel(self.USER_A, "-100777111222", title="Alice Channel")
        self.ch_b = self.store.upsert_user_channel(self.USER_B, "-100777333444", title="Bob Channel")

        self.site_a = self.mon.registry.add(
            {"id": "site_a", "name": "Embassy A", "url": "https://a.example.com", "interval_seconds": 300, "ai_auto_curate": "inherit"},
            owner_id=self.USER_A,
            target_chat_id="-100777111222",
        )
        self.site_b = self.mon.registry.add(
            {"id": "site_b", "name": "Embassy B", "url": "https://b.example.com", "interval_seconds": 300, "ai_auto_curate": "inherit"},
            owner_id=self.USER_B,
        )
        self.client = aiohttp.ClientSession()

    async def asyncTearDown(self):
        await self.client.close()
        await self.mon.close()
        self._tmpdir.cleanup()

    def _seed_baseline(self, watch, lines: list[str]):
        snap = _make_snap(lines, title=watch.label)
        self.store.record_page(
            watch.id, watch.url, kind="page", digest=snap.digest,
            snapshot=snap.to_json(), title=snap.title, engine="http",
            fingerprint=watch_fingerprint(watch),
        )
        return self.store.get_page(watch.id, watch.url)

    # 1. Tri-state logic (inherit / on / off) + never on non-change events
    def test_should_auto_curate_tristate_and_non_change_guard(self):
        # Global ON + inherit -> True
        ok, _, _ = self.mon._should_auto_curate(self.site_a.watch, kind="change", owner_id=self.USER_A)
        self.assertTrue(ok)
        # Non-change kinds -> False
        for bad_kind in ("error", "recovered", "system", "challenge", "first_check", "info"):
            ok_k, _, _ = self.mon._should_auto_curate(self.site_a.watch, kind=bad_kind, owner_id=self.USER_A)
            self.assertFalse(ok_k, f"Should not curate kind={bad_kind}")

        # Global ON + site off -> False
        self.site_a.watch.ai_auto_curate = "off"
        self.assertFalse(self.mon._should_auto_curate(self.site_a.watch, kind="change", owner_id=self.USER_A)[0])

        # Global OFF + site inherit -> False; Global OFF + site on -> True
        self.assertFalse(self.mon._should_auto_curate(self.site_b.watch, kind="change", owner_id=self.USER_B)[0])
        self.site_b.watch.ai_auto_curate = "on"
        self.assertTrue(self.mon._should_auto_curate(self.site_b.watch, kind="change", owner_id=self.USER_B)[0])

    # 2. Successful Auto-AI posting (>4096 chunks, raw diff preserved, saved to ai_analyses)
    async def test_auto_curate_success_chunks_preserves_raw_and_saves_cache(self):
        w = self.site_a.watch
        prev = self._seed_baseline(w, ["نوبت بسته است"])
        new_snap = _make_snap(["نوبت باز شد برای ماه آینده"], title="Embassy A")

        big_html = "\n".join(f"• <b>نکته {i}</b>: جزئیات کامل نوبت سفارت برای تست تکه‌بندی" for i in range(110))
        fake_ai = AiResult(ok=True, markdown="خلاصه", telegram_html=big_html, model="gemini-2.5-flash")

        with patch("webmonitor.ai_gemini.analyze_event", new_callable=AsyncMock, return_value=fake_ai):
            out = await self.mon._apply_snapshot(w, w.url, prev, new_snap, _fake_result(w.url))
        self.assertIn("CHANGE detected", out)

        evs = self.store.recent_events(watch_id=w.id, limit=1, owner_id=self.USER_A)
        self.assertEqual(len(evs), 1)
        payload = json.loads(evs[0]["payload"])
        # Raw diff blocks preserved in events!
        self.assertTrue(payload.get("blocks"))
        self.assertGreaterEqual(len(payload.get("ai_curated_chunks") or []), 2)

        # Saved in ai_analyses for instant MiniApp/Bot view & download
        cached = self.store.get_latest_ai_analysis(self.USER_A, "event", str(evs[0]["id"]))
        self.assertIsNotNone(cached)
        self.assertEqual(cached["model"], "gemini-2.5-flash")

        # Deliver to Alice's channel (non-console routing) and verify multi-chunk delivery
        self.mon.chat_ids = [self.SUPER_UID]
        sent: list[tuple[str, str]] = []

        async def fake_send_part(cid, part, silent, markup=None):
            sent.append((str(cid), part[1]))

        orig_notifier = self.mon.notifier
        tg_notifier = TelegramNotifier(self.mon.config.telegram)
        tg_notifier.send_part = fake_send_part
        self.mon.notifier = tg_notifier
        try:
            ok_deliv = await self.mon._deliver([evs[0]], w)
        finally:
            self.mon.notifier = orig_notifier
        self.assertTrue(ok_deliv)
        self.assertGreaterEqual(len(sent), 2)
        sent_cids = {cid for cid, _ in sent}
        self.assertIn("-100777111222", sent_cids)
        self.assertTrue(sent_cids.issubset({self.USER_A, "-100777111222"}))
        self.assertIn("نکته 0", sent[0][1])

    # 3. Fail-Safe matrix (no key, allow_ai=0, 429, 401, Timeout -> standard alert still delivered!)
    async def test_fail_safe_matrix_delivers_standard_alert_on_all_errors(self):
        w = self.site_a.watch
        cases = [
            ("quota_429", AiResult(ok=False, error="rate limit 429", error_code="quota")),
            ("auth_401", AiResult(ok=False, error="invalid key 401", error_code="auth")),
            ("timeout", asyncio.TimeoutError()),
        ]
        for idx, (name, outcome) in enumerate(cases):
            prev = self._seed_baseline(w, [f"old line {idx}"])
            new_snap = _make_snap([f"new line {idx} {name}"], title="Embassy A")
            if isinstance(outcome, Exception):
                mock_ctx = patch("webmonitor.ai_gemini.analyze_event", new_callable=AsyncMock, side_effect=outcome)
            else:
                mock_ctx = patch("webmonitor.ai_gemini.analyze_event", new_callable=AsyncMock, return_value=outcome)
            with mock_ctx:
                await self.mon._apply_snapshot(w, w.url, prev, new_snap, _fake_result(w.url))
            evs = self.store.recent_events(watch_id=w.id, limit=1, owner_id=self.USER_A)
            payload = json.loads(evs[0]["payload"])
            self.assertNotIn("ai_curated_chunks", payload, f"Case {name} should fall back to standard payload")
            self.assertTrue(payload.get("blocks"), f"Case {name} must preserve standard diff blocks")

        # allow_ai=0 -> standard alert without calling Gemini
        self.store.update_user(self.USER_A, allow_ai=False)
        prev = self._seed_baseline(w, ["before allow_ai=0"])
        new_snap = _make_snap(["after allow_ai=0"], title="Embassy A")
        with patch("webmonitor.ai_gemini.analyze_event", new_callable=AsyncMock) as mock_ai:
            await self.mon._apply_snapshot(w, w.url, prev, new_snap, _fake_result(w.url))
            mock_ai.assert_not_awaited()

    # 4. Non-blocking User B delivery & zero duplicate Gemini call on Telegram retry
    async def test_non_blocking_other_user_and_no_gemini_retry_on_telegram_retry(self):
        wa, wb = self.site_a.watch, self.site_b.watch
        prev_a = self._seed_baseline(wa, ["A old"])
        prev_b = self._seed_baseline(wb, ["B old"])
        snap_a = _make_snap(["A new"], title="Embassy A")
        snap_b = _make_snap(["B new"], title="Embassy B")

        gate = asyncio.Event()

        async def slow_ai(*args, **kwargs):
            await gate.wait()
            return AiResult(ok=True, markdown="AI A", telegram_html="<b>AI A</b>", model="gemini-2.5-flash")

        with patch("webmonitor.ai_gemini.analyze_event", new_callable=AsyncMock, side_effect=slow_ai) as mock_ai:
            task_a = asyncio.create_task(self.mon._apply_snapshot(wa, wa.url, prev_a, snap_a, _fake_result(wa.url)))
            # While User A is blocked in Gemini, User B finishes and delivers immediately!
            await self.mon._apply_snapshot(wb, wb.url, prev_b, snap_b, _fake_result(wb.url))
            evs_b = self.store.recent_events(watch_id=wb.id, limit=1, owner_id=self.USER_B)
            self.assertEqual(len(evs_b), 1)
            self.assertFalse(task_a.done())

            # Unblock User A
            gate.set()
            await task_a
            self.assertEqual(mock_ai.await_count, 1)

            # Simulate Telegram retry on User A's event -> Gemini is NOT called again!
            ev_a = self.store.recent_events(watch_id=wa.id, limit=1, owner_id=self.USER_A)[0]
            attempts = {"n": 0}

            async def flaky_send_part(cid, part, silent, markup=None):
                attempts["n"] += 1
                if attempts["n"] == 1:
                    raise NotifyError("429 retry")

            self.mon.notifier.send_part = flaky_send_part
            self.assertFalse(await self.mon._deliver([ev_a], wa))
            self.assertTrue(await self.mon._deliver([ev_a], wa))
            self.assertEqual(mock_ai.await_count, 1)  # still 1!

    # 5. MiniApp API & Bot eai:{key} persistence + callback_data <= 64 bytes
    async def test_miniapp_and_bot_ai_auto_curate_persistence(self):
        hdr_a = {"X-Admin-Token": make_admin_token(self.secret, self.USER_A), "Origin": self.base}
        async with self.client.post(
            f"{self.base}/api/app/site/{self.site_a.key}/update",
            headers=hdr_a,
            json={"ai_auto_curate": "off"},
        ) as r:
            self.assertEqual(r.status, 200)
        async with self.client.get(f"{self.base}/api/app/site/{self.site_a.key}", headers=hdr_a) as r:
            detail = await r.json()
            self.assertEqual(detail["site"]["ai_auto_curate"], "off")

        # Bot cycle eai:{key}: off -> inherit -> on
        bot = AdminBot(self.mon)
        bot.tg = _DummyTg()
        await bot.handle_update(_cb(self.USER_A, f"eai:{self.site_a.key}"))
        self.assertEqual(self.mon.registry.get(key=self.site_a.key, owner_id=self.USER_A).watch.ai_auto_curate, "inherit")
        await bot.handle_update(_cb(self.USER_A, f"eai:{self.site_a.key}"))
        self.assertEqual(self.mon.registry.get(key=self.site_a.key, owner_id=self.USER_A).watch.ai_auto_curate, "on")

        for _, _, _, mk in bot.tg.edits:
            if isinstance(mk, dict):
                for row in mk.get("inline_keyboard", []):
                    for btn in row:
                        cb = btn.get("callback_data", "")
                        self.assertLessEqual(len(cb.encode("utf-8")), 64)


if __name__ == "__main__":
    unittest.main()
