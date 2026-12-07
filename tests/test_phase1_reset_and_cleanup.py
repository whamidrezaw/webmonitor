"""Phase 1 regression tests: subpage reset wake-up, Clean Fresh Start, and Factory Reset."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path

from aiohttp import web
from aiohttp.test_utils import AioHTTPTestCase

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from webmonitor.bot import AdminBot, _Callback  # noqa: E402
from webmonitor.config import parse_config  # noqa: E402
from webmonitor.engine import Monitor  # noqa: E402
from webmonitor.fetchers import has_watch_cookies, import_watch_cookies  # noqa: E402
from webmonitor.miniapp import MiniApp, make_admin_token, miniapp_secret  # noqa: E402
from webmonitor.notifier import TelegramNotifier  # noqa: E402


class _FakeTelegram:
    def __init__(self):
        self.texts: list[tuple[str, str, dict | None]] = []
        self.edits: list[tuple[str, int, str, dict | None]] = []
        self.acks: list[tuple[str, str, bool]] = []

    async def send_text(self, chat_id: str, text: str, reply_markup: dict | None = None, **_kw):
        self.texts.append((str(chat_id), text, reply_markup))
        return {"message_id": len(self.texts)}

    async def edit_text(self, chat_id: str, message_id: int, text: str, reply_markup: dict | None = None):
        self.edits.append((str(chat_id), message_id, text, reply_markup))
        return {"message_id": message_id}

    async def answer_callback(self, query_id: str, text: str = "", alert: bool = False):
        self.acks.append((query_id, text, alert))

    async def close(self):
        return None


def _make_config(data_dir: Path, *, with_telegram: bool = False) -> object:
    raw = {
        "data_dir": str(data_dir),
        "timezone": "UTC",
        "telegram": {
            "enabled": with_telegram,
            "token": "123456:ABCDEF_0123456789_abcdefghijklmnop" if with_telegram else "",
            "chat_ids": ["-1001234567890"] if with_telegram else [],
            "admin_ids": ["111"] if with_telegram else [],
            "commands": False,
        },
        "watches": [
            {
                "id": "cfg_embassy",
                "name": "Embassy Config Watch",
                "url": "https://example.org/ir-de/",
                "type": "page",
                "interval_seconds": 300,
                "crawl": {
                    "include": [r"^https?://(www\.)?example\.org/ir-de(/|$)"],
                    "max_pages": 20,
                    "max_depth": 2,
                    "interval_seconds": 10000,
                },
            }
        ],
    }
    return parse_config(raw, data_dir)


def _seed_monitor_state(m: Monitor) -> tuple[str, str]:
    """Seed one config watch + one bot watch with pages, seen_items, events, shots, cookies, and settings."""
    m.registry.sync_from_config()
    bot_rec = m.registry.add(
        {
            "id": "bot_news",
            "name": "Bot News Watch",
            "url": "https://example.com/news",
            "type": "page",
            "interval_seconds": 300,
        },
        created_by="111",
    )
    records = m.registry.records()
    m._by_id = {r.id: r.watch for r in records if r.watch is not None}

    w1, w2 = "cfg_embassy", bot_rec.id
    for wid, url in ((w1, "https://example.org/ir-de/"), (w1, "https://example.org/ir-de/visa"), (w2, "https://example.com/news")):
        m.store.record_page(
            wid,
            url,
            digest="abc123",
            snapshot="sample text",
            title="Title",
            engine="http",
            changed=True,
            event=("change", f"Changed {url}", {"header": "Changed", "blocks": ["diff"]}, "sent"),
        )
    m.store.record_items(w1, ["item-1", "item-2"])
    m.store.update_watch(w1, last_crawl=1700000000.0, crawl_fingerprint="fp-old", last_ok=1700000000.0)
    m.store.update_watch(w2, last_ok=1700000000.0)
    m.store.touch_admin("111", "SuperAdmin")
    m.store.set_setting("miniapp_secret", "a" * 64)
    m.store.set_setting("quiet_hours", "on")
    m.store.set_setting(f"exit_ip:{w1}", "1.2.3.4")
    m.store.set_setting(f"tip:{w1}", "1")

    # Create shots & cookies on disk
    for wid in (w1, w2):
        shot_dir = m.config.data_dir / "shots" / wid
        shot_dir.mkdir(parents=True, exist_ok=True)
        (shot_dir / "latest.jpg").write_bytes(b"\xff\xd8\xff\xd9")
        import_watch_cookies(m.config.data_dir, wid, "cf_clearance=tok123", "https://example.org/ir-de/")

    m._root_links[w1] = [("Visa", "https://example.org/ir-de/visa")]
    m._root_final[w1] = "https://example.org/ir-de/"
    m._crawl_pending[w1] = {"https://example.org/ir-de/old-pending"}
    m._crawl_wake[w1] = asyncio.Event()
    m._triggers[w1] = asyncio.Event()
    m._suggestions[w1] = {"selector": "main"}
    m._drift[w1] = {"level": "high"}
    return w1, w2


class Phase1EngineResetAndCleanupTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self._tmp.name)

    async def asyncTearDown(self):
        self._tmp.cleanup()

    async def test_reset_watch_runtime_wakes_both_watch_and_crawl_and_clears_caches(self):
        cfg = _make_config(self.data_dir)
        m = Monitor(cfg, dry_run=True)
        try:
            w1, _ = _seed_monitor_state(m)
            pending_ref = m._crawl_pending[w1]
            self.assertFalse(m._triggers[w1].is_set())
            self.assertFalse(m._crawl_wake[w1].is_set())
            self.assertTrue(has_watch_cookies(self.data_dir, w1))

            await m.reset_watch_runtime(w1, clear_cookies=True, clear_shots=True)

            # DB state for w1 wiped
            self.assertEqual(m.store.page_urls(w1), set())
            self.assertEqual(m.store.watch_state(w1), {})
            self.assertEqual(m.store.get_setting(f"exit_ip:{w1}", ""), "")
            # Runtime caches cleared; pending set cleared in-place so _crawl_loop keeps same reference
            self.assertNotIn(w1, m._root_links)
            self.assertNotIn(w1, m._root_final)
            self.assertNotIn(w1, m._suggestions)
            self.assertNotIn(w1, m._drift)
            self.assertIs(m._crawl_pending[w1], pending_ref)
            self.assertEqual(pending_ref, set())
            # Cookies & shots removed
            self.assertFalse(has_watch_cookies(self.data_dir, w1))
            self.assertFalse((self.data_dir / "shots" / w1).exists())
            # BOTH watch trigger and crawl wake set!
            self.assertTrue(m._triggers[w1].is_set())
            self.assertTrue(m._crawl_wake[w1].is_set())
        finally:
            await m.close()

    async def test_queue_unknown_links_wakes_crawl_when_last_crawl_cleared(self):
        cfg = _make_config(self.data_dir)
        m = Monitor(cfg, dry_run=True)
        try:
            w1, _ = _seed_monitor_state(m)
            w = m.watch(w1)
            # Simulate just-reset watch_state (no last_crawl)
            m.store.reset_watch(w1)
            m._crawl_wake[w1].clear()

            m._queue_unknown_links(w, [("Visa", "https://example.org/ir-de/visa")])
            self.assertTrue(m._crawl_wake[w1].is_set())
        finally:
            await m.close()

    async def test_clear_all_cache_and_history_preserves_watches_and_cookies_by_default(self):
        cfg = _make_config(self.data_dir)
        m = Monitor(cfg, dry_run=True)
        try:
            w1, w2 = _seed_monitor_state(m)

            res = await m.clear_all_cache_and_history(clear_cookies=False, stagger_seconds=0.0)

            self.assertEqual(res["watches_kept"], 2)
            self.assertEqual(res["pages"], 3)
            self.assertEqual(res["events"], 3)
            self.assertEqual(res["shots_removed"], 2)
            self.assertFalse(res["cookies_cleared"])
            self.assertEqual(res["cookie_files_removed"], 0)

            # Preserved: watches, admins, miniapp_secret, global settings, cookies
            self.assertEqual(len(m.registry.records()), 2)
            self.assertEqual(m.store.admin_ids(), ["111"])
            self.assertEqual(m.store.get_setting("miniapp_secret", ""), "a" * 64)
            self.assertEqual(m.store.get_setting("quiet_hours", "off"), "on")
            self.assertTrue(has_watch_cookies(self.data_dir, w1))
            self.assertTrue(has_watch_cookies(self.data_dir, w2))

            # Wiped: pages, seen_items, watch_state, events, per-watch settings, shots, runtime caches
            self.assertEqual(m.store.page_counts(), {})
            self.assertEqual(m.store.recent_events(None, 50), [])
            self.assertEqual(m.store.all_watch_states(), {})
            self.assertEqual(m.store.get_setting(f"exit_ip:{w1}", ""), "")
            self.assertEqual(m.store.get_setting(f"tip:{w1}", ""), "")
            self.assertEqual(list((self.data_dir / "shots").iterdir()), [])
            self.assertEqual(m._root_links, {})
            self.assertEqual(m._suggestions, {})
            self.assertEqual(m._drift, {})
        finally:
            await m.close()

    async def test_clear_all_cache_and_history_clears_cookies_and_staggers_wakeup(self):
        cfg = _make_config(self.data_dir)
        m = Monitor(cfg, dry_run=True)
        try:
            w1, w2 = _seed_monitor_state(m)
            # Simulate a running monitor with active tasks that must be stopped before wipe
            m._running = True
            started_tasks = []

            async def _fake_loop():
                await asyncio.sleep(30)

            m._tasks[w1] = [asyncio.create_task(_fake_loop())]
            started_tasks.extend(m._tasks[w1])

            res = await m.clear_all_cache_and_history(clear_cookies=True, stagger_seconds=0.01)
            self.assertTrue(res["cookies_cleared"])
            self.assertGreaterEqual(res["cookie_files_removed"], 2)
            self.assertFalse(has_watch_cookies(self.data_dir, w1))
            self.assertFalse(has_watch_cookies(self.data_dir, w2))
            # Previous task was cancelled before wipe (anti-zombie-write)
            self.assertTrue(all(t.cancelled() for t in started_tasks))

            # Wait briefly for staggered wake-up task to finish
            if m._stagger_task is not None:
                await asyncio.wait_for(m._stagger_task, timeout=2.0)
            self.assertTrue(m._triggers[w1].is_set())
            self.assertTrue(m._crawl_wake[w1].is_set())
            self.assertTrue(m._triggers[w2].is_set())
        finally:
            m.stop()
            for wid in list(m._tasks):
                await m._stop_watch_tasks(wid)
            await m.close()

    async def test_factory_reset_panel_wipes_all_tombstones_config_and_preserves_admins_and_secret(self):
        cfg = _make_config(self.data_dir, with_telegram=True)
        m = Monitor(cfg, dry_run=False)
        try:
            w1, w2 = _seed_monitor_state(m)
            self.assertIsInstance(m.notifier, TelegramNotifier)
            self.assertEqual(m._targets("change"), ["-1001234567890"])

            res = await m.factory_reset_panel(disconnect_channels=True)

            self.assertEqual(res["watches"], 2)
            self.assertEqual(res["config_tombstoned"], 1)
            self.assertEqual(res["pages"], 3)
            self.assertEqual(res["events"], 3)
            self.assertEqual(res["shots_removed"], 2)
            self.assertGreaterEqual(res["cookie_files_removed"], 2)
            self.assertTrue(res["channels_disconnected"])

            # All watches & runtime state wiped
            self.assertEqual(m.registry.records(), [])
            self.assertEqual(m._by_id, {})
            self.assertEqual(m.store.page_counts(), {})
            self.assertEqual(m.store.recent_events(None, 50), [])
            self.assertFalse(has_watch_cookies(self.data_dir, w1))
            self.assertFalse(has_watch_cookies(self.data_dir, w2))

            # Preserved: admins & miniapp_secret; panel settings reset
            self.assertEqual(m.store.admin_ids(), ["111"])
            self.assertEqual(m.store.get_setting("miniapp_secret", ""), "a" * 64)
            self.assertEqual(m.store.get_setting("quiet_hours", "off"), "off")
            self.assertEqual(m.store.get_setting("channels_disconnected", "off"), "on")

            # Channel broadcast paused (falls back to admins) and reversible
            self.assertEqual(m._targets("change"), ["111"])
            m.store.set_setting("channels_disconnected", "off")
            self.assertEqual(m._targets("change"), ["-1001234567890"])

            # Simulated restart: sync_from_config() MUST NOT re-import tombstoned config watch!
            notes = m.registry.sync_from_config()
            self.assertEqual(notes, [])
            self.assertEqual(m.registry.records(), [])
        finally:
            await m.close()


class Phase1MiniAppEndpointsTests(AioHTTPTestCase):
    async def get_application(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self._tmp.name)
        cfg = _make_config(self.data_dir, with_telegram=True)
        self.monitor = Monitor(cfg, dry_run=False)
        _seed_monitor_state(self.monitor)
        self.token = make_admin_token(miniapp_secret(self.monitor.store), "111")
        app = web.Application()
        MiniApp(self.monitor).register_routes(app)
        return app

    async def tearDownAsync(self):
        await super().tearDownAsync()
        await self.monitor.close()
        self._tmp.cleanup()

    def _headers(self) -> dict[str, str]:
        return {"X-Admin-Token": self.token, "X-Requested-With": "XMLHttpRequest"}

    async def test_site_reset_cleanup_and_factory_reset_endpoints(self):
        # 1. Site reset wakes both _triggers and _crawl_wake
        rec = self.monitor.registry.get(watch_id="cfg_embassy")
        resp = await self.client.post(f"/api/app/site/{rec.key}/reset", headers=self._headers(), json={})
        self.assertEqual(resp.status, 200)
        self.assertTrue(self.monitor._triggers["cfg_embassy"].is_set())
        self.assertTrue(self.monitor._crawl_wake["cfg_embassy"].is_set())

        # 2. Cleanup cache (Mode 1) keeps watches and cookies by default
        resp = await self.client.post(
            "/api/app/cleanup-cache",
            headers=self._headers(),
            json={"clear_cookies": False},
        )
        self.assertEqual(resp.status, 200)
        body = await resp.json()
        self.assertTrue(body["ok"])
        self.assertEqual(body["watches_kept"], 2)
        self.assertFalse(body["cookies_cleared"])
        self.assertTrue(has_watch_cookies(self.data_dir, "bot_news"))

        # 3. Factory reset rejects without explicit confirm
        resp = await self.client.post("/api/app/factory-reset", headers=self._headers(), json={})
        self.assertEqual(resp.status, 400)

        # 4. Factory reset succeeds with confirm=True and preserves miniapp_secret + admins
        resp = await self.client.post(
            "/api/app/factory-reset",
            headers=self._headers(),
            json={"confirm": True, "disconnect_channels": True},
        )
        self.assertEqual(resp.status, 200)
        body = await resp.json()
        self.assertTrue(body["ok"])
        self.assertEqual(body["watches"], 2)
        self.assertEqual(self.monitor.registry.records(), [])

        # Same auth token still works because miniapp_secret & admins were preserved!
        state_resp = await self.client.get("/api/app/state", headers=self._headers())
        self.assertEqual(state_resp.status, 200)
        state = await state_resp.json()
        self.assertEqual(state["sites"], [])
        self.assertTrue(state["settings"]["channels_disconnected"])

        # Re-enable channels via settings endpoint
        st_resp = await self.client.post(
            "/api/app/settings",
            headers=self._headers(),
            json={"channels_disconnected": False},
        )
        self.assertEqual(st_resp.status, 200)
        self.assertEqual(self.monitor.store.get_setting("channels_disconnected", "off"), "off")


class Phase1BotCallbacksTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self._tmp.name)
        cfg = _make_config(self.data_dir, with_telegram=True)
        self.monitor = Monitor(cfg, dry_run=False)
        _seed_monitor_state(self.monitor)
        self.tg = _FakeTelegram()
        self.bot = AdminBot(self.monitor)
        self.bot.tg = self.tg

    async def asyncTearDown(self):
        await self.monitor.close()
        self._tmp.cleanup()

    async def _cb(self, data: str):
        cb = {
            "id": "q1",
            "from": {"id": 111, "first_name": "Admin"},
            "data": data,
            "message": {"message_id": 10, "chat": {"id": 111, "type": "private"}},
        }
        await self.bot._on_callback(cb)

    async def test_bot_cleanup_and_factory_reset_flows(self):
        # Mode 1 confirmation -> execute preserving cookies
        await self._cb("cln")
        self.assertTrue(self.tg.edits)
        self.assertIn("پاکسازی کش و تاریخچه", self.tg.edits[-1][2])

        await self._cb("clny:0")
        self.assertEqual(len(self.monitor.registry.records()), 2)
        self.assertEqual(self.monitor.store.page_counts(), {})
        self.assertTrue(has_watch_cookies(self.data_dir, "cfg_embassy"))

        # Mode 2 two-step confirmation -> execute factory reset
        await self._cb("frst")
        self.assertIn("مرحلهٔ ۱ از ۲", self.tg.edits[-1][2])
        await self._cb("frst2")
        self.assertIn("مرحلهٔ ۲ از ۲", self.tg.edits[-1][2])
        await self._cb("frsty")
        self.assertEqual(self.monitor.registry.records(), [])
        self.assertEqual(self.monitor.store.get_setting("channels_disconnected", "off"), "on")
        self.assertEqual(self.monitor.store.admin_ids(), ["111"])
        self.assertEqual(self.monitor.store.get_setting("miniapp_secret", ""), "a" * 64)


if __name__ == "__main__":
    unittest.main()
