"""Wave 1.4 RAM & stability tests: ChallengeManager caps, shared BrowserFetcher budget, Impersonate LRU, non-blocking uploads."""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

os.environ.setdefault("WEBMONITOR_SKIP_BROWSER", "1")

from webmonitor.bot import AdminBot  # noqa: E402
from webmonitor.challenge import MAX_CONCURRENT_SESSIONS, MAX_SESSIONS_PER_OWNER, ChallengeManager  # noqa: E402
from webmonitor.config import Watch, load_config  # noqa: E402
from webmonitor.engine import Monitor  # noqa: E402
from webmonitor.fetchers import BrowserFetcher, FetchError, HttpFetcher, ImpersonateFetcher  # noqa: E402
from webmonitor.miniapp import MiniApp, make_admin_token  # noqa: E402


class Wave14RamStabilityTests(unittest.IsolatedAsyncioTestCase):
    async def test_challenge_manager_enforces_per_owner_and_global_caps_with_clean_cancel(self):
        mgr = ChallengeManager()
        cancelled: list[str] = []

        # Create 2 sessions for owner A -> oldest evicted cleanly at MAX_SESSIONS_PER_OWNER (1)
        s1 = mgr.create(watch_id="w1", watch_label="W1", url="https://a.example", owner_id="A")
        fut1 = mgr.await_result(s1.token)

        async def _c1():
            cancelled.append(s1.token)

        s1.cancel_fn = _c1
        await mgr.make_room(owner_id="A")
        s2 = mgr.create(watch_id="w2", watch_label="W2", url="https://b.example", owner_id="A")
        self.assertEqual(len(mgr.list_active(owner_id="A")), MAX_SESSIONS_PER_OWNER)
        self.assertNotIn(s1.token, mgr._sessions)
        self.assertIn(s1.token, cancelled)
        self.assertEqual(await fut1, "cancelled")
        self.assertIn(s2.token, mgr._sessions)

        # Fill up across other owners -> total never exceeds MAX_CONCURRENT_SESSIONS (2)
        mgr.create(watch_id="w4", watch_label="W4", url="https://d.example", owner_id="B")
        mgr.create(watch_id="w5", watch_label="W5", url="https://e.example", owner_id="C")
        self.assertLessEqual(len(mgr._sessions), MAX_CONCURRENT_SESSIONS)
        await mgr.close()
        self.assertEqual(len(mgr._bg_tasks), 0)

    async def test_browser_fetcher_separates_fetch_and_aligned_challenge_semaphores(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "monitor-config.json"
            cfg_path.write_text('{"browser": {"max_pages": 1}, "watches": []}', encoding="utf-8")
            cfg = load_config(cfg_path)
            cfg.data_dir = Path(tmp) / "data"
            bf = BrowserFetcher(cfg)
            self.assertIsNot(bf._sem, bf._challenge_sem)
            self.assertEqual(bf._sem._value, 1)
            self.assertEqual(bf._challenge_sem._value, 2)

            # Holding both challenge permits blocks a 3rd open_challenge without blocking _sem
            await bf._challenge_sem.acquire()
            await bf._challenge_sem.acquire()
            try:
                self.assertFalse(bf._sem.locked())
                watch = Watch(id="w1", name="W1", url="https://93.184.216.34/")
                with self.assertRaises(FetchError) as ctx:
                    await bf.open_challenge(watch.url, watch)
                self.assertEqual(ctx.exception.kind, "browser")
            finally:
                bf._challenge_sem.release()
                bf._challenge_sem.release()

    async def test_impersonate_and_http_fetcher_lru_eviction_tracks_close_tasks(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "monitor-config.json"
            cfg_path.write_text('{"watches": []}', encoding="utf-8")
            cfg = load_config(cfg_path)
            cfg.data_dir = Path(tmp) / "data"

            imp = ImpersonateFetcher(cfg)
            if not imp.available:
                self.skipTest("curl_cffi not installed")

            closed_count = 0

            class _FakeImpSession:
                def __init__(self, **kwargs):
                    self.cookies = {}

                async def close(self):
                    nonlocal closed_count
                    closed_count += 1

            with patch("curl_cffi.requests.AsyncSession", _FakeImpSession):
                for i in range(imp._MAX_IMPERSONATE_SESSIONS + 3):
                    w = Watch(id=f"w{i}", name=f"W{i}", url="https://example.com")
                    imp._session(w, None)
            self.assertEqual(len(imp._sessions), imp._MAX_IMPERSONATE_SESSIONS)
            await asyncio.sleep(0)
            self.assertEqual(closed_count, 3)
            await imp.close()
            self.assertEqual(closed_count, 3 + imp._MAX_IMPERSONATE_SESSIONS)
            self.assertEqual(len(imp._closing_tasks), 0)

            http = HttpFetcher(cfg)
            self.assertEqual(len(http._closing_tasks), 0)
            await http.close()

    async def test_heavy_archive_upload_uses_to_thread_and_caps_concurrency(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_path = root / "monitor-config.json"
            cfg_path.write_text(
                json.dumps({
                    "telegram": {
                        "token": "123456:ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
                        "chat_ids": ["1001"],
                        "admin_ids": ["1001"],
                    },
                    "watches": [],
                }),
                encoding="utf-8",
            )
            cfg = load_config(cfg_path)
            cfg.data_dir = root / "data"
            mon = Monitor(cfg)
            try:
                rec = mon.registry.add({"id": "arch_w", "name": "Arch", "url": "https://example.com"}, owner_id="1001")

                in_flight = 0
                max_in_flight = 0

                async def _slow_doc(*args, **kwargs):
                    nonlocal in_flight, max_in_flight
                    in_flight += 1
                    max_in_flight = max(max_in_flight, in_flight)
                    await asyncio.sleep(0.05)
                    in_flight -= 1

                bot = AdminBot(mon)
                bot.tg = MagicMock()
                bot.tg.send_document = AsyncMock(side_effect=_slow_doc)
                bot.tg.send_text = AsyncMock()

                counter = 0

                def _make_fake_arch(*a, **kw):
                    nonlocal counter
                    counter += 1
                    p = root / f"dummy-{counter}.zip"
                    p.write_bytes(b"zipdata")
                    return SimpleNamespace(
                        path=p,
                        filename=p.name,
                        size_bytes=128,
                        page_count=1,
                        exported_at="now",
                    )

                with patch("webmonitor.bot.build_site_archive", side_effect=_make_fake_arch):
                    await asyncio.gather(
                        bot.send_site_archive("1001", rec.key),
                        bot.send_site_archive("1001", rec.key),
                        bot.send_site_archive("1001", rec.key),
                        bot.send_site_archive("1001", rec.key),
                    )
                self.assertLessEqual(max_in_flight, 2)
                self.assertEqual(bot.tg.send_document.await_count, 4)

                # Also verify MiniApp.handle_site_archive_send uses to_thread + _heavy_upload_sem
                from aiohttp.test_utils import make_mocked_request
                from webmonitor.miniapp import miniapp_secret

                mon.store.upsert_user("1001", username="sa", name="SA", role="superadmin", plan="superadmin", status="active")
                app = MiniApp(mon)
                mon.notifier = MagicMock()
                mon.notifier.send_document = AsyncMock(side_effect=_slow_doc)
                tok = make_admin_token(miniapp_secret(mon.store), "1001")
                with patch("webmonitor.miniapp.build_site_archive", side_effect=_make_fake_arch):
                    resps = await asyncio.gather(*[
                        app.handle_site_archive_send(make_mocked_request(
                            "POST", f"/api/app/site/{rec.key}/archive/send",
                            headers={"X-Admin-Token": tok, "Host": "example.org", "Origin": "https://example.org"},
                            match_info={"key": str(rec.key)},
                        ))
                        for _ in range(4)
                    ])
                self.assertTrue(all(r.status == 200 for r in resps))
                self.assertLessEqual(max_in_flight, 2)
            finally:
                mon.store.close()


if __name__ == "__main__":
    unittest.main()
