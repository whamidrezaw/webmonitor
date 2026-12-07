"""Phase 3B regression tests: per-owner routing, anti-poison-pill, runtime browser lock, challenge/cleanup isolation, daily reports, and owner-bound download tokens."""

from __future__ import annotations

import asyncio
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from aiohttp import web
from aiohttp.test_utils import AioHTTPTestCase

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from webmonitor.config import parse_config  # noqa: E402
from webmonitor.engine import Monitor  # noqa: E402
from webmonitor.extract import Snapshot  # noqa: E402
from webmonitor.fetchers import FetchError, has_watch_cookies, import_watch_cookies  # noqa: E402
from webmonitor.miniapp import MiniApp, make_download_token, miniapp_secret, verify_download_token  # noqa: E402
from webmonitor.notifier import TelegramApiError, TelegramNotifier  # noqa: E402


def _make_config(data_dir: Path):
    raw = {
        "data_dir": str(data_dir),
        "timezone": "UTC",
        "telegram": {
            "enabled": True,
            "token": "123456:ABCDEF_0123456789_abcdefghijklmnop",
            "chat_ids": ["-100999000111"],
            "admin_ids": ["111"],
            "commands": False,
        },
        "watches": [],
    }
    return parse_config(raw, data_dir)


def _seed_two_tenants(m: Monitor):
    """Create superadmin (111), userA (1001, free), and userB (2002, pro) with watches, pages, shots, cookies, channels."""
    m.store.touch_admin("111", "SuperAdmin")
    m.store.set_setting("miniapp_secret", "c" * 64)
    m.store.upsert_user("111", name="SuperAdmin", role="superadmin", plan="superadmin", status="active")
    m.store.upsert_user("1001", name="User A", role="user", plan="free", status="active")
    m.store.upsert_user("2002", name="User B", role="user", plan="pro", status="active")

    # User A has two channels; User B has none (private chat fallback)
    m.store.upsert_user_channel("1001", "-1001001", title="UserA Chan 1", chat_type="channel")
    m.store.upsert_user_channel("1001", "-1001002", title="UserA Chan 2", chat_type="channel")

    reg_a = m.registry.for_owner("1001")
    reg_b = m.registry.for_owner("2002")

    rec_a1 = reg_a.add(
        {"id": "wa1", "name": "Alpha Primary", "url": "https://a1.example.com/", "type": "page", "engine": "auto"},
        target_chat_id="-1001002",
    )
    rec_a2 = reg_a.add(
        {"id": "wa2", "name": "Alpha Secondary", "url": "https://a2.example.com/", "type": "page", "engine": "auto"},
    )
    rec_b1 = reg_b.add(
        {"id": "wb1", "name": "Beta Exclusive", "url": "https://b1.example.com/", "type": "page", "engine": "auto"},
    )
    m._by_id = {r.id: r.watch for r in m.registry.records(all_owners=True) if r.watch is not None}

    snap_a = Snapshot(lines=["Alpha content"], title="Alpha")
    snap_b = Snapshot(lines=["Beta content"], title="Beta")
    m.store.record_page(
        "wa1", "https://a1.example.com/", digest=snap_a.digest, snapshot=snap_a.to_json(), title="Alpha",
        changed=True, event=("change", "Alpha changed", {"header": "Alpha changed", "blocks": ["+ Alpha"]}, "sent"),
    )
    m.store.record_page(
        "wb1", "https://b1.example.com/", digest=snap_b.digest, snapshot=snap_b.to_json(), title="Beta",
        changed=True, event=("change", "Beta changed", {"header": "Beta changed", "blocks": ["+ Beta"]}, "sent"),
    )

    for wid in ("wa1", "wb1"):
        sdir = m.config.data_dir / "shots" / wid
        sdir.mkdir(parents=True, exist_ok=True)
        (sdir / "latest.jpg").write_bytes(b"\xff\xd8\xff\xd9")
        import_watch_cookies(m.config.data_dir, wid, "sid=val", "https://example.com/")

    return rec_a1, rec_a2, rec_b1


class Phase3BEngineMultiTenantTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self._tmp.name)

    async def asyncTearDown(self):
        self._tmp.cleanup()

    async def test_per_owner_notification_routing_and_system_isolation(self):
        cfg = _make_config(self.data_dir)
        m = Monitor(cfg, dry_run=False)
        try:
            self.assertIsInstance(m.notifier, TelegramNotifier)
            rec_a1, rec_a2, rec_b1 = _seed_two_tenants(m)

            # 1. Watch with explicit target_chat_id routes ONLY to that channel
            self.assertEqual(m._targets("change", w=rec_a1.watch), ["-1001002"])

            # 2. Watch without target_chat_id routes to all active channels of that owner
            self.assertEqual(m._targets("change", w=rec_a2.watch), ["-1001001", "-1001002"])

            # 3. User with NO channels falls back to owner's private chat
            self.assertEqual(m._targets("change", w=rec_b1.watch), ["2002"])

            # 4. If userA disconnects channels, falls back to userA private chat
            m.store.set_user_setting("1001", "channels_disconnected", "on")
            self.assertEqual(m._targets("change", w=rec_a2.watch), ["1001"])

            # 5. Global system alerts go ONLY to superadmin, never to userA/userB
            self.assertEqual(m._targets("system"), ["111"])
            self.assertEqual(m._targets("info"), ["111"])
        finally:
            await m.close()

    async def test_anti_poison_pill_disables_kicked_channel_and_notifies_owner(self):
        cfg = _make_config(self.data_dir)
        m = Monitor(cfg, dry_run=False)
        try:
            rec_a1, _, rec_b1 = _seed_two_tenants(m)
            # Bind userA to only -1001002 and simulate bot kicked (403)
            sent_parts: list[tuple[str, str]] = []
            sent_texts: list[tuple[str, str]] = []

            async def _fake_send_part(chat_id, part, silent=False, markup=None):
                if str(chat_id) == "-1001002":
                    raise TelegramApiError(403, "Forbidden: bot was kicked from the channel chat")
                sent_parts.append((str(chat_id), part[1]))

            async def _fake_send_text(chat_id, text, **_kw):
                sent_texts.append((str(chat_id), text))
                return {"message_id": len(sent_texts)}

            m.notifier.send_part = _fake_send_part
            m.notifier.send_text = _fake_send_text

            # Queue pending events for BOTH userA and userB
            m.store.add_event(
                "wa1", "https://a1.example.com/", "change", "A update",
                {"header": "A update", "blocks": ["diff A"]}, status="pending",
            )
            m.store.add_event(
                "wb1", "https://b1.example.com/", "change", "B update",
                {"header": "B update", "blocks": ["diff B"]}, status="pending",
            )

            delivered = await m.dispatch_pending()
            self.assertEqual(delivered, 2)
            # Channel -1001002 was automatically disabled with error recorded
            ch = m.store.get_channel_by_chat_id("-1001002")
            self.assertEqual(ch["enabled"], 0)
            self.assertIn("403", ch["last_error"])
            # User A got private warning about disabled channel AND private fallback delivery
            self.assertTrue(any(cid == "1001" and "غیرفعال شد" in txt for cid, txt in sent_texts))
            self.assertTrue(any(cid == "1001" and "A update" in txt for cid, txt in sent_parts))
            # User B's delivery was completely unaffected!
            self.assertTrue(any(cid == "2002" and "B update" in txt for cid, txt in sent_parts))
            self.assertEqual(m.store.pending_count(), 0)
        finally:
            await m.close()

    async def test_runtime_browser_lock_for_free_plan_never_invokes_playwright(self):
        cfg = _make_config(self.data_dir)
        m = Monitor(cfg, dry_run=True)
        try:
            rec_a1, _, _ = _seed_two_tenants(m)
            # Force http & impersonate to fail with 403 blocked; spy on browser.fetch
            m.http.fetch = mock.AsyncMock(side_effect=FetchError("blocked", "HTTP 403"))
            m.impersonate.fetch = mock.AsyncMock(side_effect=FetchError("blocked", "HTTP 403"))
            m.browser.fetch = mock.AsyncMock(side_effect=AssertionError("Browser MUST NOT be called for free user!"))
            m.browser.open_challenge = mock.AsyncMock(side_effect=AssertionError("Challenge browser MUST NOT open for free user!"))
            m._challenge_ready = True

            with self.assertRaises(FetchError):
                await m._fetch_parse(rec_a1.watch, rec_a1.watch.url, lambda _r: None)

            m.browser.fetch.assert_not_called()
            m.browser.open_challenge.assert_not_called()
            self.assertFalse(await m._maybe_solve_challenge(rec_a1.watch, rec_a1.watch.url, FetchError("blocked", "403")))
        finally:
            await m.close()

    async def test_challenge_manager_owner_isolation(self):
        cfg = _make_config(self.data_dir)
        m = Monitor(cfg, dry_run=True)
        try:
            s_a = m.challenge.create(watch_id="wa1", watch_label="A", url="https://a.example.com/", owner_id="1001")
            s_b = m.challenge.create(watch_id="wb1", watch_label="B", url="https://b.example.com/", owner_id="2002")

            self.assertEqual([s.token for s in m.challenge.list_active(owner_id="1001")], [s_a.token])
            self.assertEqual([s.token for s in m.challenge.list_active(owner_id="2002")], [s_b.token])
            self.assertIsNone(m.challenge.get(s_b.token, owner_id="1001"))
            self.assertFalse(await m.challenge.cancel(s_b.token, owner_id="1001"))
            # User B's session is still alive and can be cancelled by User B
            self.assertIsNotNone(m.challenge.get(s_b.token, owner_id="2002"))
            self.assertTrue(await m.challenge.cancel(s_b.token, owner_id="2002"))
        finally:
            await m.close()

    async def test_per_owner_cleanup_and_factory_reset_never_touch_other_tenants(self):
        cfg = _make_config(self.data_dir)
        m = Monitor(cfg, dry_run=True)
        try:
            _seed_two_tenants(m)
            s_a = m.challenge.create(watch_id="wa1", watch_label="A", url="https://a1.example.com/", owner_id="1001")
            s_b = m.challenge.create(watch_id="wb1", watch_label="B", url="https://b1.example.com/", owner_id="2002")

            # 1. Clean Fresh Start for userA only
            res1 = await m.clear_all_cache_and_history(owner_id="1001", clear_cookies=True, stagger_seconds=0.0)
            self.assertEqual(res1["watches_kept"], 2)
            self.assertEqual(m.store.page_count_for("wa1"), 0)
            self.assertFalse((self.data_dir / "shots" / "wa1").exists())
            self.assertFalse(has_watch_cookies(self.data_dir, "wa1"))
            # User B is 100% untouched!
            self.assertEqual(m.store.page_count_for("wb1"), 1)
            self.assertTrue((self.data_dir / "shots" / "wb1" / "latest.jpg").exists())
            self.assertTrue(has_watch_cookies(self.data_dir, "wb1"))
            self.assertEqual(len(m.store.recent_events(owner_id="2002")), 1)

            # 2. Factory Reset for userA only
            res2 = await m.factory_reset_panel(owner_id="1001", disconnect_channels=True)
            self.assertEqual(res2["watches"], 2)
            self.assertEqual(res2["channels_removed"], 2)
            self.assertEqual(m.registry.records(owner_id="1001"), [])
            self.assertEqual(m.store.list_user_channels("1001"), [])
            self.assertIsNone(m.challenge.get(s_a.token))
            # User B, SuperAdmin, admins, users, and miniapp_secret are 100% untouched!
            self.assertEqual(len(m.registry.records(owner_id="2002")), 1)
            self.assertIn("wb1", m._by_id)
            self.assertEqual(m.store.page_count_for("wb1"), 1)
            self.assertTrue(has_watch_cookies(self.data_dir, "wb1"))
            self.assertIsNotNone(m.challenge.get(s_b.token, owner_id="2002"))
            self.assertEqual(m.store.admin_ids(), ["111"])
            self.assertEqual(m.store.get_setting("miniapp_secret", ""), "c" * 64)
            self.assertIsNotNone(m.store.get_user("2002"))
        finally:
            await m.close()

    async def test_per_owner_daily_reports_respect_user_setting_and_scope(self):
        cfg = _make_config(self.data_dir)
        m = Monitor(cfg, dry_run=True)
        try:
            _seed_two_tenants(m)
            m.store.set_user_setting("1001", "daily_report", "on")
            m.store.set_user_setting("2002", "daily_report", "off")
            m.store.set_user_setting("111", "daily_report", "off")

            sent = await m._send_daily_reports()
            self.assertEqual(sent, 1)
            evs_a = m.store.recent_events(owner_id="1001", kinds=("info",))
            evs_b = m.store.recent_events(owner_id="2002", kinds=("info",))
            self.assertEqual(len(evs_a), 1)
            self.assertEqual(len(evs_b), 0)
            payload_a = evs_a[0]["payload"]
            self.assertIn("Alpha Primary", payload_a)
            self.assertNotIn("Beta Exclusive", payload_a)
        finally:
            await m.close()


class Phase3BOwnerBoundDownloadTokenTests(AioHTTPTestCase):
    async def get_application(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self._tmp.name)
        cfg = _make_config(self.data_dir)
        self.monitor = Monitor(cfg, dry_run=False)
        self.rec_a1, self.rec_a2, self.rec_b1 = _seed_two_tenants(self.monitor)
        app = web.Application()
        MiniApp(self.monitor).register_routes(app)
        return app

    async def tearDownAsync(self):
        await super().tearDownAsync()
        await self.monitor.close()
        self._tmp.cleanup()

    async def test_download_tokens_enforce_owner_isolation(self):
        secret = miniapp_secret(self.monitor.store)

        # Direct helper verification
        tok_a_b_arch = make_download_token(secret, "1001", f"site_archive:{self.rec_b1.id}")
        self.assertIsNone(verify_download_token(tok_a_b_arch, secret, f"site_archive:{self.rec_b1.id}", expected_owner_id="2002"))
        self.assertEqual(verify_download_token(tok_a_b_arch, secret, f"site_archive:{self.rec_b1.id}", expected_owner_id="1001"), "1001")

        # HTTP endpoint: User A cannot download User B's ZIP archive even with a syntactically valid dl. token
        resp_forbidden = await self.client.get(f"/api/app/site/{self.rec_b1.key}/archive/download?t={tok_a_b_arch}")
        self.assertEqual(resp_forbidden.status, 403)

        # User B's own token succeeds (200)
        tok_b_own = make_download_token(secret, "2002", f"site_archive:{self.rec_b1.id}")
        resp_ok_b = await self.client.get(f"/api/app/site/{self.rec_b1.key}/archive/download?t={tok_b_own}")
        self.assertEqual(resp_ok_b.status, 200)

        # Superadmin token also succeeds (200)
        tok_sa = make_download_token(secret, "111", f"site_archive:{self.rec_b1.id}")
        resp_ok_sa = await self.client.get(f"/api/app/site/{self.rec_b1.key}/archive/download?t={tok_sa}")
        self.assertEqual(resp_ok_sa.status, 200)

        # Event report download: User A cannot download User B's event report
        ev_b = self.monitor.store.recent_events(owner_id="2002")[0]["id"]
        tok_a_ev = make_download_token(secret, "1001", f"event_report:{ev_b}")
        resp_ev_forb = await self.client.get(f"/api/app/event/{ev_b}/report/download?t={tok_a_ev}")
        self.assertEqual(resp_ev_forb.status, 403)

        tok_b_ev = make_download_token(secret, "2002", f"event_report:{ev_b}")
        resp_ev_ok = await self.client.get(f"/api/app/event/{ev_b}/report/download?t={tok_b_ev}")
        self.assertEqual(resp_ev_ok.status, 200)


if __name__ == "__main__":
    unittest.main()
