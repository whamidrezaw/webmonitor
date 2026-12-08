"""Wave 1.2 security tests: ownerless download IDOR, alarm isolation, legacy admin promotion, bot quotas, rate limiter."""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from aiohttp.test_utils import make_mocked_request

os.environ.setdefault("WEBMONITOR_SKIP_BROWSER", "1")

from webmonitor.bot import AdminBot  # noqa: E402
from webmonitor.config import load_config  # noqa: E402
from webmonitor.engine import Monitor  # noqa: E402
from webmonitor.miniapp import MiniApp, make_admin_token, make_download_token, miniapp_secret  # noqa: E402
from webmonitor.notifier import NotifyError, TelegramNotifier  # noqa: E402


class Wave12AuthzIsolationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        cfg_path = root / "monitor-config.json"
        cfg_path.write_text(
            json.dumps({
                "telegram": {
                    "token": "123456:ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
                    "chat_ids": ["-100111"],
                    "admin_ids": ["1001"],
                },
                "watches": [],
            }),
            encoding="utf-8",
        )
        cfg = load_config(cfg_path)
        cfg.data_dir = root / "data"
        cfg.data_dir.mkdir(parents=True, exist_ok=True)
        self.monitor = Monitor(cfg)
        self.monitor.store.upsert_user("1001", username="sa", name="SuperAdmin", role="superadmin", plan="superadmin", status="active")
        self.monitor.store.upsert_user("2001", username="u1", name="User1", role="user", plan="free", status="active")
        self.monitor.store.upsert_user("2002", username="u2", name="User2", role="user", plan="free", status="active")
        self.app = MiniApp(self.monitor)
        self.secret = miniapp_secret(self.monitor.store)

    async def asyncTearDown(self):
        for task in list(self.monitor._alarms.values()):
            task.cancel()
        if self.monitor._alarms:
            await asyncio.gather(*list(self.monitor._alarms.values()), return_exceptions=True)
        self.monitor.store.close()
        self._tmp.cleanup()

    async def test_sec001_ownerless_downloads_blocked_for_tenant_allowed_for_superadmin(self):
        # Ownerless watch (owner_id="") + ownerless event
        rec = self.monitor.registry.add({"id": "unowned_w", "name": "Unowned", "url": "https://example.com"}, owner_id=None)
        ev_id = self.monitor.store.add_event(
            rec.id, "https://example.com", "change", "changed",
            {"header": "hdr", "blocks": ["b1"], "doc_title": "Doc"},
            owner_id=None,
        )
        digest = self.monitor._save_shot(rec.id, b"\xff\xd8\xff\xe0fakejpeg")

        sa_tok = make_admin_token(self.secret, "1001")
        u1_tok = make_admin_token(self.secret, "2001")

        # 1) Event report download: tenant gets 403, superadmin gets 200
        req_u1_ev = make_mocked_request("GET", f"/api/app/event/{ev_id}/report/download",
                                        headers={"X-Admin-Token": u1_tok},
                                        match_info={"event_id": str(ev_id)})
        resp_u1_ev = await self.app.handle_event_report_download(req_u1_ev)
        self.assertEqual(resp_u1_ev.status, 403)

        req_sa_ev = make_mocked_request("GET", f"/api/app/event/{ev_id}/report/download",
                                        headers={"X-Admin-Token": sa_tok},
                                        match_info={"event_id": str(ev_id)})
        resp_sa_ev = await self.app.handle_event_report_download(req_sa_ev)
        self.assertEqual(resp_sa_ev.status, 200)

        # 2) Site archive download: tenant gets 403 (even with a minted download token!)
        dl_u1 = make_download_token(self.secret, "2001", f"site_archive:{rec.id}")
        req_u1_arch = make_mocked_request("GET", f"/api/app/site/{rec.key}/archive/download?t={dl_u1}",
                                          match_info={"key": str(rec.key)})
        resp_u1_arch = await self.app.handle_site_archive_download(req_u1_arch)
        self.assertEqual(resp_u1_arch.status, 403)

        # 3) Screenshot download: tenant gets 403, superadmin gets 200
        req_u1_shot = make_mocked_request("GET", f"/api/app/site/{rec.key}/screenshot/{digest}.jpg",
                                          headers={"X-Admin-Token": u1_tok},
                                          match_info={"key": str(rec.key), "digest": digest})
        resp_u1_shot = await self.app.handle_site_screenshot_download(req_u1_shot)
        self.assertEqual(resp_u1_shot.status, 403)

        req_sa_shot = make_mocked_request("GET", f"/api/app/site/{rec.key}/screenshot/{digest}.jpg",
                                          headers={"X-Admin-Token": sa_tok},
                                          match_info={"key": str(rec.key), "digest": digest})
        resp_sa_shot = await self.app.handle_site_screenshot_download(req_sa_shot)
        self.assertEqual(resp_sa_shot.status, 200)

    async def test_priv001_and_sec010_alarm_sent_only_to_owner_and_ack_isolated(self):
        self.monitor.store.touch_admin("1001", "SA")
        self.monitor.store.touch_admin("9999", "OtherAdmin")
        rec = self.monitor.registry.add(
            {"id": "u1_alarm", "name": "U1Site", "url": "https://example.com", "alarm": True},
            owner_id="2001",
        )
        sent_targets: list[str] = []

        async def _fake_send(chat_id, text, reply_markup=None):
            sent_targets.append(str(chat_id))

        fake_tg = MagicMock(spec=TelegramNotifier)
        fake_tg.send_text = AsyncMock(side_effect=_fake_send)
        fake_tg.answer_callback = AsyncMock()
        self.monitor.notifier = fake_tg

        self.monitor._maybe_alarm(rec.watch, "Slot open!", ["Slot"])
        await asyncio.sleep(0.05)
        self.assertEqual(sent_targets, ["2001"])
        alarm_id = self.monitor._alarm_by_watch[rec.id]

        # Another tenant (2002) tries ak:<alarm_id> via AdminBot -> rejected, alarm stays alive
        bot = AdminBot(self.monitor)
        bot.tg = fake_tg
        await bot.handle_update({
            "update_id": 1,
            "callback_query": {
                "id": "cb_other",
                "from": {"id": 2002, "first_name": "Attacker"},
                "data": f"ak:{alarm_id}",
                "message": {"message_id": 50, "chat": {"id": 2002, "type": "private"}},
            },
        })
        self.assertIn(alarm_id, self.monitor._alarms)

        # Owner (2001) acknowledges -> alarm stopped
        await bot.handle_update({
            "update_id": 2,
            "callback_query": {
                "id": "cb_owner",
                "from": {"id": 2001, "first_name": "Owner"},
                "data": f"ak:{alarm_id}",
                "message": {"message_id": 51, "chat": {"id": 2001, "type": "private"}},
            },
        })
        self.assertNotIn(alarm_id, self.monitor._alarms)

    async def test_sec002_no_auto_superadmin_promotion_from_legacy_admins_table(self):
        # Historical admin in `admins` table (NOT in config.admin_ids and NOT in `users` table)
        self.monitor.store.touch_admin("7777", "OldAdmin")
        self.assertFalse(self.app._is_legacy_admin_id("7777"))
        self.assertIsNone(self.app._ensure_user_from_identity("7777", {"id": 7777, "first_name": "Old"}, allow_register=False))
        # Static config.telegram.admin_ids remains valid
        self.assertTrue(self.app._is_legacy_admin_id("1001"))

        bot = AdminBot(self.monitor)
        bot.tg = MagicMock()
        bot.tg.call = AsyncMock(side_effect=NotifyError("net down"))
        bot.cfg.chat_ids = ["-100111"]
        self.assertTrue(await bot.is_admin("1001"))   # static/superadmin allowed
        self.assertFalse(await bot.is_admin("7777"))  # historical admins table fail-closed

    async def test_auth002_bot_enforces_allow_browser_in_analyze_and_set_route(self):
        rec = self.monitor.registry.add({"id": "u1_w", "name": "U1", "url": "https://example.com"}, owner_id="2001")
        bot = AdminBot(self.monitor)
        bot.tg = MagicMock()
        bot.tg.send_text = AsyncMock(return_value={"message_id": 1})
        bot.tg.edit_text = AsyncMock(return_value={"message_id": 1})

        # set_route with browser engine must be rejected for free user (allow_browser=False)
        await bot.set_route("2001", rec.key, "direct", "browser")
        bot.tg.send_text.assert_awaited()
        self.assertNotEqual(self.monitor.store.watch_state(rec.id).get("engine"), "browser")

        # start_analysis passes browser=None (allow_browser=False) for free user, matching analyzer.analyze signature
        with patch("webmonitor.bot.is_public_host", new=AsyncMock(return_value=True)), \
             patch("webmonitor.bot.analyze", autospec=True, return_value=SimpleNamespace(
                 final_url="", error="blocked", blocked=True, regions=[], notes=[], via_proxy="", block_hint="",
             )) as mock_analyze:
            await bot.start_analysis("2001", "2001", "https://example.com/test")
        self.assertTrue(mock_analyze.await_count >= 1)
        self.assertIsNone(mock_analyze.await_args_list[0].kwargs.get("browser"))

    async def test_sec005_rate_limits_and_xff_spoof_resistance(self):
        u1_tok = make_admin_token(self.secret, "2001")

        # 1) Auth failures: spoofing X-Forwarded-For must NOT bypass IP bucket; 21st request returns 429
        for i in range(20):
            req = make_mocked_request(
                "GET", "/api/app/state",
                headers={"X-Admin-Token": "bad-token", "X-Forwarded-For": f"10.0.0.{i}"},
            )
            _, _, err = self.app._resolve_actor(req)
            self.assertEqual(err.status, 403)
        req_21 = make_mocked_request(
            "GET", "/api/app/state",
            headers={"X-Admin-Token": "bad-token", "X-Forwarded-For": "10.0.0.99"},
        )
        _, _, err_21 = self.app._resolve_actor(req_21)
        self.assertEqual(err_21.status, 429)

        self.app._auth_fail_limiter._buckets.clear()
        # 2) redeem-invite: 10 allowed, 11th returns 429
        for _i in range(10):
            req = make_mocked_request(
                "POST", "/api/app/account/redeem-invite",
                headers={"X-Admin-Token": u1_tok, "X-Real-IP": "198.51.100.10", "Host": "example.org", "Origin": "https://example.org"},
            )
            with patch.object(req, "json", new=AsyncMock(return_value={"code": "INVALID"})):
                resp = await self.app.handle_redeem_invite(req)
            self.assertEqual(resp.status, 400)
        req_inv_11 = make_mocked_request(
            "POST", "/api/app/account/redeem-invite",
            headers={"X-Admin-Token": u1_tok, "X-Real-IP": "198.51.100.99", "Host": "example.org", "Origin": "https://example.org"},
        )
        with patch.object(req_inv_11, "json", new=AsyncMock(return_value={"code": "INVALID"})):
            resp_inv_11 = await self.app.handle_redeem_invite(req_inv_11)
        self.assertEqual(resp_inv_11.status, 429)

        # 3) Heavy endpoint (/api/app/analyze): 15 allowed, 16th returns 429
        for _ in range(15):
            req = make_mocked_request(
                "POST", "/api/app/analyze",
                headers={"X-Admin-Token": u1_tok, "X-Real-IP": "198.51.100.11", "Host": "example.org", "Origin": "https://example.org"},
            )
            with patch.object(req, "json", new=AsyncMock(return_value={"url": "not-a-url"})):
                resp = await self.app.handle_analyze(req)
            self.assertEqual(resp.status, 400)
        req_heavy_16 = make_mocked_request(
            "POST", "/api/app/analyze",
            headers={"X-Admin-Token": u1_tok, "X-Real-IP": "198.51.100.11", "Host": "example.org", "Origin": "https://example.org"},
        )
        with patch.object(req_heavy_16, "json", new=AsyncMock(return_value={"url": "not-a-url"})):
            resp_heavy_16 = await self.app.handle_analyze(req_heavy_16)
        self.assertEqual(resp_heavy_16.status, 429)


if __name__ == "__main__":
    unittest.main()
