"""Regression tests for Mini App <-> Telegram Bot full settings/action parity and dynamic asset cache-busting."""

from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from aiohttp.test_utils import make_mocked_request

from webmonitor.config import load_config
from webmonitor.engine import Monitor
from webmonitor.miniapp import MiniApp, make_admin_token, miniapp_secret
from webmonitor.miniapp_ui import MINIAPP_CSS_VER, MINIAPP_HTML, MINIAPP_JS_VER


def _json_request(method: str, path: str, *, token: str, payload: dict | None = None, match_info: dict | None = None):
    raw = json.dumps(payload or {}).encode("utf-8")
    req = make_mocked_request(
        method,
        path,
        headers={"X-Admin-Token": token, "Content-Type": "application/json"},
        match_info=match_info or {},
    )
    req.json = AsyncMock(return_value=payload if payload is not None else {})
    req.read = AsyncMock(return_value=raw)
    return req


class MiniAppBotParityTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        cfg_path = self.root / "monitor-config.json"
        cfg_path.write_text(
            json.dumps({
                "telegram": {"token": "123456:ABCDEFGHIJKLMNOPQRSTUVWXYZ123456", "chat_id": "-1001", "admin_ids": ["100"]},
                "storage": {"db_path": str(self.root / "monitor.db")},
                "watches": [],
            }),
            encoding="utf-8",
        )
        self.cfg = load_config(cfg_path)
        self.m = Monitor(self.cfg)
        self.m.store.upsert_user("100", role="superadmin", status="active", plan="superadmin")
        self.m.store.upsert_user("200", role="user", status="active", plan="pro")
        self.secret = miniapp_secret(self.m.store)
        self.sa_token = make_admin_token(self.secret, "100")
        self.user_token = make_admin_token(self.secret, "200")
        self.app = MiniApp(self.m)

    def tearDown(self) -> None:
        for task in list(self.m._alarms.values()):
            task.cancel()
        self.m.store.close()
        self._tmp.cleanup()

    def test_miniapp_html_embeds_dynamic_sha256_asset_versions(self) -> None:
        """Static immutable assets must always carry live SHA-256 ?v= cache-busters in MINIAPP_HTML."""
        self.assertEqual(len(MINIAPP_CSS_VER), 12)
        self.assertEqual(len(MINIAPP_JS_VER), 12)
        self.assertIn(f"/app/static/miniapp.css?v={MINIAPP_CSS_VER}", MINIAPP_HTML)
        self.assertIn(f"/app/static/miniapp.js?v={MINIAPP_JS_VER}", MINIAPP_HTML)
        self.assertNotIn("__MINIAPP_CSS_VER__", MINIAPP_HTML)
        self.assertNotIn("__MINIAPP_JS_VER__", MINIAPP_HTML)
        # Old frozen hardcoded hashes must never reappear
        self.assertNotIn("48ec3d130857", MINIAPP_HTML)
        self.assertNotIn("b2288ed88e93", MINIAPP_HTML)

    async def test_global_system_messages_setting_and_superadmin_db_backup(self) -> None:
        req_state = _json_request("GET", "/api/app/state", token=self.sa_token)
        resp_state = await self.app.handle_state(req_state)
        self.assertEqual(resp_state.status, 200)
        body_state = json.loads(resp_state.text)
        self.assertEqual(body_state["settings"]["system_messages"], "admins")

        req_save = _json_request(
            "POST",
            "/api/app/settings",
            token=self.sa_token,
            payload={"system_messages": "channel"},
        )
        resp_save = await self.app.handle_settings(req_save)
        self.assertEqual(resp_save.status, 200)

        resp_state2 = await self.app.handle_state(_json_request("GET", "/api/app/state", token=self.sa_token))
        self.assertEqual(json.loads(resp_state2.text)["settings"]["system_messages"], "channel")

        # Full DB backup endpoint is superadmin-only
        req_user_bkp = _json_request("POST", "/api/app/backup-db", token=self.user_token)
        resp_user_bkp = await self.app.handle_backup_db(req_user_bkp)
        self.assertEqual(resp_user_bkp.status, 403)

        with patch.object(self.m, "send_telegram_backup", new=AsyncMock(return_value=True)) as mock_bkp:
            req_sa_bkp = _json_request("POST", "/api/app/backup-db", token=self.sa_token)
            resp_sa_bkp = await self.app.handle_backup_db(req_sa_bkp)
            self.assertEqual(resp_sa_bkp.status, 200)
            self.assertTrue(json.loads(resp_sa_bkp.text)["sent_to_chat"])
            mock_bkp.assert_awaited_once_with(chat_ids=["100"], silent=False)

    async def test_add_and_update_site_full_parity_fields_and_route_reset(self) -> None:
        self.m.store.upsert_user_channel(
            "200", "-100777", title="کانال شخصی", chat_type="channel"
        )
        with (
            patch("webmonitor.netguard.is_public_host", new=AsyncMock(return_value=True)),
            patch.object(self.m, "apply_watch", new=AsyncMock()),
            patch.object(self.m, "trigger"),
        ):
            req_add = _json_request(
                "POST",
                "/api/app/add",
                token=self.user_token,
                payload={
                    "url": "https://example.org/appointments",
                    "name": "سایت نوبت",
                    "type": "page",
                    "interval_seconds": 120,
                    "keywords": "نوبت, ویزا",
                    "only_keywords": True,
                    "alarm": True,
                    "silent": True,
                    "crawl_enabled": True,
                    "ai_auto_curate": "on",
                    "ai_prompt_mode": "append",
                    "ai_custom_prompt": "فقط تاریخ‌های باز را بولد کن",
                    "compare_mode": "both",
                    "notify_mode": "both",
                    "screenshot_region": "page",
                    "screenshot_audience": "admins",
                    "screenshot_daily": True,
                    "target_chat_id": "-100777",
                },
            )
            resp_add = await self.app.handle_add_site(req_add)
        self.assertEqual(resp_add.status, 200, resp_add.text)
        added = json.loads(resp_add.text)
        key = int(added["key"])

        rec = self.m.registry.get(key=key, owner_id="200")
        self.assertIsNotNone(rec)
        w = rec.watch
        self.assertTrue(w.alarm)
        self.assertTrue(w.silent)
        self.assertTrue(w.only_keywords)
        self.assertIsNotNone(w.crawl)
        self.assertEqual(w.ai_auto_curate, "on")
        self.assertEqual(w.ai_prompt_mode, "append")
        self.assertEqual(w.ai_custom_prompt, "فقط تاریخ‌های باز را بولد کن")
        self.assertEqual(w.compare_mode, "both")
        self.assertEqual(w.notify_mode, "both")
        self.assertEqual(w.screenshot_region, "page")
        self.assertEqual(w.screenshot_audience, "admins")
        self.assertTrue(w.screenshot_daily)
        self.assertEqual(rec.target_chat_id, "-100777")

        # Simulate fallback route memory and update watch type + screenshot fields + reset route to direct
        self.m.store.update_watch(rec.id, route="fallback")
        req_detail = _json_request(
            "GET", f"/api/app/site/{key}", token=self.user_token, match_info={"key": str(key)}
        )
        detail1 = json.loads((await self.app.handle_site_detail(req_detail)).text)["site"]
        self.assertEqual(detail1["route"], "fallback")
        self.assertEqual(detail1["screenshot_region"], "page")
        self.assertEqual(detail1["screenshot_audience"], "admins")
        self.assertTrue(detail1["screenshot_daily"])

        req_upd = _json_request(
            "POST",
            f"/api/app/site/{key}/update",
            token=self.user_token,
            match_info={"key": str(key)},
            payload={
                "type": "feed",
                "notify_mode": "screenshot",
                "screenshot_region": "watch",
                "screenshot_audience": "channel",
                "screenshot_daily": False,
                "route": "direct",
            },
        )
        with patch.object(self.m, "apply_watch", new=AsyncMock()):
            resp_upd = await self.app.handle_site_update(req_upd)
        self.assertEqual(resp_upd.status, 200, resp_upd.text)

        rec_after = self.m.registry.get(key=key, owner_id="200")
        self.assertEqual(rec_after.watch.type, "feed")
        # Switching away from 'page' automatically drops 'crawl'
        self.assertIsNone(rec_after.watch.crawl)
        self.assertEqual(rec_after.watch.notify_mode, "screenshot")
        self.assertEqual(rec_after.watch.screenshot_region, "watch")
        self.assertEqual(rec_after.watch.screenshot_audience, "channel")
        self.assertFalse(rec_after.watch.screenshot_daily)

        detail2 = json.loads((await self.app.handle_site_detail(req_detail)).text)["site"]
        self.assertEqual(detail2["route"], "direct")

    async def test_exit_ip_superadmin_guard_and_tenant_scoped_ack_alarm(self) -> None:
        rec_user = self.m.registry.add(
            {"id": "u200_site", "name": "سایت کاربر", "url": "https://example.org/u"},
            owner_id="200",
        )
        rec_sa = self.m.registry.add(
            {"id": "sa_site", "name": "سایت مدیر", "url": "https://example.org/sa"},
            owner_id="100",
        )

        # Non-superadmin cannot probe server exit IP
        req_ip_forbidden = _json_request(
            "POST",
            f"/api/app/site/{rec_user.key}/exit-ip",
            token=self.user_token,
            match_info={"key": str(rec_user.key)},
        )
        self.assertEqual((await self.app.handle_site_exit_ip(req_ip_forbidden)).status, 403)

        with patch.object(self.m, "exit_ip", new=AsyncMock(return_value=("203.0.113.10", "warp"))):
            req_ip_sa = _json_request(
                "POST",
                f"/api/app/site/{rec_sa.key}/exit-ip",
                token=self.sa_token,
                match_info={"key": str(rec_sa.key)},
            )
            resp_ip = await self.app.handle_site_exit_ip(req_ip_sa)
            self.assertEqual(resp_ip.status, 200)
            body_ip = json.loads(resp_ip.text)
            self.assertEqual(body_ip["ip"], "203.0.113.10")
            self.assertEqual(body_ip["route"], "warp")
            self.assertIn("WARP", body_ip["route_label"])

        # Ringing alarm flag + tenant-isolated ack-alarm (keyed by _alarm_by_watch[watch_id] -> alarm_id)
        async def _sleeper() -> None:
            await asyncio.sleep(60)

        self.m._alarm_by_watch[rec_user.id] = 501
        self.m._alarm_owners[501] = "200"
        self.m._alarms[501] = asyncio.create_task(_sleeper())

        self.m._alarm_by_watch[rec_sa.id] = 502
        self.m._alarm_owners[502] = "100"
        self.m._alarms[502] = asyncio.create_task(_sleeper())

        detail_ringing = json.loads(
            (
                await self.app.handle_site_detail(
                    _json_request(
                        "GET",
                        f"/api/app/site/{rec_user.key}",
                        token=self.user_token,
                        match_info={"key": str(rec_user.key)},
                    )
                )
            ).text
        )["site"]
        self.assertTrue(detail_ringing["alarm_ringing"])

        # User 200 cannot stop superadmin's alarm (404 scoped)
        resp_cross = await self.app.handle_site_ack_alarm(
            _json_request(
                "POST",
                f"/api/app/site/{rec_sa.key}/ack-alarm",
                token=self.user_token,
                match_info={"key": str(rec_sa.key)},
            )
        )
        self.assertEqual(resp_cross.status, 404)
        self.assertIn(502, self.m._alarms)

        # User 200 stops their own alarm
        resp_own = await self.app.handle_site_ack_alarm(
            _json_request(
                "POST",
                f"/api/app/site/{rec_user.key}/ack-alarm",
                token=self.user_token,
                match_info={"key": str(rec_user.key)},
            )
        )
        self.assertEqual(resp_own.status, 200)
        self.assertTrue(json.loads(resp_own.text)["stopped"])
        self.assertNotIn(501, self.m._alarms)
        self.assertNotIn(rec_user.id, self.m._alarm_by_watch)


if __name__ == "__main__":
    unittest.main()
