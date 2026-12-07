"""v3.1.0 Phase A tests: revised plan quotas, system subpage hard cap, custom superadmin quota overrides & reset."""
from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock

import aiohttp

from webmonitor.bot import AdminBot
from webmonitor.config import parse_config
from webmonitor.engine import Monitor
from webmonitor.miniapp import make_admin_token, miniapp_secret
from webmonitor.storage import Store
from webmonitor.tenants import (
    DEFAULT_SYSTEM_SUBPAGE_HARD_CAP,
    PLANS,
    QuotaError,
    TenantUser,
    check_watch_quota,
    effective_subpage_cap,
    enforce_watch_limits,
)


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
        return {}


def _cb(uid: str, data: str) -> dict:
    return {
        "callback_query": {
            "id": "cb1",
            "from": {"id": int(uid), "first_name": "Tester"},
            "message": {"message_id": 42, "chat": {"id": int(uid), "type": "private"}},
            "data": data,
        }
    }


def _msg(uid: str, text: str) -> dict:
    return {
        "message": {
            "message_id": 99,
            "date": int(time.time()),
            "chat": {"id": int(uid), "type": "private"},
            "from": {"id": int(uid), "first_name": "Tester"},
            "text": text,
        }
    }


class PhaseAPlanAndSystemCapTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self._tmp.name) / "monitor.db")

    def tearDown(self):
        self.store.close()
        self._tmp.cleanup()

    def test_revised_plans_and_grandfathering(self):
        self.assertEqual(PLANS["free"].max_watches, 3)
        self.assertEqual(PLANS["free"].max_subpages, 0)
        self.assertTrue(PLANS["free"].allow_ai)

        self.assertEqual(PLANS["pro"].max_watches, 12)
        self.assertEqual(PLANS["pro"].max_subpages, 0)
        self.assertTrue(PLANS["pro"].allow_ai)

        self.assertEqual(PLANS["superadmin"].max_watches, 0)
        self.assertEqual(PLANS["superadmin"].max_subpages, 0)
        self.assertTrue(PLANS["superadmin"].allow_ai)

        # Grandfathering: pro user with 15 existing watches can edit existing watches,
        # but cannot add a 16th until count < 12.
        pro_u = TenantUser(user_id="501", role="user", plan="pro", status="active")
        enforce_watch_limits(pro_u, {"interval_seconds": 60, "crawl": {"max_pages": 250}}, is_new=False)
        with self.assertRaises(QuotaError):
            check_watch_quota(pro_u, 15)
        with self.assertRaises(QuotaError):
            check_watch_quota(pro_u, 12)
        check_watch_quota(pro_u, 11)

    def test_system_subpage_hard_cap_and_superadmin_exemption(self):
        self.assertEqual(self.store.get_system_subpage_hard_cap(), DEFAULT_SYSTEM_SUBPAGE_HARD_CAP)
        free_u = TenantUser(user_id="601", role="user", plan="free", status="active")
        sa_u = TenantUser(user_id="1", role="superadmin", plan="superadmin", status="active")

        # Default cap = 300: 300 ok, 301 blocked for free; 1500 ok for superadmin
        self.assertEqual(effective_subpage_cap(free_u, 300), 300)
        self.assertEqual(effective_subpage_cap(sa_u, 300), 0)
        enforce_watch_limits(free_u, {"interval_seconds": 300, "crawl": {"max_pages": 300}}, system_subpage_hard_cap=300)
        with self.assertRaises(QuotaError):
            enforce_watch_limits(free_u, {"interval_seconds": 300, "crawl": {"max_pages": 301}}, system_subpage_hard_cap=300)
        enforce_watch_limits(sa_u, {"interval_seconds": 15, "crawl": {"max_pages": 1500}}, system_subpage_hard_cap=50)

        # Lowering system cap to 50 applies immediately; setting to 0 makes it unlimited
        self.store.set_system_subpage_hard_cap(50)
        self.assertEqual(self.store.get_system_subpage_hard_cap(), 50)
        with self.assertRaises(QuotaError):
            enforce_watch_limits(free_u, {"interval_seconds": 300, "crawl": {"max_pages": 51}}, system_subpage_hard_cap=50)

        self.store.set_system_subpage_hard_cap(0)
        self.assertEqual(effective_subpage_cap(free_u, 0), 0)
        enforce_watch_limits(free_u, {"interval_seconds": 300, "crawl": {"max_pages": 1500}}, system_subpage_hard_cap=0)

        # Per-user max_subpages override takes min with positive system cap
        capped_u = TenantUser(user_id="602", role="user", plan="free", status="active", max_subpages=80)
        self.assertEqual(effective_subpage_cap(capped_u, 300), 80)
        self.assertEqual(effective_subpage_cap(capped_u, 50), 50)
        self.assertEqual(effective_subpage_cap(capped_u, 0), 80)

    def test_store_update_user_overrides_and_reset_to_null(self):
        self.store.upsert_user("701", name="Custom User", role="user", plan="free", status="active")
        row = self.store.update_user(
            "701", max_watches=8, min_interval=45, max_subpages=120,
            allow_browser=True, allow_proxy=True, allow_ai=False,
        )
        u = TenantUser.from_row(row)
        lim = u.effective_limits()
        self.assertEqual(lim.max_watches, 8)
        self.assertEqual(lim.min_interval, 45)
        self.assertEqual(lim.max_subpages, 120)
        self.assertTrue(lim.allow_browser)
        self.assertTrue(lim.allow_proxy)
        self.assertFalse(lim.allow_ai)

        # Reset overrides -> all override columns become SQL NULL, inheriting free plan defaults
        row2 = self.store.update_user("701", reset_overrides=True)
        self.assertIsNone(row2["max_watches"])
        self.assertIsNone(row2["min_interval"])
        self.assertIsNone(row2["max_subpages"])
        self.assertIsNone(row2["allow_browser"])
        self.assertIsNone(row2["allow_proxy"])
        self.assertIsNone(row2["allow_ai"])
        lim2 = TenantUser.from_row(row2).effective_limits()
        self.assertEqual(lim2.max_watches, 3)
        self.assertEqual(lim2.min_interval, 300)
        self.assertFalse(lim2.allow_browser)
        self.assertTrue(lim2.allow_ai)


class PhaseAMiniAppAndBotQuotaTests(unittest.IsolatedAsyncioTestCase):
    BOT_TOKEN = "999999:TEST_PHASEA_V31_SECRET"
    SUPER_UID = "1001"
    USER_A = "2001"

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
        self.mon.notifier.send_text = AsyncMock(return_value=True)

        self.store.upsert_user(self.SUPER_UID, role="superadmin", status="active", plan="superadmin", name="Admin")
        self.store.upsert_user(self.USER_A, role="user", status="active", plan="free", name="Alice")
        self.client = aiohttp.ClientSession()

    async def asyncTearDown(self):
        await self.client.close()
        await self.mon.close()
        self._tmpdir.cleanup()

    def _hdr(self, uid: str) -> dict[str, str]:
        return {"X-Admin-Token": make_admin_token(self.secret, uid), "Origin": self.base}

    async def test_miniapp_admin_custom_quota_system_cap_and_403_guard(self):
        hdr_sa = self._hdr(self.SUPER_UID)
        hdr_u = self._hdr(self.USER_A)

        # Non-superadmin blocked from /api/app/admin/settings & /api/app/admin/users/{uid}
        async with self.client.post(f"{self.base}/api/app/admin/settings", headers=hdr_u, json={"system_max_subpages_hard_cap": 50}) as r:
            self.assertEqual(r.status, 403)
        async with self.client.post(f"{self.base}/api/app/admin/users/{self.USER_A}", headers=hdr_u, json={"max_watches": 99}) as r:
            self.assertEqual(r.status, 403)

        # Superadmin updates system hard cap to 50 and verifies runtime Monitor cap
        async with self.client.post(f"{self.base}/api/app/admin/settings", headers=hdr_sa, json={"system_max_subpages_hard_cap": 50}) as r:
            self.assertEqual(r.status, 200)
            self.assertEqual((await r.json())["system_max_subpages_hard_cap"], 50)

        rec_a = self.mon.registry.add(
            {"id": "crawl_a", "name": "Crawl A", "url": "https://example.com/ca", "interval_seconds": 300, "crawl": {"max_pages": 120}},
            owner_id=self.USER_A,
        )
        self.assertEqual(self.mon._effective_crawl_max_pages(rec_a.watch), 50)

        # Superadmin sets custom quota max_watches=8, min_interval=45, allow_browser=True, allow_ai=False
        async with self.client.post(
            f"{self.base}/api/app/admin/users/{self.USER_A}",
            headers=hdr_sa,
            json={"max_watches": 8, "min_interval": 45, "allow_browser": True, "allow_ai": False},
        ) as r:
            self.assertEqual(r.status, 200)
            body = await r.json()
            self.assertEqual(body["user"]["overrides"]["max_watches"], 8)
            self.assertEqual(body["user"]["effective"]["max_watches"], 8)
            self.assertEqual(body["user"]["effective"]["min_interval"], 45)
            self.assertTrue(body["user"]["effective"]["allow_browser"])
            self.assertFalse(body["user"]["effective"]["allow_ai"])

        # Overview includes overrides, effective, and system_max_subpages_hard_cap
        async with self.client.get(f"{self.base}/api/app/admin/overview", headers=hdr_sa) as r:
            self.assertEqual(r.status, 200)
            ov = await r.json()
            self.assertEqual(ov["system_max_subpages_hard_cap"], 50)
            u_entry = next(u for u in ov["users"] if u["user_id"] == self.USER_A)
            self.assertEqual(u_entry["overrides"]["max_watches"], 8)
            self.assertEqual(u_entry["effective"]["max_watches"], 8)

        # Reset overrides -> back to free plan defaults (max_watches=3, allow_ai=True)
        async with self.client.post(
            f"{self.base}/api/app/admin/users/{self.USER_A}",
            headers=hdr_sa,
            json={"reset_overrides": True},
        ) as r:
            self.assertEqual(r.status, 200)
            body = await r.json()
            self.assertIsNone(body["user"]["overrides"]["max_watches"])
            self.assertEqual(body["user"]["effective"]["max_watches"], 3)
            self.assertTrue(body["user"]["effective"]["allow_ai"])

    async def test_bot_superadmin_custom_quota_and_system_cap_flow(self):
        bot = AdminBot(self.mon)
        bot.tg = _DummyTg()

        # Open custom quota menu for USER_A -> set max_watches=8 via text prompt
        await bot.handle_update(_cb(self.SUPER_UID, f"sa:q:{self.USER_A}"))
        await bot.handle_update(_cb(self.SUPER_UID, f"sa:mw:{self.USER_A}"))
        await bot.handle_update(_msg(self.SUPER_UID, "8"))
        self.assertEqual(self.store.get_user(self.USER_A)["max_watches"], 8)

        # Toggle allow_ai off, then reset overrides
        await bot.handle_update(_cb(self.SUPER_UID, f"sa:ta:{self.USER_A}"))
        self.assertEqual(self.store.get_user(self.USER_A)["allow_ai"], 0)
        await bot.handle_update(_cb(self.SUPER_UID, f"sa:qr:{self.USER_A}"))
        self.assertIsNone(self.store.get_user(self.USER_A)["max_watches"])
        self.assertIsNone(self.store.get_user(self.USER_A)["allow_ai"])

        # Change system subpage hard cap via bot
        await bot.handle_update(_cb(self.SUPER_UID, "sa:sc"))
        await bot.handle_update(_msg(self.SUPER_UID, "0"))
        self.assertEqual(self.store.get_system_subpage_hard_cap(), 0)

        # Verify all callback_data generated in quota & admin menus stay <= 64 UTF-8 bytes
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
