"""Phase 4B tests: multi-tenant MiniApp auth, anti-IDOR matrix, quotas/anti-OOM, channels CRUD, and superadmin API."""
from __future__ import annotations

import hashlib
import hmac
import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from urllib.parse import urlencode

import aiohttp

from webmonitor.analyzer import Analysis
from webmonitor.config import parse_config
from webmonitor.engine import Monitor
from webmonitor.miniapp import make_admin_token, miniapp_secret


def _make_tg_init_data(bot_token: str, user_id: int, username: str = "user", first_name: str = "Test") -> str:
    user_json = json.dumps(
        {"id": user_id, "username": username, "first_name": first_name},
        separators=(",", ":"),
    )
    fields = {
        "auth_date": str(int(time.time())),
        "query_id": "AAEAAAE",
        "user": user_json,
    }
    data_check = "\n".join(f"{k}={v}" for k, v in sorted(fields.items()))
    secret_key = hmac.new(b"WebAppData", bot_token.encode("utf-8"), hashlib.sha256).digest()
    sig = hmac.new(secret_key, data_check.encode("utf-8"), hashlib.sha256).hexdigest()
    fields["hash"] = sig
    return urlencode(fields)


class Phase4BMiniAppTests(unittest.IsolatedAsyncioTestCase):
    BOT_TOKEN = "999999:TEST_PHASE4B_SECRET_TOKEN"
    SUPER_UID = "1001"
    USER_A = "2001"
    USER_B = "2002"
    PENDING_UID = "3001"
    SUSPENDED_UID = "4001"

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
        self.registry = self.mon.registry
        self.port = self.mon.challenge._site._server.sockets[0].getsockname()[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.secret = miniapp_secret(self.store)

        # Avoid real network calls on check_watch / notifier
        self.mon.check_watch = AsyncMock(return_value="بدون تغییر")
        self.mon.notifier.send_text = AsyncMock(return_value=True)

        # Seed users
        self.store.upsert_user(self.SUPER_UID, role="superadmin", status="active", plan="superadmin", name="Super Admin")
        self.store.upsert_user(self.USER_A, role="user", status="active", plan="free", name="Alice")
        self.store.upsert_user(self.USER_B, role="user", status="active", plan="pro", name="Bob")
        self.store.upsert_user(self.SUSPENDED_UID, role="user", status="suspended", plan="free", name="Banned")

        # Seed sites for A and B
        self.site_a = self.registry.add(
            {"id": "site_a", "name": "Site A", "url": "https://example.com/a", "interval_seconds": 300},
            owner_id=self.USER_A,
        )
        self.site_b = self.registry.add(
            {"id": "site_b", "name": "Site B", "url": "https://example.com/b", "interval_seconds": 300},
            owner_id=self.USER_B,
        )

        # Seed pages & events for A and B
        self.store.record_page(self.site_a.id, "https://example.com/a", title="Title A", digest="h1", snapshot="hello alice secret")
        self.store.record_page(self.site_b.id, "https://example.com/b", title="Title B", digest="h2", snapshot="hello bob private")
        self.ev_a = self.store.add_event(
            self.site_a.id, "https://example.com/a", "change", "Alice Change",
            {"header": "<b>Alice Diff</b>", "blocks": ["<s>oldA</s> <b><u>newA</u></b>"]},
            owner_id=self.USER_A,
        )
        self.ev_b = self.store.add_event(
            self.site_b.id, "https://example.com/b", "change", "Bob Change",
            {"header": "<b>Bob Diff</b>", "blocks": ["<s>oldB</s> <b><u>newB</u></b>"]},
            owner_id=self.USER_B,
        )
        self.client = aiohttp.ClientSession()

    async def asyncTearDown(self):
        await self.client.close()
        await self.mon.close()
        self._tmpdir.cleanup()

    def _hdr_tg(self, uid: str, username: str = "u", first_name: str = "User") -> dict[str, str]:
        return {
            "X-Telegram-Init-Data": _make_tg_init_data(self.BOT_TOKEN, int(uid), username=username, first_name=first_name),
            "Origin": self.base,
        }

    def _hdr_tok(self, uid: str) -> dict[str, str]:
        tok = make_admin_token(self.secret, uid)
        return {
            "X-Admin-Token": tok,
            "Origin": self.base,
        }

    # ------------------------------------------------------------------ 1. Auth & Pending/Suspended
    async def test_auth_pending_invite_redemption_and_suspended(self):
        # Pending user auto-created under default approval mode via Telegram initData
        async with self.client.get(f"{self.base}/api/app/state", headers=self._hdr_tg(self.PENDING_UID, "newbie", "Newbie")) as r:
            self.assertEqual(r.status, 200)
            data = await r.json()
            self.assertTrue(data["ok"])
            self.assertEqual(data["account_status"], "pending")
            self.assertEqual(data["sites"], [])

        # Pending user cannot add a site
        async with self.client.post(
            f"{self.base}/api/app/add",
            headers=self._hdr_tg(self.PENDING_UID),
            json={"url": "https://example.com/new"},
        ) as r_add:
            self.assertEqual(r_add.status, 403)

        # Superadmin creates an invite code
        async with self.client.post(
            f"{self.base}/api/app/admin/invites",
            headers=self._hdr_tok(self.SUPER_UID),
            json={"plan": "pro", "max_uses": 1},
        ) as r_inv:
            self.assertEqual(r_inv.status, 200)
            code = (await r_inv.json())["invite"]["code"]

        # Pending user redeems the invite code -> immediately active with pro plan!
        async with self.client.post(
            f"{self.base}/api/app/account/redeem-invite",
            headers=self._hdr_tg(self.PENDING_UID),
            json={"code": code},
        ) as r_red:
            self.assertEqual(r_red.status, 200)
            red_data = await r_red.json()
            self.assertEqual(red_data["account"]["status"], "active")
            self.assertEqual(red_data["account"]["plan"], "pro")

        # Now state shows active
        async with self.client.get(f"{self.base}/api/app/state", headers=self._hdr_tg(self.PENDING_UID)) as r2:
            self.assertEqual((await r2.json())["account_status"], "active")

        # Suspended user gets account_status=suspended on state and 403 on mutations
        async with self.client.get(f"{self.base}/api/app/state", headers=self._hdr_tok(self.SUSPENDED_UID)) as r_susp:
            self.assertEqual(r_susp.status, 200)
            self.assertEqual((await r_susp.json())["account_status"], "suspended")

        async with self.client.post(
            f"{self.base}/api/app/add",
            headers=self._hdr_tok(self.SUSPENDED_UID),
            json={"url": "https://example.com/nope"},
        ) as r_susp_add:
            self.assertEqual(r_susp_add.status, 403)

    # ------------------------------------------------------------------ 2. Full Anti-IDOR Matrix
    async def test_anti_idor_matrix_user_a_vs_user_b(self):
        hdr_a = self._hdr_tok(self.USER_A)
        hdr_b = self._hdr_tok(self.USER_B)

        # State isolation
        async with self.client.get(f"{self.base}/api/app/state", headers=hdr_a) as r:
            st_a = await r.json()
        async with self.client.get(f"{self.base}/api/app/state", headers=hdr_b) as r:
            st_b = await r.json()
        self.assertEqual([s["id"] for s in st_a["sites"]], ["site_a"])
        self.assertEqual([s["id"] for s in st_b["sites"]], ["site_b"])

        # Foreign site detail, check, update, delete, reset, cookies, clone, archive -> all 404
        b_key = self.site_b.key
        for method, path, payload in [
            ("GET", f"/api/app/site/{b_key}", None),
            ("POST", f"/api/app/site/{b_key}/check", {}),
            ("POST", f"/api/app/site/{b_key}/update", {"name": "Hacked"}),
            ("POST", f"/api/app/site/{b_key}/delete", {}),
            ("POST", f"/api/app/site/{b_key}/reset", {}),
            ("POST", f"/api/app/site/{b_key}/cookies", {"cookies": "a=b"}),
            ("POST", f"/api/app/site/{b_key}/clone", {}),
            ("GET", f"/api/app/site/{b_key}/archive", None),
        ]:
            async with self.client.request(method, f"{self.base}{path}", headers=hdr_a, json=payload) as r:
                self.assertEqual(r.status, 404, f"Expected 404 for {method} {path}, got {r.status}")

        # Bulk action with foreign key affects 0 sites
        async with self.client.post(f"{self.base}/api/app/bulk", headers=hdr_a, json={"keys": [b_key], "action": "delete"}) as r_bulk:
            self.assertEqual(r_bulk.status, 200)
            self.assertEqual((await r_bulk.json())["affected"], 0)
        self.assertIsNotNone(self.registry.get(key=b_key, owner_id=self.USER_B))

        # Events & search isolation
        async with self.client.get(f"{self.base}/api/app/events", headers=hdr_a) as r:
            evs_a = await r.json()
        self.assertEqual([e["id"] for e in evs_a["events"]], [self.ev_a])
        async with self.client.get(f"{self.base}/api/app/search?q=Bob", headers=hdr_a) as r:
            srch_a = await r.json()
        self.assertEqual(srch_a["results"], [])

        # Foreign event report -> 404; own event report -> 200
        async with self.client.get(f"{self.base}/api/app/event/{self.ev_b}/report", headers=hdr_a) as r:
            self.assertEqual(r.status, 404)
        async with self.client.get(f"{self.base}/api/app/event/{self.ev_a}/report", headers=hdr_a) as r_rep:
            self.assertEqual(r_rep.status, 200)
            self.assertIn("download_url", await r_rep.json())

        # Challenge isolation
        sess_b = self.mon.challenge.create(
            watch_id=self.site_b.id, watch_label="Site B", url="https://example.com/b", owner_id=self.USER_B,
        )
        sess_b.frame_fn = AsyncMock(return_value=b"\xff\xd8\xff\xe0")
        async with self.client.get(f"{self.base}/api/app/challenge/{sess_b.token}/frame", headers=hdr_a) as r:
            self.assertEqual(r.status, 404)
        async with self.client.post(f"{self.base}/api/app/challenge/{sess_b.token}/action", headers=hdr_a, json={"action": "cancel"}) as r:
            self.assertEqual(r.status, 404)

        # Per-owner cleanup-cache does NOT touch User B's pages
        async with self.client.post(f"{self.base}/api/app/cleanup-cache", headers=hdr_a, json={"clear_cookies": False}) as r_clean:
            self.assertEqual(r_clean.status, 200)
        self.assertEqual(len(self.store.page_rows(self.site_a.id)), 0)
        self.assertEqual(len(self.store.page_rows(self.site_b.id)), 1)

        # Per-owner factory-reset does NOT delete User B's site
        async with self.client.post(f"{self.base}/api/app/factory-reset", headers=hdr_a, json={"confirm": True}) as r_fr:
            self.assertEqual(r_fr.status, 200)
        self.assertEqual(len(self.registry.records(owner_id=self.USER_A)), 0)
        self.assertEqual(len(self.registry.records(owner_id=self.USER_B)), 1)

    # ------------------------------------------------------------------ 3. Quotas & Anti-OOM Locks
    async def test_quotas_and_anti_oom_locks(self):
        hdr_a = self._hdr_tok(self.USER_A)  # free plan: max_watches=3, allow_browser=0

        # Free user already has 1 site (site_a); add 2 more -> ok; 4th -> 403
        with patch("webmonitor.miniapp.netguard.ensure_public_url", return_value=None):
            for i in range(2):
                async with self.client.post(
                    f"{self.base}/api/app/add",
                    headers=hdr_a,
                    json={"url": f"https://example.com/extra{i}", "interval_seconds": 300},
                ) as r:
                    self.assertEqual(r.status, 200)
            async with self.client.post(
                f"{self.base}/api/app/add",
                headers=hdr_a,
                json={"url": "https://example.com/overquota", "interval_seconds": 300},
            ) as r_over:
                self.assertEqual(r_over.status, 403)

        # Custom proxy forbidden for free user (403); loopback/private proxy rejected for pro user (400)
        async with self.client.post(
            f"{self.base}/api/app/site/{self.site_a.key}/update",
            headers=hdr_a,
            json={"proxy": "socks5://127.0.0.1:40000"},
        ) as r_prx:
            self.assertEqual(r_prx.status, 403)

        self.store.update_user(self.USER_B, allow_proxy=True)
        hdr_b = self._hdr_tok(self.USER_B)
        async with self.client.post(
            f"{self.base}/api/app/site/{self.site_b.key}/update",
            headers=hdr_b,
            json={"proxy": "socks5://127.0.0.1:40000"},
        ) as r_prx_b:
            self.assertIn(r_prx_b.status, (400, 403))

        # Foreign target_chat_id rejected with 403
        self.store.upsert_user_channel(self.USER_B, "-100999888777", title="Bob Chan")
        async with self.client.post(
            f"{self.base}/api/app/site/{self.site_a.key}/update",
            headers=hdr_a,
            json={"target_chat_id": "-100999888777"},
        ) as r_tch:
            self.assertEqual(r_tch.status, 403)

        # allow_browser=0 blocks live screenshot with 403
        async with self.client.post(f"{self.base}/api/app/site/{self.site_a.key}/screenshot", headers=hdr_a) as r_shot:
            self.assertEqual(r_shot.status, 403)

        # allow_browser=0 passes browser=None to analyze()
        with patch("webmonitor.miniapp.analyze", new_callable=AsyncMock) as mock_an:
            mock_an.return_value = Analysis(
                url="https://example.com", final_url="https://example.com", title="Ex",
                engine="http", elapsed=0.1,
            )
            async with self.client.post(f"{self.base}/api/app/analyze", headers=hdr_a, json={"url": "https://example.com"}) as r_an:
                self.assertEqual(r_an.status, 200)
                self.assertIsNone(mock_an.call_args.kwargs.get("browser"))

    # ------------------------------------------------------------------ 4. Channels CRUD & Site Target
    async def test_channels_crud_and_site_target_cleanup(self):
        hdr_a = self._hdr_tok(self.USER_A)
        hdr_b = self._hdr_tok(self.USER_B)

        self.mon.notifier.call = AsyncMock(return_value={})

        async def fake_bind(tg, store, owner_id, chat_id):
            return store.upsert_user_channel(owner_id, "-1001234567890", title="Alice Alerts")

        with patch("webmonitor.miniapp.verify_and_bind_channel", side_effect=fake_bind):
            async with self.client.post(f"{self.base}/api/app/channels", headers=hdr_a, json={"chat_id": "@alice_alerts"}) as r_add:
                self.assertEqual(r_add.status, 200)
                ch = (await r_add.json())["channel"]
                ch_id = ch["id"]

        # List channels
        async with self.client.get(f"{self.base}/api/app/channels", headers=hdr_a) as r_list:
            self.assertEqual(len((await r_list.json())["channels"]), 1)

        # User B cannot test, toggle, or delete User A's channel (anti-IDOR)
        async with self.client.post(f"{self.base}/api/app/channels/{ch_id}/test", headers=hdr_b) as r:
            self.assertEqual(r.status, 404)
        async with self.client.post(f"{self.base}/api/app/channels/{ch_id}/toggle", headers=hdr_b) as r:
            self.assertEqual(r.status, 404)
        async with self.client.delete(f"{self.base}/api/app/channels/{ch_id}", headers=hdr_b) as r:
            self.assertEqual(r.status, 404)

        # User A tests and toggles channel
        async with self.client.post(f"{self.base}/api/app/channels/{ch_id}/test", headers=hdr_a) as r_test:
            self.assertEqual(r_test.status, 200)
        async with self.client.post(f"{self.base}/api/app/channels/{ch_id}/toggle", headers=hdr_a) as r_tog:
            self.assertFalse((await r_tog.json())["enabled"])

        # Bind site_a to this channel
        async with self.client.post(
            f"{self.base}/api/app/site/{self.site_a.key}/update",
            headers=hdr_a,
            json={"target_chat_id": "-1001234567890"},
        ) as r_bind:
            self.assertEqual(r_bind.status, 200)
        self.assertEqual(self.registry.get(watch_id=self.site_a.id, owner_id=self.USER_A).target_chat_id, "-1001234567890")

        # Delete channel -> clears target_chat_id on site_a
        async with self.client.delete(f"{self.base}/api/app/channels/{ch_id}", headers=hdr_a) as r_del:
            self.assertEqual(r_del.status, 200)
        self.assertEqual(self.registry.get(watch_id=self.site_a.id, owner_id=self.USER_A).target_chat_id, "")

    # ------------------------------------------------------------------ 5. Superadmin Endpoints
    async def test_superadmin_endpoints_and_protection(self):
        hdr_a = self._hdr_tok(self.USER_A)
        hdr_sa = self._hdr_tok(self.SUPER_UID)

        # Non-superadmin blocked from all /api/app/admin/*
        async with self.client.get(f"{self.base}/api/app/admin/overview", headers=hdr_a) as r:
            self.assertEqual(r.status, 403)
        async with self.client.post(f"{self.base}/api/app/admin/registration-mode", headers=hdr_a, json={"mode": "open"}) as r:
            self.assertEqual(r.status, 403)
        async with self.client.post(f"{self.base}/api/app/admin/users/{self.USER_B}", headers=hdr_a, json={"status": "suspended"}) as r:
            self.assertEqual(r.status, 403)
        async with self.client.post(f"{self.base}/api/app/admin/invites", headers=hdr_a, json={"plan": "free"}) as r:
            self.assertEqual(r.status, 403)

        # Superadmin overview
        async with self.client.get(f"{self.base}/api/app/admin/overview", headers=hdr_sa) as r_ov:
            self.assertEqual(r_ov.status, 200)
            ov = await r_ov.json()
            self.assertEqual(ov["registration_mode"], "approval")
            self.assertGreaterEqual(ov["stats"]["users_total"], 4)

        # Toggle registration mode
        async with self.client.post(f"{self.base}/api/app/admin/registration-mode", headers=hdr_sa, json={"mode": "open"}) as r_mode:
            self.assertEqual(r_mode.status, 200)
            self.assertEqual((await r_mode.json())["registration_mode"], "open")

        # Anti-self-suspension guard
        async with self.client.post(
            f"{self.base}/api/app/admin/users/{self.SUPER_UID}",
            headers=hdr_sa,
            json={"status": "suspended"},
        ) as r_self:
            self.assertEqual(r_self.status, 400)

        # Upgrade USER_A to pro
        async with self.client.post(
            f"{self.base}/api/app/admin/users/{self.USER_A}",
            headers=hdr_sa,
            json={"plan": "pro", "status": "active"},
        ) as r_up:
            self.assertEqual(r_up.status, 200)
            self.assertEqual((await r_up.json())["user"]["plan"], "pro")


if __name__ == "__main__":
    unittest.main()
