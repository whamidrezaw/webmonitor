"""Regression tests for Wave 2.1: data integrity, atomic invites, and import isolation."""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from zoneinfo import ZoneInfo

os.environ.setdefault("WEBMONITOR_SKIP_BROWSER", "1")

from aiohttp.test_utils import make_mocked_request

from webmonitor.ai_gemini import AiResult, AiUserConfig
from webmonitor.archive import build_site_archive
from webmonitor.bot import AdminBot
from webmonitor.config import parse_config
from webmonitor.engine import Monitor
from webmonitor.miniapp import make_admin_token, miniapp_secret


def _make_config(tmp: Path):
    raw = {
        "timezone": "Asia/Tehran",
        "data_dir": str(tmp / "data"),
        "telegram": {
            "token": "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ12345",
            "chat_ids": ["-1001234567890"],
            "admin_ids": [],
        },
        "watches": [],
    }
    return parse_config(raw, tmp / "monitor-config.json")


class Wave21DataIntegrityTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.cfg = _make_config(self.tmp)
        self.monitor = Monitor(self.cfg, dry_run=True)
        self.monitor.store.upsert_user("1000", name="SuperAdmin", role="superadmin", plan="superadmin", status="active")
        self.monitor.store.upsert_user("2001", name="TenantA", role="user", plan="pro", status="active")
        self.monitor.store.upsert_user("2002", name="TenantB", role="user", plan="pro", status="active")
        self.monitor.store.upsert_user("2003", name="PendingUser", role="user", plan="free", status="pending")
        self.app = self.monitor.miniapp
        self.secret = miniapp_secret(self.monitor.store)

    async def asyncTearDown(self) -> None:
        await self.monitor.close()
        self._tmp.cleanup()

    async def test_bug002_atomic_invite_redeem_and_active_user_rejection(self):
        # 1. Active user cannot redeem an invite code; used_count must remain 0
        self.monitor.store.create_invite_code("WM-ACT-01", plan="pro", max_uses=1, created_by="1000")
        with self.assertRaises(ValueError) as ctx:
            self.monitor.store.redeem_invite_for_user("WM-ACT-01", "2001")
        self.assertIn("فعال", str(ctx.exception))
        self.assertEqual(self.monitor.store.get_invite_code("WM-ACT-01")["used_count"], 0)

        # MiniApp endpoint also rejects active user without consuming the invite
        tok_active = make_admin_token(self.secret, "2001")
        req = make_mocked_request(
            "POST",
            "/api/app/account/redeem-invite",
            headers={"X-Admin-Token": tok_active},
        )
        req.json = AsyncMock(return_value={"code": "WM-ACT-01"})
        resp = await self.app.handle_redeem_invite(req)
        self.assertEqual(resp.status, 400)
        self.assertEqual(self.monitor.store.get_invite_code("WM-ACT-01")["used_count"], 0)

        # 2. Invalid plan in invite_codes rolls back / never increments used_count
        with self.monitor.store._lock, self.monitor.store.conn:
            self.monitor.store.conn.execute(
                "INSERT INTO invite_codes (code, plan, max_uses, used_count, created_by, created) "
                "VALUES ('WM-BAD-PLAN', 'enterprise', 1, 0, '1000', 1000.0)"
            )
        with self.assertRaises(ValueError):
            self.monitor.store.redeem_invite_for_user("WM-BAD-PLAN", "2003")
        self.assertEqual(self.monitor.store.get_invite_code("WM-BAD-PLAN")["used_count"], 0)
        self.assertEqual(self.monitor.store.get_user("2003")["status"], "pending")

        # 3. Pending user redeems valid invite atomically
        inv, user = self.monitor.store.redeem_invite_for_user("WM-ACT-01", "2003")
        self.assertEqual(inv["used_count"], 1)
        self.assertEqual(user["status"], "active")
        self.assertEqual(user["plan"], "pro")

    async def test_conf001_cross_tenant_import_reassigns_colliding_watch_id(self):
        rec_a = self.monitor.registry.add(
            {"id": "shared-embassy", "url": "https://example.com/a", "name": "Site A"},
            created_by="2001",
            owner_id="2001",
        )
        self.assertEqual(rec_a.id, "shared-embassy")

        # Tenant B imports via MiniApp with colliding id="shared-embassy"
        tok_b = make_admin_token(self.secret, "2002")
        req = make_mocked_request(
            "POST",
            "/api/app/import",
            headers={"X-Admin-Token": tok_b},
        )
        req.json = AsyncMock(
            return_value={
                "watches": [
                    {"id": "shared-embassy", "url": "https://example.org/b", "label": "Site B"},
                ]
            }
        )
        with patch("webmonitor.miniapp.netguard.is_public_host", new=AsyncMock(return_value=True)), \
             patch.object(self.monitor, "apply_watch", new=AsyncMock()):
            resp = await self.app.handle_import(req)
        self.assertEqual(resp.status, 200)
        body = json.loads(resp.text)
        self.assertEqual(body["added"], 1)
        self.assertEqual(body["invalid"], 0)

        b_watches = self.monitor.registry.records(owner_id="2002")
        self.assertEqual(len(b_watches), 1)
        self.assertNotEqual(b_watches[0].id, "shared-embassy")
        # Tenant A's watch remains untouched
        a_watch = self.monitor.registry.get(watch_id="shared-embassy", owner_id="2001")
        self.assertIsNotNone(a_watch)
        self.assertEqual(a_watch.label, "Site A")

        # Tenant B also imports via Bot confirm_import with colliding id="shared-embassy"
        bot = AdminBot(self.monitor)
        bot.tg = SimpleNamespace(
            send_text=AsyncMock(return_value={}),
            edit_text=AsyncMock(return_value={}),
        )
        bot._session("2002").pending_import = [
            {"id": "shared-embassy", "url": "https://example.net/b2", "label": "Site B2"},
        ]
        with patch.object(self.monitor, "apply_watch", new=AsyncMock()):
            await bot.confirm_import("2002", "2002", accepted=True)
        b_watches_after = self.monitor.registry.records(owner_id="2002")
        self.assertEqual(len(b_watches_after), 2)
        self.assertTrue(all(w.id != "shared-embassy" for w in b_watches_after))

    async def test_bug009_curated_ai_links_to_exact_event_id_under_concurrency(self):
        rec = self.monitor.registry.add(
            {"id": "ev-watch", "url": "https://example.com/ev", "label": "EV Watch"},
            created_by="2001",
            owner_id="2001",
        )
        ev_id_1 = self.monitor.store.record_page(
            rec.id,
            "https://example.com/ev",
            digest="d1",
            snapshot="first snapshot",
            changed=True,
            event=("change", "first change", {"text": "first"}, "sent"),
        )
        self.assertIsInstance(ev_id_1, int)

        # Simulate a newer event arriving before _save_curated_analysis_for_latest_event runs
        ev_id_2 = self.monitor.store.record_page(
            rec.id,
            "https://example.com/ev",
            digest="d2",
            snapshot="second snapshot",
            changed=True,
            event=("change", "second change", {"text": "second"}, "sent"),
        )
        self.assertNotEqual(ev_id_1, ev_id_2)

        ai_cfg = AiUserConfig(api_key="AIzaSyDummyKeyForTest123456", model="gemini-2.5-flash", language="fa", style="summary")
        curated = (
            "2001",
            ai_cfg,
            AiResult(ok=True, model="gemini-2.5-flash", markdown="خلاصه", telegram_html="<b>خلاصه</b>"),
        )
        self.monitor._save_curated_analysis_for_latest_event(rec.watch, "https://example.com/ev", curated, event_id=ev_id_1)

        with self.monitor.store._lock:
            rows = self.monitor.store.conn.execute(
                "SELECT source_id FROM ai_analyses WHERE owner_id = ? AND source_kind = 'event'",
                ("2001",),
            ).fetchall()
        self.assertEqual([r["source_id"] for r in rows], [str(ev_id_1)])

    async def test_bug007_archive_connection_enforces_query_only(self):
        rec = self.monitor.registry.add(
            {"id": "arc-watch", "url": "https://example.com/arc", "label": "Arc Watch"},
            created_by="2001",
            owner_id="2001",
        )
        self.monitor.store.record_page(rec.id, "https://example.com/arc", title="Arc", digest="d1", snapshot="hello")

        real_connect = sqlite3.connect
        seen_conns: list[sqlite3.Connection] = []

        class _ConnProxy:
            def __init__(self, inner: sqlite3.Connection) -> None:
                object.__setattr__(self, "_inner", inner)

            def __getattr__(self, name: str):
                return getattr(self._inner, name)

            def __setattr__(self, name: str, value) -> None:
                setattr(self._inner, name, value)

            def close(self) -> None:
                # Verify query_only=ON before closing
                qonly = self._inner.execute("PRAGMA query_only").fetchone()[0]
                if qonly != 1:
                    raise AssertionError(f"expected PRAGMA query_only=1, got {qonly}")
                with self.assertRaises_ro():
                    self._inner.execute("DELETE FROM pages")
                self._inner.close()

            def assertRaises_ro(self):
                return _ExpectOperationalError()

        class _ExpectOperationalError:
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc_val, exc_tb):
                return exc_type is not None and issubclass(exc_type, sqlite3.OperationalError)

        def _spy_connect(*args, **kwargs):
            conn = real_connect(*args, **kwargs)
            seen_conns.append(conn)
            return _ConnProxy(conn)

        with patch("webmonitor.archive.sqlite3.connect", side_effect=_spy_connect):
            res = build_site_archive(
                self.monitor.store.path,
                self.cfg.data_dir,
                watch_id=rec.id,
                watch_label=rec.label,
                watch_url="https://example.com/arc",
                tz=ZoneInfo("Asia/Tehran"),
            )
        try:
            self.assertEqual(len(seen_conns), 1)
            self.assertTrue(res.path.exists())
        finally:
            res.path.unlink(missing_ok=True)
