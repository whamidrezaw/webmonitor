"""Phase 3A regression tests: multi-tenant schema, zero-loss migration, anti-IDOR registry, quotas, and dual channel verification."""

from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from webmonitor.config import ConfigError, parse_config  # noqa: E402
from webmonitor.registry import WatchRegistry  # noqa: E402
from webmonitor.storage import Store  # noqa: E402
from webmonitor.tenants import (  # noqa: E402
    ChannelVerificationError,
    QuotaError,
    TenantUser,
    check_watch_quota,
    enforce_watch_limits,
    generate_invite_code,
    verify_and_bind_channel,
)


class _MockTelegramApi:
    def __init__(self, *, chat_info: dict, members: dict[int, dict], bot_id: int = 999999):
        self.chat_info = chat_info
        self.members = members
        self.bot_id = bot_id

    async def call(self, method: str, payload: dict):
        if method == "getMe":
            return {"id": self.bot_id, "username": "wm_test_bot"}
        if method == "getChat":
            return dict(self.chat_info)
        if method == "getChatMember":
            uid = int(payload["user_id"])
            if uid not in self.members:
                raise RuntimeError("user not found in chat")
            return dict(self.members[uid])
        raise AssertionError(f"unexpected method: {method}")


def _make_config(data_dir: Path):
    raw = {
        "data_dir": str(data_dir),
        "timezone": "UTC",
        "telegram": {
            "enabled": True,
            "token": "123456:ABCDEF_0123456789_abcdefghijklmnop",
            "chat_ids": ["-100555666777"],
            "admin_ids": ["111"],
            "commands": False,
        },
        "watches": [
            {
                "id": "cfg_site",
                "name": "Config Site",
                "url": "https://example.org/",
                "type": "page",
                "interval_seconds": 300,
            }
        ],
    }
    return parse_config(raw, data_dir)


class Phase3AMigrationTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_zero_loss_idempotent_migration_from_v230_schema(self):
        db_path = self.data_dir / "monitor.db"
        # Create a legacy v2.3.0-style database without multi-tenant tables or owner_id columns
        raw_conn = sqlite3.connect(str(db_path))
        try:
            raw_conn.executescript(
                """
                CREATE TABLE pages (
                    watch_id TEXT NOT NULL, url TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'page',
                    digest TEXT, snapshot TEXT, title TEXT, engine TEXT, fingerprint TEXT,
                    etag TEXT, last_modified TEXT, size INTEGER, first_seen REAL NOT NULL,
                    last_seen REAL, last_changed REAL, fail_count INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (watch_id, url)
                );
                CREATE TABLE seen_items (
                    watch_id TEXT NOT NULL, item_id TEXT NOT NULL, first_seen REAL NOT NULL, last_seen REAL NOT NULL,
                    PRIMARY KEY (watch_id, item_id)
                );
                CREATE TABLE watch_state (
                    watch_id TEXT PRIMARY KEY, engine TEXT, fingerprint TEXT, crawl_fingerprint TEXT,
                    consecutive_errors INTEGER NOT NULL DEFAULT 0, first_error_at REAL, last_error TEXT,
                    alerted INTEGER NOT NULL DEFAULT 0, last_ok REAL, last_check REAL, last_crawl REAL,
                    last_notified REAL, route TEXT
                );
                CREATE TABLE events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, watch_id TEXT NOT NULL, url TEXT,
                    kind TEXT NOT NULL, created REAL NOT NULL, summary TEXT, payload TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0,
                    next_attempt REAL NOT NULL DEFAULT 0, progress TEXT, sent_at REAL, last_error TEXT
                );
                CREATE TABLE watches (
                    key INTEGER PRIMARY KEY AUTOINCREMENT, watch_id TEXT NOT NULL UNIQUE,
                    spec TEXT NOT NULL, origin TEXT NOT NULL DEFAULT 'bot', config_hash TEXT,
                    deleted INTEGER NOT NULL DEFAULT 0, created REAL NOT NULL, updated REAL NOT NULL,
                    created_by TEXT
                );
                CREATE TABLE admins (
                    user_id TEXT PRIMARY KEY, name TEXT, first_seen REAL NOT NULL, last_seen REAL NOT NULL
                );
                CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
                """
            )
            now = time.time()
            raw_conn.execute(
                "INSERT INTO watches (watch_id, spec, origin, created, updated) VALUES (?, ?, 'bot', ?, ?)",
                ("legacy_w1", json.dumps({"id": "legacy_w1", "url": "https://example.com/", "type": "page"}), now, now),
            )
            raw_conn.execute(
                "INSERT INTO pages (watch_id, url, title, first_seen) VALUES ('legacy_w1', 'https://example.com/', 'Home', ?)",
                (now,),
            )
            raw_conn.execute(
                "INSERT INTO events (watch_id, url, kind, created, summary, payload, status) "
                "VALUES ('legacy_w1', 'https://example.com/', 'change', ?, 'Updated', '{}', 'sent')",
                (now,),
            )
            raw_conn.execute("INSERT INTO settings (key, value) VALUES ('quiet_hours', 'on')")
            raw_conn.execute("INSERT INTO settings (key, value) VALUES ('default_report_style', 'side_by_side')")
            raw_conn.execute("INSERT INTO settings (key, value) VALUES ('miniapp_secret', ?)", ("s" * 64,))
            raw_conn.commit()
        finally:
            raw_conn.close()

        # Open with upgraded Store -> runs ALTER TABLE + creates new tables/indexes
        store = Store(db_path)
        try:
            first = store.migrate_to_multitenant("111", legacy_channels=["-100555666777"])
            self.assertEqual(first["users_created"], 1)
            self.assertEqual(first["watches_migrated"], 1)
            self.assertEqual(first["events_migrated"], 1)
            self.assertEqual(first["settings_migrated"], 2)
            self.assertEqual(first["channels_migrated"], 1)

            # Verify superadmin user, watch ownership, event ownership, user_settings, user_channels, & pages preserved
            sa = TenantUser.from_row(store.get_user("111"))
            self.assertTrue(sa.is_superadmin)
            self.assertTrue(sa.is_active)
            self.assertEqual(store.count_watches("111"), 1)
            self.assertEqual(store.page_count_for("legacy_w1"), 1)
            self.assertEqual(len(store.recent_events(owner_id="111")), 1)
            self.assertEqual(store.get_user_setting("111", "quiet_hours"), "on")
            self.assertEqual(store.get_user_setting("111", "default_report_style"), "side_by_side")
            self.assertEqual(store.get_setting("miniapp_secret", ""), "s" * 64)
            channels = store.list_user_channels("111")
            self.assertEqual(len(channels), 1)
            self.assertEqual(channels[0]["chat_id"], "-100555666777")

            # Run migration a second time -> 100% idempotent (0 changes, no duplicates)
            second = store.migrate_to_multitenant("111", legacy_channels=["-100555666777"])
            self.assertEqual(second, {
                "users_created": 0,
                "watches_migrated": 0,
                "events_migrated": 0,
                "settings_migrated": 0,
                "channels_migrated": 0,
            })
            self.assertEqual(len(store.list_user_channels("111")), 1)
        finally:
            store.close()


class Phase3ATenantIsolationTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self._tmp.name)
        self.cfg = _make_config(self.data_dir)
        self.store = Store(self.data_dir / "monitor.db")
        self.registry = WatchRegistry(self.store, self.cfg)

    def tearDown(self):
        self.store.close()
        self._tmp.cleanup()

    def test_fail_closed_anti_idor_across_registry_and_store_events(self):
        # Create two distinct users -> activates fail-closed multi-tenant mode
        self.store.upsert_user("111", name="SuperAdmin", role="superadmin", plan="superadmin", status="active")
        self.store.upsert_user("1001", name="User A", role="user", plan="free", status="active")
        self.store.upsert_user("2002", name="User B", role="user", plan="pro", status="active")
        self.assertTrue(self.store.is_multitenant_active())

        # Config watches exclusively owned by superadmin ("111")
        self.registry.sync_from_config(primary_owner_id="111")
        cfg_rec = self.registry.get(watch_id="cfg_site", owner_id="111")
        self.assertIsNotNone(cfg_rec)
        self.assertEqual(cfg_rec.owner_id, "111")
        self.assertIsNone(self.registry.get(watch_id="cfg_site", owner_id="1001"))

        # Un-scoped calls MUST fail closed once multi-tenant is active
        with self.assertRaises(ValueError):
            self.registry.records()
        with self.assertRaises(ValueError):
            self.registry.get(key=cfg_rec.key)
        with self.assertRaises(ValueError):
            self.registry.records(owner_id="")

        # Scoped registries for userA and userB
        reg_a = self.registry.for_owner("1001")
        reg_b = self.registry.for_owner("2002")

        rec_a = reg_a.add({"name": "Site A", "url": "https://a.example.com/", "type": "page"})
        rec_b = reg_b.add({"name": "Site B", "url": "https://b.example.com/", "type": "page"})
        self.assertEqual(rec_a.owner_id, "1001")
        self.assertEqual(rec_b.owner_id, "2002")

        # User A only sees Site A, never Site B or SuperAdmin's config site
        self.assertEqual([r.id for r in reg_a.records()], [rec_a.id])
        self.assertEqual([r.id for r in reg_b.records()], [rec_b.id])
        self.assertEqual(len(self.registry.records(all_owners=True)), 3)

        # Anti-IDOR on get / update / clone / delete
        self.assertIsNone(reg_a.get(key=rec_b.key))
        self.assertIsNone(reg_a.get(watch_id=rec_b.id))
        with self.assertRaises(ConfigError):
            reg_a.update(rec_b.key, dict(rec_b.spec, name="Hacked"))
        with self.assertRaises(ConfigError):
            reg_a.clone(rec_b.key)
        self.assertIsNone(reg_a.delete(rec_b.key))
        # Verify Site B is completely untouched
        self.assertEqual(reg_b.get(key=rec_b.key).label, "Site B")

        # Events automatically inherit watch owner_id and are strictly isolated
        ev_a = self.store.add_event(rec_a.id, "https://a.example.com/", "change", "Secret Alpha", {"text": "Alpha"})
        ev_b = self.store.add_event(rec_b.id, "https://b.example.com/", "change", "Secret Beta", {"text": "Beta"})
        self.assertIsNotNone(self.store.get_event(ev_a, owner_id="1001"))
        self.assertIsNone(self.store.get_event(ev_b, owner_id="1001"))
        self.assertEqual([r["id"] for r in self.store.recent_events(owner_id="1001")], [ev_a])
        self.assertEqual([r["id"] for r in self.store.search_events("Secret", owner_id="1001")], [ev_a])
        self.assertEqual([r["id"] for r in self.store.search_events("Secret", owner_id="2002")], [ev_b])
        self.assertEqual(sum(b["changes"] for b in self.store.daily_activity(7, owner_id="1001")), 1)


class Phase3AQuotasAndInvitesTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self._tmp.name) / "monitor.db")

    def tearDown(self):
        self.store.close()
        self._tmp.cleanup()

    def test_plan_quotas_and_private_proxy_restrictions(self):
        free_u = TenantUser(user_id="10", role="user", plan="free", status="active")
        pro_u = TenantUser(user_id="20", role="user", plan="pro", status="active")
        pro_proxy_u = TenantUser(user_id="21", role="user", plan="pro", status="active", allow_proxy=True)
        sa_u = TenantUser(user_id="1", role="superadmin", plan="superadmin", status="active")
        pending_u = TenantUser(user_id="30", role="user", plan="free", status="pending")

        # Pending user rejected
        with self.assertRaises(QuotaError):
            check_watch_quota(pending_u, 0)

        # Free tier limits
        check_watch_quota(free_u, 2)
        with self.assertRaises(QuotaError):
            check_watch_quota(free_u, 3)
        with self.assertRaises(QuotaError):
            enforce_watch_limits(free_u, {"interval_seconds": 60})
        with self.assertRaises(QuotaError):
            enforce_watch_limits(free_u, {"interval_seconds": 300, "engine": "browser"})
        with self.assertRaises(QuotaError):
            enforce_watch_limits(free_u, {"interval_seconds": 300, "crawl": {"max_pages": 301}})
        with self.assertRaises(QuotaError):
            enforce_watch_limits(free_u, {"interval_seconds": 300, "proxy": "socks5://1.2.3.4:1080"})
        enforce_watch_limits(free_u, {"interval_seconds": 300, "engine": "auto", "crawl": {"max_pages": 25}})

        # Pro tier limits & loopback/private proxy guard even when allow_proxy=True
        enforce_watch_limits(pro_u, {"interval_seconds": 60, "engine": "browser", "crawl": {"max_pages": 100}})
        with self.assertRaises(QuotaError):
            enforce_watch_limits(pro_u, {"interval_seconds": 60, "proxy": "socks5://1.2.3.4:1080"})
        enforce_watch_limits(pro_proxy_u, {"interval_seconds": 60, "proxy": "socks5://1.2.3.4:1080"})
        for bad_proxy in ("socks5://127.0.0.1:40000", "http://localhost:8080", "http://10.0.0.1:3128", "http://192.168.1.5:8080"):
            with self.assertRaises(QuotaError):
                enforce_watch_limits(pro_proxy_u, {"interval_seconds": 60, "proxy": bad_proxy})

        # Superadmin has no limits and may use local WARP proxy
        enforce_watch_limits(
            sa_u,
            {"interval_seconds": 15, "engine": "browser", "crawl": {"max_pages": 500}, "proxy": "socks5://127.0.0.1:40000"},
            is_new=True,
            current_watch_count=999,
        )

    def test_invite_code_lifecycle_expiry_and_max_uses(self):
        code = generate_invite_code()
        created = self.store.create_invite_code(code, plan="pro", max_uses=2, created_by="111", expires_at=time.time() + 3600)
        self.assertEqual(created["plan"], "pro")
        self.assertEqual(created["used_count"], 0)

        r1 = self.store.redeem_invite_code(code)
        self.assertEqual(r1["used_count"], 1)
        r2 = self.store.redeem_invite_code(code)
        self.assertEqual(r2["used_count"], 2)
        with self.assertRaises(ValueError):
            self.store.redeem_invite_code(code)

        exp_code = generate_invite_code()
        self.store.create_invite_code(exp_code, plan="free", max_uses=5, expires_at=time.time() - 10)
        with self.assertRaises(ValueError):
            self.store.redeem_invite_code(exp_code)

        with self.assertRaises(ValueError):
            self.store.redeem_invite_code("WM-DOES-NOT-EXIST")


class Phase3AChannelVerificationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self._tmp.name) / "monitor.db")

    async def asyncTearDown(self):
        self.store.close()
        self._tmp.cleanup()

    async def test_dual_channel_verification_and_anti_hijacking(self):
        chat_info = {"id": -100999888777, "type": "channel", "title": "My Alerts"}

        # 1. Success when BOTH bot (admin + can_post_messages) and user (creator) pass
        tg_ok = _MockTelegramApi(
            chat_info=chat_info,
            members={
                999999: {"status": "administrator", "can_post_messages": True},
                1001: {"status": "creator"},
            },
        )
        bound = await verify_and_bind_channel(tg_ok, self.store, owner_id="1001", chat_id="@my_alerts")
        self.assertEqual(bound["chat_id"], "-100999888777")
        self.assertEqual(bound["owner_id"], "1001")
        self.assertEqual(bound["title"], "My Alerts")

        # Scoped channel operations: user 2002 cannot toggle or remove user 1001's channel
        self.assertFalse(self.store.toggle_user_channel("2002", bound["id"], False))
        self.assertFalse(self.store.remove_user_channel("2002", bound["id"]))
        self.assertTrue(self.store.toggle_user_channel("1001", bound["id"], False))

        # 2. Reject binding same channel to a different owner (already claimed)
        tg_other = _MockTelegramApi(
            chat_info=chat_info,
            members={
                999999: {"status": "administrator", "can_post_messages": True},
                2002: {"status": "administrator"},
            },
        )
        with self.assertRaises(ChannelVerificationError) as ctx_dup:
            await verify_and_bind_channel(tg_other, self.store, owner_id="2002", chat_id="@my_alerts")
        self.assertIn("کاربر دیگری", str(ctx_dup.exception))

        # 3. Reject when requesting user is NOT creator/admin (anti-hijacking)
        tg_member = _MockTelegramApi(
            chat_info={"id": -100111222333, "type": "channel", "title": "Other"},
            members={
                999999: {"status": "administrator", "can_post_messages": True},
                2002: {"status": "member"},
            },
        )
        with self.assertRaises(ChannelVerificationError) as ctx_mem:
            await verify_and_bind_channel(tg_member, self.store, owner_id="2002", chat_id="-100111222333")
        self.assertIn("مالک یا ادمین", str(ctx_mem.exception))

        # 4. Reject when bot lacks can_post_messages in a channel
        tg_nopost = _MockTelegramApi(
            chat_info={"id": -100444555666, "type": "channel", "title": "ReadOnly"},
            members={
                999999: {"status": "administrator", "can_post_messages": False},
                2002: {"status": "creator"},
            },
        )
        with self.assertRaises(ChannelVerificationError) as ctx_bot:
            await verify_and_bind_channel(tg_nopost, self.store, owner_id="2002", chat_id="-100444555666")
        self.assertIn("مجوز ارسال پیام", str(ctx_bot.exception))


if __name__ == "__main__":
    unittest.main()
