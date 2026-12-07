"""Phase 4A regression tests: multi-tenant bot onboarding, My Channels, Superadmin panel, quotas, and anti-IDOR."""

from __future__ import annotations

import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from webmonitor.bot import AdminBot  # noqa: E402
from webmonitor.config import parse_config  # noqa: E402
from webmonitor.engine import Monitor  # noqa: E402
from webmonitor.extract import Snapshot  # noqa: E402


class _FakeTelegram:
    def __init__(self, *, bot_id: int = 999999):
        self.bot_id = bot_id
        self.texts: list[tuple[str, str, dict | None]] = []
        self.edits: list[tuple[str, int, str, dict | None]] = []
        self.acks: list[tuple[str, str, bool]] = []
        self.docs: list[tuple[str, str, bytes, str, str]] = []
        self.chats: dict[str, dict] = {}
        self.members: dict[tuple[str, int], dict] = {}

    async def call(self, method: str, payload: dict, **_kw):
        if method == "getMe":
            return {"id": self.bot_id, "username": "wm_saas_bot"}
        if method == "getChat":
            cid = str(payload["chat_id"])
            if cid not in self.chats:
                raise RuntimeError("chat not found")
            return dict(self.chats[cid])
        if method == "getChatMember":
            key = (str(payload["chat_id"]), int(payload["user_id"]))
            if key not in self.members:
                return {"status": "left"}
            return dict(self.members[key])
        return {}

    async def send_text(self, chat_id: str, text: str, reply_markup: dict | None = None, **_kw):
        self.texts.append((str(chat_id), text, reply_markup))
        return {"message_id": len(self.texts)}

    async def edit_text(self, chat_id: str, message_id: int, text: str, reply_markup: dict | None = None):
        self.edits.append((str(chat_id), message_id, text, reply_markup))
        return {"message_id": message_id}

    async def answer_callback(self, query_id: str, text: str = "", alert: bool = False):
        self.acks.append((query_id, text, alert))

    async def send_part(self, chat_id: str, part, silent: bool = False, reply_markup: dict | None = None):
        self.texts.append((str(chat_id), part[1], reply_markup))
        return {"message_id": len(self.texts)}

    async def send_document(self, chat_id: str, filename: str, data: bytes, caption: str = "",
                            content_type: str = "application/octet-stream", **_kw):
        self.docs.append((str(chat_id), filename, data, caption, content_type))
        return {"message_id": 200 + len(self.docs)}

    async def close(self):
        return None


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


def _msg(uid: str, text: str = "", *, extra: dict | None = None) -> dict:
    m = {
        "message_id": 10,
        "date": int(time.time()),
        "chat": {"id": int(uid), "type": "private"},
        "from": {"id": int(uid), "first_name": f"U{uid}", "username": f"user_{uid}"},
        "text": text,
    }
    if extra:
        m.update(extra)
    return {"update_id": 1, "message": m}


def _cb(uid: str, data: str) -> dict:
    return {
        "update_id": 2,
        "callback_query": {
            "id": "cb1",
            "from": {"id": int(uid), "first_name": f"U{uid}"},
            "data": data,
            "message": {"message_id": 20, "chat": {"id": int(uid), "type": "private"}},
        },
    }


def _collect_callback_datas(markups: list[dict | None]) -> list[str]:
    out = []
    for mk in markups:
        if not isinstance(mk, dict):
            continue
        for row in mk.get("inline_keyboard") or []:
            for btn in row:
                if "callback_data" in btn:
                    out.append(str(btn["callback_data"]))
    return out


class Phase4AMultiTenantBotTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self._tmp.name)
        cfg = _make_config(self.data_dir)
        self.monitor = Monitor(cfg, dry_run=False)
        self.tg = _FakeTelegram()
        self.bot = AdminBot(self.monitor)
        self.bot.tg = self.tg
        self.bot.username = "wm_saas_bot"
        # Ensure superadmin 111 exists
        self.monitor.store.upsert_user("111", name="SuperAdmin", role="superadmin", plan="superadmin", status="active")

    async def asyncTearDown(self):
        await self.monitor.close()
        self._tmp.cleanup()

    async def test_onboarding_approval_invite_and_open_modes(self):
        # 1. Approval mode (default): new user 2001 gets pending + superadmin notified with approve buttons
        await self.bot.handle_update(_msg("2001", "/start"))
        u2001 = self.monitor.store.get_user("2001")
        self.assertIsNotNone(u2001)
        self.assertEqual(u2001["status"], "pending")
        self.assertTrue(any(cid == "2001" and "خصوصی" in txt for cid, txt, _ in self.tg.texts))
        sa_notifs = [(txt, mk) for cid, txt, mk in self.tg.texts if cid == "111" and "درخواست عضویت" in txt]
        self.assertEqual(len(sa_notifs), 1)
        sa_cbs = _collect_callback_datas([sa_notifs[0][1]])
        self.assertIn("sa:ap:2001:free", sa_cbs)
        self.assertIn("sa:ap:2001:pro", sa_cbs)
        self.assertIn("sa:su:2001", sa_cbs)

        # 2. Invite code via /start <CODE>: new user 2002 activates immediately on Pro plan
        self.monitor.store.create_invite_code("WM-PRO-2026", plan="pro", max_uses=1, created_by="111")
        await self.bot.handle_update(_msg("2002", "/start WM-PRO-2026"))
        u2002 = self.monitor.store.get_user("2002")
        self.assertEqual(u2002["status"], "active")
        self.assertEqual(u2002["plan"], "pro")
        self.assertTrue(any(cid == "2002" and "پنل مدیریت" in txt for cid, txt, _ in self.tg.texts))

        # 3. Open mode: new user 2003 activates immediately on Free plan
        self.monitor.store.set_setting("registration_mode", "open")
        await self.bot.handle_update(_msg("2003", "/start"))
        u2003 = self.monitor.store.get_user("2003")
        self.assertEqual(u2003["status"], "active")
        self.assertEqual(u2003["plan"], "free")

    async def test_superadmin_management_suspension_and_access_control(self):
        self.monitor.store.upsert_user("3001", name="Pending User", role="user", plan="free", status="pending")

        # Regular user cannot access any sa:* callbacks
        self.monitor.store.upsert_user("3002", name="Regular", role="user", plan="free", status="active")
        await self.bot.handle_update(_cb("3002", "sa:m"))
        await self.bot.handle_update(_cb("3002", "sa:ap:3001:pro"))
        self.assertEqual(self.monitor.store.get_user("3001")["status"], "pending")
        self.assertTrue(any(alert and "فقط سوپرادمین" in msg for _, msg, alert in self.tg.acks))

        # Superadmin approves 3001 on Pro plan -> user notified & activated
        await self.bot.handle_update(_cb("111", "sa:ap:3001:pro"))
        self.assertEqual(self.monitor.store.get_user("3001")["status"], "active")
        self.assertEqual(self.monitor.store.get_user("3001")["plan"], "pro")
        self.assertTrue(any(cid == "3001" and "تأیید و فعال" in txt for cid, txt, _ in self.tg.texts))

        # Superadmin suspends 3001 -> messages & callbacks blocked
        await self.bot.handle_update(_cb("111", "sa:su:3001"))
        self.assertEqual(self.monitor.store.get_user("3001")["status"], "suspended")
        self.tg.acks.clear()
        await self.bot.handle_update(_cb("3001", "m"))
        self.assertTrue(any(alert and "معلق" in msg for _, msg, alert in self.tg.acks))

        # Superadmin generates invite code with ready-to-share link
        await self.bot.handle_update(_cb("111", "sa:iv:pro"))
        self.assertTrue(any("https://t.me/wm_saas_bot?start=WM-" in txt for _, _, txt, _ in self.tg.edits))

    async def test_anti_idor_across_all_bot_callbacks(self):
        self.monitor.store.upsert_user("1001", name="User A", role="user", plan="free", status="active")
        self.monitor.store.upsert_user("2002", name="User B", role="user", plan="pro", status="active")
        rec_a = self.monitor.registry.for_owner("1001").add(
            {"id": "wa_bot", "name": "Site A", "url": "https://a.example.com/", "type": "page"}
        )
        rec_b = self.monitor.registry.for_owner("2002").add(
            {"id": "wb_bot", "name": "Site B Secret", "url": "https://b.example.com/", "type": "page"}
        )
        self.monitor._by_id = {r.id: r.watch for r in self.monitor.registry.records(all_owners=True)}
        snap_b = Snapshot(lines=["Secret Beta"], title="Beta")
        self.monitor.store.record_page(
            "wb_bot", "https://b.example.com/", digest=snap_b.digest, snapshot=snap_b.to_json(), title="Beta",
            changed=True, event=("change", "Secret Beta Event", {"header": "Secret Beta", "blocks": ["+ Secret"]}, "sent"),
        )
        ev_b = self.monitor.store.recent_events(owner_id="2002")[0]["id"]

        # User A attempts forged callbacks against User B's watch & event
        for forged in (
            f"c:{rec_b.key}",
            f"dy:{rec_b.key}",
            f"rsy:{rec_b.key}",
            f"zip:{rec_b.key}",
            f"r:{ev_b}",
            f"fd:{ev_b}",
            "clny:1",
            "frsty",
        ):
            await self.bot.handle_update(_cb("1001", forged))

        # User B's watch, page, and event are 100% untouched & never leaked to User A!
        self.assertIsNotNone(self.monitor.registry.get(key=rec_b.key, owner_id="2002"))
        self.assertEqual(self.monitor.store.page_count_for("wb_bot"), 1)
        self.assertEqual(len(self.monitor.store.recent_events(owner_id="2002")), 1)
        self.assertEqual(self.tg.docs, [])
        self.assertFalse(any(cid == "1001" and "Secret Beta" in txt for cid, txt, _ in self.tg.texts))
        self.assertFalse(any(cid == "1001" and "Site B Secret" in txt for cid, _, txt, _ in self.tg.edits))
        # Meanwhile User A's own watch was wiped by User A's own frsty
        self.assertEqual(self.monitor.registry.records(owner_id="1001"), [])

    async def test_quota_enforcement_in_bot_for_free_plan(self):
        self.monitor.store.upsert_user("1001", name="Free User", role="user", plan="free", status="active")
        reg = self.monitor.registry.for_owner("1001")
        recs = [
            reg.add({"id": f"fw{i}", "name": f"Site {i}", "url": f"https://s{i}.example.com/", "type": "page"})
            for i in range(3)
        ]
        self.monitor._by_id = {r.id: r.watch for r in recs}

        # 1. Trying to add 4th site -> blocked with clear Persian quota error
        await self.bot.handle_update(_cb("1001", "a"))
        self.assertTrue(any(cid == "1001" and "سقف تعداد سایت" in txt for cid, txt, _ in self.tg.texts))

        # 2. Trying to switch engine to browser on free plan -> blocked with clear Persian error
        await self.bot.handle_update(_cb("1001", f"se:{recs[0].key}:browser"))
        self.assertTrue(any(cid == "1001" and "موتور مرورگر" in txt for cid, txt, _ in self.tg.texts))
        self.assertEqual(self.monitor.registry.get(key=recs[0].key, owner_id="1001").watch.engine, "auto")

    async def test_my_channels_username_forward_and_site_target_picker(self):
        self.monitor.store.upsert_user("1001", name="User A", role="user", plan="free", status="active")
        rec = self.monitor.registry.for_owner("1001").add(
            {"id": "wa_ch", "name": "Channel Site", "url": "https://ch.example.com/", "type": "page"}
        )
        self.monitor._by_id = {rec.id: rec.watch}

        # Configure mock Telegram API for two channels
        self.tg.chats["@my_alerts"] = {"id": -100501, "type": "channel", "title": "Public Alerts"}
        self.tg.chats["-100502"] = {"id": -100502, "type": "channel", "title": "Private Alerts"}
        self.tg.members[("-100501", 999999)] = {"status": "administrator", "can_post_messages": True}
        self.tg.members[("-100501", 1001)] = {"status": "creator"}
        self.tg.members[("-100502", 999999)] = {"status": "administrator", "can_post_messages": True}
        self.tg.members[("-100502", 1001)] = {"status": "administrator"}

        # 1. Bind via @username
        await self.bot.handle_update(_cb("1001", "ch:a"))
        await self.bot.handle_update(_msg("1001", "@my_alerts"))
        chans = self.monitor.store.list_user_channels("1001")
        self.assertEqual(len(chans), 1)
        self.assertEqual(chans[0]["chat_id"], "-100501")

        # 2. Bind via forwarded message from private channel
        await self.bot.handle_update(_cb("1001", "ch:a"))
        await self.bot.handle_update(
            _msg("1001", "", extra={"forward_origin": {"type": "channel", "chat": {"id": -100502, "type": "channel"}}})
        )
        chans = self.monitor.store.list_user_channels("1001")
        self.assertEqual(len(chans), 2)

        # 3. Send test message to channel
        await self.bot.handle_update(_cb("1001", f"ch:t:{chans[0]['id']}"))
        self.assertTrue(any(cid == "-100501" and "پیام تست" in txt for cid, txt, _ in self.tg.texts))

        # 4. Select per-site target channel via sc:<key> -> scs:<key>:<id>
        await self.bot.handle_update(_cb("1001", f"sc:{rec.key}"))
        await self.bot.handle_update(_cb("1001", f"scs:{rec.key}:{chans[1]['id']}"))
        updated = self.monitor.registry.get(key=rec.key, owner_id="1001")
        self.assertEqual(updated.target_chat_id, "-100502")

        # 5. Verify all generated callback_data across all menus are strictly <= 64 UTF-8 bytes
        await self.bot.handle_update(_cb("111", "m"))
        await self.bot.handle_update(_cb("111", "sa:m"))
        await self.bot.handle_update(_cb("111", "sa:ul:0"))
        await self.bot.handle_update(_cb("111", "sa:u:1001"))
        all_markups = [mk for _, _, mk in self.tg.texts] + [mk for _, _, _, mk in self.tg.edits]
        all_cbs = _collect_callback_datas(all_markups)
        self.assertGreater(len(all_cbs), 15)
        for cb in all_cbs:
            self.assertLessEqual(len(cb.encode("utf-8")), 64, f"callback_data exceeds 64 bytes: {cb!r}")

    async def test_unknown_group_anonymous_admin_commands_fail_closed(self):
        """Regression test: /list, /status, /check from an unregistered group with sender_chat == chat_id must fail closed."""
        self.monitor.store.upsert_user("1001", name="User A", role="user", plan="free", status="active")
        rec_a = self.monitor.registry.for_owner("1001").add(
            {"id": "wa_priv", "name": "Private Alpha Site", "url": "https://alpha.example.com/", "type": "page"}
        )
        self.monitor._by_id = {rec_a.id: rec_a.watch}
        triggered: list[str] = []
        self.monitor.trigger = lambda wid: triggered.append(wid)
        self.monitor.trigger_all = lambda: triggered.append("ALL")

        unknown_group = "-100999888777"
        for cmd in ("/list", "/status", "/check"):
            upd = {
                "message": {
                    "chat": {"id": int(unknown_group), "type": "supergroup"},
                    "from": {"id": 1087968824, "is_bot": True, "first_name": "Group"},
                    "sender_chat": {"id": int(unknown_group), "type": "supergroup"},
                    "text": cmd,
                }
            }
            await self.bot.handle_update(upd)

        self.assertEqual(triggered, [], "Unknown group /check must not trigger any checks")
        self.assertFalse(
            any(cid == unknown_group for cid, _, _ in self.tg.texts),
            "Unknown group commands must not send any response or leak watch data",
        )
        # Direct _public_list for unknown chat must also fail closed with 0 watches
        pub = self.bot._public_list(unknown_group)
        self.assertNotIn("Private Alpha Site", pub)
        self.assertIn("هنوز سایتی اضافه نشده", pub)


if __name__ == "__main__":
    unittest.main()
