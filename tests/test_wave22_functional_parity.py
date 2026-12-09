"""Regression tests for Wave 2.2: functional parity, tenant defaults, and error sanitization."""

from __future__ import annotations

import os
import re
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from zoneinfo import ZoneInfo

os.environ.setdefault("WEBMONITOR_SKIP_BROWSER", "1")

from aiohttp.test_utils import make_mocked_request

from webmonitor.bot import AdminBot
from webmonitor.config import parse_config
from webmonitor.engine import Monitor
from webmonitor.miniapp import make_admin_token, miniapp_secret
from webmonitor.miniapp_ui import MINIAPP_HTML
from webmonitor.report import _published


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


class Wave22FunctionalParityTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.cfg = _make_config(self.tmp)
        self.monitor = Monitor(self.cfg, dry_run=True)
        self.monitor.store.upsert_user("1000", name="SuperAdmin", role="superadmin", plan="superadmin", status="active")
        self.monitor.store.upsert_user("2001", name="TenantA", role="user", plan="pro", status="active")
        self.monitor.store.upsert_user("2002", name="TenantB", role="user", plan="pro", status="active")
        self.app = self.monitor.miniapp
        self.secret = miniapp_secret(self.monitor.store)

    async def asyncTearDown(self) -> None:
        await self.monitor.close()
        self._tmp.cleanup()

    async def test_bug001_add_site_uses_owner_default_report_style(self):
        self.monitor.store.set_setting("default_report_style", "inline")
        self.monitor.store.set_user_setting("2001", "default_report_style", "side_by_side")

        tok = make_admin_token(self.secret, "2001")
        req = make_mocked_request("POST", "/api/app/add", headers={"X-Admin-Token": tok})
        req.json = AsyncMock(return_value={"url": "https://example.com/bug001", "name": "Bug001"})
        with patch("webmonitor.miniapp.netguard.is_public_host", new=AsyncMock(return_value=True)), \
             patch.object(self.monitor, "apply_watch", new=AsyncMock()):
            resp = await self.app.handle_add_site(req)
        self.assertEqual(resp.status, 200)
        recs = self.monitor.registry.records(owner_id="2001")
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0].spec.get("report_style"), "side_by_side")

    async def test_bug003_site_detail_passes_owner_id(self):
        rec = self.monitor.registry.add(
            {"id": "detail-a", "url": "https://example.com/da", "name": "Detail A"},
            created_by="2001",
            owner_id="2001",
        )
        tok = make_admin_token(self.secret, "2001")
        req = make_mocked_request(
            "GET",
            f"/api/app/site/{rec.key}",
            headers={"X-Admin-Token": tok},
            match_info={"key": str(rec.key)},
        )
        with patch.object(self.monitor.store, "recent_events", wraps=self.monitor.store.recent_events) as mock_ev, \
             patch.object(self.monitor.store, "daily_activity", wraps=self.monitor.store.daily_activity) as mock_act:
            resp = await self.app.handle_site_detail(req)
        self.assertEqual(resp.status, 200)
        self.assertEqual(mock_ev.call_args.kwargs.get("owner_id"), "2001")
        self.assertEqual(mock_act.call_args.kwargs.get("owner_id"), "2001")

    async def test_bug004_500_502_responses_hide_raw_exception_details(self):
        rec = self.monitor.registry.add(
            {"id": "err-a", "url": "https://example.com/err", "name": "Err A"},
            created_by="2001",
            owner_id="2001",
        )
        tok = make_admin_token(self.secret, "2001")

        # 500 on screenshot failure
        req_shot = make_mocked_request(
            "POST",
            f"/api/app/site/{rec.key}/screenshot",
            headers={"X-Admin-Token": tok},
            match_info={"key": str(rec.key)},
        )
        req_shot.json = AsyncMock(return_value={})
        with patch.object(self.monitor, "screenshot", new=AsyncMock(side_effect=RuntimeError("/secret/internal/path/boom"))):
            resp_shot = await self.app.handle_site_screenshot(req_shot)
        self.assertEqual(resp_shot.status, 500)
        self.assertNotIn("/secret/internal/path", resp_shot.text)

        # 502 on export send failure
        req_exp = make_mocked_request("POST", "/api/app/export/send", headers={"X-Admin-Token": tok})
        with patch.object(
            self.monitor.notifier,
            "send_document",
            new=AsyncMock(side_effect=RuntimeError("/var/lib/secret_token_xyz")),
            create=True,
        ):
            resp_exp = await self.app.handle_export_send(req_exp)
        self.assertEqual(resp_exp.status, 502)
        self.assertNotIn("/var/lib/secret_token_xyz", resp_exp.text)

    async def test_bug010_published_invalid_date_cleaned_and_truncated(self):
        raw = "  invalid\n\tdate   " + ("x" * 100)
        out = _published(raw, ZoneInfo("Asia/Tehran"))
        self.assertLessEqual(len(out), 60)
        self.assertNotIn("\n", out)
        self.assertNotIn("\t", out)
        self.assertTrue(out.startswith("invalid date"))

    async def test_bug011_bot_toggle_crawl_clamps_max_pages_and_blocks_zero_cap(self):
        bot = AdminBot(self.monitor)
        bot.tg = SimpleNamespace(send_text=AsyncMock(return_value={}), edit_text=AsyncMock(return_value={}))
        ctx = SimpleNamespace(ack=AsyncMock())

        # Case 1: cap == 0 (unlimited, e.g. superadmin) keeps default max_pages=100 without blocking
        rec1 = self.monitor.registry.add(
            {"id": "crawl-unlim", "url": "https://example.com/cu", "name": "Crawl Unlim"},
            created_by="1000",
            owner_id="1000",
        )
        with patch.object(self.monitor, "apply_watch", new=AsyncMock()):
            await bot.toggle_flag(ctx, "1000", rec1.key, "crawl")
        self.assertEqual(self.monitor.registry.get(key=rec1.key, owner_id="1000").spec["crawl"]["max_pages"], 100)

        # Case 2: max_subpages=25 clamps default_crawl max_pages=100 down to 25
        self.monitor.store.update_user("2002", max_subpages=25)
        rec2 = self.monitor.registry.add(
            {"id": "crawl-clamp", "url": "https://example.com/cc", "name": "Crawl Clamp"},
            created_by="2002",
            owner_id="2002",
        )
        with patch.object(self.monitor, "apply_watch", new=AsyncMock()):
            await bot.toggle_flag(ctx, "2002", rec2.key, "crawl")
        saved = self.monitor.registry.get(key=rec2.key, owner_id="2002")
        self.assertEqual(saved.spec["crawl"]["max_pages"], 25)

    async def test_bug014_bot_channel_delete_clears_only_owner_watch_target(self):
        self.monitor.store.upsert_user_channel("2001", "-100777", title="Ch A")
        self.monitor.store.upsert_user_channel("2002", "-100778", title="Ch B")
        cid_a = int(self.monitor.store.list_user_channels("2001")[0]["id"])

        rec_a = self.monitor.registry.add(
            {"id": "ch-watch-a", "url": "https://example.com/cha", "name": "Ch Watch A"},
            created_by="2001",
            owner_id="2001",
            target_chat_id="-100777",
        )
        rec_b = self.monitor.registry.add(
            {"id": "ch-watch-b", "url": "https://example.com/chb", "name": "Ch Watch B"},
            created_by="2002",
            owner_id="2002",
            target_chat_id="-100778",
        )

        bot = AdminBot(self.monitor)
        bot.tg = SimpleNamespace(send_text=AsyncMock(return_value={}), edit_text=AsyncMock(return_value={}))
        ctx = SimpleNamespace(ack=AsyncMock())
        await bot.handle_channel_action(ctx, "2001", "2001", ["rm", str(cid_a)])

        self.assertEqual(self.monitor.registry.get(key=rec_a.key, owner_id="2001").target_chat_id, "")
        self.assertEqual(self.monitor.registry.get(key=rec_b.key, owner_id="2002").target_chat_id, "-100778")

    async def test_bug012_miniapp_ui_download_live_shot_uses_auth_fetch_and_blob(self):
        m = re.search(r"async function downloadLiveShot\([\s\S]*?\n\}", MINIAPP_HTML)
        self.assertIsNotNone(m)
        body = m.group(0)
        self.assertIn('headers["X-Admin-Token"] = urlToken', body)
        self.assertIn("await fetch(absUrl, {headers})", body)
        self.assertIn("triggerBlobDownload(filename, blob", body)
