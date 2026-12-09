"""Regression tests for Wave 2.3: non-blocking dispatch, to_thread reads, cookie cleanup, and Nginx config."""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

os.environ.setdefault("WEBMONITOR_SKIP_BROWSER", "1")

from aiohttp.test_utils import make_mocked_request

from webmonitor.bot import AdminBot
from webmonitor.config import parse_config
from webmonitor.engine import Monitor
from webmonitor.fetchers import watch_cookie_paths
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


class Wave23PerfOpsTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.cfg = _make_config(self.tmp)
        self.monitor = Monitor(self.cfg, dry_run=True)
        self.monitor.store.upsert_user("1000", name="SuperAdmin", role="superadmin", plan="superadmin", status="active")
        self.monitor.store.upsert_user("2001", name="TenantA", role="user", plan="pro", status="active")
        self.app = self.monitor.miniapp
        self.secret = miniapp_secret(self.monitor.store)

    async def asyncTearDown(self) -> None:
        await self.monitor.close()
        self._tmp.cleanup()

    async def test_perf002_dispatch_non_blocking_per_watch_ordering_and_lock(self):
        rec_a = self.monitor.registry.add(
            {"id": "disp-a", "url": "https://example.com/a", "name": "Disp A"},
            created_by="2001",
            owner_id="2001",
        )
        rec_b = self.monitor.registry.add(
            {"id": "disp-b", "url": "https://example.com/b", "name": "Disp B"},
            created_by="2001",
            owner_id="2001",
        )
        await self.monitor.apply_watch(rec_a.watch)
        await self.monitor.apply_watch(rec_b.watch)

        self.monitor.store.add_event(rec_a.id, "https://example.com/a", "change", "a1", {"text": "a1"}, owner_id="2001")
        self.monitor.store.add_event(rec_a.id, "https://example.com/a", "change", "a2", {"text": "a2"}, owner_id="2001")
        self.monitor.store.add_event(rec_b.id, "https://example.com/b", "change", "b1", {"text": "b1"}, owner_id="2001")

        gate_a = asyncio.Event()
        b_delivered = asyncio.Event()
        delivered_order: list[tuple[str, str]] = []

        async def _fake_deliver(events, w):
            wid = w.id if w else ""
            for ev in events:
                if wid == rec_a.id and ev["summary"] == "a1":
                    await gate_a.wait()
                delivered_order.append((wid, ev["summary"]))
                self.monitor.store.mark_events_sent([ev["id"]])
                if wid == rec_b.id:
                    b_delivered.set()
            return True

        self.monitor._deliver = _fake_deliver

        t1 = asyncio.create_task(self.monitor.dispatch_pending())
        await asyncio.wait_for(b_delivered.wait(), timeout=2.0)
        # While t1 holds _dispatch_lock, concurrent t2 must wait and not double-send
        t2 = asyncio.create_task(self.monitor.dispatch_pending())
        gate_a.set()

        c1, c2 = await asyncio.gather(t1, t2)
        self.assertEqual(c1, 3)
        self.assertEqual(c2, 0)
        # watch_b completed before watch_a's a1/a2; watch_a stayed strictly in order a1 -> a2
        self.assertEqual(delivered_order[0], (rec_b.id, "b1"))
        self.assertEqual([s for wid, s in delivered_order if wid == rec_a.id], ["a1", "a2"])

    async def test_perf001_to_thread_handlers_return_valid_json(self):
        rec = self.monitor.registry.add(
            {"id": "perf-site", "url": "https://example.com/p", "name": "Perf Site"},
            created_by="2001",
            owner_id="2001",
        )
        tok_u = make_admin_token(self.secret, "2001")
        tok_sa = make_admin_token(self.secret, "1000")

        r_state = await self.app.handle_state(
            make_mocked_request("GET", "/api/app/state", headers={"X-Admin-Token": tok_u})
        )
        self.assertEqual(r_state.status, 200)
        self.assertEqual(len(json.loads(r_state.text)["sites"]), 1)

        r_detail = await self.app.handle_site_detail(
            make_mocked_request(
                "GET",
                f"/api/app/site/{rec.key}",
                headers={"X-Admin-Token": tok_u},
                match_info={"key": str(rec.key)},
            )
        )
        self.assertEqual(r_detail.status, 200)
        self.assertEqual(json.loads(r_detail.text)["site"]["id"], "perf-site")

        r_admin = await self.app.handle_admin_overview(
            make_mocked_request("GET", "/api/app/admin/overview", headers={"X-Admin-Token": tok_sa})
        )
        self.assertEqual(r_admin.status, 200)
        self.assertGreaterEqual(json.loads(r_admin.text)["stats"]["users_total"], 2)

        r_exp = await self.app.handle_export(
            make_mocked_request("GET", "/api/app/export", headers={"X-Admin-Token": tok_u})
        )
        self.assertEqual(r_exp.status, 200)
        self.assertEqual(json.loads(r_exp.text)["count"], 1)

    async def test_ops003_remove_watch_cleans_both_cookie_files_and_impersonate_cache(self):
        # 1. MiniApp handle_site_delete cleans both cookie files and impersonate cache
        rec = self.monitor.registry.add(
            {"id": "cookie-clean-app", "url": "https://example.com/ck1", "name": "Cookie Clean App"},
            created_by="2001",
            owner_id="2001",
        )
        p_pw, p_imp = watch_cookie_paths(self.cfg.data_dir, rec.id)
        p_pw.parent.mkdir(parents=True, exist_ok=True)
        p_imp.parent.mkdir(parents=True, exist_ok=True)
        p_pw.write_text('{"cookies":[]}', encoding="utf-8")
        p_imp.write_text('{"sid":"123"}', encoding="utf-8")

        dummy_sess = SimpleNamespace(close=AsyncMock())
        self.monitor.impersonate._sessions[f"{rec.id}:"] = dummy_sess
        self.monitor.impersonate._cookie_mtimes[f"{rec.id}:"] = 123.0

        tok = make_admin_token(self.secret, "2001")
        resp = await self.app.handle_site_delete(
            make_mocked_request(
                "DELETE",
                f"/api/app/site/{rec.key}",
                headers={"X-Admin-Token": tok},
                match_info={"key": str(rec.key)},
            )
        )
        self.assertEqual(resp.status, 200)
        self.assertFalse(p_pw.exists())
        self.assertFalse(p_imp.exists())
        self.assertNotIn(f"{rec.id}:", self.monitor.impersonate._sessions)
        dummy_sess.close.assert_awaited_once()

        # 2. Bot AdminBot.delete also cleans both cookie files
        rec_bot = self.monitor.registry.add(
            {"id": "cookie-clean-bot", "url": "https://example.com/ck2", "name": "Cookie Clean Bot"},
            created_by="2001",
            owner_id="2001",
        )
        b_pw, b_imp = watch_cookie_paths(self.cfg.data_dir, rec_bot.id)
        b_pw.write_text('{"cookies":[]}', encoding="utf-8")
        b_imp.write_text('{"sid":"456"}', encoding="utf-8")
        bot = AdminBot(self.monitor)
        bot.tg = SimpleNamespace(send_text=AsyncMock(return_value={}), edit_text=AsyncMock(return_value={}))
        await bot.delete("2001", rec_bot.key, uid="2001")
        self.assertFalse(b_pw.exists())
        self.assertFalse(b_imp.exists())

    def test_ops004_setup_caddy_nginx_timeouts_and_body_size(self):
        script = (Path(__file__).resolve().parents[1] / "deploy" / "setup_caddy.sh").read_text(encoding="utf-8")
        self.assertIn("client_max_body_size 16m;", script)
        self.assertIn("proxy_read_timeout 180s;", script)
        self.assertIn("proxy_send_timeout 180s;", script)
        self.assertIn("location ^~ /app/static/", script)
        self.assertIn("location ^~ /challenge/static/", script)
