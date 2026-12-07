"""Regression tests for Telegram Mini App native file downloads (HTML event reports & JSON watch backups)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from webmonitor import miniapp_ui
from webmonitor.config import parse_config
from webmonitor.engine import Monitor
from webmonitor.miniapp import make_admin_token, make_download_token, miniapp_secret


def _make_config(tmp: Path):
    return parse_config(
        {
            "timezone": "Asia/Tehran",
            "data_dir": str(tmp / "data"),
            "telegram": {
                "token": "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ12345",
                "chat_ids": ["-1001234567890"],
                "admin_ids": ["77777"],
            },
            "watches": [],
        },
        tmp / "monitor-config.json",
    )


class TestMiniAppNativeDownloads(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.cfg = _make_config(self.tmp)
        self.mon = Monitor(self.cfg, dry_run=True)
        self.secret = miniapp_secret(self.mon.store)
        self.admin_token = make_admin_token(self.secret, "77777")
        self.auth_headers = {"X-Admin-Token": self.admin_token}
        self.post_headers = {"X-Admin-Token": self.admin_token, "X-Requested-With": "XMLHttpRequest"}

        self.mon.registry.add(
            {
                "name": "Embassy",
                "url": "https://example.com/embassy",
                "proxy": "socks5://alice:topsecret@1.2.3.4:1080",
                "headers": {
                    "Authorization": "Bearer secret-jwt",
                    "cookie": "sid=abc",
                    "X-Api-Key": "k-123",
                    "Accept-Language": "fa-IR",
                },
            },
            created_by="77777",
        )
        self.event_id = self.mon.store.add_event(
            "embassy",
            "https://example.com/embassy",
            "change",
            "تغییر جدید",
            {
                "doc_title": "تغییر سفارت",
                "header": "<b>تغییر در سفارت</b>",
                "blocks": ["<p>متن جدید اعلام شد</p>"],
            },
            status="sent",
        )

        app = web.Application()
        self.mon.miniapp.register_routes(app)
        self.server = TestServer(app)
        self.client = TestClient(self.server)
        await self.client.start_server()

    async def asyncTearDown(self):
        await self.client.close()
        await self.mon.close()
        self._td.cleanup()

    async def test_event_report_download_headers_and_scope_enforcement(self):
        # 1. Fetch JSON metadata + scoped download_url
        resp = await self.client.get(f"/api/app/event/{self.event_id}/report", headers=self.auth_headers)
        self.assertEqual(resp.status, 200)
        data = await resp.json()
        self.assertTrue(data["ok"])
        dl_url = data["download_url"]
        self.assertIn(f"/api/app/event/{self.event_id}/report/download?t=dl.", dl_url)

        # 2. Download via scoped dl. token without admin header
        dl = await self.client.get(dl_url)
        self.assertEqual(dl.status, 200)
        self.assertEqual(dl.content_type, "text/html")
        self.assertIn("attachment; filename=\"event-", dl.headers.get("Content-Disposition", ""))
        self.assertEqual(dl.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(dl.headers.get("Content-Security-Policy"), "sandbox")
        self.assertIn("no-store", dl.headers.get("Cache-Control", ""))
        body = await dl.text()
        self.assertIn("متن جدید اعلام شد", body)

        # 3. Wrong-scope token must be rejected with 403
        wrong_tok = make_download_token(self.secret, "77777", "export_watches")
        bad = await self.client.get(f"/api/app/event/{self.event_id}/report/download?t={wrong_tok}")
        self.assertEqual(bad.status, 403)

        wrong_id_tok = make_download_token(self.secret, "77777", f"event_report:{self.event_id + 1}")
        bad2 = await self.client.get(f"/api/app/event/{self.event_id}/report/download?t={wrong_id_tok}")
        self.assertEqual(bad2.status, 403)

    async def test_export_download_redacts_secrets_and_enforces_scope(self):
        resp = await self.client.get("/api/app/export?redact=1", headers=self.auth_headers)
        self.assertEqual(resp.status, 200)
        data = await resp.json()
        dl_url = data["download_url"]
        self.assertIn("/api/app/export/download?t=dl.", dl_url)

        dl = await self.client.get(dl_url)
        self.assertEqual(dl.status, 200)
        self.assertEqual(dl.content_type, "application/json")
        self.assertIn("attachment; filename=\"watches-", dl.headers.get("Content-Disposition", ""))
        self.assertEqual(dl.headers.get("X-Content-Type-Options"), "nosniff")
        bundle = json.loads(await dl.text())
        w = bundle["watches"][0]
        self.assertNotIn("proxy", w)
        self.assertEqual(w["headers"]["Authorization"], "REDACTED")
        self.assertEqual(w["headers"]["cookie"], "REDACTED")
        self.assertEqual(w["headers"]["X-Api-Key"], "REDACTED")
        self.assertEqual(w["headers"]["Accept-Language"], "fa-IR")

        # Wrong-scope token rejected
        wrong_tok = make_download_token(self.secret, "77777", f"event_report:{self.event_id}")
        bad = await self.client.get(f"/api/app/export/download?t={wrong_tok}")
        self.assertEqual(bad.status, 403)

    async def test_send_to_chat_fallback_sends_document_for_report_and_export(self):
        sent = []

        async def fake_send_document(chat_id, filename, data, caption, **kwargs):
            sent.append((chat_id, filename, data, caption, kwargs))

        self.mon.notifier.send_document = fake_send_document  # type: ignore[attr-defined]

        # Event report -> chat
        r1 = await self.client.post(
            f"/api/app/event/{self.event_id}/report",
            headers=self.post_headers,
            json={"send_to_chat": True},
        )
        self.assertEqual(r1.status, 200)
        self.assertTrue((await r1.json())["sent_to_chat"])

        # Export JSON -> chat (must stay redacted)
        r2 = await self.client.post(
            "/api/app/export",
            headers=self.post_headers,
            json={"send_to_chat": True},
        )
        self.assertEqual(r2.status, 200)
        self.assertTrue((await r2.json())["sent_to_chat"])

        self.assertEqual(len(sent), 2)
        self.assertEqual(sent[0][0], "77777")
        self.assertTrue(sent[0][1].endswith(".html"))
        self.assertIn("متن جدید اعلام شد", sent[0][2].decode("utf-8"))

        self.assertEqual(sent[1][0], "77777")
        self.assertTrue(sent[1][1].endswith(".json"))
        exported = json.loads(sent[1][2].decode("utf-8"))
        self.assertNotIn("proxy", exported["watches"][0])
        self.assertEqual(exported["watches"][0]["headers"]["Authorization"], "REDACTED")

    def test_miniapp_ui_uses_hybrid_telegram_download_with_cancel_and_chat_fallback(self):
        html = miniapp_ui.MINIAPP_HTML
        self.assertIn("async function deliverMiniAppFile(", html)
        self.assertIn('absUrl.startsWith("https://") && typeof tg.downloadFile === "function"', html)
        self.assertIn("if (accepted === false)", html)
        self.assertIn("دانلود لغو شد", html)
        self.assertIn("⬇️ دانلود فایل آغاز شد", html)
        self.assertIn("📨 فایل به چت تلگرام شما ارسال شد", html)
        self.assertIn("res.download_url", html)


if __name__ == "__main__":
    unittest.main()
