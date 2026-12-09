"""Tests for Wave 3.2: true file streaming in TelegramNotifier.send_document and asyncio.to_thread DB offloading."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from webmonitor.bot import AdminBot  # noqa: E402
from webmonitor.config import TelegramConfig, parse_config  # noqa: E402
from webmonitor.engine import Monitor  # noqa: E402
from webmonitor.miniapp import MiniApp, make_admin_token, miniapp_secret  # noqa: E402
from webmonitor.notifier import NotifyError, TelegramNotifier  # noqa: E402


class _FakeResponse:
    def __init__(self, status: int, body: dict):
        self.status = status
        self._body = body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def json(self, content_type=None):
        return self._body

    async def text(self):
        return str(self._body)


class Wave32StreamingAndOffloadTests(unittest.IsolatedAsyncioTestCase):
    async def test_send_document_streams_path_reopens_on_retry_and_closes_fd(self):
        with tempfile.TemporaryDirectory() as td:
            payload_path = Path(td) / "archive.zip"
            payload_bytes = b"PK\x03\x04streaming-payload-0123456789" * 64
            payload_path.write_bytes(payload_bytes)

            notifier = TelegramNotifier(TelegramConfig(token="123:ABC"))
            notifier.retry_delay = 0.0

            opened_handles: list[io.BufferedReader] = []
            real_open = Path.open

            def _tracking_open(self_path: Path, *args, **kwargs):
                fh = real_open(self_path, *args, **kwargs)
                if self_path == payload_path:
                    opened_handles.append(fh)
                return fh

            seen_uploads: list[bytes] = []
            attempts = 0

            def _fake_post(url, **kwargs):
                nonlocal attempts
                attempts += 1
                form = kwargs["data"]
                doc_field = next(
                    field for field in form._fields
                    if hasattr(field[0], "get") and field[0].get("name") == "document"
                )
                stream_obj = doc_field[2]
                self.assertFalse(isinstance(stream_obj, (bytes, bytearray)))
                self.assertEqual(stream_obj.tell(), 0)
                seen_uploads.append(stream_obj.read())
                if attempts == 1:
                    return _FakeResponse(502, {"ok": False, "error_code": 502, "description": "Bad Gateway"})
                return _FakeResponse(200, {"ok": True, "result": {"message_id": 42}})

            notifier._session = SimpleNamespace(post=_fake_post, closed=False)

            with (
                patch.object(Path, "read_bytes", side_effect=AssertionError("read_bytes must not be called")),
                patch.object(Path, "open", _tracking_open),
            ):
                await notifier.send_document(
                    "1001",
                    "archive.zip",
                    payload_path,
                    "<b>Test</b>",
                    content_type="application/zip",
                )

            self.assertEqual(attempts, 2)
            self.assertEqual(len(opened_handles), 2)
            self.assertTrue(all(fh.closed for fh in opened_handles))
            self.assertEqual(seen_uploads, [payload_bytes, payload_bytes])

    async def test_send_document_closes_fd_even_when_retries_exhausted(self):
        with tempfile.TemporaryDirectory() as td:
            payload_path = Path(td) / "fail.zip"
            payload_path.write_bytes(b"zip-bytes")
            notifier = TelegramNotifier(TelegramConfig(token="123:ABC"))
            notifier.retry_delay = 0.0

            opened_handles: list[io.BufferedReader] = []
            real_open = Path.open

            def _tracking_open(self_path: Path, *args, **kwargs):
                fh = real_open(self_path, *args, **kwargs)
                if self_path == payload_path:
                    opened_handles.append(fh)
                return fh

            def _always_500(url, **kwargs):
                return _FakeResponse(500, {"ok": False, "error_code": 500, "description": "Internal error"})

            notifier._session = SimpleNamespace(post=_always_500, closed=False)

            with patch.object(Path, "open", _tracking_open):
                with self.assertRaises(NotifyError):
                    await notifier.send_document("1001", "fail.zip", payload_path, "cap")

            self.assertEqual(len(opened_handles), 3)
            self.assertTrue(all(fh.closed for fh in opened_handles))

    async def test_bot_miniapp_and_backup_pass_path_to_send_document(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = parse_config({
                "data_dir": str(root / "data"),
                "telegram": {"enabled": True, "token": "123456:ABCDEF_0123456789_abcdefghijklmnop", "admin_ids": ["1001"]},
                "watches": [],
            }, root / "monitor-config.json")
            cfg.data_dir = root / "data"
            mon = Monitor(cfg)
            try:
                mon.store.upsert_user("1001", username="sa", name="SA", role="superadmin", plan="superadmin", status="active")
                rec = mon.registry.add(
                    {"id": "s1", "name": "S1", "url": "https://example.com"},
                    created_by="1001",
                    owner_id="1001",
                )
                self.assertIsNotNone(rec)

                # 1. AdminBot.send_site_archive passes Path
                bot = AdminBot(mon)
                bot.tg = MagicMock()
                bot.tg.send_document = AsyncMock()
                bot.tg.send_text = AsyncMock()
                bot_arch = root / "bot-arch.zip"
                bot_arch.write_bytes(b"bot-zip")
                with (
                    patch("webmonitor.bot.build_site_archive", return_value=SimpleNamespace(
                        path=bot_arch, filename=bot_arch.name, size_bytes=7, page_count=1, exported_at="now"
                    )),
                    patch.object(Path, "read_bytes", side_effect=AssertionError("bot must not read_bytes")),
                ):
                    await bot.send_site_archive("1001", rec.key)
                self.assertIsInstance(bot.tg.send_document.call_args.args[2], os.PathLike)

                # 2. MiniApp.handle_site_archive_send passes Path
                from aiohttp.test_utils import make_mocked_request

                app = MiniApp(mon)
                mon.notifier = MagicMock()
                mon.notifier.send_document = AsyncMock()
                mini_arch = root / "mini-arch.zip"
                mini_arch.write_bytes(b"mini-zip")
                tok = make_admin_token(miniapp_secret(mon.store), "1001")
                with (
                    patch("webmonitor.miniapp.build_site_archive", return_value=SimpleNamespace(
                        path=mini_arch, filename=mini_arch.name, size_bytes=8, page_count=1, exported_at="now"
                    )),
                    patch.object(Path, "read_bytes", side_effect=AssertionError("miniapp must not read_bytes")),
                ):
                    resp = await app.handle_site_archive_send(make_mocked_request(
                        "POST", f"/api/app/site/{rec.key}/archive/send",
                        headers={"X-Admin-Token": tok, "Host": "example.org", "Origin": "https://example.org"},
                        match_info={"key": str(rec.key)},
                    ))
                self.assertEqual(resp.status, 200)
                self.assertIsInstance(mon.notifier.send_document.call_args.args[2], os.PathLike)

                # 3. Monitor.send_telegram_backup passes Path for .db.zip
                mon.notifier.send_document.reset_mock()
                with patch.object(Path, "read_bytes", side_effect=AssertionError("backup must not read_bytes")):
                    ok = await mon.send_telegram_backup(chat_ids=["1001"])
                self.assertTrue(ok)
                db_zip_calls = [
                    c for c in mon.notifier.send_document.call_args_list
                    if str(c.args[1]).endswith(".db.zip")
                ]
                self.assertEqual(len(db_zip_calls), 1)
                self.assertIsInstance(db_zip_calls[0].args[2], os.PathLike)
            finally:
                mon.store.close()

    async def test_offloaded_handlers_run_cleanly_under_to_thread(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = parse_config({
                "data_dir": str(root / "data"),
                "telegram": {"enabled": True, "token": "123456:ABCDEF_0123456789_abcdefghijklmnop", "admin_ids": ["1001"]},
                "watches": [{"id": "s1", "name": "S1", "url": "https://example.com"}],
            }, root / "monitor-config.json")
            cfg.data_dir = root / "data"
            mon = Monitor(cfg)
            try:
                mon.store.upsert_user("1001", username="sa", name="SA", role="superadmin", plan="superadmin", status="active")
                rec = mon.registry.add(
                    {"id": "s1", "name": "S1", "url": "https://example.com"},
                    created_by="1001",
                    owner_id="1001",
                )
                ev_id = mon.store.record_page(
                    rec.id,
                    "https://example.com",
                    digest="d1",
                    snapshot="snap",
                    changed=True,
                    event=("change", "Change summary", {"header": "Change", "blocks": ["+ hello"]}, "sent"),
                )
                self.assertIsNotNone(ev_id)

                from aiohttp.test_utils import make_mocked_request

                app = MiniApp(mon)
                tok = make_admin_token(miniapp_secret(mon.store), "1001")
                r_rep = await app.handle_event_report(make_mocked_request(
                    "GET", f"/api/app/event/{ev_id}/report",
                    headers={"X-Admin-Token": tok, "Host": "example.org"},
                    match_info={"event_id": str(ev_id)},
                ))
                self.assertEqual(r_rep.status, 200)
                body = json.loads(r_rep.text)
                self.assertTrue(body["ok"])

                bot = AdminBot(mon)
                bot.tg = SimpleNamespace(send_text=AsyncMock(return_value={}), edit_text=AsyncMock(return_value={}))
                await bot.show_menu("1001", uid="1001")
                await bot.show_history("1001", rec.key)
                self.assertGreaterEqual(bot.tg.send_text.await_count, 2)
            finally:
                mon.store.close()
