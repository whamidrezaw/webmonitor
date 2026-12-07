"""v3.1.1 tests: Live Gemini model discovery, 404 fallback in test_api_key, /api/app/ai/models, and Bot paginated picker."""
from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import aiohttp

from webmonitor.ai_gemini import (
    AiModelsResult,
    list_available_models,
    normalize_model_name,
    test_api_key,
    validate_model_name,
)
from webmonitor.bot import AdminBot
from webmonitor.config import parse_config
from webmonitor.engine import Monitor
from webmonitor.miniapp import make_admin_token, miniapp_secret


class _FakeResp:
    def __init__(self, status: int, body: dict | str):
        self.status = status
        self._body = body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def text(self):
        return self._body if isinstance(self._body, str) else json.dumps(self._body)

    async def json(self, content_type=None):
        if isinstance(self._body, str):
            return json.loads(self._body)
        return self._body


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
        return True


def _cb(uid: str, data: str) -> dict:
    return {
        "callback_query": {
            "id": "cb1",
            "from": {"id": int(uid), "first_name": "Tester"},
            "message": {"message_id": 42, "chat": {"id": int(uid), "type": "private"}},
            "data": data,
        }
    }


class ModelDiscoveryCoreTests(unittest.IsolatedAsyncioTestCase):
    def test_normalize_strips_models_prefix_and_rejects_bad_chars(self):
        self.assertEqual(normalize_model_name("models/gemini-2.5-flash"), "gemini-2.5-flash")
        self.assertEqual(validate_model_name("MODELS/gemini-3.0-pro-preview"), "gemini-3.0-pro-preview")
        with self.assertRaises(ValueError):
            validate_model_name("models/../../etc/passwd")
        with self.assertRaises(ValueError):
            validate_model_name("gemini-2.5-flash?key=123")

    async def test_list_available_models_pagination_filtering_sorting_and_redaction(self):
        fake_key = "AIzaSyD_ModelListSecretKey_1234567890"
        calls: list[tuple[str, dict, dict]] = []

        pages = [
            _FakeResp(200, {
                "models": [
                    {"name": "models/text-embedding-004", "displayName": "Embed", "supportedGenerationMethods": ["embedContent"]},
                    {"name": "models/gemini-2.5-flash-tts", "displayName": "Gemini 2.5 TTS", "supportedGenerationMethods": ["generateContent"]},
                    {"name": "models/gemini-2.0-flash", "displayName": "Gemini 2.0 Flash", "supportedGenerationMethods": ["generateContent"], "inputTokenLimit": 1048576, "outputTokenLimit": 8192},
                ],
                "nextPageToken": "p2",
            }),
            _FakeResp(200, {
                "models": [
                    {"name": "models/gemini-2.5-pro", "displayName": "Gemini 2.5 Pro", "supportedGenerationMethods": ["generateContent"]},
                    {"name": "models/gemini-2.5-flash", "displayName": "Gemini 2.5 Flash", "supportedGenerationMethods": ["generateContent"]},
                ],
            }),
        ]

        class _Sess:
            def get(self, url, headers=None, params=None, timeout=None):
                calls.append((url, dict(headers or {}), dict(params or {})))
                return pages[len(calls) - 1]

        res = await list_available_models(_Sess(), fake_key)
        self.assertTrue(res.ok)
        self.assertEqual(len(calls), 2)
        # Never ?key= in URL; always x-goog-api-key header
        for url, hdrs, params in calls:
            self.assertNotIn("key=", url)
            self.assertNotIn("key", params)
            self.assertEqual(hdrs.get("x-goog-api-key"), fake_key)
        ids = [m["id"] for m in res.models]
        # Embedding excluded; 2.5 flash & pro sorted before 2.0 flash, specialized TTS at bottom
        self.assertNotIn("text-embedding-004", ids)
        self.assertEqual(ids[:3], ["gemini-2.5-flash", "gemini-2.5-pro", "gemini-2.0-flash"])
        self.assertEqual(ids[-1], "gemini-2.5-flash-tts")

        # Error redaction check
        class _ErrSess:
            def get(self, url, headers=None, params=None, timeout=None):
                return _FakeResp(500, f"server failed for {fake_key}")

        err_res = await list_available_models(_ErrSess(), fake_key)
        self.assertFalse(err_res.ok)
        self.assertNotIn(fake_key, err_res.error)

    async def test_api_key_404_discovers_available_models_and_confirms_valid_key(self):
        fake_key = "AIzaSyD_ValidKey404Model_1234567890"

        class _Sess:
            def post(self, url, headers=None, json=None, timeout=None):
                return _FakeResp(404, {"error": {"message": "models/gemini-old is not found"}})

            def get(self, url, headers=None, params=None, timeout=None):
                return _FakeResp(200, {
                    "models": [
                        {"name": "models/gemini-2.5-flash-preview", "displayName": "Gemini 2.5 Flash", "supportedGenerationMethods": ["generateContent"]},
                    ]
                })

        res = await test_api_key(_Sess(), fake_key, model="gemini-old")
        self.assertFalse(res.ok)
        self.assertEqual(res.error_code, "model_not_found")
        self.assertIn("کلید API معتبر است", res.error)
        self.assertEqual(len(res.available_models), 1)
        self.assertEqual(res.available_models[0]["id"], "gemini-2.5-flash-preview")


class ModelDiscoveryMiniAppAndBotTests(unittest.IsolatedAsyncioTestCase):
    BOT_TOKEN = "888888:TEST_V311_MODEL_DISCOVERY_SECRET"
    SUPER_UID = "1001"
    USER_A = "2001"
    USER_B = "2002"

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

        self.store.upsert_user(self.SUPER_UID, role="superadmin", status="active", plan="superadmin", name="Admin")
        self.store.upsert_user(self.USER_A, role="user", status="active", plan="free", name="Alice")
        self.store.upsert_user(self.USER_B, role="user", status="active", plan="free", name="Bob")
        self.store.update_user(self.USER_B, allow_ai=False)
        self.store.save_user_ai_config(self.USER_A, self.secret, api_key="AIzaSyD_AliceStoredKey_111122223333")
        self.client = aiohttp.ClientSession()

    async def asyncTearDown(self):
        await self.client.close()
        await self.mon.close()
        self._tmpdir.cleanup()

    def _headers(self, uid: str) -> dict[str, str]:
        return {
            "X-Admin-Token": make_admin_token(self.secret, uid),
            "Origin": self.base,
        }

    async def test_miniapp_ai_models_endpoint_security_and_isolation(self):
        # 1. allow_ai=False -> 403
        r_forbid = await self.client.post(f"{self.base}/api/app/ai/models", headers=self._headers(self.USER_B), json={})
        self.assertEqual(r_forbid.status, 403)

        # 2. Stored key works and never leaks raw key in JSON
        fake_models = [{"id": "gemini-2.5-flash", "display_name": "Gemini 2.5 Flash", "input_token_limit": 1000, "output_token_limit": 500}]
        with patch("webmonitor.miniapp.list_available_models", new_callable=AsyncMock, return_value=AiModelsResult(ok=True, models=fake_models)) as mock_list:
            r_ok = await self.client.post(f"{self.base}/api/app/ai/models", headers=self._headers(self.USER_A), json={})
            self.assertEqual(r_ok.status, 200)
            body = await r_ok.json()
            self.assertTrue(body["ok"])
            self.assertEqual(body["models"], fake_models)
            self.assertNotIn("AIzaSyD_AliceStoredKey", json.dumps(body))
            self.assertEqual(mock_list.call_args.args[1], "AIzaSyD_AliceStoredKey_111122223333")

        # 3. Typed key overrides stored key
        typed = "AIzaSyD_TypedOverrideKey_999988887777"
        with patch("webmonitor.miniapp.list_available_models", new_callable=AsyncMock, return_value=AiModelsResult(ok=True, models=fake_models)) as mock_list2:
            r_typed = await self.client.post(f"{self.base}/api/app/ai/models", headers=self._headers(self.USER_A), json={"api_key": typed})
            self.assertEqual(r_typed.status, 200)
            self.assertEqual(mock_list2.call_args.args[1], typed)
            self.assertNotIn(typed, await r_typed.text())

    async def test_bot_paginated_model_picker_callback_lengths_and_no_wizard_collision(self):
        tg = _DummyTg()
        bot = AdminBot(self.mon)
        bot.tg = tg
        # 12 models -> 2 pages (8 + 4)
        fake_models = [
            {"id": f"gemini-2.5-very-long-experimental-model-name-{i:02d}", "display_name": f"Model {i}"}
            for i in range(12)
        ]
        with patch("webmonitor.ai_gemini.list_available_models", new_callable=AsyncMock, return_value=AiModelsResult(ok=True, models=fake_models)):
            await bot.handle_update(_cb(self.USER_A, "ai:md"))

        self.assertTrue(tg.edits)
        _, _, text_p0, markup_p0 = tg.edits[-1]
        self.assertIn("۱۲ مدل", text_p0)
        # Verify EVERY callback_data <= 64 bytes UTF-8 and contains indexed aims:/aimp:
        cb_datas = [btn["callback_data"] for row in markup_p0["inline_keyboard"] for btn in row if "callback_data" in btn]
        self.assertTrue(all(len(c.encode("utf-8")) <= 64 for c in cb_datas))
        self.assertIn("aims:0", cb_datas)
        self.assertIn("aimp:1", cb_datas)

        # Navigate to page 2 (aimp:1) and select index 10 (aims:10)
        await bot.handle_update(_cb(self.USER_A, "aimp:1"))
        _, _, _, markup_p1 = tg.edits[-1]
        cb_p1 = [btn["callback_data"] for row in markup_p1["inline_keyboard"] for btn in row if "callback_data" in btn]
        self.assertIn("aims:10", cb_p1)
        self.assertIn("aimp:0", cb_p1)

        await bot.handle_update(_cb(self.USER_A, "aims:10"))
        cfg = self.store.get_user_ai_config(self.USER_A, self.secret)
        self.assertEqual(cfg.model, "gemini-2.5-very-long-experimental-model-name-10")

        # Manual model input via ai:mc strips models/ prefix
        await bot.handle_update(_cb(self.USER_A, "ai:mc"))
        await bot.handle_update({
            "message": {
                "message_id": 99,
                "date": int(time.time()),
                "chat": {"id": int(self.USER_A), "type": "private"},
                "from": {"id": int(self.USER_A), "first_name": "Alice"},
                "text": "models/gemini-2.5-pro",
            }
        })
        cfg2 = self.store.get_user_ai_config(self.USER_A, self.secret)
        self.assertEqual(cfg2.model, "gemini-2.5-pro")


if __name__ == "__main__":
    unittest.main()
