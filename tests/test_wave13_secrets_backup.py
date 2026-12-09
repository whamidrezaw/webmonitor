"""Wave 1.3 security tests: WEBMONITOR_MINIAPP_SECRET separation, backup secret stripping, backup recipients, packaging exclusions."""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

os.environ.setdefault("WEBMONITOR_SKIP_BROWSER", "1")

from webmonitor.config import load_config  # noqa: E402
from webmonitor.engine import Monitor  # noqa: E402
from webmonitor.miniapp import miniapp_secret  # noqa: E402
from webmonitor.storage import Store  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent


class Wave13SecretsBackupTests(unittest.TestCase):
    def test_miniapp_secret_env_priority_and_short_secret_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp) / "monitor.db")
            try:
                env_val = "A" * 64
                with patch.dict(os.environ, {"WEBMONITOR_MINIAPP_SECRET": env_val}, clear=False):
                    self.assertEqual(miniapp_secret(store), env_val)
                    self.assertEqual(store.get_setting("miniapp_secret", ""), "")

                with patch.dict(os.environ, {"WEBMONITOR_MINIAPP_SECRET": "too-short"}, clear=False):
                    with self.assertRaises(RuntimeError):
                        miniapp_secret(store)
            finally:
                store.close()

    def test_ai_api_key_encryption_survives_db_to_env_migration(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp) / "monitor.db")
            try:
                with patch.dict(os.environ, {}, clear=False):
                    os.environ.pop("WEBMONITOR_MINIAPP_SECRET", None)
                    db_secret = miniapp_secret(store)
                    store.upsert_user("2001", username="u1", name="User1", role="user", plan="pro", status="active")
                    store.save_user_ai_config("2001", db_secret, api_key="AIzaSyDummyKey1234567890")

                # Migrate: place same secret in env and delete from DB settings
                with store._lock, store.conn:
                    store.conn.execute("DELETE FROM settings WHERE key = 'miniapp_secret'")
                with patch.dict(os.environ, {"WEBMONITOR_MINIAPP_SECRET": db_secret}, clear=False):
                    migrated_secret = miniapp_secret(store)
                    self.assertEqual(migrated_secret, db_secret)
                    cfg = store.get_user_ai_config("2001", migrated_secret)
                    self.assertEqual(cfg.api_key, "AIzaSyDummyKey1234567890")
            finally:
                store.close()

    def test_backup_strips_master_secret_keeps_ai_keys_no_wal_and_passes_quick_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = Store(root / "monitor.db")
            try:
                secret = "B" * 64
                store.set_setting("miniapp_secret", secret)
                store.upsert_user("2001", username="u1", name="User1", role="user", plan="pro", status="active")
                store.save_user_ai_config("2001", secret, api_key="AIzaSyKeepEncrypted999999")

                backup_dir = root / "backups"
                backup_path = store.backup(backup_dir, keep=3, strip_master_secret=True)
                self.assertIsNotNone(backup_path)
                self.assertTrue(backup_path.exists())
                # No WAL/SHM sidecar files left next to backup
                self.assertFalse(Path(f"{backup_path}-wal").exists())
                self.assertFalse(Path(f"{backup_path}-shm").exists())

                # Raw secret bytes must be overwritten (secure_delete=ON)
                self.assertNotIn(secret.encode("utf-8"), backup_path.read_bytes())

                conn = sqlite3.connect(str(backup_path))
                try:
                    verdict = conn.execute("PRAGMA quick_check(1)").fetchone()
                    self.assertEqual(verdict[0], "ok")
                    sec_row = conn.execute("SELECT value FROM settings WHERE key = 'miniapp_secret'").fetchone()
                    self.assertIsNone(sec_row)
                    ai_row = conn.execute(
                        "SELECT value FROM user_settings WHERE owner_id = '2001' AND key = 'ai_api_key_enc'"
                    ).fetchone()
                    self.assertIsNotNone(ai_row)
                    self.assertTrue(ai_row[0])
                finally:
                    conn.close()
            finally:
                store.close()

    def test_backup_targets_restricted_to_superadmins_in_multitenant_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_path = root / "monitor-config.json"
            cfg_path.write_text(
                json.dumps({
                    "telegram": {
                        "token": "123456:ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
                        "chat_ids": ["-100111"],
                        "admin_ids": ["1001"],
                    },
                    "watches": [],
                }),
                encoding="utf-8",
            )
            cfg = load_config(cfg_path)
            cfg.data_dir = root / "data"
            mon = Monitor(cfg)
            try:
                mon.store.touch_admin("1001", "SA")
                mon.store.touch_admin("7777", "HistoricalNonSA")
                mon.store.upsert_user("1001", username="sa", name="SA", role="superadmin", plan="superadmin", status="active")
                mon.store.upsert_user("2001", username="u1", name="U1", role="user", plan="free", status="active")
                targets = mon._backup_targets()
                self.assertEqual(targets, ["1001"])
                self.assertNotIn("7777", targets)
            finally:
                mon.store.close()

    def test_send_telegram_backup_strips_secret_when_external_target_db_passed(self):
        import asyncio

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_path = root / "monitor-config.json"
            cfg_path.write_text(
                json.dumps({
                    "telegram": {
                        "token": "123456:ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
                        "chat_ids": ["-100111"],
                        "admin_ids": ["1001"],
                    },
                    "watches": [],
                }),
                encoding="utf-8",
            )
            cfg = load_config(cfg_path)
            cfg.data_dir = root / "data"
            mon = Monitor(cfg)
            try:
                secret = "C" * 64
                mon.store.set_setting("miniapp_secret", secret)
                ext_db = mon.store.backup(root / "ext", keep=0, strip_master_secret=False)
                self.assertIsNotNone(ext_db)
                self.assertIn(secret.encode("utf-8"), ext_db.read_bytes())

                sent_docs: list[tuple[str, bytes]] = []

                async def _fake_doc(chat_id, filename, data, caption="", *, silent=True, content_type=None):
                    raw = Path(data).read_bytes() if hasattr(data, "read_bytes") else data  # noqa: ASYNC240
                    sent_docs.append((filename, raw))

                fake_notifier = MagicMock()
                fake_notifier.send_document = AsyncMock(side_effect=_fake_doc)
                mon.notifier = fake_notifier

                ok = asyncio.run(mon.send_telegram_backup(target_db=ext_db, chat_ids=["1001"]))
                self.assertTrue(ok)
                db_zips = [d for name, d in sent_docs if name.endswith(".db.zip")]
                self.assertEqual(len(db_zips), 1)
                zip_file = root / "sent.db.zip"
                zip_file.write_bytes(db_zips[0])
                with zipfile.ZipFile(zip_file, "r") as zf:
                    inner_bytes = zf.read(zf.namelist()[0])
                self.assertNotIn(secret.encode("utf-8"), inner_bytes)
                # Original external target_db remains untouched
                self.assertIn(secret.encode("utf-8"), ext_db.read_bytes())
            finally:
                mon.store.close()

    def test_packaging_scripts_exclude_secrets_and_env_files(self):
        finalize_text = (REPO_ROOT / "deploy" / "finalize.sh").read_text(encoding="utf-8")
        self.assertIn("--exclude='monitor-config.json'", finalize_text)
        self.assertIn("--exclude='.env'", finalize_text)
        self.assertIn("--exclude='data'", finalize_text)

        pkg_text = (REPO_ROOT / "deploy" / "package_full.sh").read_text(encoding="utf-8")
        self.assertIn("--exclude='monitor-config.json'", pkg_text)
        self.assertIn("--exclude='.env'", pkg_text)


if __name__ == "__main__":
    unittest.main()
