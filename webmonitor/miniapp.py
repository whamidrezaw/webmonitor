"""Telegram Mini App (TWA) dashboard and REST API for WebMonitor.

Provides:
* Cryptographic validation of Telegram WebApp ``initData`` (HMAC-SHA256 per Telegram spec)
  plus HMAC-signed admin URL tokens for seamless multi-device access.
* Rich RTL Persian Single-Page Application (``/app``) with:
  - Per-site dedicated profile pages (Overview, Access Diagnostics, Visual Diff History,
    Live Screenshot, Interactive Settings switches, Cookie importer, Subpages inspector)
  - Global search across all historical diffs
  - Smart URL Analyzer & Add-site wizard modal and global bot settings drawer
  - Live interactive CAPTCHA / Cloudflare challenge solver inside the Mini App
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import sqlite3
import time
from collections import Counter, OrderedDict
from urllib.parse import parse_qsl, urlsplit

from aiohttp import web

from . import netguard
from .ai_gemini import (
    ALLOWED_MODEL_PRESETS, DEFAULT_GEMINI_MODEL, ai_config_fingerprint, analyze_event,
    analyze_site_snapshot, chunk_telegram_html, list_available_models, mask_api_key,
    render_ai_html_document, resolve_watch_ai_config, test_api_key, validate_model_name,
)
from .analyzer import GOETHE, Analysis, analyze, choice_filter_values, preview_choice, smart_name, suggest_choices
from .archive import ArchiveEmptyError, TELEGRAM_MAX_ARCHIVE_BYTES, archive_filename, build_site_archive
from .bot import ENGINE_NAMES, normalize_input_url
from .challenge import _check_csrf
from .config import REPORT_STYLES, ConfigError, Proxy, Watch, redact_watch_spec
from .engine import DIGESTABLE, ENGINE_LABELS
from .extract import ExtractError, detect_block, parse_feed
from .fetchers import FetchError, clear_watch_cookies, has_watch_cookies, import_watch_cookies
from .health import build_health
from .logfmt import redact_secrets
from .miniapp_ui import MINIAPP_CSS as _MINIAPP_CSS, MINIAPP_HTML as _MINIAPP_HTML, MINIAPP_JS as _MINIAPP_JS
from .registry import default_crawl
from .report import render_document
from .tenants import (
    ChannelVerificationError, DEFAULT_SIGNUP_MODE, MAX_SYSTEM_SUBPAGE_HARD_CAP, PLANS, QuotaError, TenantUser,
    USER_SCOPED_SETTINGS, effective_subpage_cap, enforce_watch_limits, generate_invite_code,
    validate_tenant_proxy, verify_and_bind_channel,
)
from .util import SlidingRateLimiter, esc, fa_datetime, fa_digits, format_short, format_ts, human_duration, truncate

log = logging.getLogger("webmonitor")

TOKEN_TTL = 86400  # a signed link stays valid for one day
DOWNLOAD_TOKEN_TTL = 1200  # 20 minutes: reusable for mobile download managers, scoped to one file
_PROXY_HEADERS = ("X-Forwarded-For", "X-Real-IP", "Forwarded", "CF-Connecting-IP")
_MINIAPP_CSP = (
    "default-src 'self'; "
    "script-src 'self' https://telegram.org; "
    "style-src 'self'; "
    "img-src 'self' data: blob:; "
    "connect-src 'self'; "
    "font-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "frame-ancestors 'self' https://web.telegram.org https://*.telegram.org"
)

# One-tap use-case templates: sensible defaults per kind of target. They never force a monitoring type on the
# server (that comes from the analyzer or the user); ``type_hint`` only pre-selects the type field in the UI.
USE_CASE_PROFILES: list[dict] = [
    {"id": "embassy", "icon": "landmark", "label": "نوبت سفارت و ویزا", "desc": "بررسی سریع، بیدارباش و کلمات نوبت",
     "type_hint": "page", "defaults": {"interval_seconds": 120, "alarm": True, "crawl_enabled": True,
                                       "report_style": "before_after",
                                       "keywords": ["نوبت", "ویزا", "Termin", "appointment", "Visa"]}},
    {"id": "exam", "icon": "graduation", "label": "ظرفیت آزمون (گوته و زبان)", "desc": "هر دقیقه، بیدارباش فوری",
     "type_hint": "json", "defaults": {"interval_seconds": 60, "alarm": True, "crawl_enabled": False,
                                       "keywords": ["قابل رزرو", "buchbar", "verfügbar", "available"]}},
    {"id": "official", "icon": "building", "label": "اطلاعیهٔ دانشگاه و سازمان", "desc": "فهرست اطلاعیه‌ها با خزش زیرصفحه",
     "type_hint": "page", "defaults": {"interval_seconds": 900, "crawl_enabled": True, "report_style": "inline"}},
    {"id": "news", "icon": "newspaper", "label": "اخبار و رسانه", "desc": "فقط تیترهای تازه، بی‌صدا",
     "type_hint": "headlines", "defaults": {"interval_seconds": 300, "silent": True, "crawl_enabled": False}},
    {"id": "telegram", "icon": "send", "label": "کانال عمومی تلگرام", "desc": "پست‌های جدید یک کانال",
     "type_hint": "items", "defaults": {"interval_seconds": 180, "crawl_enabled": False}},
    {"id": "price_api", "icon": "chart", "label": "قیمت، موجودی و API", "desc": "مقایسهٔ دوطرفه و عکس صفحه",
     "type_hint": "page", "defaults": {"interval_seconds": 600, "crawl_enabled": False,
                                       "report_style": "side_by_side", "notify_mode": "both"}},
]
_PROFILES_BY_ID = {p["id"]: p for p in USE_CASE_PROFILES}
_EVENT_KIND_FILTERS = {
    "changes": ("change", "changed", "new_items", "items", "crawl", "new_page", "removed_page", "file"),
    "errors": ("error",),
}
_BULK_ACTIONS = ("pause", "resume", "check", "silent_on", "silent_off", "delete")
BULK_MAX = 200


def _split_list(raw, *, commas: bool = True) -> list[str]:
    """A list of strings from a JSON list or a comma/line separated string (Persian comma included)."""
    if isinstance(raw, list):
        return [str(s).strip() for s in raw if str(s).strip()]
    if not isinstance(raw, str):
        return []
    text = raw.replace("،", ",") if commas else raw
    parts = [p for line in text.splitlines() for p in (line.split(",") if commas else [line])]
    return [p.strip() for p in parts if p.strip()]


def miniapp_secret(store) -> str:
    """Key that signs admin links and encrypts user AI keys.

    Prefers ``WEBMONITOR_MINIAPP_SECRET`` from the environment (e.g. systemd ``EnvironmentFile``)
    so the master key stays out of SQLite backups; falls back to the DB setting for tests and
    pre-migration installs.
    """
    if "WEBMONITOR_MINIAPP_SECRET" in os.environ:
        env_secret = os.environ.get("WEBMONITOR_MINIAPP_SECRET", "").strip()
        if env_secret:
            if len(env_secret) < 32:
                raise RuntimeError("WEBMONITOR_MINIAPP_SECRET must be at least 32 characters long")
            return env_secret
    secret = store.get_setting("miniapp_secret", "")
    if len(secret) < 32:
        secret = secrets.token_hex(32)
        store.set_setting("miniapp_secret", secret)
    return secret


def make_admin_token(secret: str, user_id: str, ttl: int = TOKEN_TTL, now: float | None = None) -> str:
    """Create an HMAC-SHA256 signed token ``<exp>.<uid>.<sig>`` that is bound to one Telegram user id."""
    uid = str(user_id or "").strip()
    if not secret or not uid:
        return ""
    exp = int((now if now is not None else time.time()) + ttl)
    payload = f"{exp}.{uid}"
    sig = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    return f"{payload}.{sig}"


def verify_admin_token(token: str, secret: str, now: float | None = None) -> str | None:
    """Verify a token produced by ``make_admin_token``; returns ``user_id`` or ``None``."""
    if not token or not secret:
        return None
    parts = token.strip().split(".")
    if len(parts) != 3:
        return None
    exp_s, uid, sig = parts
    try:
        exp = int(exp_s)
    except ValueError:
        return None
    cur = now if now is not None else time.time()
    if cur > exp:
        return None
    payload = f"{exp}.{uid}"
    expected = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    if not hmac.compare_digest(sig, expected):
        return None
    return uid


def make_download_token(secret: str, user_id: str, scope: str, ttl: int = DOWNLOAD_TOKEN_TTL,
                        now: float | None = None) -> str:
    """Create a short-lived, reusable HMAC-SHA256 token scoped to one downloadable resource."""
    uid = str(user_id or "").strip()
    sc = str(scope or "").strip()
    if not secret or not uid or not sc:
        return ""
    exp = int((now if now is not None else time.time()) + ttl)
    payload = f"dl.{exp}.{uid}"
    mac_input = f"{payload}|{sc}"
    sig = hmac.new(secret.encode("utf-8"), mac_input.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    return f"{payload}.{sig}"


def verify_download_token(token: str, secret: str, expected_scope: str,
                          now: float | None = None, *, expected_owner_id: str | None = None) -> str | None:
    """Verify a scoped download token; returns ``user_id`` or ``None`` (never accepted as an admin token)."""
    if not token or not secret or not expected_scope:
        return None
    parts = token.strip().split(".")
    if len(parts) != 4 or parts[0] != "dl":
        return None
    _, exp_s, uid, sig = parts
    try:
        exp = int(exp_s)
    except ValueError:
        return None
    cur = now if now is not None else time.time()
    if cur > exp:
        return None
    mac_input = f"dl.{exp}.{uid}|{expected_scope}"
    expected = hmac.new(secret.encode("utf-8"), mac_input.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    if not hmac.compare_digest(sig, expected):
        return None
    if expected_owner_id is not None and str(expected_owner_id).strip() and uid != str(expected_owner_id).strip():
        return None
    return uid


def validate_init_data(init_data: str, bot_token: str, max_age: int = 86400,
                       now: float | None = None) -> dict | None:
    """Validate Telegram WebApp ``initData`` query string using HMAC-SHA256.

    Returns the parsed ``user`` dict if valid, or ``None`` if tampered/expired.
    """
    if not init_data or not bot_token:
        return None
    try:
        pairs = dict(parse_qsl(init_data, keep_blank_values=True))
    except Exception:
        return None
    received_hash = pairs.pop("hash", "")
    if not received_hash:
        return None
    auth_date_s = pairs.get("auth_date", "0")
    try:
        auth_date = int(auth_date_s)
    except ValueError:
        return None
    cur = now if now is not None else time.time()
    if max_age > 0 and abs(cur - auth_date) > max_age:
        return None
    data_check_string = "\n".join(f"{k}={v}" for k, v in sorted(pairs.items()))
    secret_key = hmac.new(b"WebAppData", bot_token.encode("utf-8"), hashlib.sha256).digest()
    calculated_hash = hmac.new(secret_key, data_check_string.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(calculated_hash, received_hash):
        return None
    user_raw = pairs.get("user")
    if not user_raw:
        return None
    try:
        user = json.loads(user_raw)
        if not isinstance(user, dict) or not user.get("id"):
            return None
        return user
    except Exception:
        return None


_RateLimiter = SlidingRateLimiter


class MiniApp:
    """Serves the Telegram Mini App UI and JSON API on the ChallengeManager aiohttp server."""

    CHECK_SYNC_WAIT_S: float = 15.0
    LAST_SEEN_DEBOUNCE_S: float = 60.0
    _LAST_SEEN_CACHE_MAX: int = 512

    def __init__(self, monitor):
        self.m = monitor
        self._bg_checks: set[asyncio.Task] = set()
        self._last_seen_tasks: set[asyncio.Task] = set()
        self._last_seen_cache: OrderedDict[str, float] = OrderedDict()
        self._auth_fail_limiter = _RateLimiter()
        self._invite_limiter = _RateLimiter()
        self._heavy_limiter = _RateLimiter()

    @staticmethod
    def _client_ip(request: web.Request) -> str:
        remote = str(getattr(request, "remote", "") or "").strip()
        if remote:
            try:
                ip_obj = ipaddress.ip_address(remote.split("%", 1)[0])
                mapped = getattr(ip_obj, "ipv4_mapped", None)
                if (mapped or ip_obj).is_loopback:
                    real_ip = str(request.headers.get("X-Real-IP") or "").strip()
                    if real_ip:
                        try:
                            ipaddress.ip_address(real_ip.split("%", 1)[0])
                            return real_ip
                        except ValueError:
                            pass
            except ValueError:
                pass
            return remote
        return "unknown"

    def _check_heavy_rate_limit(self, request: web.Request, uid: str) -> web.Response | None:
        key = f"heavy:{uid or self._client_ip(request)}"
        if not self._heavy_limiter.check(key, 15, 60.0):
            return web.json_response(
                {"ok": False, "error": "تعداد درخواست‌های سنگین بیش از حد مجاز است؛ کمی صبر کنید."},
                status=429,
            )
        return None

    def register_routes(self, app: web.Application) -> None:
        app.router.add_get("/app", self.handle_app_page)
        app.router.add_get("/app/static/miniapp.css", self.handle_app_css)
        app.router.add_get("/app/static/miniapp.js", self.handle_app_js)
        app.router.add_get("/api/app/state", self.handle_state)
        app.router.add_get("/api/app/bootstrap", self.handle_state)
        app.router.add_post("/api/app/account/redeem-invite", self.handle_redeem_invite)
        app.router.add_get("/api/app/channels", self.handle_channels_list)
        app.router.add_post("/api/app/channels", self.handle_channels_add)
        app.router.add_post("/api/app/channels/{id}/test", self.handle_channel_test)
        app.router.add_post("/api/app/channels/{id}/toggle", self.handle_channel_toggle)
        app.router.add_delete("/api/app/channels/{id}", self.handle_channel_delete)
        app.router.add_post("/api/app/channels/{id}/delete", self.handle_channel_delete)
        app.router.add_get("/api/app/ai/config", self.handle_ai_config_get)
        app.router.add_post("/api/app/ai/config", self.handle_ai_config_set)
        app.router.add_post("/api/app/ai/models", self.handle_ai_models)
        app.router.add_post("/api/app/ai/test", self.handle_ai_test)
        app.router.add_post("/api/app/ai/analyze-event/{event_id}", self.handle_ai_analyze_event)
        app.router.add_post("/api/app/ai/analyze-site/{key}", self.handle_ai_analyze_site)
        app.router.add_get("/api/app/ai/analyses/{id}/download", self.handle_ai_analysis_download)
        app.router.add_post("/api/app/ai/analyses/{id}/send-file", self.handle_ai_analysis_send_file)
        app.router.add_post("/api/app/ai/analyses/{id}/publish", self.handle_ai_analysis_publish)
        app.router.add_get("/api/app/admin/overview", self.handle_admin_overview)
        app.router.add_post("/api/app/admin/registration-mode", self.handle_admin_registration_mode)
        app.router.add_post("/api/app/admin/settings", self.handle_admin_settings)
        app.router.add_post("/api/app/admin/users/{uid}", self.handle_admin_update_user)
        app.router.add_post("/api/app/admin/invites", self.handle_admin_create_invite)
        app.router.add_get("/api/app/site/{key}", self.handle_site_detail)
        app.router.add_post("/api/app/site/{key}/check", self.handle_site_check)
        app.router.add_post("/api/app/site/{key}/diagnose", self.handle_site_diagnose)
        app.router.add_post("/api/app/site/{key}/screenshot", self.handle_site_screenshot)
        app.router.add_get("/api/app/site/{key}/screenshot/{digest}.jpg", self.handle_site_screenshot_download)
        app.router.add_post("/api/app/site/{key}/preview", self.handle_site_preview)
        app.router.add_post("/api/app/site/{key}/update", self.handle_site_update)
        app.router.add_post("/api/app/site/{key}/reset", self.handle_site_reset)
        app.router.add_post("/api/app/site/{key}/reanchor", self.handle_site_reanchor)
        app.router.add_post("/api/app/site/{key}/exit-ip", self.handle_site_exit_ip)
        app.router.add_post("/api/app/site/{key}/ack-alarm", self.handle_site_ack_alarm)
        app.router.add_post("/api/app/site/{key}/cookies", self.handle_site_cookies)
        app.router.add_post("/api/app/site/{key}/delete", self.handle_site_delete)
        app.router.add_post("/api/app/site/{key}/apply-suggestion", self.handle_apply_suggestion)
        app.router.add_post("/api/app/site/{key}/clone", self.handle_site_clone)
        app.router.add_get("/api/app/site/{key}/archive", self.handle_site_archive)
        app.router.add_get("/api/app/site/{key}/archive/download", self.handle_site_archive_download)
        app.router.add_post("/api/app/site/{key}/archive", self.handle_site_archive_send)
        app.router.add_get("/api/app/events", self.handle_recent_events)
        app.router.add_post("/api/app/bulk", self.handle_bulk)
        app.router.add_post("/api/app/analyze", self.handle_analyze)
        app.router.add_post("/api/app/add", self.handle_add_site)
        app.router.add_post("/api/app/check-all", self.handle_check_all)
        app.router.add_post("/api/app/clear-outbox", self.handle_clear_outbox)
        app.router.add_post("/api/app/cleanup-cache", self.handle_cleanup_cache)
        app.router.add_post("/api/app/factory-reset", self.handle_factory_reset)
        app.router.add_post("/api/app/settings", self.handle_settings)
        app.router.add_get("/api/app/search", self.handle_search)
        app.router.add_get("/api/app/event/{event_id}/report", self.handle_event_report)
        app.router.add_post("/api/app/event/{event_id}/report", self.handle_event_report_send)
        app.router.add_get("/api/app/event/{event_id}/report/download", self.handle_event_report_download)
        app.router.add_get("/api/app/export", self.handle_export)
        app.router.add_post("/api/app/export", self.handle_export_send)
        app.router.add_get("/api/app/export/download", self.handle_export_download)
        app.router.add_post("/api/app/backup-db", self.handle_backup_db)
        app.router.add_post("/api/app/import", self.handle_import)
        app.router.add_get("/api/app/challenge/{token}/frame", self.handle_challenge_frame)
        app.router.add_post("/api/app/challenge/{token}/action", self.handle_challenge_action)

    # ------------------------------------------------------------------ auth & validation helpers

    @staticmethod
    def _parse_key(request: web.Request) -> int | None:
        try:
            return int(request.match_info["key"])
        except (KeyError, TypeError, ValueError):
            return None

    def _is_superadmin(self, uid: str) -> bool:
        s = str(uid or "").strip()
        if not s:
            return False
        if s == "local" and not self.m.config.telegram.token:
            return True
        user_row = self.m.store.get_user(s)
        if user_row is not None:
            return str(user_row["role"] or "") == "superadmin" and str(user_row["status"] or "") == "active"
        cfg_admins = {str(x) for x in (self.m.config.telegram.admin_ids or [])}
        cfg_chats = {str(x) for x in (self.m.config.telegram.chat_ids or []) if str(x).isdigit()}
        return s in (cfg_admins | cfg_chats)

    def _is_legacy_admin_id(self, uid: str) -> bool:
        cfg_admins = {str(x) for x in (self.m.config.telegram.admin_ids or [])}
        cfg_chats = {str(x) for x in (self.m.config.telegram.chat_ids or []) if not str(x).startswith("-")}
        if uid in (cfg_admins | cfg_chats):
            return True
        if self.m.store.user_count() > 0:
            return False
        if uid in set(self.m.store.admin_ids()):
            bot = getattr(self.m, "bot", None)
            cache = getattr(bot, "_admin_cache", None) if bot is not None else None
            if isinstance(cache, dict):
                cached = cache.get(uid)
                if cached and cached[1] > time.time() and cached[0] is False:
                    return False
            return True
        return False

    def _ensure_user_from_identity(self, uid: str, user_dict: dict | None = None, *, allow_register: bool = False) -> TenantUser | None:
        row = self.m.store.get_user(uid)
        name = ""
        username = ""
        if isinstance(user_dict, dict):
            name = " ".join(filter(None, [user_dict.get("first_name"), user_dict.get("last_name")])) or str(user_dict.get("username") or "")
            username = str(user_dict.get("username") or "").strip()
        if row is not None:
            now = time.time()
            cur_username = row["username"] or ""
            cur_name = row["name"] or ""
            new_username = username or cur_username
            new_name = name or cur_name
            identity_changed = (new_username != cur_username) or (new_name != cur_name)
            cached_ts = self._last_seen_cache.get(uid)
            if cached_ts is None:
                row_last_seen = float(row["last_seen"] or 0.0)
                if row_last_seen > 0.0 and (now - row_last_seen) < self.LAST_SEEN_DEBOUNCE_S:
                    cached_ts = row_last_seen
                    self._last_seen_cache[uid] = cached_ts
                    self._last_seen_cache.move_to_end(uid)
                    while len(self._last_seen_cache) > self._LAST_SEEN_CACHE_MAX:
                        self._last_seen_cache.popitem(last=False)
            seen_stale = cached_ts is None or (now - cached_ts) >= self.LAST_SEEN_DEBOUNCE_S
            actor = TenantUser.from_row(row)
            if identity_changed or seen_stale:
                self._last_seen_cache[uid] = now
                self._last_seen_cache.move_to_end(uid)
                while len(self._last_seen_cache) > self._LAST_SEEN_CACHE_MAX:
                    self._last_seen_cache.popitem(last=False)
                touch_super = actor.is_superadmin and actor.is_active and uid.isdigit()
                actor_name = new_name or actor.name or uid
                updated_row = dict(row)
                updated_row["username"] = new_username
                updated_row["name"] = new_name
                updated_row["last_seen"] = now
                actor = TenantUser.from_row(updated_row)

                def _persist_identity() -> None:
                    try:
                        self.m.store.update_user(
                            uid, username=new_username, name=new_name, last_seen=now
                        )
                        if touch_super:
                            self.m.store.touch_admin(uid, actor_name)
                    except sqlite3.ProgrammingError:
                        pass

                try:
                    loop = asyncio.get_running_loop()
                except RuntimeError:
                    _persist_identity()
                else:
                    task = loop.create_task(asyncio.to_thread(_persist_identity))
                    self._last_seen_tasks.add(task)
                    task.add_done_callback(self._last_seen_tasks.discard)
            return actor
        if self._is_legacy_admin_id(uid):
            was_empty = self.m.store.user_count() == 0
            if uid.isdigit():
                self.m.store.touch_admin(uid, name or uid)
            if was_empty:
                self.m.store.migrate_to_multitenant(uid, legacy_channels=self.m.config.telegram.chat_ids)
            row = self.m.store.upsert_user(
                uid, username=username, name=name or "SuperAdmin",
                role="superadmin", plan="superadmin", status="active",
            )
            return TenantUser.from_row(row)
        if allow_register and uid.isdigit():
            reg_mode = self.m.store.get_setting("registration_mode", DEFAULT_SIGNUP_MODE)
            status = "active" if reg_mode == "open" else "pending"
            row = self.m.store.upsert_user(uid, username=username, name=name or uid, role="user", plan="free", status=status)
            return TenantUser.from_row(row)
        return None

    def _resolve_actor(self, request: web.Request, *, allow_register: bool = False) -> tuple[str | None, TenantUser | None, web.Response | None]:
        client_ip = self._client_ip(request)
        if not self._auth_fail_limiter.check(f"auth:{client_ip}", 20, 60.0, consume=False):
            return None, None, web.json_response(
                {"ok": False, "error": "تعداد تلاش‌های ناموفق بیش از حد مجاز است؛ کمی بعد امتحان کنید."},
                status=429,
            )
        if "_authenticate" in self.__dict__:
            ok, legacy_uid = self._authenticate(request)
            if ok:
                uid_s = str(legacy_uid or "local")
                actor = self._ensure_user_from_identity(uid_s, None, allow_register=allow_register) if uid_s != "local" else None
                return uid_s, actor, None
            self._auth_fail_limiter.check(f"auth:{client_ip}", 20, 60.0, consume=True)
            return None, None, web.json_response({"ok": False, "error": "دسترسی غیرمجاز"}, status=403)
        if getattr(request, "method", "GET") in ("POST", "PUT", "DELETE", "PATCH"):
            csrf_err = _check_csrf(request)
            if csrf_err:
                self._auth_fail_limiter.check(f"auth:{client_ip}", 20, 60.0, consume=True)
                return None, None, web.json_response({"ok": False, "error": csrf_err}, status=403)
        bot_token = self.m.config.telegram.token
        if not bot_token:
            if any(request.headers.get(h) for h in _PROXY_HEADERS):
                self._auth_fail_limiter.check(f"auth:{client_ip}", 20, 60.0, consume=True)
                return None, None, web.json_response({"ok": False, "error": "حالت بدون توکن فقط از روی خود سیستم (localhost مستقیم) مجاز است."}, status=403)
            remote = getattr(request, "remote", None)
            if remote is not None and not netguard.is_direct_loopback(remote, request.headers):
                self._auth_fail_limiter.check(f"auth:{client_ip}", 20, 60.0, consume=True)
                return None, None, web.json_response({"ok": False, "error": "حالت بدون توکن فقط از روی localhost مجاز است."}, status=403)
            return "local", None, None

        init_data = request.headers.get("X-Telegram-Init-Data", "")
        if init_data:
            user = validate_init_data(init_data, bot_token)
            if user is not None:
                uid = str(user.get("id", "")).strip()
                actor = self._ensure_user_from_identity(uid, user, allow_register=allow_register)
                if actor is not None:
                    return uid, actor, None
                self._auth_fail_limiter.check(f"auth:{client_ip}", 20, 60.0, consume=True)
                return None, None, web.json_response({"ok": False, "error": "این اکانت تلگرام دسترسی ندارد."}, status=403)

        token = request.headers.get("X-Admin-Token", "")
        if token:
            uid = verify_admin_token(token, miniapp_secret(self.m.store))
            if uid:
                if uid == "local" and not self.m.store.admin_ids() and not self.m.config.telegram.admin_ids:
                    return "local", None, None
                actor = self._ensure_user_from_identity(uid, None, allow_register=False)
                if actor is not None:
                    return uid, actor, None
        self._auth_fail_limiter.check(f"auth:{client_ip}", 20, 60.0, consume=True)
        return None, None, web.json_response(
            {"ok": False, "error": "نشست منقضی شده یا دسترسی غیرمجاز است. لطفاً دوباره از داخل ربات دکمهٔ «🚀 مینی‌اپ» را بزنید."},
            status=403,
        )

    def _require_active_actor(self, request: web.Request) -> tuple[str, TenantUser | None, web.Response | None]:
        uid, actor, err = self._resolve_actor(request, allow_register=False)
        if err is not None:
            return "", None, err
        if actor is not None and not actor.is_active:
            msg = (
                "حساب کاربری شما معلق شده است. برای پیگیری با مدیر سیستم تماس بگیرید."
                if actor.status == "suspended"
                else "حساب کاربری شما در انتظار تأیید مدیر سیستم است."
            )
            return "", actor, web.json_response({"ok": False, "account_status": actor.status, "error": msg}, status=403)
        return uid or "local", actor, None

    def _require_superadmin(self, request: web.Request) -> tuple[str, web.Response | None]:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return "", err
        if uid != "local" and not self._is_superadmin(uid):
            return "", web.json_response({"ok": False, "error": "فقط سوپرادمین به این بخش دسترسی دارد"}, status=403)
        return uid, None

    def _use_legacy_scope(self, uid: str, actor: TenantUser | None) -> bool:
        return bool(uid == "local" or (actor is None and not self.m.store.is_multitenant_active()))

    def _list_scoped_records(self, uid: str, actor: TenantUser | None) -> list:
        if self._use_legacy_scope(uid, actor):
            return self.m.registry.records(all_owners=True)
        return self.m.registry.records(owner_id=uid)

    def _get_scoped_record(self, key: int, uid: str, actor: TenantUser | None):
        if self._use_legacy_scope(uid, actor):
            return self.m.registry.get(key=key, all_owners=True)
        return self.m.registry.get(key=key, owner_id=uid)

    def _owner_setting(self, uid: str, actor: TenantUser | None, key: str, default: str) -> str:
        if key in USER_SCOPED_SETTINGS and not self._use_legacy_scope(uid, actor):
            val = self.m.store.get_user_setting(uid, key, "")
            if val != "":
                return val
        return self.m.store.get_setting(key, default)

    def _set_owner_setting(self, uid: str, actor: TenantUser | None, key: str, value: str) -> None:
        if key in USER_SCOPED_SETTINGS and not self._use_legacy_scope(uid, actor):
            self.m.store.set_user_setting(uid, key, value)
            if self._is_superadmin(uid):
                self.m.store.set_setting(key, value)
        else:
            self.m.store.set_setting(key, value)

    def _validate_target_chat_id(self, uid: str, raw_target: str) -> tuple[str, web.Response | None]:
        tcid = str(raw_target or "").strip()
        if not tcid:
            return "", None
        ch = self.m.store.get_channel_by_chat_id(tcid)
        if ch is None or str(ch["owner_id"]) != uid:
            return "", web.json_response({"ok": False, "error": "کانال مقصد انتخاب‌شده متعلق به حساب شما نیست"}, status=403)
        return tcid, None

    def _serialize_account(self, uid: str, actor: TenantUser | None, watch_count: int) -> dict:
        if actor is None:
            lim = PLANS["superadmin"]
            is_sa = True
            role, plan, status = "superadmin", "superadmin", "active"
            name, username = "Local Admin", ""
            channels_count = 0
        else:
            lim = actor.effective_limits()
            is_sa = actor.is_superadmin
            role, plan, status = actor.role, actor.plan, actor.status
            name, username = actor.name, actor.username
            channels_count = len(self.m.store.list_user_channels(uid))
        sys_cap = self.m.store.get_system_subpage_hard_cap()
        eff_sub_cap = effective_subpage_cap(actor, sys_cap)
        data = {
            "user_id": uid,
            "name": name,
            "username": username,
            "role": role,
            "plan": plan,
            "status": status,
            "max_watches": lim.max_watches,
            "max_subpages": lim.max_subpages,
            "effective_subpage_cap": eff_sub_cap,
            "system_max_subpages_hard_cap": sys_cap,
            "min_interval": lim.min_interval,
            "allow_browser": lim.allow_browser,
            "allow_proxy": lim.allow_proxy,
            "allow_ai": lim.allow_ai,
            "ai_configured": self.m.store.has_user_ai_key(uid),
            "watch_count": watch_count,
            "channel_count": channels_count,
        }
        if is_sa:
            data["registration_mode"] = self.m.store.get_setting("registration_mode", DEFAULT_SIGNUP_MODE)
        return data

    def _is_authorized_user(self, uid: str) -> bool:
        """Authorize active registered users, static config admins, or legacy DB admins."""
        uid = str(uid or "").strip()
        if not uid:
            return False
        user_row = self.m.store.get_user(uid)
        if user_row is not None:
            return str(user_row["status"] or "") == "active"
        cfg_admins = {str(x) for x in (self.m.config.telegram.admin_ids or [])}
        cfg_chats = {str(x) for x in (self.m.config.telegram.chat_ids or []) if not str(x).startswith("-")}
        static_admins = cfg_admins | cfg_chats
        if uid in static_admins:
            return True
        db_admins = set(self.m.store.admin_ids())
        if uid in db_admins:
            bot = getattr(self.m, "bot", None)
            cache = getattr(bot, "_admin_cache", None) if bot is not None else None
            if isinstance(cache, dict):
                cached = cache.get(uid)
                if cached and cached[1] > time.time() and cached[0] is False:
                    return False
            return True
        if uid == "local" and not (static_admins | db_admins):
            return True
        return False

    def _authenticate(self, request: web.Request) -> tuple[bool, str]:
        bot_token = self.m.config.telegram.token
        if not bot_token:
            # Local dry-run / console mode without Telegram token: ONLY direct loopback (never via reverse proxy)
            if any(request.headers.get(h) for h in _PROXY_HEADERS):
                return False, "حالت بدون توکن فقط از روی خود سیستم (localhost مستقیم) مجاز است."
            remote = getattr(request, "remote", None)
            if remote is not None and not netguard.is_direct_loopback(remote, request.headers):
                return False, "حالت بدون توکن فقط از روی localhost مجاز است."
            return True, "local"
        # Credentials travel in headers only: a query string would end up in access logs.
        init_data = request.headers.get("X-Telegram-Init-Data", "")
        if init_data:
            user = validate_init_data(init_data, bot_token)
            if user is not None:
                uid = str(user.get("id", "")).strip()
                if self._is_authorized_user(uid):
                    if uid.isdigit():
                        name = " ".join(filter(None, [user.get("first_name"), user.get("last_name")])) or uid
                        self.m.store.touch_admin(uid, name)
                    return True, uid
                return False, "این اکانت تلگرام دسترسی ادمین ندارد."
        token = request.headers.get("X-Admin-Token", "")
        if token:
            uid = verify_admin_token(token, miniapp_secret(self.m.store))
            if uid and self._is_authorized_user(uid):
                return True, uid
        return False, "نشست منقضی شده یا دسترسی غیرمجاز است. لطفاً دوباره از داخل ربات دکمهٔ «🚀 مینی‌اپ» را بزنید."

    def _require_auth(self, request: web.Request) -> web.Response | None:
        if getattr(request, "method", "GET") in ("POST", "PUT", "DELETE", "PATCH"):
            csrf_err = _check_csrf(request)
            if csrf_err:
                return web.json_response({"ok": False, "error": csrf_err}, status=403)
        ok, info = self._authenticate(request)
        if not ok:
            return web.json_response({"ok": False, "error": info}, status=403)
        return None

    # ------------------------------------------------------------------ serialization helpers

    def _serialize_site(self, record, now: float, counts_24h: dict,
                        page_counts: dict[str, int] | None = None,
                        watch_states: dict[str, dict] | None = None,
                        last_events: dict[str, object] | None = None) -> dict:
        w = record.watch
        store = self.m.store
        if w:
            state = watch_states.get(record.id, {}) if watch_states is not None else store.watch_state(record.id)
            subpages_count = page_counts.get(record.id, 0) if page_counts is not None else store.page_counts().get(record.id, 0)
            last_ev = last_events.get(record.id) if last_events is not None else store.last_event(record.id, DIGESTABLE)
        else:
            state = {}
            subpages_count = 0
            last_ev = None
        changes_24h = sum(counts_24h.get(record.id, Counter())[k] for k in DIGESTABLE)
        has_cookies = has_watch_cookies(self.m.config.data_dir, record.id)
        if w is None:
            status = "broken"
            status_label = "❌ خطای تنظیمات"
        elif not w.enabled:
            status = "paused"
            status_label = "⏸ متوقف"
        elif state.get("consecutive_errors", 0) > 0:
            status = "error"
            status_label = f"⚠️ خطا ({fa_digits(state['consecutive_errors'])} بار)"
        elif state.get("last_ok"):
            status = "ok"
            status_label = "🟢 فعال و سالم"
        else:
            status = "pending"
            status_label = "⏳ در انتظار بررسی"

        active_engine = (w.engine if w.engine != "auto" else (state.get("engine") or "http")) if w else "http"
        schedule_fn = getattr(self.m, "schedule_info", None)
        schedule = schedule_fn(record.id, now) if (w and callable(schedule_fn)) else {"checking": False, "next_due_in": None}
        return {
            "key": record.key,
            "id": record.id,
            "label": record.label,
            "name": str(record.spec.get("name") or ""),
            "checking": bool(schedule.get("checking")),
            "next_due_in": schedule.get("next_due_in"),
            "url": w.url if w else record.spec.get("url", ""),
            "page_url": w.page_url if w else record.spec.get("url", ""),
            "origin": record.origin,
            "status": status,
            "status_label": status_label,
            "enabled": bool(w.enabled) if w else False,
            "type": w.type if w else record.spec.get("type", "page"),
            "type_label": self.m.kind_label(w) if w else "نامعتبر",
            "engine": w.engine if w else "auto",
            "active_engine": active_engine,
            "engine_label": ENGINE_LABELS.get(active_engine, active_engine),
            "interval_seconds": int(w.interval_seconds) if w else 120,
            "interval_human": human_duration(w.interval_seconds) if w else "—",
            "consecutive_errors": state.get("consecutive_errors", 0),
            "last_error": state.get("last_error") or record.error or "",
            "last_ok_ago": human_duration(now - state["last_ok"]) + " پیش" if state.get("last_ok") else "هنوز نه",
            "last_check_ago": human_duration(now - state["last_check"]) + " پیش" if state.get("last_check") else "هنوز نه",
            "last_change_ago": (human_duration(now - last_ev["created"]) + " پیش" if last_ev else "بدون تغییر"),
            "last_change_summary": (last_ev["summary"] or "") if last_ev else "",
            "last_change_ts": float(last_ev["created"]) if last_ev else 0.0,
            "drift": self._drift_info(record.id, now),
            "suggestion": self._suggestion_info(record.id, w),
            "changes_24h": changes_24h,
            "subpages_count": subpages_count,
            "crawl_enabled": bool(w and w.crawl),
            "crawl_max_pages": w.crawl.max_pages if (w and w.crawl) else 0,
            "has_cookies": has_cookies,
            "target_chat_id": record.target_chat_id,
            "owner_id": record.owner_id,
            "keywords": list(w.keywords) if w else [],
            "only_keywords": bool(w.only_keywords) if w else False,
            "keyword_whole_words": w.keyword_whole_words if w else False,
            "keyword_new_only": w.keyword_new_only if w else False,
            "keyword_on_remove": w.keyword_on_remove if w else False,
            "track_links": bool(w.track_links) if w else True,
            "silent": bool(w.silent) if w else False,
            "alarm": bool(w.alarm) if w else False,
            "selector": (w.item_selector if w.type == "items" else w.selector) if w else "",
            "exclude_selectors": list(w.exclude_selectors) if w else [],
            "ignore_patterns": [getattr(p, "pattern", str(p)) for p in w.ignore_patterns] if w else [],
            "proxy": w.proxy.server if (w and w.proxy) else "",
            "report_style": getattr(w, "report_style", "inline") if w else "inline",
            "ai_auto_curate": getattr(w, "ai_auto_curate", "inherit") if w else "inherit",
            "ai_prompt_mode": getattr(w, "ai_prompt_mode", "default") if w else "default",
            "ai_custom_prompt": getattr(w, "ai_custom_prompt", "") if w else "",
            "compare_mode": getattr(w, "compare_mode", "latest") if w else "latest",
            "ignore_reorder": bool(getattr(w, "ignore_reorder", True)) if w else True,
            "notify_mode": getattr(w, "notify_mode", "text") if w else "text",
            "screenshot_region": getattr(w, "screenshot_region", "watch") if w else "watch",
            "screenshot_audience": getattr(w, "screenshot_audience", "channel") if w else "channel",
            "screenshot_daily": bool(getattr(w, "screenshot_daily", False)) if w else False,
            "alarm_ringing": bool(
                (aid := getattr(self.m, "_alarm_by_watch", {}).get(record.id)) is not None
                and aid in getattr(self.m, "_alarms", {})
            ),
            "route": (state.get("route") or "direct") if w else "direct",
        }

    def _drift_info(self, watch_id: str, now: float) -> dict | None:
        """The last large-scale change of the page, while it is still news (a day)."""
        info = getattr(self.m, "_drift", {}).get(watch_id)
        if not info or now - info["ts"] > 86400:
            return None
        return {"level": info["level"], "age_s": int(now - info["ts"])}

    def _suggestion_info(self, watch_id: str, w) -> dict | None:
        """A selector that now holds the old content (found when the configured one stopped matching)."""
        found = getattr(self.m, "_suggestions", {}).get(watch_id)
        if not found or w is None or w.selector == found["selector"]:
            return None
        return {"selector": found["selector"], "cover": round(float(found["cover"]), 2)}

    def _health(self, now: float) -> dict | None:
        try:
            return build_health(self.m, now)
        except Exception:  # the dashboard must open even if the health report cannot be built
            log.exception("health report failed")
            return None

    def _serialize_event(self, row) -> dict:
        try:
            payload = json.loads(row["payload"])
        except Exception:
            payload = {}
        blocks = payload.get("full_blocks") or payload.get("blocks") or []
        return {
            "id": row["id"],
            "watch_id": row["watch_id"],
            "url": row["url"] or "",
            "kind": row["kind"],
            "created": row["created"],
            "created_human": fa_datetime(row["created"], self.m.tz),
            "created_short": format_short(row["created"], self.m.tz),
            "summary": row["summary"] or "",
            "status": row["status"],
            "header_html": payload.get("header", ""),
            "blocks_html": blocks[:40],
            "drift_level": (payload.get("drift") or {}).get("level", ""),
        }

    # ------------------------------------------------------------------ HTTP handlers

    async def handle_app_css(self, request: web.Request) -> web.Response:
        return web.Response(
            text=_MINIAPP_CSS,
            content_type="text/css",
            charset="utf-8",
            headers={
                "Cache-Control": "public, max-age=31536000, immutable",
                "X-Content-Type-Options": "nosniff",
            },
        )

    async def handle_app_js(self, request: web.Request) -> web.Response:
        return web.Response(
            text=_MINIAPP_JS,
            content_type="application/javascript",
            charset="utf-8",
            headers={
                "Cache-Control": "public, max-age=31536000, immutable",
                "X-Content-Type-Options": "nosniff",
            },
        )

    async def handle_app_page(self, request: web.Request) -> web.Response:
        return web.Response(
            text=_MINIAPP_HTML,
            content_type="text/html",
            charset="utf-8",
            headers={
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": _MINIAPP_CSP,
            },
        )

    async def handle_state(self, request: web.Request) -> web.Response:
        uid, actor, err = self._resolve_actor(request, allow_register=True)
        if err is not None:
            return err
        now = time.time()
        store = self.m.store
        if actor is not None and not actor.is_active:
            return web.json_response({
                "ok": True,
                "account_status": actor.status,
                "account": self._serialize_account(uid or "", actor, 0),
                "uptime_human": human_duration(now - self.m.started_at),
                "pending_outbox": 0,
                "sites": [],
                "challenges": [],
                "channels": [],
                "health": None,
                "activity_7d": [],
                "profiles": USE_CASE_PROFILES,
                "settings": {},
            })

        def _load_state_db() -> dict:
            is_legacy = self._use_legacy_scope(uid or "local", actor)
            owner_filter = None if is_legacy else uid
            records = self._list_scoped_records(uid or "local", actor)
            counts_24h = store.event_counts_since(now - 86400)
            page_counts = store.page_counts()
            watch_states = store.all_watch_states()
            last_events = store.last_events_by_watch(DIGESTABLE)
            is_sa = (uid == "local") or self._is_superadmin(uid or "")
            channels = [] if is_legacy else store.list_user_channels(uid or "")
            return {
                "is_legacy": is_legacy,
                "is_sa": is_sa,
                "records": records,
                "counts_24h": counts_24h,
                "page_counts": page_counts,
                "watch_states": watch_states,
                "last_events": last_events,
                "account": self._serialize_account(uid or "local", actor, len(records)),
                "pending_outbox": store.pending_count() if is_sa else 0,
                "channels": channels,
                "activity_7d": store.daily_activity(7, now=now, owner_id=owner_filter),
                "settings": {
                    "report_style": self._owner_setting(uid or "local", actor, "default_report_style", "inline"),
                    "system_messages": self._owner_setting(uid or "local", actor, "system_messages", "admins"),
                    "auto_screenshot": self._owner_setting(uid or "local", actor, "auto_screenshot", "off") == "on",
                    "quiet_hours": self._owner_setting(uid or "local", actor, "quiet_hours", "off") == "on",
                    "daily_digest": self._owner_setting(uid or "local", actor, "daily_report", "on") != "off",
                    "startup_notify": store.get_setting("startup_notify", "on") != "off",
                    "channels_disconnected": self._owner_setting(uid or "local", actor, "channels_disconnected", "off") == "on",
                    "fallback_proxy": store.get_setting("fallback_proxy", "auto") if is_sa else "off",
                },
            }

        db_data = await asyncio.to_thread(_load_state_db)
        sites = [
            self._serialize_site(
                r, now, db_data["counts_24h"], db_data["page_counts"], db_data["watch_states"], db_data["last_events"]
            )
            for r in db_data["records"]
        ]
        challenges = []
        if getattr(self.m, "challenge", None):
            active_sessions = (
                self.m.challenge.list_active() if db_data["is_legacy"] else self.m.challenge.list_active(owner_id=uid)
            )
            for sess in active_sessions:
                challenges.append({
                    "token": sess.token,
                    "watch_id": sess.watch_id,
                    "watch_label": sess.watch_label,
                    "url": sess.url,
                    "remaining": max(0, int(sess.expires_at - now)),
                })

        return web.json_response({
            "ok": True,
            "account_status": "active",
            "account": db_data["account"],
            "uptime_human": human_duration(now - self.m.started_at),
            "pending_outbox": db_data["pending_outbox"],
            "sites": sites,
            "challenges": challenges,
            "channels": db_data["channels"],
            "health": self._health(now) if db_data["is_sa"] else None,
            "activity_7d": db_data["activity_7d"],
            "profiles": USE_CASE_PROFILES,
            "settings": db_data["settings"],
        })

    async def handle_site_detail(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        key = self._parse_key(request)
        if key is None:
            return web.json_response({"ok": False, "error": "کلید نامعتبر"}, status=400)
        record = self._get_scoped_record(key, uid, actor)
        if record is None:
            return web.json_response({"ok": False, "error": "سایت پیدا نشد"}, status=404)
        now = time.time()

        def _load_detail_db() -> dict:
            is_legacy = self._use_legacy_scope(uid, actor)
            owner_filter = None if is_legacy else uid
            counts_24h = self.m.store.event_counts_since(now - 86400)
            page_counts = self.m.store.page_counts()
            watch_states = {record.id: self.m.store.watch_state(record.id)}
            last_ev = self.m.store.last_event(record.id, DIGESTABLE)
            last_events = {record.id: last_ev} if last_ev is not None else {}
            events = [self._serialize_event(r) for r in self.m.store.recent_events(record.id, 25, owner_id=owner_filter)]
            subpages = []
            for row in self.m.store.page_summaries(record.id, 80):
                url = row["url"]
                subpages.append({
                    "url": url,
                    "title": row["title"] or url,
                    "engine": row["engine"] or "",
                    "last_seen": human_duration(now - row["last_seen"]) + " پیش" if row["last_seen"] else "—",
                    "last_changed": human_duration(now - row["last_changed"]) + " پیش" if row["last_changed"] else "—",
                })
            activity_7d = self.m.store.daily_activity(7, watch_id=record.id, now=now, owner_id=owner_filter)
            init_seen = self.m.store.watch_initial_seen(record.id, record.watch.url if record.watch else "")
            return {
                "is_legacy": is_legacy,
                "counts_24h": counts_24h,
                "page_counts": page_counts,
                "watch_states": watch_states,
                "last_events": last_events,
                "events": events,
                "subpages": subpages,
                "activity_7d": activity_7d,
                "initial_seen": init_seen,
            }

        db_data = await asyncio.to_thread(_load_detail_db)
        site = self._serialize_site(
            record, now, db_data["counts_24h"], db_data["page_counts"], db_data["watch_states"], db_data["last_events"]
        )
        init_ts = db_data.get("initial_seen")
        site["initial_seen"] = init_ts
        site["initial_seen_label"] = fa_datetime(init_ts, self.m.tz) if init_ts else ""
        active_challenge = None
        if getattr(self.m, "challenge", None):
            for sess in (
                self.m.challenge.list_active() if db_data["is_legacy"] else self.m.challenge.list_active(owner_id=uid)
            ):
                if sess.watch_id == record.id:
                    active_challenge = {
                        "token": sess.token,
                        "url": sess.url,
                        "remaining": max(0, int(sess.expires_at - now)),
                    }
                    break
        return web.json_response({
            "ok": True,
            "site": site,
            "events": db_data["events"],
            "subpages": db_data["subpages"],
            "challenge": active_challenge,
            "activity_7d": db_data["activity_7d"],
        })

    async def handle_site_check(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        key = self._parse_key(request)
        if key is None:
            return web.json_response({"ok": False, "error": "کلید نامعتبر"}, status=400)
        record = self._get_scoped_record(key, uid, actor)
        if record is None or record.watch is None:
            return web.json_response({"ok": False, "error": "سایت یافت نشد"}, status=404)
        started = time.monotonic()

        async def _run_check():
            try:
                return await self.m.check_watch(record.watch)
            except Exception:
                log.exception("background manual check failed for %s", record.id)
                return "خطا در بررسی پس‌زمینه"

        task = asyncio.create_task(_run_check())
        self._bg_checks.add(task)
        task.add_done_callback(self._bg_checks.discard)
        done, _ = await asyncio.wait({task}, timeout=self.CHECK_SYNC_WAIT_S)
        elapsed = round(time.monotonic() - started, 1)
        if task in done:
            outcome = task.result()
            return web.json_response({"ok": True, "outcome": outcome, "elapsed": elapsed, "background": False})
        return web.json_response(
            {
                "ok": True,
                "started": True,
                "background": True,
                "outcome": "بررسی در پس‌زمینه آغاز شد؛ نتیجه به‌زودی ثبت می‌شود",
                "elapsed": elapsed,
            },
            status=202,
        )

    async def handle_site_diagnose(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        rl_err = self._check_heavy_rate_limit(request, uid)
        if rl_err is not None:
            return rl_err
        key = self._parse_key(request)
        if key is None:
            return web.json_response({"ok": False, "error": "کلید نامعتبر"}, status=400)
        record = self._get_scoped_record(key, uid, actor)
        if record is None or record.watch is None:
            return web.json_response({"ok": False, "error": "سایت یافت نشد"}, status=404)
        w = record.watch
        results = await self.m.diagnose(w.url, base=w)
        allow_browser = actor is None or actor.effective_limits().allow_browser
        rows = [
            {
                "route": route,
                "route_label": ("پروکسی اختصاصی" if w.proxy else "مستقیم") if route == "direct" else "پروکسی پشتیبان",
                "engine": engine,
                "engine_label": ENGINE_NAMES.get(engine, engine),
                "ok": bool(ok),
                "detail": detail,
            }
            for route, engine, ok, detail in results
            if allow_browser or engine != "browser"
        ]
        recommended = None
        for route in ("direct", "fallback"):
            good = [r for r in rows if r["route"] == route and r["ok"]]
            if good:
                recommended = {
                    "route": route,
                    "engine": good[0]["engine"],
                    "engine_label": good[0]["engine_label"],
                }
                break
        return web.json_response({"ok": True, "results": rows, "recommended": recommended})

    async def handle_site_screenshot(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        rl_err = self._check_heavy_rate_limit(request, uid)
        if rl_err is not None:
            return rl_err
        if actor is not None and not actor.effective_limits().allow_browser:
            return web.json_response(
                {"ok": False, "error": "گرفتن اسکرین‌شات زنده (مرورگر) در پلن فعلی شما فعال نیست."},
                status=403,
            )
        key = self._parse_key(request)
        if key is None:
            return web.json_response({"ok": False, "error": "کلید نامعتبر"}, status=400)
        record = self._get_scoped_record(key, uid, actor)
        if record is None or record.watch is None:
            return web.json_response({"ok": False, "error": "سایت یافت نشد"}, status=404)
        try:
            raw_body = await request.text()
            body_data = json.loads(raw_body) if raw_body.strip() else {}
            if not isinstance(body_data, dict):
                body_data = {}
        except Exception:
            body_data = {}
        req_digest = str(body_data.get("digest") or "").strip().lower()
        send_to_chat = bool(body_data.get("send_to_chat"))
        cached_path = self.m._shot_path(record.id, req_digest) if len(req_digest) == 64 else None
        if cached_path is not None:
            try:
                image_bytes = cached_path.read_bytes()
                digest = req_digest
            except OSError:
                cached_path = None
        if cached_path is None:
            try:
                image_bytes = await self.m.screenshot(record.watch)
            except Exception as exc:
                log.warning("screenshot failed for %s: %s", record.id, redact_secrets(str(exc)))
                return web.json_response({"ok": False, "error": "خطا در گرفتن تصویر صفحه؛ لطفاً دوباره تلاش کنید."}, status=500)
            digest = self.m._save_shot(record.id, image_bytes)
        taken_at = fa_datetime(time.time(), self.m.tz)
        sent_to_chat = False
        if send_to_chat and hasattr(self.m.notifier, "send_photo"):
            target_chat = uid if (uid and uid != "local") else ((self.m._backup_targets() or [None])[0])
            if target_chat:
                caption = (f"📸 <b>{esc(record.label)}</b>\n🕒 {taken_at}\n"
                           f"🔗 {esc(record.watch.page_url)}")
                try:
                    await self.m.notifier.send_photo(target_chat, f"{record.id}.jpg", image_bytes, caption)
                    sent_to_chat = True
                except Exception as exc:
                    log.warning("send_photo failed for %s: %s", record.id, redact_secrets(str(exc)))
                    return web.json_response({"ok": False, "error": "ارسال به چت تلگرام ناموفق بود."}, status=502)
        dl_token = make_download_token(miniapp_secret(self.m.store), uid or "local", f"shot:{key}:{digest}")
        b64 = base64.b64encode(image_bytes).decode("ascii")
        return web.json_response({
            "ok": True,
            "digest": digest,
            "filename": f"{record.id}.jpg",
            "download_url": f"/api/app/site/{key}/screenshot/{digest}.jpg?t={dl_token}",
            "sent_to_chat": sent_to_chat,
            "image_data_url": f"data:image/jpeg;base64,{b64}",
            "taken_at": taken_at,
        })

    async def handle_site_screenshot_download(self, request: web.Request) -> web.Response:
        key = self._parse_key(request)
        digest = (request.match_info.get("digest") or "").strip().lower()
        if key is None or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            return web.json_response({"ok": False, "error": "تصویر معتبر نیست"}, status=400)
        record = self.m.registry.get(key=key, all_owners=True)
        if record is None:
            return web.json_response({"ok": False, "error": "سایت یافت نشد"}, status=404)
        err = self._verify_download_request(request, f"shot:{key}:{digest}", owner_id=record.owner_id or None)
        if err is not None:
            return err
        path = self.m._shot_path(record.id, digest)
        if path is None:
            return web.json_response({"ok": False, "error": "فایل تصویر پیدا نشد"}, status=404)
        try:
            data = path.read_bytes()
        except OSError:
            return web.json_response({"ok": False, "error": "خطا در خواندن فایل تصویر"}, status=500)
        safe_name = "".join(c if (c.isalnum() or c in "-_.") else "-" for c in record.id) or f"site-{key}"
        return web.Response(
            body=data,
            content_type="image/jpeg",
            headers={
                "Content-Disposition": f'attachment; filename="{safe_name}.jpg"',
                "Cache-Control": "private, max-age=300",
                "X-Content-Type-Options": "nosniff",
            },
        )

    async def handle_site_preview(self, request: web.Request) -> web.Response:
        """Live dry-run extraction preview for a site (optionally testing draft selector/exclude/regex rules)."""
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        key = self._parse_key(request)
        if key is None:
            return web.json_response({"ok": False, "error": "کلید نامعتبر"}, status=400)
        record = self._get_scoped_record(key, uid, actor)
        if record is None or record.watch is None:
            return web.json_response({"ok": False, "error": "سایت یافت نشد"}, status=404)
        try:
            raw_body = await request.text()
            data = json.loads(raw_body) if raw_body.strip() else {}
            if not isinstance(data, dict):
                raise ValueError
        except Exception:
            return web.json_response({"ok": False, "error": "دادهٔ نامعتبر"}, status=400)

        draft_spec = dict(record.spec, id=record.id)
        if "selector" in data:
            sel_val = str(data.get("selector") or "").strip()
            target_key = "item_selector" if draft_spec.get("type") == "items" else "selector"
            if sel_val:
                draft_spec[target_key] = sel_val
            elif target_key == "selector":
                draft_spec.pop("selector", None)
        if "exclude_selectors" in data:
            raw_ex = data["exclude_selectors"]
            if isinstance(raw_ex, str):
                ex_list = [s.strip() for s in raw_ex.replace("،", ",").splitlines() for s in s.split(",") if s.strip()]
            elif isinstance(raw_ex, list):
                ex_list = [str(s).strip() for s in raw_ex if str(s).strip()]
            else:
                ex_list = []
            if ex_list:
                draft_spec["exclude_selectors"] = ex_list
            else:
                draft_spec.pop("exclude_selectors", None)
        if "ignore_patterns" in data:
            raw_ig = data["ignore_patterns"]
            if isinstance(raw_ig, str):
                ig_list = [s.strip() for s in raw_ig.splitlines() if s.strip()]
            elif isinstance(raw_ig, list):
                ig_list = [str(s).strip() for s in raw_ig if str(s).strip()]
            else:
                ig_list = []
            if ig_list:
                draft_spec["ignore_patterns"] = ig_list
            else:
                draft_spec.pop("ignore_patterns", None)
        if "track_links" in data and draft_spec.get("type", "page") == "page":
            draft_spec["track_links"] = bool(data["track_links"])

        try:
            probe = self.m.registry.validate(draft_spec)
        except ConfigError as exc:
            return web.json_response({"ok": False, "error": str(exc)}, status=400)

        try:
            parse = self.m._parser(probe)
            result, parsed = await self.m._fetch_parse(
                probe, probe.url, lambda r: parse(probe, r),
                wait_for=probe.wait_selector, remember=False,
            )
        except (FetchError, ExtractError) as exc:
            return web.json_response({"ok": False, "error": str(exc)}, status=422)

        if probe.type in ("page", "json"):
            snap, discovered = parsed
            scoped = [u for _, u in discovered if self.m._crawl_kind(probe, u)] if probe.crawl else []
            lines = list(snap.lines[:40])
            sample_links = [{"text": truncate(txt, 80), "url": u} for txt, u in (snap.links or [])[:12]]
            title = snap.title or ""
            line_count = len(snap.lines)
            char_count = snap.text_length
            links_count = len(snap.links or [])
            crawl_count = len(scoped)
        else:
            items = list(parsed)
            lines = [f"• {truncate(it.title, 140)}" for it in items[:40]]
            sample_links = [{"text": truncate(it.title, 80), "url": it.url} for it in items[:12] if it.url]
            title = ""
            line_count = len(items)
            char_count = sum(len(it.title or "") for it in items)
            links_count = len(sample_links)
            crawl_count = 0

        return web.json_response({
            "ok": True,
            "mode": probe.type,
            "engine": result.engine,
            "engine_label": ENGINE_LABELS.get(result.engine, result.engine),
            "status": result.status,
            "elapsed": round(result.elapsed, 2),
            "title": title,
            "line_count": line_count,
            "char_count": char_count,
            "links_count": links_count,
            "crawl_count": crawl_count,
            "lines": lines,
            "sample_links": sample_links,
        })

    async def handle_site_update(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        key = self._parse_key(request)
        if key is None:
            return web.json_response({"ok": False, "error": "کلید نامعتبر"}, status=400)
        record = self._get_scoped_record(key, uid, actor)
        if record is None:
            return web.json_response({"ok": False, "error": "سایت یافت نشد"}, status=404)
        try:
            data = await request.json()
            if not isinstance(data, dict):
                raise ValueError
        except Exception:
            return web.json_response({"ok": False, "error": "دادهٔ نامعتبر"}, status=400)
        if "url" in data:
            norm = normalize_input_url(str(data["url"])) or str(data["url"]).strip()
            host = urlsplit(norm).hostname or ""
            if not host or not await netguard.is_public_host(host):
                return web.json_response(
                    {"ok": False, "error": "آدرس‌های داخلی یا خصوصی سرور قابل پایش نیستند"},
                    status=400,
                )
            data = dict(data, url=norm)
        spec = dict(record.spec)
        allowed = {
            "name", "url", "type", "engine", "interval_seconds",
            "enabled", "silent", "alarm", "only_keywords", "track_links",
            "keyword_whole_words", "keyword_new_only", "keyword_on_remove",
            "ignore_reorder", "report_style", "ai_auto_curate",
            "ai_prompt_mode", "ai_custom_prompt", "compare_mode",
            "notify_mode", "screenshot_region", "screenshot_audience", "screenshot_daily",
            "keywords", "item_selector", "item_link_selector", "min_content_length",
            "json_records", "json_template", "json_labels", "json_filter",
        }
        for k, v in data.items():
            if k in allowed:
                spec[k] = v
        if "link" in data:
            link_val = str(data.get("link") or "").strip()
            if link_val:
                norm_link = normalize_input_url(link_val) or link_val
                lhost = urlsplit(norm_link).hostname or ""
                if not lhost or not await netguard.is_public_host(lhost):
                    return web.json_response({"ok": False, "error": "لینک کمکی معتبر یا عمومی نیست"}, status=400)
                spec["link"] = norm_link
            else:
                spec.pop("link", None)
        if data.get("preset") == "goethe":
            spec["json_records"] = GOETHE["records"]
            spec["json_template"] = GOETHE["template"]
            spec["json_labels"] = dict(GOETHE["labels"])
        if spec.get("type") != "page" and spec.get("crawl"):
            spec.pop("crawl", None)
        if spec.get("type") == "items" and not spec.get("item_selector") and spec.get("selector"):
            spec["item_selector"] = spec["selector"]
        if "selector" in data:
            sel_val = str(data.get("selector") or "").strip()
            target_key = "item_selector" if spec.get("type") == "items" else "selector"
            if sel_val:
                spec[target_key] = sel_val
            elif target_key == "selector":
                spec.pop("selector", None)
        if "exclude_selectors" in data:
            raw_ex = data["exclude_selectors"]
            if isinstance(raw_ex, str):
                ex_list = [s.strip() for s in raw_ex.replace("،", ",").splitlines() for s in s.split(",") if s.strip()]
            elif isinstance(raw_ex, list):
                ex_list = [str(s).strip() for s in raw_ex if str(s).strip()]
            else:
                ex_list = []
            if ex_list:
                spec["exclude_selectors"] = ex_list
            else:
                spec.pop("exclude_selectors", None)
        if "ignore_patterns" in data:
            raw_ig = data["ignore_patterns"]
            if isinstance(raw_ig, str):
                ig_list = [s.strip() for s in raw_ig.splitlines() if s.strip()]
            elif isinstance(raw_ig, list):
                ig_list = [str(s).strip() for s in raw_ig if str(s).strip()]
            else:
                ig_list = []
            if ig_list:
                spec["ignore_patterns"] = ig_list
            else:
                spec.pop("ignore_patterns", None)
        if "proxy" in data:
            raw_px = str(data.get("proxy") or "").strip()
            if raw_px in ("", "-", "—", "حذف"):
                spec.pop("proxy", None)
            elif record.watch and record.watch.proxy and raw_px == record.watch.proxy.server and record.spec.get("proxy"):
                spec["proxy"] = record.spec["proxy"]
            else:
                try:
                    Proxy.parse_url(raw_px)
                except ConfigError as exc:
                    return web.json_response({"ok": False, "error": str(exc)}, status=400)
                spec["proxy"] = raw_px
        if "keywords" in data and not spec.get("keywords"):
            spec.pop("only_keywords", None)
        if "crawl_enabled" in data:
            if data["crawl_enabled"] and not spec.get("crawl"):
                spec["crawl"] = default_crawl(spec.get("url", ""))
            elif not data["crawl_enabled"]:
                spec.pop("crawl", None)
        if "interval_seconds" in spec and isinstance(spec.get("crawl"), dict):
            try:
                spec["crawl"] = dict(spec["crawl"], interval_seconds=max(900, int(spec["interval_seconds"])))
            except (TypeError, ValueError):
                pass
        target_chat_id: str | None = None
        if "target_chat_id" in data:
            tcid, ch_err = self._validate_target_chat_id(uid, str(data.get("target_chat_id") or ""))
            if ch_err is not None:
                return ch_err
            target_chat_id = tcid
        if actor is not None:
            try:
                enforce_watch_limits(
                    actor, spec, is_new=False,
                    system_subpage_hard_cap=self.m.store.get_system_subpage_hard_cap(),
                )
                await validate_tenant_proxy(actor, spec.get("proxy"))
            except QuotaError as exc:
                return web.json_response({"ok": False, "error": str(exc)}, status=403)
        try:
            async with self.m._registry_lock:
                if self._use_legacy_scope(uid, actor):
                    updated = self.m.registry.update(key, spec, all_owners=True, target_chat_id=target_chat_id)
                else:
                    updated = self.m.registry.update(key, spec, owner_id=uid, target_chat_id=target_chat_id)
                state_updates = {}
                if "engine" in data:
                    state_updates["engine"] = None if spec.get("engine") == "auto" else spec.get("engine")
                if "route" in data and data["route"] in ("direct", "fallback"):
                    state_updates["route"] = "fallback" if data["route"] == "fallback" else None
                if state_updates:
                    self.m.store.update_watch(record.id, **state_updates)
                await self.m.apply_watch(updated.watch)
        except ConfigError as exc:
            return web.json_response({"ok": False, "error": str(exc)}, status=400)
        return web.json_response({"ok": True})

    async def handle_apply_suggestion(self, request: web.Request) -> web.Response:
        """Use the selector the monitor found after the old one stopped matching, and check the site once."""
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        key = self._parse_key(request)
        if key is None:
            return web.json_response({"ok": False, "error": "کلید نامعتبر"}, status=400)
        record = self._get_scoped_record(key, uid, actor)
        if record is None or record.watch is None:
            return web.json_response({"ok": False, "error": "سایت یافت نشد"}, status=404)
        found = getattr(self.m, "_suggestions", {}).get(record.id)
        if not found:
            return web.json_response({"ok": False, "error": "برای این سایت پیشنهادی وجود ندارد؛ شاید قبلاً اعمال شده یا منقضی شده است."},
                                     status=400)
        spec = dict(record.spec)
        spec["selector"] = found["selector"]
        try:
            async with self.m._registry_lock:
                if self._use_legacy_scope(uid, actor):
                    updated = self.m.registry.update(key, spec, all_owners=True)
                else:
                    updated = self.m.registry.update(key, spec, owner_id=uid)
                self.m._suggestions.pop(record.id, None)
                await self.m.apply_watch(updated.watch)
        except ConfigError as exc:
            return web.json_response({"ok": False, "error": str(exc)}, status=400)
        outcome = await self.m.check_watch(updated.watch)
        return web.json_response({"ok": True, "selector": found["selector"], "outcome": outcome})

    async def handle_site_reset(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        key = self._parse_key(request)
        if key is None:
            return web.json_response({"ok": False, "error": "کلید نامعتبر"}, status=400)
        record = self._get_scoped_record(key, uid, actor)
        if record is None or record.watch is None:
            return web.json_response({"ok": False, "error": "سایت یافت نشد"}, status=404)
        await self.m.reset_watch_runtime(record.id, clear_cookies=True)
        return web.json_response({"ok": True})

    async def handle_site_reanchor(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        key = self._parse_key(request)
        if key is None:
            return web.json_response({"ok": False, "error": "کلید نامعتبر"}, status=400)
        record = self._get_scoped_record(key, uid, actor)
        if record is None or record.watch is None:
            return web.json_response({"ok": False, "error": "سایت یافت نشد"}, status=404)
        updated_pages = await asyncio.to_thread(self.m.store.reanchor_watch_initial, record.id)
        if updated_pages == 0:
            return web.json_response(
                {"ok": False, "error": "هنوز دیتایی برای این سایت ذخیره نشده است؛ ابتدا یک‌بار بررسی کنید."},
                status=400,
            )
        init_ts = await asyncio.to_thread(
            self.m.store.watch_initial_seen, record.id, record.watch.url
        )
        return web.json_response({
            "ok": True,
            "pages": updated_pages,
            "initial_seen": init_ts,
            "initial_seen_label": fa_datetime(init_ts, self.m.tz) if init_ts else "",
        })

    async def handle_site_exit_ip(self, request: web.Request) -> web.Response:
        uid, err = self._require_superadmin(request)
        if err is not None:
            return err
        rl_err = self._check_heavy_rate_limit(request, uid)
        if rl_err is not None:
            return rl_err
        key = self._parse_key(request)
        if key is None:
            return web.json_response({"ok": False, "error": "کلید نامعتبر"}, status=400)
        record = self.m.registry.get(key=key, all_owners=True)
        if record is None or record.watch is None:
            return web.json_response({"ok": False, "error": "سایت یافت نشد"}, status=404)
        try:
            ip, route = await self.m.exit_ip(record.watch)
        except Exception as exc:
            log.warning("exit_ip probe failed for %s: %s", record.id, redact_secrets(str(exc)))
            return web.json_response({"ok": False, "error": "دریافت IP خروجی ناموفق بود."}, status=502)
        self.m._cache_exit_ip(record.watch, ip, route)
        route_label = {
            "direct": "🔌 مستقیم (IP سرور)",
            "warp": "🛡 WARP (Cloudflare)",
            "custom-proxy": "🌐 پروکسی اختصاصی",
        }.get(route, route)
        return web.json_response({"ok": True, "ip": ip, "route": route, "route_label": route_label})

    async def handle_site_ack_alarm(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        key = self._parse_key(request)
        if key is None:
            return web.json_response({"ok": False, "error": "کلید نامعتبر"}, status=400)
        record = self._get_scoped_record(key, uid, actor)
        if record is None:
            return web.json_response({"ok": False, "error": "سایت یافت نشد"}, status=404)
        is_sa = (uid == "local") or self._is_superadmin(uid)
        alarm_id = getattr(self.m, "_alarm_by_watch", {}).get(record.id)
        stopped = False
        if alarm_id is not None:
            stopped = self.m.ack_alarm(alarm_id, owner_id=uid, is_superadmin=is_sa)
            if stopped and getattr(self.m, "_alarm_by_watch", {}).get(record.id) == alarm_id:
                self.m._alarm_by_watch.pop(record.id, None)
        return web.json_response({"ok": True, "stopped": bool(stopped)})

    async def handle_site_cookies(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        key = self._parse_key(request)
        if key is None:
            return web.json_response({"ok": False, "error": "کلید نامعتبر"}, status=400)
        record = self._get_scoped_record(key, uid, actor)
        if record is None or record.watch is None:
            return web.json_response({"ok": False, "error": "سایت یافت نشد"}, status=404)
        try:
            data = await request.json()
            if not isinstance(data, dict):
                raise ValueError
        except Exception:
            return web.json_response({"ok": False, "error": "دادهٔ نامعتبر"}, status=400)
        raw = str(data.get("cookies", "")).strip()
        if raw in ("", "-", "—", "حذف"):
            clear_watch_cookies(self.m.config.data_dir, record.id)
            return web.json_response({"ok": True, "cleared": True})
        count = import_watch_cookies(self.m.config.data_dir, record.id, raw, record.watch.url)
        if count <= 0:
            return web.json_response({"ok": False, "error": "هیچ کوکی معتبری در متن ارسالی پیدا نشد"}, status=400)
        self.m.store.update_watch(record.id, consecutive_errors=0, last_error=None)
        self.m.trigger(record.id)
        return web.json_response({"ok": True, "count": count})

    async def handle_site_delete(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        key = self._parse_key(request)
        if key is None:
            return web.json_response({"ok": False, "error": "کلید نامعتبر"}, status=400)
        async with self.m._registry_lock:
            if self._use_legacy_scope(uid, actor):
                removed = self.m.registry.delete(key, all_owners=True)
            else:
                removed = self.m.registry.delete(key, owner_id=uid)
            if removed is not None:
                await self.m.remove_watch(removed.id)
        if removed is None:
            return web.json_response({"ok": False, "error": "سایت یافت نشد"}, status=404)
        return web.json_response({"ok": True})

    async def _run_analysis(self, url: str, proxy=None, *, allow_browser: bool = True) -> Analysis:
        try:
            return await asyncio.wait_for(
                analyze(
                    self.m.config, url,
                    http=self.m.http,
                    browser=(self.m.browser if allow_browser else None),
                    impersonate=self.m.impersonate,
                    proxy=proxy,
                ),
                timeout=110,
            )
        except asyncio.TimeoutError:
            return Analysis(url=url, error="بررسی صفحه بیش از حد طول کشید")

    async def handle_analyze(self, request: web.Request) -> web.Response:
        """Smart URL analyzer for the Mini App add-site wizard (parity with Telegram bot wizard)."""
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        rl_err = self._check_heavy_rate_limit(request, uid)
        if rl_err is not None:
            return rl_err
        allow_browser = actor is None or actor.effective_limits().allow_browser
        try:
            data = await request.json()
            if not isinstance(data, dict):
                raise ValueError
        except Exception:
            return web.json_response({"ok": False, "error": "دادهٔ نامعتبر"}, status=400)
        raw_url = str(data.get("url", "")).strip()
        url = normalize_input_url(raw_url)
        if not url:
            return web.json_response({"ok": False, "error": "لینک واردشده معتبر نیست"}, status=400)
        host = urlsplit(url).hostname or ""
        if not host or not await netguard.is_public_host(host):
            return web.json_response(
                {"ok": False, "error": "آدرس‌های داخلی یا خصوصی سرور قابل پایش نیستند"},
                status=400,
            )
        analysis = await self._run_analysis(url, allow_browser=allow_browser)
        direct = analysis
        usable = bool(analysis.final_url) and not analysis.error and not analysis.blocked
        if not usable and self.m.config.global_proxy is None:
            fallback = await self.m.fallback_proxy()
            if fallback is not None:
                proxied = await self._run_analysis(url, fallback, allow_browser=allow_browser)
                if proxied.final_url and not proxied.error and not proxied.blocked:
                    analysis = proxied
                else:
                    analysis.notes.append(f"via proxy: {proxied.error or proxied.block_hint or 'blocked'}")
                    analysis.via_proxy = fallback.server

        route = "fallback" if analysis is not direct else ""
        raw_choices = suggest_choices(analysis) if analysis.final_url and not analysis.error else []
        if not raw_choices or (analysis.blocked and not analysis.regions):
            reason = direct.error or (f"صفحهٔ محافظ {direct.block_hint}" if direct.block_hint else "صفحه باز نشد")
            return web.json_response({
                "ok": False,
                "can_add_anyway": True,
                "normalized_url": url,
                "error": f"صفحه از روی سرور باز نشد ({reason}). می‌توانید مستقیم ذخیره کنید تا مانیتور در پس‌زمینه تلاش کند.",
            }, status=422)

        city_filter = str(data.get("city", "")).strip()
        jfilter = {GOETHE["filter_field"]: city_filter} if city_filter else None
        out_choices = []
        for idx, ch in enumerate(raw_choices):
            work = dict(ch)
            if work["type"] == "feed" and "items" not in work and work.get("url") and work["url"] != analysis.final_url:
                try:
                    feed_host = urlsplit(work["url"]).hostname or ""
                    if feed_host and await netguard.is_public_host(feed_host):
                        proxy = await self.m.fallback_proxy() if route else None
                        probe = Watch(id="_preview", url=work["url"], proxy=proxy)
                        fetcher = self.m.http if self.m.http.supports(probe) else self.m.impersonate
                        fres = await fetcher.fetch(work["url"], probe)
                        work["items"] = parse_feed(fres.body or fres.text.encode("utf-8"), fres.final_url)
                except (FetchError, ExtractError):
                    pass
            try:
                lines, total = preview_choice(analysis, work, json_filter=jfilter if work["type"] == "json" else None)
            except ExtractError:
                lines, total = [], 0
            cities = choice_filter_values(analysis, work) if work["type"] == "json" else []
            out_choices.append({
                "index": idx,
                "type": work["type"],
                "label": work.get("label", ""),
                "desc": work.get("desc", ""),
                "recommended": bool(work.get("recommended")),
                "preset": work.get("preset", ""),
                "url": work.get("url") or url,
                "page": work.get("page") or url,
                "selector": work.get("selector", ""),
                "link_selector": work.get("link_selector", ""),
                "exclude": list(work.get("exclude") or []),
                "cities": cities[:40],
                "filter_field": GOETHE["filter_field"] if cities else "",
                "preview": lines[:10],
                "preview_total": total,
            })

        clean_host = host.removeprefix("www.")
        quick = analysis.is_feed or out_choices[0]["type"] in ("items", "json", "headlines", "feed")
        rec_interval = 180 if analysis.protected or route else (60 if quick and not analysis.newsy else 120)
        return web.json_response({
            "ok": True,
            "url": url,
            "final_url": analysis.final_url or url,
            "title": analysis.title or "",
            "suggested_name": smart_name(analysis.title or clean_host, url),
            "engine": analysis.engine or "http",
            "engine_label": ENGINE_NAMES.get(analysis.engine or "http", analysis.engine or "http"),
            "elapsed": round(analysis.elapsed, 1),
            "protected": bool(analysis.protected),
            "newsy": bool(analysis.newsy),
            "is_feed": bool(analysis.is_feed),
            "block_hint": analysis.block_hint or "",
            "route": route,
            "recommended_interval": rec_interval,
            "goethe_keywords": list(GOETHE["keywords"]) if analysis.exam_api else [],
            "choices": out_choices,
        })

    async def handle_add_site(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        try:
            data = await request.json()
            if not isinstance(data, dict):
                raise ValueError
            profile = _PROFILES_BY_ID.get(str(data.get("profile") or ""))
            if profile is not None:  # template defaults fill only what the user did not choose explicitly
                data = {**profile["defaults"], **{k: v for k, v in data.items() if v not in (None, "", [])}}
            interval = int(data.get("interval_seconds", 120))
        except Exception:
            return web.json_response({"ok": False, "error": "دادهٔ نامعتبر"}, status=400)
        raw_url = str(data.get("url", "")).strip()
        if not raw_url:
            return web.json_response({"ok": False, "error": "لطفاً آدرس سایت را وارد کنید"}, status=400)
        url = normalize_input_url(raw_url)
        if not url:
            url = raw_url if raw_url.startswith(("http://", "https://")) else ("https://" + raw_url)
        host = urlsplit(url).hostname or ""
        if not host or not await netguard.is_public_host(host):
            return web.json_response(
                {"ok": False, "error": "آدرس‌های داخلی یا خصوصی سرور قابل پایش نیستند"},
                status=400,
            )
        default_style = self._owner_setting(uid, actor, "default_report_style", "inline")
        style = str(data.get("report_style") or default_style)
        if style not in REPORT_STYLES:
            style = "inline"
        wtype = str(data.get("type", "page"))
        spec: dict = {
            "url": url,
            "name": str(data.get("name", "")).strip(),
            "type": wtype,
            "engine": str(data.get("engine", "auto")),
            "interval_seconds": interval,
            "report_style": style,
            "ignore_reorder": bool(data.get("ignore_reorder", True)),
        }
        if data.get("alarm"):
            spec["alarm"] = True
        if data.get("silent"):
            spec["silent"] = True
        if wtype == "page":
            spec["track_links"] = bool(data.get("track_links", True))
            if data.get("selector"):
                spec["selector"] = str(data["selector"]).strip()
            if data.get("min_content_length"):
                try:
                    spec["min_content_length"] = max(1, int(data["min_content_length"]))
                except (TypeError, ValueError):
                    pass
            if data.get("crawl_enabled"):
                crawl_cfg = default_crawl(url)
                crawl_cfg["interval_seconds"] = max(900, interval)
                spec["crawl"] = crawl_cfg
        elif wtype == "headlines":
            if data.get("selector"):
                spec["selector"] = str(data["selector"]).strip()
        elif wtype == "items":
            if data.get("item_selector") or data.get("selector"):
                spec["item_selector"] = str(data.get("item_selector") or data.get("selector")).strip()
            if data.get("item_link_selector"):
                spec["item_link_selector"] = str(data["item_link_selector"]).strip()
            if isinstance(data.get("exclude_selectors"), list) and data["exclude_selectors"]:
                spec["exclude_selectors"] = [str(s).strip() for s in data["exclude_selectors"] if str(s).strip()]
        elif wtype == "json":
            spec["link"] = str(data.get("link") or url).strip()
            spec["json_records"] = str(data.get("json_records") or GOETHE["records"])
            spec["json_template"] = str(data.get("json_template") or GOETHE["template"])
            spec["json_labels"] = dict(data.get("json_labels") or GOETHE["labels"])
            if isinstance(data.get("json_filter"), dict) and data["json_filter"]:
                spec["json_filter"] = {str(k): str(v) for k, v in data["json_filter"].items() if str(v).strip()}
        kws = data.get("keywords")
        if isinstance(kws, list):
            spec["keywords"] = [str(k).strip() for k in kws if str(k).strip()]
        elif isinstance(kws, str) and kws.strip():
            spec["keywords"] = [k.strip() for k in kws.replace("،", ",").split(",") if k.strip()]
        if data.get("only_keywords") and spec.get("keywords"):
            spec["only_keywords"] = True
        for field in ("keyword_whole_words", "keyword_new_only", "keyword_on_remove", "alarm", "silent", "screenshot_daily"):
            if field in data:
                spec[field] = bool(data[field])
        for field in (
            "ai_prompt_mode", "ai_custom_prompt", "compare_mode",
            "ai_auto_curate", "report_style", "screenshot_region", "screenshot_audience",
        ):
            if field in data and data[field] is not None:
                spec[field] = str(data[field])
        if str(data.get("notify_mode") or "") in ("text", "screenshot", "both"):
            spec["notify_mode"] = str(data["notify_mode"])
        if wtype != "items" and data.get("exclude_selectors"):
            excl = _split_list(data["exclude_selectors"])
            if excl:
                spec["exclude_selectors"] = excl
        if data.get("ignore_patterns"):
            patterns = _split_list(data["ignore_patterns"], commas=False)
            if patterns:
                spec["ignore_patterns"] = patterns
        raw_px = str(data.get("proxy") or "").strip()
        if raw_px:
            try:
                Proxy.parse_url(raw_px)
            except ConfigError as exc:
                return web.json_response({"ok": False, "error": str(exc)}, status=400)
            spec["proxy"] = raw_px
        target_chat_id, ch_err = self._validate_target_chat_id(uid, str(data.get("target_chat_id") or ""))
        if ch_err is not None:
            return ch_err
        try:
            async with self.m._registry_lock:
                if actor is not None:
                    enforce_watch_limits(
                        actor, spec, is_new=True,
                        current_watch_count=self.m.store.count_watches(uid),
                        system_subpage_hard_cap=self.m.store.get_system_subpage_hard_cap(),
                    )
                    await validate_tenant_proxy(actor, spec.get("proxy"))
                owner_arg = None if self._use_legacy_scope(uid, actor) else uid
                record = self.m.registry.add(
                    spec, created_by=uid or "miniapp", owner_id=owner_arg, target_chat_id=target_chat_id
                )
                state_seed = {}
                pref_engine = str(data.get("preferred_engine") or "")
                allow_browser = actor is None or actor.effective_limits().allow_browser
                if record.watch.engine == "auto" and pref_engine in ("impersonate", "browser"):
                    if pref_engine != "browser" or allow_browser:
                        state_seed["engine"] = pref_engine
                if data.get("route") == "fallback":
                    state_seed["route"] = "fallback"
                if state_seed:
                    self.m.store.update_watch(record.id, **state_seed)
                await self.m.apply_watch(record.watch)
                self.m.trigger(record.id)
        except QuotaError as exc:
            return web.json_response({"ok": False, "error": str(exc)}, status=403)
        except ConfigError as exc:
            return web.json_response({"ok": False, "error": str(exc)}, status=400)
        return web.json_response({"ok": True, "key": record.key})

    async def handle_recent_events(self, request: web.Request) -> web.Response:
        """Cross-site activity stream: the newest events of every watch (scoped to owner)."""
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        kind = (request.query.get("kind") or request.query.get("filter") or "all").strip()
        if kind not in ("all", *_EVENT_KIND_FILTERS):
            return web.json_response({"ok": False, "error": "فیلتر نامعتبر"}, status=400)
        try:
            limit = max(1, min(100, int(request.query.get("limit") or 40)))
        except ValueError:
            return web.json_response({"ok": False, "error": "تعداد نامعتبر"}, status=400)
        owner_filter = None if self._use_legacy_scope(uid, actor) else uid
        rows = await asyncio.to_thread(
            self.m.store.recent_events, None, limit, _EVENT_KIND_FILTERS.get(kind), owner_id=owner_filter
        )
        records = {r.id: r for r in self._list_scoped_records(uid, actor)}
        events = []
        for row in rows:
            item = self._serialize_event(row)
            rec = records.get(row["watch_id"])
            item["site_key"] = rec.key if rec else None
            item["site_label"] = rec.label if rec else row["watch_id"]
            item["blocks_html"] = item["blocks_html"][:2]  # the timeline shows a preview; the report has the rest
            item["has_report"] = bool(item["blocks_html"])
            events.append(item)
        return web.json_response({"ok": True, "kind": kind, "events": events})

    async def handle_bulk(self, request: web.Request) -> web.Response:
        """One action on several sites at once (pause, resume, check, silent on/off, delete) — scoped to owner."""
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        try:
            data = await request.json()
            if not isinstance(data, dict):
                raise ValueError
            action = str(data.get("action") or "")
            keys = list(dict.fromkeys(int(k) for k in (data.get("keys") or [])))
        except Exception:
            return web.json_response({"ok": False, "error": "دادهٔ نامعتبر"}, status=400)
        if action not in _BULK_ACTIONS:
            return web.json_response({"ok": False, "error": "عملیات نامعتبر"}, status=400)
        if not keys:
            return web.json_response({"ok": False, "error": "هیچ سایتی انتخاب نشده است"}, status=400)
        if len(keys) > BULK_MAX:
            return web.json_response({"ok": False, "error": f"حداکثر {fa_digits(BULK_MAX)} سایت در هر بار"}, status=400)
        is_legacy = self._use_legacy_scope(uid, actor)
        done, failed = 0, []
        for key in keys:
            try:
                async with self.m._registry_lock:
                    record = self._get_scoped_record(key, uid, actor)
                    if record is None:
                        failed.append({"key": key, "error": "سایت یافت نشد"})
                        continue
                    if action == "delete":
                        removed = (
                            self.m.registry.delete(key, all_owners=True)
                            if is_legacy else self.m.registry.delete(key, owner_id=uid)
                        )
                        if removed is not None:
                            await self.m.remove_watch(removed.id)
                    elif action == "check":
                        if record.watch is None or not record.watch.enabled:
                            failed.append({"key": key, "error": "سایت فعال نیست"})
                            continue
                        self.m.trigger(record.id)
                    else:
                        field, value = {"pause": ("enabled", False), "resume": ("enabled", True),
                                        "silent_on": ("silent", True), "silent_off": ("silent", False)}[action]
                        new_spec = dict(record.spec, **{field: value})
                        updated = (
                            self.m.registry.update(key, new_spec, all_owners=True)
                            if is_legacy else self.m.registry.update(key, new_spec, owner_id=uid)
                        )
                        if updated.watch is not None:
                            await self.m.apply_watch(updated.watch)
            except ConfigError as exc:
                failed.append({"key": key, "error": str(exc)})
                continue
            done += 1
        return web.json_response({"ok": True, "action": action, "done": done, "affected": done, "failed": failed[:20]})

    async def handle_site_clone(self, request: web.Request) -> web.Response:
        """Duplicate a site with all its settings (optionally under a new name or for another address)."""
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        key = self._parse_key(request)
        if key is None:
            return web.json_response({"ok": False, "error": "کلید نامعتبر"}, status=400)
        record = self._get_scoped_record(key, uid, actor)
        if record is None:
            return web.json_response({"ok": False, "error": "سایت یافت نشد"}, status=404)
        try:
            raw = await request.text()
            data = json.loads(raw) if raw.strip() else {}
            if not isinstance(data, dict):
                raise ValueError
        except Exception:
            return web.json_response({"ok": False, "error": "دادهٔ نامعتبر"}, status=400)
        spec = {k: v for k, v in record.spec.items() if k != "id"}  # a fresh id: history stays with the original
        if str(data.get("url") or "").strip():
            raw_url = str(data["url"]).strip()
            spec["url"] = normalize_input_url(raw_url) or raw_url
            if isinstance(spec.get("crawl"), dict):
                spec["crawl"] = dict(default_crawl(spec["url"]),
                                     interval_seconds=spec["crawl"].get("interval_seconds", 900))
        host = urlsplit(str(spec.get("url") or "")).hostname or ""
        if not host or not await netguard.is_public_host(host):
            return web.json_response({"ok": False, "error": "آدرس‌های داخلی یا خصوصی سرور قابل پایش نیستند"},
                                     status=400)
        spec["name"] = str(data.get("name") or "").strip() or f"{record.label} (کپی)"
        try:
            async with self.m._registry_lock:
                if actor is not None:
                    enforce_watch_limits(
                        actor, spec, is_new=True,
                        current_watch_count=self.m.store.count_watches(uid),
                        system_subpage_hard_cap=self.m.store.get_system_subpage_hard_cap(),
                    )
                    await validate_tenant_proxy(actor, spec.get("proxy"))
                owner_arg = None if self._use_legacy_scope(uid, actor) else uid
                clone = self.m.registry.add(
                    spec, created_by=uid or "miniapp", owner_id=owner_arg, target_chat_id=record.target_chat_id
                )
                if clone.watch is not None:
                    await self.m.apply_watch(clone.watch)
                    self.m.trigger(clone.id)
        except QuotaError as exc:
            return web.json_response({"ok": False, "error": str(exc)}, status=403)
        except ConfigError as exc:
            return web.json_response({"ok": False, "error": str(exc)}, status=400)
        return web.json_response({"ok": True, "key": clone.key, "id": clone.id, "name": clone.label})

    async def handle_check_all(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        if self._use_legacy_scope(uid, actor):
            self.m.trigger_all()
            return web.json_response({"ok": True, "count": len(self.m.watches)})
        records = [r for r in self._list_scoped_records(uid, actor) if r.watch and r.watch.enabled]
        for r in records:
            self.m.trigger(r.id)
        return web.json_response({"ok": True, "count": len(records)})

    async def handle_clear_outbox(self, request: web.Request) -> web.Response:
        uid, err = self._require_superadmin(request)
        if err is not None:
            return err
        watch_id = None
        try:
            await request.json()
        except Exception as exc:
            log.debug("clear-pending invalid JSON body: %s", exc)
        cleared = self.m.store.clear_pending_events(watch_id)
        return web.json_response({"ok": True, "cleared": cleared})

    async def handle_cleanup_cache(self, request: web.Request) -> web.Response:
        """Mode 1 (Clean Fresh Start): wipe cached pages/history/shots scoped strictly to owner."""
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        clear_cookies = False
        try:
            await request.json()
        except Exception as exc:
            log.debug("cleanup invalid JSON body: %s", exc)
        owner_arg = None if self._use_legacy_scope(uid, actor) else uid
        result = await self.m.clear_all_cache_and_history(owner_id=owner_arg, clear_cookies=clear_cookies)
        return web.json_response({"ok": True, **result})

    async def handle_factory_reset(self, request: web.Request) -> web.Response:
        """Mode 2 (Factory Reset): wipe watches, history, shots, cookies, and panel settings scoped to owner."""
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        try:
            data = await request.json()
            if not isinstance(data, dict) or not data.get("confirm"):
                return web.json_response({"ok": False, "error": "تایید صریح برای صفر کردن پنل الزامی است"}, status=400)
        except Exception:
            return web.json_response({"ok": False, "error": "تایید صریح برای صفر کردن پنل الزامی است"}, status=400)
        disconnect_channels = bool(data.get("disconnect_channels", True))
        owner_arg = None if self._use_legacy_scope(uid, actor) else uid
        result = await self.m.factory_reset_panel(owner_id=owner_arg, disconnect_channels=disconnect_channels)
        if owner_arg is not None and self._is_superadmin(uid) and disconnect_channels:
            self.m.store.set_setting("channels_disconnected", "on")
        return web.json_response({"ok": True, **result})

    async def handle_settings(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        try:
            data = await request.json()
            if not isinstance(data, dict):
                raise ValueError
        except Exception:
            return web.json_response({"ok": False, "error": "دادهٔ نامعتبر"}, status=400)
        store = self.m.store
        is_sa = (uid == "local") or self._is_superadmin(uid)
        if "report_style" in data and data["report_style"] in REPORT_STYLES:
            self._set_owner_setting(uid, actor, "default_report_style", data["report_style"])
        if "system_messages" in data and data["system_messages"] in ("admins", "channel"):
            self._set_owner_setting(uid, actor, "system_messages", data["system_messages"])
        if "auto_screenshot" in data:
            self._set_owner_setting(uid, actor, "auto_screenshot", "on" if data["auto_screenshot"] else "off")
        if "quiet_hours" in data:
            self._set_owner_setting(uid, actor, "quiet_hours", "on" if data["quiet_hours"] else "off")
        if "daily_digest" in data:
            self._set_owner_setting(uid, actor, "daily_report", "on" if data["daily_digest"] else "off")
        if "channels_disconnected" in data:
            self._set_owner_setting(uid, actor, "channels_disconnected", "on" if data["channels_disconnected"] else "off")
        if "startup_notify" in data and is_sa:
            store.set_setting("startup_notify", "on" if data["startup_notify"] else "off")
        if "fallback_proxy" in data:
            if not is_sa:
                return web.json_response({"ok": False, "error": "تغییر پروکسی پشتیبان سرور فقط برای سوپرادمین مجاز است"}, status=403)
            raw_fp = str(data["fallback_proxy"] or "").strip()
            if raw_fp in ("", "auto", "-"):
                store.set_setting("fallback_proxy", "auto")
            elif raw_fp == "off":
                store.set_setting("fallback_proxy", "off")
            else:
                try:
                    Proxy.parse_url(raw_fp)
                except ConfigError as exc:
                    return web.json_response({"ok": False, "error": str(exc)}, status=400)
                store.set_setting("fallback_proxy", raw_fp)
        return web.json_response({"ok": True})

    async def handle_search(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        q = (request.query.get("q") or "").strip()
        if not q:
            return web.json_response({"ok": True, "results": []})
        owner_filter = None if self._use_legacy_scope(uid, actor) else uid
        rows = await asyncio.to_thread(self.m.store.search_events, q, 25, 400, owner_id=owner_filter)
        return web.json_response({"ok": True, "results": [self._serialize_event(r) for r in rows]})

    def _verify_download_request(self, request: web.Request, scope: str,
                                 *, owner_id: str | None = None) -> web.Response | None:
        """Authorize a scoped ?t=dl.... download request, enforcing owner_id isolation (fail-closed in multi-tenant)."""
        client_ip = self._client_ip(request)
        if not self._auth_fail_limiter.check(f"auth:{client_ip}", 20, 60.0, consume=False):
            return web.json_response(
                {"ok": False, "error": "تعداد تلاش‌های ناموفق بیش از حد مجاز است؛ کمی بعد امتحان کنید."},
                status=429,
            )
        expected_owner = str(owner_id or "").strip()
        multi_tenant = self.m.store.user_count() > 0
        token_q = (request.query.get("t") or "").strip()
        if token_q:
            uid = verify_download_token(token_q, miniapp_secret(self.m.store), scope)
            if uid:
                if self._is_authorized_user(uid):
                    if expected_owner:
                        if uid != expected_owner and not self._is_superadmin(uid):
                            return web.json_response({"ok": False, "error": "دسترسی به این فایل مجاز نیست"}, status=403)
                    elif multi_tenant and not self._is_superadmin(uid):
                        return web.json_response({"ok": False, "error": "دسترسی به این فایل مجاز نیست"}, status=403)
                    return None
                if (uid == "local" and not self.m.config.telegram.token
                        and not any(request.headers.get(h) for h in _PROXY_HEADERS)
                        and netguard.is_direct_loopback(getattr(request, "remote", None), request.headers)):
                    return None
        ok, uid_or_err = self._authenticate(request)
        if not ok:
            self._auth_fail_limiter.check(f"auth:{client_ip}", 20, 60.0, consume=True)
            return web.json_response({"ok": False, "error": uid_or_err}, status=403)
        if expected_owner:
            if uid_or_err != "local" and uid_or_err != expected_owner and not self._is_superadmin(uid_or_err):
                return web.json_response({"ok": False, "error": "دسترسی به این فایل مجاز نیست"}, status=403)
        elif multi_tenant:
            if uid_or_err != "local" and not self._is_superadmin(uid_or_err):
                return web.json_response({"ok": False, "error": "دسترسی به این فایل مجاز نیست"}, status=403)
        return None

    def _build_event_report(self, request: web.Request, *, owner_id: str | None = None) -> tuple[int, str, str, str] | web.Response:
        try:
            event_id = int(request.match_info["event_id"])
        except (KeyError, TypeError, ValueError):
            return web.json_response({"ok": False, "error": "شناسهٔ رویداد نامعتبر است"}, status=400)
        row = self.m.store.get_event(event_id, owner_id=owner_id)
        if row is None:
            return web.json_response({"ok": False, "error": "این رویداد پیدا نشد"}, status=404)
        try:
            payload = json.loads(row["payload"])
        except (TypeError, ValueError):
            return web.json_response({"ok": False, "error": "دادهٔ رویداد قابل خواندن نیست"}, status=422)
        blocks = payload.get("full_blocks") or payload.get("blocks") or []
        if not blocks:
            return web.json_response({"ok": False, "error": "این رویداد محتوای قابل نمایشی ندارد"}, status=422)
        doc_title = payload.get("doc_title") or f"گزارش رویداد #{event_id}"
        html_doc = render_document(doc_title, payload.get("header") or "", blocks)
        filename = f"event-{event_id}-{time.strftime('%Y%m%d-%H%M')}.html"
        return event_id, filename, html_doc, doc_title

    async def handle_event_report(self, request: web.Request) -> web.Response:
        """Render a standalone interactive dark/light HTML diff document for one historical event."""
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        owner_filter = None if (self._use_legacy_scope(uid, actor) or self._is_superadmin(uid)) else uid
        built = await asyncio.to_thread(self._build_event_report, request, owner_id=owner_filter)
        if isinstance(built, web.Response):
            return built
        event_id, filename, html_doc, _ = built
        dl_token = make_download_token(miniapp_secret(self.m.store), uid or "local", f"event_report:{event_id}")
        return web.json_response({
            "ok": True,
            "id": event_id,
            "filename": filename,
            "download_url": f"/api/app/event/{event_id}/report/download?t={dl_token}",
            "html": html_doc,
        })

    async def handle_event_report_download(self, request: web.Request) -> web.Response:
        """Serve an event HTML report as an attachment (for Telegram.WebApp.downloadFile)."""
        try:
            event_id = int(request.match_info["event_id"])
        except (KeyError, TypeError, ValueError):
            return web.json_response({"ok": False, "error": "شناسهٔ رویداد نامعتبر است"}, status=400)
        row = await asyncio.to_thread(self.m.store.get_event, event_id)
        ev_owner = str(row["owner_id"] or "").strip() if (row is not None and "owner_id" in row.keys()) else ""
        err = self._verify_download_request(request, f"event_report:{event_id}", owner_id=ev_owner or None)
        if err is not None:
            return err
        built = await asyncio.to_thread(self._build_event_report, request)
        if isinstance(built, web.Response):
            return built
        _, filename, html_doc, _ = built
        return web.Response(
            text=html_doc,
            content_type="text/html",
            charset="utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Cache-Control": "private, no-store",
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "sandbox",
            },
        )

    async def handle_event_report_send(self, request: web.Request) -> web.Response:
        """Fallback for Telegram clients without downloadFile: send the HTML report to the user's chat."""
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        owner_filter = None if (self._use_legacy_scope(uid, actor) or self._is_superadmin(uid)) else uid
        built = await asyncio.to_thread(self._build_event_report, request, owner_id=owner_filter)
        if isinstance(built, web.Response):
            return built
        event_id, filename, html_doc, doc_title = built
        if not hasattr(self.m.notifier, "send_document"):
            return web.json_response({"ok": False, "error": "ارسال فایل در چت تلگرام در این حالت فعال نیست"}, status=400)
        target_chat = uid if (uid and uid != "local") else ((self.m._backup_targets() or [None])[0])
        if not target_chat:
            return web.json_response({"ok": False, "error": "چت مقصد برای ارسال فایل مشخص نیست"}, status=400)
        try:
            await self.m.notifier.send_document(
                target_chat,
                filename,
                html_doc.encode("utf-8"),
                f"📄 {esc(truncate(doc_title, 180))}",
                content_type="text/html",
            )
        except Exception as exc:
            log.warning("send_document (html) failed for %s: %s", event_id, redact_secrets(str(exc)))
            return web.json_response({"ok": False, "error": "ارسال به چت تلگرام ناموفق بود."}, status=502)
        return web.json_response({"ok": True, "id": event_id, "filename": filename, "sent_to_chat": True})

    def _build_export_bundle(self, *, redact: bool = True, owner_id: str | None = None) -> tuple[str, dict, int]:
        records = (
            self.m.registry.records(owner_id=owner_id)
            if owner_id is not None
            else self.m.registry.records(all_owners=True)
        )
        specs = [
            redact_watch_spec(record.spec) if redact else dict(record.spec)
            for record in records
        ]
        stamp = time.strftime("%Y%m%d-%H%M")
        bundle = {"exported": format_ts(time.time(), self.m.tz), "watches": specs}
        return f"watches-{stamp}.json", bundle, len(specs)

    async def handle_export(self, request: web.Request) -> web.Response:
        """Export the caller's watch definitions as a portable JSON bundle (redacting secrets by default)."""
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        redact = request.query.get("redact", "1") != "0"
        owner_filter = None if self._use_legacy_scope(uid, actor) else uid
        filename, bundle, count = await asyncio.to_thread(self._build_export_bundle, redact=redact, owner_id=owner_filter)
        dl_token = make_download_token(miniapp_secret(self.m.store), uid or "local", "export_watches")
        return web.json_response({
            "ok": True,
            "count": count,
            "filename": filename,
            "download_url": f"/api/app/export/download?t={dl_token}",
            "bundle": bundle,
        })

    async def handle_export_download(self, request: web.Request) -> web.Response:
        """Serve the redacted watches JSON backup as an attachment (for Telegram.WebApp.downloadFile)."""
        err = self._verify_download_request(request, "export_watches")
        if err is not None:
            return err
        token_q = (request.query.get("t") or "").strip()
        uid = verify_download_token(token_q, miniapp_secret(self.m.store), "export_watches") if token_q else None
        if not uid:
            _, uid = self._authenticate(request)
        actor = TenantUser.from_row(self.m.store.get_user(uid)) if (uid and uid != "local" and self.m.store.get_user(uid)) else None
        owner_filter = None if self._use_legacy_scope(uid or "local", actor) else uid
        filename, bundle, _ = await asyncio.to_thread(self._build_export_bundle, redact=True, owner_id=owner_filter)
        body = json.dumps(bundle, ensure_ascii=False, indent=2)
        return web.Response(
            text=body,
            content_type="application/json",
            charset="utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Cache-Control": "private, no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )

    async def handle_export_send(self, request: web.Request) -> web.Response:
        """Fallback for Telegram clients without downloadFile: send the redacted JSON backup to the user's chat."""
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        if not hasattr(self.m.notifier, "send_document"):
            return web.json_response({"ok": False, "error": "ارسال فایل در چت تلگرام در این حالت فعال نیست"}, status=400)
        target_chat = uid if (uid and uid != "local") else ((self.m._backup_targets() or [None])[0])
        if not target_chat:
            return web.json_response({"ok": False, "error": "چت مقصد برای ارسال فایل مشخص نیست"}, status=400)
        owner_filter = None if self._use_legacy_scope(uid, actor) else uid
        filename, bundle, count = self._build_export_bundle(redact=True, owner_id=owner_filter)
        body = json.dumps(bundle, ensure_ascii=False, indent=2).encode("utf-8")
        try:
            await self.m.notifier.send_document(
                target_chat,
                filename,
                body,
                f"💾 پشتیبان {fa_digits(count)} سایت (JSON).",
                content_type="application/json",
            )
        except Exception as exc:
            log.warning("send_document (export) failed for %s: %s", uid, redact_secrets(str(exc)))
            return web.json_response({"ok": False, "error": "ارسال به چت تلگرام ناموفق بود."}, status=502)
        return web.json_response({"ok": True, "count": count, "filename": filename, "sent_to_chat": True})

    async def handle_backup_db(self, request: web.Request) -> web.Response:
        """Send full compressed SQLite database backup (.db.zip + watches JSON) to superadmin's Telegram chat."""
        uid, err = self._require_superadmin(request)
        if err is not None:
            return err
        rl_err = self._check_heavy_rate_limit(request, uid)
        if rl_err is not None:
            return rl_err
        target_chat = uid if (uid and uid != "local") else ((self.m._backup_targets() or [None])[0])
        if not target_chat:
            return web.json_response({"ok": False, "error": "چت مقصد سوپرادمین مشخص نیست"}, status=400)
        ok = await self.m.send_telegram_backup(chat_ids=[target_chat], silent=False)
        if not ok:
            return web.json_response({"ok": False, "error": "ساخت یا ارسال بکاپ کامل دیتابیس ناموفق بود."}, status=502)
        return web.json_response({"ok": True, "sent_to_chat": True})

    async def handle_site_archive(self, request: web.Request) -> web.Response:
        """Prepare metadata and a scoped download URL for a site's full ZIP archive."""
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        key = self._parse_key(request)
        if key is None:
            return web.json_response({"ok": False, "error": "کلید نامعتبر"}, status=400)
        record = self._get_scoped_record(key, uid, actor)
        if record is None:
            return web.json_response({"ok": False, "error": "سایت یافت نشد"}, status=404)
        page_count = self.m.store.page_count_for(record.id)
        if page_count <= 0:
            return web.json_response(
                {"ok": False, "error": "هنوز دیتایی برای این سایت ذخیره نشده؛ ابتدا یک‌بار بررسی کنید."},
                status=422,
            )
        ws = self.m.store.watch_state(record.id)
        filename = archive_filename(record.id)
        dl_token = make_download_token(miniapp_secret(self.m.store), uid or "local", f"site_archive:{record.id}")
        return web.json_response({
            "ok": True,
            "filename": filename,
            "page_count": page_count,
            "last_ok": fa_datetime(ws["last_ok"], self.m.tz) if ws.get("last_ok") else "—",
            "last_crawl": fa_datetime(ws["last_crawl"], self.m.tz) if ws.get("last_crawl") else "—",
            "download_url": f"/api/app/site/{key}/archive/download?t={dl_token}",
        })

    async def handle_site_archive_download(self, request: web.Request) -> web.StreamResponse:
        """Stream a disk-backed ZIP archive of a site and all its stored subpages in 64KB chunks."""
        key = self._parse_key(request)
        if key is None:
            return web.json_response({"ok": False, "error": "کلید نامعتبر"}, status=400)
        record = self.m.registry.get(key=key, all_owners=True)
        if record is None:
            return web.json_response({"ok": False, "error": "سایت یافت نشد"}, status=404)
        err = self._verify_download_request(request, f"site_archive:{record.id}", owner_id=record.owner_id or None)
        if err is not None:
            return err
        watch_url = record.watch.url if record.watch else str(record.spec.get("url") or "")
        try:
            archive = await asyncio.to_thread(
                build_site_archive,
                self.m.store.path,
                self.m.config.data_dir,
                watch_id=record.id,
                watch_label=record.label,
                watch_url=watch_url,
                tz=self.m.tz,
            )
        except ArchiveEmptyError as exc:
            return web.json_response({"ok": False, "error": str(exc)}, status=422)
        try:
            resp = web.StreamResponse(
                status=200,
                headers={
                    "Content-Type": "application/zip",
                    "Content-Disposition": f'attachment; filename="{archive.filename}"',
                    "Content-Length": str(archive.size_bytes),
                    "Cache-Control": "private, no-store",
                    "X-Content-Type-Options": "nosniff",
                },
            )
            await resp.prepare(request)
            with archive.path.open("rb") as fh:
                while True:
                    chunk = fh.read(65536)
                    if not chunk:
                        break
                    await resp.write(chunk)
            await resp.write_eof()
            return resp
        finally:
            archive.path.unlink(missing_ok=True)

    async def handle_site_archive_send(self, request: web.Request) -> web.Response:
        """Fallback for Telegram clients without downloadFile: send the site ZIP archive to the user's chat."""
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        key = self._parse_key(request)
        if key is None:
            return web.json_response({"ok": False, "error": "کلید نامعتبر"}, status=400)
        record = self._get_scoped_record(key, uid, actor)
        if record is None:
            return web.json_response({"ok": False, "error": "سایت یافت نشد"}, status=404)
        if not hasattr(self.m.notifier, "send_document"):
            return web.json_response({"ok": False, "error": "ارسال فایل در چت تلگرام در این حالت فعال نیست"}, status=400)
        target_chat = uid if (uid and uid != "local") else ((self.m._backup_targets() or [None])[0])
        if not target_chat:
            return web.json_response({"ok": False, "error": "چت مقصد برای ارسال فایل مشخص نیست"}, status=400)
        watch_url = record.watch.url if record.watch else str(record.spec.get("url") or "")
        try:
            archive = await asyncio.to_thread(
                build_site_archive,
                self.m.store.path,
                self.m.config.data_dir,
                watch_id=record.id,
                watch_label=record.label,
                watch_url=watch_url,
                tz=self.m.tz,
            )
        except ArchiveEmptyError as exc:
            return web.json_response({"ok": False, "error": str(exc)}, status=422)
        try:
            if archive.size_bytes > TELEGRAM_MAX_ARCHIVE_BYTES:
                mb = archive.size_bytes / (1024 * 1024)
                return web.json_response(
                    {"ok": False, "error": f"حجم فایل آرشیو ({mb:.1f} مگابایت) از سقف ۴۸ مگابایت تلگرام بیشتر است."},
                    status=413,
                )
            caption = f"📦 آرشیو کامل «{esc(truncate(record.label, 80))}» ({fa_digits(archive.page_count)} صفحه)"
            try:
                async with self.m._heavy_upload_sem:
                    await self.m.notifier.send_document(
                        target_chat,
                        archive.filename,
                        archive.path,
                        caption,
                        content_type="application/zip",
                    )
            except Exception as exc:
                log.warning("send_document (archive) failed for %s: %s", record.id, redact_secrets(str(exc)))
                return web.json_response({"ok": False, "error": "ارسال به چت تلگرام ناموفق بود."}, status=502)
            return web.json_response({
                "ok": True,
                "filename": archive.filename,
                "page_count": archive.page_count,
                "sent_to_chat": True,
            })
        finally:
            archive.path.unlink(missing_ok=True)

    async def handle_import(self, request: web.Request) -> web.Response:
        """Import a JSON backup bundle of watches with deduplication, quota enforcement, and SSRF validation."""
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        try:
            data = await request.json()
            if not isinstance(data, dict):
                raise ValueError
        except Exception:
            return web.json_response({"ok": False, "error": "دادهٔ JSON معتبر نیست"}, status=400)

        payload_obj = data.get("bundle", data)
        if isinstance(data.get("raw"), str):
            try:
                payload_obj = json.loads(data["raw"].lstrip("\ufeff"))
            except ValueError:
                return web.json_response({"ok": False, "error": "متن JSON پشتیبان معتبر نیست"}, status=400)
        specs = payload_obj.get("watches") if isinstance(payload_obj, dict) else payload_obj
        if not isinstance(specs, list):
            return web.json_response({"ok": False, "error": "در فایل ارسالی فهرست سایتی پیدا نشد"}, status=400)
        if len(specs) > 200:
            return web.json_response({"ok": False, "error": "حداکثر ۲۰۰ سایت در هر بار درون‌ریزی مجاز است"}, status=400)

        records = self._list_scoped_records(uid, actor)
        known_ids = {r.id for r in records}
        known = {(r.spec.get("url"), r.spec.get("selector"), r.spec.get("item_selector")) for r in records}
        added, duplicates, invalid = 0, 0, 0
        errors: list[str] = []

        for raw_spec in specs:
            if not isinstance(raw_spec, dict) or not str(raw_spec.get("url") or "").strip():
                invalid += 1
                continue
            raw_url = str(raw_spec["url"]).strip()
            url = normalize_input_url(raw_url) or raw_url
            host = urlsplit(url).hostname or ""
            if not host or not await netguard.is_public_host(host):
                invalid += 1
                errors.append(f"آدرس داخلی/نامعتبر رد شد: {truncate(raw_url, 60)}")
                continue
            clean_spec = dict(raw_spec, url=url)
            if clean_spec.get("link"):
                link_url = str(clean_spec["link"]).strip()
                link_host = urlsplit(link_url).hostname or ""
                if not link_host or not await netguard.is_public_host(link_host):
                    invalid += 1
                    errors.append(f"لینک داخلی/نامعتبر رد شد: {truncate(link_url, 60)}")
                    continue
            dedup_sig = (url, clean_spec.get("selector"), clean_spec.get("item_selector"))
            if clean_spec.get("id") in known_ids or dedup_sig in known:
                duplicates += 1
                continue
            try:
                async with self.m._registry_lock:
                    if actor is not None:
                        enforce_watch_limits(
                            actor, clean_spec, is_new=True,
                            current_watch_count=self.m.store.count_watches(uid),
                            system_subpage_hard_cap=self.m.store.get_system_subpage_hard_cap(),
                        )
                        await validate_tenant_proxy(actor, clean_spec.get("proxy"))
                    owner_arg = None if self._use_legacy_scope(uid, actor) else uid
                    import_spec = self.m.registry.resolve_import_id(clean_spec, owner_id=owner_arg)
                    record = self.m.registry.add(import_spec, created_by=uid or "miniapp", owner_id=owner_arg)
                    await self.m.apply_watch(record.watch)
                    self.m.trigger(record.id)
            except (ConfigError, QuotaError) as exc:
                invalid += 1
                errors.append(str(exc))
                continue
            known_ids.add(record.id)
            known.add(dedup_sig)
            added += 1

        return web.json_response({
            "ok": True,
            "added": added,
            "duplicates": duplicates,
            "invalid": invalid,
            "errors": errors[:5],
        })

    def _get_scoped_challenge(self, token: str, uid: str, actor: TenantUser | None):
        ch = getattr(self.m, "challenge", None)
        if not ch:
            return None
        if self._use_legacy_scope(uid, actor):
            return ch.get(token)
        sess = ch.get(token, owner_id=uid)
        if sess is None and actor is not None and actor.is_superadmin:
            raw = ch.get(token)
            if raw is not None and not getattr(raw, "owner_id", ""):
                return raw
        return sess

    async def handle_challenge_frame(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        token = request.match_info["token"]
        sess = self._get_scoped_challenge(token, uid, actor)
        if sess is None or sess.frame_fn is None:
            return web.json_response({"ok": False, "error": "چالش منقضی یا بسته شده است"}, status=404)
        try:
            frame = await self.m.challenge.capture_frame(sess)
        except Exception as exc:
            log.warning("challenge capture_frame failed: %s", redact_secrets(str(exc)))
            return web.json_response({"ok": False, "error": "خطا در دریافت تصویر چالش."}, status=500)
        b64 = base64.b64encode(frame).decode("ascii")
        return web.json_response({
            "ok": True,
            "image_data_url": f"data:image/jpeg;base64,{b64}",
            "remaining": max(0, int(sess.expires_at - time.time())),
        })

    async def handle_challenge_action(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        token = request.match_info["token"]
        owner_filter = None if self._use_legacy_scope(uid, actor) else uid
        sess = self._get_scoped_challenge(token, uid, actor)
        if sess is None:
            return web.json_response({"ok": False, "error": "چالش منقضی شده است"}, status=404)
        try:
            data = await request.json()
            if not isinstance(data, dict):
                raise ValueError
        except Exception:
            return web.json_response({"ok": False, "error": "دادهٔ نامعتبر"}, status=400)
        act = data.get("action")
        if act == "click" and sess.click_fn:
            try:
                x = float(data.get("x", 640))
                y = float(data.get("y", 450))
            except (TypeError, ValueError):
                return web.json_response({"ok": False, "error": "مختصات نامعتبر"}, status=400)
            async with sess.solving_lock:
                await sess.click_fn(x, y)
            return web.json_response({"ok": True})
        if act == "turnstile":
            turnstile_fn = getattr(sess, "click_turnstile_fn", None)
            async with sess.solving_lock:
                if turnstile_fn is not None:
                    await turnstile_fn()
                elif sess.click_fn is not None:
                    await sess.click_fn(255.0, 290.0)
            return web.json_response({"ok": True})
        if act == "type" and sess.type_fn:
            async with sess.solving_lock:
                await sess.type_fn(str(data.get("text", ""))[:500])
            return web.json_response({"ok": True})
        if act == "key" and getattr(sess, "key_fn", None):
            key_name = str(data.get("key", "Enter"))[:30]
            async with sess.solving_lock:
                await sess.key_fn(key_name)
            return web.json_response({"ok": True})
        if act == "done":
            if not data.get("force"):
                html_fn = getattr(sess, "html_fn", None)
                if callable(html_fn):
                    try:
                        html = await html_fn()
                    except Exception:
                        html = ""
                    hint = detect_block(html, 200) if html else None
                    if hint:
                        return web.json_response({
                            "ok": False,
                            "still_blocked": True,
                            "hint": hint,
                            "error": f"صفحه هنوز شبیه چالش ({hint}) است؛ اگر مطمئنید حل شده دوباره «✅ حل شد» را بزنید.",
                        }, status=409)
            await self.m.challenge.complete(token)
            return web.json_response({"ok": True, "completed": True})
        if act == "cancel":
            await self.m.challenge.cancel(token, owner_id=owner_filter)
            return web.json_response({"ok": True, "cancelled": True})
        return web.json_response({"ok": False, "error": "عملیات نامعتبر"}, status=400)

    # ------------------------------------------------------------------ Multi-tenant Account, Channels & Superadmin APIs

    async def handle_redeem_invite(self, request: web.Request) -> web.Response:
        """Allow a pending user to redeem an invite code and activate immediately."""
        uid, actor, err = self._resolve_actor(request, allow_register=True)
        if err is not None:
            return err
        if actor is None or not uid or uid == "local":
            return web.json_response({"ok": False, "error": "نیازی به کد دعوت نیست"}, status=400)
        if actor.status == "suspended":
            return web.json_response({"ok": False, "error": "حساب شما معلق شده است"}, status=403)
        client_ip = self._client_ip(request)
        if (not self._invite_limiter.check(f"invite:uid:{uid}", 10, 600.0)
                or not self._invite_limiter.check(f"invite:ip:{client_ip}", 10, 600.0)):
            return web.json_response(
                {"ok": False, "error": "تعداد تلاش‌های کد دعوت بیش از حد مجاز است؛ کمی بعد امتحان کنید."},
                status=429,
            )
        try:
            data = await request.json()
            code = str((data or {}).get("code") or "").strip()
        except Exception:
            code = ""
        if not code:
            return web.json_response({"ok": False, "error": "کد دعوت را وارد کنید"}, status=400)
        try:
            _, updated = self.m.store.redeem_invite_for_user(code, uid)
        except ValueError as exc:
            return web.json_response({"ok": False, "error": str(exc)}, status=400)
        return web.json_response({
            "ok": True,
            "account": self._serialize_account(uid, TenantUser.from_row(updated), self.m.store.count_watches(uid)),
        })

    async def handle_channels_list(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        channels = [] if self._use_legacy_scope(uid, actor) else self.m.store.list_user_channels(uid)
        return web.json_response({"ok": True, "channels": channels})

    async def handle_channels_add(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        if not uid or not uid.isdigit():
            return web.json_response({"ok": False, "error": "اتصال کانال در حالت محلی پشتیبانی نمی‌شود"}, status=400)
        try:
            data = await request.json()
            raw_chat = str((data or {}).get("chat_id") or (data or {}).get("channel") or "").strip()
        except Exception:
            raw_chat = ""
        if not raw_chat:
            return web.json_response({"ok": False, "error": "شناسه یا @username کانال را وارد کنید"}, status=400)
        tg = getattr(self.m, "bot", None).tg if getattr(self.m, "bot", None) else self.m.notifier
        if not hasattr(tg, "call"):
            return web.json_response({"ok": False, "error": "ارتباط با Bot API تلگرام در این حالت فعال نیست"}, status=400)
        try:
            ch = await verify_and_bind_channel(tg, self.m.store, owner_id=uid, chat_id=raw_chat)
        except ChannelVerificationError as exc:
            return web.json_response({"ok": False, "error": str(exc)}, status=400)
        return web.json_response({"ok": True, "channel": ch})

    async def handle_channel_test(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        try:
            cid = int(request.match_info["id"])
        except (KeyError, TypeError, ValueError):
            return web.json_response({"ok": False, "error": "شناسهٔ کانال نامعتبر"}, status=400)
        ch = next((c for c in self.m.store.list_user_channels(uid) if int(c["id"]) == cid), None)
        if ch is None:
            return web.json_response({"ok": False, "error": "کانال یافت نشد"}, status=404)
        if not hasattr(self.m.notifier, "send_text"):
            return web.json_response({"ok": False, "error": "ارسال پیام تلگرام در این حالت فعال نیست"}, status=400)
        try:
            await self.m.notifier.send_text(
                ch["chat_id"], "🧪 <b>پیام تست از مینی‌اپ مانیتور</b>\nاتصال این کانال برقرار و سالم است ✅"
            )
        except Exception as exc:
            self.m.store.mark_channel_error(ch["chat_id"], redact_secrets(str(exc)))
            log.warning("channel test failed for %s: %s", ch["chat_id"], redact_secrets(str(exc)))
            return web.json_response({"ok": False, "error": "ارسال پیام تست به کانال ناموفق بود."}, status=502)
        return web.json_response({"ok": True})

    async def handle_channel_toggle(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        try:
            cid = int(request.match_info["id"])
        except (KeyError, TypeError, ValueError):
            return web.json_response({"ok": False, "error": "شناسهٔ کانال نامعتبر"}, status=400)
        ch = next((c for c in self.m.store.list_user_channels(uid) if int(c["id"]) == cid), None)
        if ch is None:
            return web.json_response({"ok": False, "error": "کانال یافت نشد"}, status=404)
        new_state = not bool(ch["enabled"])
        self.m.store.toggle_user_channel(uid, cid, new_state)
        return web.json_response({"ok": True, "enabled": new_state})

    async def handle_channel_delete(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        try:
            cid = int(request.match_info["id"])
        except (KeyError, TypeError, ValueError):
            return web.json_response({"ok": False, "error": "شناسهٔ کانال نامعتبر"}, status=400)
        ch = next((c for c in self.m.store.list_user_channels(uid) if int(c["id"]) == cid), None)
        if ch is None:
            return web.json_response({"ok": False, "error": "کانال یافت نشد"}, status=404)
        chat_id_str = str(ch["chat_id"])
        self.m.store.remove_user_channel(uid, cid)
        # Clear target_chat_id on any of this user's watches that pointed to the removed channel
        for rec in self.m.registry.records(owner_id=uid):
            if rec.target_chat_id == chat_id_str:
                self.m.registry.update(rec.key, rec.spec, owner_id=uid, target_chat_id="")
        return web.json_response({"ok": True})

    async def handle_admin_overview(self, request: web.Request) -> web.Response:
        _, err = self._require_superadmin(request)
        if err is not None:
            return err
        store = self.m.store
        bot_username = getattr(getattr(self.m, "bot", None), "username", "") or ""

        def _build_overview_payload() -> dict:
            sys_cap = store.get_system_subpage_hard_cap()
            users_raw = store.list_users()
            users = []
            for u in users_raw:
                uid_s = str(u["user_id"])
                tu = TenantUser.from_row(u)
                lim = tu.effective_limits()
                users.append({
                    "user_id": uid_s,
                    "username": tu.username,
                    "name": tu.name,
                    "role": tu.role,
                    "plan": tu.plan,
                    "status": tu.status,
                    "watch_count": store.count_watches(uid_s),
                    "channel_count": len(store.list_user_channels(uid_s)),
                    "created_human": fa_datetime(u["created"], self.m.tz) if u["created"] else "—",
                    "overrides": {
                        "max_watches": tu.max_watches,
                        "max_subpages": tu.max_subpages,
                        "min_interval": tu.min_interval,
                        "allow_browser": tu.allow_browser,
                        "allow_proxy": tu.allow_proxy,
                        "allow_ai": tu.allow_ai,
                    },
                    "effective": {
                        "max_watches": lim.max_watches,
                        "max_subpages": lim.max_subpages,
                        "effective_subpage_cap": effective_subpage_cap(tu, sys_cap),
                        "min_interval": lim.min_interval,
                        "allow_browser": lim.allow_browser,
                        "allow_proxy": lim.allow_proxy,
                        "allow_ai": lim.allow_ai,
                    },
                })
            all_records = self.m.registry.records(all_owners=True)
            invites = store.list_invite_codes()[:30]
            return {
                "ok": True,
                "registration_mode": store.get_setting("registration_mode", DEFAULT_SIGNUP_MODE),
                "system_max_subpages_hard_cap": sys_cap,
                "bot_username": bot_username,
                "stats": {
                    "users_total": len(users),
                    "users_active": sum(1 for u in users if u["status"] == "active"),
                    "users_pending": sum(1 for u in users if u["status"] == "pending"),
                    "users_suspended": sum(1 for u in users if u["status"] == "suspended"),
                    "watches_total": len(all_records),
                    "watches_enabled": sum(1 for r in all_records if r.watch and r.watch.enabled),
                    "pending_outbox": store.pending_count(),
                },
                "users": users,
                "invites": invites,
            }

        return web.json_response(await asyncio.to_thread(_build_overview_payload))

    async def handle_admin_settings(self, request: web.Request) -> web.Response:
        _, err = self._require_superadmin(request)
        if err is not None:
            return err
        try:
            data = await request.json()
            if not isinstance(data, dict):
                raise ValueError
        except Exception:
            return web.json_response({"ok": False, "error": "دادهٔ نامعتبر"}, status=400)
        if "system_max_subpages_hard_cap" in data:
            raw_cap = data.get("system_max_subpages_hard_cap")
            try:
                cap_i = int(raw_cap)
                if cap_i < 0 or cap_i > MAX_SYSTEM_SUBPAGE_HARD_CAP:
                    raise ValueError
            except (TypeError, ValueError):
                return web.json_response(
                    {"ok": False, "error": f"سقف ایمنی زیرصفحه باید عددی بین ۰ تا {MAX_SYSTEM_SUBPAGE_HARD_CAP} باشد"},
                    status=400,
                )
            self.m.store.set_system_subpage_hard_cap(cap_i)
        if "registration_mode" in data:
            mode = str(data.get("registration_mode") or "").strip().lower()
            if mode not in ("approval", "open"):
                return web.json_response({"ok": False, "error": "حالت ثبت‌نام نامعتبر است (approval یا open)"}, status=400)
            self.m.store.set_setting("registration_mode", mode)
        return web.json_response({
            "ok": True,
            "system_max_subpages_hard_cap": self.m.store.get_system_subpage_hard_cap(),
            "registration_mode": self.m.store.get_setting("registration_mode", DEFAULT_SIGNUP_MODE),
        })

    async def handle_admin_registration_mode(self, request: web.Request) -> web.Response:
        _, err = self._require_superadmin(request)
        if err is not None:
            return err
        try:
            data = await request.json()
            mode = str((data or {}).get("mode") or "").strip().lower()
        except Exception:
            mode = ""
        if mode not in ("approval", "open"):
            return web.json_response({"ok": False, "error": "حالت ثبت‌نام نامعتبر است (approval یا open)"}, status=400)
        self.m.store.set_setting("registration_mode", mode)
        return web.json_response({"ok": True, "registration_mode": mode})

    async def handle_admin_update_user(self, request: web.Request) -> web.Response:
        actor_uid, err = self._require_superadmin(request)
        if err is not None:
            return err
        target_uid = str(request.match_info.get("uid") or "").strip()
        row = self.m.store.get_user(target_uid)
        if row is None:
            return web.json_response({"ok": False, "error": "کاربر یافت نشد"}, status=404)
        try:
            data = await request.json()
            if not isinstance(data, dict):
                raise ValueError
        except Exception:
            return web.json_response({"ok": False, "error": "دادهٔ نامعتبر"}, status=400)
        fields: dict = {}
        new_status = str(data.get("status") or "").strip().lower()
        if new_status:
            if new_status not in ("active", "pending", "suspended"):
                return web.json_response({"ok": False, "error": "وضعیت کاربر نامعتبر است"}, status=400)
            if target_uid == actor_uid and new_status == "suspended":
                return web.json_response({"ok": False, "error": "نمی‌توانید حساب سوپرادمین خودتان را معلق کنید"}, status=400)
            fields["status"] = new_status
        new_plan = str(data.get("plan") or "").strip().lower()
        if new_plan:
            if new_plan not in ("free", "pro", "superadmin"):
                return web.json_response({"ok": False, "error": "پلن نامعتبر است"}, status=400)
            fields["plan"] = new_plan
        reset_overrides = bool(data.get("reset_overrides"))
        if not reset_overrides:
            for int_k, lo, hi, label in (
                ("max_watches", 0, 10000, "سقف تعداد سایت"),
                ("min_interval", 15, 86400, "حداقل بازهٔ بررسی"),
                ("max_subpages", 0, MAX_SYSTEM_SUBPAGE_HARD_CAP, "سقف زیرصفحه"),
            ):
                if int_k in data:
                    raw_v = data[int_k]
                    if raw_v is None or str(raw_v).strip() == "":
                        fields[int_k] = None
                    else:
                        try:
                            val_i = int(raw_v)
                            if val_i < lo or val_i > hi:
                                raise ValueError
                        except (TypeError, ValueError):
                            return web.json_response(
                                {"ok": False, "error": f"{label} باید عددی بین {lo} تا {hi} باشد"},
                                status=400,
                            )
                        fields[int_k] = val_i
            for bool_k in ("allow_browser", "allow_proxy", "allow_ai"):
                if bool_k in data:
                    fields[bool_k] = None if data[bool_k] is None else bool(data[bool_k])
        prev_status = str(row["status"] or "")
        updated = self.m.store.update_user(target_uid, reset_overrides=reset_overrides, **fields)
        if prev_status != "active" and fields.get("status") == "active" and hasattr(self.m.notifier, "send_text"):
            plan_label = str((updated["plan"] if updated else "free") or "free").capitalize()
            try:
                await self.m.notifier.send_text(
                    target_uid,
                    f"🎉 <b>حساب شما روی پلن {plan_label} تأیید و فعال شد!</b>\n"
                    "اکنون می‌توانید وارد مینی‌اپ یا ربات (/panel) شوید.",
                )
            except Exception as exc:
                log.debug("failed to notify approved user %s via miniapp: %s", target_uid, exc)
        tu = TenantUser.from_row(updated)
        lim = tu.effective_limits()
        sys_cap = self.m.store.get_system_subpage_hard_cap()
        return web.json_response({
            "ok": True,
            "user": {
                "user_id": target_uid,
                "role": tu.role,
                "plan": tu.plan,
                "status": tu.status,
                "overrides": {
                    "max_watches": tu.max_watches,
                    "max_subpages": tu.max_subpages,
                    "min_interval": tu.min_interval,
                    "allow_browser": tu.allow_browser,
                    "allow_proxy": tu.allow_proxy,
                    "allow_ai": tu.allow_ai,
                },
                "effective": {
                    "max_watches": lim.max_watches,
                    "max_subpages": lim.max_subpages,
                    "effective_subpage_cap": effective_subpage_cap(tu, sys_cap),
                    "min_interval": lim.min_interval,
                    "allow_browser": lim.allow_browser,
                    "allow_proxy": lim.allow_proxy,
                    "allow_ai": lim.allow_ai,
                },
            },
        })

    async def handle_admin_create_invite(self, request: web.Request) -> web.Response:
        actor_uid, err = self._require_superadmin(request)
        if err is not None:
            return err
        try:
            data = await request.json()
            if not isinstance(data, dict):
                data = {}
        except Exception:
            data = {}
        plan = str(data.get("plan") or "free").strip().lower()
        if plan not in ("free", "pro"):
            plan = "free"
        try:
            max_uses = max(1, min(1000, int(data.get("max_uses") or 1)))
        except (TypeError, ValueError):
            max_uses = 1
        code = generate_invite_code()
        inv = self.m.store.create_invite_code(code, plan=plan, max_uses=max_uses, created_by=actor_uid)
        bot_username = getattr(getattr(self.m, "bot", None), "username", "") or ""
        link = f"https://t.me/{bot_username}?start={code}" if bot_username else ""
        return web.json_response({"ok": True, "invite": inv, "link": link})

    # ------------------------------------------------------------------ Per-User Gemini AI BYOK APIs

    def _serialize_ai_config(self, uid: str, actor: TenantUser | None) -> dict:
        allow_ai = True if actor is None else actor.effective_limits().allow_ai
        cfg = self.m.store.get_user_ai_config(uid, miniapp_secret(self.m.store))
        return {
            "allow_ai": allow_ai,
            "has_api_key": bool(cfg.api_key),
            "api_key_masked": mask_api_key(cfg.api_key) if cfg.api_key else "",
            "model": cfg.model,
            "model_presets": list(ALLOWED_MODEL_PRESETS),
            "language": cfg.language,
            "style": cfg.style,
            "custom_prompt": cfg.custom_prompt,
            "auto_curate_enabled": cfg.auto_curate_enabled,
        }

    async def handle_ai_config_get(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        return web.json_response({"ok": True, "ai": self._serialize_ai_config(uid, actor)})

    async def handle_ai_config_set(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        if actor is not None and not actor.effective_limits().allow_ai:
            return web.json_response({"ok": False, "error": "دسترسی به هوش مصنوعی برای حساب شما غیرفعال است"}, status=403)
        try:
            data = await request.json()
            if not isinstance(data, dict):
                raise ValueError
        except Exception:
            return web.json_response({"ok": False, "error": "دادهٔ نامعتبر"}, status=400)
        raw_key = data.get("api_key")
        api_key = str(raw_key).strip() if raw_key is not None else None
        clear_key = bool(data.get("clear_api_key"))
        try:
            self.m.store.save_user_ai_config(
                uid,
                miniapp_secret(self.m.store),
                api_key=(api_key if api_key else None),
                clear_api_key=clear_key,
                model=(str(data["model"]) if "model" in data and data["model"] is not None else None),
                language=(str(data["language"]) if "language" in data and data["language"] is not None else None),
                style=(str(data["style"]) if "style" in data and data["style"] is not None else None),
                custom_prompt=(str(data["custom_prompt"]) if "custom_prompt" in data and data["custom_prompt"] is not None else None),
                auto_curate_enabled=(bool(data["auto_curate_enabled"]) if "auto_curate_enabled" in data else None),
            )
        except ValueError as exc:
            return web.json_response({"ok": False, "error": str(exc)}, status=400)
        return web.json_response({"ok": True, "ai": self._serialize_ai_config(uid, actor)})

    async def handle_ai_models(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        rl_err = self._check_heavy_rate_limit(request, uid)
        if rl_err is not None:
            return rl_err
        if actor is not None and not actor.effective_limits().allow_ai:
            return web.json_response({"ok": False, "error": "دسترسی به هوش مصنوعی برای حساب شما غیرفعال است"}, status=403)
        try:
            data = await request.json()
            if not isinstance(data, dict):
                data = {}
        except Exception:
            data = {}
        stored = self.m.store.get_user_ai_config(uid, miniapp_secret(self.m.store))
        raw_key = str(data.get("api_key") or "").strip() or stored.api_key
        current_model = stored.model or DEFAULT_GEMINI_MODEL
        if not raw_key:
            return web.json_response(
                {"ok": False, "models": [], "current_model": current_model, "error": "ابتدا کلید Gemini API را وارد یا ذخیره کنید"},
                status=400,
            )
        http_sess = getattr(getattr(self.m, "http", None), "_session", None)
        res = await list_available_models(http_sess, raw_key)
        if not res.ok:
            status_code = 401 if res.error_code == "auth" else (429 if res.error_code == "quota" else 400)
            return web.json_response(
                {
                    "ok": False,
                    "models": [],
                    "current_model": current_model,
                    "error": res.error,
                    "error_code": res.error_code,
                },
                status=status_code,
            )
        return web.json_response({
            "ok": True,
            "models": res.models,
            "current_model": current_model,
            "elapsed_s": res.elapsed_s,
        })

    async def handle_ai_test(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        rl_err = self._check_heavy_rate_limit(request, uid)
        if rl_err is not None:
            return rl_err
        if actor is not None and not actor.effective_limits().allow_ai:
            return web.json_response({"ok": False, "error": "دسترسی به هوش مصنوعی برای حساب شما غیرفعال است"}, status=403)
        try:
            data = await request.json()
            if not isinstance(data, dict):
                data = {}
        except Exception:
            data = {}
        stored = self.m.store.get_user_ai_config(uid, miniapp_secret(self.m.store))
        raw_key = str(data.get("api_key") or "").strip() or stored.api_key
        if not raw_key:
            return web.json_response({"ok": False, "error": "ابتدا کلید Gemini API را وارد یا ذخیره کنید"}, status=400)
        raw_model = str(data.get("model") or "").strip() or stored.model or DEFAULT_GEMINI_MODEL
        try:
            model = validate_model_name(raw_model)
        except ValueError as exc:
            return web.json_response({"ok": False, "error": str(exc)}, status=400)
        http_sess = getattr(getattr(self.m, "http", None), "_session", None)
        res = await test_api_key(http_sess, raw_key, model=model)
        if not res.ok:
            status_code = 401 if res.error_code == "auth" else (429 if res.error_code == "quota" else 400)
            body = {"ok": False, "error": res.error, "error_code": res.error_code}
            if res.available_models:
                body["available_models"] = res.available_models
            return web.json_response(body, status=status_code)
        return web.json_response({
            "ok": True,
            "model": res.model,
            "elapsed_s": res.elapsed_s,
            "message": f"✅ اتصال به Gemini ({res.model}) برقرار است ({res.elapsed_s} ثانیه)",
        })

    def _serialize_ai_analysis(self, row: dict, uid: str, *, cached: bool = False) -> dict:
        aid = int(row["id"])
        secret = miniapp_secret(self.m.store)
        tok_html = make_download_token(secret, uid or "local", f"ai_analysis:{aid}:html")
        tok_md = make_download_token(secret, uid or "local", f"ai_analysis:{aid}:md")
        meta = row.get("meta") if isinstance(row.get("meta"), dict) else {}
        return {
            "id": aid,
            "source_kind": row.get("source_kind", ""),
            "source_id": row.get("source_id", ""),
            "title": row.get("title", ""),
            "model": row.get("model", ""),
            "markdown": row.get("markdown", ""),
            "html_preview": row.get("telegram_html", ""),
            "truncated": bool(row.get("truncated")),
            "cached": bool(cached),
            "created": row.get("created", 0.0),
            "created_human": fa_datetime(row["created"], self.m.tz) if row.get("created") else "—",
            "pages_included": int(meta.get("pages_included", 0) or 0),
            "pages_total": int(meta.get("pages_total", 0) or 0),
            "download_html_url": f"/api/app/ai/analyses/{aid}/download?format=html&t={tok_html}",
            "download_md_url": f"/api/app/ai/analyses/{aid}/download?format=md&t={tok_md}",
            "filename_html": f"ai-report-{aid}.html",
            "filename_md": f"ai-report-{aid}.md",
        }

    def _require_ai_ready(self, uid: str, actor: TenantUser | None):
        if actor is not None and not actor.effective_limits().allow_ai:
            return None, web.json_response({"ok": False, "error": "دسترسی به هوش مصنوعی برای حساب شما غیرفعال است"}, status=403)
        cfg = self.m.store.get_user_ai_config(uid, miniapp_secret(self.m.store))
        if not cfg.api_key:
            return None, web.json_response(
                {"ok": False, "error": "ابتدا کلید Gemini API شخصی خود را در بخش «⚙️ تنظیمات کلی ← 🤖 هوش مصنوعی» ثبت کنید."},
                status=400,
            )
        return cfg, None

    async def handle_ai_analyze_event(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        rl_err = self._check_heavy_rate_limit(request, uid)
        if rl_err is not None:
            return rl_err
        cfg, ai_err = self._require_ai_ready(uid, actor)
        if ai_err is not None:
            return ai_err
        try:
            event_id = int(request.match_info["event_id"])
        except (KeyError, TypeError, ValueError):
            return web.json_response({"ok": False, "error": "شناسهٔ رویداد نامعتبر است"}, status=400)
        owner_filter = None if self._use_legacy_scope(uid, actor) else uid
        row = self.m.store.get_event(event_id, owner_id=owner_filter)
        if row is None:
            return web.json_response({"ok": False, "error": "رویداد یافت نشد"}, status=404)
        try:
            data = await request.json()
            if not isinstance(data, dict):
                data = {}
        except Exception:
            data = {}
        force_refresh = bool(data.get("force_refresh"))
        rec = self.m.registry.get(watch_id=row["watch_id"], all_owners=True)
        eff_cfg = resolve_watch_ai_config(cfg, rec.watch if rec is not None else None)
        fp = ai_config_fingerprint(eff_cfg, f"ev:{event_id}")
        if not force_refresh:
            cached = self.m.store.get_latest_ai_analysis(uid, "event", str(event_id), fingerprint=fp)
            if cached is not None:
                return web.json_response({"ok": True, "analysis": self._serialize_ai_analysis(cached, uid, cached=True)})
        w_label = rec.label if rec is not None else str(row["watch_id"] or "")
        w_url = (rec.watch.page_url if (rec and rec.watch) else "") or str(row["url"] or "")
        http_sess = getattr(getattr(self.m, "http", None), "_session", None)
        res = await analyze_event(http_sess, eff_cfg, event=row, watch_label=w_label, watch_url=w_url)
        if not res.ok:
            st = 401 if res.error_code == "auth" else (429 if res.error_code == "quota" else 502)
            return web.json_response({"ok": False, "error": res.error, "error_code": res.error_code}, status=st)
        title = f"تحلیل رویداد #{event_id} — {w_label}"
        saved = self.m.store.save_ai_analysis(
            uid, "event", str(event_id),
            fingerprint=fp, title=title, model=res.model,
            markdown=res.markdown, telegram_html=res.telegram_html,
            truncated=res.truncated,
            meta={"watch_id": str(row["watch_id"] or ""), "watch_label": w_label, "url": w_url},
        )
        return web.json_response({"ok": True, "analysis": self._serialize_ai_analysis(saved, uid, cached=False)})

    async def handle_ai_analyze_site(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        rl_err = self._check_heavy_rate_limit(request, uid)
        if rl_err is not None:
            return rl_err
        cfg, ai_err = self._require_ai_ready(uid, actor)
        if ai_err is not None:
            return ai_err
        key = self._parse_key(request)
        if key is None:
            return web.json_response({"ok": False, "error": "کلید سایت نامعتبر است"}, status=400)
        record = self._get_scoped_record(key, uid, actor)
        if record is None or record.watch is None:
            return web.json_response({"ok": False, "error": "سایت یافت نشد"}, status=404)
        try:
            data = await request.json()
            if not isinstance(data, dict):
                data = {}
        except Exception:
            data = {}
        force_refresh = bool(data.get("force_refresh"))
        eff_cfg = resolve_watch_ai_config(cfg, record.watch)
        def _load_site_ai_state():
            ws_local = self.m.store.watch_state(record.id)
            tp_local = int(self.m.store.page_counts().get(record.id, 0) or 0)
            sig = f"site:{record.id}:{ws_local.get('last_ok') or 0}:{ws_local.get('last_crawl') or 0}:{tp_local}"
            fp_local = ai_config_fingerprint(eff_cfg, sig)
            cached_local = None if force_refresh else self.m.store.get_latest_ai_analysis(
                uid, "site", record.id, fingerprint=fp_local
            )
            return tp_local, fp_local, cached_local

        total_pages, fp, cached = await asyncio.to_thread(_load_site_ai_state)
        if cached is not None:
            return web.json_response({"ok": True, "analysis": self._serialize_ai_analysis(cached, uid, cached=True)})
        owner_filter = None if self._use_legacy_scope(uid, actor) else uid
        latest_events, pages_list = await asyncio.to_thread(
            lambda: (
                self.m.store.recent_events(watch_id=record.id, limit=5, owner_id=owner_filter),
                list(self.m.store.iter_pages_for_ai(record.id, primary_url=record.watch.url)),
            )
        )
        http_sess = getattr(getattr(self.m, "http", None), "_session", None)
        res = await analyze_site_snapshot(
            http_sess, eff_cfg,
            watch=record.watch,
            pages_iter=pages_list,
            latest_events=latest_events,
            total_pages=total_pages,
        )
        if not res.ok:
            st = 422 if res.error_code == "empty" else (401 if res.error_code == "auth" else (429 if res.error_code == "quota" else 502))
            return web.json_response({"ok": False, "error": res.error, "error_code": res.error_code}, status=st)
        title = f"گزارش جامع AI — {record.label}"
        saved = self.m.store.save_ai_analysis(
            uid, "site", record.id,
            fingerprint=fp, title=title, model=res.model,
            markdown=res.markdown, telegram_html=res.telegram_html,
            truncated=res.truncated,
            meta={
                "watch_id": record.id,
                "watch_label": record.label,
                "url": record.watch.page_url,
                "pages_included": res.pages_included,
                "pages_total": res.pages_total,
            },
        )
        return web.json_response({"ok": True, "analysis": self._serialize_ai_analysis(saved, uid, cached=False)})

    def _render_ai_download_bytes(self, row: dict, fmt: str) -> tuple[str, str, bytes]:
        aid = int(row["id"])
        if fmt == "md":
            header = f"# {row.get('title') or 'گزارش هوشمند AI'}\n\n"
            text = header + str(row.get("markdown") or "")
            return f"ai-report-{aid}.md", "text/markdown; charset=utf-8", text.encode("utf-8")
        meta = row.get("meta") if isinstance(row.get("meta"), dict) else {}
        doc = render_ai_html_document(
            row.get("title") or "گزارش هوشمند AI",
            row.get("markdown") or "",
            meta={
                "مدل": row.get("model") or "",
                "زمان": fa_datetime(row["created"], self.m.tz) if row.get("created") else "",
                "آدرس": str(meta.get("url") or ""),
            },
        )
        return f"ai-report-{aid}.html", "text/html; charset=utf-8", doc.encode("utf-8")

    async def handle_ai_analysis_download(self, request: web.Request) -> web.Response:
        try:
            aid = int(request.match_info["id"])
        except (KeyError, TypeError, ValueError):
            return web.json_response({"ok": False, "error": "شناسهٔ تحلیل نامعتبر است"}, status=400)
        fmt = str(request.query.get("format") or "html").strip().lower()
        if fmt not in ("html", "md"):
            fmt = "html"
        tok = (request.query.get("t") or "").strip()
        tok_uid = verify_download_token(tok, miniapp_secret(self.m.store), f"ai_analysis:{aid}:{fmt}") if tok else None
        if not tok_uid:
            return web.json_response({"ok": False, "error": "لینک دانلود نامعتبر یا منقضی شده است"}, status=403)
        row = self.m.store.get_ai_analysis(aid, owner_id=tok_uid)
        if row is None:
            return web.json_response({"ok": False, "error": "تحلیل یافت نشد"}, status=404)
        filename, ctype, data = self._render_ai_download_bytes(row, fmt)
        headers = {
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "private, no-store",
            "X-Content-Type-Options": "nosniff",
        }
        if fmt == "html":
            headers["Content-Security-Policy"] = "sandbox"
        return web.Response(body=data, content_type=ctype.split(";")[0], charset="utf-8", headers=headers)

    async def handle_ai_analysis_send_file(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        try:
            aid = int(request.match_info["id"])
        except (KeyError, TypeError, ValueError):
            return web.json_response({"ok": False, "error": "شناسهٔ تحلیل نامعتبر است"}, status=400)
        row = self.m.store.get_ai_analysis(aid, owner_id=uid)
        if row is None:
            return web.json_response({"ok": False, "error": "تحلیل یافت نشد"}, status=404)
        try:
            data = await request.json()
            fmt = str((data or {}).get("format") or "html").strip().lower()
        except Exception:
            fmt = "html"
        if fmt not in ("html", "md"):
            fmt = "html"
        if not hasattr(self.m.notifier, "send_document"):
            return web.json_response({"ok": False, "error": "ارسال فایل در چت تلگرام در این حالت فعال نیست"}, status=400)
        target_chat = uid if (uid and uid != "local") else ((self.m._backup_targets() or [None])[0])
        if not target_chat:
            return web.json_response({"ok": False, "error": "چت مقصد مشخص نیست"}, status=400)
        filename, _, raw_bytes = self._render_ai_download_bytes(row, fmt)
        try:
            await self.m.notifier.send_document(
                target_chat, filename, raw_bytes,
                caption=f"✨ <b>{esc(truncate(row.get('title') or 'گزارش AI', 180))}</b>",
            )
        except Exception as exc:
            log.warning("send_document (ai) failed for %s: %s", aid, redact_secrets(str(exc)))
            return web.json_response({"ok": False, "error": "ارسال فایل ناموفق بود."}, status=502)
        return web.json_response({"ok": True, "filename": filename})

    async def handle_ai_analysis_publish(self, request: web.Request) -> web.Response:
        uid, actor, err = self._require_active_actor(request)
        if err is not None:
            return err
        try:
            aid = int(request.match_info["id"])
        except (KeyError, TypeError, ValueError):
            return web.json_response({"ok": False, "error": "شناسهٔ تحلیل نامعتبر است"}, status=400)
        row = self.m.store.get_ai_analysis(aid, owner_id=uid)
        if row is None:
            return web.json_response({"ok": False, "error": "تحلیل یافت نشد"}, status=404)
        try:
            data = await request.json()
            target = str((data or {}).get("target") or "self").strip()
        except Exception:
            target = "self"
        if target == "self":
            dest_chat = uid if (uid and uid != "local") else ((self.m._backup_targets() or [None])[0])
            if not dest_chat:
                return web.json_response({"ok": False, "error": "چت خصوصی مقصد مشخص نیست"}, status=400)
        else:
            ch = self.m.store.get_channel_by_chat_id(target)
            if ch is None or str(ch["owner_id"]) != uid or not bool(ch["enabled"]):
                return web.json_response({"ok": False, "error": "کانال مقصد معتبر یا متعلق به حساب شما نیست"}, status=403)
            dest_chat = str(ch["chat_id"])
        if not hasattr(self.m.notifier, "send_text"):
            return web.json_response({"ok": False, "error": "ارسال پیام تلگرام در این حالت فعال نیست"}, status=400)
        header_line = f"✨ <b>{esc(row.get('title') or 'گزارش هوشمند AI')}</b>\n\n"
        full_html = header_line + str(row.get("telegram_html") or esc(row.get("markdown") or ""))
        chunks = chunk_telegram_html(full_html, limit=3900)
        sent_chunks = 0
        for ch_text in chunks:
            try:
                await self.m.notifier.send_text(dest_chat, ch_text)
                sent_chunks += 1
            except Exception as exc:
                msg = str(exc)
                if "403" in msg or "Forbidden" in msg:
                    return web.json_response(
                        {"ok": False, "error": "ربات مجوز ارسال پیام در این کانال/گروه را ندارد (خطای ۴۰۳)."},
                        status=403,
                    )
                if "parse entities" in msg.lower() or "400" in msg:
                    plain = re.sub(r"<[^>]+>", "", ch_text)
                    try:
                        await self.m.notifier.send_text(dest_chat, plain, parse_mode=None)
                        sent_chunks += 1
                        continue
                    except Exception as exc2:
                        log.warning("send_text (ai publish plain) failed for %s: %s", dest_chat, redact_secrets(str(exc2)))
                        return web.json_response({"ok": False, "error": "ارسال به کانال ناموفق بود."}, status=502)
                log.warning("send_text (ai publish) failed for %s: %s", dest_chat, redact_secrets(str(exc)))
                return web.json_response({"ok": False, "error": "ارسال به کانال ناموفق بود."}, status=502)
        return web.json_response({"ok": True, "chunks_sent": sent_chunks, "target": dest_chat})


# The page itself (HTML, CSS and JavaScript) lives in miniapp_ui.py.
