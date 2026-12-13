"""Delivering reports: Telegram Bot API, or the console when no bot is configured (dry-run)."""

from __future__ import annotations

import asyncio
import hashlib
import html
import json
import logging
import os
import re
import time
from contextlib import ExitStack
from pathlib import Path

import aiohttp

from .report import render_document
from .util import first_line, truncate

log = logging.getLogger("webmonitor")

TEXT_LIMIT = 3900       # Telegram allows 4096 chars after entity parsing; keep headroom
MAX_MESSAGES = 4        # per event; the rest goes into the attached full report
CAPTION = "📎 گزارش کامل (فایل HTML — در مرورگر باز کنید)"


class NotifyError(Exception):
    def __init__(self, message: str, retry_after: float | None = None):
        super().__init__(message)
        self.retry_after = retry_after


class TelegramApiError(NotifyError):
    def __init__(self, code: int, description: str):
        super().__init__(f"Telegram API error {code}: {description}")
        self.code = code
        self.description = description


_MARKUP_ERROR = re.compile(r"button|reply.?markup|keyboard", re.I)
_A_RE = re.compile(r'<a href="([^"]*)">(.*?)</a>', re.S)
_S_RE = re.compile(r"<s>(.*?)</s>", re.S)
_INS_RE = re.compile(r"<b><u>(.*?)</u></b>", re.S)
_TAG_RE = re.compile(r"<[^>]+>")
_TG_HTML_TAG_RE = re.compile(r"<(/?)(b|i|u|s|code|pre|a|blockquote)(?:\s+[^>]*)?>", re.I)


def ensure_balanced_telegram_html(text: str) -> str:
    """Guarantee every Telegram HTML tag in a standard message chunk is balanced.

    Closes any unclosed tags in LIFO order; falls back to escaped plain text if tags are mismatched.
    """
    raw = str(text or "")
    if "<" not in raw:
        return raw
    stack: list[str] = []
    for m in _TG_HTML_TAG_RE.finditer(raw):
        closing = bool(m.group(1))
        tag = m.group(2).lower()
        if not closing:
            stack.append(tag)
        else:
            if not stack or stack[-1] != tag:
                return html.escape(html_to_text(raw), quote=False)
            stack.pop()
    if not stack:
        return raw
    return raw + "".join(f"</{t}>" for t in reversed(stack))


def html_to_text(text: str) -> str:
    """Plain-text rendering of our Telegram HTML (diff markers stay visible)."""
    def link(match: re.Match) -> str:
        url, label = match.group(1), match.group(2)
        plain = html.unescape(_TAG_RE.sub("", label)).rstrip("…")
        full = html.unescape(url)
        if full in plain:
            return label
        if plain and plain in full:  # label is the shortened URL itself
            return url
        return f"{label} ({url})"
    text = _A_RE.sub(link, text)
    text = _S_RE.sub(r"[-\1-]", text)
    text = _INS_RE.sub(r"{+\1+}", text)
    text = _TAG_RE.sub("", text)
    return html.unescape(text)


def _strip_url_buttons(reply_markup: dict | None) -> dict | None:
    """Keep callback buttons if Telegram rejected a URL/WebApp button in an inline keyboard."""
    rows = (reply_markup or {}).get("inline_keyboard")
    if not isinstance(rows, list):
        return None
    kept = [
        [btn for btn in row if isinstance(btn, dict) and "callback_data" in btn and "url" not in btn and "web_app" not in btn]
        for row in rows if isinstance(row, list)
    ]
    kept = [row for row in kept if row]
    return {"inline_keyboard": kept} if kept else None


def utf16_len(text: str) -> int:
    """Message length in UTF-16 code units (what Telegram's 4096-unit limit actually counts)."""
    return len(text.encode("utf-16-le")) // 2


def _truncate_utf16(text: str, limit: int, *, escape_html: bool = False) -> str:
    """Fit plain text into a UTF-16 budget without splitting characters or HTML entities."""
    rendered = html.escape(text, quote=False) if escape_html else text
    if utf16_len(rendered) <= limit:
        return rendered
    budget = max(0, limit - 1)
    out: list[str] = []
    used = 0
    for ch in text:
        token = html.escape(ch, quote=False) if escape_html else ch
        w = 2 if ord(ch) > 0xFFFF else len(token)
        if used + w > budget:
            break
        out.append(token)
        used += w
    return "".join(out).rstrip() + "…"


def _fit(piece: str, limit: int) -> str:
    """Last-resort guard for a block that is too long to fit in one message."""
    return _truncate_utf16(html_to_text(piece), limit, escape_html=True)


def build_parts(payload: dict, limit: int = TEXT_LIMIT, max_messages: int = MAX_MESSAGES) -> list[tuple[str, object]]:
    """Split a report payload into Telegram messages (+ an optional full-report document).

    Blocks are never cut in the middle, so the HTML of every message stays valid.
    The result is deterministic, which lets delivery resume after a partial failure.
    """
    cont = payload.get("cont") or ""
    messages: list[str] = []
    current = ""
    truncated = False
    for raw in [payload["header"], *(payload.get("blocks") or [])]:
        if not raw:
            continue
        piece = ensure_balanced_telegram_html(raw)
        if utf16_len(piece) > limit:
            piece = _fit(piece, limit)
            truncated = True
        candidate = f"{current}\n\n{piece}" if current else piece
        if utf16_len(candidate) <= limit:
            current = candidate
            continue
        messages.append(current)
        if len(messages) >= max_messages:
            truncated = True
            current = ""
            break
        current = f"{cont}\n\n{piece}" if cont and utf16_len(cont) + 2 + utf16_len(piece) <= limit else piece
    if current:
        messages.append(current)
    has_doc = bool(payload.get("doc_title"))
    if truncated and messages:
        note = ("<i>… بقیهٔ موارد در فایل گزارش کامل (پیوست بعدی)</i>" if has_doc
                else "<i>… بقیهٔ موارد نمایش داده نشد</i>")
        if utf16_len(messages[-1]) + utf16_len(note) + 2 <= limit:
            messages[-1] += "\n\n" + note
        elif utf16_len(note) <= limit:
            messages.append(note)
    parts: list[tuple[str, object]] = [("text", ensure_balanced_telegram_html(m)) for m in messages]
    if has_doc and (truncated or payload.get("attach")):
        document = render_document(payload["doc_title"], payload["header"],
                                   payload.get("full_blocks") or payload.get("blocks") or [])
        name = f"report-{time.strftime('%Y%m%d-%H%M%S')}-{hashlib.sha1(document.encode(), usedforsecurity=False).hexdigest()[:6]}.html"
        parts.append(("doc", {"filename": name, "content": document, "caption": CAPTION}))
    return parts


class ConsoleNotifier:
    """Prints messages instead of sending them (no bot configured, or --dry-run)."""

    name = "console"

    def __init__(self, reports_dir: Path):
        self.reports_dir = reports_dir

    async def start(self) -> None:
        pass

    async def close(self) -> None:
        pass

    async def send_text(self, chat_id: str, text: str, silent: bool = False, reply_markup: dict | None = None) -> dict:
        bar = "─" * 60
        buttons = " ".join(f"[{button['text']}]" for row in (reply_markup or {}).get("inline_keyboard", [])
                           for button in row)
        print(f"\n{bar}\n📨 Telegram message{' (silent)' if silent else ''}:\n{html_to_text(text)}"
              + (f"\n{buttons}" if buttons else "") + f"\n{bar}", flush=True)
        return {}

    async def send_photo(self, chat_id: str, filename: str, content: bytes, caption: str,
                         reply_markup: dict | None = None) -> None:
        """Dry-run: write the JPEG to the reports folder and print a note."""
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        path = self.reports_dir / filename
        try:
            path.write_bytes(content)
        except OSError:
            pass
        bar = "─" * 60
        print(f"\n{bar}\n📸 [dry-run] screenshot: {path} ({len(content)} bytes)\n"
              f"{html_to_text(caption)}\n{bar}", flush=True)

    async def send_part(self, chat_id: str, part: tuple[str, object], silent: bool = False,
                        reply_markup: dict | None = None) -> None:
        kind, content = part
        if kind == "text":
            await self.send_text(chat_id, content, silent, reply_markup)
            return
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        path = self.reports_dir / content["filename"]
        path.write_text(content["content"], encoding="utf-8")
        print(f"📎 full report saved: {path}", flush=True)


class TelegramNotifier:
    name = "telegram"

    def __init__(self, cfg):
        self.cfg = cfg
        self.retry_delay = 1.0  # multiplier for back-off sleeps (tests make it tiny)
        self.channel_min_interval = 3.2  # Telegram limit: 20 msgs/min per group/channel
        self.private_min_interval = 1.0  # Telegram limit: 1 msg/sec per private chat
        self._last_sent_at: dict[str, float] = {}
        self._chat_locks: dict[str, asyncio.Lock] = {}
        self._session: aiohttp.ClientSession | None = None
        self._http_proxy: str | None = None

    async def _pace_chat(self, chat_id: str) -> None:
        """Per-destination rate pacing so a busy channel never blocks another chat or hits Telegram 429."""
        cid = str(chat_id or "").strip()
        if not cid:
            return
        min_gap = (self.channel_min_interval if cid.startswith("-") else self.private_min_interval) * float(self.retry_delay)
        if min_gap <= 0:
            return
        if len(self._chat_locks) > 500:
            stale = [k for k, lk in self._chat_locks.items() if not lk.locked()]
            for k in stale[:250]:
                self._chat_locks.pop(k, None)
                self._last_sent_at.pop(k, None)
        lock = self._chat_locks.setdefault(cid, asyncio.Lock())
        async with lock:
            now = time.monotonic()
            last = self._last_sent_at.get(cid)
            if last is not None:
                wait = (last + min_gap) - now
                if wait > 0:
                    await asyncio.sleep(wait)
            self._last_sent_at[cid] = time.monotonic()

    async def start(self) -> None:
        if self._session is not None:
            return
        connector = None
        proxy = self.cfg.proxy
        if proxy and proxy.lower().startswith("socks"):
            try:
                from aiohttp_socks import ProxyConnector
            except ImportError:
                raise NotifyError("telegram.proxy is a SOCKS proxy: install it with  pip install aiohttp-socks") from None
            connector = ProxyConnector.from_url(proxy)
        elif proxy:
            self._http_proxy = proxy
        self._session = aiohttp.ClientSession(connector=connector, timeout=aiohttp.ClientTimeout(total=120))

    async def close(self) -> None:
        if self._session is not None and not self._session.closed:
            await self._session.close()
        self._session = None

    def _scrub(self, text: object) -> str:
        text = str(text)
        return text.replace(self.cfg.token, "<token>") if self.cfg.token else text

    async def call(self, method: str, payload: dict | None = None, *, files: dict | None = None,
                   timeout: float = 30) -> object:
        """Call a Bot API method. Retries network/5xx errors and short 429 waits."""
        await self.start()
        url = f"{self.cfg.api_base}/bot{self.cfg.token}/{method}"
        last_error: NotifyError | None = None
        for attempt in range(3):
            with ExitStack() as stack:
                if files:
                    data = aiohttp.FormData()
                    for key, value in (payload or {}).items():
                        data.add_field(key, value if isinstance(value, str) else json.dumps(value))
                    for field, (filename, content, content_type) in files.items():
                        if isinstance(content, os.PathLike):
                            fh = stack.enter_context(await asyncio.to_thread(Path(content).open, "rb"))
                            data.add_field(field, fh, filename=filename, content_type=content_type)
                        else:
                            data.add_field(field, content, filename=filename, content_type=content_type)
                    kwargs = {"data": data}
                else:
                    kwargs = {"json": payload or {}}
                try:
                    async with self._session.post(url, proxy=self._http_proxy,
                                                  timeout=aiohttp.ClientTimeout(total=timeout), **kwargs) as resp:
                        status = resp.status
                        try:
                            body = await resp.json(content_type=None)
                        except (ValueError, aiohttp.ContentTypeError):
                            body = {"ok": False, "description": (await resp.text())[:300]}
                except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
                    last_error = NotifyError(f"cannot reach Telegram: {self._scrub(first_line(exc) or type(exc).__name__)}")
                    await asyncio.sleep(2 * (attempt + 1) * self.retry_delay)
                    continue
            if not isinstance(body, dict):
                body = {"ok": False, "description": str(body)[:300]}
            if body.get("ok"):
                return body.get("result")
            code = int(body.get("error_code") or status)
            description = self._scrub(body.get("description") or f"HTTP {status}")
            if code == 429:
                retry_after = float((body.get("parameters") or {}).get("retry_after") or 5)
                if retry_after <= 30 and attempt < 2:
                    await asyncio.sleep((retry_after + 0.5) * self.retry_delay)
                    continue
                raise NotifyError(f"Telegram rate limit, retry after {retry_after:g}s", retry_after=retry_after)
            if code >= 500:
                last_error = NotifyError(f"Telegram server error {code}: {description}")
                await asyncio.sleep(3 * (attempt + 1) * self.retry_delay)
                continue
            raise TelegramApiError(code, description)
        raise last_error or NotifyError("Telegram request failed")

    async def send_text(self, chat_id: str, text: str, silent: bool = False, reply_markup: dict | None = None) -> dict:
        await self._pace_chat(chat_id)
        balanced = ensure_balanced_telegram_html(text)
        safe_text = balanced if utf16_len(balanced) <= 4096 else _fit(balanced, TEXT_LIMIT)
        payload = {"chat_id": chat_id, "text": safe_text, "parse_mode": "HTML",
                   "link_preview_options": {"is_disabled": True}, "disable_notification": silent}
        if reply_markup is not None:
            payload["reply_markup"] = reply_markup
        try:
            return await self.call("sendMessage", payload) or {}
        except TelegramApiError as exc:
            description = exc.description.lower()
            if exc.code == 400 and "reply_markup" in payload and _MARKUP_ERROR.search(description):
                callback_only = _strip_url_buttons(payload.get("reply_markup"))
                if callback_only and callback_only != payload.get("reply_markup"):
                    log.warning("Telegram rejected URL button (%s); retrying with callback buttons only", exc.description)
                    payload["reply_markup"] = callback_only
                    try:
                        return await self.call("sendMessage", payload) or {}
                    except TelegramApiError:
                        pass
                log.warning("Telegram rejected the buttons (%s); sending the message without them", exc.description)
                payload.pop("reply_markup", None)
                return await self.call("sendMessage", payload) or {}
            if exc.code == 400 and "too long" in description:
                log.warning("Telegram reported message too long (%s); resending truncated plain text", exc.description)
                payload.pop("parse_mode", None)
                payload["text"] = _truncate_utf16(html_to_text(text), 3800)
                return await self.call("sendMessage", payload) or {}
            if exc.code != 400 or "parse" not in description:
                raise
            log.warning("Telegram rejected the HTML formatting (%s); resending as plain text", exc.description)
            payload.pop("parse_mode", None)
            payload["text"] = _truncate_utf16(html_to_text(text), 4000)
            return await self.call("sendMessage", payload) or {}

    async def edit_text(self, chat_id: str, message_id: int, text: str, reply_markup: dict | None = None) -> None:
        safe_text = text if utf16_len(text) <= 4096 else _fit(text, TEXT_LIMIT)
        payload = {"chat_id": chat_id, "message_id": message_id, "text": safe_text, "parse_mode": "HTML",
                   "link_preview_options": {"is_disabled": True}}
        if reply_markup is not None:
            payload["reply_markup"] = reply_markup
        try:
            await self.call("editMessageText", payload)
        except TelegramApiError as exc:
            description = exc.description.lower()
            if exc.code == 400 and "reply_markup" in payload and _MARKUP_ERROR.search(description):
                callback_only = _strip_url_buttons(payload.get("reply_markup"))
                if callback_only and callback_only != payload.get("reply_markup"):
                    payload["reply_markup"] = callback_only
                    try:
                        await self.call("editMessageText", payload)
                        return
                    except TelegramApiError:
                        pass
                payload.pop("reply_markup", None)
                await self.call("editMessageText", payload)
                return
            if exc.code == 400 and "too long" in description:
                payload.pop("parse_mode", None)
                payload["text"] = _truncate_utf16(html_to_text(text), 3800)
                await self.call("editMessageText", payload)
                return
            if exc.code == 400 and "parse" in description:
                payload.pop("parse_mode", None)
                payload["text"] = _truncate_utf16(html_to_text(text), 4000)
                await self.call("editMessageText", payload)
                return
            raise

    async def answer_callback(self, callback_id: str, text: str = "", alert: bool = False) -> None:
        payload: dict = {"callback_query_id": callback_id}
        if text:
            payload.update(text=truncate(text, 190), show_alert=alert)
        try:
            await self.call("answerCallbackQuery", payload, timeout=10)
        except NotifyError:
            pass  # the button spinner simply times out

    async def download_file(self, file_id: str, max_bytes: int = 2_000_000) -> bytes:
        info = await self.call("getFile", {"file_id": file_id}) or {}
        path = info.get("file_path")
        if not path:
            raise NotifyError("Telegram did not return the file")
        if (info.get("file_size") or 0) > max_bytes:
            raise NotifyError("the file is too large")
        url = f"{self.cfg.api_base}/file/bot{self.cfg.token}/{path}"
        try:
            async with self._session.get(url, proxy=self._http_proxy, timeout=aiohttp.ClientTimeout(total=60)) as resp:
                if resp.status != 200:
                    raise NotifyError(f"file download failed: HTTP {resp.status}")
                data = await resp.content.read(max_bytes + 1)
        except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
            raise NotifyError(f"file download failed: {self._scrub(first_line(exc))}") from None
        if len(data) > max_bytes:
            raise NotifyError("the file is too large")
        return data

    async def send_document(self, chat_id: str, filename: str, content: bytes | os.PathLike[str] | Path,
                            caption: str, silent: bool = False, content_type: str = "text/html") -> None:
        await self._pace_chat(chat_id)
        payload: dict = {"chat_id": str(chat_id), "disable_notification": silent}
        if utf16_len(caption) <= 1024:
            payload["caption"] = caption
            payload["parse_mode"] = "HTML"
        else:
            payload["caption"] = _truncate_utf16(html_to_text(caption), 1020)
        try:
            await self.call("sendDocument", payload, files={"document": (filename, content, content_type)}, timeout=120)
        except TelegramApiError as exc:
            desc = exc.description.lower()
            if exc.code == 400 and ("parse" in desc or "entit" in desc or "caption" in desc or "too long" in desc):
                log.warning("Telegram rejected document HTML caption (%s); resending as plain text", exc.description)
                payload.pop("parse_mode", None)
                payload["caption"] = _truncate_utf16(html_to_text(caption), 1020)
                await self.call("sendDocument", payload, files={"document": (filename, content, content_type)},
                                timeout=120)
                return
            raise

    async def send_photo(self, chat_id: str, filename: str, content: bytes, caption: str,
                         reply_markup: dict | None = None) -> None:
        """A screenshot; pages too tall for a photo are sent as an image file instead."""
        await self._pace_chat(chat_id)
        payload: dict = {"chat_id": str(chat_id)}
        if utf16_len(caption) <= 1024:
            payload["caption"] = caption
            payload["parse_mode"] = "HTML"
        else:
            payload["caption"] = _truncate_utf16(html_to_text(caption), 1020)
        if reply_markup is not None:
            payload["reply_markup"] = reply_markup
        try:
            await self.call("sendPhoto", payload, files={"photo": (filename, content, "image/jpeg")}, timeout=120)
        except TelegramApiError as exc:
            if exc.code != 400:
                raise
            desc = exc.description.lower()
            if "parse" in desc or "entit" in desc or "caption" in desc or "too long" in desc:
                log.warning("Telegram rejected photo HTML caption (%s); resending with plain caption", exc.description)
                payload.pop("parse_mode", None)
                payload["caption"] = _truncate_utf16(html_to_text(caption), 1020)
                try:
                    await self.call("sendPhoto", payload, files={"photo": (filename, content, "image/jpeg")},
                                    timeout=120)
                    return
                except TelegramApiError as exc2:
                    if exc2.code != 400:
                        raise
                    exc = exc2
            log.info("Telegram refused the photo (%s); sending it as a file", exc.description)
            await self.call("sendDocument", payload, files={"document": (filename, content, "image/jpeg")},
                            timeout=120)

    async def send_part(self, chat_id: str, part: tuple[str, object], silent: bool = False,
                        reply_markup: dict | None = None) -> None:
        kind, content = part
        if kind == "text":
            await self.send_text(chat_id, content, silent, reply_markup)
        else:
            await self.send_document(chat_id, content["filename"], content["content"].encode("utf-8"),
                                     content["caption"], silent)

    async def get_updates(self, offset: int | None, timeout: int = 50) -> list:
        payload = {"timeout": timeout, "allowed_updates": ["message", "callback_query", "channel_post"]}
        if offset is not None:
            payload["offset"] = offset
        return await self.call("getUpdates", payload, timeout=timeout + 20) or []


def explain_telegram_error(exc: Exception) -> str:
    """Actionable advice for common Telegram misconfigurations."""
    if isinstance(exc, TelegramApiError):
        description = exc.description.lower()
        if exc.code == 401:
            return "The bot token is wrong (copy it again from @BotFather)."
        if "chat not found" in description:
            return "chat_id is wrong, or you have not pressed Start in the bot yet (run: monitor_system.py chat-id)."
        if exc.code == 403:
            return "The bot is blocked or is not a member/admin of that group/channel."
    return ""
