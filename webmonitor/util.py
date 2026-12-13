"""Small shared helpers: text normalisation, escaping, hashing and time formatting."""

from __future__ import annotations

import hashlib
import html
import logging
import re
import time
import unicodedata
from collections import OrderedDict, deque
from datetime import datetime, tzinfo

log = logging.getLogger("webmonitor")

_WS_RE = re.compile(r"\s+")
# Invisible formatting characters that only add noise to comparisons.
# ZWNJ (U+200C) and ZWJ (U+200D) are meaningful in Persian and are kept.
_INVISIBLE_RE = re.compile("[\u00ad\u200b\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_DIGITS = str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789")


def clean_text(text: str | None) -> str:
    """NFC-normalise, drop invisible characters and collapse whitespace."""
    if not text:
        return ""
    text = unicodedata.normalize("NFC", text)
    text = _INVISIBLE_RE.sub("", text)
    return _WS_RE.sub(" ", text).strip()


def has_alnum(text: str) -> bool:
    return any(ch.isalnum() for ch in text)


def match_key(text: str, *, keep_zwnj: bool = False) -> str:
    """Normalise text for keyword matching (case, Arabic/Persian letters, digits, ZWNJ)."""
    text = text.lower().translate(_DIGITS)
    text = text.replace("ي", "ی").replace("ى", "ی").replace("ك", "ک")
    if not keep_zwnj:
        text = text.replace("\u200c", " ")
    return _WS_RE.sub(" ", text)


class KeywordMatcher:
    """Prepare literal terms once for all lines or items in one report."""

    def __init__(self, keywords: list[str], *, whole_words: bool = False, new_only: bool = False):
        self.whole_words = whole_words
        self.new_only = new_only
        self.terms = []
        for kw in keywords:
            key = match_key(kw).strip()
            if not key:
                continue
            if whole_words:
                # A half-space can be inside a phrase (ثبت‌نام) but must not
                # turn a suffix (کیک‌ها) into a standalone word boundary.
                phrase = r"[ \u200c]".join(re.escape(word) for word in key.split(" "))
                key = re.compile(r"(?<![\w\u200c])" + phrase + r"(?![\w\u200c])")
            self.terms.append((kw, key))

    @classmethod
    def for_watch(cls, watch) -> KeywordMatcher:
        return cls(watch.keywords, whole_words=getattr(watch, "keyword_whole_words", False),
                   new_only=getattr(watch, "keyword_new_only", False))

    def find(self, *texts: str, previous: str = "") -> list[str]:
        if not self.terms:
            return []
        # Normalize each field first. The separator cannot match a space in a phrase.
        text = "\n".join(match_key(t, keep_zwnj=self.whole_words) for t in texts if t)
        old = match_key(previous, keep_zwnj=self.whole_words) if self.new_only and previous else ""
        if self.whole_words:
            return [kw for kw, rx in self.terms if rx.search(text) and not (old and rx.search(old))]
        return [kw for kw, key in self.terms if key in text and key not in old]


def find_keywords(keywords: list[str], *texts: str, whole_words: bool = False) -> list[str]:
    """Match literal phrases within each independent field, in configuration order."""
    return KeywordMatcher(keywords, whole_words=whole_words).find(*texts)


def esc(text: object) -> str:
    """Escape text for Telegram HTML (and regular HTML) bodies."""
    return html.escape(str(text), quote=False)


def esc_attr(text: object) -> str:
    return html.escape(str(text), quote=True)


def truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 1)].rstrip() + "…"


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def gregorian_to_jalali(gy: int, gm: int, gd: int) -> tuple[int, int, int]:
    """Convert a Gregorian date to the Persian (Jalali) calendar."""
    g_d_m = (0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334)
    gy2 = gy + 1 if gm > 2 else gy
    days = (355666 + 365 * gy + (gy2 + 3) // 4 - (gy2 + 99) // 100
            + (gy2 + 399) // 400 + gd + g_d_m[gm - 1])
    jy = -1595 + 33 * (days // 12053)
    days %= 12053
    jy += 4 * (days // 1461)
    days %= 1461
    if days > 365:
        jy += (days - 1) // 365
        days = (days - 1) % 365
    if days < 186:
        return jy, 1 + days // 31, 1 + days % 31
    return jy, 7 + (days - 186) // 30, 1 + (days - 186) % 30


def load_timezone(name: str | None) -> tzinfo:
    if name:
        try:
            from zoneinfo import ZoneInfo

            return ZoneInfo(name)
        except Exception as exc:  # missing tzdata on Windows, typo, ...
            log.warning("Unknown timezone %r (%s); using the system timezone", name, exc)
    return datetime.now().astimezone().tzinfo


def format_ts(ts: float, tz: tzinfo) -> str:
    dt = datetime.fromtimestamp(ts, tz)
    jy, jm, jd = gregorian_to_jalali(dt.year, dt.month, dt.day)
    return f"{jy}/{jm:02d}/{jd:02d} – {dt:%H:%M:%S} ({dt:%Y-%m-%d})"


_FA_DIGITS = str.maketrans("0123456789", "۰۱۲۳۴۵۶۷۸۹")
FA_MONTHS = ("فروردین", "اردیبهشت", "خرداد", "تیر", "مرداد", "شهریور", "مهر", "آبان", "آذر", "دی", "بهمن", "اسفند")
FA_WEEKDAYS = ("دوشنبه", "سه‌شنبه", "چهارشنبه", "پنجشنبه", "جمعه", "شنبه", "یکشنبه")


def fa_digits(value: object) -> str:
    """Persian digits for UI text (page content itself is never converted)."""
    return str(value).translate(_FA_DIGITS)


def fa_number(value: float) -> str:
    """1234567 -> ۱٬۲۳۴٬۵۶۷"""
    return fa_digits(f"{value:,}".replace(",", "٬"))


def fa_elapsed(seconds: float) -> str:
    """Duration of a single request: milliseconds below one second."""
    if seconds < 1:
        return fa_digits(f"{max(1, round(seconds * 1000))} میلی‌ثانیه")
    return fa_digits(f"{seconds:.1f}".replace(".", "٫") + " ثانیه")


def fa_datetime(ts: float, tz: tzinfo) -> str:
    """e.g. «دوشنبه ۱۳ مهر ۱۴۰۵ — ساعت ۱۵:۴۹»"""
    dt = datetime.fromtimestamp(ts, tz)
    jy, jm, jd = gregorian_to_jalali(dt.year, dt.month, dt.day)
    return f"{FA_WEEKDAYS[dt.weekday()]} {fa_digits(jd)} {FA_MONTHS[jm - 1]} {fa_digits(jy)} — ساعت {fa_digits(f'{dt:%H:%M}')}"


def format_short(ts: float, tz: tzinfo) -> str:
    """Compact Jalali month/day and time, e.g. ۰۷/۱۲ ۲۱:۱۴."""
    dt = datetime.fromtimestamp(ts, tz)
    _, jm, jd = gregorian_to_jalali(dt.year, dt.month, dt.day)
    return fa_digits(f"{jm:02d}/{jd:02d} {dt:%H:%M}")


def word_count(text: str) -> int:
    """Words that contain letters (numbers, times and symbols do not count)."""
    return sum(1 for word in text.split() if any(ch.isalpha() for ch in word))


def human_duration(seconds: float) -> str:
    """Persian human-readable duration (Persian digits)."""
    seconds = max(0, int(seconds))
    if seconds < 60:
        text = f"{seconds} ثانیه"
    else:
        minutes, rest = divmod(seconds, 60)
        if minutes < 10 and rest:
            text = f"{minutes} دقیقه و {rest} ثانیه"
        elif minutes < 60:
            text = f"{minutes} دقیقه"
        else:
            hours, minutes = divmod(minutes, 60)
            if hours < 24:
                text = f"{hours} ساعت" + (f" و {minutes} دقیقه" if minutes else "")
            else:
                days, hours = divmod(hours, 24)
                text = f"{days} روز" + (f" و {hours} ساعت" if hours else "")
    return fa_digits(text)


def first_line(text: object, limit: int = 300) -> str:
    """First non-empty line of an exception message (Playwright errors are multi-line)."""
    for line in str(text).splitlines():
        line = line.strip()
        if line:
            return truncate(line, limit)
    return type(text).__name__ if isinstance(text, BaseException) else ""


class SlidingRateLimiter:
    """Bounded in-memory sliding-window rate limiter (O(1) key eviction to protect 1536M VPS)."""

    def __init__(self, max_keys: int = 2048):
        self.max_keys = max(16, int(max_keys))
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()

    def check(self, key: str, limit: int, window_s: float, *, consume: bool = True, now: float | None = None) -> bool:
        cur = time.monotonic() if now is None else now
        cutoff = cur - window_s
        bucket = self._buckets.get(key)
        if bucket is not None:
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if not bucket:
                self._buckets.pop(key, None)
                bucket = None
        if bucket is not None and len(bucket) >= limit:
            self._buckets.move_to_end(key)
            return False
        if consume:
            if bucket is None:
                bucket = deque()
                self._buckets[key] = bucket
            bucket.append(cur)
            self._buckets.move_to_end(key)
            while len(self._buckets) > self.max_keys:
                self._buckets.popitem(last=False)
        return True
