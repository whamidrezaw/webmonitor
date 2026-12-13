"""Multi-tenant SaaS policies: roles, plans, quotas, invite codes, and dual channel verification."""

from __future__ import annotations

import ipaddress
import secrets
from dataclasses import dataclass
from urllib.parse import urlsplit

from .netguard import is_public_host_strict, is_public_ip
from .util import fa_digits

ROLES = ("superadmin", "user")
USER_STATUSES = ("active", "pending", "suspended")
SIGNUP_MODES = ("approval", "open")
DEFAULT_SIGNUP_MODE = "approval"
DEFAULT_SYSTEM_SUBPAGE_HARD_CAP = 300
MAX_SYSTEM_SUBPAGE_HARD_CAP = 2000


def parse_system_subpage_hard_cap(raw) -> int:
    """Parse system-wide subpage hard cap setting (`0` = unlimited, `1..2000` = cap, default `300`)."""
    if raw is None or str(raw).strip() == "":
        return DEFAULT_SYSTEM_SUBPAGE_HARD_CAP
    try:
        val = int(str(raw).strip())
    except (TypeError, ValueError):
        return DEFAULT_SYSTEM_SUBPAGE_HARD_CAP
    if val <= 0:
        return 0
    return min(MAX_SYSTEM_SUBPAGE_HARD_CAP, val)

# Settings that belong to each tenant individually (migrated to user_settings for primary owner).
USER_SCOPED_SETTINGS = (
    "quiet_hours",
    "default_report_style",
    "auto_screenshot",
    "daily_report",
    "system_messages",
    "channels_disconnected",
)


class QuotaError(ValueError):
    """Raised when a tenant exceeds their plan/account limits or lacks permission."""


class ChannelVerificationError(ValueError):
    """Raised when dual channel ownership verification fails."""


@dataclass(frozen=True)
class PlanLimits:
    plan: str
    max_watches: int       # 0 = unlimited
    max_subpages: int      # 0 = unlimited at plan level
    min_interval: int      # seconds
    allow_browser: bool
    allow_proxy: bool
    allow_ai: bool = True


PLANS: dict[str, PlanLimits] = {
    "free": PlanLimits(
        plan="free",
        max_watches=3,
        max_subpages=0,
        min_interval=300,
        allow_browser=False,
        allow_proxy=False,
        allow_ai=True,
    ),
    "pro": PlanLimits(
        plan="pro",
        max_watches=12,
        max_subpages=0,
        min_interval=60,
        allow_browser=True,
        allow_proxy=False,
        allow_ai=True,
    ),
    "superadmin": PlanLimits(
        plan="superadmin",
        max_watches=0,
        max_subpages=0,
        min_interval=15,
        allow_browser=True,
        allow_proxy=True,
        allow_ai=True,
    ),
}


@dataclass
class TenantUser:
    user_id: str
    username: str = ""
    name: str = ""
    role: str = "user"
    plan: str = "free"
    status: str = "pending"
    max_watches: int | None = None
    max_subpages: int | None = None
    min_interval: int | None = None
    allow_browser: bool | None = None
    allow_proxy: bool | None = None
    allow_ai: bool | None = None
    created: float = 0.0
    last_seen: float = 0.0

    @property
    def is_superadmin(self) -> bool:
        return self.role == "superadmin"

    @property
    def is_active(self) -> bool:
        return self.status == "active"

    def effective_limits(self) -> PlanLimits:
        base = PLANS["superadmin"] if self.is_superadmin else PLANS.get(self.plan, PLANS["free"])
        if self.is_superadmin:
            return base
        return PlanLimits(
            plan=base.plan,
            max_watches=base.max_watches if self.max_watches is None else int(self.max_watches),
            max_subpages=base.max_subpages if self.max_subpages is None else int(self.max_subpages),
            min_interval=base.min_interval if self.min_interval is None else int(self.min_interval),
            allow_browser=base.allow_browser if self.allow_browser is None else bool(self.allow_browser),
            allow_proxy=base.allow_proxy if self.allow_proxy is None else bool(self.allow_proxy),
            allow_ai=base.allow_ai if self.allow_ai is None else bool(self.allow_ai),
        )

    @classmethod
    def from_row(cls, row) -> TenantUser:
        keys = row.keys() if hasattr(row, "keys") else ()
        raw_ai = row["allow_ai"] if "allow_ai" in keys else None
        return cls(
            user_id=str(row["user_id"]),
            username=str(row["username"] or ""),
            name=str(row["name"] or ""),
            role=str(row["role"] or "user"),
            plan=str(row["plan"] or "free"),
            status=str(row["status"] or "pending"),
            max_watches=row["max_watches"],
            max_subpages=row["max_subpages"],
            min_interval=row["min_interval"],
            allow_browser=None if row["allow_browser"] is None else bool(row["allow_browser"]),
            allow_proxy=None if row["allow_proxy"] is None else bool(row["allow_proxy"]),
            allow_ai=None if raw_ai is None else bool(raw_ai),
            created=float(row["created"] or 0.0),
            last_seen=float(row["last_seen"] or 0.0),
        )


def effective_subpage_cap(
    user: TenantUser | None,
    system_hard_cap: int = DEFAULT_SYSTEM_SUBPAGE_HARD_CAP,
) -> int:
    """Return effective max subpages per site (`0` = unlimited).

    Superadmins are never capped. For regular tenants, `max_subpages=0` means no plan cap,
    so the positive `system_hard_cap` (if > 0) applies; if both are > 0, their minimum applies.
    """
    if user is not None and user.is_superadmin:
        return 0
    caps: list[int] = []
    if user is not None:
        lim = user.effective_limits()
        if lim.max_subpages > 0:
            caps.append(int(lim.max_subpages))
    sys_cap = max(0, int(system_hard_cap or 0))
    if sys_cap > 0:
        caps.append(sys_cap)
    return min(caps) if caps else 0


def generate_invite_code(prefix: str = "WM") -> str:
    """Generate a human-friendly, high-entropy invite code (e.g. WM-A1B2-C3D4)."""
    raw = secrets.token_hex(4).upper()
    return f"{prefix}-{raw[:4]}-{raw[4:]}"


def _extract_proxy_host(proxy_value) -> str:
    if isinstance(proxy_value, dict):
        raw = str(proxy_value.get("server") or "").strip()
    else:
        raw = str(proxy_value or "").strip()
    if not raw:
        return ""
    parsed = urlsplit(raw if "://" in raw else f"http://{raw}")
    return (parsed.hostname or "").strip().lower().rstrip(".")


def _is_private_or_loopback_proxy_host(proxy_value) -> bool:
    """Return True if a proxy URL/dict points to localhost or a non-public IP."""
    if isinstance(proxy_value, dict):
        raw = str(proxy_value.get("server") or "").strip()
    else:
        raw = str(proxy_value or "").strip()
    if not raw:
        return False
    host = _extract_proxy_host(proxy_value)
    if not host:
        return True
    if host in ("localhost", "localhost.localdomain") or host.endswith(".localhost") or host.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return not is_public_ip(str(ip))


async def is_public_proxy_host(proxy_value) -> bool:
    """Async fail-closed check: False if proxy is loopback/private, resolves to non-public IP, or fails DNS."""
    if _is_private_or_loopback_proxy_host(proxy_value):
        return False
    host = _extract_proxy_host(proxy_value)
    if not host:
        return True
    return await is_public_host_strict(host)


async def validate_tenant_proxy(user: TenantUser | None, proxy_value) -> None:
    """Raise ``QuotaError`` if a non-superadmin tenant proxy is private or fails fail-closed DNS check."""
    has_proxy = bool(proxy_value and (not isinstance(proxy_value, dict) or proxy_value.get("server")))
    if not has_proxy:
        return
    if user is not None and user.is_superadmin:
        return
    if not await is_public_proxy_host(proxy_value):
        raise QuotaError("استفاده از پروکسی محلی، شبکهٔ داخلی یا دامنهٔ نامعتبر/غیرقابل‌تشخیص (DNS) مجاز نیست.")


def check_watch_quota(user: TenantUser, current_watch_count: int) -> None:
    """Verify the user is active and has room to add another watch."""
    if user.status == "pending":
        raise QuotaError("حساب کاربری شما هنوز در انتظار تأیید مدیر سیستم است.")
    if user.status != "active":
        raise QuotaError("حساب کاربری شما غیرفعال یا مسدود شده است.")
    limits = user.effective_limits()
    if limits.max_watches > 0 and current_watch_count >= limits.max_watches:
        raise QuotaError(
            f"سقف تعداد سایت‌های پلن شما ({fa_digits(limits.max_watches)} سایت) پر شده است. "
            "برای افزودن سایت جدید، یکی از سایت‌های قبلی را حذف کنید یا پلن خود را ارتقا دهید."
        )


def enforce_watch_limits(
    user: TenantUser,
    spec: dict,
    *,
    is_new: bool = False,
    current_watch_count: int = 0,
    system_subpage_hard_cap: int = DEFAULT_SYSTEM_SUBPAGE_HARD_CAP,
) -> dict:
    """Validate a watch spec against a tenant's plan & security limits. Raises `QuotaError` on violation."""
    if user.status == "pending":
        raise QuotaError("حساب کاربری شما هنوز در انتظار تأیید مدیر سیستم است.")
    if user.status != "active":
        raise QuotaError("حساب کاربری شما غیرفعال یا مسدود شده است.")
    if is_new:
        check_watch_quota(user, current_watch_count)

    limits = user.effective_limits()

    # 1. Minimum check interval
    interval = spec.get("interval_seconds")
    if interval is not None:
        try:
            interval_i = int(interval)
        except (TypeError, ValueError):
            interval_i = 0
        if interval_i < limits.min_interval:
            raise QuotaError(
                f"حداقل بازهٔ بررسی در پلن شما {fa_digits(limits.min_interval)} ثانیه است."
            )

    # 2. Engine / Browser restriction
    engine = str(spec.get("engine") or "auto").strip().lower()
    if engine == "browser" and not limits.allow_browser:
        raise QuotaError("موتور مرورگر (Browser) در پلن فعلی شما فعال نیست.")

    # 3. Crawl subpage limit (plan override + system safety hard cap; 0 = unlimited)
    crawl = spec.get("crawl")
    sub_cap = effective_subpage_cap(user, system_subpage_hard_cap)
    if isinstance(crawl, dict) and sub_cap > 0:
        max_pages = crawl.get("max_pages")
        if max_pages is not None:
            try:
                max_pages_i = int(max_pages)
            except (TypeError, ValueError):
                max_pages_i = 0
            if max_pages_i > sub_cap:
                raise QuotaError(
                    f"حداکثر تعداد زیرصفحهٔ مجاز {fa_digits(sub_cap)} صفحه است."
                )

    # 4. Proxy restriction & SSRF/loopback proxy guard for non-superadmins
    proxy = spec.get("proxy")
    has_proxy = bool(proxy and (not isinstance(proxy, dict) or proxy.get("server")))
    if has_proxy:
        if not limits.allow_proxy:
            raise QuotaError("استفاده از پروکسی اختصاصی در پلن فعلی شما مجاز نیست.")
        if not user.is_superadmin and _is_private_or_loopback_proxy_host(proxy):
            raise QuotaError("استفاده از پروکسی محلی یا شبکهٔ داخلی (loopback/private) مجاز نیست.")

    return spec


async def enforce_watch_limits_async(
    user: TenantUser,
    spec: dict,
    *,
    is_new: bool = False,
    current_watch_count: int = 0,
    system_subpage_hard_cap: int = DEFAULT_SYSTEM_SUBPAGE_HARD_CAP,
) -> dict:
    """Async entry point combining ``enforce_watch_limits`` with fail-closed DNS proxy validation."""
    validated = enforce_watch_limits(
        user,
        spec,
        is_new=is_new,
        current_watch_count=current_watch_count,
        system_subpage_hard_cap=system_subpage_hard_cap,
    )
    await validate_tenant_proxy(user, validated.get("proxy"))
    return validated


async def verify_and_bind_channel(
    tg,
    store,
    *,
    owner_id: str,
    chat_id: str,
    bot_id: str | int | None = None,
) -> dict:
    """Dual-verify that BOTH the bot and the requesting user are admins of `chat_id`, then bind it.

    Anti-hijacking guarantees:
    1. Rejects if `chat_id` (or its resolved numeric ID) is already bound to another `owner_id`.
    2. Verifies via `getChatMember` that the bot is an administrator (and has `can_post_messages=True` in channels).
    3. Verifies via `getChatMember` that the requesting user is `creator` or `administrator`.
    """
    owner = str(owner_id or "").strip()
    raw_chat = str(chat_id or "").strip()
    if not owner or not owner.lstrip("-").isdigit():
        raise ChannelVerificationError("شناسهٔ کاربری معتبر نیست.")
    if not raw_chat:
        raise ChannelVerificationError("شناسهٔ کانال یا گروه را وارد کنید.")

    existing = store.get_channel_by_chat_id(raw_chat)
    if existing is not None and str(existing["owner_id"]) != owner:
        raise ChannelVerificationError("این کانال/گروه قبلاً به کاربر دیگری متصل شده است.")

    try:
        chat_info = await tg.call("getChat", {"chat_id": raw_chat})
    except Exception as exc:
        raise ChannelVerificationError(f"کانال/گروه یافت نشد یا ربات به آن دسترسی ندارد: {exc}") from exc

    resolved_chat_id = str(chat_info.get("id", raw_chat)).strip()
    chat_type = str(chat_info.get("type") or "").strip().lower()
    title = str(chat_info.get("title") or chat_info.get("username") or resolved_chat_id).strip()
    if chat_type not in ("channel", "group", "supergroup"):
        raise ChannelVerificationError("فقط کانال، گروه یا سوپرگروه قابل اتصال هستند.")

    existing_resolved = store.get_channel_by_chat_id(resolved_chat_id)
    if existing_resolved is not None and str(existing_resolved["owner_id"]) != owner:
        raise ChannelVerificationError("این کانال/گروه قبلاً به کاربر دیگری متصل شده است.")

    if bot_id is None:
        try:
            me = await tg.call("getMe", {})
            bot_id = me.get("id")
        except Exception as exc:
            raise ChannelVerificationError(f"خطا در دریافت شناسهٔ ربات: {exc}") from exc
    if not bot_id:
        raise ChannelVerificationError("شناسهٔ ربات در دسترس نیست.")

    # 1. Verify bot is admin with posting rights
    try:
        bot_member = await tg.call("getChatMember", {"chat_id": resolved_chat_id, "user_id": int(bot_id)})
    except Exception as exc:
        raise ChannelVerificationError(f"بررسی دسترسی ربات در کانال ناموفق بود: {exc}") from exc
    bot_status = str(bot_member.get("status") or "").lower()
    if bot_status not in ("administrator", "creator"):
        raise ChannelVerificationError("ربات باید ادمین این کانال/گروه باشد.")
    if chat_type == "channel" and bot_status == "administrator" and not bot_member.get("can_post_messages", False):
        raise ChannelVerificationError("ربات در این کانال مجوز ارسال پیام (Post Messages) ندارد.")

    # 2. Verify requesting user is creator or administrator (anti-hijacking)
    try:
        user_member = await tg.call("getChatMember", {"chat_id": resolved_chat_id, "user_id": int(owner)})
    except Exception as exc:
        raise ChannelVerificationError(f"بررسی عضویت شما در کانال ناموفق بود: {exc}") from exc
    user_status = str(user_member.get("status") or "").lower()
    if user_status not in ("creator", "administrator"):
        raise ChannelVerificationError("شما مالک یا ادمین این کانال/گروه نیستید؛ اتصال رد شد.")

    return store.upsert_user_channel(
        owner_id=owner,
        chat_id=resolved_chat_id,
        title=title,
        chat_type=chat_type,
    )
