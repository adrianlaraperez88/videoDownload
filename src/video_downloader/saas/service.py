"""Multi-tenant commercial SaaS service layer: auth, quotas, sharing, storefront, and admin."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import re
import threading
import time
from typing import Any, Optional
import unicodedata
import uuid

from video_downloader.core.security import PathTraversalError
from video_downloader.models import PlatformType
from video_downloader.saas.auth import (
    AuthenticationError,
    AuthorizationError,
    DEFAULT_PBKDF2_ITERATIONS,
    EffectiveAgentPolicy,
    QuotaExceededError,
    RateLimitExceededError,
    ResourceNotFoundError,
    SaasError,
    generate_session_token,
    hash_password,
    hash_session_token,
    verify_password,
)
from video_downloader.saas.db import SaasDatabase
from video_downloader.saas.valkey_client import ValkeyCache


_VALID_ROLES = frozenset({"admin", "manager", "agent", "viewer"})
_VALID_PLATFORMS = tuple(p.value for p in PlatformType)
_VALID_PLATFORM_SET = frozenset(_VALID_PLATFORMS)

_USERNAME_RE = re.compile(r"^[a-z0-9_.-]{3,32}$")
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
_EMAIL_RE = re.compile(r"^[^@\s<>]{1,64}@[^@\s<>]{1,190}\.[^@\s<>]{2,63}$")

_SEED_PBKDF2_ITERATIONS = DEFAULT_PBKDF2_ITERATIONS
_MIN_STORAGE_BYTES = 1024 * 1024
_MAX_STORAGE_BYTES = 10 * 1024 * 1024 * 1024 * 1024

_DEFAULT_AGENT_TYPES: tuple[dict[str, Any], ...] = (
    {
        "slug": "starter",
        "name": "Starter Free",
        "tagline": "Essential multi-threaded media capture for personal trials",
        "badge_text": "Free Tier",
        "description": "4 core platforms, 50 MB workspace storage, and 2 active shared links.",
        "price_monthly_usd": 0.0,
        "price_annual_usd": 0.0,
        "allowed_platforms": ["youtube", "vimeo", "reddit", "direct_media"],
        "max_storage_bytes": 50 * 1024 * 1024,
        "can_share_downloads": True,
        "max_shared_downloads": 2,
        "max_recipients_per_download": 1,
        "max_concurrent_jobs": 2,
        "max_threads_per_file": 2,
        "max_daily_downloads": 10,
        "retention_days": 7,
        "is_active_for_sale": True,
        "is_featured": False,
        "sort_order": 1,
    },
    {
        "slug": "pro",
        "name": "Creator Pro",
        "tagline": "High-speed multi-platform downloader for solo creators",
        "badge_text": "Most Popular",
        "description": "10 major platforms, 2 GB cloud workspace, 4-thread acceleration, and 25 shares.",
        "price_monthly_usd": 19.0,
        "price_annual_usd": 180.0,
        "allowed_platforms": [
            "youtube",
            "facebook",
            "instagram",
            "tiktok",
            "twitter_x",
            "vimeo",
            "twitch",
            "reddit",
            "dailymotion",
            "direct_media",
        ],
        "max_storage_bytes": 2 * 1024 * 1024 * 1024,
        "can_share_downloads": True,
        "max_shared_downloads": 25,
        "max_recipients_per_download": 5,
        "max_concurrent_jobs": 4,
        "max_threads_per_file": 4,
        "max_daily_downloads": 100,
        "retention_days": 30,
        "is_active_for_sale": True,
        "is_featured": True,
        "sort_order": 2,
    },
    {
        "slug": "agency",
        "name": "Agency Team",
        "tagline": "Collaborative multi-agent workspace with generous team sharing",
        "badge_text": "Best for Teams",
        "description": "14 platforms, 25 GB shared-ready storage, 8-thread acceleration, and 150 shares.",
        "price_monthly_usd": 49.0,
        "price_annual_usd": 468.0,
        "allowed_platforms": [
            "youtube",
            "facebook",
            "instagram",
            "tiktok",
            "twitter_x",
            "vimeo",
            "twitch",
            "reddit",
            "dailymotion",
            "direct_media",
            "linkedin",
            "pinterest",
            "threads",
            "bilibili",
        ],
        "max_storage_bytes": 25 * 1024 * 1024 * 1024,
        "can_share_downloads": True,
        "max_shared_downloads": 150,
        "max_recipients_per_download": 20,
        "max_concurrent_jobs": 8,
        "max_threads_per_file": 8,
        "max_daily_downloads": 500,
        "retention_days": 90,
        "is_active_for_sale": True,
        "is_featured": False,
        "sort_order": 3,
    },
    {
        "slug": "enterprise",
        "name": "Enterprise Max",
        "tagline": "Full 16-platform orchestration with maximum throughput & retention",
        "badge_text": "All 16 Platforms",
        "description": "All 16 platforms, 250 GB dedicated quota, 16 threads/file, and 1,000 shares.",
        "price_monthly_usd": 149.0,
        "price_annual_usd": 1428.0,
        "allowed_platforms": list(_VALID_PLATFORMS),
        "max_storage_bytes": 250 * 1024 * 1024 * 1024,
        "can_share_downloads": True,
        "max_shared_downloads": 1000,
        "max_recipients_per_download": 100,
        "max_concurrent_jobs": 16,
        "max_threads_per_file": 16,
        "max_daily_downloads": 5000,
        "retention_days": 365,
        "is_active_for_sale": True,
        "is_featured": False,
        "sort_order": 4,
    },
)

_DEMO_ACCOUNTS: tuple[dict[str, str], ...] = (
    {
        "user_id": "usr_admin",
        "username": "admin",
        "password": "Admin@2026!",
        "email": "admin@videoforge.local",
        "display_name": "System Administrator",
        "role": "admin",
        "agent_type_slug": "enterprise",
    },
    {
        "user_id": "usr_alex_pro",
        "username": "alex_pro",
        "password": "ProAgent@2026!",
        "email": "alex_pro@videoforge.local",
        "display_name": "Alex Rivera (Pro Agent)",
        "role": "agent",
        "agent_type_slug": "pro",
    },
    {
        "user_id": "usr_sara_starter",
        "username": "sara_starter",
        "password": "Starter@2026!",
        "email": "sara_starter@videoforge.local",
        "display_name": "Sara Chen (Starter Agent)",
        "role": "agent",
        "agent_type_slug": "starter",
    },
    {
        "user_id": "usr_team_lead",
        "username": "team_lead",
        "password": "Agency@2026!",
        "email": "team_lead@videoforge.local",
        "display_name": "Marco Silva (Agency Lead)",
        "role": "manager",
        "agent_type_slug": "agency",
    },
)

_DEFAULT_SYSTEM_SETTINGS: dict[str, str] = {
    "allow_self_registration": "true",
    "allow_demo_self_upgrade": "false",
    "session_ttl_hours": "24",
    "login_rate_limit_per_min": "20",
    "default_register_agent_type": "starter",
    "site_name": "VideoForge Cloud",
}


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_strict_finite_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def _clean_text(value: Any, *, max_len: int = 200, default: str = "") -> str:
    if value is None:
        return default
    if not isinstance(value, str):
        value = str(value)
    cleaned = "".join(
        ch
        for ch in value
        if ord(ch) >= 32 and ord(ch) != 127 and unicodedata.category(ch) != "Cc"
    ).strip()
    if not cleaned:
        return default
    return cleaned[:max_len].strip() or default


def _validate_username(raw: Any) -> str:
    if not isinstance(raw, str):
        raise SaasError("Username must be a string")
    username = raw.strip().lower()
    if not _USERNAME_RE.match(username):
        raise SaasError(
            "Username must be 3-32 characters using lowercase letters, digits, '_', '.', or '-'"
        )
    return username


def _validate_email(raw: Any) -> str:
    if not isinstance(raw, str):
        raise SaasError("Email must be a string")
    email = raw.strip().lower()
    if len(email) > 254 or any(ord(c) < 32 for c in email) or not _EMAIL_RE.match(email):
        raise SaasError("Invalid email address format")
    return email


def _validate_password_policy(raw: Any) -> str:
    if not isinstance(raw, str):
        raise SaasError("Password must be a string")
    if len(raw) < 8:
        raise SaasError("Password must be at least 8 characters long")
    if len(raw) > 256:
        raise SaasError("Password must not exceed 256 characters")
    return raw


def _validate_slug(raw: Any) -> str:
    if not isinstance(raw, str):
        raise SaasError("Plan slug must be a string")
    slug = raw.strip().lower()
    if not _SLUG_RE.match(slug):
        raise SaasError(
            "Plan slug must be 2-32 lowercase alphanumeric characters ('_' or '-' allowed)"
        )
    return slug


def _validate_platforms(raw: Any) -> list[str]:
    if not isinstance(raw, list) or not raw:
        raise SaasError("allowed_platforms must be a non-empty list of platform names")
    seen: set[str] = set()
    normalized: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise SaasError(f"Invalid platform identifier: {item!r}")
        val = item.strip().lower()
        if val not in _VALID_PLATFORM_SET:
            raise SaasError(f"Unsupported platform '{item}'")
        if val not in seen:
            seen.add(val)
            normalized.append(val)
    return normalized


def _utc_day_start_timestamp() -> float:
    now_dt = datetime.now(timezone.utc)
    start_of_day = now_dt.replace(hour=0, minute=0, second=0, microsecond=0)
    return start_of_day.timestamp()


class SaasService:
    """Multi-tenant authentication, quota enforcement, sharing, catalog, and admin service."""

    def __init__(
        self,
        db: Optional[SaasDatabase] = None,
        cache: Optional[ValkeyCache] = None,
        *,
        seed_demo_accounts: bool = True,
        allow_demo_self_upgrade_default: Optional[bool] = None,
    ) -> None:
        self._seed_demo_accounts = bool(seed_demo_accounts)
        self._allow_demo_self_upgrade_default = (
            bool(seed_demo_accounts)
            if allow_demo_self_upgrade_default is None
            else bool(allow_demo_self_upgrade_default)
        )
        self.db: SaasDatabase = db if db is not None else SaasDatabase()
        self._auth_lock = self.db._lock
        if cache is not None:
            self.cache = cache
        else:
            self.cache = ValkeyCache.from_env()
        self._seed_defaults()

    # ------------------------------------------------------------------
    # Startup Idempotent Seeding
    # ------------------------------------------------------------------
    def _seed_defaults(self) -> None:
        now = time.time()
        with self.db.transaction():
            for plan in _DEFAULT_AGENT_TYPES:
                existing = self.db.fetchone(
                    "SELECT slug FROM agent_types WHERE slug = ?", (plan["slug"],)
                )
                if existing is None:
                    self.db.execute(
                        """
                        INSERT INTO agent_types (
                            slug, name, tagline, badge_text, description,
                            price_monthly_usd, price_annual_usd, allowed_platforms_json,
                            max_storage_bytes, can_share_downloads, max_shared_downloads,
                            max_recipients_per_download, max_concurrent_jobs,
                            max_threads_per_file, max_daily_downloads, retention_days,
                            is_active_for_sale, is_featured, sort_order, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            plan["slug"],
                            plan["name"],
                            plan["tagline"],
                            plan["badge_text"],
                            plan["description"],
                            float(plan["price_monthly_usd"]),
                            float(plan["price_annual_usd"]),
                            json.dumps(plan["allowed_platforms"]),
                            int(plan["max_storage_bytes"]),
                            1 if plan["can_share_downloads"] else 0,
                            int(plan["max_shared_downloads"]),
                            int(plan["max_recipients_per_download"]),
                            int(plan["max_concurrent_jobs"]),
                            int(plan["max_threads_per_file"]),
                            int(plan["max_daily_downloads"]),
                            int(plan["retention_days"]),
                            1 if plan["is_active_for_sale"] else 0,
                            1 if plan["is_featured"] else 0,
                            int(plan["sort_order"]),
                            now,
                            now,
                        ),
                    )

            for key, default_val in _DEFAULT_SYSTEM_SETTINGS.items():
                val = (
                    ("true" if self._allow_demo_self_upgrade_default else "false")
                    if key == "allow_demo_self_upgrade"
                    else default_val
                )
                existing_setting = self.db.fetchone(
                    "SELECT setting_key FROM system_settings WHERE setting_key = ?", (key,)
                )
                if existing_setting is None:
                    self.db.execute(
                        """
                        INSERT INTO system_settings (setting_key, setting_value, updated_by, updated_at)
                        VALUES (?, ?, ?, ?)
                        """,
                        (key, val, "system", now),
                    )

            if self._seed_demo_accounts:
                for account in _DEMO_ACCOUNTS:
                    existing_user = self.db.fetchone(
                        "SELECT user_id FROM users WHERE username = ? OR user_id = ?",
                        (account["username"], account["user_id"]),
                    )
                    if existing_user is None:
                        pw_hash = hash_password(
                            account["password"], iterations=_SEED_PBKDF2_ITERATIONS
                        )
                        self.db.execute(
                            """
                            INSERT INTO users (
                                user_id, username, email, display_name, password_hash,
                                role, agent_type_slug, is_active, created_at, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                            """,
                            (
                                account["user_id"],
                                account["username"],
                                account["email"],
                                account["display_name"],
                                pw_hash,
                                account["role"],
                                account["agent_type_slug"],
                                now,
                                now,
                            ),
                        )
                        plan_row = self.db.fetchone(
                            "SELECT price_monthly_usd FROM agent_types WHERE slug = ?",
                            (account["agent_type_slug"],),
                        )
                        monthly_price = (
                            float(plan_row["price_monthly_usd"]) if plan_row else 0.0
                        )
                        self.db.execute(
                            """
                            INSERT INTO subscriptions (
                                subscription_id, user_id, agent_type_slug, billing_cycle,
                                price_usd, status, started_at, expires_at, created_at
                            ) VALUES (?, ?, ?, 'monthly', ?, 'active', ?, ?, ?)
                            """,
                            (
                                f"sub_{account['username']}",
                                account["user_id"],
                                account["agent_type_slug"],
                                monthly_price,
                                now,
                                now + 30 * 86400,
                                now,
                            ),
                        )
            else:
                init_admin_pw = os.environ.get("INITIAL_ADMIN_PASSWORD")
                if isinstance(init_admin_pw, str) and init_admin_pw:
                    admin_username = _validate_username(
                        os.environ.get("INITIAL_ADMIN_USERNAME", "admin")
                    )
                    _validate_password_policy(init_admin_pw)
                    existing_admin = self.db.fetchone(
                        "SELECT user_id FROM users WHERE username = ? OR user_id = ?",
                        (admin_username, "usr_admin"),
                    )
                    if existing_admin is None:
                        pw_hash = hash_password(
                            init_admin_pw, iterations=_SEED_PBKDF2_ITERATIONS
                        )
                        self.db.execute(
                            """
                            INSERT INTO users (
                                user_id, username, email, display_name, password_hash,
                                role, agent_type_slug, is_active, created_at, updated_at
                            ) VALUES (?, ?, ?, ?, ?, 'admin', 'enterprise', 1, ?, ?)
                            """,
                            (
                                "usr_admin",
                                admin_username,
                                f"{admin_username}@videoforge.local",
                                "System Administrator",
                                pw_hash,
                                now,
                                now,
                            ),
                        )
                        plan_row = self.db.fetchone(
                            "SELECT price_monthly_usd FROM agent_types WHERE slug = ?",
                            ("enterprise",),
                        )
                        monthly_price = (
                            float(plan_row["price_monthly_usd"]) if plan_row else 149.0
                        )
                        self.db.execute(
                            """
                            INSERT INTO subscriptions (
                                subscription_id, user_id, agent_type_slug, billing_cycle,
                                price_usd, status, started_at, expires_at, created_at
                            ) VALUES (?, ?, 'enterprise', 'monthly', ?, 'active', ?, ?, ?)
                            """,
                            (
                                f"sub_{admin_username}",
                                "usr_admin",
                                monthly_price,
                                now,
                                now + 30 * 86400,
                                now,
                            ),
                        )

    # ------------------------------------------------------------------
    # Internal Helpers
    # ------------------------------------------------------------------
    def _get_settings_dict(self) -> dict[str, str]:
        rows = self.db.fetchall("SELECT setting_key, setting_value FROM system_settings")
        settings = dict(_DEFAULT_SYSTEM_SETTINGS)
        for row in rows:
            settings[str(row["setting_key"])] = str(row["setting_value"])
        return settings

    def _get_setting_bool(self, key: str, default: bool = True) -> bool:
        settings = self._get_settings_dict()
        raw = settings.get(key, "true" if default else "false").strip().lower()
        return raw in ("1", "true", "yes", "on")

    def _get_setting_int(self, key: str, default: int) -> int:
        settings = self._get_settings_dict()
        try:
            return int(settings.get(key, str(default)))
        except ValueError:
            return default

    def _log_audit(
        self,
        actor_id: Optional[str],
        actor_username: Optional[str],
        action: str,
        target_type: str = "",
        target_id: str = "",
        details: Optional[dict[str, Any]] = None,
        ip_address: str = "",
    ) -> None:
        self.db.execute(
            """
            INSERT INTO audit_logs (
                log_id, actor_id, actor_username, action, target_type, target_id,
                details_json, ip_address, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                uuid.uuid4().hex[:16],
                actor_id,
                actor_username,
                _clean_text(action, max_len=100, default="event"),
                _clean_text(target_type, max_len=64),
                _clean_text(target_id, max_len=128),
                json.dumps(details or {}, separators=(",", ":"), ensure_ascii=False),
                _clean_text(ip_address, max_len=64),
                time.time(),
            ),
        )

    def _row_to_policy(self, row: dict[str, Any]) -> EffectiveAgentPolicy:
        raw_platforms = row.get("custom_allowed_platforms_json") or row["allowed_platforms_json"]
        try:
            allowed_platforms = [str(p) for p in json.loads(raw_platforms)]
        except (TypeError, ValueError):
            allowed_platforms = []

        has_custom_overrides = any(
            row.get(col) is not None
            for col in (
                "custom_allowed_platforms_json",
                "custom_max_storage_bytes",
                "custom_max_shared_downloads",
                "custom_max_recipients_per_download",
                "custom_max_concurrent_jobs",
                "custom_max_threads_per_file",
                "custom_max_daily_downloads",
            )
        )

        max_storage_bytes = (
            int(row["custom_max_storage_bytes"])
            if row.get("custom_max_storage_bytes") is not None
            else int(row["max_storage_bytes"])
        )
        max_shared_downloads = (
            int(row["custom_max_shared_downloads"])
            if row.get("custom_max_shared_downloads") is not None
            else int(row["max_shared_downloads"])
        )
        max_recipients_per_download = (
            int(row["custom_max_recipients_per_download"])
            if row.get("custom_max_recipients_per_download") is not None
            else int(row["max_recipients_per_download"])
        )
        max_concurrent_jobs = (
            int(row["custom_max_concurrent_jobs"])
            if row.get("custom_max_concurrent_jobs") is not None
            else int(row["max_concurrent_jobs"])
        )
        max_threads_per_file = (
            int(row["custom_max_threads_per_file"])
            if row.get("custom_max_threads_per_file") is not None
            else int(row["max_threads_per_file"])
        )
        max_daily_downloads = (
            int(row["custom_max_daily_downloads"])
            if row.get("custom_max_daily_downloads") is not None
            else int(row["max_daily_downloads"])
        )

        return EffectiveAgentPolicy(
            user_id=str(row["user_id"]),
            username=str(row["username"]),
            display_name=str(row["display_name"]),
            email=str(row["email"]),
            role=str(row["role"]),
            agent_type_slug=str(row["agent_type_slug"]),
            agent_type_name=str(row["agent_type_name"]),
            allowed_platforms=allowed_platforms,
            max_storage_bytes=max_storage_bytes,
            can_share_downloads=bool(row["can_share_downloads"]),
            max_shared_downloads=max_shared_downloads,
            max_recipients_per_download=max_recipients_per_download,
            max_concurrent_jobs=max_concurrent_jobs,
            max_threads_per_file=max_threads_per_file,
            max_daily_downloads=max_daily_downloads,
            retention_days=int(row["retention_days"]),
            price_monthly_usd=float(row["price_monthly_usd"]),
            price_annual_usd=float(row["price_annual_usd"]),
            has_custom_overrides=has_custom_overrides,
        )

    def _fetch_user_policy_from_db(self, user_id: str) -> Optional[dict[str, Any]]:
        return self.db.fetchone(
            """
            SELECT
                u.*,
                a.name AS agent_type_name,
                a.allowed_platforms_json,
                a.max_storage_bytes,
                a.can_share_downloads,
                a.max_shared_downloads,
                a.max_recipients_per_download,
                a.max_concurrent_jobs,
                a.max_threads_per_file,
                a.max_daily_downloads,
                a.retention_days,
                a.price_monthly_usd,
                a.price_annual_usd,
                a.updated_at AS plan_updated_at
            FROM users u
            JOIN agent_types a ON a.slug = u.agent_type_slug
            WHERE u.user_id = ?
            """,
            (user_id,),
        )

    def _cache_policy_with_stamps(
        self, policy: EffectiveAgentPolicy, user_updated_at: float, plan_updated_at: float
    ) -> None:
        payload = {
            **policy.to_dict(),
            "_user_updated_at": float(user_updated_at),
            "_plan_updated_at": float(plan_updated_at),
        }
        self.cache.set_json(f"policy:user:{policy.user_id}", payload, ttl_sec=300)

    def _resolve_policy_for_user(self, user_id: str) -> EffectiveAgentPolicy:
        with self._auth_lock:
            stamp = self.db.fetchone(
                """
                SELECT
                    u.is_active,
                    u.updated_at AS user_updated_at,
                    a.updated_at AS plan_updated_at
                FROM users u
                JOIN agent_types a ON a.slug = u.agent_type_slug
                WHERE u.user_id = ?
                """,
                (user_id,),
            )
            if stamp is None:
                self.cache.delete(f"policy:user:{user_id}")
                raise AuthenticationError("User account not found")
            if not bool(stamp["is_active"]):
                self.cache.delete(f"policy:user:{user_id}")
                raise AuthenticationError("User account is disabled")

            cached = self.cache.get_json(f"policy:user:{user_id}")
            if (
                isinstance(cached, dict)
                and cached.get("user_id") == user_id
                and cached.get("_user_updated_at") == float(stamp["user_updated_at"])
                and cached.get("_plan_updated_at") == float(stamp["plan_updated_at"])
            ):
                return EffectiveAgentPolicy.from_dict(cached)

            row = self._fetch_user_policy_from_db(user_id)
            if row is None:
                self.cache.delete(f"policy:user:{user_id}")
                raise AuthenticationError("User account not found")
            if not bool(row["is_active"]):
                self.cache.delete(f"policy:user:{user_id}")
                raise AuthenticationError("User account is disabled")

            policy = self._row_to_policy(row)
            self._cache_policy_with_stamps(
                policy,
                float(row["updated_at"]),
                float(row["plan_updated_at"]),
            )
            return policy

    def _invalidate_user_cache(self, user_id: str) -> None:
        with self._auth_lock:
            self.cache.delete(f"policy:user:{user_id}", f"quota:user:{user_id}")

    def _revoke_all_user_sessions(self, user_id: str) -> None:
        with self._auth_lock:
            rows = self.db.fetchall(
                "SELECT token_hash FROM sessions WHERE user_id = ?", (user_id,)
            )
            if rows:
                session_keys = [f"session:{row['token_hash']}" for row in rows]
                self.cache.delete(*session_keys)
            self.db.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))

    def _create_session_for_user(
        self,
        policy: EffectiveAgentPolicy,
        *,
        ip_address: str = "",
        user_agent: str = "",
        user_updated_at: Optional[float] = None,
        plan_updated_at: Optional[float] = None,
    ) -> dict[str, Any]:
        ttl_hours = max(1, min(720, self._get_setting_int("session_ttl_hours", 24)))
        now = time.time()
        expires_at = now + ttl_hours * 3600.0
        raw_token, token_hash = generate_session_token()

        self.db.execute(
            """
            INSERT INTO sessions (
                token_hash, user_id, ip_address, user_agent, created_at, expires_at, last_seen_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                token_hash,
                policy.user_id,
                _clean_text(ip_address, max_len=64),
                _clean_text(user_agent, max_len=256),
                now,
                expires_at,
                now,
            ),
        )
        cache_ttl = min(300, max(1, int(expires_at - now)))
        self.cache.set_json(
            f"session:{token_hash}",
            {"user_id": policy.user_id, "expires_at": expires_at},
            ttl_sec=cache_ttl,
        )
        if user_updated_at is not None and plan_updated_at is not None:
            self._cache_policy_with_stamps(policy, user_updated_at, plan_updated_at)
        else:
            self._resolve_policy_for_user(policy.user_id)
        return {
            "token": raw_token,
            "expires_at": expires_at,
            "user": policy.to_dict(),
            "quota": self.get_user_quota_summary(policy.user_id),
        }

    def _serialize_plan_row(self, row: dict[str, Any]) -> dict[str, Any]:
        try:
            platforms = [str(p) for p in json.loads(row["allowed_platforms_json"])]
        except (TypeError, ValueError):
            platforms = []
        return {
            "slug": str(row["slug"]),
            "name": str(row["name"]),
            "tagline": str(row.get("tagline", "")),
            "badge_text": str(row.get("badge_text", "")),
            "description": str(row.get("description", "")),
            "price_monthly_usd": float(row["price_monthly_usd"]),
            "price_annual_usd": float(row["price_annual_usd"]),
            "allowed_platforms": platforms,
            "max_storage_bytes": int(row["max_storage_bytes"]),
            "can_share_downloads": bool(row["can_share_downloads"]),
            "max_shared_downloads": int(row["max_shared_downloads"]),
            "max_recipients_per_download": int(row["max_recipients_per_download"]),
            "max_concurrent_jobs": int(row["max_concurrent_jobs"]),
            "max_threads_per_file": int(row["max_threads_per_file"]),
            "max_daily_downloads": int(row["max_daily_downloads"]),
            "retention_days": int(row["retention_days"]),
            "is_active_for_sale": bool(row["is_active_for_sale"]),
            "is_featured": bool(row["is_featured"]),
            "sort_order": int(row.get("sort_order", 0)),
            "created_at": float(row["created_at"]),
            "updated_at": float(row["updated_at"]),
        }

    # ------------------------------------------------------------------
    # Authentication & Session Management
    # ------------------------------------------------------------------
    def login(
        self,
        username: str,
        password: str,
        ip_address: str = "",
        user_agent: str = "",
    ) -> dict[str, Any]:
        """Authenticate a user by username or email and issue a session token."""
        if not isinstance(username, str) or not username.strip():
            raise AuthenticationError("Username is required")
        if not isinstance(password, str) or not password or len(password) > 256:
            raise AuthenticationError("Invalid username or password")

        ident = username.strip().lower()
        client_ip = _clean_text(ip_address, max_len=64) or "local"
        limit = max(1, self._get_setting_int("login_rate_limit_per_min", 20))
        rl_key = f"ratelimit:login:{client_ip}:{ident}"

        existing_attempts_raw = self.cache.get_str(rl_key)
        if existing_attempts_raw is not None:
            try:
                if int(existing_attempts_raw) >= limit:
                    raise RateLimitExceededError(
                        "Too many failed login attempts. Please wait 60 seconds and try again."
                    )
            except ValueError:
                pass

        row = self.db.fetchone(
            """
            SELECT
                u.*,
                a.name AS agent_type_name,
                a.allowed_platforms_json,
                a.max_storage_bytes,
                a.can_share_downloads,
                a.max_shared_downloads,
                a.max_recipients_per_download,
                a.max_concurrent_jobs,
                a.max_threads_per_file,
                a.max_daily_downloads,
                a.retention_days,
                a.price_monthly_usd,
                a.price_annual_usd,
                a.updated_at AS plan_updated_at
            FROM users u
            JOIN agent_types a ON a.slug = u.agent_type_slug
            WHERE LOWER(u.username) = ? OR LOWER(u.email) = ?
            """,
            (ident, ident),
        )

        if row is None or not verify_password(password, str(row["password_hash"])):
            attempts = self.cache.incr_with_ttl(rl_key, ttl_sec=60)
            if attempts > limit:
                raise RateLimitExceededError(
                    "Too many failed login attempts. Please wait 60 seconds and try again."
                )
            raise AuthenticationError("Invalid username or password")

        if not bool(row["is_active"]):
            raise AuthenticationError("Account is disabled")

        self.cache.delete(rl_key)
        policy = self._row_to_policy(row)
        now = time.time()

        with self._auth_lock:
            with self.db.transaction():
                self.db.execute(
                    "UPDATE users SET last_login_at = ?, updated_at = ? WHERE user_id = ?",
                    (now, now, policy.user_id),
                )
                session_payload = self._create_session_for_user(
                    policy,
                    ip_address=ip_address,
                    user_agent=user_agent,
                    user_updated_at=now,
                    plan_updated_at=float(row["plan_updated_at"]),
                )
                self._log_audit(
                    policy.user_id,
                    policy.username,
                    "auth.login",
                    target_type="user",
                    target_id=policy.user_id,
                    ip_address=ip_address,
                )

        return session_payload

    def register(
        self,
        username: str,
        email: str,
        password: str,
        display_name: str = "",
        agent_type_slug: str = "starter",
        ip_address: str = "",
    ) -> dict[str, Any]:
        """Self-register a new standard agent account (admin registration is strictly forbidden)."""
        if not self._get_setting_bool("allow_self_registration", True):
            raise AuthorizationError("Self-registration is currently disabled by administrator")

        client_ip = _clean_text(ip_address, max_len=64) or "local"
        reg_rl_key = f"ratelimit:register:{client_ip}"
        if self.cache.incr_with_ttl(reg_rl_key, ttl_sec=60) > 15:
            raise RateLimitExceededError("Too many registration requests; please try again shortly")

        clean_username = _validate_username(username)
        clean_email = _validate_email(email)
        clean_password = _validate_password_policy(password)
        clean_display = _clean_text(display_name, max_len=80, default=clean_username)
        default_slug = self._get_settings_dict().get("default_register_agent_type", "starter")
        clean_slug = _validate_slug(agent_type_slug or default_slug)

        with self.db.transaction():
            plan_row = self.db.fetchone(
                "SELECT * FROM agent_types WHERE slug = ?", (clean_slug,)
            )
            if plan_row is None:
                raise ResourceNotFoundError(f"Agent plan '{clean_slug}' does not exist")
            if not bool(plan_row["is_active_for_sale"]):
                raise AuthorizationError(f"Agent plan '{clean_slug}' is not available for sale")
            if float(plan_row["price_monthly_usd"]) > 0 and not self._get_setting_bool(
                "allow_demo_self_upgrade", False
            ):
                raise AuthorizationError(
                    "Self-registration on paid plans requires administrator approval"
                )

            dup = self.db.fetchone(
                "SELECT user_id, username, email FROM users WHERE LOWER(username) = ? OR LOWER(email) = ?",
                (clean_username, clean_email),
            )
            if dup is not None:
                if str(dup["username"]).lower() == clean_username:
                    raise SaasError(f"Username '{clean_username}' is already taken")
                raise SaasError(f"Email '{clean_email}' is already registered")

            now = time.time()
            user_id = f"usr_{uuid.uuid4().hex[:12]}"
            pw_hash = hash_password(clean_password)
            self.db.execute(
                """
                INSERT INTO users (
                    user_id, username, email, display_name, password_hash,
                    role, agent_type_slug, is_active, created_at, updated_at, last_login_at
                ) VALUES (?, ?, ?, ?, ?, 'agent', ?, 1, ?, ?, ?)
                """,
                (
                    user_id,
                    clean_username,
                    clean_email,
                    clean_display,
                    pw_hash,
                    clean_slug,
                    now,
                    now,
                    now,
                ),
            )
            self.db.execute(
                """
                INSERT INTO subscriptions (
                    subscription_id, user_id, agent_type_slug, billing_cycle,
                    price_usd, status, started_at, expires_at, created_at
                ) VALUES (?, ?, ?, 'monthly', ?, 'active', ?, ?, ?)
                """,
                (
                    f"sub_{uuid.uuid4().hex[:12]}",
                    user_id,
                    clean_slug,
                    float(plan_row["price_monthly_usd"]),
                    now,
                    now + 30 * 86400,
                    now,
                ),
            )

            full_row = self._fetch_user_policy_from_db(user_id)
            assert full_row is not None
            policy = self._row_to_policy(full_row)
            session_payload = self._create_session_for_user(
                policy,
                ip_address=ip_address,
                user_updated_at=now,
                plan_updated_at=float(plan_row["updated_at"]),
            )
            self._log_audit(
                policy.user_id,
                policy.username,
                "auth.register",
                target_type="user",
                target_id=policy.user_id,
                details={"agent_type_slug": clean_slug},
                ip_address=ip_address,
            )

        return session_payload

    def logout(self, raw_token: str) -> bool:
        """Invalidate a session token in both database and Valkey cache."""
        if not isinstance(raw_token, str) or not raw_token.strip():
            return False
        token_hash = hash_session_token(raw_token)
        with self._auth_lock:
            self.cache.delete(f"session:{token_hash}")
            deleted = self.db.execute(
                "DELETE FROM sessions WHERE token_hash = ?", (token_hash,)
            )
            return deleted > 0

    def authenticate(self, raw_token: str) -> EffectiveAgentPolicy:
        """Validate a session token and return the live EffectiveAgentPolicy."""
        token_hash = hash_session_token(raw_token)
        now = time.time()
        session_cache_key = f"session:{token_hash}"

        with self._auth_lock:
            cached_session = self.cache.get_json(session_cache_key)
            row = self.db.fetchone(
                "SELECT user_id, expires_at FROM sessions WHERE token_hash = ?",
                (token_hash,),
            )
            if row is None:
                self.cache.delete(session_cache_key)
                raise AuthenticationError("Invalid or expired session token")

            expires_at = float(row["expires_at"])
            if expires_at <= now:
                self.cache.delete(session_cache_key)
                self.db.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
                raise AuthenticationError("Session has expired")

            user_id = str(row["user_id"])
            if not isinstance(cached_session, dict) or cached_session.get("user_id") != user_id:
                cache_ttl = min(300, max(1, int(expires_at - now)))
                self.cache.set_json(
                    session_cache_key,
                    {"user_id": user_id, "expires_at": expires_at},
                    ttl_sec=cache_ttl,
                )

            try:
                return self._resolve_policy_for_user(user_id)
            except AuthenticationError:
                self._revoke_all_user_sessions(user_id)
                raise

    def get_demo_accounts(self) -> list[dict[str, Any]]:
        """Return active pre-seeded demo account quick-login descriptors without passwords."""
        if not self._seed_demo_accounts:
            return []
        usernames = [acc["username"] for acc in _DEMO_ACCOUNTS]
        placeholders = ", ".join("?" for _ in usernames)
        rows = self.db.fetchall(
            f"""
            SELECT u.user_id, u.username, u.display_name, u.role, u.agent_type_slug, u.is_active,
                   a.name AS agent_type_name
            FROM users u
            JOIN agent_types a ON a.slug = u.agent_type_slug
            WHERE u.username IN ({placeholders}) AND u.is_active = 1
            """,
            tuple(usernames),
        )
        by_username = {str(r["username"]): r for r in rows}
        result: list[dict[str, Any]] = []
        for acc in _DEMO_ACCOUNTS:
            db_row = by_username.get(acc["username"])
            if db_row is None:
                continue
            result.append(
                {
                    "username": acc["username"],
                    "role": str(db_row["role"]),
                    "agent_type_slug": str(db_row["agent_type_slug"]),
                    "agent_type_name": str(db_row["agent_type_name"]),
                    "display_name": str(db_row["display_name"]),
                }
            )
        return result

    def demo_login(
        self,
        username: str,
        ip_address: str = "",
        user_agent: str = "",
    ) -> dict[str, Any]:
        """Issue a session for a pre-seeded demo account when demo mode is explicitly enabled."""
        if not self._seed_demo_accounts:
            raise AuthorizationError("Demo quick-login is disabled")
        if not isinstance(username, str) or not username.strip():
            raise AuthenticationError("Username is required")

        ident = username.strip().lower()
        demo_usernames = {acc["username"] for acc in _DEMO_ACCOUNTS}
        if ident not in demo_usernames:
            raise AuthorizationError("Demo quick-login is only available for sandbox demo accounts")

        client_ip = _clean_text(ip_address, max_len=64) or "local"
        if self.cache.incr_with_ttl(f"ratelimit:demologin:{client_ip}", ttl_sec=60) > 60:
            raise RateLimitExceededError("Too many demo login requests; please wait a moment")

        row = self.db.fetchone(
            """
            SELECT
                u.*,
                a.name AS agent_type_name,
                a.allowed_platforms_json,
                a.max_storage_bytes,
                a.can_share_downloads,
                a.max_shared_downloads,
                a.max_recipients_per_download,
                a.max_concurrent_jobs,
                a.max_threads_per_file,
                a.max_daily_downloads,
                a.retention_days,
                a.price_monthly_usd,
                a.price_annual_usd,
                a.updated_at AS plan_updated_at
            FROM users u
            JOIN agent_types a ON a.slug = u.agent_type_slug
            WHERE LOWER(u.username) = ?
            """,
            (ident,),
        )
        if row is None:
            raise AuthenticationError("Demo account not found")
        if not bool(row["is_active"]):
            raise AuthenticationError("Demo account is disabled")

        policy = self._row_to_policy(row)
        now = time.time()
        with self._auth_lock:
            with self.db.transaction():
                self.db.execute(
                    "UPDATE users SET last_login_at = ?, updated_at = ? WHERE user_id = ?",
                    (now, now, policy.user_id),
                )
                session_payload = self._create_session_for_user(
                    policy,
                    ip_address=ip_address,
                    user_agent=user_agent,
                    user_updated_at=now,
                    plan_updated_at=float(row["plan_updated_at"]),
                )
                self._log_audit(
                    policy.user_id,
                    policy.username,
                    "auth.demo_login",
                    target_type="user",
                    target_id=policy.user_id,
                    ip_address=ip_address,
                )
        return session_payload

    # ------------------------------------------------------------------
    # Quota Accounting & Download Lifecycle
    # ------------------------------------------------------------------
    def _compute_quota_summary_locked(self, policy: EffectiveAgentPolicy) -> dict[str, Any]:
        now = time.time()
        day_start = _utc_day_start_timestamp()

        storage_row = self.db.fetchone(
            """
            SELECT
                COALESCE(SUM(CASE WHEN file_deleted = 0 AND status = 'completed' THEN downloaded_bytes ELSE 0 END), 0) AS used_bytes,
                COALESCE(SUM(CASE WHEN file_deleted = 0 AND status IN ('queued', 'running', 'merging') THEN reserved_bytes ELSE 0 END), 0) AS reserved_bytes
            FROM job_records
            WHERE owner_id = ?
            """,
            (policy.user_id,),
        )
        used_storage = int(storage_row["used_bytes"]) if storage_row else 0
        reserved_storage = int(storage_row["reserved_bytes"]) if storage_row else 0
        total_accounted = used_storage + reserved_storage
        max_storage = max(0, int(policy.max_storage_bytes))
        remaining_storage = max(0, max_storage - total_accounted)
        storage_percent = (
            round(min(100.0, (total_accounted / max_storage) * 100.0), 2)
            if max_storage > 0
            else 100.0
        )

        share_row = self.db.fetchone(
            """
            SELECT COUNT(*) AS cnt
            FROM download_shares
            WHERE owner_id = ? AND is_revoked = 0 AND (expires_at IS NULL OR expires_at > ?)
            """,
            (policy.user_id, now),
        )
        active_shares = int(share_row["cnt"]) if share_row else 0
        max_shares = max(0, int(policy.max_shared_downloads))
        remaining_shares = max(0, max_shares - active_shares)

        daily_row = self.db.fetchone(
            """
            SELECT COUNT(*) AS cnt
            FROM job_records
            WHERE owner_id = ? AND created_at >= ? AND status != 'cancelled'
            """,
            (policy.user_id, day_start),
        )
        daily_used = int(daily_row["cnt"]) if daily_row else 0

        return {
            "used_storage_bytes": used_storage,
            "reserved_storage_bytes": reserved_storage,
            "total_accounted_bytes": total_accounted,
            "max_storage_bytes": max_storage,
            "remaining_storage_bytes": remaining_storage,
            "storage_percent": storage_percent,
            "active_shared_downloads": active_shares,
            "max_shared_downloads": max_shares,
            "remaining_shared_downloads": remaining_shares,
            "daily_downloads_used": daily_used,
            "max_daily_downloads": int(policy.max_daily_downloads),
        }

    def get_user_quota_summary(self, user_id: str) -> dict[str, Any]:
        """Compute live storage, active share, and daily download quota summary for a user."""
        policy = self._resolve_policy_for_user(user_id)
        return self._compute_quota_summary_locked(policy)

    def authorize_and_reserve_job(
        self,
        policy: EffectiveAgentPolicy,
        job_id: str,
        url: str,
        platform: str,
        title: Optional[str],
        requested_threads: Optional[int],
        estimated_bytes: int = 1024 * 1024,
    ) -> int:
        """Validate role, platform entitlement, daily cap, and atomically reserve storage quota."""
        if policy.role == "viewer":
            raise AuthorizationError("Viewer role cannot start downloads")

        platform_val = (
            platform.value if isinstance(platform, PlatformType) else str(platform).strip().lower()
        )
        if platform_val not in policy.allowed_platforms:
            raise AuthorizationError(
                f"Platform '{platform_val}' is not enabled for your '{policy.agent_type_name}' plan"
            )

        if requested_threads is not None:
            if not _is_strict_int(requested_threads):
                raise SaasError("threads must be an integer")
            threads_allocated = max(1, min(requested_threads, policy.max_threads_per_file))
        else:
            threads_allocated = max(1, policy.max_threads_per_file)

        if not _is_strict_int(estimated_bytes) or estimated_bytes < 0:
            raise SaasError("estimated_bytes must be a non-negative integer")

        reserve_bytes = max(0, int(estimated_bytes))
        now = time.time()

        with self.db.transaction():
            user_row = self.db.fetchone(
                "SELECT is_active FROM users WHERE user_id = ?", (policy.user_id,)
            )
            if user_row is not None and not bool(user_row["is_active"]):
                raise AuthenticationError("User account is disabled")

            active_row = self.db.fetchone(
                """
                SELECT COUNT(*) AS cnt
                FROM job_records
                WHERE owner_id = ? AND file_deleted = 0 AND status IN ('queued', 'running', 'merging')
                """,
                (policy.user_id,),
            )
            active_count = int(active_row["cnt"]) if active_row else 0
            if active_count >= policy.max_concurrent_jobs:
                raise QuotaExceededError(
                    f"Concurrent download limit ({policy.max_concurrent_jobs}) exceeded for your agent plan"
                )

            summary = self._compute_quota_summary_locked(policy)
            if summary["daily_downloads_used"] >= policy.max_daily_downloads:
                raise QuotaExceededError(
                    f"Daily download limit ({policy.max_daily_downloads}) exceeded for your agent plan"
                )

            if (
                summary["used_storage_bytes"] + summary["reserved_storage_bytes"] + reserve_bytes
                > policy.max_storage_bytes
            ):
                raise QuotaExceededError("Storage quota exceeded for your agent plan")

            clean_title = _clean_text(title, max_len=200) if title else None
            self.db.execute(
                """
                INSERT INTO job_records (
                    job_id, owner_id, owner_username, url, platform, title, status,
                    total_bytes, downloaded_bytes, reserved_bytes, threads_allocated,
                    file_deleted, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'queued', 0, 0, ?, ?, 0, ?, ?)
                """,
                (
                    job_id,
                    policy.user_id,
                    policy.username,
                    str(url),
                    platform_val,
                    clean_title,
                    reserve_bytes,
                    threads_allocated,
                    now,
                    now,
                ),
            )

        self.cache.delete(f"quota:user:{policy.user_id}")
        return threads_allocated

    def update_job_progress_and_check_quota(
        self,
        job_id: str,
        status: str,
        downloaded_bytes: int,
        total_bytes: int,
    ) -> bool:
        """Persist live job progress and abort if owner's storage quota would be exceeded."""
        now = time.time()
        dl_bytes = max(0, int(downloaded_bytes))
        tot_bytes = max(0, int(total_bytes))
        projected = max(dl_bytes, tot_bytes)
        status_str = str(status)

        with self.db.transaction():
            job_row = self.db.fetchone(
                """
                SELECT job_id, owner_id, owner_username, reserved_bytes, file_deleted, status
                FROM job_records
                WHERE job_id = ?
                """,
                (job_id,),
            )
            if job_row is None:
                return True
            if bool(job_row["file_deleted"]) or str(job_row["status"]) in (
                "completed",
                "failed",
                "cancelled",
            ):
                return False

            owner_id = str(job_row["owner_id"])
            policy = self._resolve_policy_for_user(owner_id)

            other_row = self.db.fetchone(
                """
                SELECT
                    COALESCE(SUM(CASE WHEN file_deleted = 0 AND status = 'completed' THEN downloaded_bytes ELSE 0 END), 0) AS used_bytes,
                    COALESCE(SUM(CASE WHEN file_deleted = 0 AND status IN ('queued', 'running', 'merging') THEN reserved_bytes ELSE 0 END), 0) AS reserved_bytes
                FROM job_records
                WHERE owner_id = ? AND job_id != ?
                """,
                (owner_id, job_id),
            )
            other_total = (
                int(other_row["used_bytes"]) + int(other_row["reserved_bytes"])
                if other_row
                else 0
            )

            if other_total + projected > policy.max_storage_bytes:
                self.db.execute(
                    """
                    UPDATE job_records
                    SET status = 'failed',
                        reserved_bytes = 0,
                        downloaded_bytes = 0,
                        total_bytes = ?,
                        error_message = 'Storage quota exceeded during download',
                        updated_at = ?
                    WHERE job_id = ?
                    """,
                    (tot_bytes, now, job_id),
                )
                self._log_audit(
                    owner_id,
                    str(job_row["owner_username"]),
                    "job.quota_exceeded",
                    target_type="job",
                    target_id=job_id,
                    details={
                        "other_bytes": other_total,
                        "projected_bytes": projected,
                        "max_storage_bytes": policy.max_storage_bytes,
                    },
                )
                self.cache.delete(f"quota:user:{owner_id}", f"job:progress:{job_id}")
                return False

            new_reserved = max(int(job_row["reserved_bytes"]), projected)
            if status_str in ("completed", "failed", "cancelled"):
                new_reserved = 0

            self.db.execute(
                """
                UPDATE job_records
                SET status = ?,
                    downloaded_bytes = ?,
                    total_bytes = ?,
                    reserved_bytes = ?,
                    updated_at = ?
                WHERE job_id = ? AND file_deleted = 0
                """,
                (status_str, dl_bytes, tot_bytes, new_reserved, now, job_id),
            )

        self.cache.set_json(
            f"job:progress:{job_id}",
            {
                "job_id": job_id,
                "status": status_str,
                "downloaded_bytes": dl_bytes,
                "total_bytes": tot_bytes,
                "updated_at": now,
            },
            ttl_sec=300,
        )
        self.cache.delete(f"quota:user:{owner_id}")
        return True

    def finalize_job_record(
        self,
        job_id: str,
        status: str,
        downloaded_bytes: int,
        total_bytes: int,
        output_path: Optional[str],
        sha256: Optional[str],
        error_message: Optional[str],
    ) -> None:
        """Finalize completed/failed/cancelled job record and release temporary reservations."""
        now = time.time()
        status_str = str(status)
        tot_bytes = max(0, int(total_bytes))
        dl_bytes = max(0, int(downloaded_bytes))

        if status_str == "completed":
            actual_size = max(dl_bytes, tot_bytes)
            if output_path:
                try:
                    p = Path(output_path)
                    if p.exists() and p.is_file() and not p.is_symlink():
                        actual_size = p.stat().st_size
                except OSError:
                    pass
            final_downloaded = actual_size
            final_total = max(tot_bytes, actual_size)
            completed_at: Optional[float] = now
        else:
            final_downloaded = 0
            final_total = tot_bytes
            completed_at = None

        owner_id: Optional[str] = None
        should_unlink_orphan = False
        with self.db.transaction():
            row = self.db.fetchone(
                "SELECT owner_id, file_deleted FROM job_records WHERE job_id = ?", (job_id,)
            )
            if row is None:
                return
            owner_id = str(row["owner_id"])
            if bool(row["file_deleted"]):
                self.db.execute(
                    """
                    UPDATE job_records
                    SET reserved_bytes = 0,
                        downloaded_bytes = 0,
                        updated_at = ?
                    WHERE job_id = ?
                    """,
                    (now, job_id),
                )
                should_unlink_orphan = bool(output_path)
            else:
                self.db.execute(
                    """
                    UPDATE job_records
                    SET status = ?,
                        downloaded_bytes = ?,
                        total_bytes = ?,
                        reserved_bytes = 0,
                        output_path = ?,
                        sha256 = ?,
                        error_message = ?,
                        updated_at = ?,
                        completed_at = COALESCE(completed_at, ?)
                    WHERE job_id = ?
                    """,
                    (
                        status_str,
                        final_downloaded,
                        final_total,
                        output_path,
                        sha256,
                        error_message,
                        now,
                        completed_at,
                        job_id,
                    ),
                )

        if should_unlink_orphan and output_path:
            try:
                orphan = Path(output_path)
                if orphan.exists() and orphan.is_file() and not orphan.is_symlink():
                    orphan.unlink(missing_ok=True)
            except OSError:
                pass

        if owner_id:
            self.cache.delete(f"quota:user:{owner_id}", f"job:progress:{job_id}")

    def delete_user_job_file(
        self,
        actor: EffectiveAgentPolicy,
        job_id: str,
        base_download_dir: Path,
    ) -> dict[str, Any]:
        """Safely delete a job's output file on disk, revoke shares, and reclaim quota."""
        now = time.time()
        base_resolved = Path(base_download_dir).resolve()

        with self.db.transaction():
            row = self.db.fetchone(
                "SELECT * FROM job_records WHERE job_id = ?", (job_id,)
            )
            if row is None:
                raise ResourceNotFoundError(f"Job '{job_id}' not found")
            if actor.user_id != str(row["owner_id"]) and actor.role != "admin":
                raise AuthorizationError("You do not have permission to delete this file")

            reclaimed_bytes = int(row["downloaded_bytes"])
            raw_output_path = row.get("output_path")
            if raw_output_path:
                target = Path(str(raw_output_path))
                if target.is_symlink():
                    raise PathTraversalError("Refusing to delete symlink target path")
                target_resolved = target.resolve()
                if (
                    target_resolved == base_resolved
                    or not target_resolved.is_relative_to(base_resolved)
                ):
                    raise PathTraversalError(
                        "Target file escapes configured download directory"
                    )
                if target_resolved.exists() and target_resolved.is_file():
                    target_resolved.unlink()

            self.db.execute(
                """
                UPDATE job_records
                SET file_deleted = 1,
                    downloaded_bytes = 0,
                    reserved_bytes = 0,
                    updated_at = ?
                WHERE job_id = ?
                """,
                (now, job_id),
            )
            self.db.execute(
                """
                UPDATE download_shares
                SET is_revoked = 1, revoked_at = ?
                WHERE job_id = ? AND is_revoked = 0
                """,
                (now, job_id),
            )
            self._log_audit(
                actor.user_id,
                actor.username,
                "job.file_deleted",
                target_type="job",
                target_id=job_id,
                details={"reclaimed_bytes": reclaimed_bytes},
            )

        owner_id = str(row["owner_id"])
        self.cache.delete(f"quota:user:{owner_id}", f"job:progress:{job_id}")
        return {
            "job_id": job_id,
            "file_deleted": True,
            "reclaimed_bytes": reclaimed_bytes,
            "quota": self.get_user_quota_summary(owner_id),
        }

    # ------------------------------------------------------------------
    # Multi-Tenant Job Visibility & File ACL
    # ------------------------------------------------------------------
    def _db_job_to_dict(self, row: dict[str, Any]) -> dict[str, Any]:
        total_bytes = int(row["total_bytes"])
        downloaded_bytes = int(row["downloaded_bytes"])
        status = str(row["status"])
        if status == "completed":
            progress = 100.0
        elif total_bytes > 0:
            progress = max(0.0, min(100.0, (downloaded_bytes / total_bytes) * 100.0))
        else:
            progress = 0.0

        output_path = row.get("output_path")
        file_name = Path(str(output_path)).name if output_path else None
        return {
            "job_id": str(row["job_id"]),
            "url": str(row["url"]),
            "platform": str(row["platform"]),
            "title": row.get("title"),
            "status": status,
            "total_bytes": total_bytes,
            "downloaded_bytes": downloaded_bytes,
            "progress_percent": progress,
            "speed_bps": 0.0,
            "eta_seconds": 0.0 if status == "completed" else None,
            "threads_allocated": int(row["threads_allocated"]),
            "output_path": output_path,
            "file_name": file_name,
            "sha256": row.get("sha256"),
            "error_message": row.get("error_message"),
            "segments": [],
            "created_at": float(row["created_at"]),
            "updated_at": float(row["updated_at"]),
            "owner_id": str(row["owner_id"]),
            "owner_username": str(row["owner_username"]),
            "file_deleted": bool(row["file_deleted"]),
        }

    def filter_visible_jobs(
        self,
        actor: EffectiveAgentPolicy,
        live_jobs: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Return actor-isolated my_jobs and shared_with_me views merged with live telemetry."""
        now = time.time()
        live_by_id: dict[str, dict[str, Any]] = {}
        for job in live_jobs:
            if isinstance(job, dict) and job.get("job_id"):
                live_by_id[str(job["job_id"])] = dict(job)

        owned_rows = self.db.fetchall(
            """
            SELECT j.*,
                   (SELECT COUNT(*) FROM download_shares s
                    WHERE s.job_id = j.job_id AND s.is_revoked = 0
                      AND (s.expires_at IS NULL OR s.expires_at > ?)) AS active_share_count
            FROM job_records j
            WHERE j.owner_id = ?
            ORDER BY j.created_at DESC
            """,
            (now, actor.user_id),
        )

        my_jobs: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for row in owned_rows:
            jid = str(row["job_id"])
            seen_ids.add(jid)
            base = self._db_job_to_dict(row)
            live = live_by_id.get(jid)
            if live is not None:
                merged = {**base, **live}
                merged["owner_id"] = base["owner_id"]
                merged["owner_username"] = base["owner_username"]
                merged["file_deleted"] = base["file_deleted"]
                if base["file_deleted"]:
                    merged["downloaded_bytes"] = 0
                if not merged.get("file_name") and merged.get("output_path"):
                    merged["file_name"] = Path(str(merged["output_path"])).name
            else:
                merged = base
            merged["active_share_count"] = int(row.get("active_share_count") or 0)
            my_jobs.append(merged)

        for jid, live in live_by_id.items():
            if jid not in seen_ids and live.get("owner_id") == actor.user_id:
                item = dict(live)
                item.setdefault("active_share_count", 0)
                my_jobs.append(item)

        shared_rows = self.db.fetchall(
            """
            SELECT j.*,
                   s.share_id,
                   s.note AS share_note,
                   s.access_count,
                   s.expires_at AS share_expires_at,
                   s.created_at AS shared_at,
                   u.username AS shared_by_username,
                   u.display_name AS shared_by_display_name
            FROM download_shares s
            JOIN job_records j ON j.job_id = s.job_id
            JOIN users u ON u.user_id = s.owner_id
            WHERE s.recipient_id = ?
              AND s.is_revoked = 0
              AND (s.expires_at IS NULL OR s.expires_at > ?)
              AND j.file_deleted = 0
              AND j.status = 'completed'
            ORDER BY s.created_at DESC
            """,
            (actor.user_id, now),
        )

        shared_with_me: list[dict[str, Any]] = []
        for row in shared_rows:
            item = self._db_job_to_dict(row)
            # Redact host filesystem path for non-owner share recipients
            item["output_path"] = None
            item["is_shared"] = True
            item["share_id"] = str(row["share_id"])
            item["share_note"] = str(row.get("share_note") or "")
            item["access_count"] = int(row["access_count"])
            item["share_expires_at"] = row.get("share_expires_at")
            item["shared_at"] = float(row["shared_at"])
            item["shared_by_username"] = str(row["shared_by_username"])
            item["shared_by_display_name"] = str(row["shared_by_display_name"])
            shared_with_me.append(item)

        return {"my_jobs": my_jobs, "shared_with_me": shared_with_me}

    def verify_job_ownership(self, actor: EffectiveAgentPolicy, job_id: str) -> dict[str, Any]:
        """Verify that actor owns job_id (or is admin), returning normalized job record."""
        row = self.db.fetchone(
            "SELECT * FROM job_records WHERE job_id = ?", (job_id,)
        )
        if row is None:
            raise ResourceNotFoundError(f"Job '{job_id}' not found")
        if actor.user_id != str(row["owner_id"]) and actor.role != "admin":
            raise AuthorizationError("You do not have permission to access this job")
        return self._db_job_to_dict(row)

    def verify_job_file_access(self, actor: EffectiveAgentPolicy, job_id: str) -> dict[str, Any]:
        """Verify actor is owner, admin, or active share recipient; increments share access_count."""
        now = time.time()
        with self.db.transaction():
            row = self.db.fetchone(
                "SELECT * FROM job_records WHERE job_id = ?", (job_id,)
            )
            if row is None:
                raise ResourceNotFoundError(f"Job '{job_id}' not found")
            if bool(row["file_deleted"]):
                raise ResourceNotFoundError("File has been deleted")

            result = self._db_job_to_dict(row)
            if actor.user_id == str(row["owner_id"]) or actor.role == "admin":
                result["access_via"] = "owner" if actor.user_id == str(row["owner_id"]) else "admin"
                return result

            share = self.db.fetchone(
                """
                SELECT share_id FROM download_shares
                WHERE job_id = ? AND recipient_id = ? AND is_revoked = 0
                  AND (expires_at IS NULL OR expires_at > ?)
                """,
                (job_id, actor.user_id, now),
            )
            if share is None or str(row["status"]) != "completed":
                raise AuthorizationError("You do not have permission to access this file")

            self.db.execute(
                "UPDATE download_shares SET access_count = access_count + 1 WHERE share_id = ?",
                (share["share_id"],),
            )
            result["access_via"] = "share"
            result["share_id"] = str(share["share_id"])
            return result

    # ------------------------------------------------------------------
    # User-to-User Download Sharing
    # ------------------------------------------------------------------
    def share_download(
        self,
        actor: EffectiveAgentPolicy,
        job_id: str,
        recipient_identifier: str,
        note: str = "",
        expires_in_hours: Optional[int] = None,
    ) -> dict[str, Any]:
        """Share a completed download owned by actor with another active user."""
        if not actor.can_share_downloads:
            raise AuthorizationError("Download sharing is not enabled for your agent plan")
        if not isinstance(recipient_identifier, str) or not recipient_identifier.strip():
            raise SaasError("Recipient identifier is required")

        ident = recipient_identifier.strip()
        ident_lower = ident.lower()
        clean_note = _clean_text(note, max_len=300)

        expires_at: Optional[float] = None
        if expires_in_hours is not None:
            if not _is_strict_int(expires_in_hours) or not (1 <= expires_in_hours <= 8760):
                raise SaasError("expires_in_hours must be an integer between 1 and 8760")
            expires_at = time.time() + expires_in_hours * 3600.0

        now = time.time()
        with self.db.transaction():
            job_row = self.db.fetchone(
                "SELECT * FROM job_records WHERE job_id = ?", (job_id,)
            )
            if job_row is None:
                raise ResourceNotFoundError(f"Job '{job_id}' not found")
            if str(job_row["owner_id"]) != actor.user_id:
                raise AuthorizationError("Only the download owner can share this job")
            if str(job_row["status"]) != "completed" or bool(job_row["file_deleted"]):
                raise SaasError("Only completed, non-deleted downloads can be shared")

            recipient = self.db.fetchone(
                """
                SELECT user_id, username, display_name, email, is_active, agent_type_slug
                FROM users
                WHERE user_id = ? OR LOWER(username) = ? OR LOWER(email) = ?
                """,
                (ident, ident_lower, ident_lower),
            )
            if recipient is None:
                raise ResourceNotFoundError(f"Recipient '{ident}' not found")
            if not bool(recipient["is_active"]):
                raise AuthorizationError("Cannot share with a disabled user account")

            recipient_id = str(recipient["user_id"])
            if recipient_id == actor.user_id:
                raise SaasError("Cannot share a download with yourself")

            existing_share = self.db.fetchone(
                """
                SELECT share_id FROM download_shares
                WHERE job_id = ? AND recipient_id = ? AND is_revoked = 0
                  AND (expires_at IS NULL OR expires_at > ?)
                """,
                (job_id, recipient_id, now),
            )
            if existing_share is not None:
                raise SaasError("This download is already actively shared with that user")

            owner_count_row = self.db.fetchone(
                """
                SELECT COUNT(*) AS cnt FROM download_shares
                WHERE owner_id = ? AND is_revoked = 0 AND (expires_at IS NULL OR expires_at > ?)
                """,
                (actor.user_id, now),
            )
            owner_active = int(owner_count_row["cnt"]) if owner_count_row else 0
            if owner_active >= actor.max_shared_downloads:
                raise QuotaExceededError(
                    f"Shared download quota ({actor.max_shared_downloads}) exceeded for your agent plan"
                )

            job_count_row = self.db.fetchone(
                """
                SELECT COUNT(*) AS cnt FROM download_shares
                WHERE job_id = ? AND is_revoked = 0 AND (expires_at IS NULL OR expires_at > ?)
                """,
                (job_id, now),
            )
            job_active = int(job_count_row["cnt"]) if job_count_row else 0
            if job_active >= actor.max_recipients_per_download:
                raise QuotaExceededError(
                    f"Max recipients per download ({actor.max_recipients_per_download}) exceeded for your agent plan"
                )

            share_id = f"shr_{uuid.uuid4().hex[:12]}"
            self.db.execute(
                """
                INSERT INTO download_shares (
                    share_id, job_id, owner_id, recipient_id, note,
                    access_count, is_revoked, expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, 0, 0, ?, ?)
                """,
                (share_id, job_id, actor.user_id, recipient_id, clean_note, expires_at, now),
            )
            self._log_audit(
                actor.user_id,
                actor.username,
                "share.created",
                target_type="share",
                target_id=share_id,
                details={"job_id": job_id, "recipient_id": recipient_id},
            )

        self.cache.delete(f"quota:user:{actor.user_id}")
        out_path = job_row.get("output_path")
        return {
            "share_id": share_id,
            "job_id": job_id,
            "owner_id": actor.user_id,
            "owner_username": actor.username,
            "recipient_id": recipient_id,
            "recipient_username": str(recipient["username"]),
            "recipient_display_name": str(recipient["display_name"]),
            "note": clean_note,
            "access_count": 0,
            "is_revoked": False,
            "expires_at": expires_at,
            "created_at": now,
            "job_title": job_row.get("title"),
            "platform": str(job_row["platform"]),
            "file_name": Path(str(out_path)).name if out_path else None,
            "file_size_bytes": int(job_row["downloaded_bytes"]),
        }

    def revoke_share(self, actor: EffectiveAgentPolicy, share_id: str) -> dict[str, Any]:
        """Revoke an active share (allowed for share owner or admin)."""
        now = time.time()
        with self.db.transaction():
            row = self.db.fetchone(
                "SELECT * FROM download_shares WHERE share_id = ?", (share_id,)
            )
            if row is None:
                raise ResourceNotFoundError(f"Share '{share_id}' not found")
            if str(row["owner_id"]) != actor.user_id and actor.role != "admin":
                raise AuthorizationError("You do not have permission to revoke this share")

            self.db.execute(
                """
                UPDATE download_shares
                SET is_revoked = 1, revoked_at = COALESCE(revoked_at, ?)
                WHERE share_id = ?
                """,
                (now, share_id),
            )
            self._log_audit(
                actor.user_id,
                actor.username,
                "share.revoked",
                target_type="share",
                target_id=share_id,
                details={"job_id": row["job_id"]},
            )

        owner_id = str(row["owner_id"])
        self.cache.delete(f"quota:user:{owner_id}")
        return {
            "share_id": share_id,
            "job_id": str(row["job_id"]),
            "is_revoked": True,
            "revoked_at": float(row.get("revoked_at") or now),
        }

    def list_shares(self, actor: EffectiveAgentPolicy) -> dict[str, Any]:
        """Return outbound shares, active inbound shares (redacting host path), and share quota."""
        now = time.time()
        outbound_rows = self.db.fetchall(
            """
            SELECT s.*,
                   j.title AS job_title, j.platform, j.output_path,
                   j.downloaded_bytes, j.file_deleted,
                   u.username AS recipient_username, u.display_name AS recipient_display_name
            FROM download_shares s
            JOIN job_records j ON j.job_id = s.job_id
            JOIN users u ON u.user_id = s.recipient_id
            WHERE s.owner_id = ?
            ORDER BY s.created_at DESC
            """,
            (actor.user_id,),
        )
        outbound: list[dict[str, Any]] = []
        active_outbound = 0
        for row in outbound_rows:
            expired = row.get("expires_at") is not None and float(row["expires_at"]) <= now
            revoked = bool(row["is_revoked"])
            if not revoked and not expired:
                active_outbound += 1
            out_path = row.get("output_path")
            outbound.append(
                {
                    "share_id": str(row["share_id"]),
                    "job_id": str(row["job_id"]),
                    "job_title": row.get("job_title"),
                    "platform": str(row["platform"]),
                    "file_name": Path(str(out_path)).name if out_path else None,
                    "file_size_bytes": int(row["downloaded_bytes"]),
                    "file_deleted": bool(row["file_deleted"]),
                    "recipient_id": str(row["recipient_id"]),
                    "recipient_username": str(row["recipient_username"]),
                    "recipient_display_name": str(row["recipient_display_name"]),
                    "note": str(row.get("note") or ""),
                    "access_count": int(row["access_count"]),
                    "is_revoked": revoked,
                    "is_expired": expired,
                    "expires_at": row.get("expires_at"),
                    "created_at": float(row["created_at"]),
                    "revoked_at": row.get("revoked_at"),
                }
            )

        inbound_rows = self.db.fetchall(
            """
            SELECT s.*,
                   j.title AS job_title, j.platform, j.output_path,
                   j.downloaded_bytes, j.sha256,
                   u.username AS owner_username, u.display_name AS owner_display_name
            FROM download_shares s
            JOIN job_records j ON j.job_id = s.job_id
            JOIN users u ON u.user_id = s.owner_id
            WHERE s.recipient_id = ?
              AND s.is_revoked = 0
              AND (s.expires_at IS NULL OR s.expires_at > ?)
              AND j.file_deleted = 0
              AND j.status = 'completed'
            ORDER BY s.created_at DESC
            """,
            (actor.user_id, now),
        )
        inbound: list[dict[str, Any]] = []
        for row in inbound_rows:
            out_path = row.get("output_path")
            inbound.append(
                {
                    "share_id": str(row["share_id"]),
                    "job_id": str(row["job_id"]),
                    "job_title": row.get("job_title"),
                    "platform": str(row["platform"]),
                    "file_name": Path(str(out_path)).name if out_path else None,
                    "file_size_bytes": int(row["downloaded_bytes"]),
                    "sha256": row.get("sha256"),
                    "owner_id": str(row["owner_id"]),
                    "owner_username": str(row["owner_username"]),
                    "owner_display_name": str(row["owner_display_name"]),
                    "note": str(row.get("note") or ""),
                    "access_count": int(row["access_count"]),
                    "expires_at": row.get("expires_at"),
                    "created_at": float(row["created_at"]),
                }
            )

        return {
            "outbound": outbound,
            "inbound": inbound,
            "quota": {
                "used": active_outbound,
                "max": int(actor.max_shared_downloads),
                "max_recipients_per_download": int(actor.max_recipients_per_download),
            },
        }

    def list_user_directory(self, actor: EffectiveAgentPolicy) -> list[dict[str, Any]]:
        """List active peer accounts available as share recipients (excluding actor and emails)."""
        rows = self.db.fetchall(
            """
            SELECT user_id, username, display_name, agent_type_slug, role
            FROM users
            WHERE is_active = 1 AND user_id != ?
            ORDER BY username ASC
            """,
            (actor.user_id,),
        )
        return [
            {
                "user_id": str(r["user_id"]),
                "username": str(r["username"]),
                "display_name": str(r["display_name"]),
                "agent_type_slug": str(r["agent_type_slug"]),
                "role": str(r["role"]),
            }
            for r in rows
        ]

    # ------------------------------------------------------------------
    # Commercial Storefront
    # ------------------------------------------------------------------
    def list_catalog_plans(self) -> list[dict[str, Any]]:
        """List all commercial agent plans currently active for sale, ordered by price."""
        cached = self.cache.get_json("catalog:plans")
        if isinstance(cached, list):
            return cached

        rows = self.db.fetchall(
            """
            SELECT * FROM agent_types
            WHERE is_active_for_sale = 1
            ORDER BY sort_order ASC, price_monthly_usd ASC
            """
        )
        plans = [self._serialize_plan_row(row) for row in rows]
        self.cache.set_json("catalog:plans", plans, ttl_sec=300)
        return plans

    def subscribe_plan(
        self,
        actor: EffectiveAgentPolicy,
        agent_type_slug: str,
        billing_cycle: str = "monthly",
    ) -> dict[str, Any]:
        """Subscribe/switch actor to an active commercial agent plan."""
        cycle = str(billing_cycle or "monthly").strip().lower()
        if cycle not in ("monthly", "annual"):
            raise SaasError("billing_cycle must be 'monthly' or 'annual'")

        if actor.role != "admin" and not self._get_setting_bool("allow_demo_self_upgrade", False):
            raise AuthorizationError("Self-service plan upgrades are currently disabled")

        slug = _validate_slug(agent_type_slug)
        now = time.time()

        with self._auth_lock:
            with self.db.transaction():
                plan_row = self.db.fetchone(
                    "SELECT * FROM agent_types WHERE slug = ?", (slug,)
                )
                if plan_row is None:
                    raise ResourceNotFoundError(f"Agent plan '{slug}' not found")
                if not bool(plan_row["is_active_for_sale"]) and actor.role != "admin":
                    raise AuthorizationError(f"Agent plan '{slug}' is not active for sale")

                price_usd = (
                    float(plan_row["price_annual_usd"])
                    if cycle == "annual"
                    else float(plan_row["price_monthly_usd"])
                )
                duration_days = 365 if cycle == "annual" else 30
                expires_at = now + duration_days * 86400.0
                sub_id = f"sub_{uuid.uuid4().hex[:12]}"

                self.db.execute(
                    "UPDATE subscriptions SET status = 'superseded' WHERE user_id = ? AND status = 'active'",
                    (actor.user_id,),
                )
                self.db.execute(
                    "UPDATE users SET agent_type_slug = ?, updated_at = ? WHERE user_id = ?",
                    (slug, now, actor.user_id),
                )
                self.db.execute(
                    """
                    INSERT INTO subscriptions (
                        subscription_id, user_id, agent_type_slug, billing_cycle,
                        price_usd, status, started_at, expires_at, created_at
                    ) VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?)
                    """,
                    (sub_id, actor.user_id, slug, cycle, price_usd, now, expires_at, now),
                )
                self._log_audit(
                    actor.user_id,
                    actor.username,
                    "plan.subscribed",
                    target_type="agent_type",
                    target_id=slug,
                    details={"billing_cycle": cycle, "price_usd": price_usd},
                )

            self._invalidate_user_cache(actor.user_id)
            updated_policy = self._resolve_policy_for_user(actor.user_id)
        return {
            "user": updated_policy.to_dict(),
            "subscription": {
                "subscription_id": sub_id,
                "agent_type_slug": slug,
                "billing_cycle": cycle,
                "price_usd": price_usd,
                "status": "active",
                "started_at": now,
                "expires_at": expires_at,
            },
            "quota": self.get_user_quota_summary(actor.user_id),
        }

    # ------------------------------------------------------------------
    # Admin Console Operations
    # ------------------------------------------------------------------
    @staticmethod
    def _require_admin(actor: EffectiveAgentPolicy) -> None:
        if actor.role != "admin":
            raise AuthorizationError("Administrator role required")

    def get_admin_overview(self, actor: EffectiveAgentPolicy) -> dict[str, Any]:
        """Return commercial MRR/ARR, storage, share, system settings, and infra health metrics."""
        self._require_admin(actor)
        now = time.time()

        user_rows = self.db.fetchall(
            """
            SELECT
                u.user_id, u.is_active, u.agent_type_slug, u.custom_max_storage_bytes,
                a.name AS plan_name, a.price_monthly_usd, a.price_annual_usd,
                a.max_storage_bytes AS plan_max_storage_bytes, a.is_active_for_sale,
                s.billing_cycle AS sub_cycle, s.price_usd AS sub_price_usd
            FROM users u
            JOIN agent_types a ON a.slug = u.agent_type_slug
            LEFT JOIN subscriptions s
              ON s.user_id = u.user_id AND s.status = 'active'
            """
        )

        # Deduplicate in case multiple active subscriptions exist per user
        seen_users: dict[str, dict[str, Any]] = {}
        for row in user_rows:
            uid = str(row["user_id"])
            if uid not in seen_users:
                seen_users[uid] = row

        total_users = len(seen_users)
        active_users = 0
        total_allocated_bytes = 0
        mrr_usd = 0.0
        arr_usd = 0.0
        plan_counts: dict[str, dict[str, Any]] = {}

        all_plans = self.db.fetchall(
            "SELECT slug, name, price_monthly_usd, is_active_for_sale, sort_order FROM agent_types ORDER BY sort_order ASC"
        )
        for p in all_plans:
            plan_counts[str(p["slug"])] = {
                "slug": str(p["slug"]),
                "name": str(p["name"]),
                "user_count": 0,
                "price_monthly_usd": float(p["price_monthly_usd"]),
                "mrr_usd": 0.0,
                "is_active_for_sale": bool(p["is_active_for_sale"]),
            }

        for row in seen_users.values():
            slug = str(row["agent_type_slug"])
            if bool(row["is_active"]):
                active_users += 1
                effective_storage = (
                    int(row["custom_max_storage_bytes"])
                    if row.get("custom_max_storage_bytes") is not None
                    else int(row["plan_max_storage_bytes"])
                )
                total_allocated_bytes += effective_storage

                cycle = row.get("sub_cycle")
                sub_price = row.get("sub_price_usd")
                if cycle == "annual" and sub_price is not None:
                    annual_rev = float(sub_price)
                    monthly_rev = annual_rev / 12.0
                else:
                    monthly_rev = (
                        float(sub_price)
                        if sub_price is not None
                        else float(row["price_monthly_usd"])
                    )
                    annual_rev = monthly_rev * 12.0

                mrr_usd += monthly_rev
                arr_usd += annual_rev

                if slug in plan_counts:
                    plan_counts[slug]["user_count"] += 1
                    plan_counts[slug]["mrr_usd"] = round(
                        plan_counts[slug]["mrr_usd"] + monthly_rev, 2
                    )

        job_stats = self.db.fetchone(
            """
            SELECT
                COUNT(*) AS total_jobs,
                COALESCE(SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END), 0) AS completed_jobs,
                COALESCE(SUM(CASE WHEN status IN ('queued', 'running', 'merging') THEN 1 ELSE 0 END), 0) AS active_jobs,
                COALESCE(SUM(CASE WHEN file_deleted = 0 AND status = 'completed' THEN downloaded_bytes ELSE 0 END), 0) AS used_bytes,
                COALESCE(SUM(CASE WHEN file_deleted = 0 AND status IN ('queued', 'running', 'merging') THEN reserved_bytes ELSE 0 END), 0) AS reserved_bytes
            FROM job_records
            """
        )

        share_stats = self.db.fetchone(
            """
            SELECT COUNT(*) AS active_shares
            FROM download_shares
            WHERE is_revoked = 0 AND (expires_at IS NULL OR expires_at > ?)
            """,
            (now,),
        )

        return {
            "total_users": total_users,
            "active_users": active_users,
            "total_jobs": int(job_stats["total_jobs"]) if job_stats else 0,
            "completed_jobs": int(job_stats["completed_jobs"]) if job_stats else 0,
            "active_jobs": int(job_stats["active_jobs"]) if job_stats else 0,
            "total_storage_used_bytes": int(job_stats["used_bytes"]) if job_stats else 0,
            "total_storage_reserved_bytes": int(job_stats["reserved_bytes"]) if job_stats else 0,
            "total_storage_allocated_bytes": total_allocated_bytes,
            "total_active_shares": int(share_stats["active_shares"]) if share_stats else 0,
            "mrr_usd": round(mrr_usd, 2),
            "arr_usd": round(arr_usd, 2),
            "subscribers_by_plan": list(plan_counts.values()),
            "database": self.db.health_info(),
            "cache": self.cache.health_info(),
            "settings": self._get_settings_dict(),
        }

    def list_all_agent_types(self, actor: EffectiveAgentPolicy) -> list[dict[str, Any]]:
        """List all agent types (including off-sale tiers) with subscriber counts."""
        self._require_admin(actor)
        rows = self.db.fetchall(
            """
            SELECT a.*,
                   (SELECT COUNT(*) FROM users u WHERE u.agent_type_slug = a.slug) AS subscriber_count
            FROM agent_types a
            ORDER BY a.sort_order ASC, a.price_monthly_usd ASC
            """
        )
        result: list[dict[str, Any]] = []
        for row in rows:
            item = self._serialize_plan_row(row)
            item["subscriber_count"] = int(row.get("subscriber_count") or 0)
            result.append(item)
        return result

    def upsert_agent_type(
        self, actor: EffectiveAgentPolicy, payload: dict[str, Any]
    ) -> dict[str, Any]:
        """Create or update a commercial agent type plan and invalidate cached policies."""
        self._require_admin(actor)
        if not isinstance(payload, dict):
            raise SaasError("Payload must be a dictionary")

        slug = _validate_slug(payload.get("slug"))
        existing = self.db.fetchone("SELECT * FROM agent_types WHERE slug = ?", (slug,))
        existing_data = self._serialize_plan_row(existing) if existing is not None else None

        raw_name = payload.get("name", existing_data["name"] if existing_data else None)
        name = _clean_text(raw_name, max_len=64)
        if not name:
            raise SaasError("Plan name is required")

        tagline = _clean_text(
            payload.get("tagline", existing_data["tagline"] if existing_data else ""),
            max_len=140,
        )
        badge_text = _clean_text(
            payload.get("badge_text", existing_data["badge_text"] if existing_data else ""),
            max_len=40,
        )
        description = _clean_text(
            payload.get("description", existing_data["description"] if existing_data else ""),
            max_len=400,
        )

        price_monthly = payload.get(
            "price_monthly_usd",
            existing_data["price_monthly_usd"] if existing_data else 0.0,
        )
        price_annual = payload.get(
            "price_annual_usd",
            existing_data["price_annual_usd"] if existing_data else 0.0,
        )
        if not _is_strict_finite_number(price_monthly) or not (0.0 <= float(price_monthly) <= 100_000.0):
            raise SaasError("price_monthly_usd must be a finite number between 0 and 100000")
        if not _is_strict_finite_number(price_annual) or not (0.0 <= float(price_annual) <= 1_000_000.0):
            raise SaasError("price_annual_usd must be a finite number between 0 and 1000000")

        raw_platforms = payload.get(
            "allowed_platforms",
            existing_data["allowed_platforms"] if existing_data else None,
        )
        allowed_platforms = _validate_platforms(raw_platforms)

        max_storage_bytes = payload.get(
            "max_storage_bytes",
            existing_data["max_storage_bytes"] if existing_data else 50 * 1024 * 1024,
        )
        if not _is_strict_int(max_storage_bytes) or not (
            _MIN_STORAGE_BYTES <= max_storage_bytes <= _MAX_STORAGE_BYTES
        ):
            raise SaasError("max_storage_bytes must be an integer between 1 MB and 10 TB")

        can_share_downloads = payload.get(
            "can_share_downloads",
            existing_data["can_share_downloads"] if existing_data else True,
        )
        if not isinstance(can_share_downloads, bool):
            raise SaasError("can_share_downloads must be a boolean")

        max_shared_downloads = payload.get(
            "max_shared_downloads",
            existing_data["max_shared_downloads"] if existing_data else 5,
        )
        if not _is_strict_int(max_shared_downloads) or not (0 <= max_shared_downloads <= 100_000):
            raise SaasError("max_shared_downloads must be an integer between 0 and 100000")

        max_recipients = payload.get(
            "max_recipients_per_download",
            existing_data["max_recipients_per_download"] if existing_data else 2,
        )
        if not _is_strict_int(max_recipients) or not (0 <= max_recipients <= 10_000):
            raise SaasError("max_recipients_per_download must be an integer between 0 and 10000")

        max_concurrent = payload.get(
            "max_concurrent_jobs",
            existing_data["max_concurrent_jobs"] if existing_data else 2,
        )
        if not _is_strict_int(max_concurrent) or not (1 <= max_concurrent <= 64):
            raise SaasError("max_concurrent_jobs must be an integer between 1 and 64")

        max_threads = payload.get(
            "max_threads_per_file",
            existing_data["max_threads_per_file"] if existing_data else 2,
        )
        if not _is_strict_int(max_threads) or not (1 <= max_threads <= 16):
            raise SaasError("max_threads_per_file must be an integer between 1 and 16")

        max_daily = payload.get(
            "max_daily_downloads",
            existing_data["max_daily_downloads"] if existing_data else 20,
        )
        if not _is_strict_int(max_daily) or not (0 <= max_daily <= 100_000):
            raise SaasError("max_daily_downloads must be an integer between 0 and 100000")

        retention_days = payload.get(
            "retention_days",
            existing_data["retention_days"] if existing_data else 30,
        )
        if not _is_strict_int(retention_days) or not (1 <= retention_days <= 3650):
            raise SaasError("retention_days must be an integer between 1 and 3650")

        is_active_for_sale = payload.get(
            "is_active_for_sale",
            existing_data["is_active_for_sale"] if existing_data else True,
        )
        if not isinstance(is_active_for_sale, bool):
            raise SaasError("is_active_for_sale must be a boolean")

        is_featured = payload.get(
            "is_featured",
            existing_data["is_featured"] if existing_data else False,
        )
        if not isinstance(is_featured, bool):
            raise SaasError("is_featured must be a boolean")

        sort_order = payload.get(
            "sort_order",
            existing_data["sort_order"] if existing_data else 10,
        )
        if not _is_strict_int(sort_order) or not (0 <= sort_order <= 10_000):
            raise SaasError("sort_order must be an integer between 0 and 10000")

        now = time.time()
        with self._auth_lock:
            with self.db.transaction():
                if existing is None:
                    self.db.execute(
                        """
                        INSERT INTO agent_types (
                            slug, name, tagline, badge_text, description,
                            price_monthly_usd, price_annual_usd, allowed_platforms_json,
                            max_storage_bytes, can_share_downloads, max_shared_downloads,
                            max_recipients_per_download, max_concurrent_jobs,
                            max_threads_per_file, max_daily_downloads, retention_days,
                            is_active_for_sale, is_featured, sort_order, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            slug,
                            name,
                            tagline,
                            badge_text,
                            description,
                            float(price_monthly),
                            float(price_annual),
                            json.dumps(allowed_platforms),
                            int(max_storage_bytes),
                            1 if can_share_downloads else 0,
                            int(max_shared_downloads),
                            int(max_recipients),
                            int(max_concurrent),
                            int(max_threads),
                            int(max_daily),
                            int(retention_days),
                            1 if is_active_for_sale else 0,
                            1 if is_featured else 0,
                            int(sort_order),
                            now,
                            now,
                        ),
                    )
                else:
                    self.db.execute(
                        """
                        UPDATE agent_types
                        SET name = ?, tagline = ?, badge_text = ?, description = ?,
                            price_monthly_usd = ?, price_annual_usd = ?, allowed_platforms_json = ?,
                            max_storage_bytes = ?, can_share_downloads = ?, max_shared_downloads = ?,
                            max_recipients_per_download = ?, max_concurrent_jobs = ?,
                            max_threads_per_file = ?, max_daily_downloads = ?, retention_days = ?,
                            is_active_for_sale = ?, is_featured = ?, sort_order = ?, updated_at = ?
                        WHERE slug = ?
                        """,
                        (
                            name,
                            tagline,
                            badge_text,
                            description,
                            float(price_monthly),
                            float(price_annual),
                            json.dumps(allowed_platforms),
                            int(max_storage_bytes),
                            1 if can_share_downloads else 0,
                            int(max_shared_downloads),
                            int(max_recipients),
                            int(max_concurrent),
                            int(max_threads),
                            int(max_daily),
                            int(retention_days),
                            1 if is_active_for_sale else 0,
                            1 if is_featured else 0,
                            int(sort_order),
                            now,
                            slug,
                        ),
                    )

                self._log_audit(
                    actor.user_id,
                    actor.username,
                    "admin.agent_type_upserted",
                    target_type="agent_type",
                    target_id=slug,
                    details={"name": name, "price_monthly_usd": float(price_monthly)},
                )

            self.cache.delete("catalog:plans")
            self.cache.delete_prefix("policy:user:")
            self.cache.delete_prefix("quota:user:")

        updated_row = self.db.fetchone("SELECT * FROM agent_types WHERE slug = ?", (slug,))
        assert updated_row is not None
        return self._serialize_plan_row(updated_row)

    def _serialize_admin_user_row(self, row: dict[str, Any]) -> dict[str, Any]:
        policy = self._row_to_policy(row)
        quota = self._compute_quota_summary_locked(policy)
        custom_platforms: Optional[list[str]] = None
        if row.get("custom_allowed_platforms_json"):
            try:
                custom_platforms = [
                    str(p) for p in json.loads(str(row["custom_allowed_platforms_json"]))
                ]
            except ValueError:
                custom_platforms = None

        return {
            **policy.to_dict(),
            "is_active": bool(row["is_active"]),
            "created_at": float(row["created_at"]),
            "updated_at": float(row["updated_at"]),
            "last_login_at": row.get("last_login_at"),
            "quota": quota,
            "custom_overrides": {
                "custom_allowed_platforms": custom_platforms,
                "custom_max_storage_bytes": (
                    int(row["custom_max_storage_bytes"])
                    if row.get("custom_max_storage_bytes") is not None
                    else None
                ),
                "custom_max_shared_downloads": (
                    int(row["custom_max_shared_downloads"])
                    if row.get("custom_max_shared_downloads") is not None
                    else None
                ),
                "custom_max_recipients_per_download": (
                    int(row["custom_max_recipients_per_download"])
                    if row.get("custom_max_recipients_per_download") is not None
                    else None
                ),
                "custom_max_concurrent_jobs": (
                    int(row["custom_max_concurrent_jobs"])
                    if row.get("custom_max_concurrent_jobs") is not None
                    else None
                ),
                "custom_max_threads_per_file": (
                    int(row["custom_max_threads_per_file"])
                    if row.get("custom_max_threads_per_file") is not None
                    else None
                ),
                "custom_max_daily_downloads": (
                    int(row["custom_max_daily_downloads"])
                    if row.get("custom_max_daily_downloads") is not None
                    else None
                ),
            },
        }

    def list_all_users(self, actor: EffectiveAgentPolicy) -> list[dict[str, Any]]:
        """List all tenant users with live quota summaries and custom overrides (no hashes)."""
        self._require_admin(actor)
        rows = self.db.fetchall(
            """
            SELECT
                u.*,
                a.name AS agent_type_name,
                a.allowed_platforms_json,
                a.max_storage_bytes,
                a.can_share_downloads,
                a.max_shared_downloads,
                a.max_recipients_per_download,
                a.max_concurrent_jobs,
                a.max_threads_per_file,
                a.max_daily_downloads,
                a.retention_days,
                a.price_monthly_usd,
                a.price_annual_usd
            FROM users u
            JOIN agent_types a ON a.slug = u.agent_type_slug
            ORDER BY u.created_at ASC
            """
        )
        return [self._serialize_admin_user_row(row) for row in rows]

    def admin_create_user(
        self, actor: EffectiveAgentPolicy, payload: dict[str, Any]
    ) -> dict[str, Any]:
        """Create a new user account with explicit role, plan, and optional overrides."""
        self._require_admin(actor)
        if not isinstance(payload, dict):
            raise SaasError("Payload must be a dictionary")

        username = _validate_username(payload.get("username"))
        email = _validate_email(payload.get("email"))
        password = _validate_password_policy(payload.get("password"))
        display_name = _clean_text(payload.get("display_name"), max_len=80, default=username)
        role = str(payload.get("role", "agent")).strip().lower()
        if role not in _VALID_ROLES:
            raise SaasError(f"Invalid role '{role}'; must be one of {sorted(_VALID_ROLES)}")

        agent_type_slug = _validate_slug(payload.get("agent_type_slug", "starter"))
        is_active = payload.get("is_active", True)
        if not isinstance(is_active, bool):
            raise SaasError("is_active must be a boolean")

        custom_platforms_json: Optional[str] = None
        if payload.get("custom_allowed_platforms") is not None:
            custom_platforms_json = json.dumps(
                _validate_platforms(payload["custom_allowed_platforms"])
            )

        custom_storage = payload.get("custom_max_storage_bytes")
        if custom_storage is not None:
            if not _is_strict_int(custom_storage) or not (
                _MIN_STORAGE_BYTES <= custom_storage <= _MAX_STORAGE_BYTES
            ):
                raise SaasError("custom_max_storage_bytes must be between 1 MB and 10 TB")

        custom_shares = payload.get("custom_max_shared_downloads")
        if custom_shares is not None:
            if not _is_strict_int(custom_shares) or not (0 <= custom_shares <= 100_000):
                raise SaasError("custom_max_shared_downloads must be between 0 and 100000")

        now = time.time()
        user_id = f"usr_{uuid.uuid4().hex[:12]}"
        pw_hash = hash_password(password)

        with self.db.transaction():
            plan = self.db.fetchone(
                "SELECT slug, price_monthly_usd FROM agent_types WHERE slug = ?",
                (agent_type_slug,),
            )
            if plan is None:
                raise ResourceNotFoundError(f"Agent plan '{agent_type_slug}' not found")

            dup = self.db.fetchone(
                "SELECT username, email FROM users WHERE LOWER(username) = ? OR LOWER(email) = ?",
                (username, email),
            )
            if dup is not None:
                if str(dup["username"]).lower() == username:
                    raise SaasError(f"Username '{username}' is already taken")
                raise SaasError(f"Email '{email}' is already registered")

            self.db.execute(
                """
                INSERT INTO users (
                    user_id, username, email, display_name, password_hash,
                    role, agent_type_slug, is_active,
                    custom_allowed_platforms_json, custom_max_storage_bytes,
                    custom_max_shared_downloads, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    username,
                    email,
                    display_name,
                    pw_hash,
                    role,
                    agent_type_slug,
                    1 if is_active else 0,
                    custom_platforms_json,
                    custom_storage,
                    custom_shares,
                    now,
                    now,
                ),
            )
            self.db.execute(
                """
                INSERT INTO subscriptions (
                    subscription_id, user_id, agent_type_slug, billing_cycle,
                    price_usd, status, started_at, expires_at, created_at
                ) VALUES (?, ?, ?, 'monthly', ?, 'active', ?, ?, ?)
                """,
                (
                    f"sub_{uuid.uuid4().hex[:12]}",
                    user_id,
                    agent_type_slug,
                    float(plan["price_monthly_usd"]),
                    now,
                    now + 30 * 86400.0,
                    now,
                ),
            )
            self._log_audit(
                actor.user_id,
                actor.username,
                "admin.user_created",
                target_type="user",
                target_id=user_id,
                details={"username": username, "role": role, "agent_type_slug": agent_type_slug},
            )

        row = self._fetch_user_policy_from_db(user_id)
        assert row is not None
        return self._serialize_admin_user_row(row)

    def admin_update_user(
        self,
        actor: EffectiveAgentPolicy,
        target_user_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Update a user's role, plan, active status, password, or per-agent overrides."""
        self._require_admin(actor)
        if not isinstance(payload, dict):
            raise SaasError("Payload must be a dictionary")

        now = time.time()
        should_revoke_sessions = False

        with self._auth_lock:
            with self.db.transaction():
                target = self.db.fetchone(
                    "SELECT * FROM users WHERE user_id = ?", (target_user_id,)
                )
                if target is None:
                    raise ResourceNotFoundError(f"User '{target_user_id}' not found")

                new_role = str(target["role"])
                if "role" in payload and payload["role"] is not None:
                    candidate_role = str(payload["role"]).strip().lower()
                    if candidate_role not in _VALID_ROLES:
                        raise SaasError(f"Invalid role '{candidate_role}'")
                    new_role = candidate_role

                new_is_active = bool(target["is_active"])
                if "is_active" in payload and payload["is_active"] is not None:
                    if not isinstance(payload["is_active"], bool):
                        raise SaasError("is_active must be a boolean")
                    new_is_active = payload["is_active"]

                if target_user_id == actor.user_id and (not new_is_active or new_role != "admin"):
                    other_admin = self.db.fetchone(
                        "SELECT user_id FROM users WHERE role = 'admin' AND is_active = 1 AND user_id != ?",
                        (actor.user_id,),
                    )
                    if other_admin is None:
                        raise AuthorizationError(
                            "Cannot demote or disable the only active administrator"
                        )

                new_slug = str(target["agent_type_slug"])
                if "agent_type_slug" in payload and payload["agent_type_slug"] is not None:
                    new_slug = _validate_slug(payload["agent_type_slug"])
                    plan = self.db.fetchone(
                        "SELECT slug, price_monthly_usd FROM agent_types WHERE slug = ?",
                        (new_slug,),
                    )
                    if plan is None:
                        raise ResourceNotFoundError(f"Agent plan '{new_slug}' not found")
                    if new_slug != str(target["agent_type_slug"]):
                        self.db.execute(
                            "UPDATE subscriptions SET status = 'superseded' WHERE user_id = ? AND status = 'active'",
                            (target_user_id,),
                        )
                        self.db.execute(
                            """
                            INSERT INTO subscriptions (
                                subscription_id, user_id, agent_type_slug, billing_cycle,
                                price_usd, status, started_at, expires_at, created_at
                            ) VALUES (?, ?, ?, 'monthly', ?, 'active', ?, ?, ?)
                            """,
                            (
                                f"sub_{uuid.uuid4().hex[:12]}",
                                target_user_id,
                                new_slug,
                                float(plan["price_monthly_usd"]),
                                now,
                                now + 30 * 86400.0,
                                now,
                            ),
                        )

                new_display = str(target["display_name"])
                if "display_name" in payload and payload["display_name"] is not None:
                    new_display = _clean_text(payload["display_name"], max_len=80, default=new_display)

                new_email = str(target["email"])
                if "email" in payload and payload["email"] is not None:
                    new_email = _validate_email(payload["email"])
                    dup_email = self.db.fetchone(
                        "SELECT user_id FROM users WHERE LOWER(email) = ? AND user_id != ?",
                        (new_email, target_user_id),
                    )
                    if dup_email is not None:
                        raise SaasError(f"Email '{new_email}' is already in use")

                new_pw_hash = str(target["password_hash"])
                raw_new_pw = payload.get("password", payload.get("new_password"))
                if isinstance(raw_new_pw, str) and raw_new_pw != "":
                    new_pw_hash = hash_password(_validate_password_policy(raw_new_pw))
                    should_revoke_sessions = True

                custom_platforms_json = target.get("custom_allowed_platforms_json")
                if "custom_allowed_platforms" in payload:
                    val = payload["custom_allowed_platforms"]
                    custom_platforms_json = (
                        None if val is None else json.dumps(_validate_platforms(val))
                    )

                custom_storage = target.get("custom_max_storage_bytes")
                if "custom_max_storage_bytes" in payload:
                    val = payload["custom_max_storage_bytes"]
                    if val is not None:
                        if not _is_strict_int(val) or not (
                            _MIN_STORAGE_BYTES <= val <= _MAX_STORAGE_BYTES
                        ):
                            raise SaasError("custom_max_storage_bytes must be between 1 MB and 10 TB")
                    custom_storage = val

                custom_shares = target.get("custom_max_shared_downloads")
                if "custom_max_shared_downloads" in payload:
                    val = payload["custom_max_shared_downloads"]
                    if val is not None:
                        if not _is_strict_int(val) or not (0 <= val <= 100_000):
                            raise SaasError("custom_max_shared_downloads must be between 0 and 100000")
                    custom_shares = val

                custom_recipients = target.get("custom_max_recipients_per_download")
                if "custom_max_recipients_per_download" in payload:
                    val = payload["custom_max_recipients_per_download"]
                    if val is not None:
                        if not _is_strict_int(val) or not (0 <= val <= 10_000):
                            raise SaasError(
                                "custom_max_recipients_per_download must be between 0 and 10000"
                            )
                    custom_recipients = val

                custom_concurrent = target.get("custom_max_concurrent_jobs")
                if "custom_max_concurrent_jobs" in payload:
                    val = payload["custom_max_concurrent_jobs"]
                    if val is not None:
                        if not _is_strict_int(val) or not (1 <= val <= 64):
                            raise SaasError("custom_max_concurrent_jobs must be between 1 and 64")
                    custom_concurrent = val

                custom_threads = target.get("custom_max_threads_per_file")
                if "custom_max_threads_per_file" in payload:
                    val = payload["custom_max_threads_per_file"]
                    if val is not None:
                        if not _is_strict_int(val) or not (1 <= val <= 16):
                            raise SaasError("custom_max_threads_per_file must be between 1 and 16")
                    custom_threads = val

                custom_daily = target.get("custom_max_daily_downloads")
                if "custom_max_daily_downloads" in payload:
                    val = payload["custom_max_daily_downloads"]
                    if val is not None:
                        if not _is_strict_int(val) or not (0 <= val <= 100_000):
                            raise SaasError("custom_max_daily_downloads must be between 0 and 100000")
                    custom_daily = val

                self.db.execute(
                    """
                    UPDATE users
                    SET display_name = ?, email = ?, password_hash = ?, role = ?,
                        agent_type_slug = ?, is_active = ?,
                        custom_allowed_platforms_json = ?, custom_max_storage_bytes = ?,
                        custom_max_shared_downloads = ?, custom_max_recipients_per_download = ?,
                        custom_max_concurrent_jobs = ?, custom_max_threads_per_file = ?,
                        custom_max_daily_downloads = ?, updated_at = ?
                    WHERE user_id = ?
                    """,
                    (
                        new_display,
                        new_email,
                        new_pw_hash,
                        new_role,
                        new_slug,
                        1 if new_is_active else 0,
                        custom_platforms_json,
                        custom_storage,
                        custom_shares,
                        custom_recipients,
                        custom_concurrent,
                        custom_threads,
                        custom_daily,
                        now,
                        target_user_id,
                    ),
                )

                if not new_is_active or should_revoke_sessions:
                    self._revoke_all_user_sessions(target_user_id)

                self._log_audit(
                    actor.user_id,
                    actor.username,
                    "admin.user_updated",
                    target_type="user",
                    target_id=target_user_id,
                    details={
                        "role": new_role,
                        "agent_type_slug": new_slug,
                        "is_active": new_is_active,
                    },
                )

            self._invalidate_user_cache(target_user_id)
            updated_row = self._fetch_user_policy_from_db(target_user_id)
            assert updated_row is not None
            return self._serialize_admin_user_row(updated_row)

    def list_audit_logs(
        self, actor: EffectiveAgentPolicy, limit: int = 100
    ) -> list[dict[str, Any]]:
        """Return recent security and commercial audit logs (admin only)."""
        self._require_admin(actor)
        if not _is_strict_int(limit) or not (1 <= limit <= 1000):
            raise SaasError("limit must be an integer between 1 and 1000")

        rows = self.db.fetchall(
            "SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?", (limit,)
        )
        result: list[dict[str, Any]] = []
        for row in rows:
            try:
                details = json.loads(str(row.get("details_json") or "{}"))
            except ValueError:
                details = {}
            result.append(
                {
                    "log_id": str(row["log_id"]),
                    "actor_id": row.get("actor_id"),
                    "actor_username": row.get("actor_username"),
                    "action": str(row["action"]),
                    "target_type": str(row.get("target_type") or ""),
                    "target_id": str(row.get("target_id") or ""),
                    "details": details,
                    "ip_address": str(row.get("ip_address") or ""),
                    "created_at": float(row["created_at"]),
                }
            )
        return result

    def update_system_settings(
        self, actor: EffectiveAgentPolicy, payload: dict[str, Any]
    ) -> dict[str, str]:
        """Validate and persist global SaaS platform settings (admin only)."""
        self._require_admin(actor)
        if not isinstance(payload, dict) or not payload:
            raise SaasError("Settings payload must be a non-empty dictionary")

        validated: dict[str, str] = {}
        for key, raw_val in payload.items():
            if key in ("allow_self_registration", "allow_demo_self_upgrade"):
                if isinstance(raw_val, bool):
                    validated[key] = "true" if raw_val else "false"
                elif isinstance(raw_val, str) and raw_val.strip().lower() in ("true", "false"):
                    validated[key] = raw_val.strip().lower()
                else:
                    raise SaasError(f"Setting '{key}' must be a boolean")
            elif key == "session_ttl_hours":
                try:
                    val = int(raw_val) if not isinstance(raw_val, bool) else -1
                except (TypeError, ValueError):
                    val = -1
                if not (1 <= val <= 720):
                    raise SaasError("session_ttl_hours must be an integer between 1 and 720")
                validated[key] = str(val)
            elif key == "login_rate_limit_per_min":
                try:
                    val = int(raw_val) if not isinstance(raw_val, bool) else -1
                except (TypeError, ValueError):
                    val = -1
                if not (1 <= val <= 1000):
                    raise SaasError("login_rate_limit_per_min must be an integer between 1 and 1000")
                validated[key] = str(val)
            elif key == "default_register_agent_type":
                slug = _validate_slug(raw_val)
                if self.db.fetchone("SELECT slug FROM agent_types WHERE slug = ?", (slug,)) is None:
                    raise ResourceNotFoundError(f"Agent plan '{slug}' not found")
                validated[key] = slug
            elif key == "site_name":
                cleaned = _clean_text(raw_val, max_len=64)
                if not cleaned:
                    raise SaasError("site_name must be a non-empty string")
                validated[key] = cleaned
            else:
                raise SaasError(f"Unknown system setting '{key}'")

        now = time.time()
        with self.db.transaction():
            for key, val in validated.items():
                existing = self.db.fetchone(
                    "SELECT setting_key FROM system_settings WHERE setting_key = ?", (key,)
                )
                if existing is None:
                    self.db.execute(
                        """
                        INSERT INTO system_settings (setting_key, setting_value, updated_by, updated_at)
                        VALUES (?, ?, ?, ?)
                        """,
                        (key, val, actor.username, now),
                    )
                else:
                    self.db.execute(
                        """
                        UPDATE system_settings
                        SET setting_value = ?, updated_by = ?, updated_at = ?
                        WHERE setting_key = ?
                        """,
                        (val, actor.username, now, key),
                    )
            self._log_audit(
                actor.user_id,
                actor.username,
                "admin.settings_updated",
                target_type="system_settings",
                target_id="global",
                details=validated,
            )

        return self._get_settings_dict()
