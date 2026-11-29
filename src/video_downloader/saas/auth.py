"""Authentication, password hashing, session token helpers, and effective policy models."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import secrets
from typing import Any


PBKDF2_ALGORITHM = "pbkdf2_sha256"
DEFAULT_PBKDF2_ITERATIONS = 600_000
MIN_PBKDF2_ITERATIONS = 10_000
MAX_PBKDF2_ITERATIONS = 5_000_000
MAX_PASSWORD_INPUT_LEN = 1024


class SaasError(ValueError):
    """Base exception for multi-tenant SaaS operations."""


class AuthenticationError(SaasError):
    """Raised when credentials or session tokens are missing, invalid, or expired."""


class AuthorizationError(SaasError):
    """Raised when an authenticated actor lacks permission for an action or resource."""


class QuotaExceededError(SaasError):
    """Raised when an agent plan quota (storage, shares, recipients, or daily jobs) is exceeded."""


class RateLimitExceededError(SaasError):
    """Raised when too many authentication or API requests occur in a short window."""


class ResourceNotFoundError(SaasError):
    """Raised when a requested SaaS entity (user, plan, job, share) does not exist."""


def hash_password(password: str, iterations: int = DEFAULT_PBKDF2_ITERATIONS) -> str:
    """Hash a password using PBKDF2-HMAC-SHA256 with a random 16-byte salt."""
    if not isinstance(password, str) or not password:
        raise SaasError("Password must be a non-empty string")
    if len(password) > MAX_PASSWORD_INPUT_LEN:
        raise SaasError("Password length exceeds supported maximum")
    if (
        isinstance(iterations, bool)
        or not isinstance(iterations, int)
        or not (MIN_PBKDF2_ITERATIONS <= iterations <= MAX_PBKDF2_ITERATIONS)
    ):
        raise SaasError(
            f"PBKDF2 iterations must be an integer between {MIN_PBKDF2_ITERATIONS} and {MAX_PBKDF2_ITERATIONS}"
        )

    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"{PBKDF2_ALGORITHM}${iterations}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2-HMAC-SHA256 hash in constant time."""
    if not isinstance(password, str) or not password or len(password) > MAX_PASSWORD_INPUT_LEN:
        return False
    if not isinstance(stored_hash, str) or not stored_hash:
        return False

    parts = stored_hash.split("$")
    if len(parts) != 4:
        return False

    algorithm, iter_str, salt_hex, expected_hex = parts
    if algorithm != PBKDF2_ALGORITHM:
        return False

    try:
        iterations = int(iter_str)
        if not (1 <= iterations <= MAX_PBKDF2_ITERATIONS):
            return False
        salt = bytes.fromhex(salt_hex)
        expected_digest = bytes.fromhex(expected_hex)
    except ValueError:
        return False

    if not salt or not expected_digest:
        return False

    computed_digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations
    )
    return hmac.compare_digest(computed_digest, expected_digest)


def hash_session_token(raw_token: str) -> str:
    """Compute the SHA-256 hex digest of a raw bearer/cookie session token."""
    if not isinstance(raw_token, str) or not raw_token.strip():
        raise AuthenticationError("Session token must be a non-empty string")
    return hashlib.sha256(raw_token.strip().encode("utf-8")).hexdigest()


def generate_session_token() -> tuple[str, str]:
    """Generate a cryptographically random URL-safe session token and its SHA-256 hex hash."""
    raw_token = secrets.token_urlsafe(32)
    return raw_token, hash_session_token(raw_token)


@dataclass
class EffectiveAgentPolicy:
    """Resolved live permissions and commercial entitlements for an authenticated user."""

    user_id: str
    username: str
    display_name: str
    email: str
    role: str
    agent_type_slug: str
    agent_type_name: str
    allowed_platforms: list[str]
    max_storage_bytes: int
    can_share_downloads: bool
    max_shared_downloads: int
    max_recipients_per_download: int
    max_concurrent_jobs: int
    max_threads_per_file: int
    max_daily_downloads: int
    retention_days: int
    price_monthly_usd: float
    price_annual_usd: float
    has_custom_overrides: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize policy into a JSON-safe dictionary."""
        return {
            "user_id": self.user_id,
            "username": self.username,
            "display_name": self.display_name,
            "email": self.email,
            "role": self.role,
            "agent_type_slug": self.agent_type_slug,
            "agent_type_name": self.agent_type_name,
            "allowed_platforms": list(self.allowed_platforms),
            "max_storage_bytes": int(self.max_storage_bytes),
            "can_share_downloads": bool(self.can_share_downloads),
            "max_shared_downloads": int(self.max_shared_downloads),
            "max_recipients_per_download": int(self.max_recipients_per_download),
            "max_concurrent_jobs": int(self.max_concurrent_jobs),
            "max_threads_per_file": int(self.max_threads_per_file),
            "max_daily_downloads": int(self.max_daily_downloads),
            "retention_days": int(self.retention_days),
            "price_monthly_usd": float(self.price_monthly_usd),
            "price_annual_usd": float(self.price_annual_usd),
            "has_custom_overrides": bool(self.has_custom_overrides),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EffectiveAgentPolicy":
        """Reconstruct EffectiveAgentPolicy from a serialized dictionary."""
        return cls(
            user_id=str(data["user_id"]),
            username=str(data["username"]),
            display_name=str(data["display_name"]),
            email=str(data["email"]),
            role=str(data["role"]),
            agent_type_slug=str(data["agent_type_slug"]),
            agent_type_name=str(data["agent_type_name"]),
            allowed_platforms=[str(p) for p in data.get("allowed_platforms", [])],
            max_storage_bytes=int(data["max_storage_bytes"]),
            can_share_downloads=bool(data["can_share_downloads"]),
            max_shared_downloads=int(data["max_shared_downloads"]),
            max_recipients_per_download=int(data["max_recipients_per_download"]),
            max_concurrent_jobs=int(data["max_concurrent_jobs"]),
            max_threads_per_file=int(data["max_threads_per_file"]),
            max_daily_downloads=int(data["max_daily_downloads"]),
            retention_days=int(data["retention_days"]),
            price_monthly_usd=float(data["price_monthly_usd"]),
            price_annual_usd=float(data["price_annual_usd"]),
            has_custom_overrides=bool(data.get("has_custom_overrides", False)),
        )
