"""Multi-tenant commercial SaaS package for authentication, quotas, sharing, and admin."""

from .auth import (
    AuthenticationError,
    AuthorizationError,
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
from .db import SaasDatabase, adapt_sql_placeholders, resolve_database_url_from_env
from .service import SaasService
from .valkey_client import (
    ValkeyCache,
    ValkeyConnectionError,
    ValkeyError,
    ValkeyProtocolError,
    encode_resp_command,
    read_resp_reply,
    resolve_valkey_url_from_env,
)

__all__ = [
    "AuthenticationError",
    "AuthorizationError",
    "EffectiveAgentPolicy",
    "QuotaExceededError",
    "RateLimitExceededError",
    "ResourceNotFoundError",
    "SaasDatabase",
    "SaasError",
    "SaasService",
    "ValkeyCache",
    "ValkeyConnectionError",
    "ValkeyError",
    "ValkeyProtocolError",
    "adapt_sql_placeholders",
    "encode_resp_command",
    "generate_session_token",
    "hash_password",
    "hash_session_token",
    "read_resp_reply",
    "resolve_database_url_from_env",
    "resolve_valkey_url_from_env",
    "verify_password",
]
