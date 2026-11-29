"""Thread-safe dual SQLite (WAL) / PostgreSQL database abstraction and DDL initializer."""

from __future__ import annotations

from contextlib import contextmanager
import ipaddress
import os
from pathlib import Path
import re
import sqlite3
import threading
from typing import Any, Callable, Iterator, NoReturn, Optional, Sequence, TypeVar, Union
import urllib.parse

_T = TypeVar("_T")

_VALID_SSLMODES: frozenset[str] = frozenset(
    {"disable", "allow", "prefer", "require", "verify-ca", "verify-full"}
)
_INSECURE_SSLMODES: frozenset[str] = frozenset({"disable", "allow", "prefer"})
_TLS_ENFORCING_SSLMODES: frozenset[str] = frozenset(
    {"require", "verify-ca", "verify-full"}
)
_LOCAL_PG_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1", ""})
_RECONNECTABLE_PG_ERRORS: frozenset[str] = frozenset(
    {
        "OperationalError",
        "InterfaceError",
        "AdminShutdown",
        "CrashShutdown",
        "CannotConnectNow",
    }
)
_TRUTHY_TOKENS: frozenset[str] = frozenset({"1", "true", "yes", "on"})
_FALSY_TOKENS: frozenset[str] = frozenset({"0", "false", "no", "off"})
_ENV_POSTGRES_DISCRETE_KEYS: tuple[str, ...] = (
    "POSTGRES_HOST",
    "POSTGRES_PORT",
    "POSTGRES_USER",
    "POSTGRES_PASSWORD",
    "POSTGRES_DB",
)
_ENV_POSTGRES_OPTION_KEYS: tuple[str, ...] = (
    "POSTGRES_SSLMODE",
    "POSTGRES_SSLROOTCERT",
    "POSTGRES_SSLCERT",
    "POSTGRES_SSLKEY",
    "POSTGRES_CONNECT_TIMEOUT",
    "POSTGRES_STATEMENT_TIMEOUT_MS",
    "POSTGRES_APPLICATION_NAME",
    "POSTGRES_REQUIRE_TLS",
)


def _validate_no_control_chars(value: str, field_name: str) -> str:
    """Reject CR, LF, and NUL control characters in configuration inputs."""
    if any(ch in value for ch in ("\r", "\n", "\x00")):
        raise ValueError(
            f"{field_name} must not contain control characters (CR, LF, or NUL)"
        )
    return value


def _validate_int_kwarg(value: Any, field_name: str, min_val: int, max_val: int) -> int:
    """Validate that an explicit integer keyword argument is a strict int in range."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(
            f"{field_name} must be an integer between {min_val} and {max_val}"
        )
    if value < min_val or value > max_val:
        raise ValueError(
            f"{field_name} must be between {min_val} and {max_val}, got {value}"
        )
    return value


def _parse_int_str(raw: str, field_name: str, min_val: int, max_val: int) -> int:
    """Parse a string as a strict integer within [min_val, max_val]."""
    stripped = raw.strip()
    if not re.fullmatch(r"[+-]?\d+", stripped):
        raise ValueError(
            f"{field_name} must be an integer between {min_val} and {max_val}, got {raw!r}"
        )
    value = int(stripped)
    if value < min_val or value > max_val:
        raise ValueError(
            f"{field_name} must be between {min_val} and {max_val}, got {value}"
        )
    return value


def _validate_and_format_pg_host(host: str) -> str:
    """Validate a PostgreSQL host from POSTGRES_HOST and bracket IPv6 literals."""
    if host.startswith("[") or host.endswith("]"):
        if not (host.startswith("[") and host.endswith("]")):
            raise ValueError(f"Invalid POSTGRES_HOST IPv6 bracket syntax: {host!r}")
        inner = host[1:-1]
        try:
            ipaddress.IPv6Address(inner)
        except ValueError as exc:
            raise ValueError(f"Invalid POSTGRES_HOST IPv6 address: {host!r}") from exc
        return f"[{inner}]"

    if ":" in host:
        try:
            ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise ValueError(
                f"Invalid POSTGRES_HOST {host!r}; specify port via POSTGRES_PORT or provide a valid IPv6 address"
            ) from exc
        return f"[{host}]"

    if any(ch.isspace() or ch in "/@?#\\[]" for ch in host):
        raise ValueError(f"Invalid POSTGRES_HOST contains illegal characters: {host!r}")
    return host


def _is_sensitive_query_key(key: str) -> bool:
    """Return True if a database DSN query key holds secret or credential path data."""
    k_norm = key.strip().lower()
    return k_norm in ("password", "sslpassword", "passfile") or "password" in k_norm


def _redact_query_string(query: str) -> tuple[str, bool]:
    """Redact sensitive query parameters in a DSN query string."""
    if not query:
        return query, False
    pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
    masked_any = False
    redacted_pairs: list[str] = []
    for k, v in pairs:
        if _is_sensitive_query_key(k):
            masked_any = True
            redacted_pairs.append(f"{urllib.parse.quote_plus(k)}=***")
        else:
            redacted_pairs.append(
                f"{urllib.parse.quote_plus(k)}={urllib.parse.quote_plus(v)}"
            )
    return ("&".join(redacted_pairs), True) if masked_any else (query, False)


def _redact_database_url(raw_url: str) -> str:
    """Mask password credentials in a database DSN."""
    try:
        parsed = urllib.parse.urlsplit(raw_url)
        password = parsed.password
        username = parsed.username
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        redacted = re.sub(r"://[^/?#]*@", "://***@", raw_url)
        if "?" in redacted:
            base_part, rest = redacted.split("?", 1)
            q_part, frag_sep, frag_part = rest.partition("#")
            redacted_q, changed = _redact_query_string(q_part)
            if changed:
                return f"{base_part}?{redacted_q}{frag_sep}{frag_part}"
        return redacted

    query, query_changed = _redact_query_string(parsed.query)

    if password is None and not query_changed:
        return raw_url

    if password is None:
        return urllib.parse.urlunsplit(
            (parsed.scheme, parsed.netloc, parsed.path, query, parsed.fragment)
        )

    host = hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port_part = f":{port}" if port is not None else ""
    user_part = urllib.parse.quote(urllib.parse.unquote(username or ""), safe="")
    netloc = f"{user_part}:***@{host}{port_part}" if user_part else f":***@{host}{port_part}"
    return urllib.parse.urlunsplit(
        (parsed.scheme, netloc, parsed.path, query, parsed.fragment)
    )


def resolve_database_url_from_env() -> Optional[str]:
    """Resolve database DSN from DATABASE_URL or discrete POSTGRES_* environment variables."""
    raw_db_url = os.environ.get("DATABASE_URL")
    if raw_db_url is not None:
        _validate_no_control_chars(raw_db_url, "DATABASE_URL")

    env_vals: dict[str, Optional[str]] = {}
    for key in _ENV_POSTGRES_DISCRETE_KEYS:
        val = os.environ.get(key)
        if val is not None:
            _validate_no_control_chars(val, key)
        env_vals[key] = val

    if raw_db_url is not None:
        stripped_url = raw_db_url.strip()
        if stripped_url:
            return stripped_url

    raw_host = env_vals["POSTGRES_HOST"]
    host = raw_host.strip() if raw_host is not None else ""
    if not host:
        return None

    formatted_host = _validate_and_format_pg_host(host)

    raw_port = env_vals["POSTGRES_PORT"]
    port_str = raw_port.strip() if raw_port is not None else ""
    port = _parse_int_str(port_str or "5432", "POSTGRES_PORT", 1, 65535)

    raw_user = env_vals["POSTGRES_USER"]
    user = (raw_user.strip() if raw_user is not None else "") or "videodl"

    raw_password = env_vals["POSTGRES_PASSWORD"]
    password = raw_password if raw_password is not None else ""

    raw_db = env_vals["POSTGRES_DB"]
    db_name = (raw_db.strip() if raw_db is not None else "") or "videodl"

    quoted_user = urllib.parse.quote(user, safe="")
    quoted_db = urllib.parse.quote(db_name, safe="")
    if password != "":
        quoted_pw = urllib.parse.quote(password, safe="")
        userinfo = f"{quoted_user}:{quoted_pw}"
    else:
        userinfo = quoted_user

    return f"postgresql://{userinfo}@{formatted_host}:{port}/{quoted_db}"


def adapt_sql_placeholders(sql: str, is_postgres: bool) -> str:
    """Convert unquoted '?' SQL placeholders to '%s' when targeting PostgreSQL."""
    if not is_postgres or "?" not in sql:
        return sql

    out: list[str] = []
    i = 0
    n = len(sql)
    in_single_quote = False
    in_double_quote = False
    in_line_comment = False
    in_block_comment = False

    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""

        if in_line_comment:
            out.append(ch)
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue

        if in_block_comment:
            out.append(ch)
            if ch == "*" and nxt == "/":
                out.append("/")
                in_block_comment = False
                i += 2
            else:
                i += 1
            continue

        if in_single_quote:
            out.append(ch)
            if ch == "'" and nxt == "'":
                out.append("'")
                i += 2
                continue
            if ch == "'":
                in_single_quote = False
            i += 1
            continue

        if in_double_quote:
            out.append(ch)
            if ch == '"' and nxt == '"':
                out.append('"')
                i += 2
                continue
            if ch == '"':
                in_double_quote = False
            i += 1
            continue

        if ch == "-" and nxt == "-":
            out.append("--")
            in_line_comment = True
            i += 2
            continue

        if ch == "/" and nxt == "*":
            out.append("/*")
            in_block_comment = True
            i += 2
            continue

        if ch == "'":
            out.append(ch)
            in_single_quote = True
            i += 1
            continue

        if ch == '"':
            out.append(ch)
            in_double_quote = True
            i += 1
            continue

        if ch == "?":
            out.append("%s")
        else:
            out.append(ch)
        i += 1

    return "".join(out)


_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS agent_types (
        slug TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        tagline TEXT NOT NULL DEFAULT '',
        badge_text TEXT NOT NULL DEFAULT '',
        description TEXT NOT NULL DEFAULT '',
        price_monthly_usd DOUBLE PRECISION NOT NULL DEFAULT 0.0,
        price_annual_usd DOUBLE PRECISION NOT NULL DEFAULT 0.0,
        allowed_platforms_json TEXT NOT NULL,
        max_storage_bytes BIGINT NOT NULL,
        can_share_downloads INTEGER NOT NULL DEFAULT 1,
        max_shared_downloads INTEGER NOT NULL DEFAULT 0,
        max_recipients_per_download INTEGER NOT NULL DEFAULT 0,
        max_concurrent_jobs INTEGER NOT NULL DEFAULT 2,
        max_threads_per_file INTEGER NOT NULL DEFAULT 2,
        max_daily_downloads INTEGER NOT NULL DEFAULT 10,
        retention_days INTEGER NOT NULL DEFAULT 7,
        is_active_for_sale INTEGER NOT NULL DEFAULT 1,
        is_featured INTEGER NOT NULL DEFAULT 0,
        sort_order INTEGER NOT NULL DEFAULT 0,
        created_at DOUBLE PRECISION NOT NULL,
        updated_at DOUBLE PRECISION NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS users (
        user_id TEXT PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        email TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'agent',
        agent_type_slug TEXT NOT NULL REFERENCES agent_types(slug),
        is_active INTEGER NOT NULL DEFAULT 1,
        custom_allowed_platforms_json TEXT,
        custom_max_storage_bytes BIGINT,
        custom_max_shared_downloads INTEGER,
        custom_max_recipients_per_download INTEGER,
        custom_max_concurrent_jobs INTEGER,
        custom_max_threads_per_file INTEGER,
        custom_max_daily_downloads INTEGER,
        created_at DOUBLE PRECISION NOT NULL,
        updated_at DOUBLE PRECISION NOT NULL,
        last_login_at DOUBLE PRECISION
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
        ip_address TEXT NOT NULL DEFAULT '',
        user_agent TEXT NOT NULL DEFAULT '',
        created_at DOUBLE PRECISION NOT NULL,
        expires_at DOUBLE PRECISION NOT NULL,
        last_seen_at DOUBLE PRECISION NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS job_records (
        job_id TEXT PRIMARY KEY,
        owner_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
        owner_username TEXT NOT NULL,
        url TEXT NOT NULL,
        platform TEXT NOT NULL,
        title TEXT,
        status TEXT NOT NULL,
        total_bytes BIGINT NOT NULL DEFAULT 0,
        downloaded_bytes BIGINT NOT NULL DEFAULT 0,
        reserved_bytes BIGINT NOT NULL DEFAULT 0,
        threads_allocated INTEGER NOT NULL DEFAULT 1,
        output_path TEXT,
        sha256 TEXT,
        error_message TEXT,
        file_deleted INTEGER NOT NULL DEFAULT 0,
        created_at DOUBLE PRECISION NOT NULL,
        updated_at DOUBLE PRECISION NOT NULL,
        completed_at DOUBLE PRECISION
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS download_shares (
        share_id TEXT PRIMARY KEY,
        job_id TEXT NOT NULL REFERENCES job_records(job_id) ON DELETE CASCADE,
        owner_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
        recipient_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
        note TEXT NOT NULL DEFAULT '',
        access_count INTEGER NOT NULL DEFAULT 0,
        is_revoked INTEGER NOT NULL DEFAULT 0,
        expires_at DOUBLE PRECISION,
        created_at DOUBLE PRECISION NOT NULL,
        revoked_at DOUBLE PRECISION
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS subscriptions (
        subscription_id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
        agent_type_slug TEXT NOT NULL REFERENCES agent_types(slug),
        billing_cycle TEXT NOT NULL,
        price_usd DOUBLE PRECISION NOT NULL,
        status TEXT NOT NULL DEFAULT 'active',
        started_at DOUBLE PRECISION NOT NULL,
        expires_at DOUBLE PRECISION,
        created_at DOUBLE PRECISION NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS system_settings (
        setting_key TEXT PRIMARY KEY,
        setting_value TEXT NOT NULL,
        updated_by TEXT,
        updated_at DOUBLE PRECISION NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_logs (
        log_id TEXT PRIMARY KEY,
        actor_id TEXT,
        actor_username TEXT,
        action TEXT NOT NULL,
        target_type TEXT NOT NULL DEFAULT '',
        target_id TEXT NOT NULL DEFAULT '',
        details_json TEXT NOT NULL DEFAULT '{}',
        ip_address TEXT NOT NULL DEFAULT '',
        created_at DOUBLE PRECISION NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id)",
    "CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at)",
    "CREATE INDEX IF NOT EXISTS idx_job_records_owner_status ON job_records(owner_id, status)",
    "CREATE INDEX IF NOT EXISTS idx_job_records_owner_created ON job_records(owner_id, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_shares_owner_revoked ON download_shares(owner_id, is_revoked)",
    "CREATE INDEX IF NOT EXISTS idx_shares_recipient_revoked ON download_shares(recipient_id, is_revoked)",
    "CREATE INDEX IF NOT EXISTS idx_shares_job_revoked ON download_shares(job_id, is_revoked)",
    "CREATE INDEX IF NOT EXISTS idx_subscriptions_user_status ON subscriptions(user_id, status)",
    "CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at)",
)


class SaasDatabase:
    """Thread-safe unified database wrapper supporting SQLite (WAL) and PostgreSQL."""

    def __init__(
        self,
        db_path: Optional[Union[str, Path]] = None,
        database_url: Optional[str] = None,
        *,
        sslmode: Optional[str] = None,
        sslrootcert: Optional[str] = None,
        sslcert: Optional[str] = None,
        sslkey: Optional[str] = None,
        connect_timeout_sec: Optional[int] = None,
        statement_timeout_ms: Optional[int] = None,
        application_name: Optional[str] = None,
        require_tls: Optional[bool] = None,
    ) -> None:
        self._lock = threading.RLock()
        self._tx_depth = 0
        self._closed = False

        if db_path is not None:
            if isinstance(db_path, str):
                _validate_no_control_chars(db_path, "db_path")
            else:
                _validate_no_control_chars(str(db_path), "db_path")

        for arg_name, arg_val in (
            ("sslmode", sslmode),
            ("sslrootcert", sslrootcert),
            ("sslcert", sslcert),
            ("sslkey", sslkey),
            ("application_name", application_name),
        ):
            if arg_val is not None:
                if not isinstance(arg_val, str):
                    raise ValueError(f"{arg_name} must be a string")
                _validate_no_control_chars(arg_val, arg_name)

        for env_key in _ENV_POSTGRES_OPTION_KEYS:
            env_val = os.environ.get(env_key)
            if env_val is not None:
                _validate_no_control_chars(env_val, env_key)

        if database_url is not None:
            if not isinstance(database_url, str):
                raise ValueError("database_url must be a string")
            _validate_no_control_chars(database_url, "database_url")
            effective_url: Optional[str] = database_url.strip() or None
        elif db_path is None:
            effective_url = resolve_database_url_from_env()
        else:
            effective_url = None

        self._is_postgres = False
        sqlite_url_path: Optional[str] = None
        if effective_url is not None:
            lower_url = effective_url.lower()
            if lower_url.startswith(("postgres://", "postgresql://")):
                self._is_postgres = True
            elif lower_url.startswith("sqlite:///"):
                extracted = effective_url[len("sqlite:///") :]
                if not extracted.strip():
                    raise ValueError(
                        "Malformed sqlite:/// database_url: missing database path"
                    )
                sqlite_url_path = (
                    ":memory:" if extracted.strip() == ":memory:" else extracted
                )
            else:
                raise ValueError(
                    "Unsupported or malformed database_url scheme; "
                    "expected postgresql://, postgres://, or sqlite:///"
                )

        query_params: dict[str, list[str]] = {}
        parsed_pg: Optional[urllib.parse.SplitResult] = None
        pg_host = ""
        if self._is_postgres:
            assert effective_url is not None
            try:
                parsed_pg = urllib.parse.urlsplit(effective_url)
                port = parsed_pg.port
            except ValueError as exc:
                raise ValueError(
                    "Invalid PostgreSQL database_url: malformed host or port"
                ) from exc
            pg_host = (parsed_pg.hostname or "").strip()
            if not pg_host:
                raise ValueError(
                    "Invalid PostgreSQL database_url: hostname must not be empty"
                )
            if port is not None and not (1 <= port <= 65535):
                raise ValueError(
                    f"Invalid PostgreSQL port {port}; must be between 1 and 65535"
                )
            query_params = urllib.parse.parse_qs(
                parsed_pg.query, keep_blank_values=True
            )
            for q_key, q_vals in query_params.items():
                if q_key.strip().lower() in (
                    "sslmode",
                    "connect_timeout",
                    "sslrootcert",
                    "sslcert",
                    "sslkey",
                ):
                    if any(not v.strip() for v in q_vals):
                        raise ValueError(
                            f"{q_key.strip().lower()} query parameter must not be empty"
                        )
                for q_val in q_vals:
                    _validate_no_control_chars(
                        q_val, f"database_url query parameter {q_key!r}"
                    )

        # Resolve sslmode: kwarg > URL query param > POSTGRES_SSLMODE > None
        if sslmode is not None:
            effective_sslmode: Optional[str] = sslmode.strip().lower()
            if not effective_sslmode:
                raise ValueError("sslmode must not be empty")
        elif self._is_postgres and "sslmode" in query_params:
            effective_sslmode = query_params["sslmode"][-1].strip().lower()
            if not effective_sslmode:
                raise ValueError("sslmode query parameter must not be empty")
        else:
            env_sslmode = os.environ.get("POSTGRES_SSLMODE", "").strip().lower()
            effective_sslmode = env_sslmode or None

        if effective_sslmode is not None and effective_sslmode not in _VALID_SSLMODES:
            raise ValueError(
                f"Invalid PostgreSQL sslmode {effective_sslmode!r}; "
                f"expected one of {sorted(_VALID_SSLMODES)}"
            )

        effective_sslrootcert = self._resolve_str_option(
            sslrootcert, query_params, "sslrootcert", "POSTGRES_SSLROOTCERT"
        )
        effective_sslcert = self._resolve_str_option(
            sslcert, query_params, "sslcert", "POSTGRES_SSLCERT"
        )
        effective_sslkey = self._resolve_str_option(
            sslkey, query_params, "sslkey", "POSTGRES_SSLKEY"
        )
        effective_application_name = self._resolve_str_option(
            application_name,
            query_params,
            "application_name",
            "POSTGRES_APPLICATION_NAME",
        )

        if bool(effective_sslcert) != bool(effective_sslkey):
            raise ValueError(
                "Both sslcert and sslkey must be provided together for "
                "PostgreSQL client certificate authentication"
            )

        if require_tls is not None:
            if not isinstance(require_tls, bool):
                raise ValueError("require_tls must be a boolean")
            effective_require_tls = require_tls
        else:
            raw_require_tls = os.environ.get("POSTGRES_REQUIRE_TLS", "").strip().lower()
            if raw_require_tls in _TRUTHY_TOKENS:
                effective_require_tls = True
            elif raw_require_tls in _FALSY_TOKENS or raw_require_tls == "":
                effective_require_tls = False
            else:
                raise ValueError(
                    "POSTGRES_REQUIRE_TLS must be a boolean token "
                    "(1/0/true/false/yes/no/on/off)"
                )

        if connect_timeout_sec is not None:
            effective_connect_timeout = _validate_int_kwarg(
                connect_timeout_sec, "connect_timeout_sec", 1, 120
            )
        elif self._is_postgres and "connect_timeout" in query_params:
            effective_connect_timeout = _parse_int_str(
                query_params["connect_timeout"][-1], "connect_timeout", 1, 120
            )
        else:
            env_connect_timeout = os.environ.get("POSTGRES_CONNECT_TIMEOUT", "").strip()
            if env_connect_timeout:
                effective_connect_timeout = _parse_int_str(
                    env_connect_timeout, "POSTGRES_CONNECT_TIMEOUT", 1, 120
                )
            else:
                effective_connect_timeout = 10

        if statement_timeout_ms is not None:
            effective_statement_timeout_ms: Optional[int] = _validate_int_kwarg(
                statement_timeout_ms, "statement_timeout_ms", 100, 300_000
            )
        else:
            env_stmt_timeout = os.environ.get(
                "POSTGRES_STATEMENT_TIMEOUT_MS", ""
            ).strip()
            if env_stmt_timeout:
                effective_statement_timeout_ms = _parse_int_str(
                    env_stmt_timeout, "POSTGRES_STATEMENT_TIMEOUT_MS", 100, 300_000
                )
            else:
                effective_statement_timeout_ms = None

        self._sslrootcert = effective_sslrootcert
        self._sslcert = effective_sslcert
        self._sslkey = effective_sslkey
        self._application_name = effective_application_name
        self._connect_timeout_sec = effective_connect_timeout
        self._statement_timeout_ms = effective_statement_timeout_ms
        self._existing_pg_options: Optional[str] = (
            query_params["options"][-1].strip() or None
            if "options" in query_params
            else None
        )

        if self._is_postgres:
            assert effective_url is not None
            assert parsed_pg is not None
            if effective_require_tls:
                if effective_sslmode in _INSECURE_SSLMODES:
                    raise ValueError(
                        f"PostgreSQL TLS is required (require_tls=True), "
                        f"but insecure sslmode={effective_sslmode!r} was specified"
                    )
                if effective_sslmode is None:
                    effective_sslmode = "require"

            self._sslmode: Optional[str] = effective_sslmode
            self._pg_host = pg_host
            self._database_url: Optional[str] = effective_url
            self._location = _redact_database_url(effective_url)

            passwords: list[str] = []

            def _add_pw_variants(raw_val: str) -> None:
                if not raw_val:
                    return
                unquoted = urllib.parse.unquote(raw_val)
                for candidate in (
                    raw_val,
                    unquoted,
                    urllib.parse.quote(raw_val, safe=""),
                    urllib.parse.quote(unquoted, safe=""),
                ):
                    if candidate and candidate not in passwords:
                        passwords.append(candidate)

            if parsed_pg.password:
                _add_pw_variants(parsed_pg.password)
            for q_key, q_vals in query_params.items():
                k_norm = q_key.strip().lower()
                if k_norm in ("password", "sslpassword") or "password" in k_norm:
                    for q_pw in q_vals:
                        _add_pw_variants(q_pw)
            passwords.sort(key=len, reverse=True)
            self._raw_passwords: tuple[str, ...] = tuple(passwords)
            self._has_password = bool(self._raw_passwords)
            self._conn: Any = self._open_postgres_connection()
        else:
            if (
                effective_require_tls
                or sslmode is not None
                or sslrootcert is not None
                or sslcert is not None
                or sslkey is not None
                or effective_sslmode is not None
                or effective_sslrootcert is not None
                or effective_sslcert is not None
                or effective_sslkey is not None
            ):
                raise ValueError(
                    "PostgreSQL TLS options (require_tls / sslmode / sslrootcert / sslcert / sslkey) "
                    "require a PostgreSQL database_url or POSTGRES_HOST"
                )
            self._sslmode = None
            self._pg_host = ""
            self._database_url = None
            self._raw_passwords = ()
            self._has_password = False

            if sqlite_url_path is not None:
                target_str = sqlite_url_path
            elif db_path is None:
                target_str = ":memory:"
            else:
                target_str = str(db_path)

            if target_str == ":memory:":
                target = ":memory:"
            else:
                resolved = Path(target_str)
                resolved.parent.mkdir(parents=True, exist_ok=True)
                target = str(resolved)
            self._location = target
            self._conn = sqlite3.connect(
                target,
                check_same_thread=False,
                isolation_level=None,
            )
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute("PRAGMA busy_timeout=5000;")

        try:
            self._init_schema()
        except Exception:
            self.close()
            raise

    @staticmethod
    def _resolve_str_option(
        kw_val: Optional[str],
        query_params: dict[str, list[str]],
        query_key: str,
        env_key: str,
    ) -> Optional[str]:
        if kw_val is not None:
            return kw_val.strip() or None
        if query_key in query_params:
            val = query_params[query_key][-1].strip()
            if val:
                return val
        env_val = os.environ.get(env_key)
        if env_val is not None:
            val = env_val.strip()
            if val:
                return val
        return None

    def _build_postgres_connect_kwargs(self) -> dict[str, Any]:
        connect_kwargs: dict[str, Any] = {
            "autocommit": True,
            "connect_timeout": self._connect_timeout_sec,
        }
        if self._sslmode:
            connect_kwargs["sslmode"] = self._sslmode
        if self._sslrootcert:
            connect_kwargs["sslrootcert"] = self._sslrootcert
        if self._sslcert:
            connect_kwargs["sslcert"] = self._sslcert
        if self._sslkey:
            connect_kwargs["sslkey"] = self._sslkey
        if self._application_name:
            connect_kwargs["application_name"] = self._application_name
        if self._statement_timeout_ms is not None:
            stmt_opt = f"-c statement_timeout={self._statement_timeout_ms}"
            if self._existing_pg_options:
                connect_kwargs["options"] = f"{self._existing_pg_options} {stmt_opt}"
            else:
                connect_kwargs["options"] = stmt_opt
        return connect_kwargs

    def _sanitize_postgres_error(self, exc: BaseException) -> str:
        msg = str(exc)
        if self._database_url:
            msg = msg.replace(self._database_url, self._location)
        msg = re.sub(
            r"(?i)(?:postgres|postgresql)://[^\s'\"<>]+",
            lambda match: _redact_database_url(match.group(0)),
            msg,
        )
        for pw in self._raw_passwords:
            msg = msg.replace(pw, "***")
        return msg

    def _open_postgres_connection(self) -> Any:
        try:
            import psycopg  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "PostgreSQL backend requested via DATABASE_URL, but 'psycopg' is not installed. "
                "Install optional extra: pip install -e '.[postgres]'"
            ) from exc

        assert self._database_url is not None
        connect_kwargs = self._build_postgres_connect_kwargs()
        try:
            return psycopg.connect(self._database_url, **connect_kwargs)
        except ImportError:
            raise
        except Exception as exc:
            sanitized_msg = self._sanitize_postgres_error(exc)
            raise RuntimeError(
                f"Failed to connect to PostgreSQL ({self._location}): {sanitized_msg}"
            ) from None

    def _is_conn_closed_locked(self) -> bool:
        if self._conn is None:
            return True
        return (
            getattr(self._conn, "closed", False) is True
            or getattr(self._conn, "broken", False) is True
        )

    def _should_reconnect_pg_locked(self, exc: BaseException) -> bool:
        return self._is_conn_closed_locked() or (
            exc.__class__.__name__ in _RECONNECTABLE_PG_ERRORS
        )

    def _reconnect_postgres_locked(self) -> None:
        old_conn = self._conn
        self._conn = None
        if old_conn is not None:
            try:
                old_conn.close()
            except Exception:
                pass
        self._conn = self._open_postgres_connection()

    def _raise_sanitized_pg_error(self, exc: BaseException) -> NoReturn:
        sanitized = self._sanitize_postgres_error(exc)
        raise RuntimeError(
            f"PostgreSQL error ({self._location}): {sanitized}"
        ) from None

    def _run_with_pg_reconnect_locked(self, op: Callable[[], _T]) -> _T:
        if self._is_postgres and self._tx_depth == 0 and self._is_conn_closed_locked():
            self._reconnect_postgres_locked()
        try:
            return op()
        except Exception as exc:
            if not self._is_postgres:
                raise
            if self._tx_depth == 0 and self._should_reconnect_pg_locked(exc):
                self._reconnect_postgres_locked()
                try:
                    return op()
                except Exception as retry_exc:
                    self._raise_sanitized_pg_error(retry_exc)
            self._raise_sanitized_pg_error(exc)

    def _exec_simple_sql_locked(self, sql_stmt: str) -> None:
        cur = self._conn.cursor()
        try:
            cur.execute(sql_stmt)
        finally:
            try:
                cur.close()
            except Exception:
                pass

    @property
    def backend(self) -> str:
        """Return active SQL engine name ('postgres' or 'sqlite')."""
        return "postgres" if self._is_postgres else "sqlite"

    def _init_schema(self) -> None:
        with self.transaction():
            for stmt in _SCHEMA_STATEMENTS:
                self.execute(stmt)

    def _row_to_dict(self, cursor: Any, row: Any) -> dict[str, Any]:
        if isinstance(row, dict):
            return dict(row)
        if isinstance(row, sqlite3.Row):
            return dict(row)
        columns = [desc[0] for desc in (cursor.description or ())]
        return dict(zip(columns, row))

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """Execute a block inside an atomic transaction (with savepoints if nested)."""
        self._lock.acquire()
        try:
            if self._closed:
                raise RuntimeError("Database connection is closed")

            if self._tx_depth == 0:
                begin_stmt = "BEGIN" if self._is_postgres else "BEGIN IMMEDIATE"
                if self._is_postgres and self._is_conn_closed_locked():
                    self._reconnect_postgres_locked()
                try:
                    self._exec_simple_sql_locked(begin_stmt)
                except Exception as exc:
                    if self._is_postgres and self._should_reconnect_pg_locked(exc):
                        self._reconnect_postgres_locked()
                        try:
                            self._exec_simple_sql_locked(begin_stmt)
                        except Exception as retry_exc:
                            self._raise_sanitized_pg_error(retry_exc)
                    elif self._is_postgres:
                        self._raise_sanitized_pg_error(exc)
                    else:
                        raise
            else:
                sp_name = f"sp_{self._tx_depth}"
                try:
                    self._exec_simple_sql_locked(f"SAVEPOINT {sp_name}")
                except Exception as exc:
                    if self._is_postgres:
                        self._raise_sanitized_pg_error(exc)
                    raise

            self._tx_depth += 1
            try:
                yield
            except BaseException:
                self._tx_depth -= 1
                try:
                    if self._tx_depth == 0:
                        self._exec_simple_sql_locked("ROLLBACK")
                    else:
                        sp_name = f"sp_{self._tx_depth}"
                        self._exec_simple_sql_locked(
                            f"ROLLBACK TO SAVEPOINT {sp_name}"
                        )
                        self._exec_simple_sql_locked(
                            f"RELEASE SAVEPOINT {sp_name}"
                        )
                except Exception:
                    pass
                raise
            else:
                self._tx_depth -= 1
                if self._tx_depth == 0:
                    try:
                        self._exec_simple_sql_locked("COMMIT")
                    except BaseException as exc:
                        try:
                            self._exec_simple_sql_locked("ROLLBACK")
                        except Exception:
                            pass
                        if self._is_postgres and isinstance(exc, Exception):
                            self._raise_sanitized_pg_error(exc)
                        raise
                else:
                    sp_name = f"sp_{self._tx_depth}"
                    try:
                        self._exec_simple_sql_locked(
                            f"RELEASE SAVEPOINT {sp_name}"
                        )
                    except BaseException as exc:
                        try:
                            self._exec_simple_sql_locked(
                                f"ROLLBACK TO SAVEPOINT {sp_name}"
                            )
                            self._exec_simple_sql_locked(
                                f"RELEASE SAVEPOINT {sp_name}"
                            )
                        except Exception:
                            pass
                        if self._is_postgres and isinstance(exc, Exception):
                            self._raise_sanitized_pg_error(exc)
                        raise
        finally:
            self._lock.release()

    def execute(self, sql: str, params: Sequence[Any] = ()) -> int:
        """Execute a write/DDL SQL statement and return affected row count."""
        adapted = adapt_sql_placeholders(sql, self._is_postgres)
        with self._lock:
            if self._closed:
                raise RuntimeError("Database connection is closed")

            def _op() -> int:
                cur = self._conn.cursor()
                try:
                    cur.execute(adapted, tuple(params))
                    rowcount = cur.rowcount
                    return int(rowcount) if rowcount is not None and rowcount >= 0 else 0
                finally:
                    try:
                        cur.close()
                    except Exception:
                        pass

            return self._run_with_pg_reconnect_locked(_op)

    def fetchone(
        self, sql: str, params: Sequence[Any] = ()
    ) -> Optional[dict[str, Any]]:
        """Execute a SQL query and return the first row as a dictionary, or None."""
        adapted = adapt_sql_placeholders(sql, self._is_postgres)
        with self._lock:
            if self._closed:
                raise RuntimeError("Database connection is closed")

            def _op() -> Optional[dict[str, Any]]:
                cur = self._conn.cursor()
                try:
                    cur.execute(adapted, tuple(params))
                    row = cur.fetchone()
                    if row is None:
                        return None
                    return self._row_to_dict(cur, row)
                finally:
                    try:
                        cur.close()
                    except Exception:
                        pass

            return self._run_with_pg_reconnect_locked(_op)

    def fetchall(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
        """Execute a SQL query and return all rows as dictionaries."""
        adapted = adapt_sql_placeholders(sql, self._is_postgres)
        with self._lock:
            if self._closed:
                raise RuntimeError("Database connection is closed")

            def _op() -> list[dict[str, Any]]:
                cur = self._conn.cursor()
                try:
                    cur.execute(adapted, tuple(params))
                    rows = cur.fetchall()
                    return [self._row_to_dict(cur, row) for row in rows]
                finally:
                    try:
                        cur.close()
                    except Exception:
                        pass

            return self._run_with_pg_reconnect_locked(_op)

    def health_info(self) -> dict[str, Any]:
        """Return database engine health, TLS status, and redacted location metadata."""
        connected = False
        if not self._closed:
            try:
                row = self.fetchone("SELECT 1 AS ok")
                connected = bool(row and row.get("ok") == 1)
            except Exception:
                connected = False

        tls_enabled = bool(
            self._is_postgres and self._sslmode in _TLS_ENFORCING_SSLMODES
        )
        is_remote = bool(
            self._is_postgres and self._pg_host.lower() not in _LOCAL_PG_HOSTS
        )
        security_warnings: list[str] = []
        if self._is_postgres:
            if is_remote and not tls_enabled:
                security_warnings.append(
                    "Remote PostgreSQL connection is not enforcing TLS "
                    "(set POSTGRES_SSLMODE=require or verify-full)"
                )
            if is_remote and not self._has_password:
                security_warnings.append(
                    "Remote PostgreSQL connection has no password configured"
                )

        return {
            "engine": self.backend,
            "connected": connected,
            "location": self._location,
            "tls_enabled": tls_enabled,
            "sslmode": self._sslmode,
            "is_remote": is_remote,
            "connect_timeout_sec": (
                self._connect_timeout_sec if self._is_postgres else 5
            ),
            "security_warnings": security_warnings,
        }

    def close(self) -> None:
        """Close the underlying database connection."""
        with self._lock:
            if not self._closed:
                self._closed = True
                if self._conn is not None:
                    try:
                        self._conn.close()
                    except Exception:
                        pass
