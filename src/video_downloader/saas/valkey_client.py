"""Pure-Python thread-safe RESP2 client for Valkey 8 with automatic in-memory TTL fallback."""

from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import socket
import ssl
import threading
import time
from typing import Any, Optional, Union
import urllib.parse


_RECONNECT_COOLDOWN_SEC = 5.0
_MAX_RESP_DEPTH = 16
_MAX_BULK_BYTES = 64 * 1024 * 1024
_MEM_PRUNE_THRESHOLD = 2048


class ValkeyError(RuntimeError):
    """Base exception for Valkey client errors."""


class ValkeyProtocolError(ValkeyError):
    """Raised when Valkey returns an error reply or malformed RESP2 frame."""


class ValkeyConnectionError(ConnectionError, ValkeyError):
    """Raised when Valkey is unreachable and fallback is disabled."""


def _reject_control_chars(value: str, label: str) -> str:
    """Reject CR, LF, and NUL control characters to prevent injection."""
    if any(ch in value for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"{label} must not contain control characters")
    return value


def _get_clean_env(*names: str) -> Optional[str]:
    """Return the first non-empty stripped env var, rejecting control characters."""
    for name in names:
        raw = os.environ.get(name)
        if raw is None:
            continue
        _reject_control_chars(raw, name)
        stripped = raw.strip()
        if stripped:
            return stripped
    return None


def _get_raw_env(*names: str) -> Optional[str]:
    """Return the first non-empty unstripped env var, rejecting control characters."""
    for name in names:
        raw = os.environ.get(name)
        if raw is None:
            continue
        _reject_control_chars(raw, name)
        if raw != "":
            return raw
    return None


def _parse_env_bool(*names: str, default: bool) -> bool:
    """Parse an optional boolean environment variable strictly."""
    for name in names:
        raw = os.environ.get(name)
        if raw is None:
            continue
        _reject_control_chars(raw, name)
        token = raw.strip().lower()
        if not token:
            continue
        if token in ("1", "true", "yes", "on"):
            return True
        if token in ("0", "false", "no", "off"):
            return False
        raise ValueError(f"Invalid boolean value for {name}: {raw!r}")
    return default


def _validate_timeout_number(raw: Any, label: str) -> float:
    """Validate that a numeric timeout is finite and within [0.05, 60.0] seconds."""
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValueError(f"{label} must be a finite number between 0.05 and 60.0")
    val = float(raw)
    if not math.isfinite(val) or not (0.05 <= val <= 60.0):
        raise ValueError(f"{label} must be between 0.05 and 60.0 seconds")
    return val


def _parse_timeout_str(raw: str, label: str) -> float:
    """Parse and validate a string timeout in [0.05, 60.0] seconds."""
    _reject_control_chars(raw, label)
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError(f"{label} must not be empty")
    try:
        parsed = float(cleaned)
    except ValueError as exc:
        raise ValueError(f"Invalid {label}: {raw!r}") from exc
    return _validate_timeout_number(parsed, label)


def _clean_optional_path(raw: Optional[str], label: str) -> Optional[str]:
    """Validate an optional filesystem path string without control characters."""
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise ValueError(f"{label} must be a string path")
    _reject_control_chars(raw, label)
    cleaned = raw.strip()
    return cleaned if cleaned else None


def resolve_valkey_url_from_env() -> Optional[str]:
    """Resolve a Valkey/Redis URL from VALKEY_URL/REDIS_URL or discrete VALKEY_*/REDIS_* env vars."""
    direct_url = _get_clean_env("VALKEY_URL", "REDIS_URL")
    if direct_url is not None:
        return direct_url

    host = _get_clean_env("VALKEY_HOST", "REDIS_HOST")
    if host is None:
        return None

    if host.startswith("[") and host.endswith("]"):
        inner = host[1:-1]
        try:
            ipaddress.IPv6Address(inner.split("%", 1)[0])
        except ValueError as exc:
            raise ValueError(f"Invalid Valkey IPv6 host: {host!r}") from exc
        host_part = host
    elif ":" in host:
        try:
            ipaddress.IPv6Address(host.split("%", 1)[0])
        except ValueError as exc:
            raise ValueError(f"Invalid Valkey host: {host!r}") from exc
        host_part = f"[{host}]"
    else:
        if any(ch in host for ch in ("/", "?", "#", "@", "\\")) or any(ch.isspace() for ch in host):
            raise ValueError(f"Invalid Valkey host: {host!r}")
        host_part = host

    raw_port = _get_clean_env("VALKEY_PORT", "REDIS_PORT")
    if raw_port is None:
        port = 6379
    else:
        if not raw_port.isascii() or not raw_port.isdigit():
            raise ValueError(f"Invalid Valkey port: {raw_port!r}")
        port = int(raw_port)
        if not (1 <= port <= 65535):
            raise ValueError(f"Invalid Valkey port: {port}")

    raw_db = _get_clean_env("VALKEY_DB", "REDIS_DB")
    if raw_db is None:
        db = 0
    else:
        if not raw_db.isascii() or not raw_db.isdigit():
            raise ValueError(f"Invalid Valkey database index: {raw_db!r}")
        db = int(raw_db)
        if not (0 <= db <= 255):
            raise ValueError(f"Valkey database index out of range: {db}")

    use_tls = _parse_env_bool("VALKEY_TLS", "VALKEY_USE_TLS", default=False)
    scheme = "valkeys" if use_tls else "valkey"

    username = _get_clean_env("VALKEY_USERNAME", "VALKEY_USER")
    password = _get_raw_env("VALKEY_PASSWORD", "REDIS_PASSWORD")

    if username is not None and password is not None:
        auth_part = (
            f"{urllib.parse.quote(username, safe='')}:{urllib.parse.quote(password, safe='')}@"
        )
    elif password is not None:
        auth_part = f":{urllib.parse.quote(password, safe='')}@"
    elif username is not None:
        auth_part = f"{urllib.parse.quote(username, safe='')}@"
    else:
        auth_part = ""

    return f"{scheme}://{auth_part}{host_part}:{port}/{db}"


def _format_redacted_url(
    parsed: urllib.parse.SplitResult,
    username: Optional[str],
    password: Optional[str],
) -> str:
    """Format a SplitResult with password masked as '***' and IPv6 host bracketed."""
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port_part = f":{parsed.port}" if parsed.port is not None else ""
    if username is not None and password is not None:
        auth_part = f"{urllib.parse.quote(username, safe='')}:{'***'}"
    elif password is not None:
        auth_part = ":***"
    else:
        auth_part = urllib.parse.quote(username or "", safe="")
    netloc = f"{auth_part}@{host}{port_part}"
    return urllib.parse.urlunsplit(
        (parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment)
    )


def _redact_url(raw_url: Optional[str]) -> Optional[str]:
    """Mask any password in a Valkey/Redis URL as '***'."""
    if not raw_url:
        return None
    try:
        parsed = urllib.parse.urlsplit(raw_url)
        if parsed.password is None and parsed.username is None:
            return raw_url
        username = urllib.parse.unquote(parsed.username) if parsed.username is not None else None
        return _format_redacted_url(parsed, username, parsed.password)
    except ValueError:
        return re.sub(r"://[^/?#]*@", "://***@", raw_url)


def _redact_url_with_credentials(
    raw_url: str,
    username: Optional[str],
    password: Optional[str],
) -> Optional[str]:
    """Format a redacted URL string reflecting effective username/password credentials."""
    if username is None and password is None:
        return _redact_url(raw_url)
    return _format_redacted_url(urllib.parse.urlsplit(raw_url), username, password)


def _escape_glob(prefix: str) -> str:
    """Escape Redis/Valkey glob pattern metacharacters for SCAN MATCH."""
    out: list[str] = []
    for ch in prefix:
        if ch in ("\\", "*", "?", "[", "]"):
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def encode_resp_command(*args: Union[str, bytes, int]) -> bytes:
    """Encode a command strictly as a RESP2 array of bulk strings."""
    parts: list[bytes] = [f"*{len(args)}\r\n".encode("ascii")]
    for arg in args:
        if isinstance(arg, bytes):
            raw = arg
        elif isinstance(arg, int) and not isinstance(arg, bool):
            raw = str(arg).encode("ascii")
        else:
            raw = str(arg).encode("utf-8")
        parts.append(f"${len(raw)}\r\n".encode("ascii"))
        parts.append(raw)
        parts.append(b"\r\n")
    return b"".join(parts)


def _read_crlf_line(rfile: Any) -> bytes:
    """Read a CRLF-terminated RESP2 line."""
    line = rfile.readline(65536)
    if not line:
        raise ValkeyConnectionError("Unexpected EOF reading RESP2 line")
    if not line.endswith(b"\r\n"):
        raise ValkeyProtocolError("Malformed RESP2 line without CRLF terminator")
    return line[:-2]


def _read_exact(rfile: Any, length: int) -> bytes:
    """Read an exact number of bytes from buffered socket stream."""
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        chunk = rfile.read(remaining)
        if not chunk:
            raise ValkeyConnectionError("Unexpected EOF reading RESP2 bulk payload")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_resp_reply(rfile: Any, _depth: int = 0) -> Any:
    """Decode one RESP2 response frame from a buffered binary stream."""
    if _depth > _MAX_RESP_DEPTH:
        raise ValkeyProtocolError("RESP2 nesting depth exceeded")

    line = _read_crlf_line(rfile)
    if not line:
        raise ValkeyProtocolError("Empty RESP2 frame header")

    prefix = line[:1]
    payload = line[1:]

    if prefix == b"+":
        return payload.decode("utf-8", errors="replace")

    if prefix == b"-":
        raise ValkeyProtocolError(payload.decode("utf-8", errors="replace"))

    if prefix == b":":
        try:
            return int(payload)
        except ValueError as exc:
            raise ValkeyProtocolError(f"Invalid RESP2 integer: {payload!r}") from exc

    if prefix == b"$":
        try:
            length = int(payload)
        except ValueError as exc:
            raise ValkeyProtocolError(f"Invalid RESP2 bulk length: {payload!r}") from exc
        if length == -1:
            return None
        if length < 0 or length > _MAX_BULK_BYTES:
            raise ValkeyProtocolError(f"Out-of-bounds RESP2 bulk length: {length}")
        data = _read_exact(rfile, length)
        crlf = _read_exact(rfile, 2)
        if crlf != b"\r\n":
            raise ValkeyProtocolError("Missing CRLF after RESP2 bulk payload")
        return data

    if prefix == b"*":
        try:
            count = int(payload)
        except ValueError as exc:
            raise ValkeyProtocolError(f"Invalid RESP2 array length: {payload!r}") from exc
        if count == -1:
            return None
        if count < 0 or count > 1_000_000:
            raise ValkeyProtocolError(f"Out-of-bounds RESP2 array length: {count}")
        return [read_resp_reply(rfile, _depth + 1) for _ in range(count)]

    raise ValkeyProtocolError(f"Unknown RESP2 type prefix: {prefix!r}")


def _resolve_env_timeout(env_name: str, default: float) -> float:
    """Resolve an optional timeout env var, falling back to default if unset or blank."""
    raw = os.environ.get(env_name)
    if raw is None:
        return default
    _reject_control_chars(raw, env_name)
    if not raw.strip():
        return default
    return _parse_timeout_str(raw, env_name)


def _resolve_bool_option(
    value: Optional[bool],
    param_name: str,
    env_name: str,
    default: bool,
) -> bool:
    """Resolve a boolean option from an explicit kwarg or strict env var fallback."""
    if value is not None:
        if not isinstance(value, bool):
            raise ValueError(f"{param_name} must be a boolean")
        return value
    return _parse_env_bool(env_name, default=default)


def _resolve_path_option(
    kwarg_val: Optional[str],
    url_val: Optional[str],
    param_name: str,
    env_name: str,
) -> Optional[str]:
    """Resolve an optional path string with precedence: kwarg > URL query > env var."""
    cleaned = _clean_optional_path(kwarg_val, param_name)
    if cleaned is not None:
        return cleaned
    if url_val is not None:
        return url_val
    return _get_clean_env(env_name)


def _resolve_timeout_option(
    kwarg_val: Optional[float],
    url_val: Optional[float],
    param_name: str,
    env_name: str,
    default: float,
) -> float:
    """Resolve a timeout option with precedence: kwarg > URL query > env var > default."""
    if kwarg_val is not None:
        return _validate_timeout_number(kwarg_val, param_name)
    if url_val is not None:
        return url_val
    return _resolve_env_timeout(env_name, default)


class _ParsedValkeyTarget:
    __slots__ = (
        "host",
        "port",
        "username",
        "password",
        "db",
        "use_tls",
        "redacted_url",
        "tls_ca_file",
        "tls_cert_file",
        "tls_key_file",
        "connect_timeout",
        "socket_timeout",
    )

    def __init__(self, raw_url: str) -> None:
        _reject_control_chars(raw_url, "Valkey URL")
        cleaned = raw_url.strip()
        parsed = urllib.parse.urlsplit(cleaned)
        scheme = parsed.scheme.lower()
        if scheme not in ("valkey", "redis", "valkeys", "rediss"):
            raise ValueError(f"Unsupported Valkey scheme: {parsed.scheme!r}")
        if not parsed.hostname:
            raise ValueError("Valkey URL must include a hostname")
        port = parsed.port if parsed.port is not None else 6379
        if not (1 <= port <= 65535):
            raise ValueError(f"Invalid Valkey port: {port}")

        db = 0
        raw_db = parsed.path.lstrip("/")
        if raw_db:
            if not raw_db.isascii() or not raw_db.isdigit():
                raise ValueError(f"Invalid Valkey database index: {raw_db!r}")
            db = int(raw_db)
            if not (0 <= db <= 255):
                raise ValueError(f"Valkey database index out of range: {db}")

        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        if "ssl_cert_reqs" in qs:
            for cert_req in qs["ssl_cert_reqs"]:
                _reject_control_chars(cert_req, "ssl_cert_reqs")
                if cert_req.strip().lower() != "required":
                    raise ValueError("Disabling Valkey TLS certificate verification is not allowed")

        raw_ca = (
            qs["ssl_ca_certs"][-1]
            if "ssl_ca_certs" in qs
            else (qs["ca_certs"][-1] if "ca_certs" in qs else None)
        )
        raw_cert = (
            qs["ssl_certfile"][-1]
            if "ssl_certfile" in qs
            else (qs["certfile"][-1] if "certfile" in qs else None)
        )
        raw_key = (
            qs["ssl_keyfile"][-1]
            if "ssl_keyfile" in qs
            else (qs["keyfile"][-1] if "keyfile" in qs else None)
        )

        self.tls_ca_file: Optional[str] = _clean_optional_path(raw_ca, "ssl_ca_certs")
        self.tls_cert_file: Optional[str] = _clean_optional_path(raw_cert, "ssl_certfile")
        self.tls_key_file: Optional[str] = _clean_optional_path(raw_key, "ssl_keyfile")
        self.connect_timeout: Optional[float] = (
            _parse_timeout_str(qs["connect_timeout"][-1], "connect_timeout")
            if "connect_timeout" in qs
            else None
        )
        self.socket_timeout: Optional[float] = (
            _parse_timeout_str(qs["socket_timeout"][-1], "socket_timeout")
            if "socket_timeout" in qs
            else None
        )

        self.host = parsed.hostname
        self.port = port
        self.username = (
            urllib.parse.unquote(parsed.username) if parsed.username is not None else None
        )
        self.password = (
            urllib.parse.unquote(parsed.password) if parsed.password is not None else None
        )
        self.db = db
        self.use_tls = scheme in ("valkeys", "rediss")
        self.redacted_url = _redact_url(cleaned)


class ValkeyCache:
    """Thread-safe RESP2 cache/rate-limiter with transparent in-memory TTL fallback."""

    def __init__(
        self,
        valkey_url: Optional[str] = None,
        *,
        allow_fallback: Optional[bool] = None,
        connect_timeout_sec: Optional[float] = None,
        socket_timeout_sec: Optional[float] = None,
        tls_ca_file: Optional[str] = None,
        tls_cert_file: Optional[str] = None,
        tls_key_file: Optional[str] = None,
        require_tls: Optional[bool] = None,
        require_auth: Optional[bool] = None,
    ) -> None:
        self._lock = threading.RLock()

        if allow_fallback is not None:
            if not isinstance(allow_fallback, bool):
                raise ValueError("allow_fallback must be a boolean")
            self._allow_fallback = allow_fallback
        else:
            valkey_required = _parse_env_bool("VALKEY_REQUIRED", default=False)
            env_allow_fallback = _parse_env_bool("VALKEY_ALLOW_FALLBACK", default=True)
            self._allow_fallback = False if valkey_required else env_allow_fallback

        effective_require_tls = _resolve_bool_option(
            require_tls, "require_tls", "VALKEY_REQUIRE_TLS", default=False
        )
        effective_require_auth = _resolve_bool_option(
            require_auth, "require_auth", "VALKEY_REQUIRE_AUTH", default=False
        )

        if valkey_url is not None:
            if not isinstance(valkey_url, str):
                raise ValueError("valkey_url must be a string or None")
            _reject_control_chars(valkey_url, "valkey_url")
            raw_url = valkey_url.strip() or None
        else:
            raw_url = None

        self._target: Optional[_ParsedValkeyTarget] = (
            _ParsedValkeyTarget(raw_url) if raw_url else None
        )

        if self._target is not None:
            creds_updated = False
            if self._target.username is None:
                env_username = _get_clean_env("VALKEY_USERNAME", "VALKEY_USER")
                if env_username is not None:
                    self._target.username = env_username
                    creds_updated = True
            if self._target.password is None:
                env_password = _get_raw_env("VALKEY_PASSWORD", "REDIS_PASSWORD")
                if env_password is not None:
                    self._target.password = env_password
                    creds_updated = True
            if creds_updated and raw_url is not None:
                self._target.redacted_url = _redact_url_with_credentials(
                    raw_url, self._target.username, self._target.password
                )

        effective_ca = _resolve_path_option(
            tls_ca_file,
            self._target.tls_ca_file if self._target is not None else None,
            "tls_ca_file",
            "VALKEY_TLS_CA_FILE",
        )
        effective_cert = _resolve_path_option(
            tls_cert_file,
            self._target.tls_cert_file if self._target is not None else None,
            "tls_cert_file",
            "VALKEY_TLS_CERT_FILE",
        )
        effective_key = _resolve_path_option(
            tls_key_file,
            self._target.tls_key_file if self._target is not None else None,
            "tls_key_file",
            "VALKEY_TLS_KEY_FILE",
        )

        if bool(effective_cert) != bool(effective_key):
            raise ValueError(
                "Both tls_cert_file and tls_key_file must be provided together for mTLS"
            )

        if self._target is not None:
            self._target.tls_ca_file = effective_ca
            self._target.tls_cert_file = effective_cert
            self._target.tls_key_file = effective_key

        self._connect_timeout_sec = _resolve_timeout_option(
            connect_timeout_sec,
            self._target.connect_timeout if self._target is not None else None,
            "connect_timeout_sec",
            "VALKEY_CONNECT_TIMEOUT",
            1.5,
        )
        self._socket_timeout_sec = _resolve_timeout_option(
            socket_timeout_sec,
            self._target.socket_timeout if self._target is not None else None,
            "socket_timeout_sec",
            "VALKEY_SOCKET_TIMEOUT",
            2.0,
        )

        if self._target is not None:
            if effective_require_tls and not self._target.use_tls:
                raise ValueError(
                    "Valkey TLS is required (require_tls=True), "
                    "but a non-TLS valkey:// URL was configured"
                )
            if effective_require_auth and not self._target.password:
                raise ValueError(
                    "Valkey authentication is required (require_auth=True), "
                    "but no password was configured"
                )
        else:
            if not self._allow_fallback:
                raise ValueError(
                    "Valkey is required (allow_fallback=False), "
                    "but no VALKEY_URL or VALKEY_HOST was configured"
                )
            if effective_require_tls:
                raise ValueError(
                    "Valkey TLS is required (require_tls=True), "
                    "but no VALKEY_URL or VALKEY_HOST was configured"
                )
            if effective_require_auth:
                raise ValueError(
                    "Valkey authentication is required (require_auth=True), "
                    "but no VALKEY_URL or VALKEY_HOST was configured"
                )

        self._sock: Optional[socket.socket] = None
        self._rfile: Any = None
        self._connected: bool = False
        self._last_latency_ms: float = 0.0
        self._next_reconnect_at: float = 0.0

        self._mem_store: dict[str, tuple[str, Optional[float]]] = {}
        self._pending_remote_deletes: set[str] = set()
        self._pending_remote_prefixes: set[str] = set()
        self._hits: int = 0
        self._misses: int = 0

        if self._target is not None:
            self.ping()

    @classmethod
    def from_env(
        cls,
        *,
        allow_fallback: Optional[bool] = None,
        connect_timeout_sec: Optional[float] = None,
        socket_timeout_sec: Optional[float] = None,
        tls_ca_file: Optional[str] = None,
        tls_cert_file: Optional[str] = None,
        tls_key_file: Optional[str] = None,
        require_tls: Optional[bool] = None,
        require_auth: Optional[bool] = None,
    ) -> "ValkeyCache":
        """Construct a ValkeyCache from environment variables."""
        url = resolve_valkey_url_from_env()
        return cls(
            valkey_url=url,
            allow_fallback=allow_fallback,
            connect_timeout_sec=connect_timeout_sec,
            socket_timeout_sec=socket_timeout_sec,
            tls_ca_file=tls_ca_file,
            tls_cert_file=tls_cert_file,
            tls_key_file=tls_key_file,
            require_tls=require_tls,
            require_auth=require_auth,
        )

    def _close_socket_locked(self) -> None:
        self._connected = False
        rfile = self._rfile
        sock = self._sock
        self._rfile = None
        self._sock = None
        if rfile is not None:
            try:
                rfile.close()
            except OSError:
                pass
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def close(self) -> None:
        """Close the active Valkey TCP connection, if any."""
        with self._lock:
            self._close_socket_locked()

    def _connect_locked(self) -> None:
        if self._target is None:
            raise ValkeyConnectionError("Valkey URL not configured")

        self._close_socket_locked()
        target = self._target
        sock: Optional[socket.socket] = None
        try:
            sock = socket.create_connection(
                (target.host, target.port),
                timeout=self._connect_timeout_sec,
            )
            sock.settimeout(self._socket_timeout_sec)
            if target.use_tls:
                ctx = ssl.create_default_context(cafile=target.tls_ca_file)
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                ctx.verify_mode = ssl.CERT_REQUIRED
                ctx.check_hostname = True
                if target.tls_cert_file and target.tls_key_file:
                    ctx.load_cert_chain(
                        certfile=target.tls_cert_file,
                        keyfile=target.tls_key_file,
                    )
                sock = ctx.wrap_socket(sock, server_hostname=target.host)
            rfile = sock.makefile("rb")
            self._sock = sock
            self._rfile = rfile

            if target.password is not None:
                if target.username:
                    self._send_once_locked("AUTH", target.username, target.password)
                else:
                    self._send_once_locked("AUTH", target.password)
            if target.db != 0:
                self._send_once_locked("SELECT", str(target.db))

            self._connected = True
            self._next_reconnect_at = 0.0
        except ValkeyProtocolError:
            self._close_socket_locked()
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            raise
        except Exception as exc:
            self._close_socket_locked()
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            sanitized_exc = str(exc)
            if target.password:
                sanitized_exc = sanitized_exc.replace(target.password, "***")
                quoted_pw = urllib.parse.quote(target.password, safe="")
                if quoted_pw and quoted_pw != target.password:
                    sanitized_exc = sanitized_exc.replace(quoted_pw, "***")
            raise ValkeyConnectionError(f"Failed to connect to Valkey: {sanitized_exc}") from exc

    def _send_once_locked(self, *args: Union[str, bytes, int]) -> Any:
        if self._sock is None or self._rfile is None:
            raise ValkeyConnectionError("Valkey socket is not connected")
        payload = encode_resp_command(*args)
        try:
            self._sock.sendall(payload)
            return read_resp_reply(self._rfile)
        except ValkeyProtocolError:
            self._close_socket_locked()
            raise
        except (OSError, TimeoutError, EOFError) as exc:
            self._close_socket_locked()
            raise ValkeyConnectionError(f"Valkey I/O failed: {exc}") from exc

    def _execute_remote(
        self,
        *args: Union[str, bytes, int],
        ignore_cooldown: bool = False,
    ) -> Any:
        with self._lock:
            if self._target is None:
                raise ValkeyConnectionError("Valkey URL not configured")
            now = time.monotonic()
            if not self._connected:
                if self._allow_fallback and not ignore_cooldown and now < self._next_reconnect_at:
                    raise ValkeyConnectionError("Valkey in reconnect cooldown")
                self._connect_locked()

            try:
                return self._send_once_locked(*args)
            except ValkeyConnectionError:
                self._close_socket_locked()
                self._connect_locked()
                return self._send_once_locked(*args)

    def _handle_remote_failure(self, exc: Exception) -> None:
        with self._lock:
            self._close_socket_locked()
            self._last_latency_ms = 0.0
            self._next_reconnect_at = time.monotonic() + _RECONNECT_COOLDOWN_SEC
        if not self._allow_fallback:
            if isinstance(exc, ValkeyConnectionError):
                raise exc
            raise ValkeyConnectionError(str(exc)) from exc

    def _should_try_remote(self) -> bool:
        if self._target is None:
            return False
        if not self._allow_fallback or self._connected:
            return True
        return time.monotonic() >= self._next_reconnect_at

    def _prune_memory_locked(self, now: float) -> None:
        if len(self._mem_store) < _MEM_PRUNE_THRESHOLD:
            return
        expired = [k for k, (_, exp) in self._mem_store.items() if exp is not None and exp <= now]
        for k in expired:
            self._mem_store.pop(k, None)

    @staticmethod
    def _validate_key(key: str) -> str:
        if not isinstance(key, str) or not key:
            raise ValueError("Cache key must be a non-empty string")
        return key

    def _is_key_pending_invalidation_locked(self, key: str) -> bool:
        if key in self._pending_remote_deletes:
            return True
        return any(key.startswith(prefix) for prefix in self._pending_remote_prefixes)

    def _remote_delete_prefix_locked(self, prefix: str) -> int:
        pattern = f"{_escape_glob(prefix)}*"
        cursor = "0"
        deleted = 0
        while True:
            scan_res = self._execute_remote(
                "SCAN", cursor, "MATCH", pattern, "COUNT", "200"
            )
            if not isinstance(scan_res, list) or len(scan_res) != 2:
                break
            next_cursor, raw_keys = scan_res
            keys_to_del: list[str] = []
            if isinstance(raw_keys, list):
                for rk in raw_keys:
                    key_str = (
                        rk.decode("utf-8", errors="replace")
                        if isinstance(rk, bytes)
                        else str(rk)
                    )
                    if key_str.startswith(prefix):
                        keys_to_del.append(key_str)
            if keys_to_del:
                deleted += int(self._execute_remote("DEL", *keys_to_del) or 0)
            cursor = (
                next_cursor.decode("utf-8", errors="replace")
                if isinstance(next_cursor, bytes)
                else str(next_cursor)
            )
            if cursor == "0":
                break
        return deleted

    def _flush_pending_invalidations_locked(self) -> bool:
        if self._target is None:
            return True
        if not self._pending_remote_deletes and not self._pending_remote_prefixes:
            return True
        if not self._should_try_remote():
            return False

        try:
            for prefix in sorted(self._pending_remote_prefixes):
                self._remote_delete_prefix_locked(prefix)
                self._pending_remote_prefixes.discard(prefix)
                self._pending_remote_deletes = {
                    k for k in self._pending_remote_deletes if not k.startswith(prefix)
                }

            if self._pending_remote_deletes:
                pending_keys = sorted(self._pending_remote_deletes)
                self._execute_remote("DEL", *pending_keys)
                self._pending_remote_deletes.difference_update(pending_keys)
            return True
        except ValkeyProtocolError:
            raise
        except Exception as exc:
            self._handle_remote_failure(exc)
            return False

    def ping(self) -> bool:
        """Check Valkey availability by sending PING; returns True only when remote Valkey responds."""
        with self._lock:
            if self._target is None:
                return False
            start = time.perf_counter()
            try:
                reply = self._execute_remote("PING", ignore_cooldown=True)
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                ok = reply == "PONG" or reply == b"PONG"
                self._connected = ok
                self._last_latency_ms = round(elapsed_ms, 3) if ok else 0.0
                if not ok:
                    self._next_reconnect_at = time.monotonic() + _RECONNECT_COOLDOWN_SEC
                    return False
                if not self._flush_pending_invalidations_locked():
                    return False
                return True
            except ValkeyProtocolError:
                self._close_socket_locked()
                self._last_latency_ms = 0.0
                self._next_reconnect_at = time.monotonic() + _RECONNECT_COOLDOWN_SEC
                raise
            except Exception:
                self._close_socket_locked()
                self._last_latency_ms = 0.0
                self._next_reconnect_at = time.monotonic() + _RECONNECT_COOLDOWN_SEC
                return False

    def get_str(self, key: str) -> Optional[str]:
        """Get a string value by key from Valkey or memory fallback."""
        key = self._validate_key(key)
        with self._lock:
            if self._should_try_remote():
                try:
                    flushed = self._flush_pending_invalidations_locked()
                    if flushed and not self._is_key_pending_invalidation_locked(key):
                        raw = self._execute_remote("GET", key)
                        if raw is None:
                            self._misses += 1
                            return None
                        self._hits += 1
                        if isinstance(raw, bytes):
                            return raw.decode("utf-8", errors="replace")
                        return str(raw)
                except ValkeyProtocolError:
                    raise
                except Exception as exc:
                    self._handle_remote_failure(exc)

            now = time.monotonic()
            entry = self._mem_store.get(key)
            if entry is None:
                self._misses += 1
                return None
            val, expires_at = entry
            if expires_at is not None and expires_at <= now:
                self._mem_store.pop(key, None)
                self._misses += 1
                return None
            self._hits += 1
            return val

    def set_str(self, key: str, value: str, ttl_sec: int = 300) -> bool:
        """Set a string value with optional TTL in seconds."""
        key = self._validate_key(key)
        if not isinstance(value, str):
            value = str(value)
        ttl = int(ttl_sec) if ttl_sec is not None else 0

        with self._lock:
            if self._should_try_remote():
                try:
                    if self._flush_pending_invalidations_locked():
                        if ttl > 0:
                            reply = self._execute_remote("SET", key, value, "EX", str(ttl))
                        else:
                            reply = self._execute_remote("SET", key, value)
                        self._pending_remote_deletes.discard(key)
                        return reply == "OK" or reply == b"OK"
                except ValkeyProtocolError:
                    raise
                except Exception as exc:
                    self._handle_remote_failure(exc)

            now = time.monotonic()
            self._prune_memory_locked(now)
            expires_at = (now + ttl) if ttl > 0 else None
            self._mem_store[key] = (value, expires_at)
            if self._target is not None:
                self._pending_remote_deletes.add(key)
            return True

    def get_json(self, key: str) -> Optional[Any]:
        """Retrieve and JSON-decode a cached value; returns None if missing or corrupt."""
        raw = self.get_str(key)
        if raw is None:
            return None
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return None

    def set_json(self, key: str, value: Any, ttl_sec: int = 300) -> bool:
        """JSON-encode and store a value with optional TTL in seconds."""
        encoded = json.dumps(value, separators=(",", ":"), ensure_ascii=False)
        return self.set_str(key, encoded, ttl_sec=ttl_sec)

    def delete(self, *keys: str) -> int:
        """Delete one or more exact keys and return count deleted."""
        if not keys:
            return 0
        validated = [self._validate_key(k) for k in keys]
        with self._lock:
            deleted_mem = 0
            now = time.monotonic()
            for k in validated:
                entry = self._mem_store.pop(k, None)
                if entry is not None:
                    _, exp = entry
                    if exp is None or exp > now:
                        deleted_mem += 1

            if self._target is not None:
                self._pending_remote_deletes.update(validated)
                if self._should_try_remote():
                    try:
                        for p in sorted(self._pending_remote_prefixes):
                            self._remote_delete_prefix_locked(p)
                            self._pending_remote_prefixes.discard(p)
                        other_keys = sorted(self._pending_remote_deletes - set(validated))
                        if other_keys:
                            self._execute_remote("DEL", *other_keys)
                            self._pending_remote_deletes.difference_update(other_keys)
                        res = self._execute_remote("DEL", *validated)
                        self._pending_remote_deletes.difference_update(validated)
                        return int(res or 0)
                    except ValkeyProtocolError:
                        raise
                    except Exception as exc:
                        self._handle_remote_failure(exc)

            return deleted_mem

    def delete_prefix(self, prefix: str) -> int:
        """Delete all keys starting with the given prefix and return count deleted."""
        if not isinstance(prefix, str) or not prefix:
            raise ValueError("Prefix must be a non-empty string")

        with self._lock:
            now = time.monotonic()
            matching = [k for k in self._mem_store if k.startswith(prefix)]
            deleted_mem = 0
            for k in matching:
                entry = self._mem_store.pop(k, None)
                if entry is not None:
                    _, exp = entry
                    if exp is None or exp > now:
                        deleted_mem += 1

            if self._target is not None:
                self._pending_remote_prefixes.add(prefix)
                if self._should_try_remote():
                    try:
                        deleted = self._remote_delete_prefix_locked(prefix)
                        self._pending_remote_prefixes.discard(prefix)
                        self._pending_remote_deletes = {
                            k for k in self._pending_remote_deletes if not k.startswith(prefix)
                        }
                        self._flush_pending_invalidations_locked()
                        return deleted
                    except ValkeyProtocolError:
                        raise
                    except Exception as exc:
                        self._handle_remote_failure(exc)

            return deleted_mem

    def incr_with_ttl(self, key: str, ttl_sec: int = 60) -> int:
        """Atomically increment an integer counter and ensure TTL is set on creation."""
        key = self._validate_key(key)
        ttl = max(1, int(ttl_sec)) if ttl_sec is not None else 60

        with self._lock:
            if self._should_try_remote():
                try:
                    val = int(self._execute_remote("INCR", key))
                    if val == 1:
                        self._execute_remote("EXPIRE", key, str(ttl))
                    else:
                        existing_ttl = int(self._execute_remote("TTL", key))
                        if existing_ttl == -1:
                            self._execute_remote("EXPIRE", key, str(ttl))
                    return val
                except ValkeyProtocolError:
                    raise
                except Exception as exc:
                    self._handle_remote_failure(exc)

            now = time.monotonic()
            self._prune_memory_locked(now)
            entry = self._mem_store.get(key)
            if entry is None or (entry[1] is not None and entry[1] <= now):
                new_val = 1
                self._mem_store[key] = ("1", now + ttl)
                return new_val

            raw_val, expires_at = entry
            try:
                current = int(raw_val)
            except ValueError:
                current = 0
            new_val = current + 1
            if expires_at is None:
                expires_at = now + ttl
            self._mem_store[key] = (str(new_val), expires_at)
            return new_val

    def health_info(self) -> dict[str, Any]:
        """Return cache engine status, redacted URL, latency, security status, and hit/miss counters."""
        with self._lock:
            if self._target is not None:
                if self._connected or time.monotonic() >= self._next_reconnect_at:
                    try:
                        connected = self.ping()
                    except ValkeyProtocolError:
                        connected = False
                else:
                    connected = False
                engine = "valkey" if connected else "memory"
                configured_url = self._target.redacted_url
                latency_ms = self._last_latency_ms if connected else 0.0
            else:
                connected = False
                engine = "memory"
                configured_url = None
                latency_ms = 0.0

            tls_enabled = bool(self._target.use_tls) if self._target else False
            auth_configured = bool(self._target and self._target.password)
            is_remote = bool(
                self._target
                and self._target.host.lower() not in ("127.0.0.1", "localhost", "::1")
            )
            security_warnings: list[str] = []
            if self._target is not None and is_remote:
                if not auth_configured:
                    security_warnings.append("Remote Valkey connection has no password configured")
                if not tls_enabled:
                    security_warnings.append(
                        "Remote Valkey connection is using unencrypted RESP2 (use valkeys:// for TLS)"
                    )

            return {
                "engine": engine,
                "connected": connected,
                "configured_url": configured_url,
                "latency_ms": float(latency_ms),
                "hits": self._hits,
                "misses": self._misses,
                "tls_enabled": tls_enabled,
                "auth_configured": auth_configured,
                "allow_fallback": self._allow_fallback,
                "is_remote": is_remote,
                "security_warnings": security_warnings,
            }
