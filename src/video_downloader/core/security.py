"""Security guards for SSRF prevention, safe redirects, and path traversal protection."""

from __future__ import annotations

import errno
import http.client
import ipaddress
import os
import re
import socket
import sys
import threading
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Optional, Union

MAX_URL_LENGTH = 2048
MAX_FILENAME_STEM_LENGTH = 120
MAX_FILENAME_STEM_BYTES = 180
MAX_RESERVE_ATTEMPTS = 10000

ALLOWED_MEDIA_EXTENSIONS: frozenset[str] = frozenset(
    {".mp4", ".webm", ".mkv", ".mov", ".m4a", ".mp3", ".ts", ".flv", ".avi", ".bin"}
)

_WINDOWS_RESERVED_NAMES: frozenset[str] = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {f"COM{i}" for i in range(10)}
    | {f"LPT{i}" for i in range(10)}
)

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_UNSAFE_FILENAME_CHAR_RE = re.compile(r'[<>:"/\\|?*%\x00-\x1f\x7f]+')

_BLOCKED_METADATA_IPS: frozenset[ipaddress.IPv4Address | ipaddress.IPv6Address] = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_6TO4_RELAY_NETWORK = ipaddress.ip_network("192.88.99.0/24")
_NAT64_WELL_KNOWN_NETWORK = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_NETWORK = ipaddress.ip_network("64:ff9b:1::/48")
_IPV6_SITE_LOCAL_NETWORK = ipaddress.ip_network("fec0::/10")

_RESERVE_LOCK = threading.Lock()
_DEMO_LOOPBACK_LOCK = threading.Lock()
_ALLOWED_DEMO_LOOPBACK_PORTS: set[int] = set()
_DEMO_STREAM_URL_PATH_RE = re.compile(
    r"^/demo-stream/[a-z0-9_]+/[A-Za-z0-9._-]{1,128}\.mp4$"
)


def register_demo_stream_port(port: int) -> None:
    """Register a local demo stream HTTP port as eligible for scoped loopback access."""
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Invalid demo stream port: {port!r}")
    with _DEMO_LOOPBACK_LOCK:
        _ALLOWED_DEMO_LOOPBACK_PORTS.add(port)


def unregister_demo_stream_port(port: int) -> None:
    """Unregister a local demo stream HTTP port on server shutdown."""
    with _DEMO_LOOPBACK_LOCK:
        _ALLOWED_DEMO_LOOPBACK_PORTS.discard(port)


def is_allowed_demo_stream_url(url: str) -> bool:
    """Return True iff url targets a registered local /demo-stream/<platform>/<file>.mp4 endpoint."""
    if not isinstance(url, str) or _CONTROL_CHAR_RE.search(url):
        return False
    cleaned = url.strip()
    if not cleaned or len(cleaned) > MAX_URL_LENGTH:
        return False
    try:
        parsed = urllib.parse.urlsplit(cleaned)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme.lower() != "http":
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    host = (parsed.hostname or "").lower()
    if host not in ("127.0.0.1", "localhost"):
        return False
    if port is None:
        return False
    if parsed.query != "" or parsed.fragment != "":
        return False
    if not _DEMO_STREAM_URL_PATH_RE.fullmatch(parsed.path):
        return False
    with _DEMO_LOOPBACK_LOCK:
        return port in _ALLOWED_DEMO_LOOPBACK_PORTS


class SecurityError(ValueError):
    """Base exception raised when a security validation fails."""


class SSRFError(SecurityError):
    """Raised when a URL resolves to or targets a disallowed network address."""


class PathTraversalError(SecurityError):
    """Raised when a path escapes the allowed base directory."""


def _validate_single_ip(
    ip: Union[ipaddress.IPv4Address, ipaddress.IPv6Address],
    allow_loopback: bool = False,
) -> None:
    """Validate a single IP address against SSRF policies."""
    if isinstance(ip, ipaddress.IPv6Address):
        # Normalize scope_id out for exact metadata and network membership checks.
        normalized_ip: Union[ipaddress.IPv4Address, ipaddress.IPv6Address] = (
            ipaddress.IPv6Address(int(ip))
        )

        if normalized_ip.ipv4_mapped is not None:
            _validate_single_ip(normalized_ip.ipv4_mapped, allow_loopback=allow_loopback)

        if normalized_ip.sixtofour is not None:
            _validate_single_ip(normalized_ip.sixtofour, allow_loopback=allow_loopback)

        if normalized_ip.teredo is not None:
            teredo_server, teredo_client = normalized_ip.teredo
            _validate_single_ip(teredo_server, allow_loopback=allow_loopback)
            _validate_single_ip(teredo_client, allow_loopback=allow_loopback)

        if (
            normalized_ip in _NAT64_WELL_KNOWN_NETWORK
            or normalized_ip in _NAT64_LOCAL_NETWORK
        ):
            embedded_v4 = ipaddress.IPv4Address(int(normalized_ip) & 0xFFFFFFFF)
            _validate_single_ip(embedded_v4, allow_loopback=allow_loopback)
            raise SSRFError(f"NAT64 IPv6 address blocked by SSRF guard: {ip}")

        if getattr(ip, "is_site_local", False) or normalized_ip in _IPV6_SITE_LOCAL_NETWORK:
            raise SSRFError(f"Site-local IPv6 address blocked by SSRF guard: {ip}")
    else:
        normalized_ip = ip
        if ip in _6TO4_RELAY_NETWORK:
            raise SSRFError(f"6to4 relay anycast IP address blocked by SSRF guard: {ip}")
        if ip in _CGNAT_NETWORK:
            raise SSRFError("Private network addresses are blocked by SSRF guard")

    if normalized_ip in _BLOCKED_METADATA_IPS:
        raise SSRFError(f"Cloud metadata IP address blocked by SSRF guard: {ip}")

    if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        raise SSRFError(f"Non-routable IP address blocked by SSRF guard: {ip}")

    # Check loopback before is_reserved/is_private: in Python 3.12+ IPv6 ::1 has
    # is_reserved=True and is_private=True even though it is the loopback address.
    if ip.is_loopback:
        if not allow_loopback:
            raise SSRFError("Loopback addresses are blocked by SSRF guard")
        return

    if ip.is_reserved:
        raise SSRFError(f"Reserved IP address blocked by SSRF guard: {ip}")

    if ip.is_private:
        raise SSRFError("Private network addresses are blocked by SSRF guard")

    if not ip.is_global:
        raise SSRFError(f"Non-global IP address blocked by SSRF guard: {ip}")


def validate_url(url: str, allow_loopback: bool = False) -> str:
    """Validate an HTTP/HTTPS URL against injection and SSRF threats.

    Args:
        url: The candidate URL string to validate.
        allow_loopback: Whether loopback targets (e.g. 127.0.0.1 / ::1) are allowed.

    Returns:
        The cleaned, validated URL string.

    Raises:
        SecurityError: On malformed URLs, disallowed schemes, credentials, or injection chars.
        SSRFError: When DNS fails or resolves to any blocked IP range.
    """
    if not isinstance(url, str):
        raise SecurityError("URL must be a string")

    if _CONTROL_CHAR_RE.search(url):
        raise SecurityError("URL must not contain control characters or newlines")

    cleaned = url.strip()
    if not cleaned:
        raise SecurityError("URL must not be empty")

    if len(cleaned) > MAX_URL_LENGTH:
        raise SecurityError(f"URL length exceeds maximum of {MAX_URL_LENGTH} characters")

    if cleaned.startswith("-"):
        raise SecurityError("URL must not start with '-'")

    try:
        parsed = urllib.parse.urlsplit(cleaned)
        port = parsed.port
    except ValueError as exc:
        raise SecurityError(f"Invalid URL syntax: {exc}") from exc

    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise SecurityError(f"Unsupported URL scheme: {parsed.scheme!r}")

    if not parsed.hostname:
        raise SecurityError("URL must contain a valid hostname")

    if parsed.username is not None or parsed.password is not None:
        raise SecurityError("URLs with embedded credentials are not allowed")

    if port is not None and not (1 <= port <= 65535):
        raise SecurityError(f"URL port out of valid range (1-65535): {port}")

    target_port = port if port is not None else (443 if scheme == "https" else 80)
    effective_allow_loopback = bool(allow_loopback) or is_allowed_demo_stream_url(cleaned)

    try:
        addr_info = socket.getaddrinfo(
            parsed.hostname, target_port, type=socket.SOCK_STREAM
        )
    except socket.gaierror as exc:
        raise SSRFError(f"DNS resolution failed for host: {parsed.hostname}") from exc

    if not addr_info:
        raise SSRFError(f"DNS resolution failed for host: {parsed.hostname}")

    for entry in addr_info:
        sockaddr = entry[4]
        try:
            ip = ipaddress.ip_address(sockaddr[0])
        except ValueError as exc:
            raise SSRFError(f"Invalid resolved IP address: {sockaddr[0]!r}") from exc

        _validate_single_ip(ip, allow_loopback=effective_allow_loopback)

    return cleaned


class _SafeConnectionMixin:
    """Shared connect-time DNS validation and IP pinning to prevent DNS rebinding."""

    host: str
    port: int
    timeout: Any
    source_address: Any
    sock: Any
    _tunnel_host: Optional[str]
    _allow_loopback: bool = False

    def _connect_validated(self) -> None:
        sys.audit("http.client.connect", self, self.host, self.port)

        try:
            addr_info = socket.getaddrinfo(self.host, self.port, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise SSRFError(f"DNS resolution failed for host: {self.host}") from exc

        if not addr_info:
            raise SSRFError(f"DNS resolution failed for host: {self.host}")

        validated_targets: list[tuple[int, int, int, tuple[Any, ...]]] = []
        for family, socktype, proto, _canonname, sockaddr in addr_info:
            ip_str = sockaddr[0]
            try:
                ip = ipaddress.ip_address(ip_str)
            except ValueError as exc:
                raise SSRFError(f"Invalid resolved IP address: {ip_str!r}") from exc

            _validate_single_ip(ip, allow_loopback=self._allow_loopback)
            target_sockaddr = (ip_str, self.port, *sockaddr[2:])
            validated_targets.append((family, socktype, proto, target_sockaddr))

        last_exc: Optional[OSError] = None
        for family, socktype, proto, target_sockaddr in validated_targets:
            sock: Optional[socket.socket] = None
            try:
                sock = socket.socket(family, socktype, proto)
                if self.timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                    sock.settimeout(self.timeout)
                if self.source_address:
                    sock.bind(self.source_address)
                sock.connect(target_sockaddr)
                try:
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError as exc:
                    if exc.errno != errno.ENOPROTOOPT:
                        raise
                self.sock = sock
                if self._tunnel_host:
                    self._tunnel()
                return
            except OSError as exc:
                last_exc = exc
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass

        if last_exc is not None:
            raise last_exc
        raise OSError(f"Failed to connect to {self.host}:{self.port}")


class SafeHTTPConnection(_SafeConnectionMixin, http.client.HTTPConnection):
    """HTTPConnection that validates resolved IPs and connects directly at connect time."""

    def __init__(
        self,
        host: str,
        port: Optional[int] = None,
        timeout: Any = socket._GLOBAL_DEFAULT_TIMEOUT,
        source_address: Any = None,
        blocksize: int = 8192,
        *,
        allow_loopback: bool = False,
    ) -> None:
        super().__init__(
            host,
            port=port,
            timeout=timeout,
            source_address=source_address,
            blocksize=blocksize,
        )
        self._allow_loopback = allow_loopback

    def connect(self) -> None:
        self._connect_validated()


class SafeHTTPSConnection(_SafeConnectionMixin, http.client.HTTPSConnection):
    """HTTPSConnection that validates resolved IPs, pins connect, and preserves TLS SNI."""

    def __init__(
        self,
        host: str,
        port: Optional[int] = None,
        *,
        timeout: Any = socket._GLOBAL_DEFAULT_TIMEOUT,
        source_address: Any = None,
        context: Any = None,
        blocksize: int = 8192,
        allow_loopback: bool = False,
    ) -> None:
        super().__init__(
            host,
            port=port,
            timeout=timeout,
            source_address=source_address,
            context=context,
            blocksize=blocksize,
        )
        self._allow_loopback = allow_loopback

    def connect(self) -> None:
        self._connect_validated()
        server_hostname = self._tunnel_host if self._tunnel_host else self.host
        try:
            self.sock = self._context.wrap_socket(
                self.sock,
                server_hostname=server_hostname,
            )
        except Exception:
            if self.sock is not None:
                try:
                    self.sock.close()
                except OSError:
                    pass
                self.sock = None
            raise


class SafeHTTPHandler(urllib.request.HTTPHandler):
    """HTTPHandler using SafeHTTPConnection for connect-time SSRF prevention."""

    def __init__(self, debuglevel: int = 0, allow_loopback: bool = False) -> None:
        super().__init__(debuglevel=debuglevel)
        self.allow_loopback = allow_loopback

    def http_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        return self.do_open(
            SafeHTTPConnection,
            req,
            allow_loopback=self.allow_loopback,
        )


class SafeHTTPSHandler(urllib.request.HTTPSHandler):
    """HTTPSHandler using SafeHTTPSConnection for connect-time SSRF prevention."""

    def __init__(
        self,
        debuglevel: int = 0,
        context: Any = None,
        check_hostname: Optional[bool] = None,
        allow_loopback: bool = False,
    ) -> None:
        super().__init__(
            debuglevel=debuglevel,
            context=context,
            check_hostname=check_hostname,
        )
        self.allow_loopback = allow_loopback

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        return self.do_open(
            SafeHTTPSConnection,
            req,
            context=self._context,
            allow_loopback=self.allow_loopback,
        )


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler that re-validates every redirect target against SSRF rules."""

    def __init__(self, allow_loopback: bool = False) -> None:
        super().__init__()
        self.allow_loopback = allow_loopback

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target_url = urllib.parse.urljoin(req.full_url, newurl)
        validate_url(target_url, allow_loopback=self.allow_loopback)
        return super().redirect_request(req, fp, code, msg, headers, target_url)


def build_safe_opener(allow_loopback: bool = False) -> urllib.request.OpenerDirector:
    """Build a urllib OpenerDirector protected at connect time and across redirects."""
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        SafeHTTPHandler(allow_loopback=allow_loopback),
        SafeHTTPSHandler(allow_loopback=allow_loopback),
        SafeRedirectHandler(allow_loopback=allow_loopback),
    )


def sanitize_filename(filename: str, default_ext: str = ".mp4") -> str:
    """Sanitize an untrusted filename into a safe single basename.

    Strips directory components, control/unsafe characters (including '%'),
    normalizes extension against an allowlist, avoids Windows reserved device
    names, and bounds both character and UTF-8 byte lengths.
    """
    if not isinstance(filename, str):
        raise PathTraversalError("Filename must be a string")

    normalized_default_ext = default_ext.lower() if default_ext.startswith(".") else f".{default_ext.lower()}"
    if normalized_default_ext not in ALLOWED_MEDIA_EXTENSIONS:
        normalized_default_ext = ".mp4"

    basename = filename.replace("\\", "/").split("/")[-1]
    cleaned = _UNSAFE_FILENAME_CHAR_RE.sub("", basename)
    cleaned = cleaned.strip(" \t\r\n.")

    stem, ext = os.path.splitext(cleaned)
    stem = stem.strip(" \t\r\n.")
    ext_lower = ext.lower()
    if ext_lower not in ALLOWED_MEDIA_EXTENSIONS:
        ext_lower = normalized_default_ext

    if not stem:
        stem = "video"
    elif stem.split(".", 1)[0].upper() in _WINDOWS_RESERVED_NAMES:
        stem = f"video_{stem}"

    stem = stem[:MAX_FILENAME_STEM_LENGTH].rstrip(" .")
    stem = stem.encode("utf-8")[:MAX_FILENAME_STEM_BYTES].decode("utf-8", errors="ignore").rstrip(". ")
    if not stem:
        stem = "video"

    return f"{stem}{ext_lower}"


def reserve_safe_output_path(base_dir: Path, desired_filename: str) -> Path:
    """Atomically reserve a unique, path-traversal-safe output path inside base_dir."""
    base_path = Path(base_dir)
    base_path.mkdir(parents=True, exist_ok=True)
    base_resolved = base_path.resolve()

    safe_name = sanitize_filename(desired_filename)
    stem, ext = os.path.splitext(safe_name)

    with _RESERVE_LOCK:
        for counter in range(0, MAX_RESERVE_ATTEMPTS + 1):
            candidate_name = f"{stem}{ext}" if counter == 0 else f"{stem}_{counter}{ext}"
            candidate = base_resolved / candidate_name

            if not candidate.resolve().is_relative_to(base_resolved):
                raise PathTraversalError(
                    f"Resolved path escapes download directory: {candidate}"
                )

            try:
                fd = os.open(
                    str(candidate),
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                    0o600,
                )
            except FileExistsError:
                continue

            os.close(fd)
            resolved_candidate = candidate.resolve()
            if not resolved_candidate.is_relative_to(base_resolved):
                candidate.unlink(missing_ok=True)
                raise PathTraversalError(
                    f"Reserved path escapes download directory: {resolved_candidate}"
                )
            return resolved_candidate

    raise FileExistsError(
        f"Unable to reserve a unique output filename for {safe_name} after {MAX_RESERVE_ATTEMPTS} attempts"
    )
