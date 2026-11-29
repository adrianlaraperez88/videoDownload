"""Thread-safe HTTP server, REST API, static dashboard, and demo MP4 stream generator."""

from __future__ import annotations

from dataclasses import replace
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import mimetypes
from pathlib import Path
from typing import Any, Callable, Optional, Union
from urllib.parse import parse_qs, urlparse, urlsplit
import hashlib
import inspect
import json
import logging
import os
import re
import sqlite3
import struct
import subprocess
import sys
import threading
import time
import uuid

from video_downloader.adapters import detect_platform
from video_downloader.config import ConfigError, DownloaderConfig
from video_downloader.core.orchestrator import DownloadOrchestrator
from video_downloader.core.security import (
    PathTraversalError,
    SSRFError,
    SecurityError,
    register_demo_stream_port,
    sanitize_filename,
    unregister_demo_stream_port,
    validate_url,
)
from video_downloader.models import DownloadJob, PlatformType
from video_downloader.saas import (
    AuthenticationError,
    AuthorizationError,
    EffectiveAgentPolicy,
    QuotaExceededError,
    RateLimitExceededError,
    ResourceNotFoundError,
    SaasDatabase,
    SaasError,
    SaasService,
    ValkeyCache,
    ValkeyError,
    resolve_valkey_url_from_env,
)

logger = logging.getLogger(__name__)

STATIC_DIR = Path(__file__).resolve().parent / "static"
REPO_ROOT = Path(__file__).resolve().parents[3]
ANGULAR_DIST_CANDIDATES: tuple[Path, ...] = (
    REPO_ROOT / "frontend" / "dist" / "frontend" / "browser",
    REPO_ROOT / "frontend" / "dist" / "browser",
)
_SPA_ROUTES: frozenset[str] = frozenset(
    {"/", "/index.html", "/login", "/workspace", "/sharing", "/storefront", "/admin"}
)
MAX_JSON_BODY_BYTES = 65536
MAX_BATCH_ITEMS = 100
STREAM_CHUNK_BYTES = 64 * 1024
STREAM_CHUNK_DELAY_SEC = 0.04

CSP_HEADER = (
    "default-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "media-src 'self' blob:; "
    "connect-src 'self'"
)

STATIC_WHITELIST: dict[str, tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/static/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/static/app.js": ("app.js", "application/javascript; charset=utf-8"),
}

DEMO_STREAM_SIZES: dict[str, int] = {
    PlatformType.YOUTUBE.value: 2_400_000,
    PlatformType.FACEBOOK.value: 2_250_000,
    PlatformType.VIMEO.value: 2_100_000,
    PlatformType.DIRECT_MEDIA.value: 1_900_000,
    PlatformType.TWITCH.value: 1_750_000,
    PlatformType.DAILYMOTION.value: 1_600_000,
    PlatformType.REDDIT.value: 1_550_000,
    PlatformType.LINKEDIN.value: 1_500_000,
    PlatformType.INSTAGRAM.value: 1_450_000,
    PlatformType.BILIBILI.value: 1_400_000,
    PlatformType.TWITTER_X.value: 1_350_000,
    PlatformType.KICK.value: 1_300_000,
    PlatformType.RUMBLE.value: 1_280_000,
    PlatformType.PINTEREST.value: 1_250_000,
    PlatformType.THREADS.value: 1_220_000,
    PlatformType.TIKTOK.value: 1_200_000,
}

DEMO_SEED_SPECS: tuple[tuple[str, str, str, int], ...] = (
    (
        PlatformType.YOUTUBE.value,
        "4k-ai-architecture-keynote.mp4",
        "4K AI Architecture Keynote (YouTube)",
        4,
    ),
    (
        PlatformType.VIMEO.value,
        "cinematic-short-film-master.mp4",
        "Cinematic Short Film Master (Vimeo)",
        4,
    ),
    (
        PlatformType.TIKTOK.value,
        "viral-robotics-clip-42.mp4",
        "Viral Robotics Clip #42 (TikTok)",
        2,
    ),
    (
        PlatformType.TWITTER_X.value,
        "live-tech-demo-thread.mp4",
        "Live Tech Demo Thread Video (X)",
        2,
    ),
    (
        PlatformType.DIRECT_MEDIA.value,
        "open-source-blender-movie-1080p.mp4",
        "Open Source Blender Movie 1080p (Direct CDN)",
        4,
    ),
)

_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}\.mp4$")
_JOB_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_CANCEL_PATH_RE = re.compile(r"^/api/jobs/([^/]+)/cancel$")
_DELETE_JOB_PATH_RE = re.compile(r"^/api/jobs/([^/]+)/delete$")
_JOB_FILE_PATH_RE = re.compile(r"^/api/jobs/([^/]+)/file$")
_SHARE_JOB_PATH_RE = re.compile(r"^/api/jobs/([^/]+)/share$")
_OPEN_JOB_FOLDER_PATH_RE = re.compile(r"^/api/jobs/([^/]+)/open-folder$")
_REVOKE_SHARE_PATH_RE = re.compile(r"^/api/shares/([^/]+)/revoke$")
_ADMIN_USER_PATH_RE = re.compile(r"^/api/admin/users/([^/]+)$")
_DEMO_STREAM_PATH_RE = re.compile(r"^/demo-stream/([^/]+)/([^/]+)$")
_RANGE_RE = re.compile(r"^bytes=(\d*)-(\d*)$")

_MIME_OVERRIDES: dict[str, str] = {
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".ico": "image/x-icon",
    ".woff2": "font/woff2",
    ".woff": "font/woff",
    ".mp4": "video/mp4",
    ".webm": "video/webm",
    ".mkv": "video/x-matroska",
    ".mov": "video/quicktime",
    ".m4a": "audio/mp4",
    ".mp3": "audio/mpeg",
}

_PATTERN_CACHE_LOCK = threading.Lock()
_PATTERN_CACHE: dict[tuple[str, str], bytes] = {}
_PATTERN_BLOCK_BYTES = 4096


def _serialize_job(job: Any) -> Any:
    """Convert DownloadJob instances to dicts while passing dicts/None through."""
    if job is None:
        return None
    if hasattr(job, "to_dict") and callable(job.to_dict):
        return job.to_dict()
    return job


def open_in_file_manager(
    target_path: Path,
    base_dir: Path,
    *,
    select_file: bool = False,
) -> dict[str, Any]:
    """Safely open the download directory (or highlight a completed file inside it) in the OS file manager."""
    base_dir.mkdir(parents=True, exist_ok=True)
    base_resolved = base_dir.resolve()

    if target_path.is_symlink():
        raise PathTraversalError("Refusing to open symlink target path")

    target_resolved = target_path.resolve()
    if not target_resolved.is_relative_to(base_resolved):
        raise PathTraversalError("Target path escapes configured download_dir")

    file_to_select: Optional[Path] = None
    if select_file and target_resolved != base_resolved:
        if target_resolved.exists() and target_resolved.is_file() and not target_resolved.is_symlink():
            file_to_select = target_resolved

    dir_to_open = (
        target_resolved
        if (target_resolved.exists() and target_resolved.is_dir() and not target_resolved.is_symlink())
        else base_resolved
    )

    if sys.platform == "win32" or os.name == "nt":
        if file_to_select is not None:
            cmd = ["explorer.exe", f"/select,{str(file_to_select)}"]
        else:
            cmd = ["explorer.exe", str(dir_to_open)]
    elif sys.platform == "darwin":
        if file_to_select is not None:
            cmd = ["open", "-R", str(file_to_select)]
        else:
            cmd = ["open", str(dir_to_open)]
    else:
        cmd = ["xdg-open", str(dir_to_open)]

    subprocess.Popen(
        cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        shell=False,
    )
    return {
        "opened": True,
        "directory": str(dir_to_open),
        "selected_file": str(file_to_select) if file_to_select is not None else None,
    }


def _validate_url_for_config(url: str, config: DownloaderConfig) -> Any:
    """Invoke validate_url while respecting its supported signature."""
    sig = inspect.signature(validate_url)
    kwargs: dict[str, Any] = {}
    if "allow_loopback" in sig.parameters:
        kwargs["allow_loopback"] = config.allow_loopback
    return validate_url(url, **kwargs)


def _submit_to_orchestrator(
    orchestrator: DownloadOrchestrator,
    url: str,
    title: Optional[str] = None,
    threads: Optional[int] = None,
    platform: Optional[str] = None,
    owner_id: Optional[str] = None,
    owner_username: Optional[str] = None,
    job_id: Optional[str] = None,
) -> DownloadJob:
    """Submit a download job to DownloadOrchestrator using its available interface."""
    method: Optional[Callable[..., Any]] = None
    for attr in ("submit_job", "submit", "enqueue", "add_job"):
        candidate = getattr(orchestrator, attr, None)
        if callable(candidate):
            method = candidate
            break
    if method is None:
        raise RuntimeError("DownloadOrchestrator does not expose a job submission method")

    params = inspect.signature(method).parameters
    kwargs: dict[str, Any] = {}
    if "title" in params:
        kwargs["title"] = title
    if threads is not None:
        for t_param in ("threads", "threads_allocated", "num_threads"):
            if t_param in params:
                kwargs[t_param] = threads
                break
    if platform is not None:
        for p_param in ("platform", "platform_override"):
            if p_param in params:
                kwargs[p_param] = platform
                break
    if owner_id is not None and "owner_id" in params:
        kwargs["owner_id"] = owner_id
    if owner_username is not None and "owner_username" in params:
        kwargs["owner_username"] = owner_username
    if job_id is not None and "job_id" in params:
        kwargs["job_id"] = job_id

    if "url" in params:
        return method(url=url, **kwargs)
    return method(url, **kwargs)


def _find_angular_dist_dir() -> Optional[Path]:
    """Locate built Angular SPA browser bundle directory if present."""
    for candidate in ANGULAR_DIST_CANDIDATES:
        if (candidate / "index.html").is_file():
            return candidate
    return None


def _get_demo_pattern(platform: str, filename: str) -> bytes:
    """Return a deterministic 4096-byte pattern for a given demo stream."""
    key = (platform, filename)
    with _PATTERN_CACHE_LOCK:
        cached = _PATTERN_CACHE.get(key)
        if cached is not None:
            return cached

    seed = f"video-downloader-demo:{platform}:{filename}".encode("utf-8")
    chunks: list[bytes] = []
    block_count = _PATTERN_BLOCK_BYTES // 32
    for idx in range(block_count):
        chunks.append(hashlib.sha256(seed + struct.pack(">I", idx)).digest())
    pattern = b"".join(chunks)

    with _PATTERN_CACHE_LOCK:
        if len(_PATTERN_CACHE) >= 64:
            _PATTERN_CACHE.clear()
        _PATTERN_CACHE[key] = pattern
    return pattern


def build_demo_mp4_header(total_size: int) -> bytes:
    """Build a valid ISO Base Media (ftypisom + mdat) header for a fixed payload size."""
    ftyp_box = struct.pack(">I4s4sI12s", 28, b"ftyp", b"isom", 512, b"isomiso2mp41")
    mdat_size = total_size - len(ftyp_box)
    if mdat_size < 8:
        raise ValueError("total_size too small for ISO BMFF container")
    mdat_header = struct.pack(">I4s", mdat_size, b"mdat")
    return ftyp_box + mdat_header


def generate_demo_mp4_slice(
    platform: str,
    filename: str,
    start: int,
    end: int,
    total_size: int,
) -> bytes:
    """Generate deterministic MP4 bytes for inclusive range [start, end]."""
    if start < 0 or end < start or end >= total_size:
        raise ValueError(f"Invalid slice range {start}-{end} for total {total_size}")

    header = build_demo_mp4_header(total_size)
    header_len = len(header)
    parts: list[bytes] = []

    if start < header_len:
        header_end = min(header_len, end + 1)
        parts.append(header[start:header_end])

    if end >= header_len:
        body_start = max(start, header_len) - header_len
        body_end = end - header_len
        body_len = body_end - body_start + 1
        pattern = _get_demo_pattern(platform, filename)
        pat_len = len(pattern)
        offset = body_start % pat_len
        repeats = ((offset + body_len) // pat_len) + 1
        parts.append((pattern * repeats)[offset : offset + body_len])

    return b"".join(parts)


def parse_byte_range(range_header: str, total_size: int) -> tuple[int, int]:
    """Parse an HTTP Range header and validate inclusive byte bounds."""
    value = range_header.strip()
    if "," in value:
        raise ValueError("Multiple ranges are not supported")
    match = _RANGE_RE.match(value)
    if not match:
        raise ValueError("Malformed Range header")

    start_str, end_str = match.groups()
    if not start_str and not end_str:
        raise ValueError("Empty byte range")

    if not start_str:
        suffix_len = int(end_str)
        if suffix_len <= 0:
            raise ValueError("Invalid suffix byte range")
        start = max(0, total_size - suffix_len)
        end = total_size - 1
    else:
        start = int(start_str)
        end = int(end_str) if end_str else total_size - 1

    if start < 0 or start >= total_size:
        raise ValueError("Range start out of bounds")
    if end >= total_size:
        end = total_size - 1
    if end < start:
        raise ValueError("Range end precedes start")

    return start, end


def _extract_host_without_port(raw_host: str) -> Optional[str]:
    """Parse an HTTP Host header into a normalized lowercase hostname without port."""
    val = raw_host.strip().lower()
    if not val:
        return None
    if val.startswith("["):
        if "]" not in val:
            return None
        bracketed, rest = val.split("]", 1)
        inner = bracketed[1:]
        if not inner:
            return None
        if rest:
            if not rest.startswith(":") or not rest[1:].isdigit():
                return None
            port_num = int(rest[1:])
            if not (1 <= port_num <= 65535):
                return None
        return inner
    if ":" in val:
        if val.count(":") == 1:
            host_part, port_part = val.split(":", 1)
            if not host_part or not port_part.isdigit():
                return None
            port_num = int(port_part)
            if not (1 <= port_num <= 65535):
                return None
            return host_part
        return val
    return val


class _DashboardRequestHandler(BaseHTTPRequestHandler):
    """HTTP request handler serving static UI, REST API, and optional demo MP4 streams."""

    server_version = "VideoDownloader"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 15.0

    server: "VideoDownloaderWebServer"

    def setup(self) -> None:
        super().setup()
        self.request.settimeout(self.timeout)

    def log_message(self, format: str, *args: Any) -> None:
        logger.debug("%s - %s", self.address_string(), format % args)

    def _allowed_local_hosts(self) -> set[str]:
        allowed = {"127.0.0.1", "localhost", "::1", "backend"}
        server_host = str(self.server.server_address[0]).strip().lower().strip("[]")
        if server_host and server_host not in ("0.0.0.0", "::"):
            allowed.add(server_host)
        return allowed

    def _allowed_cors_origins(self) -> set[str]:
        actual_port = self.server.actual_port
        return {
            "http://127.0.0.1",
            "http://localhost",
            "http://127.0.0.1:4200",
            "http://localhost:4200",
            "http://[::1]:4200",
            f"http://127.0.0.1:{actual_port}",
            f"http://localhost:{actual_port}",
            f"http://[::1]:{actual_port}",
        }

    def _get_allowed_cors_origin(self) -> Optional[str]:
        origins = self.headers.get_all("Origin") or []
        if len(origins) != 1:
            return None
        origin = origins[0].strip().rstrip("/")
        if origin in self._allowed_cors_origins():
            return origins[0].strip()
        return None

    def _send_cors_headers(self) -> None:
        origin = self._get_allowed_cors_origin()
        if origin is not None:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, HEAD, POST, OPTIONS")
            self.send_header(
                "Access-Control-Allow-Headers",
                "Content-Type, Authorization, X-Session-Token",
            )
            self.send_header("Access-Control-Max-Age", "600")

    def _validate_host_header(self, head_only: bool = False) -> bool:
        host_headers = self.headers.get_all("Host") or []
        if len(host_headers) != 1:
            self.close_connection = True
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": "Invalid Host header"},
                head_only=head_only,
            )
            return False

        hostname = _extract_host_without_port(host_headers[0])
        if hostname is None or hostname not in self._allowed_local_hosts():
            self.close_connection = True
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": "Invalid Host header"},
                head_only=head_only,
            )
            return False
        return True

    def _validate_framing_headers(
        self, head_only: bool = False, *, allow_body: bool = True
    ) -> bool:
        if self.headers.get_all("Transfer-Encoding"):
            self.close_connection = True
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Transfer-Encoding is not supported; use Content-Length"},
                head_only=head_only,
            )
            return False

        cl_headers = self.headers.get_all("Content-Length") or []
        if len(cl_headers) > 1:
            self.close_connection = True
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Duplicate Content-Length headers are not allowed"},
                head_only=head_only,
            )
            return False

        if cl_headers and not re.fullmatch(r"\d+", cl_headers[0].strip()):
            self.close_connection = True
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Invalid Content-Length header"},
                head_only=head_only,
            )
            return False

        if not allow_body and cl_headers and int(cl_headers[0].strip()) > 0:
            self.close_connection = True
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Non-zero Content-Length is not allowed on GET, HEAD, or OPTIONS requests"},
                head_only=head_only,
            )
            return False

        return True

    def _validate_csrf_and_content_type(self) -> bool:
        content_types = self.headers.get_all("Content-Type") or []
        if len(content_types) != 1:
            self.close_connection = True
            self._send_json(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                {"error": "Content-Type must be application/json"},
            )
            return False

        media_type = content_types[0].split(";", 1)[0].strip().lower()
        if media_type != "application/json":
            self.close_connection = True
            self._send_json(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                {"error": "Content-Type must be application/json"},
            )
            return False

        sec_fetch_sites = self.headers.get_all("Sec-Fetch-Site") or []
        if len(sec_fetch_sites) > 1:
            self.close_connection = True
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": "Cross-site POST request blocked"},
            )
            return False
        if sec_fetch_sites:
            sec_val = sec_fetch_sites[0].strip().lower()
            allowed_sfs = ("same-origin", "none")
            if sec_val == "same-site" and self._get_allowed_cors_origin() is not None:
                allowed_sfs = ("same-origin", "same-site", "none")
            if sec_val not in allowed_sfs:
                self.close_connection = True
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "Cross-site POST request blocked"},
                )
                return False

        origins = self.headers.get_all("Origin") or []
        if len(origins) > 1:
            self.close_connection = True
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": "Cross-origin POST request blocked"},
            )
            return False
        if origins:
            raw_origin = origins[0].strip()
            try:
                parsed = urlsplit(raw_origin)
                _ = parsed.port
            except ValueError:
                parsed = None
            origin_host = (parsed.hostname or "").lower() if parsed is not None else ""
            if (
                parsed is None
                or parsed.scheme.lower() not in ("http", "https")
                or origin_host not in self._allowed_local_hosts()
            ):
                self.close_connection = True
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "Cross-origin POST request blocked"},
                )
                return False

        return True

    def _send_security_headers(self, is_api: bool = False) -> None:
        self.send_header("Content-Security-Policy", CSP_HEADER)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if is_api:
            self.send_header("Cache-Control", "no-store")

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        head_only: bool = False,
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        is_error = int(status) >= 400
        if is_error:
            self.close_connection = True
        self.send_response(status)
        self._send_security_headers(is_api=True)
        self._send_cors_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if is_error or self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if not head_only:
            self.wfile.write(body)

    def _send_text(
        self,
        status: int,
        body_bytes: bytes,
        content_type: str,
        head_only: bool = False,
    ) -> None:
        is_error = int(status) >= 400
        if is_error:
            self.close_connection = True
        self.send_response(status)
        self._send_security_headers(is_api=False)
        self._send_cors_headers()
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body_bytes)))
        if is_error or self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if not head_only:
            self.wfile.write(body_bytes)

    def _read_bounded_json_body(self, required: bool = True) -> dict[str, Any]:
        if self.headers.get_all("Transfer-Encoding"):
            raise ValueError("Transfer-Encoding is not supported")

        cl_headers = self.headers.get_all("Content-Length") or []
        if len(cl_headers) > 1:
            raise ValueError("Multiple Content-Length headers are not allowed")

        if not cl_headers:
            if required:
                raise PayloadTooLargeError("Content-Length header is required and must be <= 65536 bytes")
            return {}

        raw_cl = cl_headers[0].strip()
        if not re.fullmatch(r"\d+", raw_cl):
            raise ValueError("Invalid Content-Length header")

        content_length = int(raw_cl)

        if content_length < 0 or content_length > MAX_JSON_BODY_BYTES:
            raise PayloadTooLargeError(
                f"Payload size {content_length} exceeds limit of {MAX_JSON_BODY_BYTES} bytes"
            )

        if content_length == 0:
            if required:
                raise ValueError("Request body must not be empty")
            return {}

        raw_body = self.rfile.read(content_length)
        if len(raw_body) != content_length:
            raise ValueError("Incomplete request body")

        try:
            data = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"Invalid JSON payload: {exc}") from exc

        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def _client_ip(self) -> str:
        return str(self.client_address[0]) if self.client_address else ""

    def _extract_bearer_token(self) -> Optional[str]:
        auth_headers = self.headers.get_all("Authorization") or []
        token_headers = self.headers.get_all("X-Session-Token") or []

        bearer_token: Optional[str] = None
        if len(auth_headers) > 1:
            raise AuthenticationError("Multiple Authorization headers are not allowed")
        if auth_headers:
            raw_auth = auth_headers[0].strip()
            parts = raw_auth.split(None, 1)
            if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
                raise AuthenticationError("Invalid Authorization header; expected Bearer token")
            bearer_token = parts[1].strip()

        header_token: Optional[str] = None
        if len(token_headers) > 1:
            raise AuthenticationError("Multiple X-Session-Token headers are not allowed")
        if token_headers:
            header_token = token_headers[0].strip()
            if not header_token:
                raise AuthenticationError("Empty X-Session-Token header")

        if bearer_token and header_token and bearer_token != header_token:
            raise AuthenticationError("Conflicting session tokens supplied")

        return bearer_token or header_token

    def _authenticate_request(self, *, required: bool) -> Optional[EffectiveAgentPolicy]:
        token = self._extract_bearer_token()
        if token is None:
            if required:
                raise AuthenticationError("Authentication required")
            return None
        return self.server.saas_service.authenticate(token)

    def _send_saas_error(self, exc: Exception, head_only: bool = False) -> None:
        if isinstance(exc, AuthenticationError):
            status = HTTPStatus.UNAUTHORIZED
        elif isinstance(exc, (AuthorizationError, QuotaExceededError)):
            status = HTTPStatus.FORBIDDEN
        elif isinstance(exc, RateLimitExceededError):
            status = HTTPStatus.TOO_MANY_REQUESTS
        elif isinstance(exc, ResourceNotFoundError):
            status = HTTPStatus.NOT_FOUND
        else:
            status = HTTPStatus.BAD_REQUEST
        self._send_json(status, {"error": str(exc)}, head_only=head_only)

    def _send_service_unavailable(self, exc: Exception, head_only: bool = False) -> None:
        logger.warning("Backing service unavailable (%s)", type(exc).__name__)
        self._send_json(
            HTTPStatus.SERVICE_UNAVAILABLE,
            {"error": "Backing database or cache service is unavailable"},
            head_only=head_only,
        )

    def _read_json_or_respond_error(self, required: bool = True) -> Optional[dict[str, Any]]:
        try:
            return self._read_bounded_json_body(required=required)
        except PayloadTooLargeError as exc:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": str(exc)})
            return None
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return None

    def _release_reserved_jobs(self, user_id: str, job_ids: list[str]) -> None:
        if not job_ids:
            return
        try:
            with self.server.saas_service.db.transaction():
                for jid in job_ids:
                    self.server.saas_service.db.execute(
                        "DELETE FROM job_records WHERE job_id = ? AND owner_id = ? AND status = 'queued'",
                        (jid, user_id),
                    )
            self.server.saas_service.cache.delete(f"quota:user:{user_id}")
        except Exception as exc:
            logger.warning("Failed to roll back pre-enqueue reservations: %s", exc)

    def do_OPTIONS(self) -> None:
        if not self._validate_host_header(head_only=True):
            return
        if not self._validate_framing_headers(head_only=True, allow_body=False):
            return
        self.send_response(HTTPStatus.NO_CONTENT)
        self._send_security_headers(is_api=True)
        self._send_cors_headers()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_HEAD(self) -> None:
        if not self._validate_host_header(head_only=True):
            return
        if not self._validate_framing_headers(head_only=True, allow_body=False):
            return
        try:
            self._handle_read_request(head_only=True)
        except (ValkeyError, sqlite3.Error, RuntimeError) as exc:
            self._send_service_unavailable(exc, head_only=True)

    def do_GET(self) -> None:
        if not self._validate_host_header(head_only=False):
            return
        if not self._validate_framing_headers(head_only=False, allow_body=False):
            return
        try:
            self._handle_read_request(head_only=False)
        except (ValkeyError, sqlite3.Error, RuntimeError) as exc:
            self._send_service_unavailable(exc, head_only=False)

    def do_POST(self) -> None:
        if not self._validate_host_header(head_only=False):
            return
        if not self._validate_framing_headers(head_only=False):
            return
        if not self._validate_csrf_and_content_type():
            return
        try:
            self._handle_post_request()
        except (ValkeyError, sqlite3.Error, RuntimeError) as exc:
            self._send_service_unavailable(exc, head_only=False)

    def _handle_post_request(self) -> None:
        path = urlparse(self.path).path

        if path == "/api/auth/login":
            self._handle_auth_login()
            return

        if path == "/api/auth/demo-login":
            self._handle_auth_demo_login()
            return

        if path == "/api/auth/register":
            self._handle_auth_register()
            return

        if path == "/api/auth/logout":
            self._handle_auth_logout()
            return

        if path == "/api/billing/subscribe":
            self._handle_billing_subscribe()
            return

        if path == "/api/jobs":
            self._handle_create_jobs()
            return

        cancel_match = _CANCEL_PATH_RE.match(path)
        if cancel_match:
            self._handle_cancel_job(cancel_match.group(1))
            return

        delete_match = _DELETE_JOB_PATH_RE.match(path)
        if delete_match:
            self._handle_delete_job(delete_match.group(1))
            return

        share_match = _SHARE_JOB_PATH_RE.match(path)
        if share_match:
            self._handle_share_job(share_match.group(1))
            return

        revoke_match = _REVOKE_SHARE_PATH_RE.match(path)
        if revoke_match:
            self._handle_revoke_share(revoke_match.group(1))
            return

        open_job_match = _OPEN_JOB_FOLDER_PATH_RE.match(path)
        if open_job_match:
            self._handle_open_folder(job_id=open_job_match.group(1))
            return

        if path == "/api/open-folder":
            self._handle_open_folder(job_id=None)
            return

        if path == "/api/demo/seed":
            self._handle_demo_seed()
            return

        if path == "/api/admin/agent-types":
            self._handle_admin_upsert_agent_type()
            return

        if path == "/api/admin/users":
            self._handle_admin_create_user()
            return

        admin_user_match = _ADMIN_USER_PATH_RE.match(path)
        if admin_user_match:
            self._handle_admin_update_user(admin_user_match.group(1))
            return

        if path == "/api/admin/settings":
            self._handle_admin_update_settings()
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"})

    def _handle_read_request(self, head_only: bool) -> None:
        parsed_url = urlparse(self.path)
        path = parsed_url.path

        if path == "/api/health":
            self._handle_health(head_only=head_only)
            return

        if path == "/api/auth/me":
            self._handle_auth_me(head_only=head_only)
            return

        if path == "/api/auth/demo-accounts":
            self._handle_demo_accounts(head_only=head_only)
            return

        if path == "/api/users/directory":
            self._handle_users_directory(head_only=head_only)
            return

        if path == "/api/catalog/plans":
            self._handle_catalog_plans(head_only=head_only)
            return

        if path == "/api/jobs":
            self._handle_list_jobs(head_only=head_only)
            return

        file_match = _JOB_FILE_PATH_RE.match(path)
        if file_match:
            self._handle_job_file(file_match.group(1), head_only=head_only)
            return

        if path == "/api/shares":
            self._handle_list_shares(head_only=head_only)
            return

        if path == "/api/admin/overview":
            self._handle_admin_overview(head_only=head_only)
            return

        if path == "/api/admin/agent-types":
            self._handle_admin_list_agent_types(head_only=head_only)
            return

        if path == "/api/admin/users":
            self._handle_admin_list_users(head_only=head_only)
            return

        if path == "/api/admin/audit-logs":
            self._handle_admin_audit_logs(parsed_url.query, head_only=head_only)
            return

        # Keep legacy /static/styles.css and /static/app.js routes intact
        if path in ("/static/styles.css", "/static/app.js"):
            self._handle_static_file(path, head_only=head_only)
            return

        demo_match = _DEMO_STREAM_PATH_RE.match(path)
        if demo_match:
            self._handle_demo_stream(
                demo_match.group(1),
                demo_match.group(2),
                head_only=head_only,
            )
            return

        if path.startswith("/api/"):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"}, head_only=head_only)
            return

        angular_dist = _find_angular_dist_dir()
        if angular_dist is not None:
            self._handle_angular_asset(path, angular_dist, head_only=head_only)
            return

        if path in STATIC_WHITELIST:
            self._handle_static_file(path, head_only=head_only)
            return

        self._send_text(
            HTTPStatus.NOT_FOUND,
            b"Not Found",
            "text/plain; charset=utf-8",
            head_only=head_only,
        )

    def _handle_static_file(self, route_path: str, head_only: bool = False) -> None:
        filename, content_type = STATIC_WHITELIST[route_path]
        static_root = STATIC_DIR.resolve()
        target = (static_root / filename).resolve()
        if not target.is_relative_to(static_root) or not target.is_file():
            self._send_text(
                HTTPStatus.NOT_FOUND,
                b"Static asset not found",
                "text/plain; charset=utf-8",
                head_only=head_only,
            )
            return
        data = target.read_bytes()
        self._send_text(HTTPStatus.OK, data, content_type, head_only=head_only)

    def _handle_angular_asset(
        self, route_path: str, dist_dir: Path, head_only: bool = False
    ) -> None:
        dist_root = dist_dir.resolve()
        rel = route_path.lstrip("/")
        if route_path in _SPA_ROUTES or (rel and "." not in Path(rel).name and not (dist_root / rel).exists()):
            target = (dist_root / "index.html").resolve()
        else:
            target = (dist_root / rel).resolve()

        if (
            target.is_symlink()
            or not target.is_relative_to(dist_root)
            or not target.is_file()
        ):
            self._send_text(
                HTTPStatus.NOT_FOUND,
                b"Not Found",
                "text/plain; charset=utf-8",
                head_only=head_only,
            )
            return

        ext = target.suffix.lower()
        content_type = _MIME_OVERRIDES.get(ext)
        if not content_type:
            guessed, _ = mimetypes.guess_type(target.name)
            content_type = guessed or "application/octet-stream"
        data = target.read_bytes()
        self._send_text(HTTPStatus.OK, data, content_type, head_only=head_only)

    # ------------------------------------------------------------------
    # SaaS Health, Auth, Directory & Catalog Endpoints
    # ------------------------------------------------------------------
    def _handle_health(self, head_only: bool = False) -> None:
        try:
            db_health = self.server.saas_service.db.health_info()
        except Exception as exc:
            logger.warning("Database health check error (%s)", type(exc).__name__)
            db_health = {
                "engine": getattr(self.server.saas_service.db, "backend", "unknown"),
                "connected": False,
            }
        try:
            cache_health = self.server.saas_service.cache.health_info()
        except Exception as exc:
            logger.warning("Cache health check error (%s)", type(exc).__name__)
            cache_health = {
                "engine": "unknown",
                "connected": False,
            }
        self._send_json(
            HTTPStatus.OK,
            {
                "status": "ok",
                "require_auth": self.server.require_auth,
                "demo_enabled": self.server.enable_demo_streams,
                "database": {
                    "engine": db_health.get("engine"),
                    "connected": bool(db_health.get("connected")),
                },
                "cache": {
                    "engine": cache_health.get("engine"),
                    "connected": bool(cache_health.get("connected")),
                },
            },
            head_only=head_only,
        )

    def _handle_auth_login(self) -> None:
        payload = self._read_json_or_respond_error(required=True)
        if payload is None:
            return
        try:
            username = payload.get("username", "")
            password = payload.get("password", "")
            result = self.server.saas_service.login(
                username=username,
                password=password,
                ip_address=self._client_ip(),
                user_agent=self.headers.get("User-Agent", ""),
            )
        except SaasError as exc:
            self._send_saas_error(exc)
            return
        self._send_json(HTTPStatus.OK, result)

    def _handle_auth_demo_login(self) -> None:
        if not self.server.enable_demo_streams:
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": "Demo quick-login is disabled on this server"},
            )
            return
        payload = self._read_json_or_respond_error(required=True)
        if payload is None:
            return
        try:
            username = payload.get("username", "")
            result = self.server.saas_service.demo_login(
                username=username,
                ip_address=self._client_ip(),
                user_agent=self.headers.get("User-Agent", ""),
            )
        except SaasError as exc:
            self._send_saas_error(exc)
            return
        self._send_json(HTTPStatus.OK, result)

    def _handle_auth_register(self) -> None:
        payload = self._read_json_or_respond_error(required=True)
        if payload is None:
            return
        try:
            result = self.server.saas_service.register(
                username=payload.get("username", ""),
                email=payload.get("email", ""),
                password=payload.get("password", ""),
                display_name=payload.get("display_name", ""),
                agent_type_slug=payload.get("agent_type_slug", "starter"),
                ip_address=self._client_ip(),
            )
        except SaasError as exc:
            self._send_saas_error(exc)
            return
        self._send_json(HTTPStatus.CREATED, result)

    def _handle_auth_logout(self) -> None:
        payload = self._read_json_or_respond_error(required=False)
        if payload is None:
            return
        try:
            token = self._extract_bearer_token()
            if token:
                self.server.saas_service.logout(token)
        except SaasError as exc:
            self._send_saas_error(exc)
            return
        self._send_json(HTTPStatus.OK, {"logged_out": True})

    def _handle_auth_me(self, head_only: bool = False) -> None:
        try:
            actor = self._authenticate_request(required=True)
            assert actor is not None
            quota = self.server.saas_service.get_user_quota_summary(actor.user_id)
        except SaasError as exc:
            self._send_saas_error(exc, head_only=head_only)
            return
        self._send_json(
            HTTPStatus.OK,
            {"user": actor.to_dict(), "quota": quota},
            head_only=head_only,
        )

    def _handle_demo_accounts(self, head_only: bool = False) -> None:
        accounts = (
            self.server.saas_service.get_demo_accounts()
            if self.server.enable_demo_streams
            else []
        )
        self._send_json(HTTPStatus.OK, {"accounts": accounts}, head_only=head_only)

    def _handle_users_directory(self, head_only: bool = False) -> None:
        try:
            actor = self._authenticate_request(required=True)
            assert actor is not None
            users = self.server.saas_service.list_user_directory(actor)
        except SaasError as exc:
            self._send_saas_error(exc, head_only=head_only)
            return
        self._send_json(HTTPStatus.OK, {"users": users}, head_only=head_only)

    def _handle_catalog_plans(self, head_only: bool = False) -> None:
        plans = self.server.saas_service.list_catalog_plans()
        self._send_json(HTTPStatus.OK, {"plans": plans}, head_only=head_only)

    def _handle_billing_subscribe(self) -> None:
        payload = self._read_json_or_respond_error(required=True)
        if payload is None:
            return
        try:
            actor = self._authenticate_request(required=True)
            assert actor is not None
            result = self.server.saas_service.subscribe_plan(
                actor,
                agent_type_slug=payload.get("agent_type_slug", ""),
                billing_cycle=payload.get("billing_cycle", "monthly"),
            )
        except SaasError as exc:
            self._send_saas_error(exc)
            return
        self._send_json(HTTPStatus.OK, result)

    # ------------------------------------------------------------------
    # Multi-Tenant Jobs, Streaming & Sharing Endpoints
    # ------------------------------------------------------------------
    def _handle_list_jobs(self, head_only: bool = False) -> None:
        try:
            actor = self._authenticate_request(required=self.server.require_auth)
        except SaasError as exc:
            self._send_saas_error(exc, head_only=head_only)
            return

        live_jobs = [_serialize_job(job) for job in self.server.orchestrator.list_jobs()]
        stats = self.server.orchestrator.get_stats()

        if actor is not None:
            visible = self.server.saas_service.filter_visible_jobs(actor, live_jobs)
            my_jobs = visible["my_jobs"]
            counts = {"queued": 0, "running": 0, "merging": 0, "completed": 0, "failed": 0, "cancelled": 0}
            total_speed_bps = 0.0
            tenant_active_domains: dict[str, int] = {}
            for j in my_jobs:
                st = str(j.get("status", "")).lower()
                if st in counts:
                    counts[st] += 1
                if st in ("running", "merging"):
                    total_speed_bps += max(0.0, float(j.get("speed_bps") or 0.0))
                    try:
                        host = (urlsplit(str(j.get("url", ""))).hostname or "").lower().rstrip(".")
                    except ValueError:
                        host = ""
                    domain = host or "default"
                    tenant_active_domains[domain] = tenant_active_domains.get(domain, 0) + 1

            user_stats = {
                "total_jobs": len(my_jobs),
                **counts,
                "total_speed_bps": total_speed_bps,
                "max_concurrent_jobs": actor.max_concurrent_jobs,
                "max_threads_per_file": actor.max_threads_per_file,
                "per_domain_limit": stats.get("per_domain_limit", self.server.config.per_domain_limit),
                "active_per_domain": tenant_active_domains,
            }
            quota = self.server.saas_service.get_user_quota_summary(actor.user_id)
            self._send_json(
                HTTPStatus.OK,
                {
                    "jobs": my_jobs,
                    "my_jobs": my_jobs,
                    "shared_with_me": visible["shared_with_me"],
                    "stats": user_stats,
                    "user": actor.to_dict(),
                    "quota": quota,
                    "demo_enabled": self.server.enable_demo_streams,
                },
                head_only=head_only,
            )
            return

        self._send_json(
            HTTPStatus.OK,
            {
                "jobs": live_jobs,
                "stats": stats,
                "demo_enabled": self.server.enable_demo_streams,
            },
            head_only=head_only,
        )

    def _validate_job_item(self, item: Any) -> tuple[str, Optional[str], Optional[int]]:
        if not isinstance(item, dict):
            raise ValueError("Each job item must be a JSON object")

        raw_url = item.get("url")
        if not isinstance(raw_url, str) or not raw_url.strip():
            raise ValueError("Field 'url' must be a non-empty string")
        url = raw_url.strip()

        _validate_url_for_config(url, self.server.config)

        raw_title = item.get("title")
        if raw_title is not None:
            if not isinstance(raw_title, str):
                raise ValueError("Field 'title' must be a string when provided")
            title: Optional[str] = raw_title.strip() or None
        else:
            title = None

        raw_threads = item.get("threads")
        if raw_threads is not None:
            if isinstance(raw_threads, bool) or not isinstance(raw_threads, int):
                raise ValueError("Field 'threads' must be an integer")
            if not (1 <= raw_threads <= 16):
                raise ValueError("Field 'threads' must be between 1 and 16")
            threads: Optional[int] = raw_threads
        else:
            threads = None

        return url, title, threads

    def _handle_create_jobs(self) -> None:
        payload = self._read_json_or_respond_error(required=True)
        if payload is None:
            return

        try:
            actor = self._authenticate_request(required=self.server.require_auth)
        except SaasError as exc:
            self._send_saas_error(exc)
            return

        try:
            if "items" in payload:
                raw_items = payload.get("items")
                if not isinstance(raw_items, list) or not raw_items:
                    raise ValueError("Field 'items' must be a non-empty list")
                if len(raw_items) > MAX_BATCH_ITEMS:
                    raise ValueError(f"Batch size exceeds maximum of {MAX_BATCH_ITEMS} items")
                validated_items = [self._validate_job_item(item) for item in raw_items]
            elif "url" in payload:
                validated_items = [self._validate_job_item(payload)]
            else:
                raise ValueError("Request must include 'url' or 'items'")

            if actor is not None:
                reserved_specs: list[dict[str, Any]] = []
                reserved_ids: list[str] = []
                try:
                    for url, title, threads in validated_items:
                        platform = detect_platform(url)
                        path_lower = urlsplit(url).path.lower()
                        estimated_bytes = (
                            DEMO_STREAM_SIZES.get(platform.value, 1024 * 1024)
                            if path_lower.startswith("/demo-stream/")
                            else 1024 * 1024
                        )
                        job_id = uuid.uuid4().hex[:12]
                        threads_allocated = self.server.saas_service.authorize_and_reserve_job(
                            policy=actor,
                            job_id=job_id,
                            url=url,
                            platform=platform.value,
                            title=title,
                            requested_threads=threads,
                            estimated_bytes=estimated_bytes,
                        )
                        reserved_ids.append(job_id)
                        reserved_specs.append(
                            {
                                "job_id": job_id,
                                "url": url,
                                "title": title,
                                "threads": threads_allocated,
                                "owner_id": actor.user_id,
                                "owner_username": actor.username,
                            }
                        )

                    submit_batch_fn = getattr(self.server.orchestrator, "submit_batch", None)
                    if callable(submit_batch_fn) and len(reserved_specs) > 1:
                        created_jobs = list(
                            submit_batch_fn(
                                reserved_specs,
                                owner_id=actor.user_id,
                                owner_username=actor.username,
                            )
                        )
                    else:
                        created_jobs = [
                            _submit_to_orchestrator(
                                self.server.orchestrator,
                                url=spec["url"],
                                title=spec["title"],
                                threads=spec["threads"],
                                owner_id=actor.user_id,
                                owner_username=actor.username,
                                job_id=spec["job_id"],
                            )
                            for spec in reserved_specs
                        ]
                except Exception:
                    self._release_reserved_jobs(actor.user_id, reserved_ids)
                    raise
            else:
                submit_batch_fn = getattr(self.server.orchestrator, "submit_batch", None)
                if callable(submit_batch_fn) and len(validated_items) > 1:
                    batch_payload = [
                        {"url": url, "title": title, "threads": threads}
                        for url, title, threads in validated_items
                    ]
                    created_jobs = list(submit_batch_fn(batch_payload))
                else:
                    created_jobs = []
                    for url, title, threads in validated_items:
                        job = _submit_to_orchestrator(
                            self.server.orchestrator,
                            url=url,
                            title=title,
                            threads=threads,
                        )
                        created_jobs.append(job)

        except SaasError as exc:
            self._send_saas_error(exc)
            return
        except (SecurityError, ConfigError, ValueError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        self._send_json(
            HTTPStatus.CREATED,
            {"jobs": [_serialize_job(job) for job in created_jobs]},
        )

    def _handle_cancel_job(self, job_id: str) -> None:
        if not _JOB_ID_RE.match(job_id):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid job_id format"})
            return

        if self._read_json_or_respond_error(required=False) is None:
            return

        try:
            actor = self._authenticate_request(required=self.server.require_auth)
            if actor is not None:
                self.server.saas_service.verify_job_ownership(actor, job_id)
        except SaasError as exc:
            self._send_saas_error(exc)
            return

        cancelled = bool(self.server.orchestrator.cancel_job(job_id))
        job = _serialize_job(self.server.orchestrator.get_job(job_id))
        self._send_json(
            HTTPStatus.OK,
            {"cancelled": cancelled, "job": job},
        )

    def _handle_delete_job(self, job_id: str) -> None:
        if not _JOB_ID_RE.match(job_id):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid job_id format"})
            return

        if self._read_json_or_respond_error(required=False) is None:
            return

        try:
            actor = self._authenticate_request(required=True)
            assert actor is not None
            self.server.saas_service.verify_job_ownership(actor, job_id)
            self.server.orchestrator.cancel_job(job_id)
            wait_fn = getattr(self.server.orchestrator, "wait_job", None)
            if callable(wait_fn):
                wait_fn(job_id, timeout=2.0)
            result = self.server.saas_service.delete_user_job_file(
                actor, job_id, self.server.config.download_dir
            )
        except SaasError as exc:
            self._send_saas_error(exc)
            return
        except SecurityError as exc:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
            return
        except OSError as exc:
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": f"Failed to delete file: {exc}"},
            )
            return

        self._send_json(HTTPStatus.OK, result)

    def _handle_job_file(self, job_id: str, head_only: bool = False) -> None:
        if not _JOB_ID_RE.match(job_id):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Invalid job_id format"},
                head_only=head_only,
            )
            return

        try:
            actor = self._authenticate_request(required=True)
            assert actor is not None
            job_rec = self.server.saas_service.verify_job_file_access(actor, job_id)
        except SaasError as exc:
            self._send_saas_error(exc, head_only=head_only)
            return

        raw_output = job_rec.get("output_path")
        if not isinstance(raw_output, str) or not raw_output.strip():
            self._send_json(
                HTTPStatus.NOT_FOUND,
                {"error": "Output file not available"},
                head_only=head_only,
            )
            return

        file_path = Path(raw_output.strip())
        if file_path.is_symlink():
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": "Refusing to serve symlink file"},
                head_only=head_only,
            )
            return

        base_resolved = self.server.config.download_dir.resolve()
        resolved = file_path.resolve()
        if resolved == base_resolved or not resolved.is_relative_to(base_resolved):
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": "File path escapes configured download directory"},
                head_only=head_only,
            )
            return

        if not resolved.is_file():
            self._send_json(
                HTTPStatus.NOT_FOUND,
                {"error": "File no longer exists on disk"},
                head_only=head_only,
            )
            return

        total_size = resolved.stat().st_size
        safe_name = sanitize_filename(resolved.name, default_ext=resolved.suffix or ".mp4")
        content_type = _MIME_OVERRIDES.get(resolved.suffix.lower(), "video/mp4")
        range_header = self.headers.get("Range")

        if range_header is not None:
            if total_size == 0:
                self.send_response(HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE)
                self._send_security_headers(is_api=False)
                self._send_cors_headers()
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Range", "bytes */0")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            try:
                start, end = parse_byte_range(range_header, total_size)
            except ValueError:
                self.send_response(HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE)
                self._send_security_headers(is_api=False)
                self._send_cors_headers()
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Range", f"bytes */{total_size}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            content_length = end - start + 1
            self.send_response(HTTPStatus.PARTIAL_CONTENT)
            self._send_security_headers(is_api=False)
            self._send_cors_headers()
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Disposition", f'inline; filename="{safe_name}"')
            self.send_header("Content-Range", f"bytes {start}-{end}/{total_size}")
            self.send_header("Content-Length", str(content_length))
            self.end_headers()
        else:
            start, end = 0, max(0, total_size - 1)
            self.send_response(HTTPStatus.OK)
            self._send_security_headers(is_api=False)
            self._send_cors_headers()
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Disposition", f'inline; filename="{safe_name}"')
            self.send_header("Content-Length", str(total_size))
            self.end_headers()

        if head_only or total_size == 0:
            return

        try:
            with resolved.open("rb") as fh:
                fh.seek(start)
                remaining = end - start + 1
                while remaining > 0:
                    chunk = fh.read(min(STREAM_CHUNK_BYTES, remaining))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    remaining -= len(chunk)
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

    def _handle_share_job(self, job_id: str) -> None:
        if not _JOB_ID_RE.match(job_id):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid job_id format"})
            return

        payload = self._read_json_or_respond_error(required=True)
        if payload is None:
            return

        try:
            actor = self._authenticate_request(required=True)
            assert actor is not None
            recipient = (
                payload.get("recipient")
                or payload.get("recipient_username")
                or payload.get("recipient_id")
                or ""
            )
            note = payload.get("note", "")
            expires_in_hours = payload.get("expires_in_hours")
            share = self.server.saas_service.share_download(
                actor,
                job_id,
                str(recipient),
                note=str(note) if note is not None else "",
                expires_in_hours=expires_in_hours,
            )
        except SaasError as exc:
            self._send_saas_error(exc)
            return

        self._send_json(HTTPStatus.CREATED, {"share": share})

    def _handle_list_shares(self, head_only: bool = False) -> None:
        try:
            actor = self._authenticate_request(required=True)
            assert actor is not None
            data = self.server.saas_service.list_shares(actor)
        except SaasError as exc:
            self._send_saas_error(exc, head_only=head_only)
            return
        self._send_json(HTTPStatus.OK, data, head_only=head_only)

    def _handle_revoke_share(self, share_id: str) -> None:
        if not _JOB_ID_RE.match(share_id):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid share_id format"})
            return

        if self._read_json_or_respond_error(required=False) is None:
            return

        try:
            actor = self._authenticate_request(required=True)
            assert actor is not None
            share = self.server.saas_service.revoke_share(actor, share_id)
        except SaasError as exc:
            self._send_saas_error(exc)
            return
        self._send_json(HTTPStatus.OK, {"share": share})

    def _handle_open_folder(self, job_id: Optional[str] = None) -> None:
        if job_id is not None and not _JOB_ID_RE.match(job_id):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid job_id format"})
            return

        if self._read_json_or_respond_error(required=False) is None:
            return

        try:
            actor = self._authenticate_request(required=self.server.require_auth)
        except SaasError as exc:
            self._send_saas_error(exc)
            return

        base_dir = self.server.config.download_dir
        effective_base_dir = base_dir
        target_path = base_dir
        select_file = False

        if actor is not None:
            if actor.role == "viewer":
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "Viewer role cannot open host folders"},
                )
                return
            if job_id is not None:
                try:
                    job_rec = self.server.saas_service.verify_job_ownership(actor, job_id)
                except SaasError as exc:
                    self._send_saas_error(exc)
                    return
                owner_base = base_dir / "users" / str(job_rec["owner_id"])
                owner_base.mkdir(parents=True, exist_ok=True)
                effective_base_dir = owner_base
                raw_out = job_rec.get("output_path")
                if isinstance(raw_out, str) and raw_out.strip():
                    target_path = Path(raw_out.strip())
                    select_file = True
                else:
                    target_path = owner_base
            else:
                tenant_base = base_dir / "users" / actor.user_id
                tenant_base.mkdir(parents=True, exist_ok=True)
                effective_base_dir = tenant_base
                target_path = tenant_base
        elif job_id is not None:
            job = _serialize_job(self.server.orchestrator.get_job(job_id))
            if job is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Job not found"})
                return
            raw_out = job.get("output_path") if isinstance(job, dict) else None
            if isinstance(raw_out, str) and raw_out.strip():
                target_path = Path(raw_out.strip())
                select_file = True

        try:
            result = open_in_file_manager(
                target_path=target_path,
                base_dir=effective_base_dir,
                select_file=select_file,
            )
        except SecurityError as exc:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
            return
        except OSError as exc:
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": f"Failed to launch file manager: {exc}"},
            )
            return

        self._send_json(HTTPStatus.OK, result)

    def _handle_demo_seed(self) -> None:
        if not self.server.enable_demo_streams:
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": "Demo streams are disabled on this server"},
            )
            return

        if self._read_json_or_respond_error(required=False) is None:
            return

        try:
            actor = self._authenticate_request(required=self.server.require_auth)
        except SaasError as exc:
            self._send_saas_error(exc)
            return

        actual_port = self.server.server_address[1]
        seeded_jobs: list[DownloadJob] = []
        try:
            if actor is not None:
                if actor.role == "viewer":
                    raise AuthorizationError("Viewer role cannot start downloads")
                allowed_specs = [
                    spec for spec in DEMO_SEED_SPECS if spec[0] in actor.allowed_platforms
                ]
                if not allowed_specs:
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"error": "No demo platforms are enabled for your agent plan"},
                    )
                    return

                active_row = self.server.saas_service.db.fetchone(
                    """
                    SELECT COUNT(*) AS cnt
                    FROM job_records
                    WHERE owner_id = ? AND file_deleted = 0 AND status IN ('queued', 'running', 'merging')
                    """,
                    (actor.user_id,),
                )
                active_count = int(active_row["cnt"]) if active_row else 0
                available_slots = max(0, actor.max_concurrent_jobs - active_count)
                if available_slots <= 0:
                    raise QuotaExceededError(
                        f"Concurrent download limit ({actor.max_concurrent_jobs}) exceeded for your agent plan"
                    )
                allowed_specs = allowed_specs[:available_slots]

                reserved_specs: list[dict[str, Any]] = []
                reserved_ids: list[str] = []
                try:
                    for platform, slug, title, threads in allowed_specs:
                        demo_url = (
                            f"http://127.0.0.1:{actual_port}/demo-stream/{platform}/{slug}"
                        )
                        job_id = uuid.uuid4().hex[:12]
                        estimated_bytes = DEMO_STREAM_SIZES.get(platform, 1024 * 1024)
                        threads_allocated = self.server.saas_service.authorize_and_reserve_job(
                            policy=actor,
                            job_id=job_id,
                            url=demo_url,
                            platform=platform,
                            title=title,
                            requested_threads=threads,
                            estimated_bytes=estimated_bytes,
                        )
                        reserved_ids.append(job_id)
                        reserved_specs.append(
                            {
                                "job_id": job_id,
                                "url": demo_url,
                                "title": title,
                                "threads": threads_allocated,
                                "platform": platform,
                            }
                        )

                    for spec in reserved_specs:
                        job = _submit_to_orchestrator(
                            self.server.orchestrator,
                            url=spec["url"],
                            title=spec["title"],
                            threads=spec["threads"],
                            platform=spec["platform"],
                            owner_id=actor.user_id,
                            owner_username=actor.username,
                            job_id=spec["job_id"],
                        )
                        seeded_jobs.append(job)
                except Exception:
                    self._release_reserved_jobs(actor.user_id, reserved_ids)
                    raise
            else:
                for platform, slug, title, threads in DEMO_SEED_SPECS:
                    demo_url = f"http://127.0.0.1:{actual_port}/demo-stream/{platform}/{slug}"
                    job = _submit_to_orchestrator(
                        self.server.orchestrator,
                        url=demo_url,
                        title=title,
                        threads=threads,
                        platform=platform,
                    )
                    seeded_jobs.append(job)
        except SaasError as exc:
            self._send_saas_error(exc)
            return
        except (SecurityError, ConfigError, ValueError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        self._send_json(
            HTTPStatus.CREATED,
            {"jobs": [_serialize_job(job) for job in seeded_jobs]},
        )

    # ------------------------------------------------------------------
    # Admin REST Endpoints
    # ------------------------------------------------------------------
    def _handle_admin_overview(self, head_only: bool = False) -> None:
        try:
            actor = self._authenticate_request(required=True)
            assert actor is not None
            data = self.server.saas_service.get_admin_overview(actor)
        except SaasError as exc:
            self._send_saas_error(exc, head_only=head_only)
            return
        self._send_json(HTTPStatus.OK, data, head_only=head_only)

    def _handle_admin_list_agent_types(self, head_only: bool = False) -> None:
        try:
            actor = self._authenticate_request(required=True)
            assert actor is not None
            agent_types = self.server.saas_service.list_all_agent_types(actor)
        except SaasError as exc:
            self._send_saas_error(exc, head_only=head_only)
            return
        self._send_json(HTTPStatus.OK, {"agent_types": agent_types}, head_only=head_only)

    def _handle_admin_upsert_agent_type(self) -> None:
        payload = self._read_json_or_respond_error(required=True)
        if payload is None:
            return
        try:
            actor = self._authenticate_request(required=True)
            assert actor is not None
            agent_type = self.server.saas_service.upsert_agent_type(actor, payload)
        except SaasError as exc:
            self._send_saas_error(exc)
            return
        self._send_json(HTTPStatus.OK, {"agent_type": agent_type})

    def _handle_admin_list_users(self, head_only: bool = False) -> None:
        try:
            actor = self._authenticate_request(required=True)
            assert actor is not None
            users = self.server.saas_service.list_all_users(actor)
        except SaasError as exc:
            self._send_saas_error(exc, head_only=head_only)
            return
        self._send_json(HTTPStatus.OK, {"users": users}, head_only=head_only)

    def _handle_admin_create_user(self) -> None:
        payload = self._read_json_or_respond_error(required=True)
        if payload is None:
            return
        try:
            actor = self._authenticate_request(required=True)
            assert actor is not None
            user = self.server.saas_service.admin_create_user(actor, payload)
        except SaasError as exc:
            self._send_saas_error(exc)
            return
        self._send_json(HTTPStatus.CREATED, {"user": user})

    def _handle_admin_update_user(self, user_id: str) -> None:
        if not _JOB_ID_RE.match(user_id):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid user_id format"})
            return
        payload = self._read_json_or_respond_error(required=True)
        if payload is None:
            return
        try:
            actor = self._authenticate_request(required=True)
            assert actor is not None
            user = self.server.saas_service.admin_update_user(actor, user_id, payload)
        except SaasError as exc:
            self._send_saas_error(exc)
            return
        self._send_json(HTTPStatus.OK, {"user": user})

    def _handle_admin_audit_logs(
        self, query_str: str, head_only: bool = False
    ) -> None:
        limit = 100
        if query_str:
            params = parse_qs(query_str, keep_blank_values=False)
            raw_limit = params.get("limit", [None])[0]
            if raw_limit is not None:
                try:
                    limit = int(raw_limit)
                except ValueError:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "limit must be an integer"},
                        head_only=head_only,
                    )
                    return
        try:
            actor = self._authenticate_request(required=True)
            assert actor is not None
            logs = self.server.saas_service.list_audit_logs(actor, limit=limit)
        except SaasError as exc:
            self._send_saas_error(exc, head_only=head_only)
            return
        self._send_json(HTTPStatus.OK, {"logs": logs}, head_only=head_only)

    def _handle_admin_update_settings(self) -> None:
        payload = self._read_json_or_respond_error(required=True)
        if payload is None:
            return
        try:
            actor = self._authenticate_request(required=True)
            assert actor is not None
            settings = self.server.saas_service.update_system_settings(actor, payload)
        except SaasError as exc:
            self._send_saas_error(exc)
            return
        self._send_json(HTTPStatus.OK, {"settings": settings})

    def _handle_demo_stream(
        self,
        platform: str,
        filename: str,
        head_only: bool = False,
    ) -> None:
        if not self.server.enable_demo_streams:
            self._send_text(
                HTTPStatus.NOT_FOUND,
                b"Demo streams are disabled",
                "text/plain; charset=utf-8",
                head_only=head_only,
            )
            return

        if platform not in DEMO_STREAM_SIZES or not _FILENAME_RE.match(filename):
            self._send_text(
                HTTPStatus.BAD_REQUEST,
                b"Invalid demo stream parameters",
                "text/plain; charset=utf-8",
                head_only=head_only,
            )
            return

        total_size = DEMO_STREAM_SIZES[platform]
        range_header = self.headers.get("Range")

        if range_header is not None:
            try:
                start, end = parse_byte_range(range_header, total_size)
            except ValueError:
                self.send_response(HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE)
                self._send_security_headers(is_api=False)
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Range", f"bytes */{total_size}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            content_length = end - start + 1
            self.send_response(HTTPStatus.PARTIAL_CONTENT)
            self._send_security_headers(is_api=False)
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Type", "video/mp4")
            self.send_header("Content-Range", f"bytes {start}-{end}/{total_size}")
            self.send_header("Content-Length", str(content_length))
            self.end_headers()
        else:
            start, end = 0, total_size - 1
            self.send_response(HTTPStatus.OK)
            self._send_security_headers(is_api=False)
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Type", "video/mp4")
            self.send_header("Content-Length", str(total_size))
            self.end_headers()

        if head_only:
            return

        cursor = start
        try:
            while cursor <= end:
                chunk_end = min(end, cursor + STREAM_CHUNK_BYTES - 1)
                chunk = generate_demo_mp4_slice(
                    platform=platform,
                    filename=filename,
                    start=cursor,
                    end=chunk_end,
                    total_size=total_size,
                )
                self.wfile.write(chunk)
                self.wfile.flush()
                cursor = chunk_end + 1
                if cursor <= end:
                    time.sleep(STREAM_CHUNK_DELAY_SEC)
        except (BrokenPipeError, ConnectionResetError, OSError):
            return


class PayloadTooLargeError(ValueError):
    """Raised when HTTP request Content-Length is missing or exceeds allowed bounds."""


class VideoDownloaderWebServer(ThreadingHTTPServer):
    """Thread-safe HTTP server hosting the dashboard, REST API, and demo MP4 streams."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        config: DownloaderConfig,
        host: str = "127.0.0.1",
        port: int = 8765,
        enable_demo_streams: bool = False,
        orchestrator: Optional[DownloadOrchestrator] = None,
        saas_service: Optional[SaasService] = None,
        require_auth: bool = False,
        db_path: Optional[Union[str, Path]] = None,
        database_url: Optional[str] = None,
        valkey_url: Optional[str] = None,
        postgres_sslmode: Optional[str] = None,
        postgres_sslrootcert: Optional[str] = None,
        postgres_connect_timeout_sec: Optional[int] = None,
        postgres_require_tls: Optional[bool] = None,
        valkey_allow_fallback: Optional[bool] = None,
        valkey_connect_timeout_sec: Optional[float] = None,
        valkey_socket_timeout_sec: Optional[float] = None,
        valkey_tls_ca_file: Optional[str] = None,
        valkey_require_tls: Optional[bool] = None,
        valkey_require_auth: Optional[bool] = None,
    ) -> None:
        self.config: DownloaderConfig = config
        self.enable_demo_streams: bool = bool(enable_demo_streams)
        self.require_auth: bool = bool(require_auth)
        self._owns_saas_service: bool = saas_service is None

        owned_db: Optional[SaasDatabase] = None
        owned_cache: Optional[ValkeyCache] = None
        owned_orchestrator: Optional[DownloadOrchestrator] = None
        try:
            if saas_service is not None:
                self.saas_service: SaasService = saas_service
            else:
                effective_valkey = (
                    valkey_url
                    if valkey_url is not None
                    else resolve_valkey_url_from_env()
                )
                owned_db = SaasDatabase(
                    db_path=db_path,
                    database_url=database_url,
                    sslmode=postgres_sslmode,
                    sslrootcert=postgres_sslrootcert,
                    connect_timeout_sec=postgres_connect_timeout_sec,
                    require_tls=postgres_require_tls,
                )
                owned_cache = ValkeyCache(
                    valkey_url=effective_valkey,
                    allow_fallback=valkey_allow_fallback,
                    connect_timeout_sec=valkey_connect_timeout_sec,
                    socket_timeout_sec=valkey_socket_timeout_sec,
                    tls_ca_file=valkey_tls_ca_file,
                    require_tls=valkey_require_tls,
                    require_auth=valkey_require_auth,
                )
                self.saas_service = SaasService(
                    db=owned_db,
                    cache=owned_cache,
                    seed_demo_accounts=bool(enable_demo_streams),
                    allow_demo_self_upgrade_default=bool(enable_demo_streams),
                )

            self.orchestrator: DownloadOrchestrator = (
                orchestrator
                if orchestrator is not None
                else DownloadOrchestrator(self.config, saas_service=self.saas_service)
            )
            if orchestrator is None:
                owned_orchestrator = self.orchestrator
            if getattr(self.orchestrator, "saas_service", None) is None:
                self.orchestrator.saas_service = self.saas_service

            super().__init__((host, port), _DashboardRequestHandler)
        except BaseException:
            if owned_orchestrator is not None:
                try:
                    shutdown_fn = getattr(owned_orchestrator, "shutdown", None)
                    if callable(shutdown_fn):
                        shutdown_fn()
                except Exception:
                    pass
            if self._owns_saas_service:
                if owned_cache is not None:
                    try:
                        owned_cache.close()
                    except Exception:
                        pass
                if owned_db is not None:
                    try:
                        owned_db.close()
                    except Exception:
                        pass
            raise
        if self.enable_demo_streams:
            register_demo_stream_port(self.actual_port)

    @property
    def actual_port(self) -> int:
        return int(self.server_address[1])

    def server_close(self) -> None:
        try:
            if self.enable_demo_streams:
                unregister_demo_stream_port(self.actual_port)
            shutdown_fn = getattr(self.orchestrator, "shutdown", None)
            if callable(shutdown_fn):
                shutdown_fn()
            else:
                close_fn = getattr(self.orchestrator, "close", None)
                if callable(close_fn):
                    close_fn()
        finally:
            try:
                if self._owns_saas_service:
                    self.saas_service.cache.close()
                    self.saas_service.db.close()
            finally:
                super().server_close()


def create_web_server(
    config: DownloaderConfig,
    host: str = "127.0.0.1",
    port: int = 8765,
    enable_demo_streams: bool = False,
    saas_service: Optional[SaasService] = None,
    require_auth: bool = False,
    db_path: Optional[Union[str, Path]] = None,
    database_url: Optional[str] = None,
    valkey_url: Optional[str] = None,
    postgres_sslmode: Optional[str] = None,
    postgres_sslrootcert: Optional[str] = None,
    postgres_connect_timeout_sec: Optional[int] = None,
    postgres_require_tls: Optional[bool] = None,
    valkey_allow_fallback: Optional[bool] = None,
    valkey_connect_timeout_sec: Optional[float] = None,
    valkey_socket_timeout_sec: Optional[float] = None,
    valkey_tls_ca_file: Optional[str] = None,
    valkey_require_tls: Optional[bool] = None,
    valkey_require_auth: Optional[bool] = None,
) -> VideoDownloaderWebServer:
    """Create and configure a VideoDownloaderWebServer instance."""
    return VideoDownloaderWebServer(
        config=config,
        host=host,
        port=port,
        enable_demo_streams=enable_demo_streams,
        saas_service=saas_service,
        require_auth=require_auth,
        db_path=db_path,
        database_url=database_url,
        valkey_url=valkey_url,
        postgres_sslmode=postgres_sslmode,
        postgres_sslrootcert=postgres_sslrootcert,
        postgres_connect_timeout_sec=postgres_connect_timeout_sec,
        postgres_require_tls=postgres_require_tls,
        valkey_allow_fallback=valkey_allow_fallback,
        valkey_connect_timeout_sec=valkey_connect_timeout_sec,
        valkey_socket_timeout_sec=valkey_socket_timeout_sec,
        valkey_tls_ca_file=valkey_tls_ca_file,
        valkey_require_tls=valkey_require_tls,
        valkey_require_auth=valkey_require_auth,
    )
