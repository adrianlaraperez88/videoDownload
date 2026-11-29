"""yt-dlp platform adapter with hardened subprocess execution and direct-stream delegation."""

from __future__ import annotations

from collections import deque
import hashlib
import http.client
import importlib.util
import os
from pathlib import Path
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Optional
import urllib.error
from urllib.parse import urlsplit
import urllib.request

from video_downloader.adapters.base import (
    PlatformAdapter,
    detect_platform,
    infer_filename_from_url,
)
from video_downloader.adapters.direct_http import DirectHttpAdapter
from video_downloader.config import DownloaderConfig
from video_downloader.core.security import (
    ALLOWED_MEDIA_EXTENSIONS,
    PathTraversalError,
    SecurityError,
    build_safe_opener,
    reserve_safe_output_path,
    validate_url,
)
from video_downloader.core.segmented_downloader import (
    DownloadCancelledError,
    DownloadFailedError,
)
from video_downloader.models import DownloadJob, JobStatus, PlatformType

_DIRECT_DELEGATE_EXTENSIONS: tuple[str, ...] = (".mp4", ".webm", ".mkv", ".mov")

_UNIT_MULTIPLIERS: dict[str, int] = {
    "b": 1,
    "kb": 1000,
    "mb": 1000**2,
    "gb": 1000**3,
    "tb": 1000**4,
    "kib": 1024,
    "mib": 1024**2,
    "gib": 1024**3,
    "tib": 1024**4,
}

_PROGRESS_FULL_RE = re.compile(
    r"\[download\]\s+(?P<pct>\d+(?:\.\d+)?)%\s+of\s+~?\s*"
    r"(?P<size>\d+(?:\.\d+)?)\s*(?P<unit>[KMGT]?i?B)"
    r"(?:\s+at\s+(?P<speed>\d+(?:\.\d+)?)\s*(?P<speed_unit>[KMGT]?i?B)/s)?"
    r"(?:\s+ETA\s+(?P<eta>\d{1,2}:\d{2}(?::\d{2})?))?",
    re.IGNORECASE,
)

_PROGRESS_PCT_RE = re.compile(r"\[download\]\s+(?P<pct>\d+(?:\.\d+)?)%")


def _parse_size_bytes(value_str: str, unit_str: str) -> int:
    multiplier = _UNIT_MULTIPLIERS.get(unit_str.lower(), 1)
    return max(0, int(float(value_str) * multiplier))


def _parse_eta_seconds(eta_str: str) -> Optional[float]:
    parts = eta_str.split(":")
    try:
        if len(parts) == 2:
            return float(int(parts[0]) * 60 + int(parts[1]))
        if len(parts) == 3:
            return float(int(parts[0]) * 3600 + int(parts[1]) * 60 + int(parts[2]))
    except ValueError:
        return None
    return None


def _resolve_ytdlp_command() -> list[str]:
    ytdlp_bin = shutil.which("yt-dlp")
    if ytdlp_bin:
        return [ytdlp_bin]
    if importlib.util.find_spec("yt_dlp") is not None:
        return [sys.executable, "-m", "yt_dlp"]
    raise DownloadFailedError(
        "yt-dlp is not installed for external platform extraction; "
        "install yt-dlp or use direct media stream URLs."
    )


def _enqueue_stdout_lines(stream: Any, line_queue: queue.Queue[Optional[str]]) -> None:
    try:
        for raw_line in stream:
            line_queue.put(raw_line)
    except Exception:
        pass
    finally:
        line_queue.put(None)


def _terminate_process(proc: subprocess.Popen[str]) -> None:
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3.0)
    except OSError:
        pass
    finally:
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass


_STRIPPED_PROXY_ENV_VARS: tuple[str, ...] = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
)


def _build_sanitized_subprocess_env() -> dict[str, str]:
    clean_env = os.environ.copy()
    for var_name in _STRIPPED_PROXY_ENV_VARS:
        clean_env.pop(var_name, None)
    clean_env["PYTHONNOUSERSITE"] = "1"
    return clean_env


def _cleanup_partial_files(
    output_path: Path,
    safe_job_id: str,
    download_dir: Path,
    *,
    remove_zero_output: bool,
) -> None:
    resolved_dir = download_dir.resolve()
    candidates: list[Path] = []

    if remove_zero_output:
        try:
            if (
                output_path.exists()
                and not output_path.is_symlink()
                and output_path.is_file()
                and output_path.stat().st_size == 0
            ):
                candidates.append(output_path)
        except OSError:
            pass

    parent = output_path.parent
    if parent.exists() and parent.is_dir():
        part_prefixes = (
            f"{output_path.stem}.{safe_job_id}.ytdlp.part",
            f"{output_path.name}.{safe_job_id}.ytdlp.part",
        )
        for entry in parent.iterdir():
            if entry.name.startswith(part_prefixes):
                candidates.append(entry)

    for candidate in candidates:
        try:
            if candidate.is_symlink():
                continue
            resolved_candidate = candidate.resolve()
            if resolved_candidate.is_relative_to(resolved_dir) and candidate.is_file():
                candidate.unlink(missing_ok=True)
        except OSError:
            pass


def _preflight_ssrf_check(url: str, config: DownloaderConfig) -> None:
    """Follow HTTP redirects via build_safe_opener to block SSRF redirects before spawning yt-dlp."""
    opener = build_safe_opener(allow_loopback=config.allow_loopback)
    timeout = min(5.0, float(config.connect_timeout_sec))
    head_req = urllib.request.Request(
        url,
        method="HEAD",
        headers={"User-Agent": config.user_agent},
    )
    try:
        with opener.open(head_req, timeout=timeout):
            return
    except SecurityError:
        raise
    except urllib.error.HTTPError as exc:
        code = exc.code
        exc.close()
        if code != 405:
            return
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, SecurityError):
            raise exc.reason
        return
    except (http.client.HTTPException, TimeoutError, OSError):
        return

    range_req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "User-Agent": config.user_agent,
            "Range": "bytes=0-0",
        },
    )
    try:
        with opener.open(range_req, timeout=timeout):
            return
    except SecurityError:
        raise
    except urllib.error.HTTPError as exc:
        exc.close()
        return
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, SecurityError):
            raise exc.reason
        return
    except (http.client.HTTPException, TimeoutError, OSError):
        return


def _locate_completed_staging_file(
    staging_path: Path,
    output_path: Path,
    safe_job_id: str,
) -> Optional[Path]:
    """Locate the finished file produced by yt-dlp even if yt-dlp adjusted the container suffix."""
    if not staging_path.is_symlink() and staging_path.exists() and staging_path.is_file():
        return staging_path

    parent = output_path.parent
    if not parent.exists() or not parent.is_dir():
        return None

    prefix = f"{output_path.stem}.{safe_job_id}.ytdlp.part."
    candidates: list[Path] = []
    for entry in parent.iterdir():
        name = entry.name
        if not name.startswith(prefix):
            continue
        lower_name = name.lower()
        if lower_name.endswith((".part", ".ytdl", ".temp")):
            continue
        if entry.is_symlink() or not entry.is_file():
            continue
        if entry.suffix.lower() in ALLOWED_MEDIA_EXTENSIONS:
            candidates.append(entry)

    if not candidates:
        return None
    candidates.sort(key=lambda p: p.stat().st_size, reverse=True)
    return candidates[0]


def _compute_sha256(file_path: Path) -> str:
    hasher = hashlib.sha256()
    with file_path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


class YtDlpAdapter(PlatformAdapter):
    """Base yt-dlp adapter engine; subclassed by each dedicated per-platform adapter in adapters/platforms/."""

    PLATFORM: Optional[PlatformType] = None
    SUPPORTED_PLATFORMS: set[PlatformType] = {
        p for p in PlatformType if p != PlatformType.DIRECT_MEDIA
    }

    def supports(self, platform: PlatformType, url: str) -> bool:
        if self.PLATFORM is not None:
            return platform == self.PLATFORM
        return platform in self.SUPPORTED_PLATFORMS

    def get_platform_extra_args(
        self,
        job: DownloadJob,
        config: DownloaderConfig,
    ) -> list[str]:
        """Return platform-specific extra yt-dlp CLI flags (overridden by per-platform subclasses)."""
        return []

    def format_platform_error(self, err_detail: str, returncode: int) -> str:
        """Format a platform-specific diagnostic error message (overridden by per-platform subclasses)."""
        label = self.PLATFORM.value.upper() if self.PLATFORM is not None else "YTDLP"
        return f"[{label}] yt-dlp failed (exit {returncode}): {err_detail[:250]}"

    def _process_output_line(
        self,
        raw_line: str,
        job: DownloadJob,
        tail_lines: deque[str],
        progress_callback: Optional[Callable[[DownloadJob], None]],
    ) -> None:
        line = raw_line.strip()
        if not line:
            return
        tail_lines.append(line)

        updated = False
        match = _PROGRESS_FULL_RE.search(line)
        if match:
            pct = max(0.0, min(100.0, float(match.group("pct"))))
            total_bytes = _parse_size_bytes(match.group("size"), match.group("unit"))
            downloaded_bytes = int(total_bytes * (pct / 100.0))
            speed_bps = (
                float(_parse_size_bytes(match.group("speed"), match.group("speed_unit")))
                if match.group("speed") and match.group("speed_unit")
                else None
            )
            eta_seconds = _parse_eta_seconds(match.group("eta")) if match.group("eta") else None

            with job._lock:
                if total_bytes > 0:
                    job.total_bytes = total_bytes
                    job.downloaded_bytes = max(0, min(total_bytes, downloaded_bytes))
                if speed_bps is not None:
                    job.speed_bps = speed_bps
                if eta_seconds is not None:
                    job.eta_seconds = eta_seconds
                job.updated_at = time.time()
            updated = True
        else:
            pct_match = _PROGRESS_PCT_RE.search(line)
            if pct_match:
                pct = max(0.0, min(100.0, float(pct_match.group("pct"))))
                with job._lock:
                    if job.total_bytes > 0:
                        job.downloaded_bytes = max(
                            0, min(job.total_bytes, int(job.total_bytes * (pct / 100.0)))
                        )
                    job.updated_at = time.time()
                updated = True
            elif line.startswith("[Merger]") or line.startswith("[ffmpeg]"):
                with job._lock:
                    if job.status == JobStatus.RUNNING:
                        job.status = JobStatus.MERGING
                    job.updated_at = time.time()
                updated = True

        if updated and progress_callback is not None:
            progress_callback(job)

    def download(
        self,
        job: DownloadJob,
        config: DownloaderConfig,
        cancel_event: threading.Event,
        progress_callback: Optional[Callable[[DownloadJob], None]] = None,
    ) -> Path:
        if cancel_event.is_set():
            raise DownloadCancelledError("Download cancelled before start")

        validated_url = validate_url(job.url, allow_loopback=config.allow_loopback)

        try:
            parsed_path = urlsplit(validated_url).path
        except ValueError:
            parsed_path = ""

        lower_path = parsed_path.lower()
        if lower_path.startswith("/demo-stream/") or lower_path.endswith(_DIRECT_DELEGATE_EXTENSIONS):
            return DirectHttpAdapter().download(job, config, cancel_event, progress_callback)

        detected = detect_platform(validated_url)
        if self.PLATFORM is not None and detected != self.PLATFORM:
            raise SecurityError(
                f"URL domain '{detected.value}' is not authorized for {self.__class__.__name__} ({self.PLATFORM.value})"
            )
        if detected not in self.SUPPORTED_PLATFORMS or detected != job.platform:
            raise SecurityError(
                f"URL domain is not authorized for YtDlpAdapter platform {job.platform.value}"
            )

        _preflight_ssrf_check(validated_url, config)

        cmd_prefix = _resolve_ytdlp_command()
        desired_filename = infer_filename_from_url(validated_url, job.title)
        output_path = reserve_safe_output_path(config.download_dir, desired_filename)
        safe_job_id = re.sub(r"[^A-Za-z0-9_-]", "_", str(job.job_id or "job")) or "job"
        staging_path = output_path.with_name(
            f"{output_path.stem}.{safe_job_id}.ytdlp.part{output_path.suffix}"
        )

        concurrent_fragments = max(1, min(16, int(job.threads_allocated)))
        socket_timeout = max(1, int(config.read_timeout_sec))
        output_template_arg = str(staging_path).replace("%", "%%")
        extra_args = [str(arg) for arg in self.get_platform_extra_args(job, config) if arg]

        cmd = [
            *cmd_prefix,
            "--ignore-config",
            "--ies",
            "default,-generic",
            "--no-exec",
            "--no-playlist",
            "--no-overwrites",
            "--restrict-filenames",
            "--merge-output-format",
            "mp4",
            "--max-filesize",
            str(config.max_file_size_bytes),
            "--socket-timeout",
            str(socket_timeout),
            "--concurrent-fragments",
            str(concurrent_fragments),
            *extra_args,
            "--newline",
            "-o",
            output_template_arg,
            "--",
            validated_url,
        ]

        replaced = False
        try:
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    shell=False,
                    env=_build_sanitized_subprocess_env(),
                )
            except OSError as exc:
                raise DownloadFailedError(f"Failed to launch yt-dlp: {exc}") from exc

            tail_lines: deque[str] = deque(maxlen=20)
            line_queue: queue.Queue[Optional[str]] = queue.Queue()
            reader_thread: Optional[threading.Thread] = None

            if proc.stdout is not None:
                reader_thread = threading.Thread(
                    target=_enqueue_stdout_lines,
                    args=(proc.stdout, line_queue),
                    name=f"YtDlpReader-{job.job_id}",
                    daemon=True,
                )
                reader_thread.start()

            try:
                eof = proc.stdout is None
                while True:
                    if cancel_event.is_set():
                        _terminate_process(proc)
                        raise DownloadCancelledError("Download cancelled by user")

                    if eof:
                        if proc.poll() is not None:
                            break
                        time.sleep(0.05)
                        continue

                    try:
                        line = line_queue.get(timeout=0.1)
                    except queue.Empty:
                        if proc.poll() is not None and (reader_thread is None or not reader_thread.is_alive()):
                            while not line_queue.empty():
                                rem = line_queue.get_nowait()
                                if rem is None:
                                    eof = True
                                    break
                                self._process_output_line(rem, job, tail_lines, progress_callback)
                            break
                        continue

                    if line is None:
                        eof = True
                        if proc.poll() is not None:
                            break
                        continue

                    self._process_output_line(line, job, tail_lines, progress_callback)

                returncode = proc.wait(timeout=5.0)
                if reader_thread is not None and reader_thread.is_alive():
                    reader_thread.join(timeout=1.0)

                if cancel_event.is_set():
                    raise DownloadCancelledError("Download cancelled by user")

                if returncode != 0:
                    err_detail = next(
                        (ln for ln in reversed(tail_lines) if "ERROR:" in ln),
                        tail_lines[-1] if tail_lines else "Unknown yt-dlp error",
                    )
                    raise DownloadFailedError(
                        self.format_platform_error(err_detail, returncode)
                    )
            except DownloadCancelledError:
                raise
            except DownloadFailedError:
                raise
            except Exception as exc:
                _terminate_process(proc)
                raise DownloadFailedError(f"yt-dlp execution error: {exc}") from exc

            resolved_dir = config.download_dir.resolve()
            resolved_out = output_path.resolve()
            if not resolved_out.is_relative_to(resolved_dir):
                raise PathTraversalError(
                    f"Resolved yt-dlp output path escapes download_dir: {resolved_out}"
                )

            actual_staging = _locate_completed_staging_file(
                staging_path, output_path, safe_job_id
            )
            if actual_staging is None:
                raise DownloadFailedError("yt-dlp completed without producing a valid output file")

            resolved_staging = actual_staging.resolve()
            if not resolved_staging.is_relative_to(resolved_dir):
                raise PathTraversalError(
                    f"Resolved yt-dlp staging path escapes download_dir: {resolved_staging}"
                )

            file_size = actual_staging.stat().st_size
            if file_size <= 0:
                raise DownloadFailedError("yt-dlp produced an empty output file")

            if file_size > config.max_file_size_bytes:
                raise DownloadFailedError(
                    f"Downloaded file exceeds max_file_size_bytes ({file_size} > {config.max_file_size_bytes})"
                )

            os.replace(actual_staging, output_path)
            replaced = True
            digest = _compute_sha256(output_path)

            with job._lock:
                job.output_path = str(resolved_out)
                job.sha256 = digest
                job.total_bytes = file_size
                job.downloaded_bytes = file_size
                job.speed_bps = 0.0
                job.eta_seconds = 0.0
                job.updated_at = time.time()

            if progress_callback is not None:
                progress_callback(job)

            return resolved_out
        finally:
            _cleanup_partial_files(
                output_path,
                safe_job_id,
                config.download_dir,
                remove_zero_output=not replaced,
            )
