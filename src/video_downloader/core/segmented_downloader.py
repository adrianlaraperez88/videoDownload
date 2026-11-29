"""Multi-threaded segmented HTTP downloader with SSRF, size, and integrity guards."""

from __future__ import annotations

import concurrent.futures
import hashlib
import http.client
import math
import os
import re
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from ..config import DownloaderConfig
from ..models import DownloadJob, JobStatus, SegmentProgress
from .security import PathTraversalError, SecurityError, build_safe_opener, validate_url

_CONTENT_RANGE_RE = re.compile(
    r"^\s*bytes\s+(\d+)-(\d+)/(\d+|\*)\s*$", re.IGNORECASE
)
_CONTENT_RANGE_UNSATISFIABLE_RE = re.compile(
    r"^\s*bytes\s+\*/(\d+)\s*$", re.IGNORECASE
)
_RETRYABLE_HTTP_STATUS_CODES: frozenset[int] = frozenset({408, 429, 500, 502, 503, 504})


class DownloadCancelledError(Exception):
    """Raised when a download job is cancelled via its cancel event."""


class DownloadFailedError(Exception):
    """Raised when a download fails due to network, HTTP, size, or integrity errors."""


class _RetryableSegmentError(Exception):
    """Internal marker for transient segment errors eligible for retry."""


@dataclass(frozen=True)
class _ProbeResult:
    total_bytes: int
    accepts_ranges: bool
    known_length: bool


def _parse_non_negative_int(value: Optional[str]) -> Optional[int]:
    if value is None:
        return None
    stripped = value.strip()
    if not stripped.isdigit():
        return None
    return int(stripped)


def _check_cancelled(
    cancel_event: Optional[threading.Event],
    abort_event: Optional[threading.Event] = None,
) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise DownloadCancelledError("Download cancelled")
    if abort_event is not None and abort_event.is_set():
        raise _RetryableSegmentError("Aborted due to sibling segment failure")


def _wait_with_events(
    seconds: float,
    cancel_event: Optional[threading.Event],
    abort_event: threading.Event,
) -> None:
    deadline = time.monotonic() + seconds
    while True:
        _check_cancelled(cancel_event, abort_event)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        step = min(remaining, 0.25)
        if cancel_event is not None:
            if cancel_event.wait(timeout=step):
                raise DownloadCancelledError("Download cancelled")
        elif abort_event.wait(timeout=step):
            raise _RetryableSegmentError("Aborted due to sibling segment failure")


def _validate_content_range(
    header_value: Optional[str], expected_start: int, expected_end: int
) -> None:
    if not header_value or not header_value.strip():
        raise DownloadFailedError(
            "Missing Content-Range header on HTTP 206 Partial Content response"
        )
    match = _CONTENT_RANGE_RE.match(header_value)
    if not match:
        raise DownloadFailedError(f"Malformed Content-Range header: {header_value!r}")
    start = int(match.group(1))
    end = int(match.group(2))
    if start != expected_start or end != expected_end:
        raise DownloadFailedError(
            f"Server returned unexpected byte range {start}-{end}; "
            f"expected {expected_start}-{expected_end}"
        )


class SegmentedHttpDownloader:
    """Downloads HTTP/HTTPS media concurrently in byte-range segments with integrity verification."""

    def __init__(self, config: DownloaderConfig) -> None:
        self.config = config

    def _probe_url(
        self,
        url: str,
        cancel_event: Optional[threading.Event],
    ) -> _ProbeResult:
        _check_cancelled(cancel_event)
        opener = build_safe_opener(allow_loopback=self.config.allow_loopback)
        head_req = urllib.request.Request(
            url,
            method="HEAD",
            headers={"User-Agent": self.config.user_agent},
        )

        try:
            with opener.open(head_req, timeout=self.config.connect_timeout_sec) as resp:
                content_length = _parse_non_negative_int(resp.headers.get("Content-Length"))
                accept_ranges_hdr = (resp.headers.get("Accept-Ranges") or "").strip().lower()
                accepts_ranges = accept_ranges_hdr == "bytes"
                return _ProbeResult(
                    total_bytes=content_length if content_length is not None else 0,
                    accepts_ranges=accepts_ranges,
                    known_length=content_length is not None,
                )
        except urllib.error.HTTPError as exc:
            code = exc.code
            reason = exc.reason
            exc.close()
            if code not in (405, 403, 501):
                raise DownloadFailedError(
                    f"HEAD probe failed with HTTP {code}: {reason}"
                ) from exc
        except SecurityError:
            raise
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
            raise DownloadFailedError(f"HEAD probe network error: {exc}") from exc

        _check_cancelled(cancel_event)
        range_req = urllib.request.Request(
            url,
            method="GET",
            headers={
                "User-Agent": self.config.user_agent,
                "Range": "bytes=0-0",
            },
        )
        try:
            with opener.open(range_req, timeout=self.config.connect_timeout_sec) as resp:
                status = getattr(resp, "status", resp.getcode())
                if status == 206:
                    content_range = resp.headers.get("Content-Range") or ""
                    match = _CONTENT_RANGE_RE.match(content_range)
                    if match and match.group(3) != "*":
                        total = int(match.group(3))
                        return _ProbeResult(
                            total_bytes=total,
                            accepts_ranges=True,
                            known_length=True,
                        )
                    return _ProbeResult(
                        total_bytes=0,
                        accepts_ranges=True,
                        known_length=False,
                    )

                content_length = _parse_non_negative_int(resp.headers.get("Content-Length"))
                return _ProbeResult(
                    total_bytes=content_length if content_length is not None else 0,
                    accepts_ranges=False,
                    known_length=content_length is not None,
                )
        except urllib.error.HTTPError as exc:
            code = exc.code
            reason = exc.reason
            content_range = exc.headers.get("Content-Range", "") if exc.headers else ""
            exc.close()
            if code == 416:
                unsat_match = _CONTENT_RANGE_UNSATISFIABLE_RE.match(content_range)
                if unsat_match and int(unsat_match.group(1)) == 0:
                    return _ProbeResult(
                        total_bytes=0,
                        accepts_ranges=False,
                        known_length=True,
                    )
            raise DownloadFailedError(
                f"Range GET probe failed with HTTP {code}: {reason}"
            ) from exc
        except SecurityError:
            raise
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
            raise DownloadFailedError(f"Range GET probe network error: {exc}") from exc

    def _build_segments(
        self, job: DownloadJob, probe: _ProbeResult
    ) -> list[SegmentProgress]:
        total_bytes = probe.total_bytes
        if (
            probe.accepts_ranges
            and total_bytes > self.config.chunk_size_bytes
            and job.threads_allocated > 1
        ):
            max_chunks = max(1, math.ceil(total_bytes / self.config.chunk_size_bytes))
            num_segments = min(job.threads_allocated, max_chunks)
            base_size, remainder = divmod(total_bytes, num_segments)
            segments: list[SegmentProgress] = []
            offset = 0
            for i in range(num_segments):
                seg_len = base_size + (1 if i < remainder else 0)
                start = offset
                end = offset + seg_len - 1
                segments.append(
                    SegmentProgress(segment_index=i, start_byte=start, end_byte=end)
                )
                offset = end + 1
            return segments

        return [
            SegmentProgress(
                segment_index=0,
                start_byte=0,
                end_byte=max(0, total_bytes - 1),
            )
        ]

    def _download_segment(
        self,
        url: str,
        job: DownloadJob,
        seg: SegmentProgress,
        seg_path: Path,
        probe: _ProbeResult,
        num_segments: int,
        start_time: float,
        cancel_event: Optional[threading.Event],
        abort_event: threading.Event,
        progress_callback: Optional[Callable[[DownloadJob], None]],
    ) -> None:
        send_range = probe.accepts_ranges and probe.total_bytes > 0
        expected_len = (
            (seg.end_byte - seg.start_byte + 1) if probe.known_length else None
        )
        if probe.known_length and probe.total_bytes == 0:
            expected_len = 0

        last_exc: Optional[Exception] = None
        for attempt in range(self.config.max_retries + 1):
            _check_cancelled(cancel_event, abort_event)

            with job._lock:
                seg.downloaded_bytes = 0
                seg.status = "running"
                seg.thread_name = threading.current_thread().name
                job.downloaded_bytes = sum(s.downloaded_bytes for s in job.segments)
                job.updated_at = time.time()

            headers = {"User-Agent": self.config.user_agent}
            if send_range:
                headers["Range"] = f"bytes={seg.start_byte}-{seg.end_byte}"

            req = urllib.request.Request(url, method="GET", headers=headers)
            opener = build_safe_opener(allow_loopback=self.config.allow_loopback)

            try:
                with opener.open(req, timeout=self.config.read_timeout_sec) as resp:
                    status = getattr(resp, "status", resp.getcode())
                    if send_range and num_segments > 1 and status != 206:
                        raise DownloadFailedError(
                            f"Segment {seg.segment_index} expected HTTP 206, got {status}"
                        )
                    if status == 206:
                        _validate_content_range(
                            resp.headers.get("Content-Range"),
                            seg.start_byte,
                            seg.end_byte,
                        )

                    seg_bytes = 0
                    with open(seg_path, "wb") as fh:
                        while True:
                            _check_cancelled(cancel_event, abort_event)
                            chunk = resp.read(self.config.chunk_size_bytes)
                            if not chunk:
                                break

                            seg_bytes += len(chunk)
                            if expected_len is not None and seg_bytes > expected_len:
                                raise DownloadFailedError(
                                    f"Segment {seg.segment_index} exceeded expected length "
                                    f"({seg_bytes} > {expected_len})"
                                )

                            fh.write(chunk)

                            with job._lock:
                                seg.downloaded_bytes = seg_bytes
                                job.downloaded_bytes = sum(
                                    s.downloaded_bytes for s in job.segments
                                )
                                if job.downloaded_bytes > self.config.max_file_size_bytes:
                                    raise DownloadFailedError(
                                        f"Download exceeded max_file_size_bytes "
                                        f"({self.config.max_file_size_bytes})"
                                    )
                                elapsed = max(1e-6, time.monotonic() - start_time)
                                job.speed_bps = job.downloaded_bytes / elapsed
                                if job.total_bytes > 0 and job.speed_bps > 0:
                                    remaining = max(0, job.total_bytes - job.downloaded_bytes)
                                    job.eta_seconds = remaining / job.speed_bps
                                else:
                                    job.eta_seconds = None
                                job.updated_at = time.time()

                            if progress_callback is not None:
                                progress_callback(job)

                    _check_cancelled(cancel_event, abort_event)
                    if expected_len is not None and seg_bytes != expected_len:
                        raise _RetryableSegmentError(
                            f"Segment {seg.segment_index} incomplete: "
                            f"got {seg_bytes} bytes, expected {expected_len}"
                        )

                    with job._lock:
                        seg.status = "completed"
                        job.updated_at = time.time()
                    return

            except DownloadCancelledError:
                abort_event.set()
                with job._lock:
                    seg.status = "cancelled"
                    job.updated_at = time.time()
                raise
            except (SecurityError, DownloadFailedError):
                abort_event.set()
                with job._lock:
                    seg.status = "failed"
                    job.updated_at = time.time()
                raise
            except urllib.error.HTTPError as exc:
                code = exc.code
                reason = exc.reason
                exc.close()
                if code in _RETRYABLE_HTTP_STATUS_CODES and attempt < self.config.max_retries:
                    last_exc = DownloadFailedError(
                        f"Segment {seg.segment_index} HTTP {code}: {reason}"
                    )
                else:
                    abort_event.set()
                    with job._lock:
                        seg.status = "failed"
                        job.updated_at = time.time()
                    raise DownloadFailedError(
                        f"Segment {seg.segment_index} failed with HTTP {code}: {reason}"
                    ) from exc
            except (
                _RetryableSegmentError,
                urllib.error.URLError,
                http.client.HTTPException,
                TimeoutError,
                OSError,
            ) as exc:
                if abort_event.is_set() and not (
                    cancel_event is not None and cancel_event.is_set()
                ):
                    raise
                last_exc = exc
                if attempt >= self.config.max_retries:
                    abort_event.set()
                    with job._lock:
                        seg.status = "failed"
                        job.updated_at = time.time()
                    raise DownloadFailedError(
                        f"Segment {seg.segment_index} failed after {attempt + 1} attempts: {exc}"
                    ) from exc

            backoff = min(8.0, 0.5 * (2**attempt))
            _wait_with_events(backoff, cancel_event, abort_event)

        abort_event.set()
        with job._lock:
            seg.status = "failed"
            job.updated_at = time.time()
        raise DownloadFailedError(
            f"Segment {seg.segment_index} failed: {last_exc}"
        )

    def _merge_segments(
        self,
        job: DownloadJob,
        output_resolved: Path,
        merged_part_path: Path,
        segment_paths: list[Path],
        expected_total_bytes: int,
        cancel_event: Optional[threading.Event],
        progress_callback: Optional[Callable[[DownloadJob], None]],
    ) -> tuple[str, int]:
        _check_cancelled(cancel_event)

        with job._lock:
            job.status = JobStatus.MERGING
            job.updated_at = time.time()
        if progress_callback is not None:
            progress_callback(job)

        hasher = hashlib.sha256()
        merged_bytes = 0
        with open(merged_part_path, "wb") as out_fh:
            for seg_path in segment_paths:
                with open(seg_path, "rb") as seg_fh:
                    while True:
                        _check_cancelled(cancel_event)
                        chunk = seg_fh.read(self.config.chunk_size_bytes)
                        if not chunk:
                            break
                        merged_bytes += len(chunk)
                        if merged_bytes > self.config.max_file_size_bytes:
                            raise DownloadFailedError(
                                f"Merged file exceeded max_file_size_bytes "
                                f"({self.config.max_file_size_bytes})"
                            )
                        out_fh.write(chunk)
                        hasher.update(chunk)

        if expected_total_bytes > 0 and merged_bytes != expected_total_bytes:
            raise DownloadFailedError(
                f"Merged byte size mismatch: got {merged_bytes}, expected {expected_total_bytes}"
            )

        os.replace(merged_part_path, output_resolved)
        return hasher.hexdigest(), merged_bytes

    def download(
        self,
        job: DownloadJob,
        output_path: Path,
        cancel_event: Optional[threading.Event] = None,
        progress_callback: Optional[Callable[[DownloadJob], None]] = None,
    ) -> Path:
        """Download a job concurrently in HTTP byte-range segments to output_path."""
        base_resolved = self.config.download_dir.resolve()
        output_resolved = Path(output_path).resolve()
        if not output_resolved.is_relative_to(base_resolved):
            raise PathTraversalError(
                f"Output path {output_resolved} escapes download_dir {base_resolved}"
            )

        merged_part_path = output_resolved.with_name(f"{output_resolved.name}.part")
        segment_paths: list[Path] = []
        replaced = False

        try:
            validated_url = validate_url(
                job.url, allow_loopback=self.config.allow_loopback
            )
            _check_cancelled(cancel_event)

            with job._lock:
                job.status = JobStatus.RUNNING
                job.error_message = None
                job.updated_at = time.time()

            probe = self._probe_url(validated_url, cancel_event)
            if probe.total_bytes > self.config.max_file_size_bytes:
                raise DownloadFailedError(
                    f"Remote file size ({probe.total_bytes} bytes) exceeds "
                    f"max_file_size_bytes ({self.config.max_file_size_bytes})"
                )

            segments = self._build_segments(job, probe)
            with job._lock:
                job.total_bytes = probe.total_bytes
                job.downloaded_bytes = 0
                job.segments = segments
                job.updated_at = time.time()

            segment_paths = [
                output_resolved.with_name(f"{output_resolved.name}.part.seg{seg.segment_index}")
                for seg in segments
            ]

            start_time = time.monotonic()
            abort_event = threading.Event()
            num_segments = len(segments)

            with concurrent.futures.ThreadPoolExecutor(
                max_workers=num_segments,
                thread_name_prefix=f"Seg-{job.job_id[:6]}",
            ) as executor:
                futures = [
                    executor.submit(
                        self._download_segment,
                        validated_url,
                        job,
                        seg,
                        seg_path,
                        probe,
                        num_segments,
                        start_time,
                        cancel_event,
                        abort_event,
                        progress_callback,
                    )
                    for seg, seg_path in zip(segments, segment_paths)
                ]

                first_error: Optional[BaseException] = None
                for future in concurrent.futures.as_completed(futures):
                    try:
                        future.result()
                    except BaseException as exc:
                        abort_event.set()
                        if first_error is None:
                            first_error = exc
                        elif isinstance(exc, DownloadCancelledError) and not isinstance(
                            first_error, DownloadCancelledError
                        ):
                            first_error = exc
                        elif isinstance(
                            first_error, _RetryableSegmentError
                        ) and not isinstance(exc, _RetryableSegmentError):
                            first_error = exc

                if first_error is not None:
                    raise first_error

            sha256_hex, merged_bytes = self._merge_segments(
                job=job,
                output_resolved=output_resolved,
                merged_part_path=merged_part_path,
                segment_paths=segment_paths,
                expected_total_bytes=probe.total_bytes,
                cancel_event=cancel_event,
                progress_callback=progress_callback,
            )
            replaced = True

            with job._lock:
                job.sha256 = sha256_hex
                job.output_path = str(output_resolved)
                job.downloaded_bytes = merged_bytes
                if job.total_bytes == 0:
                    job.total_bytes = merged_bytes
                job.eta_seconds = 0.0
                job.status = JobStatus.COMPLETED
                job.updated_at = time.time()

            if progress_callback is not None:
                progress_callback(job)

            return output_resolved

        except DownloadCancelledError:
            with job._lock:
                job.status = JobStatus.CANCELLED
                job.updated_at = time.time()
            raise
        except Exception as exc:
            with job._lock:
                job.status = JobStatus.FAILED
                job.error_message = str(exc)
                job.updated_at = time.time()
            raise
        finally:
            for seg_path in segment_paths:
                seg_path.unlink(missing_ok=True)
            merged_part_path.unlink(missing_ok=True)
            part_prefix = f"{output_resolved.name}.part"
            if output_resolved.parent.exists() and output_resolved.parent.is_dir():
                for part_file in output_resolved.parent.iterdir():
                    if part_file.name.startswith(part_prefix):
                        try:
                            if not part_file.is_symlink() and part_file.is_file():
                                part_file.unlink(missing_ok=True)
                        except OSError:
                            pass
            if not replaced:
                try:
                    if output_resolved.exists() and output_resolved.stat().st_size == 0:
                        output_resolved.unlink(missing_ok=True)
                except OSError:
                    pass
