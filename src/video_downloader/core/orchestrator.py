"""Multi-job concurrent download orchestrator with per-domain throttling and lifecycle control."""

from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor, wait
from dataclasses import replace
import logging
from pathlib import Path
import re
import threading
import time
from typing import Any, Optional, Union
import unicodedata
from urllib.parse import urlsplit
import uuid

from video_downloader.adapters import (
    DirectHttpAdapter,
    PlatformAdapter,
    YtDlpAdapter,
    build_default_adapters,
    detect_platform,
)
from video_downloader.config import DownloaderConfig
from video_downloader.core.security import PathTraversalError, SecurityError, validate_url
from video_downloader.core.segmented_downloader import (
    DownloadCancelledError,
    DownloadFailedError,
)
from video_downloader.models import DownloadJob, JobStatus, PlatformType

logger = logging.getLogger(__name__)

_OWNER_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_JOB_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_QUOTA_ABORT_MESSAGE = "Storage quota exceeded during download"


def _sanitize_title(title: Optional[str]) -> Optional[str]:
    """Strip control characters and bound job title length."""
    if title is None:
        return None
    if not isinstance(title, str):
        title = str(title)
    cleaned = "".join(
        ch for ch in title if ord(ch) >= 32 and ord(ch) != 127 and unicodedata.category(ch) != "Cc"
    ).strip()
    if not cleaned:
        return None
    return cleaned[:200].strip() or None


class DownloadOrchestrator:
    """Manages concurrent video download jobs, domain rate limits, and cancellation."""

    def __init__(
        self,
        config: Optional[DownloaderConfig] = None,
        adapters: Optional[list[PlatformAdapter]] = None,
        saas_service: Optional[Any] = None,
    ) -> None:
        self.config: DownloaderConfig = config or DownloaderConfig()
        self.adapters: list[PlatformAdapter] = (
            list(adapters)
            if adapters is not None
            else build_default_adapters()
        )
        self.saas_service: Optional[Any] = saas_service
        self._executor: ThreadPoolExecutor = ThreadPoolExecutor(
            max_workers=self.config.max_concurrent_jobs,
            thread_name_prefix="JobWorker",
        )
        self._lock = threading.RLock()
        self._jobs: dict[str, DownloadJob] = {}
        self._cancel_events: dict[str, threading.Event] = {}
        self._futures: dict[str, Future[None]] = {}
        self._domain_semaphores: dict[str, threading.BoundedSemaphore] = {}
        self._active_domains: dict[str, int] = {}
        self._quota_aborted_jobs: set[str] = set()
        self._last_progress_persist: dict[str, float] = {}
        self._last_progress_total: dict[str, int] = {}
        self._closed: bool = False

    def __enter__(self) -> "DownloadOrchestrator":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.shutdown(wait=True)

    def _prepare_job(
        self,
        url: str,
        title: Optional[str] = None,
        threads: Optional[int] = None,
        platform_override: Optional[Union[PlatformType, str]] = None,
        owner_id: Optional[str] = None,
        owner_username: Optional[str] = None,
        job_id: Optional[str] = None,
    ) -> DownloadJob:
        """Validate all inputs and construct a DownloadJob without enqueueing it."""
        validated_url = validate_url(url, allow_loopback=self.config.allow_loopback)
        detected = detect_platform(validated_url)

        if owner_id is not None:
            if not isinstance(owner_id, str) or not _OWNER_ID_RE.fullmatch(owner_id):
                raise SecurityError("Invalid owner_id format")

        if job_id is not None:
            if not isinstance(job_id, str) or not _JOB_ID_RE.fullmatch(job_id):
                raise ValueError("Invalid job_id format")
            resolved_job_id = job_id
        else:
            resolved_job_id = uuid.uuid4().hex[:12]

        if platform_override is not None:
            override_plat = PlatformType(platform_override)
            is_demo_stream = urlsplit(validated_url).path.lower().startswith("/demo-stream/")
            if (
                override_plat != detected
                and override_plat != PlatformType.DIRECT_MEDIA
                and not is_demo_stream
            ):
                raise SecurityError(
                    f"platform_override '{override_plat.value}' does not match URL domain "
                    f"(detected '{detected.value}')"
                )
            platform = override_plat
        else:
            platform = detected

        if threads is not None:
            if isinstance(threads, bool) or not isinstance(threads, int):
                raise ValueError("threads must be an integer, not a boolean")
            raw_threads = threads
        else:
            raw_threads = self.config.max_threads_per_file

        threads_allocated = max(1, min(self.config.max_threads_per_file, raw_threads))
        clean_title = _sanitize_title(title)

        return DownloadJob(
            job_id=resolved_job_id,
            url=validated_url,
            platform=platform,
            title=clean_title,
            threads_allocated=threads_allocated,
            owner_id=owner_id,
            owner_username=owner_username,
        )

    def _enqueue_job_locked(self, job: DownloadJob) -> None:
        """Register and submit a validated job to the executor while holding self._lock."""
        cancel_event = threading.Event()
        self._jobs[job.job_id] = job
        self._cancel_events[job.job_id] = cancel_event
        future = self._executor.submit(self._execute_job, job.job_id)
        self._futures[job.job_id] = future

    def submit_job(
        self,
        url: str,
        title: Optional[str] = None,
        threads: Optional[int] = None,
        platform_override: Optional[Union[PlatformType, str]] = None,
        owner_id: Optional[str] = None,
        owner_username: Optional[str] = None,
        job_id: Optional[str] = None,
    ) -> DownloadJob:
        """Validate URL synchronously and enqueue a new download job."""
        with self._lock:
            if self._closed:
                raise RuntimeError("Orchestrator is shut down")

        job = self._prepare_job(
            url=url,
            title=title,
            threads=threads,
            platform_override=platform_override,
            owner_id=owner_id,
            owner_username=owner_username,
            job_id=job_id,
        )

        with self._lock:
            if self._closed:
                raise RuntimeError("Orchestrator is shut down")
            self._enqueue_job_locked(job)

        return job

    def submit_batch(
        self,
        items: list[dict[str, Any]],
        owner_id: Optional[str] = None,
        owner_username: Optional[str] = None,
    ) -> list[DownloadJob]:
        """Validate all batch items before atomically enqueueing any jobs."""
        if not isinstance(items, list):
            raise ValueError("items must be a list of job definitions")

        with self._lock:
            if self._closed:
                raise RuntimeError("Orchestrator is shut down")

        # Pass 1: validate every item completely before submitting any job to executor.
        prepared_jobs: list[DownloadJob] = []
        for idx, item in enumerate(items):
            if not isinstance(item, dict):
                raise ValueError(f"Batch item at index {idx} must be a dictionary")
            raw_url = item.get("url")
            if not isinstance(raw_url, str) or not raw_url.strip():
                raise ValueError(f"Batch item at index {idx} must include a non-empty 'url' string")
            platform_val = item.get("platform_override", item.get("platform"))
            prepared_jobs.append(
                self._prepare_job(
                    url=raw_url,
                    title=item.get("title"),
                    threads=item.get("threads"),
                    platform_override=platform_val,
                    owner_id=item.get("owner_id", owner_id),
                    owner_username=item.get("owner_username", owner_username),
                    job_id=item.get("job_id"),
                )
            )

        # Pass 2: enqueue all validated jobs atomically.
        with self._lock:
            if self._closed:
                raise RuntimeError("Orchestrator is shut down")
            for job in prepared_jobs:
                self._enqueue_job_locked(job)

        return prepared_jobs

    def _get_domain_semaphore(self, url: str) -> tuple[str, threading.BoundedSemaphore]:
        """Return the normalized domain name and its concurrency semaphore."""
        try:
            host = (urlsplit(url).hostname or "").lower().rstrip(".")
        except ValueError:
            host = ""
        domain = host or "default"

        with self._lock:
            sem = self._domain_semaphores.get(domain)
            if sem is None:
                sem = threading.BoundedSemaphore(self.config.per_domain_limit)
                self._domain_semaphores[domain] = sem
            return domain, sem

    def _on_progress(self, job: DownloadJob) -> None:
        now = time.time()
        with job._lock:
            job.updated_at = now
            job_id = job.job_id
            owner_id = job.owner_id
            status_val = (
                job.status.value if isinstance(job.status, JobStatus) else str(job.status)
            )
            downloaded = int(job.downloaded_bytes)
            total = int(job.total_bytes)

        if self.saas_service is not None and owner_id:
            with self._lock:
                if job_id in self._quota_aborted_jobs:
                    return
                last_ts = self._last_progress_persist.get(job_id)
                last_total = self._last_progress_total.get(job_id, -1)
                should_check = (
                    last_ts is None
                    or (now - last_ts) >= 0.15
                    or total != last_total
                    or (total > 0 and downloaded >= total)
                )
                if should_check:
                    self._last_progress_persist[job_id] = now
                    self._last_progress_total[job_id] = total

            if should_check:
                allowed = self.saas_service.update_job_progress_and_check_quota(
                    job_id,
                    status_val,
                    downloaded,
                    total,
                )
                if not allowed:
                    with self._lock:
                        self._quota_aborted_jobs.add(job_id)
                        cancel_event = self._cancel_events.get(job_id)
                    if cancel_event is not None:
                        cancel_event.set()

    @staticmethod
    def _safe_unlink_if_within(
        candidate: Optional[Union[str, Path]], allowed_dir: Path
    ) -> None:
        if not candidate:
            return
        try:
            p = Path(candidate)
            if p.is_symlink():
                return
            base_resolved = allowed_dir.resolve()
            resolved = p.resolve()
            if (
                resolved != base_resolved
                and resolved.is_relative_to(base_resolved)
                and resolved.is_file()
            ):
                resolved.unlink(missing_ok=True)
        except OSError:
            pass

    def _mark_cancelled(self, job: DownloadJob, reason: str = "Cancelled by user") -> None:
        with job._lock:
            job.status = JobStatus.CANCELLED
            job.error_message = reason
            job.speed_bps = 0.0
            job.eta_seconds = None
            job.updated_at = time.time()

    def _mark_quota_failed(
        self,
        job: DownloadJob,
        allowed_dir: Path,
        result_path: Optional[Path] = None,
    ) -> None:
        with job._lock:
            existing_output = job.output_path
            job.status = JobStatus.FAILED
            job.error_message = _QUOTA_ABORT_MESSAGE
            job.output_path = None
            job.sha256 = None
            job.speed_bps = 0.0
            job.eta_seconds = None
            job.updated_at = time.time()
        self._safe_unlink_if_within(result_path, allowed_dir)
        self._safe_unlink_if_within(existing_output, allowed_dir)

    def _execute_job(self, job_id: str) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            cancel_event = self._cancel_events.get(job_id)

        if job is None or cancel_event is None:
            return

        effective_config = self.config
        domain, semaphore = self._get_domain_semaphore(job.url)
        acquired = False
        result_path: Optional[Path] = None

        try:
            if job.owner_id is not None:
                if not isinstance(job.owner_id, str) or not _OWNER_ID_RE.fullmatch(job.owner_id):
                    raise SecurityError("Invalid owner_id format")
                base_resolved = self.config.download_dir.resolve()
                user_dir = self.config.download_dir / "users" / job.owner_id
                user_dir.mkdir(parents=True, exist_ok=True)
                if not user_dir.resolve().is_relative_to(base_resolved):
                    raise PathTraversalError(
                        "User download directory escapes configured download_dir"
                    )
                effective_config = replace(self.config, download_dir=user_dir)

            if cancel_event.is_set():
                raise DownloadCancelledError("Cancelled by user")

            while not acquired:
                if cancel_event.is_set():
                    raise DownloadCancelledError("Cancelled by user")
                try:
                    acquired = semaphore.acquire(timeout=0.2)
                except TypeError:
                    acquired = semaphore.acquire()

            with self._lock:
                self._active_domains[domain] = self._active_domains.get(domain, 0) + 1

            if cancel_event.is_set():
                raise DownloadCancelledError("Cancelled by user")

            with job._lock:
                job.status = JobStatus.RUNNING
                job.updated_at = time.time()

            adapter: Optional[PlatformAdapter] = None
            for candidate in self.adapters:
                if candidate.supports(job.platform, job.url):
                    adapter = candidate
                    break

            if adapter is None:
                raise DownloadFailedError(
                    f"No adapter supports platform={job.platform.value} for URL"
                )

            result_path = adapter.download(
                job,
                effective_config,
                cancel_event,
                progress_callback=self._on_progress,
            )

            with self._lock:
                quota_aborted = job_id in self._quota_aborted_jobs

            if quota_aborted:
                self._mark_quota_failed(job, effective_config.download_dir, result_path)
                return

            if cancel_event.is_set():
                self._mark_cancelled(job)
                return

            with job._lock:
                job.status = JobStatus.COMPLETED
                if job.output_path is None and result_path is not None:
                    job.output_path = str(result_path)
                if job.total_bytes > 0:
                    job.downloaded_bytes = max(job.downloaded_bytes, job.total_bytes)
                job.speed_bps = 0.0
                job.eta_seconds = 0.0
                job.updated_at = time.time()
        except DownloadCancelledError:
            with self._lock:
                quota_aborted = job_id in self._quota_aborted_jobs
            if quota_aborted:
                self._mark_quota_failed(job, effective_config.download_dir, result_path)
            else:
                self._mark_cancelled(job)
        except Exception as exc:
            with self._lock:
                quota_aborted = job_id in self._quota_aborted_jobs
            if quota_aborted:
                self._mark_quota_failed(job, effective_config.download_dir, result_path)
            else:
                with job._lock:
                    job.status = JobStatus.FAILED
                    msg = str(exc).strip() or exc.__class__.__name__
                    job.error_message = msg[:300]
                    job.speed_bps = 0.0
                    job.eta_seconds = None
                    job.updated_at = time.time()
        finally:
            if acquired:
                with self._lock:
                    current = self._active_domains.get(domain, 0)
                    if current <= 1:
                        self._active_domains.pop(domain, None)
                    else:
                        self._active_domains[domain] = current - 1
                semaphore.release()

            with self._lock:
                self._last_progress_persist.pop(job_id, None)
                self._last_progress_total.pop(job_id, None)
                self._quota_aborted_jobs.discard(job_id)

            if self.saas_service is not None and job.owner_id:
                with job._lock:
                    fin_status = (
                        job.status.value
                        if isinstance(job.status, JobStatus)
                        else str(job.status)
                    )
                    fin_dl = int(job.downloaded_bytes)
                    fin_tot = int(job.total_bytes)
                    fin_out = job.output_path
                    fin_sha = job.sha256
                    fin_err = job.error_message
                try:
                    self.saas_service.finalize_job_record(
                        job.job_id,
                        fin_status,
                        fin_dl,
                        fin_tot,
                        fin_out,
                        fin_sha,
                        fin_err,
                    )
                except Exception as exc:
                    logger.warning("Failed to finalize SaaS job record %s: %s", job.job_id, exc)

    def cancel_job(self, job_id: str) -> bool:
        """Request cancellation of a queued or running job."""
        finalize_queued = False
        job_owner_id: Optional[str] = None
        job_total_bytes = 0

        with self._lock:
            job = self._jobs.get(job_id)
            cancel_event = self._cancel_events.get(job_id)
            future = self._futures.get(job_id)

            if job is None or cancel_event is None:
                return False

            with job._lock:
                if job.status in (
                    JobStatus.COMPLETED,
                    JobStatus.FAILED,
                    JobStatus.CANCELLED,
                ):
                    return False

            cancel_event.set()
            if future is not None:
                future.cancel()

            with job._lock:
                if job.status == JobStatus.QUEUED:
                    job.status = JobStatus.CANCELLED
                    job.error_message = "Cancelled by user"
                    job.speed_bps = 0.0
                    job.eta_seconds = None
                    job.updated_at = time.time()
                    if job.owner_id:
                        finalize_queued = True
                        job_owner_id = job.owner_id
                        job_total_bytes = int(job.total_bytes)

        if finalize_queued and self.saas_service is not None and job_owner_id:
            try:
                self.saas_service.finalize_job_record(
                    job_id,
                    JobStatus.CANCELLED.value,
                    0,
                    job_total_bytes,
                    None,
                    None,
                    "Cancelled by user",
                )
            except Exception as exc:
                logger.warning("Failed to finalize queued cancelled job %s: %s", job_id, exc)

        return True

    def get_job(self, job_id: str) -> Optional[dict[str, Any]]:
        """Return serialized snapshot of a single job, or None if not found."""
        with self._lock:
            job = self._jobs.get(job_id)
        return job.to_dict() if job is not None else None

    def list_jobs(self) -> list[dict[str, Any]]:
        """Return serialized snapshots of all jobs."""
        with self._lock:
            jobs = list(self._jobs.values())
        return [job.to_dict() for job in jobs]

    def get_stats(self) -> dict[str, Any]:
        """Return aggregate counts, throughput, and per-domain concurrency telemetry."""
        with self._lock:
            jobs = list(self._jobs.values())
            active_per_domain = dict(self._active_domains)

        counts: dict[JobStatus, int] = {status: 0 for status in JobStatus}
        total_speed_bps = 0.0

        for job in jobs:
            with job._lock:
                counts[job.status] = counts.get(job.status, 0) + 1
                if job.status in (JobStatus.RUNNING, JobStatus.MERGING):
                    total_speed_bps += max(0.0, float(job.speed_bps))

        return {
            "total_jobs": len(jobs),
            "queued": counts[JobStatus.QUEUED],
            "running": counts[JobStatus.RUNNING],
            "merging": counts[JobStatus.MERGING],
            "completed": counts[JobStatus.COMPLETED],
            "failed": counts[JobStatus.FAILED],
            "cancelled": counts[JobStatus.CANCELLED],
            "total_speed_bps": total_speed_bps,
            "max_concurrent_jobs": self.config.max_concurrent_jobs,
            "max_threads_per_file": self.config.max_threads_per_file,
            "per_domain_limit": self.config.per_domain_limit,
            "active_per_domain": active_per_domain,
        }

    def wait_job(self, job_id: str, timeout: float = 2.0) -> bool:
        """Wait for a single job future to finish executing."""
        with self._lock:
            fut = self._futures.get(job_id)
        if fut is None:
            return True
        done, _ = wait([fut], timeout=timeout)
        return bool(done)

    def wait_all(self, timeout: Optional[float] = None) -> list[dict[str, Any]]:
        """Wait for all submitted job futures and return serialized job states."""
        with self._lock:
            futures = list(self._futures.values())
        if futures:
            wait(futures, timeout=timeout)
        return self.list_jobs()

    def shutdown(self, wait: bool = True) -> None:
        """Shut down the orchestrator and underlying ThreadPoolExecutor."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            if not wait:
                for cancel_event in self._cancel_events.values():
                    cancel_event.set()
                for future in self._futures.values():
                    future.cancel()
                for job in self._jobs.values():
                    with job._lock:
                        if job.status == JobStatus.QUEUED:
                            job.status = JobStatus.CANCELLED
                            job.error_message = "Orchestrator shut down"
                            job.speed_bps = 0.0
                            job.eta_seconds = None
                            job.updated_at = time.time()

        self._executor.shutdown(wait=wait)
