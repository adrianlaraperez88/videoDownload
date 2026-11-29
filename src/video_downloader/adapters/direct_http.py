"""Direct HTTP(S) media download adapter backed by multi-threaded segmented downloader."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import threading
from typing import Callable, Optional
from urllib.parse import urlsplit

from video_downloader.adapters.base import PlatformAdapter, infer_filename_from_url
from video_downloader.config import DownloaderConfig
from video_downloader.core.security import (
    is_allowed_demo_stream_url,
    reserve_safe_output_path,
    validate_url,
)
from video_downloader.core.segmented_downloader import (
    DownloadCancelledError,
    SegmentedHttpDownloader,
)
from video_downloader.models import DownloadJob, PlatformType

DIRECT_MEDIA_EXTENSIONS: tuple[str, ...] = (
    ".mp4",
    ".webm",
    ".mkv",
    ".mov",
    ".m4a",
    ".ts",
    ".flv",
    ".avi",
)


class DirectHttpAdapter(PlatformAdapter):
    """Adapter for direct media URLs and local demo streams using HTTP Range segments."""

    def supports(self, platform: PlatformType, url: str) -> bool:
        if platform == PlatformType.DIRECT_MEDIA:
            return True
        if not isinstance(url, str) or not url.strip():
            return False
        try:
            path = urlsplit(url.strip()).path.lower()
        except ValueError:
            return False
        return path.endswith(DIRECT_MEDIA_EXTENSIONS) or path.startswith("/demo-stream/")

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
        desired_filename = infer_filename_from_url(validated_url, job.title)
        output_path = reserve_safe_output_path(config.download_dir, desired_filename)

        effective_config = (
            replace(config, allow_loopback=True)
            if (not config.allow_loopback and is_allowed_demo_stream_url(validated_url))
            else config
        )
        downloader = SegmentedHttpDownloader(effective_config)
        try:
            return downloader.download(
                job,
                output_path,
                cancel_event=cancel_event,
                progress_callback=progress_callback,
            )
        except Exception:
            try:
                if (
                    output_path.exists()
                    and not output_path.is_symlink()
                    and output_path.is_file()
                    and output_path.stat().st_size == 0
                ):
                    output_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise
