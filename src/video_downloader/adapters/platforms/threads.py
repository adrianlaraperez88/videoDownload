"""Dedicated Threads platform adapter (threads.net, threads.com)."""

from __future__ import annotations

from video_downloader.adapters.ytdlp_adapter import YtDlpAdapter
from video_downloader.config import DownloaderConfig
from video_downloader.models import DownloadJob, PlatformType


class ThreadsAdapter(YtDlpAdapter):
    """Handles Meta Threads video posts (threads.net, threads.com)."""

    PLATFORM = PlatformType.THREADS
    DOMAINS = ("threads.net", "threads.com")

    def get_platform_extra_args(
        self,
        job: DownloadJob,
        config: DownloaderConfig,
    ) -> list[str]:
        return []

    def format_platform_error(self, err_detail: str, returncode: int) -> str:
        return f"[THREADS] yt-dlp failed (exit {returncode}): {err_detail[:250]}"
