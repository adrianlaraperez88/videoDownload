"""Dedicated Bilibili platform adapter (bilibili.com, b23.tv, bilivideo.com)."""

from __future__ import annotations

from video_downloader.adapters.ytdlp_adapter import YtDlpAdapter
from video_downloader.config import DownloaderConfig
from video_downloader.models import DownloadJob, PlatformType


class BilibiliAdapter(YtDlpAdapter):
    """Handles Bilibili BV/AV videos and b23.tv short-links."""

    PLATFORM = PlatformType.BILIBILI
    DOMAINS = ("bilibili.com", "b23.tv", "bilivideo.com")

    def get_platform_extra_args(
        self,
        job: DownloadJob,
        config: DownloaderConfig,
    ) -> list[str]:
        return []

    def format_platform_error(self, err_detail: str, returncode: int) -> str:
        return f"[BILIBILI] yt-dlp failed (exit {returncode}): {err_detail[:250]}"
