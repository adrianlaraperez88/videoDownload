"""Dedicated Dailymotion platform adapter (dailymotion.com, dai.ly)."""

from __future__ import annotations

from video_downloader.adapters.ytdlp_adapter import YtDlpAdapter
from video_downloader.config import DownloaderConfig
from video_downloader.models import DownloadJob, PlatformType


class DailymotionAdapter(YtDlpAdapter):
    """Handles Dailymotion videos and dai.ly short-links."""

    PLATFORM = PlatformType.DAILYMOTION
    DOMAINS = ("dailymotion.com", "dai.ly")

    def get_platform_extra_args(
        self,
        job: DownloadJob,
        config: DownloaderConfig,
    ) -> list[str]:
        return []

    def format_platform_error(self, err_detail: str, returncode: int) -> str:
        return f"[DAILYMOTION] yt-dlp failed (exit {returncode}): {err_detail[:250]}"
