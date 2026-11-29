"""Dedicated Rumble platform adapter (rumble.com)."""

from __future__ import annotations

from video_downloader.adapters.ytdlp_adapter import YtDlpAdapter
from video_downloader.config import DownloaderConfig
from video_downloader.models import DownloadJob, PlatformType


class RumbleAdapter(YtDlpAdapter):
    """Handles Rumble videos and live streams."""

    PLATFORM = PlatformType.RUMBLE
    DOMAINS = ("rumble.com",)

    def get_platform_extra_args(
        self,
        job: DownloadJob,
        config: DownloaderConfig,
    ) -> list[str]:
        return []

    def format_platform_error(self, err_detail: str, returncode: int) -> str:
        return f"[RUMBLE] yt-dlp failed (exit {returncode}): {err_detail[:250]}"
