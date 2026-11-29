"""Dedicated Kick platform adapter (kick.com)."""

from __future__ import annotations

from video_downloader.adapters.ytdlp_adapter import YtDlpAdapter
from video_downloader.config import DownloaderConfig
from video_downloader.models import DownloadJob, PlatformType


class KickAdapter(YtDlpAdapter):
    """Handles Kick streams, VODs, and clips."""

    PLATFORM = PlatformType.KICK
    DOMAINS = ("kick.com",)

    def get_platform_extra_args(
        self,
        job: DownloadJob,
        config: DownloaderConfig,
    ) -> list[str]:
        return []

    def format_platform_error(self, err_detail: str, returncode: int) -> str:
        return f"[KICK] yt-dlp failed (exit {returncode}): {err_detail[:250]}"
