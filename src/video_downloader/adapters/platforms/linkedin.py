"""Dedicated LinkedIn platform adapter (linkedin.com, lnkd.in, licdn.com)."""

from __future__ import annotations

from video_downloader.adapters.ytdlp_adapter import YtDlpAdapter
from video_downloader.config import DownloaderConfig
from video_downloader.models import DownloadJob, PlatformType


class LinkedInAdapter(YtDlpAdapter):
    """Handles LinkedIn feed videos, native posts, and lnkd.in short-links."""

    PLATFORM = PlatformType.LINKEDIN
    DOMAINS = ("linkedin.com", "lnkd.in", "licdn.com")

    def get_platform_extra_args(
        self,
        job: DownloadJob,
        config: DownloaderConfig,
    ) -> list[str]:
        return []

    def format_platform_error(self, err_detail: str, returncode: int) -> str:
        low = err_detail.lower()
        if "login" in low or "authwall" in low:
            return f"[LINKEDIN] Post requires LinkedIn authentication: {err_detail[:200]}"
        return f"[LINKEDIN] yt-dlp failed (exit {returncode}): {err_detail[:250]}"
