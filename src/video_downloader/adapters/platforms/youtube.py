"""Dedicated YouTube platform adapter (youtube.com, youtu.be, youtube-nocookie.com)."""

from __future__ import annotations

from video_downloader.adapters.ytdlp_adapter import YtDlpAdapter
from video_downloader.config import DownloaderConfig
from video_downloader.models import DownloadJob, PlatformType


class YouTubeAdapter(YtDlpAdapter):
    """Handles YouTube Videos, Shorts, and Embeds with MP4 container merging and error diagnostics."""

    PLATFORM = PlatformType.YOUTUBE
    DOMAINS = ("youtube.com", "youtu.be", "youtube-nocookie.com")

    def get_platform_extra_args(
        self,
        job: DownloadJob,
        config: DownloaderConfig,
    ) -> list[str]:
        return []

    def format_platform_error(self, err_detail: str, returncode: int) -> str:
        low = err_detail.lower()
        if "sign in to confirm your age" in low or "age-restricted" in low:
            return f"[YOUTUBE] Age-restricted video requires authentication: {err_detail[:200]}"
        if "private video" in low:
            return f"[YOUTUBE] Video is private or unavailable: {err_detail[:200]}"
        if "members-only" in low:
            return f"[YOUTUBE] Channel members-only video: {err_detail[:200]}"
        return f"[YOUTUBE] yt-dlp failed (exit {returncode}): {err_detail[:250]}"
