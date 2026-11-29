"""Dedicated Instagram platform adapter (instagram.com, instagr.am, cdninstagram.com)."""

from __future__ import annotations

from video_downloader.adapters.ytdlp_adapter import YtDlpAdapter
from video_downloader.config import DownloaderConfig
from video_downloader.models import DownloadJob, PlatformType


class InstagramAdapter(YtDlpAdapter):
    """Handles Instagram Reels (/reel/), Posts (/p/), Stories, and instagr.am short-links."""

    PLATFORM = PlatformType.INSTAGRAM
    DOMAINS = ("instagram.com", "instagr.am", "cdninstagram.com")

    def get_platform_extra_args(
        self,
        job: DownloadJob,
        config: DownloaderConfig,
    ) -> list[str]:
        return []

    def format_platform_error(self, err_detail: str, returncode: int) -> str:
        low = err_detail.lower()
        if "login required" in low or "rate-limit" in low or "not available" in low:
            return f"[INSTAGRAM] Reel/Post is private, rate-limited, or requires login: {err_detail[:200]}"
        return f"[INSTAGRAM] yt-dlp failed (exit {returncode}): {err_detail[:250]}"
