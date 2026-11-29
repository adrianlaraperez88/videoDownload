"""Dedicated Facebook platform adapter (facebook.com, fb.watch, fb.com, fbcdn.net)."""

from __future__ import annotations

from video_downloader.adapters.ytdlp_adapter import YtDlpAdapter
from video_downloader.config import DownloaderConfig
from video_downloader.models import DownloadJob, PlatformType


class FacebookAdapter(YtDlpAdapter):
    """Handles Facebook Reels, Watch videos, fb.watch short-links, and fbcdn streams."""

    PLATFORM = PlatformType.FACEBOOK
    DOMAINS = ("facebook.com", "fb.watch", "fb.com", "fbcdn.net")

    def get_platform_extra_args(
        self,
        job: DownloadJob,
        config: DownloaderConfig,
    ) -> list[str]:
        return []

    def format_platform_error(self, err_detail: str, returncode: int) -> str:
        low = err_detail.lower()
        if "login" in low or "registered users" in low or "must log in" in low:
            return f"[FACEBOOK] Reel/Video is private or requires Facebook login: {err_detail[:200]}"
        if "unavailable" in low or "content isn't available" in low:
            return f"[FACEBOOK] Reel/Video is removed or restricted by privacy settings: {err_detail[:200]}"
        return f"[FACEBOOK] yt-dlp failed (exit {returncode}): {err_detail[:250]}"
