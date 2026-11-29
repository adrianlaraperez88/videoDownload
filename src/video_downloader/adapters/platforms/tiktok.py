"""Dedicated TikTok platform adapter (tiktok.com, vm.tiktok.com, vt.tiktok.com, tiktokcdn.com)."""

from __future__ import annotations

from video_downloader.adapters.ytdlp_adapter import YtDlpAdapter
from video_downloader.config import DownloaderConfig
from video_downloader.models import DownloadJob, PlatformType


class TikTokAdapter(YtDlpAdapter):
    """Handles TikTok vertical video clips, mobile short-links, and TikTok CDN streams."""

    PLATFORM = PlatformType.TIKTOK
    DOMAINS = ("tiktok.com", "tiktokcdn.com")

    def get_platform_extra_args(
        self,
        job: DownloadJob,
        config: DownloaderConfig,
    ) -> list[str]:
        return []

    def format_platform_error(self, err_detail: str, returncode: int) -> str:
        low = err_detail.lower()
        if "status code 10204" in low or "unavailable" in low or "private" in low:
            return f"[TIKTOK] Video is private, deleted, or region-restricted: {err_detail[:200]}"
        return f"[TIKTOK] yt-dlp failed (exit {returncode}): {err_detail[:250]}"
