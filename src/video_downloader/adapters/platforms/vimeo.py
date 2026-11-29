"""Dedicated Vimeo platform adapter (vimeo.com, player.vimeo.com, vimeocdn.com)."""

from __future__ import annotations

from video_downloader.adapters.ytdlp_adapter import YtDlpAdapter
from video_downloader.config import DownloaderConfig
from video_downloader.models import DownloadJob, PlatformType


class VimeoAdapter(YtDlpAdapter):
    """Handles Vimeo videos, player embeds, and vimeocdn streams."""

    PLATFORM = PlatformType.VIMEO
    DOMAINS = ("vimeo.com", "vimeocdn.com")

    def get_platform_extra_args(
        self,
        job: DownloadJob,
        config: DownloaderConfig,
    ) -> list[str]:
        return []

    def format_platform_error(self, err_detail: str, returncode: int) -> str:
        low = err_detail.lower()
        if "password" in low or "oauth" in low or "embed-only" in low:
            return f"[VIMEO] Video is password-protected or restricted to domain embedding: {err_detail[:200]}"
        return f"[VIMEO] yt-dlp failed (exit {returncode}): {err_detail[:250]}"
