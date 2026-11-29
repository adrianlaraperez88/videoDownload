"""Dedicated Twitch platform adapter (twitch.tv, clips.twitch.tv)."""

from __future__ import annotations

from video_downloader.adapters.ytdlp_adapter import YtDlpAdapter
from video_downloader.config import DownloaderConfig
from video_downloader.models import DownloadJob, PlatformType


class TwitchAdapter(YtDlpAdapter):
    """Handles Twitch VODs, broadcasts, and Clips."""

    PLATFORM = PlatformType.TWITCH
    DOMAINS = ("twitch.tv",)

    def get_platform_extra_args(
        self,
        job: DownloadJob,
        config: DownloaderConfig,
    ) -> list[str]:
        return []

    def format_platform_error(self, err_detail: str, returncode: int) -> str:
        low = err_detail.lower()
        if "subscriber-only" in low or "sub-only" in low:
            return f"[TWITCH] VOD is restricted to channel subscribers: {err_detail[:200]}"
        return f"[TWITCH] yt-dlp failed (exit {returncode}): {err_detail[:250]}"
