"""Dedicated Twitter/X platform adapter (x.com, twitter.com, t.co, twimg.com)."""

from __future__ import annotations

from video_downloader.adapters.ytdlp_adapter import YtDlpAdapter
from video_downloader.config import DownloaderConfig
from video_downloader.models import DownloadJob, PlatformType


class TwitterXAdapter(YtDlpAdapter):
    """Handles X / Twitter post videos, broadcasts, t.co short-links, and twimg media."""

    PLATFORM = PlatformType.TWITTER_X
    DOMAINS = ("twitter.com", "x.com", "t.co", "twimg.com")

    def get_platform_extra_args(
        self,
        job: DownloadJob,
        config: DownloaderConfig,
    ) -> list[str]:
        return []

    def format_platform_error(self, err_detail: str, returncode: int) -> str:
        low = err_detail.lower()
        if "nsfw" in low or "age-restricted" in low or "guest token" in low:
            return f"[TWITTER_X] Post is protected or age-gated on X: {err_detail[:200]}"
        if "no video could be found" in low:
            return f"[TWITTER_X] The specified X/Twitter post does not contain a video: {err_detail[:200]}"
        return f"[TWITTER_X] yt-dlp failed (exit {returncode}): {err_detail[:250]}"
