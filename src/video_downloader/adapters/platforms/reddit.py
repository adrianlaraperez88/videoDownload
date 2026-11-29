"""Dedicated Reddit platform adapter (reddit.com, v.redd.it, redd.it, redditmedia.com)."""

from __future__ import annotations

from video_downloader.adapters.ytdlp_adapter import YtDlpAdapter
from video_downloader.config import DownloaderConfig
from video_downloader.models import DownloadJob, PlatformType


class RedditAdapter(YtDlpAdapter):
    """Handles Reddit posts and v.redd.it DASH video+audio stream merging."""

    PLATFORM = PlatformType.REDDIT
    DOMAINS = ("reddit.com", "redd.it", "redditmedia.com")

    def get_platform_extra_args(
        self,
        job: DownloadJob,
        config: DownloaderConfig,
    ) -> list[str]:
        return []

    def format_platform_error(self, err_detail: str, returncode: int) -> str:
        low = err_detail.lower()
        if "quarantined" in low or "private" in low or "403" in low:
            return f"[REDDIT] Subreddit/post is private, quarantined, or rate-limited: {err_detail[:200]}"
        return f"[REDDIT] yt-dlp failed (exit {returncode}): {err_detail[:250]}"
