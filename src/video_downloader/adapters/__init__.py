"""Platform adapters for direct HTTP streams and 15 dedicated per-platform extractors."""

from video_downloader.adapters.base import (
    PLATFORM_DOMAIN_MAP,
    PlatformAdapter,
    detect_platform,
    infer_filename_from_url,
)
from video_downloader.adapters.direct_http import DirectHttpAdapter
from video_downloader.adapters.platforms import (
    BilibiliAdapter,
    DailymotionAdapter,
    FacebookAdapter,
    InstagramAdapter,
    KickAdapter,
    LinkedInAdapter,
    PLATFORM_ADAPTER_CLASSES,
    PinterestAdapter,
    RedditAdapter,
    RumbleAdapter,
    ThreadsAdapter,
    TikTokAdapter,
    TwitchAdapter,
    TwitterXAdapter,
    VimeoAdapter,
    YouTubeAdapter,
    build_platform_adapters,
    get_adapter_for_platform,
)
from video_downloader.adapters.ytdlp_adapter import YtDlpAdapter


def build_default_adapters() -> list[PlatformAdapter]:
    """Return the full list of 15 dedicated per-platform adapters plus DirectHttpAdapter."""
    return [*build_platform_adapters(), DirectHttpAdapter()]


__all__ = [
    "BilibiliAdapter",
    "DailymotionAdapter",
    "DirectHttpAdapter",
    "FacebookAdapter",
    "InstagramAdapter",
    "KickAdapter",
    "LinkedInAdapter",
    "PLATFORM_ADAPTER_CLASSES",
    "PLATFORM_DOMAIN_MAP",
    "PinterestAdapter",
    "PlatformAdapter",
    "RedditAdapter",
    "RumbleAdapter",
    "ThreadsAdapter",
    "TikTokAdapter",
    "TwitchAdapter",
    "TwitterXAdapter",
    "VimeoAdapter",
    "YouTubeAdapter",
    "YtDlpAdapter",
    "build_default_adapters",
    "build_platform_adapters",
    "detect_platform",
    "get_adapter_for_platform",
    "infer_filename_from_url",
]
