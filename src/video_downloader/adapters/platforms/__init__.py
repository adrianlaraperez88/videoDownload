"""Registry of dedicated per-platform adapters (1 class and 1 module per platform)."""

from __future__ import annotations

from video_downloader.adapters.base import PlatformAdapter
from video_downloader.adapters.platforms.bilibili import BilibiliAdapter
from video_downloader.adapters.platforms.dailymotion import DailymotionAdapter
from video_downloader.adapters.platforms.facebook import FacebookAdapter
from video_downloader.adapters.platforms.instagram import InstagramAdapter
from video_downloader.adapters.platforms.kick import KickAdapter
from video_downloader.adapters.platforms.linkedin import LinkedInAdapter
from video_downloader.adapters.platforms.pinterest import PinterestAdapter
from video_downloader.adapters.platforms.reddit import RedditAdapter
from video_downloader.adapters.platforms.rumble import RumbleAdapter
from video_downloader.adapters.platforms.threads import ThreadsAdapter
from video_downloader.adapters.platforms.tiktok import TikTokAdapter
from video_downloader.adapters.platforms.twitch import TwitchAdapter
from video_downloader.adapters.platforms.twitter_x import TwitterXAdapter
from video_downloader.adapters.platforms.vimeo import VimeoAdapter
from video_downloader.adapters.platforms.youtube import YouTubeAdapter
from video_downloader.adapters.ytdlp_adapter import YtDlpAdapter
from video_downloader.models import PlatformType

PLATFORM_ADAPTER_CLASSES: dict[PlatformType, type[YtDlpAdapter]] = {
    PlatformType.YOUTUBE: YouTubeAdapter,
    PlatformType.FACEBOOK: FacebookAdapter,
    PlatformType.INSTAGRAM: InstagramAdapter,
    PlatformType.TIKTOK: TikTokAdapter,
    PlatformType.TWITTER_X: TwitterXAdapter,
    PlatformType.VIMEO: VimeoAdapter,
    PlatformType.TWITCH: TwitchAdapter,
    PlatformType.REDDIT: RedditAdapter,
    PlatformType.LINKEDIN: LinkedInAdapter,
    PlatformType.PINTEREST: PinterestAdapter,
    PlatformType.THREADS: ThreadsAdapter,
    PlatformType.BILIBILI: BilibiliAdapter,
    PlatformType.KICK: KickAdapter,
    PlatformType.RUMBLE: RumbleAdapter,
    PlatformType.DAILYMOTION: DailymotionAdapter,
}


def build_platform_adapters() -> list[PlatformAdapter]:
    """Instantiate all 15 dedicated per-platform adapters."""
    return [cls() for cls in PLATFORM_ADAPTER_CLASSES.values()]


def get_adapter_for_platform(platform: PlatformType) -> PlatformAdapter:
    """Return a dedicated adapter instance for the given platform."""
    adapter_cls = PLATFORM_ADAPTER_CLASSES.get(platform)
    if adapter_cls is not None:
        return adapter_cls()
    return YtDlpAdapter()


__all__ = [
    "BilibiliAdapter",
    "DailymotionAdapter",
    "FacebookAdapter",
    "InstagramAdapter",
    "KickAdapter",
    "LinkedInAdapter",
    "PLATFORM_ADAPTER_CLASSES",
    "PinterestAdapter",
    "RedditAdapter",
    "RumbleAdapter",
    "ThreadsAdapter",
    "TikTokAdapter",
    "TwitchAdapter",
    "TwitterXAdapter",
    "VimeoAdapter",
    "YouTubeAdapter",
    "build_platform_adapters",
    "get_adapter_for_platform",
]
