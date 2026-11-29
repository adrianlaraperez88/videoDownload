"""Base adapter interface and URL/platform detection helpers."""

from __future__ import annotations

from abc import ABC, abstractmethod
import hashlib
import os
from pathlib import Path
import re
import threading
from typing import Callable, Optional
from urllib.parse import parse_qs, unquote, urlsplit

from video_downloader.config import DownloaderConfig
from video_downloader.core.security import ALLOWED_MEDIA_EXTENSIONS, sanitize_filename
from video_downloader.models import DownloadJob, PlatformType

_GENERIC_URL_STEMS: frozenset[str] = frozenset(
    {"watch", "video", "embed", "play", "stream", "download", "media", "index"}
)
_SAFE_QID_RE = re.compile(r"[^A-Za-z0-9_-]+")

PLATFORM_DOMAIN_MAP: dict[str, PlatformType] = {
    # YouTube
    "youtube.com": PlatformType.YOUTUBE,
    "youtu.be": PlatformType.YOUTUBE,
    "youtube-nocookie.com": PlatformType.YOUTUBE,
    # Facebook
    "facebook.com": PlatformType.FACEBOOK,
    "fb.watch": PlatformType.FACEBOOK,
    "fb.com": PlatformType.FACEBOOK,
    "fbcdn.net": PlatformType.FACEBOOK,
    # Instagram
    "instagram.com": PlatformType.INSTAGRAM,
    "instagr.am": PlatformType.INSTAGRAM,
    "cdninstagram.com": PlatformType.INSTAGRAM,
    # TikTok
    "tiktok.com": PlatformType.TIKTOK,
    "tiktokcdn.com": PlatformType.TIKTOK,
    # Twitter / X
    "twitter.com": PlatformType.TWITTER_X,
    "x.com": PlatformType.TWITTER_X,
    "t.co": PlatformType.TWITTER_X,
    "twimg.com": PlatformType.TWITTER_X,
    # Vimeo
    "vimeo.com": PlatformType.VIMEO,
    "vimeocdn.com": PlatformType.VIMEO,
    # Twitch
    "twitch.tv": PlatformType.TWITCH,
    # Reddit
    "reddit.com": PlatformType.REDDIT,
    "redd.it": PlatformType.REDDIT,
    "redditmedia.com": PlatformType.REDDIT,
    # LinkedIn
    "linkedin.com": PlatformType.LINKEDIN,
    "lnkd.in": PlatformType.LINKEDIN,
    "licdn.com": PlatformType.LINKEDIN,
    # Pinterest
    "pinterest.com": PlatformType.PINTEREST,
    "pin.it": PlatformType.PINTEREST,
    "pinimg.com": PlatformType.PINTEREST,
    # Threads
    "threads.net": PlatformType.THREADS,
    "threads.com": PlatformType.THREADS,
    # Bilibili
    "bilibili.com": PlatformType.BILIBILI,
    "b23.tv": PlatformType.BILIBILI,
    "bilivideo.com": PlatformType.BILIBILI,
    # Kick
    "kick.com": PlatformType.KICK,
    # Rumble
    "rumble.com": PlatformType.RUMBLE,
    # Dailymotion
    "dailymotion.com": PlatformType.DAILYMOTION,
    "dai.ly": PlatformType.DAILYMOTION,
}

_DEMO_PLATFORM_MAP: dict[str, PlatformType] = {p.value: p for p in PlatformType}


def detect_platform(url: str) -> PlatformType:
    """Detect the video platform from exact root domain matching or local demo stream path."""
    if not isinstance(url, str) or not url.strip():
        return PlatformType.DIRECT_MEDIA

    try:
        parsed = urlsplit(url.strip())
    except ValueError:
        return PlatformType.DIRECT_MEDIA

    path_lower = (parsed.path or "").lower()
    if path_lower.startswith("/demo-stream/"):
        remainder = path_lower[len("/demo-stream/") :]
        segment = remainder.split("/", 1)[0]
        if segment in _DEMO_PLATFORM_MAP:
            return _DEMO_PLATFORM_MAP[segment]

    host = (parsed.hostname or "").lower().rstrip(".")
    if host:
        for domain, platform in PLATFORM_DOMAIN_MAP.items():
            if host == domain or host.endswith("." + domain):
                return platform

    return PlatformType.DIRECT_MEDIA


def _extract_query_identifier(query: str) -> str:
    """Extract a short sanitized identifier from URL query parameters."""
    params = parse_qs(query, keep_blank_values=False)
    for key in ("v", "id"):
        values = params.get(key)
        if values:
            cleaned = _SAFE_QID_RE.sub("_", unquote(values[0])).strip("_-")[:32]
            if cleaned:
                return cleaned
    return hashlib.sha256(query.encode("utf-8")).hexdigest()[:6]


def infer_filename_from_url(
    url: str,
    title: Optional[str] = None,
    default_ext: str = ".mp4",
) -> str:
    """Infer and sanitize a safe output filename from job title or URL path."""
    candidate = ""
    if isinstance(title, str) and title.strip():
        candidate = title.strip()

    if not candidate and isinstance(url, str) and url.strip():
        try:
            parsed = urlsplit(url.strip())
        except ValueError:
            parsed = None

        raw_name = ""
        if parsed is not None:
            segments = [seg for seg in (parsed.path or "").split("/") if seg]
            if segments:
                raw_name = unquote(segments[-1]).strip()

        if not raw_name or raw_name in {".", ".."}:
            raw_name = "video"

        if parsed is not None and parsed.query:
            stem, ext = os.path.splitext(raw_name)
            ext_lower = ext.lower()
            if ext_lower not in ALLOWED_MEDIA_EXTENSIONS or stem.lower() in _GENERIC_URL_STEMS:
                qid = _extract_query_identifier(parsed.query)
                if ext_lower in ALLOWED_MEDIA_EXTENSIONS:
                    candidate = f"{stem}_{qid}{ext_lower}"
                else:
                    norm_default = (
                        default_ext if default_ext.startswith(".") else f".{default_ext}"
                    )
                    candidate = f"{raw_name}_{qid}{norm_default}"
            else:
                candidate = raw_name
        else:
            candidate = raw_name

    if not candidate or candidate in {".", ".."}:
        candidate = "video"

    return sanitize_filename(candidate, default_ext=default_ext)


class PlatformAdapter(ABC):
    """Abstract base class for platform-specific or direct media download adapters."""

    @abstractmethod
    def supports(self, platform: PlatformType, url: str) -> bool:
        """Return True if this adapter can handle the given platform and URL."""

    @abstractmethod
    def download(
        self,
        job: DownloadJob,
        config: DownloaderConfig,
        cancel_event: threading.Event,
        progress_callback: Optional[Callable[[DownloadJob], None]] = None,
    ) -> Path:
        """Execute the download and return the final validated local file path."""
