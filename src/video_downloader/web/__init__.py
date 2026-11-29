"""Web dashboard and REST API package for Multi-Thread Video Downloader."""

from .server import VideoDownloaderWebServer, create_web_server

__all__ = [
    "VideoDownloaderWebServer",
    "create_web_server",
]
