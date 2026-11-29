"""Core security and segmented download primitives."""

from .security import (
    PathTraversalError,
    SSRFError,
    SafeRedirectHandler,
    SecurityError,
    build_safe_opener,
    reserve_safe_output_path,
    sanitize_filename,
    validate_url,
)
from .segmented_downloader import (
    DownloadCancelledError,
    DownloadFailedError,
    SegmentedHttpDownloader,
)

__all__ = [
    "SecurityError",
    "SSRFError",
    "PathTraversalError",
    "validate_url",
    "sanitize_filename",
    "reserve_safe_output_path",
    "SafeRedirectHandler",
    "build_safe_opener",
    "SegmentedHttpDownloader",
    "DownloadCancelledError",
    "DownloadFailedError",
]
