from enum import Enum
from dataclasses import dataclass, field
from pathlib import Path
import time
import threading
from typing import Optional, Any

class PlatformType(str, Enum):
    YOUTUBE = "youtube"
    FACEBOOK = "facebook"
    INSTAGRAM = "instagram"
    TIKTOK = "tiktok"
    TWITTER_X = "twitter_x"
    VIMEO = "vimeo"
    TWITCH = "twitch"
    REDDIT = "reddit"
    LINKEDIN = "linkedin"
    PINTEREST = "pinterest"
    THREADS = "threads"
    BILIBILI = "bilibili"
    KICK = "kick"
    RUMBLE = "rumble"
    DAILYMOTION = "dailymotion"
    DIRECT_MEDIA = "direct_media"

class JobStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    MERGING = "merging"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"

@dataclass
class SegmentProgress:
    segment_index: int
    start_byte: int
    end_byte: int
    downloaded_bytes: int = 0
    status: str = "pending"
    thread_name: str = ""

    @property
    def total_bytes(self) -> int:
        if self.end_byte >= self.start_byte:
            return max(0, self.end_byte - self.start_byte + 1)
        return self.downloaded_bytes

    @property
    def progress_percent(self) -> float:
        if self.status == "completed":
            return 100.0
        tb = self.total_bytes
        if tb <= 0:
            return 0.0
        val = (self.downloaded_bytes / tb) * 100.0
        return max(0.0, min(100.0, val))

    def to_dict(self) -> dict[str, Any]:
        return {
            "segment_index": self.segment_index,
            "start_byte": self.start_byte,
            "end_byte": self.end_byte,
            "downloaded_bytes": self.downloaded_bytes,
            "status": self.status,
            "thread_name": self.thread_name,
            "total_bytes": self.total_bytes,
            "progress_percent": self.progress_percent,
        }

@dataclass
class DownloadJob:
    job_id: str
    url: str
    platform: PlatformType
    title: Optional[str] = None
    status: JobStatus = JobStatus.QUEUED
    total_bytes: int = 0
    downloaded_bytes: int = 0
    speed_bps: float = 0.0
    eta_seconds: Optional[float] = None
    threads_allocated: int = 4
    output_path: Optional[str] = None
    sha256: Optional[str] = None
    error_message: Optional[str] = None
    segments: list[SegmentProgress] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    owner_id: Optional[str] = None
    owner_username: Optional[str] = None
    file_deleted: bool = False
    _lock: threading.RLock = field(default_factory=threading.RLock, repr=False, compare=False)

    @property
    def progress_percent(self) -> float:
        with self._lock:
            if self.status == JobStatus.COMPLETED:
                return 100.0
            if self.total_bytes > 0:
                val = (self.downloaded_bytes / self.total_bytes) * 100.0
                return max(0.0, min(100.0, val))
            return 0.0

    def to_dict(self) -> dict[str, Any]:
        with self._lock:
            return {
                "job_id": self.job_id,
                "url": self.url,
                "platform": self.platform.value if isinstance(self.platform, PlatformType) else self.platform,
                "title": self.title,
                "status": self.status.value if isinstance(self.status, JobStatus) else self.status,
                "total_bytes": self.total_bytes,
                "downloaded_bytes": self.downloaded_bytes,
                "progress_percent": self.progress_percent,
                "speed_bps": self.speed_bps,
                "eta_seconds": self.eta_seconds,
                "threads_allocated": self.threads_allocated,
                "output_path": self.output_path,
                "file_name": Path(self.output_path).name if self.output_path else None,
                "sha256": self.sha256,
                "error_message": self.error_message,
                "segments": [s.to_dict() for s in self.segments],
                "created_at": self.created_at,
                "updated_at": self.updated_at,
                "owner_id": self.owner_id,
                "owner_username": self.owner_username,
                "file_deleted": self.file_deleted,
            }
