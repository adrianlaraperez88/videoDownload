from dataclasses import dataclass
import math
from pathlib import Path


class ConfigError(ValueError):
    """Raised when configuration validation fails."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_strict_finite_number(value: object) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


@dataclass(frozen=True)
class DownloaderConfig:
    download_dir: Path = Path("downloads")
    max_concurrent_jobs: int = 4
    max_threads_per_file: int = 4
    per_domain_limit: int = 2
    max_file_size_bytes: int = 2 * 1024 * 1024 * 1024
    chunk_size_bytes: int = 64 * 1024
    connect_timeout_sec: float = 10.0
    read_timeout_sec: float = 30.0
    max_retries: int = 3
    allow_loopback: bool = False
    user_agent: str = "MultiThreadVideoDownloader/1.0"

    def __post_init__(self) -> None:
        # Convert download_dir to Path if passed as str
        if isinstance(self.download_dir, str):
            object.__setattr__(self, "download_dir", Path(self.download_dir))
        elif not isinstance(self.download_dir, Path):
            raise ConfigError(f"download_dir must be a Path or str, got {type(self.download_dir)}")

        # Validate bounds & strict types (explicitly rejecting bool for int/float fields)
        if not _is_strict_int(self.max_concurrent_jobs) or not (1 <= self.max_concurrent_jobs <= 32):
            raise ConfigError(f"max_concurrent_jobs must be int between 1 and 32, got {self.max_concurrent_jobs}")

        if not _is_strict_int(self.max_threads_per_file) or not (1 <= self.max_threads_per_file <= 16):
            raise ConfigError(f"max_threads_per_file must be int between 1 and 16, got {self.max_threads_per_file}")

        if not _is_strict_int(self.per_domain_limit) or not (1 <= self.per_domain_limit <= 8):
            raise ConfigError(f"per_domain_limit must be int between 1 and 8, got {self.per_domain_limit}")

        if not _is_strict_int(self.max_file_size_bytes) or self.max_file_size_bytes <= 0:
            raise ConfigError(f"max_file_size_bytes must be positive int, got {self.max_file_size_bytes}")

        if not _is_strict_int(self.chunk_size_bytes) or not (4096 <= self.chunk_size_bytes <= 16 * 1024 * 1024):
            raise ConfigError(f"chunk_size_bytes must be int between 4096 and 16MB, got {self.chunk_size_bytes}")

        if not _is_strict_finite_number(self.connect_timeout_sec) or not (0 < self.connect_timeout_sec <= 120.0):
            raise ConfigError(f"connect_timeout_sec must be float/int between (0, 120.0], got {self.connect_timeout_sec}")

        if not _is_strict_finite_number(self.read_timeout_sec) or not (0 < self.read_timeout_sec <= 300.0):
            raise ConfigError(f"read_timeout_sec must be float/int between (0, 300.0], got {self.read_timeout_sec}")

        if not _is_strict_int(self.max_retries) or not (0 <= self.max_retries <= 10):
            raise ConfigError(f"max_retries must be int between 0 and 10, got {self.max_retries}")

        if not isinstance(self.allow_loopback, bool):
            raise ConfigError(f"allow_loopback must be bool, got {self.allow_loopback}")

        if not isinstance(self.user_agent, str) or not self.user_agent.strip():
            raise ConfigError("user_agent must be a non-empty string")

        if "\r" in self.user_agent or "\n" in self.user_agent:
            raise ConfigError("user_agent must not contain carriage return or newline characters (header injection protection)")
