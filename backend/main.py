"""Container and developer entrypoint for the VideoDownloader SaaS backend."""

from __future__ import annotations

from pathlib import Path
import sys


def _ensure_src_on_path() -> None:
    src_dir = Path(__file__).resolve().parent.parent / "src"
    src_str = str(src_dir)
    if src_str not in sys.path:
        sys.path.insert(0, src_str)


def main() -> int:
    _ensure_src_on_path()
    from video_downloader.cli import main as cli_main

    return cli_main()


if __name__ == "__main__":
    raise SystemExit(main())
