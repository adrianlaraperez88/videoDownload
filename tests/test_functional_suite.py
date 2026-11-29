"""Comprehensive functional, concurrency, CLI, and Web Dashboard integration tests.

Run with:
    PYTHONPATH=src python -m unittest -v tests/test_functional_suite.py
"""

from __future__ import annotations

import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import random
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from video_downloader.adapters import (
    DirectHttpAdapter,
    FacebookAdapter,
    InstagramAdapter,
    PLATFORM_ADAPTER_CLASSES,
    YouTubeAdapter,
    YtDlpAdapter,
    build_default_adapters,
    detect_platform,
    get_adapter_for_platform,
    infer_filename_from_url,
)
from video_downloader.config import DownloaderConfig
from video_downloader.core.orchestrator import DownloadOrchestrator
from video_downloader.core.security import PathTraversalError, reserve_safe_output_path
from video_downloader.core.segmented_downloader import (
    DownloadCancelledError,
    DownloadFailedError,
    SegmentedHttpDownloader,
)
from video_downloader.models import DownloadJob, JobStatus, PlatformType
from video_downloader.web.server import (
    DEMO_STREAM_SIZES,
    create_web_server,
    generate_demo_mp4_slice,
    open_in_file_manager,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def _make_deterministic_payload(size: int, seed: int = 20261126) -> bytes:
    rng = random.Random(seed)
    return rng.randbytes(size)


def _start_http_server(
    handler_cls: type[BaseHTTPRequestHandler],
) -> tuple[ThreadingHTTPServer, int, threading.Thread]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port, thread


def _stop_http_server(
    server: ThreadingHTTPServer, thread: threading.Thread
) -> None:
    server.shutdown()
    server.server_close()
    thread.join(timeout=3)


class TestPlatformDetectionAndRouting(unittest.TestCase):
    """Verify exact domain/subdomain platform detection, anti-spoofing, and routing."""

    def test_exact_domain_and_subdomain_matching(self) -> None:
        cases = [
            ("https://youtube.com/watch?v=abc123", PlatformType.YOUTUBE),
            ("https://www.youtube.com/watch?v=abc123", PlatformType.YOUTUBE),
            ("https://m.youtube.com/watch?v=abc123", PlatformType.YOUTUBE),
            ("https://youtu.be/abc123", PlatformType.YOUTUBE),
            ("https://www.youtube-nocookie.com/embed/abc123", PlatformType.YOUTUBE),
            ("https://www.facebook.com/watch/?v=123456789", PlatformType.FACEBOOK),
            ("https://fb.watch/abcXYZ/", PlatformType.FACEBOOK),
            ("https://m.facebook.com/reel/123456", PlatformType.FACEBOOK),
            ("https://fb.com/video.php?v=123", PlatformType.FACEBOOK),
            ("https://vimeo.com/987654321", PlatformType.VIMEO),
            ("https://player.vimeo.com/video/987654321", PlatformType.VIMEO),
            ("https://www.tiktok.com/@creator/video/123456", PlatformType.TIKTOK),
            ("https://vm.tiktok.com/ZMxyz/", PlatformType.TIKTOK),
            ("https://twitter.com/user/status/111222", PlatformType.TWITTER_X),
            ("https://x.com/user/status/111222", PlatformType.TWITTER_X),
            ("https://mobile.x.com/user/status/111222", PlatformType.TWITTER_X),
            ("https://t.co/shortlink", PlatformType.TWITTER_X),
            ("https://www.twitch.tv/videos/555666", PlatformType.TWITCH),
            ("https://clips.twitch.tv/AwesomeClip", PlatformType.TWITCH),
            ("https://www.instagram.com/reel/Cxyz123/", PlatformType.INSTAGRAM),
            ("https://instagram.com/p/Cabc999/", PlatformType.INSTAGRAM),
            ("https://instagr.am/p/Cabc999/", PlatformType.INSTAGRAM),
            ("https://www.reddit.com/r/videos/comments/abc/clip/", PlatformType.REDDIT),
            ("https://v.redd.it/xyz987", PlatformType.REDDIT),
            ("https://www.linkedin.com/posts/activity-123", PlatformType.LINKEDIN),
            ("https://lnkd.in/e12345", PlatformType.LINKEDIN),
            ("https://www.pinterest.com/pin/123456/", PlatformType.PINTEREST),
            ("https://pin.it/abc123", PlatformType.PINTEREST),
            ("https://www.threads.net/@user/post/Cxyz", PlatformType.THREADS),
            ("https://www.threads.com/@user/post/Cxyz", PlatformType.THREADS),
            ("https://www.bilibili.com/video/BV1xx411c7mD", PlatformType.BILIBILI),
            ("https://b23.tv/BV1xx411c7mD", PlatformType.BILIBILI),
            ("https://kick.com/streamer/videos/1234", PlatformType.KICK),
            ("https://rumble.com/v1abcde-sample.html", PlatformType.RUMBLE),
            ("https://www.dailymotion.com/video/x8abc12", PlatformType.DAILYMOTION),
            ("https://dai.ly/x8abc12", PlatformType.DAILYMOTION),
            ("https://cdn.example.com/media/movie.mp4", PlatformType.DIRECT_MEDIA),
            ("https://storage.googleapis.com/bucket/clip.webm", PlatformType.DIRECT_MEDIA),
        ]
        for url, expected in cases:
            with self.subTest(url=url):
                self.assertEqual(detect_platform(url), expected)

    def test_spoofed_query_and_lookalike_domains_fall_back_to_direct_media(self) -> None:
        spoofed_urls = [
            "https://cdn.example.com/video?ref=youtube.com",
            "https://cdn.example.com/video.mp4?next=https://vimeo.com/123",
            "https://cdn.example.com/youtube.com/watch.mp4",
            "https://evil-youtube.com/watch?v=123",
            "https://youtube.com.attacker.example/watch?v=123",
            "https://notx.com/user/status/123",
            "https://tiktok.com.evil.net/@u/video/1",
        ]
        for url in spoofed_urls:
            with self.subTest(url=url):
                self.assertEqual(detect_platform(url), PlatformType.DIRECT_MEDIA)

    def test_demo_stream_platform_badge_detection(self) -> None:
        for platform in PlatformType:
            demo_url = f"http://127.0.0.1:8765/demo-stream/{platform.value}/sample.mp4"
            with self.subTest(platform=platform.value):
                self.assertEqual(detect_platform(demo_url), platform)

        unknown_demo = "http://127.0.0.1:8765/demo-stream/unknown_site/sample.mp4"
        self.assertEqual(detect_platform(unknown_demo), PlatformType.DIRECT_MEDIA)

    def test_dedicated_per_platform_adapter_registry_and_error_formatting(self) -> None:
        non_direct = [p for p in PlatformType if p != PlatformType.DIRECT_MEDIA]
        self.assertEqual(len(PLATFORM_ADAPTER_CLASSES), len(non_direct))

        for platform in non_direct:
            with self.subTest(platform=platform.value):
                self.assertIn(platform, PLATFORM_ADAPTER_CLASSES)
                adapter = get_adapter_for_platform(platform)
                self.assertEqual(adapter.PLATFORM, platform)
                self.assertTrue(adapter.supports(platform, "https://example.com/v"))
                for other in PlatformType:
                    if other != platform:
                        self.assertFalse(adapter.supports(other, "https://example.com/v"))

        default_adapters = build_default_adapters()
        self.assertEqual(len(default_adapters), len(PlatformType))
        self.assertIsInstance(default_adapters[-1], DirectHttpAdapter)

        yt = YouTubeAdapter()
        self.assertIn("[YOUTUBE] Age-restricted", yt.format_platform_error("Sign in to confirm your age", 1))
        fb = FacebookAdapter()
        self.assertIn("[FACEBOOK] Reel/Video is private", fb.format_platform_error("You must log in to continue", 1))
        ig = InstagramAdapter()
        self.assertIn("[INSTAGRAM] Reel/Post is private", ig.format_platform_error("rate-limit reached or login required", 1))

    def test_infer_filename_and_adapter_routing(self) -> None:
        self.assertEqual(
            infer_filename_from_url("https://cdn.example.com/assets/intro.mp4"),
            "intro.mp4",
        )
        self.assertEqual(
            infer_filename_from_url("https://www.youtube.com/watch?v=dQw4w9WgXcQ"),
            "watch_dQw4w9WgXcQ.mp4",
        )
        self.assertEqual(
            infer_filename_from_url("https://cdn.example.com/a.mp4", title="CON"),
            "video_CON.mp4",
        )
        self.assertEqual(
            infer_filename_from_url("https://cdn.example.com/a.mp4", title="../../evil.mp4"),
            "evil.mp4",
        )

        direct_adapter = DirectHttpAdapter()
        ytdlp_adapter = YtDlpAdapter()

        self.assertTrue(
            direct_adapter.supports(PlatformType.DIRECT_MEDIA, "https://cdn.example.com/v.mp4")
        )
        self.assertTrue(
            direct_adapter.supports(
                PlatformType.YOUTUBE, "http://127.0.0.1:8765/demo-stream/youtube/test.mp4"
            )
        )
        self.assertFalse(
            direct_adapter.supports(PlatformType.YOUTUBE, "https://www.youtube.com/watch?v=123")
        )

        self.assertTrue(
            ytdlp_adapter.supports(PlatformType.YOUTUBE, "https://www.youtube.com/watch?v=123")
        )
        self.assertTrue(
            ytdlp_adapter.supports(PlatformType.VIMEO, "https://vimeo.com/12345")
        )
        self.assertFalse(
            ytdlp_adapter.supports(PlatformType.DIRECT_MEDIA, "https://cdn.example.com/v.mp4")
        )

        # YtDlpAdapter delegates /demo-stream/ URLs directly to DirectHttpAdapter without Popen
        with tempfile.TemporaryDirectory() as tmpdir:
            payload = _make_deterministic_payload(16384, seed=77)

            class DemoSingleHandler(BaseHTTPRequestHandler):
                protocol_version = "HTTP/1.1"

                def log_message(self, fmt: str, *args: object) -> None:
                    pass

                def do_HEAD(self) -> None:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(payload)))
                    self.send_header("Accept-Ranges", "bytes")
                    self.end_headers()

                def do_GET(self) -> None:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)

            server, port, thread = _start_http_server(DemoSingleHandler)
            try:
                cfg = DownloaderConfig(
                    download_dir=Path(tmpdir),
                    allow_loopback=True,
                    max_threads_per_file=2,
                )
                job = DownloadJob(
                    job_id="demo_route",
                    url=f"http://127.0.0.1:{port}/demo-stream/youtube/demo.mp4",
                    platform=PlatformType.YOUTUBE,
                )
                with patch("video_downloader.adapters.ytdlp_adapter.subprocess.Popen") as mock_popen:
                    out_path = ytdlp_adapter.download(job, cfg, threading.Event())
                    mock_popen.assert_not_called()
                self.assertEqual(out_path.read_bytes(), payload)
            finally:
                _stop_http_server(server, thread)


class TestSegmentedHttpDownloader(unittest.TestCase):
    """Verify multi-threaded HTTP Range downloads, fallback, cancellation, and size limits."""

    def test_4_thread_range_download_concurrency_and_sha256_integrity(self) -> None:
        payload_size = 512 * 1024  # 512 KiB
        payload = _make_deterministic_payload(payload_size, seed=101)
        expected_sha = _sha256_bytes(payload)

        range_barrier = threading.Barrier(4, timeout=5.0)
        range_lock = threading.Lock()
        observed_ranges: list[tuple[int, int, str]] = []

        class RangeVideoHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: object) -> None:
                pass

            def do_HEAD(self) -> None:
                self.send_response(200)
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Type", "video/mp4")
                self.send_header("Content-Length", str(payload_size))
                self.end_headers()

            def do_GET(self) -> None:
                rng_hdr = self.headers.get("Range")
                if not rng_hdr:
                    self.send_response(200)
                    self.send_header("Content-Length", str(payload_size))
                    self.end_headers()
                    self.wfile.write(payload)
                    return

                match = re.fullmatch(r"bytes=(\d+)-(\d+)", rng_hdr.strip())
                if not match:
                    self.send_error(400, "Invalid Range")
                    return
                start = int(match.group(1))
                end = int(match.group(2))

                # Prove all 4 segment threads enter GET concurrently
                range_barrier.wait()
                with range_lock:
                    observed_ranges.append((start, end, threading.current_thread().name))

                slice_bytes = payload[start : end + 1]
                self.send_response(206)
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Type", "video/mp4")
                self.send_header("Content-Range", f"bytes {start}-{end}/{payload_size}")
                self.send_header("Content-Length", str(len(slice_bytes)))
                self.end_headers()
                self.wfile.write(slice_bytes)

        server, port, thread = _start_http_server(RangeVideoHandler)
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                base_dir = Path(tmpdir)
                cfg = DownloaderConfig(
                    download_dir=base_dir,
                    max_threads_per_file=4,
                    chunk_size_bytes=65536,
                    allow_loopback=True,
                )
                job = DownloadJob(
                    job_id="seg4job",
                    url=f"http://127.0.0.1:{port}/video.mp4",
                    platform=PlatformType.DIRECT_MEDIA,
                    threads_allocated=4,
                )
                out_path = base_dir / "range_video.mp4"
                result = SegmentedHttpDownloader(cfg).download(job, out_path)

                self.assertEqual(result, out_path.resolve())
                self.assertTrue(result.is_file())
                self.assertEqual(result.stat().st_size, payload_size)
                self.assertEqual(_sha256_file(result), expected_sha)
                self.assertEqual(job.status, JobStatus.COMPLETED)
                self.assertEqual(job.sha256, expected_sha)
                self.assertEqual(job.downloaded_bytes, payload_size)
                self.assertEqual(job.total_bytes, payload_size)

                # Verify 4 segments across 4 distinct worker threads
                self.assertEqual(len(job.segments), 4)
                self.assertEqual(len(observed_ranges), 4)
                worker_names = {seg.thread_name for seg in job.segments}
                self.assertEqual(len(worker_names), 4)
                self.assertTrue(all(seg.status == "completed" for seg in job.segments))

                # Verify zero leftover .part* files
                leftover_parts = [p for p in base_dir.iterdir() if ".part" in p.name]
                self.assertEqual(leftover_parts, [])
        finally:
            _stop_http_server(server, thread)

    def test_fallback_single_stream_without_accept_ranges(self) -> None:
        payload = _make_deterministic_payload(192 * 1024, seed=202)
        expected_sha = _sha256_bytes(payload)
        get_range_headers: list[str | None] = []

        class NoRangeHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: object) -> None:
                pass

            def do_HEAD(self) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "video/mp4")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()

            def do_GET(self) -> None:
                get_range_headers.append(self.headers.get("Range"))
                self.send_response(200)
                self.send_header("Content-Type", "video/mp4")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        server, port, thread = _start_http_server(NoRangeHandler)
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                base_dir = Path(tmpdir)
                cfg = DownloaderConfig(
                    download_dir=base_dir,
                    max_threads_per_file=4,
                    chunk_size_bytes=65536,
                    allow_loopback=True,
                )
                job = DownloadJob(
                    job_id="norange",
                    url=f"http://127.0.0.1:{port}/stream.mp4",
                    platform=PlatformType.DIRECT_MEDIA,
                    threads_allocated=4,
                )
                out_path = base_dir / "single_stream.mp4"
                result = SegmentedHttpDownloader(cfg).download(job, out_path)

                self.assertEqual(result.stat().st_size, len(payload))
                self.assertEqual(_sha256_file(result), expected_sha)
                self.assertEqual(job.status, JobStatus.COMPLETED)
                self.assertEqual(len(job.segments), 1)
                self.assertEqual(get_range_headers, [None])
                self.assertEqual(
                    [p for p in base_dir.iterdir() if ".part" in p.name], []
                )
        finally:
            _stop_http_server(server, thread)

    def test_mid_download_cancellation_cleans_up_parts_and_output(self) -> None:
        total_size = 512 * 1024
        chunk_data = b"X" * 65536
        server_stop = threading.Event()
        first_chunk_sent = threading.Event()

        class SlowRangeHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: object) -> None:
                pass

            def do_HEAD(self) -> None:
                self.send_response(200)
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Length", str(total_size))
                self.end_headers()

            def do_GET(self) -> None:
                rng_hdr = self.headers.get("Range") or f"bytes=0-{total_size - 1}"
                match = re.fullmatch(r"bytes=(\d+)-(\d+)", rng_hdr.strip())
                if not match:
                    self.send_error(400)
                    return
                start = int(match.group(1))
                end = int(match.group(2))
                seg_len = end - start + 1

                self.send_response(206)
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Range", f"bytes {start}-{end}/{total_size}")
                self.send_header("Content-Length", str(seg_len))
                self.end_headers()

                try:
                    sent = min(len(chunk_data), seg_len)
                    self.wfile.write(chunk_data[:sent])
                    self.wfile.flush()
                    first_chunk_sent.set()
                    # Hold remaining bytes until cancelled/unblocked
                    server_stop.wait(timeout=5.0)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return

        server, port, thread = _start_http_server(SlowRangeHandler)
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                base_dir = Path(tmpdir)
                cfg = DownloaderConfig(
                    download_dir=base_dir,
                    max_threads_per_file=4,
                    chunk_size_bytes=65536,
                    read_timeout_sec=5.0,
                    max_retries=0,
                    allow_loopback=True,
                )
                job = DownloadJob(
                    job_id="cancelmid",
                    url=f"http://127.0.0.1:{port}/slow.mp4",
                    platform=PlatformType.DIRECT_MEDIA,
                    threads_allocated=4,
                )
                out_path = reserve_safe_output_path(base_dir, "slow_cancel.mp4")
                cancel_event = threading.Event()

                def on_progress(updated_job: DownloadJob) -> None:
                    if updated_job.downloaded_bytes > 0:
                        cancel_event.set()
                        server_stop.set()

                with self.assertRaises(DownloadCancelledError):
                    SegmentedHttpDownloader(cfg).download(
                        job,
                        out_path,
                        cancel_event=cancel_event,
                        progress_callback=on_progress,
                    )

                self.assertTrue(first_chunk_sent.is_set())
                self.assertEqual(job.status, JobStatus.CANCELLED)
                self.assertFalse(out_path.exists())
                self.assertEqual(list(base_dir.iterdir()), [])
        finally:
            server_stop.set()
            _stop_http_server(server, thread)

    def test_max_file_size_bytes_enforcement_known_and_unknown_length(self) -> None:
        # Part A: HEAD advertises Content-Length > max_file_size_bytes -> rejected before GET
        get_hits = 0

        class OversizedHeaderHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: object) -> None:
                pass

            def do_HEAD(self) -> None:
                self.send_response(200)
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Length", str(512 * 1024))
                self.end_headers()

            def do_GET(self) -> None:
                nonlocal get_hits
                get_hits += 1
                self.send_error(500, "Should not fetch oversized stream")

        server_a, port_a, thread_a = _start_http_server(OversizedHeaderHandler)
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                cfg = DownloaderConfig(
                    download_dir=Path(tmpdir),
                    max_file_size_bytes=128 * 1024,
                    allow_loopback=True,
                    max_retries=0,
                )
                job = DownloadJob(
                    job_id="size_hdr",
                    url=f"http://127.0.0.1:{port_a}/huge.mp4",
                    platform=PlatformType.DIRECT_MEDIA,
                )
                out_path = Path(tmpdir) / "huge.mp4"
                with self.assertRaises(DownloadFailedError):
                    SegmentedHttpDownloader(cfg).download(job, out_path)
                self.assertEqual(get_hits, 0)
                self.assertEqual(job.status, JobStatus.FAILED)
                self.assertFalse(out_path.exists())
        finally:
            _stop_http_server(server_a, thread_a)

        # Part B: HEAD omits Content-Length; stream exceeds max_file_size_bytes mid-download
        class OversizedUnknownLengthHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, fmt: str, *args: object) -> None:
                pass

            def do_HEAD(self) -> None:
                self.send_response(200)
                self.end_headers()

            def do_GET(self) -> None:
                self.send_response(200)
                self.end_headers()
                try:
                    for _ in range(10):
                        self.wfile.write(b"M" * 32768)
                        self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return

        server_b, port_b, thread_b = _start_http_server(OversizedUnknownLengthHandler)
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                base_dir = Path(tmpdir)
                cfg = DownloaderConfig(
                    download_dir=base_dir,
                    max_file_size_bytes=128 * 1024,
                    chunk_size_bytes=16384,
                    allow_loopback=True,
                    max_retries=0,
                )
                job = DownloadJob(
                    job_id="size_unk",
                    url=f"http://127.0.0.1:{port_b}/unknown_huge.mp4",
                    platform=PlatformType.DIRECT_MEDIA,
                )
                out_path = reserve_safe_output_path(base_dir, "unknown_huge.mp4")
                with self.assertRaises(DownloadFailedError):
                    SegmentedHttpDownloader(cfg).download(job, out_path)
                self.assertEqual(job.status, JobStatus.FAILED)
                self.assertIn("max_file_size_bytes", job.error_message or "")
                self.assertFalse(out_path.exists())
                self.assertEqual(list(base_dir.iterdir()), [])
        finally:
            _stop_http_server(server_b, thread_b)


class TestOrchestratorConcurrency(unittest.TestCase):
    """Verify per-domain semaphore limits, cross-domain parallelism, and filename collisions."""

    def test_per_domain_semaphore_and_cross_domain_concurrency(self) -> None:
        # Part A: Real HTTP server with 6 concurrent jobs on 127.0.0.1, per_domain_limit=2
        payloads = {
            f"/clip_{i}.mp4": _make_deterministic_payload(32768, seed=300 + i)
            for i in range(6)
        }
        state_lock = threading.Lock()
        active_gets = 0
        max_active_gets = 0

        class ConcurrencyCountingHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: object) -> None:
                pass

            def do_HEAD(self) -> None:
                body = payloads.get(self.path)
                if body is None:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()

            def do_GET(self) -> None:
                nonlocal active_gets, max_active_gets
                body = payloads.get(self.path)
                if body is None:
                    self.send_error(404)
                    return
                with state_lock:
                    active_gets += 1
                    if active_gets > max_active_gets:
                        max_active_gets = active_gets
                try:
                    time.sleep(0.08)
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                finally:
                    with state_lock:
                        active_gets -= 1

        server, port, thread = _start_http_server(ConcurrencyCountingHandler)
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                cfg = DownloaderConfig(
                    download_dir=Path(tmpdir),
                    max_concurrent_jobs=6,
                    per_domain_limit=2,
                    max_threads_per_file=2,
                    allow_loopback=True,
                )
                with DownloadOrchestrator(cfg) as orch:
                    jobs = [
                        orch.submit_job(f"http://127.0.0.1:{port}/clip_{i}.mp4")
                        for i in range(6)
                    ]
                    results = orch.wait_all(timeout=15)

                self.assertEqual(len(results), 6)
                self.assertTrue(all(r["status"] == "completed" for r in results))
                self.assertLessEqual(max_active_gets, 2)
                self.assertEqual(max_active_gets, 2)
                for i, job in enumerate(jobs):
                    snap = [r for r in results if r["job_id"] == job.job_id][0]
                    self.assertEqual(
                        snap["sha256"], _sha256_bytes(payloads[f"/clip_{i}.mp4"])
                    )
        finally:
            _stop_http_server(server, thread)

        # Part B: 6 concurrent jobs across 3 distinct domains run up to max_concurrent_jobs=6
        # while every domain simultaneously stays <= per_domain_limit=2.
        from urllib.parse import urlsplit
        from video_downloader.adapters.base import PlatformAdapter

        cross_barrier = threading.Barrier(6, timeout=5.0)
        tracker_lock = threading.Lock()
        global_active = 0
        global_max = 0
        domain_active: dict[str, int] = {}
        domain_max: dict[str, int] = {}

        class InstrumentedAdapter(PlatformAdapter):
            def supports(self, platform: PlatformType, url: str) -> bool:
                return True

            def download(
                self,
                job: DownloadJob,
                config: DownloaderConfig,
                cancel_event: threading.Event,
                progress_callback=None,
            ) -> Path:
                nonlocal global_active, global_max
                host = (urlsplit(job.url).hostname or "").lower()
                with tracker_lock:
                    global_active += 1
                    global_max = max(global_max, global_active)
                    domain_active[host] = domain_active.get(host, 0) + 1
                    domain_max[host] = max(domain_max.get(host, 0), domain_active[host])
                try:
                    cross_barrier.wait()
                    out = reserve_safe_output_path(config.download_dir, f"{job.job_id}.mp4")
                    out.write_bytes(b"OK")
                    return out
                finally:
                    with tracker_lock:
                        global_active -= 1
                        domain_active[host] -= 1

        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = DownloaderConfig(
                download_dir=Path(tmpdir),
                max_concurrent_jobs=6,
                per_domain_limit=2,
                allow_loopback=False,
            )
            fake_dns = [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
            ]
            with patch("socket.getaddrinfo", return_value=fake_dns):
                with DownloadOrchestrator(cfg, adapters=[InstrumentedAdapter()]) as orch:
                    urls = [
                        "https://alpha.example/v1.mp4",
                        "https://alpha.example/v2.mp4",
                        "https://beta.example/v1.mp4",
                        "https://beta.example/v2.mp4",
                        "https://gamma.example/v1.mp4",
                        "https://gamma.example/v2.mp4",
                    ]
                    for u in urls:
                        orch.submit_job(u)
                    results = orch.wait_all(timeout=10)

            self.assertTrue(all(r["status"] == "completed" for r in results))
            self.assertEqual(global_max, 6)
            for host in ("alpha.example", "beta.example", "gamma.example"):
                self.assertEqual(domain_max.get(host), 2)

    def test_concurrent_filename_collision_resolution_no_data_loss(self) -> None:
        # Part A: Direct concurrent reserve_safe_output_path under Barrier(3)
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            reserve_barrier = threading.Barrier(3, timeout=5.0)

            def reserve_worker() -> Path:
                reserve_barrier.wait()
                return reserve_safe_output_path(base, "video.mp4")

            from concurrent.futures import ThreadPoolExecutor

            with ThreadPoolExecutor(max_workers=3) as pool:
                futs = [pool.submit(reserve_worker) for _ in range(3)]
                reserved = sorted(f.result(timeout=5).name for f in futs)
            self.assertEqual(reserved, ["video.mp4", "video_1.mp4", "video_2.mp4"])

        # Part B: End-to-end orchestrator download with 3 identical titles concurrently
        payloads = {
            "/v1.mp4": _make_deterministic_payload(64 * 1024, seed=401),
            "/v2.mp4": _make_deterministic_payload(64 * 1024, seed=402),
            "/v3.mp4": _make_deterministic_payload(64 * 1024, seed=403),
        }

        class DistinctPayloadHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: object) -> None:
                pass

            def do_HEAD(self) -> None:
                data = payloads.get(self.path)
                if data is None:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()

            def do_GET(self) -> None:
                data = payloads.get(self.path)
                if data is None:
                    self.send_error(404)
                    return
                rng = self.headers.get("Range")
                if rng:
                    match = re.fullmatch(r"bytes=(\d+)-(\d+)", rng.strip())
                    assert match is not None
                    start, end = int(match.group(1)), int(match.group(2))
                    chunk = data[start : end + 1]
                    self.send_response(206)
                    self.send_header("Content-Range", f"bytes {start}-{end}/{len(data)}")
                    self.send_header("Content-Length", str(len(chunk)))
                    self.end_headers()
                    self.wfile.write(chunk)
                else:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)

        server, port, thread = _start_http_server(DistinctPayloadHandler)
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                base_dir = Path(tmpdir)
                cfg = DownloaderConfig(
                    download_dir=base_dir,
                    max_concurrent_jobs=3,
                    per_domain_limit=3,
                    max_threads_per_file=2,
                    chunk_size_bytes=16384,
                    allow_loopback=True,
                )
                with DownloadOrchestrator(cfg) as orch:
                    orch.submit_batch(
                        [
                            {"url": f"http://127.0.0.1:{port}/v1.mp4", "title": "Shared Title"},
                            {"url": f"http://127.0.0.1:{port}/v2.mp4", "title": "Shared Title"},
                            {"url": f"http://127.0.0.1:{port}/v3.mp4", "title": "Shared Title"},
                        ]
                    )
                    results = orch.wait_all(timeout=15)

                self.assertEqual(len(results), 3)
                self.assertTrue(all(r["status"] == "completed" for r in results))

                files = sorted(base_dir.iterdir(), key=lambda p: p.name)
                self.assertEqual(
                    [f.name for f in files],
                    ["Shared Title.mp4", "Shared Title_1.mp4", "Shared Title_2.mp4"],
                )
                actual_hashes = {_sha256_file(f) for f in files}
                expected_hashes = {_sha256_bytes(b) for b in payloads.values()}
                self.assertEqual(actual_hashes, expected_hashes)
        finally:
            _stop_http_server(server, thread)


class TestCliEndToEnd(unittest.TestCase):
    """Verify CLI end-to-end execution via subprocess with JSON output and integrity checks."""

    def test_cli_download_concurrent_json_and_disk_integrity(self) -> None:
        payloads = {
            "/alpha.mp4": _make_deterministic_payload(128 * 1024, seed=501),
            "/beta.mp4": _make_deterministic_payload(96 * 1024, seed=502),
            "/gamma.mp4": _make_deterministic_payload(160 * 1024, seed=503),
        }

        class CliMediaHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: object) -> None:
                pass

            def do_HEAD(self) -> None:
                data = payloads.get(self.path)
                if data is None:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()

            def do_GET(self) -> None:
                data = payloads.get(self.path)
                if data is None:
                    self.send_error(404)
                    return
                rng = self.headers.get("Range")
                if rng:
                    match = re.fullmatch(r"bytes=(\d+)-(\d+)", rng.strip())
                    assert match is not None
                    start, end = int(match.group(1)), int(match.group(2))
                    chunk = data[start : end + 1]
                    self.send_response(206)
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Range", f"bytes {start}-{end}/{len(data)}")
                    self.send_header("Content-Length", str(len(chunk)))
                    self.end_headers()
                    self.wfile.write(chunk)
                else:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)

        server, port, thread = _start_http_server(CliMediaHandler)
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                out_dir = Path(tmpdir) / "cli_downloads"
                urls = [f"http://127.0.0.1:{port}{p}" for p in payloads]
                env = os.environ.copy()
                env["PYTHONPATH"] = str(SRC_ROOT)

                proc = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "video_downloader.cli",
                        "download",
                        *urls,
                        "-o",
                        str(out_dir),
                        "-j",
                        "3",
                        "-t",
                        "4",
                        "-d",
                        "3",
                        "--allow-loopback",
                        "--json",
                    ],
                    cwd=str(REPO_ROOT),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    msg=f"CLI failed: stdout={proc.stdout}\nstderr={proc.stderr}",
                )

                parsed = json.loads(proc.stdout)
                self.assertEqual(len(parsed["jobs"]), 3)
                self.assertEqual(parsed["stats"]["completed"], 3)
                self.assertEqual(parsed["stats"]["failed"], 0)

                for job in parsed["jobs"]:
                    self.assertEqual(job["status"], "completed")
                    file_path = Path(job["output_path"])
                    self.assertTrue(file_path.is_file())
                    self.assertTrue(file_path.resolve().is_relative_to(out_dir.resolve()))
                    url_path = "/" + job["url"].rsplit("/", 1)[-1]
                    expected_bytes = payloads[url_path]
                    self.assertEqual(file_path.stat().st_size, len(expected_bytes))
                    expected_sha = _sha256_bytes(expected_bytes)
                    self.assertEqual(job["sha256"], expected_sha)
                    self.assertEqual(_sha256_file(file_path), expected_sha)

                self.assertEqual([p for p in out_dir.iterdir() if ".part" in p.name], [])

                # Verify SSRF guard in CLI rejects loopback URL when --allow-loopback is omitted
                blocked_proc = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "video_downloader.cli",
                        "download",
                        urls[0],
                        "-o",
                        str(out_dir),
                        "--json",
                    ],
                    cwd=str(REPO_ROOT),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(blocked_proc.returncode, 1)
                blocked_json = json.loads(blocked_proc.stdout)
                self.assertIn("error", blocked_json)
                self.assertEqual(blocked_json["jobs"], [])
        finally:
            _stop_http_server(server, thread)


class TestWebDashboardEndToEnd(unittest.TestCase):
    """Verify Web Dashboard static assets, security headers, REST API, demo seed, and cancel."""

    def test_static_assets_security_headers_and_ui_telemetry_contract(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = DownloaderConfig(download_dir=Path(tmpdir), allow_loopback=True)
            server = create_web_server(
                config=cfg,
                host="127.0.0.1",
                port=0,
                enable_demo_streams=True,
            )
            port = server.actual_port
            srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
            srv_thread.start()
            try:
                for route, expected_ct_prefix in (
                    ("/", "text/html"),
                    ("/static/app.js", "application/javascript"),
                    ("/static/styles.css", "text/css"),
                ):
                    with self.subTest(route=route):
                        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                        conn.request("GET", route, headers={"Host": f"127.0.0.1:{port}"})
                        resp = conn.getresponse()
                        body = resp.read().decode("utf-8")
                        self.assertEqual(resp.status, 200)
                        self.assertTrue(
                            (resp.getheader("Content-Type") or "").startswith(expected_ct_prefix)
                        )
                        csp = resp.getheader("Content-Security-Policy") or ""
                        self.assertIn("default-src 'self'", csp)
                        self.assertEqual(resp.getheader("X-Frame-Options"), "DENY")
                        self.assertEqual(resp.getheader("X-Content-Type-Options"), "nosniff")
                        self.assertGreater(len(body), 100)
                        conn.close()

                        if route == "/static/app.js":
                            self.assertNotIn("innerHTML", body)
                            self.assertIn("active_per_domain", body)
                            self.assertIn('"running"', body)
            finally:
                server.shutdown()
                server.server_close()
                srv_thread.join(timeout=3)

    def test_demo_seed_5_platforms_completion_mp4_header_sha256_and_cancel(self) -> None:
        slow_release = threading.Event()
        slow_started = threading.Event()

        class SlowCancelStreamHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: object) -> None:
                pass

            def do_HEAD(self) -> None:
                self.send_response(200)
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Length", str(256 * 1024))
                self.end_headers()

            def do_GET(self) -> None:
                rng = self.headers.get("Range") or "bytes=0-262143"
                match = re.fullmatch(r"bytes=(\d+)-(\d+)", rng.strip())
                assert match is not None
                start, end = int(match.group(1)), int(match.group(2))
                seg_len = end - start + 1
                self.send_response(206)
                self.send_header("Content-Range", f"bytes {start}-{end}/262144")
                self.send_header("Content-Length", str(seg_len))
                self.end_headers()
                try:
                    self.wfile.write(b"Z" * min(32768, seg_len))
                    self.wfile.flush()
                    slow_started.set()
                    slow_release.wait(timeout=5.0)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return

        slow_server, slow_port, slow_thread = _start_http_server(SlowCancelStreamHandler)
        with tempfile.TemporaryDirectory() as tmpdir:
            base_dir = Path(tmpdir)
            cfg = DownloaderConfig(
                download_dir=base_dir,
                max_concurrent_jobs=4,
                max_threads_per_file=4,
                per_domain_limit=2,
                allow_loopback=True,
            )
            server = create_web_server(
                config=cfg,
                host="127.0.0.1",
                port=0,
                enable_demo_streams=True,
            )
            port = server.actual_port
            srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
            srv_thread.start()
            try:
                common_post_headers = {
                    "Host": f"127.0.0.1:{port}",
                    "Origin": f"http://127.0.0.1:{port}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                }

                # 1. Trigger POST /api/demo/seed
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                conn.request(
                    "POST",
                    "/api/demo/seed",
                    body=b"{}",
                    headers={**common_post_headers, "Content-Length": "2"},
                )
                seed_resp = conn.getresponse()
                seed_body = json.loads(seed_resp.read().decode("utf-8"))
                self.assertEqual(seed_resp.status, 201)
                seeded_jobs = seed_body["jobs"]
                self.assertEqual(len(seeded_jobs), 5)
                seeded_ids = {j["job_id"] for j in seeded_jobs}
                self.assertEqual(
                    {j["platform"] for j in seeded_jobs},
                    {"youtube", "vimeo", "tiktok", "twitter_x", "direct_media"},
                )

                # 2. Poll GET /api/jobs until all 5 demo jobs complete
                deadline = time.monotonic() + 20.0
                final_demo_jobs: list[dict] = []
                while time.monotonic() < deadline:
                    conn.request("GET", "/api/jobs", headers={"Host": f"127.0.0.1:{port}"})
                    poll_resp = conn.getresponse()
                    self.assertEqual(poll_resp.status, 200)
                    poll_data = json.loads(poll_resp.read().decode("utf-8"))
                    self.assertTrue(poll_data["demo_enabled"])
                    tracked = [j for j in poll_data["jobs"] if j["job_id"] in seeded_ids]
                    if len(tracked) == 5 and all(
                        j["status"] in ("completed", "failed", "cancelled") for j in tracked
                    ):
                        final_demo_jobs = tracked
                        break
                    time.sleep(0.1)

                self.assertEqual(len(final_demo_jobs), 5, "Demo jobs did not finish in time")
                for job in final_demo_jobs:
                    self.assertEqual(job["status"], "completed")
                    out_file = Path(job["output_path"])
                    self.assertTrue(out_file.is_file())
                    self.assertTrue(out_file.resolve().is_relative_to(base_dir.resolve()))

                    # Verify ISO BMFF MP4 header ('ftypisom') and exact SHA-256 against deterministic stream
                    data = out_file.read_bytes()
                    self.assertEqual(data[4:12], b"ftypisom")
                    platform = job["platform"]
                    expected_size = DEMO_STREAM_SIZES[platform]
                    self.assertEqual(len(data), expected_size)
                    slug = job["url"].rsplit("/", 1)[-1]
                    expected_stream = generate_demo_mp4_slice(
                        platform=platform,
                        filename=slug,
                        start=0,
                        end=expected_size - 1,
                        total_size=expected_size,
                    )
                    self.assertEqual(_sha256_bytes(data), _sha256_bytes(expected_stream))
                    self.assertEqual(job["sha256"], _sha256_bytes(data))

                # 2b. Verify POST /api/open-folder and POST /api/jobs/<id>/open-folder
                completed_job_id = final_demo_jobs[0]["job_id"]
                completed_out_path = final_demo_jobs[0]["output_path"]
                with patch("video_downloader.web.server.subprocess.Popen") as mock_popen:
                    conn.request(
                        "POST",
                        "/api/open-folder",
                        body=b"{}",
                        headers={**common_post_headers, "Content-Length": "2"},
                    )
                    open_dir_resp = conn.getresponse()
                    open_dir_data = json.loads(open_dir_resp.read().decode("utf-8"))
                    self.assertEqual(open_dir_resp.status, 200)
                    self.assertTrue(open_dir_data["opened"])
                    self.assertEqual(open_dir_data["directory"], str(base_dir.resolve()))
                    self.assertIsNone(open_dir_data["selected_file"])

                    conn.request(
                        "POST",
                        f"/api/jobs/{completed_job_id}/open-folder",
                        body=b"{}",
                        headers={**common_post_headers, "Content-Length": "2"},
                    )
                    open_job_resp = conn.getresponse()
                    open_job_data = json.loads(open_job_resp.read().decode("utf-8"))
                    self.assertEqual(open_job_resp.status, 200)
                    self.assertTrue(open_job_data["opened"])
                    self.assertEqual(
                        open_job_data["selected_file"],
                        str(Path(completed_out_path).resolve()),
                    )
                    self.assertEqual(mock_popen.call_count, 2)
                    for call in mock_popen.call_args_list:
                        self.assertFalse(call.kwargs.get("shell", True))

                with self.assertRaises(PathTraversalError):
                    open_in_file_manager(
                        target_path=base_dir.parent / "outside.mp4",
                        base_dir=base_dir,
                        select_file=True,
                    )

                # 3. Submit a slow job via POST /api/jobs and cancel it via POST /api/jobs/<id>/cancel
                job_req_bytes = json.dumps(
                    {
                        "url": f"http://127.0.0.1:{slow_port}/cancel-me.mp4",
                        "title": "Cancel Test Stream",
                        "threads": 2,
                    }
                ).encode("utf-8")
                conn.request(
                    "POST",
                    "/api/jobs",
                    body=job_req_bytes,
                    headers={
                        **common_post_headers,
                        "Content-Length": str(len(job_req_bytes)),
                    },
                )
                create_resp = conn.getresponse()
                create_data = json.loads(create_resp.read().decode("utf-8"))
                self.assertEqual(create_resp.status, 201)
                cancel_id = create_data["jobs"][0]["job_id"]

                self.assertTrue(slow_started.wait(timeout=5.0))
                conn.request(
                    "POST",
                    f"/api/jobs/{cancel_id}/cancel",
                    body=b"{}",
                    headers={**common_post_headers, "Content-Length": "2"},
                )
                cancel_resp = conn.getresponse()
                cancel_data = json.loads(cancel_resp.read().decode("utf-8"))
                self.assertEqual(cancel_resp.status, 200)
                self.assertTrue(cancel_data["cancelled"])
                slow_release.set()

                # Poll until job settles as cancelled
                cancelled_job = None
                cancel_deadline = time.monotonic() + 5.0
                while time.monotonic() < cancel_deadline:
                    conn.request("GET", "/api/jobs", headers={"Host": f"127.0.0.1:{port}"})
                    st_resp = conn.getresponse()
                    st_data = json.loads(st_resp.read().decode("utf-8"))
                    matches = [j for j in st_data["jobs"] if j["job_id"] == cancel_id]
                    if matches and matches[0]["status"] == "cancelled":
                        cancelled_job = matches[0]
                        break
                    time.sleep(0.05)

                self.assertIsNotNone(cancelled_job)
                assert cancelled_job is not None
                self.assertEqual(cancelled_job["status"], "cancelled")
                self.assertEqual([p for p in base_dir.iterdir() if ".part" in p.name], [])
                conn.close()
            finally:
                slow_release.set()
                server.shutdown()
                server.server_close()
                srv_thread.join(timeout=3)
                _stop_http_server(slow_server, slow_thread)


if __name__ == "__main__":
    unittest.main()
