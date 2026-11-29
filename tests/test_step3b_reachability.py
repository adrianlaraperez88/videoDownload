"""Permanent security and boundary regression tests for FINDING-1 through FINDING-10.

Run with:
    PYTHONPATH=src python -m unittest -v tests/test_step3b_reachability.py
"""

from __future__ import annotations

import ast
import concurrent.futures
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import tempfile
import threading
import tomllib
import unittest
from unittest.mock import patch
import urllib.request

from video_downloader.adapters.base import infer_filename_from_url
from video_downloader.adapters.ytdlp_adapter import YtDlpAdapter
from video_downloader.config import ConfigError, DownloaderConfig
from video_downloader.core.orchestrator import DownloadOrchestrator
from video_downloader.core.security import (
    SSRFError,
    SafeHTTPSConnection,
    SecurityError,
    _validate_single_ip,
    build_safe_opener,
    sanitize_filename,
    validate_url,
)
from video_downloader.core.segmented_downloader import (
    DownloadFailedError,
    SegmentedHttpDownloader,
    _validate_content_range,
)
from video_downloader.models import DownloadJob, JobStatus, PlatformType
from video_downloader.web.server import create_web_server


REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src" / "video_downloader"


def _start_http_server(handler_cls: type[BaseHTTPRequestHandler]) -> tuple[ThreadingHTTPServer, int, threading.Thread]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port, thread


class Step3BBoundaryRegressionTests(unittest.TestCase):
    """Boundary regression tests verifying all FINDING-1 through FINDING-10 fixes."""

    # ------------------------------------------------------------------
    # FINDING-1: DNS Rebinding / TOCTOU SSRF Blocked at Connect Time
    # ------------------------------------------------------------------
    def test_finding_1_dns_rebinding_toctou_ssrf_blocked(self) -> None:
        payload = b"MP4-REBIND-DATA-" * 64
        handler_hits = 0

        class LoopbackTargetHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:
                pass

            def do_HEAD(self) -> None:
                nonlocal handler_hits
                handler_hits += 1
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Accept-Ranges", "bytes")
                self.end_headers()

            def do_GET(self) -> None:
                nonlocal handler_hits
                handler_hits += 1
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        server, port, thread = _start_http_server(LoopbackTargetHandler)
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                config = DownloaderConfig(
                    download_dir=Path(tmpdir),
                    allow_loopback=False,
                    max_retries=0,
                )
                target_url = f"http://rebind.example:{port}/video.mp4"
                real_getaddrinfo = socket.getaddrinfo
                call_count = 0

                def rebinding_getaddrinfo(
                    host: object,
                    port_arg: object,
                    family: int = 0,
                    type: int = 0,
                    proto: int = 0,
                    flags: int = 0,
                ):
                    if host == "rebind.example":
                        nonlocal call_count
                        call_count += 1
                        ip = "93.184.216.34" if call_count == 1 else "127.0.0.1"
                        return [
                            (
                                socket.AF_INET,
                                socket.SOCK_STREAM,
                                socket.IPPROTO_TCP,
                                "",
                                (ip, int(port_arg)),
                            )
                        ]
                    return real_getaddrinfo(host, port_arg, family, type, proto, flags)

                # Part A: validate_url (call #1 -> public IP) then build_safe_opener (call #2 -> 127.0.0.1)
                with patch("socket.getaddrinfo", side_effect=rebinding_getaddrinfo):
                    validated = validate_url(target_url, allow_loopback=config.allow_loopback)
                    opener = build_safe_opener(allow_loopback=config.allow_loopback)
                    with self.assertRaises(SSRFError):
                        opener.open(urllib.request.Request(validated), timeout=3)
                self.assertEqual(call_count, 2)
                self.assertEqual(handler_hits, 0)

                # Part B: Full SegmentedHttpDownloader.download with allow_loopback=False
                call_count = 0
                job = DownloadJob(
                    job_id="rebind1",
                    url=target_url,
                    platform=PlatformType.DIRECT_MEDIA,
                )
                out_path = Path(tmpdir) / "rebind_out.mp4"
                with patch("socket.getaddrinfo", side_effect=rebinding_getaddrinfo):
                    with self.assertRaises(SSRFError):
                        SegmentedHttpDownloader(config).download(job, out_path)

                self.assertEqual(handler_hits, 0)
                self.assertEqual(job.status, JobStatus.FAILED)
                self.assertFalse(out_path.exists())

                # Part C: Verify allow_loopback=True still succeeds via SafeHTTPConnection
                allow_cfg = DownloaderConfig(
                    download_dir=Path(tmpdir),
                    allow_loopback=True,
                    max_retries=0,
                )
                ok_job = DownloadJob(
                    job_id="okloop",
                    url=f"http://127.0.0.1:{port}/video.mp4",
                    platform=PlatformType.DIRECT_MEDIA,
                )
                ok_out = Path(tmpdir) / "ok_out.mp4"
                result = SegmentedHttpDownloader(allow_cfg).download(ok_job, ok_out)
                self.assertEqual(result.read_bytes(), payload)

                # Part D: Verify SafeHTTPSConnection pins IP at connect time and wraps TLS with SNI host
                https_conn = SafeHTTPSConnection("secure.example", 443, allow_loopback=False)
                fake_sock = unittest.mock.MagicMock(spec=socket.socket)
                fake_tls_sock = unittest.mock.MagicMock()
                with (
                    patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", 443))]),
                    patch("socket.socket", return_value=fake_sock),
                    patch.object(https_conn._context, "wrap_socket", return_value=fake_tls_sock) as mock_wrap,
                ):
                    https_conn.connect()
                fake_sock.connect.assert_called_once_with(("93.184.216.34", 443))
                mock_wrap.assert_called_once_with(fake_sock, server_hostname="secure.example")
                self.assertIs(https_conn.sock, fake_tls_sock)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    # ------------------------------------------------------------------
    # FINDING-2: YtDlpAdapter Subprocess Hardening (--ignore-config & env)
    # ------------------------------------------------------------------
    def test_finding_2_ytdlp_ignore_config_and_sanitized_env_enforced(self) -> None:
        captured_cmds: list[list[str]] = []
        captured_envs: list[dict[str, str] | None] = []

        with tempfile.TemporaryDirectory() as tmpdir:
            config = DownloaderConfig(
                download_dir=Path(tmpdir),
                allow_loopback=False,
            )
            job = DownloadJob(
                job_id="ytdlp2",
                url="https://www.youtube.com/watch?v=dQw4w9WgXcQ",
                platform=PlatformType.YOUTUBE,
                title="sample_clip",
            )

            class FakeProc:
                def __init__(self, cmd: list[str]) -> None:
                    out_idx = cmd.index("-o") + 1
                    out_file = Path(cmd[out_idx])
                    out_file.parent.mkdir(parents=True, exist_ok=True)
                    out_file.write_bytes(b"FAKE_VIDEO_DATA")
                    self.stdout = iter(["[download] 100.0% of 15.00B at 1.00KiB/s ETA 00:00\n"])
                    self._rc = 0

                def poll(self) -> int:
                    return self._rc

                def wait(self, timeout: float | None = None) -> int:
                    return self._rc

            def fake_popen(cmd: list[str], **kwargs: object) -> FakeProc:
                captured_cmds.append(list(cmd))
                captured_envs.append(kwargs.get("env"))  # type: ignore[arg-type]
                return FakeProc(list(cmd))

            injected_proxies = {
                "HTTP_PROXY": "http://127.0.0.1:8888",
                "HTTPS_PROXY": "http://127.0.0.1:8888",
                "ALL_PROXY": "socks5://127.0.0.1:9050",
                "http_proxy": "http://127.0.0.1:8888",
                "https_proxy": "http://127.0.0.1:8888",
                "all_proxy": "socks5://127.0.0.1:9050",
            }
            with (
                patch.dict(os.environ, injected_proxies),
                patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]),
                patch("video_downloader.adapters.ytdlp_adapter._resolve_ytdlp_command", return_value=["yt-dlp"]),
                patch("video_downloader.adapters.ytdlp_adapter.subprocess.Popen", side_effect=fake_popen),
            ):
                result = YtDlpAdapter().download(job, config, threading.Event())

            self.assertTrue(result.exists())
            self.assertEqual(result.read_bytes(), b"FAKE_VIDEO_DATA")

        self.assertEqual(len(captured_cmds), 1)
        cmd = captured_cmds[0]
        self.assertIn("--ignore-config", cmd)
        self.assertIn("--no-exec", cmd)
        self.assertIn("--no-playlist", cmd)
        self.assertIn("--no-overwrites", cmd)
        self.assertIn("--", cmd)
        self.assertEqual(cmd[-1], "https://www.youtube.com/watch?v=dQw4w9WgXcQ")

        env = captured_envs[0]
        self.assertIsNotNone(env)
        assert env is not None
        self.assertEqual(env.get("PYTHONNOUSERSITE"), "1")
        for proxy_key in injected_proxies:
            self.assertNotIn(proxy_key, env)

    # ------------------------------------------------------------------
    # FINDING-3: Query Filename Disambiguation & Atomic Concurrent Reservation
    # ------------------------------------------------------------------
    def test_finding_3_ytdlp_concurrent_downloads_never_clobber(self) -> None:
        url1 = "https://www.youtube.com/watch?v=id1"
        url2 = "https://www.youtube.com/watch?v=id2"
        self.assertEqual(infer_filename_from_url(url1), "watch_id1.mp4")
        self.assertEqual(infer_filename_from_url(url2), "watch_id2.mp4")
        self.assertNotEqual(
            infer_filename_from_url("https://example.com/watch?foo=1"),
            infer_filename_from_url("https://example.com/watch?foo=2"),
        )

        # Force two concurrent jobs with the EXACT SAME title to test reservation & staging isolation
        with tempfile.TemporaryDirectory() as tmpdir:
            config = DownloaderConfig(download_dir=Path(tmpdir))
            barrier = threading.Barrier(2, timeout=5)
            observed_staging_paths: list[Path] = []
            observed_placeholders_exist: list[bool] = []
            lock = threading.Lock()

            class ConcurrentFakeProc:
                def __init__(self, cmd: list[str]) -> None:
                    staging_file = Path(cmd[cmd.index("-o") + 1])
                    target_url = cmd[-1]
                    # Derive reserved output_path by stripping ".<job_id>.ytdlp.part" before extension
                    reserved_name = re.sub(
                        r"\.[^.]+\.ytdlp\.part(?=\.[^.]+$)", "", staging_file.name
                    )
                    reserved_path = staging_file.parent / reserved_name
                    with lock:
                        observed_staging_paths.append(staging_file)
                        observed_placeholders_exist.append(
                            reserved_path.exists() and reserved_path.stat().st_size == 0
                        )
                    barrier.wait()
                    payload = b"VIDEO-1" if "id1" in target_url else b"VIDEO-2"
                    if "id2" in target_url:
                        threading.Event().wait(0.05)
                    staging_file.write_bytes(payload)
                    self.stdout = iter(["[download] 100.0% of 7.00B\n"])

                def poll(self) -> int:
                    return 0

                def wait(self, timeout: float | None = None) -> int:
                    return 0

            job1 = DownloadJob(job_id="j_id1", url=url1, platform=PlatformType.YOUTUBE, title="shared_title")
            job2 = DownloadJob(job_id="j_id2", url=url2, platform=PlatformType.YOUTUBE, title="shared_title")

            with (
                patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]),
                patch("video_downloader.adapters.ytdlp_adapter._resolve_ytdlp_command", return_value=["yt-dlp"]),
                patch("video_downloader.adapters.ytdlp_adapter.subprocess.Popen", side_effect=lambda cmd, **kw: ConcurrentFakeProc(cmd)),
            ):
                adapter = YtDlpAdapter()
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    f1 = pool.submit(adapter.download, job1, config, threading.Event())
                    f2 = pool.submit(adapter.download, job2, config, threading.Event())
                    p1 = f1.result(timeout=5)
                    p2 = f2.result(timeout=5)

            self.assertEqual(observed_placeholders_exist, [True, True])
            self.assertEqual(len(observed_staging_paths), 2)
            self.assertTrue(all(p.suffix == ".mp4" for p in observed_staging_paths))
            self.assertNotEqual(observed_staging_paths[0], observed_staging_paths[1])
            self.assertNotEqual(p1, p2)
            self.assertEqual(p1.read_bytes(), b"VIDEO-1")
            self.assertEqual(p2.read_bytes(), b"VIDEO-2")
            self.assertEqual(sorted(p.name for p in Path(tmpdir).iterdir()), ["shared_title.mp4", "shared_title_1.mp4"])

    # ------------------------------------------------------------------
    # FINDING-4: yt-dlp Output Template % Stripped & Escaped
    # ------------------------------------------------------------------
    def test_finding_4_ytdlp_output_template_percent_stripped_and_escaped(self) -> None:
        raw_title = "clip %(id)s 50% off"
        self.assertEqual(sanitize_filename(raw_title), "clip (id)s 50 off.mp4")
        self.assertEqual(
            infer_filename_from_url("https://www.youtube.com/watch?v=abc", title=raw_title),
            "clip (id)s 50 off.mp4",
        )

        captured_o_args: list[str] = []
        with tempfile.TemporaryDirectory() as tmpdir:
            pct_dir = Path(tmpdir) / "100%safe"
            config = DownloaderConfig(download_dir=pct_dir)
            job = DownloadJob(
                job_id="j4",
                url="https://www.youtube.com/watch?v=abc",
                platform=PlatformType.YOUTUBE,
                title=raw_title,
            )

            class NonExpandingFakeProc:
                def __init__(self, cmd: list[str]) -> None:
                    o_val = cmd[cmd.index("-o") + 1]
                    captured_o_args.append(o_val)
                    # Simulate yt-dlp unescaping "%%" -> "%" in literal -o path
                    Path(o_val.replace("%%", "%")).write_bytes(b"SAFE_MP4")
                    self.stdout = iter(["[download] 100.0% of 8.00B\n"])

                def poll(self) -> int:
                    return 0

                def wait(self, timeout: float | None = None) -> int:
                    return 0

            with (
                patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]),
                patch("video_downloader.adapters.ytdlp_adapter._resolve_ytdlp_command", return_value=["yt-dlp"]),
                patch("video_downloader.adapters.ytdlp_adapter.subprocess.Popen", side_effect=lambda cmd, **kw: NonExpandingFakeProc(cmd)),
            ):
                result = YtDlpAdapter().download(job, config, threading.Event())

            self.assertEqual(result.name, "clip (id)s 50 off.mp4")
            self.assertEqual(result.read_bytes(), b"SAFE_MP4")
            self.assertNotIn("%(id)s", captured_o_args[0])
            self.assertIn("100%%safe", captured_o_args[0])

    # ------------------------------------------------------------------
    # FINDING-5: Web Server CSRF Origin / Sec-Fetch-Site / Content-Type & Host Checks
    # ------------------------------------------------------------------
    def test_finding_5_csrf_origin_content_type_and_host_validation_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            config = DownloaderConfig(download_dir=Path(tmpdir), allow_loopback=True)
            server = create_web_server(
                config=config,
                host="127.0.0.1",
                port=0,
                enable_demo_streams=True,
            )
            port = server.actual_port
            srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
            srv_thread.start()
            try:
                # (a) Cross-origin simple POST with text/plain -> 415 Unsupported Media Type
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request(
                    "POST",
                    "/api/demo/seed",
                    body=b"",
                    headers={
                        "Host": f"127.0.0.1:{port}",
                        "Origin": "https://evil.example",
                        "Content-Type": "text/plain",
                        "Content-Length": "0",
                    },
                )
                resp_seed = conn.getresponse()
                _ = resp_seed.read()
                self.assertEqual(resp_seed.status, 415)
                conn.close()

                # (a2) Cross-origin POST with application/json -> 403 Forbidden
                body_bytes = json.dumps(
                    {"url": f"http://127.0.0.1:{port}/demo-stream/youtube/csrf-test.mp4"}
                ).encode("utf-8")
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request(
                    "POST",
                    "/api/jobs",
                    body=body_bytes,
                    headers={
                        "Host": f"127.0.0.1:{port}",
                        "Origin": "https://evil.example",
                        "Content-Type": "application/json",
                        "Content-Length": str(len(body_bytes)),
                    },
                )
                resp_origin = conn.getresponse()
                _ = resp_origin.read()
                self.assertEqual(resp_origin.status, 403)
                conn.close()

                # (a3) Sec-Fetch-Site: cross-site -> 403 Forbidden
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request(
                    "POST",
                    "/api/jobs",
                    body=body_bytes,
                    headers={
                        "Host": f"127.0.0.1:{port}",
                        "Sec-Fetch-Site": "cross-site",
                        "Content-Type": "application/json",
                        "Content-Length": str(len(body_bytes)),
                    },
                )
                resp_sfs = conn.getresponse()
                _ = resp_sfs.read()
                self.assertEqual(resp_sfs.status, 403)
                conn.close()
                self.assertEqual(len(server.orchestrator.list_jobs()), 0)

                # (b) Arbitrary Host header rejected with 403 Forbidden (GET and HEAD)
                for method in ("GET", "HEAD"):
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    conn.request(method, "/api/jobs", headers={"Host": "attacker.example:8765"})
                    resp_host = conn.getresponse()
                    _ = resp_host.read()
                    self.assertEqual(resp_host.status, 403)
                    conn.close()

                # (c) Legitimate local POST with Origin + Content-Type: application/json succeeds
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request(
                    "POST",
                    "/api/demo/seed",
                    body=b"{}",
                    headers={
                        "Host": f"127.0.0.1:{port}",
                        "Origin": f"http://127.0.0.1:{port}",
                        "Sec-Fetch-Site": "same-origin",
                        "Content-Type": "application/json",
                        "Content-Length": "2",
                    },
                )
                resp_ok = conn.getresponse()
                seed_data = json.loads(resp_ok.read().decode("utf-8"))
                self.assertEqual(resp_ok.status, 201)
                self.assertEqual(len(seed_data.get("jobs", [])), 5)

                # Cancel via HTTP POST with JSON body "{}" over the SAME keep-alive connection
                first_job_id = seed_data["jobs"][0]["job_id"]
                conn.request(
                    "POST",
                    f"/api/jobs/{first_job_id}/cancel",
                    body=b"{}",
                    headers={
                        "Host": f"127.0.0.1:{port}",
                        "Origin": f"http://127.0.0.1:{port}",
                        "Sec-Fetch-Site": "same-origin",
                        "Content-Type": "application/json",
                        "Content-Length": "2",
                    },
                )
                resp_cancel = conn.getresponse()
                self.assertEqual(resp_cancel.status, 200)
                _ = resp_cancel.read()

                # Follow-up GET on the same keep-alive socket must still succeed cleanly
                conn.request("GET", "/api/jobs", headers={"Host": f"127.0.0.1:{port}"})
                resp_after = conn.getresponse()
                self.assertEqual(resp_after.status, 200)
                _ = resp_after.read()

                for j in seed_data["jobs"]:
                    server.orchestrator.cancel_job(j["job_id"])
                conn.close()
            finally:
                server.shutdown()
                server.server_close()
                srv_thread.join(timeout=2)

        app_js = (SRC_ROOT / "web" / "static" / "app.js").read_text(encoding="utf-8")
        self.assertGreaterEqual(app_js.count('"Content-Type": "application/json"'), 3)

    # ------------------------------------------------------------------
    # FINDING-6: HTTP/1.1 Keep-Alive Connection Closed on 413 & Socket Timeout Set
    # ------------------------------------------------------------------
    def test_finding_6_keepalive_413_closes_connection_and_socket_timeout_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            config = DownloaderConfig(download_dir=Path(tmpdir))
            server = create_web_server(
                config=config,
                host="127.0.0.1",
                port=0,
                enable_demo_streams=False,
            )
            port = server.actual_port

            observed_timeouts: list[float | None] = []
            orig_handler_cls = server.RequestHandlerClass
            orig_do_get = orig_handler_cls.do_GET

            def spying_do_get(handler_self) -> None:
                observed_timeouts.append(handler_self.request.gettimeout())
                orig_do_get(handler_self)

            srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
            srv_thread.start()
            try:
                # Part A: HTTP/1.1 413 closes socket immediately and never parses smuggled GET
                with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                    smuggled = b"GET /api/jobs HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
                    declared_len = 70000
                    body = smuggled + (b"A" * (declared_len - len(smuggled)))
                    raw_req = (
                        f"POST /api/jobs HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\n"
                        f"Content-Type: application/json\r\n"
                        f"Content-Length: {declared_len}\r\n"
                        f"\r\n"
                    ).encode("ascii") + body
                    sock.sendall(raw_req)

                    chunks: list[bytes] = []
                    while True:
                        try:
                            data = sock.recv(4096)
                        except ConnectionResetError:
                            break
                        if not data:
                            break
                        chunks.append(data)
                    raw_responses = b"".join(chunks).decode("utf-8", errors="replace")

                self.assertIn("HTTP/1.1 413 Request Entity Too Large", raw_responses)
                self.assertNotIn("HTTP/1.1 200 OK", raw_responses)
                first_headers = raw_responses.split("\r\n\r\n", 1)[0].lower()
                self.assertIn("connection: close", first_headers)

                # Part B: Verify request socket timeout is 15.0 seconds
                self.assertEqual(orig_handler_cls.timeout, 15.0)
                with patch.object(orig_handler_cls, "do_GET", spying_do_get):
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    conn.request("GET", "/api/jobs", headers={"Host": f"127.0.0.1:{port}"})
                    resp = conn.getresponse()
                    _ = resp.read()
                    self.assertEqual(resp.status, 200)
                    conn.close()
                self.assertEqual(observed_timeouts, [15.0])
            finally:
                server.shutdown()
                server.server_close()
                srv_thread.join(timeout=2)

    # ------------------------------------------------------------------
    # FINDING-7: Strict Content-Range Header Validation on HTTP 206
    # ------------------------------------------------------------------
    def test_finding_7_missing_content_range_on_206_rejected(self) -> None:
        with self.assertRaises(DownloadFailedError):
            _validate_content_range(None, 100, 199)
        with self.assertRaises(DownloadFailedError):
            _validate_content_range("", 100, 199)

        seg_size = 8192
        total_size = seg_size * 2

        class Bad206Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:
                pass

            def do_HEAD(self) -> None:
                self.send_response(200)
                self.send_header("Content-Length", str(total_size))
                self.send_header("Accept-Ranges", "bytes")
                self.end_headers()

            def do_GET(self) -> None:
                self.send_response(206)
                self.send_header("Content-Length", str(seg_size))
                self.end_headers()
                self.wfile.write(b"A" * seg_size)

        server, port, thread = _start_http_server(Bad206Handler)
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                config = DownloaderConfig(
                    download_dir=Path(tmpdir),
                    allow_loopback=True,
                    chunk_size_bytes=4096,
                    max_threads_per_file=2,
                    max_retries=0,
                )
                job = DownloadJob(
                    job_id="bad206",
                    url=f"http://127.0.0.1:{port}/video.mp4",
                    platform=PlatformType.DIRECT_MEDIA,
                    threads_allocated=2,
                )
                out_path = Path(tmpdir) / "bad206.mp4"
                with self.assertRaises(DownloadFailedError):
                    SegmentedHttpDownloader(config).download(job, out_path)
                self.assertEqual(job.status, JobStatus.FAILED)
                self.assertFalse(out_path.exists())
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    # ------------------------------------------------------------------
    # FINDING-8: IPv6 Transition / Embedded / Non-Global Address Filtering
    # ------------------------------------------------------------------
    def test_finding_8_all_transition_and_non_global_ips_blocked_in_validate_single_ip(self) -> None:
        blocked_vectors = [
            "64:ff9b::169.254.169.254",
            "64:ff9b::93.184.216.34",
            "64:ff9b:1::10.0.0.1",
            "2002:7f00:0001::",
            "2002:5db8:d822::",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "198.18.0.1",
            "::ffff:100.64.0.1",
            "::ffff:127.0.0.1",
            "fec0::1",
            "192.88.99.1",
            "100.64.0.1",
        ]
        for addr in blocked_vectors:
            with self.subTest(blocked_addr=addr):
                with self.assertRaises(SSRFError):
                    _validate_single_ip(ipaddress.ip_address(addr), allow_loopback=False)

        for public_addr in ("93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"):
            _validate_single_ip(ipaddress.ip_address(public_addr), allow_loopback=False)

        _validate_single_ip(ipaddress.ip_address("127.0.0.1"), allow_loopback=True)
        _validate_single_ip(ipaddress.ip_address("::1"), allow_loopback=True)

    # ------------------------------------------------------------------
    # FINDING-9: pyproject.toml Zero-Dep Core, Optional yt-dlp, & README.md
    # ------------------------------------------------------------------
    def test_finding_9_pyproject_zero_core_deps_optional_ytdlp_and_readme_present(self) -> None:
        readme_path = REPO_ROOT / "README.md"
        self.assertTrue(readme_path.is_file())
        self.assertGreater(readme_path.stat().st_size, 200)

        pyproject_data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        project = pyproject_data["project"]

        self.assertEqual(project["readme"], "README.md")
        self.assertEqual(project["dependencies"], [])
        self.assertEqual(
            project["optional-dependencies"]["extractors"],
            ["yt-dlp>=2025.07.21"],
        )

        imported_roots: set[str] = set()
        for py_file in SRC_ROOT.rglob("*.py"):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imported_roots.add(alias.name.split(".", 1)[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported_roots.add(node.module.split(".", 1)[0])

        for unused_dep in ("rich", "textual", "requests"):
            self.assertNotIn(unused_dep, imported_roots)

    # ------------------------------------------------------------------
    # FINDING-10: Bool Config Rejection, Bracket Cleanup, UTF-8 Bound, Atomic Batch
    # ------------------------------------------------------------------
    def test_finding_10_input_validation_glob_brackets_utf8_and_atomic_batch(self) -> None:
        # (a) Bool rejected for all int and float fields in DownloaderConfig
        bool_fields = (
            "max_concurrent_jobs",
            "max_threads_per_file",
            "per_domain_limit",
            "max_file_size_bytes",
            "chunk_size_bytes",
            "connect_timeout_sec",
            "read_timeout_sec",
            "max_retries",
        )
        for field_name in bool_fields:
            with self.subTest(bool_field=field_name):
                with self.assertRaises(ConfigError):
                    DownloaderConfig(**{field_name: True})

        # (b) Bracket filename cleanup deletes only matching prefix, never unrelated files
        bracket_name = sanitize_filename("[4K] video.mp4")
        self.assertEqual(bracket_name, "[4K] video.mp4")
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            out_path = base / bracket_name
            own_leftover = base / "[4K] video.mp4.part.extra"
            unrelated_file = base / "4 video.mp4.part"
            own_leftover.write_bytes(b"own-partial")
            unrelated_file.write_bytes(b"unrelated-partial")

            cfg = DownloaderConfig(download_dir=base, allow_loopback=False)
            job = DownloadJob(
                job_id="glob10",
                url="ftp://invalid-scheme.example/video.mp4",
                platform=PlatformType.DIRECT_MEDIA,
            )
            with self.assertRaises(SecurityError):
                SegmentedHttpDownloader(cfg).download(job, out_path)

            self.assertFalse(own_leftover.exists())
            self.assertTrue(unrelated_file.exists())

        # (c) 120 4-byte UTF-8 chars truncated safely to <= 180 stem bytes + ext (<= 255 bytes)
        emoji_name = sanitize_filename(("🎬" * 120) + ".mp4")
        self.assertLessEqual(len(emoji_name.encode("utf-8")), 255)
        self.assertEqual(len(emoji_name.encode("utf-8")), 184)

        # (d) submit_batch is atomic: zero jobs queued when later item fails validation
        with tempfile.TemporaryDirectory() as tmpdir:
            orch = DownloadOrchestrator(DownloaderConfig(download_dir=Path(tmpdir)))
            try:
                with patch(
                    "socket.getaddrinfo",
                    return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
                ):
                    with self.assertRaises(SecurityError):
                        orch.submit_batch(
                            [
                                {"url": "https://example.com/valid1.mp4"},
                                {"url": "ftp://invalid.example/bad.mp4"},
                            ]
                        )
                    self.assertEqual(len(orch.list_jobs()), 0)

                    # (e) cancel_job returns False when job is already CANCELLED
                    with patch.object(
                        orch,
                        "_execute_job",
                        side_effect=lambda jid: threading.Event().wait(0.2),
                    ):
                        valid_job = orch.submit_job("https://example.com/valid1.mp4")
                        with valid_job._lock:
                            valid_job.status = JobStatus.CANCELLED
                        self.assertFalse(orch.cancel_job(valid_job.job_id))
            finally:
                orch.shutdown(wait=False)


if __name__ == "__main__":
    unittest.main()
