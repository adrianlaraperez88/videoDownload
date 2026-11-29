"""Permanent regression tests for FINDING-11, FINDING-12, and FINDING-13.

Run with:
    PYTHONPATH=src python -m unittest -v tests/test_step3b_residual_reachability.py
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import inspect
import io
import json
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from unittest.mock import MagicMock, patch

from video_downloader.adapters.ytdlp_adapter import YtDlpAdapter
from video_downloader.config import DownloaderConfig
from video_downloader.core.orchestrator import DownloadOrchestrator
from video_downloader.core.security import (
    SSRFError,
    SafeHTTPHandler,
    SafeHTTPSHandler,
    SecurityError,
    build_safe_opener,
)
from video_downloader.models import DownloadJob, PlatformType
from video_downloader.web.server import create_web_server


class Step3BResidualRegressionTests(unittest.TestCase):
    """Regression suite verifying remediation of FINDING-11, FINDING-12, and FINDING-13."""

    # ------------------------------------------------------------------
    # FINDING-11: SafeHTTPSHandler debuglevel=0 explicit default parity
    # ------------------------------------------------------------------
    def test_finding_11_safe_https_handler_debuglevel_consistent(self) -> None:
        http_sig = inspect.signature(SafeHTTPHandler.__init__)
        https_sig = inspect.signature(SafeHTTPSHandler.__init__)
        self.assertEqual(http_sig.parameters["debuglevel"].default, 0)
        self.assertEqual(https_sig.parameters["debuglevel"].default, 0)

        handler = SafeHTTPSHandler(allow_loopback=False)
        self.assertEqual(handler._debuglevel, 0)

        opener = build_safe_opener(allow_loopback=False)
        fake_sock = MagicMock()
        fake_wrapped_sock = MagicMock()
        fake_wrapped_sock.makefile.return_value = io.BytesIO(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
        )

        with (
            patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]),
            patch("socket.socket", return_value=fake_sock),
            patch("ssl.SSLContext.wrap_socket", return_value=fake_wrapped_sock),
        ):
            with opener.open("https://93.184.216.34/video.mp4", timeout=2) as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.read(), b"hello")

    # ------------------------------------------------------------------
    # FINDING-12: platform_override validation, pre-flight SSRF redirect guard, --ies & staging suffix
    # ------------------------------------------------------------------
    def test_finding_12_platform_override_ssrf_redirect_and_ies_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            config = DownloaderConfig(download_dir=Path(tmpdir), allow_loopback=False)
            orch = DownloadOrchestrator(config=config)
            try:
                real_getaddrinfo = socket.getaddrinfo

                def selective_getaddrinfo(
                    host: object,
                    port_arg: object,
                    family: int = 0,
                    type: int = 0,
                    proto: int = 0,
                    flags: int = 0,
                ):
                    if host in ("www.youtube.com", "93.184.216.34"):
                        return [
                            (
                                socket.AF_INET,
                                socket.SOCK_STREAM,
                                socket.IPPROTO_TCP,
                                "",
                                ("93.184.216.34", int(port_arg)),
                            )
                        ]
                    return real_getaddrinfo(host, port_arg, family, type, proto, flags)

                with patch("socket.getaddrinfo", side_effect=selective_getaddrinfo):
                    # (a) Spoofed platform_override on non-YouTube host rejected
                    with self.assertRaises(SecurityError):
                        orch.submit_job("https://93.184.216.34/page", platform_override="youtube")
                    self.assertEqual(len(orch.list_jobs()), 0)

                    # (b) Forged DownloadJob passed directly to YtDlpAdapter rejected
                    forged_job = DownloadJob(
                        job_id="forged12",
                        url="https://93.184.216.34/page",
                        platform=PlatformType.YOUTUBE,
                    )
                    with patch("video_downloader.adapters.ytdlp_adapter.subprocess.Popen") as mock_popen:
                        with self.assertRaises(SecurityError):
                            YtDlpAdapter().download(forged_job, config, threading.Event())
                        mock_popen.assert_not_called()

                    # (c) Legitimate YouTube URL redirecting to 127.0.0.1 blocked at pre-flight
                    class RedirectToLoopbackHandler(BaseHTTPRequestHandler):
                        protocol_version = "HTTP/1.1"

                        def log_message(self, format: str, *args: object) -> None:
                            pass

                        def do_HEAD(self) -> None:
                            self.send_response(302)
                            self.send_header("Location", "http://127.0.0.1:9/internal-secret")
                            self.send_header("Content-Length", "0")
                            self.end_headers()

                    redir_server = ThreadingHTTPServer(("127.0.0.1", 0), RedirectToLoopbackHandler)
                    redir_port = int(redir_server.server_address[1])
                    redir_thread = threading.Thread(target=redir_server.serve_forever, daemon=True)
                    redir_thread.start()
                    try:
                        # Local server speaks plain HTTP on 127.0.0.1; simulate YouTube hostname
                        # initially resolving public during validate_url, then hitting local redirector
                        # via a real socket to redir_port while redirect target 127.0.0.1:9 is blocked.
                        yt_job = DownloadJob(
                            job_id="redir12",
                            url=f"http://www.youtube.com:{redir_port}/watch?v=abc123",
                            platform=PlatformType.YOUTUBE,
                        )
                        real_socket_cls = socket.socket

                        class LocalRedirectSocket(real_socket_cls):  # type: ignore[misc]
                            def connect(self, address):  # type: ignore[override]
                                host, port = address[0], address[1]
                                if host == "93.184.216.34" and port == redir_port:
                                    return super().connect(("127.0.0.1", redir_port))
                                return super().connect(address)

                        with (
                            patch("socket.socket", LocalRedirectSocket),
                            patch("video_downloader.adapters.ytdlp_adapter.subprocess.Popen") as mock_popen,
                        ):
                            with self.assertRaises(SSRFError):
                                YtDlpAdapter().download(yt_job, config, threading.Event())
                            mock_popen.assert_not_called()
                    finally:
                        redir_server.shutdown()
                        redir_server.server_close()
                        redir_thread.join(timeout=2)

                    # (d) Authorized YouTube job uses --ies default,-generic and keeps .mp4 suffix on staging
                    captured_cmds: list[list[str]] = []

                    class FakeProc:
                        def __init__(self, cmd: list[str]) -> None:
                            captured_cmds.append(list(cmd))
                            staging = Path(cmd[cmd.index("-o") + 1])
                            staging.parent.mkdir(parents=True, exist_ok=True)
                            staging.write_bytes(b"VALID_YT_DATA")
                            self.stdout = iter(["[download] 100.0% of 13.00B\n"])

                        def poll(self) -> int:
                            return 0

                        def wait(self, timeout: float | None = None) -> int:
                            return 0

                    with (
                        patch("video_downloader.adapters.ytdlp_adapter._resolve_ytdlp_command", return_value=["yt-dlp"]),
                        patch("video_downloader.adapters.ytdlp_adapter.subprocess.Popen", side_effect=lambda cmd, **kw: FakeProc(cmd)),
                    ):
                        ok_job = orch.submit_job("https://www.youtube.com/watch?v=good123", platform_override="youtube")
                        results = orch.wait_all(timeout=5)

                    self.assertEqual(results[0]["status"], "completed")
                    cmd = captured_cmds[0]
                    self.assertIn("--ies", cmd)
                    ies_idx = cmd.index("--ies")
                    self.assertEqual(cmd[ies_idx + 1], "default,-generic")
                    o_arg = cmd[cmd.index("-o") + 1]
                    self.assertTrue(o_arg.endswith(f".{ok_job.job_id}.ytdlp.part.mp4"))

                    # (e) DIRECT_MEDIA override remains allowed
                    with patch.object(orch, "_execute_job", return_value=None):
                        dm_job = orch.submit_job("https://93.184.216.34/page", platform_override="direct_media")
                        self.assertEqual(dm_job.platform, PlatformType.DIRECT_MEDIA)
            finally:
                orch.shutdown(wait=True)

    # ------------------------------------------------------------------
    # FINDING-13: Reject Transfer-Encoding, Duplicate/Malformed Content-Length & Close Connection
    # ------------------------------------------------------------------
    def test_finding_13_chunked_te_and_duplicate_content_length_rejected(self) -> None:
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
                smuggled_get = "GET /api/jobs HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
                job_payload = json.dumps(
                    {"url": f"http://127.0.0.1:{port}/demo-stream/youtube/te-cl.mp4"}
                )

                raw_attack_requests = [
                    # Part A: Transfer-Encoding: chunked without Content-Length
                    (
                        f"POST /api/demo/seed HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\n"
                        f"Content-Type: application/json\r\n"
                        f"Transfer-Encoding: chunked\r\n"
                        f"\r\n"
                        f"{smuggled_get}"
                    ),
                    # Part B: Duplicate Content-Length headers
                    (
                        f"POST /api/demo/seed HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\n"
                        f"Content-Type: application/json\r\n"
                        f"Content-Length: 2\r\n"
                        f"Content-Length: {2 + len(smuggled_get)}\r\n"
                        f"\r\n"
                        f"{{}}{smuggled_get}"
                    ),
                    # Part C: Transfer-Encoding + Content-Length (CL.TE)
                    (
                        f"POST /api/jobs HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\n"
                        f"Content-Type: application/json\r\n"
                        f"Transfer-Encoding: chunked\r\n"
                        f"Content-Length: {len(job_payload)}\r\n"
                        f"\r\n"
                        f"{job_payload}"
                        f"{smuggled_get}"
                    ),
                    # Part D: Non-standard Content-Length (+2 and 1_0) and GET with Transfer-Encoding
                    (
                        f"POST /api/demo/seed HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\n"
                        f"Content-Type: application/json\r\n"
                        f"Content-Length: +2\r\n"
                        f"\r\n"
                        f"{{}}{smuggled_get}"
                    ),
                    (
                        f"POST /api/demo/seed HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\n"
                        f"Content-Type: application/json\r\n"
                        f"Content-Length: 1_0\r\n"
                        f"\r\n"
                        f"{{}}{smuggled_get}"
                    ),
                    (
                        f"GET /api/jobs HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\n"
                        f"Transfer-Encoding: chunked\r\n"
                        f"\r\n"
                        f"{smuggled_get}"
                    ),
                ]

                for idx, raw_str in enumerate(raw_attack_requests):
                    with self.subTest(attack_case=idx):
                        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                            sock.sendall(raw_str.encode("ascii"))
                            chunks: list[bytes] = []
                            while True:
                                try:
                                    data = sock.recv(4096)
                                except ConnectionResetError:
                                    break
                                if not data:
                                    break
                                chunks.append(data)
                            raw_resp = b"".join(chunks).decode("utf-8", errors="replace")

                        self.assertIn("HTTP/1.1 400 Bad Request", raw_resp)
                        self.assertNotIn("HTTP/1.1 201 Created", raw_resp)
                        self.assertNotIn("HTTP/1.1 200 OK", raw_resp)
                        first_headers = raw_resp.split("\r\n\r\n", 1)[0].lower()
                        self.assertIn("connection: close", first_headers)

                self.assertEqual(len(server.orchestrator.list_jobs()), 0)
            finally:
                for job in server.orchestrator.list_jobs():
                    server.orchestrator.cancel_job(job["job_id"])
                server.shutdown()
                server.server_close()
                srv_thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
