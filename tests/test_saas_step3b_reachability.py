"""Permanent security boundary regression tests for Step 3B SaaS findings (FINDING-1..10).

Run with:
    PYTHONPATH=src python -m unittest -v tests/test_saas_step3b_reachability.py
"""

from __future__ import annotations

import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from unittest.mock import MagicMock, patch

from video_downloader import cli
from video_downloader.config import DownloaderConfig
from video_downloader.core.security import is_allowed_demo_stream_url
from video_downloader.saas import (
    AuthenticationError,
    SaasDatabase,
    SaasService,
    ValkeyCache,
    ValkeyConnectionError,
    ValkeyProtocolError,
    encode_resp_command,
    read_resp_reply,
    resolve_database_url_from_env,
    resolve_valkey_url_from_env,
)
from video_downloader.saas.db import _redact_database_url
from video_downloader.saas.valkey_client import _redact_url
from video_downloader.web.server import (
    VideoDownloaderWebServer,
    create_web_server,
    open_in_file_manager,
)


REPO_ROOT = Path(__file__).resolve().parent.parent


def _http_req(
    port: int,
    method: str,
    path: str,
    body: dict | None = None,
    *,
    token: str | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers: dict[str, str] = {"Host": f"127.0.0.1:{port}"}
    raw_body: bytes | None = None
    if body is not None:
        raw_body = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(raw_body))
        headers["Origin"] = f"http://127.0.0.1:{port}"
        headers["Sec-Fetch-Site"] = "same-origin"
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    conn.request(method, path, body=raw_body, headers=headers)
    resp = conn.getresponse()
    data = resp.read()
    resp_headers = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, resp_headers, data


class _ReconnectingMockValkeyServer:
    """Minimal RESP2 TCP mock server whose underlying store persists across server restarts."""

    def __init__(self, store: dict[str, str] | None = None) -> None:
        self.store: dict[str, str] = store if store is not None else {}
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(8)
        self.port = int(self._sock.getsockname()[1])
        self._conns: list[socket.socket] = []
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self) -> None:
        self._sock.settimeout(0.1)
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with self._lock:
                self._conns.append(conn)
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _handle_conn(self, conn: socket.socket) -> None:
        rf = conn.makefile("rb")
        try:
            while not self._stop.is_set():
                try:
                    frame = read_resp_reply(rf)
                except Exception:
                    break
                if not isinstance(frame, list) or not frame:
                    break
                parts = [
                    p.decode("utf-8", errors="replace") if isinstance(p, bytes) else str(p)
                    for p in frame
                ]
                cmd = parts[0].upper()
                if cmd == "PING":
                    conn.sendall(b"+PONG\r\n")
                elif cmd == "SET":
                    with self._lock:
                        self.store[parts[1]] = parts[2]
                    conn.sendall(b"+OK\r\n")
                elif cmd == "GET":
                    with self._lock:
                        val = self.store.get(parts[1])
                    if val is None:
                        conn.sendall(b"$-1\r\n")
                    else:
                        raw = val.encode("utf-8")
                        conn.sendall(f"${len(raw)}\r\n".encode("ascii") + raw + b"\r\n")
                elif cmd == "DEL":
                    with self._lock:
                        cnt = sum(1 for k in parts[1:] if self.store.pop(k, None) is not None)
                    conn.sendall(f":{cnt}\r\n".encode("ascii"))
                elif cmd == "SCAN":
                    pattern = "*"
                    if "MATCH" in parts:
                        idx = parts.index("MATCH")
                        if idx + 1 < len(parts):
                            pattern = parts[idx + 1]
                    prefix = (pattern[:-1] if pattern.endswith("*") else pattern).replace("\\", "")
                    with self._lock:
                        keys = [k for k in self.store if k.startswith(prefix)]
                    chunks = [b"*2\r\n$1\r\n0\r\n", f"*{len(keys)}\r\n".encode("ascii")]
                    for k in keys:
                        kb = k.encode("utf-8")
                        chunks.append(f"${len(kb)}\r\n".encode("ascii") + kb + b"\r\n")
                    conn.sendall(b"".join(chunks))
                elif cmd == "INCR":
                    with self._lock:
                        nxt = int(self.store.get(parts[1], "0")) + 1
                        self.store[parts[1]] = str(nxt)
                    conn.sendall(f":{nxt}\r\n".encode("ascii"))
                elif cmd in ("EXPIRE", "TTL"):
                    conn.sendall(b":1\r\n")
                else:
                    conn.sendall(b"-ERR unknown\r\n")
        finally:
            rf.close()
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        with self._lock:
            for c in self._conns:
                try:
                    c.close()
                except OSError:
                    pass
        self._thread.join(timeout=2)


class SaasStep3BBoundaryTests(unittest.TestCase):
    """Permanent boundary regression suite for FINDING-1 through FINDING-10."""

    # ------------------------------------------------------------------
    # FINDING-1: No Demo Accounts in Prod, No Plaintext Passwords, 600k PBKDF2
    # ------------------------------------------------------------------
    def test_finding_1_demo_accounts_disabled_in_prod_no_passwords_exposed_and_600k_pbkdf2(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            # Non-demo server must NOT seed demo accounts
            prod_srv = create_web_server(
                config=DownloaderConfig(download_dir=base / "dl_prod"),
                host="127.0.0.1",
                port=0,
                enable_demo_streams=False,
                require_auth=True,
                db_path=base / "prod.db",
            )
            pt = threading.Thread(target=prod_srv.serve_forever, daemon=True)
            pt.start()
            try:
                cnt_row = prod_srv.saas_service.db.fetchone("SELECT COUNT(*) AS cnt FROM users")
                self.assertEqual(int(cnt_row["cnt"]), 0)

                st, _, raw = _http_req(prod_srv.actual_port, "GET", "/api/auth/demo-accounts")
                self.assertEqual(st, 200)
                self.assertEqual(json.loads(raw.decode("utf-8"))["accounts"], [])

                st, _, _ = _http_req(
                    prod_srv.actual_port,
                    "POST",
                    "/api/auth/demo-login",
                    {"username": "admin"},
                )
                self.assertEqual(st, 403)

                for u, p in (
                    ("admin", "Admin@2026!"),
                    ("alex_pro", "ProAgent@2026!"),
                    ("sara_starter", "Starter@2026!"),
                ):
                    st, _, _ = _http_req(
                        prod_srv.actual_port,
                        "POST",
                        "/api/auth/login",
                        {"username": u, "password": p},
                    )
                    self.assertEqual(st, 401)
            finally:
                prod_srv.shutdown()
                prod_srv.server_close()
                pt.join(timeout=2)

            # Explicit INITIAL_ADMIN_PASSWORD seeds only configured admin at 600k iterations
            with patch.dict(
                os.environ,
                {"INITIAL_ADMIN_USERNAME": "root_ops", "INITIAL_ADMIN_PASSWORD": "RootOps#2026!"},
            ):
                init_svc = SaasService(
                    db=SaasDatabase(db_path=base / "init_admin.db"),
                    seed_demo_accounts=False,
                )
                try:
                    rows = init_svc.db.fetchall("SELECT username, password_hash, role FROM users")
                    self.assertEqual(len(rows), 1)
                    self.assertEqual(rows[0]["username"], "root_ops")
                    self.assertEqual(rows[0]["role"], "admin")
                    self.assertTrue(str(rows[0]["password_hash"]).startswith("pbkdf2_sha256$600000$"))
                finally:
                    init_svc.db.close()
                    init_svc.cache.close()

            # Demo-enabled server never leaks passwords in /api/auth/demo-accounts and uses 600k
            demo_srv = create_web_server(
                config=DownloaderConfig(download_dir=base / "dl_demo"),
                host="127.0.0.1",
                port=0,
                enable_demo_streams=True,
                require_auth=True,
                db_path=base / "demo.db",
            )
            dt = threading.Thread(target=demo_srv.serve_forever, daemon=True)
            dt.start()
            try:
                st, _, raw = _http_req(demo_srv.actual_port, "GET", "/api/auth/demo-accounts")
                self.assertEqual(st, 200)
                accounts = json.loads(raw.decode("utf-8"))["accounts"]
                self.assertEqual(len(accounts), 4)
                for acc in accounts:
                    self.assertNotIn("password", acc)

                pw_rows = demo_srv.saas_service.db.fetchall("SELECT password_hash FROM users")
                self.assertEqual(len(pw_rows), 4)
                self.assertTrue(
                    all(str(r["password_hash"]).startswith("pbkdf2_sha256$600000$") for r in pw_rows)
                )

                # Demo quick-login endpoint works for demo user and blocks non-demo username
                st, _, raw = _http_req(
                    demo_srv.actual_port,
                    "POST",
                    "/api/auth/demo-login",
                    {"username": "sara_starter"},
                )
                self.assertEqual(st, 200)
                self.assertTrue(json.loads(raw.decode("utf-8"))["token"])

                st, _, _ = _http_req(
                    demo_srv.actual_port,
                    "POST",
                    "/api/auth/demo-login",
                    {"username": "nobody"},
                )
                self.assertEqual(st, 403)
            finally:
                demo_srv.shutdown()
                demo_srv.server_close()
                dt.join(timeout=2)

        # Verify Dockerfile does not ship --enable-demo-streams while dev override enables it
        backend_dockerfile = (REPO_ROOT / "backend" / "Dockerfile").read_text(encoding="utf-8")
        self.assertNotIn("--enable-demo-streams", backend_dockerfile)
        compose_dev = (REPO_ROOT / "docker-compose.dev.yml").read_text(encoding="utf-8")
        self.assertIn("--enable-demo-streams", compose_dev)

        # Verify frontend DemoAccount model does not declare password
        saas_models = (
            REPO_ROOT / "frontend" / "src" / "app" / "core" / "models" / "saas.models.ts"
        ).read_text(encoding="utf-8")
        self.assertNotIn("password:", saas_models.split("export interface DemoAccount", 1)[1].split("}", 1)[0])

    # ------------------------------------------------------------------
    # FINDING-2: Demo Streams Loopback Scoped Strictly to /demo-stream/
    # ------------------------------------------------------------------
    def test_finding_2_demo_streams_loopback_scoped_strictly_to_registered_demo_path(self) -> None:
        class InternalSecretHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: object) -> None:
                pass

            def do_GET(self) -> None:
                self.send_response(200)
                self.send_header("Content-Length", "6")
                self.end_headers()
                self.wfile.write(b"SECRET")

        aux_srv = ThreadingHTTPServer(("127.0.0.1", 0), InternalSecretHandler)
        aux_port = int(aux_srv.server_address[1])
        aux_thread = threading.Thread(target=aux_srv.serve_forever, daemon=True)
        aux_thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                cfg = DownloaderConfig(download_dir=Path(tmpdir), allow_loopback=False)
                srv = create_web_server(
                    config=cfg,
                    host="127.0.0.1",
                    port=0,
                    enable_demo_streams=True,
                    require_auth=True,
                    db_path=Path(tmpdir) / "saas.db",
                )
                srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
                srv_thread.start()
                bound_port = srv.actual_port
                try:
                    self.assertFalse(srv.config.allow_loopback)

                    st, _, raw = _http_req(
                        bound_port,
                        "POST",
                        "/api/auth/demo-login",
                        {"username": "alex_pro"},
                    )
                    self.assertEqual(st, 200)
                    tok = json.loads(raw.decode("utf-8"))["token"]

                    # Non-demo loopback targets must be rejected as SSRF (400)
                    for blocked_url in (
                        f"http://127.0.0.1:{aux_port}/secret.mp4",
                        f"http://127.0.0.1:{bound_port}/api/health",
                        f"http://127.0.0.1:{bound_port}/demo-stream/youtube/test.mp4?q=1",
                    ):
                        with self.subTest(blocked_url=blocked_url):
                            st, _, _ = _http_req(
                                bound_port,
                                "POST",
                                "/api/jobs",
                                {"url": blocked_url},
                                token=tok,
                            )
                            self.assertEqual(st, 400)

                    # Scoped /demo-stream/ URL on actual_port succeeds and completes
                    demo_url = f"http://127.0.0.1:{bound_port}/demo-stream/youtube/scoped.mp4"
                    self.assertTrue(is_allowed_demo_stream_url(demo_url))
                    st, _, raw = _http_req(
                        bound_port,
                        "POST",
                        "/api/jobs",
                        {"url": demo_url},
                        token=tok,
                    )
                    self.assertEqual(st, 201)
                    jid = json.loads(raw.decode("utf-8"))["jobs"][0]["job_id"]
                    deadline = time.monotonic() + 15.0
                    settled = None
                    while time.monotonic() < deadline:
                        _, _, r_jobs = _http_req(bound_port, "GET", "/api/jobs", token=tok)
                        items = json.loads(r_jobs.decode("utf-8"))["my_jobs"]
                        match = [j for j in items if j["job_id"] == jid]
                        if match and match[0]["status"] == "completed":
                            settled = match[0]
                            break
                        time.sleep(0.1)
                    self.assertIsNotNone(settled)
                finally:
                    srv.shutdown()
                    srv.server_close()
                    srv_thread.join(timeout=2)

                # Port must be unregistered on close
                self.assertFalse(
                    is_allowed_demo_stream_url(
                        f"http://127.0.0.1:{bound_port}/demo-stream/youtube/scoped.mp4"
                    )
                )
        finally:
            aux_srv.shutdown()
            aux_srv.server_close()
            aux_thread.join(timeout=2)

    # ------------------------------------------------------------------
    # FINDING-3: max_concurrent_jobs Enforced Per-Agent Plan
    # ------------------------------------------------------------------
    def test_finding_3_max_concurrent_jobs_enforced_on_jobs_and_demo_seed(self) -> None:
        release_evt = threading.Event()

        class SlowStreamHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: object) -> None:
                pass

            def do_HEAD(self) -> None:
                self.send_response(200)
                self.send_header("Content-Length", "1024")
                self.end_headers()

            def do_GET(self) -> None:
                self.send_response(200)
                self.send_header("Content-Length", "1024")
                self.end_headers()
                try:
                    self.wfile.write(b"A" * 512)
                    self.wfile.flush()
                    release_evt.wait(timeout=5.0)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return

        slow_srv = ThreadingHTTPServer(("127.0.0.1", 0), SlowStreamHandler)
        slow_port = int(slow_srv.server_address[1])
        slow_thread = threading.Thread(target=slow_srv.serve_forever, daemon=True)
        slow_thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                srv = create_web_server(
                    config=DownloaderConfig(download_dir=Path(tmpdir), allow_loopback=True),
                    host="127.0.0.1",
                    port=0,
                    enable_demo_streams=True,
                    require_auth=True,
                    db_path=Path(tmpdir) / "saas.db",
                )
                srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
                srv_thread.start()
                try:
                    _, _, raw = _http_req(
                        srv.actual_port,
                        "POST",
                        "/api/auth/demo-login",
                        {"username": "sara_starter"},
                    )
                    sara_tok = json.loads(raw.decode("utf-8"))["token"]

                    # Starter allows max_concurrent_jobs = 2
                    for idx in (1, 2):
                        st, _, _ = _http_req(
                            srv.actual_port,
                            "POST",
                            "/api/jobs",
                            {"url": f"http://127.0.0.1:{slow_port}/slow{idx}.mp4"},
                            token=sara_tok,
                        )
                        self.assertEqual(st, 201)

                    # 3rd concurrent job and /api/demo/seed must be blocked with 403
                    st, _, raw = _http_req(
                        srv.actual_port,
                        "POST",
                        "/api/jobs",
                        {"url": f"http://127.0.0.1:{slow_port}/slow3.mp4"},
                        token=sara_tok,
                    )
                    self.assertEqual(st, 403)
                    self.assertIn("concurrent", json.loads(raw.decode("utf-8"))["error"].lower())

                    st, _, _ = _http_req(srv.actual_port, "POST", "/api/demo/seed", {}, token=sara_tok)
                    self.assertEqual(st, 403)
                finally:
                    release_evt.set()
                    srv.shutdown()
                    srv.server_close()
                    srv_thread.join(timeout=3)
        finally:
            release_evt.set()
            slow_srv.shutdown()
            slow_srv.server_close()
            slow_thread.join(timeout=2)

    # ------------------------------------------------------------------
    # FINDING-4: open_in_file_manager Tenant Isolation & Viewer Block
    # ------------------------------------------------------------------
    def test_finding_4_open_folder_isolated_to_tenant_dir_and_viewer_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            dl_dir = Path(tmpdir) / "downloads"
            srv = create_web_server(
                config=DownloaderConfig(download_dir=dl_dir, allow_loopback=True),
                host="127.0.0.1",
                port=0,
                enable_demo_streams=True,
                require_auth=True,
                db_path=Path(tmpdir) / "saas.db",
            )
            srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
            srv_thread.start()
            try:
                _, _, raw_a = _http_req(
                    srv.actual_port, "POST", "/api/auth/demo-login", {"username": "admin"}
                )
                admin_tok = json.loads(raw_a.decode("utf-8"))["token"]

                _, _, raw_s = _http_req(
                    srv.actual_port, "POST", "/api/auth/demo-login", {"username": "sara_starter"}
                )
                sara_tok = json.loads(raw_s.decode("utf-8"))["token"]

                st, _, _ = _http_req(
                    srv.actual_port,
                    "POST",
                    "/api/admin/users",
                    {
                        "username": "view_only",
                        "email": "view@example.com",
                        "password": "ViewerPass#2026",
                        "role": "viewer",
                        "agent_type_slug": "pro",
                    },
                    token=admin_tok,
                )
                self.assertEqual(st, 201)
                _, _, raw_v = _http_req(
                    srv.actual_port,
                    "POST",
                    "/api/auth/login",
                    {"username": "view_only", "password": "ViewerPass#2026"},
                )
                viewer_tok = json.loads(raw_v.decode("utf-8"))["token"]

                with patch("video_downloader.web.server.subprocess.Popen") as mock_popen:
                    # Viewer cannot open host folder
                    st, _, _ = _http_req(
                        srv.actual_port, "POST", "/api/open-folder", {}, token=viewer_tok
                    )
                    self.assertEqual(st, 403)
                    mock_popen.assert_not_called()

                    # Sara opens strictly her isolated tenant directory
                    st, _, raw = _http_req(
                        srv.actual_port, "POST", "/api/open-folder", {}, token=sara_tok
                    )
                    self.assertEqual(st, 200)
                    expected_sara_dir = str((dl_dir / "users" / "usr_sara_starter").resolve())
                    res_data = json.loads(raw.decode("utf-8"))
                    self.assertEqual(res_data["directory"], expected_sara_dir)
                    mock_popen.assert_called_once()
                    cmd_arg = mock_popen.call_args[0][0]
                    self.assertIn(expected_sara_dir, cmd_arg)

                # Verify open_in_file_manager opens target directory when select_file=False
                sub_dir = dl_dir / "users" / "usr_sara_starter"
                with patch("video_downloader.web.server.subprocess.Popen"):
                    direct_res = open_in_file_manager(
                        target_path=sub_dir, base_dir=dl_dir, select_file=False
                    )
                    self.assertEqual(direct_res["directory"], str(sub_dir.resolve()))
            finally:
                srv.shutdown()
                srv.server_close()
                srv_thread.join(timeout=2)

    # ------------------------------------------------------------------
    # FINDING-5: Valkey Cache Invalidation Resilience & DB Verification
    # ------------------------------------------------------------------
    def test_finding_5_valkey_invalidation_resilience_across_disconnect_and_auth_lock(self) -> None:
        shared_store: dict[str, str] = {}
        vk1 = _ReconnectingMockValkeyServer(store=shared_store)
        port = vk1.port
        try:
            cache = ValkeyCache(
                f"valkey://127.0.0.1:{port}/0",
                allow_fallback=True,
                connect_timeout_sec=0.3,
            )
            svc = SaasService(db=SaasDatabase(), cache=cache)
            try:
                admin_pol = svc.authenticate(svc.login("admin", "Admin@2026!")["token"])
                alex_res = svc.login("alex_pro", "ProAgent@2026!")
                alex_tok = alex_res["token"]
                alex_id = alex_res["user"]["user_id"]

                # Warm remote Valkey cache with session and policy
                self.assertEqual(svc.authenticate(alex_tok).agent_type_slug, "pro")
                self.assertGreater(len(shared_store), 0)

                # Drop Valkey server while keeping stale keys in shared_store
                vk1.close()

                # Disable Alex while Valkey is unreachable -> immediately enforced
                svc.admin_update_user(admin_pol, alex_id, {"is_active": False})
                with self.assertRaises(AuthenticationError):
                    svc.authenticate(alex_tok)

                # Also verify pending invalidation queue blocks stale reads on reconnect
                cache.set_str("stale_test_key", "v1", ttl_sec=60)
                shared_store["stale_test_key"] = "v1"
                cache.delete("stale_test_key")
                self.assertIsNone(cache.get_str("stale_test_key"))

                # Restart mock server on same port with stale_test_key still present
                # Verify flush clears it before remote GET can return stale value
                try:
                    vk2_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    vk2_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    vk2_sock.bind(("127.0.0.1", port))
                    vk2_sock.listen(4)
                except OSError:
                    vk2_sock = None

                if vk2_sock is not None:
                    vk2_sock.close()
                    vk2 = _ReconnectingMockValkeyServer.__new__(_ReconnectingMockValkeyServer)
                    vk2.store = shared_store
                    vk2._lock = threading.Lock()
                    vk2._stop = threading.Event()
                    vk2._conns = []
                    vk2._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    vk2._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    vk2._sock.bind(("127.0.0.1", port))
                    vk2._sock.listen(8)
                    vk2.port = port
                    vk2._thread = threading.Thread(target=vk2._accept_loop, daemon=True)
                    vk2._thread.start()
                    try:
                        self.assertTrue(cache.ping())
                        self.assertIsNone(cache.get_str("stale_test_key"))
                        with self.assertRaises(AuthenticationError):
                            svc.authenticate(alex_tok)
                    finally:
                        vk2.close()
            finally:
                cache.close()
                svc.db.close()
        finally:
            vk1.close()

    # ------------------------------------------------------------------
    # FINDING-6: Delete vs Active Worker Race Condition
    # ------------------------------------------------------------------
    def test_finding_6_delete_waits_for_worker_and_finalize_never_resurrects_deleted_job(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            svc = SaasService(db=SaasDatabase(db_path=base / "saas.db"))
            try:
                sara_pol = svc.authenticate(svc.login("sara_starter", "Starter@2026!")["token"])
                user_dir = base / "downloads" / "users" / sara_pol.user_id
                user_dir.mkdir(parents=True, exist_ok=True)
                target_file = user_dir / "race_video.mp4"
                target_file.write_bytes(b"DATA" * 256)

                svc.authorize_and_reserve_job(
                    sara_pol,
                    "j_race",
                    "https://example.com/race_video.mp4",
                    "direct_media",
                    "Race Video",
                    2,
                    estimated_bytes=1024,
                )
                self.assertTrue(
                    svc.update_job_progress_and_check_quota("j_race", "running", 512, 1024)
                )

                # User deletes job while worker was active
                del_res = svc.delete_user_job_file(sara_pol, "j_race", base / "downloads")
                self.assertTrue(del_res["file_deleted"])

                # Late worker progress update must abort and NOT clear file_deleted
                self.assertFalse(
                    svc.update_job_progress_and_check_quota("j_race", "running", 1024, 1024)
                )

                # Late worker finalize_job_record must unlink late orphan and preserve file_deleted=1
                target_file.write_bytes(b"LATE_ORPHAN" * 100)
                svc.finalize_job_record(
                    "j_race",
                    "completed",
                    1100,
                    1100,
                    str(target_file),
                    "deadbeef",
                    None,
                )
                self.assertFalse(target_file.exists())

                row = svc.db.fetchone(
                    "SELECT file_deleted, downloaded_bytes, reserved_bytes FROM job_records WHERE job_id = ?",
                    ("j_race",),
                )
                self.assertEqual(int(row["file_deleted"]), 1)
                self.assertEqual(int(row["downloaded_bytes"]), 0)
                self.assertEqual(int(row["reserved_bytes"]), 0)
                self.assertEqual(svc.get_user_quota_summary(sara_pol.user_id)["used_storage_bytes"], 0)
            finally:
                svc.db.close()
                svc.cache.close()

    # ------------------------------------------------------------------
    # FINDING-7: Reject Non-Zero Content-Length on GET / HEAD / OPTIONS
    # ------------------------------------------------------------------
    def test_finding_7_reject_nonzero_content_length_on_get_head_options(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            srv = create_web_server(
                config=DownloaderConfig(download_dir=Path(tmpdir)),
                host="127.0.0.1",
                port=0,
                require_auth=False,
                db_path=Path(tmpdir) / "saas.db",
            )
            port = srv.actual_port
            srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
            srv_thread.start()
            try:
                smuggled = "POST /api/jobs HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n"
                for method, path in (
                    ("GET", "/api/health"),
                    ("HEAD", "/api/health"),
                    ("OPTIONS", "/api/jobs"),
                ):
                    with self.subTest(method=method):
                        raw_req = (
                            f"{method} {path} HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{port}\r\n"
                            f"Content-Length: {len(smuggled)}\r\n"
                            f"\r\n"
                            f"{smuggled}"
                        ).encode("ascii")
                        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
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
                            raw_resp = b"".join(chunks).decode("utf-8", errors="replace")
                        self.assertIn("HTTP/1.1 400 Bad Request", raw_resp)
                        self.assertNotIn("HTTP/1.1 200", raw_resp)
                        self.assertNotIn("HTTP/1.1 204", raw_resp)
                        self.assertIn("connection: close", raw_resp.split("\r\n\r\n", 1)[0].lower())
            finally:
                srv.shutdown()
                srv.server_close()
                srv_thread.join(timeout=2)

    # ------------------------------------------------------------------
    # FINDING-8: allow_demo_self_upgrade Disabled by Default in Non-Demo Mode
    # ------------------------------------------------------------------
    def test_finding_8_allow_demo_self_upgrade_disabled_by_default_in_non_demo_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            srv = create_web_server(
                config=DownloaderConfig(download_dir=Path(tmpdir)),
                host="127.0.0.1",
                port=0,
                enable_demo_streams=False,
                require_auth=True,
                db_path=Path(tmpdir) / "prod.db",
            )
            srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
            srv_thread.start()
            try:
                setting_row = srv.saas_service.db.fetchone(
                    "SELECT setting_value FROM system_settings WHERE setting_key = 'allow_demo_self_upgrade'"
                )
                self.assertEqual(setting_row["setting_value"], "false")

                # Self-register directly onto paid 'pro' plan must be rejected with 403
                st, _, _ = _http_req(
                    srv.actual_port,
                    "POST",
                    "/api/auth/register",
                    {
                        "username": "paid_bypass",
                        "email": "bypass@example.com",
                        "password": "StrongPassword!1",
                        "agent_type_slug": "pro",
                    },
                )
                self.assertEqual(st, 403)

                # Free 'starter' registration succeeds, then self-upgrade to 'pro' is blocked (403)
                st, _, raw = _http_req(
                    srv.actual_port,
                    "POST",
                    "/api/auth/register",
                    {
                        "username": "free_user",
                        "email": "free@example.com",
                        "password": "StrongPassword!1",
                        "agent_type_slug": "starter",
                    },
                )
                self.assertEqual(st, 201)
                tok = json.loads(raw.decode("utf-8"))["token"]

                st, _, _ = _http_req(
                    srv.actual_port,
                    "POST",
                    "/api/billing/subscribe",
                    {"agent_type_slug": "pro", "billing_cycle": "monthly"},
                    token=tok,
                )
                self.assertEqual(st, 403)
            finally:
                srv.shutdown()
                srv.server_close()
                srv_thread.join(timeout=2)

    # ------------------------------------------------------------------
    # FINDING-9: Per-Tenant active_per_domain & Minimal Unauth /api/health
    # ------------------------------------------------------------------
    def test_finding_9_per_tenant_active_per_domain_and_minimal_unauth_health(self) -> None:
        release_evt = threading.Event()

        class SlowHostHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: object) -> None:
                pass

            def do_HEAD(self) -> None:
                self.send_response(200)
                self.send_header("Content-Length", "1024")
                self.end_headers()

            def do_GET(self) -> None:
                self.send_response(200)
                self.send_header("Content-Length", "1024")
                self.end_headers()
                try:
                    self.wfile.write(b"Z" * 256)
                    self.wfile.flush()
                    release_evt.wait(timeout=5.0)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return

        slow_srv = ThreadingHTTPServer(("127.0.0.1", 0), SlowHostHandler)
        slow_port = int(slow_srv.server_address[1])
        slow_thread = threading.Thread(target=slow_srv.serve_forever, daemon=True)
        slow_thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                srv = create_web_server(
                    config=DownloaderConfig(download_dir=Path(tmpdir), allow_loopback=True),
                    host="127.0.0.1",
                    port=0,
                    enable_demo_streams=True,
                    require_auth=True,
                    db_path=Path(tmpdir) / "saas.db",
                )
                srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
                srv_thread.start()
                try:
                    # Unauthenticated /api/health exposes only engine and connected booleans
                    st, _, raw = _http_req(srv.actual_port, "GET", "/api/health")
                    self.assertEqual(st, 200)
                    health = json.loads(raw.decode("utf-8"))
                    self.assertEqual(set(health["database"].keys()), {"engine", "connected"})
                    self.assertEqual(set(health["cache"].keys()), {"engine", "connected"})

                    _, _, raw_a = _http_req(
                        srv.actual_port, "POST", "/api/auth/demo-login", {"username": "alex_pro"}
                    )
                    alex_tok = json.loads(raw_a.decode("utf-8"))["token"]

                    _, _, raw_s = _http_req(
                        srv.actual_port, "POST", "/api/auth/demo-login", {"username": "sara_starter"}
                    )
                    sara_tok = json.loads(raw_s.decode("utf-8"))["token"]

                    _, _, raw_adm = _http_req(
                        srv.actual_port, "POST", "/api/auth/demo-login", {"username": "admin"}
                    )
                    admin_tok = json.loads(raw_adm.decode("utf-8"))["token"]

                    # Alex starts an active download to 127.0.0.1:{slow_port}
                    st, _, _ = _http_req(
                        srv.actual_port,
                        "POST",
                        "/api/jobs",
                        {"url": f"http://127.0.0.1:{slow_port}/tenant_a.mp4"},
                        token=alex_tok,
                    )
                    self.assertEqual(st, 201)
                    time.sleep(0.15)

                    # Sara must see empty active_per_domain (no cross-tenant leakage)
                    st, _, raw_sj = _http_req(srv.actual_port, "GET", "/api/jobs", token=sara_tok)
                    self.assertEqual(st, 200)
                    self.assertEqual(json.loads(raw_sj.decode("utf-8"))["stats"]["active_per_domain"], {})

                    # Admin overview still exposes full infra metadata
                    st, _, raw_ov = _http_req(
                        srv.actual_port, "GET", "/api/admin/overview", token=admin_tok
                    )
                    self.assertEqual(st, 200)
                    ov = json.loads(raw_ov.decode("utf-8"))
                    self.assertIn("location", ov["database"])
                    self.assertIn("hits", ov["cache"])
                finally:
                    release_evt.set()
                    srv.shutdown()
                    srv.server_close()
                    srv_thread.join(timeout=3)
        finally:
            release_evt.set()
            slow_srv.shutdown()
            slow_srv.server_close()
            slow_thread.join(timeout=2)

    # ------------------------------------------------------------------
    # FINDING-10: Nginx CSP Header & Frontend Dockerfile npm ci
    # ------------------------------------------------------------------
    def test_finding_10_nginx_csp_header_and_frontend_dockerfile_npm_ci(self) -> None:
        nginx_conf = (REPO_ROOT / "frontend" / "nginx.conf").read_text(encoding="utf-8")
        self.assertIn("Content-Security-Policy", nginx_conf)
        self.assertIn("default-src 'self'", nginx_conf)
        self.assertIn("media-src 'self' blob:", nginx_conf)
        self.assertIn("connect-src 'self'", nginx_conf)

        frontend_dockerfile = (REPO_ROOT / "frontend" / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("npm ci", frontend_dockerfile)
        self.assertNotIn("npm install", frontend_dockerfile)

    # ------------------------------------------------------------------
    # PG/VALKEY FINDING-1: Fail-Closed Valkey Required / TLS / Auth Startup
    # ------------------------------------------------------------------
    def test_pg_valkey_finding_1_valkey_required_fails_closed_when_missing_or_unreachable(
        self,
    ) -> None:
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("VALKEY_", "REDIS_", "POSTGRES_", "DATABASE_URL"))
        }
        with patch.dict(os.environ, clean_env, clear=True):
            with self.assertRaises(ValueError) as ctx_req:
                ValkeyCache(valkey_url=None, allow_fallback=False)
            self.assertIn("no VALKEY_URL or VALKEY_HOST", str(ctx_req.exception))

            with self.assertRaises(ValueError) as ctx_tls:
                ValkeyCache(valkey_url=None, require_tls=True)
            self.assertIn("Valkey TLS is required", str(ctx_tls.exception))

            with self.assertRaises(ValueError) as ctx_auth:
                ValkeyCache(valkey_url=None, require_auth=True)
            self.assertIn("Valkey authentication is required", str(ctx_auth.exception))

        with patch.dict(
            os.environ,
            {**clean_env, "VALKEY_REQUIRED": "true"},
            clear=True,
        ):
            with self.assertRaises(ValueError):
                ValkeyCache.from_env()

        # Constructing strict ValkeyCache with configured unreachable target must still defer
        # ValkeyConnectionError until a command is executed (compat with test_saas_platform.py)
        strict = ValkeyCache(
            "valkey://127.0.0.1:19997/0",
            allow_fallback=False,
            connect_timeout_sec=0.1,
        )
        try:
            with self.assertRaises(ValkeyConnectionError):
                strict.set_str("k", "v")
        finally:
            strict.close()

        # CLI `serve` must fail closed with exit code 1 when Valkey is required but missing or unreachable
        with tempfile.TemporaryDirectory() as tmpdir:
            db_file = str(Path(tmpdir) / "cli_fail.db")
            with patch.dict(os.environ, clean_env, clear=True):
                rc_missing = cli.main(
                    [
                        "serve",
                        "--port",
                        "0",
                        "--db-path",
                        db_file,
                        "--valkey-required",
                    ]
                )
                self.assertEqual(rc_missing, 1)

                rc_unreachable = cli.main(
                    [
                        "serve",
                        "--port",
                        "0",
                        "--db-path",
                        db_file,
                        "--valkey-required",
                        "--valkey-url",
                        "valkey://127.0.0.1:19997/0",
                        "--valkey-connect-timeout",
                        "0.1",
                    ]
                )
                self.assertEqual(rc_unreachable, 1)

            with patch.dict(
                os.environ,
                {
                    **clean_env,
                    "VALKEY_REQUIRED": "true",
                    "VALKEY_URL": "valkey://127.0.0.1:19997/0",
                    "VALKEY_CONNECT_TIMEOUT": "0.1",
                },
                clear=True,
            ):
                rc_env_unreachable = cli.main(
                    ["serve", "--port", "0", "--db-path", db_file]
                )
                self.assertEqual(rc_env_unreachable, 1)

    # ------------------------------------------------------------------
    # PG/VALKEY FINDING-2: Docker Compose & .env.example Discrete Credential Vars
    # ------------------------------------------------------------------
    def test_pg_valkey_finding_2_compose_and_env_discrete_vars_with_special_chars(
        self,
    ) -> None:
        compose_text = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("DATABASE_URL: ${DATABASE_URL:-}", compose_text)
        self.assertIn("POSTGRES_HOST: ${POSTGRES_HOST:-postgres}", compose_text)
        self.assertIn("POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-videodl_secret_2026}", compose_text)
        self.assertIn("VALKEY_URL: ${VALKEY_URL:-}", compose_text)
        self.assertIn("VALKEY_HOST: ${VALKEY_HOST:-valkey}", compose_text)
        self.assertIn("VALKEY_PASSWORD: ${VALKEY_PASSWORD:-valkey_secret_2026}", compose_text)
        self.assertNotIn("DATABASE_URL: ${DATABASE_URL:-postgresql://", compose_text)
        self.assertNotIn("${VALKEY_PASSWORD:-valkey_secret_2026}@valkey", compose_text)

        env_example = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
        self.assertIn("POSTGRES_HOST=postgres", env_example)
        self.assertIn("POSTGRES_PASSWORD=videodl_secret_2026", env_example)
        self.assertIn("VALKEY_HOST=valkey", env_example)
        self.assertIn("VALKEY_DB=0", env_example)
        self.assertIn("VALKEY_PASSWORD=valkey_secret_2026", env_example)
        self.assertIn("# DATABASE_URL=", env_example)
        self.assertIn("# VALKEY_URL=", env_example)
        self.assertEqual(env_example.count("videodl_secret_2026"), 1)
        self.assertEqual(env_example.count("valkey_secret_2026"), 1)

        special_pg_pw = "pg@ss:w0rd/#?% 1"
        special_vk_pw = "vk@ss:w0rd/#?% 2"
        with patch.dict(
            os.environ,
            {
                "DATABASE_URL": "",
                "POSTGRES_HOST": "postgres",
                "POSTGRES_PORT": "5432",
                "POSTGRES_USER": "videodl",
                "POSTGRES_PASSWORD": special_pg_pw,
                "POSTGRES_DB": "videodl",
                "VALKEY_URL": "",
                "VALKEY_HOST": "valkey",
                "VALKEY_PORT": "6379",
                "VALKEY_DB": "0",
                "VALKEY_PASSWORD": special_vk_pw,
            },
            clear=True,
        ):
            pg_dsn = resolve_database_url_from_env()
            vk_dsn = resolve_valkey_url_from_env()
            self.assertIsNotNone(pg_dsn)
            self.assertIsNotNone(vk_dsn)
            parsed_pg = urllib.parse.urlsplit(pg_dsn or "")
            parsed_vk = urllib.parse.urlsplit(vk_dsn or "")
            self.assertEqual(parsed_pg.hostname, "postgres")
            self.assertEqual(urllib.parse.unquote(parsed_pg.password or ""), special_pg_pw)
            self.assertEqual(parsed_vk.hostname, "valkey")
            self.assertEqual(urllib.parse.unquote(parsed_vk.password or ""), special_vk_pw)

    # ------------------------------------------------------------------
    # PG/VALKEY FINDING-3: Complete Redaction of '@', Encoded Query Params & Psycopg Errors
    # ------------------------------------------------------------------
    def test_pg_valkey_finding_3_redaction_and_psycopg_error_sanitization(self) -> None:
        malformed_pg = "postgresql://user:p@ss@word@pg.internal:notaport/videodl"
        redacted_pg = _redact_database_url(malformed_pg)
        self.assertEqual(redacted_pg, "postgresql://***@pg.internal:notaport/videodl")
        self.assertNotIn("p@ss", redacted_pg)
        self.assertNotIn("word", redacted_pg)

        malformed_vk = "valkey://user:p@ss@word@vk.internal:notaport/0"
        redacted_vk = _redact_url(malformed_vk)
        self.assertEqual(redacted_vk, "valkey://***@vk.internal:notaport/0")
        self.assertNotIn("p@ss", redacted_vk or "")
        self.assertNotIn("word", redacted_vk or "")

        query_dsn = (
            "postgresql://pg.internal:5432/videodl"
            "?%70assword=qsecret1&sslpassword=certsec2&passfile=/etc/pgpass3"
            "&custom_password=cust4&sslmode=require"
        )
        redacted_q = _redact_database_url(query_dsn)
        for leaked in ("qsecret1", "certsec2", "/etc/pgpass3", "cust4"):
            self.assertNotIn(leaked, redacted_q)
        self.assertIn("sslmode=require", redacted_q)
        self.assertIn("password=***", redacted_q)
        self.assertIn("sslpassword=***", redacted_q)
        self.assertIn("passfile=***", redacted_q)

        # Psycopg error sanitization must redact %70assword, sslpassword, and echoed DSN variations
        dsn_with_secrets = (
            "postgresql://appuser:top%40pw@pg.internal:5432/videodl"
            "?%70assword=qpw!23&sslpassword=sslsec!45"
        )
        fake_psycopg = MagicMock()
        fake_psycopg.connect.side_effect = RuntimeError(
            f"connection failed for DSN 'postgresql://appuser:top%40pw@pg.internal:5432/videodl' "
            f"with password='qpw!23' decoded='top@pw' sslpassword=sslsec!45"
        )
        with patch.dict(sys.modules, {"psycopg": fake_psycopg}):
            with self.assertRaises(RuntimeError) as ctx:
                SaasDatabase(database_url=dsn_with_secrets)
        err_msg = str(ctx.exception)
        for secret in ("top%40pw", "top@pw", "qpw!23", "qpw%2123", "sslsec!45"):
            self.assertNotIn(secret, err_msg)
        self.assertIn("***", err_msg)

    # ------------------------------------------------------------------
    # PG/VALKEY FINDING-4: Valkey Stream Desync Close, health_info Safety & Server Init Cleanup
    # ------------------------------------------------------------------
    def test_pg_valkey_finding_4_valkey_desync_health_info_and_server_init_cleanup(
        self,
    ) -> None:
        # 1. Corrupt RESP2 frame must close socket so next command reconnects cleanly without desync
        conn_counter = {"n": 0}
        stop_evt = threading.Event()
        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_sock.bind(("127.0.0.1", 0))
        srv_sock.listen(8)
        port = int(srv_sock.getsockname()[1])

        def _serve_desync() -> None:
            srv_sock.settimeout(0.1)
            while not stop_evt.is_set():
                try:
                    conn, _ = srv_sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                conn_counter["n"] += 1
                cid = conn_counter["n"]
                rf = conn.makefile("rb")
                try:
                    while not stop_evt.is_set():
                        frame = read_resp_reply(rf)
                        if not isinstance(frame, list) or not frame:
                            break
                        cmd = frame[0].decode("utf-8", errors="replace").upper()
                        if cmd == "PING":
                            if cid == 3:
                                conn.sendall(b"-LOADING Valkey is loading the dataset\r\n")
                            else:
                                conn.sendall(b"+PONG\r\n")
                        elif cmd == "GET" and cid == 1:
                            # Send malformed RESP2 payload followed by trailing misaligned bytes
                            conn.sendall(b"$5\r\nhelloXX+STALE_TAIL\r\n")
                        elif cmd == "GET":
                            conn.sendall(b"$5\r\nfresh\r\n")
                        else:
                            conn.sendall(b"+OK\r\n")
                except Exception:
                    pass
                finally:
                    rf.close()
                    try:
                        conn.close()
                    except OSError:
                        pass

        t = threading.Thread(target=_serve_desync, daemon=True)
        t.start()
        try:
            cache = ValkeyCache(
                f"valkey://127.0.0.1:{port}/0",
                allow_fallback=False,
                connect_timeout_sec=0.5,
                socket_timeout_sec=0.5,
            )
            try:
                with self.assertRaises(ValkeyProtocolError):
                    cache.get_str("k1")
                self.assertIsNone(cache._sock)
                self.assertIsNone(cache._rfile)
                self.assertFalse(cache._connected)

                # Subsequent call reconnects on fresh socket (cid == 2) and reads "fresh", not stale tail
                self.assertEqual(cache.get_str("k1"), "fresh")

                # Close socket and trigger cid == 3 returning -LOADING on PING during health_info()
                cache.close()
                cache._next_reconnect_at = 0.0
                health = cache.health_info()
                self.assertFalse(health["connected"])
                self.assertEqual(health["engine"], "memory")
            finally:
                cache.close()
        finally:
            stop_evt.set()
            srv_sock.close()
            t.join(timeout=2)

        # 2. Failed VideoDownloaderWebServer.__init__ must close already-created db/cache
        created_dbs: list[SaasDatabase] = []
        created_caches: list[ValkeyCache] = []
        orig_db_init = SaasDatabase.__init__
        orig_cache_init = ValkeyCache.__init__

        def _track_db(self_db: SaasDatabase, *args: object, **kwargs: object) -> None:
            orig_db_init(self_db, *args, **kwargs)
            created_dbs.append(self_db)

        def _track_cache(self_c: ValkeyCache, *args: object, **kwargs: object) -> None:
            orig_cache_init(self_c, *args, **kwargs)
            created_caches.append(self_c)

        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = DownloaderConfig(download_dir=Path(tmpdir))
            with patch.object(SaasDatabase, "__init__", _track_db):
                with self.assertRaises(ValueError):
                    VideoDownloaderWebServer(
                        config=cfg,
                        host="127.0.0.1",
                        port=0,
                        db_path=Path(tmpdir) / "leak_check_1.db",
                        valkey_url="valkey://127.0.0.1:19997/0",
                        valkey_require_tls=True,
                    )
            self.assertEqual(len(created_dbs), 1)
            self.assertTrue(created_dbs[0]._closed)

            created_dbs.clear()
            with (
                patch.object(SaasDatabase, "__init__", _track_db),
                patch.object(ValkeyCache, "__init__", _track_cache),
                patch(
                    "video_downloader.web.server.DownloadOrchestrator",
                    side_effect=RuntimeError("orchestrator init boom"),
                ),
            ):
                with self.assertRaises(RuntimeError):
                    VideoDownloaderWebServer(
                        config=cfg,
                        host="127.0.0.1",
                        port=0,
                        db_path=Path(tmpdir) / "leak_check_2.db",
                    )
            self.assertEqual(len(created_dbs), 1)
            self.assertTrue(created_dbs[0]._closed)
            self.assertEqual(len(created_caches), 1)
            self.assertIsNone(created_caches[0]._sock)

    # ------------------------------------------------------------------
    # PG/VALKEY FINDING-5: Transaction BaseException & Failed COMMIT/RELEASE Cleanup
    # ------------------------------------------------------------------
    def test_pg_valkey_finding_5_transaction_base_exception_and_commit_savepoint_rollback(
        self,
    ) -> None:
        db = SaasDatabase()
        try:
            db.execute(
                "INSERT INTO system_settings (setting_key, setting_value, updated_by, updated_at) "
                "VALUES (?, ?, ?, ?)",
                ("k_base", "init", "test", 1.0),
            )
            # BaseException (KeyboardInterrupt) inside outer transaction rolls back and resets _tx_depth
            with self.assertRaises(KeyboardInterrupt):
                with db.transaction():
                    db.execute(
                        "UPDATE system_settings SET setting_value = ? WHERE setting_key = ?",
                        ("corrupted", "k_base"),
                    )
                    raise KeyboardInterrupt("simulated ctrl-c")
            self.assertEqual(db._tx_depth, 0)
            row = db.fetchone(
                "SELECT setting_value FROM system_settings WHERE setting_key = ?",
                ("k_base",),
            )
            self.assertEqual(row["setting_value"], "init")

            # BaseException inside nested savepoint rolls back and releases savepoint without losing outer tx
            with db.transaction():
                db.execute(
                    "UPDATE system_settings SET setting_value = ? WHERE setting_key = ?",
                    ("outer_ok", "k_base"),
                )
                try:
                    with db.transaction():
                        db.execute(
                            "UPDATE system_settings SET setting_value = ? WHERE setting_key = ?",
                            ("inner_bad", "k_base"),
                        )
                        raise KeyboardInterrupt("inner interrupt")
                except KeyboardInterrupt:
                    self.assertEqual(db._tx_depth, 1)
            self.assertEqual(db._tx_depth, 0)
            row_after = db.fetchone(
                "SELECT setting_value FROM system_settings WHERE setting_key = ?",
                ("k_base",),
            )
            self.assertEqual(row_after["setting_value"], "outer_ok")
        finally:
            db.close()

        # Failed COMMIT and failed RELEASE SAVEPOINT must issue ROLLBACK / ROLLBACK TO SAVEPOINT
        executed_stmts: list[str] = []

        class _MockCursor:
            description = [("ok",)]
            rowcount = 0

            def execute(self, sql: str, params: object = ()) -> None:
                stmt = sql.strip().upper()
                executed_stmts.append(stmt)
                if stmt == "COMMIT":
                    raise RuntimeError("deferred constraint failure on COMMIT")
                if stmt == "RELEASE SAVEPOINT SP_1" and executed_stmts.count("RELEASE SAVEPOINT SP_1") == 1:
                    raise RuntimeError("savepoint release failure")

            def fetchone(self) -> tuple[int]:
                return (1,)

            def fetchall(self) -> list[object]:
                return []

            def close(self) -> None:
                pass

        fake_conn = MagicMock()
        fake_conn.closed = False
        fake_conn.broken = False
        fake_conn.cursor.return_value = _MockCursor()
        fake_psycopg = MagicMock()
        fake_psycopg.connect.return_value = fake_conn

        with patch.dict(sys.modules, {"psycopg": fake_psycopg}):
            with patch.object(SaasDatabase, "_init_schema", lambda self: None):
                pg_db = SaasDatabase(database_url="postgresql://u:pw@pg.internal:5432/db")
        try:
            with self.assertRaises(RuntimeError):
                with pg_db.transaction():
                    pass
            self.assertEqual(pg_db._tx_depth, 0)
            self.assertIn("ROLLBACK", executed_stmts)

            executed_stmts.clear()
            with self.assertRaises(RuntimeError):
                with pg_db.transaction():
                    try:
                        with pg_db.transaction():
                            pass
                    except RuntimeError:
                        self.assertEqual(pg_db._tx_depth, 1)
                        raise
            self.assertEqual(pg_db._tx_depth, 0)
            self.assertIn("ROLLBACK TO SAVEPOINT SP_1", executed_stmts)
            self.assertGreaterEqual(executed_stmts.count("RELEASE SAVEPOINT SP_1"), 2)
        finally:
            pg_db.close()

    # ------------------------------------------------------------------
    # PG/VALKEY FINDING-6: Reject Empty PG Query Params & Reject PG TLS Options on SQLite
    # ------------------------------------------------------------------
    def test_pg_valkey_finding_6_reject_empty_query_params_and_tls_on_sqlite(self) -> None:
        for bad_dsn in (
            "postgresql://u:pw@pg.internal:5432/db?sslmode=",
            "postgresql://u:pw@pg.internal:5432/db?connect_timeout=",
            "postgresql://u:pw@pg.internal:5432/db?sslrootcert=",
            "postgresql://u:pw@pg.internal:5432/db?sslcert=",
            "postgresql://u:pw@pg.internal:5432/db?sslkey=",
        ):
            with self.subTest(bad_dsn=bad_dsn):
                with self.assertRaises(ValueError):
                    SaasDatabase(database_url=bad_dsn)

        with tempfile.TemporaryDirectory() as tmpdir:
            sqlite_path = Path(tmpdir) / "sqlite_tls.db"
            clean_env = {
                k: v
                for k, v in os.environ.items()
                if not k.startswith(("POSTGRES_", "DATABASE_URL"))
            }
            with patch.dict(os.environ, clean_env, clear=True):
                for bad_kwargs in (
                    {"require_tls": True},
                    {"sslmode": "require"},
                    {"sslrootcert": "/etc/ssl/ca.pem"},
                    {"sslcert": "/etc/ssl/c.pem", "sslkey": "/etc/ssl/k.pem"},
                ):
                    with self.subTest(bad_kwargs=bad_kwargs):
                        with self.assertRaises(ValueError):
                            SaasDatabase(db_path=sqlite_path, **bad_kwargs)

                with self.assertRaises(ValueError):
                    SaasDatabase(database_url="sqlite:///:memory:", sslmode="require")

            with patch.dict(
                os.environ,
                {**clean_env, "POSTGRES_REQUIRE_TLS": "true"},
                clear=True,
            ):
                with self.assertRaises(ValueError):
                    SaasDatabase(db_path=sqlite_path)

            with patch.dict(
                os.environ,
                {**clean_env, "POSTGRES_SSLMODE": "verify-full"},
                clear=True,
            ):
                with self.assertRaises(ValueError):
                    SaasDatabase(db_path=sqlite_path)

    # ------------------------------------------------------------------
    # PG/VALKEY FINDING-7: HTTP 503 on Backing Errors & Resilient /api/health
    # ------------------------------------------------------------------
    def test_pg_valkey_finding_7_http_503_on_backing_errors_and_resilient_health(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            srv = create_web_server(
                config=DownloaderConfig(download_dir=Path(tmpdir)),
                host="127.0.0.1",
                port=0,
                enable_demo_streams=True,
                require_auth=True,
                db_path=Path(tmpdir) / "saas.db",
                valkey_url="valkey://127.0.0.1:19997/0",
                valkey_allow_fallback=False,
                valkey_connect_timeout_sec=0.1,
            )
            srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
            srv_thread.start()
            try:
                # 1. Strict unreachable Valkey triggers ValkeyConnectionError on login/auth -> HTTP 503
                st, _, raw = _http_req(
                    srv.actual_port,
                    "POST",
                    "/api/auth/login",
                    {"username": "sara_starter", "password": "Starter@2026!"},
                )
                self.assertEqual(st, 503)
                self.assertEqual(
                    json.loads(raw.decode("utf-8")),
                    {"error": "Backing database or cache service is unavailable"},
                )

                st_get, _, raw_get = _http_req(
                    srv.actual_port,
                    "GET",
                    "/api/jobs",
                    token="some_session_token",
                )
                self.assertEqual(st_get, 503)
                self.assertEqual(
                    json.loads(raw_get.decode("utf-8")),
                    {"error": "Backing database or cache service is unavailable"},
                )

                st_head, _, raw_head = _http_req(
                    srv.actual_port,
                    "HEAD",
                    "/api/jobs",
                    token="some_session_token",
                )
                self.assertEqual(st_head, 503)
                self.assertEqual(raw_head, b"")

                # 2. DB RuntimeError on read/write endpoints -> HTTP 503 (cache bypassed so DB error path is hit)
                with (
                    patch.object(srv.saas_service.cache, "get_json", return_value=None),
                    patch.object(srv.saas_service.cache, "get_str", return_value=None),
                    patch.object(srv.saas_service.cache, "incr_with_ttl", return_value=1),
                    patch.object(
                        srv.saas_service.db,
                        "fetchone",
                        side_effect=RuntimeError("Failed to connect to PostgreSQL"),
                    ),
                    self.assertLogs("video_downloader.web.server", level="WARNING") as db_logs,
                ):
                    st_db_get, _, raw_db_get = _http_req(
                        srv.actual_port,
                        "GET",
                        "/api/auth/me",
                        token="tok",
                    )
                    self.assertEqual(st_db_get, 503)
                    self.assertEqual(
                        json.loads(raw_db_get.decode("utf-8")),
                        {"error": "Backing database or cache service is unavailable"},
                    )

                    st_db_post, _, raw_db_post = _http_req(
                        srv.actual_port,
                        "POST",
                        "/api/auth/login",
                        {"username": "sara_starter", "password": "Starter@2026!"},
                    )
                    self.assertEqual(st_db_post, 503)
                    self.assertEqual(
                        json.loads(raw_db_post.decode("utf-8")),
                        {"error": "Backing database or cache service is unavailable"},
                    )
                self.assertEqual(
                    sum("Backing service unavailable (RuntimeError)" in line for line in db_logs.output),
                    2,
                )

                # 3. /api/health must not crash even if health_info() raises unexpectedly
                with (
                    patch.object(
                        srv.saas_service.db,
                        "health_info",
                        side_effect=RuntimeError("db health crash"),
                    ),
                    patch.object(
                        srv.saas_service.cache,
                        "health_info",
                        side_effect=ValkeyProtocolError("-LOADING"),
                    ),
                ):
                    st_h, _, raw_h = _http_req(srv.actual_port, "GET", "/api/health")
                    self.assertEqual(st_h, 200)
                    health = json.loads(raw_h.decode("utf-8"))
                    self.assertFalse(health["database"]["connected"])
                    self.assertFalse(health["cache"]["connected"])
            finally:
                srv.shutdown()
                srv.server_close()
                srv_thread.join(timeout=2)

    # ------------------------------------------------------------------
    # PG/VALKEY FINDING-8: SQLite & Psycopg OperationalError Sanitization + HTTP 503
    # ------------------------------------------------------------------
    def test_pg_valkey_finding_8_sqlite_and_postgres_operational_errors_sanitized_and_return_503(
        self,
    ) -> None:
        # Part A: SQLite OperationalError("database is locked") returns HTTP 503 JSON with Connection: close
        with tempfile.TemporaryDirectory() as tmpdir:
            srv = create_web_server(
                config=DownloaderConfig(download_dir=Path(tmpdir)),
                host="127.0.0.1",
                port=0,
                enable_demo_streams=True,
                require_auth=True,
                db_path=Path(tmpdir) / "sqlite_lock.db",
            )
            srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
            srv_thread.start()
            try:
                with patch.object(
                    srv.saas_service.db,
                    "fetchall",
                    side_effect=sqlite3.OperationalError("database is locked"),
                ):
                    st_get, hdrs_get, raw_get = _http_req(
                        srv.actual_port, "GET", "/api/catalog/plans"
                    )
                    self.assertEqual(st_get, 503)
                    self.assertEqual(hdrs_get.get("connection", "").lower(), "close")
                    self.assertEqual(
                        json.loads(raw_get.decode("utf-8")),
                        {"error": "Backing database or cache service is unavailable"},
                    )

                    st_head, hdrs_head, raw_head = _http_req(
                        srv.actual_port, "HEAD", "/api/catalog/plans"
                    )
                    self.assertEqual(st_head, 503)
                    self.assertEqual(hdrs_head.get("connection", "").lower(), "close")
                    self.assertEqual(raw_head, b"")

                with patch.object(
                    srv.saas_service.db,
                    "fetchone",
                    side_effect=sqlite3.OperationalError("database is locked"),
                ):
                    st_post, hdrs_post, raw_post = _http_req(
                        srv.actual_port,
                        "POST",
                        "/api/auth/login",
                        {"username": "sara_starter", "password": "Starter@2026!"},
                    )
                    self.assertEqual(st_post, 503)
                    self.assertEqual(hdrs_post.get("connection", "").lower(), "close")
                    self.assertEqual(
                        json.loads(raw_post.decode("utf-8")),
                        {"error": "Backing database or cache service is unavailable"},
                    )
            finally:
                srv.shutdown()
                srv.server_close()
                srv_thread.join(timeout=2)

        # Part B: Non-RuntimeError psycopg OperationalError leaking DSN/password is sanitized to RuntimeError
        raw_secret = "pg_secret_leak!88"
        raw_dsn = f"postgresql://pguser:{raw_secret}@pg.internal:5432/videodl"

        class OperationalError(Exception):
            pass

        fail_mode = {"mode": "tx_inner", "exec_calls": 0}

        class _PgFailCursor:
            description = [("ok",)]
            rowcount = 0

            def execute(self, sql: str, params: object = ()) -> None:
                stmt = sql.strip().upper()
                mode = fail_mode["mode"]
                if mode == "tx_inner" and stmt.startswith("SELECT 1"):
                    raise OperationalError(f"query failed on {raw_dsn} password={raw_secret}")
                if mode == "reconnect_retry" and stmt.startswith("SELECT 2"):
                    fail_mode["exec_calls"] += 1
                    raise OperationalError(f"retry failed on {raw_dsn} secret={raw_secret}")
                if mode == "commit" and stmt == "COMMIT":
                    raise OperationalError(f"commit failed on {raw_dsn} pw={raw_secret}")
                if mode == "always_fail" and stmt not in ("BEGIN", "ROLLBACK"):
                    raise OperationalError(f"pg op failed on {raw_dsn} pw={raw_secret}")

            def fetchone(self) -> tuple[int]:
                return (1,)

            def fetchall(self) -> list[object]:
                return []

            def close(self) -> None:
                pass

        fake_conn = MagicMock()
        fake_conn.closed = False
        fake_conn.broken = False
        fake_conn.cursor.side_effect = lambda: _PgFailCursor()
        fake_psycopg = MagicMock()
        fake_psycopg.connect.return_value = fake_conn

        with patch.dict(sys.modules, {"psycopg": fake_psycopg}):
            with patch.object(SaasDatabase, "_init_schema", lambda self: None):
                pg_db = SaasDatabase(database_url=raw_dsn)
            try:
                # 1) _tx_depth == 1 inside transaction()
                fail_mode["mode"] = "tx_inner"
                with self.assertRaises(RuntimeError) as ctx_tx:
                    with pg_db.transaction():
                        pg_db.execute("SELECT 1")
                self.assertNotIsInstance(ctx_tx.exception, OperationalError)
                self.assertIsNone(ctx_tx.exception.__cause__)
                self.assertNotIn(raw_secret, str(ctx_tx.exception))
                self.assertIn("***", str(ctx_tx.exception))
                self.assertEqual(pg_db._tx_depth, 0)

                # 2) Post-reconnect retry at _tx_depth == 0
                fail_mode["mode"] = "reconnect_retry"
                fail_mode["exec_calls"] = 0
                with self.assertRaises(RuntimeError) as ctx_retry:
                    pg_db.execute("SELECT 2")
                self.assertEqual(fail_mode["exec_calls"], 2)
                self.assertIsNone(ctx_retry.exception.__cause__)
                self.assertNotIn(raw_secret, str(ctx_retry.exception))
                self.assertIn("***", str(ctx_retry.exception))

                # 3) COMMIT failure inside transaction()
                fail_mode["mode"] = "commit"
                with self.assertRaises(RuntimeError) as ctx_commit:
                    with pg_db.transaction():
                        pass
                self.assertIsNone(ctx_commit.exception.__cause__)
                self.assertNotIn(raw_secret, str(ctx_commit.exception))
                self.assertIn("***", str(ctx_commit.exception))
                self.assertEqual(pg_db._tx_depth, 0)

                # 4) Verify HTTP server returns 503 JSON without leaking raw_secret when pg_db fails
                fail_mode["mode"] = "none"
                with tempfile.TemporaryDirectory() as tmpdir:
                    pg_cache = ValkeyCache()
                    svc = SaasService(db=pg_db, cache=pg_cache, seed_demo_accounts=False)
                    pg_srv = create_web_server(
                        config=DownloaderConfig(download_dir=Path(tmpdir)),
                        host="127.0.0.1",
                        port=0,
                        saas_service=svc,
                        require_auth=True,
                    )
                    pg_thread = threading.Thread(target=pg_srv.serve_forever, daemon=True)
                    pg_thread.start()
                    try:
                        fail_mode["mode"] = "always_fail"
                        st_pg_get, _, raw_pg_get = _http_req(
                            pg_srv.actual_port,
                            "GET",
                            "/api/auth/me",
                            token="tok",
                        )
                        self.assertEqual(st_pg_get, 503)
                        self.assertNotIn(raw_secret, raw_pg_get.decode("utf-8"))
                        self.assertEqual(
                            json.loads(raw_pg_get.decode("utf-8")),
                            {"error": "Backing database or cache service is unavailable"},
                        )

                        st_pg_post, _, raw_pg_post = _http_req(
                            pg_srv.actual_port,
                            "POST",
                            "/api/auth/login",
                            {"username": "sara_starter", "password": "Starter@2026!"},
                        )
                        self.assertEqual(st_pg_post, 503)
                        self.assertNotIn(raw_secret, raw_pg_post.decode("utf-8"))
                        self.assertEqual(
                            json.loads(raw_pg_post.decode("utf-8")),
                            {"error": "Backing database or cache service is unavailable"},
                        )
                    finally:
                        pg_srv.shutdown()
                        pg_srv.server_close()
                        pg_thread.join(timeout=2)
                        pg_cache.close()
            finally:
                pg_db.close()


if __name__ == "__main__":
    unittest.main()
