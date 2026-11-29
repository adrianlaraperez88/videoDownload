"""Comprehensive SaaS, Valkey RESP2, SQLite/Postgres adapter & multi-tenant security tests.

Run with:
    PYTHONPATH=src python -m unittest -v tests/test_saas_platform.py
"""

from __future__ import annotations

import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from unittest.mock import MagicMock, patch

from video_downloader.config import DownloaderConfig
from video_downloader.saas import (
    SaasDatabase,
    SaasService,
    ValkeyCache,
    ValkeyConnectionError,
    ValkeyProtocolError,
    adapt_sql_placeholders,
    encode_resp_command,
    read_resp_reply,
    resolve_database_url_from_env,
    resolve_valkey_url_from_env,
)
from video_downloader.web.server import DEMO_STREAM_SIZES, create_web_server


def _start_http_server(
    handler_cls: type[BaseHTTPRequestHandler],
) -> tuple[ThreadingHTTPServer, int, threading.Thread]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port, thread


class _MockValkeyServer:
    """Lightweight local TCP RESP2 server supporting AUTH, SELECT, PING, GET/SET/INCR/EXPIRE/TTL/SCAN/DEL."""

    def __init__(self, password: str = "topsecret", expected_db: int = 3) -> None:
        self.password = password
        self.expected_db = expected_db
        self.store: dict[str, str] = {}
        self.commands_seen: list[list[str]] = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(8)
        self.port = int(self._sock.getsockname()[1])
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self) -> None:
        self._sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _handle_conn(self, conn: socket.socket) -> None:
        rf = conn.makefile("rb")
        authed = self.password == ""
        try:
            while not self._stop.is_set():
                try:
                    frame = read_resp_reply(rf)
                except Exception:
                    break
                if not isinstance(frame, list) or not frame:
                    conn.sendall(b"-ERR invalid command\r\n")
                    continue
                parts = [
                    p.decode("utf-8", errors="replace") if isinstance(p, bytes) else str(p)
                    for p in frame
                ]
                with self._lock:
                    self.commands_seen.append(parts)
                cmd = parts[0].upper()

                if cmd == "AUTH":
                    pw = parts[-1] if len(parts) >= 2 else ""
                    if pw == self.password:
                        authed = True
                        conn.sendall(b"+OK\r\n")
                    else:
                        conn.sendall(b"-WRONGPASS invalid password\r\n")
                    continue

                if not authed:
                    conn.sendall(b"-NOAUTH Authentication required\r\n")
                    continue

                if cmd == "SELECT":
                    if len(parts) == 2 and parts[1] == str(self.expected_db):
                        conn.sendall(b"+OK\r\n")
                    else:
                        conn.sendall(b"-ERR invalid DB index\r\n")
                elif cmd == "PING":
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
                elif cmd == "INCR":
                    with self._lock:
                        nxt = int(self.store.get(parts[1], "0")) + 1
                        self.store[parts[1]] = str(nxt)
                    conn.sendall(f":{nxt}\r\n".encode("ascii"))
                elif cmd == "EXPIRE":
                    conn.sendall(b":1\r\n")
                elif cmd == "TTL":
                    conn.sendall(b":60\r\n")
                elif cmd == "DEL":
                    with self._lock:
                        deleted = sum(1 for k in parts[1:] if self.store.pop(k, None) is not None)
                    conn.sendall(f":{deleted}\r\n".encode("ascii"))
                elif cmd == "SCAN":
                    # parts: SCAN cursor MATCH pattern COUNT 200
                    pattern = "*"
                    if "MATCH" in parts:
                        idx = parts.index("MATCH")
                        if idx + 1 < len(parts):
                            pattern = parts[idx + 1]
                    # Strip glob escapes for prefix matching up to trailing '*'
                    raw_prefix = pattern[:-1] if pattern.endswith("*") else pattern
                    unescaped = raw_prefix.replace("\\", "")
                    with self._lock:
                        keys = [k for k in self.store if k.startswith(unescaped)]
                    out = [b"*2\r\n$1\r\n0\r\n", f"*{len(keys)}\r\n".encode("ascii")]
                    for k in keys:
                        kb = k.encode("utf-8")
                        out.append(f"${len(kb)}\r\n".encode("ascii") + kb + b"\r\n")
                    conn.sendall(b"".join(out))
                else:
                    conn.sendall(b"-ERR unknown command\r\n")
        finally:
            rf.close()
            conn.close()

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2)


class TestValkeyAndDatabaseAdapters(unittest.TestCase):
    """Verify RESP2 injection safety, Valkey fallback, and PostgreSQL adapter."""

    def test_resp2_command_framing_prevents_crlf_and_binary_injection(self) -> None:
        evil_key = "k\r\nDEL victim\r\n"
        evil_val = "v\r\n*1\r\n$4\r\nPING\r\n\x00bin"
        wire = encode_resp_command("SET", evil_key, evil_val)

        # Must be a single 3-element RESP array with exact byte lengths
        self.assertTrue(wire.startswith(b"*3\r\n$3\r\nSET\r\n"))
        stream = io.BytesIO(wire)
        decoded = read_resp_reply(stream)
        self.assertEqual(
            decoded,
            [b"SET", evil_key.encode("utf-8"), evil_val.encode("utf-8")],
        )
        # No trailing extra commands in stream
        self.assertEqual(stream.read(), b"")

        # Test primitive RESP2 reply types
        self.assertEqual(read_resp_reply(io.BytesIO(b"+PONG\r\n")), "PONG")
        self.assertEqual(read_resp_reply(io.BytesIO(b":42\r\n")), 42)
        self.assertIsNone(read_resp_reply(io.BytesIO(b"$-1\r\n")))
        self.assertIsNone(read_resp_reply(io.BytesIO(b"*-1\r\n")))
        with self.assertRaises(ValkeyProtocolError):
            read_resp_reply(io.BytesIO(b"-ERR bad arg\r\n"))

    def test_valkey_mock_tcp_server_commands_and_fallback(self) -> None:
        mock_srv = _MockValkeyServer(password="topsecret", expected_db=3)
        try:
            cache = ValkeyCache(
                f"valkey://:topsecret@127.0.0.1:{mock_srv.port}/3",
                allow_fallback=False,
            )
            try:
                self.assertTrue(cache.ping())
                self.assertTrue(cache.set_str("alpha", "hello", ttl_sec=120))
                self.assertEqual(cache.get_str("alpha"), "hello")
                self.assertIsNone(cache.get_str("missing_key"))

                self.assertTrue(cache.set_json("policy:user:u1", {"tier": "pro"}, ttl_sec=60))
                self.assertTrue(cache.set_json("policy:user:u2", {"tier": "agency"}, ttl_sec=60))
                self.assertEqual(cache.get_json("policy:user:u1"), {"tier": "pro"})

                self.assertEqual(cache.incr_with_ttl("rl:ip:1", ttl_sec=30), 1)
                self.assertEqual(cache.incr_with_ttl("rl:ip:1", ttl_sec=30), 2)

                removed = cache.delete_prefix("policy:user:")
                self.assertEqual(removed, 2)
                self.assertIsNone(cache.get_json("policy:user:u1"))
                self.assertEqual(cache.delete("alpha"), 1)

                health = cache.health_info()
                self.assertEqual(health["engine"], "valkey")
                self.assertTrue(health["connected"])
                self.assertGreaterEqual(health["latency_ms"], 0.0)
                self.assertGreaterEqual(health["hits"], 2)
                self.assertGreaterEqual(health["misses"], 2)
                self.assertNotIn("topsecret", str(health))
                self.assertIn("***", str(health["configured_url"]))
            finally:
                cache.close()
        finally:
            mock_srv.close()

        # Unreachable Valkey with allow_fallback=True seamlessly falls back to memory
        fb = ValkeyCache(
            "valkey://alice:my_secret_pw@127.0.0.1:19997/0",
            allow_fallback=True,
            connect_timeout_sec=0.1,
        )
        try:
            self.assertFalse(fb.ping())
            self.assertTrue(fb.set_json("fallback:k", {"ok": True}, ttl_sec=30))
            self.assertEqual(fb.get_json("fallback:k"), {"ok": True})
            self.assertEqual(fb.incr_with_ttl("rl:fb", ttl_sec=15), 1)
            self.assertEqual(fb.incr_with_ttl("rl:fb", ttl_sec=15), 2)
            fb_health = fb.health_info()
            self.assertEqual(fb_health["engine"], "memory")
            self.assertFalse(fb_health["connected"])
            self.assertNotIn("my_secret_pw", str(fb_health))
            self.assertIn("***", str(fb_health["configured_url"]))
        finally:
            fb.close()

        # Unreachable Valkey with allow_fallback=False raises ValkeyConnectionError on write
        strict = ValkeyCache(
            "valkey://127.0.0.1:19997/0",
            allow_fallback=False,
            connect_timeout_sec=0.1,
        )
        with self.assertRaises(ValkeyConnectionError):
            strict.set_str("k", "v")
        strict.close()

    def test_postgres_placeholder_adaptation_and_lazy_psycopg_handling(self) -> None:
        adapted = adapt_sql_placeholders(
            "SELECT '?' AS literal, * FROM users WHERE username = ? AND role = ? -- ignore ?",
            is_postgres=True,
        )
        self.assertEqual(
            adapted,
            "SELECT '?' AS literal, * FROM users WHERE username = %s AND role = %s -- ignore ?",
        )

        # Missing psycopg yields clear RuntimeError
        with patch.dict(sys.modules, {"psycopg": None}):
            with self.assertRaises(RuntimeError) as ctx:
                SaasDatabase(database_url="postgresql://user:secretpw@127.0.0.1:5432/videodl")
            self.assertIn("psycopg", str(ctx.exception))

        # Mocked psycopg verifies backend='postgres' and redacted DSN in health_info
        fake_cursor = MagicMock()
        fake_cursor.description = [("ok",)]
        fake_cursor.fetchone.return_value = (1,)
        fake_cursor.fetchall.return_value = []
        fake_cursor.rowcount = 0
        fake_conn = MagicMock()
        fake_conn.cursor.return_value = fake_cursor
        fake_psycopg = MagicMock()
        fake_psycopg.connect.return_value = fake_conn

        with patch.dict(sys.modules, {"psycopg": fake_psycopg}):
            pg_db = SaasDatabase(database_url="postgresql://videodl:pgsecret@pg.internal:5432/appdb")
            self.assertEqual(pg_db.backend, "postgres")
            health = pg_db.health_info()
            self.assertEqual(health["engine"], "postgres")
            self.assertTrue(health["connected"])
            self.assertNotIn("pgsecret", str(health))
            self.assertIn("***", str(health["location"]))
            pg_db.close()

    def test_postgres_discrete_env_sqlite_urls_validation_recovery_and_health_warnings(self) -> None:
        # 1. sqlite:/// URL support (memory + nested file path + malformed empty path)
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("POSTGRES_", "DATABASE_URL", "VALKEY_", "REDIS_"))
        }
        with patch.dict(os.environ, clean_env, clear=True):
            mem_db = SaasDatabase(database_url="sqlite:///:memory:")
            try:
                self.assertEqual(mem_db.backend, "sqlite")
                self.assertEqual(mem_db.fetchone("SELECT 1 AS ok"), {"ok": 1})
            finally:
                mem_db.close()

            with tempfile.TemporaryDirectory() as tmpdir:
                sqlite_file = Path(tmpdir) / "nested" / "app.db"
                url_db = SaasDatabase(database_url=f"sqlite:///{sqlite_file}")
                try:
                    self.assertEqual(url_db.backend, "sqlite")
                    self.assertTrue(sqlite_file.is_file())
                    url_db.execute(
                        "INSERT INTO system_settings (setting_key, setting_value, updated_by, updated_at) "
                        "VALUES (?, ?, ?, ?)",
                        ("sqlite_url_test", "ok", "qa", 1.0),
                    )
                    self.assertEqual(
                        url_db.fetchone(
                            "SELECT setting_value FROM system_settings WHERE setting_key = ?",
                            ("sqlite_url_test",),
                        ),
                        {"setting_value": "ok"},
                    )
                finally:
                    url_db.close()

            with self.assertRaises(ValueError):
                SaasDatabase(database_url="sqlite:///")

            # 2. Invalid DATABASE_URL schemes & control char / bounds validation fail closed
            for bad_url in (
                "mysql://user:pw@127.0.0.1:3306/app",
                "postgresq://user:pw@127.0.0.1:5432/app",
                "http://127.0.0.1:5432/app",
                "postgresql://:5432/app",
                "postgresql://user:pw\r\n@127.0.0.1:5432/app",
            ):
                with self.subTest(bad_url=bad_url):
                    with self.assertRaises(ValueError):
                        SaasDatabase(database_url=bad_url)

            with patch.dict(os.environ, {**clean_env, "DATABASE_URL": "mysql://db/app"}, clear=True):
                with self.assertRaises(ValueError):
                    SaasDatabase()

            for bad_kwargs in (
                {"sslmode": "bogus"},
                {"connect_timeout_sec": 0},
                {"connect_timeout_sec": 121},
                {"statement_timeout_ms": 99},
                {"statement_timeout_ms": 300_001},
                {"sslcert": "/etc/ssl/client.crt"},
                {"require_tls": True, "sslmode": "disable"},
                {"require_tls": True, "sslmode": "allow"},
                {"require_tls": True, "sslmode": "prefer"},
            ):
                with self.subTest(bad_pg_kwargs=bad_kwargs):
                    with self.assertRaises(ValueError):
                        SaasDatabase(
                            database_url="postgresql://u:pw@pg.internal:5432/app",
                            **bad_kwargs,
                        )

            with patch.dict(
                os.environ,
                {**clean_env, "POSTGRES_HOST": "bad host/name"},
                clear=True,
            ):
                with self.assertRaises(ValueError):
                    resolve_database_url_from_env()

        # 3. Discrete POSTGRES_* env vars + require_tls defaulting + psycopg connect kwargs
        def _make_fake_pg_conn(fail_first_select: bool = False) -> MagicMock:
            state = {"select_calls": 0}

            class _Cursor:
                description = [("ok",)]
                rowcount = 1

                def execute(self, sql: str, params: object = ()) -> None:
                    if fail_first_select and sql.strip().upper().startswith("SELECT 42"):
                        state["select_calls"] += 1
                        if state["select_calls"] == 1:
                            raise OperationalError("connection dropped mid-socket")

                def fetchone(self) -> tuple[int]:
                    return (1,)

                def fetchall(self) -> list[tuple[int]]:
                    return [(1,)]

                def close(self) -> None:
                    pass

            conn = MagicMock()
            conn.closed = False
            conn.broken = False
            conn.cursor.side_effect = lambda: _Cursor()
            return conn

        class OperationalError(Exception):
            pass

        conn_1 = _make_fake_pg_conn(fail_first_select=False)
        fake_psycopg = MagicMock()
        fake_psycopg.connect.return_value = conn_1

        pg_env = {
            **clean_env,
            "POSTGRES_HOST": "pg.prod.internal",
            "POSTGRES_PORT": "5433",
            "POSTGRES_USER": "svc_app",
            "POSTGRES_PASSWORD": "p@ss:w/rd#?1",
            "POSTGRES_DB": "videodl_prod",
            "POSTGRES_SSLROOTCERT": "/etc/ssl/pg-ca.crt",
            "POSTGRES_SSLCERT": "/etc/ssl/pg-client.crt",
            "POSTGRES_SSLKEY": "/etc/ssl/pg-client.key",
            "POSTGRES_CONNECT_TIMEOUT": "15",
            "POSTGRES_STATEMENT_TIMEOUT_MS": "4500",
            "POSTGRES_APPLICATION_NAME": "videodl-api",
            "POSTGRES_REQUIRE_TLS": "true",
        }
        with patch.dict(os.environ, pg_env, clear=True):
            with patch.dict(sys.modules, {"psycopg": fake_psycopg}):
                with patch.object(SaasDatabase, "_init_schema", lambda self: None):
                    pg_db = SaasDatabase()
                try:
                    self.assertEqual(pg_db.backend, "postgres")
                    _, connect_kwargs = fake_psycopg.connect.call_args
                    dsn_arg = fake_psycopg.connect.call_args[0][0]
                    self.assertIn("pg.prod.internal:5433/videodl_prod", dsn_arg)
                    self.assertEqual(connect_kwargs["autocommit"], True)
                    self.assertEqual(connect_kwargs["connect_timeout"], 15)
                    self.assertEqual(connect_kwargs["sslmode"], "require")
                    self.assertEqual(connect_kwargs["sslrootcert"], "/etc/ssl/pg-ca.crt")
                    self.assertEqual(connect_kwargs["sslcert"], "/etc/ssl/pg-client.crt")
                    self.assertEqual(connect_kwargs["sslkey"], "/etc/ssl/pg-client.key")
                    self.assertEqual(connect_kwargs["application_name"], "videodl-api")
                    self.assertEqual(connect_kwargs["options"], "-c statement_timeout=4500")

                    health = pg_db.health_info()
                    self.assertTrue(health["tls_enabled"])
                    self.assertEqual(health["sslmode"], "require")
                    self.assertTrue(health["is_remote"])
                    self.assertEqual(health["connect_timeout_sec"], 15)
                    self.assertEqual(health["security_warnings"], [])
                    self.assertNotIn("p@ss:w/rd#?1", str(health))
                finally:
                    pg_db.close()

        # 4. Automatic connection recovery on dropped remote connection (closed flag + OperationalError)
        dropped_conn = _make_fake_pg_conn(fail_first_select=True)
        recovered_conn_a = _make_fake_pg_conn(fail_first_select=False)
        recovered_conn_b = _make_fake_pg_conn(fail_first_select=False)
        rec_psycopg = MagicMock()
        rec_psycopg.connect.side_effect = [dropped_conn, recovered_conn_a, recovered_conn_b]

        with patch.dict(os.environ, clean_env, clear=True):
            with patch.dict(sys.modules, {"psycopg": rec_psycopg}):
                with patch.object(SaasDatabase, "_init_schema", lambda self: None):
                    rec_db = SaasDatabase(
                        database_url="postgresql://pg.internal:5432/appdb",
                        sslmode="prefer",
                    )
                try:
                    # (a) OperationalError on active connection triggers reconnect & succeeds
                    self.assertEqual(rec_db.fetchone("SELECT 42 AS ok"), {"ok": 1})
                    self.assertEqual(rec_psycopg.connect.call_count, 2)

                    # (b) closed=True before query triggers reconnect before executing
                    recovered_conn_a.closed = True
                    self.assertEqual(rec_db.fetchall("SELECT 1 AS ok"), [{"ok": 1}])
                    self.assertEqual(rec_psycopg.connect.call_count, 3)

                    # 5. health_info() security posture warnings for remote without TLS or password
                    warn_health = rec_db.health_info()
                    self.assertTrue(warn_health["is_remote"])
                    self.assertFalse(warn_health["tls_enabled"])
                    self.assertEqual(warn_health["sslmode"], "prefer")
                    warnings_joined = " | ".join(warn_health["security_warnings"])
                    self.assertIn("not enforcing TLS", warnings_joined)
                    self.assertIn("no password", warnings_joined)
                finally:
                    rec_db.close()

    def test_valkey_discrete_env_query_params_tls_context_auth_errors_and_health(self) -> None:
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("VALKEY_", "REDIS_", "POSTGRES_", "DATABASE_URL"))
        }
        special_pw = "vk@ss:w0rd/#?% 9"
        mock_srv = _MockValkeyServer(password=special_pw, expected_db=2)
        try:
            # 1. Discrete VALKEY_* env vars + special password chars + ValkeyCache.from_env()
            vk_env = {
                **clean_env,
                "VALKEY_HOST": "127.0.0.1",
                "VALKEY_PORT": str(mock_srv.port),
                "VALKEY_USERNAME": "svc_cache",
                "VALKEY_PASSWORD": special_pw,
                "VALKEY_DB": "2",
                "VALKEY_CONNECT_TIMEOUT": "0.5",
                "VALKEY_SOCKET_TIMEOUT": "0.8",
                "VALKEY_REQUIRED": "true",
            }
            with patch.dict(os.environ, vk_env, clear=True):
                env_cache = ValkeyCache.from_env()
                try:
                    self.assertTrue(env_cache.ping())
                    self.assertTrue(env_cache.set_str("discrete:k", "v_ok", ttl_sec=30))
                    self.assertEqual(env_cache.get_str("discrete:k"), "v_ok")
                    h = env_cache.health_info()
                    self.assertEqual(h["engine"], "valkey")
                    self.assertTrue(h["auth_configured"])
                    self.assertFalse(h["tls_enabled"])
                    self.assertFalse(h["allow_fallback"])
                    self.assertFalse(h["is_remote"])
                    self.assertEqual(h["security_warnings"], [])
                    self.assertNotIn(special_pw, str(h))
                finally:
                    env_cache.close()

            # 2. WRONGPASS and NOAUTH propagate ValkeyProtocolError immediately even with allow_fallback=True
            with patch.dict(os.environ, clean_env, clear=True):
                with self.assertRaises(ValkeyProtocolError) as wrong_ctx:
                    ValkeyCache(
                        f"valkey://:wrong_password@127.0.0.1:{mock_srv.port}/2",
                        allow_fallback=True,
                        connect_timeout_sec=0.3,
                    )
                self.assertIn("WRONGPASS", str(wrong_ctx.exception))

                with self.assertRaises(ValkeyProtocolError) as noauth_ctx:
                    ValkeyCache(
                        f"valkey://127.0.0.1:{mock_srv.port}/2",
                        allow_fallback=True,
                        connect_timeout_sec=0.3,
                    )
                self.assertIn("NOAUTH", str(noauth_ctx.exception))

                # Also verify runtime reconnect during get_str/set_str/incr_with_ttl propagates WRONGPASS
                encoded_pw = urllib.parse.quote(special_pw, safe="")
                runtime_cache = ValkeyCache(
                    f"valkey://:{encoded_pw}@127.0.0.1:{mock_srv.port}/2",
                    allow_fallback=True,
                    connect_timeout_sec=0.3,
                )
                try:
                    self.assertTrue(runtime_cache.set_str("before_rotate", "1", ttl_sec=30))
                    mock_srv.password = "rotated_secret"
                    runtime_cache.close()
                    runtime_cache._next_reconnect_at = 0.0
                    with self.assertRaises(ValkeyProtocolError):
                        runtime_cache.get_str("before_rotate")
                    runtime_cache._next_reconnect_at = 0.0
                    with self.assertRaises(ValkeyProtocolError):
                        runtime_cache.set_str("after_rotate", "2")
                    runtime_cache._next_reconnect_at = 0.0
                    with self.assertRaises(ValkeyProtocolError):
                        runtime_cache.incr_with_ttl("rl:rotate", ttl_sec=10)
                finally:
                    runtime_cache.close()
        finally:
            mock_srv.close()

        # 3. URL query params, validation guardrails, and TLS 1.2+ SSLContext configuration
        with patch.dict(os.environ, clean_env, clear=True):
            for bad_url in (
                "http://127.0.0.1:6379/0",
                "valkey://127.0.0.1:6379/0?ssl_cert_reqs=none",
                "valkey://127.0.0.1:6379/0?ssl_cert_reqs=optional",
                "valkey://127.0.0.1:6379/0?connect_timeout=0.01",
                "valkey://127.0.0.1:6379/0?socket_timeout=61.0",
                "valkey://127.0.0.1:6379/0?ssl_ca_certs=/etc/ssl/\ncacert.pem",
            ):
                with self.subTest(bad_valkey_url=bad_url):
                    with self.assertRaises(ValueError):
                        ValkeyCache(bad_url)

            with self.assertRaises(ValueError):
                ValkeyCache("valkey://:pw@127.0.0.1:6379/0", require_tls=True)
            with self.assertRaises(ValueError):
                ValkeyCache("valkey://127.0.0.1:6379/0", require_auth=True)
            with self.assertRaises(ValueError):
                ValkeyCache("valkeys://:pw@127.0.0.1:6379/0", tls_cert_file="/etc/ssl/client.crt")

            tls_srv = _MockValkeyServer(password="tls_secret", expected_db=0)
            try:
                mock_ctx = MagicMock()
                mock_ctx.wrap_socket.side_effect = lambda sock, server_hostname=None: sock
                real_create_conn = socket.create_connection

                def _redirect_conn(addr: tuple[str, int], timeout: float = 1.5) -> socket.socket:
                    self.assertEqual(addr, ("valkey.tls.internal", 6380))
                    return real_create_conn(("127.0.0.1", tls_srv.port), timeout=timeout)

                with (
                    patch("video_downloader.saas.valkey_client.ssl.create_default_context", return_value=mock_ctx) as mock_ssl_factory,
                    patch("video_downloader.saas.valkey_client.socket.create_connection", side_effect=_redirect_conn),
                ):
                    tls_cache = ValkeyCache(
                        "valkeys://:tls_secret@valkey.tls.internal:6380/0"
                        "?ssl_ca_certs=/etc/ssl/vk-ca.pem"
                        "&ssl_certfile=/etc/ssl/vk-client.crt"
                        "&ssl_keyfile=/etc/ssl/vk-client.key"
                        "&ssl_cert_reqs=required"
                        "&connect_timeout=2.5"
                        "&socket_timeout=3.5",
                        allow_fallback=False,
                        require_tls=True,
                        require_auth=True,
                    )
                    try:
                        mock_ssl_factory.assert_called_once_with(cafile="/etc/ssl/vk-ca.pem")
                        self.assertEqual(mock_ctx.minimum_version, ssl.TLSVersion.TLSv1_2)
                        self.assertEqual(mock_ctx.verify_mode, ssl.CERT_REQUIRED)
                        self.assertTrue(mock_ctx.check_hostname)
                        mock_ctx.load_cert_chain.assert_called_once_with(
                            certfile="/etc/ssl/vk-client.crt",
                            keyfile="/etc/ssl/vk-client.key",
                        )
                        mock_ctx.wrap_socket.assert_called_once()
                        self.assertEqual(
                            mock_ctx.wrap_socket.call_args.kwargs.get("server_hostname"),
                            "valkey.tls.internal",
                        )
                        self.assertEqual(tls_cache._connect_timeout_sec, 2.5)
                        self.assertEqual(tls_cache._socket_timeout_sec, 3.5)

                        tls_health = tls_cache.health_info()
                        self.assertTrue(tls_health["connected"])
                        self.assertTrue(tls_health["tls_enabled"])
                        self.assertTrue(tls_health["auth_configured"])
                        self.assertFalse(tls_health["allow_fallback"])
                        self.assertTrue(tls_health["is_remote"])
                        self.assertEqual(tls_health["security_warnings"], [])
                    finally:
                        tls_cache.close()
            finally:
                tls_srv.close()

            # 4. health_info() security posture warnings for unauthenticated plaintext remote Valkey
            unauth_remote = ValkeyCache(
                "valkey://valkey.untrusted.internal:6379/0",
                allow_fallback=True,
                connect_timeout_sec=0.05,
            )
            try:
                rem_health = unauth_remote.health_info()
                self.assertTrue(rem_health["is_remote"])
                self.assertFalse(rem_health["tls_enabled"])
                self.assertFalse(rem_health["auth_configured"])
                rem_warnings = " | ".join(rem_health["security_warnings"])
                self.assertIn("no password", rem_warnings)
                self.assertIn("unencrypted RESP2", rem_warnings)
            finally:
                unauth_remote.close()


class TestSaasPlatformEndToEnd(unittest.TestCase):
    """End-to-end tests for Auth, Quotas, Isolation, Sharing, Storefront, and Admin API."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.base_dir = Path(self._tmpdir.name)
        self.download_dir = self.base_dir / "downloads"
        self.db_path = self.base_dir / "saas.db"
        self.config = DownloaderConfig(
            download_dir=self.download_dir,
            max_concurrent_jobs=4,
            max_threads_per_file=4,
            per_domain_limit=2,
            allow_loopback=True,
        )
        self.server = create_web_server(
            config=self.config,
            host="127.0.0.1",
            port=0,
            enable_demo_streams=True,
            require_auth=True,
            db_path=self.db_path,
        )
        self.port = self.server.actual_port
        self._srv_thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._srv_thread.start()

    def tearDown(self) -> None:
        try:
            self.server.shutdown()
            self.server.server_close()
            self._srv_thread.join(timeout=3)
        finally:
            self._tmpdir.cleanup()

    def _req(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        *,
        token: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers: dict[str, str] = {"Host": f"127.0.0.1:{self.port}"}
        raw_body: bytes | None = None
        if body is not None:
            raw_body = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(raw_body))
            headers["Origin"] = f"http://127.0.0.1:{self.port}"
            headers["Sec-Fetch-Site"] = "same-origin"
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if extra_headers:
            headers.update(extra_headers)
        conn.request(method, path, body=raw_body, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, resp_headers, data

    def _login(self, username: str, password: str) -> tuple[str, dict]:
        status, _, raw = self._req(
            "POST",
            "/api/auth/login",
            {"username": username, "password": password},
        )
        self.assertEqual(status, 200, raw.decode("utf-8", errors="replace"))
        data = json.loads(raw.decode("utf-8"))
        return str(data["token"]), data

    def _poll_until_settled(self, token: str, job_ids: set[str], timeout_sec: float = 20.0) -> list[dict]:
        deadline = time.monotonic() + timeout_sec
        while time.monotonic() < deadline:
            status, _, raw = self._req("GET", "/api/jobs", token=token)
            self.assertEqual(status, 200)
            payload = json.loads(raw.decode("utf-8"))
            tracked = [j for j in payload["my_jobs"] if j["job_id"] in job_ids]
            if len(tracked) == len(job_ids) and all(
                j["status"] in ("completed", "failed", "cancelled") for j in tracked
            ):
                return tracked
            time.sleep(0.1)
        self.fail(f"Jobs {job_ids} did not settle within {timeout_sec}s")

    # ------------------------------------------------------------------
    # 1. Authentication, Rate Limiting, Self-Registration & Logout
    # ------------------------------------------------------------------
    def test_auth_enforcement_demo_accounts_rate_limit_register_and_logout(self) -> None:
        # Unauthenticated requests to protected endpoints must fail with 401
        for method, path, body in (
            ("GET", "/api/jobs", None),
            ("POST", "/api/jobs", {"url": f"http://127.0.0.1:{self.port}/demo-stream/youtube/a.mp4"}),
            ("POST", "/api/demo/seed", {}),
            ("POST", "/api/open-folder", {}),
            ("GET", "/api/shares", None),
            ("GET", "/api/auth/me", None),
            ("GET", "/api/users/directory", None),
            ("GET", "/api/admin/overview", None),
            ("GET", "/api/admin/agent-types", None),
            ("GET", "/api/admin/users", None),
            ("GET", "/api/admin/audit-logs", None),
            ("POST", "/api/admin/settings", {"site_name": "Hacked"}),
        ):
            with self.subTest(method=method, path=path):
                st, _, _ = self._req(method, path, body)
                self.assertEqual(st, 401)

        # Even when require_auth=False, invalid tokens are strictly rejected with 401
        with tempfile.TemporaryDirectory() as tmp2:
            legacy_srv = create_web_server(
                config=DownloaderConfig(download_dir=Path(tmp2), allow_loopback=True),
                host="127.0.0.1",
                port=0,
                require_auth=False,
                db_path=Path(tmp2) / "legacy.db",
            )
            legacy_port = legacy_srv.actual_port
            lt = threading.Thread(target=legacy_srv.serve_forever, daemon=True)
            lt.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", legacy_port, timeout=5)
                conn.request(
                    "GET",
                    "/api/jobs",
                    headers={"Host": f"127.0.0.1:{legacy_port}", "Authorization": "Bearer bogus"},
                )
                r = conn.getresponse()
                _ = r.read()
                self.assertEqual(r.status, 401)
                conn.close()
            finally:
                legacy_srv.shutdown()
                legacy_srv.server_close()
                lt.join(timeout=2)

        # Demo accounts listing
        st, _, raw = self._req("GET", "/api/auth/demo-accounts")
        self.assertEqual(st, 200)
        demo_accounts = json.loads(raw.decode("utf-8"))["accounts"]
        self.assertEqual(
            {a["username"] for a in demo_accounts},
            {"admin", "alex_pro", "sara_starter", "team_lead"},
        )

        # Login succeeds for all 4 demo accounts
        admin_tok, _ = self._login("admin", "Admin@2026!")
        self._login("alex_pro", "ProAgent@2026!")
        self._login("sara_starter", "Starter@2026!")
        self._login("team_lead", "Agency@2026!")

        # Wrong password -> 401; exceeding login_rate_limit_per_min -> 429
        st, _, _ = self._req(
            "POST",
            "/api/admin/settings",
            {"login_rate_limit_per_min": 3},
            token=admin_tok,
        )
        self.assertEqual(st, 200)
        for _ in range(3):
            st, _, _ = self._req(
                "POST",
                "/api/auth/login",
                {"username": "alex_pro", "password": "WrongPassword!"},
            )
            self.assertEqual(st, 401)
        st, _, _ = self._req(
            "POST",
            "/api/auth/login",
            {"username": "alex_pro", "password": "WrongPassword!"},
        )
        self.assertEqual(st, 429)

        # Self-registration always forces role='agent' (never admin)
        st, _, raw = self._req(
            "POST",
            "/api/auth/register",
            {
                "username": "creator_reg",
                "email": "creator_reg@example.com",
                "password": "StrongPassword!1",
                "display_name": "Creator Reg",
                "role": "admin",
            },
        )
        self.assertEqual(st, 201)
        reg_data = json.loads(raw.decode("utf-8"))
        self.assertEqual(reg_data["user"]["role"], "agent")
        self.assertEqual(reg_data["user"]["agent_type_slug"], "starter")
        reg_tok = reg_data["token"]

        # Logout invalidates token in both DB and Valkey cache immediately
        st, _, _ = self._req("POST", "/api/auth/logout", {}, token=reg_tok)
        self.assertEqual(st, 200)
        st, _, _ = self._req("GET", "/api/auth/me", token=reg_tok)
        self.assertEqual(st, 401)
        st, _, _ = self._req("GET", "/api/jobs", token=reg_tok)
        self.assertEqual(st, 401)

    # ------------------------------------------------------------------
    # 2. Platform Entitlements & Atomic Batch Rollback
    # ------------------------------------------------------------------
    def test_platform_entitlements_thread_caps_and_atomic_batch_rollback(self) -> None:
        sara_tok, _ = self._login("sara_starter", "Starter@2026!")
        alex_tok, _ = self._login("alex_pro", "ProAgent@2026!")

        # Starter cannot download facebook, tiktok, or instagram
        for disallowed_plat in ("facebook", "tiktok", "instagram"):
            with self.subTest(disallowed_platform=disallowed_plat):
                st, _, _ = self._req(
                    "POST",
                    "/api/jobs",
                    {"url": f"http://127.0.0.1:{self.port}/demo-stream/{disallowed_plat}/clip.mp4"},
                    token=sara_tok,
                )
                self.assertEqual(st, 403)

        # Mixed batch (valid youtube + disallowed tiktok) rolls back atomically
        st, _, _ = self._req(
            "POST",
            "/api/jobs",
            {
                "items": [
                    {"url": f"http://127.0.0.1:{self.port}/demo-stream/youtube/ok.mp4"},
                    {"url": f"http://127.0.0.1:{self.port}/demo-stream/tiktok/bad.mp4"},
                ]
            },
            token=sara_tok,
        )
        self.assertEqual(st, 403)
        st, _, raw = self._req("GET", "/api/jobs", token=sara_tok)
        sara_view = json.loads(raw.decode("utf-8"))
        self.assertEqual(sara_view["my_jobs"], [])
        self.assertEqual(sara_view["quota"]["daily_downloads_used"], 0)
        self.assertEqual(sara_view["quota"]["reserved_storage_bytes"], 0)

        # Pro agent CAN download facebook, tiktok, youtube; threads capped at 4
        st, _, raw = self._req(
            "POST",
            "/api/jobs",
            {
                "items": [
                    {"url": f"http://127.0.0.1:{self.port}/demo-stream/facebook/fb.mp4", "threads": 16},
                    {"url": f"http://127.0.0.1:{self.port}/demo-stream/tiktok/tt.mp4", "threads": 8},
                    {"url": f"http://127.0.0.1:{self.port}/demo-stream/youtube/yt.mp4"},
                ]
            },
            token=alex_tok,
        )
        self.assertEqual(st, 201)
        created = json.loads(raw.decode("utf-8"))["jobs"]
        self.assertEqual(len(created), 3)
        self.assertTrue(all(j["threads_allocated"] <= 4 for j in created))
        settled = self._poll_until_settled(alex_tok, {j["job_id"] for j in created})
        self.assertTrue(all(j["status"] == "completed" for j in settled))

    # ------------------------------------------------------------------
    # 3. Pre-Flight & Mid-Stream Storage Quota Enforcement + Delete Reclaim
    # ------------------------------------------------------------------
    def test_storage_quota_preflight_midstream_abort_and_delete_reclaim(self) -> None:
        admin_tok, _ = self._login("admin", "Admin@2026!")
        sara_tok, _ = self._login("sara_starter", "Starter@2026!")
        alex_tok, _ = self._login("alex_pro", "ProAgent@2026!")

        # Part A: Set Sara custom storage limit to 1 MB -> 2.4 MB youtube demo fails pre-flight
        st, _, _ = self._req(
            "POST",
            "/api/admin/users/usr_sara_starter",
            {"custom_max_storage_bytes": 1024 * 1024},
            token=admin_tok,
        )
        self.assertEqual(st, 200)
        st, _, raw = self._req(
            "POST",
            "/api/jobs",
            {"url": f"http://127.0.0.1:{self.port}/demo-stream/youtube/too-big.mp4"},
            token=sara_tok,
        )
        self.assertEqual(st, 403)
        self.assertIn("quota", json.loads(raw.decode("utf-8"))["error"].lower())

        # Demo seed also fails cleanly with 0 reservations when quota insufficient
        st, _, _ = self._req("POST", "/api/demo/seed", {}, token=sara_tok)
        self.assertEqual(st, 403)

        # Part B: Mid-download quota abort when actual Content-Length > 2 MB limit
        class OversizedStreamHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: object) -> None:
                pass

            def do_HEAD(self) -> None:
                self.send_response(200)
                self.send_header("Content-Length", str(4 * 1024 * 1024))
                self.end_headers()

            def do_GET(self) -> None:
                self.send_response(200)
                self.send_header("Content-Length", str(4 * 1024 * 1024))
                self.end_headers()
                try:
                    for _ in range(8):
                        self.wfile.write(b"Q" * 65536)
                        self.wfile.flush()
                        time.sleep(0.02)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return

        big_srv, big_port, big_thread = _start_http_server(OversizedStreamHandler)
        try:
            st, _, _ = self._req(
                "POST",
                "/api/admin/users/usr_sara_starter",
                {"custom_max_storage_bytes": 2 * 1024 * 1024},
                token=admin_tok,
            )
            self.assertEqual(st, 200)

            st, _, raw = self._req(
                "POST",
                "/api/jobs",
                {"url": f"http://127.0.0.1:{big_port}/oversized.mp4", "title": "Oversized"},
                token=sara_tok,
            )
            self.assertEqual(st, 201)
            mid_job_id = json.loads(raw.decode("utf-8"))["jobs"][0]["job_id"]

            settled = self._poll_until_settled(sara_tok, {mid_job_id})
            self.assertEqual(settled[0]["status"], "failed")
            self.assertIn("quota", (settled[0].get("error_message") or "").lower())
            sara_dir = self.download_dir / "users" / "usr_sara_starter"
            if sara_dir.exists():
                self.assertEqual(list(sara_dir.iterdir()), [])
        finally:
            big_srv.shutdown()
            big_srv.server_close()
            big_thread.join(timeout=2)

        # Part C: Clear override, complete download, share, delete file -> quota reclaimed & share revoked
        st, _, _ = self._req(
            "POST",
            "/api/admin/users/usr_sara_starter",
            {"custom_max_storage_bytes": None},
            token=admin_tok,
        )
        self.assertEqual(st, 200)

        st, _, raw = self._req(
            "POST",
            "/api/jobs",
            {"url": f"http://127.0.0.1:{self.port}/demo-stream/vimeo/reclaim-test.mp4"},
            token=sara_tok,
        )
        self.assertEqual(st, 201)
        vim_id = json.loads(raw.decode("utf-8"))["jobs"][0]["job_id"]
        settled_vim = self._poll_until_settled(sara_tok, {vim_id})
        self.assertEqual(settled_vim[0]["status"], "completed")
        vim_path = Path(settled_vim[0]["output_path"])
        self.assertTrue(vim_path.is_file())

        st, _, raw = self._req("GET", "/api/auth/me", token=sara_tok)
        self.assertEqual(
            json.loads(raw.decode("utf-8"))["quota"]["used_storage_bytes"],
            DEMO_STREAM_SIZES["vimeo"],
        )

        st, _, _ = self._req(
            "POST",
            f"/api/jobs/{vim_id}/share",
            {"recipient": "alex_pro"},
            token=sara_tok,
        )
        self.assertEqual(st, 201)

        st, _, raw = self._req("POST", f"/api/jobs/{vim_id}/delete", {}, token=sara_tok)
        self.assertEqual(st, 200)
        del_payload = json.loads(raw.decode("utf-8"))
        self.assertTrue(del_payload["file_deleted"])
        self.assertEqual(del_payload["quota"]["used_storage_bytes"], 0)
        self.assertFalse(vim_path.exists())

        st, _, raw = self._req("GET", "/api/shares", token=alex_tok)
        self.assertEqual(json.loads(raw.decode("utf-8"))["inbound"], [])

    # ------------------------------------------------------------------
    # 4. Strict Multi-Tenant Download Isolation (IDOR Protection)
    # ------------------------------------------------------------------
    def test_strict_multi_tenant_isolation_and_idor_protection(self) -> None:
        alex_tok, _ = self._login("alex_pro", "ProAgent@2026!")
        sara_tok, _ = self._login("sara_starter", "Starter@2026!")

        st, _, raw = self._req(
            "POST",
            "/api/jobs",
            {"url": f"http://127.0.0.1:{self.port}/demo-stream/youtube/alex-private.mp4"},
            token=alex_tok,
        )
        self.assertEqual(st, 201)
        alex_job_id = json.loads(raw.decode("utf-8"))["jobs"][0]["job_id"]
        settled = self._poll_until_settled(alex_tok, {alex_job_id})
        self.assertEqual(settled[0]["status"], "completed")

        alex_file = Path(settled[0]["output_path"])
        self.assertTrue(alex_file.is_file())
        self.assertTrue(
            alex_file.resolve().is_relative_to((self.download_dir / "users" / "usr_alex_pro").resolve())
        )

        # Sara cannot see Alex's job
        st, _, raw = self._req("GET", "/api/jobs", token=sara_tok)
        self.assertEqual(st, 200)
        sara_jobs = json.loads(raw.decode("utf-8"))
        self.assertEqual(sara_jobs["my_jobs"], [])
        self.assertEqual(sara_jobs["shared_with_me"], [])

        # Sara cannot access, cancel, delete, open-folder, or share Alex's job
        for method, path, body in (
            ("POST", f"/api/jobs/{alex_job_id}/cancel", {}),
            ("POST", f"/api/jobs/{alex_job_id}/delete", {}),
            ("POST", f"/api/jobs/{alex_job_id}/open-folder", {}),
            ("GET", f"/api/jobs/{alex_job_id}/file", None),
            ("POST", f"/api/jobs/{alex_job_id}/share", {"recipient": "sara_starter"}),
        ):
            with self.subTest(idor_method=method, idor_path=path):
                st, _, _ = self._req(method, path, body, token=sara_tok)
                self.assertEqual(st, 403)

    # ------------------------------------------------------------------
    # 5. User-to-User Sharing, Share Quotas, Streaming & Revocation
    # ------------------------------------------------------------------
    def test_user_to_user_sharing_quotas_streaming_and_revocation(self) -> None:
        sara_tok, _ = self._login("sara_starter", "Starter@2026!")
        alex_tok, _ = self._login("alex_pro", "ProAgent@2026!")

        # Starter demo seed respects max_concurrent_jobs=2 (spawns 2 jobs), then submit 3rd job
        st, _, raw = self._req("POST", "/api/demo/seed", {}, token=sara_tok)
        self.assertEqual(st, 201)
        seeded = json.loads(raw.decode("utf-8"))["jobs"]
        self.assertEqual(len(seeded), 2)
        j1, j2 = [j["job_id"] for j in seeded]
        self._poll_until_settled(sara_tok, {j1, j2})

        st, _, raw = self._req(
            "POST",
            "/api/jobs",
            {"url": f"http://127.0.0.1:{self.port}/demo-stream/direct_media/share-slot-3.mp4"},
            token=sara_tok,
        )
        self.assertEqual(st, 201)
        j3 = json.loads(raw.decode("utf-8"))["jobs"][0]["job_id"]
        self._poll_until_settled(sara_tok, {j3})

        # 1. Sara shares j1 with alex_pro -> 201
        st, _, raw = self._req(
            "POST",
            f"/api/jobs/{j1}/share",
            {"recipient": "alex_pro", "note": "Review clip 1", "expires_in_hours": 12},
            token=sara_tok,
        )
        self.assertEqual(st, 201)
        share_1_id = json.loads(raw.decode("utf-8"))["share"]["share_id"]

        # 2. Sara cannot share j1 with a second recipient (max_recipients_per_download=1) -> 403
        st, _, _ = self._req(
            "POST",
            f"/api/jobs/{j1}/share",
            {"recipient": "team_lead"},
            token=sara_tok,
        )
        self.assertEqual(st, 403)

        # 3. Sara shares j2 with team_lead -> 201 (hits max_shared_downloads=2)
        st, _, _ = self._req(
            "POST",
            f"/api/jobs/{j2}/share",
            {"recipient": "team_lead"},
            token=sara_tok,
        )
        self.assertEqual(st, 201)

        # 4. Sara cannot share j3 (max_shared_downloads=2 exceeded) -> 403
        st, _, _ = self._req(
            "POST",
            f"/api/jobs/{j3}/share",
            {"recipient": "alex_pro"},
            token=sara_tok,
        )
        self.assertEqual(st, 403)

        # 5. Alex sees j1 in shared_with_me (output_path redacted, file_name preserved) & streams Range
        st, _, raw = self._req("GET", "/api/jobs", token=alex_tok)
        self.assertEqual(st, 200)
        shared_items = json.loads(raw.decode("utf-8"))["shared_with_me"]
        self.assertEqual(len(shared_items), 1)
        self.assertEqual(shared_items[0]["job_id"], j1)
        self.assertIsNone(shared_items[0]["output_path"])
        self.assertTrue(shared_items[0]["file_name"])

        st, hdrs, chunk = self._req(
            "GET",
            f"/api/jobs/{j1}/file",
            token=alex_tok,
            extra_headers={"Range": "bytes=0-27"},
        )
        self.assertEqual(st, 206)
        self.assertTrue(hdrs.get("content-range", "").startswith("bytes 0-27/"))
        self.assertEqual(chunk[4:12], b"ftypisom")

        st, _, raw = self._req("GET", "/api/shares", token=alex_tok)
        self.assertEqual(json.loads(raw.decode("utf-8"))["inbound"][0]["access_count"], 1)

        # 6. Sara revokes share_1 -> Alex immediately blocked (403) and Sara's quota slot freed
        st, _, _ = self._req("POST", f"/api/shares/{share_1_id}/revoke", {}, token=sara_tok)
        self.assertEqual(st, 200)

        st, _, _ = self._req("GET", f"/api/jobs/{j1}/file", token=alex_tok)
        self.assertEqual(st, 403)

        st, _, _ = self._req(
            "POST",
            f"/api/jobs/{j3}/share",
            {"recipient": "alex_pro"},
            token=sara_tok,
        )
        self.assertEqual(st, 201)

    # ------------------------------------------------------------------
    # 6. Admin RBAC, Valkey Cache Invalidation, Viewer Role & Storefront
    # ------------------------------------------------------------------
    def test_admin_rbac_user_disable_catalog_and_storefront_upgrade(self) -> None:
        admin_tok, _ = self._login("admin", "Admin@2026!")
        sara_tok, _ = self._login("sara_starter", "Starter@2026!")
        alex_tok, _ = self._login("alex_pro", "ProAgent@2026!")
        lead_tok, _ = self._login("team_lead", "Agency@2026!")

        # Non-admins strictly receive 403 across all admin endpoints
        for non_admin_tok in (sara_tok, alex_tok, lead_tok):
            for method, path, body in (
                ("GET", "/api/admin/overview", None),
                ("GET", "/api/admin/agent-types", None),
                ("POST", "/api/admin/agent-types", {"slug": "evil", "name": "Evil", "allowed_platforms": ["youtube"]}),
                ("GET", "/api/admin/users", None),
                ("POST", "/api/admin/users", {"username": "x", "email": "x@x.com", "password": "Password!9"}),
                ("POST", "/api/admin/users/usr_sara_starter", {"role": "admin"}),
                ("GET", "/api/admin/audit-logs", None),
                ("POST", "/api/admin/settings", {"site_name": "Evil"}),
            ):
                st, _, _ = self._req(method, path, body, token=non_admin_tok)
                self.assertEqual(st, 403, (method, path, st))

        # Admin creates a new commercial plan & verifies storefront catalog exposes it
        st, _, raw = self._req(
            "POST",
            "/api/admin/agent-types",
            {
                "slug": "studio_vip",
                "name": "Studio VIP",
                "tagline": "Custom VIP tier",
                "badge_text": "VIP",
                "price_monthly_usd": 79.0,
                "price_annual_usd": 790.0,
                "allowed_platforms": ["youtube", "vimeo", "tiktok"],
                "max_storage_bytes": 50 * 1024 * 1024 * 1024,
                "can_share_downloads": True,
                "max_shared_downloads": 300,
                "max_recipients_per_download": 30,
                "max_concurrent_jobs": 10,
                "max_threads_per_file": 8,
                "max_daily_downloads": 1000,
                "retention_days": 180,
                "is_active_for_sale": True,
                "is_featured": False,
                "sort_order": 5,
            },
            token=admin_tok,
        )
        self.assertEqual(st, 200)
        st, _, raw = self._req("GET", "/api/catalog/plans")
        self.assertIn("studio_vip", {p["slug"] for p in json.loads(raw.decode("utf-8"))["plans"]})

        # Admin creates a viewer account; viewer cannot start downloads (403)
        st, _, raw = self._req(
            "POST",
            "/api/admin/users",
            {
                "username": "auditor_view",
                "email": "auditor@example.com",
                "password": "ViewerPass@2026",
                "role": "viewer",
                "agent_type_slug": "enterprise",
            },
            token=admin_tok,
        )
        self.assertEqual(st, 201)
        viewer_id = json.loads(raw.decode("utf-8"))["user"]["user_id"]
        viewer_tok, _ = self._login("auditor_view", "ViewerPass@2026")

        st, _, _ = self._req(
            "POST",
            "/api/jobs",
            {"url": f"http://127.0.0.1:{self.port}/demo-stream/youtube/view.mp4"},
            token=viewer_tok,
        )
        self.assertEqual(st, 403)
        st, _, _ = self._req("POST", "/api/demo/seed", {}, token=viewer_tok)
        self.assertEqual(st, 403)

        # Admin disables viewer -> active session immediately returns 401
        st, _, _ = self._req(
            "POST",
            f"/api/admin/users/{viewer_id}",
            {"is_active": False},
            token=admin_tok,
        )
        self.assertEqual(st, 200)
        st, _, _ = self._req("GET", "/api/auth/me", token=viewer_tok)
        self.assertEqual(st, 401)

        # Admin overview & audit logs
        st, _, raw = self._req("GET", "/api/admin/overview", token=admin_tok)
        self.assertEqual(st, 200)
        overview = json.loads(raw.decode("utf-8"))
        self.assertGreater(overview["mrr_usd"], 0.0)
        self.assertEqual(overview["database"]["engine"], "sqlite")
        self.assertEqual(overview["cache"]["engine"], "memory")

        st, _, raw = self._req("GET", "/api/admin/audit-logs?limit=20", token=admin_tok)
        self.assertEqual(st, 200)
        self.assertGreaterEqual(len(json.loads(raw.decode("utf-8"))["logs"]), 4)

        # Sara upgrades to 'pro' via storefront -> immediately unlocks tiktok/facebook & 2 GB storage
        st, _, raw = self._req(
            "POST",
            "/api/billing/subscribe",
            {"agent_type_slug": "pro", "billing_cycle": "annual"},
            token=sara_tok,
        )
        self.assertEqual(st, 200)
        sub_res = json.loads(raw.decode("utf-8"))
        self.assertEqual(sub_res["user"]["agent_type_slug"], "pro")
        self.assertEqual(sub_res["quota"]["max_storage_bytes"], 2 * 1024 * 1024 * 1024)

        # Verify /api/auth/me immediately reflects Pro entitlements (Valkey policy cache invalidated)
        st, _, raw = self._req("GET", "/api/auth/me", token=sara_tok)
        self.assertEqual(st, 200)
        me_data = json.loads(raw.decode("utf-8"))["user"]
        self.assertIn("tiktok", me_data["allowed_platforms"])
        self.assertIn("facebook", me_data["allowed_platforms"])

        # Sara can now immediately download tiktok!
        st, _, raw = self._req(
            "POST",
            "/api/jobs",
            {"url": f"http://127.0.0.1:{self.port}/demo-stream/tiktok/unlocked.mp4"},
            token=sara_tok,
        )
        self.assertEqual(st, 201)
        tt_id = json.loads(raw.decode("utf-8"))["jobs"][0]["job_id"]
        settled_tt = self._poll_until_settled(sara_tok, {tt_id})
        self.assertEqual(settled_tt[0]["status"], "completed")


if __name__ == "__main__":
    unittest.main()
