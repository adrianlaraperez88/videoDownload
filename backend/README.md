# VideoDownloader Multi-Tenant SaaS Backend

Pure-Python multi-threaded video downloader backend with SSRF protection, integrity verification, dual SQLite WAL / PostgreSQL 16 persistence, and Valkey 8 RESP2 session/policy caching.

## Architecture

- **Core Engine (`src/video_downloader/core/`)**:
  - `security.py`: SSRF IP validation, connect-time IP pinning (`SafeHTTPConnection` / `SafeHTTPSConnection`), safe redirect validation, filename sanitization, and atomic file reservation.
  - `segmented_downloader.py`: Parallel HTTP byte-range downloads with strict `Content-Range` validation, cancellation cleanup, and SHA-256 checksum computation.
  - `orchestrator.py`: Multi-job concurrent worker pool with per-domain semaphores, per-user physical download isolation (`<download_dir>/users/<owner_id>/`), live quota monitoring, and terminal DB synchronization.
- **SaaS Domain Layer (`src/video_downloader/saas/`)**:
  - `db.py`: Unified thread-safe `SaasDatabase` supporting PostgreSQL 16 (`psycopg`) and stdlib SQLite WAL mode with automatic `?` -> `%s` placeholder translation.
  - `valkey_client.py`: Pure-Python RESP2 TCP client (`ValkeyCache`) with length-prefixed bulk-string framing and automatic in-memory TTL fallback.
  - `auth.py`: PBKDF2-HMAC-SHA256 password hashing, SHA-256 session tokens, custom exception hierarchy, and `EffectiveAgentPolicy`.
  - `service.py`: Commercial agent plans (`starter`, `pro`, `agency`, `enterprise`), demo accounts, strict tenant isolation, user-to-user download sharing, storefront billing, and admin operations.
- **HTTP & REST API (`src/video_downloader/web/server.py`)**:
  - Serves REST APIs under `/api/*`, optional synthetic demo MP4 streams under `/demo-stream/*`, Angular SPA static bundle (when built), and legacy `/static/*` fallback assets.

## Environment Variables

### PostgreSQL Configuration (DSN or Discrete External Instance)

| Variable | Default | Description |
| --- | --- | --- |
| `DATABASE_URL` | *(unset -> discrete / SQLite)* | PostgreSQL DSN (e.g. `postgresql://videodl:videodl_secret_2026@postgres:5432/videodl`). |
| `POSTGRES_HOST` | *(unset)* | External PostgreSQL hostname or IP when `DATABASE_URL` is not set. |
| `POSTGRES_PORT` | `5432` | PostgreSQL TCP port (`1`-`65535`). |
| `POSTGRES_USER` | `videodl` | PostgreSQL username. |
| `POSTGRES_PASSWORD` | *(unset)* | PostgreSQL password. |
| `POSTGRES_DB` | `videodl` | PostgreSQL database name. |
| `POSTGRES_SSLMODE` | `prefer` (`require` when TLS required) | PostgreSQL TLS mode (`disable`, `allow`, `prefer`, `require`, `verify-ca`, `verify-full`). |
| `POSTGRES_SSLROOTCERT` | *(unset)* | Path to PostgreSQL CA certificate file for `verify-ca` / `verify-full`. |
| `POSTGRES_CONNECT_TIMEOUT` | `10` | PostgreSQL connect timeout in seconds (`1`-`120`). |
| `POSTGRES_REQUIRE_TLS` | `false` | Require TLS (`require` / `verify-ca` / `verify-full`) for PostgreSQL connections. |

### Valkey Configuration (DSN or Discrete External Instance)

| Variable | Default | Description |
| --- | --- | --- |
| `VALKEY_URL` | *(unset -> discrete / Memory)* | Valkey 8 / Redis DSN (`valkey://` or `valkeys://`, e.g. `valkey://:valkey_secret_2026@valkey:6379/0`). |
| `VALKEY_HOST` | *(unset)* | External Valkey hostname or IP when `VALKEY_URL` is not set. |
| `VALKEY_PORT` | `6379` | Valkey TCP port (`1`-`65535`). |
| `VALKEY_PASSWORD` | *(unset)* | Valkey password (`AUTH` / `REDIS_PASSWORD` fallback). |
| `VALKEY_TLS` | `false` | Enable TLS (`valkeys://`) when constructing DSN from discrete `VALKEY_*` vars. |
| `VALKEY_TLS_CA_FILE` | *(unset)* | Path to Valkey TLS CA certificate bundle. |
| `VALKEY_CONNECT_TIMEOUT` | `1.5` | Valkey TCP connect timeout in seconds (`0.05`-`60.0`). |
| `VALKEY_SOCKET_TIMEOUT` | `2.0` | Valkey socket read/write timeout in seconds (`0.05`-`60.0`). |
| `VALKEY_REQUIRED` | `false` | Disable in-memory fallback and require active Valkey connectivity at startup. |
| `VALKEY_REQUIRE_TLS` | `false` | Reject non-TLS `valkey://` URLs. |
| `VALKEY_REQUIRE_AUTH` | `false` | Reject Valkey configurations without password authentication. |

## Serve CLI Flags

`video-downloader serve` supports explicit overrides for external PostgreSQL and Valkey instances:

- PostgreSQL: `--database-url`, `--postgres-sslmode`, `--postgres-sslrootcert`, `--postgres-connect-timeout`, `--postgres-require-tls`
- Valkey: `--valkey-url`, `--valkey-tls-ca-file`, `--valkey-connect-timeout`, `--valkey-socket-timeout`, `--valkey-required`, `--valkey-require-tls`, `--valkey-require-auth`

## Running Locally

```powershell
# SQLite + in-memory cache with authentication enabled
.\run.ps1 serve --enable-demo-streams

# Or against PostgreSQL + authenticated Valkey containers
.\run.ps1 docker-infra
$env:DATABASE_URL="postgresql://videodl:videodl_secret_2026@127.0.0.1:5432/videodl"
$env:VALKEY_URL="valkey://:valkey_secret_2026@127.0.0.1:6379/0"
.\run.ps1 serve --enable-demo-streams
```

## Key API Endpoints

- `GET /api/health` — Infrastructure & service health status
- `POST /api/auth/login`, `POST /api/auth/register`, `POST /api/auth/logout`, `GET /api/auth/me`, `GET /api/auth/demo-accounts`
- `GET /api/users/directory` — Peer user directory for sharing
- `GET /api/catalog/plans`, `POST /api/billing/subscribe`
- `GET /api/jobs`, `POST /api/jobs`, `POST /api/jobs/<id>/cancel`, `POST /api/jobs/<id>/delete`, `GET /api/jobs/<id>/file`, `POST /api/jobs/<id>/open-folder`, `POST /api/open-folder`, `POST /api/demo/seed`
- `POST /api/jobs/<id>/share`, `GET /api/shares`, `POST /api/shares/<share_id>/revoke`
- `GET /api/admin/overview`, `GET/POST /api/admin/agent-types`, `GET/POST /api/admin/users`, `POST /api/admin/users/<user_id>`, `GET /api/admin/audit-logs`, `POST /api/admin/settings`
