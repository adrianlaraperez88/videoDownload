# VideoForge Cloud — Multi-Thread Enterprise Video Downloader SaaS

A full-stack, multi-tenant video downloading SaaS platform for Windows, Linux, and macOS featuring a **Two-Tier Concurrency Engine** (job-level worker pool with per-domain rate semaphores + intra-file HTTP `Range` byte-segment worker threads), an **Angular 21 SPA Frontend**, a **Python REST API & SaaS Control Plane** (RBAC, commercial Agent Types, storage quotas, and user-to-user download sharing), **PostgreSQL 16** (with automatic **SQLite WAL** fallback), **Valkey 8** (with in-memory TTL fallback), a **CLI**, and a **Zero-Trust Security Layer** (SSRF connect-time IP pinning, DNS-rebinding defense, Windows path-traversal/reserved-name sanitization, CSRF/Host guards, and SHA-256 verification).

---

## 1. Full-Stack Architecture & SaaS Workflows

### Stack Overview
| Layer | Technology | Purpose |
| :--- | :--- | :--- |
| **Frontend SPA** | **Angular 21** (`frontend/`) | Dark-mode glassmorphic SaaS UI: Downloader Workspace, Shared Downloads Hub, Ready-to-Sale Storefront, and Admin Control Center |
| **Backend & Orchestrator** | **Python 3.12** (`src/video_downloader/`) | `ThreadingHTTPServer` REST API, Two-Tier multi-thread download engine, SSRF pinning, and `yt-dlp` adapter |
| **Primary Database** | **PostgreSQL 16** (`SQLite WAL` fallback) | Multi-tenant users, commercial Agent Types, subscriptions, job storage accounting, shares, and audit logs |
| **Cache & Rate Limiting** | **Valkey 8** (`Memory TTL` fallback) | Session caching, live policy/quota cache invalidation, login rate limiting, and real-time job progress cache |
| **Containers** | **Docker Compose** (`docker-compose.yml`, `docker-compose.dev.yml`) | Full-stack orchestration (`postgres`, `valkey`, `backend`, `frontend` Nginx / `ng serve`) |

### Multi-Tenant RBAC, Agent Types & Quotas
- **RBAC Roles**:
  - `admin`: Full access to Admin Control Center, Agent Type plan builder, user management, per-agent custom overrides, global settings, and audit logs.
  - `manager` / `agent`: Can run multi-thread downloads within plan entitlements, manage personal storage quota, and share completed videos with peers.
  - `viewer`: Read-only access to downloads shared with them (`POST /api/jobs` returns `403`).
- **Ready-to-Sale Commercial Agent Types**:
  - **Starter Free (`starter`)**: 4 core platforms (`youtube`, `vimeo`, `reddit`, `direct_media`), `50 MB` storage, `2` threads/file, `2` active shares.
  - **Creator Pro (`pro`)**: 10 platforms, `2 GB` storage, `4` threads/file, `25` active shares (`$19/mo` or `$180/yr`).
  - **Agency Team (`agency`)**: 14 platforms, `25 GB` storage, `8` threads/file, `150` active shares (`$49/mo` or `$468/yr`).
  - **Enterprise Max (`enterprise`)**: All 16 platforms, `250 GB` storage, `16` threads/file, `1,000` active shares (`$149/mo` or `$1,428/yr`).
  - Admins can create or edit custom Agent Types and per-user quota/platform overrides at runtime in the Admin Control Center.
- **Storage Quotas & Space Reclamation**:
  - Every job atomically reserves estimated bytes before queuing and enforces `used + reserved <= max_storage_bytes` during download progress.
  - Deleting a job (`POST /api/jobs/<job_id>/delete`) unlinks the file from disk, revokes active shares for that job, and reclaims storage quota immediately.
- **User-to-User Download Sharing**:
  - Owners can share completed jobs (`POST /api/jobs/<job_id>/share`) with optional notes and expiration hours, subject to `max_shared_downloads` and `max_recipients_per_download`.
  - Recipients access shared videos through `/api/shares` and stream/download via `GET /api/jobs/<job_id>/file` without seeing host filesystem paths or deleting owner files. Owners or admins can revoke access anytime (`POST /api/shares/<share_id>/revoke`).

### Docker Compose & Frontend Workflows

```powershell
# 1. Start full production stack (PostgreSQL 16 + Valkey 8 + Backend + Angular Nginx on :4200)
.\run.ps1 docker-up

# 2. Start developer live-reload stack (Backend + ng serve on :4200)
.\run.ps1 docker-dev

# 3. Start only PostgreSQL 16 + Valkey 8 infrastructure for local Python development
.\run.ps1 docker-infra

# 4. Build Angular 21 production bundle locally (outputs to frontend/dist/frontend/browser)
.\run.ps1 build-ui

# 5. Stop Docker Compose stack
.\run.ps1 docker-down
```

*(When `frontend/dist/frontend/browser/index.html` is built, `.\run.ps1 serve` automatically serves the Angular 21 SPA directly from `http://127.0.0.1:8765`.)*

---

## 2. Project-Local Environment Setup (No Extra Python Installations Needed)

This project is configured with a **project-local virtual environment (`.venv`)** inside the repository folder (`f:\ai-projects\videoDownload\.venv`).
- **Zero extra Python installs**: Reuses your existing system Python (`Python 3.12`) via an isolated `.venv`.
- **Zero global pollution**: All packages and path bindings (`video_downloader.pth`) stay strictly inside `.venv/`.
- **Zero external runtime dependencies required for core operation**: The multi-threaded HTTP Range engine, orchestrator, CLI, and Web Dashboard run 100% on the Python standard library.

### Option A: Use the Built-in Project Launcher (`run.ps1` / `run.bat`)
You do not even need to manually activate the virtual environment—`.\run.ps1` (PowerShell) and `run.bat` (CMD) automatically use `.venv\Scripts\python.exe` (and auto-create `.venv` if ever deleted):

```powershell
# Verify the local project environment
.\run.ps1 env-info

# Show CLI help
.\run.ps1 --help

# Run the entire 26-test verification suite inside .venv
.\run.ps1 test
```

### Option B: Activate `.venv` Directly in Your Terminal

```powershell
# PowerShell: Activate local .venv
.\.venv\Scripts\Activate.ps1

# Run the CLI directly
video-downloader --help
python -m video_downloader.cli --help

# Deactivate when finished
deactivate
```

```cmd
:: Command Prompt (cmd.exe): Activate local .venv
.\.venv\Scripts\activate.bat
video-downloader --help
```

### Optional: Install `yt-dlp` Inside `.venv` for External Social Platforms
Direct MP4/WebM/MKV/MOV/TS video streams work out-of-the-box with zero packages. To enable extraction from all **15 supported social/video platforms** (**YouTube**, **Facebook**, **Instagram**, **TikTok**, **X/Twitter**, **Vimeo**, **Twitch**, **Reddit**, **LinkedIn**, **Pinterest**, **Threads**, **Bilibili**, **Kick**, **Rumble**, and **Dailymotion**), install `yt-dlp` strictly into the project's `.venv`:

```powershell
# Using the launcher:
.\run.ps1 install-ytdlp

# Or directly via .venv pip:
.\.venv\Scripts\pip.exe install "yt-dlp>=2025.07.21"
```

### Supported Platforms & Domains Matrix (16 Platform Categories)

| Platform Badge | `PlatformType` ID | Recognized Domains & Short-Links | Dedicated Adapter Module & Class |
| :--- | :--- | :--- | :--- |
| **YOUTUBE** | `youtube` | `youtube.com`, `m.youtube.com`, `youtu.be`, `youtube-nocookie.com` | `adapters/platforms/youtube.py` (`YouTubeAdapter`) |
| **FACEBOOK** | `facebook` | `facebook.com`, `m.facebook.com`, `fb.watch`, `fb.com`, `fbcdn.net` | `adapters/platforms/facebook.py` (`FacebookAdapter`) |
| **INSTAGRAM** | `instagram` | `instagram.com`, `instagr.am`, `cdninstagram.com` | `adapters/platforms/instagram.py` (`InstagramAdapter`) |
| **TIKTOK** | `tiktok` | `tiktok.com`, `vm.tiktok.com`, `vt.tiktok.com`, `tiktokcdn.com` | `adapters/platforms/tiktok.py` (`TikTokAdapter`) |
| **TWITTER_X** | `twitter_x` | `x.com`, `twitter.com`, `mobile.x.com`, `t.co`, `twimg.com` | `adapters/platforms/twitter_x.py` (`TwitterXAdapter`) |
| **VIMEO** | `vimeo` | `vimeo.com`, `player.vimeo.com`, `vimeocdn.com` | `adapters/platforms/vimeo.py` (`VimeoAdapter`) |
| **TWITCH** | `twitch` | `twitch.tv`, `clips.twitch.tv` | `adapters/platforms/twitch.py` (`TwitchAdapter`) |
| **REDDIT** | `reddit` | `reddit.com`, `v.redd.it`, `redd.it`, `redditmedia.com` | `adapters/platforms/reddit.py` (`RedditAdapter`) |
| **LINKEDIN** | `linkedin` | `linkedin.com`, `lnkd.in`, `licdn.com` | `adapters/platforms/linkedin.py` (`LinkedInAdapter`) |
| **PINTEREST** | `pinterest` | `pinterest.com`, `pin.it`, `pinimg.com` | `adapters/platforms/pinterest.py` (`PinterestAdapter`) |
| **THREADS** | `threads` | `threads.net`, `threads.com` | `adapters/platforms/threads.py` (`ThreadsAdapter`) |
| **BILIBILI** | `bilibili` | `bilibili.com`, `b23.tv`, `bilivideo.com` | `adapters/platforms/bilibili.py` (`BilibiliAdapter`) |
| **KICK** | `kick` | `kick.com` | `adapters/platforms/kick.py` (`KickAdapter`) |
| **RUMBLE** | `rumble` | `rumble.com` | `adapters/platforms/rumble.py` (`RumbleAdapter`) |
| **DAILYMOTION** | `dailymotion` | `dailymotion.com`, `dai.ly` | `adapters/platforms/dailymotion.py` (`DailymotionAdapter`) |
| **DIRECT_MEDIA** | `direct_media` | Any direct CDN `.mp4`, `.webm`, `.mkv`, `.mov`, `.m4a`, `.ts`, `.flv`, `.avi` | `adapters/direct_http.py` (`DirectHttpAdapter`) |

---

## 2. How to Use the Web UI Dashboard

The Web UI provides real-time telemetry, per-domain concurrency counters, batch URL queuing, and a **Multi-Thread Byte-Range Segment Visualizer** showing individual threads downloading byte slices of each video in parallel.

### Start the Web Dashboard (with 5-Platform Live Demo Streams)

```powershell
.\run.ps1 serve --host 127.0.0.1 --port 8765 --enable-demo-streams
```

Then open **`http://127.0.0.1:8765`** in your browser:
1. Click **"Launch 5-Platform Multi-Thread Demo Batch"** to immediately queue 5 concurrent video downloads across **YouTube**, **Vimeo**, **TikTok**, **Twitter/X**, and **Direct CDN** using local HTTP `Range`-enabled MP4 streams.
2. Watch each job card split the file across multiple worker threads (`Seg #0`, `Seg #1`, `Seg #2`, `Seg #3`), merge atomically, and compute the final **SHA-256** checksum in `downloads/`.
3. Or paste one or more URLs into the **Single / Batch URL Queue** form, choose the thread count per file (`1`, `2`, `4`, or `8` threads), and click **Queue Download**.

### Start the Web Dashboard (Production Mode — External URLs Only)

```powershell
.\run.ps1 serve --host 127.0.0.1 --port 8765 -o downloads -j 4 -t 4 -d 2
```
*(In production mode without `--enable-demo-streams`, loopback/localhost URLs are strictly blocked by the SSRF guard.)*

---

## 3. How to Use the CLI (`download` & `serve`)

### Download a Single Video with 4 Threads

```powershell
.\run.ps1 download https://cdn.example.com/videos/lecture_1080p.mp4 -o downloads -t 4
```

### Download Multiple Videos Across Different Platforms Concurrently

```powershell
.\run.ps1 download `
  "https://www.youtube.com/watch?v=dQw4w9WgXcQ" `
  "https://vimeo.com/123456789" `
  "https://cdn.example.com/clip.mp4" `
  -o downloads `
  -j 4 `
  -t 4 `
  -d 2
```

### Output Machine-Readable JSON Summary

```powershell
.\run.ps1 download https://cdn.example.com/video.mp4 -o downloads -t 4 --json
```

### CLI Flags Reference

| Flag | Default | Permitted Range | Description |
| :--- | :--- | :--- | :--- |
| `-o, --output-dir` | `downloads` | Valid directory path | Destination directory for completed video files |
| `-j, --max-jobs` | `4` | `1 .. 32` | Maximum concurrent video download jobs in the orchestrator pool |
| `-t, --threads-per-file` | `4` | `1 .. 16` | Number of concurrent byte-range worker threads per video file |
| `-d, --per-domain-limit` | `2` | `1 .. 8` | Max simultaneous active downloads targeting the same hostname (prevents HTTP 429 bans) |
| `--allow-loopback` | `False` | Flag | Allow `127.0.0.1` / `localhost` / `::1` targets (for local testing) |
| `--json` | `False` | Flag (`download` only) | Print final job status, output paths, and SHA-256 hashes as JSON |
| `--enable-demo-streams` | `False` | Flag (`serve` only) | Enable built-in `/demo-stream/` MP4 generator and `/api/demo/seed` batch endpoint |

---

## 4. How to Use the REST API

When `.\run.ps1 serve` is running on `http://127.0.0.1:8765`, all `POST` endpoints require `Content-Type: application/json` and same-origin/local headers.

### 1. List All Jobs & Live Thread Telemetry (`GET /api/jobs`)
```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8765/api/jobs" -Method Get
```

### 2. Queue a Single Download Job (`POST /api/jobs`)
```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8765/api/jobs" `
  -Method Post `
  -ContentType "application/json" `
  -Body '{"url": "https://cdn.example.com/movie.mp4", "title": "My Movie", "threads": 4}'
```

### 3. Queue an Atomic Multi-Platform Batch (`POST /api/jobs`)
*(All items are validated upfront in Pass 1 before any job is scheduled in Pass 2.)*
```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8765/api/jobs" `
  -Method Post `
  -ContentType "application/json" `
  -Body '{
    "items": [
      {"url": "https://cdn.example.com/part1.mp4", "title": "Part 1", "threads": 4},
      {"url": "https://cdn.example.com/part2.mp4", "title": "Part 2", "threads": 4}
    ]
  }'
```

### 4. Trigger the 5-Platform Demo Batch (`POST /api/demo/seed`)
*(Requires `--enable-demo-streams`)*
```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8765/api/demo/seed" `
  -Method Post `
  -ContentType "application/json" `
  -Body '{}'
```

### 5. Cancel a Queued or Running Job (`POST /api/jobs/<job_id>/cancel`)
```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8765/api/jobs/<job_id>/cancel" `
  -Method Post `
  -ContentType "application/json" `
  -Body '{}'
```

### 6. Open Downloads Folder or Highlight Completed File in Explorer (`POST /api/open-folder` & `POST /api/jobs/<job_id>/open-folder`)
```powershell
# Open the downloads directory in File Explorer:
Invoke-RestMethod -Uri "http://127.0.0.1:8765/api/open-folder" `
  -Method Post `
  -ContentType "application/json" `
  -Body '{}'

# Open File Explorer and select/highlight a specific completed job's file:
Invoke-RestMethod -Uri "http://127.0.0.1:8765/api/jobs/<job_id>/open-folder" `
  -Method Post `
  -ContentType "application/json" `
  -Body '{}'
```

---

## 5. How to Use Programmatically in Python

You can import `DownloadOrchestrator` and `DownloaderConfig` directly from scripts executed via `.\.venv\Scripts\python.exe`:

```python
from pathlib import Path
from video_downloader import DownloaderConfig
from video_downloader.core.orchestrator import DownloadOrchestrator

config = DownloaderConfig(
    download_dir=Path("downloads"),
    max_concurrent_jobs=4,
    max_threads_per_file=4,
    per_domain_limit=2,
)

with DownloadOrchestrator(config=config) as orchestrator:
    job1 = orchestrator.submit_job(
        url="https://cdn.example.com/video1.mp4",
        title="Keynote Recording",
        threads=4,
    )
    results = orchestrator.wait_all(timeout=120.0)
    for snap in results:
        print(snap["job_id"], snap["status"], snap["output_path"], snap["sha256"])
```

---

## 6. Project Structure & Security Architecture

```text
f:\ai-projects\videoDownload\
├── .venv/                        # Isolated project-local Python 3.12 virtual environment
├── run.ps1                       # PowerShell environment bootstrapper & full-stack launcher
├── run.bat                       # Windows CMD environment bootstrapper & command runner
├── docker-compose.yml            # Production stack: postgres:16, valkey:8, backend, frontend
├── docker-compose.dev.yml        # Live-reload dev override (backend + Angular ng serve)
├── backend/                      # Backend container Dockerfile & entrypoint
├── frontend/                     # Angular 21 Standalone SPA (Workspace, Sharing, Storefront, Admin)
│   ├── Dockerfile                # Multi-stage Node 22 build -> Nginx 1.27 static/proxy server
│   ├── nginx.conf                # Reverse proxy for /api/ & /demo-stream/ + SPA fallback
│   ├── package.json              # Angular 21.2.x dependencies & build scripts
│   └── src/                      # Standalone components, typed SaaS models & SaasApiService
├── pyproject.toml                # PEP 621 metadata
├── README.md                     # Complete setup, SaaS, Docker, CLI, API & security docs
├── src/video_downloader/
│   ├── cli.py                    # CLI entry point (`download` and `serve` subcommands)
│   ├── config.py                 # Immutable `DownloaderConfig` with strict type & bounds checks
│   ├── models.py                 # Thread-safe `DownloadJob`, `SegmentProgress`, `PlatformType`, `JobStatus`
│   ├── core/
│   │   ├── orchestrator.py       # `DownloadOrchestrator`: worker pool, per-domain semaphores, atomic batches
│   │   ├── security.py           # SSRF guard, connect-time IP pinning, filename & atomic path reservation
│   │   └── segmented_downloader.py # Multi-thread HTTP Range downloader, merge, & SHA-256 verification
│   ├── saas/
│   │   ├── auth.py               # PBKDF2-HMAC-SHA256 hashing, session tokens, `EffectiveAgentPolicy`
│   │   ├── db.py                 # Dual PostgreSQL 16 / SQLite WAL schema & transaction manager
│   │   ├── valkey_client.py      # Valkey 8 RESP client with automatic in-memory TTL fallback
│   │   └── service.py            # Auth, RBAC, Agent Types, quotas, sharing, storefront & admin APIs
│   ├── adapters/
│   │   ├── base.py               # `PlatformAdapter`, domain detection, query-aware filename inference
│   │   ├── direct_http.py        # Direct HTTP(S) media & `/demo-stream/` byte-range adapter
│   │   └── ytdlp_adapter.py      # Hardened `yt-dlp` subprocess wrapper with staging & env sanitization
│   └── web/
│       ├── server.py             # `ThreadingHTTPServer` REST API, Angular SPA serving, & demo stream engine
│       └── static/               # Fallback zero-dependency CSP-hardened dashboard
└── tests/
    ├── test_functional_suite.py          # Unit, concurrency, CLI & Web Dashboard end-to-end tests
    ├── test_step3b_reachability.py       # Security boundary regression tests (FINDING-1 .. FINDING-10)
    └── test_step3b_residual_reachability.py # Residual boundary regression tests (FINDING-11 .. FINDING-13)
```

### Built-In Defensive Security Controls
- **Connect-Time SSRF & DNS Rebinding Pinning (`core/security.py`)**: Validates every resolved IPv4/IPv6 address (including IPv4-mapped, 6to4, Teredo, NAT64 `64:ff9b::/96`, CGNAT `100.64.0.0/10`, site-local `fec0::/10`, and cloud metadata `169.254.169.254`) and pins the validated IP directly at TCP connect time inside `SafeHTTPConnection` / `SafeHTTPSConnection` while preserving TLS SNI.
- **Atomic File Reservation & Windows Path Hardening (`core/security.py`)**: Strips path traversal sequences, control characters, NTFS colons, and `%` template tokens; guards Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1-9`, `LPT1-9`); bounds UTF-8 byte length; and reserves unique filenames atomically with `os.O_CREAT | os.O_EXCL`.
- **Hardened `yt-dlp` Subprocess Execution (`adapters/ytdlp_adapter.py`)**: Enforces `shell=False`, `--ignore-config`, `--ies default,-generic`, `--no-exec`, `--no-playlist`, `--no-overwrites`, `--` argument demarcation, stripped proxy environment variables, `PYTHONNOUSERSITE=1`, and per-job staging files before atomic `os.replace`.
- **Web Server CSRF, Framing & XSS Protection (`web/server.py`, `web/static/app.js`)**: Enforces `Host` header whitelist, `Content-Type: application/json`, `Sec-Fetch-Site`, and `Origin` checks; rejects `Transfer-Encoding: chunked` and duplicate `Content-Length` headers; sets a `15.0s` socket timeout and `Connection: close` on errors; and uses `document.createElement` + `textContent` exclusively in the UI.

---

## 7. System Architecture & Execution Flow

The system separates **Entry Points** (CLI, Web Dashboard, Python SDK), **Job Orchestration & Concurrency Control**, **Platform Routing Adapters**, and the **Dual Download Engines** (`yt-dlp` subprocess vs. custom HTTP `Range` byte-segment threads).

```mermaid
flowchart TD
    subgraph EntryPoints["1. Entry Points"]
        CLI["CLI (cli.py)<br/>download / serve"]
        WEB["Web UI & REST API (web/server.py)<br/>POST /api/jobs, GET /api/jobs"]
        SDK["Python API<br/>DownloadOrchestrator"]
    end

    subgraph CoreOrchestration["2. Core Orchestration & Security"]
        SEC["URL & SSRF Validator (core/security.py)<br/>Scheme, IP Pinning, Filename Sanitization"]
        DETECT["Platform Detector (adapters/base.py)<br/>detect_platform() via PLATFORM_DOMAIN_MAP"]
        ORCH["DownloadOrchestrator (core/orchestrator.py)<br/>Job ThreadPoolExecutor + Per-Domain Semaphores"]
    end

    subgraph AdapterLayer["3. Platform Adapter Routing"]
        PLAT_ADAPTERS["15 Social Platform Adapters<br/>(adapters/platforms/*.py)<br/>YouTube, TikTok, Instagram, X, etc."]
        DIRECT_ADAPTER["DirectHttpAdapter<br/>(adapters/direct_http.py)<br/>Direct .mp4/.webm/.mkv & /demo-stream/"]
    end

    subgraph Engines["4. Dual Download Engines"]
        YTDLP_ENGINE["YtDlpAdapter (adapters/ytdlp_adapter.py)<br/>Hardened yt-dlp subprocess + stdout regex telemetry"]
        SEG_ENGINE["SegmentedHttpDownloader (core/segmented_downloader.py)<br/>Multi-thread HTTP Range byte slices + atomic merge"]
    end

    DISK[("downloads/<br/>Final MP4 + SHA-256 Hash")]

    CLI --> ORCH
    WEB --> ORCH
    SDK --> ORCH

    ORCH --> SEC
    SEC --> DETECT
    DETECT -->|"Social domain (youtube.com, tiktok.com, ...)"| PLAT_ADAPTERS
    DETECT -->|"Direct media CDN or /demo-stream/"| DIRECT_ADAPTER

    PLAT_ADAPTERS --> YTDLP_ENGINE
    YTDLP_ENGINE -->|"If URL path ends in .mp4/.webm/.mkv/.mov"| DIRECT_ADAPTER
    DIRECT_ADAPTER --> SEG_ENGINE

    YTDLP_ENGINE --> DISK
    SEG_ENGINE --> DISK
```

### Layer-by-Layer Breakdown

1. **Entry Points (`cli.py`, `web/server.py`)**:
   - Accept single URLs or atomic batches of URLs plus concurrency settings (`max_concurrent_jobs`, `max_threads_per_file`, `per_domain_limit`).
2. **Orchestrator & Two-Tier Concurrency (`core/orchestrator.py`)**:
   - **Tier 1 (Job-Level Pool)**: A `ThreadPoolExecutor` runs up to `max_concurrent_jobs` (default `4`) videos simultaneously.
   - **Per-Domain Rate Limiter**: Before a job starts downloading, it acquires a per-hostname `BoundedSemaphore(per_domain_limit)` (default `2` concurrent downloads per domain) so the target site does not block your IP with `HTTP 429 Too Many Requests`.
   - **Tier 2 (Intra-File Threads)**: Each running job uses up to `threads_allocated` worker threads (either `yt-dlp --concurrent-fragments N` or `N` HTTP `Range` threads in `SegmentedHttpDownloader`).
3. **Platform Detection & Adapter Selection (`adapters/base.py`)**:
   - `detect_platform(url)` inspects the URL hostname against `PLATFORM_DOMAIN_MAP` and assigns a `PlatformType` enum value (or falls back to `PlatformType.DIRECT_MEDIA`).
   - The orchestrator finds the matching `PlatformAdapter` whose `.supports(job.platform, job.url)` returns `True`.

---

## 8. What `yt-dlp` Does vs. What This Wrapper Does

When you paste a link from **YouTube, TikTok, Instagram, X/Twitter, Twitch, Reddit, etc.**, those URLs are **not** direct video files—they are HTML web pages or SPA routes.

### What `yt-dlp` Does Under the Hood
1. **Webpage & API Extraction**: Simulates browser requests to the platform's internal APIs (e.g., YouTube InnerTube API, TikTok mobile API, GraphQL endpoints), solves JS signatures/tokens, and extracts video metadata.
2. **Manifest Parsing (HLS / DASH)**: Social platforms rarely host a single large `.mp4` file; instead, they stream adaptive `.m3u8` (HLS) or `.mpd` (DASH) manifests split into hundreds of small video and audio fragments.
3. **Concurrent Fragment Downloading**: When passed `--concurrent-fragments N`, `yt-dlp` downloads $N$ streaming fragments in parallel.
4. **Container Muxing**: Uses `ffmpeg` (if installed) or internal stream mergers to combine separate high-resolution video and audio tracks into a single `.mp4` container (`--merge-output-format mp4`).

### What `YtDlpAdapter` (`adapters/ytdlp_adapter.py`) Adds Around `yt-dlp`
| Responsibility | How `YtDlpAdapter` Implements It |
| :--- | :--- |
| **Direct-Stream Bypass** | If a URL on a social domain is already a direct `.mp4`, `.webm`, `.mkv`, or `.mov` file, it bypasses `yt-dlp` and delegates directly to `DirectHttpAdapter` (`SegmentedHttpDownloader`). |
| **SSRF Redirect Preflight** | Runs `_preflight_ssrf_check()` using `build_safe_opener()` before launching `yt-dlp` so a malicious public URL cannot `302` redirect `yt-dlp` into scanning your local network (`127.0.0.1` / `192.168.x.x`). |
| **Subprocess Hardening** | Spawns `yt-dlp` with `shell=False`, strips proxy environment variables (`HTTP_PROXY`, etc.), sets `--ignore-config`, `--no-exec`, `--no-playlist`, `--ies default,-generic`, and `--max-filesize`. |
| **Live Telemetry Scraping** | Reads `yt-dlp` stdout line-by-line on a background thread using `_PROGRESS_FULL_RE` to parse `%`, total size, download speed (`MB/s`), ETA, and `[Merger]` states into `DownloadJob` for the Web UI and CLI. |
| **Atomic Staging & SHA-256** | Downloads into `<stem>.<job_id>.ytdlp.part.mp4`, verifies the file size is non-empty and within bounds, atomically moves it via `os.replace()` to the reserved output path, and computes the final `SHA-256` hash. |
| **Instant Cancellation** | Monitors `cancel_event` every `100ms`; if cancelled via Web UI or `Ctrl+C`, terminates the `yt-dlp` subprocess and cleans up all `.part` / `.ytdl` temporary files. |

---

## 9. Developer Guide: How to Add a New Platform

Adding a new `yt-dlp`-backed platform (for example, **SoundCloud** or **Bluesky**) takes **4 required code changes** (plus 1 optional Web UI styling step).

Below is a complete walkthrough using **Bluesky (`bsky.app`)** as an example.

### Step 1: Add the Platform ID to `PlatformType` (`src/video_downloader/models.py`)
Open `src/video_downloader/models.py` and add a new enum member to `PlatformType`:

```python
class PlatformType(str, Enum):
    YOUTUBE = "youtube"
    # ... existing platforms ...
    DAILYMOTION = "dailymotion"
    BLUESKY = "bluesky"          # <-- Add new platform enum (lowercase snake_case value)
    DIRECT_MEDIA = "direct_media"
```

### Step 2: Map the Platform's Domains (`src/video_downloader/adapters/base.py`)
Open `src/video_downloader/adapters/base.py` and add the root domain(s) and short-link/CDN domains to `PLATFORM_DOMAIN_MAP`. Subdomains (like `video.bsky.app`) are matched automatically:

```python
PLATFORM_DOMAIN_MAP: dict[str, PlatformType] = {
    # ... existing domains ...
    # Bluesky
    "bsky.app": PlatformType.BLUESKY,
    "bsky.social": PlatformType.BLUESKY,
}
```

### Step 3: Create the Dedicated Adapter Class (`src/video_downloader/adapters/platforms/bluesky.py`)
Create a new file `src/video_downloader/adapters/platforms/bluesky.py` subclassing `YtDlpAdapter`. You can optionally pass platform-specific `yt-dlp` flags in `get_platform_extra_args()` and customize user-facing error messages in `format_platform_error()`:

```python
"""Dedicated Bluesky platform adapter (bsky.app, bsky.social)."""

from __future__ import annotations

from video_downloader.adapters.ytdlp_adapter import YtDlpAdapter
from video_downloader.config import DownloaderConfig
from video_downloader.models import DownloadJob, PlatformType


class BlueskyAdapter(YtDlpAdapter):
    """Handles Bluesky social video posts and HLS streams."""

    PLATFORM = PlatformType.BLUESKY
    DOMAINS = ("bsky.app", "bsky.social")

    def get_platform_extra_args(
        self,
        job: DownloadJob,
        config: DownloaderConfig,
    ) -> list[str]:
        # Optional: return extra yt-dlp CLI flags specific to this platform
        return []

    def format_platform_error(self, err_detail: str, returncode: int) -> str:
        low = err_detail.lower()
        if "404" in low or "not found" in low:
            return f"[BLUESKY] Post not found or deleted: {err_detail[:200]}"
        return f"[BLUESKY] yt-dlp failed (exit {returncode}): {err_detail[:250]}"
```

### Step 4: Register the Adapter (`src/video_downloader/adapters/platforms/__init__.py` & `adapters/__init__.py`)
Import your new adapter class and add it to `PLATFORM_ADAPTER_CLASSES` in `src/video_downloader/adapters/platforms/__init__.py`:

```python
from video_downloader.adapters.platforms.bluesky import BlueskyAdapter

PLATFORM_ADAPTER_CLASSES: dict[PlatformType, type[YtDlpAdapter]] = {
    # ... existing mappings ...
    PlatformType.DAILYMOTION: DailymotionAdapter,
    PlatformType.BLUESKY: BlueskyAdapter,
}
```
*(Also re-export `BlueskyAdapter` in `src/video_downloader/adapters/__init__.py` if you want it importable directly from `video_downloader.adapters`.)*

### Step 5 (Optional): Add Web Dashboard Badge & Demo Stream Support
If you use the Web UI Dashboard (`.\run.ps1 serve`), update these three places so the new platform renders with its own colored badge and supports `--enable-demo-streams`:
1. **`src/video_downloader/web/static/app.js`**: Add `"bluesky"` to the `ALLOWED_PLATFORMS` set at the top of the file.
2. **`src/video_downloader/web/static/styles.css`**: Add a badge color rule:
   ```css
   .platform-badge--bluesky {
     background: rgba(56, 189, 248, 0.18);
     color: #7dd3fc;
     border-color: rgba(56, 189, 248, 0.45);
   }
   ```
3. **`src/video_downloader/web/server.py`**: Add `PlatformType.BLUESKY.value: 1_300_000` to `DEMO_STREAM_SIZES`.

### Step 6: Verify with the Test Suite
Run the test suite to verify domain detection and adapter registration:
```powershell
.\run.ps1 test
```
