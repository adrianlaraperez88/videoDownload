"""Command-line interface for Multi-Thread Video Downloader."""

from __future__ import annotations

import argparse
import inspect
import json
import logging
from pathlib import Path
import sys
import time
from typing import Any, Callable, Optional, Sequence

from video_downloader.config import ConfigError, DownloaderConfig
from video_downloader.core.orchestrator import DownloadOrchestrator
from video_downloader.core.security import SecurityError, validate_url
from video_downloader.models import DownloadJob, JobStatus
from video_downloader.saas import (
    resolve_database_url_from_env,
    resolve_valkey_url_from_env,
)
from video_downloader.web.server import create_web_server

logger = logging.getLogger(__name__)

_TERMINAL_STATUSES = {
    JobStatus.COMPLETED.value,
    JobStatus.FAILED.value,
    JobStatus.CANCELLED.value,
}


def _serialize_job(job: Any) -> dict[str, Any]:
    if hasattr(job, "to_dict") and callable(job.to_dict):
        return job.to_dict()
    if isinstance(job, dict):
        return job
    return {"value": str(job)}


def _status_value(job_dict: dict[str, Any]) -> str:
    raw = job_dict.get("status", "")
    if isinstance(raw, JobStatus):
        return raw.value
    return str(raw).lower()


def _validate_url_for_config(url: str, config: DownloaderConfig) -> Any:
    sig = inspect.signature(validate_url)
    kwargs: dict[str, Any] = {}
    if "allow_loopback" in sig.parameters:
        kwargs["allow_loopback"] = config.allow_loopback
    return validate_url(url, **kwargs)


def _submit_job(
    orchestrator: DownloadOrchestrator,
    url: str,
    threads: int,
) -> DownloadJob:
    method: Optional[Callable[..., Any]] = None
    for attr in ("submit_job", "submit", "enqueue", "add_job"):
        candidate = getattr(orchestrator, attr, None)
        if callable(candidate):
            method = candidate
            break
    if method is None:
        raise RuntimeError("DownloadOrchestrator does not expose a job submission method")

    params = inspect.signature(method).parameters
    kwargs: dict[str, Any] = {}
    for t_param in ("threads", "threads_allocated", "num_threads"):
        if t_param in params:
            kwargs[t_param] = threads
            break

    if "url" in params:
        return method(url=url, **kwargs)
    return method(url, **kwargs)


def _shutdown_orchestrator(orchestrator: DownloadOrchestrator) -> None:
    for attr in ("shutdown", "close"):
        fn = getattr(orchestrator, attr, None)
        if callable(fn):
            fn()
            return


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="video-downloader",
        description="Multi-thread, multi-platform video downloader CLI and web dashboard.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # download subcommand
    dl_parser = subparsers.add_parser(
        "download",
        help="Download one or more video URLs concurrently.",
    )
    dl_parser.add_argument(
        "urls",
        nargs="+",
        help="One or more video URLs to download.",
    )
    dl_parser.add_argument(
        "-o",
        "--output-dir",
        type=Path,
        default=Path("downloads"),
        help="Destination directory for downloaded files (default: downloads).",
    )
    dl_parser.add_argument(
        "-j",
        "--max-jobs",
        type=int,
        default=4,
        help="Maximum concurrent download jobs (default: 4).",
    )
    dl_parser.add_argument(
        "-t",
        "--threads-per-file",
        "--threads",
        dest="threads_per_file",
        type=int,
        default=4,
        help="Worker threads per file for byte-range downloads (default: 4).",
    )
    dl_parser.add_argument(
        "-d",
        "--per-domain-limit",
        type=int,
        default=2,
        help="Maximum concurrent jobs per destination host (default: 2).",
    )
    dl_parser.add_argument(
        "--allow-loopback",
        action="store_true",
        default=False,
        help="Allow loopback addresses (disabled by default for SSRF protection).",
    )
    dl_parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        default=False,
        help="Emit final job results and stats as JSON.",
    )

    # serve subcommand
    serve_parser = subparsers.add_parser(
        "serve",
        help="Launch the multi-thread video downloader web dashboard and REST API.",
    )
    serve_parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host interface to bind (default: 127.0.0.1).",
    )
    serve_parser.add_argument(
        "--port",
        type=int,
        default=8765,
        help="TCP port to listen on (default: 8765).",
    )
    serve_parser.add_argument(
        "-o",
        "--output-dir",
        type=Path,
        default=Path("downloads"),
        help="Destination directory for downloaded files (default: downloads).",
    )
    serve_parser.add_argument(
        "-j",
        "--max-jobs",
        type=int,
        default=4,
        help="Maximum concurrent download jobs (default: 4).",
    )
    serve_parser.add_argument(
        "-t",
        "--threads-per-file",
        "--threads",
        dest="threads_per_file",
        type=int,
        default=4,
        help="Worker threads per file for byte-range downloads (default: 4).",
    )
    serve_parser.add_argument(
        "-d",
        "--per-domain-limit",
        type=int,
        default=2,
        help="Maximum concurrent jobs per destination host (default: 2).",
    )
    serve_parser.add_argument(
        "--allow-loopback",
        action="store_true",
        default=False,
        help="Allow loopback addresses (automatically enabled when --enable-demo-streams is set).",
    )
    serve_parser.add_argument(
        "--enable-demo-streams",
        action="store_true",
        default=False,
        help="Enable synthetic multi-platform MP4 demo streams and /api/demo/seed.",
    )
    serve_parser.add_argument(
        "--db-path",
        type=Path,
        default=Path("downloads/saas.db"),
        help="Path to SQLite SaaS database file when DATABASE_URL is not set (default: downloads/saas.db).",
    )
    serve_parser.add_argument(
        "--database-url",
        default=None,
        help="PostgreSQL DSN (defaults to DATABASE_URL or POSTGRES_* environment variables).",
    )
    serve_parser.add_argument(
        "--postgres-sslmode",
        default=None,
        choices=["disable", "allow", "prefer", "require", "verify-ca", "verify-full"],
        help="PostgreSQL TLS sslmode override.",
    )
    serve_parser.add_argument(
        "--postgres-sslrootcert",
        default=None,
        help="Path to PostgreSQL CA certificate file.",
    )
    serve_parser.add_argument(
        "--postgres-connect-timeout",
        type=int,
        default=None,
        help="PostgreSQL connect timeout in seconds (1-120).",
    )
    serve_parser.add_argument(
        "--postgres-require-tls",
        action="store_true",
        default=False,
        help="Require TLS for PostgreSQL connections.",
    )
    serve_parser.add_argument(
        "--valkey-url",
        default=None,
        help="Valkey/Redis URL (defaults to VALKEY_URL or VALKEY_* environment variables).",
    )
    serve_parser.add_argument(
        "--valkey-tls-ca-file",
        default=None,
        help="Path to Valkey TLS CA certificate bundle.",
    )
    serve_parser.add_argument(
        "--valkey-connect-timeout",
        type=float,
        default=None,
        help="Valkey TCP connect timeout in seconds (0.05-60.0).",
    )
    serve_parser.add_argument(
        "--valkey-socket-timeout",
        type=float,
        default=None,
        help="Valkey socket read/write timeout in seconds (0.05-60.0).",
    )
    serve_parser.add_argument(
        "--valkey-required",
        action="store_true",
        default=False,
        help="Disable in-memory fallback and require active Valkey connectivity.",
    )
    serve_parser.add_argument(
        "--valkey-require-tls",
        action="store_true",
        default=False,
        help="Require TLS (valkeys://) for Valkey connections.",
    )
    serve_parser.add_argument(
        "--valkey-require-auth",
        action="store_true",
        default=False,
        help="Require password authentication for Valkey connections.",
    )
    serve_parser.add_argument(
        "--no-auth",
        action="store_true",
        default=False,
        help="Disable mandatory authentication for workspace endpoints (legacy mode).",
    )

    return parser


def _run_download(args: argparse.Namespace) -> int:
    try:
        config = DownloaderConfig(
            download_dir=args.output_dir,
            max_concurrent_jobs=args.max_jobs,
            max_threads_per_file=args.threads_per_file,
            per_domain_limit=args.per_domain_limit,
            allow_loopback=args.allow_loopback,
        )
    except ConfigError as exc:
        if args.json_output:
            print(json.dumps({"error": str(exc), "jobs": []}))
        else:
            print(f"Configuration error: {exc}", file=sys.stderr)
        return 1

    # Validate all URLs upfront before queuing any work
    cleaned_urls: list[str] = []
    try:
        for raw_url in args.urls:
            url = raw_url.strip()
            _validate_url_for_config(url, config)
            cleaned_urls.append(url)
    except (SecurityError, ConfigError, ValueError) as exc:
        if args.json_output:
            print(json.dumps({"error": str(exc), "jobs": []}))
        else:
            print(f"Validation error: {exc}", file=sys.stderr)
        return 1

    orchestrator = DownloadOrchestrator(config)
    submitted_ids: list[str] = []
    try:
        for url in cleaned_urls:
            job = _submit_job(orchestrator, url=url, threads=config.max_threads_per_file)
            job_dict = _serialize_job(job)
            submitted_ids.append(str(job_dict["job_id"]))

        last_report = 0.0
        while True:
            all_jobs = [_serialize_job(j) for j in orchestrator.list_jobs()]
            tracked = [j for j in all_jobs if str(j.get("job_id")) in submitted_ids]
            done_count = sum(1 for j in tracked if _status_value(j) in _TERMINAL_STATUSES)

            now = time.monotonic()
            if not args.json_output and (now - last_report >= 0.75 or done_count == len(submitted_ids)):
                total_speed_mb = sum(float(j.get("speed_bps") or 0.0) for j in tracked) / (1024 * 1024)
                print(
                    f"[progress] {done_count}/{len(submitted_ids)} finished | "
                    f"speed={total_speed_mb:.2f} MB/s",
                    flush=True,
                )
                last_report = now

            if len(tracked) == len(submitted_ids) and done_count == len(submitted_ids):
                break
            time.sleep(0.2)

        final_jobs = [
            _serialize_job(j)
            for j in orchestrator.list_jobs()
            if str(_serialize_job(j).get("job_id")) in submitted_ids
        ]
        stats = orchestrator.get_stats()

        if args.json_output:
            print(json.dumps({"jobs": final_jobs, "stats": stats}, indent=2))
        else:
            print("\nDownload Summary:")
            for job in final_jobs:
                status = _status_value(job).upper()
                platform = str(job.get("platform", "unknown")).upper()
                title = job.get("title") or job.get("url")
                if status == "COMPLETED":
                    sha_prefix = str(job.get("sha256") or "")[:12]
                    print(
                        f"  [{status}] [{platform}] {title} -> "
                        f"{job.get('output_path')} (sha256={sha_prefix})"
                    )
                else:
                    print(
                        f"  [{status}] [{platform}] {title} | "
                        f"error={job.get('error_message') or 'none'}"
                    )

        all_succeeded = all(
            _status_value(j) == JobStatus.COMPLETED.value for j in final_jobs
        )
        return 0 if all_succeeded else 1

    except KeyboardInterrupt:
        for job_id in submitted_ids:
            try:
                orchestrator.cancel_job(job_id)
            except Exception:
                pass
        if not args.json_output:
            print("\nInterrupted; cancelled active jobs.", file=sys.stderr)
        return 130
    except (SecurityError, ConfigError, ValueError) as exc:
        if args.json_output:
            print(json.dumps({"error": str(exc), "jobs": []}))
        else:
            print(f"Download error: {exc}", file=sys.stderr)
        return 1
    finally:
        _shutdown_orchestrator(orchestrator)


def _run_serve(args: argparse.Namespace) -> int:
    try:
        config = DownloaderConfig(
            download_dir=args.output_dir,
            max_concurrent_jobs=args.max_jobs,
            max_threads_per_file=args.threads_per_file,
            per_domain_limit=args.per_domain_limit,
            allow_loopback=args.allow_loopback,
        )
        effective_database_url = (
            args.database_url
            if args.database_url is not None
            else resolve_database_url_from_env()
        )
        effective_valkey_url = (
            args.valkey_url
            if args.valkey_url is not None
            else resolve_valkey_url_from_env()
        )
        server = create_web_server(
            config=config,
            host=args.host,
            port=args.port,
            enable_demo_streams=args.enable_demo_streams,
            require_auth=not args.no_auth,
            db_path=args.db_path,
            database_url=effective_database_url,
            valkey_url=effective_valkey_url,
            postgres_sslmode=args.postgres_sslmode,
            postgres_sslrootcert=args.postgres_sslrootcert,
            postgres_connect_timeout_sec=args.postgres_connect_timeout,
            postgres_require_tls=True if args.postgres_require_tls else None,
            valkey_tls_ca_file=args.valkey_tls_ca_file,
            valkey_connect_timeout_sec=args.valkey_connect_timeout,
            valkey_socket_timeout_sec=args.valkey_socket_timeout,
            valkey_allow_fallback=False if args.valkey_required else None,
            valkey_require_tls=True if args.valkey_require_tls else None,
            valkey_require_auth=True if args.valkey_require_auth else None,
        )
        if not server.saas_service.cache._allow_fallback:
            try:
                valkey_ok = server.saas_service.cache.ping()
            except Exception as exc:
                server.server_close()
                if isinstance(exc, (ConfigError, ValueError, RuntimeError)):
                    raise
                raise RuntimeError(
                    f"Required Valkey instance is unreachable at startup: {exc}"
                ) from exc
            if not valkey_ok:
                server.server_close()
                raise RuntimeError("Required Valkey instance is unreachable at startup")
    except (ConfigError, ValueError, RuntimeError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 1
    bound_port = server.server_address[1]
    banner = f"Serving Multi-Thread Video Downloader Dashboard on http://{args.host}:{bound_port}"
    logger.info(banner)
    print(banner, flush=True)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down dashboard server...", flush=True)
    finally:
        server.server_close()
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "download":
        return _run_download(args)
    if args.command == "serve":
        return _run_serve(args)
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
