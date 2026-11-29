<#
.SYNOPSIS
    Project-local environment manager and launcher for Multi-Thread Video Downloader.
    Uses only the project's local .venv (backed by your existing Python installation)
    without installing additional Python versions or polluting global site-packages.

.EXAMPLE
    .\run.ps1 serve --enable-demo-streams
    .\run.ps1 download https://cdn.example.com/video.mp4 -t 4 -j 4
    .\run.ps1 test
    .\run.ps1 install-ytdlp
    .\run.ps1 docker-infra
    .\run.ps1 docker-up
    .\run.ps1 docker-dev
    .\run.ps1 docker-down
    .\run.ps1 build-ui
#>
$ErrorActionPreference = "Stop"
$ProjectRoot = $PSScriptRoot
$ArgsList = $args
$VenvDir = Join-Path $ProjectRoot ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
$VenvPip = Join-Path $VenvDir "Scripts\pip.exe"
$PthFile = Join-Path $VenvDir "Lib\site-packages\video_downloader.pth"

function Ensure-LocalVenv {
    if (-not (Test-Path $VenvPython)) {
        Write-Host "[env] Creating project-local virtual environment in .venv using existing system Python..." -ForegroundColor Cyan
        python -m venv $VenvDir
    }
    if (-not (Test-Path $PthFile)) {
        Set-Content -Path $PthFile -Value "..\..\..\src" -Encoding ASCII
    }
}

Ensure-LocalVenv

if (-not $ArgsList -or $ArgsList.Count -eq 0) {
    & $VenvPython -m video_downloader.cli --help
    exit $LASTEXITCODE
}

$Command = $ArgsList[0]
$Remaining = if ($ArgsList.Count -gt 1) { $ArgsList[1..($ArgsList.Count - 1)] } else { @() }

switch ($Command.ToLowerInvariant()) {
    "test" {
        Write-Host "[test] Running full unit, concurrency, CLI, Web API & security boundary test suite via .venv..." -ForegroundColor Cyan
        & $VenvPython -m unittest discover -s (Join-Path $ProjectRoot "tests") -v @Remaining
        exit $LASTEXITCODE
    }
    "install-ytdlp" {
        Write-Host "[env] Installing optional yt-dlp extractor into project-local .venv..." -ForegroundColor Cyan
        & $VenvPip install "yt-dlp>=2025.07.21" @Remaining
        exit $LASTEXITCODE
    }
    "env-info" {
        Write-Host "Project Root : $ProjectRoot"
        Write-Host "Local Venv   : $VenvDir"
        Write-Host "Python Binary: $VenvPython"
        & $VenvPython --version
        & $VenvPython -c "import video_downloader; print('Package      : video_downloader v' + video_downloader.__version__)"
        exit 0
    }
    "docker-infra" {
        Write-Host "[docker] Starting PostgreSQL 16 + Valkey 8 containers..." -ForegroundColor Cyan
        & docker compose up -d postgres valkey @Remaining
        exit $LASTEXITCODE
    }
    "docker-up" {
        Write-Host "[docker] Building and starting full production stack..." -ForegroundColor Cyan
        & docker compose up -d --build @Remaining
        exit $LASTEXITCODE
    }
    "docker-dev" {
        Write-Host "[docker] Starting live-reload developer stack (backend + ng serve)..." -ForegroundColor Cyan
        & docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build @Remaining
        exit $LASTEXITCODE
    }
    "docker-down" {
        Write-Host "[docker] Stopping Docker Compose stack..." -ForegroundColor Cyan
        & docker compose down @Remaining
        exit $LASTEXITCODE
    }
    "build-ui" {
        Write-Host "[ui] Building Angular SPA production bundle..." -ForegroundColor Cyan
        & npm --prefix frontend run build @Remaining
        exit $LASTEXITCODE
    }
    default {
        & $VenvPython -m video_downloader.cli @ArgsList
        exit $LASTEXITCODE
    }
}
