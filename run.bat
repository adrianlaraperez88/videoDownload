@echo off
setlocal
set "PROJECT_ROOT=%~dp0"
set "VENV_DIR=%PROJECT_ROOT%.venv"
set "VENV_PYTHON=%VENV_DIR%\Scripts\python.exe"
set "PTH_FILE=%VENV_DIR%\Lib\site-packages\video_downloader.pth"

if not exist "%VENV_PYTHON%" (
    echo [env] Creating project-local virtual environment in .venv...
    python -m venv "%VENV_DIR%"
)
if not exist "%PTH_FILE%" (
    echo ..\..\..\src> "%PTH_FILE%"
)

if "%~1"=="" (
    "%VENV_PYTHON%" -m video_downloader.cli --help
    exit /b %ERRORLEVEL%
)

if /I "%~1"=="test" (
    shift
    "%VENV_PYTHON%" -m unittest discover -s "%PROJECT_ROOT%tests" -v %1 %2 %3 %4 %5 %6 %7 %8 %9
    exit /b %ERRORLEVEL%
)

if /I "%~1"=="install-ytdlp" (
    "%VENV_DIR%\Scripts\pip.exe" install "yt-dlp>=2025.07.21"
    exit /b %ERRORLEVEL%
)

if /I "%~1"=="docker-infra" (
    shift
    docker compose up -d postgres valkey %1 %2 %3 %4 %5 %6 %7 %8 %9
    exit /b %ERRORLEVEL%
)

if /I "%~1"=="docker-up" (
    shift
    docker compose up -d --build %1 %2 %3 %4 %5 %6 %7 %8 %9
    exit /b %ERRORLEVEL%
)

if /I "%~1"=="docker-dev" (
    shift
    docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build %1 %2 %3 %4 %5 %6 %7 %8 %9
    exit /b %ERRORLEVEL%
)

if /I "%~1"=="docker-down" (
    shift
    docker compose down %1 %2 %3 %4 %5 %6 %7 %8 %9
    exit /b %ERRORLEVEL%
)

if /I "%~1"=="build-ui" (
    shift
    npm --prefix frontend run build %1 %2 %3 %4 %5 %6 %7 %8 %9
    exit /b %ERRORLEVEL%
)

"%VENV_PYTHON%" -m video_downloader.cli %*
exit /b %ERRORLEVEL%
