FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends ffmpeg curl \
    && rm -rf /var/lib/apt/lists/*

RUN useradd --create-home --shell /bin/bash appuser

RUN pip install --no-cache-dir "psycopg[binary]>=3.2.0" "yt-dlp>=2025.07.21"

COPY pyproject.toml README.md ./
COPY src/ ./src/
COPY backend/ ./backend/

RUN mkdir -p /app/downloads && chown -R appuser:appuser /app

USER appuser

EXPOSE 8765

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8765/api/health || exit 1

CMD ["python", "backend/main.py", "serve", "--host", "0.0.0.0", "--port", "8765"]
