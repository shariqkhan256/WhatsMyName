# WhatsMyName OSINT console — FastAPI backend + static frontend.
# Chromium is included for evidence screenshots and PDF reports.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    CHROME_PATH=/usr/bin/chromium \
    OSINT_DB=/data/osint.db OSINT_EVIDENCE_DIR=/data/evidence OSINT_STORE=off

RUN apt-get update \
 && apt-get install -y --no-install-recommends chromium fonts-dejavu-core fonts-noto-color-emoji ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY backend ./backend
COPY frontend ./frontend
COPY wmn-data.json wmn-data-schema.json ./

# Run unprivileged; case data lives on the /data volume.
RUN useradd --create-home --uid 10001 osint && mkdir -p /data && chown osint /data
USER osint
VOLUME ["/data"]
EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/api/health')"
CMD ["python", "-m", "uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8765"]
