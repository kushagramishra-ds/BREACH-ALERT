# Production image for the API and the worker (same code, different command).
FROM python:3.13-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /srv
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY backend ./backend
# The scan engine (starter/) and the mock-provider fixtures are runtime dependencies of the backend.
COPY starter ./starter
COPY fixtures ./fixtures
# Unprivileged user; the filesystem is read-only in compose, so nothing needs to be writable.
RUN useradd --system --uid 10001 --no-create-home app
USER 10001
ENV BREACHALERT_HOST=0.0.0.0 BREACHALERT_PORT=8000
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=4s --start-period=20s --retries=5 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health',timeout=3).status==200 else 1)"
# `python -m backend.app.asgi` (not bare uvicorn): proxy_headers=False so clients cannot spoof their IP.
CMD ["python", "-m", "backend.app.asgi"]
