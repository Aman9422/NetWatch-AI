# =============================================================================
# NetWatch AI — backend production image
# =============================================================================
#
# One image, one process, one database file. The application owns all of its
# runtime state in-process (capture manager, WebSocket registry, persistence
# worker, retention sweep), which is why this image deliberately starts exactly
# one Uvicorn worker — see the note on CMD at the bottom.
#
# The build is ordered so that the expensive, rarely-changing layer (the Python
# dependency install) is cached independently of the application source. Editing
# a file under `app/` rebuilds only the final layers, not the dependency layer.
#
# No system packages are installed on purpose. Every runtime dependency in
# `requirements.txt` either ships manylinux wheels for CPython 3.13 (`psutil`,
# `sqlalchemy`, `reportlab`, `fastapi`, `uvicorn`) or is pure Python (`scapy`,
# `websockets`, `pydantic`), so there is no compiler or build tooling to add. An
# image that stays at `python:3.13-slim` plus wheels is smaller, has no build
# toolchain to exploit, and needs no `apt-get` layer to keep current.
#
# What is deliberately NOT here: no `--privileged`, no host networking, no added
# capabilities. Live packet capture inside a container needs host networking plus
# CAP_NET_RAW/CAP_NET_ADMIN, and this image is built to run without them — the
# API, dashboard, analytics, reports, WebSockets and persistence all work with no
# capture driver. Capture is a separate, opt-in deployment concern.

FROM python:3.13-slim

# --- OCI metadata -------------------------------------------------------------
# Descriptive only; nothing reads these at runtime. They make `docker inspect`
# answer "what is this image?" without a side channel.
LABEL org.opencontainers.image.title="NetWatch AI backend" \
      org.opencontainers.image.description="FastAPI network monitoring and security-analysis API" \
      org.opencontainers.image.licenses="See LICENSE" \
      org.opencontainers.image.source="https://github.com/Aman9422/NetWatch-AI"

# --- Python runtime behaviour -------------------------------------------------
#   PYTHONDONTWRITEBYTECODE  do not write .pyc files into the image layer
#   PYTHONUNBUFFERED         send logs straight to `docker logs`, not a buffer
#                            that a crash can swallow
#   PIP_NO_CACHE_DIR         leave no pip download cache in the layer
#   PIP_DISABLE_PIP_VERSION_CHECK  suppress an upgrade nag on every build
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# --- Dependencies (cached layer) ----------------------------------------------
# Only the requirements file is copied first, so this layer is reused by any
# build that does not change a dependency. `COPY` of a single file rather than
# `COPY . .` is also what keeps `tests/`, `scripts/`, `.venv/` and any local
# `netwatch.db` out of the image even if `.dockerignore` were ever wrong.
COPY requirements.txt ./requirements.txt

RUN pip install --no-cache-dir -r requirements.txt

# --- Application source (changes often) ---------------------------------------
# Only the package the application imports is copied. `tests/`, `scripts/`,
# `pytest.ini` and `pyrightconfig.json` are development material and are
# excluded by `.dockerignore`; the 2,615-test suite has no place in a runtime
# image.
COPY app ./app

# --- Entrypoint script --------------------------------------------------------
# Copied, converted to LF explicitly, and made executable. The conversion is
# belt-and-braces alongside `backend/.gitattributes`: a CRLF shebang makes the
# kernel look for an interpreter literally named `/bin/sh\r`, and the container
# fails with "no such file or directory" naming a file that is plainly present.
# `sh -n` then parses it, so a syntax error fails the build instead of the
# container.
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

RUN sed -i 's/\r$//' /usr/local/bin/docker-entrypoint.sh \
    && chmod 0755 /usr/local/bin/docker-entrypoint.sh \
    && sh -n /usr/local/bin/docker-entrypoint.sh

# --- Unprivileged user and writable state -------------------------------------
# UID/GID 10001 is fixed rather than allocated, so a volume created by one
# deployment can be reattached by the next. `--system` keeps it out of the
# normal user range and gives it no password and no login shell.
#
# `/data` is the one writable location: the SQLite database lives at
# `/data/netwatch.db` and generated report artifacts at `/data/reports`. Both are
# created here with the application user as owner, because a *named volume*
# inherits the ownership of the image directory it is first mounted over. (A bind
# mount does not inherit anything, which is why the entrypoint checks writability
# and says so plainly instead of letting the first write fail with an opaque
# SQLAlchemy error.)
RUN groupadd --system --gid 10001 netwatch \
    && useradd --system --uid 10001 --gid 10001 --no-create-home \
       --home-dir /app --shell /usr/sbin/nologin netwatch \
    && mkdir -p /data/reports \
    && chown -R 10001:10001 /data \
    && chmod 0750 /data /data/reports

# --- Configuration ------------------------------------------------------------
# `APP_ENV=production` is the honest label for this build, and it has one
# concrete consequence: `app/main.py` only calls `init_db()` when the environment
# is "development". The schema is therefore applied by the entrypoint instead,
# which is exactly the "run the migrations" step `init_db`'s own docstring
# describes.
#
# Both paths are ABSOLUTE. The application defaults are deliberately relative
# (`sqlite:///./netwatch.db`, `reports`), which resolve against the process
# working directory — inside the image, not on the volume. Left at their
# defaults, the container would write its database into the container filesystem
# and lose it on every recreation, with no error to show for it.
#
# `sqlite:////data/netwatch.db` has FOUR slashes: three are the SQLAlchemy SQLite
# prefix and the fourth begins the absolute path.
ENV APP_ENV=production \
    DATABASE_URL="sqlite:////data/netwatch.db" \
    REPORT_STORAGE_DIR="/data/reports" \
    HOST=0.0.0.0 \
    PORT=8000

# Fail the build if those two values were ever mistyped into a relative form or a
# different database. This is a build-time assertion, not a runtime behaviour: it
# costs nothing in the image and catches the single most expensive
# misconfiguration this container can have (silently ephemeral data).
RUN python -c "import os,sys; u=os.environ['DATABASE_URL']; r=os.environ['REPORT_STORAGE_DIR']; p=[]; p.append('DATABASE_URL must be absolute sqlite') if not u.startswith('sqlite:////') else None; p.append('REPORT_STORAGE_DIR must be absolute') if not r.startswith('/') else None; sys.exit('\n'.join(p)) if p else print('configuration ok:', u, r)"

# Drop privileges for everything that follows, including the health check and the
# server. This is the last USER instruction, so no later layer runs as root.
USER 10001:10001

# --- Port ---------------------------------------------------------------------
# Documentation of intent; publishing is the operator's decision (`docker run -p`
# or Compose). Only port 8000 is needed — there is no second listener.
EXPOSE 8000

# --- Health check -------------------------------------------------------------
# `GET /api/v1/health` is the project's own operational endpoint
# (`app/api/v1/health.py`). It touches no dependency and returns a bare
# `{"status": "healthy"}`, which makes it an honest *liveness* probe: it answers
# "is this process serving HTTP?". The deeper probe is `/api/v1/system/health`,
# but it answers 200 even when a dependency is down, so it cannot drive a health
# check on exit status alone.
#
# `urllib.request` rather than `curl` or `wget`: neither is installed in
# `python:3.13-slim`, and adding one just for a probe would grow the image and its
# attack surface. Python is already here.
#
# `start-period=25s` allows for the entrypoint's schema step on a cold volume.
# `--retries=3` tolerates a brief blip without flapping to unhealthy.
HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request; r = urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=3); sys.exit(0 if r.status == 200 else 1)"]

# --- Start --------------------------------------------------------------------
# Exec-form ENTRYPOINT and CMD, and `exec "$@"` as the entrypoint's last line, so
# Uvicorn is PID 1. That is what makes `docker stop` a graceful shutdown: the
# signal reaches Uvicorn directly, its lifespan teardown flushes buffered packets,
# writes connection aggregates and closes WebSocket clients with code 1001 before
# the process exits. With a shell wrapper left in the foreground, Docker would
# wait out the grace period and SIGKILL the tree, leaving a `netwatch.db-journal`
# behind.
#
# Exactly ONE worker, and `--reload` is never used here. This is a correctness
# requirement, not a conservative default: the capture manager, the WebSocket
# registry, the persistence worker and the retention sweep are all process-wide
# singletons. A second worker would mean two SQLite writers on one file, two
# WebSocket registries that each believe they see every event (so a browser could
# never receive a packet published on the other worker), and two retention sweeps
# competing for the same rows. Scale this application vertically, not by
# replicating the container.
#
# `--host 0.0.0.0` is required *inside* the container: binding to 127.0.0.1 would
# make the port unreachable from outside the container's own network namespace.
# Exposure is controlled at the publishing boundary (`-p 127.0.0.1:8000:8000`),
# not by the bind address.
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
