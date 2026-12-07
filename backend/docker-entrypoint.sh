#!/bin/sh
#
# NetWatch AI — backend container entrypoint.
#
# Two jobs, in order:
#
#   1. Prepare the SQLite schema on the mounted volume.
#   2. Replace this shell with the server process, so signals reach it.
#
# Why step 1 exists at all: `app/main.py` calls `init_db()` during its lifespan
# **only when `APP_ENV == "development"`**. A container is configured with
# `APP_ENV=production`, so without this step the application would boot, answer
# `/api/v1/health` with `{"status": "healthy"}` (that endpoint touches nothing),
# and fail every real request with `no such table`. Running the project's own,
# already-idempotent `init_db()` here is the "run the migrations" step the module
# docstring describes. It uses `create_all()` plus the project's additive schema
# upgrades, so it is safe to run on every start and adds nothing when the schema
# is already current.
#
# Why step 2 exists: if this script stayed in the foreground as PID 1 and ran
# Uvicorn as a child, `docker stop` would send SIGTERM to *this shell*, which
# does not forward it. Docker would then wait out the grace period and SIGKILL
# the process tree — losing buffered packets, leaving `netwatch.db-journal`
# behind, and closing WebSocket clients abruptly instead of with code 1001.
# `exec "$@"` makes Uvicorn PID 1, so Uvicorn receives SIGTERM directly and its
# graceful shutdown runs the full lifespan teardown.
#
# Line endings: this file must have LF endings. A CRLF shebang makes the kernel
# look for an interpreter literally named `/bin/sh\r`, and the container dies
# with "no such file or directory". That cannot be repaired from inside the
# script, because the shebang is read before any line of it executes, so the
# guarantee is enforced at build time instead: `backend/.gitattributes` keeps
# `*.sh` as LF in Git, and the Dockerfile runs `sed -i 's/\r$//'` over this file
# before `chmod +x`. Both are belt and braces on a repository authored on Windows.

set -e

# --- 1. Report where state will live, without printing a DSN -----------------
#
# `DATABASE_URL` is never echoed. A SQLite value is only a path today, but the
# same variable would carry a password if this ever moved to PostgreSQL, and an
# entrypoint that prints its inputs is exactly how that ends up in `docker logs`.
# The *directory* it resolves to is printed instead, which is the fact an
# operator needs when checking that the volume is mounted.
data_dir="${NETWATCH_DATA_DIR:-/data}"
echo "[entrypoint] data directory: ${data_dir}"
echo "[entrypoint] report directory: ${REPORT_STORAGE_DIR:-<unset>}"
echo "[entrypoint] application environment: ${APP_ENV:-<unset>}"
echo "[entrypoint] running as uid $(id -u)"

# --- 2. Make sure the data directory is usable -------------------------------
#
# The image creates /data owned by the application user, and a named volume
# inherits that ownership on first creation. A bind mount does not, so this check
# turns "every write fails with an opaque OperationalError" into one sentence
# naming the fix. It never creates anything as root, because this script already
# runs as the unprivileged user.
if [ ! -d "${data_dir}" ]; then
    echo "[entrypoint] ${data_dir} does not exist; create it or mount a volume there" >&2
    exit 1
fi
if [ ! -w "${data_dir}" ]; then
    echo "[entrypoint] ${data_dir} is not writable by uid $(id -u); a bind mount must be chowned to that uid" >&2
    exit 1
fi

# --- 3. Apply the schema ------------------------------------------------------
#
# `init_db()` is idempotent: `create_all()` only adds missing tables and the
# upgrades only add what a live-schema inspection says is absent. Running it on
# every start therefore costs one schema read and makes a fresh volume work with
# no manual step.
#
# `configure_logging()` is called first so this step actually appears in
# `docker logs`. Without it the root logger has no handler and Python's
# last-resort handler drops everything below WARNING, so the INFO lines naming
# which upgrades ran would vanish.
#
# `NETWATCH_SKIP_DB_INIT=1` skips this step, for the case where the schema is
# prepared out of band (a restored volume, or a future migration job).
if [ "${NETWATCH_SKIP_DB_INIT:-0}" = "1" ]; then
    echo "[entrypoint] NETWATCH_SKIP_DB_INIT=1; skipping schema initialisation"
else
    echo "[entrypoint] initialising database schema"
    python -c "from app.utils.logging import configure_logging; configure_logging(); from app.database.init_db import init_db; init_db()"
    echo "[entrypoint] database schema ready"
fi

# --- 4. Hand over to the server ----------------------------------------------
#
# `exec` replaces this shell, so the process named in the Dockerfile's `CMD`
# receives SIGTERM rather than this wrapper. That is what makes `docker stop`
# a graceful shutdown instead of a 10-second wait followed by SIGKILL.
exec "$@"
