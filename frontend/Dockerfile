# =============================================================================
# NetWatch AI — frontend production image
# =============================================================================
#
# Two stages, and the split is the whole point:
#
#   * **build** — Node 22 installs the exact dependency tree from
#     `package-lock.json` and runs `vite build`. It produces a folder of static
#     files and is then thrown away.
#   * **runtime** — an unprivileged Nginx image that receives *only* that folder.
#
# The final image therefore contains no Node.js, no npm, no `node_modules`, no
# TypeScript sources and no test suite. A Node base image is tens of megabytes
# larger and, more importantly, ships an entire package manager and JavaScript
# runtime that nothing in production needs a way to reach.
#
# Nothing secret is involved at any point. Every `VITE_*` value is compiled into
# the browser bundle and is public by contract; the two build arguments below are
# a URL prefix and a keyword.

# -----------------------------------------------------------------------------
# Stage 1 — build the static bundle
# -----------------------------------------------------------------------------
FROM node:22-alpine AS build

# `vite@8` and `@vitejs/plugin-react@6` both require Node >= 20.19 / 22.12. The
# tag is pinned to the major version rather than a digest because the lockfile
# already pins every dependency; pinning the toolchain as well would mean
# rebuilding for security patches that have nothing to do with this application.
# `node:22-alpine` currently resolves to 22.x, which satisfies both floors.

WORKDIR /app

# --- Build-time configuration -----------------------------------------------
# These are `ARG`s, not secrets, and they are inlined into the bundle by Vite —
# which is why nothing confidential can ever go here.
#
#   VITE_API_BASE_URL=/api/v1
#       A *relative* base. `client.ts:buildUrl` concatenates it with a resource
#       path, and the browser resolves the result against the page origin, so
#       the built bundle calls `/api/v1/devices` on whatever host serves it.
#       No backend hostname is baked in.
#
#   VITE_WS_BASE_URL=same-origin
#       A sentinel, consumed by `readEnvironment` in `src/config/env.ts`. It makes
#       `webSocketUrl()` derive `ws://` or `wss://` from `window.location` at
#       connection time. A literal `ws://localhost:8080` would have worked on
#       exactly one machine; this works behind any reverse proxy, on any host, on
#       both HTTP and HTTPS.
#
# Both have defaults matching what this Dockerfile is for, so a plain
# `docker build frontend` produces a correctly configured image.
ARG VITE_API_BASE_URL=/api/v1
ARG VITE_WS_BASE_URL=same-origin
ARG VITE_API_TIMEOUT_MS=15000

ENV VITE_API_BASE_URL=${VITE_API_BASE_URL} \
    VITE_WS_BASE_URL=${VITE_WS_BASE_URL} \
    VITE_API_TIMEOUT_MS=${VITE_API_TIMEOUT_MS}

# --- Dependencies (cached layer) ---------------------------------------------
# `package.json` and the lockfile are copied alone, so this layer is reused by
# any build whose dependencies have not changed — which is every build that only
# touched application code.
#
# `npm ci` rather than `npm install`: it installs exactly what the lockfile
# records, and it fails if the two files disagree. `package-lock.json` is the
# canonical lockfile here; `pnpm-lock.yaml` is a leftover from the template the
# frontend started as and is excluded by `.dockerignore`.
COPY package.json package-lock.json ./

RUN npm ci

# --- Source ------------------------------------------------------------------
# The whole context minus `.dockerignore`. Crucially that includes
# `.figma/make/site.json`, which `vite.config.ts` imports at *config load* — an
# exclusion for `.figma/` would fail the build before a single component was
# compiled. The reasoning is written down in `frontend/.dockerignore`.
COPY . .

# --- The production build ----------------------------------------------------
# `npm run build` is the project's own script (`vite build`), not a re-invented
# command, so an image build and a host build cannot diverge.
RUN npm run build

# Fail the build rather than shipping a runtime stage with no content. A Vite
# build that silently produced nothing would otherwise yield an Nginx container
# that starts cleanly and serves 404 for every request.
RUN test -f /app/dist/index.html

# -----------------------------------------------------------------------------
# Stage 2 — serve the bundle
# -----------------------------------------------------------------------------
#
# `nginxinc/nginx-unprivileged` is official Nginx built to run as a non-root user
# and configured accordingly: it listens on 8080, writes its pid to
# `/tmp/nginx.pid`, and sends its temp paths under `/tmp`. Verified to exist for
# `linux/amd64` before being pinned here.
FROM nginxinc/nginx-unprivileged:1.27-alpine

# --- Serving configuration ---------------------------------------------------
# Replaces the image's default site. It is a *server* snippet dropped into
# `/etc/nginx/conf.d/`, not a replacement `nginx.conf` — the image's own
# `nginx.conf` owns the `pid`, `user` and temp-path directives that make
# unprivileged operation work, and re-declaring them here would be a second place
# to get them wrong.
#
# It listens on 8080, serves `/usr/share/nginx/html`, answers `/healthz` with 200,
# and falls back to `index.html` for the SPA. No API or WebSocket proxying: that
# is Phase 4.
COPY nginx.conf /etc/nginx/conf.d/default.conf

# --- The bundle --------------------------------------------------------------
# Only the build output crosses the stage boundary. Nothing from `node_modules`,
# the TypeScript sources or the test suite can reach this image, because only
# `dist/` is named.
COPY --from=build /app/dist /usr/share/nginx/html

# --- Port --------------------------------------------------------------------
# 8080 is the whole reason for the unprivileged image: a non-root process cannot
# bind below 1024, so `listen 80` is not available to it. Publishing is the
# operator's decision (`-p 127.0.0.1:8080:8080`).
EXPOSE 8080

# --- Health check ------------------------------------------------------------
# `/healthz` is answered by Nginx itself with a literal 200, without touching the
# filesystem, so a passing probe means "this container answers HTTP", not "a file
# exists". `wget` is BusyBox's, which is present in the Alpine base — no extra
# package is installed for the probe.
#
# `--spider` issues a HEAD-style request and discards the body; `-q` keeps the
# probe out of the container log on every 30-second tick.
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD wget -q --spider http://127.0.0.1:8080/healthz || exit 1

# --- Start -------------------------------------------------------------------
# `CMD` is inherited from the unprivileged image (`nginx -g 'daemon off;'`) and is
# deliberately not re-declared: Nginx in the foreground as PID 1 is what lets
# `docker stop` deliver SIGTERM/SIGQUIT to it, so it finishes in-flight requests
# and exits instead of being killed. The `USER` is also inherited — uid 101 — and
# is not overridden, so the container never runs as root.
