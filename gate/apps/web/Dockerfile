# scro web: the authorizer, the approval pages and the policy editor.
# Build from the repo root: docker build -f apps/web/Dockerfile -t scro-gate .
# deploy/compose.yml runs it next to the proxy process (docs/deploy/vm.md).

# Both bases are pinned to a multi-arch index digest. No RUN uses a cache mount:
# Railway builds this file from source and takes one only with its service's id.
ARG NODE_IMAGE=node:24-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202
ARG BUN_IMAGE=oven/bun:1.4.4@sha256:1d22548f177f4ff38e0c15baa3c2c46c6c2060ba2d1bc573bb4720b407548f1d

FROM ${BUN_IMAGE} AS bun

# Every workspace manifest, so the lockfile matches and source edits keep the
# install layers cached.
FROM ${NODE_IMAGE} AS manifests
COPY --from=bun /usr/local/bin/bun /usr/local/bin/bun
WORKDIR /src
COPY package.json bun.lock ./
COPY packages/core/package.json packages/core/
COPY apps/web/package.json apps/web/
COPY apps/cli/package.json apps/cli/
COPY e2e/package.json e2e/
COPY scripts/canary/package.json scripts/canary/

FROM manifests AS build
# Only what the web build needs. None of it needs an install script.
RUN bun install --frozen-lockfile --filter @scro/web --ignore-scripts
COPY tsconfig.base.json ./
COPY packages/core packages/core
COPY apps/web apps/web
# A release build passes its tag. Any other build keeps what src/lib/version.ts holds: the version
# git archive wrote, or dev in a checkout.
ARG VERSION=""
RUN if [ -n "$VERSION" ]; then \
      case "$VERSION" in *[!A-Za-z0-9._+-]*) echo "invalid VERSION: $VERSION" >&2; exit 1 ;; esac; \
      sed -i "s/^const described: string = .*/const described: string = \"$VERSION\"/" apps/web/src/lib/version.ts \
      && grep -qxF "const described: string = \"$VERSION\"" apps/web/src/lib/version.ts; \
    fi
RUN bun run --filter @scro/web build

# The packages the server bundle imports at run time, and srvx. No
# devDependencies: no Vite, no TanStack Start build plugin, no type packages.
FROM manifests AS runtime-deps
RUN bun install --frozen-lockfile --production --filter @scro/web --ignore-scripts

FROM ${NODE_IMAGE}
# No package manager and no setuid or setgid file. image/build.sh needs /bin/sh
# and /usr/bin/setpriv. The dpkg database stays, so a scanner can list the
# Debian packages.
RUN rm -rf /usr/local/lib/node_modules /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
      /usr/local/bin/yarn /usr/local/bin/yarnpkg /opt/yarn* \
      /usr/bin/apt* /usr/bin/dpkg* /usr/sbin/dpkg* /usr/lib/apt /var/lib/apt /var/cache/apt /etc/apt \
      /usr/share/doc /usr/share/man \
 && find / -xdev -perm /6000 -type f -exec chmod a-s {} +
LABEL org.opencontainers.image.source="https://github.com/dsfaccini/scro" \
      org.opencontainers.image.licenses="Apache-2.0"
ENV NODE_ENV=production \
    PORT=3000 \
    SCRO_GATE_DATABASE=/data/scro.db
WORKDIR /app
COPY --from=runtime-deps /src/node_modules node_modules
COPY --from=runtime-deps /src/apps/web/node_modules apps/web/node_modules
COPY --from=build /src/apps/web/dist apps/web/dist
COPY --from=build /src/apps/web/scripts/authorize-staged-start-over.mjs apps/web/scripts/authorize-staged-start-over.mjs
# SQLite and the VAPID keys live in /data. Mount a volume there.
RUN mkdir /data && chown 1000:1000 /data
USER 1000:1000
WORKDIR /app/apps/web
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD ["node", "-e", "fetch(`http://127.0.0.1:${process.env.PORT}/api/health`).then((r) => process.exit(r.ok ? 0 : 1), () => process.exit(1))"]
# Node is PID 1 with its own SIGTERM and SIGINT handler (src/server/shutdown.ts),
# so docker stop ends it cleanly; it starts no child process to reap.
CMD ["node", "node_modules/srvx/bin/srvx.mjs", "--prod", "dist/server/server.js"]
