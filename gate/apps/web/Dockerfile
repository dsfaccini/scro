# scro web: the authorizer, the approval pages and the policy editor.
# Build from the repo root: docker build -f apps/web/Dockerfile -t scro-gate .
# deploy/compose.yml runs it next to the proxy process (docs/deploy/vm.md).

ARG NODE_IMAGE=node:24-slim
ARG BUN_IMAGE=oven/bun:1.4.4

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

FROM manifests AS build
RUN bun install --frozen-lockfile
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
RUN mkdir /data && chown node:node /data
USER node
WORKDIR /app/apps/web
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD ["node", "-e", "fetch(`http://127.0.0.1:${process.env.PORT}/api/health`).then((r) => process.exit(r.ok ? 0 : 1), () => process.exit(1))"]
# Node is PID 1 with its own SIGTERM and SIGINT handler (src/server/shutdown.ts),
# so docker stop ends it cleanly; it starts no child process to reap.
CMD ["node", "node_modules/srvx/bin/srvx.mjs", "--prod", "dist/server/server.js"]
