# Caddy for Railway (docs/deploy/railway.md): the tailnet model's Caddy with the
# Cloudflare DNS module (caddy-dns/), for DNS-01 certificates, since Railway's
# TCP proxy gives Caddy a random public port and ACME reaches only 80 and 443.
# Both Caddyfiles are baked in: a Railway service mounts no file. Build it with
# gate/deploy as the context. Move both FROM lines and the module pin with
# caddy-dns/Dockerfile.
FROM caddy:2.11-builder AS builder
RUN xcaddy build --with github.com/caddy-dns/cloudflare@v0.2.4

FROM caddy:2.11
RUN apk upgrade --no-cache busybox
COPY --from=builder /usr/bin/caddy /usr/bin/caddy
COPY caddy-dns/Caddyfile /etc/caddy/Caddyfile
COPY Caddyfile /etc/caddy/sites.caddyfile
