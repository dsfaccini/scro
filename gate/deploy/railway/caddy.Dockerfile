# Caddy for Railway (docs/deploy/railway.md): the tailnet model's Caddy with the
# Cloudflare DNS module (caddy-dns/), for DNS-01 certificates, since Railway's
# TCP proxy gives Caddy a random public port and ACME reaches only 80 and 443.
# Both Caddyfiles are baked in: a Railway service mounts no file. Build it with
# gate/deploy as the context. Move both FROM lines and the module pin with
# caddy-dns/Dockerfile.
FROM caddy:2.11-builder@sha256:409a9e515de42fb07fda78ac23b0c37f75d6a039858c399cad3de5c1c97eeeeb AS builder
RUN xcaddy build --with github.com/caddy-dns/cloudflare@v0.2.4

FROM caddy:2.11@sha256:ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7
RUN apk upgrade --no-cache busybox
COPY --from=builder /usr/bin/caddy /usr/bin/caddy
COPY caddy-dns/Caddyfile /etc/caddy/Caddyfile
COPY Caddyfile /etc/caddy/sites.caddyfile
