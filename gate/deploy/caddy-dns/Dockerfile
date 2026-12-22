# compose.yml's Caddy (caddy:2.11) plus the Cloudflare DNS module, for DNS-01
# certificates in the tailnet network model. The module runs in the process
# that reads the vault key on every unlock, so it stays pinned to a reviewed
# tag. Move both FROM lines with compose.yml's caddy image.
FROM caddy:2.11-builder AS builder
RUN xcaddy build --with github.com/caddy-dns/cloudflare@v0.2.4

FROM caddy:2.11
RUN apk upgrade --no-cache busybox
COPY --from=builder /usr/bin/caddy /usr/bin/caddy
