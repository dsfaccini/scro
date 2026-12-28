# compose.yml's Caddy (caddy:2.11) plus the Cloudflare DNS module, for DNS-01
# certificates in the tailnet network model. The module runs in the process
# that reads the vault key on every unlock, so it stays pinned to a reviewed
# tag. Move both FROM lines, digests included, with compose.yml's caddy image.
FROM caddy:2.11-builder@sha256:409a9e515de42fb07fda78ac23b0c37f75d6a039858c399cad3de5c1c97eeeeb AS builder
RUN xcaddy build --with github.com/caddy-dns/cloudflare@v0.2.4

FROM caddy:2.11@sha256:ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7
RUN apk upgrade --no-cache busybox
COPY --from=builder /usr/bin/caddy /usr/bin/caddy
