- C-pinned-image-bases [deploy] Every image build pins each base by digest, a multi-arch image's by its index digest, and `proxy/Dockerfile` and `gate/apps/web/Dockerfile` use no BuildKit cache mount — so a build's base changes only in a reviewed commit, on every architecture, and Railway can still build both from source.

Railway takes a cache mount only when its id names the service being built,
as `s/<service id>-<target path>` ([Dockerfiles](https://docs.railway.com/builds/dockerfiles#cache-mounts)),
which a template's Dockerfile cannot know.

The digest of Caddy is the same in `gate/deploy/compose.yml`,
`gate/deploy/caddy-dns/Dockerfile`, `gate/deploy/railway/caddy.Dockerfile`,
`gate/deploy/fly/deploy.sh` and `image/build-image.sh`. A test in
`scripts/build-deploy-bundle.test.mjs` fails when one differs.

The Debian packages of `image/Dockerfile` and `image/test/Dockerfile.qemu` come
from one dated snapshot of Debian's archive (`DEBIAN_SNAPSHOT`). Move the date
with a package pin.
