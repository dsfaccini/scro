# Azure encfs sidecar built from pinned microsoft/confidential-sidecar-containers v2.16
# with encfs-v2.16.patch applied:
#   - azmount cache: explicit dirty-block eviction (never drops dirty data or panics on upload failure)
#   - azmount cache: spanning-block GetBytes and SetBytes
#   - remotefs: in-TEE blank-blob LUKS2 + ext4 formatting via loop device
#
# It also carries scro-config, built from this module, which exports Caddy's public
# certificates for scro-proxy.
#
# The build context is image/: use image/azure-encfs/build.sh, or
# docker build -f image/azure-encfs/Dockerfile image.

ARG BUILDER_IMAGE=mcr.microsoft.com/devcontainers/go:dev-1.27-bookworm@sha256:1a5f5c35305c72696bd1e997e275c7b543dc65ab4767f73ee8a55a2f73fbacaa
ARG RUNTIME_IMAGE=mcr.microsoft.com/azurelinux/base/core:3.0@sha256:3d80808f5246bec33b0ba1c13c11ae5639fb322520b4781a8ca8e061e3817cf9

# SEV-SNP is an AMD feature, so the sidecar is amd64 only.
FROM --platform=linux/amd64 ${BUILDER_IMAGE} AS build

ARG CSC_TARBALL_URL=https://github.com/microsoft/confidential-sidecar-containers/archive/13512be5f66d631887a06a64d2940d75687b18c5.tar.gz
ARG CSC_TARBALL_SHA256=f315df127fcdfa8cf6e20b127bc5dec187488d86d4831b83a46378898c4258dc
ARG PATCH_SHA256=c9b95cefc2493dbf9640a700c438dc445465a955acbb3e3063b350e08d8a7547

ENV SOURCE_DATE_EPOCH=0

WORKDIR /src
COPY azure-encfs/encfs-v2.16.patch /tmp/encfs-v2.16.patch

RUN set -eu; \
    echo "${PATCH_SHA256}  /tmp/encfs-v2.16.patch" | sha256sum -c -; \
    curl -fsSL -o /tmp/csc.tar.gz "${CSC_TARBALL_URL}"; \
    echo "${CSC_TARBALL_SHA256}  /tmp/csc.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/csc.tar.gz --strip-components=1 -C /src; \
    rm -f /tmp/csc.tar.gz; \
    patch -p1 --batch --forward --fuzz=0 < /tmp/encfs-v2.16.patch; \
    rm -f /tmp/encfs-v2.16.patch

# The Makefile links get-snp-report statically. Refuse one that needs the
# builder's glibc, which is not the runtime's.
RUN make -C tools/get-snp-report bin/get-snp-report \
 && phdrs="$(readelf -lW tools/get-snp-report/bin/get-snp-report)" \
 && if printf '%s\n' "$phdrs" | grep -q INTERP; then \
      echo "get-snp-report is dynamically linked" >&2; exit 1; \
    fi \
 && mv tools/get-snp-report/bin/get-snp-report /get-snp-report \
 && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=vendor -trimpath -ldflags="-s -w" -o /azmount ./cmd/azmount \
 && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=vendor -trimpath -ldflags="-s -w" -o /remotefs ./cmd/remotefs

WORKDIR /scro
COPY go.mod ./
COPY internal ./internal
COPY cmd/scro-config ./cmd/scro-config
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOPROXY=off GOTOOLCHAIN=local go build -trimpath -ldflags="-s -w" -o /scro-config ./cmd/scro-config

FROM --platform=linux/amd64 ${RUNTIME_IMAGE}

# remotefs runs cryptsetup, losetup (util-linux) and mkfs.ext4 (e2fsprogs), and
# azmount needs fuse3. The base brings bash, and curl, which nothing here
# runs; only the base's empty core-packages-container package needs it.
RUN tdnf update -y \
 && tdnf install -y \
      cryptsetup-2.4.3-6.azl3 \
      fuse3-3.16.2-1.azl3 \
      e2fsprogs-1.47.0-3.azl3 \
      util-linux-2.40.2-7.azl3 \
 && rpm -e core-packages-container curl \
 && tdnf clean all \
 && rm -rf /var/cache/tdnf/* /var/log/tdnf*

COPY --from=build /get-snp-report /azmount /remotefs /bin/
COPY --from=build /scro-config /usr/local/bin/scro-config
COPY azure-encfs/encfs-init.sh /encfs-init.sh
RUN chmod 0755 /encfs-init.sh

CMD ["/encfs-init.sh"]
