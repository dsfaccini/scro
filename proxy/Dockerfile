# Every base is pinned to a multi-arch index digest. No RUN uses a cache mount:
# Railway builds this file from source and takes one only with its service's id.
FROM golang:1.27.4@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5 AS build
# pipefail, so a failure inside the BUILD pipeline stops the build.
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
ENV GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
ARG VERSION=dev
RUN BUILD=$(find go.mod cmd/scro-proxy internal -type f \
      \( -name 'go.mod' -o \( -name '*.go' ! -name '*_test.go' \) -o -path 'internal/admin/assets/*' \) \
      | LC_ALL=C sort | xargs sha256sum | sha256sum | cut -c1-12) \
    && CGO_ENABLED=0 go build -mod=readonly -buildvcs=false -trimpath -tags= \
      -ldflags "-s -w -X main.version=${VERSION} -X main.build=${BUILD}" -o /scro-proxy ./cmd/scro-proxy
# The host kit copies this one out and runs it on the VM (gate/deploy/host/scro-host, r21_ingress_binary).
RUN CGO_ENABLED=0 go build -mod=readonly -buildvcs=false -trimpath -ldflags="-s -w" -o /scro-ingress-fence ./cmd/scro-ingress-fence
RUN mkdir /data-empty

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
LABEL org.opencontainers.image.source="https://github.com/dsfaccini/scro" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /scro-proxy /scro-proxy
COPY --from=build /scro-ingress-fence /scro-ingress-fence
COPY --from=build --chown=65532:65532 /data-empty /data
USER 65532:65532
EXPOSE 8080 8081 8082
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/scro-proxy", "health"]
ENTRYPOINT ["/scro-proxy"]
CMD ["serve"]
