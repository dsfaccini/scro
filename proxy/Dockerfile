FROM golang:1.27.4 AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN BUILD=$(find go.mod cmd/scro-proxy internal -type f \
      \( -name 'go.mod' -o \( -name '*.go' ! -name '*_test.go' \) -o -path 'internal/admin/assets/*' \) \
      | LC_ALL=C sort | xargs sha256sum | sha256sum | cut -c1-12) \
    && CGO_ENABLED=0 go build -trimpath -tags= -ldflags "-X main.version=${VERSION} -X main.build=${BUILD}" -o /scro-proxy ./cmd/scro-proxy
# The host kit copies this one out and runs it on the VM (gate/deploy/host/scro-host, r21_ingress_binary).
RUN CGO_ENABLED=0 go build -trimpath -o /scro-ingress-fence ./cmd/scro-ingress-fence
RUN mkdir /data-empty

FROM gcr.io/distroless/static-debian13:nonroot
LABEL org.opencontainers.image.source="https://github.com/dsfaccini/scro" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /scro-proxy /scro-proxy
COPY --from=build /scro-ingress-fence /scro-ingress-fence
COPY --from=build --chown=65532:65532 /data-empty /data
EXPOSE 8080 8081 8082
ENTRYPOINT ["/scro-proxy"]
CMD ["serve"]
