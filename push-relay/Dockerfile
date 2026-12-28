FROM golang:1.27.4@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5 AS build
# The standard library only: a build that needs a module, or another toolchain, fails.
ENV GOPROXY=off GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod ./
COPY *.go AppleRootCA-G3.cer ./
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o /push-relay .

# A static binary on distroless: CA certificates for APNs, no shell, not root.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
LABEL org.opencontainers.image.source="https://github.com/dsfaccini/scro" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /push-relay /push-relay
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/push-relay"]
