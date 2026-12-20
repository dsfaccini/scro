FROM golang:1.27.4 AS build
WORKDIR /src
COPY go.mod ./
COPY *.go AppleRootCA-G3.cer ./
RUN CGO_ENABLED=0 go build -trimpath -o /push-relay .

# A static binary on distroless: CA certificates for APNs, no shell, not root.
FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /push-relay /push-relay
EXPOSE 8080
ENTRYPOINT ["/push-relay"]
