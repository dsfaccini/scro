export PATH := $(HOME)/.local/go/bin:$(PATH)

.PHONY: check build

# Format check, vet, the standard-library-only guard, and the tests with -race.
check:
	@test -z "$$(gofmt -l .)" || { gofmt -l .; echo "gofmt: files above need formatting"; exit 1; }
	go vet ./...
	@test "$$(go list -m all)" = "github.com/dsfaccini/scro/push-relay" || { echo "push-relay uses the standard library only: go.mod takes no requirement"; exit 1; }
	go test -race ./...

build:
	CGO_ENABLED=0 go build -trimpath -o bin/push-relay .
