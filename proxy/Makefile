export PATH := $(HOME)/.local/go/bin:$(PATH)

.PHONY: check check-release build build-test build-testkit e2e test-js browser lint-assets fake-aws fake-google

# The packages with a file tagged scrodemo, the review demo's build
# (docs/design/native-app.md §8.3); check vets and tests them with the tag.
SCRODEMO_PKGS := $(addprefix ./,$(sort $(dir $(shell grep -rlE '^//go:build .*scrodemo' --include='*.go' internal cmd))))

check:
	@test -z "$$(gofmt -l .)" || { gofmt -l .; echo "gofmt: files above need formatting"; exit 1; }
	go vet ./...
	go test -count=1 ./internal/pureimports
	@deps=$$(go list -deps ./cmd/scro-proxy) && ! echo "$$deps" | grep -q '/internal/testing/' || { echo "cmd/scro-proxy depends on internal/testing"; exit 1; }
	@files=$$(go list -tags= -deps -f '{{if not .Standard}}{{$$d := .Dir}}{{range .GoFiles}}{{$$d}}/{{.}} {{end}}{{end}}' ./cmd/scro-proxy) && ! grep -lE '^//go:build (.*[^!])?proxytest' $$files || { echo "the default build of cmd/scro-proxy compiles a proxytest file (D96)"; exit 1; }
	@go list -tags=proxytest -deps -f '{{range .GoFiles}}{{.}} {{end}}' ./cmd/scro-proxy | grep -q 'testupstream_on.go' || { echo "the proxytest guard is stale: the test build lacks testupstream_on.go"; exit 1; }
	@files=$$(go list -tags= -deps -f '{{if not .Standard}}{{$$d := .Dir}}{{range .GoFiles}}{{$$d}}/{{.}} {{end}}{{end}}' ./cmd/scro-proxy) && ! grep -lE '^//go:build (.*[^!])?scrodemo' $$files || { echo "the default build of cmd/scro-proxy compiles a scrodemo file (docs/design/native-app.md §8.3)"; exit 1; }
	@go list -tags=scrodemo -deps -f '{{range .GoFiles}}{{.}} {{end}}' ./cmd/scro-proxy | grep -q 'reviewdemo_on.go' || { echo "the scrodemo guard is stale: the scrodemo build lacks reviewdemo_on.go"; exit 1; }
	go vet -tags proxytest ./internal/server/ ./cmd/scro-proxy/
	go vet -tags scrodemo $(SCRODEMO_PKGS) ./cmd/scro-proxy/
	go test -race ./...
	go test -race -tags proxytest ./internal/server/
	go test -race -tags scrodemo $(SCRODEMO_PKGS)
	@if command -v node >/dev/null 2>&1; then $(MAKE) --no-print-directory test-js; else echo "node not on PATH: skipping test-js"; fi

# The vault page's crypto and canonical actions against docs/testdata/vectors.json,
# the links that fill a form against docs/testdata/link_fragments.json,
# the intake's HPKE and plaintext checks against docs/testdata/intake.json, the
# .env import's parser and mapper, the AWS key pair's join and the fill of host
# templates against docs/testdata/host_templates.json, and the gate
# ceremonies' render model against docs/testdata/render-model.json, and the
# page's UI flows against their tables (docs/design/ui-states.md §5.3).
test-js:
	node ../scripts/check-ui-static.mjs --surface proxy
	node --test ../scripts/check-ui-static.test.mjs
	node --test internal/admin/vault.test.mjs internal/admin/intake.test.mjs internal/admin/dotenv.test.mjs internal/admin/render-model.test.mjs internal/admin/ui-flows.test.mjs internal/admin/devices-ui.test.mjs internal/admin/qr.test.mjs

# -tags= keeps a GOFLAGS -tags out of the release build.
build:
	CGO_ENABLED=0 go build -trimpath -tags= -ldflags "-X main.version=$$(git describe --always --dirty)" -o bin/scro-proxy ./cmd/scro-proxy

# The release build holds none of the review demo's code and its serve
# refuses the demo switches; the scrodemo build is the control that the
# check's markers are still in the demo code (scripts/check-release-build.sh).
check-release: build
	CGO_ENABLED=0 go build -trimpath -tags scrodemo -o bin/scro-proxy-scrodemo ./cmd/scro-proxy
	scripts/check-release-build.sh bin/scro-proxy bin/scro-proxy-scrodemo

# The test build: SCRO_PROXY_TEST_UPSTREAM redirects upstream hosts (D96). Never deploy it.
build-test:
	CGO_ENABLED=0 go build -trimpath -tags proxytest -ldflags "-X main.version=$$(git describe --always --dirty)-proxytest" -o bin/scro-proxy-test ./cmd/scro-proxy

build-testkit:
	CGO_ENABLED=0 go build -trimpath -o bin/scro-proxy-testkit ./cmd/scro-proxy-testkit

e2e: build
	go test -tags e2e -count=1 ./e2e/...

# The vault page's gate ceremonies in headless Chromium, phone and desktop, light
# and dark, with axe: the real proxy process and relay, a fake gate process and
# Caddy (e2e/browser/). Needs node, bun, curl and openssl; check never runs it.
BROWSER_OUT ?= $(CURDIR)/e2e/browser/out

browser: build-test build-testkit lint-assets
	e2e/browser/run.sh $(BROWSER_OUT)

# A call in the vault page's JS to a name nothing defines fails only when a
# person reaches it, so oxlint looks for those.
lint-assets:
	cd e2e/browser && bun install --frozen-lockfile
	e2e/browser/node_modules/.bin/oxlint -c .oxlintrc.json internal/admin/assets

# The fake AWS of the 5c joint e2e, straight to the fake with no proxy
# (e2e/fake-aws/README.md). Needs uv; check never runs it.
fake-aws:
	cd e2e/fake-aws && uv run --locked python -m unittest discover -s tests -v

# The fake Google's self-test (e2e/fake-google/README.md). Needs uv; check
# never runs it.
fake-google:
	cd e2e/fake-google && uv run --locked python -m unittest discover -s tests -v
