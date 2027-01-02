# scro proxy process

A `CONNECT` proxy that keeps your credentials off the machine your AI agents run
on. The proxy process stores each credential as ciphertext and attaches it to a request
only when the request matches that credential's allowlist and you have unlocked
the vault with a passkey. The machine holds a machine token and a
placeholder, never the credential.

```
machine ──HTTPS_PROXY──▶ scro proxy ──credential attached──▶ api.github.com
                              ▲
                  passkey unlock from your phone
```

New here? [`docs/how-it-works.md`](docs/how-it-works.md) explains the proxy
process and the gate process, one request end to end, and the setup step by step.

- Requirements: `PRODUCT.md`. Design: `docs/ARCHITECTURE.md`. Formats:
  `docs/formats.md`. Decisions: `../decisions/`, `../DECISIONS.md` and, from
  before the merge, `DECISIONS.md`. Terms: `../GLOSSARY.md`.
- Deployment: `docs/deploy.md`.

## Run it

```sh
# Replace vault.example.com and 203.0.113.7 with your own vault hostname and VM public IP.
docker build -t scro-proxy .
docker run -d --name scro-proxy \
  -v proxy-data:/data \
  -p 8080:8080 -p 127.0.0.1:8081:8081 \
  -e SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com \
  -e SCRO_PROXY_VAULT_PLAINTEXT=private-network \
  -e SCRO_PROXY_SELF_ADDRS=203.0.113.7 \
  scro-proxy
docker logs scro-proxy 2>&1 | grep setup_code
```

> **Security warning:** `setup_code` is a single-use credential until the first
> passkey is registered. Anyone who reads it during its validity window and
> reaches the vault page first can claim the vault. Keep `docker logs` output
> private until setup finishes, and never paste the raw `setup_code` line into
> shared logs, chats, or issue trackers.

Ports: `8080` proxy (machine), `8081` vault page (approver device, behind
HTTPS), `8082` fetch (gate process only, keep it on an internal network). Set
`SCRO_PROXY_SELF_ADDRS` to the VM's public address (`docs/deploy.md`).

This runs the proxy process alone. A GitHub credential always carries the
GitHub gate, so until `SCRO_PROXY_GATE_URL` names a gate process, every
request with it gets `503`. To use GitHub, deploy both processes
([Deploy scro](../gate/docs/deploy/README.md)).

Then, from your phone or laptop:

1. Open the vault page at `SCRO_PROXY_VAULT_ORIGIN`, enter the setup code, create
   the passkey.
2. Unlock the vault for a window you pick.
3. Add a credential from the GitHub preset and paste your GitHub token. The page
   encrypts it before upload.
4. Connect the machine your agents work on. By default, enroll it through the
   token forwarder from an admin terminal (1-tap confirmation on the vault page,
   no pre-minted setup line). Without the forwarder, add the machine under
   **Machines** on the vault page and copy the setup line it shows. Its token
   lasts at most `SCRO_PROXY_MAX_TOKEN_TTL` (default 30 days); renew it from the
   Machines tab, before or after it expires, and the machine changes nothing.

On the machine, with the scro CLI installed, first clear gh's own
login with `env -u GH_TOKEN -u GITHUB_TOKEN -u GH_ENTERPRISE_TOKEN -u GITHUB_ENTERPRISE_TOKEN gh auth logout --no-revoke`, so the placeholder
is the only GitHub token left there. Without `--no-revoke`, gh 2.106.0 and
later also revoke the token at GitHub, a copy in the vault included. Unset
all four gh token variables: gh refuses the logout while `GH_TOKEN`
or `GITHUB_TOKEN` is set for github.com, or the enterprise pair
(`GH_ENTERPRISE_TOKEN`, `GITHUB_ENTERPRISE_TOKEN`) is set for a GitHub
Enterprise Server host. `--no-revoke` leaves gh's refresh token valid
at GitHub (6 months in gh 2.108); if an agent may have read gh's
credentials, revoke the GitHub CLI grant at GitHub too.

**Default (token forwarder with 1-tap enrollment):** on macOS or Linux with
admin access, enroll directly from an admin terminal (no pre-minted setup line):

```sh
sudo scro setup forwarder --enroll --user NAME --vault https://vault.example.com
```

(On a tailnet host that reaches only `:8080`, pass
`--proxy HOST:PORT --ca-sha256 <sha256>` instead of `--vault`.) Confirm the
8-digit code on the vault page with one passkey tap; the forwarder keeps the
machine token and P-256 machine key under `_scro`/`scro` and writes a loopback
forwarder line to `NAME`'s `~/.config/scro/env`.

**Direct env-file fallback (without the token forwarder):** run
`scro setup env --connect` (add `--every-shell` for the Every shell
variant) and paste the setup line (`https://AGENT:TOKEN@HOST:PORT ca-sha256=<64 hex digits>`) at the hidden prompt:

```sh
scro setup env --connect
```

It reads the proxy CA from the proxy listener and keeps it only when its
SHA-256 is the line's, then writes what the setup command below writes; on a
mismatch it writes nothing. Without the CLI, paste the setup command from
**Other ways to set it up**, **Without the scro CLI**, into a
terminal (bash or zsh).
For a GitHub token it looks like this:

```sh
mkdir -p "$HOME/.config/scro" && cat > "$HOME/.config/scro/ca.pem" <<'EOF'
-----BEGIN CERTIFICATE-----
…
-----END CERTIFICATE-----
EOF
mkdir -p "$HOME/.config/scro/certs.a34fd6f2" && cp "$HOME/.config/scro/ca.pem" "$HOME/.config/scro/certs.a34fd6f2/a34fd6f2.0" && ln -sfn "certs.a34fd6f2" "$HOME/.config/scro/certs"
scro_env="$HOME/.config/scro/env"; ! grep '^export HTTPS_PROXY=' "$scro_env" 2>/dev/null | grep -qv '^export HTTPS_PROXY=https://laptop:' || scro_env="$scro_env.laptop"
(umask 077; cat > "$scro_env" <<'EOF'
export HTTPS_PROXY=https://laptop:scro_…@vault.example.com:8080
# Clears earlier Git credential helpers that match this proxy URL
case "$HTTPS_PROXY" in *://*@*) _scro_git="'credential.${HTTPS_PROXY%%://*}://${HTTPS_PROXY##*@}.helper='"; case " ${GIT_CONFIG_PARAMETERS-}" in *" $_scro_git") ;; *) export GIT_CONFIG_PARAMETERS="${GIT_CONFIG_PARAMETERS:+$GIT_CONFIG_PARAMETERS }$_scro_git" ;; esac; unset _scro_git ;; esac
roots=/etc/ssl/certs/ca-certificates.crt; [ -f "$roots" ] || roots=/etc/ssl/cert.pem
(scro_bundle="$HOME/.config/scro/ca-bundle.pem"; scro_ca="$HOME/.config/scro/ca.pem"; scro_t=$(mktemp "$scro_bundle.XXXXXX") && { { { [ ! -r "$roots" ] || cat "$roots"; } && [ -s "$scro_ca" ] && cat "$scro_ca"; } >| "$scro_t" && chmod 644 "$scro_t" && [ ! -d "$scro_bundle" ] && mv -f "$scro_t" "$scro_bundle" || rm -f "$scro_t"; }) || :
export SSL_CERT_FILE="$HOME/.config/scro/ca-bundle.pem"
export SSL_CERT_DIR="$HOME/.config/scro/certs"
export REQUESTS_CA_BUNDLE="$SSL_CERT_FILE"
export NODE_EXTRA_CA_CERTS="$HOME/.config/scro/ca.pem"
export NODE_USE_ENV_PROXY="${NODE_USE_ENV_PROXY:-1}"
export NO_PROXY=localhost,::1,127.0.0.1,0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,…
export no_proxy="$NO_PROXY"
export GIT_SSL_CAINFO="$SSL_CERT_FILE"
export GIT_PROXY_SSL_CAINFO="$SSL_CERT_FILE"
export GIT_HTTP_PROXY_AUTHMETHOD=basic
export GH_TOKEN=scro-github-k3n9x2ab
EOF
)
if [ "$scro_env" = "$HOME/.config/scro/env" ]; then
printf '%s\n' 'scro: wrote ~/.config/scro/env. Load it in one shell:' '  . ~/.config/scro/env' 'or start one agent with it, with the scro CLI:' '  scro run -- claude' '  scro run -- codex' '  scro run -- opencode' 'and an MCP server, as the command its harness starts:' '  scro run -- scro mcp' 'or, without the scro CLI:' '  (. ~/.config/scro/env && exec claude)'
else
printf '%s\n' 'scro: wrote ~/.config/scro/env.laptop, since ~/.config/scro/env holds another machine token. Load it in one shell:' '  . ~/.config/scro/env.laptop' …
fi
```

It writes the proxy CA, then a copy of it in a directory named by its subject
hash (`a34fd6f2` here, `GET /v1/status`'s `ca_hash`), which
`~/.config/scro/certs` links to, then the setup lines to
`~/.config/scro/env`, which
only you can read since it holds the token, and changes no shell: load the
file in the shell or for the agent that should use scro, as it prints;
`scro run -- claude` starts one agent with it. When
`~/.config/scro/env` holds the token of another machine name, the lines go to
`~/.config/scro/env.laptop` beside it instead, so neither replaces the
other, and `scro run --agent laptop -- claude` starts an
agent with them. The **Every shell** variant instead adds
`. "$HOME/.config/scro/env"` to your shell's rc file and loads it, for
`~/.config/scro/env` only; then every
HTTPS request from every new shell needs the token, and fails once it expires
or is revoked. Restart an agent that was already running. The **Token
forwarder** variant keeps the machine token and P-256 machine key under its own
OS user via `sudo scro setup forwarder --enroll --user NAME --vault …` (or
`sudo scro setup forwarder --user NAME` with a setup line). The bundle
is the system roots, Debian's and Ubuntu's or else macOS's, plus the proxy CA,
so blind tunnels still verify. Every load of the env file writes it again, to
a file named by the shell's process id that then moves into place, so a
program reading the bundle meanwhile never sees part of it. Python's
`requests`, and botocore and the SDKs built on it, read `REQUESTS_CA_BUNDLE`,
never `SSL_CERT_FILE`. curl checks the TLS proxy only against
`--proxy-cacert` or a hashed directory, so `SSL_CERT_DIR` names one that
holds the proxy CA alone. After a proxy CA under another subject, the link
moves to the new CA's directory, so the old CA is no longer trusted there. A
`CURL_CA_BUNDLE` already set turns `SSL_CERT_DIR` off in curl, which then
fails with exit 60. git verifies the TLS proxy separately
(`GIT_PROXY_SSL_CAINFO`); Node and Bun add `NODE_EXTRA_CA_CERTS` to their
bundled roots. Node's `fetch` and `https` module ignore `HTTPS_PROXY` and go
direct unless `NODE_USE_ENV_PROXY` is `1`: `fetch` reads it from Node 22.21
and 24.0, `https` from 22.21 and 24.5, and so does Bun's `node:https`. The
line keeps a value already set, so `NODE_USE_ENV_PROXY=0` set before the env
file loads keeps a command or a machine off the proxy
([agent-machine.md, "Node, Bun and Python"](../gate/docs/agent-machine.md#node-bun-and-python)).
Node 20 needs a proxy agent in code, and Python's `urllib` cannot reach a TLS
proxy at all. `GIT_HTTP_PROXY_AUTHMETHOD=basic` sends the token on the first
`CONNECT`, where anyauth costs a `407` round trip;
`GH_TOKEN=scro-github-k3n9x2ab` is a placeholder, the credential's own:
`scro`, then the credential id the vault page assigned. `NO_PROXY` names `localhost`, `::1`, every IPv4 range the proxy process never
tunnels to (such as LAN and tailnet addresses), `127.0.0.1` (since Node matches
no range), and `release-assets.githubusercontent.com` for direct public GitHub
release asset downloads (omitted when any stored credential overlaps it), so
requests to those destinations go direct. The port is the proxy listener's, from `SCRO_PROXY_PROXY_ADDR`. Then,
with the gate process beside the proxy process, `gh pr list` works as
before, in a shell that loaded the env file.

Go programs such as `gh` honor `SSL_CERT_FILE` on macOS only when built with
Go 1.27 or later (`crypto/x509.SystemCertPool`); an older `gh` there ignores it
and verifies through the keychain, so the proxy CA is not trusted. Check with
`go version $(command -v gh)` and update `gh` if needed.

When the proxy process refuses a request, `gh` and `git` print its reason, prefixed
`scro:`. The common ones:

- `503` "vault locked": nobody has opened an unlock window, or it expired.
  Unlock on the vault page.
- `403` "machine token expired or revoked": renew the token or add the machine
  again on the vault page.
- `407` from the proxy itself: the proxy URL's machine name or token is wrong, the
  token expired ("machine token expired at …": renew it on the vault
  page), the machine is outside the token's source CIDRs ("not valid from
  this address"), or the token waits for its first use while the vault is
  locked.

`docs/ARCHITECTURE.md` "Refusals" lists every reason.

## Develop

```sh
export PATH=$HOME/.local/go/bin:$PATH
make check   # format, vet, dependency guard, tests with -race, JS vectors
make e2e     # real gh and git through the proxy process against a fake GitHub and gate process
make build   # bin/scro-proxy
```

`AGENTS.md` holds the rules for changing the code.
