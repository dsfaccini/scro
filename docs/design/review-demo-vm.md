# The review demo's VM

Setup notes for the demo vault that App Review pairs the native app with
(`native-app.md` §8.3). The VM runs scro as `gate/docs/deploy/vm.md` sets
it up by hand ("By hand on another Linux"), with these differences: a
firewall and SSH setup of its own, the proxy process's `scrodemo` build
with its two switches and long windows, a proxy listener only the VM
reaches, and a canned agent on the VM in place of a separate machine. Of
`vm.md`'s steps:

- 1, the VM and its firewall: with the firewall of §2 here, never
  `vm.md`'s, which opens 8080.
- 4.1 to 4.3, the setup code, the set-up and the unlock: as written, with
  the window §5 names.
- 4.4 and 4.5, the GitHub credential and the machine token: §6
  replaces them. Store no GitHub token.
- 5.1 and 5.3, sign in and turn on notifications: as written, so the lock
  and expiry alerts reach the publisher's devices (§5). Sign in with the
  passkey the vault was set up with.
- 5.2, the policy, and steps 6 and 7, the machine: skip them. The
  canned agent's asks come from the route gate, which reads the ask rules on
  the credential and has no policy to sign.

## 1. What the VM holds

The VM holds nothing real. It holds only:

- one custom credential, for a public echo endpoint, whose secret is a
  made-up string;
- the canned agent's machine token.

No other key, no credential of the owner's, and no SSH key that reaches
another machine. The deployment's own secrets, which `vm.md` makes and
which open nothing beyond this VM, stay: the seam secret, the proxy CA's
key and the TLS certificates' keys. The gate holds the publisher's push
subscriptions, the gate's push keys and the ntfy topic, if one is set
(§2).

The reason: with the switch on, anyone who reaches the vault listener pairs
an app, and the proxy process seals the vault key to that app's unwrap key
and adds its passkey with no tap. The proxy process checks no attestation
(`native-app.md` §3.6), so any client that speaks the app's pairing does
this, not only the App Store app. Whoever holds such a passkey opens the
vault key. So everything on this VM is the reviewer's, and anyone's.

The `scrodemo` build lets a passkey that joined through the switch sign
only `vault.unlock` and `vault.read` on the vault, and finish only the
gate's sign-in and approvals (`native-app.md` §8.3). Such a passkey can
still:

- unlock the vault and read the vault page: the credentials and their
  rules, the tokens and the audit log;
- sign in to the gate and approve or deny the canned agent's asks. A denial
  applies to one ask;
- block the canned agent from its Machines card on the vault page for an
  hour. The publisher can lift the block early with their passkey on the
  vault page;
- hold the one offer slot, for the 10 minutes an offer stays open.

It cannot lock the vault, mint or revoke a token, change a credential,
replace the proxy CA, start or cancel a passkey change, sign a policy,
lift a block or unfreeze. The switch pairs
at most one app a minute and 10 an hour, and keeps each app that joined for
an hour, so a reviewer's app stays paired for that hour. Past 20 apps, a
new one pushes the oldest app out. A passkey that did not join through the
switch, such as the one the vault was set up with, is never pushed out, and
it removes any app passkey after the security delay.

Three rules follow:

- Never pair the publisher's own scro app with the demo vault. It would
  join through the switch, with the same limits, and be pushed out as any
  app is.
- For publisher tasks, sign in to the gate with the passkey the vault was
  set up with.
- Always start this VM with the demo layer (§4). After the first automatic
  pairing, the proxy process refuses to serve the saved vault with a release
  build or with the switches off. To end the demo, reset the VM.

To reset the VM, wipe the proxy's and the gate's data, then set up again
from §5:

```sh
docker compose -f deploy/compose.yml -f deploy/compose.review-demo.yml down
docker volume rm scro_proxy-data scro_gate-data
docker compose -f deploy/compose.yml -f deploy/compose.review-demo.yml up -d
```

`scro` is the project name `deploy/compose.yml` sets. Caddy's volume, with
the certificates, stays. A reset ends every pairing, the canned agent's
token and every gate session; §6 sets the canned agent up again.

## 2. Firewall and SSH

`vm.md` leaves hardening a VM set up by hand to you. On this VM:

- **The provider firewall** allows inbound TCP 80 and 443, UDP 443, and
  TCP 22 only from the publisher's address, or no 22 at all when SSH runs
  over Tailscale. Never 8080: Docker's published ports bypass `ufw`, so only
  the provider firewall keeps the proxy listener off the internet when a
  compose command runs without the demo layer.
- **sshd takes keys only, never root.** Put these lines in
  `/etc/ssh/sshd_config.d/50-review-demo.conf`, then run
  `sudo sshd -t && sudo systemctl reload ssh`:

  ```text
  PasswordAuthentication no
  KbdInteractiveAuthentication no
  PermitRootLogin no
  AllowAgentForwarding no
  ```

- **No private key on the VM.** `sudo find / -xdev -path '*/.ssh/*' -type f`
  lists only `authorized_keys` and `known_hosts` files. Never log in with
  agent forwarding (`ssh -A`).
- **ntfy:** a topic used only for the demo, or none. Whoever reads the topic
  reads the demo's lock alerts.

## 3. Build the proxy image with the tag

The checkout must hold the `scrodemo` files
(`proxy/internal/*/reviewdemo_on.go`). In its `proxy/`, build the release
Dockerfile with its empty `-tags=` set to `scrodemo` and the build id
marked:

```sh
sed -e 's/ -tags= / -tags=scrodemo /' \
    -e 's/main\.build=/main.build=scrodemo-/' Dockerfile |
  docker build -f - --build-arg VERSION="$(git describe --always --dirty)-scrodemo" -t scro-proxy:review-demo .
```

The version then ends with `scrodemo` and the build id starts with it, so
the two tell this binary from a release build of the same sources.

Check that the image is the `scrodemo` build:

```sh
docker run --rm -e SCRO_PROXY_DEMO_HOST=x scro-proxy:review-demo serve
```

It refuses with "SCRO_PROXY_DEMO_HOST is set without
SCRO_PROXY_DEMO_ACCEPT_APP_OFFERS". A release image refuses with "this
build of scro-proxy has no demo switches" instead, and one built from a
checkout without the `scrodemo` files with "SCRO_PROXY_DEMO_HOST: unknown
variable". Keep the tag `review-demo`, apart from `scro-proxy:local`, the
release image compose builds, and push the image to no registry.

## 4. The two variables, the long windows and the loopback listener

Write `deploy/compose.review-demo.yml` beside `deploy/compose.yml`, with
the vault host typed out, such as `demo-vault.example.com`:

```yaml
services:
  proxy:
    image: scro-proxy:review-demo
    # Never build this service from the release Dockerfile under this tag.
    build: !reset null
    pull_policy: never
    ports: !override
      - "127.0.0.1:8080:8080"
    environment:
      SCRO_PROXY_DEMO_ACCEPT_APP_OFFERS: "on"
      SCRO_PROXY_DEMO_HOST: demo-vault.example.com
      SCRO_PROXY_MAX_WINDOW: 8760h
      SCRO_PROXY_MAX_TOKEN_TTL: 8760h
```

- `SCRO_PROXY_DEMO_ACCEPT_APP_OFFERS=on` adds each app's offer once it
  proves possession, with no tap and no security delay, within the limits
  of §1.
- `SCRO_PROXY_DEMO_HOST` is the host of `SCRO_PROXY_VAULT_ORIGIN`, the
  vault host in `deploy/.env`. The proxy process refuses to start when the
  two differ, or when only one of the two switches is set. Type the host
  here rather than `${SCRO_VAULT_HOST}`: then this file, copied beside
  another vault's `deploy/.env`, refuses to start there.
- `SCRO_PROXY_MAX_WINDOW` and `SCRO_PROXY_MAX_TOKEN_TTL` allow a year, so
  neither the unlock window (§5) nor the canned agent's token (§6) ends
  within a review.
- `ports` publishes the proxy listener on the VM's loopback only. The
  canned agent runs on the VM.

Run every compose command with both files, in place of
`docker compose -f deploy/compose.yml` in `vm.md`:

```sh
docker compose -f deploy/compose.yml -f deploy/compose.review-demo.yml up -d --build
docker compose -f deploy/compose.yml -f deploy/compose.review-demo.yml logs proxy | grep -E 'setup_code|REVIEW DEMO BUILD'
```

The log's `REVIEW DEMO BUILD` warning says the switch is on, and names the
host. `docker compose config` renders the layer with no build for the
proxy service and the listener on `127.0.0.1` only (Compose 5.5,
2026-12-09); the stack has not run with it yet. Use no `scro-host` kit on
this VM: its `upgrade` builds and swaps the images itself, and has never
run with this layer.

To upgrade, check out the new release's tag, rerun §3, then the `up`
command above. Its `--build` rebuilds the gate image only, so skipping §3
leaves the old proxy image beside the new gate.

Check the audit log with the image's own binary:
`docker compose -f deploy/compose.yml -f deploy/compose.review-demo.yml exec proxy /scro-proxy audit verify`.
A release binary refuses this vault's log, since it holds
`review_demo.passkey_add` records, which no passkey on the list signed.
The `scrodemo` build verifies the same log at startup and checks that its
unlocking passkeys match the saved vault. Keep the audit log with the vault
state when you back up or restore the demo.

## 5. The vault stays unlocked

- Set up the vault with the publisher's passkey (`vm.md` step 4.2), then
  unlock it on the vault page with the longest window, the last choice,
  which reads "365 d".
- A restart locks it, and so does the window's end. The gate's lock alerts
  tell the publisher's devices that turned on notifications (`vm.md` step
  5.3) and the ntfy topic, if one is set; the publisher unlocks again on the
  vault page. Until then a reviewer cannot pair: an offer needs an unlocked
  vault.
- `vault.extend` moves the window's end without a lock.

## 6. The canned agent

The ask the reviewer approves comes from a timer on the VM.

1. On the vault page, add a custom credential for the echo endpoint's host,
   such as `postman-echo.com`, with a made-up secret injected as a bearer
   token, a placeholder name such as `ECHO_KEY`, and an ask rule for
   `GET /get`, so each matching request asks before it goes out.
2. Mint the canned agent's token with that credential only and a lifetime
   of 365 d. Its expiry alerts say when to renew it.
3. Add the line `127.0.0.1 demo-vault.example.com`, with the vault host, to
   the VM's `/etc/hosts`, so the setup line's proxy URL reaches the
   loopback listener from §4.
4. As an unprivileged user on the VM, run the setup command ("Without the
   scro CLI"). It writes the setup lines to that user's scro env file,
   which only that user reads.
5. Add a systemd timer that, every minute, as that user, sources that file
   and sends
   `curl -sS -H "Authorization: Bearer $ECHO_KEY" https://postman-echo.com/get`.

Each request asks, and the reviewer sees one ask at a time: while an ask
waits, the same request joins it rather than opening another (`findPending`
in `gate/apps/web/src/server/approvals/store.ts`). An ask no one answers
expires after an hour (`pendingTtlMs` in `gate/packages/core/src/approval.ts`),
and the timer's next request asks again. The echo answers with the
request's headers, the made-up secret among them: one more reason the
secret is made up.

These steps have not run on a VM yet.
