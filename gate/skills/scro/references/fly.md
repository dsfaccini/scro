# Work on Fly.io

- `scro setup fly` offers paired managed `fly` and `flyctl` shims ("Managed CLI
  shims"): `fly` resolves a non-shim `flyctl` first and falls back to `fly`
  (avoiding colliding non-Fly.io `fly` binaries when `flyctl` is present),
  while `flyctl` resolves only `flyctl`. `scro doctor` checks
  `FLY_CONFIG_DIR/config.yml` (default `~/.fly/config.yml`) logins and
  WireGuard keys directly on disk even with the shims installed; when the
  person needs `fly auth logout` or `fly tokens create org` outside scro while
  shimmed, they run the real `flyctl` binary directly with proxy and `FLY_*`
  token variables unset.
- Use flyctl (`fly`) as usual. `HTTPS_PROXY` already sends it through the
  proxy. The Fly.io token on this machine is a placeholder, in
  `FLY_ACCESS_TOKEN` and `FLY_API_TOKEN`. Do not replace it. Keep
  `FLY_SEND_METRICS` and `FLY_NO_UPDATE_CHECK` as the env file sets them.
- Never run `fly auth login` or `fly tokens create`. Never use a real Fly.io
  token, even one you find on this machine. Tell the person where it is,
  never its value.
- Run `fly` commands with a timeout of at least 120 seconds. scro holds a
  request for up to 90 seconds while the person decides. In Codex, set
  `timeout_ms` to at least 120000.
- flyctl prints scro's refusal as it is, a message that starts with `scro:`.
  Do what it says ("Act on every gate message", "Act on every proxy
  message"). A call of your own gets the message in `errors[0].message` on
  `api.fly.io/graphql`, with `errors[0].extensions.code` `SCRO_DENIED` or
  `SCRO_APPROVAL_PENDING`; in `error` on the Machines API,
  `api.fly.io/api/v1` and `fly.io`, with `status` `scro_denied` or
  `scro_approval_pending`;
  and Docker and BuildKit print it after `denied:` on `registry.fly.io`.
- `… is waiting for approval (approval apr_…)`: the person did not approve
  within 90 seconds. Run `scro approval wait` with the approval id. Then follow "When
  the person must approve": once approved, run the same command again.
- A `fly deploy` asks once, at its build record. That approval page opens
  with a 15-minute grant on the whole app picked. If the person keeps it,
  the image push, the release, each Machine change and a rerun go through.
- scro denies remote builders: they push with the token you hold, which is
  the placeholder. Deploy a built image with `fly deploy --image`. To build
  one, run BuildKit with your proxy and its CA bundle, deploy through it,
  then remove it. A proxy on `127.0.0.1` is `host.docker.internal` inside
  the container. Mount a copy of the CA bundle: each `scro run` replaces
  the bundle with a new file, the container keeps the deleted one, and
  BuildKit fails with `x509: certificate signed by unknown authority`:

  ```sh
  scro run -- bash -c 'export HTTPS_PROXY="${HTTPS_PROXY/@127.0.0.1:/@host.docker.internal:}"
    cp "$SSL_CERT_FILE" "$HOME/.config/scro/buildkit-ca.pem"
    exec docker run -d --name scro-buildkit --privileged -e HTTPS_PROXY \
    -e SSL_CERT_FILE=/scro/ca-bundle.pem -v "$HOME/.config/scro/buildkit-ca.pem:/scro/ca-bundle.pem:ro" \
    -p 127.0.0.1:1234:1234 moby/buildkit:v0.23.2 --addr tcp://0.0.0.0:1234'
  fly deploy --buildkit-addr tcp://127.0.0.1:1234
  docker rm -f -v scro-buildkit; rm "$HOME/.config/scro/buildkit-ca.pem"
  ```
- scro locks WireGuard peers and SSH certificates: each works without scro.
  So `fly ssh console`, `fly ssh sftp`, `fly console`, `fly proxy`,
  `fly machine proxy`, `fly dig`, `fly ping`, `fly apps restart` and the
  legacy `fly postgres` commands fail. Run a command on a Machine with
  `fly machine exec <machine id> '<command>'`, which asks the person.
  Restart a Machine with `fly machine restart <machine id>`. Hand any other
  such step to the person.
- Read logs with `fly logs --no-tail`, which reads them through scro.
  Without `--no-tail`, flyctl also streams them over the private network,
  which scro locks.
- `fly apps destroy <app> --yes` asks the person when the app holds no volume.
  scro denies it, and no policy can allow it, while the app holds a volume or
  scro cannot read its volumes: Fly.io deletes an app's volumes and their
  snapshots with it. Delete each volume first with `fly volumes destroy
  <volume id>`, which asks when its snapshots are on. Fly.io keeps a deleted
  volume for 24 hours, or a week when it moved the volume to another host, and
  the app counts as holding it until then. Or hand the person
  `https://fly.io/apps/<app>/settings`, to delete the app there.
- Reading a secret's value asks the person. `fly secrets list` shows names
  and digests only.
