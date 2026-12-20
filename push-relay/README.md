# push-relay

scro's push relay: the stateless service through which the gate process
sends notices to the scro iOS app over APNs. The app proves its subscription
when it registers and gets a relay token, its device token sealed under the
push relay's key. The gate process posts each notice, sealed to the device,
with that relay token, and the push relay sends it to APNs with the
publisher's APNs key. It keeps no table and logs counts only.

- `POST /v1/send` sends a generic Active alert carrying an opaque sealed notice.
- `POST /v1/send-background` sends a silent background update carrying only
  `aps.content-available: 1` and the opaque frame at `apns-priority: 5`, with
  strict JSON decoding and no caller presentation or collapse fields.
  Both send routes share the per-device rate limit.

The routes, the relay token, the proof checks, the answers and the rate
limits are in [`docs/design/push-relay.md`](../docs/design/push-relay.md).
The reasons are in `docs/design/native-app.md` §5.

Go, standard library only. It embeds Apple Root CA - G3 (`AppleRootCA-G3.cer`)
and refuses to start when the file does not match Apple's published SHA-256
fingerprint.

## Environment

| Variable | Required | Value |
|---|---|---|
| `SCRO_RELAY_TOKEN_KEY` | yes | 32 random bytes, base64url: `openssl rand -base64 32 \| tr '+/' '-_'`. A new key ends every relay token. |
| `SCRO_RELAY_BUNDLE_ID` | yes | The app's bundle ID. Proofs must name it, and it is the APNs topic. |
| `SCRO_RELAY_PRODUCT_IDS` | yes | The subscription's product IDs, separated by commas. |
| `SCRO_RELAY_STOREKIT_ENVIRONMENTS` | no | `Production`, `Sandbox` or both, separated by a comma. Default both. |
| `SCRO_RELAY_APNS_KEY` | yes | The APNs key Apple issues as a `.p8` file: its PEM text, or the base64 of its DER bytes where a variable cannot hold line breaks. |
| `SCRO_RELAY_APNS_KEY_ID` | yes | That key's 10-character ID. |
| `SCRO_RELAY_APNS_TEAM_ID` | yes | The Apple Developer team ID. |
| `SCRO_RELAY_ADDRESS_HEADER` | no | The header in which the host's reverse proxy sets the client's address, such as `Fly-Client-IP` or `X-Forwarded-For` when the client's address is its rightmost entry. Unset, the registration limit keys on the connection's peer. See the Cloud Run setups below. |
| `PORT` | no | The port it listens on. Default `8080`. |

The push relay refuses to start, and names each variable, when one is
missing or malformed. It never prints a value.

The push relay uses one APNs key. Sending to both APNs environments needs
an existing key authorized for both. With an [environment-scoped APNs key](https://developer.apple.com/documentation/usernotifications/establishing-a-token-based-connection-to-apns),
point only app builds that use that APNs environment to this relay.
Registration can succeed in either environment. APNs refuses sends to the
other environment even after a successful registration.
`SCRO_RELAY_STOREKIT_ENVIRONMENTS` controls subscription proofs.

Serve it behind the host's TLS and exclude its request logs.
See [the hosting decision](../decisions/push-relay-hosting.md).

### Cloud Run without a load balancer

For a Cloud Run domain mapping or direct `run.app` URL,
`SCRO_RELAY_ADDRESS_HEADER` can use `X-Forwarded-For` when Cloud Run
appends the client's address as the rightmost entry. Google's
[Cloud Run sample](https://github.com/GoogleCloudPlatform/nodejs-docs-samples/pull/3586)
relies on this behavior. Verify that the rightmost entry is the client's
address before enabling the header and after a change of host or front end.

### Cloud Run behind an external Application Load Balancer

The global external Application Load Balancer appends its own address as the
rightmost [`X-Forwarded-For` entry](https://docs.cloud.google.com/load-balancing/docs/https#x-forwarded-for_header).
Configure the backend service to overwrite
a [custom request header](https://docs.cloud.google.com/load-balancing/docs/https/custom-headers-global)
with `{client_ip_address}` alone, for example
`--custom-request-header='X-Client-IP:{client_ip_address}'`.

Before setting `SCRO_RELAY_ADDRESS_HEADER` to that header, restrict
[Cloud Run ingress](https://docs.cloud.google.com/run/docs/securing/ingress)
to `internal-and-cloud-load-balancing`. Disable the default `run.app` URL,
remove any direct Cloud Run domain mapping, and retire any other route that
can deliver requests to the relay without passing through the header
overwrite. Keep the relay's DNS name pointed at the load balancer. Verify
that direct routes are closed and that the load balancer replaces a
client-supplied value before the relay uses the header for rate limits.

## Run

```sh
make check   # gofmt, vet, the standard-library guard, tests with -race
make build   # bin/push-relay
```

The image is a static binary on distroless, as user `nonroot`:

```sh
docker build -t push-relay .
docker run -p 8080:8080 --env-file relay.env push-relay
curl http://localhost:8080/health
```

The route is `/health`, not `/healthz`: Cloud Run reserves "some paths
ending with `z`" ([known issues](https://docs.cloud.google.com/run/docs/known-issues)).

`--env-file` takes one line per variable, so give `SCRO_RELAY_APNS_KEY` there
as the base64 of the key's DER bytes, which is the `.p8` file's body without
its armor lines: `grep -v -- ----- AuthKey_<key id>.p8 | tr -d '\n'`.
