# Use Google Cloud with AI agents through scro

Store a Google root (`authorized_user` JSON from
`gcloud auth application-default login` or a `service_account` key file, up to
8 KiB) in scro's vault under the `gcp` preset. The proxy process exchanges it
for short-lived Google access tokens in memory and never sends a real Google
token to the machine.

## Hosts covered by the `gcp` preset

- Vertex AI: `aiplatform.googleapis.com`, `{l}-aiplatform.googleapis.com`,
  `aiplatform.us.rep.googleapis.com`, and `aiplatform.eu.rep.googleapis.com`
- Cloud Storage JSON API: `storage.googleapis.com`
- IAM: `iam.googleapis.com`
- Resource Manager: `cloudresourcemanager.googleapis.com`
- Cloud Speech-to-Text: `speech.googleapis.com`, `us-speech.googleapis.com`,
  `eu-speech.googleapis.com`, and `{l}-speech.googleapis.com`

Google's token endpoint (`oauth2.googleapis.com/token`) is answered by the
proxy process itself with the credential's placeholder for 3599 seconds so
Google SDKs refresh cleanly without leaving the proxy.

## Store the credential and set up the machine

On a computer where you watch the agents (not an unattended agent factory),
store the Google login file:

```sh
scro key add gcp FILE --label LABEL --for AGENT [--location LOCATION]
```

After storing it, scro offers to remove `FILE` from that machine. To rotate an
existing `gcp` credential later without changing its id or policies, run
`scro key replace CREDENTIAL_ID --stdin < FILE`.

On each machine, once the `gcp` credential is assigned, run:

```sh
scro setup gcloud --project PROJECT
```

- `scro setup gcloud` writes the placeholder ADC file and gcloud's access
  token file from `GOOGLE_OAUTH_ACCESS_TOKEN`, refuses to overwrite a real
  Google ADC file, configures `storage/upload_chunk_size` to `32Mi` (below the
  proxy's 64 MiB body limit), and offers an optional managed `gcloud` shim
  (`--dir DIR`, `--shim`, `--no-shim`, `--remove`).
- The preset's setup line sets `CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE="$SSL_CERT_FILE"`
  because `gcloud` ignores `SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE` for its own
  calls.
- Do not replace the placeholder ADC file, gcloud's access token file,
  `CLOUDSDK_AUTH_ACCESS_TOKEN`, or `GOOGLE_OAUTH_ACCESS_TOKEN`.
- Ignore `gcloud`'s warning that the proxy configuration uses an HTTPS scheme;
  requests go through the proxy.

If you need to clear saved `gcloud` user accounts, note that
`gcloud auth revoke --all` revokes every CLI user account on Google's servers
and locally while leaving the vaulted ADC intact.

## Use REST transport only

The proxy process speaks HTTP/1.1 and does not pass gRPC. Configure Google
Cloud clients that default to gRPC (such as `google-cloud-aiplatform`) to use
their REST transport instead.

## Timeouts and refusal codes

Give Google Cloud commands at least **100 seconds** (`timeout_ms >= 100000` in
Codex). scro holds asked requests for up to **90 seconds**.

Refusals return Google's error shape (HTTP `403` when the gate refuses), with
`error.message` starting with `scro:` and `error.details[0].reason` set to:

| Reason | Meaning | What to do |
| --- | --- | --- |
| `SCRO_DENIED` | Denied by policy or proxy | Read `error.message` and follow its instruction; do not retry unchanged. |
| `SCRO_LOCKED` | No policy allows the action | Hand the step to the person. |
| `SCRO_APPROVAL_PENDING` | 90-second hold expired | Run `scro approval wait` with the id in `error.details[0].metadata.approval`, then retry the exact same request once approved. |

## Mint guard and resumable uploads

- **Mint guard:** On `iam.googleapis.com` the proxy process withholds responses
  carrying `privateKeyData`, `clientSecret`, `securityToken`, `signedJwt`, or
  `signedBlob`. On `storage.googleapis.com` it withholds
  `/storage/v1/projects/*/hmacKeys` answers carrying `secret`. On Vertex AI it
  withholds `:generateFetchAccessToken` and `:generateAccessToken` answers
  carrying `accessToken`.
- **Resumable Cloud Storage uploads:** Upload continuations carrying
  `upload_id` are forwarded as a pass route using the session URI Google
  returned to the approved upload start, without re-sending the stored Google
  token.
