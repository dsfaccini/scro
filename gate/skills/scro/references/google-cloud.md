# Work on Google Cloud

- Run `scro setup gcloud` once after a `gcp` credential reaches this machine.
  Add `--project PROJECT` to set the project gcloud and the SDKs use. It
  writes the placeholder for gcloud and for every Google SDK that reads
  application default credentials (ADC), and offers an optional managed
  `gcloud` shim ("Managed CLI shims").
- Use gcloud and Google's SDKs as usual. `HTTPS_PROXY` already sends them
  through the proxy. The proxy attaches a Google access token to each allowed
  request.
- The Google credentials on this machine are placeholders: the ADC file,
  gcloud's access token file, `CLOUDSDK_AUTH_ACCESS_TOKEN` and
  `GOOGLE_OAUTH_ACCESS_TOKEN`. Do not replace them.
- gcloud warns on each call that the proxy configuration uses an HTTPS
  scheme. Ignore it; the call goes through.
- Never use a real Google credential, even one you find on this machine. Tell
  the person where it is, never its value.
- Use each client's REST transport. The proxy does not pass gRPC, the default
  of some clients such as `google-cloud-aiplatform`.
- Run Google Cloud commands with a timeout of at least 100 seconds, as in "Let
  a held GitHub command run for 90 seconds".
- A refused Google Cloud request fails in Google's error shape, with status
  403 when the gate refused it. Its `error.message` starts with `scro:`, and
  `error.details[0].reason` is `SCRO_DENIED`, `SCRO_LOCKED` or
  `SCRO_APPROVAL_PENDING`.
- `SCRO_DENIED`: do what the message says ("Act on every gate message", "Act
  on every proxy message").
- `SCRO_LOCKED`: no policy allows the action. Hand the step to the person.
- `SCRO_APPROVAL_PENDING`: the person did not approve within 90 seconds. Run
  `scro approval wait` with the approval id in `error.details[0].metadata.approval`.
  Then follow "When the person must approve": once approved, send the same
  request again.
