# The fake Google

The test upstream of the gate `gcp`'s joint e2e (`docs/design/google-cloud.md`
§6). It serves Google's token host and the Google host table's hosts the
scenarios use, over HTTPS on loopback, answers from
`src/fake_google/world.json`, and records every request it receives. Every
key and value it holds is fake.

This uv project is also the clients' environment: google-genai 2.32.0 and
google-auth 2.56.3, the versions `docs/design/google-cloud.md` read.

## Start it

```sh
uv sync --locked --directory proxy/e2e/fake-google
proxy/e2e/fake-google/.venv/bin/fake-google --dir "$work/google" [--port N]
```

It writes `ready.json` (address, CA, hosts, `test_upstream`, requests log,
world) as the fake AWS does (`proxy/e2e/fake-aws/README.md`), and prints the
same JSON on stdout. `SIGTERM` stops it.

- **The token endpoint** (`oauth2.googleapis.com`, `POST /token`) mints
  `ya29.fake-1`, `ya29.fake-2`, … only for `world.json`'s `root`, the vaulted
  Google root. A refresh with any other refresh token, such as a scro
  placeholder, is a `400` recorded as `not-the-root`: the proxy process
  forwarded the agent's refresh, which it must never do.
- **The API hosts** take only a token the fake minted; anything else is a
  `401`. Vertex AI answers `generateContent`, `streamGenerateContent` (SSE),
  `countTokens` and Anthropic's `rawPredict`; Cloud Storage serves
  `world.json`'s objects (metadata with the `mediaLink` gcloud downloads from), simple and resumable uploads, and an anonymous
  read of a public bucket; IAM answers `serviceAccounts.keys.create` with a
  `privateKeyData`; Resource Manager answers `getIamPolicy` and
  `setIamPolicy`.
- **requests.jsonl** holds one line per request: host, method, path without
  query, kind, whether it carried a minted token (`authorized`), whether it
  carried an `Authorization` header at all (`has_authorization`), and
  status. Never a header value or a body.

`make fake-google` in `proxy/` runs the self-test, straight to the fake with
no proxy.
