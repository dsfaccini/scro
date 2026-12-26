- C-attest-live-verify [attestation] Retrieve live evidence from `GET /v1/attestation` with a fresh random challenge and require expected `proxy_ca_sha256`, `settings_sha256`, `vault_tls_spki_sha256`, and `ui_tls_spki_sha256` bindings on AWS verification — so neither replayed bundles nor another tenant's valid SNP report can pass.

`scro attest --vault <https-url> --manifest <file>` generates a 32-byte
URL-safe challenge, dials the vault origin directly over HTTPS (ignoring
`HTTP_PROXY` / `HTTPS_PROXY` and refusing redirects), captures the live peer's
TLS leaf SPKI SHA-256, and optionally probes `--ui <https-url>` and
`--proxy <host:port>`. Any explicit `--*-sha256` flag passed alongside a live
probe must match both the observed peer and `REPORT_DATA`. Offline
`scro attest --bundle` accepts `--challenge` and enforces the same four
expected digests on AWS bundles rather than checking presence alone.

`scro setup env --connect` and `sudo scro setup forwarder` accept
`--attest-manifest` and derive `proxy_ca_sha256` from the setup line or
enrollment admission, failing closed before writing any CA, forwarder record,
or env file. See [`scro attest`](../gate/apps/cli/attestation.md).
