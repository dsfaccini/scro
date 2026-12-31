- C-attest-live-verify [attestation] Retrieve live evidence from `GET /v1/attestation` with a fresh random challenge, bind `vault_tls_spki_sha256` to the live TLS peer, and require expected `proxy_ca_sha256`, `settings_sha256`, `vault_tls_spki_sha256`, and `ui_tls_spki_sha256` on both AWS and Azure — so neither replayed bundles nor MITM/cross-tenant reports can pass.

`scro attest --vault <https-origin> --manifest <file>` generates a 32-byte
random challenge (43 URL-safe base64url characters), dials the vault origin
directly over HTTPS (ignoring `HTTP_PROXY` / `HTTPS_PROXY` and refusing
redirects), captures the live peer's TLS leaf SPKI SHA-256, and requires all
four bindings (`proxy_ca_sha256`, `settings_sha256`, `vault_tls_spki_sha256`,
and `ui_tls_spki_sha256`) in `REPORT_DATA` against expected pins or live probes
for both AWS and Azure. It optionally probes `--ui <https-origin>` and
`--proxy <host:port>`. Any explicit `--*-sha256` flag passed alongside a live
probe must match both the observed peer and `REPORT_DATA`. Offline
`scro attest --bundle` accepts `--challenge` and enforces all four expected
digests on both AWS and Azure bundles rather than checking presence alone.

`scro setup env --connect` and `sudo scro setup forwarder` accept
`--attest-manifest` and derive `proxy_ca_sha256` from the setup line or
enrollment admission, failing closed before writing any CA, forwarder record,
or env file. On `scro setup forwarder --enroll --vault`, pre-enrollment
attestation runs before staging helpers or opening any machine offer, and the
admitted `ca_sha256` must match the SNP-attested `proxy_ca_sha256`. See
[`scro attest`](../gate/apps/cli/attestation.md).
