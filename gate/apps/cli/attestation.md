# Verify confidential-computing evidence

`scro attest` verifies confidential-computing evidence against a signed
release-measurement manifest, either live from a host's `GET /v1/attestation`
endpoint or offline from a saved attestation bundle. Verification uses no cloud
credentials.

```sh
# Live verification
scro attest --vault <https-origin> --manifest <file> \
  [--ui <https-origin>] [--proxy <host:port>] \
  [--proxy-ca-sha256 <hex>] [--settings-sha256 <hex>] \
  [--vault-tls-spki-sha256 <hex>] [--ui-tls-spki-sha256 <hex>] [--json]

# Offline verification
scro attest --bundle <file> --manifest <file> [--challenge <nonce>] \
  [--proxy-ca-sha256 <hex>] [--settings-sha256 <hex>] \
  [--vault-tls-spki-sha256 <hex>] [--ui-tls-spki-sha256 <hex>] [--json]
```

## Trust the manifest signing key

Obtain the release publisher's manifest signing key fingerprint through a
trusted channel. Set `SCRO_ATTEST_MANIFEST_KEY_SHA256` to the lowercase
64-character SHA-256 hex digest of the key's DER-encoded SubjectPublicKeyInfo
(SPKI). The verifier requires this independent pin to authenticate the key in
the manifest. The signed manifest supplies the approved release measurements,
certificate pins, and provider identity to verify.

## Live and offline bindings

- **Live (`--vault`)** generates a fresh 32-byte random challenge (43 URL-safe
  base64url characters), connects directly over HTTPS to the given `https://`
  origin (without a path, query string, fragment, or credentials; ignoring
  `HTTP_PROXY` and `HTTPS_PROXY` and refusing redirects), requests
  `GET /v1/attestation?nonce=<challenge>`, and rejects any bundle whose nonce
  does not match that challenge. It reads the vault origin's TLS leaf SPKI
  SHA-256 from the live TLS handshake, optionally probes `--ui` for the UI
  origin's TLS leaf SPKI SHA-256 and `--proxy` for the proxy listener's proxy
  CA DER SHA-256, and enforces every expected digest against `REPORT_DATA`. If
  an explicit `--*-sha256` pin is passed alongside a live probe, both the live
  peer and `REPORT_DATA` must match it.
- **Offline (`--bundle`)** makes no network requests. Pass `--challenge` to
  verify the bundle nonce against a challenge you issued; without it, freshness
  is unverified.
- **AWS (`Attested`)** always requires expected digests for all four bindings
  (`proxy_ca_sha256`, `settings_sha256`, `vault_tls_spki_sha256`, and
  `ui_tls_spki_sha256`) and fails closed if any expected value is omitted or
  mismatches `REPORT_DATA`.
- **Azure (`Endorsed`)** verifies the AMD VCEK chain, the chip's SNP report,
  the CCE policy digest, and the signed Microsoft Azure Attestation claims
  against the same SNP report. In live mode (`--vault`), `vault_tls_spki_sha256`
  is required in `runtimeData` and must match the live vault TLS leaf SPKI
  (preventing MITM relay or AWS-to-Azure downgrade). The other hosted digest
  bindings remain optional on Azure unless pinned with `--*-sha256` flags or
  probed with `--ui` or `--proxy`; all four remain optional on offline
  `--bundle` Azure verification unless pinned.

In both live and offline modes, the local clock determines certificate and
manifest validity, and online certificate revocation is not checked.

## Verify during machine setup

Both `scro setup env --connect` and `sudo scro setup forwarder` accept
`--attest-manifest <file>` to run live attestation verification before writing
any CA file, forwarder token record, or env file:

```sh
scro setup env --connect \
  --attest-manifest <file> --attest-vault <https-origin> \
  [--attest-ui <https-origin>] [--attest-settings-sha256 <hex>] \
  [--attest-vault-tls-spki-sha256 <hex>] [--attest-ui-tls-spki-sha256 <hex>]

sudo scro setup forwarder --user <name> \
  --attest-manifest <file> [--attest-vault <https-origin>] \
  [--attest-ui <https-origin>] [--attest-settings-sha256 <hex>] \
  [--attest-vault-tls-spki-sha256 <hex>] [--attest-ui-tls-spki-sha256 <hex>]
```

Setup derives `proxy_ca_sha256` from the setup line's pinned CA hash (or from
enrollment admission / `--ca-sha256` on `--enroll`) after verifying the proxy
listener presents that CA. With `scro setup forwarder --enroll --vault <https-origin>`,
`--vault` must use `https://` and match `--attest-vault` when both are given;
live attestation runs before staging helper files or opening any machine offer
(so no `--replace` token is revoked on failure), and the admitted `ca_sha256`
must match the attested `proxy_ca_sha256` before any local files are written.
Any attestation failure aborts setup before writing any proxy CA, forwarder
token record, or env file. `--attest-*` flags are refused on maintenance or
standalone canary modes.

## Read the result

| Result | Exit code | Meaning |
| --- | --- | --- |
| PASS | 0 | All required checks passed and no firmware warning was raised. |
| WARN | 2 | Evidence verified, with a firmware level below the AMD-SB-3020 or AMD-SB-3027 floors or insufficient evidence to establish mitigation status. |
| FAIL | 1 | Verification failed or the command could not read or process its inputs. |

`--json` prints the verification result, with `status`, `message`,
`warnings`, and `tier` for pass and warn results. The CLI writes file or
usage errors to stderr.

- **Endorsed (Azure)** verifies the AMD VCEK chain, the chip's SNP report,
  the CCE policy digest and the signed Microsoft Azure Attestation claims.
  The utility VM endorsement and its provenance rely on Microsoft.
- **Attested (AWS)** verifies the AMD VLEK chain and the cloud service
  provider ID in the signed leaf certificate against the expected AWS identity
  in the manifest.

## Version 1 JSON files

Binary fields use base64. Digests and measurements in the signed payload use
lowercase hex. Keep signed and hashed bytes intact, including whitespace.

- Both bundles carry `version: 1`, `provider` (`azure` or `aws`),
  `report` (the raw 1,184-byte SNP report, version 3 or 5), `certificates` (the DER
  `leaf`, `intermediate` and `root`), `nonce` and `runtimeData` (the
  exact UTF-8 bytes of a JSON object with the matching `nonce`, and no unknown
  fields). For `aws` bundles, `runtimeData` must also carry lowercase 64-hex
  SHA-256 digests for `proxy_ca_sha256` (proxy CA DER), `settings_sha256`
  (canonical JSON of `acme.{ca_url,dns01_url,email}`, `claim_relay_port`
  defaulting `0` to `8443`, `control_plane_ca_pem`, `custody`,
  `hosted_claim.{claim_hash,expires_at,operation_id}`,
  `names.{proxy,ui,vault}`, `port`, `router_vpc_addrs` defaulting empty to
  `[]`, `tenant_id`, `tenant_incarnation`, and `vpc_bind_addr` — excluding
  `scro_tenant_settings`, emitting `""` for unset optional string fields such as
  `tenant_incarnation`, with keys sorted alphabetically at every level and HTML
  escaping disabled),
  `vault_tls_spki_sha256` (vault TLS leaf DER SPKI), and `ui_tls_spki_sha256`
  (UI TLS leaf DER SPKI). On `azure` bundles, `vault_tls_spki_sha256` is
  required for live `--vault` verification and all four digest fields remain
  optional for offline `--bundle` verification unless pinned with `--*-sha256`
  flags or probed with `--ui` or `--proxy`. Azure also requires
  `maaToken` (the compact JWS) and `ccePolicy` (the exact policy bytes).
- The manifest contains `version: 1`, `publicKey` (P-384 SPKI DER),
  `payload` (exact UTF-8 JSON bytes) and `signature` (DER-encoded
  ECDSA with SHA-384 over those payload bytes).
- The signed payload contains `version: 1`, `issuedAt`, `expiresAt`
  (both UTC ISO timestamps) and `releases`. Each release specifies
  `provider`, `product` (`Milan` or `Genoa`), `measurement` (48
  bytes), `hostData` (32 bytes), `rootSha256` and
  `intermediateSha256` (SHA-256 digests of the DER certificates). AWS also
  requires either `cspId` (one approved VLEK cloud provider ID) or `cspIds`
  (a non-empty list of unique approved VLEK cloud provider IDs, for example
  when one image runs in multiple AWS regions). Do not specify both. Azure
  requires `maa` with `issuer`, `keyId` and `publicKey` (RSA SPKI DER).

## Try the synthetic example

With the `scro` binary on PATH, run from the root of this repository.
The fixture signing key is for tests only.

```sh
fixtures=gate/apps/cli/test/fixtures/attestation
SCRO_ATTEST_MANIFEST_KEY_SHA256="$(cat "$fixtures/manifest-key.sha256")" \
  scro attest --bundle "$fixtures/aws.json" --manifest "$fixtures/manifest.json" \
    --challenge synthetic-challenge \
    --proxy-ca-sha256 1111111111111111111111111111111111111111111111111111111111111111 \
    --settings-sha256 2222222222222222222222222222222222222222222222222222222222222222 \
    --vault-tls-spki-sha256 3333333333333333333333333333333333333333333333333333333333333333 \
    --ui-tls-spki-sha256 4444444444444444444444444444444444444444444444444444444444444444 \
    --json
```
