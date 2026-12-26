# Verify confidential-computing evidence

`scro attest --bundle <file> --manifest <file> [--proxy-ca-sha256 <hex>] [--settings-sha256 <hex>] [--vault-tls-spki-sha256 <hex>] [--ui-tls-spki-sha256 <hex>] [--json]`
verifies local evidence against a signed release-measurement manifest. It uses
no cloud credentials and makes no network requests. Live evidence retrieval via
`/v1/attestation` is planned.

## Trust the manifest signing key

Obtain the release publisher's manifest signing key fingerprint through a
trusted channel. Set `SCRO_ATTEST_MANIFEST_KEY_SHA256` to the lowercase
64-character SHA-256 hex digest of the key's DER-encoded SubjectPublicKeyInfo
(SPKI). The verifier requires this independent pin to authenticate the key in
the manifest. The signed manifest supplies the approved release measurements,
certificate pins, and provider identity to verify.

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

Both tiers verify that the bundle nonce matches the nonce in the runtime data
bound to the signed report. Establishing freshness requires checking that
nonce against a challenge you issued for this verification. The local clock
determines validity, and the verifier does not check online revocation.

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
  `[]`, `tenant_id`, and `vpc_bind_addr` — excluding `scro_tenant_settings` and
  `tenant_incarnation`, emitting `""` for unset optional string fields, with
  keys sorted alphabetically at every level and HTML escaping disabled),
  `vault_tls_spki_sha256` (vault TLS leaf DER SPKI), and `ui_tls_spki_sha256`
  (UI TLS leaf DER SPKI). These four digest fields remain optional on `azure`
  bundles unless pinned with the corresponding CLI flags. Azure also requires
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
  scro attest --bundle "$fixtures/aws.json" --manifest "$fixtures/manifest.json" --json
```
