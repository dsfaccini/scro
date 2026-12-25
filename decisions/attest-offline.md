- C-attest-offline [attestation] Require an independent release manifest signing key pin, label Azure evidence Endorsed and AWS evidence Attested, and warn when firmware mitigation cannot be established — so a verifier can distinguish release approval, evidence provenance and firmware status.

The verifier checks local files and uses the signed manifest to bind release
measurements to provider trust anchors and identity. Azure verifies Microsoft
Azure Attestation claims for the same SNP report and binds the CCE policy to
that report. AWS verifies a VLEK chain and matches its signed cloud service provider ID
against the release's approved `cspId` or unique non-empty `cspIds` list,
so one image measurement can cover multiple AWS regions.
The bundle's nonce is bound to the report. Freshness requires the caller's
own challenge.

The CLI exits 0 for pass, 2 for warnings and 1 for failure. Verification has
no network dependency and emits no telemetry. See
[`scro attest`](../gate/apps/cli/attestation.md).
