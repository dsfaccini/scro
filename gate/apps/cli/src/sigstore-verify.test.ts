import { afterAll, assert, describe, it } from "@effect/vitest"
import { createTestSigstorePki } from "./sigstore-test-fixture"
import {
  MAX_SIGSTORE_BUNDLE_BYTES,
  SIGSTORE_GITHUB_OIDC_ISSUER,
  SIGSTORE_PUBLIC_GOOD_TRUSTED_ROOT,
  verifySigstoreBundle,
} from "./sigstore-verify"

const BASE_TIME_SEC = Math.floor(Date.now() / 1000) + 60
const pki = createTestSigstorePki(BASE_TIME_SEC)
afterAll(() => pki.cleanup())

const ARTIFACT = Buffer.from(`${"a".repeat(64)}  scro-0.15.1-linux-x64.tar.gz\n`, "utf8")
const IDENTITY = "https://github.com/dsfaccini/scro/.github/workflows/cli-release.yml@refs/tags/v0.15.1"

const expectThrows = (fn: () => unknown, pattern: RegExp): void => {
  try {
    fn()
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    assert.match(message, pattern)
    return
  }
  assert.fail(`expected error matching ${pattern}`)
}

describe("verifySigstoreBundle", () => {
  it("accepts valid v0.3, v0.2, and v0.1 bundles including Merkle inclusionProof + signed checkpoint", () => {
    const v3 = pki.signBundle({ artifact: ARTIFACT, sanUri: IDENTITY, includeInclusionProof: true, logIndex: 1 })
    const res = verifySigstoreBundle({
      artifact: ARTIFACT,
      bundleBytes: v3.bundleBytes,
      expectedIdentity: IDENTITY,
      expectedIssuer: SIGSTORE_GITHUB_OIDC_ISSUER,
      trustedRoot: pki.trustedRoot,
    })
    assert.strictEqual(res.identity, IDENTITY)
    assert.strictEqual(res.issuer, SIGSTORE_GITHUB_OIDC_ISSUER)
    assert.strictEqual(res.logIndex, 1)

    // Sharded Rekor v1: global virtual logIndex > treeSize while inclusionProof.logIndex < treeSize.
    const sharded = pki.signBundle({
      artifact: ARTIFACT,
      sanUri: IDENTITY,
      includeInclusionProof: true,
      logIndex: 500_000_001,
      proofLogIndex: 1,
    })
    const shardedRes = verifySigstoreBundle({
      artifact: ARTIFACT,
      bundleBytes: sharded.bundleBytes,
      expectedIdentity: IDENTITY,
      expectedIssuer: SIGSTORE_GITHUB_OIDC_ISSUER,
      trustedRoot: pki.trustedRoot,
    })
    assert.strictEqual(shardedRes.logIndex, 500_000_001)

    for (const mediaType of [
      "application/vnd.dev.sigstore.bundle+json;version=0.1",
      "application/vnd.dev.sigstore.bundle+json;version=0.2",
    ]) {
      const legacy = pki.signBundle({ artifact: ARTIFACT, sanUri: IDENTITY, mediaType, useLegacyChain: true })
      const out = verifySigstoreBundle({
        artifact: ARTIFACT,
        bundleBytes: legacy.bundleBytes,
        expectedIdentity: IDENTITY,
        expectedIssuer: SIGSTORE_GITHUB_OIDC_ISSUER,
        trustedRoot: pki.trustedRoot,
      })
      assert.strictEqual(out.mediaType, mediaType)
    }
  })

  it("embeds a valid Sigstore Public Good trust root with Fulcio CA and Rekor tlogs", () => {
    assert.isAbove(SIGSTORE_PUBLIC_GOOD_TRUSTED_ROOT.certificateAuthorities.length, 0)
    assert.isAtLeast(SIGSTORE_PUBLIC_GOOD_TRUSTED_ROOT.tlogs.length, 2)
  })

  it("rejects tampered artifact, wrong messageDigest, wrong workflow, wrong tag, and wrong issuer", () => {
    const valid = pki.signBundle({ artifact: ARTIFACT, sanUri: IDENTITY })
    expectThrows(
      () =>
        verifySigstoreBundle({
          artifact: Buffer.from("tampered\n", "utf8"),
          bundleBytes: valid.bundleBytes,
          expectedIdentity: IDENTITY,
          expectedIssuer: SIGSTORE_GITHUB_OIDC_ISSUER,
          trustedRoot: pki.trustedRoot,
        }),
      /messageDigest does not match|signature over SHA256SUMS is invalid/,
    )

    const badDigest = pki.signBundle({ artifact: ARTIFACT, sanUri: IDENTITY, tamperMessageDigest: true })
    expectThrows(
      () =>
        verifySigstoreBundle({
          artifact: ARTIFACT,
          bundleBytes: badDigest.bundleBytes,
          expectedIdentity: IDENTITY,
          expectedIssuer: SIGSTORE_GITHUB_OIDC_ISSUER,
          trustedRoot: pki.trustedRoot,
        }),
      /messageDigest does not match/,
    )

    const wrongWorkflow = pki.signBundle({
      artifact: ARTIFACT,
      sanUri: "https://github.com/dsfaccini/scro/.github/workflows/images-release.yml@refs/tags/v0.15.1",
    })
    expectThrows(
      () =>
        verifySigstoreBundle({
          artifact: ARTIFACT,
          bundleBytes: wrongWorkflow.bundleBytes,
          expectedIdentity: IDENTITY,
          expectedIssuer: SIGSTORE_GITHUB_OIDC_ISSUER,
          trustedRoot: pki.trustedRoot,
        }),
      /identity mismatch/,
    )

    const wrongTag = pki.signBundle({
      artifact: ARTIFACT,
      sanUri: "https://github.com/dsfaccini/scro/.github/workflows/cli-release.yml@refs/tags/v0.15.0",
    })
    expectThrows(
      () =>
        verifySigstoreBundle({
          artifact: ARTIFACT,
          bundleBytes: wrongTag.bundleBytes,
          expectedIdentity: IDENTITY,
          expectedIssuer: SIGSTORE_GITHUB_OIDC_ISSUER,
          trustedRoot: pki.trustedRoot,
        }),
      /identity mismatch/,
    )

    const wrongIssuer = pki.signBundle({
      artifact: ARTIFACT,
      sanUri: IDENTITY,
      issuerV1: "https://accounts.google.com",
      issuerV2: "https://accounts.google.com",
    })
    expectThrows(
      () =>
        verifySigstoreBundle({
          artifact: ARTIFACT,
          bundleBytes: wrongIssuer.bundleBytes,
          expectedIdentity: IDENTITY,
          expectedIssuer: SIGSTORE_GITHUB_OIDC_ISSUER,
          trustedRoot: pki.trustedRoot,
        }),
      /OIDC issuer mismatch/,
    )

    // Mixed v1 valid + v2 mismatched must fail closed.
    const mixedIssuer = pki.signBundle({
      artifact: ARTIFACT,
      sanUri: IDENTITY,
      issuerV1: SIGSTORE_GITHUB_OIDC_ISSUER,
      issuerV2: "https://evil.example.com",
    })
    expectThrows(
      () =>
        verifySigstoreBundle({
          artifact: ARTIFACT,
          bundleBytes: mixedIssuer.bundleBytes,
          expectedIdentity: IDENTITY,
          expectedIssuer: SIGSTORE_GITHUB_OIDC_ISSUER,
          trustedRoot: pki.trustedRoot,
        }),
      /OIDC issuer mismatch/,
    )
  })

  it("rejects untrusted CA, expired leaf at integratedTime, CA-flagged leaf, missing EKU CodeSigning, and multiple SAN URIs", () => {
    const untrusted = pki.signBundle({ artifact: ARTIFACT, sanUri: IDENTITY, useUntrustedChain: true })
    expectThrows(
      () =>
        verifySigstoreBundle({
          artifact: ARTIFACT,
          bundleBytes: untrusted.bundleBytes,
          expectedIdentity: IDENTITY,
          expectedIssuer: SIGSTORE_GITHUB_OIDC_ISSUER,
          trustedRoot: pki.trustedRoot,
        }),
      /does not chain to a pinned trusted Fulcio root CA/,
    )

    // Leaf expired before integratedTime
    const expired = pki.signBundle({
      artifact: ARTIFACT,
      sanUri: IDENTITY,
      leafNotBeforeOffsetSec: -600,
      leafNotAfterOffsetSec: -60,
      integratedTimeSec: BASE_TIME_SEC,
    })
    expectThrows(
      () =>
        verifySigstoreBundle({
          artifact: ARTIFACT,
          bundleBytes: expired.bundleBytes,
          expectedIdentity: IDENTITY,
          expectedIssuer: SIGSTORE_GITHUB_OIDC_ISSUER,
          trustedRoot: pki.trustedRoot,
        }),
      /not valid at Rekor integratedTime/,
    )

    const caLeaf = pki.signBundle({ artifact: ARTIFACT, sanUri: IDENTITY, asCa: true })
    expectThrows(
      () =>
        verifySigstoreBundle({
          artifact: ARTIFACT,
          bundleBytes: caLeaf.bundleBytes,
          expectedIdentity: IDENTITY,
          expectedIssuer: SIGSTORE_GITHUB_OIDC_ISSUER,
          trustedRoot: pki.trustedRoot,
        }),
      /BasicConstraints CA=true/,
    )

    const missingEku = pki.signBundle({ artifact: ARTIFACT, sanUri: IDENTITY, includeCodeSigningEku: false })
    expectThrows(
      () =>
        verifySigstoreBundle({
          artifact: ARTIFACT,
          bundleBytes: missingEku.bundleBytes,
          expectedIdentity: IDENTITY,
          expectedIssuer: SIGSTORE_GITHUB_OIDC_ISSUER,
          trustedRoot: pki.trustedRoot,
        }),
      /Extended Key Usage must include Code Signing/,
    )

    const wrongKu = pki.signBundle({ artifact: ARTIFACT, sanUri: IDENTITY, keyUsageOverride: "keyAgreement" })
    expectThrows(
      () =>
        verifySigstoreBundle({
          artifact: ARTIFACT,
          bundleBytes: wrongKu.bundleBytes,
          expectedIdentity: IDENTITY,
          expectedIssuer: SIGSTORE_GITHUB_OIDC_ISSUER,
          trustedRoot: pki.trustedRoot,
        }),
      /KeyUsage must include digitalSignature/,
    )

    const multiSan = pki.signBundle({
      artifact: ARTIFACT,
      sanUri: IDENTITY,
      multipleSanUris: [IDENTITY, "https://github.com/other/repo/.github/workflows/x.yml@refs/heads/main"],
    })
    expectThrows(
      () =>
        verifySigstoreBundle({
          artifact: ARTIFACT,
          bundleBytes: multiSan.bundleBytes,
          expectedIdentity: IDENTITY,
          expectedIssuer: SIGSTORE_GITHUB_OIDC_ISSUER,
          trustedRoot: pki.trustedRoot,
        }),
      /identity mismatch/,
    )
  })

  it("rejects tampered SET, unknown Rekor logId, missing inclusionPromise, wrong entry cert, and oversized/malformed bundles", () => {
    const tamperedSet = pki.signBundle({ artifact: ARTIFACT, sanUri: IDENTITY, tamperSet: true })
    expectThrows(
      () =>
        verifySigstoreBundle({
          artifact: ARTIFACT,
          bundleBytes: tamperedSet.bundleBytes,
          expectedIdentity: IDENTITY,
          expectedIssuer: SIGSTORE_GITHUB_OIDC_ISSUER,
          trustedRoot: pki.trustedRoot,
        }),
      /SET.*signature verification failed/,
    )

    const unknownLog = pki.signBundle({ artifact: ARTIFACT, sanUri: IDENTITY, tamperLogId: true })
    expectThrows(
      () =>
        verifySigstoreBundle({
          artifact: ARTIFACT,
          bundleBytes: unknownLog.bundleBytes,
          expectedIdentity: IDENTITY,
          expectedIssuer: SIGSTORE_GITHUB_OIDC_ISSUER,
          trustedRoot: pki.trustedRoot,
        }),
      /does not match any pinned Rekor/,
    )

    const noPromise = pki.signBundle({
      artifact: ARTIFACT,
      sanUri: IDENTITY,
      includeInclusionPromise: false,
      includeInclusionProof: true,
    })
    expectThrows(
      () =>
        verifySigstoreBundle({
          artifact: ARTIFACT,
          bundleBytes: noPromise.bundleBytes,
          expectedIdentity: IDENTITY,
          expectedIssuer: SIGSTORE_GITHUB_OIDC_ISSUER,
          trustedRoot: pki.trustedRoot,
        }),
      /missing a Rekor signedEntryTimestamp/,
    )

    const wrongEntryCert = pki.signBundle({ artifact: ARTIFACT, sanUri: IDENTITY, tamperEntryCert: true })
    expectThrows(
      () =>
        verifySigstoreBundle({
          artifact: ARTIFACT,
          bundleBytes: wrongEntryCert.bundleBytes,
          expectedIdentity: IDENTITY,
          expectedIssuer: SIGSTORE_GITHUB_OIDC_ISSUER,
          trustedRoot: pki.trustedRoot,
        }),
      /certificate does not match bundle leaf/,
    )

    expectThrows(
      () =>
        verifySigstoreBundle({
          artifact: ARTIFACT,
          bundleBytes: Buffer.alloc(MAX_SIGSTORE_BUNDLE_BYTES + 1, 0x20),
          expectedIdentity: IDENTITY,
          expectedIssuer: SIGSTORE_GITHUB_OIDC_ISSUER,
          trustedRoot: pki.trustedRoot,
        }),
      /exceeds max size/,
    )

    expectThrows(
      () =>
        verifySigstoreBundle({
          artifact: ARTIFACT,
          bundleBytes: Buffer.from("{bad", "utf8"),
          expectedIdentity: IDENTITY,
          expectedIssuer: SIGSTORE_GITHUB_OIDC_ISSUER,
          trustedRoot: pki.trustedRoot,
        }),
      /not valid UTF-8 JSON/,
    )

    const noTlog = pki.signBundle({ artifact: ARTIFACT, sanUri: IDENTITY, omitTlogEntries: true })
    expectThrows(
      () =>
        verifySigstoreBundle({
          artifact: ARTIFACT,
          bundleBytes: noTlog.bundleBytes,
          expectedIdentity: IDENTITY,
          expectedIssuer: SIGSTORE_GITHUB_OIDC_ISSUER,
          trustedRoot: pki.trustedRoot,
        }),
      /missing Rekor transparency log entries/,
    )
  })
})
