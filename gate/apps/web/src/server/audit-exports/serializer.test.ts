import { describe, expect, it } from "@effect/vitest"
import { auditExportMaxBytesPerPage, auditExportMaxRowsPerPage } from "@scro/core"
import { Result } from "effect"
import {
  decodeExportCursor,
  encodeExportCursor,
  isExcludedAuditKind,
  packExportPage,
  pathnameOnly,
  projectAuditRow,
  type RawAuditRow,
} from "./serializer"

const DENYLIST: ReadonlyArray<string> = [
  "agent_addr",
  "passkey_id",
  "signed_by",
  "signer_key",
  "signature",
  "nonce",
  "fingerprint",
  "body_hmac",
  "session_hash",
  "relay_token",
  "destination_sha256",
  "subscription_id",
]

const assertNoForbiddenKeys = (value: unknown, path = "$") => {
  if (typeof value !== "object" || value === null) return
  if (Array.isArray(value)) {
    value.forEach((item, i) => assertNoForbiddenKeys(item, `${path}[${i}]`))
    return
  }
  for (const key of Object.keys(value)) {
    expect(DENYLIST, `forbidden key ${key} at ${path}`).not.toContain(key)
    assertNoForbiddenKeys(Reflect.get(value, key), `${path}.${key}`)
  }
}

describe("audit export allowlist serializer", () => {
  const poisonedRow: RawAuditRow = {
    id: 17,
    at: 1_793_533_320_000,
    kind: "decision",
    gate: "github",
    agent_id: "laptop-claude",
    approval_id: "apr_0123456789abcdef",
    grant_id: "grt_0123456789abcdef",
    data: JSON.stringify({
      instanceId: "fw:tok1:g_grp/m_1",
      decision: "deny",
      reason: "policy denied",
      denyReason: "sensitive pasted note",
      method: "POST",
      url: "https://api.github.com/repos/octo/hello/pulls?token=secret#frag",
      displayHint: "worker-1",
      title: "Fix release workflow",
      outcome: "denied",
      grantReach: "push to main",
      used: 1,
      uses: 5,
      endedReason: "person",
      policyVersion: 3,
      actions: [
        {
          action: "pr.merge",
          mode: "ask",
          targets: { repo: "octo/hello", pr: 12 },
          signature: "sig-leak",
          agent_addr: "203.0.113.5",
        },
      ],
      // Poisoned denylist fields inside JSON data:
      agent_addr: "203.0.113.5",
      passkey_id: "pk_secret",
      signed_by: "pk_secret",
      signer_key: "pub_secret",
      signature: "sig_secret",
      nonce: "nonce_secret",
      fingerprint: "fp_secret",
      body_hmac: "hmac_secret",
      session_hash: "sess_secret",
      relay_token: "relay_secret",
      destination_sha256: "dest_secret",
      subscription_id: "sub_secret",
    }),
  }

  it("strips all denylist fields, reduces path to pathname, wraps untrusted text, and hides denyReason by default", () => {
    const out = projectAuditRow(poisonedRow, false)
    expect(out).toBeDefined()
    if (out === undefined) return
    assertNoForbiddenKeys(out)
    expect(out.path).toBe("/repos/octo/hello/pulls")
    expect(out.denyReason).toBeUndefined()
    expect(out.untrusted).toEqual({ displayHint: "worker-1", title: "Fix release workflow" })
    expect(out.instanceId).toBe("fw:tok1:g_grp/m_1")
    expect(out.decision).toBe("deny")
    expect(out.policyVersion).toBe(3)
    expect(out.actions).toEqual([{ action: "pr.merge", mode: "ask", targets: { repo: "octo/hello", pr: 12 } }])
  })

  it("emits denyReason only when includeDenyReasons is true", () => {
    const withNotes = projectAuditRow(poisonedRow, true)
    expect(withNotes?.denyReason).toBe("sensitive pasted note")
    assertNoForbiddenKeys(withNotes)

    const denyEvent: RawAuditRow = {
      ...poisonedRow,
      kind: "approval.deny",
      data: JSON.stringify({ reason: "person typed note here" }),
    }
    expect(projectAuditRow(denyEvent, false)?.denyReason).toBeUndefined()
    expect(projectAuditRow(denyEvent, false)?.reason).toBeUndefined()
    expect(projectAuditRow(denyEvent, true)?.denyReason).toBe("person typed note here")
  })

  it("permanently excludes session.*, push.*, recovery.*, passkey.*, vault.*, and audit_export.*", () => {
    const excluded = [
      "session.start",
      "session.end_all",
      "push.stop",
      "recovery.enroll",
      "passkey.add",
      "vault.start_over_authorize",
      "audit_export.approve",
    ]
    for (const kind of excluded) {
      expect(isExcludedAuditKind(kind)).toBe(true)
      expect(projectAuditRow({ ...poisonedRow, kind }, true)).toBeUndefined()
    }
    expect(isExcludedAuditKind("decision")).toBe(false)
    expect(isExcludedAuditKind("approval.approve")).toBe(false)
    expect(isExcludedAuditKind("grant.create")).toBe(false)
  })

  it("pathnameOnly strips query strings and fragments", () => {
    expect(pathnameOnly("https://api.github.com/a/b?x=1&token=secret#hash")).toBe("/a/b")
    expect(pathnameOnly("/a/b/c?foo=bar#baz")).toBe("/a/b/c")
  })

  it("binds pagination cursors strictly to exportId and snapshotAuditId", () => {
    const exportId = "exp_AAAAAAAAAAAAAAAAAAAAAA"
    const cursor = encodeExportCursor({ e: exportId, s: 42, a: 1_793_533_320_000, i: 17 })
    const ok = decodeExportCursor(cursor, exportId, 42)
    expect(Result.isSuccess(ok)).toBe(true)
    if (Result.isSuccess(ok)) {
      expect(ok.success).toEqual({ e: exportId, s: 42, a: 1_793_533_320_000, i: 17 })
    }
    expect(Result.isFailure(decodeExportCursor(cursor, "exp_BBBBBBBBBBBBBBBBBBBBBB", 42))).toBe(true)
    expect(Result.isFailure(decodeExportCursor(cursor, exportId, 43))).toBe(true)
    expect(Result.isFailure(decodeExportCursor("not-valid", exportId, 42))).toBe(true)
  })

  it("enforces both the 500-row cap and the 1 MiB byte cap per page", () => {
    const manySmall = Array.from({ length: 600 }, (_, idx) => ({
      id: idx + 1,
      at: 1000 + idx,
      kind: "decision",
      gate: "github",
      agentId: "a",
    }))
    const byRowCap = packExportPage(manySmall, 500)
    expect(byRowCap.rows.length).toBe(auditExportMaxRowsPerPage)
    expect(byRowCap.hasMoreByLimit).toBe(true)

    const bigReason = "x".repeat(300_000)
    const fewHuge = Array.from({ length: 5 }, (_, idx) => ({
      id: idx + 1,
      at: 1000 + idx,
      kind: "approval.deny",
      gate: "github",
      agentId: "a",
      denyReason: bigReason,
    }))
    const byByteCap = packExportPage(fewHuge, 500)
    expect(byByteCap.rows.length).toBeLessThan(5)
    expect(byByteCap.bytes).toBeLessThanOrEqual(auditExportMaxBytesPerPage)
    expect(byByteCap.hasMoreByLimit).toBe(true)
  })
})
