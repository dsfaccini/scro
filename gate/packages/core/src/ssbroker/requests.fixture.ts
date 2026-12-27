/** Requests as session-syncer's admin client sends them, for tests. */
import { Base64Url } from "effect/encoding"
import type { AuthorizeRequest } from "../authorize-request"
import { utf8 } from "../digest"

export const broker = "broker-admin.example.com"
export const ssbrokerCredentialId = "ss-broker-k3n9x2ab"

export const publicKeys = {
  mldsa65_pub_b64u: "A".repeat(2603),
  p384_sign_pub_b64u: "B".repeat(130),
  mlkem1024_pub_b64u: "C".repeat(2091),
  p384_kem_pub_b64u: "D".repeat(130),
}

export const enrollBody = (overrides: Readonly<Record<string, unknown>> = {}) => ({
  host_id: "ci-runner-01",
  tier: "ephemeral",
  token_sha384: "0123456789abcdef".repeat(6),
  ...publicKeys,
  allowed_projects: ["acme/web", "acme/api"],
  expires_at_ms: Date.UTC(2027, 0, 5, 12),
  ...overrides,
})

const directoryHost = (host: string, tier: string, revokedAtMs: number | null = null) => ({
  host_id: host,
  tier,
  public_keys: { host_id: host, ...publicKeys },
  enrolled_at_ms: Date.UTC(2026, 11, 1),
  expires_at_ms: null,
  revoked_at_ms: revokedAtMs,
  allowed_projects: null,
})

export const directoryBody = (overrides: Readonly<Record<string, unknown>> = {}) => ({
  directory: {
    format: "ss-broker-directory-v1",
    version: 7,
    issuer_host: "laptop",
    issued_at_ms: Date.UTC(2026, 11, 27),
    expires_at_ms: Date.UTC(2027, 2, 27),
    hosts: {
      laptop: directoryHost("laptop", "controller"),
      buildbox: directoryHost("buildbox", "worker_box"),
      "old-box": directoryHost("old-box", "worker_box", Date.UTC(2026, 11, 20)),
    },
    ...overrides,
  },
  root_key_id: "0011223344556677",
  signature: { mldsa65_b64u: "S".repeat(64), p384_b64u: "T".repeat(64) },
})

/** One admin call; a string body goes out as it is. */
export const adminCall = (method: string, path: string, body?: unknown): AuthorizeRequest => ({
  request_id: "req_0000000000000000000001",
  gate: "ssbroker",
  agent_id: "laptop-claude",
  agent_addr: "192.0.2.10",
  credential_ids: [ssbrokerCredentialId],
  credential_stamps: { [ssbrokerCredentialId]: "1".repeat(32) },
  method,
  url: `https://${broker}/v1/admin/${path}`,
  headers: { "content-type": "application/json" },
  body_b64: body === undefined ? "" : Base64Url.encode(utf8(typeof body === "string" ? body : JSON.stringify(body))),
  body_truncated: false,
  body_sha256: "a".repeat(64),
  signing: null,
})
