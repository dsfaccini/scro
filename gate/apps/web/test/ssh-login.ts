/** SSH logins as the proxy process's SSH broker asks the gate process about them. */
import { createHash } from "node:crypto"
import { ActionV1, ActionV1Decision, actionDigestFromAction, actionRequestCommitment, actionV1Schema } from "@scro/core"
import { Effect, Option, Schema } from "effect"
import { authorizeAction } from "../src/server/authorize/authorize-action"
import type { ProxySshTarget } from "../src/server/proxy-ssh-targets"
import { sshStores } from "../src/server/ssh/pages"
import { brokerSecret, holding, TestWorld, worldLayer } from "./harness"

export const sha = (text: string) => createHash("sha256").update(text).digest("hex")
const hostKey = "SHA256:lwCM0bBhV6bMjFZB2mYfS5FhHvZLbDkH2vQKLIIkQ3c"

export const target: ProxySshTarget = {
  id: "build-box",
  label: "Build box",
  env: "staging",
  dial_host: "build.example.com",
  port: 22,
  host_keys: [{ algorithm: "ssh-ed25519", public_key_b64: "AAAA", fingerprint_sha256: hostKey }],
  allowed_users: ["deploy"],
  allowed_credential_ids: [],
  approver_requirement: "ios_if_paired",
  revision: 3,
  contract_sha256: sha("contract"),
  updated_at: "2026-12-30T09:30:00Z",
}

export const facts = [
  { key: "ssh:target", label: "Target", value: "Build box", code: false },
  { key: "ssh:host_key", label: "Host key", value: hostKey, code: true },
  { key: "ssh:user", label: "Remote user", value: "deploy", code: true },
]

interface LoginOptions {
  readonly unknownHost?: boolean
  readonly forwarded?: boolean
  readonly grants?: ReadonlyArray<string>
  readonly hint?: string
  readonly revision?: number
  readonly requirement?: ProxySshTarget["approver_requirement"]
  readonly floor?: ProxySshTarget["approver_requirement"]
  readonly instanceId?: string
}

let logins = 0

/** One login as the proxy process's SSH broker asks about it. */
export const login = (options: LoginOptions = {}) =>
  Effect.gen(function* () {
    const n = ++logins
    const unknown = options.unknownHost === true
    const operation = options.forwarded === true ? "ssh.forward_auth" : unknown ? "ssh.connect_unknown_host" : "ssh.connect"
    const targetId = unknown ? "unknown" : target.id
    const label = unknown ? "unenrolled host" : target.label
    const fingerprint = unknown ? "SHA256:unknown" : hostKey
    const base: ActionV1 = {
      schema: actionV1Schema,
      gate: "ssh",
      identity: {
        tenant_id: "owner",
        tenant_label: "owner",
        agent_id: "laptop",
        token_id: "tok_1",
        ...(options.instanceId === undefined ? {} : { instance_id: options.instanceId }),
        session_generation: 1,
        agent_addr: "203.0.113.10",
        origin_tool: "ssh",
        target_id: targetId,
        target_revision: unknown ? 0 : (options.revision ?? target.revision),
        environment: unknown ? "unknown" : "staging",
        endpoint_host_port_db: unknown ? "unknown" : "build.example.com:22",
        protocol: "ssh",
        dialect_version: "2.0",
        adapter_revision: "sshbroker.v1",
      },
      operation: {
        request_id: `req_${String(n).padStart(22, "0")}`,
        action_id: `act_ssh_${n}`,
        sequence: 1,
        kind: "mutation",
        operation_id: operation,
        mcp_tool_name: "sign",
        resource_type: "ssh_target",
        resource_id: targetId,
        arg_types: {},
        display_args: {
          facts,
          target_label: label,
          remote_user: "deploy",
          key_algorithm: "ssh-ed25519",
          host_key_fingerprint: fingerprint,
          approver_requirement: options.requirement ?? "ios_if_paired",
          ...(options.floor === undefined ? {} : { approver_floor: options.floor }),
          phone_paired: false,
        },
        display_effect: `SSH login · deploy@${label}`,
        requested_role: "exec",
        credential_id: "deploy-key",
        credential_stamp: "a".repeat(32),
        output_schema_sha256: sha(""),
        limits: { max_rows: 0, max_bytes: 0, timeout_ms: 92_000 },
      },
      state: {
        connection_epoch: 1,
        contract_sha256: unknown ? sha("") : target.contract_sha256,
        op_sha256: sha(`data ${n}`),
        sql_revision: "ssh-ed25519",
        expected_object_sha256: sha(fingerprint),
        tls_ca_sha256: sha(fingerprint),
        request_commitment: "0".repeat(64),
      },
      authority: { issued_at_ms: 1, deadline_at_ms: 2, grant_mode: operation === "ssh.connect" ? "policy_or_grant" : "single_use_only" },
      ssh_nonce: createHash("sha256").update(`nonce ${n}`).digest("base64url"),
      ...(options.grants === undefined ? {} : { proxy_verified_grant_ids: options.grants }),
      ...(options.hint === undefined ? {} : { peer_hint: options.hint }),
    }
    const commitment = yield* actionRequestCommitment(brokerSecret, yield* actionDigestFromAction(base).pipe(Effect.orDie))
    return { ...base, state: { ...base.state, request_commitment: commitment } }
  })

export const post = (body: unknown, signal?: AbortSignal) =>
  new Request("http://gate.internal/v1/authorize-action", {
    method: "POST",
    headers: { authorization: `Bearer ${brokerSecret}`, "content-type": "application/json" },
    body: JSON.stringify(body),
    ...(signal === undefined ? {} : { signal }),
  })

export const ask = (action: ActionV1, signal?: AbortSignal) =>
  authorizeAction(post(action, signal)).pipe(
    Effect.flatMap((response) => Effect.promise((): Promise<unknown> => response.json())),
    Effect.flatMap((body) => Schema.decodeUnknownEffect(ActionV1Decision)(body)),
    Effect.orDie,
  )

export const pendingId = Effect.gen(function* () {
  const [record] = yield* (yield* sshStores.approvals).listPending
  return record === undefined ? yield* Effect.die("no approval is pending") : record.id
})

/** Asks for a login and returns its held call and its approval. */
export const held = (options: LoginOptions = {}, signal?: AbortSignal) =>
  Effect.gen(function* () {
    const action = yield* login(options)
    const call = yield* Effect.forkChild(ask(action, signal))
    yield* holding(1)
    return { action, call, approvalId: yield* pendingId }
  })

export const world = (targets: () => Option.Option<ReadonlyArray<ProxySshTarget>> = () => Option.some([target])) => {
  const w = new TestWorld()
  w.sshTargets = targets
  return worldLayer(w)
}
