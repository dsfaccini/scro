/** SSH logins as the proxy process describes them in `action.v1`. */
import { type ActionV1, actionV1Schema } from "../action-v1"

export const sha = (c: string) => c.repeat(64)
export const sshFingerprint = "SHA256:lwCM0bBhV6bMjFZB2mYfS5FhHvZLbDkH2vQKLIIkQ3c"

export const sshDisplayArgs = {
  facts: [
    { key: "ssh:target", label: "Target", value: "Build box", code: false },
    { key: "ssh:host_key", label: "Host key", value: sshFingerprint, code: true },
  ],
  target_label: "Build box",
  remote_user: "deploy",
  key_algorithm: "ssh-ed25519",
  host_key_fingerprint: sshFingerprint,
  approver_requirement: "ios_if_paired",
  phone_paired: true,
}

export const sshLogin = (
  over: {
    readonly operation?: string
    readonly target?: string
    readonly args?: Readonly<Record<string, unknown>>
    readonly mode?: "policy_or_grant" | "single_use_only"
  } = {},
): ActionV1 => ({
  schema: actionV1Schema,
  gate: "ssh",
  identity: {
    tenant_id: "owner",
    tenant_label: "owner",
    agent_id: "laptop",
    token_id: "tok_1",
    session_generation: 1,
    agent_addr: "203.0.113.10",
    origin_tool: "ssh",
    target_id: over.target ?? "build-box",
    target_revision: 1,
    environment: "staging",
    endpoint_host_port_db: "build.example.com:22",
    protocol: "ssh",
    dialect_version: "2.0",
    adapter_revision: "sshbroker.v1",
  },
  operation: {
    request_id: "req_1",
    action_id: "act_1",
    sequence: 1,
    kind: "mutation",
    operation_id: over.operation ?? "ssh.connect",
    mcp_tool_name: "sign",
    resource_type: "ssh_target",
    resource_id: over.target ?? "build-box",
    arg_types: {},
    display_args: { ...sshDisplayArgs, ...over.args },
    display_effect: "SSH login · deploy@Build box",
    requested_role: "exec",
    credential_id: "deploy-key",
    credential_stamp: "a".repeat(32),
    output_schema_sha256: sha("6"),
    limits: { max_rows: 0, max_bytes: 0, timeout_ms: 92_000 },
  },
  state: {
    connection_epoch: 1,
    contract_sha256: sha("2"),
    op_sha256: sha("3"),
    sql_revision: "ssh-ed25519",
    expected_object_sha256: sha("4"),
    tls_ca_sha256: sha("4"),
    request_commitment: sha("5"),
  },
  authority: { issued_at_ms: 1, deadline_at_ms: 2, grant_mode: over.mode ?? "policy_or_grant" },
})
