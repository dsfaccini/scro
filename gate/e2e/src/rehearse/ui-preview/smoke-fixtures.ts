/**
 * Built-in fixture packs for `bun run preview:ui`:
 *
 * - `smoke`: fast, high-signal pack covering key provider approval flows,
 *   Vault key flows, and content-dependent edge cases:
 *     1. Cloudflare `security.write` (loophole warning + long unchecked JSON)
 *     2. AWS `ec2` (`RunInstances` + EC2 findings + long unchecked JSON)
 *     3. GCP multi-action (`vertex.invoke` + `object.read` + high-risk tool finding)
 *     4. Slack external-shared channel post (`@channel` broadcast + long unchecked text)
 *     5. Azure multi-action Complete-mode ARM deploy (`resource.write` + `resource.delete`)
 *     6. MCP `mcp.tool_call` (schema-drift finding + trimmed fields + long unchecked JSON args)
 *     7. PG named mutation (`pg.mutation` `job.retry` with JSON args and digests)
 *     8. Vault key replace failure (`replaces` + failed key check + simulated store refusal)
 *     9. Vault key offer widening (key-check warning + `drop_deny` widening + unknown `--for`)
 *    10. Vault key request (`slack-user` preset warning + paste field)
 *
 * - `all-gates`: extends `smoke` with the remaining 9 gates (`github`,
 *   `googleworkspace`, `railway`, `fly`, `hetzner`, `ssbroker`, `polar`, `llm`,
 *   `route`) so all 16 gates render across Gate App and Vault Page.
 */
import { awsDefaultPolicy } from "@scro/core/aws"
import type { PreviewFixture } from "./schema"

/** One admin call to a Session Syncer message broker, as the `ssbroker` gate asks about it. */
const ssbrokerFixture = (input: {
  readonly id: string
  readonly title: string
  readonly method: string
  readonly path: string
  readonly action: string
  readonly heading: string
  readonly targets?: Readonly<Record<string, unknown>>
  readonly facts: ReadonlyArray<readonly [key: string, label: string, value: string, code?: boolean]>
  readonly findings?: ReadonlyArray<readonly [label: string, text: string, danger: boolean]>
}): PreviewFixture => {
  const url = `https://broker-admin.example.com/v1/admin/${input.path}`
  return {
    kind: "approval",
    id: input.id,
    title: input.title,
    gate: "ssbroker",
    agentId: "laptop-claude",
    intent: {
      version: 3,
      agentId: "laptop-claude",
      credential: { id: "ss-broker-main" },
      request: { method: input.method, url, sentUrl: url, bodyHmac: HMAC_A, bodyTruncated: false },
      actions: [{ action: input.action, mode: "ask", targets: { broker: "broker-admin.example.com", ...input.targets } }],
      facts: [
        { key: "ssbroker:title", label: "Action", value: input.heading, code: false },
        ...input.facts.map(([key, label, value, code = false]) => ({ key: `ssbroker:${key}`, label, value, code })),
        { key: "ssbroker:broker", label: "Broker", value: "broker-admin.example.com", code: true },
        ...(input.findings ?? []).map(([label, value, danger], i) => ({ key: `finding:${i}:${danger ? "danger" : "effect"}`, label: `Finding: ${label}`, value, code: false })),
      ],
      agentText: [],
    },
  }
}

const HMAC_A = "a".repeat(64)
const HMAC_B = "b".repeat(64)
const DIGEST_C = "c".repeat(64)
const DIGEST_D = "d".repeat(64)
const DIGEST_E = "e".repeat(64)
const DIGEST_F = "f".repeat(64)

const LONG_UNCHECKED_JSON = JSON.stringify({
  deployment: "prod-eu-central-2026-12-26",
  reason: "Roll out emergency WAF rule adjustment and inspect telemetry hooks across edge PoPs",
  selectors: [
    "http.request.uri.path contains \"/api/v2/webhooks/stripe-events\"",
    "not ip.src in {192.0.2.0/24 198.51.100.0/24 203.0.113.0/24}",
  ],
  metadata: {
    change_ticket: "CHG-2026-1226-0042",
    rollback_url: "https://deploy.example.test/pipelines/2026-12-26/rollback/8f7e6d5c4b3a29182736455463728190abcdef12",
    reviewers: ["ops-oncall@example.com", "sec-eng@example.com"],
  },
})

const LONG_MCP_ARGS_JSON = JSON.stringify({
  repository: "acme/widgets-service-monorepo",
  environment: "production-eu-central",
  migration_plan: {
    version: "2026.12.26.1",
    dry_run: false,
    steps: [
      { id: "step-1", action: "drain_workers", timeout_seconds: 120, queue: "jobs-high-priority" },
      { id: "step-2", action: "apply_schema_delta", lock_timeout_ms: 4000, statement_timeout_ms: 15000 },
      { id: "step-3", action: "verify_checksums", target: "https://artifacts.example.test/releases/v2026.12.26.1/manifest.sha256" },
    ],
  },
  extra_notes: "Includes a very-long-unbroken-identifier-segment-that-must-wrap-cleanly-at-390px-viewport-without-causing-horizontal-overflow-0123456789abcdef",
})

const SSH_PREVIEW_HOST_KEY = `SHA256:${"Zk3w".repeat(10)}Zk3`

/** An SSH login's intent with the lines the proxy process writes for it. */
const sshLoginIntent = (input: {
  readonly action: "ssh.connect" | "ssh.connect_unknown_host"
  readonly targetId: string
  readonly targetLabel: string
  readonly environment: string
}) => {
  const enrolled = input.action === "ssh.connect"
  const fact = (key: string, label: string, value: string, code: boolean) => ({ key: `ssh:${key}`, label, value, code })
  const hostKey = SSH_PREVIEW_HOST_KEY
  return {
    version: 3,
    gate: "ssh",
    agentId: "laptop-claude",
    credential: { id: "deploy-key" },
    request: { method: "POST", url: "https://ssh.scro.agent/v1/sign", sentUrl: "https://ssh.scro.agent/v1/sign", bodyHmac: HMAC_A, bodyTruncated: false },
    actions: [
      {
        ...input,
        mode: "ask",
        remoteUser: "deploy",
        hostKeyFingerprint: hostKey,
        keyAlgorithm: "ecdsa-sha2-nistp384",
        approverRequirement: "ios_if_paired",
        phonePaired: enrolled,
        dataSha256: DIGEST_C,
        requestCommitment: DIGEST_D,
      },
    ],
    facts: [
      ...(enrolled
        ? [
            fact("target", "Target", input.targetLabel, false),
            fact("target_id", "Target id", input.targetId, true),
            fact("environment", "Environment", input.environment, false),
            fact("address", "Address", "build.example.com:22", true),
          ]
        : [fact("target", "Target", "Not enrolled", false), fact("address", "Address, as the machine says", "203.0.113.24", true)]),
      fact("host_key", "Host key", hostKey, true),
      fact("user", "Remote user", "deploy", true),
      fact("key", "SSH key", "deploy-key (ecdsa-sha2-nistp384)", true),
      fact("authority", "Authority", "Full SSH connection", false),
    ],
    agentText: [],
  }
}

/** Matching `POST /v1/authorize-action` payload so SSH previews hold a live CallerNonces entry in Gate RAM. */
const sshLoginActionV1 = (input: {
  readonly action: "ssh.connect" | "ssh.connect_unknown_host"
  readonly targetId: string
  readonly targetLabel: string
  readonly environment: string
}) => {
  const enrolled = input.action === "ssh.connect"
  const intent = sshLoginIntent(input)
  return {
    schema: "action.v1",
    gate: "ssh",
    identity: {
      tenant_id: "owner",
      tenant_label: "owner",
      agent_id: "laptop-claude",
      token_id: "tok_preview_laptop01",
      session_generation: 1,
      agent_addr: "192.0.2.10",
      origin_tool: "ssh",
      target_id: input.targetId,
      target_revision: enrolled ? 1 : 0,
      environment: input.environment,
      endpoint_host_port_db: enrolled ? "build.example.com:22" : "unknown",
      protocol: "ssh",
      dialect_version: "2.0",
      adapter_revision: "sshbroker.v1",
    },
    operation: {
      request_id: "req_AAAAAAAAAAAAAAAAAAAAAA",
      action_id: "act_AAAAAAAAAAAAAAAAAAAAAA",
      sequence: 1,
      kind: "mutation",
      operation_id: input.action,
      mcp_tool_name: "sign",
      resource_type: "ssh_target",
      resource_id: input.targetId,
      arg_types: {},
      display_args: {
        facts: intent.facts,
        target_label: input.targetLabel,
        remote_user: "deploy",
        key_algorithm: "ecdsa-sha2-nistp384",
        host_key_fingerprint: SSH_PREVIEW_HOST_KEY,
        approver_requirement: "ios_if_paired",
        phone_paired: enrolled,
      },
      display_effect: `SSH login · deploy@${input.targetLabel}`,
      requested_role: "exec",
      credential_id: "deploy-key",
      credential_stamp: "a".repeat(32),
      output_schema_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      limits: { max_rows: 0, max_bytes: 0, timeout_ms: 92_000 },
    },
    state: {
      connection_epoch: 1,
      contract_sha256: DIGEST_E,
      op_sha256: DIGEST_C,
      sql_revision: "ecdsa-sha2-nistp384",
      expected_object_sha256: DIGEST_F,
      tls_ca_sha256: DIGEST_F,
      request_commitment: "0".repeat(64),
    },
    authority: {
      issued_at_ms: 1_800_000_000_000,
      deadline_at_ms: 1_800_000_092_000,
      grant_mode: enrolled ? "policy_or_grant" : "single_use_only",
    },
    ssh_nonce: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
  }
}

export const SMOKE_FIXTURES: ReadonlyArray<PreviewFixture> = [
  {
    kind: "approval",
    id: "cloudflare-security-write",
    title: "Cloudflare security.write with loophole warning & long JSON payload",
    gate: "cloudflare",
    agentId: "laptop-claude",
    intent: {
      version: 3,
      agentId: "laptop-claude",
      credential: { id: "cloudflare-main" },
      request: {
        method: "PATCH",
        url: "https://api.cloudflare.com/client/v4/zones/023e105f4ecef8ad9ca31a8372d0c353/settings/ssl",
        sentUrl: "https://api.cloudflare.com/client/v4/zones/023e105f4ecef8ad9ca31a8372d0c353/settings/ssl",
        bodyHmac: HMAC_A,
        bodyTruncated: false,
        operationId: "zone-settings-edit-single-setting",
        userAgent: "wrangler/4.169.0",
      },
      actions: [
        {
          action: "security.write",
          mode: "ask",
          operationId: "zone-settings-edit-single-setting",
          account: "023e105f4ecef8ad9ca31a8372d0c353",
          zoneId: "023e105f4ecef8ad9ca31a8372d0c353",
          zone: "app.example.com",
          resource: "setting/ssl",
          unknown: [],
        },
      ],
      facts: [
        { key: "cloudflare:operation", label: "Cloudflare operation", value: "zone-settings-edit-single-setting", code: true },
        { key: "loophole:security.write", label: "Loophole warning: security.write", value: "Weakening TLS or firewall rules exposes origin traffic; restrict changes to a staging zone.", code: false },
        { key: "request:unshown", label: "Not shown here", value: "modified_on, editable, certificate_status", code: false },
      ],
      agentText: [
        { key: "cloudflare:body", label: "Request body", text: LONG_UNCHECKED_JSON },
      ],
    },
  },
  {
    kind: "approval",
    id: "aws-ec2-run-instances",
    title: "AWS EC2 RunInstances with findings & long unchecked payload",
    gate: "aws",
    agentId: "laptop-claude",
    policyOverride: {
      ...awsDefaultPolicy,
      credentials: [{ credential: "aws-main", account: "123456789012" }],
    },
    intent: {
      version: 3,
      agentId: "laptop-claude",
      credential: { id: "aws-main", account: "123456789012", stamp: "5a".repeat(16) },
      request: {
        method: "POST",
        url: "https://ec2.us-east-1.amazonaws.com/",
        sentUrl: "https://ec2.us-east-1.amazonaws.com/",
        bodyHmac: HMAC_A,
        bodyTruncated: false,
        operation: "RunInstances",
        signing: { service: "ec2", region: "us-east-1", service_model: "ec2" },
        userAgent: "aws-cli/2.22.0",
      },
      actions: [
        {
          action: "ec2.instance_write",
          mode: "ask",
          targets: {
            region: { name: "us-east-1", region: "us-east-1" },
            instance: { name: "ami-0123456789abcdef0", account: "123456789012", region: "us-east-1" },
          },
          facts: {
            findings: ["ec2-public-ip", "ec2-user-data"],
          },
        },
      ],
      facts: [
        { key: "aws:operation", label: "AWS operation", value: "ec2:RunInstances", code: true },
        { key: "aws:member:InstanceType", label: "InstanceType", value: "c7a.2xlarge", code: true },
        { key: "aws:member:SubnetId", label: "SubnetId", value: "subnet-0123456789abcdef0", code: true },
        { key: "finding:0:ec2-public-ip", label: "Finding: Public IP", value: "Assigns a public IPv4 address reachable from the internet.", code: false },
        { key: "finding:1:ec2-user-data", label: "Finding: Boot script", value: "Carries UserData executed as root on first boot (redacted from preview).", code: false },
      ],
      agentText: [
        { key: "aws:tag:Description", label: "Tag description", text: LONG_UNCHECKED_JSON },
      ],
      documents: [],
    },
  },
  {
    kind: "approval",
    id: "gcp-multi-action-vertex",
    title: "GCP multi-action Vertex invoke + Cloud Storage object read",
    gate: "gcp",
    agentId: "laptop-claude",
    intent: {
      version: 3,
      agentId: "laptop-claude",
      credential: { id: "gcp-main" },
      request: {
        method: "POST",
        url: "https://us-central1-aiplatform.googleapis.com/v1/projects/demo-proj-01/locations/us-central1/publishers/google/models/gemini-2.5-flash:generateContent",
        sentUrl: "https://us-central1-aiplatform.googleapis.com/v1/projects/demo-proj-01/locations/us-central1/publishers/google/models/gemini-2.5-flash:generateContent",
        bodyHmac: HMAC_A,
        bodyTruncated: false,
        methodId: "aiplatform.projects.locations.publishers.models.generateContent",
        document: "aiplatform.v1",
        userAgent: "google-genai-sdk/2.32.0",
      },
      actions: [
        {
          action: "vertex.invoke",
          mode: "ask",
          method: "aiplatform.projects.locations.publishers.models.generateContent",
          targets: {
            project: "demo-proj-01",
            location: "us-central1",
            model: "google/gemini-2.5-flash",
          },
          resource: "publishers/google/models/gemini-2.5-flash",
          unknown: [],
        },
        {
          action: "object.read",
          mode: "ask",
          method: "aiplatform.projects.locations.publishers.models.generateContent",
          targets: {
            project: "demo-proj-01",
            bucket: "release-cassettes-example",
            object: "2026/12/customer-export-sample.csv",
          },
          resource: "gs://release-cassettes-example/2026/12/customer-export-sample.csv",
          unknown: [],
        },
      ],
      facts: [
        { key: "gcp:quota-project", label: "Quota project", value: "demo-proj-01", code: true },
        { key: "finding:0:llm-high-risk-tool", label: "Finding: High-risk model tools", value: "Request declares high-risk model tools: code_execution, url_context", code: false },
      ],
      agentText: [],
    },
  },
  {
    kind: "approval",
    id: "slack-ext-shared-post",
    title: "Slack external-shared channel post with @channel broadcast",
    gate: "slack",
    agentId: "laptop-claude",
    intent: {
      version: 3,
      agentId: "laptop-claude",
      credential: { id: "slack-main" },
      request: {
        method: "POST",
        url: "https://slack.com/api/chat.postMessage",
        sentUrl: "https://slack.com/api/chat.postMessage",
        bodyHmac: HMAC_A,
        bodyTruncated: false,
      },
      actions: [
        {
          action: "message.post",
          mode: "ask",
          targets: {
            method: "chat.postMessage",
            workspace: "T0EXAMPLE",
            token: "bot",
            conversation: "C0SHARED01",
            audience: "external",
            broadcast: true,
          },
        },
      ],
      facts: [
        { key: "slack:audience", label: "Who sees it", value: "Shared with another company · 214 members", code: false },
        { key: "slack:notifies", label: "Notifies", value: "Everyone in the channel or in a user group", code: false },
        { key: "slack:text:channel", label: "Channel", value: "#ext-acme-launch-coordination", code: false },
        { key: "slack:conversation", label: "Conversation ID", value: "C0SHARED01", code: true },
        {
          key: "slack:text:message",
          label: "Message",
          value: "<!channel> Release candidate 2026.12.26 is ready for partner staging checks.\n\nPlease verify webhook signatures against https://staging.example.test/webhooks/v2/status-callback-endpoint-verification before 18:00 UTC.",
          code: false,
        },
      ],
      agentText: [],
    },
  },
  {
    kind: "approval",
    id: "azure-complete-deploy",
    title: "Azure multi-action Complete-mode ARM deployment",
    gate: "azure",
    agentId: "laptop-claude",
    intent: {
      version: 3,
      agentId: "laptop-claude",
      credential: { id: "azure-main" },
      request: {
        method: "PUT",
        url: "https://management.azure.com/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/prod-web/providers/Microsoft.Resources/deployments/edge-release-2026?api-version=2024-03-01",
        sentUrl: "https://management.azure.com/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/prod-web/providers/Microsoft.Resources/deployments/edge-release-2026?api-version=2024-03-01",
        bodyHmac: HMAC_A,
        bodyTruncated: false,
        userAgent: "AZURECLI/2.67.0",
        command: "deployment group create",
      },
      actions: [
        {
          action: "resource.write",
          mode: "ask",
          rbacOperation: "microsoft.resources/deployments/write",
          targets: {
            subscription: "00000000-0000-0000-0000-000000000001",
            resourceGroup: "prod-web",
          },
          resource: "Microsoft.Resources/deployments/edge-release-2026",
          unknown: [],
        },
        {
          action: "resource.delete",
          mode: "ask",
          rbacOperation: "microsoft.resources/deployments/write",
          targets: {
            subscription: "00000000-0000-0000-0000-000000000001",
            resourceGroup: "prod-web",
          },
          resource: "resourceGroup/prod-web",
          resourceSet: true,
          unknown: [],
        },
      ],
      facts: [
        { key: "azure:finding:complete-mode", label: "Finding: Complete mode", value: "the deployment deletes every resource in the resource group that the template leaves out", code: false },
        { key: "azure:finding:data-holder", label: "Finding: Holds data", value: "the resource holds data, which the delete can lose for good", code: false },
      ],
      agentText: [],
    },
  },
  {
    kind: "approval",
    id: "mcp-tool-call-long-json",
    title: "MCP tool call with schema drift, trimmed fields & long JSON arguments",
    gate: "mcp",
    agentId: "laptop-claude",
    intent: {
      version: 3,
      agentId: "laptop-claude",
      credential: { id: "mcp-ops" },
      request: {
        method: "POST",
        url: "https://mcp.example.test/v1/rpc",
        sentUrl: "https://mcp.example.test/v1/rpc",
        bodyHmac: HMAC_B,
        bodyTruncated: true,
      },
      actions: [
        {
          action: "mcp.tool_call",
          mode: "ask",
          targets: {
            credential: "mcp-ops",
            serverOrigin: "https://mcp.example.test",
            tool: "deploy_production_migration",
            schemaSha256: DIGEST_C,
            bodyTruncated: true,
            trimmedFields: [{ path: "/params/arguments/sql_patch_bundle", bytes: 49152, sha256: DIGEST_D }],
          },
        },
      ],
      facts: [
        { key: "mcp:title", label: "Action", value: "Call an MCP tool", code: false },
        { key: "mcp:summary", label: "Summary", value: "call tool deploy_production_migration on mcp-ops", code: false },
        { key: "mcp:server", label: "Server", value: "https://mcp.example.test", code: true },
        { key: "mcp:tool", label: "Tool", value: "deploy_production_migration", code: true },
        { key: "mcp:schema", label: "Schema SHA-256", value: DIGEST_C, code: true },
        { key: "finding:schema_drift", label: "Finding", value: "Tool schema changed since this server was last approved.", code: false },
        { key: "unshown:truncated", label: "Unshown", value: "Parts of this MCP call were omitted or truncated before review.", code: false },
        { key: "unshown:trimmed:0", label: "Unshown", value: "arguments.sql_patch_bundle: 48 KB unseen", code: false },
      ],
      agentText: [
        { key: "mcp:raw_args", label: "Tool arguments", text: LONG_MCP_ARGS_JSON },
      ],
    },
  },
  {
    kind: "approval",
    id: "pg-named-mutation",
    title: "PostgreSQL named mutation (pg.mutation job.retry)",
    gate: "pg",
    agentId: "laptop-claude",
    intent: {
      version: 3,
      gate: "pg",
      agentId: "laptop-claude",
      credential: { id: "pg-jobs-prod-retry-exec" },
      request: {
        method: "POST",
        url: "https://pg.scro.agent/mcp/jobs-prod",
        sentUrl: "https://pg.scro.agent/mcp/jobs-prod",
        bodyHmac: HMAC_A,
        bodyTruncated: false,
      },
      actions: [
        {
          action: "pg.mutation",
          targetId: "jobs-prod",
          targetRevision: 3,
          operationId: "job.retry",
          opSha256: DIGEST_C,
          sqlRevision: "rev-2026-12-26",
          expectedObjectSha256: DIGEST_D,
          contractSha256: DIGEST_E,
          tlsCaSha256: DIGEST_F,
          tenantId: "acme-prod",
          requestedRole: "exec",
          resourceType: "job",
          resourceId: "job-742",
          expectedRevision: "2",
          displayEffect: "Retry failed job 742 in jobs-prod (attempt 2 -> 3)",
          displayArgsJson: JSON.stringify({ job_id: 742, expected_attempt: 2, reason: "transient upstream timeout" }),
          actionId: "act_preview_pg_001",
          requestCommitment: HMAC_B,
        },
      ],
      facts: [
        { key: "pg:target", label: "Target", value: "jobs-prod@rev3", code: true },
        { key: "pg:operation", label: "Operation", value: "job.retry", code: true },
        { key: "pg:expected_revision", label: "Expected revision", value: "2", code: true },
        { key: "pg:sql_revision", label: "SQL revision", value: "rev-2026-12-26", code: true },
        { key: "pg:contract_digest", label: "Contract digest", value: DIGEST_E, code: true },
        { key: "pg:op_digest", label: "Operation digest", value: DIGEST_C, code: true },
        { key: "pg:tls_ca", label: "TLS CA SHA-256", value: DIGEST_F, code: true },
        { key: "pg:args", label: "Arguments", value: JSON.stringify({ job_id: 742, expected_attempt: 2, reason: "transient upstream timeout" }), code: true },
      ],
      agentText: [],
    },
  },
  {
    kind: "approval",
    id: "ssh-login",
    title: "SSH login to an enrolled target",
    gate: "ssh",
    agentId: "laptop-claude",
    authorizeEndpoint: "/v1/authorize-action",
    authorize: sshLoginActionV1({
      action: "ssh.connect",
      targetId: "build-box",
      targetLabel: "Build box",
      environment: "production",
    }),
    sshTargets: [
      {
        id: "build-box",
        label: "Build box",
        env: "production",
        dial_host: "build.example.com",
        port: 22,
        host_keys: [{ algorithm: "ecdsa-sha2-nistp384", public_key_b64: "AAAA", fingerprint_sha256: SSH_PREVIEW_HOST_KEY }],
        allowed_users: ["deploy"],
        allowed_credential_ids: ["deploy-key"],
        approver_requirement: "ios_if_paired",
        revision: 1,
        contract_sha256: DIGEST_E,
        updated_at: "2026-11-26T09:00:00Z",
      },
    ],
    intent: sshLoginIntent({
      action: "ssh.connect",
      targetId: "build-box",
      targetLabel: "Build box",
      environment: "production",
    }),
  },
  {
    kind: "approval",
    id: "ssh-login-unknown-host",
    title: "SSH login to an unenrolled host key",
    gate: "ssh",
    agentId: "laptop-claude",
    authorizeEndpoint: "/v1/authorize-action",
    authorize: sshLoginActionV1({
      action: "ssh.connect_unknown_host",
      targetId: "unknown",
      targetLabel: "Unenrolled host",
      environment: "unknown",
    }),
    sshTargets: [],
    intent: sshLoginIntent({
      action: "ssh.connect_unknown_host",
      targetId: "unknown",
      targetLabel: "Unenrolled host",
      environment: "unknown",
    }),
  },
  {
    kind: "credential-offer",
    id: "vault-key-replace-failure",
    title: "Vault key replace with failed key check & store refusal",
    surfaces: ["vault"],
    offer: {
      preset: "cloudflare",
      title: "Cloudflare",
      replaces: "cloudflare-main",
      agent_id: "laptop-claude",
      token_label: "dev laptop",
      length: 40,
    },
    keyCheck: {
      status: "failed",
      summary: "Cloudflare returned 401 Invalid API Token for this candidate key.",
    },
    actionFailure: {
      status: 409,
      error: "offer_expired",
      message: "This replacement offer expired before the passkey tap completed. Run scro key replace cloudflare-main again.",
    },
  },
  {
    kind: "credential-offer",
    id: "vault-key-offer-widening",
    title: "Vault credential offer with key-check warning, widening rules & unknown --for machine",
    surfaces: ["vault"],
    offer: {
      preset: "cloudflare",
      title: "Cloudflare",
      label: "edge deploy",
      for: ["laptop-claude", "staging-box-typo"],
      drop_deny: [
        { host: "api.cloudflare.com", methods: ["POST", "PUT", "PATCH", "DELETE"], path: "/client/v4/accounts/*/cfd_tunnel/**" },
      ],
      env: ["CLOUDFLARE_EDGE_API_TOKEN"],
      agent_id: "laptop-claude",
      token_label: "dev laptop",
      length: 44,
    },
    keyCheck: {
      status: "failed",
      summary: "Could not verify the Cloudflare token against /user/tokens/verify (status 403).",
    },
  },
  {
    kind: "credential-request",
    id: "vault-key-request-slack-user",
    title: "Vault credential request for Slack user token with warning banner",
    surfaces: ["vault"],
    request: {
      preset: "slack-user",
      title: "Slack (user token)",
      env: ["SLACK_USER_TOKEN"],
      agent_id: "laptop-claude",
      token_id: "tok_preview_laptop01",
      token_label: "dev laptop",
    },
  },
]

const EXTRA_GATE_FIXTURES: ReadonlyArray<PreviewFixture> = [
  {
    kind: "approval",
    id: "github-multi-action-pr-merge",
    title: "GitHub PR merge with long unchecked body & checkDenyScreen",
    gate: "github",
    agentId: "laptop-claude",
    checkDenyScreen: true,
    intent: {
      version: 3,
      agentId: "laptop-claude",
      credential: { id: "github-main" },
      request: {
        method: "PUT",
        url: "https://api.github.com/repos/octo/widgets/pulls/412/merge",
        sentUrl: "https://api.github.com/repos/octo/widgets/pulls/412/merge",
        bodyHmac: HMAC_A,
        bodyTruncated: false,
      },
      actions: [
        {
          action: "pr.merge",
          mode: "ask",
          targets: { repo: "octo/widgets", pr: 412, base: "main", head: "feat/ui-preview", sha: "a".repeat(40) },
        },
      ],
      facts: [
        { key: "pr:title", label: "Pull request", value: "Add fixture-driven UI preview command", code: false },
        { key: "pr:checks", label: "Checks", value: "1 failing: lint-assets", code: false },
      ],
      agentText: [
        { key: "pr:commit_message", label: "Commit message", text: LONG_UNCHECKED_JSON },
      ],
    },
  },
  {
    kind: "approval",
    id: "googleworkspace-gmail-send",
    title: "Google Workspace Gmail send with external Bcc & attachment",
    gate: "googleworkspace",
    agentId: "laptop-claude",
    intent: {
      version: 3,
      agentId: "laptop-claude",
      credential: { id: "workspace-me" },
      request: {
        method: "POST",
        url: "https://gmail.googleapis.com/gmail/v1/users/me/messages/send",
        sentUrl: "https://gmail.googleapis.com/gmail/v1/users/me/messages/send",
        bodyHmac: HMAC_A,
        bodyTruncated: true,
        methodId: "gmail.users.messages.send",
        document: "gmail.v1",
        account: "me@example.com",
        userAgent: "gws/1.0",
      },
      actions: [
        {
          action: "mail.send",
          mode: "ask",
          method: "gmail.users.messages.send",
          targets: { domain: "external.example", recipient: "partner@external.example" },
          resource: "users/me/messages/send",
          unknown: [],
          party: { as: "Bcc", standing: "external", name: "External Partner" },
        },
      ],
      facts: [
        { key: "mail:subject", label: "Subject", value: "Q1 Budget Summary", code: false },
        { key: "mail:attachment:0", label: "Attachment", value: "budget-2027.pdf (application/pdf, 48 KB)", code: false },
      ],
      agentText: [
        { key: "mail:body", label: "Message", text: "Hi team,\n\nAttached is the Q1 budget summary for review before Friday's meeting.\n\nBest,\nMaya" },
      ],
    },
  },
  {
    kind: "approval",
    id: "railway-variable-upsert",
    title: "Railway service variable update with redeploy finding",
    gate: "railway",
    agentId: "laptop-claude",
    intent: {
      version: 3,
      agentId: "laptop-claude",
      credential: { id: "railway-main" },
      request: {
        method: "POST",
        url: "https://backboard.railway.com/graphql/v2",
        sentUrl: "https://backboard.railway.com/graphql/v2",
        bodyHmac: HMAC_A,
        bodyTruncated: false,
        userAgent: "railway-cli/4.1.0",
      },
      actions: [
        {
          action: "variable.write",
          mode: "ask",
          field: "Mutation.variableCollectionUpsert",
          workspace: "ws_demo01",
          project: "proj_demo01",
          environment: "env_prod",
          service: "svc_api",
          variables: ["FEATURE_FLAG_PREVIEW", "LOG_LEVEL"],
          unknown: [],
        },
      ],
      facts: [
        { key: "finding:0:redeploys", label: "Finding: Redeploys", value: "the services redeploy with the change", code: false },
      ],
      agentText: [],
    },
  },
  {
    kind: "approval",
    id: "fly-machine-exec",
    title: "Fly.io machine exec command approval",
    gate: "fly",
    agentId: "laptop-claude",
    intent: {
      version: 3,
      agentId: "laptop-claude",
      credential: { id: "fly-main" },
      request: {
        method: "POST",
        url: "https://api.machines.dev/v1/apps/demo-api/machines/148ed123456789/exec",
        sentUrl: "https://api.machines.dev/v1/apps/demo-api/machines/148ed123456789/exec",
        bodyHmac: HMAC_A,
        bodyTruncated: false,
        operationId: "Machines_exec",
        userAgent: "flyctl/0.3.99",
      },
      actions: [
        {
          action: "machine.exec",
          mode: "ask",
          operationId: "Machines_exec",
          app: "demo-api",
          resource: "machine/148ed123456789",
          unknown: [],
        },
      ],
      facts: [
        { key: "fly:operation", label: "Fly.io operation", value: "Machines_exec", code: true },
        { key: "loophole:machine.exec", label: "Loophole warning: machine.exec", value: "Running a command on a Machine can read every secret mounted in its environment.", code: false },
      ],
      agentText: [
        { key: "fly:exec:command", label: "Command", text: "bin/rails db:migrate:status --verbose" },
      ],
    },
  },
  {
    kind: "approval",
    id: "hetzner-server-create",
    title: "Hetzner Cloud server creation approval",
    gate: "hetzner",
    agentId: "laptop-claude",
    intent: {
      version: 3,
      agentId: "laptop-claude",
      credential: { id: "hetzner-main" },
      request: {
        method: "POST",
        url: "https://api.hetzner.cloud/v1/servers",
        sentUrl: "https://api.hetzner.cloud/v1/servers",
        bodyHmac: HMAC_A,
        bodyTruncated: false,
      },
      actions: [
        {
          action: "server.create",
          mode: "ask",
          targets: {
            server: "ci-worker-preview-01",
            serverType: "cpx31",
            location: "hel1",
            locationKind: "location",
          },
        },
      ],
      facts: [
        { key: "hetzner:title", label: "Action", value: "Create a Hetzner server", code: false },
        { key: "hetzner:summary", label: "Summary", value: "create Hetzner server ci-worker-preview-01", code: false },
        { key: "hetzner:server:name", label: "Server", value: "ci-worker-preview-01", code: false },
        { key: "hetzner:server:type", label: "Server type", value: "cpx31", code: true },
        { key: "hetzner:server:location", label: "Location", value: "hel1", code: true },
      ],
      agentText: [],
    },
  },
  ssbrokerFixture({
    id: "ssbroker-enroll-controller",
    title: "Broker enrollment of a controller, with its danger warning",
    method: "POST",
    path: "enroll",
    action: "broker.machine.enroll",
    heading: "Enroll laptop-2 as controller",
    targets: { host: "laptop-2", tier: "controller", keyId: "e213e60038ea9150", tokenHash: "0123456789abcdef" },
    facts: [
      ["summary", "Summary", "enroll laptop-2 as controller on broker-admin.example.com"],
      ["host", "Broker machine", "laptop-2", true],
      ["tier", "Tier", "controller", true],
      ["expires", "Expires", "never"],
      ["projects", "Projects", "all"],
      ["key", "Public key fingerprint", "e213e60038ea9150", true],
      ["token", "Token hash starts with", "0123456789abcdef", true],
    ],
    findings: [["Controller", "A controller can send instructions to all your other machines, as you.", true], ["If already enrolled", "If this machine is already enrolled, approving replaces its keys, token and tier, and undoes a revoke.", false]],
  }),
  ssbrokerFixture({
    id: "ssbroker-enroll-ephemeral",
    title: "Broker enrollment of an ephemeral machine, which offers a grant",
    method: "POST",
    path: "enroll",
    action: "broker.machine.enroll",
    heading: "Enroll ci-runner-01 as ephemeral",
    targets: {
      host: "ci-runner-01",
      tier: "ephemeral",
      keyId: "e213e60038ea9150",
      tokenHash: "0123456789abcdef",
      expiresAtMs: Date.UTC(2027, 0, 5, 12),
      projects: ["acme/api", "acme/web"],
    },
    facts: [
      ["summary", "Summary", "enroll ci-runner-01 as ephemeral on broker-admin.example.com"],
      ["host", "Broker machine", "ci-runner-01", true],
      ["tier", "Tier", "ephemeral", true],
      ["expires", "Expires", "2027-01-05 12:00 UTC"],
      ["projects", "Projects", "acme/api, acme/web"],
      ["key", "Public key fingerprint", "e213e60038ea9150", true],
      ["token", "Token hash starts with", "0123456789abcdef", true],
    ],
    findings: [["If already enrolled", "If this machine is already enrolled, approving replaces its keys, token and tier, and undoes a revoke.", false]],
  }),
  ssbrokerFixture({
    id: "ssbroker-directory-publish",
    title: "Broker machine directory, active and revoked machines",
    method: "POST",
    path: "directory",
    action: "broker.directory.publish",
    heading: "Replace the machine directory",
    targets: { directoryVersion: 7 },
    facts: [
      ["summary", "Summary", "replace the machine directory with version 7 on broker-admin.example.com"],
      ["controllers", "Controllers", "laptop"],
      ["revoked", "Revoked machines", "old-box"],
      ["machine:laptop", "Machine laptop", "controller; key feeef59530e4f964; expires never; projects all"],
      ["machine:buildbox", "Machine buildbox", "worker_box; key e26ba1cc8cdad51a; expires never; projects acme/api, acme/web"],
      ["machine:old-box", "Machine old-box", "revoked from 2026-12-20 00:00 UTC; worker_box; key deeb3596bbfd86af; expires never; projects all"],
      ["version", "Version", "7"],
      ["issuer", "Issued by", "laptop", true],
      ["issued", "Issued", "2026-12-27 00:00 UTC"],
      ["root", "Root key fingerprint", "0011223344556677", true],
      ["expires", "Directory expires", "2027-03-27 00:00 UTC"],
    ],
    findings: [["Replaces the whole directory", "This replaces the whole directory: machines trust only what it lists. scro does not check its signature or compare it with the last one.", true]],
  }),
  ssbrokerFixture({
    id: "ssbroker-revoke",
    title: "Broker machine revoke",
    method: "POST",
    path: "revoke",
    action: "broker.machine.revoke",
    heading: "Revoke buildbox",
    targets: { host: "buildbox", statedTier: "worker_box" },
    facts: [
      ["summary", "Summary", "revoke buildbox on broker-admin.example.com"],
      ["host", "Broker machine", "buildbox", true],
      ["stated_tier", "Tier the request states, which the broker ignores", "worker_box", true],
    ],
    findings: [["Cut off at once", "The broker disconnects this machine and refuses it until it is enrolled again.", false]],
  }),
  ssbrokerFixture({
    id: "ssbroker-pending-device-delete",
    title: "Broker pending device delete",
    method: "DELETE",
    path: "pending-devices/dev-0a1b2c3d",
    action: "broker.pending_device.delete",
    heading: "Delete pending device dev-0a1b2c3d",
    targets: { device: "dev-0a1b2c3d" },
    facts: [
      ["summary", "Summary", "delete pending device dev-0a1b2c3d on broker-admin.example.com"],
      ["device", "Pending device", "dev-0a1b2c3d", true],
    ],
  }),
  {
    kind: "approval",
    id: "llm-direct-invoke",
    title: "Direct LLM gate invocation with high-risk tool finding",
    gate: "llm",
    agentId: "laptop-claude",
    intent: {
      version: 3,
      agentId: "laptop-claude",
      credential: { id: "openai-main" },
      request: {
        method: "POST",
        url: "https://api.openai.com/v1/responses",
        sentUrl: "https://api.openai.com/v1/responses",
        bodyHmac: HMAC_A,
        bodyTruncated: false,
        operationId: "responses.create",
        provider: "openai",
        userAgent: "openai-node/4.90.0",
      },
      actions: [
        {
          action: "llm.invoke",
          operationId: "responses.create",
          mode: "ask",
          provider: "openai",
          model: "gpt-4.1",
          unknown: [],
        },
      ],
      facts: [
        { key: "llm:turns", label: "Conversation", value: "4 turns (1 system, 2 user, 1 assistant)", code: false },
        { key: "finding:0:llm-high-risk-tool", label: "Finding: High-risk model tools", value: "Request declares high-risk model tools: mcp_servers", code: false },
      ],
      agentText: [],
    },
  },
  {
    kind: "approval",
    id: "polar-partial-refund",
    title: "Polar partial refund on a subscription order",
    gate: "polar",
    agentId: "laptop-claude",
    intent: {
      version: 3,
      agentId: "laptop-claude",
      credential: { id: "polar-main" },
      request: {
        method: "POST",
        url: "https://api.polar.sh/v1/refunds",
        sentUrl: "https://api.polar.sh/v1/refunds/",
        bodyHmac: HMAC_A,
        bodyTruncated: false,
      },
      actions: [
        {
          action: "refund.create",
          mode: "ask",
          targets: {
            credential: "polar-main",
            route: "POST /v1/refunds",
            order: "00000000-0000-4000-8000-000000000001",
            customer: "00000000-0000-4000-8000-000000000005",
            product: "00000000-0000-4000-8000-000000000006",
            currency: "usd",
            amount: 1250,
            status: "partially_refunded",
            refunded: 1000,
          },
        },
      ],
      facts: [
        { key: "polar:title", label: "Request", value: "Refund 12.50 USD to Ada Example", code: false },
        { key: "polar:summary", label: "Summary", value: "refund 12.50 USD on order 00000000-0000-4000-8000-000000000001", code: false },
        { key: "polar:amount", label: "Refund", value: "12.50 USD plus tax", code: false },
        { key: "polar:share", label: "Of the order", value: "Partial: 40.00 USD can be refunded", code: false },
        { key: "polar:already", label: "Already refunded", value: "10.00 USD", code: false },
        { key: "polar:text:customer", label: "Customer", value: "Ada Example", code: false },
        { key: "polar:text:email", label: "Customer email", value: "ada@example.com", code: false },
        { key: "polar:text:product", label: "Product", value: "Pro plan", code: false },
        { key: "polar:date", label: "Order date", value: "2026-12-01", code: false },
        { key: "polar:reason", label: "Reason", value: "Customer request", code: false },
        { key: "polar:subscription", label: "Subscription", value: "Goes on: the refund does not end it", code: false },
        { key: "polar:text:comment", label: "Comment", value: "Billed twice after the plan change on the first of the month", code: false },
        { key: "polar:detail:fees", label: "Payment fees", value: "Polar does not return them", code: false },
        { key: "polar:detail:order", label: "Order ID", value: "00000000-0000-4000-8000-000000000001", code: true },
        { key: "polar:detail:customer", label: "Customer ID", value: "00000000-0000-4000-8000-000000000005", code: true },
      ],
      agentText: [],
    },
  },
  {
    kind: "approval",
    id: "route-generic-delete",
    title: "Generic route gate ask approval (DELETE device)",
    gate: "route",
    agentId: "laptop-claude",
    intent: {
      version: 3,
      agentId: "laptop-claude",
      credential: { id: "tailscale-main" },
      request: {
        method: "DELETE",
        url: "https://api.tailscale.com/api/v2/device/1234567890",
        sentUrl: "https://api.tailscale.com/api/v2/device/1234567890",
        bodyHmac: HMAC_A,
        bodyTruncated: false,
      },
      actions: [
        {
          action: "route.call",
          mode: "ask",
          targets: {
            host: "api.tailscale.com",
            method: "DELETE",
            path: "/api/v2/device/1234567890",
            resource: "device/1234567890",
          },
        },
      ],
      facts: [
        { key: "route:target", label: "Device", value: "dev-box-preview.example.test (100.64.0.12)", code: false },
      ],
      agentText: [],
    },
  },
]

export const ALL_GATES_FIXTURES: ReadonlyArray<PreviewFixture> = [...SMOKE_FIXTURES, ...EXTRA_GATE_FIXTURES]
