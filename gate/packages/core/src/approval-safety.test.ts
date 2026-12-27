import { assert, describe, it } from "@effect/vitest"
import { awsDefaultPolicy, type AwsIntent, awsNoGrantReason, type AwsPolicy, awsStopAskingDrafts } from "./aws"
import { azureDefaultPolicy, type AzureIntent, azureNoGrantReason, type AzurePolicy, azureStopAskingDrafts } from "./azure"
import { cloudflareDefaultPolicy, type CloudflareIntent, cloudflareNoGrantReason } from "./cloudflare"
import { flyDefaultPolicy, type FlyIntent, flyNoGrantReason } from "./fly"
import { gcpDefaultPolicy, type GcpIntent, gcpNoGrantReason, type GcpPolicy, gcpStopAskingDrafts } from "./gcp"
import { llmDefaultPolicy, type LlmIntent, llmNoGrantReason } from "./llm"
import { railwayDefaultPolicy, type RailwayIntent, railwayNoGrantReason } from "./railway"
import { slackDefaultPolicy, type SlackIntent, slackNoGrantReason } from "./slack"

const hmac = "0".repeat(64)

describe("#221: ruleDraftsWith blocks permanent rules for grantCap: none actions regardless of defaultMode", () => {
  it("blocks stop-asking for AWS deny-default / none-cap actions moved to ask by policy", () => {
    const policy: AwsPolicy = {
      ...awsDefaultPolicy,
      rules: [...awsDefaultPolicy.rules, { action: "ssm.run", mode: "ask" }],
    }
    const intent: AwsIntent = {
      version: 3,
      agentId: "laptop",
      credential: { id: "aws-main", account: "111122223333" },
      request: {
        method: "POST",
        url: "https://ssm.us-east-1.amazonaws.com/",
        sentUrl: "https://ssm.us-east-1.amazonaws.com/",
        bodyHmac: hmac,
        bodyTruncated: false,
        operation: "SendCommand",
        signing: { service: "ssm", region: "us-east-1", service_model: "ssm" },
      },
      actions: [
        {
          action: "ssm.run",
          mode: "ask",
          targets: { instance: { name: "i-1234567890abcdef0", region: "us-east-1" } },
          facts: {},
        },
      ],
      facts: [],
      agentText: [],
      documents: [],
    }
    assert.deepStrictEqual(awsStopAskingDrafts(policy, intent), [])
  })

  it("blocks stop-asking for GCP deny-default / none-cap actions moved to ask by policy", () => {
    const policy: GcpPolicy = {
      ...gcpDefaultPolicy,
      rules: [...gcpDefaultPolicy.rules, { action: "project.delete", mode: "ask" }],
    }
    const intent: GcpIntent = {
      version: 3,
      agentId: "laptop",
      credential: { id: "gcp-main" },
      request: {
        method: "DELETE",
        url: "https://cloudresourcemanager.googleapis.com/v3/projects/demo-proj",
        sentUrl: "https://cloudresourcemanager.googleapis.com/v3/projects/demo-proj",
        bodyHmac: hmac,
        bodyTruncated: false,
        methodId: "cloudresourcemanager.projects.delete",
        document: "cloudresourcemanager.v3",
      },
      actions: [
        {
          action: "project.delete",
          mode: "ask",
          method: "cloudresourcemanager.projects.delete",
          targets: { project: "demo-proj" },
          resource: "projects/demo-proj",
          unknown: [],
        },
      ],
      facts: [],
      agentText: [],
    }
    assert.deepStrictEqual(gcpStopAskingDrafts(policy, intent), [])
  })

  it("blocks stop-asking for Azure deny-default / none-cap actions moved to ask by policy", () => {
    const policy: AzurePolicy = {
      ...azureDefaultPolicy,
      rules: [...azureDefaultPolicy.rules, { action: "secret.purge", mode: "ask" }],
    }
    const intent: AzureIntent = {
      version: 3,
      agentId: "laptop",
      credential: { id: "azure-main" },
      request: {
        method: "DELETE",
        url: "https://my-vault.vault.azure.net/deletedsecrets/db-pass?api-version=7.4",
        sentUrl: "https://my-vault.vault.azure.net/deletedsecrets/db-pass?api-version=7.4",
        bodyHmac: hmac,
        bodyTruncated: false,
      },
      actions: [
        {
          action: "secret.purge",
          mode: "ask",
          rbacOperation: "Microsoft.KeyVault/vaults/deletedSecrets/purge/action",
          targets: { vault: "my-vault" },
          resource: "db-pass",
          unknown: [],
        },
      ],
      facts: [],
      agentText: [],
    }
    assert.deepStrictEqual(azureStopAskingDrafts(policy, intent), [])
  })

  it("blocks stop-asking when policy grantCaps overrides an action's cap to none", () => {
    const policy: AwsPolicy = {
      ...awsDefaultPolicy,
      grantCaps: [...awsDefaultPolicy.grantCaps, { action: "object.delete", cap: "none" }],
    }
    const intent: AwsIntent = {
      version: 3,
      agentId: "laptop",
      credential: { id: "aws-main", account: "111122223333" },
      request: {
        method: "DELETE",
        url: "https://s3.us-east-1.amazonaws.com/my-bucket/key.txt",
        sentUrl: "https://s3.us-east-1.amazonaws.com/my-bucket/key.txt",
        bodyHmac: hmac,
        bodyTruncated: false,
        operation: "DeleteObject",
        signing: { service: "s3", region: "us-east-1", service_model: "s3" },
      },
      actions: [
        {
          action: "object.delete",
          mode: "ask",
          targets: { bucket: { name: "my-bucket", region: "us-east-1", account: "111122223333" } },
          facts: {},
        },
      ],
      facts: [],
      agentText: [],
      documents: [],
    }
    assert.isAbove(awsStopAskingDrafts(awsDefaultPolicy, intent).length, 0)
    assert.deepStrictEqual(awsStopAskingDrafts(policy, intent), [])
  })
})

describe("#221: multi-action ask intents return an explicit noGrantReason across gates", () => {
  const expected = "the request needs approval for 2 actions, and a grant covers one"

  it("Cloudflare returns multi-action noGrantReason", () => {
    const intent: CloudflareIntent = {
      version: 3,
      agentId: "laptop",
      credential: { id: "cf-main" },
      request: {
        method: "POST",
        url: "https://api.cloudflare.com/client/v4/zones/z1/dns_records/batch",
        sentUrl: "https://api.cloudflare.com/client/v4/zones/z1/dns_records/batch",
        bodyHmac: hmac,
        bodyTruncated: false,
        operationId: "dns-records-for-a-zone-batch-dns-records",
      },
      actions: [
        { action: "dns.record_write", operationId: "dns-records-for-a-zone-batch-dns-records", mode: "ask", zone: "example.com", zoneId: "z1", unknown: [] },
        { action: "dns.record_delete", operationId: "dns-records-for-a-zone-batch-dns-records", mode: "ask", zone: "example.com", zoneId: "z1", unknown: [] },
      ],
      facts: [],
      agentText: [],
    }
    assert.strictEqual(cloudflareNoGrantReason(cloudflareDefaultPolicy, intent), expected)
  })

  it("AWS returns multi-action noGrantReason", () => {
    const intent: AwsIntent = {
      version: 3,
      agentId: "laptop",
      credential: { id: "aws-main", account: "111122223333" },
      request: {
        method: "POST",
        url: "https://s3.us-east-1.amazonaws.com/my-bucket?delete",
        sentUrl: "https://s3.us-east-1.amazonaws.com/my-bucket?delete",
        bodyHmac: hmac,
        bodyTruncated: false,
        operation: "DeleteObjects",
        signing: { service: "s3", region: "us-east-1", service_model: "s3" },
      },
      actions: [
        { action: "object.delete", mode: "ask", targets: { bucket: { name: "my-bucket", region: "us-east-1" } }, facts: {} },
        { action: "object.delete", mode: "ask", targets: { bucket: { name: "my-bucket", region: "us-east-1" } }, facts: {} },
      ],
      facts: [],
      agentText: [],
      documents: [],
    }
    assert.strictEqual(awsNoGrantReason(awsDefaultPolicy, intent), expected)
  })

  it("GCP returns multi-action noGrantReason", () => {
    const intent: GcpIntent = {
      version: 3,
      agentId: "laptop",
      credential: { id: "gcp-main" },
      request: {
        method: "POST",
        url: "https://storage.googleapis.com/storage/v1/b/src/o/a/copyTo/b/dst/o/b",
        sentUrl: "https://storage.googleapis.com/storage/v1/b/src/o/a/copyTo/b/dst/o/b",
        bodyHmac: hmac,
        bodyTruncated: false,
        methodId: "storage.objects.copy",
        document: "storage.v1",
      },
      actions: [
        { action: "object.read", mode: "ask", method: "storage.objects.copy", targets: { bucket: "src" }, resource: "a", unknown: [] },
        { action: "object.write", mode: "ask", method: "storage.objects.copy", targets: { bucket: "dst" }, resource: "b", unknown: [] },
      ],
      facts: [],
      agentText: [],
    }
    assert.strictEqual(gcpNoGrantReason(gcpDefaultPolicy, intent), expected)
  })

  it("Azure returns multi-action noGrantReason", () => {
    const intent: AzureIntent = {
      version: 3,
      agentId: "laptop",
      credential: { id: "azure-main" },
      request: {
        method: "PUT",
        url: "https://management.azure.com/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Storage/storageAccounts/sa1?api-version=2023-01-01",
        sentUrl: "https://management.azure.com/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Storage/storageAccounts/sa1?api-version=2023-01-01",
        bodyHmac: hmac,
        bodyTruncated: false,
      },
      actions: [
        { action: "resource.write", mode: "ask", rbacOperation: "Microsoft.Storage/storageAccounts/write", targets: { subscription: "sub1", resourceGroup: "rg1" }, resource: "sa1", unknown: [] },
        { action: "network.expose", mode: "ask", rbacOperation: "Microsoft.Storage/storageAccounts/write", targets: { subscription: "sub1", resourceGroup: "rg1" }, resource: "sa1", unknown: [] },
      ],
      facts: [],
      agentText: [],
    }
    assert.strictEqual(azureNoGrantReason(azureDefaultPolicy, intent), expected)
  })

  it("Railway returns multi-action noGrantReason", () => {
    const intent: RailwayIntent = {
      version: 3,
      agentId: "laptop",
      credential: { id: "rw-main" },
      request: {
        method: "POST",
        url: "https://backboard.railway.com/graphql/v2",
        sentUrl: "https://backboard.railway.com/graphql/v2",
        bodyHmac: hmac,
        bodyTruncated: false,
      },
      actions: [
        { action: "service.create", mode: "ask", field: "serviceCreate", project: "p1", unknown: [] },
        { action: "service.deploy", mode: "ask", field: "serviceInstanceDeploy", project: "p1", unknown: [] },
      ],
      facts: [],
      agentText: [],
    }
    assert.strictEqual(railwayNoGrantReason(railwayDefaultPolicy, intent), expected)
  })

  it("LLM returns multi-action noGrantReason", () => {
    const intent: LlmIntent = {
      version: 3,
      agentId: "laptop",
      credential: { id: "llm-main" },
      request: {
        method: "POST",
        url: "https://api.openai.com/v1/responses",
        sentUrl: "https://api.openai.com/v1/responses",
        bodyHmac: hmac,
        bodyTruncated: false,
        operationId: "openai:responses.create",
        provider: "openai",
      },
      actions: [
        { action: "llm.invoke", mode: "ask", operationId: "openai:responses.create", provider: "openai", model: "gpt-4.1", unknown: [] },
        { action: "llm.tool_invoke", mode: "ask", operationId: "openai:responses.create", provider: "openai", model: "gpt-4.1", unknown: [] },
      ],
      facts: [],
      agentText: [],
    }
    assert.strictEqual(llmNoGrantReason(llmDefaultPolicy, intent), expected)
  })

  it("Fly returns multi-action noGrantReason", () => {
    const intent: FlyIntent = {
      version: 3,
      agentId: "laptop",
      credential: { id: "fly-main" },
      request: {
        method: "POST",
        url: "https://api.fly.io/graphql",
        sentUrl: "https://api.fly.io/graphql",
        bodyHmac: hmac,
        bodyTruncated: false,
        operationId: "graphql:setSecrets",
      },
      actions: [
        { action: "secret.write", operationId: "graphql:setSecrets", mode: "ask", app: "demo-app", unknown: [] },
        { action: "app.write", operationId: "graphql:allocateIpAddress", mode: "ask", app: "demo-app", unknown: [] },
      ],
      facts: [],
      agentText: [],
    }
    assert.strictEqual(flyNoGrantReason(flyDefaultPolicy, intent), expected)
  })

  it("Slack returns multi-action noGrantReason", () => {
    const intent: SlackIntent = {
      version: 3,
      agentId: "laptop",
      credential: { id: "slack-main" },
      request: {
        method: "POST",
        url: "https://slack.com/api/files.completeUploadExternal",
        sentUrl: "https://slack.com/api/files.completeUploadExternal",
        bodyHmac: hmac,
        bodyTruncated: false,
      },
      actions: [
        {
          action: "message.post",
          mode: "ask",
          targets: { token: "bot", method: "files.completeUploadExternal", conversation: "C01", audience: "private" },
        },
        {
          action: "message.post",
          mode: "ask",
          targets: { token: "bot", method: "files.completeUploadExternal", conversation: "C02", audience: "private" },
        },
      ],
      facts: [],
      agentText: [],
    }
    assert.strictEqual(slackNoGrantReason(slackDefaultPolicy, intent), expected)
  })
})
