/**
 * Fact-to-grant mutation-sensitivity contract suite.
 *
 * Across grantable actions with structured risk or routing fields (Polar
 * `refund.create` / `order.charge` / `subscription.change`, Cloudflare, AWS,
 * GCP, Azure, GitHub, Fly, Railway, Hetzner, Slack, and the generic gate), this suite mints a
 * grant from a baseline action, mutates each structured boolean/identifier
 * field surfaced for that action, and asserts `grantCovers(grant, mutated)`
 * is `false` unless the `(gate, action, field)` tuple is listed in
 * `NON_GRANT_SCOPED_FACTS` with a one-line security justification.
 */
import { assert, describe, it } from "@effect/vitest"
import type { AwsClassifiedAction } from "./aws/classify"
import { awsGrantCovers, awsGrantScopeOf, type AwsGrant } from "./aws/grant"
import { awsDefaultPolicy, type AwsCallAction } from "./aws/policy"
import type { AzureAction } from "./azure/classify"
import { azureGrantCovers, azureGrantScopeOf, type AzureGrant } from "./azure/grant"
import { azureDefaultPolicy } from "./azure/policy"
import { cloudflareGrantCovers, cloudflareGrantScopeOf, type CloudflareGrant } from "./cloudflare/grant"
import type { CloudflareCallAction } from "./cloudflare/lookup"
import { cloudflareDefaultPolicy } from "./cloudflare/policy"
import { flyGrantCovers, flyGrantScopeOf, type FlyGrant } from "./fly/grant"
import type { FlyCallAction } from "./fly/lookup"
import { flyDefaultPolicy } from "./fly/policy"
import type { GcpAction } from "./gcp/classify"
import { gcpGrantCovers, gcpGrantScopeOf, type GcpGrant } from "./gcp/grant"
import { gcpDefaultPolicy } from "./gcp/policy"
import type { ClassifiedAction } from "./github/classified-action"
import { grantCovers, grantScopeOf, type Grant } from "./github/grant"
import { defaultPolicy as githubDefaultPolicy } from "./github/policy"
import type { HetznerCallAction } from "./hetzner/classify"
import { hetznerGrantCovers, hetznerGrantScopeOf, type HetznerGrant } from "./hetzner/grant"
import { hetznerDefaultPolicy } from "./hetzner/policy"
import type { PolarCallAction } from "./polar/classify"
import { polarGrantCovers, polarGrantScopeOf, type PolarGrant } from "./polar/grant"
import { polarDefaultPolicy } from "./polar/policy"
import { railwayGrantCovers, railwayGrantScopeOf, type RailwayGrant } from "./railway/grant"
import type { RailwayCallAction } from "./railway/lookup"
import { railwayDefaultPolicy } from "./railway/policy"
import type { SlackCallAction } from "./slack/classify"
import { routeGrantCovers, routeGrantScopeOf, type RouteGrant } from "./route/grant"
import { routeDefaultPolicy, type RouteClassifiedAction } from "./route/index"
import { slackGrantCovers, slackGrantScopeOf, type SlackGrant } from "./slack/grant"
import { slackDefaultPolicy } from "./slack/policy"

const agentId = "parity-agent"
const now = 1_800_000_000_000
const limit = { minutes: 15, uses: 5 }

/**
 * Audited exceptions where mutating a surfaced field intentionally does not
 * invalidate an existing grant. Each entry must carry a concise justification.
 */
const NON_GRANT_SCOPED_FACTS: Readonly<Record<string, string>> = {
  "polar:refund.create:amount-lower": "A refund grant caps the maximum per request, so a lower amount stays within the approved spend bound.",
  "polar:refund.create:status": "Order status is checked at approval re-check rather than pinned across separate refunds within a grant.",
  "polar:refund.create:refunded": "Already-refunded total changes naturally as the grant itself spends uses.",
  "hetzner:server.delete:status": "Server runtime status is display context; the grant binds the exact server name.",
}

const isExempt = (gate: string, action: string, field: string): boolean =>
  Object.hasOwn(NON_GRANT_SCOPED_FACTS, `${gate}:${action}:${field}`)

interface FieldMutation<A> {
  readonly field: string
  readonly mutate: (base: A) => A
  readonly expectCovered?: boolean
}

interface ParityCase<A> {
  readonly gate: string
  readonly actionName: string
  readonly baseline: A
  readonly covers: (action: A) => boolean
  readonly mutations: ReadonlyArray<FieldMutation<A>>
}

const verifyCase = <A>(c: ParityCase<A>): void => {
  assert.isTrue(c.covers(c.baseline), `${c.gate}:${c.actionName} grant must cover its own baseline`)
  for (const m of c.mutations) {
    const mutated = m.mutate(c.baseline)
    const covered = c.covers(mutated)
    const exempt = isExempt(c.gate, c.actionName, m.field)
    if (m.expectCovered === true) {
      assert.isTrue(exempt, `${c.gate}:${c.actionName}:${m.field} expects coverage so it must be listed in NON_GRANT_SCOPED_FACTS`)
      assert.isTrue(covered, `${c.gate}:${c.actionName}:${m.field} should remain covered`)
    } else {
      assert.isFalse(exempt, `${c.gate}:${c.actionName}:${m.field} is listed in NON_GRANT_SCOPED_FACTS but must fail closed`)
      assert.isFalse(covered, `${c.gate}:${c.actionName}:${m.field} mutation bypassed grant scope check`)
    }
  }
}

const polarRefundBase: PolarCallAction = {
  action: "refund.create",
  targets: {
    credential: "polar-cred1",
    route: "POST /v1/refunds",
    order: "00000000-0000-4000-8000-000000000001",
    customer: "00000000-0000-4000-8000-000000000005",
    product: "00000000-0000-4000-8000-000000000006",
    currency: "usd",
    amount: 1250,
    revokeBenefits: false,
    status: "paid",
    refunded: 0,
  },
  unresolved: [],
}

const polarChargeBase: PolarCallAction = {
  action: "order.charge",
  targets: {
    credential: "polar-cred1",
    route: "POST /v1/orders/{id}/finalize",
    order: "00000000-0000-4000-8000-000000000003",
    customer: "00000000-0000-4000-8000-000000000005",
    currency: "usd",
    amount: 6000,
    status: "draft",
    refunded: 0,
  },
  unresolved: [],
}

const polarChangeBase: PolarCallAction = {
  action: "subscription.change",
  targets: {
    credential: "polar-cred1",
    route: "PATCH /v1/subscriptions/{id}",
    item: "00000000-0000-4000-8000-000000000004",
    customer: "00000000-0000-4000-8000-000000000005",
    product: "00000000-0000-4000-8000-000000000006",
    change: '{"seats":5}',
    status: "active",
  },
  unresolved: [],
}

const cloudflareBase: CloudflareCallAction = {
  action: "dns.record_write",
  operationId: "dns-records-for-a-zone-update-dns-record",
  account: "acc_1",
  zoneId: "zone_1",
  zone: "example.com",
  resource: "record/rec_1",
  unknown: [],
  unresolved: [],
  lookups: [],
}

const awsClassified: AwsClassifiedAction = {
  action: "object.put",
  targets: {
    bucket: { name: "prod-bucket", account: { _tag: "Named", id: "111122223333" }, region: "us-east-1", where: "bucket" },
    key: { name: "logs/a.txt", account: { _tag: "Named", id: "111122223333" }, region: "us-east-1", where: "key" },
  },
  facts: { createsOnly: true },
  unresolved: [],
}

const awsBase: AwsCallAction = {
  ...awsClassified,
  call: {
    serviceModel: "s3",
    operation: "PutObject",
    region: "us-east-1",
    credentialAccount: "111122223333",
    credentialKey: { id: "aws-cred1", stamp: "a".repeat(32) },
  },
}

const gcpBase: GcpAction = {
  action: "vertex.invoke",
  api: "aiplatform",
  document: "aiplatform.v1",
  method: "aiplatform.projects.locations.endpoints.generateContent",
  targets: { project: "proj-1", location: "us-central1", model: "gemini-2.5-flash" },
  resource: "projects/proj-1/locations/us-central1/publishers/google/models/gemini-2.5-flash",
  unknown: [],
  unresolved: [],
}

const azureBase: AzureAction = {
  action: "resource.write",
  rbacOperation: "Microsoft.Compute/virtualMachines/write",
  resource: "providers/microsoft.compute/virtualmachines/vm-1",
  targets: { subscription: "sub-1", resourceGroup: "rg-1" },
  unknown: [],
  unresolved: [],
}

const githubBase: ClassifiedAction = {
  action: "issue.create",
  targets: { repo: "acme/app" },
  unresolved: [],
}

const flyBase: FlyCallAction = {
  action: "machine.write",
  operationId: "Machines_update",
  org: "acme",
  app: "web",
  resource: "machine/m_1",
  unknown: [],
  unresolved: [],
  lookups: [],
}

const railwayBase: RailwayCallAction = {
  action: "variable.write",
  field: "Mutation.variableUpsert",
  workspace: "ws_1",
  project: "proj_1",
  environment: "env_1",
  service: "svc_1",
  resource: "variable/FOO",
  unknown: [],
  unresolved: [],
  lookups: [],
}

const hetznerBase: HetznerCallAction = {
  action: "server.delete",
  targets: { server: "web-1" },
  server: "web-1",
  serverId: "42",
  serverInfo: { id: "42", name: "web-1", status: "running", addresses: [], isSelf: false },
  unresolved: [],
}

const slackBase: SlackCallAction = {
  action: "message.post",
  targets: {
    method: "chat.postMessage",
    workspace: "T0EXAMPLE",
    conversation: "C0RELEASE1",
    audience: "public",
    thread: "1700000000.000100",
    broadcast: false,
  },
  unresolved: [],
}

describe("grant-fact mutation sensitivity suite", () => {
  it("polar:refund.create binds revokeBenefits, amount, currency, customer, and credential", () => {
    const scope = polarGrantScopeOf({ agentId, action: polarRefundBase, width: "customer", limit })
    assert.isDefined(scope)
    if (scope === undefined) return
    const grant: PolarGrant = { id: "g1", scope, createdAt: now - 1000, used: 0 }
    verifyCase({
      gate: "polar",
      actionName: "refund.create",
      baseline: polarRefundBase,
      covers: (action) => polarGrantCovers(polarDefaultPolicy, grant, { agentId, action, now }),
      mutations: [
        { field: "revokeBenefits", mutate: (a) => ({ ...a, targets: { ...a.targets, revokeBenefits: true } }) },
        { field: "amount-higher", mutate: (a) => ({ ...a, targets: { ...a.targets, amount: 1251 } }) },
        { field: "amount-lower", mutate: (a) => ({ ...a, targets: { ...a.targets, amount: 500 } }), expectCovered: true },
        { field: "currency", mutate: (a) => ({ ...a, targets: { ...a.targets, currency: "eur" } }) },
        { field: "customer", mutate: (a) => ({ ...a, targets: { ...a.targets, customer: "00000000-0000-4000-8000-000000000099" } }) },
        { field: "credential", mutate: (a) => ({ ...a, targets: { ...a.targets, credential: "polar-other" } }) },
        { field: "status", mutate: (a) => ({ ...a, targets: { ...a.targets, status: "partially_refunded" } }), expectCovered: true },
        { field: "refunded", mutate: (a) => ({ ...a, targets: { ...a.targets, refunded: 500 } }), expectCovered: true },
      ],
    })
  })

  it("polar:order.charge binds paymentMethodId, amount, currency, customer, and credential", () => {
    const scope = polarGrantScopeOf({ agentId, action: polarChargeBase, width: "customer", limit })
    assert.isDefined(scope)
    if (scope === undefined) return
    const grant: PolarGrant = { id: "g2", scope, createdAt: now - 1000, used: 0 }
    verifyCase({
      gate: "polar",
      actionName: "order.charge",
      baseline: polarChargeBase,
      covers: (action) => polarGrantCovers(polarDefaultPolicy, grant, { agentId, action, now }),
      mutations: [
        {
          field: "paymentMethodId",
          mutate: (a) => ({ ...a, targets: { ...a.targets, paymentMethodId: "00000000-0000-4000-8000-000000000011" } }),
        },
        { field: "amount-higher", mutate: (a) => ({ ...a, targets: { ...a.targets, amount: 6001 } }) },
        { field: "currency", mutate: (a) => ({ ...a, targets: { ...a.targets, currency: "eur" } }) },
        { field: "customer", mutate: (a) => ({ ...a, targets: { ...a.targets, customer: "00000000-0000-4000-8000-000000000099" } }) },
        { field: "credential", mutate: (a) => ({ ...a, targets: { ...a.targets, credential: "polar-other" } }) },
      ],
    })
  })

  it("polar:subscription.change binds change, product, and credential", () => {
    const scope = polarGrantScopeOf({ agentId, action: polarChangeBase, width: "product", limit })
    assert.isDefined(scope)
    if (scope === undefined) return
    const grant: PolarGrant = { id: "g3", scope, createdAt: now - 1000, used: 0 }
    verifyCase({
      gate: "polar",
      actionName: "subscription.change",
      baseline: polarChangeBase,
      covers: (action) => polarGrantCovers(polarDefaultPolicy, grant, { agentId, action, now }),
      mutations: [
        { field: "change", mutate: (a) => ({ ...a, targets: { ...a.targets, change: '{"seats":50}' } }) },
        { field: "product", mutate: (a) => ({ ...a, targets: { ...a.targets, product: "00000000-0000-4000-8000-000000000099" } }) },
        { field: "credential", mutate: (a) => ({ ...a, targets: { ...a.targets, credential: "polar-other" } }) },
      ],
    })
  })

  it("cloudflare:dns.record_write binds account, zone, resource, and operationId", () => {
    const scope = cloudflareGrantScopeOf({ agentId, action: cloudflareBase, width: "exact", limit })
    assert.isDefined(scope)
    if (scope === undefined) return
    const grant: CloudflareGrant = { id: "g4", scope, createdAt: now - 1000, used: 0 }
    verifyCase({
      gate: "cloudflare",
      actionName: "dns.record_write",
      baseline: cloudflareBase,
      covers: (action) => cloudflareGrantCovers(cloudflareDefaultPolicy, grant, { agentId, action, now }),
      mutations: [
        { field: "account", mutate: (a) => ({ ...a, account: "acc_2" }) },
        { field: "zone", mutate: (a) => ({ ...a, zone: "other.example" }) },
        { field: "resource", mutate: (a) => ({ ...a, resource: "record/rec_2" }) },
        { field: "operationId", mutate: (a) => ({ ...a, operationId: "dns-records-for-a-zone-delete-dns-record" }) },
      ],
    })
  })

  it("aws:object.put binds bucket, key, region, credentialKey, and facts.createsOnly", () => {
    const scope = awsGrantScopeOf({ agentId, action: awsBase, width: "exact", limit })
    assert.isDefined(scope)
    if (scope === undefined) return
    const grant: AwsGrant = { id: "g5", scope, createdAt: now - 1000, used: 0 }
    verifyCase({
      gate: "aws",
      actionName: "object.put",
      baseline: awsBase,
      covers: (action) => awsGrantCovers(awsDefaultPolicy, grant, { agentId, action, now }),
      mutations: [
        {
          field: "bucket",
          mutate: (a) => ({
            ...a,
            targets: { ...a.targets, bucket: { name: "other-bucket", account: { _tag: "Named" as const, id: "111122223333" }, region: "us-east-1", where: "bucket" } },
          }),
        },
        {
          field: "key",
          mutate: (a) => ({
            ...a,
            targets: { ...a.targets, key: { name: "logs/b.txt", account: { _tag: "Named" as const, id: "111122223333" }, region: "us-east-1", where: "key" } },
          }),
        },
        {
          field: "region",
          mutate: (a) => ({
            ...a,
            call: { ...a.call, region: "eu-west-1" },
            targets: {
              ...a.targets,
              bucket: { name: "prod-bucket", account: { _tag: "Named" as const, id: "111122223333" }, region: "eu-west-1", where: "bucket" },
              key: { name: "logs/a.txt", account: { _tag: "Named" as const, id: "111122223333" }, region: "eu-west-1", where: "key" },
            },
          }),
        },
        { field: "credentialKey", mutate: (a) => ({ ...a, call: { ...a.call, credentialKey: { id: "aws-other", stamp: "a".repeat(32) } } }) },
        { field: "facts.createsOnly", mutate: (a) => ({ ...a, facts: { ...a.facts, createsOnly: false } }) },
        { field: "operation-non-upload", mutate: (a) => ({ ...a, call: { ...a.call, operation: "PutObjectTagging" } }) },
      ],
    })
  })

  it("aws:ec2.instance_write binds targets, region, credentialKey, and facts.settings", () => {
    const ec2Base: AwsCallAction = {
      action: "ec2.instance_write",
      targets: {
        image: { name: "ami-1", account: { _tag: "Credential" }, region: "us-east-1", where: "ImageId" },
        subnet: { name: "subnet-1", account: { _tag: "Credential" }, region: "us-east-1", where: "SubnetId" },
      },
      facts: {
        settings: ['region=us-east-1', 'ImageId="ami-1"', 'InstanceType="t3.micro"', "MaxCount=1", "MinCount=1", 'SubnetId="subnet-1"'],
      },
      unresolved: [],
      call: {
        serviceModel: "ec2",
        operation: "RunInstances",
        region: "us-east-1",
        credentialAccount: "111122223333",
        credentialKey: { id: "aws-cred1", stamp: "a".repeat(32) },
      },
    }
    const scope = awsGrantScopeOf({ agentId, action: ec2Base, width: "exact", limit })
    assert.isDefined(scope)
    if (scope === undefined) return
    const grant: AwsGrant = { id: "g5b", scope, createdAt: now - 1000, used: 0 }
    verifyCase({
      gate: "aws",
      actionName: "ec2.instance_write",
      baseline: ec2Base,
      covers: (action) => awsGrantCovers(awsDefaultPolicy, grant, { agentId, action, now }),
      mutations: [
        {
          field: "settings-instance-type",
          mutate: (a) => ({
            ...a,
            facts: {
              ...a.facts,
              settings: ['region=us-east-1', 'ImageId="ami-1"', 'InstanceType="p5.48xlarge"', "MaxCount=1", "MinCount=1", 'SubnetId="subnet-1"'],
            },
          }),
        },
        {
          field: "settings-absent",
          mutate: (a) => ({ ...a, facts: {} }),
        },
        {
          field: "region",
          mutate: (a) => ({
            ...a,
            call: { ...a.call, region: "eu-west-1" },
            targets: {
              image: { name: "ami-1", account: { _tag: "Credential" as const }, region: "eu-west-1", where: "ImageId" },
              subnet: { name: "subnet-1", account: { _tag: "Credential" as const }, region: "eu-west-1", where: "SubnetId" },
            },
            facts: {
              ...a.facts,
              settings: ['region=eu-west-1', 'ImageId="ami-1"', 'InstanceType="t3.micro"', "MaxCount=1", "MinCount=1", 'SubnetId="subnet-1"'],
            },
          }),
        },
        { field: "credentialKey", mutate: (a) => ({ ...a, call: { ...a.call, credentialKey: { id: "aws-other", stamp: "a".repeat(32) } } }) },
      ],
    })
  })

  it("gcp:vertex.invoke binds project, location, model, resource, and method", () => {
    const scope = gcpGrantScopeOf({ agentId, action: gcpBase, width: "exact", limit })
    assert.isDefined(scope)
    if (scope === undefined) return
    const grant: GcpGrant = { id: "g6", scope, createdAt: now - 1000, used: 0 }
    verifyCase({
      gate: "gcp",
      actionName: "vertex.invoke",
      baseline: gcpBase,
      covers: (action) => gcpGrantCovers(gcpDefaultPolicy, grant, { agentId, action, now }),
      mutations: [
        { field: "project", mutate: (a) => ({ ...a, targets: { ...a.targets, project: "proj-2" } }) },
        { field: "location", mutate: (a) => ({ ...a, targets: { ...a.targets, location: "europe-west1" } }) },
        { field: "model", mutate: (a) => ({ ...a, targets: { ...a.targets, model: "gemini-2.5-pro" } }) },
        { field: "resource", mutate: (a) => ({ ...a, resource: "projects/proj-1/locations/us-central1/publishers/google/models/other" }) },
        { field: "method", mutate: (a) => ({ ...a, method: "aiplatform.projects.locations.endpoints.streamGenerateContent" }) },
      ],
    })
  })

  it("azure:resource.write binds subscription, resourceGroup, resource, and rbacOperation", () => {
    const scope = azureGrantScopeOf({ agentId, action: azureBase, width: "exact", limit })
    assert.isDefined(scope)
    if (scope === undefined) return
    const grant: AzureGrant = { id: "g7", scope, createdAt: now - 1000, used: 0 }
    verifyCase({
      gate: "azure",
      actionName: "resource.write",
      baseline: azureBase,
      covers: (action) => azureGrantCovers(azureDefaultPolicy, grant, { agentId, action, now }),
      mutations: [
        { field: "subscription", mutate: (a) => ({ ...a, targets: { ...a.targets, subscription: "sub-2" } }) },
        { field: "resourceGroup", mutate: (a) => ({ ...a, targets: { ...a.targets, resourceGroup: "rg-2" } }) },
        { field: "resource", mutate: (a) => ({ ...a, resource: "providers/microsoft.compute/virtualmachines/vm-2" }) },
        { field: "rbacOperation", mutate: (a) => ({ ...a, rbacOperation: "Microsoft.Compute/virtualMachines/delete" }) },
      ],
    })
  })

  it("github:issue.create binds repo", () => {
    const scope = grantScopeOf({ agentId, action: githubBase, width: "wholeRepo", limit })
    assert.isDefined(scope)
    if (scope === undefined) return
    const grant: Grant = { id: "g8", scope, createdAt: now - 1000, used: 0 }
    const policy = githubDefaultPolicy(["acme"])
    verifyCase({
      gate: "github",
      actionName: "issue.create",
      baseline: githubBase,
      covers: (action) => grantCovers(policy, grant, { agentId, action, now }),
      mutations: [{ field: "repo", mutate: (a) => ({ ...a, targets: { ...a.targets, repo: "other/repo" } }) }],
    })
  })

  it("fly:machine.write binds org, app, resource, and operationId", () => {
    const scope = flyGrantScopeOf({ agentId, action: flyBase, width: "exact", limit })
    assert.isDefined(scope)
    if (scope === undefined) return
    const grant: FlyGrant = { id: "g9", scope, createdAt: now - 1000, used: 0 }
    verifyCase({
      gate: "fly",
      actionName: "machine.write",
      baseline: flyBase,
      covers: (action) => flyGrantCovers(flyDefaultPolicy, grant, { agentId, action, now }),
      mutations: [
        { field: "org", mutate: (a) => ({ ...a, org: "other-org" }) },
        { field: "app", mutate: (a) => ({ ...a, app: "other-app" }) },
        { field: "resource", mutate: (a) => ({ ...a, resource: "machine/m_2" }) },
        { field: "operationId", mutate: (a) => ({ ...a, operationId: "Machines_destroy" }) },
      ],
    })
  })

  it("railway:variable.write binds workspace, project, environment, service, resource, and field", () => {
    const scope = railwayGrantScopeOf({ agentId, action: railwayBase, width: "exact", limit })
    assert.isDefined(scope)
    if (scope === undefined) return
    const grant: RailwayGrant = { id: "g10", scope, createdAt: now - 1000, used: 0 }
    verifyCase({
      gate: "railway",
      actionName: "variable.write",
      baseline: railwayBase,
      covers: (action) => railwayGrantCovers(railwayDefaultPolicy, grant, { agentId, action, now }),
      mutations: [
        { field: "workspace", mutate: (a) => ({ ...a, workspace: "ws_2" }) },
        { field: "project", mutate: (a) => ({ ...a, project: "proj_2" }) },
        { field: "environment", mutate: (a) => ({ ...a, environment: "env_2" }) },
        { field: "service", mutate: (a) => ({ ...a, service: "svc_2" }) },
        { field: "resource", mutate: (a) => ({ ...a, resource: "variable/BAR" }) },
        { field: "field", mutate: (a) => ({ ...a, field: "Mutation.variableDelete" }) },
      ],
    })
  })

  it("hetzner:server.delete binds server name", () => {
    const scope = hetznerGrantScopeOf({ agentId, action: hetznerBase, width: "server", limit, bodyHmac: undefined })
    assert.isDefined(scope)
    if (scope === undefined) return
    const grant: HetznerGrant = { id: "g11", scope, createdAt: now - 1000, used: 0 }
    verifyCase({
      gate: "hetzner",
      actionName: "server.delete",
      baseline: hetznerBase,
      covers: (action) => hetznerGrantCovers(hetznerDefaultPolicy, grant, { agentId, action, now }),
      mutations: [
        { field: "server", mutate: (a) => ({ ...a, server: "web-2", targets: { ...a.targets, server: "web-2" } }) },
        {
          field: "status",
          mutate: (a) => ({
            ...a,
            serverInfo: { id: "42", name: "web-1", status: "off", addresses: [], isSelf: false },
          }),
          expectCovered: true,
        },
      ],
    })
  })

  it("slack:message.post binds workspace, conversation, audience, thread, and broadcast", () => {
    const scope = slackGrantScopeOf({ agentId, action: slackBase, width: "thread", limit })
    assert.isDefined(scope)
    if (scope === undefined) return
    const grant: SlackGrant = { id: "g12", scope, createdAt: now - 1000, used: 0 }
    verifyCase({
      gate: "slack",
      actionName: "message.post",
      baseline: slackBase,
      covers: (action) => slackGrantCovers(slackDefaultPolicy, grant, { agentId, action, now }),
      mutations: [
        { field: "workspace", mutate: (a) => ({ ...a, targets: { ...a.targets, workspace: "T0OTHER" } }) },
        { field: "conversation", mutate: (a) => ({ ...a, targets: { ...a.targets, conversation: "C0OTHER123" } }) },
        { field: "audience", mutate: (a) => ({ ...a, targets: { ...a.targets, audience: "external" as const } }) },
        { field: "thread", mutate: (a) => ({ ...a, targets: { ...a.targets, thread: "1700000000.999999" } }) },
        { field: "broadcast", mutate: (a) => ({ ...a, targets: { ...a.targets, broadcast: true } }) },
      ],
    })
  })

  it("route:route.call binds method, host, path, credential, rule, query, headers and body", () => {
    const base: RouteClassifiedAction = {
      action: "route.call",
      targets: { host: "api.example.com", method: "DELETE", path: "/v2/instances/i-1", resource: "v2/instances/i-1", credential: "example-key", rule: "DELETE api.example.com/v2/instances/*", kind: "generic", body: false },
      unresolved: [],
    }
    const scope = routeGrantScopeOf({ agentId, action: base, width: "rulePattern", limit, bodyHmac: undefined })
    assert.isDefined(scope)
    if (scope === undefined) return
    const grant: RouteGrant = { id: "g13", scope, createdAt: now - 1000, used: 0 }
    const having = (targets: Partial<RouteClassifiedAction["targets"]>) => (a: RouteClassifiedAction) => ({ ...a, targets: { ...a.targets, ...targets } })
    verifyCase({
      gate: "route",
      actionName: "route.call",
      baseline: base,
      covers: (action) => routeGrantCovers(routeDefaultPolicy, grant, { agentId, action, now }),
      mutations: [
        { field: "method", mutate: having({ method: "POST" }) },
        { field: "host", mutate: having({ host: "api2.example.com" }) },
        { field: "path", mutate: having({ path: "/v2/snapshots/i-1" }) },
        { field: "credential", mutate: having({ credential: "other-key" }) },
        { field: "rule", mutate: having({ rule: "DELETE api.example.com/**" }) },
        { field: "kind", mutate: having({ kind: "hetzner.server.delete" }) },
        { field: "query", mutate: having({ query: "force=true" }) },
        { field: "headers", mutate: having({ headers: "openai-project: other" }) },
        { field: "body", mutate: having({ body: true }) },
      ],
    })
  })

  it("documents every NON_GRANT_SCOPED_FACTS entry with a non-empty justification", () => {
    assert.isAbove(Object.keys(NON_GRANT_SCOPED_FACTS).length, 0)
    for (const [key, why] of Object.entries(NON_GRANT_SCOPED_FACTS)) {
      assert.match(key, /^[a-z]+:[a-z0-9_.]+:[a-zA-Z0-9_.-]+$/)
      assert.isAtLeast(why.trim().length, 15, `missing justification for ${key}`)
    }
  })
})
