/**
 * Provider grant text formatters: never wrap `(unknown)` or `(none)` sentinels
 * in parentheses or emit them as target names.
 */
import { assert, describe, it } from "@effect/vitest"
import { cloudflareGrantText } from "./cloudflare/pages"
import { flyGrantText } from "./fly/pages"
import { railwayGrantText } from "./railway/pages"

describe("provider grant text formatters", () => {
  it("cloudflareGrantText discloses any zone on unknown worker.route_write, any domain on access/<name>, and omits (none)", () => {
    const base = { agentId: "laptop", action: "worker.route_write" as const, width: "anyOperation" as const, limit: { minutes: 15, uses: 5 } }
    assert.strictEqual(
      cloudflareGrantText({ ...base, targets: { account: "acc", zone: "(unknown)", resource: "worker/scro-docs" } }),
      "worker.route_write (any operation) on worker/scro-docs (on any zone)",
    )
    assert.strictEqual(
      cloudflareGrantText({ ...base, targets: { account: "acc", zone: "(none)", resource: "worker/scro-docs" } }),
      "worker.route_write (any operation) on worker/scro-docs",
    )
    assert.strictEqual(
      cloudflareGrantText({ ...base, targets: { account: "acc", zone: "scro.dev", resource: "worker/scro-docs" } }),
      "worker.route_write (any operation) on worker/scro-docs (scro.dev)",
    )
    assert.strictEqual(
      cloudflareGrantText({ ...base, width: "exact", operationId: "workers.domains.update", targets: { account: "acc", zone: "(unknown)", resource: "(none)" } }),
      "worker.route_write (workers.domains.update) on any zone in account acc",
    )
    assert.strictEqual(
      cloudflareGrantText({ ...base, width: "exact", operationId: "workers.domains.update", targets: { account: "(unknown)", zone: "(unknown)", resource: "(unknown)" } }),
      "worker.route_write (workers.domains.update) on any zone",
    )
    assert.strictEqual(
      cloudflareGrantText({
        agentId: "laptop",
        action: "access.app_write",
        width: "anyOperation",
        targets: { account: "acc", resource: "access/app-admin" },
        limit: { minutes: 15, uses: 5 },
      }),
      "access.app_write (any operation) on access/app-admin (on any domain)",
    )
    assert.strictEqual(
      cloudflareGrantText({ ...base, width: "exact", operationId: "workers.domains.update", targets: { account: "acc", zone: "example.com", resource: "(none)" } }),
      "worker.route_write (workers.domains.update) on zone example.com",
    )
    assert.strictEqual(
      cloudflareGrantText({
        agentId: "laptop",
        action: "dns.record_write",
        width: "anyOperation",
        targets: { account: "acc", zoneId: "z1", zone: "example.com", resource: "record/preview.example.com", recordType: "A" },
        limit: { minutes: 60, uses: 20 },
      }),
      "dns.record_write (any operation) on record/preview.example.com (example.com) of type A",
    )
  })

  it("flyGrantText omits (unknown) and (none) sentinels", () => {
    const base = { agentId: "laptop", action: "machine.write" as const, width: "anyOperation" as const, limit: { minutes: 15, uses: 5 } }
    assert.strictEqual(
      flyGrantText({ ...base, targets: { org: "personal", app: "(unknown)", resource: "machine/m1" } }),
      "machine.write (any operation) on machine/m1",
    )
    assert.strictEqual(
      flyGrantText({ ...base, targets: { org: "personal", app: "(none)", resource: "machine/m1" } }),
      "machine.write (any operation) on machine/m1",
    )
    assert.strictEqual(
      flyGrantText({ ...base, targets: { org: "personal", app: "you-proxy", resource: "machine/m1" } }),
      "machine.write (any operation) on machine/m1 (you-proxy)",
    )
    assert.strictEqual(
      flyGrantText({ ...base, width: "wholeApp", targets: { org: "personal", app: "(unknown)", resource: "(none)" } }),
      "machine.write (any operation) on org personal",
    )
    assert.strictEqual(
      flyGrantText({ ...base, width: "wholeApp", targets: { org: "(unknown)", app: "(unknown)", resource: "(none)" } }),
      "machine.write (any operation)",
    )
  })

  it("railwayGrantText omits (unknown) and (none) sentinels and avoids broken prepositions", () => {
    const base = { agentId: "laptop", action: "service.deploy" as const, width: "anyOperation" as const, limit: { minutes: 15, uses: 5 } }
    assert.strictEqual(
      railwayGrantText({ ...base, targets: { workspace: "ws1", project: "p1", environment: "(unknown)", service: "s1", resource: "(none)" } }),
      "service.deploy (any request) on service s1 of project p1",
    )
    assert.strictEqual(
      railwayGrantText({ ...base, targets: { workspace: "(unknown)", project: "(unknown)", environment: "(unknown)", service: "(unknown)", resource: "(unknown)" } }),
      "service.deploy (any request)",
    )
    assert.strictEqual(
      railwayGrantText({
        agentId: "laptop",
        action: "environment.write",
        width: "exact",
        field: "Mutation.environmentRename",
        targets: { project: "prj_1", environment: "env_1", service: "(none)", resource: "(none)" },
        limit: { minutes: 60, uses: 20 },
      }),
      "environment.write (Mutation.environmentRename) in environment env_1 of project prj_1",
    )
    assert.strictEqual(
      railwayGrantText({
        agentId: "laptop",
        action: "project.write",
        width: "exact",
        field: "Mutation.projectUpdate",
        targets: { project: "prj_1", environment: "(none)", service: "(none)", resource: "(none)" },
        limit: { minutes: 60, uses: 20 },
      }),
      "project.write (Mutation.projectUpdate) in project prj_1",
    )
    assert.strictEqual(
      railwayGrantText({
        agentId: "laptop",
        action: "workspace.write",
        width: "exact",
        field: "Mutation.workspaceUpdate",
        targets: { workspace: "ws_1", project: "(none)", environment: "(none)", service: "(none)", resource: "(none)" },
        limit: { minutes: 60, uses: 5 },
      }),
      "workspace.write (Mutation.workspaceUpdate) in workspace ws_1",
    )
    assert.strictEqual(
      railwayGrantText({
        agentId: "laptop",
        action: "volume.write",
        width: "exact",
        field: "Mutation.volumeCreate",
        targets: { project: "prj_1", environment: "*", service: "(none)", resource: "(none)" },
        limit: { minutes: 60, uses: 20 },
      }),
      "volume.write (Mutation.volumeCreate) in every environment of project prj_1",
    )
    assert.strictEqual(
      railwayGrantText({
        agentId: "laptop",
        action: "service.settings_write",
        width: "exact",
        field: "Mutation.serviceInstanceUpdate",
        targets: { project: "prj_1", environment: "*", service: "svc_1", resource: "(none)" },
        limit: { minutes: 60, uses: 20 },
      }),
      "service.settings_write (Mutation.serviceInstanceUpdate) on service svc_1 in every environment of project prj_1",
    )
  })
})
