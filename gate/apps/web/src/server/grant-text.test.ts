/**
 * Provider grant text formatters: never wrap `(unknown)` or `(none)` sentinels
 * in parentheses or emit them as target names.
 */
import { assert, describe, it } from "@effect/vitest"
import { cloudflareGrantText } from "./cloudflare/pages"
import { flyGrantText } from "./fly/pages"
import { railwayGrantText } from "./railway/pages"

describe("provider grant text formatters", () => {
  it("cloudflareGrantText omits (unknown) and (none) sentinels", () => {
    const base = { agentId: "laptop", action: "worker.route_write" as const, width: "anyOperation" as const, limit: { minutes: 15, uses: 5 } }
    assert.strictEqual(
      cloudflareGrantText({ ...base, targets: { account: "acc", zone: "(unknown)", resource: "worker/scro-docs" } }),
      "worker.route_write (any operation) on worker/scro-docs",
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
      "worker.route_write (workers.domains.update) on account acc",
    )
    assert.strictEqual(
      cloudflareGrantText({ ...base, width: "exact", operationId: "workers.domains.update", targets: { account: "(unknown)", zone: "(unknown)", resource: "(unknown)" } }),
      "worker.route_write (workers.domains.update)",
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

  it("railwayGrantText omits (unknown) and (none) sentinels", () => {
    const base = { agentId: "laptop", action: "service.deploy" as const, width: "anyOperation" as const, limit: { minutes: 15, uses: 5 } }
    assert.strictEqual(
      railwayGrantText({ ...base, targets: { workspace: "ws1", project: "p1", environment: "(unknown)", service: "s1", resource: "(none)" } }),
      "service.deploy (any request) on service s1 of project p1",
    )
    assert.strictEqual(
      railwayGrantText({ ...base, targets: { workspace: "(unknown)", project: "(unknown)", environment: "(unknown)", service: "(unknown)", resource: "(unknown)" } }),
      "service.deploy (any request)",
    )
  })
})
