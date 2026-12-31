import { assert, describe, it } from "@effect/vitest"
import { Result } from "effect"
import { type FlyActionName, flyActionNames } from "./actions"
import { classifyFlyCall } from "./classify"
import { app, call, F, gql, M, machine, R, realRequests, type Sent } from "./requests.fixture"

const classified = (sent: Sent) => {
  const r = classifyFlyCall(call(sent))
  if (Result.isFailure(r)) throw new Error(`unclassified: ${r.failure.code} ${r.failure.message}`)
  return r.success
}

const refused = (sent: Sent): string => {
  const r = classifyFlyCall(call(sent))
  if (Result.isSuccess(r)) throw new Error(`classified as ${r.success.actions.map((a) => a.action).join(", ")}`)
  return r.failure.code
}

const actionsOf = (sent: Sent): ReadonlyArray<FlyActionName> => classified(sent).actions.map((a) => a.action)

describe("Fly classifier", () => {
  it("classifies a real request for every action of the table", () => {
    for (const name of flyActionNames) assert.strictEqual(actionsOf(realRequests[name])[0], name, name)
  })

  it("reads the app from the path and asks the app lookup for its org on a row that asks", () => {
    const a = classified(realRequests["machine.write"]).actions[0]
    assert.strictEqual(a?.app, app)
    assert.strictEqual(a?.resource, `machine/${machine}`)
    assert.deepStrictEqual(a?.unresolved, ["org"])
    assert.deepStrictEqual(a?.lookups, [{ kind: "app", app }])
  })

  it("carries an allow row's targets with the org unknown, and no lookup", () => {
    const a = classified(realRequests.read).actions[0]
    assert.deepStrictEqual(a?.unknown, ["org"])
    assert.deepStrictEqual(a?.lookups, [])
  })

  it("reads an app create's org and name from the body, and asks the token org lookup for the personal alias", () => {
    const named = classified({ method: "POST", url: `${M}/apps`, body: { name: app, org_slug: "acme" } }).actions[0]
    assert.deepStrictEqual([named?.org, named?.app, named?.unknown], ["acme", app, []])
    // The dogfood (docs/design/fly.md §9): Fly answers this app's lookups with the personal org's own slug, so personal resolves via GET /v1/tokens/current.
    const alias = classified(realRequests["app.write"]).actions[0]
    assert.deepStrictEqual([alias?.org, alias?.orgAlias, alias?.app, alias?.unknown, alias?.unresolved, alias?.lookups], [undefined, "personal", app, [], ["org"], [{ kind: "personal-org" }]])
  })

  it("reads show_secrets: absent or false is a read, anything else reads the values", () => {
    assert.deepStrictEqual(actionsOf({ method: "GET", url: `${M}/apps/${app}/secrets` }), ["read"])
    assert.deepStrictEqual(actionsOf({ method: "GET", url: `${M}/apps/${app}/secrets?show_secrets=false` }), ["read"])
    assert.deepStrictEqual(actionsOf({ method: "GET", url: `${M}/apps/${app}/secrets/S?show_secrets=1` }), ["secret.read"])
  })

  it("classifies certificate update and create-only secret routes with their resources", () => {
    const cert = classified({ method: "PATCH", url: `${M}/apps/${app}/certificates/example.com`, body: { key_types: ["ecdsa"] } }).actions[0]
    assert.deepStrictEqual([cert?.action, cert?.operationId, cert?.app, cert?.resource], ["network.write", "App_Certificates_update", app, "certificate/example.com"])
    const secret = classified({ method: "POST", url: `${M}/apps/${app}/secrets/API_KEY/create`, body: { value: "x" } }).actions[0]
    assert.deepStrictEqual([secret?.action, secret?.operationId, secret?.app, secret?.resource], ["secret.write", "Secret_create_only", app, "secret/API_KEY"])
  })

  it("waits for the volume lookup before a volume destroy", () => {
    const a = classified(realRequests["volume.delete"]).actions[0]
    assert.deepStrictEqual(a?.unresolved, ["org", "snapshots"])
    assert.deepStrictEqual(a?.lookups, [
      { kind: "app", app },
      { kind: "volume", app, volumeId: "vol_4y5k2k9z7m3n6p8r" },
    ])
  })

  it("waits for the volume list lookup before an app delete, over REST and GraphQL", () => {
    for (const sent of [realRequests["app.delete"], gql("mutation($a: ID!) { deleteApp(appId: $a) { organization { id } } }", { a: app })]) {
      const r = classified(sent)
      const a = r.actions[0]
      assert.deepStrictEqual([a?.action, a?.app, a?.unresolved], ["app.delete", app, ["org", "volumes"]])
      assert.deepStrictEqual(a?.lookups, [
        { kind: "app", app },
        { kind: "app-volumes", app },
      ])
      assert.deepStrictEqual(r.findings, [{ kind: "app-snapshots" }])
    }
  })

  it("keeps an app delete that names no app unresolved, and the other store deletes store.destroy", () => {
    const unnamed = classified(gql('mutation { deleteApp(appId: "") { organization { id } } }')).actions[0]
    assert.deepStrictEqual([unnamed?.unresolved, unnamed?.lookups], [["volumes"], []])
    for (const sent of [
      { method: "DELETE", url: `${M}/postgres/mpg-123` },
      { method: "DELETE", url: `${M}/postgres/mpg-123/databases/app` },
      gql('mutation { deleteAddOn(input: { name: "cache" }) { deletedAddOnName } }'),
      gql('mutation { deleteOrganization(input: { organizationId: "o1" }) { deletedOrganizationId } }'),
    ] satisfies ReadonlyArray<Sent>) assert.deepStrictEqual(actionsOf(sent), ["store.destroy"], JSON.stringify(sent))
  })

  it("names an exec's command and a Machine update's image", () => {
    assert.deepStrictEqual(classified(realRequests["machine.exec"]).findings, [{ kind: "exec-command", command: "/scro-proxy lock" }])
    assert.deepStrictEqual(classified(realRequests["machine.write"]).findings, [{ kind: "image", image: `registry.fly.io/${app}:deployment-01JDZ` }])
  })

  it("reads a build record's app from its body", () => {
    const a = classified({ method: "POST", url: `${F}/api/v1/builds`, body: { app_name: app, builder_type: "local" } }).actions[0]
    assert.strictEqual(a?.action, "machine.write")
    assert.strictEqual(a?.app, app)
  })

  it("leaves a cut build record's app unknown", () => {
    const a = classified({ method: "POST", url: `${F}/api/v1/builds`, body: "{", truncated: true }).actions[0]
    assert.strictEqual(a?.app, undefined)
    assert.ok(a?.unknown.includes("app"))
  })

  // The joint run (docs/design/fly.md §9): every `fly deploy` marks its release running, then complete.
  it("records a release's status as machine.lease, and reads any other release update as machine.write", () => {
    const release = `${F}/api/v1/releases/rel_c2208de80d97`
    assert.deepStrictEqual(actionsOf({ method: "PATCH", url: release, body: { status: "running", metadata: null } }), ["machine.lease"])
    assert.deepStrictEqual(actionsOf({ method: "PATCH", url: release, body: { status: "complete", metadata: { deployment: {} } } }), ["machine.lease"])
    assert.deepStrictEqual(actionsOf({ method: "PATCH", url: release, body: { status: "complete", image: "registry.fly.io/x:y" } }), ["machine.write"])
    assert.deepStrictEqual(actionsOf({ method: "PATCH", url: release, body: { metadata: {} } }), ["machine.write"])
  })

  it("takes the query parameters fly-go's flaps and uiex send that the OpenAPI lacks", () => {
    assert.deepStrictEqual(actionsOf({ method: "POST", url: `${M}/apps?wait=true`, body: { name: app, org_slug: "personal", network: "", app_role_id: "" } }), ["app.write"])
    assert.deepStrictEqual(actionsOf({ method: "DELETE", url: `${M}/apps/${app}/machines/${machine}?kill=false` }), ["machine.write"])
    assert.deepStrictEqual(actionsOf({ method: "POST", url: `${M}/apps/${app}/machines/${machine}/restart?force_stop=false`, body: {} }), ["machine.write"])
    assert.deepStrictEqual(actionsOf({ method: "GET", url: `${M}/apps/${app}/secrets?version=3` }), ["read"])
    assert.deepStrictEqual(actionsOf({ method: "GET", url: `${M}/apps/${app}/secretkeys/SIGNING?version=3` }), ["read"])
    assert.deepStrictEqual(actionsOf({ method: "GET", url: `${F}/api/v1/apps/${app}/releases?limit=25` }), ["read"])
    assert.deepStrictEqual(actionsOf({ method: "GET", url: `${F}/api/v1/releases/all_current?org=personal` }), ["read"])
    assert.strictEqual(refused({ method: "POST", url: `${M}/apps/${app}/machines?wait=true`, body: {} }), "unknown-member")
  })

  it("gives each mutation root field its row, and names the app it sets", () => {
    const r = classified(realRequests["secret.write"])
    assert.deepStrictEqual(
      r.actions.map((a) => [a.action, a.operationId, a.app]),
      [["secret.write", "graphql:setSecrets", app]],
    )
    assert.deepStrictEqual(r.findings, [{ kind: "secret-names", names: ["SCRO_PROXY_SEAM_SECRET"] }])
  })

  it("adds secret.read beside a mutation whose answer selects a secret field", () => {
    assert.deepStrictEqual(actionsOf(realRequests["credential.mint"]), ["credential.mint", "secret.read"])
    assert.deepStrictEqual(
      actionsOf(gql("mutation($i: AddWireGuardPeerInput!) { addWireGuardPeer(input: $i) { presharedKey } }", { i: { organizationId: "org-1", name: "peer-1", pubkey: "k" } })),
      ["wireguard.connect", "secret.read"],
    )
    assert.deepStrictEqual(
      actionsOf(gql("mutation($i: DummyWireGuardPeerInput!) { dummyWireGuardPeer(input: $i) { privkey } }", { i: { organizationId: "org-1" } })),
      ["wireguard.connect", "secret.read"],
    )
  })

  it("reads a query that reaches a secret field through a fragment as secret.read", () => {
    const q = "query($n: String) { app(name: $n) { ...A } } fragment A on App { addOns { nodes { password } } }"
    const r = classified(gql(q, { n: app }))
    assert.deepStrictEqual(
      r.actions.map((a) => [a.action, a.app]),
      [["secret.read", app]],
    )
  })

  it("reads a query whose selection holds no secret field as read", () => {
    assert.deepStrictEqual(actionsOf(gql("query { viewer { ... on User { email } } }")), ["read"])
  })

  it("classifies every operation of a document, whatever operationName says", () => {
    const body = { query: "query A { viewer { id } } mutation B($a: ID!) { deleteApp(appId: $a) { organization { id } } }", operationName: "A", variables: { a: app } }
    assert.deepStrictEqual(actionsOf({ method: "POST", url: `${F}/graphql`, body }), ["read", "app.delete"])
  })

  it("routes the registry: reads, uploads and manifests", () => {
    assert.deepStrictEqual(actionsOf({ method: "GET", url: `${R}/v2/` }), ["read"])
    assert.deepStrictEqual(actionsOf({ method: "HEAD", url: `${R}/v2/${app}/blobs/sha256:abc` }), ["read"])
    assert.deepStrictEqual(actionsOf({ method: "POST", url: `${R}/v2/${app}/blobs/uploads/` }), ["image.upload"])
    assert.deepStrictEqual(actionsOf({ method: "POST", url: `${R}/v2/${app}/blobs/uploads/?mount=sha256:abc&from=other` }), ["image.upload"])
    assert.deepStrictEqual(actionsOf({ method: "PUT", url: `${R}/v2/${app}/manifests/deployment-01JDZ`, body: "{}" }), ["machine.write"])
    assert.strictEqual(classified(realRequests["image.upload"]).actions[0]?.streamed, true)
  })

  it("takes the _state of the Location registry.fly.io answers on a blob upload, as BuildKit sends it back", () => {
    // BuildKit's final PUT of a layer, at the Location the upload start answered, with the digest added (dogfood, 2026-12-03).
    const location = `${R}/v2/${app}/blobs/uploads/1e76d529-87e9-48b8-803e-d57ce2c91429?_state=XsDYM9DI4phxAAU-QKwDWE5hou-gjzs7A_4KE3PWa0R7Ik5hbWUiOiJ5b3UtcHJveHkiLCJPZmZzZXQiOjB9`
    const put = classified({ method: "PUT", url: `${location}&digest=sha256:24f740954ffbd93403294c26fda73bb422a51fd6c851f1040f8b15162275d00f`, streamed: true }).actions[0]
    assert.deepStrictEqual([put?.action, put?.streamed], ["image.upload", true])
    assert.deepStrictEqual(actionsOf({ method: "GET", url: location }), ["read"])
    assert.deepStrictEqual(actionsOf({ method: "DELETE", url: location }), ["image.upload"])
    assert.strictEqual(refused({ method: "POST", url: `${R}/v2/${app}/blobs/uploads/?_state=x` }), "unknown-member")
  })

  it("routes fly.io read-only billing endpoints as read scoped to the org, and refuses billing writes", () => {
    const summary = classified({ method: "GET", url: "https://fly.io/api/v1/organizations/acme/billing" }).actions[0]
    assert.deepStrictEqual([summary?.action, summary?.org], ["read", "acme"])
    const usage = classified({
      method: "GET",
      url: "https://fly.io/api/v1/organizations/acme/billing/usage?group_by=service&start_date=2026-12-01&end_date=2026-12-19&service=apps",
    }).actions[0]
    assert.deepStrictEqual([usage?.action, usage?.org], ["read", "acme"])
    const alert = classified({ method: "GET", url: "https://fly.io/api/v1/organizations/personal/billing/spend_alert" }).actions[0]
    assert.deepStrictEqual([alert?.action, alert?.org, alert?.unknown], ["read", undefined, ["org"]])
    assert.strictEqual(refused({ method: "PUT", url: "https://fly.io/api/v1/organizations/acme/billing/spend_alert", body: { amount_cents: 5000 } }), "no-operation")
    assert.strictEqual(refused({ method: "DELETE", url: "https://fly.io/api/v1/organizations/acme/billing/spend_alert" }), "no-operation")
    assert.strictEqual(refused({ method: "POST", url: "https://fly.io/api/v1/organizations/acme/billing/credit_checkouts", body: { amount_cents: 2500 } }), "no-operation")
    assert.strictEqual(refused({ method: "GET", url: "https://fly.io/api/v1/organizations/acme/billing/usage?unknown=1" }), "unknown-member")
  })

  describe("refuses", () => {
    it("a host the gate does not serve", () => assert.strictEqual(refused({ method: "GET", url: "https://api.fly.dev/v1/apps" }), "host"))
    it("a route no model or hand row names", () => assert.strictEqual(refused({ method: "GET", url: `${M}/apps/${app}/nothing` }), "no-operation"))
    it("a method a route does not take", () => assert.strictEqual(refused({ method: "PATCH", url: `${M}/apps/${app}` }), "no-operation"))
    it("a query parameter the operation does not take", () => assert.strictEqual(refused({ method: "GET", url: `${M}/apps/${app}?x=1` }), "unknown-member"))
    it("an encoded / outside a metadata key", () => assert.strictEqual(refused({ method: "GET", url: `${M}/apps/a%2Fb` }), "bad-encoding"))
    it("an encoded dot segment", () => assert.strictEqual(refused({ method: "GET", url: `${M}/apps/%2E%2E` }), "bad-encoding"))
    it("a Content-Encoding", () => assert.strictEqual(refused({ ...realRequests.read, headers: { "content-encoding": "gzip" } }), "content-encoding"))
    it("a declared header on a route that does not take it", () =>
      assert.strictEqual(refused({ method: "GET", url: `${F}/api/v1/apps/${app}/logs`, headers: { "fly-machine-lease-nonce": "x" } }), "header"))
    it("a streamed body on a route that is not a stream route", () => assert.strictEqual(refused({ ...realRequests["machine.write"], streamed: true }), "streamed"))
    it("a GraphQL document past the cut", () => assert.strictEqual(refused({ ...gql("query { viewer { id } }"), truncated: true }), "graphql"))
    it("a GraphQL document Fly's schema refuses", () => assert.strictEqual(refused(gql("mutation { lockApp(input: {appId: \"a\"}) { app { id } } }")), "graphql-invalid"))
    it("several operations and no operationName", () => assert.strictEqual(refused(gql("query A { viewer { id } } query B { viewer { id } }")), "graphql"))
    it("a GraphQL batch", () => assert.strictEqual(refused({ method: "POST", url: `${F}/graphql`, body: [{ query: "{ viewer { id } }" }] }), "graphql"))
    it("a GraphQL body member it does not know", () =>
      assert.strictEqual(refused({ method: "POST", url: `${F}/graphql`, body: { query: "{ viewer { id } }", extensions: {} } }), "unknown-member"))
    it("a duplicate JSON key", () => assert.strictEqual(refused({ method: "POST", url: `${F}/graphql`, body: '{"query":"{ viewer { id } }","query":"x"}' }), "bad-json"))
    it("a GET on Fly's GraphQL", () => assert.strictEqual(refused({ method: "GET", url: `${F}/graphql?query=x` }), "no-operation"))
  })
})
