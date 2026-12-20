import { createHash } from "node:crypto"
import { readFileSync } from "node:fs"
import { readThroughQueries } from "@scro/core/github"
import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { Base64Url } from "effect/encoding"
import { brokerSecret, credentialId, fakeBroker, shippedAllowlists } from "../../../../test/fake-broker"
import { githubGraphqlUrl } from "./broker-fetch"
import { brokerAuthorizerEnv, brokerEnvFile, readThroughPaths } from "./broker-env"

describe("the shipped broker settings", () => {
  it(`${brokerEnvFile} is current`, () => {
    const shipped = readFileSync(new URL(`../../../../../../${brokerEnvFile}`, import.meta.url), "utf8")
    assert.strictEqual(shipped, brokerAuthorizerEnv(), `stale: run bun apps/web/scripts/proxy-gate-env.ts`)
  })

  it("allow exactly the persisted documents and the listed paths", () => {
    const { queries, paths } = shippedAllowlists()
    const documents = Object.values(readThroughQueries).map((d) => createHash("sha256").update(d).digest("hex"))
    assert.deepStrictEqual([...queries].sort(), documents.sort())
    assert.deepStrictEqual(paths, readThroughPaths)
  })
})

/** Sends one raw fetch to the fake broker, the way a careless client might. */
const send = (url: string, envelope: Record<string, string>) =>
  Effect.promise(() =>
    fetch(`${url}/v1/fetch`, {
      method: "POST",
      headers: { authorization: `Bearer ${brokerSecret}`, "content-type": "application/json" },
      body: JSON.stringify(envelope),
    }).then((response) => response.status),
  )

const graphql = (body: object) => ({
  credential_id: credentialId,
  method: "POST",
  url: githubGraphqlUrl,
  body_b64: Base64Url.encode(JSON.stringify(body)),
})

describe("the fake broker", () => {
  it.live("refuses what the shipped allowlists do not name", () =>
    Effect.gen(function* () {
      const { broker, url } = yield* fakeBroker(() => ({ json: { data: { viewer: { login: "ada" } } } }))
      const viewer = readThroughQueries.viewer
      const statuses = [
        yield* send(url, graphql({ query: viewer, variables: {} })),
        yield* send(url, graphql({ query: `${viewer}\n`, variables: {} })),
        yield* send(url, graphql({ query: "mutation { deleteRepository(input: {}) { clientMutationId } }" })),
        yield* send(url, graphql({ query: viewer, extensions: {} })),
        yield* send(url, { ...graphql({ query: viewer }), url: `${githubGraphqlUrl}?x=1` }),
        yield* send(url, { credential_id: credentialId, method: "GET", url: "https://api.github.com/repos/o/r/contents/README.md" }),
        yield* send(url, { ...graphql({ query: viewer }), body_b64: `${Base64Url.encode(JSON.stringify({ query: viewer }))}==` }),
        yield* send(url, { ...graphql({ query: viewer }), extra: "x" }),
      ]
      assert.deepStrictEqual(statuses, [200, 403, 403, 400, 403, 403, 400, 400])
      assert.strictEqual(broker.forwarded.length, 1)
    }),
  )
})
