/**
 * The test Cloudflare gate: the Cloudflare gate of
 * `src/server/cloudflare/gate.ts` whose lookups (§8.4) go to `testCloudflare`,
 * a fake Cloudflare a test sets the answers of. `withCloudflareGate` serves it
 * in place of the Cloudflare gate to the pages, the vault page and the agent
 * API.
 */
import { type AuthorizeRequest, AuthorizeRequest as AuthorizeRequestSchema } from "@scro/core"
import { type CloudflareGateTypes, type CloudflareLookupAnswer, CloudflareLookupFailed, CloudflareResolver, makeCloudflareZoneCache } from "@scro/core/cloudflare"
import { Effect, Layer, Schema } from "effect"
import { account, api, envelope, type Sent, zone, zoneAnswer } from "../../../packages/core/src/cloudflare/requests.fixture"
import type { ServedGate } from "../src/server/authorize/served-gate"
import { cloudflareGate } from "../src/server/cloudflare/gate"
import { cloudflareGateId } from "../src/server/cloudflare/pages"
import { anyGate, Gates, type GateServices } from "../src/server/gate-registry"
import { servedGates } from "../src/server/gates"
import { callFor } from "./harness"

export { account, zone }

/** The credential stamp of `cloudflare-main` as the test's proxy process holds it. */
export const cloudflareStamp = "c1".repeat(16)

/** Every lookup answered: the zone, any record by id as `api.example.com`, any Workers v2 Worker as `api`, settings with no binding. */
export const answerEverything = (url: string): CloudflareLookupAnswer | undefined => {
  const record = /\/dns_records\/([0-9a-f]{32})$/.exec(url)
  if (record !== null) return envelope({ id: record[1], name: "api.example.com", type: "A", content: "198.51.100.4", proxied: true })
  const worker = /\/workers\/workers\/([^/]+)$/.exec(url)
  if (worker !== null) return envelope({ id: worker[1], name: "api" })
  if (url.endsWith("/settings")) return envelope({ bindings: [] })
  return url === `${api}/zones/${zone}` ? zoneAnswer : undefined
}

/**
 * The fake Cloudflare behind the test gate's lookups: `answer` gives each
 * URL's answer, `undefined` failing it as a proxy process refusal would, and
 * `seen` lists every URL fetched. `reset` answers everything again with a
 * fresh zone cache.
 */
export const testCloudflare = {
  answer: answerEverything,
  seen: new Array<string>(),
  zones: makeCloudflareZoneCache(),
  reset(): void {
    this.answer = answerEverything
    this.seen.length = 0
    this.zones = makeCloudflareZoneCache()
  },
}

const testResolver = () =>
  CloudflareResolver.of({
    zones: testCloudflare.zones,
    fetch: (_credentialId, url) =>
      Effect.suspend(() => {
        testCloudflare.seen.push(url)
        const answer = testCloudflare.answer(url)
        return answer === undefined
          ? Effect.fail(new CloudflareLookupFailed({ detail: `${url}: the fake Cloudflare has no answer` }))
          : Effect.succeed({ ...answer, stamp: cloudflareStamp })
      }),
  })

/** The Cloudflare gate with its lookups on `testCloudflare`. */
export const testCloudflareGate: ServedGate<CloudflareGateTypes, GateServices> = {
  ...cloudflareGate,
  withLookups: (effect) => Effect.suspend(() => Effect.provideService(effect, CloudflareResolver, testResolver())),
}

/** The served gates with the test Cloudflare gate in place of the Cloudflare gate. */
export const withCloudflareGate = Layer.succeed(
  Gates,
  servedGates.map((gate) => (gate.id === cloudflareGate.module.id ? anyGate(testCloudflareGate) : gate)),
)

/** The proxy process's authorize call for `sent`, from `agentId` with `cloudflare-main`, or with `candidates`. */
export const cloudflareCall = (sent: Sent, options: { readonly agentId?: string; readonly candidates?: ReadonlyArray<string> } = {}): AuthorizeRequest => {
  const text = sent.body === undefined ? "" : typeof sent.body === "string" ? sent.body : JSON.stringify(sent.body)
  const json = sent.body !== undefined && typeof sent.body !== "string" ? { "content-type": "application/json" } : {}
  const candidates = options.candidates ?? ["cloudflare-main"]
  return Schema.decodeUnknownSync(AuthorizeRequestSchema)({
    ...callFor({
      method: sent.method,
      url: sent.url,
      headers: { "user-agent": "wrangler/4.50.0", ...json, ...sent.headers },
      body: text,
      candidates,
      ...(options.agentId === undefined ? {} : { agentId: options.agentId }),
    }),
    gate: cloudflareGateId,
    credential_stamps: Object.fromEntries(candidates.map((c) => [c, cloudflareStamp])),
    ...(sent.streamed === true ? { body_b64: "", body_truncated: true, body_sha256: "", body_streamed: true } : {}),
  })
}
