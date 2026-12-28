/**
 * The test Fly gate: the Fly gate of `src/server/fly/gate.ts` whose lookups
 * (`docs/design/fly.md` §6.3) go to `testFly`, a fake Machines API a test
 * sets the answers of. `withFlyGate` serves it in place of the Fly gate to
 * the pages, the vault page and the agent API.
 */
import { type AuthorizeRequest, AuthorizeRequest as AuthorizeRequestSchema } from "@scro/core"
import { type FlyGateTypes, type FlyLookupAnswer, FlyLookupFailed, FlyResolver, makeFlyAppCache } from "@scro/core/fly"
import { Effect, Layer, Schema } from "effect"
import { utf8 } from "../../../packages/core/src/digest"
import { M, type Sent } from "../../../packages/core/src/fly/requests.fixture"
import type { ServedGate } from "../src/server/authorize/served-gate"
import { flyGate } from "../src/server/fly/gate"
import { flyGateId } from "../src/server/fly/pages"
import { anyGate, Gates, type GateServices } from "../src/server/gate-registry"
import { servedGates } from "../src/server/gates"
import { callFor } from "./harness"

/** The credential stamp of `fly-main` as the test's proxy process holds it. */
export const flyStamp = "f1".repeat(16)

/** The org every app of the fake Machines API is in. */
export const flyOrg = "personal"

/** Every lookup answered: any app in `personal`, any volume with its snapshots on, no app with a volume. */
export const answerEverything = (url: string): FlyLookupAnswer | undefined => {
  const volume = new RegExp(`^${M}/apps/[^/]+/volumes/([^/]+)$`).exec(url)
  if (volume !== null) return { status: 200, body: utf8(JSON.stringify({ id: volume[1], auto_backup_enabled: true })) }
  if (new RegExp(`^${M}/apps/[^/]+/volumes$`).test(url)) return { status: 200, body: utf8("[]") }
  const app = new RegExp(`^${M}/apps/([^/]+)$`).exec(url)
  return app === null ? undefined : { status: 200, body: utf8(JSON.stringify({ name: app[1], organization: { slug: flyOrg } })) }
}

/** The fake Machines API behind the test gate's lookups: `answer` gives each URL's answer, `undefined` failing it; `seen` lists every URL read. */
export const testFly = {
  answer: answerEverything,
  seen: new Array<string>(),
  apps: makeFlyAppCache(),
  reset(): void {
    this.answer = answerEverything
    this.seen.length = 0
    this.apps = makeFlyAppCache()
  },
}

const testResolver = () =>
  FlyResolver.of({
    apps: testFly.apps,
    now: () => Date.now(),
    fetch: (_credentialId, url) =>
      Effect.suspend(() => {
        testFly.seen.push(url)
        const answer = testFly.answer(url)
        return answer === undefined ? Effect.fail(new FlyLookupFailed({ detail: `${url}: the fake Fly.io has no answer` })) : Effect.succeed({ ...answer, stamp: flyStamp })
      }),
  })

/** The Fly gate with its lookups on `testFly`. */
export const testFlyGate: ServedGate<FlyGateTypes, GateServices> = {
  ...flyGate,
  withLookups: (effect) => Effect.suspend(() => Effect.provideService(effect, FlyResolver, testResolver())),
}

/** The served gates with the test Fly gate in place of the Fly gate. */
export const withFlyGate = Layer.succeed(
  Gates,
  servedGates.map((gate) => (gate.id === flyGate.module.id ? anyGate(testFlyGate) : gate)),
)

/** The proxy process's authorize call for `sent`, from `agentId` with `fly-main`, or with `candidates`; a streamed one as the proxy sends it before it reads the body. */
export const flyCall = (sent: Sent, options: { readonly agentId?: string; readonly candidates?: ReadonlyArray<string> } = {}): AuthorizeRequest => {
  const text = sent.body === undefined ? "" : typeof sent.body === "string" ? sent.body : JSON.stringify(sent.body)
  const json = sent.body !== undefined && typeof sent.body !== "string" ? { "content-type": "application/json" } : {}
  const candidates = options.candidates ?? ["fly-main"]
  const base = callFor({
    method: sent.method,
    url: sent.url,
    headers: { "user-agent": "fly-cli/0.5.21", ...json, ...sent.headers },
    body: text,
    candidates,
    ...(options.agentId === undefined ? {} : { agentId: options.agentId }),
  })
  return Schema.decodeUnknownSync(AuthorizeRequestSchema)({
    ...base,
    gate: flyGateId,
    credential_stamps: Object.fromEntries(candidates.map((c) => [c, flyStamp])),
    ...(sent.streamed === true ? { body_b64: "", body_truncated: true, body_sha256: "", body_streamed: true } : {}),
  })
}
