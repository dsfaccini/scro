/**
 * The test Google Workspace gate: the gate of
 * `src/server/googleworkspace/gate.ts` whose lookups go to `testWorkspace`,
 * a fake Google a test sets the answers of. `withWorkspaceGate` serves it to
 * the pages, the vault page and the agent API.
 */
import { type AuthorizeRequest, AuthorizeRequest as AuthorizeRequestSchema } from "@scro/core"
import { type WorkspaceGateTypes, type WorkspaceLookupAnswer, WorkspaceLookupFailed, WorkspaceResolver } from "@scro/core/googleworkspace"
import { Effect, Layer, Schema } from "effect"
import { utf8 } from "../../../packages/core/src/digest"
import { account, found, type Sent, stamp } from "../../../packages/core/src/googleworkspace/requests.fixture"
import type { ServedGate } from "../src/server/authorize/served-gate"
import { anyGate, Gates, type GateServices } from "../src/server/gate-registry"
import { servedGates } from "../src/server/gates"
import { workspaceGate } from "../src/server/googleworkspace/gate"
import { workspaceGateId } from "../src/server/googleworkspace/pages"
import { callFor } from "./harness"

export const workspaceCredentialId = "workspace-me"

/** Every lookup answered: any file is the fixture's spreadsheet, any event its standup without guests. */
export const answerEverything = (url: string): WorkspaceLookupAnswer | undefined => ({
  status: 200,
  body: utf8(JSON.stringify(url.includes("/events/") ? found.event : found.file)),
  stamp,
})

/** The fake Google behind the test gate's lookups: `answer` gives each URL's answer, `undefined` failing it; `seen` lists every URL read. */
export const testWorkspace = {
  answer: answerEverything,
  seen: new Array<string>(),
  reset(): void {
    this.answer = answerEverything
    this.seen.length = 0
  },
}

const testResolver = WorkspaceResolver.of({
  fetch: (_credentialId, url) =>
    Effect.suspend(() => {
      testWorkspace.seen.push(url)
      const answer = testWorkspace.answer(url)
      return answer === undefined ? Effect.fail(new WorkspaceLookupFailed({ detail: "the fake Google has no answer" })) : Effect.succeed(answer)
    }),
})

/** The Google Workspace gate with its lookups on `testWorkspace`. */
export const testWorkspaceGate: ServedGate<WorkspaceGateTypes, GateServices> = {
  ...workspaceGate,
  withLookups: (effect) => Effect.provideService(effect, WorkspaceResolver, testResolver),
}

/** The served gates with the test Google Workspace gate in place of the real one. */
export const withWorkspaceGate = Layer.succeed(
  Gates,
  servedGates.map((gate) => (gate.id === workspaceGateId ? anyGate(testWorkspaceGate) : gate)),
)

/** The proxy process's authorize call for `sent`: a Gmail message arrives as its preview, without the body. */
export const workspaceCall = (
  sent: Sent,
  options: { readonly agentId?: string; readonly candidates?: ReadonlyArray<string>; readonly account?: string } = {},
): AuthorizeRequest => {
  const text = sent.body === undefined ? "" : typeof sent.body === "string" ? sent.body : JSON.stringify(sent.body)
  const json = sent.body !== undefined && typeof sent.body !== "string" ? { "content-type": "application/json" } : {}
  const candidates = options.candidates ?? [workspaceCredentialId]
  const base = callFor({
    method: sent.method,
    url: sent.url,
    headers: { "user-agent": "gws/1.0", ...json, ...sent.headers },
    body: text,
    candidates,
    ...(options.agentId === undefined ? {} : { agentId: options.agentId }),
  })
  return Schema.decodeUnknownSync(AuthorizeRequestSchema)({
    ...base,
    gate: workspaceGateId,
    credential_stamps: Object.fromEntries(candidates.map((c) => [c, stamp])),
    google_account: options.account ?? account,
    ...(sent.mail === undefined ? {} : { body_b64: "", body_truncated: true, mail: sent.mail }),
  })
}
