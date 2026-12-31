/**
 * The test Slack gate: `src/server/slack/gate.ts` whose lookups go to
 * `testSlack`, a fake workspace a test changes. `withSlackGate` serves it to
 * the pages, the vault page and the agent API.
 */
import { type AuthorizeRequest, AuthorizeRequest as AuthorizeRequestSchema } from "@scro/core"
import { slackGateId, type SlackGateTypes, SlackResolver } from "@scro/core/slack"
import { Effect, Layer, Schema } from "effect"
import { utf8 } from "../../../packages/core/src/digest"
import type { ServedGate } from "../src/server/authorize/served-gate"
import { anyGate, Gates, type GateServices } from "../src/server/gate-registry"
import { servedGates } from "../src/server/gates"
import { slackGate } from "../src/server/slack/gate"
import { callFor } from "./harness"

export const slackCredential = "slack-k3n9x2ab"
const stamp = "5a".repeat(16)

interface TestChannel {
  readonly name?: string
  readonly is_im?: boolean
  readonly user?: string
  readonly is_private?: boolean
  readonly is_general?: boolean
  readonly is_ext_shared?: boolean
}

const channels: Readonly<Record<string, TestChannel>> = {
  C0RELEASE1: { name: "release-notes" },
  C0PUBLIC02: { name: "random" },
  C0GENERAL1: { name: "general", is_general: true },
  D0DIRECT01: { is_im: true, user: "U0PERSON01" },
}

export const testSlack = {
  channels,
  missingScope: false,
  reset(): void {
    this.channels = channels
    this.missingScope = false
  },
}

const answerOf = (url: string) => {
  if (url.endsWith("/auth.test")) return { ok: true, team: "Acme", team_id: "T0EXAMPLE", user_id: "U0BOT00001", bot_id: "B0BOT0001" }
  if (testSlack.missingScope) return { ok: false, error: "missing_scope", needed: "channels:read" }
  if (url.includes("/users.info?")) {
    const userId = /user=([A-Z0-9]+)/.exec(url)?.[1] ?? ""
    return userId === "U0PERSON01"
      ? { ok: true, user: { id: "U0PERSON01", team_id: "T0EXAMPLE", real_name: "Sam Lee", profile: { display_name: "Sam Lee" } } }
      : { ok: false, error: "user_not_found" }
  }
  const id = /channel=([A-Z0-9]+)/.exec(url)?.[1] ?? ""
  const channel = testSlack.channels[id]
  return channel === undefined
    ? { ok: false, error: "channel_not_found" }
    : { ok: true, channel: { id, is_im: false, is_mpim: false, is_private: false, is_general: false, is_ext_shared: false, is_pending_ext_shared: false, num_members: 214, ...channel } }
}

const resolver = SlackResolver.of({ fetch: (_credential, url) => Effect.sync(() => ({ status: 200, body: utf8(JSON.stringify(answerOf(url))) })) })

export const testSlackGate: ServedGate<SlackGateTypes, GateServices> = {
  ...slackGate,
  withLookups: (effect) => Effect.provideService(effect, SlackResolver, resolver),
  withFreshLookups: (effect) => Effect.provideService(effect, SlackResolver, resolver),
}

export const withSlackGate = Layer.succeed(
  Gates,
  servedGates.map((gate) => (gate.id === slackGate.module.id ? anyGate(testSlackGate) : gate)),
)

export const slackCall = (
  method: string,
  args: Readonly<Record<string, unknown>> | string,
  options: { readonly contentType?: string; readonly url?: string } = {},
): AuthorizeRequest =>
  Schema.decodeUnknownSync(AuthorizeRequestSchema)({
    ...callFor({
      method: "POST",
      url: options.url ?? `https://slack.com/api/${method}`,
      body: typeof args === "string" ? args : JSON.stringify(args),
      candidates: [slackCredential],
      agentId: "zeppelin-claude",
      headers: { "content-type": options.contentType ?? "application/json" },
    }),
    gate: slackGateId,
    credential_stamps: { [slackCredential]: stamp },
  })
