/**
 * The gates this gate process runs, keyed by gate id (C4): the wiring, and
 * the one place that selects a gate module. The authorize call names its
 * gate; a call for a gate this process does not run is denied. A gate's
 * classifier denies a host it does not serve. The pages, the vault page and
 * the agent API reach the same gates through `Gates` (`gate-registry.ts`),
 * so a new gate is one entry in each list.
 */
import { Layer, Option } from "effect"
import { handlerFor } from "./authorize/flow"
import { awsGate } from "./aws/gate"
import { azureGate } from "./azure/gate"
import { cloudflareGate } from "./cloudflare/gate"
import { gcpGate } from "./gcp/gate"
import { anyGate, Gates } from "./gate-registry"
import { githubGate } from "./github/gate"
import { workspaceGate } from "./googleworkspace/gate"
import { flyGate } from "./fly/gate"
import { hetznerGate } from "./hetzner/gate"
import { llmGate } from "./llm/gate"
import { mcpGate } from "./mcp/gate"
import { pgGate } from "./pg/gate"
import { polarGate } from "./polar/gate"
import { railwayGate } from "./railway/gate"
import { routeGate } from "./route/gate"
import { slackGate } from "./slack/gate"
import { ssbrokerGate } from "./ssbroker/gate"
import { sshGate } from "./ssh/gate"

/** Each gate's flow, by gate id. */
export const gates = new Map([
  [githubGate.module.id, handlerFor(githubGate)],
  [awsGate.module.id, handlerFor(awsGate)],
  [gcpGate.module.id, handlerFor(gcpGate)],
  [workspaceGate.module.id, handlerFor(workspaceGate)],
  [azureGate.module.id, handlerFor(azureGate)],
  [cloudflareGate.module.id, handlerFor(cloudflareGate)],
  [railwayGate.module.id, handlerFor(railwayGate)],
  [flyGate.module.id, handlerFor(flyGate)],
  [hetznerGate.module.id, handlerFor(hetznerGate)],
  [slackGate.module.id, handlerFor(slackGate)],
  [ssbrokerGate.module.id, handlerFor(ssbrokerGate)],
  [polarGate.module.id, handlerFor(polarGate)],
  [llmGate.module.id, handlerFor(llmGate)],
  [mcpGate.module.id, handlerFor(mcpGate)],
  [pgGate.module.id, handlerFor(pgGate)],
  [sshGate.module.id, handlerFor(sshGate)],
  [routeGate.module.id, handlerFor(routeGate)],
])

/** The flow of the gate `call` names, or none: no gate means `deny`. */
export const gateFor = (call: { readonly gate: string }) => Option.fromUndefinedOr(gates.get(call.gate))

/** Every served gate, in the order the pages list them. */
export const servedGates = [
  anyGate(githubGate),
  anyGate(awsGate),
  anyGate(gcpGate),
  anyGate(workspaceGate),
  anyGate(azureGate),
  anyGate(cloudflareGate),
  anyGate(railwayGate),
  anyGate(flyGate),
  anyGate(hetznerGate),
  anyGate(slackGate),
  anyGate(ssbrokerGate),
  anyGate(polarGate),
  anyGate(llmGate),
  anyGate(mcpGate),
  anyGate(pgGate),
  anyGate(sshGate),
  anyGate(routeGate),
]

/** The served gates for the pages, the vault page and the agent API. */
export const gatesLayer = Layer.succeed(Gates, servedGates)
