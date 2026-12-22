/**
 * The test Azure gate: the Azure gate whose lookups go to `testAzure`, a
 * fake Azure a test sets the answers of. `withAzureGate` serves it in place
 * of the Azure gate to the pages, the vault page and the agent API.
 */
import type { AuthorizeRequest } from "@scro/core"
import { AuthorizeRequest as AuthorizeRequestSchema } from "@scro/core"
import { type AzureGateTypes, AzureResolver } from "@scro/core/azure"
import { Effect, Layer, Schema } from "effect"
import { fakeAzure, type Sent } from "../../../packages/core/src/azure/requests.fixture"
import { azureGate } from "../src/server/azure/gate"
import { azureGateId } from "../src/server/azure/pages"
import type { ServedGate } from "../src/server/authorize/served-gate"
import { anyGate, Gates, type GateServices } from "../src/server/gate-registry"
import { servedGates } from "../src/server/gates"
import { callFor } from "./harness"

export const testAzure = {
  azure: fakeAzure(),
  reset(): void {
    this.azure = fakeAzure()
  },
}

/** The Azure gate with its lookups on `testAzure`. */
export const testAzureGate: ServedGate<AzureGateTypes, GateServices> = {
  ...azureGate,
  withLookups: (effect) => Effect.suspend(() => Effect.provideService(effect, AzureResolver, testAzure.azure.service)),
}

/** The served gates with the test Azure gate in place of the Azure gate. */
export const withAzureGate = Layer.succeed(
  Gates,
  servedGates.map((gate) => (gate.id === azureGate.module.id ? anyGate(testAzureGate) : gate)),
)

/** The proxy process's authorize call for `sent`, from `agentId` with `azure-main`, or with `candidates`. */
export const azureCall = (sent: Sent, options: { readonly agentId?: string; readonly candidates?: ReadonlyArray<string> } = {}): AuthorizeRequest =>
  Schema.decodeUnknownSync(AuthorizeRequestSchema)({
    ...callFor({
      method: sent.method,
      url: sent.url,
      headers: { "user-agent": "AZURECLI/2.80.0", ...(sent.headers ?? { "content-type": "application/json" }) },
      body: sent.body === undefined ? "" : typeof sent.body === "string" ? sent.body : JSON.stringify(sent.body),
      candidates: options.candidates ?? ["azure-main"],
      ...(options.agentId === undefined ? {} : { agentId: options.agentId }),
    }),
    gate: azureGateId,
  })
