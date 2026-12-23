/**
 * What a grant or a rule that covers any request of an action lets the agent
 * do, in words that go before its target: `deploy any code to` the Worker api.
 * Each covers the whole action (`actions.ts`), so it never says less than the
 * yes does. A pair adds the words for a
 * yes with no one target. An action with none reads `run any <action> operation on`.
 */
import type { ReachPhrase } from "../sentence"
import type { AzureActionName } from "./actions"

export const azureReachWords: Partial<Readonly<Record<AzureActionName, ReachPhrase>>> = {
  read: "read any metadata or log of",
  "resource.write": ["create or change", "create or change any resource or tag"],
  "compute.power": ["start, stop, restart or deallocate", "start, stop, restart or deallocate any machine, cluster or app"],
  "secret.read": ["read", "read any secret"],
  "secret.write": ["set, rotate, recover or soft-delete", "set, rotate, recover or soft-delete any secret, key or certificate"],
  "key.use": ["sign, decrypt or unwrap anything with", "sign, decrypt or unwrap anything with any key"],
  "secret.purge": ["delete for good", "delete for good any secret, key or certificate"],
  "shell.open": "open any shell on",
  "subscription.cancel": ["cancel", "cancel any subscription"],
}
