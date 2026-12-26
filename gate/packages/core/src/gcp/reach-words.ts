/**
 * What a grant or a rule that covers any request of an action lets the agent
 * do, in words that go before its target: `deploy any code to` the Worker api.
 * Write each from every operation the action takes, deletes included, and not from
 * the action's description: the words must never say less than the yes allows.
 * A pair adds the words for a yes with no one target. An action with none reads `run any <action> operation on`.
 */
import type { ReachPhrase } from "../sentence"
import type { GcpActionName } from "./actions"

export const gcpReachWords: Partial<Readonly<Record<GcpActionName, ReachPhrase>>> = {
  read: "read any metadata of",
  "vertex.invoke": "send any request to",
  "vertex.data_read": "read any data of",
  "vertex.cache_write": "create, change or delete any context cache of",
  "speech.recognize": "run speech recognition on",
  "object.read": ["read", "read any object, file or artifact"],
  "object.write": ["write, restore or change the metadata, hold or retention of", "write, restore or change the metadata, hold or retention of any object"],
}
