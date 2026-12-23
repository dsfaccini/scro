/**
 * What a grant or a rule that covers any request of an action lets the agent
 * do, in words that go before its target: `deploy any code to` the Worker api.
 * Each covers the whole action (`actions.ts`), so it never says less than the
 * yes does. A pair adds the words for a
 * yes with no one target. An action with none reads `run any <action> operation on`.
 */
import type { ReachPhrase } from "../sentence"
import type { AwsActionName } from "./actions"

export const awsReachWords: Partial<Readonly<Record<AwsActionName, ReachPhrase>>> = {
  read: "read any metadata of",
  "object.read": ["read", "read any object"],
  "secret.read": ["read", "read any secret value"],
  "parameter.read": ["read", "read any parameter"],
  "bedrock.invoke": "send any request to",
  "bedrock.async_invoke": "start any asynchronous request to",
  "object.put": ["put or replace", "put or replace any object"],
  "object.delete": ["delete, or set the retention or legal hold of,", "delete any object, or set its retention or legal hold,"],
}
