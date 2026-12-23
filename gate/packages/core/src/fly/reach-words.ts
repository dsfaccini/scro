/**
 * What a grant or a rule that covers any request of an action lets the agent
 * do, in words that go before its target: `deploy any code to` the Worker api.
 * Each covers the whole action (`actions.ts`), so it never says less than the
 * yes does. A pair adds the words for a
 * yes with no one target. An action with none reads `run any <action> operation on`.
 */
import type { ReachPhrase } from "../sentence"
import type { FlyActionName } from "./actions"

export const flyReachWords: Partial<Readonly<Record<FlyActionName, ReachPhrase>>> = {
  read: "read any configuration of",
  "logs.read": "read any log of",
  "secret.read": ["read", "read any secret"],
  "app.write": "create or change any setting, build or deploy source of",
  "machine.write": ["create, change, start, stop or destroy", "create, change, start, stop or destroy any Machine, release or image"],
  "machine.lease": ["take, release or wait on any lease of", "take or release any Machine lease, or record any release status,"],
  "machine.exec": ["run any command on", "run any command on any Machine"],
  "image.upload": ["upload any image layer to", "upload any image layer"],
  "secret.write": ["set or remove", "set or remove any secret or secret key"],
  "secretkey.use": ["encrypt, sign or verify anything with", "encrypt, sign or verify anything with any secret key"],
  "volume.write": ["create, change, extend, fork or snapshot", "create, change, extend, fork or snapshot any volume"],
  "volume.delete": ["destroy", "destroy any volume with snapshots kept"],
  "network.write": "change any address or certificate of",
  "postgres.write": ["create or change anything, users and backups included, in", "create or change any Postgres cluster, database, user or backup"],
  "postgres.restore": ["restore any backup over", "restore any Postgres cluster from any backup"],
  "postgres.query": ["run any SQL, reads and writes, on", "run any SQL, reads and writes, on any Postgres database"],
  "credential.revoke": "delete any credential or membership of",
}

/** The kinds of resource a target names, in words. */
export const flyTargetNames: Readonly<Record<string, string>> = {
  cluster: "the Postgres cluster",
  secret: "the secret",
  machine: "the Machine",
  volume: "the volume",
}
