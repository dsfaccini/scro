/**
 * What a grant or a rule that covers any request of an action lets the agent
 * do, in words that go before its target: `deploy any code to` the Worker api.
 * Write each from every operation the action takes, deletes included, and not from
 * the action's description: the words must never say less than the yes allows.
 * A pair adds the words for a yes with no one target. An action with none reads `run any <action> operation on`.
 */
import type { ReachPhrase } from "../sentence"
import type { FlyActionName } from "./actions"

export const flyReachWords: Partial<Readonly<Record<FlyActionName, ReachPhrase>>> = {
  read: "read any configuration of",
  "logs.read": "read any log of",
  "secret.read": ["read, or decrypt anything with,", "read any secret, or decrypt anything with any secret key"],
  "app.write": ["create, or make any change to any setting, build or deploy source of,", "create any app, deploy any template, delete any remote builder, or make any change to any app's settings, builds or deploy source,"],
  "app.delete": ["delete", "delete any app with no volume"],
  "machine.write": ["create, change, start, stop or destroy", "create, change, start, stop or destroy any Machine, release, build or image, or connect a repo whose pushes deploy,"],
  "machine.lease": ["take, release or wait on any lease of", "take or release any Machine lease, or record any release status,"],
  "machine.exec": ["run any command on", "run any command on any Machine"],
  "image.upload": ["upload any image layer to", "upload any image layer"],
  "secret.write": ["set or remove", "set or remove any secret or secret key"],
  "secretkey.use": ["encrypt, sign or verify anything with", "encrypt, sign or verify anything with any secret key"],
  "volume.write": ["create, change, extend, fork or snapshot", "create, change, extend, fork or snapshot any volume"],
  "volume.delete": ["destroy", "destroy any volume with snapshots kept"],
  "network.write": "add, change or remove any IP address or certificate of",
  "postgres.write": ["fork, or make any change to anything (users and backups included) in", "create or fork any Postgres cluster, or make any change to any cluster's settings, databases, users, backups, extensions and attachments,"],
  "postgres.restore": ["restore any backup over", "restore any Postgres cluster from any backup"],
  "postgres.query": ["run any SQL (reads and writes) on", "run any SQL (reads and writes) on any Postgres database"],
  "credential.revoke": "delete any credential, membership, invitation, trust or WireGuard peer of",
}

/** The kinds of resource a target names, in words. */
export const flyTargetNames: Readonly<Record<string, string>> = {
  cluster: "the Postgres cluster",
  secret: "the secret",
  machine: "the Machine",
  volume: "the volume",
  certificate: "the certificate",
  release: "the release",
  image: "the image",
}
