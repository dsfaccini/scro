/**
 * What a grant or a rule that covers any request of an action lets the agent
 * do, in words that go before its target: `deploy any code to` the Worker api.
 * Write each from every operation the action takes, deletes included, and not from
 * the action's description: the words must never say less than the yes allows.
 * A pair adds the words for a yes with no one target. An action with none reads `run any <action> operation on`.
 */
import type { ReachChip, ReachPhrase } from "../sentence"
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

/** Short inline chips (`<= 3` words, `<= 36` chars) with full `scopeDetail` subtitles and `joins` for wide Fly reach phrases. */
export const flyReachChips: Partial<Readonly<Record<FlyActionName, ReachChip>>> = {
  "secret.read": {
    chip: "read or decrypt",
    joins: " with",
    scopeDetail: "Covers reading any secret, or decrypting anything with any secret key.",
    anywhere: {
      chip: "read or decrypt",
      joins: "",
      scopeDetail: "Covers reading any secret, or decrypting anything with any secret key.",
    },
  },
  "app.write": {
    chip: "manage",
    joins: "",
    scopeDetail: "Covers creating, or making any change to any setting, build or deploy source.",
    anywhere: {
      chip: "manage apps",
      joins: "",
      scopeDetail: "Covers creating any app, deploying any template, deleting any remote builder, or making any change to any app's settings, builds or deploy source.",
    },
  },
  "app.delete": {
    chip: "delete",
    joins: "",
    anywhere: {
      chip: "delete apps",
      joins: "",
      scopeDetail: "Covers deleting any app with no volume.",
    },
  },
  "machine.write": {
    chip: "manage",
    joins: "",
    scopeDetail: "Covers creating, changing, starting, stopping or destroying the Machine.",
    anywhere: {
      chip: "manage Machines",
      joins: "",
      scopeDetail: "Covers creating, changing, starting, stopping or destroying any Machine, release, build or image, or connecting a repo whose pushes deploy.",
    },
  },
  "machine.lease": {
    chip: "manage leases",
    joins: " of",
    scopeDetail: "Covers taking, releasing or waiting on any lease.",
    anywhere: {
      chip: "manage leases",
      joins: "",
      scopeDetail: "Covers taking or releasing any Machine lease, or recording any release status.",
    },
  },
  "machine.exec": {
    chip: "run commands",
    joins: " on",
    scopeDetail: "Covers running any command on the Machine.",
    anywhere: {
      chip: "run commands",
      joins: "",
      scopeDetail: "Covers running any command on any Machine.",
    },
  },
  "secret.write": {
    chip: "set or remove",
    joins: "",
    anywhere: {
      chip: "manage secrets",
      joins: "",
      scopeDetail: "Covers setting or removing any secret or secret key.",
    },
  },
  "image.upload": {
    chip: "upload images",
    joins: " to",
    scopeDetail: "Covers uploading any image layer.",
    anywhere: {
      chip: "upload images",
      joins: "",
      scopeDetail: "Covers uploading any image layer.",
    },
  },
  "secretkey.use": {
    chip: "use",
    joins: "",
    scopeDetail: "Covers encrypting, signing or verifying anything with the secret key.",
    anywhere: {
      chip: "use secret keys",
      joins: "",
      scopeDetail: "Covers encrypting, signing or verifying anything with any secret key.",
    },
  },
  "volume.write": {
    chip: "manage",
    joins: "",
    scopeDetail: "Covers creating, changing, extending, forking or snapshotting the volume.",
    anywhere: {
      chip: "manage volumes",
      joins: "",
      scopeDetail: "Covers creating, changing, extending, forking or snapshotting any volume.",
    },
  },
  "volume.delete": {
    chip: "destroy",
    joins: "",
    anywhere: {
      chip: "destroy volumes",
      joins: "",
      scopeDetail: "Covers destroying any volume with snapshots kept.",
    },
  },
  "network.write": {
    chip: "manage network",
    joins: " of",
    scopeDetail: "Covers adding, changing or removing any IP address or certificate.",
  },
  "postgres.write": {
    chip: "manage",
    joins: "",
    scopeDetail: "Covers forking, or making any change to anything (users and backups included) in the cluster.",
    anywhere: {
      chip: "manage Postgres",
      joins: "",
      scopeDetail: "Covers creating or forking any Postgres cluster, or making any change to any cluster's settings, databases, users, backups, extensions and attachments.",
    },
  },
  "postgres.restore": {
    chip: "restore backup",
    joins: " over",
    scopeDetail: "Covers restoring any backup over the cluster.",
    anywhere: {
      chip: "restore Postgres",
      joins: "",
      scopeDetail: "Covers restoring any Postgres cluster from any backup.",
    },
  },
  "postgres.query": {
    chip: "query",
    joins: "",
    scopeDetail: "Covers running any SQL (reads and writes).",
    anywhere: {
      chip: "query Postgres",
      joins: "",
      scopeDetail: "Covers running any SQL (reads and writes) on any Postgres database.",
    },
  },
  "credential.revoke": {
    chip: "revoke credentials",
    joins: " of",
    scopeDetail: "Covers deleting any credential, membership, invitation, trust or WireGuard peer.",
  },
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
