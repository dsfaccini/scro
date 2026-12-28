/**
 * What a grant or a rule that covers any request of an action lets the agent
 * do, in words that go before its target: `deploy any code to` the Worker api.
 * Write each from every operation the action takes, deletes included, and not from
 * the action's description: the words must never say less than the yes allows.
 * A pair adds the words for a yes with no one target. An action with none reads `run any <action> operation on`.
 */
import type { ReachChip, ReachPhrase } from "../sentence"
import type { AzureActionName } from "./actions"

export const azureReachWords: Partial<Readonly<Record<AzureActionName, ReachPhrase>>> = {
  read: "read any metadata or log of",
  "resource.write": ["create or change", "create or change any resource or tag"],
  "compute.power": ["start, stop, restart or deallocate", "start, stop, restart or deallocate any machine, container, cluster, app, database server, gateway or other resource"],
  "secret.read": ["read", "read any secret"],
  "secret.write": ["set, import, restore, rotate, recover or soft-delete", "set, import, restore, rotate, recover or soft-delete any secret, key, certificate, certificate issuer or contact"],
  "key.use": ["encrypt, decrypt, sign, verify, wrap or unwrap anything with", "encrypt, decrypt, sign, verify, wrap or unwrap anything with any key"],
  "secret.purge": ["delete for good", "delete for good any secret, key, certificate or Key Vault"],
  "shell.open": "open any shell on",
  "subscription.cancel": ["cancel", "cancel any subscription"],
}

/** Short inline chips (`<= 3` words, `<= 36` chars) with full `scopeDetail` subtitles and `joins` for wide Azure reach phrases. */
export const azureReachChips: Partial<Readonly<Record<AzureActionName, ReachChip>>> = {
  read: {
    chip: "read metadata",
    joins: " of",
    scopeDetail: "Covers reading any metadata or log.",
  },
  "resource.write": {
    chip: "create or change",
    joins: "",
    anywhere: {
      chip: "manage resources",
      joins: "",
      scopeDetail: "Covers creating or changing any resource or tag.",
    },
  },
  "compute.power": {
    chip: "change power state",
    joins: " of",
    scopeDetail: "Covers starting, stopping, restarting or deallocating the resource.",
    anywhere: {
      chip: "change power state",
      joins: "",
      scopeDetail: "Covers starting, stopping, restarting or deallocating any machine, container, cluster, app, database server, gateway or other resource.",
    },
  },
  "secret.write": {
    chip: "manage",
    joins: "",
    scopeDetail: "Covers setting, importing, restoring, rotating, recovering or soft-deleting the secret, key, certificate, certificate issuer or contact.",
    anywhere: {
      chip: "manage secrets",
      joins: "",
      scopeDetail: "Covers setting, importing, restoring, rotating, recovering or soft-deleting any secret, key, certificate, certificate issuer or contact.",
    },
  },
  "key.use": {
    chip: "use",
    joins: "",
    scopeDetail: "Covers encrypting, decrypting, signing, verifying, wrapping or unwrapping anything with the key.",
    anywhere: {
      chip: "use keys",
      joins: "",
      scopeDetail: "Covers encrypting, decrypting, signing, verifying, wrapping or unwrapping anything with any key.",
    },
  },
  "secret.purge": {
    chip: "purge",
    joins: "",
    scopeDetail: "Covers deleting for good before retention ends.",
    anywhere: {
      chip: "purge secrets",
      joins: "",
      scopeDetail: "Covers deleting for good any secret, key, certificate or Key Vault.",
    },
  },
}
