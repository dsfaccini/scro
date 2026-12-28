/**
 * The Fly gate's action table (`docs/design/fly.md` §6.4): each action's
 * default mode, grant cap, loophole warning and whether it is locked. Which
 * operation lands in which action is `operation-actions.ts`.
 */
import type { GrantCap, GrantLimit } from "../grant"
import type { Mode } from "../mode"
import type { ActionMeta } from "../policy"

export type FlyActionName =
  | "read"
  | "logs.read"
  | "secret.read"
  | "app.write"
  | "app.delete"
  | "machine.write"
  | "machine.lease"
  | "machine.exec"
  | "image.upload"
  | "secret.write"
  | "secretkey.use"
  | "volume.write"
  | "volume.delete"
  | "network.write"
  | "postgres.write"
  | "postgres.restore"
  | "postgres.query"
  | "build.remote"
  | "wireguard.connect"
  | "credential.mint"
  | "credential.revoke"
  | "access.grant"
  | "store.destroy"
  | "spend.commit"
  | "user.write"
  | "write.other"

/** The Fly gate's rules take no condition. */
export const flyConditionKeys = [] as const
export type FlyConditionKey = (typeof flyConditionKeys)[number]

export type FlyActionMeta = ActionMeta<FlyConditionKey>

const limit = (minutes: number, uses: number): GrantLimit => ({ minutes, uses })
const quarter5 = limit(15, 5)
const hour5 = limit(60, 5)
const hour20 = limit(60, 20)
const hour100 = limit(60, 100)

const meta = (description: string, defaultMode: Mode, grantCap: GrantCap = "none"): FlyActionMeta => ({
  description,
  defaultMode,
  grantCap,
  locked: false,
  conditions: [],
})
const allow = (description: string, grantCap: GrantCap, capReason?: string): FlyActionMeta => ({
  ...meta(description, "allow", grantCap),
  ...(capReason === undefined ? {} : { capReason }),
})
const ask = (description: string, grantCap: GrantCap = "none"): FlyActionMeta => meta(description, "ask", grantCap)
const deny = (description: string): FlyActionMeta => meta(description, "deny")
const locked = (description: string): FlyActionMeta => ({ ...meta(description, "deny"), locked: true })
const withCapReason = (m: FlyActionMeta, reason: string): FlyActionMeta => ({ ...m, capReason: reason })
const loophole = (m: FlyActionMeta, risk: string, narrower?: string): FlyActionMeta => ({
  ...m,
  loophole: narrower === undefined ? { risk } : { risk, narrower },
})

const codeRisk = "The code runs with every secret of the app in its environment, and its answers leave Fly.io without scro."
const appNarrower = "Scope the rule to one app by name, or to a name prefix such as staging-*."

/** The action table (§6.4). */
export const flyActions: Readonly<Record<FlyActionName, FlyActionMeta>> = {
  read: allow(
    "List or get configuration: every read no other row names",
    hour100,
    "Configuration reads do not change state, so grants stay capped at 1 h and 100 uses.",
  ),
  "logs.read": allow(
    "Read an app's logs",
    hour100,
    "App logs are read-only, though output may contain sensitive runtime values, so grants stay capped at 1 h and 100 uses.",
  ),
  "secret.read": withCapReason(loophole(
    ask("Read a secret's value: app secrets with show_secrets, an add-on's password, a decrypted value", quarter5),
    "The secret in the answer works without scro.",
    appNarrower,
  ), "Secret values work outside scro, so grants stay capped at 15 min and 5 uses."),
  "app.write": withCapReason(ask("Create an app or change its settings, builds or deploy source", hour20), "App configuration changes affect deployments and build sources, so grants stay capped at 1 h and 20 uses."),
  "app.delete": withCapReason(ask("Delete an app that holds no volume", hour5), "Deleting an app stops its traffic and removes its secrets, images and addresses for good, so grants stay capped at 1 h and 5 uses."),
  "machine.write": withCapReason(loophole(
    ask("Change what an app's Machines run: create, update, start, stop or destroy a Machine, a release, an image push", limit(15, 50)),
    codeRisk,
    appNarrower,
  ), "Machine code runs with every app secret outside scro, so grants stay capped at 15 min and 50 uses."),
  "machine.lease": allow(
    "Take or release a Machine's lease, wait for its state, or record a release's status",
    hour100,
    "Leases, waits, and release status updates only coordinate deploys without changing code, so grants stay capped at 1 h and 100 uses.",
  ),
  "machine.exec": withCapReason(loophole(ask("Run a command on a Machine", quarter5), codeRisk, appNarrower), "Commands on a Machine can read every app secret outside scro, so grants stay capped at 15 min and 5 uses."),
  "image.upload": allow(
    "Upload an image layer to an app's repository, which serves nothing until a manifest names it",
    hour100,
    "Image layer uploads are content-addressed and serve nothing until a manifest names them, so grants stay capped at 1 h and 100 uses.",
  ),
  "secret.write": withCapReason(ask("Set or remove an app's secrets or secret keys", hour20), "Secret changes affect live runtime credentials, so grants stay capped at 1 h and 20 uses."),
  "secretkey.use": withCapReason(ask("Encrypt, sign or verify with an app's secret key", hour100), "Secret key operations use stored keys repeatedly without exposing them, capped at 1 h and 100 uses."),
  "volume.write": withCapReason(ask("Create, change, extend, fork or snapshot a volume", hour20), "Volume changes affect persistent storage and spend, so grants stay capped at 1 h and 20 uses."),
  "volume.delete": withCapReason(ask("Destroy a volume whose snapshots can restore it", hour5), "Destroying a volume interrupts workloads until restored, so grants stay capped at 1 h and 5 uses."),
  "network.write": withCapReason(loophole(
    ask("Change who can reach an app: IP addresses, egress addresses, certificates", quarter5),
    "A public address or a certificate opens the app to the internet.",
    appNarrower,
  ), "Network changes can expose an app publicly, so grants stay capped at 15 min and 5 uses."),
  "postgres.write": withCapReason(ask("Create or change a Managed Postgres cluster, its databases, users, extensions, backups or attachments", hour20), "Database cluster changes affect availability and access, so grants stay capped at 1 h and 20 uses."),
  "postgres.restore": withCapReason(ask("Restore a Managed Postgres cluster from a backup, which overwrites it", quarter5), "Restoring a cluster overwrites current data, so grants stay capped at 15 min and 5 uses."),
  "postgres.query": withCapReason(ask("Run SQL on a Managed Postgres database, which may read or write", hour100), "SQL queries can read or modify database rows, so grants stay capped at 1 h and 100 uses."),
  "build.remote": deny("Use a remote builder, which pushes with the token the agent holds: build with --local-only or --buildkit-addr"),
  "wireguard.connect": locked("Open the org's private network: WireGuard peers and SSH certificates, which work without scro"),
  "credential.mint": locked("Mint or read a credential that works without scro: access and deploy tokens, OIDC and KMS tokens, database passwords"),
  // The removals of `credential.mint` and `access.grant`, which hand out nothing (C34).
  "credential.revoke": withCapReason(ask("Delete a token, a WireGuard peer, a membership, an invitation or a trust", hour20), "Revoking credentials or access can break services relying on them, so grants stay capped at 1 h and 20 uses."),
  "access.grant": locked("Decide whom the org trusts: invitations, memberships, third-party token issuers, cross-org replays, moving an app"),
  "store.destroy": locked("Destroy a whole store irreversibly: an app that holds a volume, an org, a Postgres cluster or database, an add-on, a volume no snapshot restores"),
  "spend.commit": ask("Commit spend: a paid add-on or extension, or its plan"),
  "user.write": deny("Change the user's own account or session"),
  "write.other": withCapReason(ask("Any other operation the models name, keyed by its name", hour20), "Unclassified operations have unknown impact, so grants stay capped at 1 h and 20 uses."),
}

/** Every action the Fly classifier can emit, in table order. */
export const flyActionNames: ReadonlyArray<FlyActionName> = Object.keys(flyActions).filter((name): name is FlyActionName => Object.hasOwn(flyActions, name))

/** Actions an agent's proposal cannot make `allow` (§6.4, H). Every `deny` row counts too (`isFlyHighImpact`). */
export const flyHighImpactActions: ReadonlyArray<FlyActionName> = [
  "secret.read",
  "app.delete",
  "machine.write",
  "machine.exec",
  "volume.delete",
  "network.write",
  "postgres.restore",
  "spend.commit",
]

/** Whether an agent's proposal may not make `action` `allow`: a high-impact action, a `deny` row or a locked one. */
export const isFlyHighImpact = (action: FlyActionName): boolean => flyActions[action].defaultMode === "deny" || flyHighImpactActions.includes(action)
