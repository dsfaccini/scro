/**
 * The Azure gate's action table: each action's default mode, grant cap,
 * loophole warning and whether it is locked. Which operations land in which
 * action is `operations.ts`, `template.ts` and `vault.ts`.
 */
import type { GrantCap, GrantLimit } from "../grant"
import type { Mode } from "../mode"
import type { ActionMeta } from "../policy"

export const azureActionNames = [
  "read",
  "resource.write",
  "compute.power",
  "template.deploy",
  "resource.delete",
  "group.delete",
  "lock.delete",
  "secret.read",
  "secret.export",
  "secret.write",
  "secret.purge",
  "key.use",
  "credential.read",
  "credential.rotate",
  "code.run",
  "network.expose",
  "vault.access_write",
  "identity.use",
  "access.grant",
  "access.revoke",
  "access.grant_broad",
  "policy.write",
  "spend.commit",
  "subscription.cancel",
  "shell.open",
  "write.other",
] as const
export type AzureActionName = (typeof azureActionNames)[number]

export type AzureActionMeta = ActionMeta<never>

const hour20: GrantLimit = { minutes: 60, uses: 20 }

const meta = (description: string, defaultMode: Mode, grantCap: GrantCap = "none"): AzureActionMeta => ({
  description,
  defaultMode,
  grantCap,
  locked: false,
  conditions: [],
})
const ask = (description: string): AzureActionMeta => meta(description, "ask")
const timed = (description: string, defaultMode: Mode, capReason: string): AzureActionMeta => ({ ...meta(description, defaultMode, hour20), capReason })
const deny = (description: string): AzureActionMeta => meta(description, "deny")
const locked = (description: string): AzureActionMeta => ({ ...deny(description), locked: true })
const loophole = (m: AzureActionMeta, risk: string, narrower: string): AzureActionMeta => ({ ...m, loophole: { risk, narrower } })

export const azureActions: Readonly<Record<AzureActionName, AzureActionMeta>> = {
  read: timed(
    "Read metadata and logs, preview or validate a deployment, or list a Key Vault's names",
    "allow",
    "Metadata reads do not change state, so grants stay capped at 1 h and 20 uses.",
  ),
  "resource.write": timed(
    "Create or change a resource, a resource group or its tags",
    "ask",
    "Resource writes can add cost and replace settings, so grants stay capped at 1 h and 20 uses.",
  ),
  "compute.power": timed(
    "Start, stop, restart or deallocate a machine, a cluster or an app",
    "ask",
    "Stopping compute takes a service down, so grants stay capped at 1 h and 20 uses.",
  ),
  "template.deploy": ask("Deploy a template or a deployment stack"),
  "resource.delete": ask("Delete a resource"),
  "group.delete": ask("Delete a resource group with everything in it"),
  "lock.delete": ask("Delete a lock that keeps a resource from being changed or deleted"),
  "secret.read": timed(
    "Read a secret's value in a Key Vault",
    "ask",
    "A secret's value works outside scro once read, so grants stay capped at 1 h and 20 uses.",
  ),
  "secret.export": ask("Take a secret, key or certificate out of a Key Vault as a backup, or release a key"),
  "secret.write": timed(
    "Set, rotate, recover or soft-delete a secret, key or certificate in a Key Vault",
    "ask",
    "Replacing a secret can break what reads it, so grants stay capped at 1 h and 20 uses.",
  ),
  "secret.purge": deny("Delete a secret, key, certificate or Key Vault for good, before its retention ends"),
  "key.use": timed(
    "Sign, decrypt or unwrap with a Key Vault key",
    "ask",
    "Each use of a key can sign or decrypt anything, so grants stay capped at 1 h and 20 uses.",
  ),
  "credential.read": loophole(
    ask("Read a key, connection string, publishing profile, cluster login or shared access signature"),
    "What it returns works without scro until it is rotated or expires.",
    "Give the agent's service principal a data role on the resource, so it needs no key.",
  ),
  "credential.rotate": loophole(
    ask("Make a new key, password or token for a resource"),
    "The answer can hold the new key, which works without scro.",
    "Rotate the key in the Azure portal, and keep the agent on role-based access.",
  ),
  "code.run": ask("Run a command or script on a machine or cluster, or as a deployment script"),
  "network.expose": ask("Change who can reach a resource over the network: rules, peerings, public addresses or public access"),
  "vault.access_write": loophole(
    ask("Change a Key Vault's access policies"),
    "Whoever can change the access policies can give itself every secret in the vault.",
    "Move the vault to Azure role-based access, where a Contributor cannot open it.",
  ),
  "identity.use": ask("Attach a managed identity to a resource"),
  "access.grant": ask("Assign a role that cannot assign roles, on a resource group or narrower"),
  "access.revoke": ask("Remove a role assignment or another access grant"),
  "access.grant_broad": locked(
    "Assign an administrator role, assign any role on a subscription or wider, change a role definition, or let an outside identity sign in as a managed identity",
  ),
  "policy.write": ask("Change an Azure Policy definition, assignment or exemption"),
  "spend.commit": ask("Commit to spending: a reservation, a savings plan or Marketplace terms"),
  "subscription.cancel": deny("Cancel a subscription"),
  "shell.open": deny("Open a shell in a container or on a serial console"),
  "write.other": ask("Any other write"),
}
