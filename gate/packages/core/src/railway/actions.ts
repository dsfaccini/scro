/**
 * The Railway gate's action table (`docs/design/railway.md` §8.5, §8.6):
 * each action's default mode, grant cap, loophole warning and whether it is
 * locked. Which mutation lands in which action is `mutation-actions.ts`;
 * which selection is a secret read is `secrets.ts`.
 */
import type { GrantCap, GrantLimit } from "../grant"
import type { Mode } from "../mode"
import type { ActionMeta } from "../policy"

export type RailwayActionName =
  | "read"
  | "telemetry.send"
  | "account.activity"
  | "secret.read"
  | "data.read"
  | "variable.write"
  | "service.create"
  | "service.deploy"
  | "deployment.control"
  | "service.source_write"
  | "service.settings_write"
  | "service.delete"
  | "environment.write"
  | "environment.delete"
  | "network.expose"
  | "domain.write"
  | "network.write"
  | "edge.cache_write"
  | "edge.security_write"
  | "volume.write"
  | "bucket.write"
  | "volume.restore"
  | "backup.delete"
  | "database.write"
  | "project.write"
  | "project.delete"
  | "template.write"
  | "template.publish"
  | "sandbox.write"
  | "sandbox.exec"
  | "shell.service"
  | "cloud_agent.write"
  | "cloud_agent.dispatch"
  | "signal.write"
  | "observability.write"
  | "notification.write"
  | "dns.record_write"
  | "dns.record_delete"
  | "dns.settings_write"
  | "email.routing_write"
  | "workspace.write"
  | "workspace.policy_write"
  | "billing.write"
  | "user.write"
  | "credential.mint"
  | "credential.revoke"
  | "access.grant"
  | "access.revoke"
  | "project.transfer"
  | "project.make_public"
  | "store.destroy"
  | "write.other"

/** The Railway gate's rules name no condition yet: their scope is its targets (§8.3). */
export type RailwayActionMeta = ActionMeta<never>

const limit = (minutes: number, uses: number): GrantLimit => ({ minutes, uses })
const quarter5 = limit(15, 5)
const hour5 = limit(60, 5)
const hour20 = limit(60, 20)
const hour100 = limit(60, 100)

const meta = (description: string, defaultMode: Mode, grantCap: GrantCap = "none"): RailwayActionMeta => ({
  description,
  defaultMode,
  grantCap,
  locked: false,
  conditions: [],
})
const allow = (description: string, grantCap: GrantCap, capReason?: string): RailwayActionMeta => ({
  ...meta(description, "allow", grantCap),
  ...(capReason === undefined ? {} : { capReason }),
})
const ask = (description: string, grantCap: GrantCap = "none"): RailwayActionMeta => meta(description, "ask", grantCap)
const deny = (description: string): RailwayActionMeta => meta(description, "deny")
const locked = (description: string): RailwayActionMeta => ({ ...meta(description, "deny"), locked: true })
const withCapReason = (m: RailwayActionMeta, reason: string): RailwayActionMeta => ({ ...m, capReason: reason })
const loophole = (m: RailwayActionMeta, risk: string, narrower?: string): RailwayActionMeta => ({
  ...m,
  loophole: narrower === undefined ? { risk } : { risk, narrower },
})

const oneService = "Scope the rule to one service in one environment."
const codeRisk = "The new code reads every variable of the service, and what it sends leaves Railway without scro."

/** The action table (§8.5), with the loophole warnings (§8.6). */
export const railwayActions: Readonly<Record<RailwayActionName, RailwayActionMeta>> = {
  read: allow(
    "Read configuration: every query selection that holds no secret",
    hour100,
    "Configuration reads hold no secret values and do not change state, so grants stay capped at 1 h and 100 uses.",
  ),
  "telemetry.send": allow(
    "Send the Railway CLI's own usage events",
    hour100,
    "CLI usage telemetry changes no Railway resources, so grants stay capped at 1 h and 100 uses.",
  ),
  "account.activity": allow(
    "Mark notifications read or star a project",
    hour100,
    "Notification and favorite updates are low-impact and reversible, so grants stay capped at 1 h and 100 uses.",
  ),
  "secret.read": withCapReason(loophole(
    ask("Read variable values or another secret Railway answers", quarter5),
    "The values work without scro.",
    "Scope the rule to one service, or seal the variables, which then never come back.",
  ), "Secret values work outside scro, so grants stay capped at 15 min and 5 uses."),
  "data.read": withCapReason(ask("Read logs, traces or a cloud agent's output, which can print variables", hour100), "Logs and traces can contain variable values, so grants stay capped at 1 h and 100 uses."),
  "variable.write": withCapReason(loophole(
    ask("Set or delete variables, which redeploys the service unless told not to", hour20),
    "A variable can change the code the service runs, such as NODE_OPTIONS or RAILPACK_START_CMD, and that code reads every variable of the service.",
    oneService,
  ), "Variable changes can alter runtime code and redeploy services, so grants stay capped at 1 h and 20 uses."),
  "service.create": withCapReason(loophole(
    ask("Create services: from an image, a repo, a template or a compose file", hour20),
    "The image and the variables are the agent's choice, and that code reads every variable the service gets.",
    oneService,
  ), "Creating services incurs spend and runs agent-chosen code with secrets, so grants stay capped at 1 h and 20 uses."),
  "service.deploy": withCapReason(loophole(ask("Deploy, redeploy or roll back a service", quarter5), codeRisk, oneService), "Deployed code reads every service variable outside scro, so grants stay capped at 15 min and 5 uses."),
  "deployment.control": withCapReason(ask("Restart, stop, cancel or remove a deployment, or run a cron now", hour20), "Deployment controls affect live availability and scheduled jobs, so grants stay capped at 1 h and 20 uses."),
  "service.source_write": withCapReason(loophole(ask("Change what code a service runs: its source, build, start or pre-deploy command", quarter5), codeRisk, oneService), "Source changes alter what code runs with service secrets, so grants stay capped at 15 min and 5 uses."),
  "service.settings_write": withCapReason(ask("Change a service's other settings: replicas, regions, limits, restarts, healthchecks", hour20), "Service settings affect cost and availability, so grants stay capped at 1 h and 20 uses."),
  "service.delete": withCapReason(ask("Delete a service with no volume mounted", hour5), "Deleting a service stops live traffic immediately, so grants stay capped at 1 h and 5 uses."),
  "environment.write": withCapReason(ask("Create, rename or change an environment; a copy carries every variable", hour20), "Environment changes can copy secrets and affect deployments, so grants stay capped at 1 h and 20 uses."),
  "environment.delete": withCapReason(ask("Delete an environment with no volume and no bucket", hour5), "Deleting an environment removes all services inside it, so grants stay capped at 1 h and 5 uses."),
  "network.expose": withCapReason(loophole(ask("Open a port of a service or sandbox to the internet, such as with a domain or a TCP proxy", quarter5), "The port is open to anyone on the internet.", oneService), "Exposing a port opens it publicly, so grants stay capped at 15 min and 5 uses."),
  "domain.write": withCapReason(ask("Delete a domain or TCP proxy, or reissue a certificate", hour20), "Domain changes affect public routing and TLS certificates, so grants stay capped at 1 h and 20 uses."),
  "network.write": withCapReason(ask("Change private networking or static outbound IPs", hour20), "Network changes affect service connectivity and outbound identity, so grants stay capped at 1 h and 20 uses."),
  "edge.cache_write": withCapReason(ask("Change or purge a service's CDN cache", hour20), "Cache changes can increase origin load and alter responses, so grants stay capped at 1 h and 20 uses."),
  "edge.security_write": withCapReason(loophole(
    ask("Change a service's edge rules or Railway Authentication", quarter5),
    "Railway Authentication off, or an edge rule removed, opens the service to anyone.",
    oneService,
  ), "Edge security changes can expose a service publicly, so grants stay capped at 15 min and 5 uses."),
  "volume.write": withCapReason(ask("Create, attach, detach, resize or back up a volume", hour20), "Volume changes affect persistent storage and spend, so grants stay capped at 1 h and 20 uses."),
  "bucket.write": withCapReason(ask("Create or change a storage bucket", hour20), "Bucket changes affect stored data and access, so grants stay capped at 1 h and 20 uses."),
  "volume.restore": withCapReason(ask("Restore a volume backup into a new volume or service", hour5), "Restoring backups attaches historical data and consumes storage, so grants stay capped at 1 h and 5 uses."),
  "backup.delete": withCapReason(ask("Delete one volume backup", hour5), "Deleting backups removes recovery points permanently, so grants stay capped at 1 h and 5 uses."),
  "database.write": withCapReason(ask("Change a managed database cluster: point-in-time recovery, HA, remediation", hour5), "Database cluster changes affect durability and availability, so grants stay capped at 1 h and 5 uses."),
  "project.write": withCapReason(ask("Create or change a project; pull request deploys build every PR's branch", hour20), "Project changes can enable PR deploys and affect billing, so grants stay capped at 1 h and 20 uses."),
  "project.delete": ask("Schedule a project's deletion, which Railway keeps 48 hours"),
  "template.write": withCapReason(ask("Generate, clone, unpublish or delete a template", hour20), "Template changes affect shared deployment definitions, so grants stay capped at 1 h and 20 uses."),
  "template.publish": loophole(ask("Publish a template"), "The template's configuration becomes public.", "Publish from a project that holds no secret."),
  "sandbox.write": withCapReason(loophole(
    ask("Create, destroy or checkpoint a sandbox", hour20),
    "A sandbox's variables can reference any variable, and a command in it can print them.",
    "Scope the rule to one environment.",
  ), "Sandboxes can reference project variables and incur spend, so grants stay capped at 1 h and 20 uses."),
  "sandbox.exec": withCapReason(loophole(
    ask("Run a command in a sandbox", hour100),
    "The command can print every variable the sandbox received, references included.",
    "Scope the rule to one environment.",
  ), "Sandbox commands can read referenced variables, so grants stay capped at 1 h and 100 uses."),
  "shell.service": loophole(
    deny("Open a shell in a service's deployment"),
    "The shell runs outside scro and reads every variable of the service.",
    "Use a sandbox, or run the command in the service's start command.",
  ),
  "cloud_agent.write": withCapReason(ask("Create, archive, sleep or delete a Railway cloud agent", hour20), "Cloud agent lifecycle changes affect active tasks and spend, so grants stay capped at 1 h and 20 uses."),
  "cloud_agent.dispatch": withCapReason(loophole(
    ask("Give a Railway cloud agent a task, answer it, or deploy or publish its work", quarter5),
    "Railway's own agent then acts inside Railway, outside scro.",
    "Scope the rule to one environment.",
  ), "Dispatched cloud agents act outside scro, so grants stay capped at 15 min and 5 uses."),
  "signal.write": withCapReason(ask("Change a runtime flag the person's apps read", hour20), "Runtime flag changes alter live application behavior, so grants stay capped at 1 h and 20 uses."),
  "observability.write": withCapReason(ask("Change an observability dashboard or monitor", hour20), "Monitor changes can hide alerts or alter observability, so grants stay capped at 1 h and 20 uses."),
  "notification.write": withCapReason(loophole(
    ask("Create, change, delete or test a notification rule", quarter5),
    "A rule's webhook sends deploy and usage events to any URL.",
    "Scope the rule to one project.",
  ), "Notification rules can send event metadata to external webhooks, so grants stay capped at 15 min and 5 uses."),
  "dns.record_write": withCapReason(ask("Create or change a DNS record of a domain bought through Railway", hour20), "DNS writes can redirect domain traffic or mail, so grants stay capped at 1 h and 20 uses."),
  "dns.record_delete": withCapReason(ask("Delete a DNS record of a domain bought through Railway", hour20), "Deleting DNS records can break routing or verification, so grants stay capped at 1 h and 20 uses."),
  "dns.settings_write": withCapReason(ask("Change a Railway domain's nameservers or renewal", quarter5), "Domain DNS settings alter authority for the whole domain, so grants stay capped at 15 min and 5 uses."),
  "email.routing_write": withCapReason(loophole(
    ask("Change a Railway domain's email forwarding", quarter5),
    "A forward receives the domain's mail, its password resets among it.",
    "Scope the rule to one domain.",
  ), "Email forwarding changes can send sensitive mail outside the domain, so grants stay capped at 15 min and 5 uses."),
  "workspace.write": withCapReason(ask("Change a workspace's name or settings", hour5), "Workspace setting changes affect every project inside it, so grants stay capped at 1 h and 5 uses."),
  "workspace.policy_write": deny("Change a workspace's policies or two-factor enforcement"),
  "billing.write": deny("Change usage limits, plans or payouts"),
  "user.write": deny("Change the person's own account"),
  "credential.mint": locked("Mint a credential that works without scro: API and project tokens, SSH keys, passwords, login sessions"),
  // The removals of `credential.mint`, which hand out nothing (C34).
  "credential.revoke": withCapReason(ask("Delete a token, SSH key or session", hour20), "Revoking credentials can break services relying on them, so grants stay capped at 1 h and 20 uses."),
  "access.grant": locked("Decide whom the workspace trusts: members, roles, access groups, invites, trusted domains, the account email"),
  "access.revoke": withCapReason(ask("Remove a member, an access group or an invitation", hour20), "Removing access can lock out users or workflows, so grants stay capped at 1 h and 20 uses."),
  "project.transfer": locked("Move a project to another workspace"),
  "project.make_public": locked("Make a project public"),
  "store.destroy": locked("Destroy a whole store irreversibly: a project, volume, workspace or account"),
  "write.other": withCapReason(ask("Any other mutation, keyed by its field", hour20), "Unclassified mutations have unknown impact, so grants stay capped at 1 h and 20 uses."),
}

/** Every action the Railway classifier can emit, in table order. */
export const railwayActionNames: ReadonlyArray<RailwayActionName> = Object.keys(railwayActions).filter((name): name is RailwayActionName =>
  Object.hasOwn(railwayActions, name),
)

/** Actions an agent's proposal cannot make `allow` (§8.5, H). Every `deny` row counts too (`isRailwayHighImpact`). */
export const railwayHighImpactActions: ReadonlyArray<RailwayActionName> = [
  "secret.read",
  "variable.write",
  "service.create",
  "service.deploy",
  "service.source_write",
  "environment.write",
  "environment.delete",
  "network.expose",
  "edge.security_write",
  "backup.delete",
  "project.write",
  "project.delete",
  "template.publish",
  "sandbox.write",
  "sandbox.exec",
  "cloud_agent.dispatch",
  "notification.write",
  "dns.record_write",
  "dns.record_delete",
  "dns.settings_write",
  "email.routing_write",
  "workspace.policy_write",
]

/** Whether an agent's proposal may not make `action` `allow`: a high-impact action, a `deny` row or a locked one. */
export const isRailwayHighImpact = (action: RailwayActionName): boolean =>
  railwayActions[action].defaultMode === "deny" || railwayHighImpactActions.includes(action)
