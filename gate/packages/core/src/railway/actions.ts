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
const allow = (description: string): RailwayActionMeta => meta(description, "allow")
const ask = (description: string, grantCap: GrantCap = "none"): RailwayActionMeta => meta(description, "ask", grantCap)
const deny = (description: string): RailwayActionMeta => meta(description, "deny")
const locked = (description: string): RailwayActionMeta => ({ ...meta(description, "deny"), locked: true })
const loophole = (m: RailwayActionMeta, risk: string, narrower?: string): RailwayActionMeta => ({
  ...m,
  loophole: narrower === undefined ? { risk } : { risk, narrower },
})

const oneService = "Scope the rule to one service in one environment."
const codeRisk = "The new code reads every variable of the service, and what it sends leaves Railway without scro."

/** The action table (§8.5), with the loophole warnings (§8.6). */
export const railwayActions: Readonly<Record<RailwayActionName, RailwayActionMeta>> = {
  read: allow("Read configuration: every query selection that holds no secret"),
  "telemetry.send": allow("Send the Railway CLI's own usage events"),
  "account.activity": allow("Mark notifications read or star a project"),
  "secret.read": loophole(
    ask("Read variable values or another secret Railway answers", quarter5),
    "The values work without scro.",
    "Scope the rule to one service, or seal the variables, which then never come back.",
  ),
  "data.read": ask("Read logs, traces or a cloud agent's output, which can print variables", hour100),
  "variable.write": loophole(
    ask("Set or delete variables, which redeploys the service unless told not to", hour20),
    "A variable can change the code the service runs, such as NODE_OPTIONS or RAILPACK_START_CMD, and that code reads every variable of the service.",
    oneService,
  ),
  "service.create": loophole(
    ask("Create services: from an image, a repo, a template or a compose file", hour20),
    "The image and the variables are the agent's choice, and that code reads every variable the service gets.",
    oneService,
  ),
  "service.deploy": loophole(ask("Deploy, redeploy or roll back a service", quarter5), codeRisk, oneService),
  "deployment.control": ask("Restart, stop, cancel or remove a deployment, or run a cron now", hour20),
  "service.source_write": loophole(ask("Change what code a service runs: its source, build, start or pre-deploy command", quarter5), codeRisk, oneService),
  "service.settings_write": ask("Change a service's other settings: replicas, regions, limits, restarts, healthchecks", hour20),
  "service.delete": ask("Delete a service with no volume mounted", hour5),
  "environment.write": ask("Create, rename or change an environment; a copy carries every variable", hour20),
  "environment.delete": ask("Delete an environment with no volume and no bucket", hour5),
  "network.expose": loophole(ask("Open a service port to the internet: a domain or a TCP proxy", quarter5), "The port is open to anyone on the internet.", oneService),
  "domain.write": ask("Delete a domain or TCP proxy, or reissue a certificate", hour20),
  "network.write": ask("Change private networking or static outbound IPs", hour20),
  "edge.cache_write": ask("Change or purge a service's CDN cache", hour20),
  "edge.security_write": loophole(
    ask("Change a service's edge rules or Railway Authentication", quarter5),
    "Railway Authentication off, or an edge rule removed, opens the service to anyone.",
    oneService,
  ),
  "volume.write": ask("Create, attach, detach, resize or back up a volume", hour20),
  "bucket.write": ask("Create or change a storage bucket", hour20),
  "volume.restore": ask("Restore a volume backup into a new volume or service", hour5),
  "backup.delete": ask("Delete one volume backup", hour5),
  "database.write": ask("Change a managed database cluster: point-in-time recovery, HA, remediation", hour5),
  "project.write": ask("Create or change a project; pull request deploys build every PR's branch", hour20),
  "project.delete": ask("Schedule a project's deletion, which Railway keeps 48 hours"),
  "template.write": ask("Generate, clone, unpublish or delete a template", hour20),
  "template.publish": loophole(ask("Publish a template"), "The template's configuration becomes public.", "Publish from a project that holds no secret."),
  "sandbox.write": loophole(
    ask("Create, destroy or checkpoint a sandbox", hour20),
    "A sandbox's variables can reference any variable, and a command in it can print them.",
    "Scope the rule to one environment.",
  ),
  "sandbox.exec": loophole(
    ask("Run a command in a sandbox", hour100),
    "The command can print every variable the sandbox received, references included.",
    "Scope the rule to one environment.",
  ),
  "shell.service": loophole(
    deny("Open a shell in a service's deployment"),
    "The shell runs outside scro and reads every variable of the service.",
    "Use a sandbox, or run the command in the service's start command.",
  ),
  "cloud_agent.write": ask("Create, archive, sleep or delete a Railway cloud agent", hour20),
  "cloud_agent.dispatch": loophole(
    ask("Give a Railway cloud agent a task, answer it, or deploy or publish its work", quarter5),
    "Railway's own agent then acts inside Railway, outside scro.",
    "Scope the rule to one environment.",
  ),
  "signal.write": ask("Change a runtime flag the person's apps read", hour20),
  "observability.write": ask("Change an observability dashboard or monitor", hour20),
  "notification.write": loophole(
    ask("Create, change, delete or test a notification rule", quarter5),
    "A rule's webhook sends deploy and usage events to any URL.",
    "Scope the rule to one project.",
  ),
  "dns.record_write": ask("Create or change a DNS record of a domain bought through Railway", hour20),
  "dns.record_delete": ask("Delete a DNS record of a domain bought through Railway", hour20),
  "dns.settings_write": ask("Change a Railway domain's nameservers or renewal", quarter5),
  "email.routing_write": loophole(
    ask("Change a Railway domain's email forwarding", quarter5),
    "A forward receives the domain's mail, its password resets among it.",
    "Scope the rule to one domain.",
  ),
  "workspace.write": ask("Change a workspace's name or settings", hour5),
  "workspace.policy_write": deny("Change a workspace's policies or two-factor enforcement"),
  "billing.write": deny("Change usage limits, plans or payouts"),
  "user.write": deny("Change the person's own account"),
  "credential.mint": locked("Mint a credential that works without scro: API and project tokens, SSH keys, passwords, login sessions"),
  // The removals of `credential.mint`, which hand out nothing (C34).
  "credential.revoke": ask("Delete a token, SSH key or session", hour20),
  "access.grant": locked("Decide whom the workspace trusts: members, roles, access groups, invites, trusted domains, the account email"),
  "access.revoke": ask("Remove a member, an access group or an invitation", hour20),
  "project.transfer": locked("Move a project to another workspace"),
  "project.make_public": locked("Make a project public"),
  "store.destroy": locked("Destroy a whole store irreversibly: a project, volume, workspace or account"),
  "write.other": ask("Any other mutation, keyed by its field", hour20),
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
