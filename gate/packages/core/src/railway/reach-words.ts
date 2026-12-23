/**
 * What a grant or a rule that covers any request of an action lets the agent
 * do, in words that go before its target: `deploy any code to` the Worker api.
 * Each covers the whole action (`actions.ts`), so it never says less than the
 * yes does. A pair adds the words for a
 * yes with no one target. An action with none reads `run any <action> operation on`.
 */
import type { ReachPhrase } from "../sentence"
import type { RailwayActionName } from "./actions"

export const railwayReachWords: Partial<Readonly<Record<RailwayActionName, ReachPhrase>>> = {
  read: "read any configuration of",
  "telemetry.send": "send any CLI usage event for",
  "account.activity": "mark anything read or starred on",
  "secret.read": "read any variable or secret of",
  "data.read": "read any log, trace or output of",
  "variable.write": "set or delete any variable of",
  "service.create": ["create any service in", "create any service"],
  "service.deploy": ["deploy, redeploy or roll back anything on", "deploy, redeploy or roll back any service"],
  "deployment.control": "restart, stop, cancel or remove any deployment, or run any cron, of",
  "service.source_write": ["change any code source or command of", "change any service's code source or commands"],
  "service.settings_write": ["change any setting but the code source of", "change any service setting but the code source"],
  "service.delete": ["delete", "delete any service with no volume"],
  "environment.write": ["create, rename or change", "create, rename or change any environment"],
  "environment.delete": ["delete", "delete any environment with no volume and no bucket"],
  "network.expose": ["open any port to the internet on", "open any service port to the internet"],
  "domain.write": "delete any domain or TCP proxy, or reissue any certificate, of",
  "network.write": "change any private networking or static outbound IP of",
  "edge.cache_write": "change or purge any CDN cache of",
  "edge.security_write": "change any edge rule or authentication of",
  "volume.write": "create, attach, detach, resize or back up any volume of",
  "bucket.write": "create or change any bucket of",
  "volume.restore": "restore any volume backup of",
  "backup.delete": "delete any volume backup of",
  "database.write": "change any database cluster of",
  "project.write": ["create or change any setting of", "create or change any project"],
  "template.write": "generate, clone, unpublish or delete any template of",
  "sandbox.write": "create, destroy or checkpoint any sandbox of",
  "sandbox.exec": ["run any command in", "run any command in any sandbox"],
  "cloud_agent.write": "create, archive, sleep or delete any cloud agent of",
  "cloud_agent.dispatch": "give any task to, answer or publish the work of any cloud agent of",
  "signal.write": "change any runtime flag of",
  "observability.write": "change any dashboard or monitor of",
  "notification.write": "create, change, delete or test any notification rule of",
  "dns.record_write": ["create or change", "create or change any DNS record"],
  "dns.record_delete": ["delete", "delete any DNS record"],
  "dns.settings_write": "change any nameserver or renewal of",
  "email.routing_write": "change any email forwarding of",
  "workspace.write": ["change any setting of", "change any workspace setting"],
  "credential.revoke": ["delete", "delete any token, SSH key or session"],
  "access.revoke": "remove any member, access group or invitation of",
  "shell.service": ["open any shell on", "open any shell on any service"],
}

/** The kinds of resource a target names, in words. */
export const railwayTargetNames: Readonly<Record<string, string>> = {
  sandbox: "the sandbox",
  "dns-record": "the DNS record",
  "ssh-key": "the SSH key",
}
