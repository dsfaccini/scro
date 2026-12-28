/**
 * What a grant or a rule that covers any request of an action lets the agent
 * do, in words that go before its target: `deploy any code to` the Worker api.
 * Write each from every operation the action takes, deletes included, and not from
 * the action's description: the words must never say less than the yes allows.
 * A pair adds the words for a yes with no one target. An action with none reads `run any <action> operation on`.
 */
import type { ReachChip, ReachPhrase } from "../sentence"
import type { RailwayActionName } from "./actions"

export const railwayReachWords: Partial<Readonly<Record<RailwayActionName, ReachPhrase>>> = {
  read: "read any configuration of",
  "telemetry.send": "send any CLI usage event for",
  "account.activity": "mark anything read or starred on",
  "secret.read": "read any variable or secret of",
  "data.read": "read any log, trace, metric, usage or output of",
  "variable.write": "set or delete any variable of",
  "service.create": ["create any service in", "create any service"],
  "service.deploy": ["deploy, redeploy, roll back or change the kind of anything on", "deploy, redeploy, roll back or change the kind of any service"],
  "deployment.control": "restart, stop, sleep, cancel or remove any deployment, or run any cron, of",
  "service.source_write": ["change any code source or command of", "change any service's code source or commands"],
  "service.settings_write": ["change any setting of, or disconnect the code source of,", "change any service setting, or disconnect any service's code source,"],
  "service.delete": ["delete", "delete any service with no volume"],
  "environment.write": ["create, copy, rename or change", "create, copy, rename or change any environment"],
  "environment.delete": ["delete", "delete any environment with no volume and no bucket"],
  "network.expose": ["open any port or public URL to the internet on", "open any port or public URL of any service or sandbox to the internet"],
  "domain.write": "delete any domain or TCP proxy, or reissue any certificate, of",
  "network.write": "change any private networking or static outbound IP of",
  "edge.cache_write": "change or purge any CDN cache of",
  "edge.security_write": "change any edge rule or authentication of",
  "volume.write": "create, attach, detach, resize, change or back up any volume, or change any backup schedule, of",
  "bucket.write": "create or change any bucket, or set prefix expiry rules that delete its files, of",
  "volume.restore": "restore any volume backup or point in time of",
  "backup.delete": "delete any volume backup of",
  "database.write": "change any managed database or cluster of",
  "project.write": ["create or change any setting of", "create or claim any project, or change any project setting,"],
  "template.write": ["change, clone, unpublish or delete", "generate, change, clone, unpublish or delete any template"],
  "sandbox.write": ["copy, change, checkpoint or destroy", "create, copy, change, checkpoint or destroy any sandbox, checkpoint or sandbox template"],
  "sandbox.exec": ["run any command in", "run any command in any sandbox"],
  "cloud_agent.write": ["change, checkpoint, archive, sleep, wake or delete, or cancel any task of,", "create, change, checkpoint, archive, sleep, wake or delete any cloud agent or checkpoint, or cancel any task,"],
  "cloud_agent.dispatch": ["give any task to, answer, fork, deploy or publish the work of", "give any task to, answer, fork, deploy or publish the work of any cloud agent"],
  "signal.write": "create, change or delete any runtime flag of",
  "observability.write": "create, change or remove any dashboard or monitor of",
  "notification.write": "create, change, delete or test any notification rule of",
  "dns.record_write": ["create or change", "create or change any DNS record"],
  "dns.record_delete": ["delete", "delete any DNS record"],
  "dns.settings_write": "change any nameserver or renewal of",
  "email.routing_write": "change or remove any email forwarding of",
  "workspace.write": ["change any setting of", "change any workspace setting"],
  "credential.revoke": ["delete", "delete any token, SSH key or session"],
  "access.revoke": ["remove any member, access group, invitation, trusted domain or chat binding of, or leave,", "remove any member, access group, invitation, trusted domain or chat binding, or leave any project or workspace,"],
  "shell.service": ["open any shell on", "open any shell on any service"],
}

/** Short inline chips (`<= 3` words, `<= 36` chars) with full `scopeDetail` subtitles for wide Railway reach phrases. */
export const railwayReachChips: Partial<Readonly<Record<RailwayActionName, ReachChip>>> = {
  "telemetry.send": {
    chip: "send telemetry",
    scopeDetail: "Covers sending any CLI usage event.",
  },
  "account.activity": {
    chip: "mark activity",
    scopeDetail: "Covers marking anything read or starred.",
  },
  "secret.read": {
    chip: "read secrets",
    scopeDetail: "Covers reading any variable or secret.",
  },
  "data.read": {
    chip: "read data",
    scopeDetail: "Covers reading any log, trace, metric, usage or output.",
  },
  "variable.write": {
    chip: "manage variables",
    scopeDetail: "Covers setting or deleting any variable.",
  },
  "service.deploy": {
    chip: "deploy service",
    scopeDetail: "Covers deploying, redeploying, rolling back or changing the kind of anything on the service.",
  },
  "deployment.control": {
    chip: "control deployments",
    scopeDetail: "Covers restarting, stopping, sleeping, canceling or removing any deployment, or running any cron.",
  },
  "service.source_write": {
    chip: "change source",
    scopeDetail: "Covers changing any code source or command.",
  },
  "service.settings_write": {
    chip: "change settings",
    scopeDetail: "Covers changing any setting or disconnecting the code source.",
  },
  "environment.write": {
    chip: "manage environment",
    scopeDetail: "Covers creating, copying, renaming or changing the environment.",
  },
  "network.expose": {
    chip: "expose network",
    scopeDetail: "Covers opening any port or public URL to the internet.",
  },
  "domain.write": {
    chip: "manage domains",
    scopeDetail: "Covers deleting any domain or TCP proxy, or reissuing any certificate.",
  },
  "network.write": {
    chip: "manage network",
    scopeDetail: "Covers changing any private networking or static outbound IP.",
  },
  "edge.cache_write": {
    chip: "manage cache",
    scopeDetail: "Covers changing or purging any CDN cache.",
  },
  "edge.security_write": {
    chip: "manage edge",
    scopeDetail: "Covers changing any edge rule or authentication.",
  },
  "volume.write": {
    chip: "manage volume",
    scopeDetail: "Covers creating, attaching, detaching, resizing, changing or backing up any volume, or changing any backup schedule.",
  },
  "bucket.write": {
    chip: "manage bucket",
    scopeDetail: "Covers creating or changing any bucket, or setting prefix expiry rules that delete its files.",
  },
  "volume.restore": {
    chip: "restore volume",
    scopeDetail: "Covers restoring any volume backup or point in time.",
  },
  "backup.delete": {
    chip: "delete backup",
    scopeDetail: "Covers deleting any volume backup.",
  },
  "database.write": {
    chip: "manage database",
    scopeDetail: "Covers changing any managed database or cluster.",
  },
  "project.write": {
    chip: "manage project",
    scopeDetail: "Covers creating or changing any project setting.",
  },
  "template.write": {
    chip: "manage template",
    scopeDetail: "Covers changing, cloning, unpublishing or deleting the template.",
  },
  "sandbox.write": {
    chip: "manage sandbox",
    scopeDetail: "Covers copying, changing, checkpointing or destroying the sandbox.",
  },
  "cloud_agent.write": {
    chip: "manage agent",
    scopeDetail: "Covers changing, checkpointing, archiving, sleeping, waking or deleting, or canceling any task.",
  },
  "cloud_agent.dispatch": {
    chip: "dispatch agent",
    scopeDetail: "Covers giving any task to, answering, forking, deploying or publishing the work.",
  },
  "signal.write": {
    chip: "manage flags",
    scopeDetail: "Covers creating, changing or deleting any runtime flag.",
  },
  "observability.write": {
    chip: "manage monitoring",
    scopeDetail: "Covers creating, changing or removing any dashboard or monitor.",
  },
  "notification.write": {
    chip: "manage alerts",
    scopeDetail: "Covers creating, changing, deleting or testing any notification rule.",
  },
  "dns.settings_write": {
    chip: "change DNS settings",
    scopeDetail: "Covers changing any nameserver or renewal.",
  },
  "email.routing_write": {
    chip: "manage email",
    scopeDetail: "Covers changing or removing any email forwarding.",
  },
  "access.revoke": {
    chip: "revoke access",
    scopeDetail: "Covers removing any member, access group, invitation, trusted domain or chat binding, or leaving.",
  },
}

/** The kinds of resource a target names, in words. */
export const railwayTargetNames: Readonly<Record<string, string>> = {
  sandbox: "the sandbox",
  "dns-record": "the DNS record",
  "ssh-key": "the SSH key",
}
