/**
 * Plain, short output for a person or an agent reading a terminal. Every
 * string from scro passes through `escapeTerminal`.
 */
import {
  type ActionModes,
  type ActionsReply,
  type AgentApproval,
  type AgentApprovals,
  type AgentBlocksReply,
  type AgentFrozenBranch,
  type AgentGrants,
  type AgentProposal,
  type AgentProposals,
  type CanAnswer,
  type CanLookup,
  builtInMergeLabels,
  type GrantCap,
  type LookupAttempt,
  type LookupCredentialSource,
  loopholeText,
  type PolicyReply,
  type ProposalCreated,
  type Rule,
  type Targets,
  type UnfreezeRequested,
  type WhoamiGithub,
} from "@scro/core/github"
import type { GateActionsReply, GateActionView, GatePolicyReply } from "@scro/core"
import { Option, Schema } from "effect"
import type { CommsApproval, CommsApprovals } from "./comms"
import type { TokenCredential, TokenInfo, TokenReply } from "./keys/wire"
import type { WhoamiOutput } from "./operations"
import { escapeLines, escapeTerminal as e } from "./terminal"

const version = (v: number | null) => (v === null ? "the default policy (no signed version yet)" : `policy version ${v}`)

const formatTokenBlock = (token: TokenInfo): ReadonlyArray<string> => [
  "Token:",
  `  id: ${e(token.id)}`,
  ...(token.label === "" ? [] : [`  label: ${e(token.label)}`]),
  `  expires: ${e(token.expires_at)}`,
  `  bound: ${token.bound_at === null ? "unbound" : e(token.bound_at)}`,
]

/** 101 is an accepted WebSocket handshake. */
const upstreamSucceeded = (status: number): boolean => status === 101 || (status >= 200 && status < 300)

const formatCredentialEntry = (cred: TokenCredential): ReadonlyArray<string> => {
  if (cred.status === "deleted") return [`  ${e(cred.id)} (deleted)`]
  const meta = [
    ...(cred.preset === undefined ? [] : [`preset=${e(cred.preset)}`]),
    ...(cred.gate === undefined ? [] : [`gate=${e(cred.gate)}`]),
    ...(cred.group === undefined ? [] : [`group=${e(cred.group)}`]),
    ...(cred.label === undefined ? [] : [`label=${e(cred.label)}`]),
    ...(cred.env === undefined || cred.env.length === 0 ? [] : [`env=${cred.env.map(e).join(", ")}`]),
    ...(cred.hosts === undefined || cred.hosts.length === 0 ? [] : [`hosts=${cred.hosts.map(e).join(", ")}`]),
  ]
  const lines = [`  ${e(cred.id)}${meta.length === 0 ? "" : `  ${meta.join("  ")}`}`]
  if (cred.upstream !== undefined && cred.upstream !== null) {
    const missingPerm = cred.upstream.last_401_missing_permission
    const refusedReason =
      missingPerm === undefined || missingPerm === ""
        ? "the provider refused the key on that request (revoked, expired, or missing a permission for that route)"
        : missingPerm === "missing_permissions"
          ? "restricted key missing a permission for that route (key is valid)"
          : `restricted key missing permission ${e(missingPerm)} (key is valid)`
    if (cred.upstream.last_status === 401) {
      lines.push(`    last upstream: 401 at ${e(cred.upstream.last_at)}: ${refusedReason}`)
    } else {
      lines.push(`    last upstream: ${cred.upstream.last_status} at ${e(cred.upstream.last_at)}`)
      if (cred.upstream.last_401_at !== null) {
        if (upstreamSucceeded(cred.upstream.last_status)) {
          const note =
            missingPerm === undefined || missingPerm === ""
              ? ""
              : missingPerm === "missing_permissions"
                ? " (restricted key missing a permission)"
                : ` (restricted key missing permission ${e(missingPerm)})`
          lines.push(`    last 401 at ${e(cred.upstream.last_401_at)}${note}, later requests succeeded`)
        } else {
          lines.push(`    last 401 at ${e(cred.upstream.last_401_at)}: ${refusedReason}`)
        }
      }
    }
  }
  return lines
}

const formatCredentialsBlock = (credentials: ReadonlyArray<TokenCredential>): ReadonlyArray<string> => [
  "Credentials:",
  ...(credentials.length === 0 ? ["  none"] : credentials.flatMap(formatCredentialEntry)),
]

const heldText = (held: boolean | null): string =>
  held === true ? "in vault" : held === false ? "not in the vault" : "vault unreadable"

const formatGithubLookupsBlock = (github: WhoamiGithub): ReadonlyArray<string> => {
  const lines = ["GitHub lookups:"]
  if (github.lookups.credential === null) {
    lines.push(`  read credential: none (from ${e(github.lookups.from)})`)
  } else {
    lines.push(`  read credential: ${e(github.lookups.credential)} (from ${e(github.lookups.from)}, ${heldText(github.lookups.held)})`)
  }
  for (const entry of github.credentials) {
    lines.push(`  owner ${e(entry.owner)}: ${e(entry.credential)} (${heldText(entry.held)})`)
  }
  if (github.tokenCredentials !== undefined && github.tokenCredentials.length > 0 && github.lookups.credential !== null) {
    const offered = github.tokenCredentials.map(e).join(", ")
    const lookupCred = e(github.lookups.credential)
    if (github.lookups.held === false) {
      lines.push(`  your token offers ${offered}; lookups read with ${lookupCred}, which the vault does not hold`)
    } else if (!github.tokenCredentials.includes(github.lookups.credential)) {
      lines.push(`  your token offers ${offered}; lookups read with ${lookupCred}`)
    }
  }
  return lines
}

const formatPolicyVersionsBlock = (versions: Readonly<Record<string, number | null>>): ReadonlyArray<string> => {
  const entries = Object.entries(versions)
  const hasOtherSigned = entries.some(([gate, v]) => gate !== "github" && v !== null)
  if (!hasOtherSigned) return []
  const signed = entries.filter(([, v]) => v !== null)
  return ["Policy versions:", ...signed.map(([gate, v]) => `  ${e(gate)}: v${v}`)]
}

export const formatWhoami = (me: WhoamiOutput): ReadonlyArray<string> => [
  `machine ${e(me.agentId)}`,
  version(me.policyVersion),
  `approvals and proposals: ${e(me.origin)}`,
  ...(me.block === undefined ? [] : [`blocked: ${e(me.block.message)}`]),
  ...(me.instanceBlock === undefined ? [] : [`blocked: ${e(me.instanceBlock.message)}`]),
  ...(me.policyVersions === undefined ? [] : formatPolicyVersionsBlock(me.policyVersions)),
  ...(me.token === undefined ? [] : formatTokenBlock(me.token)),
  ...(me.credentials === undefined ? [] : formatCredentialsBlock(me.credentials)),
  ...(me.github === undefined ? [] : formatGithubLookupsBlock(me.github)),
]

const modesText = (modes: ActionModes): string => {
  switch (modes._tag) {
    case "Locked":
      return "deny (locked)"
    case "Anywhere":
      return modes.mode
    case "ByOwner": {
      const other =
        modes.otherWithToken === undefined
          ? modes.other
          : `${modes.other} (no token covers them; ${modes.otherWithToken} once one does)`
      if (modes.otherWithToken === undefined && modes.listed.every((l) => l.mode === modes.other)) return other
      const listed = modes.listed.map((l) => `${e(l.owner)} ${l.mode}`)
      return [...listed, `other owners ${other}`].join(", ")
    }
  }
}

export const capText = (cap: GrantCap): string => (cap === "none" ? "none" : `${cap.minutes} min / ${cap.uses} uses`)

export const formatActions = (reply: ActionsReply): ReadonlyArray<string> => {
  const width = Math.max(...reply.actions.map((a) => a.name.length))
  return [
    `GitHub: ${version(reply.policyVersion)}; mode on a plain target, see scro policy show for the rules`,
    ...reply.actions.map((a) => `${a.name.padEnd(width)}  ${modesText(a.modes)}  — ${e(a.description)}`),
    "To change the policy, propose edits: scro policy propose --help shows each edit kind;",
    "scro policy actions --json adds each action's conditions and built-in grant cap.",
    "Another gate's actions: scro policy actions --gate <gate>, such as aws or hetzner.",
  ]
}

const gateActionNote = (action: GateActionView): string =>
  action.locked ? "locked" : action.highImpact ? "high impact" : ""

export const formatGateActions = (reply: GateActionsReply): ReadonlyArray<string> => {
  const gate = e(reply.gate)
  const width = Math.max(...reply.actions.map((a) => a.name.length))
  const noteWidth = Math.max(...reply.actions.map((a) => gateActionNote(a).length))
  return [
    `${gate}: ${version(reply.policyVersion)}; the rules set each action's mode: scro policy show --gate ${gate}`,
    ...reply.actions.map((a) => `${e(a.name).padEnd(width)}  ${gateActionNote(a).padEnd(noteWidth)}  — ${e(a.description)}`),
    `To change the policy, propose edits: scro policy propose --gate ${gate} edits.json --reason "…".`,
    `scro policy actions --gate ${gate} --json adds one example of each edit kind, and each action's conditions and grant caps.`,
  ]
}

const ruleText = (rule: Rule): string => {
  const when = Object.entries(rule.when ?? {}).map(([key, value]) => `${key}=${e(String(value))}`)
  return [`${rule.mode} ${e(rule.action)} on ${e(rule.repo)}`, ...when].join(" ")
}

export const formatPolicy = (reply: PolicyReply): ReadonlyArray<string> => {
  const { policy } = reply
  const signed = reply.signedAt === null ? "" : `, signed ${new Date(reply.signedAt).toISOString()}`
  const list = (items: ReadonlyArray<string>) => (items.length === 0 ? "none" : items.map(e).join(", "))
  return [
    `${version(reply.version)}${signed}`,
    `listed owners: ${list(policy.owners)}`,
    `gate labels: ${list(policy.gateLabels)}`,
    `merge labels (adding one that is a gate label freezes the PR's head branch): ${list([...builtInMergeLabels, ...(policy.mergeLabels ?? [])])}`,
    `grant caps: ${policy.grantCaps.length === 0 ? "built-in" : policy.grantCaps.map((c) => `${c.action} ${capText(c.cap)}`).join(", ")}`,
    `grant durations: ${policy.grantDurations === undefined ? "built-in" : policy.grantDurations.map((m) => `${m} min`).join(", ")}`,
    `chatops: ${
      policy.chatops.length === 0
        ? "none"
        : policy.chatops
            .map((c) => {
              const parts = [
                ...(c.match === "word" ? ["whole word"] : []),
                ...(c.wordRepos !== undefined && c.wordRepos.length > 0
                  ? [`whole word in ${c.wordRepos.map(e).join(", ")}`]
                  : []),
              ]
              return `${e(c.command)}${parts.length === 0 ? "" : ` (${parts.join("; ")})`} → ${c.action}`
            })
            .join(", ")
    }`,
    "rules (the most specific match wins; ties take the strictest mode):",
    ...policy.rules.flatMap((rule, i) => [
      `  ${i + 1}. ${ruleText(rule)}`,
      ...reply.loopholes
        .filter((l) => l.rule === i)
        .map(({ action, loophole }) => `     loophole warning, ${e(action)}: ${e(loopholeText(loophole))}`),
      ...(reply.shadowWarnings ?? [])
        .filter((w) => w.rule === i)
        .map((w) => `     shadow warning: ${e(w.message)}`),
    ]),
  ]
}

const PolicyRules = Schema.Struct({ rules: Schema.Array(Schema.Unknown) })

/** Another gate's policy: its rules as `RemoveRule` takes them, each with its loophole warnings, then the rest of the policy as JSON. */
export const formatGatePolicy = (reply: GatePolicyReply): ReadonlyArray<string> => {
  const signed = reply.signedAt === null ? "" : `, signed ${new Date(reply.signedAt).toISOString()}`
  const fields = Schema.decodeUnknownOption(Schema.Record(Schema.String, Schema.Unknown))(reply.policy)
  const rules = Option.match(Schema.decodeUnknownOption(PolicyRules)(reply.policy), { onNone: () => [], onSome: (p) => p.rules })
  const rest = Option.match(fields, { onNone: () => [], onSome: (f) => Object.entries(f).filter(([key]) => key !== "rules") })
  return [
    `${e(reply.gate)}: ${version(reply.version)}${signed}`,
    ...rest.map(([key, value]) => `${e(key)}: ${e(JSON.stringify(value))}`),
    "rules (the most specific match wins; ties take the strictest mode), each as RemoveRule takes it:",
    ...rules.flatMap((rule, i) => [
      `  ${i + 1}. ${e(JSON.stringify(rule))}`,
      ...reply.loopholes
        .filter((l) => l.rule === i)
        .map(({ action, loophole }) => `     loophole warning, ${e(action)}: ${e(loopholeText(loophole))}`),
      ...(reply.shadowWarnings ?? [])
        .filter((w) => w.rule === i)
        .map((w) => `     shadow warning: ${e(w.message)}`),
    ]),
  ]
}

export const targetText = (targets: Targets): string => {
  const where = `${targets.repo ?? targets.owner ?? ""}${targets.pr === undefined ? "" : `#${targets.pr}`}`
  const rest = Object.entries(targets).flatMap(([key, value]) =>
    ["repo", "owner", "pr"].includes(key) || value === undefined ? [] : [`${key} ${String(value)}`],
  )
  return e([where, ...rest].filter((p) => p !== "").join(" "))
}

const lookupSourceText = (source: LookupCredentialSource): string => {
  switch (source) {
    case "map":
      return "owner credential"
    case "read":
      return "policy read credential"
    case "fallback":
      return "fallback credential"
  }
}

const formatLookupAttempt = (attempt: LookupAttempt): string => {
  const cred = attempt.credential === undefined ? "no credential" : e(attempt.credential)
  const notes = [
    ...(attempt.from === undefined ? [] : [lookupSourceText(attempt.from)]),
    ...(attempt.proxyCode === "credential_retired" || attempt.proxyCode === "credential_unknown" ? ["not in the vault"] : []),
  ]
  const who = notes.length === 0 ? cred : `${cred} (${notes.join(", ")})`
  const result =
    attempt.proxyStatus !== undefined
      ? `proxy ${attempt.proxyStatus}${attempt.proxyCode === undefined ? "" : ` ${e(attempt.proxyCode)}`}`
      : attempt.detail !== undefined
        ? e(attempt.detail)
        : attempt.reason
  return `    with ${who} → ${result}`
}

const formatCanLookup = (lookup: CanLookup): ReadonlyArray<string> => {
  if (lookup.status === "skipped") return []
  const first = lookup.attempts?.[0]
  const req =
    first?.method !== undefined && first.path !== undefined
      ? `: ${e(first.method)} ${e(first.path)}`
      : lookup.detail === undefined
        ? ""
        : `: ${e(lookup.detail)}`
  return [
    `  lookup ${e(lookup.lookup)} ${e(lookup.key)}${req}`,
    ...(lookup.attempts ?? []).map(formatLookupAttempt),
    ...(lookup.next === undefined ? [] : [`  next: ${e(lookup.next)}`]),
  ]
}

export const formatCan = (answer: CanAnswer): ReadonlyArray<string> => [
  ...escapeLines(answer.message),
  ...answer.actions.map((a) => {
    const name = a.operation === undefined ? a.action : `${a.action}:${a.operation}`
    const target = targetText(a.targets)
    return `  ${e(name)}${target === "" ? "" : ` on ${target}`}: ${a.mode} (${e(a.reason)})`
  }),
  ...(answer.lookups ?? []).flatMap(formatCanLookup),
  ...(answer.note === undefined ? [] : escapeLines(answer.note)),
]

export const formatProposalCreated = (created: ProposalCreated): ReadonlyArray<string> => [
  `proposal ${e(created.id)} is open. Nothing changes until the person signs it at`,
  `  ${e(created.url)}`,
  ...created.noEffect.map((line) => `warning: ${e(line)}`),
  ...(created.shadowWarnings ?? []).map((w) => `warning: rule ${w.rule + 1} (${e(w.ruleText)}): ${e(w.message)}`),
]

export const formatUnfreezeRequested = (asked: UnfreezeRequested): ReadonlyArray<string> => [e(asked.message)]

const proposalState = (p: AgentProposal): string => {
  switch (p.state._tag) {
    case "Open":
      return p.stale ? "open (stale: the policy changed since)" : "open"
    case "Applied":
      return p.state.edits === undefined
        ? `applied as version ${p.state.version}`
        : `applied as version ${p.state.version}, edits ${p.state.edits.map((i) => i + 1).join(", ")} only; the person left the others out`
    case "Rejected":
      return p.state.reason === undefined ? "rejected" : `rejected; the person says: ${e(p.state.reason)}`
    case "Withdrawn":
      return "withdrawn"
  }
}

export const formatProposalWithdrawn = (proposal: AgentProposal): ReadonlyArray<string> => [
  `withdrawn proposal ${e(proposal.id)} (${e(proposal.gate)})`,
]

export const formatProposals = (reply: AgentProposals): ReadonlyArray<string> =>
  reply.proposals.length === 0
    ? ["no proposals from this agent"]
    : reply.proposals.map((p) => `${e(p.id)}  ${e(p.gate)}  ${proposalState(p)}  ${e(p.reason)}`)

export const formatApproval = (approval: Pick<AgentApproval, "id" | "summary" | "message">): ReadonlyArray<string> => [
  ...escapeLines(approval.message),
  `  ${e(approval.id)}  ${e(approval.summary)}`,
]

const formatTable = (headers: ReadonlyArray<string>, rows: ReadonlyArray<ReadonlyArray<string>>): ReadonlyArray<string> => {
  const escaped = rows.map((row) => row.map((cell) => e(cell)))
  const widths = headers.map((header, i) => Math.max(header.length, ...escaped.map((row) => (row[i] ?? "").length)))
  const render = (cells: ReadonlyArray<string>) =>
    cells.map((cell, i) => (i === cells.length - 1 ? cell : cell.padEnd(widths[i] ?? 0))).join("  ")
  return [render(headers), widths.map((w) => "-".repeat(w)).join("  "), ...escaped.map(render)]
}

const credentialService = (cred: TokenCredential): string =>
  cred.status === "deleted" ? "deleted" : cred.preset !== undefined && cred.preset !== "" ? cred.preset : "custom"

export const formatKeyList = (reply: TokenReply): ReadonlyArray<string> => {
  if (reply.credentials.length === 0) return ["no keys on this token"]
  const idWidth = Math.max(...reply.credentials.map((c) => e(c.id).length))
  const serviceWidth = Math.max(...reply.credentials.map((c) => e(credentialService(c)).length))
  return reply.credentials.map((cred) => {
    const id = e(cred.id).padEnd(idWidth)
    const service = e(credentialService(cred))
    if (cred.status === "deleted") return `${id}  ${service}`
    const rest = [
      ...(cred.label === undefined || cred.label === "" ? [] : [e(cred.label)]),
      ...(cred.env === undefined || cred.env.length === 0 ? [] : [cred.env.map(e).join(", ")]),
    ]
    return rest.length === 0 ? `${id}  ${service}` : `${id}  ${service.padEnd(serviceWidth)}  ${rest.join("  ")}`
  })
}

export const formatKeyListTable = (reply: TokenReply): ReadonlyArray<string> => {
  if (reply.credentials.length === 0) return ["no keys on this token"]
  return formatTable(
    ["ID", "SERVICE", "LABEL", "ENV"],
    reply.credentials.map((cred) =>
      cred.status === "deleted"
        ? [cred.id, "deleted", "-", "-"]
        : [
            cred.id,
            credentialService(cred),
            cred.label === undefined || cred.label === "" ? "-" : cred.label,
            cred.env === undefined || cred.env.length === 0 ? "-" : cred.env.join(", "),
          ],
    ),
  )
}

export const formatActionsTable = (reply: ActionsReply): ReadonlyArray<string> =>
  formatTable(
    ["ACTION", "MODE", "DESCRIPTION"],
    reply.actions.map((a) => [a.name, modesText(a.modes), a.description]),
  )

export const formatGateActionsTable = (reply: GateActionsReply): ReadonlyArray<string> =>
  formatTable(
    ["ACTION", "NOTE", "DESCRIPTION"],
    reply.actions.map((a) => [a.name, gateActionNote(a), a.description]),
  )

export const formatProposalsTable = (reply: AgentProposals): ReadonlyArray<string> =>
  reply.proposals.length === 0
    ? ["no proposals from this agent"]
    : formatTable(
        ["ID", "GATE", "STATE", "REASON"],
        reply.proposals.map((p) => [p.id, p.gate, proposalState(p), p.reason]),
      )

const approvalTurnText = (a: AgentApproval | CommsApproval): string => {
  const turn = "turn_state" in a ? a.turn_state : undefined
  if (turn !== undefined && turn !== "waiting_for_person") return ` [${turn}]`
  return ""
}

const approvalRemainingText = (a: AgentApproval | CommsApproval): string => {
  const rem = "remainingApprovedSeconds" in a ? a.remainingApprovedSeconds : undefined
  if (a.status === "approved" && typeof rem === "number" && rem > 0) return ` (${Math.ceil(rem)}s left)`
  return ""
}

export const formatApprovalsTable = (reply: AgentApprovals | CommsApprovals): ReadonlyArray<string> => {
  const rows =
    reply.approvals.length === 0
      ? ["no approvals"]
      : formatTable(
          ["ID", "STATUS", "TURN", "SUMMARY", "URL"],
          reply.approvals.map((a) => {
            const turn = a.status === "pending" && "turn_state" in a && a.turn_state !== undefined ? a.turn_state : "-"
            const status = `${a.status}${approvalRemainingText(a)}`
            return [a.id, status, turn, a.summary, a.status === "pending" ? a.url : "-"]
          }),
        )
  return reply.next ? [...rows, `more available: --before ${e(reply.next)}`] : rows
}

/** Each approval on one line, and under it the next step, as `scro approval wait` prints it (persona-03 §8). */
export const formatApprovals = (reply: AgentApprovals | CommsApprovals): ReadonlyArray<string> => {
  const rows =
    reply.approvals.length === 0
      ? ["no approvals"]
      : reply.approvals.flatMap((a) => [
          [
            e(a.id),
            `${a.status}${approvalTurnText(a)}${approvalRemainingText(a)}`,
            e(a.summary),
            ...(a.status === "pending" ? [e(a.url)] : []),
          ].join("  "),
          ...escapeLines(a.message).map((line) => `  ${line}`),
        ])
  return reply.next ? [...rows, `more available: scro approval list --before ${e(reply.next)}`] : rows
}

export const formatGrants = (reply: AgentGrants): ReadonlyArray<string> =>
  reply.grants.length === 0
    ? ["no active grants"]
    : reply.grants.flatMap((g) => [
        [
          e(g.id),
          e(g.gate),
          e(g.action),
          `${g.used}/${g.uses} uses`,
          `expires ${new Date(g.expiresAt).toISOString()}`,
          ...(g.groupId === undefined ? [] : [`scope=${e(g.groupId)}`]),
        ].join("  "),
        `  ${e(g.reach)}`,
      ])

export const formatGrantsTable = (reply: AgentGrants): ReadonlyArray<string> =>
  reply.grants.length === 0
    ? ["no active grants"]
    : formatTable(
        ["ID", "GATE", "ACTION", "USES", "EXPIRES", "REACH"],
        reply.grants.map((g) => [
          g.id,
          g.gate,
          g.action,
          `${g.used}/${g.uses}`,
          new Date(g.expiresAt).toISOString(),
          g.reach,
        ]),
      )

const freezeTriggerText = (f: AgentFrozenBranch): string =>
  f.command !== undefined ? `command ${f.command}` : f.label !== undefined ? `label ${f.label}` : "auto-merge"

export const formatFrozenBranches = (frozenBranches: ReadonlyArray<AgentFrozenBranch>): ReadonlyArray<string> =>
  frozenBranches.length === 0
    ? ["no frozen branches"]
    : frozenBranches.map((f) => {
        const where = f.repo === f.prRepo ? f.branch : `${f.branch} in ${f.repo}`
        const asked = f.unfreezeAsked ? "  unfreeze asked" : ""
        return `${e(`${f.prRepo}#${f.pr}`)}  ${e(where)}  ${e(f.headSha.slice(0, 12))}  ${e(freezeTriggerText(f))}${asked}`
      })

export const formatFrozenBranchesTable = (frozenBranches: ReadonlyArray<AgentFrozenBranch>): ReadonlyArray<string> =>
  frozenBranches.length === 0
    ? ["no frozen branches"]
    : formatTable(
        ["PR", "BRANCH", "HEAD", "TRIGGER", "UNFREEZE ASKED"],
        frozenBranches.map((f) => [
          `${f.prRepo}#${f.pr}`,
          f.repo === f.prRepo ? f.branch : `${f.branch} in ${f.repo}`,
          f.headSha.slice(0, 12),
          freezeTriggerText(f),
          f.unfreezeAsked ? "yes" : "no",
        ]),
      )

export const formatBlocks = (reply: AgentBlocksReply): ReadonlyArray<string> => {
  const lines: Array<string> = []
  if (reply.block !== null) lines.push(`blocked: ${e(reply.block.message)}`)
  if (reply.instanceBlock !== null) lines.push(`blocked: ${e(reply.instanceBlock.message)}`)
  if (reply.standingDenies.length > 0) {
    lines.push("Standing denies:")
    for (const d of reply.standingDenies) {
      const reason = d.denyReason === undefined ? "" : ` — ${e(d.denyReason)}`
      lines.push(`  ${e(d.approvalId)}  ${e(d.gate)}  until ${new Date(d.until).toISOString()}  ${e(d.summary)}${reason}`)
    }
  }
  if (reply.frozenBranches.length > 0) {
    lines.push("Frozen branches:")
    for (const line of formatFrozenBranches(reply.frozenBranches)) lines.push(`  ${line}`)
  }
  return lines.length === 0 ? ["no active blocks, standing denies or frozen branches"] : lines
}
