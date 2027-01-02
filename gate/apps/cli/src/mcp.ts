/**
 * `scro mcp`: the CLI's operations as MCP tools over stdio, for agents
 * that call tools rather than shell commands, and the agent skill as a
 * resource under the MCP Skills extension (C252).
 */
import {
  ActionsReply,
  AgentApproval,
  AgentBlocksReply,
  AgentGrants,
  AgentProposal,
  AgentProposals,
  CanAnswer,
  editGuide,
  PolicyReply,
  ProposalCreated,
} from "@scro/core/github"
import {
  AuditExportKind,
  AuditExportPage,
  AuditExportStatusReply,
  GateActionsReply,
  GatePolicyReply,
} from "@scro/core"
import { Effect, Layer, Logger, Schema } from "effect"
import { McpProtocol, McpServer, Tool, Toolkit } from "effect/ai"
import packageJson from "../package.json" with { type: "json" }
import {
  ApprovalReplyResponse,
  CommsApproval,
  CommsApprovals,
  listApprovalsComms,
  replyToApproval,
  waitForApprovalComms,
} from "./comms"
import { ScroClient, type ClientError } from "./client"
import {
  canAction,
  canRequest,
  collectAuditExportPage,
  getGatePolicy,
  getPolicy,
  isGitHubGate,
  listActions,
  listBlocks,
  listGateActions,
  listGrants,
  listProposals,
  propose,
  proposePolicy,
  proposeToGate,
  requestAuditExport,
  type UsageError,
  waitForAuditExport,
  WhoamiOutput,
  whoamiWithToken,
  withdrawApproval,
  withdrawAuditExport,
  withdrawProposal,
} from "./operations"
import { referenceFiles, skillText } from "./setup/skill-files"

/**
 * scro's messages name CLI commands; an agent that calls these tools reads
 * the tool that does the same instead (persona-03 §7).
 */
const toolWords: ReadonlyArray<readonly [RegExp, string]> = [
  [/\brun scro (?:approval )?wait (\S+?)([,.;]?(?:\s|$))/g, "call wait_for_approval with id $1$2"],
  [/\bscro (?:approval )?wait (\S+?)([,.;]?(?:\s|$))/g, "wait_for_approval with id $1$2"],
  [/\bscro (?:approval )?withdraw (\S+?)([,.;]?(?:\s|$))/g, "withdraw_approval with id $1$2"],
  [/\bscro approval reply (\S+?)([,.;]?(?:\s|$))/g, "reply_to_approval with id $1$2"],
  [/\bscro policy withdraw (\S+?)([,.;]?(?:\s|$))/g, "withdraw_proposal with id $1$2"],
  [/\bscro (?:approval list|approvals) --pending\b/g, "the approvals tool with pending: true"],
  [/\bscro grant list\b/g, "the grants tool"],
  [/\bscro block list\b/g, "the blocks tool"],
  [/\bscro (?:policy actions|actions)(?: --json)?/g, "the actions tool"],
  [/\bscro (?:policy show|policy)(?: --json)?/g, "the policy tool"],
  [/\bscro (?:policy propose|propose) --help/g, "the propose_policy_change tool's description"],
  [/\bscro (?:policy proposals|proposals)\b/g, "the proposals tool"],
  [/\bscro (?:policy check|can)\b/g, "the can tool"],
]

/** `text` with each CLI command it names replaced by the MCP tool that does the same. */
export const asToolWords = (text: string): string =>
  toolWords
    .reduce((out, [pattern, replacement]) => out.replace(pattern, replacement), text)
    .replace(/(^|[.!?]\s+|\n)(the|call) /g, (_, before: string, word: string) => `${before}${word.charAt(0).toUpperCase()}${word.slice(1)} `)

const approvalInToolWords = (approval: AgentApproval): AgentApproval => ({
  ...approval,
  message: asToolWords(approval.message),
})

const canInToolWords = (answer: CanAnswer): CanAnswer => ({
  ...answer,
  message: asToolWords(answer.message),
  actions: answer.actions.map((a) => ({ ...a, reason: asToolWords(a.reason) })),
  ...(answer.lookups === undefined
    ? {}
    : {
        lookups: answer.lookups.map((l) => (l.next === undefined ? l : { ...l, next: asToolWords(l.next) })),
      }),
  ...(answer.note === undefined ? {} : { note: asToolWords(answer.note) }),
})

/** A call that failed; the message says what went wrong and what to try. */
export class ToolFailure extends Schema.TaggedError<ToolFailure>()("ToolFailure", { message: Schema.String }) {}

const optionalText = (description: string) => Schema.optionalKey(Schema.String.annotate({ description }))

const gateParameter = optionalText("The gate: github, the default, aws, gcp, googleworkspace, azure, cloudflare, railway, fly, hetzner, slack, ssbroker, polar, llm, mcp, pg or ssh")

/** The gate a tool call names, or `undefined` for GitHub's. */
const otherGate = (gate: string | undefined): string | undefined => (isGitHubGate(gate) ? undefined : gate)

const whoamiTool = Tool.make("whoami", {
  description:
    "Who scro thinks you are (the machine name the proxy process signs), your token's credentials, GitHub lookup credentials, active blocks on this caller, and which policy versions are in force across all policy-bearing gates. Call it first when a request fails with a scro message, to check your credentials and that your calls go through the proxy process.",
  success: WhoamiOutput,
  failure: ToolFailure,
}).annotate(Tool.Readonly, true)

const actionsTool = Tool.make("actions", {
  description:
    "Every action scro classifies a gate's requests into, GitHub's without gate (pr.merge, git.push, label.add, …), with its conditions and its built-in grant cap, and one example of each proposal edit kind of that gate. GitHub's actions also carry their mode under the policy in force: allow, ask (a person approves with a passkey) or deny; another gate's rules set the mode, which the policy tool shows. Use it to learn which steps of a plan will need the person, and before you write a proposal.",
  parameters: Schema.Struct({ gate: gateParameter }),
  success: Schema.Union([ActionsReply, GateActionsReply]),
  failure: ToolFailure,
}).annotate(Tool.Readonly, true)

const policyTool = Tool.make("policy", {
  description:
    "A gate's policy in force, GitHub's without gate, read-only: its rules, grant caps and, for GitHub, listed owners, gate labels and chatops commands; the loophole warnings beside its rules (loopholes: the rule's index, the action, the risk and a narrower alternative); and shadow warnings (shadowWarnings: rules that never take effect because an incomparable stricter rule matches every request they match, naming the shadowing rule and the missing \"*\" field to add). Read it before you propose a change with propose_policy_change.",
  parameters: Schema.Struct({ gate: gateParameter }),
  success: Schema.Union([PolicyReply, GatePolicyReply]),
  failure: ToolFailure,
}).annotate(Tool.Readonly, true)

const canTool = Tool.make("can", {
  description:
    "Dry run for an action on a target: would scro allow it now, ask the person, or deny it? It creates no approval. On ask, do the step anyway when the plan needs it and the person can approve; on deny, read the reason and change the plan.",
  parameters: Schema.Struct({
    action: Schema.String.annotate({
      description: "An action name such as pr.merge or git.push; write.other:<operationId> for unnamed writes",
    }),
    target: optionalText("owner/repo, owner/repo#number (PR or issue) or owner"),
    base: optionalText("PR base branch"),
    branch: optionalText("Branch a push or delete acts on"),
    tag: optionalText("Tag"),
    ref: optionalText("Ref a workflow is dispatched on"),
    label: optionalText("Label"),
    environment: optionalText("Deployment environment"),
    workflow: optionalText("Workflow file name, e.g. deploy.yml"),
    context: optionalText("Commit status context or check name"),
    secret: optionalText("Secret name"),
    variable: optionalText("Actions or agent variable name"),
    bot: optionalText("For bot.invoke: the bot's mention, e.g. @coderabbitai"),
    command: optionalText("For bot.invoke: the command after the mention, e.g. review"),
  }),
  success: CanAnswer,
  failure: ToolFailure,
}).annotate(Tool.Readonly, true)

const canRequestTool = Tool.make("can_request", {
  description:
    "Dry run for a raw GitHub HTTP request: what scro would answer if the proxy process sent it now. Use it when you call the REST or GraphQL API directly and want to know which actions the request is.",
  parameters: Schema.Struct({
    method: Schema.String.annotate({ description: "HTTP method, e.g. PUT" }),
    url: Schema.String.annotate({ description: "Full GitHub URL, e.g. https://api.github.com/repos/o/r/pulls/1/merge" }),
    body: optionalText("Request body text"),
    content_type: optionalText("Body content type; default application/json when there is a body"),
  }),
  success: CanAnswer,
  failure: ToolFailure,
}).annotate(Tool.Readonly, true)

const proposeTool = Tool.make("propose_policy_change", {
  description:
    "Propose a change to a gate's policy, GitHub's without gate, when the policy blocks work the person wants done. Pass either typed edits or a desired policy JSON body with base_version (from the policy tool). The person reviews the effective diff and signs it with a passkey on their device; nothing changes until then. Prefer this over asking the person to edit settings by hand. Propose the narrowest change that unblocks the work.",
  parameters: Schema.Struct({
    gate: gateParameter,
    edits: Schema.optionalKey(
      Schema.Array(Schema.Record(Schema.String, Schema.Unknown)).annotate({
        description: `1 to 50 edits applied in order to the gate's policy in force. GitHub's, one of each kind: ${editGuide.map((g) => JSON.stringify(g.example)).join(", ")}. The actions tool with the same gate lists that gate's edit kinds with an example of each, and each action's conditions and built-in grant cap. Omit when providing policy.`,
      }),
    ),
    policy: Schema.optionalKey(
      Schema.Record(Schema.String, Schema.Unknown).annotate({
        description:
          "Desired full policy JSON body (from the policy tool's policy field) to validate and lower into typed edits against base_version. Provide either edits or policy + base_version, not both.",
      }),
    ),
    base_version: Schema.optionalKey(
      Schema.NullOr(Schema.Int).annotate({
        description:
          "With policy: the exact policy version you read (integer, or null for the default policy before version 1). Stale versions are refused.",
      }),
    ),
    reason: Schema.String.annotate({ description: "Why the person should accept it, in one or two sentences" }),
  }),
  success: ProposalCreated,
  failure: ToolFailure,
})

const proposalsTool = Tool.make("proposals", {
  description:
    "Your proposals across all gates (or one gate when gate is set) and their state: open, stale (the policy changed since), applied, rejected or withdrawn. A rejected one may carry the person's reason: read it before you propose again.",
  parameters: Schema.Struct({ gate: gateParameter }),
  success: AgentProposals,
  failure: ToolFailure,
}).annotate(Tool.Readonly, true)

const withdrawProposalTool = Tool.make("withdraw_proposal", {
  description:
    "Withdraw an open policy proposal you filed (including a stale one), removing it from the person's pending queue and freeing its open slot.",
  parameters: Schema.Struct({
    id: Schema.String.annotate({ description: "The proposal id from the proposals tool" }),
  }),
  success: AgentProposal,
  failure: ToolFailure,
})

const approvalsTool = Tool.make("approvals", {
  description:
    "Your own approvals: requests scro held for the person, strictly scoped to this agent and session. Each says its status (pending, approved, denied, expired, withdrawn, consumed) and what to do next. Use pending: true to see what the person still has to decide. Paginate older rows with before set to the previous reply's next cursor.",
  parameters: Schema.Struct({
    pending: Schema.optionalKey(Schema.Boolean.annotate({ description: "Only approvals still waiting for the person" })),
    gate: Schema.optionalKey(Schema.String.annotate({ description: "Only approvals from this gate (e.g. github, aws)" })),
    since: Schema.optionalKey(Schema.Int.annotate({ description: "Only approvals created at or after this unix ms timestamp" })),
    until: Schema.optionalKey(Schema.Int.annotate({ description: "Only approvals created at or before this unix ms timestamp" })),
    before: Schema.optionalKey(Schema.String.annotate({ description: "Pagination cursor (<createdAt>:<id>) from the previous reply" })),
    limit: Schema.optionalKey(
      Schema.Int.check(Schema.isBetween({ minimum: 1, maximum: 200 })).annotate({
        description: "Maximum approvals to return (1..200, default 50)",
      }),
    ),
  }),
  success: CommsApprovals,
  failure: ToolFailure,
}).annotate(Tool.Readonly, true)

const waitTool = Tool.make("wait_for_approval", {
  description:
    "Wait until the person approves, denies, or asks a question on a pending approval (the id is in scro's deny message, apr_…), through a restart of scro. Before you call it, tell the person what they are approving. On approved, send the exact same request again; on turn_state waiting_for_agent, answer the question immediately with reply_to_approval; on denied, stop and ask the person; on pending, the person has not decided yet; on expired with expiredBy restart, scro restarted before the person decided, so send the same request again, which asks again.",
  parameters: Schema.Struct({
    id: Schema.String.annotate({ description: "The approval id, e.g. apr_x1y2z3" }),
    timeout_seconds: Schema.optionalKey(
      Schema.Int.check(Schema.isBetween({ minimum: 0, maximum: 600 })).annotate({
        description: "How long to wait, 0 to 600 seconds; default 50",
      }),
    ),
  }),
  success: CommsApproval,
  failure: ToolFailure,
}).annotate(Tool.Readonly, true)

const replyTool = Tool.make("reply_to_approval", {
  description:
    "Reply in plain text (up to 280 characters, no secrets or URLs) to a question the person asked on a pending approval. Blocks waiting for the person's decision by default (wait: true) so you receive approved/denied/follow-up directly in this turn. On approved, re-run the original command immediately within 15 minutes; on turn_state waiting_for_agent, answer the follow-up question.",
  parameters: Schema.Struct({
    id: Schema.String.annotate({ description: "The approval id, e.g. apr_x1y2z3" }),
    message: Schema.String.annotate({ description: "Plain-text answer to the person's question (up to 280 chars)" }),
    wait: Schema.optionalKey(
      Schema.Boolean.annotate({ description: "Wait for the person's decision after replying (default true)" }),
    ),
    timeout_seconds: Schema.optionalKey(
      Schema.Int.check(Schema.isBetween({ minimum: 0, maximum: 3600 })).annotate({
        description: "How long to wait after replying, 0 to 3600 seconds; default 900 (15m)",
      }),
    ),
    reply_id: Schema.optionalKey(
      Schema.String.annotate({ description: "Optional idempotent UUID replyId for safe retries" }),
    ),
  }),
  success: ApprovalReplyResponse,
  failure: ToolFailure,
})

const withdrawTool = Tool.make("withdraw_approval", {
  description:
    "Withdraw an approval request this agent opened while it is still pending, or approved and not yet sent, when you rerouted or no longer need it. It leaves the person's phone and frees its slot in the pending cap.",
  parameters: Schema.Struct({
    id: Schema.String.annotate({ description: "The approval id, e.g. apr_x1y2z3" }),
  }),
  success: AgentApproval,
  failure: ToolFailure,
})

const grantsTool = Tool.make("grants", {
  description:
    "Active timed grants covering this agent/session (machine-wide grants plus grants scoped to your session group or run), soonest-expiring first. Use it to see what requests are already temporarily covered without opening a new approval.",
  parameters: Schema.Struct({
    gate: optionalText("Only active grants for this gate (e.g. github, aws, cloudflare)"),
  }),
  success: AgentGrants,
  failure: ToolFailure,
}).annotate(Tool.Readonly, true)

const blocksTool = Tool.make("blocks", {
  description:
    "Active blocks, 1-hour standing denies opened by this agent and session, and frozen GitHub branches triggered by this machine. Use it to inspect why requests are currently blocked without retrying.",
  success: AgentBlocksReply,
  failure: ToolFailure,
}).annotate(Tool.Readonly, true)

const requestAuditExportTool = Tool.make("request_audit_export", {
  description:
    "Request a passkey-approved, one-off, frozen-snapshot audit export. Returns the export id, approval URL, and current status. Session, push, recovery, and passkey logs are permanently excluded. Once approved, call collect_audit_export to read bounded pages.",
  parameters: Schema.Struct({
    reason: Schema.String.annotate({ description: "Why you need this audit export" }),
    since: Schema.optionalKey(Schema.Int.annotate({ description: "Start time in unix ms" })),
    until: Schema.optionalKey(Schema.Int.annotate({ description: "End time in unix ms" })),
    after_approval_id: Schema.optionalKey(Schema.String.annotate({ description: "Start at one of your own approvals (apr_…)" })),
    gates: Schema.optionalKey(Schema.Array(Schema.String).annotate({ description: "Gate ids to include (omit for all)" })),
    kinds: Schema.optionalKey(
      Schema.Array(AuditExportKind).annotate({ description: "Record kinds: decisions, approvals, grants, blocks, policy" }),
    ),
    all_machines: Schema.optionalKey(Schema.Boolean.annotate({ description: "Request all machines (person still decides on vault)" })),
    display_hint: Schema.optionalKey(Schema.String.annotate({ description: "Optional display-only session hint (untrusted)" })),
    timeout_seconds: Schema.optionalKey(
      Schema.Int.check(Schema.isBetween({ minimum: 0, maximum: 600 })).annotate({
        description: "How long to wait for the person's decision, 0 to 600 seconds; default 0 (return immediately)",
      }),
    ),
  }),
  success: AuditExportStatusReply,
  failure: ToolFailure,
})

const collectAuditExportTool = Tool.make("collect_audit_export", {
  description:
    "Collect one bounded page of an approved audit export snapshot (default 100, max 200 rows per call). Pass cursor from the previous reply's next field until collected is true.",
  parameters: Schema.Struct({
    export_id: Schema.String.annotate({ description: "Audit export id (exp_…)" }),
    cursor: Schema.optionalKey(Schema.String.annotate({ description: "Pagination cursor from the previous reply's next field" })),
    limit: Schema.optionalKey(
      Schema.Int.check(Schema.isBetween({ minimum: 1, maximum: 200 })).annotate({
        description: "Maximum rows in this page (default 100, max 200)",
      }),
    ),
  }),
  success: AuditExportPage,
  failure: ToolFailure,
}).annotate(Tool.Readonly, true)

const withdrawAuditExportTool = Tool.make("withdraw_audit_export", {
  description: "Withdraw a pending or uncollected audit export request you opened.",
  parameters: Schema.Struct({
    export_id: Schema.String.annotate({ description: "Audit export id (exp_…)" }),
  }),
  success: AuditExportStatusReply,
  failure: ToolFailure,
})

export const ScroToolkit = Toolkit.make(
  whoamiTool,
  actionsTool,
  policyTool,
  canTool,
  canRequestTool,
  proposeTool,
  proposalsTool,
  withdrawProposalTool,
  approvalsTool,
  waitTool,
  replyTool,
  withdrawTool,
  grantsTool,
  blocksTool,
  requestAuditExportTool,
  collectAuditExportTool,
  withdrawAuditExportTool,
)

const encoder = new TextEncoder()

/** The handlers, each calling scro with the client the layer was built with. */
export const toolHandlers = ScroToolkit.toLayer(
  Effect.gen(function* () {
    const client = yield* ScroClient
    const run = <A>(effect: Effect.Effect<A, ClientError | UsageError, ScroClient>) =>
      effect.pipe(
        Effect.provideService(ScroClient, client),
        Effect.mapError((error) => new ToolFailure({ message: asToolWords(error.message) })),
      )
    return ScroToolkit.of({
      whoami: () => run(whoamiWithToken),
      actions: ({ gate }) => {
        const other = otherGate(gate)
        return other === undefined ? run(listActions) : run(listGateActions(other))
      },
      policy: ({ gate }) => {
        const other = otherGate(gate)
        return other === undefined ? run(getPolicy) : run(getGatePolicy(other))
      },
      can: ({ action, target, ...options }) =>
        run(canAction({ action, target, options })).pipe(Effect.map(canInToolWords)),
      can_request: ({ method, url, body, content_type }) =>
        run(
          canRequest({
            method,
            url,
            body: body === undefined ? undefined : encoder.encode(body),
            contentType: content_type,
          }),
        ).pipe(Effect.map(canInToolWords)),
      propose_policy_change: ({ gate, edits, policy, base_version, reason }) => {
        if (edits !== undefined && policy !== undefined) {
          return Effect.fail(new ToolFailure({ message: "Provide either edits or policy, not both." }))
        }
        if (policy !== undefined) {
          if (base_version === undefined) {
            return Effect.fail(
              new ToolFailure({
                message: "base_version is required when proposing desired policy JSON (use the version field from the policy tool, or null for the default policy).",
              }),
            )
          }
          return run(proposePolicy({ gate, baseVersion: base_version, policy, reason }))
        }
        if (edits === undefined) {
          return Effect.fail(new ToolFailure({ message: "Provide either edits or policy with base_version." }))
        }
        if (base_version !== undefined) {
          return Effect.fail(new ToolFailure({ message: "base_version applies only with policy, not with edits." }))
        }
        const other = otherGate(gate)
        return run(other === undefined ? propose(edits, reason) : proposeToGate(other, edits, reason))
      },
      proposals: ({ gate }) => run(listProposals(gate)),
      withdraw_proposal: ({ id }) => run(withdrawProposal(id)),
      approvals: ({ pending, gate, since, until, before, limit }) =>
        run(listApprovalsComms({ pending: pending ?? false, gate, since, until, before, limit })).pipe(
          Effect.map((reply) => ({
            approvals: reply.approvals.map((a) => ({ ...a, message: asToolWords(a.message) })),
            ...(reply.next === undefined ? {} : { next: reply.next }),
          })),
        ),
      wait_for_approval: ({ id, timeout_seconds }) =>
        run(waitForApprovalComms(id, (timeout_seconds ?? 50) * 1000)).pipe(
          Effect.map((a) => ({ ...a, message: asToolWords(a.message) })),
        ),
      reply_to_approval: ({ id, message, wait, timeout_seconds, reply_id }) =>
        run(
          replyToApproval({
            id,
            message,
            wait: wait ?? true,
            ...(timeout_seconds === undefined ? {} : { timeoutMillis: timeout_seconds * 1000 }),
            ...(reply_id === undefined ? {} : { replyId: reply_id }),
          }),
        ),
      withdraw_approval: ({ id }) => run(withdrawApproval(id)).pipe(Effect.map(approvalInToolWords)),
      grants: ({ gate }) => run(listGrants({ gate })),
      blocks: () => run(listBlocks),
      request_audit_export: ({ reason, since, until, after_approval_id, gates, kinds, all_machines, display_hint, timeout_seconds }) =>
        run(
          Effect.gen(function* () {
            const created = yield* requestAuditExport({
              reason,
              since,
              until,
              afterApprovalId: after_approval_id,
              gates: gates !== undefined && gates.length > 0 ? gates : undefined,
              kinds,
              allMachines: all_machines,
              displayHint: display_hint,
            })
            return yield* waitForAuditExport(created.id, (timeout_seconds ?? 0) * 1000)
          }),
        ),
      collect_audit_export: ({ export_id, cursor, limit }) =>
        run(collectAuditExportPage({ id: export_id, cursor, limit: limit ?? 100 })),
      withdraw_audit_export: ({ export_id }) => run(withdrawAuditExport(export_id)),
    })
  }),
)

/** The agent skill's resource: `skill://<name>/SKILL.md`, as the MCP Skills extension (SEP-2640) addresses it. */
export const skillUri = "skill://scro/SKILL.md"

/**
 * The spec lets a client add these to the model's system prompt; Claude Code
 * does, cut at 4,096 characters, and Codex shows them as the description of
 * the server's tools. Keep them short, and leave the rest to the skill.
 */
export const instructions = [
  "scro gates what you may do on GitHub, AWS, Google Cloud, Google Workspace, Azure, Cloudflare, Railway, Fly.io, Hetzner Cloud, Slack, Session Syncer's message broker, Polar, and any credential with ask rules on the generic gate. Your requests to them go through the scro proxy, which asks the gate first.",
  "A request is allowed, denied with a message that starts with scro: and says why, or needs the person's approval with a passkey on their approver device.",
  `Before you work on a gated service, read the resource ${skillUri}, the scro agent skill: it says what to do about scro's messages and which of its reference resources to read for each service.`,
  "Use can before a GitHub step you are unsure of; it covers GitHub only.",
  "When a request names a pending approval, tell the person what to approve, call wait_for_approval, then send the same request again.",
  "When the person asks a question on a pending approval (question_pending), answer it with reply_to_approval (which waits by default for their decision), then re-run the original command once approved.",
  "To loosen a policy, use propose_policy_change, with gate for a service other than GitHub; never ask the person to change settings by hand.",
].join(" ")

/** The MCP server on stdio. Runs until stdin closes. */
export const mcpLayer = McpServer.layerStdio({
  name: "scro",
  version: packageJson.version,
  instructions,
  protocols: [McpProtocol.v2025_11_25, McpProtocol.v2025_06_18, McpProtocol.v2025_03_26, McpProtocol.v2024_11_05],
  // Built before the server reads its first request. The skill computes its
  // files' digests asynchronously, so registered after the server starts, it
  // would miss an initialize sent at once, and with it the resources
  // capability and the Skills extension.
  registrations: Layer.mergeAll(
    McpServer.toolkit(ScroToolkit).pipe(Layer.provide(toolHandlers)),
    // A skill the extension refuses is a build defect, which the tests catch.
    McpServer.skill({ uri: skillUri, files: { "SKILL.md": skillText, ...referenceFiles } }).pipe(Layer.orDie),
  ),
})

/** stdout carries the protocol, so logs go to stderr. */
export const mcpServer = Layer.launch(mcpLayer).pipe(Effect.provideService(Logger.LogToStderr, true))
