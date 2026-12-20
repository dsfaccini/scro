/**
 * `scro mcp`: the CLI's operations as MCP tools over stdio, for agents
 * that call tools rather than shell commands, and the agent skill as a
 * resource under the MCP Skills extension (C252).
 */
import {
  ActionsReply,
  AgentApproval,
  AgentApprovals,
  AgentProposals,
  CanAnswer,
  editGuide,
  PolicyReply,
  ProposalCreated,
} from "@scro/core/github"
import { GateActionsReply, GatePolicyReply } from "@scro/core"
import { Effect, Layer, Logger, Schema } from "effect"
import { McpProtocol, McpServer, Tool, Toolkit } from "effect/ai"
import packageJson from "../package.json" with { type: "json" }
import { ScroClient, type ClientError } from "./client"
import {
  canAction,
  canRequest,
  getGatePolicy,
  getPolicy,
  isGitHubGate,
  listActions,
  listApprovals,
  listGateActions,
  listProposals,
  propose,
  proposeToGate,
  type UsageError,
  waitForApproval,
  WhoamiOutput,
  whoamiWithToken,
  withdrawApproval,
} from "./operations"
import { skillText } from "./setup/skill"

/**
 * scro's messages name CLI commands; an agent that calls these tools reads
 * the tool that does the same instead (persona-03 §7).
 */
const toolWords: ReadonlyArray<readonly [RegExp, string]> = [
  [/\brun scro (?:approval )?wait (\S+?)([,.;]?(?:\s|$))/g, "call wait_for_approval with id $1$2"],
  [/\bscro (?:approval )?wait (\S+?)([,.;]?(?:\s|$))/g, "wait_for_approval with id $1$2"],
  [/\bscro (?:approval )?withdraw (\S+?)([,.;]?(?:\s|$))/g, "withdraw_approval with id $1$2"],
  [/\bscro (?:approval list|approvals) --pending\b/g, "the approvals tool with pending: true"],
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

const gateParameter = optionalText("The gate: github, the default, aws, gcp, cloudflare, railway, fly or hetzner")

/** The gate a tool call names, or `undefined` for GitHub's. */
const otherGate = (gate: string | undefined): string | undefined => (isGitHubGate(gate) ? undefined : gate)

const whoamiTool = Tool.make("whoami", {
  description:
    "Who scro thinks you are (the machine name the proxy process signs), your token's credentials, GitHub lookup credentials, and which policy version is in force. Call it first when a GitHub request fails with a scro message, to check your credentials and that your calls go through the proxy process.",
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
    "A gate's policy in force, GitHub's without gate, read-only: its rules, grant caps and, for GitHub, listed owners, gate labels and chatops commands; and the loophole warnings the person sees beside its rules (loopholes: the rule's index, the action, the risk and a narrower alternative, which you can propose). Read it before you propose a change with propose_policy_change.",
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
    "Propose a change to a gate's policy, GitHub's without gate, when the policy blocks work the person wants done. The person reviews the effective diff and signs it with a passkey on their device; nothing changes until then. Prefer this over asking the person to edit settings by hand. Propose the narrowest edit that unblocks the work.",
  parameters: Schema.Struct({
    gate: gateParameter,
    edits: Schema.Array(Schema.Record(Schema.String, Schema.Unknown)).annotate({
      description: `1 to 50 edits applied in order to the gate's policy in force. GitHub's, one of each kind: ${editGuide.map((g) => JSON.stringify(g.example)).join(", ")}. The actions tool with the same gate lists that gate's edit kinds with an example of each, and each action's conditions and built-in grant cap.`,
    }),
    reason: Schema.String.annotate({ description: "Why the person should accept it, in one or two sentences" }),
  }),
  success: ProposalCreated,
  failure: ToolFailure,
})

const proposalsTool = Tool.make("proposals", {
  description:
    "Your proposals and their state: open, stale (the policy changed since), applied or rejected. A rejected one may carry the person's reason: read it before you propose again.",
  success: AgentProposals,
  failure: ToolFailure,
}).annotate(Tool.Readonly, true)

const approvalsTool = Tool.make("approvals", {
  description:
    "Your approvals: requests scro held for the person. Each says its status (pending, approved, denied, expired, withdrawn, consumed) and what to do next. Use pending: true to see what the person still has to decide.",
  parameters: Schema.Struct({
    pending: Schema.optionalKey(Schema.Boolean.annotate({ description: "Only approvals still waiting for the person" })),
  }),
  success: AgentApprovals,
  failure: ToolFailure,
}).annotate(Tool.Readonly, true)

const waitTool = Tool.make("wait_for_approval", {
  description:
    "Wait until the person approves or denies a pending approval (the id is in scro's deny message, apr_…), through a restart of scro. Before you call it, tell the person what they are approving. On approved, send the exact same request again; on denied, stop and ask the person; on pending, the person has not decided yet; on expired with expiredBy restart, scro restarted before the person decided, so send the same request again, which asks again.",
  parameters: Schema.Struct({
    id: Schema.String.annotate({ description: "The approval id, e.g. apr_x1y2z3" }),
    timeout_seconds: Schema.optionalKey(
      Schema.Int.check(Schema.isBetween({ minimum: 0, maximum: 600 })).annotate({
        description: "How long to wait, 0 to 600 seconds; default 50",
      }),
    ),
  }),
  success: AgentApproval,
  failure: ToolFailure,
}).annotate(Tool.Readonly, true)

const withdrawTool = Tool.make("withdraw_approval", {
  description:
    "Withdraw an approval request this agent opened while it is still pending, or approved and not yet sent, when you rerouted or no longer need it. It leaves the person's phone and frees its slot in the pending cap.",
  parameters: Schema.Struct({
    id: Schema.String.annotate({ description: "The approval id, e.g. apr_x1y2z3" }),
  }),
  success: AgentApproval,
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
  approvalsTool,
  waitTool,
  withdrawTool,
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
      propose_policy_change: ({ gate, edits, reason }) => {
        const other = otherGate(gate)
        return run(other === undefined ? propose(edits, reason) : proposeToGate(other, edits, reason))
      },
      proposals: () => run(listProposals),
      approvals: ({ pending }) =>
        run(listApprovals(pending ?? false)).pipe(
          Effect.map((reply) => ({ approvals: reply.approvals.map(approvalInToolWords) })),
        ),
      wait_for_approval: ({ id, timeout_seconds }) =>
        run(waitForApproval(id, (timeout_seconds ?? 50) * 1000)).pipe(Effect.map(approvalInToolWords)),
      withdraw_approval: ({ id }) => run(withdrawApproval(id)).pipe(Effect.map(approvalInToolWords)),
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
  "scro gates what you may do on GitHub, AWS, Google Cloud, Cloudflare, Railway, Fly.io, Hetzner Cloud, and any credential with ask rules on the generic gate. Your requests to them go through the scro proxy, which asks the gate first.",
  "A request is allowed, denied with a message that starts with scro: and says why, or needs the person's approval with a passkey on their approver device.",
  `Before you work on a gated service, read the resource ${skillUri}, the scro agent skill: it says what each scro message means and what to do.`,
  "Use can before a GitHub step you are unsure of; it covers GitHub only.",
  "When a request names a pending approval, tell the person what to approve, call wait_for_approval, then send the same request again.",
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
    McpServer.skill({ uri: skillUri, files: { "SKILL.md": skillText } }).pipe(Layer.orDie),
  ),
})

/** stdout carries the protocol, so logs go to stderr. */
export const mcpServer = Layer.launch(mcpLayer).pipe(Effect.provideService(Logger.LogToStderr, true))
