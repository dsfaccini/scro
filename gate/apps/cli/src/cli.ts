import { Clock, Console, Effect, FileSystem, Option, Ref, Result, Runtime, Schema } from "effect"
import { Argument, CliConfig, Command, Flag, GlobalFlag, Param, Prompt, TerminalCapabilities } from "effect/cli"
import { type AgentApproval, conditionTokens, editGuide } from "@scro/core/github"
import { isSsbrokerHost } from "@scro/core/ssbroker"
import packageJson from "../package.json" with { type: "json" }
import { VerificationError } from "./attestation/encoding"
import {
  type SetupAttestationOptions,
  parseAttestationHttpsOrigin,
  parseAttestationProxyHostPort,
  verifyLiveAttestation,
} from "./attestation/live"
import { verifyAttestation } from "./attestation/verify"
import { makeBundleCommand } from "./bundles"
import {
  cliConfigDisplayPath,
  cliConfigKeys,
  cliKeyToField,
  defaultPostReplyWaitTimeoutMs,
  defaultWaitTimeoutMs,
  parseCliConfigKey,
  readCliConfig,
  resolveWaitTimeout,
  standingRequestOptionsFromConfig,
  updateCliConfig,
  validateCliConfigValue,
} from "./cli-config"
import {
  ackApproval,
  approvalReplyExitCode,
  clampAckTimeoutSeconds,
  formatApprovalReplyOutcome,
  isQuestionPending,
  listApprovalsComms,
  replyToApproval,
  waitForApprovalComms,
  waitForApprovalsComms,
} from "./comms"
import { type ClientError, isUpdateNotice, outage } from "./client"
import { doctorLines, doctorPlaces, runDoctor, serviceLines } from "./doctor"
import {
  buildConfinementPolicy,
  CONFINEMENT_ACTIVE_ENV,
  CONFINEMENT_AGENT_ID_ENV,
  CONFINEMENT_PROFILE_ENV,
  confinementConfigDisplayPath,
  defaultDarwinLeasePoolEnd,
  defaultDarwinLeasePoolStart,
  deriveSandboxTempDirFromEnv,
  detectConfinementBackend,
  detectNetworkBoundary,
  evaluatePolicyHost,
  evaluatePolicyPath,
  parseConfinementRoBindsFromEnv,
  type PolicyContext,
  readConfinementConfig,
  resolveEnvFileForPreflight,
  runConfinementPreflight,
  writeConfinementConfig,
} from "./confinement"
import { readForwarderStatus } from "./forwarder/store"
import { checkForwarderService, findForwardedCapabilityTokens, ForwarderSystem, runForwarderInProcess, setupForwarder } from "./forwarder/setup"
import {
  endForwarderSession,
  isForwarderSessionUrl,
  listForwarderSessions,
  mintForwarderSession,
  parseCredentialRestriction,
  parseForwarderProxyUrl,
  setForwarderStandingDefaults,
} from "./forwarder/session-client"
import { detectActiveConfinedSession, envFileOf, proxyFromEnvFile, runWithEnvFile, SelfCommand, withEnvFileLoaded } from "./run"
import { proxyUrlOf, readEnvFile, storedAgentIdShape } from "./keys/env-file"
import { AgentMachine } from "./intake/source"
import { type ServiceCheck, checkGatewayServices, runGatewayInProcess, setupGateway } from "./gateway/setup"
import { setupLaptop } from "./laptop/setup"
import {
  formatActions,
  formatActionsTable,
  formatApproval,
  formatApprovals,
  formatApprovalsTable,
  formatBlocks,
  formatCan,
  formatFrozenBranches,
  formatFrozenBranchesTable,
  formatGateActions,
  formatGateActionsTable,
  formatGatePolicy,
  formatGrants,
  formatGrantsTable,
  formatKeyList,
  formatKeyListTable,
  formatPolicy,
  formatProposalCreated,
  formatProposalWithdrawn,
  formatProposals,
  formatProposalsTable,
  formatUnfreezeRequested,
  formatWhoami,
} from "./format"
import { type AskError } from "./intake/ask"
import { runImport } from "./intake/flow"
import { sourceIds } from "./intake/sources"
import {
  addKeyWithEnvFile,
  askAgents,
  type CustomOffer,
  noTokenText,
  r2Preset,
  replaceKey,
  validateOfferAccount,
  validateOfferGate,
  validatePlaceholderFormat,
} from "./keys/add-key"
import { addBatch } from "./keys/add-batch"
import { addKeyPresets } from "./keys/preset-names"
import { locationPattern } from "./keys/google-root"
import { googleAccessValues, googleSignInFlags, type GoogleSignInInput } from "./keys/google-sign-in"
import { checkReason, deleteKey } from "./keys/delete-key"
import { releaseKey } from "./keys/release-key"
import { requestCustom, validateCustomRequest } from "./keys/request-custom"
import { KeyInput } from "./keys/key-input"
import { maxRequestWaitMillis, requestCredentials, requestKey } from "./keys/request-key"
import { requestNames } from "./keys/request-names"
import { proposeKeyRules, validateRulesProposalInput } from "./keys/propose-rules"
import { setupEnvInProcess } from "./keys/setup-env"
import { connectFromPrompt, setupDoneLines } from "./keys/setup-proxy"
import { rules } from "./keys/rules"
import { clockTime, type Field, type Injection, mergePlacements, parseField, parseInjection } from "./keys/wire"
import { mcpServer } from "./mcp"
import { formatAdoptLines, mcpAdoptCommandEffect, runMcpAdoptWithEnv } from "./mcp-adopt/adopt"
import { mcpWrap } from "./mcp-wrap/wrap"
import { putPgTargetOffer } from "./pg/target"
import { setupAwsConfig } from "./setup/aws-config"
import { preflightAwsShimDir, scopeAwsShimLines, scopeAwsShimRefusal, setupAwsShim } from "./shims/aws"
import { setupCloudflareShim } from "./shims/cloudflare"
import { setupE2bShim } from "./shims/e2b"
import { setupFlyShim } from "./shims/fly"
import { preflightGcloudShimDir, scopeGcloudShimLines, scopeGcloudShimRefusal, setupGcloudShim } from "./shims/gcloud"
import { setupGhShim } from "./shims/gh"
import { setupHcloudShim } from "./shims/hcloud"
import { setupRailwayShim } from "./shims/railway"
import type { ManageShimOutcome, ShimChoice } from "./shims/managed-shim"
import { setupAzureLogin } from "./setup/azure"
import { setupGcloudConfig } from "./setup/gcloud-config"
import { setupGoogleWorkspace } from "./setup/google-workspace"
import { cloudflarePageSteps, cloudflareTokenPage, cloudflareTokenUrl, parsePermissions } from "./setup/cloudflare-token"
import { githubTokenUrl } from "./setup/github-token"
import { mintRequest, mintRequestLines } from "./setup/mint-request"
import { checkSkills, refreshInstalledSkills, setupSkill, skillBody, skillLines } from "./setup/skill"
import { skillReferences } from "./setup/skill-files"
import {
  canAction,
  canRequest,
  collectAllAuditExportPages,
  getGatePolicy,
  getPolicy,
  isGitHubGate,
  listActions,
  listBlocks,
  listGateActions,
  listGrants,
  listKeys,
  listProposals,
  parseBaseVersion,
  parseDesiredPolicyInput,
  parseDuration,
  parseExportKinds,
  parseTimeBound,
  propose,
  proposePolicy,
  proposeToGate,
  requestAuditExport,
  requestUnfreeze,
  type TargetOption,
  targetOptions,
  UsageError,
  waitForAuditExport,
  waitForScro,
  whoamiWithToken,
  withdrawApproval,
  withdrawAuditExport,
  withdrawProposal,
} from "./operations"
import { makeDefaultSelfUpgradeDeps, runSelfUpgrade } from "./self-upgrade"
import { readSshAgentStatus } from "./ssh/agent-server"
import { callSshBroker, IdentitiesReply, TargetsReply } from "./ssh/broker-client"
import { dialSsh } from "./ssh/dial"
import { ensureMachineAgent, serveMachineAgent } from "./ssh/host"
import { createSshKey, importSshKey, offerSshTarget, sshKeyTypes } from "./ssh/offers"
import { agentSocketOf, commandEndpoint, sessionSocketVariable } from "./ssh/paths"
import { removeSshSetup, setUpSsh, sshIsInstalled, sshSetupFix, sshSetupState } from "./ssh/setup"
import { hostKeysOf, parseSshTargetFile, sshApprovers, sshEnvironments, sshTargetOf } from "./ssh/targets"
import { escapeLines, escapeTerminal, shellArg, terminalJson } from "./terminal"
import { askCommand, pickCommand, Question } from "./wizard"

export const version = packageJson.version

export const Json = GlobalFlag.Setting("json")({
  flag: Flag.Boolean("json").pipe(Flag.withDescription("Print the reply as JSON"), Flag.withDefault(false)),
})

export const Table = GlobalFlag.Setting("table")({
  flag: Flag.Boolean("table").pipe(
    Flag.withDescription("Print list replies as a table (key list, approval list, grant list, branch list, policy actions, policy proposals)"),
    Flag.withDefault(false),
  ),
})

/** Ends the process with `code` after the command printed what it had to say. */
export class ExitCode extends Schema.TaggedError<ExitCode>()("ExitCode", { code: Schema.Int }) {
  override readonly [Runtime.errorExitCode] = this.code
  override readonly [Runtime.errorReported] = false
}

/** Exit codes of `scro can`; any error is 1. */
export const canExitCodes = { allow: 0, ask: 2, deny: 3 } as const

/** Exit code of `scro doctor` when it finds a bypass; 0 when it finds none, notes or not. */
export const doctorFoundExitCode = 2

/**
 * Exit codes of `scro wait`, in the same sense: go ahead, still waiting,
 * stop; and `restart`, an approval scro ended because it restarted before
 * the person decided, which the agent sends again.
 */
export const waitExitCodes = { approved: 0, consumed: 0, pending: 2, denied: 3, expired: 3, withdrawn: 3, restart: 4, question: 5 } as const

/** The exit code of `scro wait` for `approval`. */
export const waitExitCode = (approval: Pick<AgentApproval, "status" | "expiredBy">): number =>
  approval.status === "expired" && approval.expiredBy === "restart" ? waitExitCodes.restart : waitExitCodes[approval.status]

const printLines = (lines: ReadonlyArray<string>) => Effect.forEach(lines, (line) => Console.log(line), { discard: true })

const validateOutputFlags = (supportsTable = false) =>
  Effect.gen(function* () {
    const asJson = yield* Json
    const asTable = yield* Table
    if (asJson && asTable) {
      return yield* new UsageError({ message: "--json and --table cannot be used together" })
    }
    if (asTable && !supportsTable) {
      return yield* new UsageError({
        message: "--table is for list replies: scro key list, scro approval list, scro grant list, scro branch list, scro policy actions, and scro policy proposals",
      })
    }
    return { asJson, asTable }
  })

const output = <A>(
  value: A,
  plain: (value: A) => ReadonlyArray<string>,
  table?: (value: A) => ReadonlyArray<string>,
) =>
  Effect.gen(function* () {
    const { asJson, asTable } = yield* validateOutputFlags(table !== undefined)
    if (asTable && table !== undefined) {
      yield* printLines(table(value))
      return
    }
    if (asJson) yield* Console.log(terminalJson(value))
    else yield* printLines(plain(value))
  })

const fail = (message: string) =>
  Effect.forEach(escapeLines(/^scro\b/.test(message) ? message : `scro: ${message}`), (line) => Console.error(line), {
    discard: true,
  }).pipe(
    Effect.andThen(Effect.fail(new ExitCode({ code: 1 }))),
  )

/** Prints a failed call to stderr, escaped, and exits 1. */
const reported = <A, R>(effect: Effect.Effect<A, ClientError | UsageError | AskError | ExitCode, R>) =>
  effect.pipe(
    Effect.catchTags({
      ClientError: (error) => fail(error.message),
      UsageError: (error) => fail(error.message),
      AskError: (error) => fail(error.message),
    }),
  )

/** Exits with the code of a command that printed its own outcome. */
const exited = <E, R>(effect: Effect.Effect<number, E, R>) =>
  Effect.flatMap(effect, (code) => (code === 0 ? Effect.void : Effect.fail(new ExitCode({ code }))))

const readFile = (path: string) =>
  FileSystem.FileSystem.use((fs) => fs.readFile(path)).pipe(
    Effect.mapError(() => new UsageError({ message: `Cannot read ${path}` })),
  )

const readAttestationJson = (name: "bundle" | "manifest", path: string) =>
  FileSystem.FileSystem.use((fs) => fs.readFile(path)).pipe(
    Effect.mapError(() => new UsageError({ message: `Cannot read attestation ${name} at ${escapeTerminal(path)}` })),
    Effect.flatMap((bytes) =>
      Effect.try({
        try: () => new TextDecoder("utf-8", { fatal: true }).decode(bytes),
        catch: () => new UsageError({ message: `Attestation ${name} must be UTF-8 JSON` }),
      }),
    ),
  )

const attestExitCodes = { pass: 0, warn: 2, fail: 1 }

const resolveSetupAttestation = (input: {
  readonly manifest: Option.Option<string>
  readonly vault: Option.Option<string>
  readonly fallbackVault?: string | undefined
  readonly ui: Option.Option<string>
  readonly settingsSha256: Option.Option<string>
  readonly vaultTlsSpkiSha256: Option.Option<string>
  readonly uiTlsSpkiSha256: Option.Option<string>
  readonly allowed: boolean
  readonly disallowedMessage: string
  readonly missingVaultMessage: string
}) =>
  Effect.gen(function* () {
    const hasAny = [
      input.manifest,
      input.vault,
      input.ui,
      input.settingsSha256,
      input.vaultTlsSpkiSha256,
      input.uiTlsSpkiSha256,
    ].some(Option.isSome)
    if (!hasAny) return undefined
    if (!input.allowed) return yield* new UsageError({ message: input.disallowedMessage })
    if (Option.isNone(input.manifest)) {
      return yield* new UsageError({ message: "--attest-* flags require --attest-manifest <file>" })
    }
    const vaultUrl = Option.getOrUndefined(input.vault) ?? input.fallbackVault
    if (vaultUrl === undefined || vaultUrl.trim() === "") {
      return yield* new UsageError({ message: input.missingVaultMessage })
    }
    const manifestJson = yield* readAttestationJson("manifest", input.manifest.value)
    return {
      vaultUrl,
      manifestJson,
      uiUrl: Option.getOrUndefined(input.ui),
      settingsSha256: Option.getOrUndefined(input.settingsSha256),
      vaultTlsSpkiSha256: Option.getOrUndefined(input.vaultTlsSpkiSha256),
      uiTlsSpkiSha256: Option.getOrUndefined(input.uiTlsSpkiSha256),
    } satisfies SetupAttestationOptions
  })

const attestCommand = Command.make(
  "attest",
  {
    bundle: Flag.String("bundle").pipe(
      Flag.withDescription("Path to the attestation bundle JSON (offline mode; mutually exclusive with --vault)"),
      Flag.optional,
    ),
    vault: Flag.String("vault").pipe(
      Flag.withDescription("Vault https:// origin serving GET /v1/attestation (live mode; mutually exclusive with --bundle)"),
      Flag.optional,
    ),
    manifest: Flag.String("manifest").pipe(Flag.withDescription("Path to the signed release-measurement manifest JSON")),
    challenge: Flag.String("challenge").pipe(
      Flag.withDescription("Expected challenge nonce for offline --bundle verification (live --vault generates a fresh challenge)"),
      Flag.optional,
    ),
    ui: Flag.String("ui").pipe(
      Flag.withDescription("With --vault: UI https:// origin whose live TLS leaf SPKI must match ui_tls_spki_sha256"),
      Flag.optional,
    ),
    proxy: Flag.String("proxy").pipe(
      Flag.withDescription("With --vault: proxy listener HOST:PORT whose live proxy CA SHA-256 must match proxy_ca_sha256"),
      Flag.optional,
    ),
    proxyCaSha256: Flag.String("proxy-ca-sha256").pipe(Flag.withDescription("Expected lowercase 64-hex proxy CA DER SHA-256"), Flag.optional),
    settingsSha256: Flag.String("settings-sha256").pipe(Flag.withDescription("Expected lowercase 64-hex canonical hosted settings SHA-256"), Flag.optional),
    vaultTlsSpkiSha256: Flag.String("vault-tls-spki-sha256").pipe(Flag.withDescription("Expected lowercase 64-hex vault TLS leaf SPKI SHA-256"), Flag.optional),
    uiTlsSpkiSha256: Flag.String("ui-tls-spki-sha256").pipe(Flag.withDescription("Expected lowercase 64-hex UI TLS leaf SPKI SHA-256"), Flag.optional),
  },
  ({ bundle, vault, manifest, challenge, ui, proxy, proxyCaSha256, settingsSha256, vaultTlsSpkiSha256, uiTlsSpkiSha256 }) =>
    reported(
      exited(
        Effect.gen(function* () {
          yield* validateOutputFlags()
          const hasBundle = Option.isSome(bundle)
          const hasVault = Option.isSome(vault)
          if (hasBundle === hasVault) {
            return yield* new UsageError({
              message: "Specify exactly one of --bundle <file> (offline) or --vault <https-url> (live)",
            })
          }
          if (hasVault && Option.isSome(challenge)) {
            return yield* new UsageError({
              message: "--challenge cannot be combined with --vault; live verification generates a fresh random challenge",
            })
          }
          if (hasBundle && (Option.isSome(ui) || Option.isSome(proxy))) {
            return yield* new UsageError({
              message: "--ui and --proxy require --vault for live attestation verification",
            })
          }
          const manifestJson = yield* readAttestationJson("manifest", manifest)
          const result = Option.isSome(bundle)
            ? verifyAttestation(yield* readAttestationJson("bundle", bundle.value), manifestJson, {
                challenge: Option.getOrUndefined(challenge),
                proxyCaSha256: Option.getOrUndefined(proxyCaSha256),
                settingsSha256: Option.getOrUndefined(settingsSha256),
                vaultTlsSpkiSha256: Option.getOrUndefined(vaultTlsSpkiSha256),
                uiTlsSpkiSha256: Option.getOrUndefined(uiTlsSpkiSha256),
              })
            : Option.isSome(vault)
              ? yield* Effect.gen(function* () {
                  const proxyEndpoint = Option.isSome(proxy)
                    ? yield* Effect.try({
                        try: () => parseAttestationProxyHostPort(proxy.value, "--proxy"),
                        catch: (error) =>
                          new UsageError({
                            message: error instanceof VerificationError ? error.message : "--proxy must be HOST:PORT",
                          }),
                      })
                    : undefined
                  return yield* verifyLiveAttestation({
                    vaultUrl: vault.value,
                    manifestJson,
                    uiUrl: Option.getOrUndefined(ui),
                    proxyEndpoint,
                    proxyCaSha256: Option.getOrUndefined(proxyCaSha256),
                    settingsSha256: Option.getOrUndefined(settingsSha256),
                    vaultTlsSpkiSha256: Option.getOrUndefined(vaultTlsSpkiSha256),
                    uiTlsSpkiSha256: Option.getOrUndefined(uiTlsSpkiSha256),
                  })
                })
              : yield* new UsageError({
                  message: "Specify exactly one of --bundle <file> (offline) or --vault <https-url> (live)",
                })
          yield* output(result, ({ status, tier, message, warnings }) => [
            `${status.toUpperCase()}${tier === undefined ? "" : ` (${tier})`}`,
            escapeTerminal(message),
            ...warnings.map((warning) => `Warning: ${escapeTerminal(warning)}`),
          ])
          return attestExitCodes[result.status]
        }),
      ),
    ),
).pipe(
  Command.withDescription(
    [
      "Verify Azure Endorsed or AWS Attested evidence live via GET /v1/attestation (--vault) or offline (--bundle) against a signed release-measurement manifest.",
      "Live mode sends a fresh caller-generated challenge and binds observed TLS leaf SPKIs, proxy CA SHA-256, and pinned settings_sha256 against REPORT_DATA.",
      "Set SCRO_ATTEST_MANIFEST_KEY_SHA256 to the trusted signing key's lowercase SHA-256 fingerprint of its DER-encoded SubjectPublicKeyInfo.",
      "Exit codes are 0 for pass, 2 for warnings, and 1 for failure.",
      "See gate/apps/cli/attestation.md in the scro repository for the file format and examples.",
    ].join(" "),
  ),
)

const whoamiCommand = Command.make("whoami", {}, () =>
  reported(Effect.flatMap(whoamiWithToken, (me) => output(me, formatWhoami))),
).pipe(Command.withDescription("Show the machine name, token credentials, GitHub lookup credentials and policy versions in force"))

/** The gate whose policy a policy command reads or changes; without it, GitHub's. */
const gateFlag = Flag.String("gate").pipe(
  Flag.withDescription("The gate: github, the default, aws, gcp, googleworkspace, azure, cloudflare, railway, fly, hetzner, slack, ssbroker, polar, llm, mcp, pg or ssh"),
  Flag.optional,
)

const makeActionsCommand = <const Name extends string>(name: Name) =>
  Command.make(name, { gate: gateFlag }, ({ gate }) =>
    reported(
      Option.match(Option.filter(gate, (g) => !isGitHubGate(g)), {
        onNone: () => Effect.flatMap(listActions, (reply) => output(reply, formatActions, formatActionsTable)),
        onSome: (g) => Effect.flatMap(listGateActions(g), (reply) => output(reply, formatGateActions, formatGateActionsTable)),
      }),
    ),
  ).pipe(
    Command.withDescription(
      "List a gate's actions, GitHub's without --gate, and one example of each edit kind with --json. GitHub's give each action's mode under the policy in force; another gate's rules set it, which scro policy show --gate prints.",
    ),
  )

const policyActionsCommand = makeActionsCommand("actions")
const actionsCommand = makeActionsCommand("actions").pipe(Command.unlisted)

const policyShowCommand = Command.make("show", { gate: gateFlag }, ({ gate }) =>
  reported(
    Option.match(Option.filter(gate, (g) => !isGitHubGate(g)), {
      onNone: () => Effect.flatMap(getPolicy, (reply) => output(reply, formatPolicy)),
      onSome: (g) => Effect.flatMap(getGatePolicy(g), (reply) => output(reply, formatGatePolicy)),
    }),
  ),
).pipe(
  Command.withDescription(
    "Show a gate's policy in force, GitHub's without --gate, read-only, with the loophole warnings and shadow warnings beside its rules",
  ),
)

const targetFlag = (key: TargetOption) =>
  Flag.String(key).pipe(Flag.withDescription(`The ${key} the action acts on`), Flag.optional)

const makeCheckCommand = <const Name extends string>(name: Name) =>
  Command.make(
    name,
    {
      first: Argument.String("action").pipe(
        Argument.withDescription(
          "An action such as pr.merge (write.other:<operationId> for the rest); with --request, the HTTP method",
        ),
      ),
      second: Argument.String("target").pipe(
        Argument.withDescription("owner/repo, owner/repo#number or owner; with --request, the GitHub URL"),
        Argument.optional,
      ),
      request: Flag.Boolean("request").pipe(
        Flag.withDescription("Ask about a raw HTTP request: scro policy check --request PUT https://api.github.com/…"),
        Flag.withDefault(false),
      ),
      body: Flag.String("body").pipe(Flag.withDescription("With --request: a file holding the request body"), Flag.optional),
      contentType: Flag.String("content-type").pipe(
        Flag.withDescription("With --request: the body's content type (default application/json)"),
        Flag.optional,
      ),
      base: targetFlag("base"),
      branch: targetFlag("branch"),
      tag: targetFlag("tag"),
      ref: targetFlag("ref"),
      label: targetFlag("label"),
      environment: targetFlag("environment"),
      workflow: targetFlag("workflow"),
      context: targetFlag("context"),
      secret: targetFlag("secret"),
      variable: targetFlag("variable"),
      bot: targetFlag("bot"),
      command: targetFlag("command"),
    },
    (input) =>
      reported(
        Effect.gen(function* () {
          const target = Option.getOrUndefined(input.second)
          const answer = input.request
            ? yield* Effect.gen(function* () {
                if (target === undefined) return yield* new UsageError({ message: "--request needs a method and a URL" })
                const body = Option.isSome(input.body) ? yield* readFile(input.body.value) : undefined
                return yield* canRequest({
                  method: input.first,
                  url: target,
                  body,
                  contentType: Option.getOrUndefined(input.contentType),
                })
              })
            : yield* canAction({
                action: input.first,
                target,
                options: Object.fromEntries(
                  targetOptions.flatMap((key) => {
                    const value = input[key]
                    return Option.isSome(value) ? [[key, value.value]] : []
                  }),
                ),
              })
          yield* output(answer, formatCan)
          if (answer.mode !== "allow") return yield* new ExitCode({ code: canExitCodes[answer.mode] })
        }),
      ),
  ).pipe(
    Command.withDescription(
      "Dry run: would scro allow this now, ask the person, or deny it? Creates no approval. Exit 0 allow, 2 ask, 3 deny, 1 error.",
    ),
    Command.withExamples([
      { command: "scro policy check pr.merge acme/web#12", description: "Would a merge of PR 12 need approval?" },
      { command: "scro policy check git.push acme/web --branch main", description: "May the agent push to main?" },
      {
        command: "scro policy check --request PUT https://api.github.com/repos/acme/web/pulls/12/merge --body merge.json",
        description: "Classify a raw request the way the authorizer would",
      },
    ]),
  )

const policyCheckCommand = makeCheckCommand("check")
const canCommand = makeCheckCommand("can").pipe(Command.unlisted)

const maxPolicyJsonBytes = 256 * 1024

const readJsonInput = (path: string) =>
  Effect.gen(function* () {
    const bytes =
      path === "-"
        ? yield* KeyInput.use((k) => k.all(maxPolicyJsonBytes)).pipe(
            Effect.flatMap((buf) =>
              buf.byteLength > maxPolicyJsonBytes
                ? Effect.fail(new UsageError({ message: `stdin exceeds the ${maxPolicyJsonBytes}-byte limit` }))
                : Effect.succeed(buf),
            ),
          )
        : yield* readFile(path).pipe(
            Effect.flatMap((buf) =>
              buf.byteLength > maxPolicyJsonBytes
                ? Effect.fail(new UsageError({ message: `${path} exceeds the ${maxPolicyJsonBytes}-byte limit` }))
                : Effect.succeed(buf),
            ),
          )
    const text = yield* Effect.try({
      try: () => new TextDecoder("utf-8", { fatal: true }).decode(bytes),
      catch: () => new UsageError({ message: `${path === "-" ? "stdin" : path} is not valid UTF-8` }),
    })
    return yield* Effect.try({
      try: (): unknown => JSON.parse(text),
      catch: () => new UsageError({ message: `${path === "-" ? "stdin" : path} is not JSON` }),
    })
  })

const makeProposeCommand = <const Name extends string>(name: Name) =>
  Command.make(
    name,
    {
      edits: Argument.String("edits.json").pipe(
        Argument.withDescription(
          "A JSON file holding an array of 1 to 50 edits, applied in order to the policy in force. Omit when using --json-file.",
        ),
        Argument.optional,
      ),
      jsonFile: Flag.String("json-file").pipe(
        Flag.withDescription(
          "Desired policy JSON file (or - for stdin): edited output from scro policy show --json, {gate?, baseVersion, policy}, or a raw policy body with --base-version",
        ),
        Flag.optional,
      ),
      baseVersion: Flag.String("base-version").pipe(
        Flag.withDescription("With --json-file: exact base policy version (positive integer or null) when submitting a raw policy body"),
        Flag.optional,
      ),
      reason: Flag.String("reason").pipe(Flag.withDescription("Why the person should accept the change")),
      gate: gateFlag,
    },
    ({ edits, jsonFile, baseVersion, reason, gate }) =>
      reported(
        Effect.gen(function* () {
          if (Option.isSome(edits) && Option.isSome(jsonFile)) {
            return yield* new UsageError({ message: "Pass either edits.json or --json-file, not both" })
          }
          if (Option.isNone(edits) && Option.isNone(jsonFile)) {
            return yield* new UsageError({ message: "Pass an edits.json file or --json-file <path|->" })
          }
          if (Option.isSome(jsonFile)) {
            const parsed = yield* readJsonInput(jsonFile.value)
            const parsedBase = Option.isSome(baseVersion) ? yield* parseBaseVersion(baseVersion.value) : undefined
            const resolved = yield* parseDesiredPolicyInput(parsed, {
              gate: Option.getOrUndefined(gate),
              baseVersion: parsedBase,
            })
            const created = yield* proposePolicy({ ...resolved, reason })
            return yield* output(created, formatProposalCreated)
          }
          if (Option.isNone(edits)) {
            return yield* new UsageError({ message: "Pass an edits.json file or --json-file <path|->" })
          }
          if (Option.isSome(baseVersion)) {
            return yield* new UsageError({ message: "--base-version applies only with --json-file" })
          }
          const editsPath = edits.value
          const parsed = yield* readJsonInput(editsPath)
          const created = yield* Option.match(Option.filter(gate, (g) => !isGitHubGate(g)), {
            onNone: () => propose(parsed, reason),
            onSome: (g) => proposeToGate(g, parsed, reason),
          })
          yield* output(created, formatProposalCreated)
        }),
      ),
  ).pipe(
    Command.withDescription(
      [
        "Propose a change to a gate's policy, GitHub's without --gate. Nothing changes until the person reviews and signs it on their approver device.",
        "Pass either an edits.json array or --json-file <path|-> with a desired policy JSON (from scro policy show --json) and exact base version.",
        "Read the policy first (scro policy show --json, with the same --gate): RemoveRule and RemoveChatopsCommand name an entry exactly as it prints.",
        "scro policy actions --json lists each action's conditions and built-in grant cap; with --gate, one example of each edit kind of that gate. The examples below are GitHub's.",
        `Condition values that are not patterns: ${conditionTokens.map((t) => `${t.token} (${t.conditions.join(", ")}: ${t.meaning})`).join("; ")}.`,
        "Propose the narrowest edit that unblocks the work.",
        "To narrow a rule scro policy show lists a loophole warning for, remove it and add the narrower rule the warning names, with the values the person picks.",
      ].join(" "),
    ),
    Command.withExamples([
      ...editGuide.map((guide) => ({ command: JSON.stringify(guide.example), description: `${guide.kind}: ${guide.summary}` })),
      {
        command: 'scro policy propose edits.json --reason "Let laptop-claude manage the labels on acme/web"',
        description: "Propose the edits in edits.json; it prints the page where the person reviews and signs them",
      },
      {
        command: 'scro policy propose --gate aws --json-file policy.json --reason "Allow read-only S3 access for web-assets"',
        description: "Propose a desired policy JSON edited from scro policy show --gate aws --json",
      },
    ]),
  )

const policyProposeCommand = makeProposeCommand("propose")
const proposeCommand = makeProposeCommand("propose").pipe(Command.unlisted)

const makeProposalsCommand = <const Name extends string>(name: Name) =>
  Command.make(name, { gate: gateFlag }, ({ gate }) =>
    reported(Effect.flatMap(listProposals(Option.getOrUndefined(gate)), (reply) => output(reply, formatProposals, formatProposalsTable))),
  ).pipe(Command.withDescription("List this agent's proposals and their state, optionally filtered by --gate"))

const policyProposalsCommand = makeProposalsCommand("proposals")
const proposalsCommand = makeProposalsCommand("proposals").pipe(Command.unlisted)

const policyWithdrawCommand = Command.make(
  "withdraw",
  {
    id: Argument.String("proposal-id").pipe(Argument.withDescription("The proposal id from scro policy proposals")),
  },
  ({ id }) => reported(Effect.flatMap(withdrawProposal(id), (proposal) => output(proposal, formatProposalWithdrawn))),
).pipe(
  Command.withDescription(
    "Withdraw an open policy proposal you filed (including a stale one), removing it from the person's pending queue and freeing its open slot",
  ),
  Command.withExamples([
    { command: "scro policy withdraw <proposal-id>", description: "Withdraw an open policy proposal you filed" },
  ]),
)

const policyCommand = Command.make("policy", {}, () =>
  reported(Effect.flatMap(getPolicy, (reply) => output(reply, formatPolicy))),
).pipe(
  Command.withDescription(
    "Inspect and propose policy changes: show prints the policy in force, actions lists the actions, check runs a dry run, propose proposes edits or desired policy JSON, proposals lists your proposals to every policy, withdraw withdraws an open proposal you filed. show, actions and propose take --gate, GitHub's without it; check asks about GitHub only.",
  ),
  Command.withSubcommands([
    policyShowCommand,
    policyActionsCommand,
    policyCheckCommand,
    policyProposeCommand,
    policyProposalsCommand,
    policyWithdrawCommand,
  ]),
)

const makeApprovalsCommand = <const Name extends string>(name: Name) =>
  Command.make(
    name,
    {
      pending: Flag.Boolean("pending").pipe(Flag.withDescription("Only approvals still waiting for the person"), Flag.withDefault(false)),
      gate: Flag.String("gate").pipe(Flag.withDescription("Only approvals from this gate (e.g. github, aws)"), Flag.optional),
      since: Flag.String("since").pipe(Flag.withDescription("Only approvals created at or after this time (e.g. 7d, 24h, ISO, unix ms)"), Flag.optional),
      until: Flag.String("until").pipe(Flag.withDescription("Only approvals created at or before this time (ISO, unix ms, or duration ago)"), Flag.optional),
      before: Flag.String("before").pipe(Flag.withDescription("Pagination cursor (<createdAt>:<id>) from the previous page"), Flag.optional),
      limit: Flag.String("limit").pipe(Flag.withDescription("Maximum approvals per page (1..200, default 50)"), Flag.optional),
    },
    ({ pending, gate, since, until, before, limit }) =>
      reported(
        Effect.gen(function* () {
          const now = yield* Clock.currentTimeMillis
          const sinceMs = Option.isSome(since) ? yield* parseTimeBound(since.value, now) : undefined
          const untilMs = Option.isSome(until) ? yield* parseTimeBound(until.value, now) : undefined
          let limitNum: number | undefined
          if (Option.isSome(limit)) {
            if (!/^\d+$/.test(limit.value.trim())) {
              return yield* new UsageError({ message: `Expected an integer between 1 and 200 for --limit, got ${limit.value}` })
            }
            limitNum = Number(limit.value.trim())
          }
          const reply = yield* listApprovalsComms({
            pending,
            gate: Option.getOrUndefined(gate),
            since: sinceMs,
            until: untilMs,
            before: Option.getOrUndefined(before),
            limit: limitNum,
          })
          return yield* output(reply, formatApprovals, formatApprovalsTable)
        }),
      ),
  ).pipe(Command.withDescription("List this agent's approvals: what the person approved, denied or has yet to decide"))

const approvalListCommand = makeApprovalsCommand("list")
const approvalsCommand = makeApprovalsCommand("approvals").pipe(Command.unlisted)

/** Says on stderr, once, that `scro wait` waits for scro to answer again. */
const sayWaiting = (line: string) => Effect.forEach(escapeLines(line), (l) => Console.error(l), { discard: true })

/** A wait whose timeout passed while scro did not answer: still waiting, exit 2. */
const stillUnanswered = (command: string) => (error: ClientError): Effect.Effect<never, ClientError | ExitCode> =>
  outage(error)
    ? Effect.forEach(
        escapeLines(
          `${error.message}\n${isUpdateNotice(error) ? "The update is still in progress." : "scro still does not answer."} Run ${command} again.`,
        ),
        (l) => Console.error(l),
        { discard: true },
      ).pipe(Effect.andThen(Effect.fail(new ExitCode({ code: waitExitCodes.pending }))))
    : Effect.fail(error)

const resolveCliWaitTimeout = (flagTimeout: Option.Option<string>, defaultMs: number) =>
  Effect.gen(function* () {
    const machine = yield* AgentMachine
    const inSandbox = yield* Effect.promise(() => detectActiveConfinedSession(machine))
    let fileTimeout: string | undefined
    if (!inSandbox) {
      const loaded = yield* Effect.tryPromise({
        try: () => readCliConfig(machine.home),
        catch: (error) => new UsageError({ message: error instanceof Error ? error.message : String(error) }),
      })
      fileTimeout = loaded.config.waitTimeout
    }
    return yield* resolveWaitTimeout({
      flag: Option.getOrUndefined(flagTimeout),
      env: machine.env["SCRO_WAIT_TIMEOUT"],
      file: fileTimeout,
      defaultMs,
    })
  })

const waitTimeoutFlag = Flag.String("timeout").pipe(
  Flag.withDescription("How long to wait: 90s, 5m, 1h (1s..1h; precedence: flag > SCRO_WAIT_TIMEOUT > ~/.config/scro/cli.json > 90s)."),
  Flag.optional,
)

const formatWaitWithSiblings = (currentId: string, approval: Pick<AgentApproval, "id" | "summary" | "message"> & { readonly sessionPendingIds?: ReadonlyArray<string> | undefined }): ReadonlyArray<string> => {
  const lines = [...formatApproval(approval)]
  const others = (approval.sessionPendingIds ?? []).filter((sid) => sid !== currentId)
  if (others.length > 0) {
    lines.push(`Other pending approvals in this session: ${others.map(escapeTerminal).join(" ")} — wait with: scro approval wait ${others.map(escapeTerminal).join(" ")}`)
  }
  return lines
}

const approvalWaitCommand = Command.make(
  "wait",
  {
    ids: Argument.String("approval-id").pipe(
      Argument.withDescription("One or more approval ids from scro's answer, e.g. apr_…"),
      Argument.atLeast(1),
    ),
    timeout: waitTimeoutFlag,
  },
  ({ ids, timeout }) =>
    reported(
      Effect.gen(function* () {
        const millis = yield* resolveCliWaitTimeout(timeout, defaultWaitTimeoutMs)
        if (ids.length === 1) {
          const id = ids[0] ?? ""
          const approval = yield* waitForApprovalComms(id, millis, sayWaiting).pipe(
            Effect.catchTag("ClientError", stillUnanswered(`scro approval wait ${id}`)),
          )
          if (isQuestionPending(approval)) {
            yield* output(approval, (a) => formatApprovalReplyOutcome(id, a))
            return yield* new ExitCode({ code: waitExitCodes.question })
          }
          yield* output(approval, (a) => formatWaitWithSiblings(id, a))
          const code = waitExitCode(approval)
          if (code !== 0) return yield* new ExitCode({ code })
          return
        }
        const approvals = yield* waitForApprovalsComms(ids, millis, sayWaiting).pipe(
          Effect.catchTag("ClientError", stillUnanswered(`scro approval wait ${ids.join(" ")}`)),
        )
        const asking = approvals.find(isQuestionPending)
        if (asking !== undefined) {
          const remaining = approvals.filter((a) => a.status === "pending" && a.id !== asking.id).map((a) => a.id)
          const merged = { ...asking, sessionPendingIds: [...new Set([...(asking.sessionPendingIds ?? []), ...remaining])] }
          yield* output({ approvals }, () => formatApprovalReplyOutcome(asking.id, merged))
          return yield* new ExitCode({ code: waitExitCodes.question })
        }
        yield* output({ approvals }, (r) => r.approvals.flatMap((a) => formatApproval(a)))
        if (approvals.some((a) => a.status === "pending")) return yield* new ExitCode({ code: waitExitCodes.pending })
        if (approvals.some((a) => a.status === "expired" && a.expiredBy === "restart")) return yield* new ExitCode({ code: waitExitCodes.restart })
        if (approvals.some((a) => waitExitCode(a) !== 0)) return yield* new ExitCode({ code: waitExitCodes.denied })
      }),
    ),
).pipe(
  Command.withDescription(
    "Wait until the person decides one or more pending approvals, through a restart of scro. Exit 0 approved (send the request again now), 2 still pending, 3 denied, expired or withdrawn, 4 ended because scro restarted (send the same request again; it asks again), 5 person asked a question (answer with scro approval reply), 1 error.",
  ),
)

const approvalReplyCommand = Command.make(
  "reply",
  {
    id: Argument.String("approval-id").pipe(Argument.withDescription("The approval id with a pending question, e.g. apr_…")),
    message: Argument.String("message").pipe(Argument.withDescription("Plain-text answer to the person's question (up to 280 characters; no secrets or URLs)")),
    noWait: Flag.Boolean("no-wait").pipe(
      Flag.withDescription("Post the reply and return immediately without waiting for the person's decision"),
      Flag.withDefault(false),
    ),
    timeout: Flag.String("timeout").pipe(
      Flag.withDescription("How long to wait after replying (1s..1h; precedence: flag > SCRO_WAIT_TIMEOUT > ~/.config/scro/cli.json > 15m)."),
      Flag.optional,
    ),
  },
  ({ id, message, noWait, timeout }) =>
    reported(
      Effect.gen(function* () {
        const millis = yield* resolveCliWaitTimeout(timeout, defaultPostReplyWaitTimeoutMs)
        const res = yield* replyToApproval({
          id,
          message,
          wait: !noWait,
          timeoutMillis: millis,
          say: sayWaiting,
        }).pipe(Effect.catchTag("ClientError", stillUnanswered(`scro approval wait ${id}`)))
        yield* output(res, (r) => formatApprovalReplyOutcome(id, r))
        const code = approvalReplyExitCode(res)
        if (code !== 0 && !(noWait && res.status === "pending")) return yield* new ExitCode({ code })
      }),
    ),
).pipe(
  Command.withDescription(
    "Reply in plain text to a question the person asked on a pending approval. Blocks waiting for their decision by default (--wait) so control returns in the same turn when approved. Exit 0 approved/consumed (re-run the original command now), 1 denied/expired/withdrawn, 2 still pending (run scro approval wait to keep waiting), 4 ended because scro restarted, 5 follow-up question.",
  ),
)

const approvalAckCommand = Command.make(
  "ack",
  {
    id: Argument.String("approval-id").pipe(Argument.withDescription("The approval id with a pending question, e.g. apr_…")),
    timeout: Flag.String("timeout").pipe(
      Flag.withDescription("Requested working deadline extension while gathering context (1s..15m, e.g. 2m)"),
      Flag.optional,
    ),
  },
  ({ id, timeout }) =>
    reported(
      Effect.gen(function* () {
        const timeoutSeconds = Option.isSome(timeout)
          ? clampAckTimeoutSeconds((yield* parseDuration(timeout.value)) / 1000)
          : undefined
        const res = yield* ackApproval({ id, timeoutSeconds })
        yield* output(res, () => [`acknowledged ${escapeTerminal(id)}${timeoutSeconds === undefined ? "" : ` (${timeoutSeconds}s)`}`])
      }),
    ),
).pipe(
  Command.withDescription(
    "Acknowledge a pending question and extend its reply deadline while checking context (use when preparing a reply takes longer than 15s).",
  ),
)

const vaultWaitCommand = Command.make(
  "wait",
  { timeout: waitTimeoutFlag },
  ({ timeout }) =>
    reported(
      Effect.gen(function* () {
        const millis = yield* resolveCliWaitTimeout(timeout, defaultWaitTimeoutMs)
        const me = yield* waitForScro(millis, sayWaiting).pipe(
          Effect.catchTag("ClientError", stillUnanswered("scro vault wait")),
        )
        return yield* output(me, formatWhoami)
      }),
    ),
).pipe(Command.withDescription("Wait until scro answers again and the vault is unlocked: exit 0 once it does, 2 not yet, 1 error."))

const vaultCommand = Command.make("vault").pipe(
  Command.withDescription("Wait on the vault: wait waits until scro answers again and the vault is unlocked."),
  Command.withSubcommands([vaultWaitCommand]),
)

const waitCommand = Command.make(
  "wait",
  {
    ids: Argument.String("approval-id").pipe(
      Argument.withDescription("Approval id(s) from scro's answer, e.g. apr_…; without one, wait until scro answers again"),
      Argument.variadic(),
    ),
    timeout: waitTimeoutFlag,
  },
  ({ ids, timeout }) =>
    reported(
      Effect.gen(function* () {
        const millis = yield* resolveCliWaitTimeout(timeout, defaultWaitTimeoutMs)
        if (ids.length === 0) {
          const me = yield* waitForScro(millis, sayWaiting).pipe(Effect.catchTag("ClientError", stillUnanswered("scro vault wait")))
          return yield* output(me, formatWhoami)
        }
        if (ids.length === 1) {
          const id = ids[0] ?? ""
          const approval = yield* waitForApprovalComms(id, millis, sayWaiting).pipe(
            Effect.catchTag("ClientError", stillUnanswered("scro approval wait")),
          )
          if (isQuestionPending(approval)) {
            yield* output(approval, (a) => formatApprovalReplyOutcome(id, a))
            return yield* new ExitCode({ code: waitExitCodes.question })
          }
          yield* output(approval, (a) => formatWaitWithSiblings(id, a))
          const code = waitExitCode(approval)
          if (code !== 0) return yield* new ExitCode({ code })
          return
        }
        const approvals = yield* waitForApprovalsComms(ids, millis, sayWaiting).pipe(
          Effect.catchTag("ClientError", stillUnanswered(`scro approval wait ${ids.join(" ")}`)),
        )
        const asking = approvals.find(isQuestionPending)
        if (asking !== undefined) {
          yield* output({ approvals }, () => formatApprovalReplyOutcome(asking.id, asking))
          return yield* new ExitCode({ code: waitExitCodes.question })
        }
        yield* output({ approvals }, (r) => r.approvals.flatMap((a) => formatApproval(a)))
        if (approvals.some((a) => a.status === "pending")) return yield* new ExitCode({ code: waitExitCodes.pending })
        if (approvals.some((a) => a.status === "expired" && a.expiredBy === "restart")) return yield* new ExitCode({ code: waitExitCodes.restart })
        if (approvals.some((a) => waitExitCode(a) !== 0)) return yield* new ExitCode({ code: waitExitCodes.denied })
      }),
    ),
).pipe(
  Command.withDescription(
    "Wait until the person decides pending approval(s), through a restart of scro. Without an approval id, wait until scro answers again.",
  ),
  Command.unlisted,
)

const makeWithdrawCommand = <const Name extends string>(name: Name) =>
  Command.make(
    name,
    {
      id: Argument.String("approval-id").pipe(
        Argument.withDescription("The approval id to withdraw, e.g. apr_…"),
      ),
    },
    ({ id }) => reported(Effect.flatMap(withdrawApproval(id), (approval) => output(approval, formatApproval))),
  ).pipe(
    Command.withDescription(
      "Withdraw an approval request this agent opened while it is pending, or approved and not yet sent, so it leaves the person's phone and frees a pending slot.",
    ),
  )

const approvalWithdrawCommand = makeWithdrawCommand("withdraw")
const withdrawCommand = makeWithdrawCommand("withdraw").pipe(Command.unlisted)

const approvalCommand = Command.make("approval").pipe(
  Command.withDescription(
    "Work with approval requests: list lists your approvals, wait waits for the person's decision (exit 5 on question_pending), reply answers a question (waits by default), ack extends the reply deadline, withdraw takes back a pending or unused approval.",
  ),
  Command.withSubcommands([approvalListCommand, approvalWaitCommand, approvalReplyCommand, approvalAckCommand, approvalWithdrawCommand]),
)

const grantListCommand = Command.make(
  "list",
  {
    gate: Flag.String("gate").pipe(Flag.withDescription("Only active grants for this gate (e.g. github, aws, cloudflare)"), Flag.optional),
  },
  ({ gate }) =>
    reported(Effect.flatMap(listGrants({ gate: Option.getOrUndefined(gate) }), (reply) => output(reply, formatGrants, formatGrantsTable))),
).pipe(Command.withDescription("List active timed grants covering this agent/session, soonest-expiring first"))

const grantCommand = Command.make("grant").pipe(
  Command.withDescription("Inspect active timed grants covering this agent/session: list lists live grants."),
  Command.withSubcommands([grantListCommand]),
)

const blockListCommand = Command.make("list", {}, () =>
  reported(Effect.flatMap(listBlocks, (reply) => output(reply, formatBlocks))),
).pipe(Command.withDescription("List active machine/instance blocks, standing denies, and frozen branches covering this agent/session"))

const blockCommand = Command.make("block").pipe(
  Command.withDescription("Inspect active blocks, standing denies, and frozen branches covering this agent/session: list shows them."),
  Command.withSubcommands([blockListCommand]),
)

/** The longest `scro key import` waits for the seal: an intake closes 10 min after it opens. */
const maxImportWaitMillis = 15 * 60_000

const makeImportCommand = <const Name extends string>(name: Name) =>
  Command.make(
    name,
    {
      paths: Argument.String("file").pipe(
        Argument.withDescription(".env files to read besides .env and .env.* in the current directory"),
        Argument.variadic(),
      ),
      code: Flag.String("code").pipe(
        Flag.withDescription("The intake code the vault page shows; without it, scro key import asks for it"),
        Flag.optional,
      ),
      yes: Flag.Boolean("yes").pipe(
        Flag.withDescription("Upload what it finds without asking first"),
        Flag.withDefault(false),
      ),
      source: Flag.Literals("source", sourceIds).pipe(
        Flag.withDescription("Read only this source: env (.env files), aws (~/.aws profiles), npm (the npm token in ~/.npmrc), pypi (~/.pypirc), cargo (~/.cargo/credentials.toml) or gh (gh's login, which it lists and never uploads). Repeat for several; the default reads all."),
        Flag.atLeast(0),
      ),
      timeout: Flag.String("timeout").pipe(
        Flag.withDescription("How long to wait for the seal on the vault page: 90s, 5m (default 10m, at most 15m)"),
        Flag.withDefault("10m"),
      ),
    },
    (input) =>
      reported(
        Effect.gen(function* () {
          const timeoutMillis = yield* parseDuration(input.timeout)
          if (timeoutMillis > maxImportWaitMillis) return yield* new UsageError({ message: "--timeout is at most 15m" })
          const code = yield* runImport({
            paths: input.paths,
            sources: input.source,
            code: Option.getOrUndefined(input.code),
            yes: input.yes,
            timeoutMillis,
            pollMillis: 2000,
          })
          if (code !== 0) return yield* new ExitCode({ code })
        }),
      ),
  ).pipe(
    Command.withDescription(
      [
        "Move the credentials on this machine into the vault: .env files, ~/.aws profiles, and the npm, PyPI and crates.io tokens in ~/.npmrc, ~/.pypirc and ~/.cargo. It lists gh's login as left behind and never uploads it.",
        "It lists what it found (never a value), asks before it uploads, and encrypts every entry to a one-time key the vault page made.",
        "The person opens an intake on the vault page and seals what they keep; then scro key import replaces exactly the sealed values with placeholders and leaves the rest as it was.",
        "The person runs it with the code the vault page shows. An agent never runs it unless the person is there and gave it the code.",
      ].join(" "),
    ),
    Command.withExamples([
      { command: "scro key import", description: "Read every source, then ask for the code" },
      { command: "scro key import ../api/.env --source env", description: "Read only .env files: those here and ../api/.env" },
      { command: "scro key import --code ABCDE12345 --yes", description: "No questions, for a script the person runs" },
    ]),
  )

const keyImportCommand = makeImportCommand("import")
const importCommand = makeImportCommand("import").pipe(Command.unlisted)

const setupAwsCommand = Command.make(
  "aws",
  {
    dir: Flag.String("dir").pipe(
      Flag.withDescription("Absolute directory path on PATH to write or remove the managed aws shim (default: ~/.local/bin)"),
      Flag.optional,
    ),
    shim: Flag.Boolean("shim").pipe(
      Flag.withDescription("Install or update the managed aws shim without prompting (required for noninteractive shim installs)"),
      Flag.withDefault(false),
    ),
    noShim: Flag.Boolean("no-shim").pipe(
      Flag.withDescription("Decline installing the managed aws shim and print the manual command to run through scro"),
      Flag.withDefault(false),
    ),
    remove: Flag.Boolean("remove").pipe(
      Flag.withDescription("Remove an unmodified managed aws shim without changing the AWS config file; preserves unrelated executables, symlinks and user-modified shims"),
      Flag.withDefault(false),
    ),
  },
  ({ dir, shim, noShim, remove }) =>
    reported(
      Effect.gen(function* () {
        if (shim && noShim) return yield* new UsageError({ message: "Pass at most one of --shim or --no-shim." })
        if (remove && (shim || noShim)) return yield* new UsageError({ message: "--remove cannot be combined with --shim or --no-shim." })
        const dirValue = Option.getOrUndefined(dir)
        if (remove) {
          const removed = yield* setupAwsShim({ dir: dirValue, remove: true, choice: "install" })
          if (removed.refused !== undefined) return yield* new UsageError({ message: removed.refused })
          yield* printLines(removed.lines.map(escapeTerminal))
          return
        }
        const keys = yield* KeyInput
        if (!shim && !noShim && !keys.isTTY && dirValue !== undefined) {
          return yield* new UsageError({
            message: "Noninteractive shim setup with --dir requires an explicit shim choice. Pass --shim to install the managed aws shim, or --no-shim to decline and show the manual command. Nothing written.",
          })
        }
        const willManageShim = shim || noShim || keys.isTTY
        if (willManageShim) {
          const dirError = yield* preflightAwsShimDir(dirValue)
          if (dirError !== undefined) return yield* new UsageError({ message: dirError })
        }
        const outcome = yield* setupAwsConfig
        if (outcome.refused !== undefined) return yield* new UsageError({ message: outcome.refused })
        yield* printLines(outcome.lines.map(escapeTerminal))
        if (!shim && !noShim && !keys.isTTY) {
          yield* printLines([
            "Skipped installing the managed aws shim (noninteractive). Pass --shim to install it at ~/.local/bin/aws, or --no-shim to show the manual scro run command.",
          ])
          return
        }
        const choice = shim ? "install" : noShim ? "decline" : "prompt"
        const shimOutcome = yield* setupAwsShim({ dir: dirValue, remove: false, choice })
        if (shimOutcome.refused !== undefined) {
          return yield* new UsageError({ message: scopeAwsShimRefusal(shimOutcome.refused, outcome.changed === true) })
        }
        yield* printLines(scopeAwsShimLines(shimOutcome.lines).map(escapeTerminal))
      }),
    ),
).pipe(
  Command.withDescription(
    [
      "For a credential with the preset aws: write S3 path-style addressing (addressing_style = path under s3) to the AWS config file, AWS_CONFIG_FILE or ~/.aws/config,",
      "in [default] and in the profile AWS_DEFAULT_PROFILE or AWS_PROFILE names (every other line stays as it is; a second run changes nothing), and offer an optional",
      "managed aws shim on PATH (default ~/.local/bin/aws) that runs the real AWS CLI through scro run. Bare noninteractive runs update only the AWS config file; pass --shim or --no-shim noninteractively to manage the shim (required with --dir), or --remove to",
      "uninstall an unmodified managed shim without changing the AWS config file. The managed shim accepts leading --scro-note, --scro-hold-timeout, --scro-reply-timeout, --scro-label, --scro-help, and --scro-- flags before the first subcommand or tool flag.",
    ].join(" "),
  ),
  Command.withExamples([
    { command: "scro setup aws", description: "Configure S3 path-style addressing and prompt for the managed aws shim" },
    { command: "scro setup aws --shim", description: "Configure S3 path-style addressing and install the managed aws shim noninteractively" },
    { command: "scro setup aws --no-shim", description: "Configure S3 path-style addressing, decline the shim and print the manual scro run command" },
    { command: "scro setup aws --remove", description: "Remove the managed aws shim without changing the AWS config file" },
  ]),
)

const setupGcloudCommand = Command.make(
  "gcloud",
  {
    project: Flag.String("project").pipe(Flag.withDescription("The Google Cloud project gcloud and the SDKs use and bill quota to"), Flag.optional),
    dir: Flag.String("dir").pipe(
      Flag.withDescription("Absolute directory path on PATH to write or remove the managed gcloud shim (default: ~/.local/bin)"),
      Flag.optional,
    ),
    shim: Flag.Boolean("shim").pipe(
      Flag.withDescription("Install or update the managed gcloud shim without prompting (required for noninteractive shim installs)"),
      Flag.withDefault(false),
    ),
    noShim: Flag.Boolean("no-shim").pipe(
      Flag.withDescription("Decline installing the managed gcloud shim and print the manual command to run through scro"),
      Flag.withDefault(false),
    ),
    remove: Flag.Boolean("remove").pipe(
      Flag.withDescription("Remove an unmodified managed gcloud shim without changing gcloud's config, ADC file or token file; preserves unrelated executables, symlinks and user-modified shims"),
      Flag.withDefault(false),
    ),
  },
  ({ project, dir, shim, noShim, remove }) =>
    reported(
      exited(
        Effect.gen(function* () {
          if (shim && noShim) return yield* new UsageError({ message: "Pass at most one of --shim or --no-shim." })
          if (remove && (shim || noShim || Option.isSome(project))) {
            return yield* new UsageError({ message: "--remove cannot be combined with --project, --shim or --no-shim." })
          }
          const dirValue = Option.getOrUndefined(dir)
          if (remove) {
            const removed = yield* setupGcloudShim({ dir: dirValue, remove: true, choice: "install" })
            if (removed.refused !== undefined) return yield* new UsageError({ message: removed.refused })
            yield* printLines(removed.lines.map(escapeTerminal))
            return 0
          }
          const keys = yield* KeyInput
          if (!shim && !noShim && !keys.isTTY && dirValue !== undefined) {
            return yield* new UsageError({
              message: "Noninteractive shim setup with --dir requires an explicit shim choice. Pass --shim to install the managed gcloud shim, or --no-shim to decline and show the manual command. Nothing written.",
            })
          }
          const willManageShim = shim || noShim || keys.isTTY
          if (willManageShim) {
            const dirError = yield* preflightGcloudShimDir(dirValue)
            if (dirError !== undefined) return yield* new UsageError({ message: dirError })
          }
          const forwardedArgs = [
            "setup",
            "gcloud",
            ...Option.match(project, { onNone: () => [], onSome: (p) => ["--project", p] }),
            ...(dirValue === undefined ? [] : ["--dir", dirValue]),
            ...(shim ? ["--shim"] : []),
            ...(noShim ? ["--no-shim"] : []),
          ]
          return yield* withEnvFileLoaded(
            forwardedArgs,
            Effect.gen(function* () {
              const outcome = yield* setupGcloudConfig(Option.getOrUndefined(project))
              if (outcome.refused !== undefined) return yield* new UsageError({ message: outcome.refused })
              yield* printLines(outcome.lines.map(escapeTerminal))
              if (!shim && !noShim && !keys.isTTY) {
                yield* printLines([
                  "Skipped installing the managed gcloud shim (noninteractive). Pass --shim to install it at ~/.local/bin/gcloud, or --no-shim to show the manual scro run command.",
                ])
                return 0
              }
              const choice = shim ? "install" : noShim ? "decline" : "prompt"
              const shimOutcome = yield* setupGcloudShim({ dir: dirValue, remove: false, choice })
              if (shimOutcome.refused !== undefined) {
                return yield* new UsageError({ message: scopeGcloudShimRefusal(shimOutcome.refused, outcome.changed === true) })
              }
              yield* printLines(scopeGcloudShimLines(shimOutcome.lines).map(escapeTerminal))
              return 0
            }),
          )
        }),
      ),
    ),
).pipe(
  Command.withDescription(
    [
      "For a credential with the preset gcp: write the placeholder ADC file to gcloud's config directory, CLOUDSDK_CONFIG or ~/.config/gcloud, so Google's SDKs refresh",
      "through the proxy process, and gcloud's access token file, ~/.config/scro/gcloud-access-token, holding the placeholder. In gcloud's active configuration it sets",
      "auth/access_token_file to that file, core/custom_ca_certs_file to the proxy CA bundle, storage/upload_chunk_size to 32Mi, under the proxy process's body limit, storage/resumable_threshold to 0, so every upload is resumable and the gate reads its metadata,",
      "and with --project core/project and the ADC file's quota project. Every other line stays. It refuses to replace an ADC file that holds a real Google credential.",
      "Also offers an optional managed gcloud shim on PATH (default ~/.local/bin/gcloud) that runs the real gcloud CLI through scro run. Bare noninteractive runs update only gcloud's config, ADC file and token file; pass --shim or --no-shim noninteractively to manage the shim (required with --dir), or --remove to uninstall an unmodified managed shim without needing a gcp credential and without changing gcloud's config, ADC file or token file. Both install and --remove preserve pre-existing wrappers, unrelated executables, symlinks and user edits. The managed shim accepts leading --scro-note, --scro-hold-timeout, --scro-reply-timeout, --scro-label, --scro-help, and --scro-- flags before the first subcommand or tool flag.",
    ].join(" "),
  ),
  Command.withExamples([
    { command: "scro setup gcloud --project my-project", description: "Configure gcloud and the placeholder ADC file, and prompt for the managed gcloud shim" },
    { command: "scro setup gcloud --project my-project --shim", description: "Configure gcloud and install the managed gcloud shim noninteractively" },
    { command: "scro setup gcloud --no-shim", description: "Configure gcloud, decline the shim and print the manual scro run command" },
    { command: "scro setup gcloud --remove", description: "Remove the managed gcloud shim without changing gcloud's config, ADC file or token file" },
  ]),
)

const setupGoogleWorkspaceCommand = Command.make("google-workspace", {}, () =>
  reported(
    exited(
      withEnvFileLoaded(
        ["setup", "google-workspace"],
        Effect.gen(function* () {
          const outcome = yield* setupGoogleWorkspace
          if (outcome.refused !== undefined) return yield* new UsageError({ message: outcome.refused })
          yield* printLines(outcome.lines.map(escapeTerminal))
          return 0
        }),
      ),
    ),
  ),
).pipe(
  Command.withDescription(
    "For a credential with the preset google-workspace: write ~/.config/scro/google-workspace.json, an authorized_user file that holds only the placeholder, for programs that use Google's SDKs. gws and gog read the placeholder from the env file and need no setup. It never touches gcloud's ADC file.",
  ),
)

const setupAzureCommand = Command.make("azure", {}, () =>
  reported(
    exited(
      withEnvFileLoaded(
        ["setup", "azure"],
        Effect.gen(function* () {
          const outcome = yield* setupAzureLogin
          if (outcome.refused !== undefined) return yield* new UsageError({ message: outcome.refused })
          yield* printLines(["az is logged in with the placeholder. Run az through scro run, such as scro run -- az group list."])
          return 0
        }),
      ),
    ),
  ),
).pipe(
  Command.withDescription(
    "For a credential with the preset azure: log az in as the service principal with the placeholder as its client secret. The proxy process answers the token request and attaches the access token. Azure's SDKs need no setup.",
  ),
  Command.withExamples([{ command: "scro setup azure", description: "Log az in with this machine's placeholder" }]),
)

const setupEnvCommand = Command.make(
  "env",
  {
    // How scro run runs it: a short read, one line on stderr when the file changed, and nothing else.
    fromRun: Flag.Boolean("from-run").pipe(Flag.withDefault(false), Flag.withHidden),
    connect: Flag.Boolean("connect").pipe(
      Flag.withDescription("Connect this machine with the setup line from the vault page, read at a hidden prompt (or from stdin)"),
      Flag.withDefault(false),
    ),
    everyShell: Flag.Boolean("every-shell").pipe(
      Flag.withDescription("With --connect (or alone): also add the line that loads ~/.config/scro/env to your shell's rc file, when the env file is that one"),
      Flag.withDefault(false),
    ),
    stdin: Flag.Boolean("stdin").pipe(
      Flag.withDescription("With --connect: read the setup line from one line of stdin instead of a hidden prompt"),
      Flag.withDefault(false),
    ),
    attestManifest: Flag.String("attest-manifest").pipe(
      Flag.withDescription("With --connect: verify live GET /v1/attestation against this release manifest before writing the CA or env file"),
      Flag.optional,
      Param.annotate(Question, { need: () => "skip" }),
    ),
    attestVault: Flag.String("attest-vault").pipe(
      Flag.withDescription("With --attest-manifest: vault https:// origin serving GET /v1/attestation"),
      Flag.optional,
      Param.annotate(Question, { need: () => "skip" }),
    ),
    attestUi: Flag.String("attest-ui").pipe(
      Flag.withDescription("With --attest-manifest: UI https:// origin whose live TLS leaf SPKI must match ui_tls_spki_sha256"),
      Flag.optional,
      Param.annotate(Question, { need: () => "skip" }),
    ),
    attestSettingsSha256: Flag.String("attest-settings-sha256").pipe(
      Flag.withDescription("With --attest-manifest: expected lowercase 64-hex canonical hosted settings SHA-256"),
      Flag.optional,
      Param.annotate(Question, { need: () => "skip" }),
    ),
    attestVaultTlsSpkiSha256: Flag.String("attest-vault-tls-spki-sha256").pipe(
      Flag.withDescription("With --attest-manifest: expected lowercase 64-hex vault TLS leaf SPKI SHA-256"),
      Flag.optional,
      Param.annotate(Question, { need: () => "skip" }),
    ),
    attestUiTlsSpkiSha256: Flag.String("attest-ui-tls-spki-sha256").pipe(
      Flag.withDescription("With --attest-manifest: expected lowercase 64-hex UI TLS leaf SPKI SHA-256"),
      Flag.optional,
      Param.annotate(Question, { need: () => "skip" }),
    ),
    // Hidden refusals so an old `--proxy ... --ca-sha256 ...` command fails clearly without printing the token.
    proxy: Flag.String("proxy").pipe(Flag.optional, Flag.withHidden),
    caSha256: Flag.String("ca-sha256").pipe(Flag.optional, Flag.withHidden),
  },
  ({
    fromRun,
    connect,
    everyShell,
    stdin,
    attestManifest,
    attestVault,
    attestUi,
    attestSettingsSha256,
    attestVaultTlsSpkiSha256,
    attestUiTlsSpkiSha256,
    proxy,
    caSha256,
  }) =>
    reported(
      Effect.gen(function* () {
        if (Option.isSome(proxy) || Option.isSome(caSha256)) {
          return yield* new UsageError({
            message: "--proxy puts the machine token in the process list and shell history; run scro setup env --connect and paste the setup line at the hidden prompt instead",
          })
        }
        const connecting = connect || everyShell || stdin
        const attest = yield* resolveSetupAttestation({
          manifest: attestManifest,
          vault: attestVault,
          ui: attestUi,
          settingsSha256: attestSettingsSha256,
          vaultTlsSpkiSha256: attestVaultTlsSpkiSha256,
          uiTlsSpkiSha256: attestUiTlsSpkiSha256,
          allowed: connect,
          disallowedMessage: "--attest-* flags require --connect",
          missingVaultMessage: "--attest-manifest requires --attest-vault <https-url>",
        })
        if (!connecting) {
          return yield* exited(withEnvFileLoaded(["setup", "env", ...(fromRun ? ["--from-run"] : [])], setupEnvInProcess(fromRun)))
        }
        if (fromRun) {
          return yield* new UsageError({ message: "--from-run cannot be combined with --connect" })
        }
        const forwarderSys = yield* ForwarderSystem
        const setup = yield* connectFromPrompt({
          everyShell,
          stdin,
          forwarderStatusPath: forwarderSys.paths.statusPath,
          ...(attest !== undefined ? { attest } : {}),
        })
        yield* exited(withEnvFileLoaded(["setup", "env"], setupEnvInProcess(false, setup.path), undefined, setup.path))
        yield* printLines(setupDoneLines(setup))
      }),
    ),
).pipe(
  Command.withDescription(
    [
      "Rewrite the env file of the machine token scro runs under when it has one, else ~/.config/scro/env, from the setup lines of the credentials",
      "its machine token may use, and print the names it added and removed. It keeps the file's HTTPS_PROXY line, and changes",
      "nothing when the proxy process sends a line outside the setup line shapes. When the file sets SSL_CERT_DIR, it also makes the directory that line names,",
      "~/.config/scro/certs, from the proxy CA in ~/.config/scro/ca.pem, and says so. scro run does this first.",
      "With --connect, it first connects this machine from the setup line the vault page prints after a mint, read at a hidden prompt (or from stdin), never as an argument:",
      "it reads the proxy CA from the proxy listener and keeps it only when its SHA-256 is the line's; on a mismatch it says so",
      "and writes nothing. Then it writes the CA and an env file with that proxy line: ~/.config/scro/env, or",
      "~/.config/scro/env.AGENT when that holds another machine name's token, so a second token never replaces the first.",
    ].join(" "),
  ),
)

const setupSkillCommand = Command.make("skill", {}, () =>
  reported(
    Effect.gen(function* () {
      const outcome = yield* setupSkill
      yield* output({ skills: outcome.writes }, () => outcome.lines.map(escapeTerminal))
      if (outcome.refused !== undefined) return yield* new UsageError({ message: outcome.refused })
    }),
  ),
).pipe(
  Command.withDescription(
    [
      "Write the agent skill of this CLI's version, SKILL.md and its references, to the skill directories of the harnesses on this machine, and print each SKILL.md it wrote:",
      "Claude Code's (~/.claude/skills/scro, or under CLAUDE_CONFIG_DIR) where its directory exists, and ~/.agents/skills/scro, which Codex, opencode, Gemini CLI and pi read.",
      "Run it after you install the CLI. After an upgrade, scro run updates the copies nobody edited. A second run changes nothing.",
    ].join(" "),
  ),
)

const setupGatewayCommand = Command.make(
  "gateway",
  {
    agent: Flag.String("agent").pipe(
      Flag.withDescription("The machine name whose env file the gateway serves; without it, the machine's default env file"),
      Flag.optional,
    ),
    newSecret: Flag.Boolean("new-secret").pipe(
      Flag.withDescription("Write a new gateway secret, keeping the port; apps with the old base URL get 403 until updated"),
      Flag.withDefault(false),
    ),
    remove: Flag.Boolean("remove").pipe(
      Flag.withDescription("Stop and delete the gateway service and remove the gateway file"),
      Flag.withDefault(false),
    ),
    watchMcp: Flag.Boolean("watch-mcp").pipe(
      Flag.withDescription("Opt in to watching user-scope MCP configs and auto-adopting newly added servers"),
      Flag.withDefault(false),
    ),
  },
  ({ agent, newSecret, remove, watchMcp }) =>
    reported(
      Effect.gen(function* () {
        const result = yield* setupGateway({ agent: Option.getOrUndefined(agent), newSecret, remove, watchMcp })
        yield* output(result, (r) => r.lines.map(escapeTerminal))
      }),
    ),
).pipe(
  Command.withDescription(
    "Set up the loopback gateway for GUI and launchd apps that ignore HTTPS_PROXY: writes ~/.config/scro/gateway.json (or gateway.AGENT.json) at mode 0600, installs a launch agent on macOS or systemd user units on Linux, and starts it.",
  ),
  Command.withExamples([
    { command: "scro setup gateway --agent box1-usage", description: "Set up a loopback gateway for a narrow app-only token" },
    { command: "scro setup gateway --new-secret", description: "Rotate the gateway secret while keeping the port" },
    { command: "scro setup gateway --remove", description: "Stop and remove the gateway service, its log and the gateway file" },
  ]),
)

const setupForwarderCommand = Command.make(
  "forwarder",
  {
    user: Flag.String("user").pipe(
      Flag.withDescription(
        "The OS user whose agents use the forwarder; cannot be root, have passwordless sudo, or be in a root-equivalent group",
      ),
    ),
    enroll: Flag.Boolean("enroll").pipe(
      Flag.withDescription("Enroll this machine with a hardware-bound or OS-isolated P-256 key and one passkey tap on the vault page (no copy-pasted setup line)"),
      Flag.withDefault(false),
    ),
    vault: Flag.String("vault").pipe(
      Flag.withDescription("Vault origin URL for --enroll (e.g. https://vault.example)"),
      Flag.optional,
      Param.annotate(Question, { need: (a) => (a["enroll"]?.includes("true") === true ? "optional" : "skip") }),
    ),
    proxy: Flag.String("proxy").pipe(
      Flag.withDescription("With --enroll: proxy listener HOST:PORT (e.g. vault.example.com:8080) when this machine cannot reach the vault's :443 origin directly"),
      Flag.optional,
      Param.annotate(Question, { need: (a) => (a["enroll"]?.includes("true") === true ? "optional" : "skip") }),
    ),
    caSha256: Flag.String("ca-sha256").pipe(
      Flag.withDescription("With --enroll --proxy: 64-character lowercase hex SHA-256 of the proxy CA"),
      Flag.optional,
      Param.annotate(Question, { need: (a) => (a["enroll"]?.includes("true") === true && (a["proxy"]?.length ?? 0) > 0 ? "required" : "skip") }),
    ),
    replace: Flag.String("replace").pipe(
      Flag.withDescription("11-character token id to atomically replace during --enroll"),
      Flag.optional,
      Param.annotate(Question, { need: (a) => (a["enroll"]?.includes("true") === true ? "optional" : "skip") }),
    ),
    agent: Flag.String("agent").pipe(
      Flag.withDescription("With --enroll: proposed machine name; with --new-secret, --refresh-ca or --remove: the machine name to target when the user has several"),
      Flag.optional,
    ),
    newSecret: Flag.Boolean("new-secret").pipe(
      Flag.withDescription("Rotate the forwarder secret in the store and the user's env file without changing the machine token"),
      Flag.withDefault(false),
      Param.annotate(Question, { need: (a) => (a["enroll"]?.includes("true") === true ? "skip" : "optional") }),
    ),
    refreshCa: Flag.String("refresh-ca").pipe(
      Flag.withDescription("Re-pin the proxy CA to this 64-character SHA-256 from the vault page and refresh the user's home CA, keeping token and forwarder secret"),
      Flag.optional,
      Param.annotate(Question, {
        need: (a) => (a["enroll"]?.includes("true") === true || a["new-secret"]?.includes("true") === true ? "skip" : "optional"),
      }),
    ),
    upgrade: Flag.Boolean("upgrade").pipe(
      Flag.withDescription("Copy the current CLI binary to the root-owned forwarder path and restart the service"),
      Flag.withDefault(false),
      Param.annotate(Question, {
        need: (a) =>
          a["enroll"]?.includes("true") === true || a["new-secret"]?.includes("true") === true || (a["refresh-ca"]?.length ?? 0) > 0
            ? "skip"
            : "optional",
      }),
    ),
    remove: Flag.Boolean("remove").pipe(
      Flag.withDescription("Remove the user's machine names from the forwarder, and remove the service, store, binary and OS user when none is left"),
      Flag.withDefault(false),
      Param.annotate(Question, {
        need: (a) =>
          a["enroll"]?.includes("true") === true ||
          a["new-secret"]?.includes("true") === true ||
          (a["refresh-ca"]?.length ?? 0) > 0 ||
          a["upgrade"]?.includes("true") === true
            ? "skip"
            : "optional",
      }),
    ),
    stdin: Flag.Boolean("stdin").pipe(
      Flag.withDescription("Read the setup line from one line of stdin instead of a hidden prompt"),
      Flag.withDefault(false),
      Param.annotate(Question, { need: () => "skip" }),
    ),
    confinement: Flag.Literals("confinement", ["none", "sandbox"]).pipe(
      Flag.withDescription("Save the default local confinement mode for this user (none or sandbox)"),
      Flag.optional,
      Param.annotate(Question, { need: () => "skip" }),
    ),
    leasePool: Flag.String("lease-pool").pipe(
      Flag.withDescription("Darwin confinement lease port range START-END (default 49100-49199, max 256 ports)"),
      Flag.optional,
      Param.annotate(Question, { need: () => "skip" }),
    ),
    canaries: Flag.Boolean("canaries").pipe(
      Flag.withDescription("Enroll opt-in first-party breach canaries at inactive paths"),
      Flag.withDefault(false),
      Param.annotate(Question, { need: () => "skip" }),
    ),
    canaryPolicy: Flag.String("canary-policy").pipe(
      Flag.withDescription("Print the Vault page step to set the breach canary response policy (alert, block_session, block_machine, or lock_vault)"),
      Flag.optional,
      Param.annotate(Question, { need: () => "skip" }),
    ),
    rotateCanaries: Flag.Boolean("rotate-canaries").pipe(
      Flag.withDescription("Rotate enrolled breach canaries for this user and retire previous decoys"),
      Flag.withDefault(false),
      Param.annotate(Question, { need: () => "skip" }),
    ),
    disableCanaries: Flag.Boolean("disable-canaries").pipe(
      Flag.withDescription("Retire enrolled breach canaries and remove unmodified lure files"),
      Flag.withDefault(false),
      Param.annotate(Question, { need: () => "skip" }),
    ),
    attestManifest: Flag.String("attest-manifest").pipe(
      Flag.withDescription("Verify live GET /v1/attestation against this release manifest before writing the forwarder store or env file"),
      Flag.optional,
      Param.annotate(Question, { need: () => "skip" }),
    ),
    attestVault: Flag.String("attest-vault").pipe(
      Flag.withDescription("With --attest-manifest: vault https:// origin serving GET /v1/attestation (defaults to --vault with --enroll)"),
      Flag.optional,
      Param.annotate(Question, { need: () => "skip" }),
    ),
    attestUi: Flag.String("attest-ui").pipe(
      Flag.withDescription("With --attest-manifest: UI https:// origin whose live TLS leaf SPKI must match ui_tls_spki_sha256"),
      Flag.optional,
      Param.annotate(Question, { need: () => "skip" }),
    ),
    attestSettingsSha256: Flag.String("attest-settings-sha256").pipe(
      Flag.withDescription("With --attest-manifest: expected lowercase 64-hex canonical hosted settings SHA-256"),
      Flag.optional,
      Param.annotate(Question, { need: () => "skip" }),
    ),
    attestVaultTlsSpkiSha256: Flag.String("attest-vault-tls-spki-sha256").pipe(
      Flag.withDescription("With --attest-manifest: expected lowercase 64-hex vault TLS leaf SPKI SHA-256"),
      Flag.optional,
      Param.annotate(Question, { need: () => "skip" }),
    ),
    attestUiTlsSpkiSha256: Flag.String("attest-ui-tls-spki-sha256").pipe(
      Flag.withDescription("With --attest-manifest: expected lowercase 64-hex UI TLS leaf SPKI SHA-256"),
      Flag.optional,
      Param.annotate(Question, { need: () => "skip" }),
    ),
  },
  ({
    user,
    agent,
    enroll,
    vault,
    proxy,
    caSha256,
    replace,
    newSecret,
    refreshCa,
    upgrade,
    remove,
    stdin,
    confinement,
    leasePool,
    canaries,
    canaryPolicy,
    rotateCanaries,
    disableCanaries,
    attestManifest,
    attestVault,
    attestUi,
    attestSettingsSha256,
    attestVaultTlsSpkiSha256,
    attestUiTlsSpkiSha256,
  }) =>
    reported(
      Effect.gen(function* () {
        if (!enroll && (Option.isSome(proxy) || Option.isSome(caSha256))) {
          return yield* new UsageError({
            message: "--proxy puts the machine token in the process list and shell history; run sudo scro setup forwarder --user NAME and paste the setup line at the hidden prompt instead",
          })
        }
        const isStandaloneCanary =
          !enroll &&
          !newSecret &&
          Option.isNone(refreshCa) &&
          !upgrade &&
          !remove &&
          !rotateCanaries &&
          !disableCanaries &&
          !stdin &&
          Option.isNone(vault) &&
          Option.isNone(replace) &&
          (canaries || Option.isSome(canaryPolicy))
        const attestAllowed =
          !(newSecret || Option.isSome(refreshCa) || upgrade || remove || rotateCanaries || disableCanaries || isStandaloneCanary)
        const attest = yield* resolveSetupAttestation({
          manifest: attestManifest,
          vault: attestVault,
          fallbackVault: enroll ? Option.getOrUndefined(vault) : undefined,
          ui: attestUi,
          settingsSha256: attestSettingsSha256,
          vaultTlsSpkiSha256: attestVaultTlsSpkiSha256,
          uiTlsSpkiSha256: attestUiTlsSpkiSha256,
          allowed: attestAllowed,
          disallowedMessage: "--attest-* flags can only be used when installing or enrolling a forwarder",
          missingVaultMessage: "--attest-manifest requires --attest-vault <https-url> (or --vault with --enroll)",
        })
        if (enroll && attest !== undefined && Option.isSome(vault)) {
          const parsedVault = yield* Effect.try({
            try: () => parseAttestationHttpsOrigin(vault.value, "--vault"),
            catch: (error) =>
              new UsageError({
                message: error instanceof VerificationError ? error.message : "--vault must be a valid https:// origin URL when used with --attest-manifest",
              }),
          })
          const parsedAttestVault = yield* Effect.try({
            try: () => parseAttestationHttpsOrigin(attest.vaultUrl, "--attest-vault"),
            catch: (error) =>
              new UsageError({
                message: error instanceof VerificationError ? error.message : "--attest-vault must be a valid https:// origin URL",
              }),
          })
          if (parsedVault.origin !== parsedAttestVault.origin) {
            return yield* new UsageError({
              message: `--attest-vault (${parsedAttestVault.origin}) must match --vault (${parsedVault.origin}) during --enroll`,
            })
          }
        }
        const result = yield* setupForwarder({
          user,
          agent: Option.getOrUndefined(agent),
          enroll,
          vault: Option.getOrUndefined(vault),
          proxy: Option.getOrUndefined(proxy),
          caSha256: Option.getOrUndefined(caSha256),
          replace: Option.getOrUndefined(replace),
          newSecret,
          refreshCa: Option.getOrUndefined(refreshCa),
          upgrade,
          remove,
          stdin,
          confinement: Option.getOrUndefined(confinement),
          leasePool: Option.getOrUndefined(leasePool),
          canaries,
          canaryPolicy: Option.getOrUndefined(canaryPolicy),
          rotateCanaries,
          disableCanaries,
          ...(attest !== undefined ? { attest } : {}),
          ...((yield* Json) ? {} : { warnNow: warn }),
        })
        if (!(yield* Json)) yield* warn(result.warnings)
        yield* output(result, (r) => r.lines.map(escapeTerminal))
      }),
    ),
).pipe(
  Command.withDescription(
    "Run as root from a terminal that is not the agents': installs the token forwarder under its own OS user (_scro on macOS, scro on Linux) so agents cannot read the machine token. Use --enroll --vault URL (or --enroll --proxy HOST:PORT --ca-sha256 HEX on tailnet hosts) for hardware-bound 1-tap enrollment, or paste a setup line at the hidden prompt.",
  ),
  Command.withExamples([
    { command: "sudo scro setup forwarder --enroll --user agent --vault https://vault.example", description: "Enroll agent with a hardware-bound key and one passkey tap" },
    { command: "sudo scro setup forwarder --enroll --user agent --proxy vault.example.com:8080 --ca-sha256 <sha256>", description: "Enroll a tailnet agent host that reaches only the proxy listener (:8080)" },
    { command: "sudo scro setup forwarder --user agent", description: "Connect agent's token through the local token forwarder" },
    { command: "sudo scro setup forwarder --user agent --new-secret", description: "Rotate a leaked forwarder secret with no mint or passkey tap" },
    { command: "sudo scro setup forwarder --user agent --refresh-ca <sha256>", description: "Re-pin the proxy CA after a proxy CA replacement without changing token or forwarder secret" },
    { command: "sudo scro setup forwarder --user agent --upgrade", description: "Update the root-owned forwarder binary after a CLI upgrade" },
    { command: "sudo scro setup forwarder --user agent --remove", description: "Remove agent from the forwarder" },
  ]),
)

const makeShimSetupCommand = (input: {
  readonly subcommand: string
  readonly command: string
  readonly description: string
  readonly run: (args: {
    readonly dir?: string | undefined
    readonly remove: boolean
    readonly choice: ShimChoice
  }) => Effect.Effect<ManageShimOutcome, never, AgentMachine | KeyInput>
}) =>
  Command.make(
    input.subcommand,
    {
      dir: Flag.String("dir").pipe(
        Flag.withDescription(`Absolute directory path on PATH to write or remove the managed ${input.command} shim (default: ~/.local/bin)`),
        Flag.optional,
      ),
      shim: Flag.Boolean("shim").pipe(
        Flag.withDescription(`Install or update the managed ${input.command} shim without prompting (required for noninteractive installs)`),
        Flag.withDefault(false),
      ),
      noShim: Flag.Boolean("no-shim").pipe(
        Flag.withDescription(`Decline installing the managed ${input.command} shim and print the manual command to run through scro`),
        Flag.withDefault(false),
      ),
      remove: Flag.Boolean("remove").pipe(
        Flag.withDescription(`Remove an unmodified managed ${input.command} shim; preserves unrelated executables, symlinks and user-modified shims`),
        Flag.withDefault(false),
      ),
    },
    ({ dir, shim, noShim, remove }) =>
      reported(
        Effect.gen(function* () {
          yield* validateOutputFlags()
          if (shim && noShim) return yield* new UsageError({ message: "Pass at most one of --shim or --no-shim." })
          if (remove && (shim || noShim)) return yield* new UsageError({ message: "--remove cannot be combined with --shim or --no-shim." })
          const choice: ShimChoice = shim ? "install" : noShim ? "decline" : "prompt"
          const outcome = yield* input.run({ dir: Option.getOrUndefined(dir), remove, choice })
          if (outcome.refused !== undefined) return yield* new UsageError({ message: outcome.refused })
          const reply = {
            action: outcome.action,
            path: outcome.path,
            ...(outcome.onPath === undefined ? {} : { onPath: outcome.onPath }),
            ...(outcome.shadowedBy === undefined ? {} : { shadowedBy: outcome.shadowedBy }),
            ...(outcome.backupPath === undefined ? {} : { backupPath: outcome.backupPath }),
          }
          yield* output(reply, () => outcome.lines.map(escapeTerminal))
        }),
      ),
  ).pipe(
    Command.withDescription(`${input.description}${shimLeadingFlagsNote}`),
    Command.withExamples([
      { command: `scro setup ${input.subcommand}`, description: `Prompt to install the managed ${input.command} shim in ~/.local/bin/${input.command}` },
      { command: `scro setup ${input.subcommand} --shim`, description: `Install the managed ${input.command} shim noninteractively` },
      { command: `scro setup ${input.subcommand} --no-shim`, description: "Decline the shim and print the manual scro run command" },
      { command: `scro setup ${input.subcommand} --remove`, description: `Remove the managed ${input.command} shim` },
    ]),
  )

const shimLeadingFlagsNote =
  " The managed shim accepts leading --scro-note, --scro-hold-timeout, --scro-reply-timeout, --scro-label, --scro-help, and --scro-- flags before the first subcommand or tool flag."

const setupE2bCommand = makeShimSetupCommand({
  subcommand: "e2b",
  command: "e2b",
  run: setupE2bShim,
  description: [
    "For a credential with the preset e2b: offer or manage an e2b shim on PATH (default ~/.local/bin/e2b) that runs the real installed @e2b/cli under",
    "isolated Bun through scro run, forwarding arguments and exit status without re-selecting the shim or substituting a project script. Requires Bun and",
    "a node/bun-shebang entry point, with no direct e2b or wrapper fallback. Pass --shim or --no-shim noninteractively, or --remove to uninstall an",
    "unmodified managed shim while preserving unrelated executables, symlinks and user edits.",
  ].join(" "),
})

const setupGhCommand = makeShimSetupCommand({
  subcommand: "gh",
  command: "gh",
  run: setupGhShim,
  description: [
    "For a credential with the preset github: offer or manage a gh shim on PATH (default ~/.local/bin/gh) that runs the real installed GitHub CLI",
    "through scro run, forwarding arguments and exit status without re-selecting the shim. Pass --shim or --no-shim noninteractively, or --remove to",
    "uninstall an unmodified managed shim while preserving pre-existing wrappers, unrelated executables, symlinks and user edits.",
  ].join(" "),
})

const setupCloudflareCommand = Command.make(
  "cloudflare",
  {
    dir: Flag.String("dir").pipe(
      Flag.withDescription("Absolute directory path on PATH to write or remove the managed wrangler shim (default: ~/.local/bin)"),
      Flag.optional,
    ),
    shim: Flag.Boolean("shim").pipe(
      Flag.withDescription("Install or update the managed wrangler shim without prompting (required for noninteractive installs)"),
      Flag.withDefault(false),
    ),
    noShim: Flag.Boolean("no-shim").pipe(
      Flag.withDescription("Decline installing the managed wrangler shim and print the manual command to run through scro"),
      Flag.withDefault(false),
    ),
    remove: Flag.Boolean("remove").pipe(
      Flag.withDescription("Remove an unmodified managed wrangler shim; preserves unrelated executables, symlinks and user-modified shims"),
      Flag.withDefault(false),
    ),
  },
  ({ dir, shim, noShim, remove }) =>
    reported(
      Effect.gen(function* () {
        yield* validateOutputFlags()
        if (shim && noShim) return yield* new UsageError({ message: "Pass at most one of --shim or --no-shim." })
        if (remove && (shim || noShim)) return yield* new UsageError({ message: "--remove cannot be combined with --shim or --no-shim." })
        const choice: ShimChoice = shim ? "install" : noShim ? "decline" : "prompt"
        const outcome = yield* setupCloudflareShim({ dir: Option.getOrUndefined(dir), remove, choice })
        if (outcome.refused !== undefined) return yield* new UsageError({ message: outcome.refused })
        const reply = {
          action: outcome.action,
          path: outcome.path,
          ...(outcome.onPath === undefined ? {} : { onPath: outcome.onPath }),
          ...(outcome.shadowedBy === undefined ? {} : { shadowedBy: outcome.shadowedBy }),
          ...(outcome.backupPath === undefined ? {} : { backupPath: outcome.backupPath }),
          cfShim: "withheld",
        }
        yield* output(reply, () => outcome.lines.map(escapeTerminal))
      }),
    ),
).pipe(
  Command.withDescription(
    [
      "For a credential with the preset cloudflare: offer or manage a wrangler shim on PATH (default ~/.local/bin/wrangler) that runs the real",
      "installed Wrangler CLI through scro run, forwarding arguments and exit status without re-selecting the shim. Intentionally withholds a",
      "managed cf shim (preserving non-Cloudflare cf binaries such as Cloud Foundry cf and avoiding cf's local node_modules/cf delegation).",
      "Pass --shim or --no-shim noninteractively, or --remove to uninstall an unmodified managed wrangler shim while preserving pre-existing",
      "wrappers, unrelated executables, symlinks and user edits. The managed shim accepts leading --scro-note, --scro-hold-timeout, --scro-reply-timeout, --scro-label, --scro-help, and --scro-- flags before the first subcommand or tool flag.",
    ].join(" "),
  ),
  Command.withExamples([
    { command: "scro setup cloudflare", description: "Prompt to install the managed wrangler shim in ~/.local/bin/wrangler" },
    { command: "scro setup cloudflare --shim", description: "Install the managed wrangler shim noninteractively" },
    { command: "scro setup cloudflare --no-shim", description: "Decline the wrangler shim and print the manual scro run command" },
    { command: "scro setup cloudflare --remove", description: "Remove the managed wrangler shim" },
  ]),
)

const setupHcloudCommand = makeShimSetupCommand({
  subcommand: "hcloud",
  command: "hcloud",
  run: setupHcloudShim,
  description: [
    "For a credential with the preset hetzner-cloud: offer or manage an hcloud shim on PATH (default ~/.local/bin/hcloud) that runs the real installed",
    "Hetzner Cloud CLI through scro run, forwarding arguments and exit status without re-selecting the shim. Pass --shim or --no-shim noninteractively,",
    "or --remove to uninstall an unmodified managed shim while preserving pre-existing wrappers, unrelated executables, symlinks and user edits.",
  ].join(" "),
})

const setupRailwayCommand = makeShimSetupCommand({
  subcommand: "railway",
  command: "railway",
  run: setupRailwayShim,
  description: [
    "For a credential with the preset railway or railway-project: offer or manage a railway shim on PATH (default ~/.local/bin/railway) that runs",
    "the real installed Railway CLI through scro run, forwarding arguments and exit status without re-selecting the shim. Pass --shim or --no-shim",
    "noninteractively, or --remove to uninstall an unmodified managed shim while preserving pre-existing wrappers, unrelated executables, symlinks",
    "and user edits.",
  ].join(" "),
})

const setupFlyCommand = Command.make(
  "fly",
  {
    dir: Flag.String("dir").pipe(
      Flag.withDescription("Absolute directory path on PATH to write or remove the managed fly and flyctl shims (default: ~/.local/bin)"),
      Flag.optional,
    ),
    shim: Flag.Boolean("shim").pipe(
      Flag.withDescription("Install or update the managed fly and flyctl shims without prompting (required for noninteractive installs)"),
      Flag.withDefault(false),
    ),
    noShim: Flag.Boolean("no-shim").pipe(
      Flag.withDescription("Decline installing the managed fly and flyctl shims and print the manual command to run through scro"),
      Flag.withDefault(false),
    ),
    remove: Flag.Boolean("remove").pipe(
      Flag.withDescription("Remove unmodified managed fly and flyctl shims; preserves unrelated executables, symlinks and user-modified shims"),
      Flag.withDefault(false),
    ),
  },
  ({ dir, shim, noShim, remove }) =>
    reported(
      Effect.gen(function* () {
        yield* validateOutputFlags()
        if (shim && noShim) return yield* new UsageError({ message: "Pass at most one of --shim or --no-shim." })
        if (remove && (shim || noShim)) return yield* new UsageError({ message: "--remove cannot be combined with --shim or --no-shim." })
        const choice: ShimChoice = shim ? "install" : noShim ? "decline" : "prompt"
        const outcome = yield* setupFlyShim({ dir: Option.getOrUndefined(dir), remove, choice })
        if (outcome.refused !== undefined) return yield* new UsageError({ message: outcome.refused })
        const reply = {
          action: outcome.action,
          path: outcome.path,
          flyctlPath: outcome.flyctlPath,
          ...(outcome.onPath === undefined ? {} : { onPath: outcome.onPath }),
          ...(outcome.shadowedBy === undefined ? {} : { shadowedBy: outcome.shadowedBy }),
          ...(outcome.flyctlShadowedBy === undefined ? {} : { flyctlShadowedBy: outcome.flyctlShadowedBy }),
          ...(outcome.backupPath === undefined ? {} : { backupPath: outcome.backupPath }),
          ...(outcome.flyctlBackupPath === undefined ? {} : { flyctlBackupPath: outcome.flyctlBackupPath }),
          ...(outcome.shims === undefined
            ? {}
            : {
                shims: {
                  fly: {
                    action: outcome.shims.fly.action,
                    path: outcome.shims.fly.path,
                    ...(outcome.shims.fly.onPath === undefined ? {} : { onPath: outcome.shims.fly.onPath }),
                    ...(outcome.shims.fly.shadowedBy === undefined ? {} : { shadowedBy: outcome.shims.fly.shadowedBy }),
                    ...(outcome.shims.fly.backupPath === undefined ? {} : { backupPath: outcome.shims.fly.backupPath }),
                  },
                  flyctl: {
                    action: outcome.shims.flyctl.action,
                    path: outcome.shims.flyctl.path,
                    ...(outcome.shims.flyctl.onPath === undefined ? {} : { onPath: outcome.shims.flyctl.onPath }),
                    ...(outcome.shims.flyctl.shadowedBy === undefined ? {} : { shadowedBy: outcome.shims.flyctl.shadowedBy }),
                    ...(outcome.shims.flyctl.backupPath === undefined ? {} : { backupPath: outcome.shims.flyctl.backupPath }),
                  },
                },
              }),
        }
        yield* output(reply, () => outcome.lines.map(escapeTerminal))
      }),
    ),
).pipe(
  Command.withDescription(
    [
      "For a credential with the preset fly: offer or manage paired fly and flyctl shims on PATH (default ~/.local/bin/fly and",
      "~/.local/bin/flyctl) that run the real installed Fly.io CLI through scro run, forwarding arguments and exit status without re-selecting",
      "the shims. The fly shim prefers a non-shim flyctl on PATH and falls back to fly; flyctl resolves only flyctl. Pass --shim or --no-shim",
      "noninteractively, or --remove to uninstall unmodified managed shims while preserving pre-existing wrappers, unrelated executables, symlinks",
      "and user edits. The managed shims accept leading --scro-note, --scro-hold-timeout, --scro-reply-timeout, --scro-label, --scro-help, and --scro-- flags before the first subcommand or tool flag.",
    ].join(" "),
  ),
  Command.withExamples([
    { command: "scro setup fly", description: "Prompt to install the managed fly and flyctl shims in ~/.local/bin" },
    { command: "scro setup fly --shim", description: "Install the managed fly and flyctl shims noninteractively" },
    { command: "scro setup fly --no-shim", description: "Decline the shims and print the manual scro run command" },
    { command: "scro setup fly --remove", description: "Remove the managed fly and flyctl shims" },
  ]),
)

const setupSshCommand = Command.make(
  "ssh",
  {
    lifeline: Flag.Boolean("lifeline").pipe(
      Flag.withDescription("Also carry connections through scro ssh dial, except to a host with a route of its own. It ends one when the vault locks, the machine is blocked or its session ends"),
      Flag.withDefault(false),
    ),
    remove: Flag.Boolean("remove").pipe(Flag.withDescription("Take scro out of this machine's SSH config"), Flag.withDefault(false)),
  },
  ({ lifeline, remove }) =>
    reported(
      Effect.gen(function* () {
        yield* validateOutputFlags()
        if (remove && lifeline) return yield* new UsageError({ message: "--remove does not go with --lifeline" })
        const machine = yield* AgentMachine
        const self = yield* SelfCommand
        const changed = yield* Effect.tryPromise({
          try: () => (remove ? removeSshSetup(machine.home) : setUpSsh({ home: machine.home, self: self.argv, lifeline })),
          catch: (error) => new UsageError({ message: `could not change this machine's SSH config: ${error instanceof Error ? error.message : String(error)}` }),
        })
        yield* output({ action: remove ? "remove" : "write", changed, lifeline }, () =>
          remove
            ? [changed ? "Took scro out of ~/.ssh/config. SSH uses its own keys again." : "scro was not in ~/.ssh/config."]
            : [
                changed ? "Wrote ~/.config/scro/ssh_config, which ~/.ssh/config now includes first." : "SSH on this machine already goes through scro.",
                "SSH now asks scro's SSH agent for keys, in place of any other agent. Check with scro ssh key list.",
              ],
        )
      }),
    ),
).pipe(
  Command.withDescription(
    [
      "Send this machine's SSH logins to the vault's keys: write ~/.config/scro/ssh_config and include it first in ~/.ssh/config.",
      "It names scro's SSH agent for every host, in place of another agent, and turns off agent forwarding and shared connections, which would carry a login nobody approved. Key files that ~/.ssh/config names still work.",
      "Under scro run --session or --confinement, SSH uses an agent of that session. A whole-agent sandbox has SSH only after this setup, and its ssh connects through scro ssh dial.",
    ].join(" "),
  ),
)

const setupLaptopCommand = Command.make(
  "laptop",
  {
    user: Flag.String("user").pipe(
      Flag.withDescription("The OS user whose agents connect to the local proxy listener (cannot be root or _scro/scro)"),
      Flag.optional,
    ),
    bundle: Flag.String("bundle").pipe(
      Flag.withDescription("Directory holding scro-proxy and scro-gate (or gate/dist/server/server.js)"),
      Flag.optional,
    ),
    magicDns: Flag.Boolean("magicdns").pipe(
      Flag.withDescription("Use zero-custom-domain Tailscale MagicDNS mode (https://<host>.ts.net vault + loopback cookie-free http://scro-gate.localhost:<ui-port> UI)"),
      Flag.withDefault(false),
    ),
    renewCert: Flag.Boolean("renew-cert").pipe(
      Flag.withDescription("In --magicdns mode, re-issue the vault TLS certificate via tailscale cert even when existing files are present"),
      Flag.withDefault(false),
    ),
    vaultOrigin: Flag.String("vault-origin").pipe(
      Flag.withDescription("Dedicated HTTPS origin for the vault page (rejects localhost, *.localhost, IP literals, single labels)"),
      Flag.optional,
    ),
    uiOrigin: Flag.String("ui-origin").pipe(
      Flag.withDescription("HTTPS origin for the gate UI (must differ from and not sit under the vault host)"),
      Flag.optional,
    ),
    proxyPort: Flag.Int("proxy-port").pipe(
      Flag.withDescription("Loopback port for the proxy listener (1024..65535, default 8080)"),
      Flag.optional,
    ),
    vaultPort: Flag.Int("vault-port").pipe(
      Flag.withDescription("Port for the vault HTTPS listener (443 or 1024..65535, default 8443)"),
      Flag.optional,
    ),
    uiPort: Flag.Int("ui-port").pipe(
      Flag.withDescription("Port for the gate UI HTTPS listener (443 or 1024..65535, default 8444)"),
      Flag.optional,
    ),
    tailnetIp: Flag.String("tailnet-ip").pipe(
      Flag.withDescription("Optional tailnet IPv4/IPv6 address to bind browser listeners for phone approvals (never loopback or unspecified)"),
      Flag.optional,
    ),
    vaultTlsCert: Flag.String("vault-tls-cert").pipe(
      Flag.withDescription("Path to the vault HTTPS TLS certificate PEM file"),
      Flag.optional,
    ),
    vaultTlsKey: Flag.String("vault-tls-key").pipe(
      Flag.withDescription("Path to the vault HTTPS TLS private key PEM file"),
      Flag.optional,
    ),
    uiTlsCert: Flag.String("ui-tls-cert").pipe(
      Flag.withDescription("Path to the gate UI HTTPS TLS certificate PEM file"),
      Flag.optional,
    ),
    uiTlsKey: Flag.String("ui-tls-key").pipe(
      Flag.withDescription("Path to the gate UI HTTPS TLS private key PEM file"),
      Flag.optional,
    ),
    caPath: Flag.String("ca-path").pipe(
      Flag.withDescription("Public proxy CA path recorded in laptop-launch.json"),
      Flag.optional,
    ),
    gateRuntime: Flag.String("gate-runtime").pipe(
      Flag.withDescription("Root-owned Node 24+ binary path when --bundle provides gate/dist/server/server.js (auto-detected if omitted; reused from laptop.json on --upgrade)"),
      Flag.optional,
    ),
    upgrade: Flag.Boolean("upgrade").pipe(
      Flag.withDescription("Replace staged binaries from --bundle while keeping existing seam secret and data directories"),
      Flag.withDefault(false),
    ),
    remove: Flag.Boolean("remove").pipe(
      Flag.withDescription("Stop and remove laptop deployment services, preserving _scro/scro when the forwarder is still installed"),
      Flag.withDefault(false),
    ),
    purgeData: Flag.Boolean("purge-data").pipe(
      Flag.withDescription("With --remove: also delete the vault data directory and gate database"),
      Flag.withDefault(false),
    ),
  },
  ({
    user,
    bundle,
    magicDns,
    renewCert,
    vaultOrigin,
    uiOrigin,
    proxyPort,
    vaultPort,
    uiPort,
    tailnetIp,
    vaultTlsCert,
    vaultTlsKey,
    uiTlsCert,
    uiTlsKey,
    caPath,
    gateRuntime,
    upgrade,
    remove,
    purgeData,
  }) =>
    reported(
      Effect.gen(function* () {
        const result = yield* setupLaptop({
          user: Option.getOrUndefined(user),
          bundle: Option.getOrUndefined(bundle),
          magicDns,
          renewCert,
          vaultOrigin: Option.getOrUndefined(vaultOrigin),
          uiOrigin: Option.getOrUndefined(uiOrigin),
          proxyPort: Option.getOrUndefined(proxyPort),
          vaultPort: Option.getOrUndefined(vaultPort),
          uiPort: Option.getOrUndefined(uiPort),
          tailnetIp: Option.getOrUndefined(tailnetIp),
          vaultTlsCert: Option.getOrUndefined(vaultTlsCert),
          vaultTlsKey: Option.getOrUndefined(vaultTlsKey),
          uiTlsCert: Option.getOrUndefined(uiTlsCert),
          uiTlsKey: Option.getOrUndefined(uiTlsKey),
          caPath: Option.getOrUndefined(caPath),
          gateRuntime: Option.getOrUndefined(gateRuntime),
          upgrade,
          remove,
          purgeData,
        })
        if (!(yield* Json)) yield* warn(result.warnings)
        yield* output(result, (r) => r.lines.map(escapeTerminal))
      }),
    ),
).pipe(
  Command.withDescription(
    "Run as root from your own terminal: installs, upgrades, or removes scro-proxy and scro-gate system services for laptop deployment sharing _scro (macOS) / scro (Linux). Refuses to run inside confinement (SCRO_CONFINEMENT_ACTIVE=1).",
  ),
  Command.withExamples([
    {
      command:
        "sudo scro setup laptop --user alice --bundle /usr/local/lib/scro-releases/v0.15.0 --gate-runtime /usr/local/bin/node --vault-origin https://vault.example.com:8443 --ui-origin https://gate.example.com:8444 --vault-tls-cert /usr/local/lib/scro-tls/vault.crt --vault-tls-key /usr/local/lib/scro-tls/vault.key --ui-tls-cert /usr/local/lib/scro-tls/ui.crt --ui-tls-key /usr/local/lib/scro-tls/ui.key",
      description: "Install laptop deployment services from a root-owned verified bundle and root-owned Node 24 runtime",
    },
    { command: "sudo scro setup laptop --upgrade --bundle /usr/local/lib/scro-releases/v0.15.0", description: "Upgrade binaries while keeping the seam secret, runtime path, and data" },
    { command: "sudo scro setup laptop --remove", description: "Remove laptop services while keeping vault data (add --purge-data to delete it)" },
  ]),
)

const setupCommand = Command.make("setup").pipe(
  Command.withDescription(
    "Set up this machine: env rewrites its env file, aws the AWS config and optional managed aws shim, cloudflare, e2b, fly, gh, hcloud and railway their managed CLI shims, gcloud gcloud's config, ADC file and optional managed gcloud shim, google-workspace the placeholder file Google's SDKs read and azure the login of az for a credential in the vault, skill the agent skill for its harnesses, gateway the loopback gateway for apps, forwarder the local token forwarder, ssh this machine's SSH config, laptop scro-proxy and scro-gate system services for laptop deployment. Alone it changes nothing.",
  ),
  Command.withSubcommands([
    setupEnvCommand,
    setupAwsCommand,
    setupCloudflareCommand,
    setupE2bCommand,
    setupFlyCommand,
    setupGhCommand,
    setupGcloudCommand,
    setupGoogleWorkspaceCommand,
    setupAzureCommand,
    setupHcloudCommand,
    setupRailwayCommand,
    setupSkillCommand,
    setupGatewayCommand,
    setupForwarderCommand,
    setupSshCommand,
    setupLaptopCommand,
  ]),
)

/**
 * The members `scro add-key custom` names beside its allow rules; refuses them on a preset's key,
 * which takes `--env` alone: names that replace its preset's.
 */
const customOffer = (input: {
  readonly preset: string
  readonly host: ReadonlyArray<string>
  readonly inject: ReadonlyArray<string>
  readonly field: ReadonlyArray<string>
  readonly env: ReadonlyArray<string>
  readonly ask: ReadonlyArray<string>
  readonly deny: ReadonlyArray<string>
  readonly allow: ReadonlyArray<string>
  readonly region: ReadonlyArray<string>
  readonly account: ReadonlyArray<string>
  readonly dropDeny: ReadonlyArray<string>
}) =>
  Effect.gen(function* () {
    const usage = (message: string) => new UsageError({ message })
    const accountProblem = validateOfferAccount({ preset: input.preset, account: input.account, region: input.region, style: "flag" })
    if (accountProblem !== undefined) return yield* usage(accountProblem)
    if (input.preset === "ss-broker") {
      const [host] = input.host
      if (host === undefined || input.host.length > 1 || !isSsbrokerHost(host.toLowerCase())) {
        return yield* usage("scro key add ss-broker needs one --host: the DNS name of the broker's admin host, such as broker-admin.example.com, with no scheme, port or path")
      }
      if (input.region.length > 0) return yield* usage("scro key add ss-broker takes --host, not --region")
    }
    if (input.preset !== "custom") {
      if ((input.preset === "ss-broker" ? 0 : input.host.length) + input.inject.length + input.field.length + input.ask.length + input.deny.length > 0) {
        return yield* usage("--host, --inject, --field, --ask and --deny go with scro key add custom, and --host with ss-broker: a preset's key takes its preset's hosts and injections")
      }
      return undefined
    }
    if (input.region.length + input.dropDeny.length > 0) return yield* usage("scro key add custom takes no --region or --drop-deny: write its rules with --allow, --ask and --deny")
    if (input.host.length === 0 || (input.allow.length === 0 && input.ask.length === 0) || input.inject.length === 0) {
      return yield* usage("scro key add custom needs --host, --allow or --ask, and --inject: the hosts the key reaches, what it may do there, and how it is sent")
    }
    const hosts = input.host.map((host) => host.toLowerCase())
    const inject: Array<Injection> = []
    for (const line of input.inject) {
      const parsed = parseInjection(line, hosts)
      if (typeof parsed === "string") return yield* usage(parsed)
      inject.push(...parsed)
    }
    const fields: Array<Field> = []
    for (const line of input.field) {
      const parsed = parseField(line)
      if (typeof parsed === "string") return yield* usage(parsed)
      fields.push(parsed)
    }
    if (fields.length > 0 && input.env.length > 0) return yield* usage("--env does not go with --field: write env=NAME after the field the variable holds")
    return {
      hosts: [...new Set(hosts)],
      ask: yield* rules("--ask", input.ask),
      deny: yield* rules("--deny", input.deny),
      inject: mergePlacements(inject),
      env: [...new Set([...input.env, ...fields.flatMap((field) => field.env ?? [])])].sort(),
      fields,
    } satisfies CustomOffer
  })

/** What `scro add-key gcp` takes beside the shared flags, FILE and --location, and refuses on another preset. */
const googleOffer = (input: {
  readonly preset: string
  readonly file: Option.Option<string>
  readonly location: ReadonlyArray<string>
  readonly region: ReadonlyArray<string>
  readonly vault: ReadonlyArray<string>
  readonly stdin: boolean
}) =>
  Effect.gen(function* () {
    const usage = (message: string) => new UsageError({ message })
    if (input.preset !== "azure" && input.vault.length > 0) return yield* usage("--vault goes with scro key add azure")
    if (input.preset === "azure") {
      if (Option.isNone(input.file)) {
        return yield* usage("scro key add azure needs FILE: a service principal's JSON, such as what az ad sp create-for-rbac prints; - reads it from stdin")
      }
      if (input.location.length > 0 || input.region.length > 0 || input.stdin) return yield* usage("scro key add azure takes --vault, not --location or --region, and FILE -, not --stdin")
      return input.file.value
    }
    if (input.preset === "google-search-console") {
      if (Option.isNone(input.file)) {
        return yield* usage("scro key add google-search-console needs FILE: a service account key file or authorized_user OAuth JSON file; - reads it from stdin")
      }
      if (input.location.length > 0 || input.region.length > 0 || input.stdin) {
        return yield* usage("scro key add google-search-console takes FILE (- for stdin), not --location, --region or --stdin")
      }
      return input.file.value
    }
    if (input.preset !== "gcp") {
      if (Option.isSome(input.file) || input.location.length > 0) return yield* usage("FILE goes with scro key add gcp, google-search-console or azure, and --location with gcp")
      return undefined
    }
    if (Option.isNone(input.file)) {
      return yield* usage("scro key add gcp needs FILE: the file gcloud auth application-default login wrote, or a service account key file; - reads it from stdin")
    }
    if (input.region.length > 0 || input.stdin) return yield* usage("scro key add gcp takes --location, not --region, and FILE -, not --stdin")
    const bad = input.location.find((l) => !locationPattern.test(l))
    if (bad !== undefined) return yield* usage(`--location takes a Vertex AI location, such as us-central1, or us or eu; got ${JSON.stringify(bad)}`)
    return input.file.value
  })

const accessFlag = (name: "gmail" | "drive" | "calendar", scopes: string) =>
  Flag.Literals(name, googleAccessValues[name]).pipe(
    Flag.withDescription(`For google-workspace: the access to ask Google for, ${scopes}. Left out at a terminal, pick it from a list.`),
    Flag.optional,
  )

/** The Google sign-in's flags, which `scro key add google-workspace` and `scro key replace` take. */
const signInFlags = {
  client: Flag.String("client").pipe(
    Flag.withDescription("For google-workspace: the JSON file of your own OAuth client, type Desktop app, from https://console.cloud.google.com/auth/clients"),
    Flag.optional,
  ),
  gmail: accessFlag("gmail", "gmail.readonly, gmail.modify, gmail.send or none"),
  drive: accessFlag("drive", "drive.readonly, drive.file, drive or none"),
  calendar: accessFlag("calendar", "calendar.readonly, calendar.events or none"),
}

/** The sign-in the flags describe, or undefined when none was passed. */
const signInOf = (input: {
  readonly client: Option.Option<string>
  readonly gmail: Option.Option<string>
  readonly drive: Option.Option<string>
  readonly calendar: Option.Option<string>
}): Effect.Effect<GoogleSignInInput | undefined, UsageError> => {
  const access = {
    gmail: Option.getOrUndefined(input.gmail),
    drive: Option.getOrUndefined(input.drive),
    calendar: Option.getOrUndefined(input.calendar),
  }
  if (Option.isSome(input.client)) return Effect.succeed({ client: input.client.value, ...access })
  return Object.values(access).some((value) => value !== undefined)
    ? Effect.fail(new UsageError({ message: "--gmail, --drive and --calendar go with --client FILE, for the preset google-workspace" }))
    : Effect.succeed(undefined)
}

/** The wizard asks for it only with this preset, or one of these, with `about` in place of its description. */
const askedWith = (preset: (typeof addKeyPresets)[number] | ReadonlyArray<(typeof addKeyPresets)[number]>, need: "required" | "optional", about?: string) =>
  Param.annotate(Question, {
    need: (answers) => ([preset].flat().some((p) => answers["preset"]?.includes(p) === true) ? need : "skip"),
    ...(about === undefined ? {} : { about }),
  })

/**
 * Asks for a parameter that is missing. Ctrl-C just ends scro: when the prompt of
 * `Param.withFallbackPrompt` is quit, Effect prints the command's whole help.
 */
const orAsk = <A>(prompt: Prompt.Prompt<A>) =>
  Param.withFallbackPrompt(
    Prompt.run(prompt).pipe(
      Effect.catchTag("QuitError", () => Effect.andThen(Console.log(), Effect.interrupt)),
      Effect.map(Prompt.succeed),
    ),
  )

/** No key needs it, so the wizard leaves it to the command line. */
const notAsked = Param.annotate(Question, { need: () => "skip" })

const makeAddKeyCommand = <const Name extends string>(name: Name, argvPrefix: ReadonlyArray<string>) =>
  Command.make(
    name,
    {
      // Left out at a terminal, and with --wizard, a list that narrows as you type.
      preset: Argument.Literals("preset", addKeyPresets).pipe(
        Argument.withDescription(
          "The key's preset, such as openai, anthropic, aws, gcp or typesafe, or custom for a service with no preset: --host, --allow (or --ask) and --inject then say where it goes. Left out at a terminal, pick it from a list that narrows as you type.",
        ),
        orAsk(Prompt.AutoComplete({ message: "Preset (type to narrow)", choices: addKeyPresets.map((p) => ({ title: p, value: p })) })),
      ),
      file: Argument.String("file").pipe(
        Argument.withDescription(
          "For gcp or google-search-console: the Google root, an authorized_user OAuth JSON file or a service account key file. For azure: a service principal's JSON, such as what az ad sp create-for-rbac prints, or one with private_key and certificate. - reads it from stdin",
        ),
        Argument.optional,
        Param.annotate(Question, {
          need: (answers) => (["gcp", "google-search-console", "azure"].some((preset) => answers["preset"]?.includes(preset) === true) ? "required" : "skip"),
        }),
      ),
      for: Flag.String("for").pipe(
        Flag.withDescription("A machine name that may use the key once stored, such as buildbox. Repeat for several; the phone can change them."),
        Flag.atLeast(0),
        Param.annotate(Question, { ask: askAgents }),
      ),
      label: Flag.String("label").pipe(
        Flag.withDescription("The key's label on the vault page, such as work or early-access: it tells several keys of one service apart"),
        orAsk(
          Prompt.String({
            message: "Label, such as work",
            validate: (typed) => (typed.trim() === "" ? Effect.fail("Type a label") : Effect.succeed(typed.trim())),
          }),
        ),
      ),
      folder: Flag.String("folder").pipe(Flag.withDescription("The vault page's folder for the credential"), Flag.withDefault(""), notAsked),
      gate: Flag.String("gate").pipe(
        Flag.withDescription("Opt in to the shared llm gate for Tier-1 LLM presets (openai, anthropic, gemini, openrouter): pass --gate llm"),
        Flag.optional,
        notAsked,
      ),
      placeholderFormat: Flag.Literals("placeholder-format", ["default", "jwt"]).pipe(
        Flag.withDescription("Placeholder shape for this credential: default or jwt (newly generated jwt placeholders use an unsigned 3-segment alg:none JWT with canonical RFC 4648 base64url segment 3 for RFC 7519 header/payload claim and segment decoders; not for strict RFC 7519 §6 empty-signature validators or signature verification)"),
        Flag.optional,
        notAsked,
      ),
      region: Flag.String("region").pipe(
        Flag.withDescription("For the preset aws, which needs one: a region the key signs for, such as us-east-1. Repeat for several."),
        Flag.atLeast(0),
        askedWith("aws", "required"),
      ),
      location: Flag.String("location").pipe(
        Flag.withDescription("For gcp: a Vertex AI location the agents call besides the global host, such as us-central1. Repeat for several."),
        Flag.atLeast(0),
        askedWith("gcp", "optional"),
      ),
      vault: Flag.String("vault").pipe(
        Flag.withDescription("For azure: the name of a Key Vault the agents use, such as my-vault. Repeat for several."),
        Flag.atLeast(0),
        askedWith("azure", "optional"),
      ),
      account: Flag.String("account").pipe(
        Flag.withDescription("For cloudflare-r2, which needs it: the Cloudflare account ID, 32 lowercase hex digits."),
        Flag.atLeast(0),
        askedWith(r2Preset, "required"),
      ),
      host: Flag.String("host").pipe(Flag.withDescription("For custom: a host the key reaches, such as team.example.com. Repeat for several. For ss-broker: the broker's admin host, one."), Flag.atLeast(0), askedWith(["custom", "ss-broker"], "required")),
      allow: Flag.String("allow").pipe(
        Flag.withDescription(
          "An allow rule beside the preset's, on one of its hosts, as the vault page writes rules: METHODS host/path. The phone shows it in red. Repeat for several.",
        ),
        Flag.atLeast(0),
        askedWith("custom", "required", "What agents may call with the key, as METHODS host/path, such as GET api.example.com/v1/**. In the path, * is one segment, app-* one that starts with app-, and a final ** everything below. The phone shows it in red."),
      ),
      dropDeny: Flag.String("drop-deny").pipe(
        Flag.withDescription("One of the preset's deny rules to leave out, as the vault page writes it: METHODS host/path. The phone shows it in red. Repeat for several."),
        Flag.atLeast(0),
        notAsked,
      ),
      inject: Flag.String("inject").pipe(
        Flag.withDescription(
          "For custom: how the key is sent, as the vault page writes injections: host scheme [name], such as \"api.example.com header x-api-key\", or scheme [name] for every --host. Schemes: bearer, token, key, basic, header. With --field, what sends each field: \"header X-App-Key <- app_key\", \"basic user:password\" or \"query key <- app_key\", which puts it in the URL. Repeat for several.",
        ),
        Flag.atLeast(0),
        askedWith("custom", "required"),
      ),
      field: Flag.String("field").pipe(
        Flag.withDescription(
          "For custom, a key with several values: one of them, \"app_key secret\", which scro asks for at a hidden prompt, or \"client_id identifier VALUE\" for one that is no secret. Add env=NAME after it to set a variable on the machines. Repeat for each.",
        ),
        Flag.atLeast(0),
        notAsked,
      ),
      env: Flag.String("env").pipe(
        Flag.withDescription(
          "A placeholder name agents read the key from, such as EXAMPLE_API_KEY. Repeat for several. On a preset's key they replace the preset's names, so a second key of one service gets names of its own; the phone shows them in red.",
        ),
        Flag.atLeast(0),
        askedWith("custom", "optional", "The name agents read the key from, such as EXAMPLE_API_KEY. The phone shows it in red."),
      ),
      ask: Flag.String("ask").pipe(
        Flag.withDescription("For custom: an ask rule that prompts the person before forwarding, as the vault page writes rules: METHODS host/path. The phone shows it in red. Repeat for several."),
        Flag.atLeast(0),
        askedWith("custom", "optional"),
      ),
      deny: Flag.String("deny").pipe(Flag.withDescription("For custom: a deny rule, as the vault page writes rules: METHODS host/path. Repeat for several."), Flag.atLeast(0), askedWith("custom", "optional")),
      stdin: Flag.Boolean("stdin").pipe(
        Flag.withDescription("Read the key from one line of stdin, not at a hidden prompt; for the presets aws and cloudflare-r2, ACCESS_KEY_ID:SECRET_ACCESS_KEY; with --field, one line for each secret field, in order"),
        Flag.withDefault(false),
        notAsked,
      ),
      client: signInFlags.client.pipe(askedWith("google-workspace", "required")),
      gmail: signInFlags.gmail.pipe(notAsked),
      drive: signInFlags.drive.pipe(notAsked),
      calendar: signInFlags.calendar.pipe(notAsked),
      newAgent: Flag.Boolean("new-agent").pipe(
        Flag.withDescription(
          "Create a new machine token via a mint request for an unknown --for machine name instead of prompting; in non-terminal use, prints the mint request and stops",
        ),
        Flag.withDefault(false),
        notAsked,
      ),
      vaultHost: Flag.String("vault-host").pipe(
        Flag.withDescription("The vault page's host, such as vault.example.com, when adding a new --for machine on an older proxy or a computer with no scro env file yet"),
        Flag.optional,
        notAsked,
      ),
      proxyHost: Flag.String("proxy-host").pipe(
        Flag.withDescription("The proxy listener's host when adding a new --for machine; by default the current env file's proxy host, else the vault host"),
        Flag.optional,
        notAsked,
      ),
    },
    (input) =>
      reported(
        exited(
          Effect.gen(function* () {
            const label = input.label.trim()
            if (label === "") return yield* new UsageError({ message: "--label is empty: name the key, such as --label work, so the vault page tells it apart from other keys of its service" })
            const gate = Option.getOrUndefined(input.gate)
            const gateProblem = validateOfferGate(input.preset, gate)
            if (gateProblem !== undefined) return yield* new UsageError({ message: gateProblem })
            const placeholderFormat = Option.getOrUndefined(input.placeholderFormat)
            const pfProblem = validatePlaceholderFormat(input.preset, placeholderFormat)
            if (pfProblem !== undefined) return yield* new UsageError({ message: pfProblem })
            const allow = yield* rules("--allow", input.allow)
            const dropDeny = yield* rules("--drop-deny", input.dropDeny)
            const custom = yield* customOffer(input)
            const file = yield* googleOffer(input)
            const signIn = yield* signInOf(input)
            if (signIn !== undefined && input.preset !== "google-workspace") {
              return yield* new UsageError({ message: "--client goes with scro key add google-workspace" })
            }
            if (input.preset === "google-workspace" && (signIn === undefined || input.stdin)) {
              return yield* new UsageError({
                message:
                  'scro key add google-workspace signs you in to Google and takes --client FILE, not --stdin: the JSON file of your own OAuth client, type Desktop app, from https://console.cloud.google.com/auth/clients. Tick "Use this client for an AI-powered agent" on it.',
              })
            }
            const vaultHost = Option.getOrUndefined(input.vaultHost)
            const proxyHost = Option.getOrUndefined(input.proxyHost)
            const rerunArgsFor = (agents: ReadonlyArray<string>): ReadonlyArray<string> => [
              "key",
              "add",
              input.preset,
              ...(file === undefined ? [] : [file]),
              ...agents.flatMap((agent) => ["--for", agent]),
              "--label",
              label,
              ...(input.folder === "" ? [] : ["--folder", input.folder]),
              ...(gate === undefined ? [] : ["--gate", gate]),
              ...(placeholderFormat === "jwt" ? ["--placeholder-format", "jwt"] : []),
              ...input.region.flatMap((region) => ["--region", region]),
              ...input.location.flatMap((location) => ["--location", location]),
              ...input.vault.flatMap((vault) => ["--vault", vault]),
              ...input.account.flatMap((account) => ["--account", account]),
              ...input.allow.flatMap((rule) => ["--allow", rule]),
              ...input.dropDeny.flatMap((rule) => ["--drop-deny", rule]),
              ...input.host.flatMap((host) => ["--host", host]),
              ...input.inject.flatMap((line) => ["--inject", line]),
              ...input.field.flatMap((line) => ["--field", line]),
              ...input.env.flatMap((envName) => ["--env", envName]),
              ...input.ask.flatMap((rule) => ["--ask", rule]),
              ...input.deny.flatMap((rule) => ["--deny", rule]),
              ...(signIn === undefined ? [] : googleSignInFlags(signIn)),
              ...(input.stdin ? ["--stdin"] : []),
            ]
            const args = [
              ...argvPrefix,
              ...rerunArgsFor(input.for).slice(2),
              ...(input.newAgent ? ["--new-agent"] : []),
              ...(vaultHost === undefined ? [] : ["--vault-host", vaultHost]),
              ...(proxyHost === undefined ? [] : ["--proxy-host", proxyHost]),
            ]
            const offer = {
              preset: input.preset,
              ...(gate === undefined ? {} : { gate }),
              ...(placeholderFormat === undefined ? {} : { placeholderFormat }),
              for: input.for,
              label,
              env: custom === undefined ? [...new Set(input.env)].sort() : [],
              folder: input.folder,
              stdin: input.stdin,
              regions: input.preset === r2Preset ? input.account : input.preset === "ss-broker" ? input.host.map((host) => host.toLowerCase()) : file === undefined ? input.region : input.preset === "azure" ? input.vault : input.location,
              allow,
              dropDeny,
              newAgent: input.newAgent,
              rerunCommand: ["scro", ...rerunArgsFor(input.for)].map(shellArg).join(" "),
              ...(vaultHost === undefined ? {} : { vaultHost }),
              ...(proxyHost === undefined ? {} : { proxyHost }),
              ...(custom === undefined ? {} : { custom }),
              ...(file === undefined ? {} : { file }),
              ...(signIn === undefined ? {} : { signIn }),
            }
            return yield* addKeyWithEnvFile(args, rerunArgsFor, offer)
          }),
        ),
      ),
  ).pipe(
    Command.withDescription(
      "Send a key you made to the vault; store it with one tap on your phone. Run it on a computer where you watch the agents, never in a machine's terminal: anything running as you there, such as a terminal multiplexer, can read what you type. On a machine, the agent runs scro key request and you paste the key on your phone.",
    ),
    Command.withExamples([
      { command: "scro key add typesafe --label work --for buildbox", description: "Paste a TypeSafe key for the machine buildbox, then store it on your phone" },
      {
        command: "scro key add gemini --label early-access --env EAP_GOOGLE_API_KEY --for buildbox",
        description: "A second Gemini key under a name of its own, beside the first key's GEMINI_API_KEY",
      },
      { command: "scro key add aws --label prod --for buildbox --region us-east-1", description: "An AWS access key: the ID, then the secret" },
      { command: "scro key add cloudflare-r2 --account ACCOUNT_ID --label uploads --for buildbox", description: "An R2 API token's S3 key pair, for uploads over 64 MiB" },
      {
        command: "scro key add gcp ~/.config/gcloud/application_default_credentials.json --label personal --for buildbox --location us-central1",
        description: "A Google root: the file gcloud auth application-default login wrote on this computer",
      },
      {
        command: "scro key add google-workspace --client client_secret.json --label personal --for buildbox",
        description: "Gmail, Drive and Calendar: sign in to Google with your own OAuth client",
      },
      {
        command: "scro key add ss-broker --host broker-admin.example.com --label broker --for laptop",
        description: "The admin token of a Session Syncer message broker, for its admin host alone",
      },
      {
        command: "scro key add custom --label team --host api.example.com --allow 'GET api.example.com/v1/**' --inject bearer --env EXAMPLE_API_KEY --for buildbox",
        description: "A key for a service with no preset: the phone shows every host, rule, injection and name in red",
      },
    ]),
  )

const keyAddCommand = makeAddKeyCommand("add", ["key", "add"])
const addKeyCommand = makeAddKeyCommand("add-key", ["add-key"]).pipe(Command.unlisted)

const keyAddBatchCommand = Command.make(
  "add-batch",
  {
    file: Argument.String("file").pipe(
      Argument.withDescription(
        'A JSON file that describes the credentials and holds no key: {"credentials": [...]}, 2 to 32 of them. Each has preset and label, and takes the other flags of scro key add by name: for, env, folder, region, account, allow, drop_deny, gate, and for custom host, inject, ask and deny. Give credentials that store the same key one key_name: you paste that key once.',
      ),
    ),
    stdin: Flag.Boolean("stdin").pipe(
      Flag.withDescription("Read the keys from stdin, one line for each key in the file's order, a shared key once; for the presets aws and cloudflare-r2, ACCESS_KEY_ID:SECRET_ACCESS_KEY"),
      Flag.withDefault(false),
    ),
  },
  (input) => reported(exited(addBatch(["key", "add-batch", input.file, ...(input.stdin ? ["--stdin"] : [])], input))),
).pipe(
  Command.withDescription(
    "Send several keys you made to the vault; store them all with one tap on your phone, or none. Several credentials can share one key, each with its own rules and machines. Run it on a computer where you watch the agents, as scro key add. A key that is a file or a sign-in (gcp, google-search-console, google-workspace, azure) takes scro key add.",
  ),
  Command.withExamples([
    { command: "scro key add-batch keys.json", description: "Check the file, ask for each key once, then store every credential with one tap" },
    { command: "scro key add-batch keys.json --stdin < keys.txt", description: "The same, with one key per line on stdin" },
  ]),
)

const credentialIdPattern = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/

const keyReplaceCommand = Command.make(
  "replace",
  {
    credential: Argument.String("credential-id").pipe(
      Argument.withDescription(
        "The stored credential id to rotate in place, such as github-xtcccupz. Left out at a terminal, pick one from this token's credentials; left out otherwise, the command fails listing them",
      ),
      Argument.optional,
    ),
    stdin: Flag.Boolean("stdin").pipe(
      Flag.withDescription("Read the replacement secret from stdin instead of a hidden prompt (for aws and cloudflare-r2: ACCESS_KEY_ID:SECRET_ACCESS_KEY; for gcp: the JSON file)"),
      Flag.withDefault(false),
    ),
    ...signInFlags,
  },
  ({ credential, stdin, ...signInInput }) =>
    reported(
      exited(
        Effect.gen(function* () {
          const signIn = yield* signInOf(signInInput)
          let id = Option.getOrUndefined(credential)
          if (id === undefined) {
            const keys = yield* KeyInput
            const reply = yield* listKeys
            const live = reply.credentials.filter((c) => c.status !== "deleted")
            if (!keys.isTTY) {
              return yield* new UsageError({
                message:
                  live.length === 0
                    ? "scro key replace needs a credential id, and this token has no credentials to replace. Add one with scro key add."
                    : `scro key replace needs a credential id. This token's credentials:\n${live.map((c) => c.id).join("\n")}\nRun scro key replace <credential-id> to rotate one.`,
              })
            }
            if (live.length === 0) {
              yield* printLines(formatKeyList(reply))
              return 0
            }
            const picked = yield* Effect.result(
              keys.chooseAgent(
                "Credential to replace (type to narrow)",
                live.map((c) => ({ title: c.id, value: c.id })),
              ),
            )
            if (Result.isFailure(picked)) {
              yield* Console.error("scro key replace stopped: nothing was read or sent.")
              return 1
            }
            id = picked.success
          }
          if (!credentialIdPattern.test(id)) {
            return yield* new UsageError({ message: "credential-id must be 1 to 64 of a-z, 0-9, '.', '_', '-', starting with a letter or digit" })
          }
          return yield* withEnvFileLoaded(
            ["key", "replace", id, ...(stdin ? ["--stdin"] : []), ...(signIn === undefined ? [] : googleSignInFlags(signIn))],
            replaceKey({ credentialId: id, stdin, ...(signIn === undefined ? {} : { signIn }) }),
            noTokenText,
          )
        }),
      ),
    ),
).pipe(
  Command.withDescription(
    "Rotate a stored credential's secret in place with one tap on your phone, keeping its id, rules, placeholder names, tokens and policies. Run it on a computer where you watch the agents, never on a machine.",
  ),
  Command.withExamples([
    { command: "scro key replace github-xtcccupz", description: "Rotate a stored GitHub token in place" },
    { command: "scro key replace gcp-a1b2c3d4 --stdin < ~/.config/gcloud/application_default_credentials.json", description: "Rotate a stored Google root in place" },
    { command: "scro key replace google-workspace-a1b2c3d4 --client client_secret.json", description: "Sign in to Google again for a stored Google Workspace credential" },
  ]),
)

const permissionFlag = (description: string) => Flag.String("permission").pipe(Flag.withDescription(description), Flag.atLeast(0))

/** Prints each warning to stderr, as scro prints its refusals. */
const warn = (warnings: ReadonlyArray<string>) =>
  Effect.forEach(warnings, (w) => Effect.forEach(escapeLines(`warning: ${w}`), (line) => Console.error(line), { discard: true }), { discard: true })

/** `--timeout` of a command that waits for the person's answer to a credential request. */
const requestTimeoutFlag = Flag.String("timeout").pipe(
  Flag.withDescription("How long to wait: 90s, 5m (default 100s, at most 1h). The default stays under common 2 min command limits."),
  Flag.withDefault("100s"),
)

const parseRequestTimeout = (timeout: string) =>
  Effect.gen(function* () {
    const timeoutMillis = yield* parseDuration(timeout)
    if (timeoutMillis > maxRequestWaitMillis) return yield* new UsageError({ message: "--timeout is at most 1h: a request stays open 1 h" })
    return timeoutMillis
  })

const makeReleaseKeyCommand = <const Name extends string>(name: Name, argvPrefix: ReadonlyArray<string>) =>
  Command.make(
    name,
    {
      credentials: Argument.String("credential-id-or-preset").pipe(
        Argument.withDescription("Stored credential id(s) or preset name(s) to take off this machine's token"),
        Argument.variadic({ min: 1 }),
      ),
      timeout: requestTimeoutFlag,
    },
    ({ credentials, timeout }) =>
      reported(
        exited(
          Effect.flatMap(parseRequestTimeout(timeout), (timeoutMillis) =>
            withEnvFileLoaded([...argvPrefix, ...credentials, "--timeout", timeout], releaseKey(credentials, timeoutMillis)),
          ),
        ),
      ),
  ).pipe(
    Command.withDescription(
      "Ask the person to take credentials off this machine's token, for every agent that uses it. To run one command with fewer credentials, use scro run --only, which asks no one. Exit 0 once released, 2 not yet (run it again to keep waiting), 3 rejected or changed by the person, 1 error.",
    ),
    Command.withExamples([
      { command: "scro key release hetzner-cloud-k3n9x2ab tailscale-p4m7c2xd", description: "Take two credentials off this machine's token" },
      { command: "scro key release tailscale", description: "Take every Tailscale credential off this machine's token" },
    ]),
  )

const keyReleaseCommand = makeReleaseKeyCommand("release", ["key", "release"])
const releaseKeyCommand = makeReleaseKeyCommand("release-key", ["release-key"]).pipe(Command.unlisted)

const keyDeleteCommand = Command.make(
  "delete",
  {
    credential: Argument.String("credential-id").pipe(Argument.withDescription("The stored credential to delete, such as openai-k3n9x2ab; this machine's token need not use it")),
    reason: Flag.String("reason").pipe(Flag.withDescription("Why nothing needs it any more, in one line of at most 200 characters. The person reads it before they decide.")),
    timeout: requestTimeoutFlag,
  },
  ({ credential, reason, timeout }) =>
    reported(
      exited(
        Effect.gen(function* () {
          const timeoutMillis = yield* parseRequestTimeout(timeout)
          const why = yield* checkReason(reason)
          return yield* withEnvFileLoaded(["key", "delete", credential, "--reason", why, "--timeout", timeout], deleteKey(credential, why, timeoutMillis))
        }),
      ),
    ),
).pipe(
  Command.withDescription(
    "Ask the person to delete a stored credential for good. The vault page shows them your reason and each machine that uses it; every one of them loses it. To take it off this machine alone, use scro key release. Exit 0 once deleted, 2 not yet (run it again to keep waiting), 3 rejected, 1 error.",
  ),
  Command.withExamples([
    { command: "scro key delete openai-k3n9x2ab --reason 'replaced by openai-p4m7c2xd'", description: "Propose deleting a credential nothing needs any more" },
  ]),
)

const presetSet: ReadonlySet<string> = new Set(addKeyPresets)

const makeRequestKeyCommand = <const Name extends string>(name: Name, argvPrefix: ReadonlyArray<string>) =>
  Command.make(
    name,
    {
      targets: Argument.String("preset-or-id").pipe(
        Argument.withDescription("A preset of a key to ask for (such as openai or typesafe), custom for a service with no preset, or one or more stored credential ids to add"),
        Argument.variadic({ min: 1 }),
      ),
      release: Flag.String("release").pipe(
        Flag.withDescription("Stored credential id or preset to remove from this token at the same tap. Repeat for several."),
        Flag.atLeast(0),
      ),
      permission: permissionFlag(
        "For cloudflare: a permission group the key needs, KEY:TYPE such as dns:edit, or a group's 32-hex id. The person's token page opens with each preselected. Repeat for several.",
      ),
      env: Flag.String("env").pipe(
        Flag.withDescription(
          "A placeholder name the key is to take in place of the preset's, such as CLOUDFLARE_WORKERS_AI_API_TOKEN. Repeat for several. With it, a machine that has a key of the preset asks for a second one. For custom: the name you read the key from, required.",
        ),
        Flag.atLeast(0),
      ),
      host: Flag.String("host").pipe(Flag.withDescription("For custom: a host the key reaches, such as api.example.com. Repeat for several."), Flag.atLeast(0)),
      allow: Flag.String("allow").pipe(
        Flag.withDescription("For custom: what the key may call, as METHODS host/path, such as \"GET api.example.com/v1/**\". Repeat for several."),
        Flag.atLeast(0),
      ),
      ask: Flag.String("ask").pipe(Flag.withDescription("For custom: a call that asks the person each time, as METHODS host/path. Repeat for several."), Flag.atLeast(0)),
      deny: Flag.String("deny").pipe(Flag.withDescription("For custom: a call the key may never make, as METHODS host/path. Repeat for several."), Flag.atLeast(0)),
      inject: Flag.String("inject").pipe(
        Flag.withDescription(
          "For custom: how the key is sent, as \"host scheme [name]\", such as \"api.example.com header x-api-key\", or \"scheme [name]\" for every --host. Schemes: bearer, token, key, basic, header. Repeat for several.",
        ),
        Flag.atLeast(0),
      ),
      label: Flag.String("label").pipe(Flag.withDescription("For custom: the name the vault page shows for the key, such as the service's. The person can change it."), Flag.optional),
      placeholderFormat: Flag.Literals("placeholder-format", ["default", "jwt"]).pipe(
        Flag.withDescription("Placeholder shape for the requested key: default or jwt (newly generated jwt placeholders use an unsigned 3-segment alg:none JWT with canonical RFC 4648 base64url segment 3 for RFC 7519 header/payload claim and segment decoders; not for strict RFC 7519 §6 empty-signature validators or signature verification)"),
        Flag.optional,
      ),
      timeout: requestTimeoutFlag,
    },
    ({ targets, release, permission, env, host, allow, ask, deny, inject, label, placeholderFormat, timeout }) =>
      reported(
        exited(
          Effect.gen(function* () {
            const timeoutMillis = yield* parseRequestTimeout(timeout)
            const pf = Option.getOrUndefined(placeholderFormat)
            const first = targets[0] ?? ""
            const pfFlags = pf === "jwt" ? ["--placeholder-format", "jwt"] : []
            const customFlags = [
              ...host.flatMap((x) => ["--host", x]),
              ...allow.flatMap((x) => ["--allow", x]),
              ...ask.flatMap((x) => ["--ask", x]),
              ...deny.flatMap((x) => ["--deny", x]),
              ...inject.flatMap((x) => ["--inject", x]),
              ...(Option.isNone(label) ? [] : ["--label", label.value]),
            ]
            if (first === "custom" && targets.length === 1) {
              if (release.length > 0 || permission.length > 0) return yield* new UsageError({ message: "scro key request custom takes no --release or --permission" })
              const request = yield* validateCustomRequest({
                host,
                allow,
                ask,
                deny,
                inject,
                env,
                label: Option.getOrElse(label, () => host[0] ?? ""),
                ...(pf === undefined ? {} : { placeholderFormat: pf }),
              })
              return yield* withEnvFileLoaded(
                [...argvPrefix, "custom", ...customFlags, ...env.flatMap((n) => ["--env", n]), ...pfFlags, "--timeout", timeout],
                requestCustom(request, timeoutMillis),
              )
            }
            if (customFlags.length > 0) {
              return yield* new UsageError({ message: "--host, --allow, --ask, --deny, --inject and --label go with scro key request custom: a preset's key takes its preset's hosts and rules" })
            }
            const byIds = release.length > 0 || targets.length > 1 || (permission.length === 0 && env.length === 0 && !presetSet.has(first))
            if (byIds) {
              if (permission.length > 0 || env.length > 0 || pf !== undefined) {
                return yield* new UsageError({ message: "--permission, --env and --placeholder-format are for asking for a new key of a preset, not for stored credential ids" })
              }
              const flags = [...release.flatMap((r) => ["--release", r]), "--timeout", timeout]
              return yield* withEnvFileLoaded([...argvPrefix, ...targets, ...flags], requestCredentials(targets, release, timeoutMillis))
            }
            const preset = first
            const pfProblem = validatePlaceholderFormat(preset, pf)
            if (pfProblem !== undefined) return yield* new UsageError({ message: pfProblem })
            if (permission.length > 0 && preset !== "cloudflare") return yield* new UsageError({ message: "--permission is for the preset cloudflare only" })
            const parsed = parsePermissions(permission, false)
            if (parsed._tag === "Refused") return yield* new UsageError({ message: parsed.reason })
            const names = [...new Set(env)].sort()
            const flags = [...permission.flatMap((p) => ["--permission", p]), ...names.flatMap((n) => ["--env", n]), ...pfFlags]
            return yield* withEnvFileLoaded(
              [...argvPrefix, preset, ...flags, "--timeout", timeout],
              Effect.andThen(warn(parsed.warnings), requestKey(preset, timeoutMillis, { permissions: parsed.permissions, env: names, flags, ...(pf === undefined ? {} : { placeholderFormat: pf }) })),
            )
          }),
        ),
      ),
  ).pipe(
    Command.withDescription(
      "Ask the person for a key of a preset, for a key of a service with no preset (custom), or for stored credential ids (with optional --release at one tap). Exit 0 as asked, 2 not yet, 3 rejected or decided otherwise, 1 error.",
    ),
    Command.withExamples([
      { command: "scro key request deepseek", description: "Ask for a DeepSeek key" },
      {
        command: "scro key request custom --host api.example.com --allow 'GET api.example.com/v1/**' --inject bearer --env EXAMPLE_API_KEY --label Example",
        description: "Ask for a key of a service with no preset; the person reviews its hosts and rules, then pastes it on the vault page",
      },
      {
        command: "scro key request hetzner-cloud-k3n9x2ab tailscale-p4m7c2xd --release hetzner-cloud tailscale",
        description: "Swap credentials on this machine's token at one tap",
      },
      {
        command: "scro key request cloudflare --env CLOUDFLARE_WORKERS_AI_API_TOKEN",
        description: "Ask for a second Cloudflare token under a name of its own; requests that carry that name's placeholder use it",
      },
      {
        command: "scro key request cloudflare --permission dns:edit --permission workers_scripts:edit",
        description: "Ask for a Cloudflare token that edits DNS and Workers; the person's token page opens with both preselected",
      },
      {
        command: "scro key request railway-project",
        description: "Ask for a Railway project token, or with railway a workspace or account token; add --env and a name of its own for a second one",
      },
    ]),
  )

const keyRequestCommand = makeRequestKeyCommand("request", ["key", "request"])
const requestKeyCommand = makeRequestKeyCommand("request-key", ["request-key"]).pipe(Command.unlisted)

const makeRequestNamesCommand = <const Name extends string>(name: Name, argvPrefix: ReadonlyArray<string>) =>
  Command.make(
    name,
    {
      credential: Argument.String("credential-id").pipe(
        Argument.withDescription(
          "The credential to rename, one this machine's token uses, such as cloudflare-ypaaqvqu: its placeholder holds the id, as in scro-cloudflare-ypaaqvqu",
        ),
      ),
      env: Flag.String("env").pipe(
        Flag.withDescription("A placeholder name the credential is to take, such as CLOUDFLARE_WORKERS_AI_API_TOKEN. Repeat for several; they replace its names."),
        Flag.atLeast(1),
      ),
      timeout: Flag.String("timeout").pipe(
        Flag.withDescription("How long to wait: 90s, 5m (default 100s, at most 1h). The default stays under common 2 min command limits."),
        Flag.withDefault("100s"),
      ),
    },
    ({ credential, env, timeout }) =>
      reported(
        exited(
          Effect.gen(function* () {
            const timeoutMillis = yield* parseDuration(timeout)
            if (timeoutMillis > maxRequestWaitMillis) return yield* new UsageError({ message: "--timeout is at most 1h: a request stays open 1 h" })
            const names = [...new Set(env)].sort()
            return yield* withEnvFileLoaded(
              [...argvPrefix, credential, ...names.flatMap((n) => ["--env", n]), "--timeout", timeout],
              requestNames(credential, names, timeoutMillis),
            )
          }),
        ),
      ),
  ).pipe(
    Command.withDescription(
      "Ask the person to give a credential this machine uses new placeholder names; prints the vault page's link that opens Edit placeholders with them, and waits until the credential has them. Exit 0 once it does (the env file has them), 2 not yet (run it again to keep waiting), 1 error.",
    ),
    Command.withExamples([
      {
        command: "scro key names cloudflare-ypaaqvqu --env CLOUDFLARE_WORKERS_AI_API_TOKEN",
        description: "Move a Cloudflare token off the names another key needs",
      },
    ]),
  )

const keyNamesCommand = makeRequestNamesCommand("names", ["key", "names"])
const requestNamesCommand = makeRequestNamesCommand("request-names", ["request-names"]).pipe(Command.unlisted)

const keyRulesProposeCommand = Command.make(
  "propose",
  {
    credential: Argument.String("credential-id").pipe(
      Argument.withDescription(
        "The stored credential whose rules to change, one this machine's token uses, such as custom-k3n9x2ab",
      ),
    ),
    allow: Flag.String("allow").pipe(
      Flag.withDescription("Allow rule to add (or full allow list with --replace), as METHODS host/path, e.g. \"GET api.example.com/v1/**\". In the path, * is one segment, app-* one that starts with app-, and a final ** everything below. Repeat for several."),
      Flag.atLeast(0),
    ),
    ask: Flag.String("ask").pipe(
      Flag.withDescription("Ask rule to add (or full ask list with --replace), as METHODS host/path. Repeat for several."),
      Flag.atLeast(0),
    ),
    deny: Flag.String("deny").pipe(
      Flag.withDescription("Deny rule to add (or full deny list with --replace), as METHODS host/path. Repeat for several."),
      Flag.atLeast(0),
    ),
    removeAllow: Flag.String("remove-allow").pipe(
      Flag.withDescription("Existing allow rule to remove, as METHODS host/path. Cannot be combined with --replace. Repeat for several."),
      Flag.atLeast(0),
    ),
    removeAsk: Flag.String("remove-ask").pipe(
      Flag.withDescription("Existing ask rule to remove, as METHODS host/path. Cannot be combined with --replace. Repeat for several."),
      Flag.atLeast(0),
    ),
    removeDeny: Flag.String("remove-deny").pipe(
      Flag.withDescription("Existing deny rule to remove, as METHODS host/path. Cannot be combined with --replace. Repeat for several."),
      Flag.atLeast(0),
    ),
    replace: Flag.Boolean("replace").pipe(
      Flag.withDescription("Replace the credential's entire allow, ask and deny rule sets instead of applying an additive diff."),
      Flag.withDefault(false),
    ),
    host: Flag.String("host").pipe(
      Flag.withDescription("For custom credentials: widen the credential to an additional host, such as api2.example.com. Repeat for several."),
      Flag.atLeast(0),
    ),
    inject: Flag.String("inject").pipe(
      Flag.withDescription("For custom credentials: how the secret is sent on a host, as \"host scheme [name]\" or \"scheme [name]\" for every --host; for a credential with fields, as \"host header X-App-Key <- app_key\". Repeat for several."),
      Flag.atLeast(0),
    ),
    timeout: Flag.String("timeout").pipe(
      Flag.withDescription("How long to wait: 90s, 5m (default 100s, at most 1h). The default stays under common 2 min command limits."),
      Flag.withDefault("100s"),
    ),
  },
  ({ credential, allow, ask, deny, removeAllow, removeAsk, removeDeny, replace, host, inject, timeout }) =>
    reported(
      exited(
        Effect.gen(function* () {
          const timeoutMillis = yield* parseDuration(timeout)
          if (timeoutMillis > maxRequestWaitMillis) return yield* new UsageError({ message: "--timeout is at most 1h: a request stays open 1 h" })
          const validated = yield* validateRulesProposalInput({
            credential,
            replace,
            allow,
            ask,
            deny,
            removeAllow,
            removeAsk,
            removeDeny,
            hosts: host,
            inject,
          })
          const flagArgs = [
            ...(replace ? ["--replace"] : []),
            ...host.flatMap((v) => ["--host", v]),
            ...allow.flatMap((v) => ["--allow", v]),
            ...ask.flatMap((v) => ["--ask", v]),
            ...deny.flatMap((v) => ["--deny", v]),
            ...removeAllow.flatMap((v) => ["--remove-allow", v]),
            ...removeAsk.flatMap((v) => ["--remove-ask", v]),
            ...removeDeny.flatMap((v) => ["--remove-deny", v]),
            ...inject.flatMap((v) => ["--inject", v]),
          ]
          const rerun = ["scro", "key", "rules", "propose", credential, ...flagArgs].map(shellArg).join(" ")
          return yield* withEnvFileLoaded(
            ["key", "rules", "propose", credential, ...flagArgs, "--timeout", timeout],
            proposeKeyRules(validated, timeoutMillis, rerun),
          )
        }),
      ),
    ),
).pipe(
  Command.withDescription(
    "Propose allow, ask or deny rule changes (and optional custom credential --host widening) for a credential this machine uses; prints the vault page's link that opens Edit rules prefilled with the proposed diff, and waits until applied. Exit 0 once applied, 2 not yet (run it again to keep waiting), 1 error.",
  ),
  Command.withExamples([
    {
      command: "scro key rules propose custom-k3n9x2ab --allow 'POST api.example.com/v1/items'",
      description: "Propose adding an allow rule to a custom credential",
    },
    {
      command: "scro key rules propose custom-k3n9x2ab --host api2.example.com --allow 'GET api2.example.com/v2/**'",
      description: "Propose widening a custom credential to a second host",
    },
    {
      command: "scro key rules propose custom-k3n9x2ab --replace --allow 'GET api.example.com/v1/**' --ask 'POST api.example.com/v1/jobs'",
      description: "Propose replacing a credential's full rule set",
    },
  ]),
)

const keyRulesCommand = Command.make("rules").pipe(
  Command.withDescription("Propose credential route-rule changes (allow, ask, deny, and custom credential host widening) for review on the vault page."),
  Command.withSubcommands([keyRulesProposeCommand]),
)

const keyListCommand = Command.make("list", {}, () =>
  reported(Effect.flatMap(listKeys, (reply) => output(reply, formatKeyList, formatKeyListTable))),
).pipe(
  Command.withDescription(
    "List the credentials this machine's token can use: credential id, service, label and placeholder names.",
  ),
)

const keyPresetsCommand = Command.make("presets", {}, () =>
  reported(output({ presets: addKeyPresets }, ({ presets }) => presets)),
).pipe(Command.withDescription("List what scro key add takes as its preset, one name per line; custom is for a service with no preset."))

const keyCommand = Command.make("key").pipe(
  Command.withDescription(
    "Manage vaulted credentials: list lists this token's keys, presets lists the presets add takes, add sends a new key, add-batch sends several for one tap, replace rotates a stored key in place, request asks the person for a key or stored credential ids, names asks to change placeholder names, rules proposes route-rule changes, release asks to take keys off this token, delete asks to delete a stored credential for good, import moves local keys into the vault.",
  ),
  Command.withSubcommands([
    keyListCommand,
    keyPresetsCommand,
    keyAddCommand,
    keyAddBatchCommand,
    keyReplaceCommand,
    keyRequestCommand,
    keyNamesCommand,
    keyRulesCommand,
    keyReleaseCommand,
    keyDeleteCommand,
    keyImportCommand,
  ]),
)

const makeUnfreezeCommand = <const Name extends string>(name: Name) =>
  Command.make(
    name,
    {
      pullRequest: Argument.String("owner/repo#number").pipe(
        Argument.withDescription("The pull request whose head branch scro froze, as the deny names it, such as acme/web#12"),
      ),
    },
    ({ pullRequest }) => reported(Effect.flatMap(requestUnfreeze(pullRequest), (reply) => output(reply, formatUnfreezeRequested))),
  ).pipe(
    Command.withDescription(
      "Ask the person to unfreeze a branch scro froze for a pull request's merge. They get a notification and unfreeze it with a passkey; push again once they have.",
    ),
    Command.withExamples([{ command: "scro branch unfreeze acme/web#12", description: "Ask to unfreeze the head branch of acme/web#12" }]),
  )

const branchListCommand = Command.make("list", {}, () =>
  reported(
    Effect.flatMap(listBlocks, ({ frozenBranches }) =>
      output(
        { frozenBranches },
        ({ frozenBranches: rows }) => formatFrozenBranches(rows),
        ({ frozenBranches: rows }) => formatFrozenBranchesTable(rows),
      ),
    ),
  ),
).pipe(Command.withDescription("List GitHub head branches currently frozen by this machine"))

const branchUnfreezeCommand = makeUnfreezeCommand("unfreeze")
const requestUnfreezeCommand = makeUnfreezeCommand("request-unfreeze").pipe(Command.unlisted)

const branchCommand = Command.make("branch").pipe(
  Command.withDescription("Manage frozen branches: list lists branches frozen by this machine, unfreeze asks the person to unfreeze a pull request's head branch."),
  Command.withSubcommands([branchListCommand, branchUnfreezeCommand]),
)

const githubTokenUrlCommand = Command.make(
  "token-url",
  {
    owner: Flag.String("owner").pipe(
      Flag.withDescription("The GitHub user or org the token covers, its resource owner; without it GitHub picks you"),
      Flag.optional,
    ),
    expires: Flag.Int("expires").pipe(
      Flag.withDescription("Days until the token expires, 1 to 366; without it GitHub's default, 30"),
      Flag.optional,
    ),
  },
  (input) =>
    reported(
      Effect.gen(function* () {
        const result = githubTokenUrl({ owner: Option.getOrUndefined(input.owner), expiresDays: Option.getOrUndefined(input.expires) })
        if (result._tag === "Refused") return yield* new UsageError({ message: result.reason })
        yield* output({ url: result.url }, ({ url }) => [
          url,
          "Open it where you are signed in to GitHub, pick the repositories, generate the token, and store it on the vault page from the GitHub preset.",
        ])
      }),
    ),
).pipe(
  Command.withDescription(
    "Print GitHub's new fine-grained token page with the name, description and permissions the vault page's GitHub preset fills in: write on contents, pull requests and issues, never workflows. The URL holds no secret.",
  ),
  Command.withExamples([{ command: "scro github token-url --owner acme --expires 90", description: "A token for the org acme that expires in 90 days" }]),
)

const githubCommand = Command.make("github").pipe(
  Command.withDescription("GitHub helpers for the person setting scro up."),
  Command.withSubcommands([githubTokenUrlCommand]),
)

const cloudflareTokenUrlCommand = Command.make(
  "token-url",
  {
    permission: permissionFlag(
      "A permission group to preselect: KEY:TYPE, such as dns:edit or workers_scripts:read, or a group's 32-hex id. Types: read, edit, revoke, run, purge. Repeat for several.",
    ),
    user: Flag.Boolean("user").pipe(
      Flag.withDescription("A user token, owned by your user, in place of an account token, which no person's account stands behind; short keys only"),
      Flag.withDefault(false),
    ),
    name: Flag.String("name").pipe(Flag.withDescription("The token's name"), Flag.withDefault(cloudflareTokenPage.name)),
  },
  (input) =>
    reported(
      Effect.gen(function* () {
        if (input.name.trim() === "") return yield* new UsageError({ message: "--name is empty" })
        const parsed = parsePermissions(input.permission, input.user)
        if (parsed._tag === "Refused") return yield* new UsageError({ message: parsed.reason })
        const url = cloudflareTokenUrl(parsed.permissions, { user: input.user, name: input.name })
        if (!(yield* Json)) yield* warn(parsed.warnings)
        yield* output({ url, warnings: parsed.warnings }, ({ url }) => [url, cloudflarePageSteps])
      }),
    ),
).pipe(
  Command.withDescription(
    [
      "Print Cloudflare's API token page with the name and the permission groups filled in: an account token unless --user.",
      "The page cannot be filled with the zones, the client IP filter or the expiry; the person sets them there. The URL holds no secret.",
    ].join(" "),
  ),
  Command.withExamples([
    { command: "scro cloudflare token-url --permission dns:edit --permission zone:read", description: "An account token that edits DNS records and reads zones" },
    { command: "scro cloudflare token-url --permission 82e64a83756745bbbb1c9c2701bf816b", description: "An account token with one permission group by its id" },
  ]),
)

const cloudflareCommand = Command.make("cloudflare").pipe(
  Command.withDescription("Cloudflare helpers for the person setting scro up."),
  Command.withSubcommands([cloudflareTokenUrlCommand]),
)

const makeTokenRequestCommand = <const Name extends string>(name: Name) =>
  Command.make(
    name,
    {
      agent: Flag.String("agent").pipe(
        Flag.withDescription("The machine name the token gets, such as laptop-claude: the proxy username and the name the gate knows the machine by"),
      ),
      vaultHost: Flag.String("vault-host").pipe(Flag.withDescription("The vault page's host, such as vault.example.com")),
      proxyHost: Flag.String("proxy-host").pipe(
        Flag.withDescription("The host this machine reaches the proxy listener at; without it, the vault host"),
        Flag.optional,
      ),
    },
    (input) =>
      reported(
        Effect.gen(function* () {
          const result = yield* mintRequest({
            agent: input.agent,
            vaultHost: input.vaultHost,
            proxyHost: Option.getOrUndefined(input.proxyHost),
          })
          if (result._tag === "Refused") return yield* new UsageError({ message: result.reason })
          yield* output(result.request, mintRequestLines)
        }),
      ),
  ).pipe(
    Command.withDescription(
      [
        "Print a QR code and the URL of the vault page's mint form for this machine, filled with the machine name, the proxy host and,",
        "when the proxy host resolves into the tailnet, this machine's tailnet address as its source CIDR.",
        "The person ticks the credentials and mints with their passkey. The link holds no secret.",
      ].join(" "),
    ),
    Command.withExamples([
      {
        command: "scro token request --agent laptop-claude --vault-host vault.example.com",
        description: "The request for a token named laptop-claude, from the vault page at vault.example.com",
      },
    ]),
  )

const tokenRequestCommand = makeTokenRequestCommand("request")
const mintRequestCommand = makeTokenRequestCommand("mint-request").pipe(Command.unlisted)

const tokenCommand = Command.make("token").pipe(
  Command.withDescription("Manage this machine's token: request prints a QR code and link to add this machine on the vault page."),
  Command.withSubcommands([tokenRequestCommand]),
)

const resolveActiveForwarderEndpoint = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const envProxy = [machine.env["HTTPS_PROXY"], machine.env["https_proxy"]].find((v) => v !== undefined && v !== "")
  const fromEnv = parseForwarderProxyUrl(envProxy)
  if (fromEnv !== undefined) return fromEnv
  const file = yield* envFileOf(machine)
  const text = yield* readEnvFile(file)
  const fromFile = parseForwarderProxyUrl(text === undefined ? undefined : proxyUrlOf(text))
  if (fromFile !== undefined) return fromFile
  return yield* new UsageError({
    message: "scro session requires a forwarded machine token (sudo scro setup forwarder --enroll --user NAME --vault URL)",
  })
})

const sessionMintFlags = {
  label: Flag.String("label").pipe(
    Flag.withDescription("Optional display-only label shown on approvals (e.g. worker-1)"),
    Flag.optional,
  ),
  only: Flag.String("only").pipe(
    Flag.withDescription("Comma-separated credential ids this session may use (monotonically narrowed; never widens)"),
    Flag.optional,
  ),
  noCredentials: Flag.Boolean("no-credentials").pipe(
    Flag.withDescription("Grant this session an empty credential set (no credentials allowed)"),
    Flag.withDefault(false),
  ),
  ttl: Flag.String("ttl").pipe(
    Flag.withDescription("Session lifetime such as 30m or 2h (cannot exceed parent session expiry)"),
    Flag.optional,
  ),
}

const makeSessionMintCommand = (name: "init" | "fork" | "spawn", description: string) =>
  Command.make(name, sessionMintFlags, ({ label, only, noCredentials, ttl }) =>
    reported(
      Effect.gen(function* () {
        const endpoint = yield* resolveActiveForwarderEndpoint
        const restriction = parseCredentialRestriction(Option.getOrUndefined(only), noCredentials)
        if (!restriction.ok) return yield* new UsageError({ message: restriction.error })
        const ttlMs = Option.isSome(ttl) ? yield* parseDuration(ttl.value) : undefined
        const ttlSeconds = ttlMs === undefined ? undefined : Math.max(1, Math.floor(ttlMs / 1000))
        const minted = yield* Effect.tryPromise({
          try: () =>
            mintForwarderSession(endpoint, {
              mode: name,
              ...(Option.isSome(label) ? { label: label.value } : {}),
              ...(restriction.allowedCredentialIds === undefined ? {} : { allowedCredentialIds: restriction.allowedCredentialIds }),
              ...(ttlSeconds === undefined ? {} : { ttlSeconds }),
            }),
          catch: (err) => new UsageError({ message: err instanceof Error ? err.message : String(err) }),
        })
        yield* output(minted, (m) => [
          `export HTTPS_PROXY=${shellArg(m.proxy_url)}`,
          `export https_proxy=${shellArg(m.proxy_url)}`,
        ])
      }),
    ),
  ).pipe(Command.withDescription(description))

const sessionInitCommand = makeSessionMintCommand("init", "Start a new forwarder session group and print export lines for eval.")
const sessionForkCommand = makeSessionMintCommand("fork", "Fork a sibling worker in the current session group (shares group grants and group blocks).")
const sessionSpawnCommand = makeSessionMintCommand("spawn", "Spawn an isolated session in a fresh group (no shared grants with parent).")

const sessionListCommand = Command.make("list", {}, () =>
  reported(
    Effect.gen(function* () {
      const endpoint = yield* resolveActiveForwarderEndpoint
      const listed = yield* Effect.tryPromise({
        try: () => listForwarderSessions(endpoint),
        catch: (err) => new UsageError({ message: err instanceof Error ? err.message : String(err) }),
      })
      yield* output(listed, (l) =>
        l.sessions.length === 0
          ? [`No active local sessions for ${l.agent_id}.`]
          : l.sessions.map((s) => {
              const creds =
                s.allowed_credential_ids === undefined
                  ? "all token credentials"
                  : s.allowed_credential_ids.length === 0
                    ? "no credentials"
                    : `only ${s.allowed_credential_ids.join(",")}`
              const hint = s.display_hint === undefined ? "" : ` (${s.display_hint})`
              const exp = s.expires_at > 0 ? ` expires ${new Date(s.expires_at * 1000).toISOString()}` : ""
              return `${s.instance_suffix}${hint} · ${creds}${exp}`
            }),
      )
    }),
  ),
).pipe(Command.withDescription("List active local forwarder sessions for this machine (without secrets)."))

const sessionEndCommand = Command.make(
  "end",
  {
    group: Flag.Boolean("group").pipe(
      Flag.withDescription("End every session in the current group"),
      Flag.withDefault(false),
    ),
    all: Flag.Boolean("all").pipe(
      Flag.withDescription("End every local session for this machine (root forwarder secret only)"),
      Flag.withDefault(false),
    ),
    target: Flag.String("target").pipe(
      Flag.withDescription("Specific group or member suffix (e.g. g_… or g_…/m_…) to end (root forwarder secret only)"),
      Flag.optional,
    ),
  },
  ({ group, all, target }) =>
    reported(
      Effect.gen(function* () {
        const endpoint = yield* resolveActiveForwarderEndpoint
        const ended = yield* Effect.tryPromise({
          try: () =>
            endForwarderSession(endpoint, {
              group,
              all,
              ...(Option.isSome(target) ? { instanceSuffix: target.value } : {}),
            }),
          catch: (err) => new UsageError({ message: err instanceof Error ? err.message : String(err) }),
        })
        yield* output({ ended }, (r) => [`Ended ${r.ended} local ${r.ended === 1 ? "session" : "sessions"}.`])
      }),
    ),
).pipe(Command.withDescription("End the current local session, its group, or a named session on the local forwarder."))

const sessionCommand = Command.make("session").pipe(
  Command.withDescription("Manage local forwarder sessions and attenuated subagent groups (zero-tap, works offline)."),
  Command.withSubcommands([sessionInitCommand, sessionForkCommand, sessionSpawnCommand, sessionListCommand, sessionEndCommand]),
)

const configGetCommand = Command.make(
  "get",
  {
    key: Argument.String("key").pipe(
      Argument.withDescription("Optional config key: wait-timeout, hold-timeout, or reply-timeout"),
      Argument.optional,
    ),
  },
  ({ key }) =>
    reported(
      Effect.gen(function* () {
        const machine = yield* AgentMachine
        const loaded = yield* Effect.tryPromise({
          try: () => readCliConfig(machine.home),
          catch: (error) => new UsageError({ message: error instanceof Error ? error.message : String(error) }),
        })
        if (Option.isSome(key)) {
          const parsedKey = yield* parseCliConfigKey(key.value)
          const value = loaded.config[cliKeyToField[parsedKey]]
          yield* output(
            { key: parsedKey, value: value ?? null, source: value === undefined ? "default" : loaded.source },
            (r) => [r.value === null ? `${r.key}: unset (default)` : `${r.key}: ${escapeTerminal(r.value)}`],
          )
          return
        }
        yield* output(loaded.config, (c) => [
          `wait-timeout: ${c.waitTimeout === undefined ? "unset (default 90s; 15m after reply)" : escapeTerminal(c.waitTimeout)}`,
          `hold-timeout: ${c.holdTimeout === undefined ? "unset (default)" : escapeTerminal(c.holdTimeout)}`,
          `reply-timeout: ${c.replyTimeout === undefined ? "unset (default)" : escapeTerminal(c.replyTimeout)}`,
        ])
      }),
    ),
).pipe(Command.withDescription(`Read one or all standing timeout defaults from ${cliConfigDisplayPath}`))

const syncStandingToForwarderBestEffort = (
  machine: { readonly home: string; readonly env: Readonly<Record<string, string>> },
  config: { readonly version: 1; readonly holdTimeout?: string; readonly replyTimeout?: string },
) =>
  Effect.gen(function* () {
    const ambient = [machine.env["HTTPS_PROXY"], machine.env["https_proxy"]].find((v) => v !== undefined && v !== "")
    const envPath = yield* envFileOf(machine)
    const envText = ambient !== undefined ? undefined : yield* readEnvFile(envPath)
    const proxyRaw = ambient ?? (envText === undefined ? undefined : proxyUrlOf(envText))
    const endpoint = parseForwarderProxyUrl(proxyRaw)
    if (endpoint === undefined) return
    const opts = standingRequestOptionsFromConfig(config)
    yield* Effect.tryPromise(() =>
      setForwarderStandingDefaults(endpoint, {
        hold_millis: opts?.hold_millis ?? null,
        reply_timeout_millis: opts?.reply_timeout_millis ?? null,
      }),
    ).pipe(Effect.ignore)
  })

const configSetCommand = Command.make(
  "set",
  {
    key: Argument.String("key").pipe(Argument.withDescription("Config key: wait-timeout, hold-timeout, or reply-timeout")),
    value: Argument.String("value").pipe(Argument.withDescription("Duration value (wait-timeout 1s..1h, hold-timeout 0s..90s or default, reply-timeout 0s..15m)")),
  },
  ({ key, value }) =>
    reported(
      Effect.gen(function* () {
        const machine = yield* AgentMachine
        const parsedKey = yield* parseCliConfigKey(key)
        const validated = yield* validateCliConfigValue(parsedKey, value)
        const updated = yield* Effect.tryPromise({
          try: () =>
            updateCliConfig(machine.home, (current) => ({
              ...current,
              [cliKeyToField[parsedKey]]: validated,
            })),
          catch: (error) => new UsageError({ message: error instanceof Error ? error.message : String(error) }),
        })
        if (parsedKey === "hold-timeout" || parsedKey === "reply-timeout") {
          yield* syncStandingToForwarderBestEffort(machine, updated)
        }
        yield* output(
          { key: parsedKey, value: validated, path: cliConfigDisplayPath, config: updated },
          () => [`set ${parsedKey}=${escapeTerminal(validated)} in ${cliConfigDisplayPath}`],
        )
      }),
    ),
).pipe(
  Command.withDescription(
    `Save a standing timeout default in ${cliConfigDisplayPath} (mode 0600, atomic write). Precedence: flag > SCRO_* env var > cli.json > built-in default.`,
  ),
)

const configUnsetCommand = Command.make(
  "unset",
  {
    key: Argument.String("key").pipe(Argument.withDescription(`Config key to clear: ${cliConfigKeys.join(", ")}`)),
  },
  ({ key }) =>
    reported(
      Effect.gen(function* () {
        const machine = yield* AgentMachine
        const parsedKey = yield* parseCliConfigKey(key)
        const updated = yield* Effect.tryPromise({
          try: () =>
            updateCliConfig(machine.home, (current) => ({
              version: 1 as const,
              ...(parsedKey === "wait-timeout" || current.waitTimeout === undefined ? {} : { waitTimeout: current.waitTimeout }),
              ...(parsedKey === "hold-timeout" || current.holdTimeout === undefined ? {} : { holdTimeout: current.holdTimeout }),
              ...(parsedKey === "reply-timeout" || current.replyTimeout === undefined ? {} : { replyTimeout: current.replyTimeout }),
            })),
          catch: (error) => new UsageError({ message: error instanceof Error ? error.message : String(error) }),
        })
        if (parsedKey === "hold-timeout" || parsedKey === "reply-timeout") {
          yield* syncStandingToForwarderBestEffort(machine, updated)
        }
        yield* output(
          { key: parsedKey, unset: true, path: cliConfigDisplayPath, config: updated },
          () => [`unset ${parsedKey} in ${cliConfigDisplayPath}`],
        )
      }),
    ),
).pipe(Command.withDescription(`Remove a standing timeout default from ${cliConfigDisplayPath}`))

const configCommand = Command.make("config").pipe(
  Command.withDescription(
    `Manage standing local timeout defaults in ${cliConfigDisplayPath} (wait-timeout, hold-timeout, reply-timeout). Precedence: flag > SCRO_* env var > cli.json > built-in default.`,
  ),
  Command.withSubcommands([configGetCommand, configSetCommand, configUnsetCommand]),
)

const runCommand = Command.make(
  "run",
  {
    agent: Flag.String("agent").pipe(
      Flag.withDescription("The machine name of the token to run it with: ~/.config/scro/env when its proxy line names it, else ~/.config/scro/env.AGENT"),
      Flag.optional,
    ),
    label: Flag.String("label").pipe(
      Flag.withDescription("Session display hint shown on approvals and History (e.g. ios-app-24); also read from SCRO_SESSION_LABEL. Display-only, never matched by policy."),
      Flag.optional,
    ),
    note: Flag.String("note").pipe(
      Flag.withDescription("Creation-time plain-text agent note shown on approval requests (also read from SCRO_NOTE; no secrets or URLs)."),
      Flag.optional,
      Param.annotate(Question, { need: () => "skip" }),
    ),
    holdTimeout: Flag.String("hold-timeout").pipe(
      Flag.withDescription("Override proxy inline hold timeout for this command (0s..90s or default; flag > SCRO_HOLD_TIMEOUT > cli.json > provider default)."),
      Flag.optional,
      Param.annotate(Question, { need: () => "skip" }),
    ),
    replyTimeout: Flag.String("reply-timeout").pipe(
      Flag.withDescription("Override Ask agent reply timeout for this command (0s..15m; 0s marks non-interactive; flag > SCRO_REPLY_TIMEOUT > cli.json > server default)."),
      Flag.optional,
      Param.annotate(Question, { need: () => "skip" }),
    ),
    session: Flag.Boolean("session").pipe(
      Flag.withDescription("Start or fork a local forwarder session for this command"),
      Flag.withDefault(false),
    ),
    isolated: Flag.Boolean("isolated").pipe(
      Flag.withDescription("Start an isolated forwarder session in a fresh group (no shared grants with parent)"),
      Flag.withDefault(false),
    ),
    only: Flag.String("only").pipe(
      Flag.withDescription("Restrict this command's session to comma-separated credential ids (cannot widen parent session)"),
      Flag.optional,
    ),
    noCredentials: Flag.Boolean("no-credentials").pipe(
      Flag.withDescription("Run this command in a session with zero credentials allowed"),
      Flag.withDefault(false),
    ),
    ttl: Flag.String("ttl").pipe(
      Flag.withDescription("Hard lifetime for this command's session (e.g. 30m, 2h)"),
      Flag.optional,
    ),
    confinement: Flag.Literals("confinement", ["none", "sandbox", "whole-agent"]).pipe(
      Flag.withDescription("Override saved local confinement mode for this run only (none, sandbox, or whole-agent)"),
      Flag.optional,
      Param.annotate(Question, { need: () => "skip" }),
    ),
    command: Argument.String("command").pipe(
      Argument.withDescription("The command to run and its arguments, after --"),
      Argument.variadic(),
      Param.annotate(Question, { about: "The command to run, one word at a time, such as gh, then pr, then list" }),
    ),
  },
  ({ agent, label, note, holdTimeout, replyTimeout, session, isolated, only, noCredentials, ttl, confinement, command }) =>
    reported(
      Effect.gen(function* () {
        const ttlMs = Option.isSome(ttl) ? yield* parseDuration(ttl.value) : undefined
        const ttlSeconds = ttlMs === undefined ? undefined : Math.max(1, Math.floor(ttlMs / 1000))
        for (const line of yield* refreshInstalledSkills) yield* Console.error(escapeTerminal(line))
        const outcome = yield* runWithEnvFile(command, Option.getOrUndefined(agent), Option.getOrUndefined(label), {
          session,
          isolated,
          only: Option.getOrUndefined(only),
          noCredentials,
          ttlSeconds,
          confinement: Option.getOrUndefined(confinement),
          note: Option.getOrUndefined(note),
          holdTimeout: Option.getOrUndefined(holdTimeout),
          replyTimeout: Option.getOrUndefined(replyTimeout),
        })
        if (outcome._tag === "Refused") {
          const code = "exitCode" in outcome ? outcome.exitCode : undefined
          if (code !== undefined && code !== 1) {
            yield* Effect.forEach(escapeLines(`scro: ${outcome.reason}`), (line) => Console.error(line), { discard: true })
            return yield* new ExitCode({ code })
          }
          return yield* new UsageError({ message: outcome.reason })
        }
        // The command's exit code, 0 too: a signal scro got while it waited would make a 0 into 130.
        return yield* new ExitCode({ code: outcome.code })
      }),
    ),
).pipe(
  Command.withDescription(
    [
      "Run one command with an env file loaded as a shell loads it, so the command, and each process it passes",
      "its environment on to, go through the proxy process. No other shell changes.",
      "With --agent ID it loads ID's env file; without, the one of the machine token scro runs under when it has one, else ~/.config/scro/env.",
      "With --label NAME (or SCRO_SESSION_LABEL), attaches a display-only session label to requests for approval and History screens.",
      "With --note TEXT (or SCRO_NOTE), attaches a plain-text creation note to approvals; --hold-timeout DUR (or SCRO_HOLD_TIMEOUT) and --reply-timeout DUR (or SCRO_REPLY_TIMEOUT) override timeouts with precedence flag > SCRO_* env var > ~/.config/scro/cli.json > default.",
      "On a key-bound forwarded machine, --session, --isolated, --only, --no-credentials, and --ttl run the command inside a locally minted forwarder session that can only narrow — never widen — credentials or expiry.",
      "First it rewrites the env file as scro setup env does (skipped inside a scoped session), and says so on stderr only when the file changed.",
      "After an upgrade of the CLI, it also replaces each installed copy of the agent skill that an older CLI wrote and nobody edited, and names an edited copy once.",
      "scro run exits with the command's exit code, or 128 plus the number of the signal that ended it.",
    ].join(" "),
  ),
  Command.withExamples([
    { command: "scro run -- claude", description: "Claude Code" },
    { command: "scro run --label ios-app-24 -- claude", description: "Claude Code with a session label on approvals" },
    { command: 'scro run --note "Deleting stale preview" --hold-timeout 0s -- curl -X DELETE https://api.example.com/item', description: "Pass a creation note and instant async hold override" },
    { command: "scro run --session --only github-main --ttl 1h -- claude", description: "Run inside a 1-hour session limited to github-main" },
    { command: "scro run --isolated --no-credentials -- ./untrusted.sh", description: "Run an isolated zero-credential session" },
    { command: "scro run -- codex", description: "Codex" },
    { command: "scro run -- opencode", description: "opencode" },
    { command: "scro run -- gh pr list", description: "One command" },
    { command: "scro run --agent provision -- ./provision.sh", description: "One command with the machine token of provision" },
  ]),
)

const gatewayCommand = Command.make(
  "gateway",
  {
    agent: Flag.String("agent").pipe(
      Flag.withDescription("The machine name whose env file and gateway file to serve; without it, the machine's default env file"),
      Flag.optional,
    ),
    watchMcp: Flag.Boolean("watch-mcp").pipe(
      Flag.withDescription("Opt in to watching user-scope MCP configs and auto-adopting newly added servers"),
      Flag.withDefault(false),
    ),
  },
  ({ agent, watchMcp }) =>
    reported(
      exited(
        // Run directly in-process (no shell re-exec) so PID stays intact for systemd
        // LISTEN_PID and macOS launch_activate_socket; runGatewayInProcess reads the
        // env file and proxy CA directly.
        runGatewayInProcess(Option.getOrUndefined(agent), { watchMcp }),
      ),
    ),
).pipe(
  Command.withDescription(
    "Run the loopback gateway for GUI and launchd apps that ignore HTTPS_PROXY. Listens on 127.0.0.1 and ::1 on the port in its gateway file, and forwards only to the token's hosts through the proxy listener.",
  ),
)

const forwarderConfinementStatusCommand = Command.make("status", {}, () =>
  reported(
    Effect.gen(function* () {
      const machine = yield* AgentMachine
      const forwarderSys = yield* ForwarderSystem
      const backend = detectConfinementBackend(forwarderSys.platform)
      const networkBoundary = detectNetworkBoundary(backend)
      const cfg = yield* Effect.tryPromise({
        try: () => readConfinementConfig(machine.home),
        catch: (error) => new UsageError({ message: error instanceof Error ? error.message : String(error) }),
      })
      const preflight = yield* Effect.promise(() =>
        runConfinementPreflight(
          { home: machine.home, env: machine.env },
          { platform: forwarderSys.platform, forwarderStatusPath: forwarderSys.paths.statusPath },
        ),
      )
      const reply = {
        mode: cfg.mode,
        source: cfg.source === "default" ? "default" : confinementConfigDisplayPath,
        backend,
        network_boundary: networkBoundary,
        ready: preflight.ok,
        ...(preflight.keyTier === undefined ? {} : { key_tier: preflight.keyTier }),
        ...(preflight.leasePool === undefined ? {} : { lease_pool: preflight.leasePool }),
        ...(preflight.ok || preflight.reason === undefined ? {} : { reason: preflight.reason }),
      }
      yield* output(reply, (r) => [
        `Mode: ${r.mode} (source: ${r.source})`,
        `Backend: ${r.backend}`,
        `Network boundary: ${r.network_boundary}`,
        `Ready: ${r.ready ? "yes" : "no"}`,
        ...(r.key_tier === undefined ? [] : [`Key tier: ${r.key_tier}`]),
        ...(r.lease_pool === undefined ? [] : [`Lease pool: ${r.lease_pool.start}-${r.lease_pool.end}`]),
        ...(r.reason === undefined ? [] : [`Reason: ${r.reason}`]),
      ])
    }),
  ),
).pipe(Command.withDescription("Show saved local confinement mode, backend, readiness, lease pool, and network boundary."))

const forwarderConfinementCheckCommand = Command.make(
  "check",
  {
    agent: Flag.String("agent").pipe(
      Flag.withDescription("Machine name to check (defaults to the active env file)"),
      Flag.optional,
    ),
  },
  ({ agent }) =>
    reported(
      Effect.gen(function* () {
        const machine = yield* AgentMachine
        const forwarderSys = yield* ForwarderSystem
        const result = yield* Effect.promise(() =>
          runConfinementPreflight(
            {
              home: machine.home,
              env: machine.env,
              ...(Option.isSome(agent) ? { agent: agent.value } : {}),
            },
            { platform: forwarderSys.platform, forwarderStatusPath: forwarderSys.paths.statusPath },
          ),
        )
        const reply = {
          ok: result.ok,
          backend: result.backend,
          network_boundary: result.networkBoundary,
          ...(result.agentId === undefined ? {} : { agent_id: result.agentId }),
          ...(result.keyTier === undefined ? {} : { key_tier: result.keyTier }),
          ...(result.forwarderPort === undefined ? {} : { forwarder_port: result.forwarderPort }),
          ...(result.leasePool === undefined ? {} : { lease_pool: result.leasePool }),
          ...(result.reason === undefined ? {} : { reason: result.reason }),
        }
        yield* output(reply, (r) =>
          r.ok
            ? [
                `Confinement preflight passed (${r.backend}, network boundary: ${r.network_boundary}).`,
                ...(r.lease_pool === undefined ? [] : [`Lease pool: ${r.lease_pool.start}-${r.lease_pool.end}`]),
              ]
            : [r.reason ?? "scro: local confinement preflight failed"],
        )
        if (!result.ok) return yield* new ExitCode({ code: 1 })
      }),
    ),
).pipe(Command.withDescription("Run a non-destructive preflight check for local confinement. Exit 0 when ready, 1 on failure."))

const forwarderConfinementSetCommand = Command.make(
  "set",
  {
    mode: Argument.Literals("mode", ["none", "sandbox"]).pipe(
      Argument.withDescription("Confinement mode to save: none (Standard) or sandbox (preview)"),
    ),
  },
  ({ mode }) =>
    reported(
      Effect.gen(function* () {
        const machine = yield* AgentMachine
        const forwarderSys = yield* ForwarderSystem
        if (mode === "sandbox") {
          const preflight = yield* Effect.promise(() =>
            runConfinementPreflight(
              { home: machine.home, env: machine.env },
              { platform: forwarderSys.platform, forwarderStatusPath: forwarderSys.paths.statusPath },
            ),
          )
          if (!preflight.ok) {
            return yield* new UsageError({
              message: preflight.reason ?? "scro: local confinement preflight failed; sandbox mode was not enabled",
            })
          }
        }
        const saved = yield* Effect.tryPromise({
          try: () => writeConfinementConfig(machine.home, mode),
          catch: (error) => new UsageError({ message: error instanceof Error ? error.message : String(error) }),
        })
        yield* output(
          {
            mode: saved.mode,
            version: saved.version,
            updated_at: saved.updated_at,
            path: confinementConfigDisplayPath,
          },
          (r) => [`Saved local confinement mode: ${r.mode} (${r.path}).`],
        )
      }),
    ),
).pipe(Command.withDescription("Save the default local confinement mode (none or sandbox) without touching machine keys."))

const looksLikePathTarget = async (target: string, cwd: string): Promise<boolean> => {
  if (
    target === "~" ||
    target.startsWith("~/") ||
    target.startsWith("/") ||
    target.startsWith("./") ||
    target.startsWith("../")
  ) {
    return true
  }
  if (target.includes("/") && !/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(target)) {
    return true
  }
  const { lstat } = await import("node:fs/promises")
  const { resolve } = await import("node:path")
  return lstat(resolve(cwd, target)).then(
    () => true,
    () => false,
  )
}

const forwarderConfinementWhyCommand = Command.make(
  "why",
  {
    target: Argument.String("target").pipe(
      Argument.withDescription("Path, host, host:port, [::1]:port, or URL to explain against the confinement policy"),
    ),
    kind: Flag.Literals("kind", ["path", "host"]).pipe(
      Flag.withDescription("Treat target as a path or host (auto-detected when omitted)"),
      Flag.optional,
    ),
    op: Flag.Literals("op", ["read", "write"]).pipe(
      Flag.withDescription("Filesystem operation to evaluate for path targets (default: read)"),
      Flag.withDefault("read"),
    ),
    agent: Flag.String("agent").pipe(
      Flag.withDescription(
        "Machine name whose forwarder configuration to inspect (defaults to active session agent or active env file)",
      ),
      Flag.optional,
    ),
    cwd: Flag.String("cwd").pipe(
      Flag.withDescription("Working directory to evaluate against (defaults to current working directory)"),
      Flag.optional,
    ),
    profile: Flag.Literals("profile", ["command", "whole-agent"]).pipe(
      Flag.withDescription(
        "Confinement profile to evaluate (command or whole-agent; defaults to the active session profile inside confinement, or command outside a session)",
      ),
      Flag.optional,
    ),
    namespace: Flag.Literals("namespace", ["host", "sandbox"]).pipe(
      Flag.withDescription("Loopback namespace for host targets under Linux whole-agent (host or sandbox; default: host)"),
      Flag.withDefault("host"),
    ),
  },
  ({ target, kind, op, agent, cwd, profile, namespace }) =>
    reported(
      Effect.gen(function* () {
        const machine = yield* AgentMachine
        const forwarderSys = yield* ForwarderSystem
        const explicitAgentId = Option.getOrUndefined(agent)
        if (explicitAgentId !== undefined && !storedAgentIdShape.test(explicitAgentId)) {
          return yield* new UsageError({
            message: "--agent takes a machine name: 1 to 64 of a-z, 0-9, '.', '_', '-', starting with a lowercase letter or digit",
          })
        }
        const effectiveCwd = Option.getOrUndefined(cwd) ?? machine.cwd
        const resolvedKind: "path" | "host" = Option.isSome(kind)
          ? kind.value
          : (yield* Effect.promise(() => looksLikePathTarget(target, effectiveCwd)))
            ? "path"
            : "host"
        const backend = detectConfinementBackend(forwarderSys.platform)
        const inheritedProxy = [machine.env["HTTPS_PROXY"], machine.env["https_proxy"]].find(
          (v) => v !== undefined && v !== "",
        )
        const inheritedEndpoint = parseForwarderProxyUrl(inheritedProxy)
        const rawActiveProfile = machine.env[CONFINEMENT_PROFILE_ENV]?.trim()
        const activeProfile: "command" | "whole-agent" | undefined =
          rawActiveProfile === "whole-agent"
            ? "whole-agent"
            : rawActiveProfile === "command"
              ? "command"
              : undefined
        const inActiveSession =
          machine.env[CONFINEMENT_ACTIVE_ENV]?.trim() === "1" ||
          activeProfile !== undefined ||
          (inheritedProxy !== undefined && isForwarderSessionUrl(inheritedProxy))
        const inferredActiveProfile: "command" | "whole-agent" | undefined = inActiveSession
          ? (activeProfile ?? "command")
          : undefined
        const rawActiveAgentId = machine.env[CONFINEMENT_AGENT_ID_ENV]?.trim()
        const activeAgentId: string | undefined = inActiveSession
          ? rawActiveAgentId !== undefined && rawActiveAgentId !== "" && storedAgentIdShape.test(rawActiveAgentId)
            ? rawActiveAgentId
            : inheritedEndpoint !== undefined && storedAgentIdShape.test(inheritedEndpoint.agentId)
              ? inheritedEndpoint.agentId
              : undefined
          : undefined
        const targetAgentId = explicitAgentId ?? activeAgentId
        const explicitProfile = Option.getOrUndefined(profile)
        const effectiveProfile: "command" | "whole-agent" =
          explicitProfile ?? inferredActiveProfile ?? "command"
        const agentMatchesActive =
          inActiveSession &&
          (explicitAgentId === undefined || (activeAgentId !== undefined && explicitAgentId === activeAgentId))
        const matchesActiveSession =
          inferredActiveProfile !== undefined &&
          effectiveProfile === inferredActiveProfile &&
          agentMatchesActive
        const context: PolicyContext = matchesActiveSession ? "active-session" : "prospective"
        const envPath = yield* Effect.promise(() => resolveEnvFileForPreflight(machine.home, targetAgentId))
        const envText = yield* readEnvFile(envPath)
        const envEndpoint = parseForwarderProxyUrl(envText === undefined ? undefined : proxyUrlOf(envText))
        const endpoint = matchesActiveSession ? (inheritedEndpoint ?? envEndpoint) : envEndpoint
        const managementPort =
          endpoint !== undefined && !endpoint.isSession && !matchesActiveSession ? endpoint.port : undefined
        const status =
          backend === "darwin-seatbelt"
            ? yield* readForwarderStatus(forwarderSys.paths.statusPath)
            : undefined
        const leasePool =
          backend === "darwin-seatbelt"
            ? (status?.lease_pool ?? { start: defaultDarwinLeasePoolStart, end: defaultDarwinLeasePoolEnd })
            : undefined
        const bridgePort =
          effectiveProfile === "whole-agent" && matchesActiveSession && endpoint !== undefined
            ? endpoint.port
            : undefined
        const sandboxTempDir =
          backend === "darwin-seatbelt" && effectiveProfile === "whole-agent" && matchesActiveSession
            ? deriveSandboxTempDirFromEnv(machine.env)
            : undefined
        const extraRoBinds =
          effectiveProfile === "whole-agent" && matchesActiveSession
            ? parseConfinementRoBindsFromEnv(machine.env)
            : []
        const sessionSsh =
          backend === "linux-bwrap" && effectiveProfile === "whole-agent" &&
          (matchesActiveSession
            ? (machine.env[sessionSocketVariable] ?? "") !== ""
            : yield* Effect.promise(() => sshIsInstalled(machine.home)))
        const policy = yield* Effect.tryPromise({
          try: () =>
            buildConfinementPolicy({
              home: machine.home,
              cwd: effectiveCwd,
              sessionSsh,
              backend,
              profile: effectiveProfile,
              ...(bridgePort === undefined ? {} : { bridgePort }),
              ...(managementPort === undefined ? {} : { managementPort }),
              ...(leasePool === undefined ? {} : { leasePool }),
              ...(sandboxTempDir === undefined ? {} : { sandboxTempDir }),
              ...(extraRoBinds.length === 0 ? {} : { extraRoBinds }),
            }),
          catch: (error) => new UsageError({ message: error instanceof Error ? error.message : String(error) }),
        })
        const rawResult =
          resolvedKind === "path"
            ? yield* Effect.promise(() => evaluatePolicyPath(policy, target, op))
            : evaluatePolicyHost(policy, target, { namespace })
        const result = { ...rawResult, profile: effectiveProfile, context }
        yield* output(result, (r) => [
          `Allowed: ${r.allowed ? "yes" : "no"}`,
          `Kind: ${r.kind}`,
          `Profile: ${r.profile}`,
          `Target: ${escapeTerminal(r.target)}`,
          `Resolved: ${escapeTerminal(r.resolved)}`,
          ...(r.op === undefined ? [] : [`Operation: ${r.op}`]),
          ...(r.namespace === undefined ? [] : [`Namespace: ${r.namespace}`]),
          r.context === "active-session"
            ? "Context: active-session"
            : "Context: prospective (no matching active sandbox session; ephemeral sandbox HOME/TMPDIR, runtime launcher binds, and leased port are assigned at launch)",
          `Backend: ${r.backend}`,
          `Network boundary: ${r.network_boundary}`,
          `Category: ${r.category}`,
          `Reason: ${escapeTerminal(r.reason)}`,
        ])
      }),
    ),
).pipe(
  Command.withDescription(
    "Explain whether local confinement allows or denies a path or host/port/URL and why.",
  ),
)

const forwarderConfinementCommand = Command.make("confinement").pipe(
  Command.withDescription("Inspect, check, set, or explain opt-in local confinement policy for scro run."),
  Command.withSubcommands([
    forwarderConfinementStatusCommand,
    forwarderConfinementCheckCommand,
    forwarderConfinementSetCommand,
    forwarderConfinementWhyCommand,
  ]),
)

const forwarderCommand = Command.make("forwarder", {}, () => reported(exited(runForwarderInProcess))).pipe(
  Command.withDescription(
    "Run the local token forwarder service under its own OS user (_scro on macOS, scro on Linux), or manage local confinement with scro forwarder confinement.",
  ),
  Command.withSubcommands([forwarderConfinementCommand]),
)

const doctorCommand = Command.make("doctor", {}, () =>
  reported(
    Effect.gen(function* () {
      const reported = yield* runDoctor
      const forwardedFindings = yield* findForwardedCapabilityTokens
      const findings = [...reported.filter((f) => f.note !== true), ...forwardedFindings]
      const notes = reported.filter((f) => f.note === true)
      const skills = yield* checkSkills
      const services = [...(yield* checkGatewayServices), ...(yield* checkForwarderService)]
      yield* output({ findings, notes, skills, ...(services.length > 0 ? { services } : {}) }, ({ findings, notes, skills }) => [
        ...doctorLines(findings, notes),
        ...skillLines(skills).map(escapeTerminal),
        ...serviceLines(services),
      ])
      if (findings.length > 0) return yield* new ExitCode({ code: doctorFoundExitCode })
    }),
  ),
).pipe(
  Command.withDescription(
    [
      "List the bypasses left on this machine: real tokens and configs that reach a service without scro's gates.",
      `It reads ${doctorPlaces.join(", ")}, and prints where each bypass is and what to do, never a value.`,
      "It also says whether each agent skill file a harness here reads matches this CLI's, and names the command that fixes one that does not.",
      "It also prints notes: what it cannot tell is a bypass, such as a remote MCP server for a service scro does not gate, and a copy of the machine token or a proxy CA outside scro. It changes nothing and makes no network calls. Exit 0 when it finds no bypass, notes or not, 2 when it finds one, 1 on an error.",
    ].join(" "),
  ),
  Command.withExamples([{ command: "scro doctor", description: "Check this machine after setup, after a scro key import, and after a CLI upgrade" }]),
)

const writeCollectedExport = (id: string, outPath: Option.Option<string>) =>
  Effect.gen(function* () {
    if (Option.isNone(outPath)) {
      return yield* collectAllAuditExportPages(id, (row) => Console.log(JSON.stringify(row)))
    }
    const target = outPath.value
    const lines: Array<string> = []
    const count = yield* collectAllAuditExportPages(id, (row) =>
      Effect.sync(() => {
        lines.push(JSON.stringify(row))
      }),
    )
    const content = lines.length === 0 ? "" : `${lines.join("\n")}\n`
    yield* Effect.tryPromise({
      try: async () => {
        const fs = await import("node:fs/promises")
        const path = await import("node:path")
        const dir = path.dirname(target)
        await fs.mkdir(dir, { recursive: true })
        const tmp = `${target}.${process.pid}.${Date.now()}.tmp`
        const fh = await fs.open(tmp, "w", 0o600)
        try {
          await fh.writeFile(content, "utf8")
        } finally {
          await fh.close()
        }
        await fs.chmod(tmp, 0o600)
        await fs.rename(tmp, target)
      },
      catch: (err) => new UsageError({ message: `Failed to write ${target}: ${err instanceof Error ? err.message : String(err)}` }),
    })
    yield* Console.error(`wrote ${count} rows to ${escapeTerminal(target)} (mode 0600)`)
    return count
  })

const auditExportExitForStatus = (status: string): number =>
  status === "pending" ? waitExitCodes.pending : status === "approved" ? 0 : waitExitCodes.denied

const waitAndCollectAuditExport = (id: string, timeoutFlag: Option.Option<string>, outPath: Option.Option<string>) =>
  Effect.gen(function* () {
    const timeoutMillis = yield* resolveCliWaitTimeout(timeoutFlag, defaultWaitTimeoutMs)
    const result = yield* waitForAuditExport(id, timeoutMillis, sayWaiting)
    if (result.status === "approved") {
      yield* writeCollectedExport(id, outPath)
      return
    }
    yield* Console.error(escapeTerminal(result.message))
    if (result.status === "pending") {
      yield* Console.error(`resume with: scro audit export wait ${escapeTerminal(id)}`)
    }
    return yield* Effect.fail(new ExitCode({ code: auditExportExitForStatus(result.status) }))
  })

const auditExportWaitCommand = Command.make(
  "wait",
  {
    id: Argument.String("id").pipe(Argument.withDescription("Audit export id (exp_…)")),
    out: Flag.String("out").pipe(Flag.withDescription("Write JSONL atomically to this file (mode 0600) instead of stdout"), Flag.optional),
    timeout: waitTimeoutFlag,
  },
  ({ id, out, timeout }) => reported(waitAndCollectAuditExport(id, timeout, out)),
).pipe(Command.withDescription("Wait for an audit export request to be approved and collect its frozen snapshot once"))

const auditExportWithdrawCommand = Command.make(
  "withdraw",
  {
    id: Argument.String("id").pipe(Argument.withDescription("Audit export id (exp_…)")),
  },
  ({ id }) =>
    reported(
      Effect.flatMap(withdrawAuditExport(id), (reply) =>
        Console.log(JSON.stringify(reply)),
      ),
    ),
).pipe(Command.withDescription("Withdraw a pending or uncollected audit export request"))

const auditExportCommand = Command.make(
  "export",
  {
    since: Flag.String("since").pipe(Flag.withDescription("Start time (e.g. 7d, 24h, ISO, unix ms)"), Flag.optional),
    until: Flag.String("until").pipe(Flag.withDescription("End time (ISO, unix ms, or duration ago)"), Flag.optional),
    afterApproval: Flag.String("after-approval").pipe(Flag.withDescription("Start at the creation time of one of your own approvals (apr_…)"), Flag.optional),
    gate: Flag.String("gate").pipe(Flag.withDescription("Gate id(s), comma-separated (default: all)"), Flag.optional),
    kinds: Flag.String("kinds").pipe(Flag.withDescription("Comma-separated kinds: decisions,approvals,grants,blocks,policy"), Flag.optional),
    allMachines: Flag.Boolean("all-machines").pipe(Flag.withDescription("Request history from all machines (person still confirms on vault)"), Flag.withDefault(false)),
    label: Flag.String("label").pipe(Flag.withDescription("Optional display-only session hint (untrusted)"), Flag.optional),
    reason: Flag.String("reason").pipe(Flag.withDescription("Why you need this audit export")),
    out: Flag.String("out").pipe(Flag.withDescription("Write JSONL atomically to this file (mode 0600) instead of stdout"), Flag.optional),
    timeout: waitTimeoutFlag,
  },
  ({ since, until, afterApproval, gate, kinds, allMachines, label, reason, out, timeout }) =>
    reported(
      Effect.gen(function* () {
        const now = yield* Clock.currentTimeMillis
        const sinceMs = Option.isSome(since) ? yield* parseTimeBound(since.value, now) : undefined
        const untilMs = Option.isSome(until) ? yield* parseTimeBound(until.value, now) : undefined
        const parsedKinds = Option.isSome(kinds) ? yield* parseExportKinds(kinds.value) : undefined
        const gates = Option.isSome(gate)
          ? gate.value.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean)
          : undefined
        const displayHint = Option.getOrUndefined(label) ?? (process.env.SCRO_SESSION_LABEL?.trim() || undefined)
        const created = yield* requestAuditExport({
          since: sinceMs,
          until: untilMs,
          afterApprovalId: Option.getOrUndefined(afterApproval),
          gates: gates !== undefined && gates.length > 0 ? gates : undefined,
          kinds: parsedKinds,
          allMachines,
          displayHint,
          reason,
        })
        yield* Console.error(`export request: ${escapeTerminal(created.id)}`)
        yield* Console.error(`approve on scro: ${escapeTerminal(created.url)}`)
        yield* waitAndCollectAuditExport(created.id, timeout, out)
      }),
    ),
).pipe(
  Command.withDescription("Request a passkey-approved, one-off, frozen-snapshot audit export (streams JSONL to stdout or --out)"),
  Command.withSubcommands([auditExportWaitCommand, auditExportWithdrawCommand]),
)

const bundleCommand = makeBundleCommand({
  failCode: (code) => Effect.fail(new ExitCode({ code })),
  isJson: Effect.gen(function* () {
    return yield* Json
  }),
})

const auditCommand = Command.make("audit").pipe(
  Command.withDescription("Request and collect passkey-approved one-off audit history exports"),
  Command.withSubcommands([auditExportCommand]),
)

const skillCommand = Command.make(
  "skill",
  {
    reference: Argument.String("reference").pipe(
      Argument.withDescription(`A reference of the skill to print instead: ${Object.keys(skillReferences).join(", ")}`),
      Argument.optional,
    ),
  },
  ({ reference }) =>
    reported(
      Effect.gen(function* () {
        if (Option.isNone(reference)) return yield* Console.log(skillBody.trimEnd())
        const text = Object.entries(skillReferences).find(([name]) => name === reference.value)?.[1]
        if (text === undefined)
          return yield* new UsageError({
            message: `The skill has no reference ${reference.value}. Its references: ${Object.keys(skillReferences).join(", ")}.`,
          })
        yield* Console.log(text.trimEnd())
      }),
    ),
).pipe(
  Command.withDescription(
    [
      "Print the agent skill of this CLI's version, without its front matter: what to do about scro's messages, and which reference to read for each service.",
      "scro skill REFERENCE prints one reference, such as scro skill aws.",
      "Read it before you work on a service scro gates here when your harness has no scro skill; scro setup skill installs it.",
    ].join(" "),
  ),
)

const mcpWrapCommand = Command.make(
  "wrap",
  {
    name: Flag.String("name").pipe(Flag.withDescription("Logical name of the wrapped stdio MCP server")),
    agent: Flag.String("agent").pipe(
      Flag.withDescription("The machine name whose env file to load"),
      Flag.optional,
    ),
    credential: Flag.String("credential").pipe(
      Flag.withDescription("Optional MCP credential id to scope approvals and grants to"),
      Flag.optional,
    ),
    url: Flag.String("url").pipe(
      Flag.withDescription("Relay stdio JSON-RPC directly to a remote HTTPS MCP endpoint (such as https://pg.scro.agent/mcp/<target_id>)"),
      Flag.optional,
    ),
    command: Argument.String("command").pipe(Argument.variadic(), Argument.withDescription("The command and arguments to run after --")),
  },
  ({ name, agent, credential, url, command }) =>
    reported(
      exited(
        mcpWrap({
          serverName: name,
          ...(Option.isSome(agent) ? { agent: agent.value } : {}),
          ...(Option.isSome(credential) ? { credentialId: credential.value } : {}),
          ...(Option.isSome(url) ? { url: url.value } : {}),
          command,
        }),
      ),
    ),
).pipe(
  Command.withDescription("Wrap a local stdio MCP server with scro's env file, CA bundle, and inline JSON-RPC tool-call gating"),
)

const mcpAdoptCommand = Command.make(
  "adopt",
  {
    remove: Flag.Boolean("remove").pipe(
      Flag.withDescription("Restore previously adopted MCP configurations from ~/.config/scro/mcp-adopt-state.json"),
      Flag.withDefault(false),
    ),
    inPlace: Flag.Boolean("in-place").pipe(
      Flag.withDescription("Allow modifying git-tracked repository MCP config files in place"),
      Flag.withDefault(false),
    ),
    dryRun: Flag.Boolean("dry-run").pipe(
      Flag.withDescription("Show planned changes without writing configs or sealing inline secrets"),
      Flag.withDefault(false),
    ),
    agent: Flag.String("agent").pipe(
      Flag.withDescription("The machine name whose gateway file and credential offers to use"),
      Flag.optional,
    ),
  },
  ({ remove, inPlace, dryRun, agent }) =>
    reported(
      exited(
        Effect.gen(function* () {
          const { asJson } = yield* validateOutputFlags(false)
          const agentVal = Option.isSome(agent) ? agent.value : undefined
          const runInner = Effect.gen(function* () {
            const { result, home } = yield* mcpAdoptCommandEffect({
              remove,
              inPlace,
              dryRun,
              ...(agentVal === undefined ? {} : { agent: agentVal }),
            })
            yield* output(result, (r) => formatAdoptLines(r, home))
            return result.unsealedSecrets.length > 0 ? 1 : 0
          })
          return yield* runMcpAdoptWithEnv({
            remove,
            inPlace,
            dryRun,
            asJson,
            ...(agentVal === undefined ? {} : { agent: agentVal }),
            runInner,
          })
        }),
      ),
    ),
).pipe(
  Command.withDescription("Adopt Antigravity, Claude Code, Codex, and Pax MCP configs onto scro gateway and scro mcp wrap"),
)

const pgTargetPutCommand = Command.make(
  "put",
  {
    file: Flag.String("file").pipe(Flag.withDescription("Path to a declarative pg.target.v1 JSON manifest")),
  },
  ({ file }) => {
    const runPut = Effect.gen(function* () {
      const receipt = yield* putPgTargetOffer(file)
      yield* output(receipt, (r) => [
        `PostgreSQL target offer staged: ${r.code}`,
        `Contract SHA-256: ${r.contract_sha256}`,
        ...(r.review_url === undefined ? [] : [`Review and sign on the vault page: ${r.review_url}`]),
      ])
      return 0
    })
    const hasProxy =
      (process.env["HTTPS_PROXY"] ?? "") !== "" || (process.env["https_proxy"] ?? "") !== ""
    return reported(exited(hasProxy ? runPut : withEnvFileLoaded(["pg", "target", "put", "--file", file], runPut)))
  },
).pipe(Command.withDescription("Upload a declarative pg.target.v1 manifest for vault passkey enrollment"))

const pgTargetCommand = Command.make("target", {}).pipe(
  Command.withDescription("Manage named PostgreSQL target manifests"),
  Command.withSubcommands([pgTargetPutCommand]),
)

const pgCommand = Command.make("pg", {}).pipe(
  Command.withDescription("Named PostgreSQL operations helpers"),
  Command.withSubcommands([pgTargetCommand]),
)

/** Runs an SSH offer in this process when it already names a proxy, else again with the env file loaded. */
const sshOffer = <R>(args: ReadonlyArray<string>, offer: Effect.Effect<number, ClientError | UsageError, R>) =>
  Effect.gen(function* () {
    const machine = yield* AgentMachine
    const named = ["HTTPS_PROXY", "https_proxy"].some((name) => (machine.env[name] ?? "") !== "")
    return yield* named ? offer : withEnvFileLoaded(["ssh", ...args], offer)
  })

/** Reads one list from the SSH broker. */
const sshRead = <A>(path: string, schema: Schema.Decoder<A>) =>
  Effect.gen(function* () {
    const machine = yield* AgentMachine
    const endpoint = yield* Effect.promise(() => commandEndpoint(machine))
    if (typeof endpoint === "string") return yield* new UsageError({ message: endpoint })
    const reply = yield* Effect.promise(() => callSshBroker(endpoint, "GET", path, schema))
    return reply._tag === "Ok" ? reply.value : yield* new UsageError({ message: reply.message })
  })

const sshIdArgument = (what: string) => Argument.String("id").pipe(Argument.withDescription(what))
const sshLabelFlag = (what: string) => Flag.String("label").pipe(Flag.withDescription(`${what}. Left out: the id`), Flag.optional)

const sshKeyCreateCommand = Command.make(
  "create",
  {
    id: sshIdArgument("The credential id to store the key under, such as deploy-key"),
    type: Flag.Literals("type", sshKeyTypes).pipe(
      Flag.withDescription("p384 (default), mldsa44-ed25519 (post-quantum, needs OpenSSH 10.6 on both sides), p521, or rsa3072"),
      Flag.withDefault("p384"),
    ),
    label: sshLabelFlag("The name the person sees for the key"),
  },
  ({ id, type, label }) =>
    reported(
      exited(
        sshOffer(
          ["key", "create", id, "--type", type, ...(Option.isSome(label) ? ["--label", label.value] : [])],
          createSshKey({ id, type, label: Option.getOrUndefined(label) }),
        ),
      ),
    ),
).pipe(
  Command.withDescription("Ask the person to make a new SSH key in the vault, and print its public key once they did. No machine ever holds the private key."),
)

const sshKeyImportCommand = Command.make(
  "import",
  {
    id: sshIdArgument("The credential id to store the key under, such as deploy-key"),
    file: Flag.String("file").pipe(Flag.withDescription("The private key file, without a passphrase. Left out, or -, it reads stdin"), Flag.optional),
    label: sshLabelFlag("The name the person sees for the key"),
    for: Flag.String("for").pipe(Flag.withDescription("An agent id that may use the key. Repeat for several. Left out: this machine's"), Flag.atLeast(0)),
    legacyTarget: Flag.String("legacy-target").pipe(
      Flag.withDescription("Also sign logins that name no host key, and only to this SSH target. For a server that does not support host-bound logins, such as OpenSSH before 8.9"),
      Flag.optional,
    ),
  },
  ({ id, file, label, for: agents, legacyTarget }) =>
    reported(
      exited(
        sshOffer(
          [
            "key",
            "import",
            id,
            ...(Option.isSome(file) ? ["--file", file.value] : []),
            ...(Option.isSome(label) ? ["--label", label.value] : []),
            ...agents.flatMap((agent) => ["--for", agent]),
            ...(Option.isSome(legacyTarget) ? ["--legacy-target", legacyTarget.value] : []),
          ],
          importSshKey({
            id,
            file: Option.getOrUndefined(file),
            label: Option.getOrUndefined(label),
            for: agents,
            legacyTarget: Option.getOrUndefined(legacyTarget),
          }),
        ),
      ),
    ),
).pipe(
  Command.withDescription("Seal an existing SSH private key for the vault and ask the person to store it. It never prints the key, and the proxy process gets it sealed."),
)

const sshKeyListCommand = Command.make("list", {}, () =>
  reported(
    Effect.gen(function* () {
      const reply = yield* sshRead("/v1/identities", IdentitiesReply)
      yield* output(reply, ({ identities }) =>
        identities.length === 0
          ? ["No SSH key in the vault for this machine. Make one with scro ssh key create ID."]
          : identities.map((k) =>
              [
                escapeTerminal(`${k.credential_id}  ${k.algorithm}  ${k.fingerprint_sha256}`),
                ...(k.deprecated_after === undefined ? [] : [escapeTerminal(`(replace it by ${k.deprecated_after})`)]),
              ].join("  "),
            ),
      )
    }),
  ),
).pipe(Command.withDescription("List the vault's SSH keys this machine may use: id, algorithm and fingerprint"))

const sshKeyPubkeyCommand = Command.make("pubkey", { id: sshIdArgument("The SSH key's credential id, as scro ssh key list shows it") }, ({ id }) =>
  reported(
    Effect.gen(function* () {
      const { identities } = yield* sshRead("/v1/identities", IdentitiesReply)
      const key = identities.find((k) => k.credential_id === id)
      if (key === undefined) return yield* new UsageError({ message: `this machine has no SSH key ${id} in the vault; scro ssh key list shows the ones it has` })
      yield* output(key, (k) => [escapeTerminal(k.public_key_line)])
    }),
  ),
).pipe(Command.withDescription("Print the public key of one of the vault's SSH keys, as authorized_keys takes it"))

const sshKeyCommand = Command.make("key", {}).pipe(
  Command.withDescription("The vault's SSH keys: make, import, list"),
  Command.withSubcommands([sshKeyCreateCommand, sshKeyImportCommand, sshKeyListCommand, sshKeyPubkeyCommand]),
)

const sshTextFile = (path: string) => readFile(path).pipe(Effect.map((bytes) => new TextDecoder().decode(bytes)))

const sshTargetPutCommand = Command.make(
  "put",
  { file: Flag.String("file").pipe(Flag.withDescription("Path to an ssh.target.v1 JSON file")) },
  ({ file }) =>
    reported(
      exited(
        sshOffer(
          ["target", "put", "--file", file],
          Effect.gen(function* () {
            const target = parseSshTargetFile(yield* sshTextFile(file))
            if (typeof target === "string") return yield* new UsageError({ message: target })
            return yield* offerSshTarget(target, `scro ssh target put --file ${escapeTerminal(shellArg(file))}`)
          }),
        ),
      ),
    ),
).pipe(Command.withDescription("Ask the person to store an SSH target, or a change to one, from a JSON file"))

const sshTargetAddCommand = Command.make(
  "add",
  {
    id: sshIdArgument("The SSH target's id, such as build-box"),
    host: Flag.String("host").pipe(Flag.withDescription("The host name or IP address SSH dials")),
    port: Flag.Int("port").pipe(Flag.withDescription("Its SSH port"), Flag.withDefault(22)),
    user: Flag.String("user").pipe(Flag.withDescription("A remote user that may log in. Repeat for several"), Flag.atLeast(1)),
    hostkeyFile: Flag.String("hostkey-file").pipe(
      Flag.withDescription("The server's public host key file, or a known_hosts file whose lines for this host you trust"),
    ),
    environment: Flag.Literals("env", sshEnvironments).pipe(Flag.withDescription("What the server is for"), Flag.withDefault("production")),
    key: Flag.String("key").pipe(Flag.withDescription("An SSH key that may log in, by credential id. Repeat for several. Left out: any"), Flag.atLeast(0)),
    approver: Flag.Literals("approver", sshApprovers).pipe(Flag.withDescription("Who may approve a login. Left out: ios_if_paired"), Flag.optional),
    label: sshLabelFlag("The name the person sees for the target"),
  },
  ({ id, host, port, user, hostkeyFile, environment, key, approver, label }) =>
    reported(
      exited(
        sshOffer(
          [
            "target",
            "add",
            id,
            "--host",
            host,
            "--port",
            String(port),
            "--hostkey-file",
            hostkeyFile,
            "--env",
            environment,
            ...user.flatMap((u) => ["--user", u]),
            ...key.flatMap((k) => ["--key", k]),
            ...(Option.isSome(approver) ? ["--approver", approver.value] : []),
            ...(Option.isSome(label) ? ["--label", label.value] : []),
          ],
          Effect.gen(function* () {
            const hostKeys = hostKeysOf(yield* sshTextFile(hostkeyFile), host, port)
            if (typeof hostKeys === "string") return yield* new UsageError({ message: hostKeys })
            return yield* offerSshTarget(
              sshTargetOf({
                id,
                label: Option.getOrUndefined(label),
                env: environment,
                host,
                port,
                users: user,
                keys: key,
                approver: Option.getOrUndefined(approver),
                hostKeys,
              }),
              `scro ssh target add ${escapeTerminal(id)}`,
            )
          }),
        ),
      ),
    ),
).pipe(
  Command.withDescription("Ask the person to store an SSH target: the host key scro knows a server by, and who may log in there"),
  Command.withExamples([
    {
      command: "scro ssh target add build-box --host build.example.com --user deploy --hostkey-file ~/.ssh/known_hosts",
      description: "Enroll a server whose host key this machine already knows",
    },
  ]),
)

const formatSshHostPort = (host: string, port: number): string =>
  host === "" ? `?:${port}` : host.includes(":") && !host.startsWith("[") ? `[${host}]:${port}` : `${host}:${port}`

const sshTargetListCommand = Command.make("list", {}, () =>
  reported(
    Effect.gen(function* () {
      const reply = yield* sshRead("/v1/targets", TargetsReply)
      yield* output(reply, ({ targets }) =>
        targets.length === 0
          ? ["No SSH target. Enroll a server with scro ssh target add."]
          : targets.map((t) =>
              escapeTerminal(
                `${t.id}  ${t.env}  ${t.allowed_users.join(",")}@${formatSshHostPort(t.dial_host, t.port)}  ${t.approver_requirement}  keys ${t.allowed_credential_ids.join(",") || "any"}  ${t.host_keys.map((k) => k.fingerprint_sha256).join(" ")}`,
              ),
            ),
      )
    }),
  ),
).pipe(Command.withDescription("List the SSH targets: id, environment, users, address, approver, allowed keys and host key fingerprints"))

const sshTargetCommand = Command.make("target", {}).pipe(
  Command.withDescription("The SSH targets: the servers scro knows by their host keys"),
  Command.withSubcommands([sshTargetAddCommand, sshTargetPutCommand, sshTargetListCommand]),
)

const sshStatusCommand = Command.make("status", {}, () =>
  reported(
    Effect.gen(function* () {
      const machine = yield* AgentMachine
      const socket = agentSocketOf(machine)
      // A whole-agent sandbox hides the machine's own setup, and gets one from scro run when there is one.
      const sandboxed = machine.env[CONFINEMENT_PROFILE_ENV] === "whole-agent"
      const staged = (machine.env[sessionSocketVariable] ?? "") !== ""
      const setup = sandboxed
        ? { installed: staged, lifeline: staged, gaps: [] }
        : yield* Effect.promise(() => sshSetupState(machine.home))
      const setUp = setup.installed && setup.gaps.length === 0
      const agent = yield* Effect.promise(() => readSshAgentStatus(socket))
      yield* output({ installed: setup.installed, set_up: setUp, lifeline: setup.lifeline, gaps: setup.gaps.map((g) => `${g.source}: ${g.what}`), agent: agent ?? null }, () => [
        ...(setUp
          ? [sandboxed ? "SSH in this sandbox goes through scro." : "SSH on this machine goes through scro."]
          : setup.gaps.length > 0
            ? ["SSH on this machine is set up for scro, but something changed since:", ...setup.gaps.map((g) => `${g.source}: ${g.what}.`), sshSetupFix(setup)]
            : sandboxed
              ? ["SSH does not work in this sandbox: scro's SSH setup was missing when it started. Ask the person to run scro setup ssh outside it, then start a new session."]
              : ["SSH on this machine does not go through scro. Run scro setup ssh."]),
        ...(agent === undefined
          ? [setUp && !sandboxed ? "scro's SSH agent is not running; the next ssh starts it." : "scro's SSH agent is not running."]
          : agent.refusals.length === 0
            ? ["No refused login since its SSH agent started."]
            : ["Refused logins, newest last:", ...agent.refusals.map((r) => escapeTerminal(`${clockTime(r.at)}  ${r.message}`))]),
      ])
    }),
  ),
).pipe(Command.withDescription("Say whether SSH here goes through scro, and why the last logins were refused"))

const sshDialCommand = Command.make(
  "dial",
  {
    host: Flag.String("host").pipe(Flag.withDescription("The host to connect to, %h in ssh_config")),
    port: Flag.Int("port").pipe(Flag.withDescription("Its port, %p in ssh_config"), Flag.withDefault(22)),
  },
  ({ host, port }) =>
    exited(
      Effect.gen(function* () {
        const machine = yield* AgentMachine
        return yield* Effect.promise(() =>
          dialSsh({
            host,
            port,
            endpoint: () => commandEndpoint(machine),
            agentSocket: agentSocketOf(machine),
            input: process.stdin,
            output: process.stdout,
            say: (line) => {
              for (const text of escapeLines(line)) process.stderr.write(`${text}\n`)
            },
          }),
        )
      }),
    ),
).pipe(
  Command.withDescription(
    "Carry one SSH connection, as ssh's ProxyCommand: it ends the connection when the vault locks, the machine is blocked or its session ends. scro setup ssh --lifeline and whole-agent sandboxes use it.",
  ),
)

const sshAgentCommand = Command.make(
  "agent",
  { ensure: Flag.Boolean("ensure").pipe(Flag.withDescription("Start it in the background unless it runs, then return"), Flag.withDefault(false)) },
  ({ ensure }) =>
    exited(
      Effect.gen(function* () {
        const machine = yield* AgentMachine
        if (!ensure) {
          yield* Effect.callback<void>((resume) => {
            const stop = new AbortController()
            const end = () => stop.abort()
            process.once("SIGTERM", end)
            process.once("SIGINT", end)
            void serveMachineAgent(machine.home, stop.signal).then(() => resume(Effect.void), (error: unknown) => resume(Effect.die(error)))
          })
          return 0
        }
        const self = yield* SelfCommand
        if (yield* Effect.promise(() => ensureMachineAgent(machine.home, self.argv, machine.env))) return 0
        yield* Console.error("scro: could not start scro's SSH agent; run scro ssh agent to see why")
        return 1
      }),
    ),
).pipe(Command.withDescription("Run this machine's SSH agent, which passes each login to the vault. ssh starts it on demand after scro setup ssh."))

const sshCommand = Command.make("ssh", {}).pipe(
  Command.withDescription("SSH logins with keys that stay in the vault: the proxy process signs a login once the person approved it, or under a grant they made"),
  Command.withSubcommands([sshKeyCommand, sshTargetCommand, sshStatusCommand, sshDialCommand, sshAgentCommand]),
)

const selfUpgradeCommand = Command.make(
  "upgrade",
  {
    check: Flag.Boolean("check").pipe(
      Flag.withDescription("Check current vs target version and install method without downloading or modifying files"),
      Flag.withDefault(false),
    ),
    targetVersion: Flag.String("version").pipe(
      Flag.withDescription("Target a specific version tag (vX.Y.Z, X.Y.Z, vX.Y.Z-rc.N, or X.Y.Z-rc.N); required for prereleases or non-latest versions"),
      Flag.optional,
    ),
    dryRun: Flag.Boolean("dry-run").pipe(
      Flag.withDescription("Run preflight, install-method detection, version resolution, and standalone checksum/Sigstore verification without modifying anything"),
      Flag.withDefault(false),
    ),
    yes: Flag.Boolean("yes").pipe(
      Flag.withDescription("Skip confirmation prompt (required for non-interactive mutating upgrades)"),
      Flag.withDefault(false),
    ),
    allowDowngrade: Flag.Boolean("allow-downgrade").pipe(
      Flag.withDescription("Permit downgrading to an older release specified with --version"),
      Flag.withDefault(false),
    ),
  },
  ({ check, targetVersion, dryRun, yes, allowDowngrade }) =>
    reported(
      exited(
        Effect.gen(function* () {
          const { asJson } = yield* validateOutputFlags()
          const machine = yield* AgentMachine
          const keyInput = yield* KeyInput
          const forwarder = yield* ForwarderSystem
          const deps = makeDefaultSelfUpgradeDeps({
            currentVersion: version,
            machine,
            platform: forwarder.platform,
            forwarderPaths: forwarder.paths,
            confirm: (message) => Effect.runPromise(keyInput.confirm(message)).catch(() => false),
            isTTY: keyInput.isTTY,
            checkGateway: () =>
              Effect.runPromise(
                checkGatewayServices.pipe(
                  Effect.provideService(AgentMachine, machine),
                  Effect.orElseSucceed((): ReadonlyArray<ServiceCheck> => []),
                ),
              ),
          })
          const result = yield* Effect.promise(() =>
            runSelfUpgrade(
              {
                check,
                version: Option.getOrUndefined(targetVersion),
                dryRun,
                yes,
                allowDowngrade,
                json: asJson,
              },
              deps,
            ),
          )
          if (result.ok) {
            if (asJson) yield* Console.log(terminalJson(result))
            else yield* printLines(result.lines.map(escapeTerminal))
            return result.exitCode
          }
          if (asJson) yield* Console.log(terminalJson(result))
          else yield* Effect.forEach(escapeLines(result.lines.join("\n")), (line) => Console.error(line), { discard: true })
          return result.exitCode
        }),
      ),
    ),
).pipe(
  Command.withDescription(
    "Check for or install an upgrade of the scro CLI (uv-tool, npm-global, or standalone). Standalone upgrades verify SHA256SUMS offline against SHA256SUMS.sigstore.json and the pinned Sigstore Public Good trust root before parsing checksums. Refuses active confined sessions, the root-owned token forwarder binary, non-compiled dev invocations, external package managers, and unrequested downgrades. Warns when the release does not support rollback. After an upgrade it refreshes the agent skill and the unmodified managed shims in ~/.local/bin, and prints the upgrade command of an older token forwarder or laptop deployment. Never runs sudo.",
  ),
)

const selfCommand = Command.make("self", {}).pipe(
  Command.withDescription("Manage this scro CLI installation: upgrade checks for and installs newer releases."),
  Command.withSubcommands([selfUpgradeCommand]),
)

const mcpCommand = Command.make("mcp", {}, () => mcpServer).pipe(
  Command.withDescription("Serve the same operations as MCP tools over stdio, and the agent skill as the resource skill://scro/SKILL.md with its references"),
  Command.withSubcommands([mcpWrapCommand, mcpAdoptCommand]),
)

export const scro = Command.make("scro").pipe(
  Command.withDescription(
    [
      "Ask scro, the gate between this agent and the services whose credentials it holds, what it allows. Calls go through the proxy process: HTTPS_PROXY, or when it is unset, the one in ~/.config/scro/env.",
      "scro skill prints what to do about scro's messages and which reference to read for each service, and scro skill REFERENCE prints one: read it before you work on a service scro gates here, unless your harness loaded the scro skill.",
    ].join(" "),
  ),
  Command.withSubcommands([
    whoamiCommand,
    keyCommand,
    approvalCommand,
    grantCommand,
    blockCommand,
    bundleCommand,
    auditCommand,
    vaultCommand,
    policyCommand,
    branchCommand,
    tokenCommand,
    setupCommand,
    githubCommand,
    cloudflareCommand,
    sessionCommand,
    configCommand,
    runCommand,
    gatewayCommand,
    forwarderCommand,
    doctorCommand,
    skillCommand,
    mcpCommand,
    pgCommand,
    sshCommand,
    selfCommand,
    attestCommand,
    // Hidden top-level aliases kept for one release
    actionsCommand,
    canCommand,
    proposeCommand,
    proposalsCommand,
    approvalsCommand,
    waitCommand,
    withdrawCommand,
    importCommand,
    addKeyCommand,
    releaseKeyCommand,
    requestKeyCommand,
    requestNamesCommand,
    requestUnfreezeCommand,
    mintRequestCommand,
  ]),
  Command.withGlobalFlags([Json, Table]),
)

const runCommandLine = Command.runWith(scro, { version })

/** A proposal id from before the `prp_` prefix that begins with `-`: 16 random bytes as base64url. */
const dashedProposalId = /^-[A-Za-z0-9_-]{21}$/

/** Global flags whose next token is a value, not a subcommand or proposal id. */
const valuedGlobalFlags = new Set(["--log-level", "--completions"])

/**
 * `args` with any proposal id operand that begins with `-` moved behind `--` for
 * `scro policy withdraw`, so the parser reads it as a positional operand and not
 * as a cluster of short flags, such as `-v`, while still rejecting duplicate ids.
 */
const withProposalIdOperand = (args: ReadonlyArray<string>): ReadonlyArray<string> => {
  if (args.includes("--")) return args
  const rest: Array<string> = []
  const ids: Array<string> = []
  let stage: "root" | "policy" | "withdraw" = "root"
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] ?? ""
    if (valuedGlobalFlags.has(arg)) {
      rest.push(arg)
      const value = args[i + 1]
      if (value !== undefined) {
        rest.push(value)
        i++
      }
      continue
    }
    if (dashedProposalId.test(arg)) {
      ids.push(arg)
      continue
    }
    if (!arg.startsWith("-")) {
      if (stage === "root") {
        if (arg !== "policy") return args
        stage = "policy"
      } else if (stage === "policy") {
        if (arg !== "withdraw") return args
        stage = "withdraw"
      }
    }
    rest.push(arg)
  }
  if (stage !== "withdraw" || ids.length === 0) return args
  return [...rest, "--", ...ids]
}

/** A run of `scro`; named, since the wizard runs `scro` again. */
type ScroRun = Effect.Effect<void, Effect.Error<ReturnType<typeof runCommandLine>>, Effect.Services<ReturnType<typeof runCommandLine>>>

/** Runs `scro ...args` in this process. */
export const runScro = (args: ReadonlyArray<string>): ScroRun =>
  Effect.gen(function* () {
    const asked = yield* Ref.make(Option.none<ReadonlyArray<string>>())
    const wizard = GlobalFlag.Action({
      flag: GlobalFlag.Wizard.flag,
      run: (_, { commandPath }) => Ref.set(asked, Option.some(commandPath)),
    })
    yield* runCommandLine(withProposalIdOperand(args)).pipe(
      Effect.provideService(
        CliConfig.CliConfig,
        CliConfig.make({ builtIns: GlobalFlag.BuiltIns.map((flag) => (flag === GlobalFlag.Wizard ? wizard : flag)) }),
      ),
    )
    const path = yield* Ref.get(asked)
    if (Option.isNone(path)) return
    if (!(yield* TerminalCapabilities.TerminalCapabilities).canPrompt) return yield* fail("--wizard needs a terminal")
    const globals = args.filter((arg) => arg === "--json" || arg === "--table")
    const words = yield* Effect.gen(function* () {
      const picked = yield* pickCommand(scro, path.value)
      // The picked command may need the env file, which only a new process can load.
      return picked.length > path.value.length ? [...picked.slice(1), ...globals, "--wizard"] : yield* askCommand(scro, picked, globals)
    }).pipe(Effect.catchTag("QuitError", () => Effect.as(Console.log("\nWizard cancelled."), undefined)), reported)
    if (words !== undefined) yield* startScro(words)
  })

/**
 * Runs `scro ...args`: a command that calls the proxy process, from a shell without one, again with
 * the env file loaded (C274), any other in this process.
 */
export const startScro = (args: ReadonlyArray<string>): ScroRun =>
  Effect.flatMap(
    proxyFromEnvFile(args),
    Option.match({
      onNone: () => runScro(args),
      onSome: (code) => (code === 0 ? Effect.void : Effect.fail(new ExitCode({ code }))),
    }),
  )
