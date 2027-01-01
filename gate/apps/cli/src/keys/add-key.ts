/**
 * `scro add-key` (`docs/design/key-onboarding.md` §4.3, §5.2, §6.1): reads a
 * key at a hidden prompt, seals it to the vault's seal key, sends it through
 * the proxy process as a credential offer, and waits while the person stores
 * it with one tap on the vault page. Only the vault page opens the seal.
 * `scro add-key custom` sends a key for a service with no preset, with its
 * own hosts, rules, injections and placeholder names (C297); the agent host
 * checks them before the key is read. A preset's key may take its own
 * placeholder names with `--env`, checked the same way. Every key
 * takes a label. `scro add-key gcp FILE` sends a
 * Google root: the JSON file, checked here first as the proxy process checks
 * it, with its kind and client id or email for the vault page to show.
 * `scro add-key google-workspace` signs in to Google itself and sends that root.
 */
import { readFile, stat, unlink } from "node:fs/promises"
import { resolve } from "node:path"
import { Clock, Console, Effect, Redacted, Result, Schema } from "effect"
import { Prompt } from "effect/cli"
import { ClientError, ScroClient } from "../client"
import { inWarning } from "../colors"
import { AgentMachine, displayPath } from "../intake/source"
import { UsageError } from "../operations"
import { pickSeveral } from "../pick-several"
import { envFileLoaded, envFileOf, hasEnvFile, refreshEnvFileLoaded, withEnvFileLoaded } from "../run"
import {
  agentIdPattern,
  agentIdRule,
  hostNameValid,
  mintRequest,
  mintRequestLines,
  parseVaultOrigin,
  suggestAgentId,
} from "../setup/mint-request"
import { escapeTerminal as e, shellArg } from "../terminal"
import type { Question } from "../wizard"
import { agentIdOf, readEnvFile } from "./env-file"
import { type AzureRootFacts, checkAzureRoot, maxAzureRootBytes } from "./azure-root"
import { checkGoogleRoot, type GoogleRootFacts, maxRootBytes } from "./google-root"
import { googleSignIn, type GoogleSignInInput, type WorkspaceRootFacts } from "./google-sign-in"
import { Clipboard, KeyInput } from "./key-input"
import { offerCode, sealedSha256, sealOffer } from "./seal"
import { setupEnv } from "./setup-env"
import { connectFromPrompt, type ProxySetup } from "./setup-proxy"
import {
  AgentsReply,
  base64Url,
  clockTime,
  fromBase64Url,
  type Field,
  fieldsSecret,
  type Injection,
  keyPaths,
  listed,
  OfferReply,
  OfferResult,
  pollMillis,
  ReplaceCheckReply,
  type Rule,
  SealKeyReply,
  transient,
} from "./wire"

/** What `scro add-key custom` names beside its allow rules: where the key goes and how. */
export interface CustomOffer {
  readonly hosts: ReadonlyArray<string>
  readonly ask: ReadonlyArray<Rule>
  readonly deny: ReadonlyArray<Rule>
  readonly inject: ReadonlyArray<Injection>
  readonly env: ReadonlyArray<string>
  /** The fields of a key with several values; absent or [] for a single secret. */
  readonly fields?: ReadonlyArray<Field>
}

const secretNames = (fields: ReadonlyArray<Field> = []) => fields.filter((field) => field.kind === "secret").map((field) => field.name)

/** Tier-1 direct LLM presets eligible for `--gate llm`. */
export const llmTier1Presets = ["openai", "anthropic", "gemini", "openrouter"] as const
const llmTier1PresetSet: ReadonlySet<string> = new Set(llmTier1Presets)

export const r2Preset = "cloudflare-r2"
/** A Cloudflare account id, as the proxy process's `sigv4.R2AccountPattern`. */
export const r2AccountPattern = /^[0-9a-f]{32}$/

/** Validates `account` / `region` parity for `cloudflare-r2`; returns an error message or `undefined`. */
export const validateOfferAccount = (input: {
  readonly preset: string
  readonly account: ReadonlyArray<string>
  readonly region: ReadonlyArray<string>
  readonly style: "flag" | "member"
}): string | undefined => {
  const accountName = input.style === "flag" ? "--account" : "account"
  const regionName = input.style === "flag" ? "--region" : "region"
  if (input.preset === r2Preset) {
    const [account] = input.account
    if (account === undefined || input.account.length > 1 || !r2AccountPattern.test(account)) {
      return input.style === "flag"
        ? `scro key add cloudflare-r2 needs one ${accountName}: the Cloudflare account ID, 32 lowercase hex digits`
        : `cloudflare-r2 needs one ${accountName}: the Cloudflare account ID, 32 lowercase hex digits`
    }
    if (input.region.length > 0) {
      return input.style === "flag"
        ? `scro key add cloudflare-r2 takes ${accountName}, not ${regionName}`
        : `cloudflare-r2 takes ${accountName}, not ${regionName}`
    }
    return undefined
  }
  if (input.account.length > 0) {
    return input.style === "flag" ? `${accountName} goes with scro key add cloudflare-r2` : `${accountName} goes with cloudflare-r2`
  }
  return undefined
}

/** Validates `--gate` before any network call; returns an error message or `undefined`. */
export const validateOfferGate = (preset: string, gate: string | undefined): string | undefined => {
  if (gate === undefined) return undefined
  if (gate !== "llm") {
    return `--gate accepts "llm" only (got ${JSON.stringify(gate)})`
  }
  if (!llmTier1PresetSet.has(preset)) {
    return `--gate llm is supported only for Tier-1 LLM presets: ${llmTier1Presets.join(", ")} (got ${JSON.stringify(preset)})`
  }
  return undefined
}

/** Presets whose client parser or protocol disambiguation forbids JWT-shaped placeholders. */
export const jwtIncompatiblePresets: ReadonlySet<string> = new Set([
  "aws",
  "cloudflare-r2",
  "slack",
  "slack-user",
  "mcp",
  "mcp-oauth",
  "pydantic-ai-gateway",
])

/** Validates `--placeholder-format` before any network call; returns an error message or `undefined`. */
export const validatePlaceholderFormat = (preset: string, format: string | undefined): string | undefined => {
  if (format === undefined || format === "default") return undefined
  if (format !== "jwt") {
    return `--placeholder-format accepts "default" or "jwt" (got ${JSON.stringify(format)})`
  }
  if (jwtIncompatiblePresets.has(preset)) {
    return `--placeholder-format jwt is not supported for preset ${preset}`
  }
  return undefined
}

export interface AddKeyInput {
  readonly preset: string
  readonly gate?: string
  readonly placeholderFormat?: "default" | "jwt"
  readonly for: ReadonlyArray<string>
  readonly label: string
  readonly folder: string
  readonly regions: ReadonlyArray<string>
  readonly allow: ReadonlyArray<Rule>
  readonly dropDeny: ReadonlyArray<Rule>
  readonly stdin: boolean
  /** For a preset's key: the placeholder names that replace its preset's, sorted and unique; [] keeps the preset's. */
  readonly env: ReadonlyArray<string>
  /** For the preset custom; absent for a preset's key. */
  readonly custom?: CustomOffer
  /** For the presets gcp and azure: the root's file, `-` for stdin. */
  readonly file?: string
  /** For the preset google-workspace: the person's OAuth client and the access to ask for. */
  readonly signIn?: GoogleSignInInput
  /** Create a new token via mint request for an unknown `--for` agent id without prompting. */
  readonly newAgent?: boolean
  /** Fallback vault host when `GET /v1/agents` returns no `vault_origin` or this machine has no env file yet. */
  readonly vaultHost?: string
  /** Proxy host for a mint request; by default this env file's proxy host, else the vault host. */
  readonly proxyHost?: string
  /** Exact `scro key add ...` command to re-run after non-terminal `--new-agent` minting. */
  readonly rerunCommand?: string
}

/** Choice value in `chooseAgent` for creating a new agent; `+` is outside `agentIdPattern`. */
export const newAgentChoice = "+new"

/**
 * A Custom offer's members beside its allow rules, as the agent host
 * decodes them: an empty one is absent, as an older proxy process's offer
 * body has none of them.
 */
const customMembers = (custom: CustomOffer | undefined) =>
  custom === undefined
    ? {}
    : {
        hosts: custom.hosts,
        ...(custom.ask.length === 0 ? {} : { ask: custom.ask }),
        ...(custom.deny.length === 0 ? {} : { deny: custom.deny }),
        ...(custom.inject.length === 0 ? {} : { inject: custom.inject }),
        ...(custom.env.length === 0 ? {} : { env: custom.env }),
        ...(custom.fields === undefined || custom.fields.length === 0 ? {} : { fields: custom.fields }),
      }

/** What `scro key add` says on a computer with no env file (K9: it pairs once, with a token naming no credentials). */
export const noTokenText =
  "This computer has no machine token. Enroll it with sudo scro setup forwarder --enroll --user NAME --vault HOST (recommended), or pair it once with scro token request --agent NAME --vault-host HOST. Then run scro key add again."

/** One-line guidance when an older proxy process rejects a newer CLI route or request shape (#10). */
export const olderProxyMessage = "this proxy process is older than the CLI; upgrade scro on the scro VM."

const isTokenRefusal = (error: ClientError): boolean =>
  error.error === "token_invalid" || error.error === "token_expired" || /(machine|capability) token/i.test(error.message)

/** Whether the agent host rejected a route an older proxy process does not serve (`403 refAgentPath`, `404`, `405`). */
export const isOlderProxyRoute = (error: ClientError): boolean =>
  (error.status === 403 && !isTokenRefusal(error)) || (error.status === 404 && error.error !== "keys_off") || error.status === 405

/** Whether a proxy process that predates a body member refused it. */
export const isOlderProxyStrictBody = (error: ClientError): boolean =>
  error.status === 400 && error.message.includes("exactly this route's members")

/** An offer waits 10 min, and so long `scro add-key` waits for a locked vault before it gives up sending. */
export const offerMillis = 10 * 60_000

/** The flow said why it stopped and exits with `code`. */
export class Stopped extends Schema.TaggedError<Stopped>()("Stopped", { code: Schema.Int }) {}

export const say = (...lines: ReadonlyArray<string>) => Effect.forEach(lines, (line) => Console.log(line), { discard: true })

/** Stdin holds one line for each secret field, at most this many bytes in all. */
const maxFieldsStdin = 64 * 1024

/** Each secret field's value, in the order of `names`: a hidden prompt for each, or one line of stdin for each. */
const readFields = (names: ReadonlyArray<string>, stdin: boolean) =>
  Effect.gen(function* () {
    const keys = yield* KeyInput
    if (!stdin) {
      const values = yield* Effect.forEach(names, (name) => keys.hidden(`${e(name)} (hidden, then Enter)`))
      return values.map((value) => Redacted.value(value).trim())
    }
    const bytes = yield* keys.all(maxFieldsStdin)
    const lines = new TextDecoder().decode(bytes).replace(/\r?\n$/, "").split(/\r?\n/).map((line) => line.trim())
    bytes.fill(0)
    if (lines.length === names.length) return lines
    yield* Console.error(`--stdin needs ${names.length} line${names.length === 1 ? "" : "s"}, one for each secret field in this order: ${names.map(e).join(", ")}. Nothing was sent.`)
    return yield* new Stopped({ code: 1 })
  })

/** The key's parts: for the presets aws and cloudflare-r2 the access key ID and the secret access key, else the key. */
const readKey = (input: AddKeyInput) =>
  Effect.gen(function* () {
    const names = secretNames(input.custom?.fields)
    if (names.length > 0) return yield* readFields(names, input.stdin)
    const keys = yield* KeyInput
    const parts = input.stdin
      ? [yield* keys.line]
      : input.preset === "aws"
        ? [yield* keys.hidden("AWS access key ID (hidden, then Enter)"), yield* keys.hidden("AWS secret access key (hidden, then Enter)")]
        : input.preset === "cloudflare-r2"
          ? [yield* keys.hidden("R2 access key ID (hidden, then Enter)"), yield* keys.hidden("R2 secret access key (hidden, then Enter)")]
          : [yield* keys.hidden(`${input.custom === undefined ? `${e(input.preset)} key` : `Key for ${e(input.custom.hosts[0] ?? "")}`} (hidden, then Enter)`)]
    return parts.map((part) => Redacted.value(part).trim())
  })

/**
 * A Fly.io token as the vault stores it: its macaroons, without the `FlyV1 `
 * scheme word `fly tokens create` prints, which the proxy process refuses
 * (`docs/design/fly.md` §5.1).
 */
export const flyMacaroons = (key: string): string => key.replace(/^FlyV1\s+/, "")

/** Empties the clipboard when it holds the key or a part of it, and says so. */
export const emptyClipboard = (values: ReadonlyArray<string>) =>
  Effect.gen(function* () {
    const clipboard = yield* Clipboard
    const held = yield* clipboard.read
    if (held === undefined || !values.includes(held.trim())) return
    if (yield* clipboard.clear) yield* say("Emptied the clipboard.")
  })

/**
 * Repeats a call the locked vault refuses every 2 s, for up to 10 min after
 * the first refusal, and says so once: the key goes out once the person
 * unlocks (§5.2 `locked`). `command` is what the person runs again.
 */
export const whileLocked = (command: string) => {
  let until: number | undefined
  return <A>(call: Effect.Effect<A, ClientError>): Effect.Effect<A, ClientError | Stopped> =>
    Effect.gen(function* () {
      while (true) {
        const answer = yield* Effect.result(call)
        if (Result.isSuccess(answer)) return answer.success
        if (answer.failure.error !== "vault_locked") return yield* answer.failure
        const now = yield* Clock.currentTimeMillis
        if (until === undefined) {
          until = now + offerMillis
          yield* say(`The vault is locked. Unlock it on your phone by ${clockTime(until)}; ${command.split(" ").slice(0, 3).join(" ")} goes on then.`)
        }
        if (now + pollMillis > until) {
          yield* say(`Not sent: the vault stayed locked. Unlock it, then run ${command} again.`)
          return yield* new Stopped({ code: 1 })
        }
        yield* Effect.sleep(pollMillis)
      }
    })
}

/** The stored line; refreshes this machine's env file and any beside env files newly created in this run. */
const stored = (result: typeof OfferResult.Type, created: ReadonlyMap<string, ProxySetup>, hasFields: boolean) =>
  Effect.gen(function* () {
    const id = e(result.credential_id)
    const agents = result.agents.map(e)
    const names = result.env.map(e).join(", ")
    if (agents.length === 0) return yield* say(`Stored as ${id}. No machine uses it yet.`)
    if (names === "") {
      return yield* say(`Stored as ${id} for ${listed(agents)}. It has no placeholder names yet: ${hasFields ? "store it again with env=NAME after a --field" : "add them with Edit placeholders under Credentials"}.`)
    }
    const one = agents.length === 1
    const line = `Stored as ${id}. ${listed(agents)} ${one ? "gets" : "get"} ${names} at ${one ? "its" : "their"} next scro run.`
    const machine = yield* AgentMachine
    const ownPath = yield* envFileOf(machine)
    const own = agentIdOf((yield* readEnvFile(ownPath)) ?? "")
    if (own !== undefined && result.agents.includes(own)) {
      const here = yield* Effect.result(setupEnv())
      const written = Result.isSuccess(here) && here.success.rewrite._tag !== "Refused"
      yield* say(`${line} ${written ? `This machine's env file now sets ${names}.` : `Run scro setup env to add ${names} to this machine's env file.`}`)
    } else {
      yield* say(line)
    }
    for (const [agent, setup] of created) {
      if (!result.agents.includes(agent) || setup.path === ownPath) continue
      const shown = e(displayPath(setup.path, machine.home))
      const refreshed = yield* refreshEnvFileLoaded(setup.path)
      yield* say(
        refreshed
          ? `${shown} now sets ${names}. Run with: scro run --agent ${e(agent)} -- <command>`
          : `${shown} holds ${e(agent)}'s token; scro run --agent ${e(agent)} -- <command> adds ${names} to it.`,
      )
    }
  })

/** What an offer names of its root, in the member its preset takes. */
type RootMember = { readonly google_root: GoogleRootFacts | WorkspaceRootFacts } | { readonly azure_root: AzureRootFacts }

/** After storing a file root, offer to delete the local file. */
const finishRoot = (preset: string, file: string | undefined, hasAgents: boolean) =>
  Effect.gen(function* () {
    const setup = preset === "azure" ? "scro setup azure" : preset === "gcp" ? "scro setup gcloud" : undefined
    const setupStep = hasAgents && setup !== undefined ? `Then run ${setup} once on each machine.` : undefined
    if (file === undefined || file === "-") {
      if (setupStep !== undefined) yield* say(setupStep)
      return
    }
    const machine = yield* AgentMachine
    const path = resolve(machine.cwd, file)
    const shown = e(displayPath(path, machine.home))
    const rmCmd = `rm ${shellArg(shown)}`
    const keys = yield* KeyInput
    const remove = yield* Effect.result(keys.confirm(`Remove ${shown} from this machine now?`))
    if (Result.isSuccess(remove) && remove.success) {
      const removed = yield* Effect.promise(() => unlink(path).then(() => true, () => false))
      if (removed) {
        yield* say(`Removed ${shown}.`)
        if (setupStep !== undefined) yield* say(setupStep)
        return
      }
      yield* say(
        hasAgents && setup !== undefined
          ? `Could not remove ${shown}: run ${rmCmd}, then run ${setup} once on each machine.`
          : `Could not remove ${shown}: run ${rmCmd}.`,
      )
      return
    }
    yield* say(
      hasAgents && setup !== undefined
        ? `Remove ${shown} on any machine (${rmCmd}), then run ${setup} once on each machine.`
        : `To remove the real ${preset === "azure" ? "Azure" : "Google login"} file from this machine: ${rmCmd}.`,
    )
  })

/** After storing a Google Workspace sign-in: what each machine needs, and what reconnects it. */
const finishSignIn = (credentialId: string, client: string, hasAgents: boolean) =>
  say(
    ...(hasAgents ? ["gws and gog need no setup. For Google's SDKs, run scro setup google-workspace once on each machine."] : []),
    `Keep ${e(client)}: when Google ends the sign-in, reconnect with scro key replace ${e(credentialId)} --client ${e(shellArg(client))}.`,
  )

/** Reads the offer's result every 2 s until it is stored or closed (§5.2 `waiting`). */
const waitForStore = (
  preset: string,
  hasFields: boolean,
  offerId: string,
  sentAt: number,
  until: string,
  created: ReadonlyMap<string, ProxySetup>,
  file?: string,
  signIn?: GoogleSignInInput,
) =>
  Effect.gen(function* () {
    const client = yield* ScroClient
    const again = `Run scro key add ${e(preset)} again.`
    while (true) {
      yield* Effect.sleep(pollMillis)
      const now = yield* Clock.currentTimeMillis
      const answer = yield* Effect.result(
        client.call("POST", keyPaths.offerResult, OfferResult, { noNonce: true, body: { offer_id: offerId } }),
      )
      if (Result.isSuccess(answer)) {
        if (answer.success.state === "stored") {
          yield* stored(answer.success, created, hasFields)
          if (preset === "gcp" || preset === "google-search-console" || preset === "azure") yield* finishRoot(preset, file, answer.success.agents.length > 0)
          if (signIn !== undefined) yield* finishSignIn(answer.success.credential_id, signIn.client, answer.success.agents.length > 0)
          return 0
        }
      } else if (answer.failure.error === "vault_locked") {
        yield* say(`Not stored: the vault locked. Unlock it, then run scro key add ${e(preset)} again.`)
        return 1
      } else if (answer.failure.status === 404) {
        yield* say(
          now + pollMillis >= sentAt + offerMillis
            ? `Not stored by ${until}. ${again}`
            : `Not stored: the key no longer waits on the vault page. ${again}`,
        )
        return 1
      } else if (!transient(answer.failure)) {
        return yield* answer.failure
      }
      if (now > sentAt + offerMillis + 30_000) {
        yield* say(`Not stored by ${until}. ${again}`)
        return 1
      }
    }
  })

/** Seals `secret`, sends the offer, prints its code and waits; `secret` is zeroed once sealed. */
const sendAndWait = (
  input: AddKeyInput,
  secret: Uint8Array<ArrayBuffer>,
  created: ReadonlyMap<string, ProxySetup>,
  root?: RootMember,
) =>
  Effect.gen(function* () {
    const client = yield* ScroClient
    const unlocked = whileLocked(`scro key add ${e(input.preset)}`)
    const sealKey = yield* unlocked(client.call("GET", keyPaths.sealKey, SealKeyReply, { noNonce: true }))
    const recipient = fromBase64Url(sealKey.seal_key_mlkem768_x25519 ?? sealKey.seal_key)
    const offerId = crypto.getRandomValues(new Uint8Array(16))
    const offerIdText = base64Url(offerId)
    const sealed = yield* Effect.tryPromise({
      try: () => sealOffer({ recipient, offerId: offerIdText, preset: input.preset, secret }),
      catch: () => new UsageError({ message: "the proxy process sent an invalid seal key, so scro key add sent nothing" }),
    }).pipe(Effect.ensuring(Effect.sync(() => secret.fill(0))))
    const code = yield* Effect.promise(async () => offerCode(offerId, await sealedSha256(sealed)))
    const offer = yield* unlocked(
      client.call("POST", keyPaths.offers, OfferReply, {
        noNonce: true,
        body: {
          offer_id: offerIdText,
          preset: input.preset,
          label: input.label,
          folder: input.folder,
          for: input.for,
          regions: input.regions,
          allow: input.allow,
          drop_deny: input.dropDeny,
          ...customMembers(input.custom),
          ...(input.gate === undefined ? {} : { gate: input.gate }),
          ...(input.placeholderFormat === "jwt" ? { placeholder_format: "jwt" } : {}),
          ...(input.env.length === 0 ? {} : { env: input.env }),
          ...root,
          enc: base64Url(sealed.enc),
          ciphertext: base64Url(sealed.ciphertext),
        },
      }),
    )
    if (offer.offer_id !== offerIdText || offer.code !== code) {
      yield* Console.error(
        `scro key add: the proxy process gives this key the code ${e(offer.code)}, but the key it sealed gives ${code}. Do not store it: dismiss it on the vault page, then run scro key add ${e(input.preset)} again.`,
      )
      return 1
    }
    const sentAt = yield* Clock.currentTimeMillis
    const until = clockTime(offer.expires_at)
    const answers = offer.answers === null ? "" : ` It answers ${e(offer.answers.agent_id)}'s request from ${clockTime(offer.answers.asked_at)}.`
    yield* say(
      `Sealed for the vault and sent.${answers}`,
      `Code ${code}. Store it on your phone only if the phone shows the same.`,
      `Waiting for you until ${until}. Ctrl-C stops waiting; the key still waits.`,
    )
    return yield* waitForStore(input.preset, secretNames(input.custom?.fields).length > 0, offerIdText, sentAt, until, created, input.file, input.signIn).pipe(
      Effect.onInterrupt(() => say(`Stopped waiting. The key still waits on the vault page until ${until}.`)),
    )
  })

/**
 * Asks the agent host whether it takes a Custom offer with these members (C297), a preset's
 * key with its own placeholder names, or a `--for` token overlap,
 * before the key is read: the credential form's rules, kept in
 * the proxy process alone. 0 to go on, else 1 after it printed why.
 */
const checkOffer = (input: AddKeyInput, custom: CustomOffer | undefined) =>
  Effect.gen(function* () {
    const client = yield* ScroClient
    const keys = yield* KeyInput
    const loud = custom !== undefined || input.env.length > 0 || input.gate !== undefined || input.placeholderFormat === "jwt"
    if (loud) {
      yield* say(custom === undefined ? "Checking the names with scro. Wait for the key prompt." : "Checking the hosts and rules with scro. Wait for the key prompt.")
    }
    const runCheck = (withFor: boolean) => {
      const forField = withFor && input.for.length > 0 ? { for: input.for } : {}
      const pfField = input.placeholderFormat === "jwt" ? { placeholder_format: "jwt" } : {}
      const body =
        custom === undefined
          ? { preset: input.preset, allow: [], ...(input.gate === undefined ? {} : { gate: input.gate }), ...pfField, ...(input.env.length === 0 ? {} : { env: input.env }), ...forField }
          : { allow: input.allow, ...customMembers(custom), ...(input.gate === undefined ? {} : { gate: input.gate }), ...pfField, ...forField }
      const check = whileLocked(`scro key add ${e(input.preset)}`)(client.call("POST", keyPaths.offerCheck, Schema.Struct({}), { noNonce: true, body }))
      // With --stdin, what the person types is the key's line: it must stay.
      return Effect.result(input.stdin ? Effect.map(check, (value) => ({ value, typed: false })) : keys.muted(check))
    }
    let answer = yield* runCheck(true)
    if (
      Result.isFailure(answer) &&
      answer.failure._tag === "ClientError" &&
      input.for.length > 0 &&
      answer.failure.message.includes("exactly this route's members")
    ) {
      if (!loud) return 0
      answer = yield* runCheck(false)
    }
    if (Result.isSuccess(answer)) {
      if (answer.success.typed) yield* say("Dropped what you typed while scro checked. Paste the key at the prompt.")
      return 0
    }
    if (answer.failure._tag === "Stopped") return answer.failure.code
    if (answer.failure._tag === "KeyInputError") {
      yield* Console.error("scro key add stopped: nothing was read or sent.")
      return 1
    }
    if (isOlderProxyRoute(answer.failure) || isOlderProxyStrictBody(answer.failure)) {
      if (!loud) return 0
      if (input.gate !== undefined) {
        yield* Console.error("scro key add: this proxy process takes no --gate on credential offers yet. Ask the person to upgrade scro before opting in to --gate llm.")
        return 1
      }
      if (input.placeholderFormat === "jwt") {
        yield* Console.error("scro key add: this proxy process takes no --placeholder-format on credential offers yet. Ask the person to upgrade scro before opting in to --placeholder-format jwt.")
        return 1
      }
      if (custom === undefined) {
        yield* Console.error("scro key add: this proxy process takes no --env on a preset's key yet. Ask the person to upgrade scro, or send the key without --env and change its names with Edit placeholders under Credentials.")
        return 1
      }
      if (custom.ask.length > 0 && isOlderProxyStrictBody(answer.failure)) {
        yield* Console.error("scro key add: this proxy process takes no --ask on custom keys yet. Ask the person to upgrade scro, or add ask rules on the vault page after storing the key.")
        return 1
      }
      yield* Console.error("scro key add: this proxy process takes no custom keys yet. Ask the person to upgrade scro, or to add the key on the vault page under Credentials, Custom.")
      return 1
    }
    if (answer.failure.status === 409 && answer.failure.error === "name_taken") {
      const msg = e(answer.failure.message.replace(/^scro answered 409: /, "").replace(/^scro: /, ""))
      const credId = answer.failure.credentialId
      const lines = [
        `scro key add: ${msg}. Nothing was read or sent.`,
        ...(credId === undefined ? [] : [`  To rotate ${e(credId)} in place: scro key replace ${e(credId)}`]),
        "  To add a second key under its own name: pass --env NAME",
        "  Or detach the old credential on the vault page first.",
      ]
      for (const line of lines) yield* Console.error(line)
      return 1
    }
    if (answer.failure.status === 400) {
      yield* Console.error(`scro key add: ${e(answer.failure.message.replace(/^scro answered 400: /, "").replace(/^scro: /, ""))}. Nothing was read or sent.`)
      return 1
    }
    return yield* answer.failure
  })

/** FILE's bytes, at most `maxRootBytes` + 1, `-` for stdin, or why it could not be read. */
const readRootFile = (file: string) =>
  Effect.gen(function* () {
    if (file === "-") return yield* (yield* KeyInput).all(maxRootBytes)
    const path = resolve((yield* AgentMachine).cwd, file)
    return yield* Effect.promise(async () => {
      const info = await stat(path).catch(() => undefined)
      if (info === undefined || !info.isFile()) return `${file} is no file it can read`
      if (info.size > maxRootBytes) return new Uint8Array(maxRootBytes + 1)
      return readFile(path).then((b) => new Uint8Array(b), () => `${file} could not be read`)
    })
  })

const rootLine = (facts: GoogleRootFacts) =>
  facts.type === "authorized_user" ? `Google root: authorized_user, client id ${e(facts.client_id)}.` : `Google root: service_account, client email ${e(facts.client_email)}.`

/** `scro add-key gcp FILE`: reads and checks the Google root, then sends it as any key. */
const addGoogleRoot = (input: AddKeyInput, file: string, created: ReadonlyMap<string, ProxySetup>) =>
  Effect.gen(function* () {
    const read = yield* readRootFile(file)
    if (typeof read === "string") {
      yield* Console.error(`scro key add: ${e(read)}. Nothing was sent.`)
      return 1
    }
    const check = checkGoogleRoot(read)
    if (check._tag === "Refused") {
      read.fill(0)
      yield* Console.error(`scro key add: ${file === "-" ? "stdin" : e(file)} is not a Google root scro takes: ${e(check.reason)}. Nothing was sent.`)
      return 1
    }
    yield* say(rootLine(check.facts))
    yield* emptyClipboard([new TextDecoder().decode(read).trim()])
    return yield* sendAndWait(input, read, created, { google_root: check.facts }).pipe(Effect.ensuring(Effect.sync(() => read.fill(0))))
  })

const azureLine = (facts: AzureRootFacts) =>
  `Azure root: ${facts.type}, tenant id ${e(facts.tenant_id)}, client id ${e(facts.client_id)}.`

/** `scro key add azure FILE`: reads and checks the Azure root, then sends it as any key. */
const addAzureRoot = (input: AddKeyInput, file: string, created: ReadonlyMap<string, ProxySetup>) =>
  Effect.gen(function* () {
    const read = yield* readRootFile(file)
    if (typeof read === "string") {
      yield* Console.error(`scro key add: ${e(read)}. Nothing was sent.`)
      return 1
    }
    const check = checkAzureRoot(read)
    if (check._tag === "Refused") {
      read.fill(0)
      yield* Console.error(`scro key add: ${file === "-" ? "stdin" : e(file)} is not an Azure root scro takes: ${e(check.reason)}. Nothing was sent.`)
      return 1
    }
    yield* say(azureLine(check.facts))
    yield* emptyClipboard([new TextDecoder().decode(read).trim()])
    return yield* sendAndWait(input, read, created, { azure_root: check.facts }).pipe(Effect.ensuring(Effect.sync(() => read.fill(0))))
  })

/** `scro add-key google-workspace`: signs in to Google, then sends the root as any key. */
const addGoogleSignIn = (input: AddKeyInput, signIn: GoogleSignInInput, created: ReadonlyMap<string, ProxySetup>) =>
  Effect.gen(function* () {
    const signed = yield* Effect.result(googleSignIn(signIn))
    if (Result.isFailure(signed)) {
      yield* Console.error(`scro key add: ${e(signed.failure.message)}. Nothing was sent.`)
      return 1
    }
    const { secret, facts } = signed.success
    return yield* sendAndWait(input, secret, created, { google_root: facts }).pipe(Effect.ensuring(Effect.sync(() => secret.fill(0))))
  })

const editDistance = (a: string, b: string): number => {
  const al = a.toLowerCase()
  const bl = b.toLowerCase()
  const row = Array.from({ length: bl.length + 1 }, (_, j) => j)
  for (let i = 1; i <= al.length; i++) {
    let prev = row[0] ?? 0
    row[0] = i
    for (let j = 1; j <= bl.length; j++) {
      const next = row[j] ?? 0
      const up = row[j] ?? 0
      const left = row[j - 1] ?? 0
      row[j] = al[i - 1] === bl[j - 1] ? prev : 1 + Math.min(prev, up, left)
      prev = next
    }
  }
  return row[bl.length] ?? 0
}

const rankAgents = (name: string, known: ReadonlyArray<string>): ReadonlyArray<string> => {
  const q = name.toLowerCase()
  return [...known].sort((a, b) => {
    const al = a.toLowerCase()
    const bl = b.toLowerCase()
    const ap = al.startsWith(q) || q.startsWith(al) ? 0 : al.includes(q) || q.includes(al) ? 1 : 2
    const bp = bl.startsWith(q) || q.startsWith(bl) ? 0 : bl.includes(q) || q.includes(bl) ? 1 : 2
    if (ap !== bp) return ap - bp
    const da = editDistance(q, al)
    const db = editDistance(q, bl)
    return da !== db ? da - db : a.localeCompare(b)
  })
}

/** Formats the C102 refusal for an invalid `--for` agent id, with a valid suggestion when one exists. */
const invalidAgentIdMessage = (raw: string): string => {
  const suggestion = suggestAgentId(raw)
  return `scro key add: invalid machine name ${e(raw)}: ${agentIdRule}.${suggestion === "" ? "" : ` Try ${suggestion}.`} Nothing was read or sent.`
}

const proxyHostFromUrl = (raw: string | undefined): string | undefined => {
  if (raw === undefined || raw === "") return undefined
  try {
    const host = new URL(raw).hostname.toLowerCase()
    return hostNameValid(host) ? host : undefined
  } catch {
    return undefined
  }
}

const proxyHostFromMachine = (machine: { readonly home: string; readonly env: Readonly<Record<string, string>> }) =>
  Effect.gen(function* () {
    const fromEnv = proxyHostFromUrl(machine.env["HTTPS_PROXY"] ?? machine.env["https_proxy"])
    if (fromEnv !== undefined) return fromEnv
    const text = yield* readEnvFile(yield* envFileOf(machine))
    if (text === undefined) return undefined
    const line = text.split("\n").find((l) => l.startsWith("export HTTPS_PROXY="))
    if (line === undefined) return undefined
    return proxyHostFromUrl(line.slice("export HTTPS_PROXY=".length).replace(/^["']|["']$/g, ""))
  })

interface MintTarget {
  readonly vaultHost: string
  readonly vaultPort?: string
  readonly proxyHost?: string
}

/**
 * Resolves the vault host and proxy host for a mint request: `--vault-host` wins,
 * else `GET /v1/agents`'s `vault_origin`, else a terminal prompt (defaulting to the
 * current env file's proxy host when present). Non-terminal runs require one of the first two.
 */
const resolveMintTarget = (
  input: AddKeyInput,
  serverVaultOrigin: string | undefined,
  interactive: boolean,
) =>
  Effect.gen(function* () {
    const machine = yield* AgentMachine
    const keys = yield* KeyInput
    const detectedProxyHost = input.proxyHost ?? (yield* proxyHostFromMachine(machine))
    const parsedOrigin = serverVaultOrigin === undefined ? undefined : parseVaultOrigin(serverVaultOrigin)

    let vaultHost: string | undefined = input.vaultHost
    let vaultPort: string | undefined
    if (vaultHost === undefined && parsedOrigin !== undefined) {
      vaultHost = parsedOrigin.vaultHost
      vaultPort = parsedOrigin.vaultPort
    }
    if (vaultHost === undefined) {
      if (!interactive) {
        yield* Console.error(
          "scro key add: cannot build a mint request without the vault host. Pass --vault-host HOST (such as vault.example.com). Nothing was read or sent.",
        )
        return 1
      }
      const promptMsg =
        detectedProxyHost === undefined
          ? "Vault host (such as vault.example.com)"
          : `Vault host (Enter for ${e(detectedProxyHost)})`
      const typed = yield* Effect.result(keys.text(promptMsg, detectedProxyHost))
      if (Result.isFailure(typed)) {
        if (typed.failure.reason === "no_terminal") {
          yield* Console.error(
            "scro key add: cannot build a mint request without the vault host. Pass --vault-host HOST (such as vault.example.com). Nothing was read or sent.",
          )
        } else {
          yield* Console.error("scro key add stopped: nothing was read or sent.")
        }
        return 1
      }
      const clean = typed.success.trim()
      vaultHost = clean === "" ? (detectedProxyHost ?? "") : clean
    }
    return {
      vaultHost,
      ...(vaultPort === undefined ? {} : { vaultPort }),
      ...(detectedProxyHost === undefined ? {} : { proxyHost: detectedProxyHost }),
    } satisfies MintTarget
  })

/** Non-terminal `--new-agent`: prints the mint request (QR and URL) for each unknown agent and stops with the exact command to re-run. */
const printNonTerminalMintRequests = (
  agents: ReadonlyArray<string>,
  input: AddKeyInput,
  serverVaultOrigin: string | undefined,
) =>
  Effect.gen(function* () {
    const target = yield* resolveMintTarget(input, serverVaultOrigin, false)
    if (typeof target === "number") return target
    const requests = []
    for (const agent of agents) {
      const built = yield* mintRequest({
        agent,
        vaultHost: target.vaultHost,
        vaultPort: target.vaultPort,
        proxyHost: target.proxyHost,
      })
      if (built._tag === "Refused") {
        yield* Console.error(`scro key add: ${e(built.reason)}. Nothing was read or sent.`)
        return 1
      }
      requests.push(built.request)
    }
    for (const req of requests) yield* say(...mintRequestLines(req))
    const rerun =
      input.rerunCommand ??
      `scro key add ${e(input.preset)} --label ${shellArg(input.label)} ${agents.map((a) => `--for ${e(a)}`).join(" ")}`
    yield* say(
      `After adding ${listed(agents.map(e))} on the vault page, connect this machine's env file:`,
      "  scro setup env --connect",
      "Then run:",
      `  ${rerun}`,
    )
    return 1
  })

/** Interactive terminal flow: prints the mint request for `agent`, connects its setup line to its C426 env file, and returns `ProxySetup`. */
const mintAndConnect = (agent: string, input: AddKeyInput, serverVaultOrigin: string | undefined) =>
  Effect.gen(function* () {
    const machine = yield* AgentMachine
    const target = yield* resolveMintTarget(input, serverVaultOrigin, true)
    if (typeof target === "number") return target
    const built = yield* mintRequest({
      agent,
      vaultHost: target.vaultHost,
      vaultPort: target.vaultPort,
      proxyHost: target.proxyHost,
    })
    if (built._tag === "Refused") {
      yield* Console.error(`scro key add: ${e(built.reason)}. Nothing was read or sent.`)
      return 1
    }
    yield* say(
      ...mintRequestLines(built.request),
      `Add ${e(agent)} on the vault page (leave every credential unticked; this key attaches next), then paste ${e(agent)}'s setup line below.`,
    )
    const connected = yield* Effect.result(
      connectFromPrompt({
        everyShell: false,
        stdin: false,
        promptMessage: `Setup line for ${e(agent)} (hidden, then Enter)`,
        expectedAgent: agent,
      }),
    )
    if (Result.isFailure(connected)) {
      if (connected.failure.message.startsWith("stopped:")) {
        yield* Console.error("scro key add stopped: nothing was read or sent.")
      } else {
        yield* Console.error(`scro key add: ${e(connected.failure.message)}. Nothing was read or sent.`)
      }
      return 1
    }
    yield* say(`Connected ${e(agent)} (${e(displayPath(connected.success.path, machine.home))}).`)
    return connected.success
  })

/** Why the wizard cannot list the vault's agents, in one line. */
const noAgentList = (error: ClientError): string =>
  error.error === "vault_locked"
    ? "The vault is locked, so scro cannot list its machines. Type their names."
    : isOlderProxyRoute(error)
      ? "This proxy process is older than the CLI and cannot list its machines. Type their names."
      : `scro cannot list the vault's machines. Type their names. ${e(error.message.split("\n")[0] ?? "")}`

/**
 * What ends the wizard when the proxy process refused this computer's capability token: its own line, and what to do.
 * Another proxy's `407` ends it as it is. Undefined for any other failure, whose hint may name the token too.
 */
const refusedTokenError = (error: ClientError): ClientError | undefined => {
  const [line = ""] = error.message.split("\n")
  if (!/^scro: (machine|capability) token/.test(line)) return error.status === 407 ? error : undefined
  const renew = /not valid from|first use/.test(line)
    ? ""
    : "Renew this computer's machine token on the vault page, or mint a new one and paste its setup line at scro setup env --connect. "
  return new ClientError({ message: `${line}\n${renew}Then run the wizard again.` })
}

/** The vault's agent ids (C483), or the line that says why scro cannot list them. Fails on a refused capability token, which storing the key needs too. */
const listAgents = Effect.gen(function* () {
  const machine = yield* AgentMachine
  if (machine.env[envFileLoaded] !== "1" && !(yield* hasEnvFile(yield* envFileOf(machine)))) {
    return "This computer has no machine token yet, so scro cannot list the vault's machines. Type their names."
  }
  const client = yield* ScroClient
  const answer = yield* Effect.result(client.call("GET", keyPaths.agents, AgentsReply, { noNonce: true, timeoutMillis: 10_000 }))
  if (Result.isSuccess(answer)) return answer.success.agents
  const refused = refusedTokenError(answer.failure)
  return refused === undefined ? noAgentList(answer.failure) : yield* refused
})

/** The agent id closest to what the person typed, or `""` when nothing of it can be one. */
const nearestAgentId = (typed: string): string => (agentIdPattern.test(typed) ? typed : suggestAgentId(typed).replace(/[._-]+$/, ""))

/** Why `typed` is not an agent id. */
const whyNoAgentId = (typed: string): string =>
  agentIdPattern.test(typed.toLowerCase())
    ? "machine names are lowercase"
    : /[^a-z0-9._-]/i.test(typed)
      ? "machine names take only a-z, 0-9, '.', '_' and '-'"
      : typed.length > 64
        ? "machine names have at most 64 characters"
        : "machine names start with a letter or a digit"

/**
 * Asks for an agent id, `""` for none unless it is `required`. One the person typed wrong becomes
 * the nearest one, and one of `known` is that agent; a line says so.
 */
const askAgentId = (message: string, required: boolean, known: ReadonlyArray<string>) =>
  Effect.gen(function* () {
    const typed = yield* Prompt.run(
      Prompt.String({
        message,
        validate: (text) => {
          const typed = text.trim()
          return nearestAgentId(typed) !== "" || (typed === "" && !required) ? Effect.succeed(typed) : Effect.fail(`A machine name is ${agentIdRule}`)
        },
      }),
    )
    const id = nearestAgentId(typed)
    const stored = known.find((agent) => agent.toLowerCase() === id)
    const what = [stored === undefined ? "" : ", a machine you already have", id === typed ? "" : `: ${whyNoAgentId(typed)}`].join("")
    if (what !== "") yield* say(yield* inWarning(`Using ${e(stored ?? id)}${what}.`))
    return stored ?? id
  })

/**
 * How `--wizard` asks `scro key add` for its agents: a list of the vault's (C483) to pick from, and
 * a new one, which takes the mint request of `--new-agent` (C543). Without the list it asks for ids.
 */
export const askAgents: NonNullable<Question["ask"]> = Effect.gen(function* () {
  const agents = yield* listAgents
  if (typeof agents === "string") {
    yield* say("", agents)
    const ids = new Set<string>()
    for (;;) {
      const id = yield* askAgentId("Machine name, Enter to go on", false, [])
      if (id === "") return { for: [...ids] }
      ids.add(id)
    }
  }
  yield* say("")
  const picked = yield* Prompt.run(
    pickSeveral("Machines that may use the key", [
      ...agents.map((agent) => ({ title: e(agent), value: agent })),
      { title: "A new machine", value: newAgentChoice },
    ]),
  )
  if (picked.length === 0) yield* say("No machine picked: pick one on your phone when you store the key, or later.")
  const known = picked.filter((agent) => agent !== newAgentChoice)
  if (known.length === picked.length) return { for: known }
  const id = yield* askAgentId("The new machine's name, such as laptop", true, agents)
  return agents.includes(id) ? { for: [...new Set([...known, id])] } : { for: [...known, id], "new-agent": ["true"] }
})

interface CheckAgentsResult {
  readonly agents: ReadonlyArray<string>
  readonly created: ReadonlyMap<string, ProxySetup>
}

/**
 * Checks `--for` against `GET /v1/agents` before the key is read.
 * Refuses invalid ids with a C102 suggestion.
 * At a terminal, offers a pick list of known agents plus "Add <name> as a new
 * agent" and "Skip <name>" (including when no token is stored yet); with
 * `--new-agent`, creates the new agent directly at a terminal or prints the
 * mint request and stops in non-terminal use. Falls through on `403`/`404`/`405`
 * from an older proxy process (#10).
 */
const checkAgents = (input: AddKeyInput) =>
  Effect.gen(function* () {
    const created = new Map<string, ProxySetup>()
    if (input.for.length === 0) return { agents: input.for, created } satisfies CheckAgentsResult
    const client = yield* ScroClient
    const keys = yield* KeyInput
    const answer = yield* Effect.result(
      whileLocked(`scro key add ${e(input.preset)}`)(client.call("GET", keyPaths.agents, AgentsReply, { noNonce: true })),
    )
    if (Result.isFailure(answer)) {
      if (answer.failure._tag === "Stopped") return answer.failure.code
      if (answer.failure.status === 403 || answer.failure.status === 404 || answer.failure.status === 405) {
        return { agents: input.for, created } satisfies CheckAgentsResult
      }
      return yield* answer.failure
    }
    const known = [...new Set(answer.success.agents.map((a) => a.toLowerCase()))].sort()
    const serverVaultOrigin = answer.success.vault_origin
    const unknownOrder: Array<string> = []
    for (const rawName of input.for) {
      if (known.includes(rawName.toLowerCase())) continue
      if (!agentIdPattern.test(rawName)) {
        yield* Console.error(invalidAgentIdMessage(rawName))
        return 1
      }
      if (!unknownOrder.includes(rawName)) unknownOrder.push(rawName)
    }
    const nonTerminal = !keys.isTTY || input.stdin || input.file === "-"
    if (unknownOrder.length > 0 && nonTerminal) {
      if (input.newAgent) {
        return yield* printNonTerminalMintRequests(unknownOrder, input, serverVaultOrigin)
      }
      const firstUnknown = unknownOrder[0] ?? ""
      if (known.length === 0) {
        yield* Console.error(
          `scro key add: unknown machine name ${e(firstUnknown)} (no token is stored yet). Pass --new-agent${
            serverVaultOrigin === undefined && input.vaultHost === undefined ? " --vault-host HOST" : ""
          } to print a mint request, or run without --for to store the key alone. Nothing was read or sent.`,
        )
        return 1
      }
      yield* Console.error(
        `scro key add: unknown machine name ${e(firstUnknown)}. Known machines: ${known.map(e).join(", ")}. Nothing was read or sent.`,
      )
      return 1
    }
    const resolved: Array<string> = []
    for (const rawName of input.for) {
      const lower = rawName.toLowerCase()
      if (known.includes(lower)) {
        resolved.push(lower)
        continue
      }
      if (input.newAgent) {
        const setup = yield* mintAndConnect(lower, input, serverVaultOrigin)
        if (typeof setup === "number") return setup
        known.push(lower)
        created.set(lower, setup)
        resolved.push(lower)
        continue
      }
      const choices = [
        ...rankAgents(lower, known).map((a) => ({ title: a, value: a })),
        { title: `Add ${lower} as a new machine`, value: newAgentChoice },
        { title: `Skip ${lower}`, value: "" },
      ]
      const promptMsg =
        known.length === 0
          ? `Unknown machine name ${e(lower)} (no token is stored yet)`
          : `Unknown machine name ${e(lower)}. Pick a known machine (type to narrow)`
      const picked = yield* Effect.result(keys.chooseAgent(promptMsg, choices))
      if (Result.isFailure(picked)) {
        if (picked.failure.reason === "no_terminal") {
          if (known.length === 0) {
            yield* Console.error(
              `scro key add: unknown machine name ${e(lower)} (no token is stored yet). Pass --new-agent${
                serverVaultOrigin === undefined && input.vaultHost === undefined ? " --vault-host HOST" : ""
              } to print a mint request, or run without --for to store the key alone. Nothing was read or sent.`,
            )
          } else {
            yield* Console.error(
              `scro key add: unknown machine name ${e(lower)}. Known machines: ${known.map(e).join(", ")}. Nothing was read or sent.`,
            )
          }
        } else {
          yield* Console.error("scro key add stopped: nothing was read or sent.")
        }
        return 1
      }
      if (picked.success === newAgentChoice) {
        const setup = yield* mintAndConnect(lower, input, serverVaultOrigin)
        if (typeof setup === "number") return setup
        known.push(lower)
        created.set(lower, setup)
        resolved.push(lower)
      } else if (picked.success !== "") {
        resolved.push(picked.success)
      }
    }
    return { agents: [...new Set(resolved)].sort(), created } satisfies CheckAgentsResult
  })

/**
 * Entry point for `scro key add`: when this computer has no scro env file yet
 * and `--for` names agent ids, offers the same new-agent mint flow so a first
 * token lands at `~/.config/scro/env` (and any further `--for` agents at
 * `~/.config/scro/env.<agent>`, C426), then continues into `addKey` with the
 * new env file loaded so the person types the key once.
 */
export const addKeyWithEnvFile = (
  args: ReadonlyArray<string>,
  rerunArgsFor: (agents: ReadonlyArray<string>) => ReadonlyArray<string>,
  input: AddKeyInput,
) =>
  Effect.gen(function* () {
    const machine = yield* AgentMachine
    if (machine.env[envFileLoaded] === "1") return yield* addKey(input)
    const file = yield* envFileOf(machine)
    if (yield* hasEnvFile(file)) return yield* withEnvFileLoaded(args, addKey(input), noTokenText)
    if (input.for.length === 0) {
      yield* Console.error(noTokenText)
      return 1
    }
    const uniqueFor: Array<string> = []
    for (const rawName of input.for) {
      if (!agentIdPattern.test(rawName)) {
        yield* Console.error(invalidAgentIdMessage(rawName))
        return 1
      }
      if (!uniqueFor.includes(rawName)) uniqueFor.push(rawName)
    }
    const keys = yield* KeyInput
    const nonTerminal = !keys.isTTY || input.stdin || input.file === "-"
    if (nonTerminal) {
      if (input.newAgent) return yield* printNonTerminalMintRequests(uniqueFor, input, undefined)
      yield* Console.error(
        `scro key add: unknown machine name ${e(uniqueFor[0] ?? "")} (no token is stored yet). Pass --new-agent --vault-host HOST to print a mint request, or pair this computer first: scro token request --agent NAME --vault-host HOST. Nothing was read or sent.`,
      )
      return 1
    }
    const connected: Array<ProxySetup> = []
    const resolved: Array<string> = []
    for (const name of uniqueFor) {
      if (!input.newAgent) {
        const picked = yield* Effect.result(
          keys.chooseAgent(`Unknown machine name ${e(name)} (no token is stored yet)`, [
            { title: `Add ${name} as a new machine`, value: newAgentChoice },
            { title: `Skip ${name}`, value: "" },
          ]),
        )
        if (Result.isFailure(picked)) {
          if (picked.failure.reason === "no_terminal") {
            yield* Console.error(
              `scro key add: unknown machine name ${e(name)} (no token is stored yet). Pass --new-agent --vault-host HOST to print a mint request, or pair this computer first: scro token request --agent NAME --vault-host HOST. Nothing was read or sent.`,
            )
          } else {
            yield* Console.error("scro key add stopped: nothing was read or sent.")
          }
          return 1
        }
        if (picked.success === "") continue
      }
      const setup = yield* mintAndConnect(name, input, undefined)
      if (typeof setup === "number") return setup
      connected.push(setup)
      resolved.push(name)
    }
    const first = connected[0]
    if (first === undefined) {
      yield* Console.error(noTokenText)
      return 1
    }
    const childArgs = rerunArgsFor(resolved)
    const code = yield* withEnvFileLoaded(
      childArgs,
      addKey({ ...input, for: resolved, newAgent: false }),
      noTokenText,
      first.path,
    )
    if (code === 0) {
      for (const extra of connected.slice(1)) {
        yield* refreshEnvFileLoaded(extra.path)
      }
    }
    return code
  })

/** `scro key add` (and hidden alias `scro add-key`) with the env file loaded: its exit code, after it printed why. */
export const addKey = (input: AddKeyInput) =>
  Effect.gen(function* () {
    const gateProblem = validateOfferGate(input.preset, input.gate)
    if (gateProblem !== undefined) {
      yield* Console.error(`scro key add: ${gateProblem}. Nothing was read or sent.`)
      return 1
    }
    const pfProblem = validatePlaceholderFormat(input.preset, input.placeholderFormat)
    if (pfProblem !== undefined) {
      yield* Console.error(`scro key add: ${pfProblem}. Nothing was read or sent.`)
      return 1
    }
    const resolvedFor = yield* checkAgents(input)
    if (typeof resolvedFor === "number") return resolvedFor
    const effective = { ...input, for: resolvedFor.agents }
    if (effective.custom !== undefined || effective.env.length > 0 || effective.for.length > 0 || effective.gate !== undefined || effective.placeholderFormat === "jwt") {
      const checked = yield* checkOffer(effective, effective.custom)
      if (checked !== 0) return checked
    }
    if (effective.file !== undefined) {
      const add = effective.preset === "azure" ? addAzureRoot : addGoogleRoot
      return yield* add(effective, effective.file, resolvedFor.created)
    }
    if (effective.signIn !== undefined) return yield* addGoogleSignIn(effective, effective.signIn, resolvedFor.created)
    const read = yield* Effect.result(readKey(effective))
    if (Result.isFailure(read)) {
      if (read.failure._tag === "Stopped") return read.failure.code
      yield* Console.error(
        read.failure.reason === "no_terminal"
          ? "scro key add reads the key at a terminal. Run it there, or pass --stdin."
          : "scro key add stopped: nothing was sent.",
      )
      return 1
    }
    const parts = read.success
    if (parts.some((part) => part === "")) {
      yield* Console.error("scro key add read no key, so it sent nothing.")
      return 1
    }
    const names = secretNames(effective.custom?.fields)
    const key = names.length > 0 ? fieldsSecret(names, parts) : parts.join(":")
    yield* emptyClipboard([key, ...parts])
    const secret = new TextEncoder().encode(effective.preset === "fly" ? flyMacaroons(key) : key)
    return yield* sendAndWait(effective, secret, resolvedFor.created).pipe(Effect.ensuring(Effect.sync(() => secret.fill(0))))
  }).pipe(
    Effect.catchTag("Stopped", (stopped) => Effect.succeed(stopped.code)),
  )

/** Polls the replace offer's result every 2 s until it is stored or closed. */
const waitForReplace = (credentialId: string, offerId: string, sentAt: number, until: string) =>
  Effect.gen(function* () {
    const client = yield* ScroClient
    const again = `Run scro key replace ${e(credentialId)} again.`
    while (true) {
      yield* Effect.sleep(pollMillis)
      const now = yield* Clock.currentTimeMillis
      const answer = yield* Effect.result(
        client.call("POST", keyPaths.offerResult, OfferResult, { noNonce: true, body: { offer_id: offerId } }),
      )
      if (Result.isSuccess(answer)) {
        if (answer.success.state === "stored") {
          const id = e(answer.success.credential_id)
          const agents = answer.success.agents.map(e)
          yield* say(
            agents.length === 0
              ? `Replaced ${id}. No machine uses it yet.`
              : `Replaced ${id}. Used by ${listed(agents)}. Its id, rules and placeholders stayed, so nothing changes on those machines.`,
          )
          return 0
        }
      } else if (answer.failure.error === "vault_locked") {
        yield* say(`Not replaced: the vault locked. Unlock it, then ${again}`)
        return 1
      } else if (answer.failure.status === 404) {
        yield* say(
          now + pollMillis >= sentAt + offerMillis
            ? `Not replaced by ${until}. ${again}`
            : `Not replaced: the key no longer waits on the vault page. ${again}`,
        )
        return 1
      } else if (!transient(answer.failure)) {
        return yield* answer.failure
      }
      if (now > sentAt + offerMillis + 30_000) {
        yield* say(`Not replaced by ${until}. ${again}`)
        return 1
      }
    }
  })

/** `scro key replace <credential-id>`: rotates a stored credential's secret in place. */
export const replaceKey = (input: { readonly credentialId: string; readonly stdin: boolean; readonly signIn?: GoogleSignInInput }) =>
  Effect.gen(function* () {
    const client = yield* ScroClient
    const keys = yield* KeyInput
    const unlocked = whileLocked(`scro key replace ${e(input.credentialId)}`)
    const check = unlocked(
      client.call("POST", keyPaths.offerCheck, ReplaceCheckReply, {
        noNonce: true,
        body: { replace: input.credentialId },
      }),
    )
    const checked = yield* Effect.result(input.stdin ? Effect.map(check, (value) => ({ value, typed: false })) : keys.muted(check))
    if (Result.isFailure(checked)) {
      if (checked.failure._tag === "Stopped") return checked.failure.code
      if (checked.failure._tag === "KeyInputError") {
        yield* Console.error("scro key replace stopped: nothing was read or sent.")
        return 1
      }
      if (checked.failure.status === 404 && checked.failure.error === "not_found") {
        yield* Console.error(`scro key replace: no stored credential with id ${e(input.credentialId)}. Nothing was read or sent.`)
        return 1
      }
      if (isOlderProxyRoute(checked.failure) || isOlderProxyStrictBody(checked.failure)) {
        yield* Console.error(`scro key replace: ${olderProxyMessage}`)
        return 1
      }
      return yield* checked.failure
    }
    if (checked.success.typed) yield* say("Dropped what you typed while scro checked. Paste the key at the prompt.")
    const info = checked.success.value
    if (input.signIn !== undefined && info.secret_kind !== "google-workspace") {
      yield* Console.error(`scro key replace: --client goes with a google-workspace credential, and ${e(info.id)} is none. Nothing was read or sent.`)
      return 1
    }
    yield* say(`Replacing ${e(info.id)}${info.label === "" ? "" : ` (${e(info.label)})`}.`)

    let secret: Uint8Array<ArrayBuffer>
    let root: RootMember | undefined
    if (info.secret_kind === "google-workspace") {
      if (input.signIn === undefined || input.stdin) {
        yield* Console.error(
          `scro key replace: ${e(info.id)} holds a Google sign-in. Sign in again with your OAuth client's JSON file: scro key replace ${e(info.id)} --client FILE`,
        )
        return 1
      }
      const signed = yield* Effect.result(googleSignIn(input.signIn))
      if (Result.isFailure(signed)) {
        yield* Console.error(`scro key replace: ${e(signed.failure.message)}. Nothing was sent.`)
        return 1
      }
      secret = signed.success.secret
      root = { google_root: signed.success.facts }
    } else if (info.secret_kind === "azure") {
      if (!input.stdin) {
        yield* Console.error(`scro key replace: ${e(info.id)} holds an Azure root JSON file. Pass it on stdin: scro key replace ${e(info.id)} --stdin < FILE`)
        return 1
      }
      const bytes = yield* keys.all(maxAzureRootBytes)
      const rootCheck = checkAzureRoot(bytes)
      if (rootCheck._tag === "Refused") {
        bytes.fill(0)
        yield* Console.error(`scro key replace: stdin is not an Azure root scro takes: ${e(rootCheck.reason)}. Nothing was sent.`)
        return 1
      }
      yield* say(azureLine(rootCheck.facts))
      yield* emptyClipboard([new TextDecoder().decode(bytes).trim()])
      secret = bytes
      root = { azure_root: rootCheck.facts }
    } else if (info.secret_kind === "gcp") {
      if (!input.stdin) {
        yield* Console.error(
          `scro key replace: ${e(info.id)} holds a Google root JSON file. Pass it on stdin: scro key replace ${e(info.id)} --stdin < FILE`,
        )
        return 1
      }
      const bytes = yield* keys.all(maxRootBytes)
      const rootCheck = checkGoogleRoot(bytes)
      if (rootCheck._tag === "Refused") {
        bytes.fill(0)
        yield* Console.error(`scro key replace: stdin is not a Google root scro takes: ${e(rootCheck.reason)}. Nothing was sent.`)
        return 1
      }
      yield* say(rootLine(rootCheck.facts))
      yield* emptyClipboard([new TextDecoder().decode(bytes).trim()])
      secret = bytes
      root = { google_root: rootCheck.facts }
    } else {
      const names = info.secret_fields ?? []
      const read = yield* Effect.result(
        Effect.gen(function* () {
          if (names.length > 0) return yield* readFields(names, input.stdin)
          const parts = input.stdin
            ? [yield* keys.line]
            : info.secret_kind === "aws"
              ? [yield* keys.hidden("AWS access key ID (hidden, then Enter)"), yield* keys.hidden("AWS secret access key (hidden, then Enter)")]
              : info.secret_kind === "r2"
                ? [yield* keys.hidden("R2 access key ID (hidden, then Enter)"), yield* keys.hidden("R2 secret access key (hidden, then Enter)")]
                : [yield* keys.hidden(`New key for ${e(info.id)} (hidden, then Enter)`)]
          return parts.map((part) => Redacted.value(part).trim())
        }),
      )
      if (Result.isFailure(read)) {
        if (read.failure._tag === "Stopped") return read.failure.code
        yield* Console.error(
          read.failure.reason === "no_terminal"
            ? "scro key replace reads the key at a terminal. Run it there, or pass --stdin."
            : "scro key replace stopped: nothing was sent.",
        )
        return 1
      }
      const parts = read.success
      if (parts.some((part) => part === "")) {
        yield* Console.error("scro key replace read no key, so it sent nothing.")
        return 1
      }
      const key = names.length > 0 ? fieldsSecret(names, parts) : parts.join(":")
      yield* emptyClipboard([key, ...parts])
      secret = new TextEncoder().encode(info.secret_kind === "fly" ? flyMacaroons(key) : key)
    }

    const sealKey = yield* unlocked(client.call("GET", keyPaths.sealKey, SealKeyReply, { noNonce: true })).pipe(
      Effect.onError(() => Effect.sync(() => secret.fill(0))),
    )
    const recipient = fromBase64Url(sealKey.seal_key_mlkem768_x25519 ?? sealKey.seal_key)
    const offerId = crypto.getRandomValues(new Uint8Array(16))
    const offerIdText = base64Url(offerId)
    const sealed = yield* Effect.tryPromise({
      try: () => sealOffer({ recipient, offerId: offerIdText, preset: info.preset, secret }),
      catch: () => new UsageError({ message: "the proxy process sent an invalid seal key, so scro key replace sent nothing" }),
    }).pipe(Effect.ensuring(Effect.sync(() => secret.fill(0))))
    const code = yield* Effect.promise(async () => offerCode(offerId, await sealedSha256(sealed)))
    const sent = yield* Effect.result(
      unlocked(
        client.call("POST", keyPaths.offers, OfferReply, {
          noNonce: true,
          body: {
            offer_id: offerIdText,
            preset: info.preset,
            replaces: info.id,
            ...root,
            enc: base64Url(sealed.enc),
            ciphertext: base64Url(sealed.ciphertext),
          },
        }),
      ),
    )
    if (Result.isFailure(sent)) {
      if (sent.failure._tag === "Stopped") return sent.failure.code
      if (isOlderProxyRoute(sent.failure) || isOlderProxyStrictBody(sent.failure)) {
        yield* Console.error(`scro key replace: ${olderProxyMessage}`)
        return 1
      }
      return yield* sent.failure
    }
    const offer = sent.success
    if (offer.offer_id !== offerIdText || offer.code !== code) {
      yield* Console.error(
        `scro key replace: the proxy process gives this key the code ${e(offer.code)}, but the key it sealed gives ${code}. Do not replace it: dismiss it on the vault page, then run scro key replace ${e(info.id)} again.`,
      )
      return 1
    }
    const sentAt = yield* Clock.currentTimeMillis
    const until = clockTime(offer.expires_at)
    yield* say(
      `Sealed for the vault and sent to replace ${e(info.id)}.`,
      `Code ${code}. Replace it on your phone only if the phone shows the same.`,
      `Waiting for you until ${until}. Ctrl-C stops waiting; the key still waits.`,
    )
    return yield* waitForReplace(info.id, offerIdText, sentAt, until).pipe(
      Effect.onInterrupt(() => say(`Stopped waiting. The key still waits on the vault page until ${until}.`)),
    )
  }).pipe(
    Effect.catchTag("Stopped", (stopped) => Effect.succeed(stopped.code)),
  )
