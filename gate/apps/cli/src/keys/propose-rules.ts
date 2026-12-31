/**
 * `scro key rules propose`: asks the person, through the proxy process, to
 * change a stored credential's allow/ask/deny rules (and optional custom
 * credential hosts/injections), prints the Vault URL that opens Edit rules
 * prefilled with the proposed diff, and waits until the change lands. All
 * widening authority stays on the owner's Vault passkey tap (`credential.set_rules`).
 */
import { Console, Effect, Result, Schema } from "effect"
import { ScroClient } from "../client"
import { UsageError } from "../operations"
import { hostNameValid } from "../setup/mint-request"
import { escapeTerminal as e } from "../terminal"
import { sentence, waitAnswered } from "./request-key"
import { type Injection, keyPaths, mergePlacements, parseInjection, parseRule, RequestReply, type Rule } from "./wire"

const RulesProposalReply = Schema.Struct({ ...RequestReply.fields, url: Schema.String })

const say = (...lines: ReadonlyArray<string>) => Effect.forEach(lines, (line) => Console.log(line), { discard: true })

const lowercaseCredentialIdPattern = /^[a-z0-9][a-z0-9._-]{0,63}$/
const ruleMethods: ReadonlySet<string> = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "WEBSOCKET", "*"])
const httpTokenPattern = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/
const basicUserPattern = /^[\x20-\x39\x3b-\x7e]{1,64}$/
const forbiddenPathChars = new Set(["%", "\\", "?", "#", ";"])
const maxRulesPerList = 128
const maxProposalHosts = 16
const maxPlacementsPerHost = 8

export type HostValidation =
  | { readonly ok: true; readonly host: string; readonly canonical: string }
  | { readonly ok: false; readonly message: string }

/**
 * Validates a host with an optional decimal port (matching `allowlist.CanonicalHost`
 * and `vault.js`'s `hostNameValid`).
 */
export const validateHostForm = (raw: string): HostValidation => {
  const trimmed = raw.trim().toLowerCase()
  if (trimmed === "") return { ok: false, message: "host must not be empty" }
  const colon = trimmed.lastIndexOf(":")
  let name = trimmed
  let port = "443"
  if (colon >= 0) {
    name = trimmed.slice(0, colon)
    port = trimmed.slice(colon + 1)
    if (!/^[1-9][0-9]*$/.test(port)) {
      return { ok: false, message: `host ${JSON.stringify(raw)}: port must be a number from 1 to 65535` }
    }
    const n = Number(port)
    if (!Number.isInteger(n) || n < 1 || n > 65535) {
      return { ok: false, message: `host ${JSON.stringify(raw)}: port must be a number from 1 to 65535` }
    }
  }
  if (name === "" || !hostNameValid(name)) {
    return {
      ok: false,
      message: `host ${JSON.stringify(raw)} is not a valid host name (optional :port), such as api.example.com`,
    }
  }
  return { ok: true, host: trimmed, canonical: `${name}:${port}` }
}

const validatePathForm = (path: string): string | undefined => {
  if (!path.startsWith("/")) return 'path must start with "/"'
  if (path === "/") return undefined
  const segments = path.slice(1).split("/")
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i] ?? ""
    if (seg === "") return "path must not contain empty segments or a trailing slash"
    if (seg === "." || seg === "..") return "path must not contain dot segments"
    if (seg === "**") {
      if (i !== segments.length - 1) return '"**" is allowed only as the final segment'
    } else if (seg !== "*" && seg.includes("*")) {
      return '"*" and "**" must be whole segments'
    }
    for (let j = 0; j < seg.length; j += 1) {
      const code = seg.charCodeAt(j)
      const ch = seg.charAt(j)
      if (code <= 0x20 || code >= 0x7f || forbiddenPathChars.has(ch)) {
        return `path contains a forbidden character ${JSON.stringify(ch)}`
      }
    }
  }
  return undefined
}

/**
 * Parses and validates one rule flag value (`METHODS host/path`) locally
 * against the same host, method and path rules the proxy and Vault page enforce.
 */
export const validateRuleFlag = (flag: string, raw: string): { readonly ok: true; readonly rule: Rule } | { readonly ok: false; readonly message: string } => {
  const rule = parseRule(raw)
  if (rule === undefined) {
    return {
      ok: false,
      message: `${flag} takes METHODS host/path, as the vault page writes rules, such as "GET api.example.com/v1/**"; got ${JSON.stringify(raw)}`,
    }
  }
  const hostCheck = validateHostForm(rule.host)
  if (!hostCheck.ok) return { ok: false, message: `${flag}: ${hostCheck.message}` }
  for (const m of rule.methods) {
    if (!ruleMethods.has(m)) {
      return {
        ok: false,
        message: `${flag}: ${JSON.stringify(m)} is not a method; write GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS, WEBSOCKET or *`,
      }
    }
    if (m === "*" && rule.methods.length !== 1) {
      return { ok: false, message: `${flag}: "*" must be the only method` }
    }
  }
  const pathErr = validatePathForm(rule.path)
  if (pathErr !== undefined) return { ok: false, message: `${flag}: ${pathErr} (got ${JSON.stringify(rule.path)})` }
  return { ok: true, rule: { host: hostCheck.host, methods: rule.methods, path: rule.path } }
}

const validateInjection = (inj: Injection): string | undefined => {
  const hostCheck = validateHostForm(inj.host)
  if (!hostCheck.ok) return `--inject: ${hostCheck.message}`
  const name = inj.name ?? ""
  switch (inj.scheme) {
    case "bearer":
    case "token":
    case "key":
      if (name !== "") return `--inject: scheme ${inj.scheme} takes no name`
      return undefined
    case "basic":
      if (!basicUserPattern.test(name)) return "--inject: basic requires a user name (1 to 64 printable ASCII characters without ':')"
      return undefined
    // The agent host checks the placements against the credential's fields.
    case "fields":
      return undefined
    case "header":
      if (!httpTokenPattern.test(name)) return "--inject: header requires a valid HTTP header name, such as x-api-key"
      return undefined
    default:
      return `--inject: unknown scheme ${JSON.stringify(inj.scheme)}`
  }
}

export interface RulesProposalRawInput {
  readonly credential: string
  readonly replace: boolean
  readonly allow: ReadonlyArray<string>
  readonly ask: ReadonlyArray<string>
  readonly deny: ReadonlyArray<string>
  readonly removeAllow: ReadonlyArray<string>
  readonly removeAsk: ReadonlyArray<string>
  readonly removeDeny: ReadonlyArray<string>
  readonly hosts: ReadonlyArray<string>
  readonly inject: ReadonlyArray<string>
}

export interface ValidatedRulesProposal {
  readonly credential: string
  readonly replace: boolean
  readonly allow: ReadonlyArray<Rule>
  readonly ask: ReadonlyArray<Rule>
  readonly deny: ReadonlyArray<Rule>
  readonly removeAllow: ReadonlyArray<Rule>
  readonly removeAsk: ReadonlyArray<Rule>
  readonly removeDeny: ReadonlyArray<Rule>
  readonly hosts: ReadonlyArray<string>
  readonly inject: ReadonlyArray<Injection>
}

const parseRuleList = (flag: string, values: ReadonlyArray<string>): Effect.Effect<ReadonlyArray<Rule>, UsageError> =>
  Effect.gen(function* () {
    if (values.length > maxRulesPerList) {
      return yield* new UsageError({ message: `${flag} takes at most ${maxRulesPerList} rules` })
    }
    const out: Array<Rule> = []
    for (const raw of values) {
      const checked = validateRuleFlag(flag, raw)
      if (!checked.ok) return yield* new UsageError({ message: checked.message })
      out.push(checked.rule)
    }
    return out
  })

/** Validates `--host` values: lowercase, in order, each host once. */
export const validateHosts = (values: ReadonlyArray<string>): Effect.Effect<ReadonlyArray<string>, UsageError> =>
  Effect.gen(function* () {
    if (values.length > maxProposalHosts) return yield* new UsageError({ message: `--host takes at most ${maxProposalHosts} hosts` })
    const byCanonical = new Map<string, string>()
    for (const raw of values) {
      const checked = validateHostForm(raw)
      if (!checked.ok) return yield* new UsageError({ message: `--host: ${checked.message}` })
      if (!byCanonical.has(checked.canonical)) byCanonical.set(checked.canonical, checked.host)
    }
    return [...byCanonical.values()]
  })

/** Hosts with the rules and injections flags propose on them. */
export interface HostRules {
  readonly hosts: ReadonlyArray<string>
  readonly allow: ReadonlyArray<Rule>
  readonly ask: ReadonlyArray<Rule>
  readonly deny: ReadonlyArray<Rule>
  readonly inject: ReadonlyArray<Injection>
}

/** Validates `--allow`, `--ask`, `--deny` and `--inject`; every one of `hosts` needs an allow or ask rule. */
export const validateHostRules = (input: {
  readonly hosts: ReadonlyArray<string>
  readonly allow: ReadonlyArray<string>
  readonly ask: ReadonlyArray<string>
  readonly deny: ReadonlyArray<string>
  readonly inject: ReadonlyArray<string>
}): Effect.Effect<HostRules, UsageError> =>
  Effect.gen(function* () {
    const { hosts } = input
    if (input.inject.length > maxProposalHosts * maxPlacementsPerHost) {
      return yield* new UsageError({ message: `--inject takes at most ${maxProposalHosts} injections` })
    }
    const allow = yield* parseRuleList("--allow", input.allow)
    const ask = yield* parseRuleList("--ask", input.ask)
    const deny = yield* parseRuleList("--deny", input.deny)
    const covered = new Set<string>()
    for (const r of [...allow, ...ask]) {
      const checked = validateHostForm(r.host)
      if (checked.ok) covered.add(checked.canonical)
    }
    for (const host of hosts) {
      const checked = validateHostForm(host)
      if (checked.ok && !covered.has(checked.canonical)) {
        return yield* new UsageError({ message: `--host ${host} needs at least one --allow or --ask rule on ${host}` })
      }
    }

    const inject: Array<Injection> = []
    const seenInjectHosts = new Set<string>()
    const lines: Array<Injection> = []
    for (const line of input.inject) {
      const parsed = parseInjection(line, hosts)
      if (typeof parsed === "string") return yield* new UsageError({ message: parsed })
      if (parsed.length === 0) {
        return yield* new UsageError({
          message: '--inject without a host requires --host; otherwise write "host scheme [name]"',
        })
      }
      lines.push(...parsed)
    }
    const merged = mergePlacements(lines)
    if (merged.length > maxProposalHosts) {
      return yield* new UsageError({ message: `--inject takes at most ${maxProposalHosts} injections` })
    }
    for (const item of merged) {
      const err = validateInjection(item)
      if (err !== undefined) return yield* new UsageError({ message: err })
      const hostCheck = validateHostForm(item.host)
      if (!hostCheck.ok) return yield* new UsageError({ message: `--inject: ${hostCheck.message}` })
      if (seenInjectHosts.has(hostCheck.canonical)) {
        return yield* new UsageError({ message: `--inject names host ${item.host} more than once` })
      }
      seenInjectHosts.add(hostCheck.canonical)
      inject.push({ ...item, host: hostCheck.host })
    }
    return { hosts, allow, ask, deny, inject }
  })

/** Validates all `scro key rules propose` arguments and flags locally before any network call. */
export const validateRulesProposalInput = (input: RulesProposalRawInput): Effect.Effect<ValidatedRulesProposal, UsageError> =>
  Effect.gen(function* () {
    if (!lowercaseCredentialIdPattern.test(input.credential)) {
      return yield* new UsageError({
        message: "credential-id must be 1 to 64 lowercase letters, digits, '.', '_', or '-', starting with a letter or digit",
      })
    }
    if (input.replace) {
      if (input.removeAllow.length + input.removeAsk.length + input.removeDeny.length > 0) {
        return yield* new UsageError({
          message: "--replace replaces all rules and cannot be combined with --remove-allow, --remove-ask or --remove-deny",
        })
      }
      if (input.allow.length === 0 && input.ask.length === 0) {
        return yield* new UsageError({ message: "--replace needs at least one --allow or --ask rule" })
      }
    } else if (
      input.allow.length +
        input.ask.length +
        input.deny.length +
        input.removeAllow.length +
        input.removeAsk.length +
        input.removeDeny.length +
        input.hosts.length +
        input.inject.length ===
      0
    ) {
      return yield* new UsageError({
        message: "name at least one rule change: --allow, --ask, --deny, --remove-allow, --remove-ask, --remove-deny, --host or --inject",
      })
    }
    const hosts = yield* validateHosts(input.hosts)
    const { allow, ask, deny, inject } = yield* validateHostRules({ hosts, allow: input.allow, ask: input.ask, deny: input.deny, inject: input.inject })
    const removeAllow = yield* parseRuleList("--remove-allow", input.removeAllow)
    const removeAsk = yield* parseRuleList("--remove-ask", input.removeAsk)
    const removeDeny = yield* parseRuleList("--remove-deny", input.removeDeny)

    return {
      credential: input.credential,
      replace: input.replace,
      allow,
      ask,
      deny,
      removeAllow,
      removeAsk,
      removeDeny,
      hosts,
      inject,
    }
  })

/** `scro key rules propose` with the env file loaded: its exit code, after it printed why. */
export const proposeKeyRules = (proposal: ValidatedRulesProposal, timeoutMillis: number, rerunCommand: string) =>
  Effect.gen(function* () {
    const client = yield* ScroClient
    const rulesBody = {
      ...(proposal.replace ? { replace: true } : {}),
      ...(proposal.allow.length === 0 ? {} : { allow: proposal.allow }),
      ...(proposal.ask.length === 0 ? {} : { ask: proposal.ask }),
      ...(proposal.deny.length === 0 ? {} : { deny: proposal.deny }),
      ...(proposal.removeAllow.length === 0 ? {} : { remove_allow: proposal.removeAllow }),
      ...(proposal.removeAsk.length === 0 ? {} : { remove_ask: proposal.removeAsk }),
      ...(proposal.removeDeny.length === 0 ? {} : { remove_deny: proposal.removeDeny }),
      ...(proposal.hosts.length === 0 ? {} : { hosts: proposal.hosts }),
      ...(proposal.inject.length === 0 ? {} : { inject: proposal.inject }),
    }
    const asked = yield* Effect.result(
      client.call("POST", keyPaths.requests, RulesProposalReply, {
        noNonce: true,
        body: { credential: proposal.credential, rules: rulesBody },
      }),
    )
    if (Result.isFailure(asked)) {
      const { error, message, status } = asked.failure
      if (error === "has_rules") {
        yield* say(e(sentence(message)))
        return 0
      }
      if (error === "unknown_credential" || error === "bad_request") {
        // An older proxy process rejects `rules` as an unknown member on POST /v1/credential-requests.
        if (status === 400 && message.includes("exactly this route's members")) {
          return yield* new UsageError({
            message: "this proxy process takes no rules proposals yet. Ask the person to upgrade scro, or to update rules with Edit rules under Credentials",
          })
        }
        yield* Console.error(e(sentence(message)))
        return 1
      }
      return yield* asked.failure
    }
    const verb = proposal.replace ? "replace the rules of" : "update the rules of"
    const link = asked.success.url === "" ? "They review it under Waiting on the vault page." : `Give them this link: ${e(asked.success.url)}`
    yield* say(`Asked the person to ${verb} ${e(proposal.credential)}. ${link}`, `Waiting up to ${Math.round(timeoutMillis / 1000)} s.`)
    const result = yield* waitAnswered(
      asked.success,
      timeoutMillis,
      (until) => `Not updated yet. The request stays open until ${until}. Run ${e(rerunCommand)} again to keep waiting.`,
    )
    if (typeof result === "number") return result
    const id = e(result.credential_id || proposal.credential)
    if (result.matched === false) {
      yield* say(`Rules of ${id} were updated (adjusted by the person).`)
    } else {
      yield* say(`Rules of ${id} were updated.`)
    }
    return 0
  })
