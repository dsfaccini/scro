/**
 * `scro import`: find the credentials on the agent machine, show them, seal
 * them to the vault page's one-time key, upload, wait for the person to seal
 * them in the vault, then replace exactly the sealed entries with
 * placeholders (`proxy/docs/intake.md`, C6).
 */
import { Clock, Console, Effect, Result, type Schema } from "effect"
import { Base64Url } from "effect/encoding"
import { ScroClient, type ClientError } from "../client"
import { escapeTerminal as e } from "../terminal"
import { Ask, type AskError } from "./ask"
import { publicKeyLength, sealIntake } from "./hpke"
import { type Edit, type EditOutcome, rewriteFile } from "./rewrite"
import { type AgentMachine, type Candidate, type Discovery, mergeDiscoveries, type Skipped } from "./source"
import { sources } from "./sources"
import {
  intakeBounds,
  intakePaths,
  type IntakeState,
  isPlaceholder,
  KeyReply,
  encodePlaintext,
  entriesThatFit,
  entryProblem,
  normalizeCode,
  ResultReply,
  UploadReply,
} from "./wire"

export interface ImportInput {
  readonly paths: ReadonlyArray<string>
  /** Source ids to read; empty reads every source. */
  readonly sources: ReadonlyArray<string>
  /** The code as typed after `--code`; `undefined` asks the person. */
  readonly code: string | undefined
  readonly yes: boolean
  readonly timeoutMillis: number
  readonly pollMillis: number
}

const strictUtf8 = new TextDecoder("utf-8", { fatal: true })

const say = (...lines: ReadonlyArray<string>) => Effect.forEach(lines, (line) => Console.log(line), { discard: true })
const complain = (...lines: ReadonlyArray<string>) =>
  Effect.forEach(lines, (line) => Console.error(line), { discard: true })

const where = (c: Candidate) => `${c.source}:${c.place.line}`
const describe = (c: Candidate) => `${e(where(c))}  ${e(c.name)}`
const describeSkipped = (s: Skipped) =>
  `${e(s.line === undefined ? s.source : `${s.source}:${s.line}`)}${s.name === undefined ? "" : `  ${e(s.name)}`}: ${e(s.reason)}`

const alreadyPlaceholder = 'already a placeholder: it contains "scro" or "cram". If it is a real key, store it on the vault page by hand'

/** Drops what the plaintext checks would refuse or JSON cannot carry, and values an earlier import already replaced. */
const withinBounds = (discovery: Discovery): Discovery => {
  const candidates: Array<Candidate> = []
  const skipped: Array<Skipped> = [...discovery.skipped]
  for (const c of discovery.candidates) {
    const reason = (() => {
      const text = Result.try(() => strictUtf8.decode(c.value))
      if (Result.isFailure(text)) return "the value is not UTF-8 text"
      if (isPlaceholder(text.success)) return alreadyPlaceholder
      return entryProblem({ source: c.source, name: c.name, value: text.success })
    })()
    if (reason === undefined) candidates.push(c)
    else {
      c.value.fill(0)
      skipped.push({ source: c.source, name: c.name, line: c.place.line, reason })
    }
  }
  return { ...discovery, candidates, skipped }
}

const discover = (input: ImportInput) =>
  Effect.forEach(
    sources.filter((s) => input.sources.length === 0 || input.sources.includes(s.id)),
    (source) => source.discover({ paths: source.id === "env" ? input.paths : [] }),
  ).pipe(Effect.map((all) => withinBounds(mergeDiscoveries(all))))

const failed = (...lines: ReadonlyArray<string>) => complain(...lines).pipe(Effect.as(1))

const nothingChanged = "Nothing changed on disk."

/** The proxy listener refused the capability token: `403 token_invalid` on the tunnel, or `407` at the CONNECT (`proxy/docs/intake.md` §3). */
const tokenRefused = (error: ClientError) => error.error === "token_invalid" || error.status === 407

/** The vault is locked, and the lock closed the intake (`proxy/docs/intake.md` §3). */
const vaultLocked = (error: ClientError) => error.error === "vault_locked"

const byHand = "If you seal the entries now, scro key import cannot replace them: replace each value with its placeholder by hand."

/** What to tell the person after a refused call, beyond the proxy process's own message. */
const refusalHelp = (error: ClientError): ReadonlyArray<string> => {
  if (vaultLocked(error))
    return ["The vault is locked, and a vault lock closes the intake. Unlock the vault on the vault page, open a new intake there and run scro key import again."]
  if (error.error === "token_invalid")
    return ["The machine token in HTTPS_PROXY expired or was revoked. Renew it on the vault page or mint a new one, then run scro key import again."]
  if (error.error === "not_found" || error.status === 404)
    return [
      "Check the code on the vault page and run scro key import again. Each wrong code counts toward five, after which the intake closes, so scro key import does not retry one.",
    ]
  if (error.error === "already_uploaded" || error.status === 409)
    return [
      "Something already uploaded to this intake. Cancel the intake on the vault page, check the machine name it shows, open a new intake and run scro key import again.",
    ]
  return []
}

const refused = (error: ClientError) => failed(...error.message.split("\n").map(e), ...refusalHelp(error), nothingChanged)

const decodePublicKey = (text: string) => {
  const decoded = Base64Url.decode(text)
  if (Result.isFailure(decoded)) return undefined
  const bytes = new Uint8Array(decoded.success)
  return bytes.length === publicKeyLength && bytes[0] === 0x04 ? bytes : undefined
}

const call = <A>(path: string, schema: Schema.Decoder<A>, body: unknown) =>
  ScroClient.use((c) => c.call("POST", path, schema, { body, noNonce: true }))

/**
 * A failure worth another read: no answer, an answer the CLI could not read,
 * or a server error. Reading the result changes nothing, so a lost read is
 * safe to repeat. A refusal such as `404` is not: it counts toward the five.
 * Nor is `503 vault_locked`: the lock closed the intake and dropped its seal,
 * so no later read can answer `sealed`.
 */
const transient = (error: ClientError) =>
  !vaultLocked(error) && (error.status === undefined || error.status >= 500)

const stateLine: Record<IntakeState, string> = {
  open: "open: the vault page has not seen the upload yet.",
  uploaded: "uploaded: review the entries on the vault page and seal the ones to keep.",
  sealed: "sealed.",
}

type Poll =
  | { readonly _tag: "Sealed"; readonly result: ResultReply }
  | { readonly _tag: "Refused"; readonly error: ClientError }
  | { readonly _tag: "TimedOut" }

const poll = (code: string, input: ImportInput) =>
  Effect.gen(function* () {
    const deadline = (yield* Clock.currentTimeMillis) + input.timeoutMillis
    let last: IntakeState | undefined
    while (true) {
      const answer = yield* Effect.result(call(intakePaths.result, ResultReply, { code }))
      if (Result.isFailure(answer)) {
        if (!transient(answer.failure)) {
          return { _tag: "Refused", error: answer.failure } satisfies Poll
        }
      } else {
        const { state } = answer.success
        if (state !== last) yield* say(`intake ${stateLine[state]}`)
        last = state
        if (state === "sealed") return { _tag: "Sealed", result: answer.success } satisfies Poll
      }
      if ((yield* Clock.currentTimeMillis) + input.pollMillis > deadline) return { _tag: "TimedOut" } satisfies Poll
      yield* Effect.sleep(input.pollMillis)
    }
  })

/** What a refused result read means for the intake and what the person does next; each ends the wait with nothing rewritten. */
const pollEnding = (error: ClientError): ReadonlyArray<string> => {
  if (vaultLocked(error))
    return [
      "The vault locked, which closed the intake and dropped its upload. Nothing rewritten.",
      "Unlock the vault on the vault page, open a new intake there and run scro key import again. If you sealed entries before the lock, they are in the vault: replace each value with its placeholder by hand.",
    ]
  if (tokenRefused(error))
    return [
      "The machine token in HTTPS_PROXY stopped working: it expired or was revoked. scro key import cannot read the result, so it stopped waiting. Nothing rewritten.",
      "The intake is still open. Cancel it on the vault page, renew the machine token or mint a new one, then open a new intake and run scro key import again.",
      byHand,
    ]
  if (error.error === "not_found" || error.status === 404)
    return [
      "The intake is closed: cancelled on the vault page, expired, five wrong codes, the vault locked, or the proxy process restarted. Nothing rewritten.",
    ]
  return ["scro key import cannot read the result after this refusal, so it stopped waiting. Nothing rewritten.", byHand]
}

const outcomeText: Record<EditOutcome, string> = {
  replaced: "replaced with its placeholder",
  changed: "changed on disk since scro key import read it; left as it is. Replace the value with its placeholder by hand.",
  failed: "could not be written; left as it is. Replace the value with its placeholder by hand.",
}

const rotation = [
  "",
  "Rotate every key you sealed. The old keys sat on this machine in plaintext, and until each is rotated, a copy anyone took still works:",
  "open the provider's rotation link on the vault page, then store the new key from your approver device. Do not paste it on this machine.",
]

/**
 * The comments the vault page adds to an AWS credential's setup lines
 * (`proxy/internal/admin/assets/app.js` `presetLines`), which the result's
 * `setup` cannot carry (proxy D163's shapes). The result names no region,
 * so the first leaves out the page's list; the region lines are missing only
 * when the sealed credentials name several. It names no service either, so
 * the S3 note comes with every AWS credential.
 */
const awsHints = (result: ResultReply): ReadonlyArray<string> => {
  if (!result.entries.some((s) => s.env_name === "AWS_ACCESS_KEY_ID")) return []
  return [
    ...(result.setup.some((line) => line.startsWith("export AWS_REGION="))
      ? []
      : ["# AWS: these credentials name several regions, so no region line: pass the region in code"]),
    "# S3: scro setup aws writes addressing_style = path under s3 in ~/.aws/config; without it, add that by hand or each bucket's host to the credential",
  ]
}

const finish = (candidates: ReadonlyArray<Candidate>, result: ResultReply) =>
  Effect.gen(function* () {
    const sealed = result.entries
    const byIndex = new Map(sealed.map((s) => [s.index, s]))
    if (
      byIndex.size !== sealed.length ||
      sealed.some((s) => s.index >= candidates.length || candidates[s.index]?.place._tag !== "FileValue")
    ) {
      return yield* failed(
        "The result names entries this upload does not have, one entry twice, or an entry the intake never seals. Nothing rewritten.",
        "The credentials are sealed in the vault; replace each value with its placeholder by hand, using the vault page.",
      )
    }
    const edits = new Map<string, Array<{ readonly index: number; readonly edit: Edit }>>()
    candidates.forEach((candidate, index) => {
      const entry = byIndex.get(index)
      if (entry === undefined || candidate.place._tag !== "FileValue") return
      const { path, line, valueStart, valueEnd, lineDigest } = candidate.place
      const list = edits.get(path) ?? []
      list.push({ index, edit: { path, line, valueStart, valueEnd, lineDigest, placeholder: entry.placeholder } })
      edits.set(path, list)
    })
    const outcomes = new Map<number, EditOutcome>()
    for (const [path, list] of edits) {
      const results = yield* rewriteFile(
        path,
        list.map((l) => l.edit),
      )
      list.forEach((l, i) => outcomes.set(l.index, results[i] ?? "failed"))
    }

    yield* say("", `Sealed ${sealed.length} of ${candidates.length}:`)
    for (const [index, candidate] of candidates.entries()) {
      const entry = byIndex.get(index)
      if (entry === undefined) continue
      const what = outcomeText[outcomes.get(index) ?? "failed"]
      yield* say(`  ${describe(candidate)} → ${e(entry.credential_id)} as ${e(entry.env_name)}: ${what}`)
    }
    const unsealed = candidates.filter((c, index) => !byIndex.has(index) && c.place._tag === "FileValue")
    if (unsealed.length > 0) {
      yield* say("", "Not sealed, so left on disk as they are:", ...unsealed.map((c) => `  ${describe(c)}`))
    }
    const hints = awsHints(result)
    if (result.setup.length > 0 || hints.length > 0) {
      yield* say(
        "",
        "Setup lines for the sealed credentials. Add them to the shell profile or the agent's environment on this machine:",
        ...result.setup.map((line) => `  ${e(line)}`),
        ...hints.map((line) => `  ${line}`),
      )
    }
    yield* say(...rotation)
    return [...outcomes.values()].every((o) => o === "replaced") ? 0 : 1
  })

export const runImport = (input: ImportInput): Effect.Effect<number, AskError, ScroClient | Ask | AgentMachine> =>
  Effect.gen(function* () {
    const typedCode = input.code === undefined ? undefined : normalizeCode(input.code)
    if (input.code !== undefined && typedCode === undefined) {
      return yield* failed("--code takes the 10 letters and digits the vault page shows.", nothingChanged)
    }
    const { candidates, skipped, leftBehind = [] } = yield* discover(input)
    if (candidates.length > 0) {
      yield* say(
        `Found ${candidates.length} ${candidates.length === 1 ? "entry" : "entries"} (source, name, value length):`,
        ...candidates.map((c) => `  ${describe(c)}  ${c.value.length} bytes`),
      )
    }
    if (skipped.length > 0) yield* say("Not uploaded:", ...skipped.map((s) => `  ${describeSkipped(s)}`))
    if (leftBehind.length > 0) {
      yield* say(
        "Left behind: these still give credentials to any process that reads them, without the proxy process. scro key import deletes nothing; remove each file, profile, cache and login, and unset each variable:",
        ...leftBehind.map((l) => `  ${describeSkipped(l)}`),
      )
    }
    if (candidates.every((c) => c.place._tag === "Setting")) {
      for (const c of candidates) c.value.fill(0)
      yield* say("Nothing to import.")
      return 0
    }
    if (candidates.length > intakeBounds.entries) {
      return yield* failed(
        `One intake carries at most ${intakeBounds.entries} entries. Leave out at least ${candidates.length - intakeBounds.entries} of them for a second intake: pass fewer files, or pick sources with --source.`,
        nothingChanged,
      )
    }
    const entries = candidates.map((c) => ({ source: c.source, name: c.name, value: strictUtf8.decode(c.value) }))
    const fit = entriesThatFit(entries)
    if (fit < candidates.length) {
      return yield* failed(
        `The entries come to more than one intake's ${intakeBounds.plaintext} bytes. Leave out at least ${candidates.length - fit} of them for a second intake: pass fewer files, or pick sources with --source.`,
        nothingChanged,
      )
    }
    if (!input.yes) {
      const go = yield* (yield* Ask).confirm(
        `Upload ${candidates.length === 1 ? "this entry" : `these ${candidates.length} entries`}, encrypted to the vault page's one-time key?`,
      )
      if (!go) {
        yield* say(`Nothing uploaded. ${nothingChanged}`)
        return 1
      }
    }
    const code = typedCode ?? (yield* (yield* Ask).code)

    const key = yield* Effect.result(call(intakePaths.key, KeyReply, { code }))
    if (Result.isFailure(key)) return yield* refused(key.failure)
    const recipient = decodePublicKey(key.success.public_key)
    if (recipient === undefined) {
      return yield* failed("The intake's public key is not a P-256 point. Nothing was uploaded.", nothingChanged)
    }
    const plaintext = encodePlaintext(entries)
    for (const c of candidates) c.value.fill(0)
    const sealed = yield* Effect.promise(() =>
      sealIntake({ recipient, intakeId: key.success.intake_id, plaintext }),
    )
    plaintext.fill(0)
    const upload = yield* Effect.result(
      call(intakePaths.upload, UploadReply, {
        code,
        enc: Base64Url.encode(sealed.enc),
        ciphertext: Base64Url.encode(sealed.ciphertext),
      }),
    )
    if (Result.isFailure(upload)) return yield* refused(upload.failure)
    yield* say(
      `Uploaded ${candidates.length} ${candidates.length === 1 ? "entry" : "entries"}, encrypted to the vault page's key. Waiting up to ${Math.round(input.timeoutMillis / 60_000)} min for you to seal them there.`,
    )
    const result = yield* poll(code, input)
    if (result._tag === "Sealed") return yield* finish(candidates, result.result)
    if (result._tag === "Refused") return yield* failed(...result.error.message.split("\n").map(e), ...pollEnding(result.error))
    return yield* failed(`Stopped waiting after ${Math.round(input.timeoutMillis / 1000)} s. Nothing rewritten.`, byHand)
  })
