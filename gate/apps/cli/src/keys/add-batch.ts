/**
 * `scro key add-batch FILE`: sends several credentials to the vault, which
 * the person stores with one tap, all or none (C-batch-key-add).
 *
 * The file says what each credential is and holds no key. Each key is typed
 * once at a hidden prompt, or read from one line of stdin with `--stdin`,
 * and sealed once for its place in the batch. Credentials that name one
 * `key_name` store the same key, each as a credential of its own.
 */
import { open } from "node:fs/promises"
import { resolve } from "node:path"
import { Clock, Console, Effect, Redacted, Result, Schema } from "effect"
import { ScroClient } from "../client"
import type { Sealed } from "../intake/hpke"
import { AgentMachine } from "../intake/source"
import { UsageError } from "../operations"
import { envFileOf, withEnvFileLoaded } from "../run"
import { escapeTerminal as e } from "../terminal"
import {
  emptyClipboard,
  flyMacaroons,
  isOlderProxyRoute,
  noTokenText,
  offerMillis,
  olderProxyMessage,
  r2Preset,
  say,
  Stopped,
  validateOfferAccount,
  validateOfferGate,
  whileLocked,
} from "./add-key"
import { agentIdOf, readEnvFile } from "./env-file"
import { KeyInput } from "./key-input"
import { rules } from "./rules"
import { batchSealedSha256, batchValueUse, offerCode, sealedSha256, sealOffer } from "./seal"
import { setupEnv } from "./setup-env"
import {
  AgentsReply,
  base64Url,
  BatchReply,
  BatchResult,
  clockTime,
  fromBase64Url,
  type Injection,
  keyPaths,
  listed,
  parseInjection,
  pollMillis,
  type Rule,
  SealKeyReply,
  type StoredCredential,
  transient,
} from "./wire"

const command = "scro key add-batch"

/** The proxy process's bound on a batch's credentials (`proxy/internal/keybox/batch.go`). */
const maxEntries = 32
const maxFileBytes = 128 * 1024
/** A key is at most 8 KiB (`proxy/internal/vault`), and `--stdin` holds one line for each. */
const maxStdinBytes = maxEntries * (8 * 1024 + 2)

const Texts = Schema.optionalKey(Schema.Array(Schema.String))

/** One credential of the batch file: the flags of `scro key add`, by name. */
const FileEntry = Schema.Struct({
  preset: Schema.String,
  label: Schema.String,
  key_name: Schema.optionalKey(Schema.String),
  for: Texts,
  env: Texts,
  folder: Schema.optionalKey(Schema.String),
  region: Texts,
  account: Schema.optionalKey(Schema.String),
  allow: Texts,
  drop_deny: Texts,
  host: Texts,
  inject: Texts,
  ask: Texts,
  deny: Texts,
  gate: Schema.optionalKey(Schema.String),
})
type FileEntry = typeof FileEntry.Type

const BatchFile = Schema.Struct({ credentials: Schema.Array(FileEntry) })

const keyNamePattern = /^[a-z][a-z0-9_-]{0,31}$/

/** One credential to send: `value` numbers the key it stores among the keys the person types. */
export interface BatchEntry {
  readonly value: number
  readonly preset: string
  readonly label: string
  readonly folder: string
  readonly for: ReadonlyArray<string>
  readonly regions: ReadonlyArray<string>
  readonly allow: ReadonlyArray<Rule>
  readonly dropDeny: ReadonlyArray<Rule>
  readonly env: ReadonlyArray<string>
  readonly hosts: ReadonlyArray<string>
  readonly ask: ReadonlyArray<Rule>
  readonly deny: ReadonlyArray<Rule>
  readonly inject: ReadonlyArray<Injection>
  readonly gate?: string
}

const usage = (message: string) => new UsageError({ message: `${command}: ${message}. Nothing was read or sent.` })

const unique = (items: ReadonlyArray<string>) => [...new Set(items)].sort()

const readEntry = (raw: FileEntry, value: number, at: string) =>
  Effect.gen(function* () {
    const label = raw.label.trim()
    if (label === "") return yield* usage(`${at} has an empty label`)
    const gateProblem = validateOfferGate(raw.preset, raw.gate)
    if (gateProblem !== undefined) return yield* usage(`${at}: ${gateProblem}`)
    const accountProblem = validateOfferAccount({
      preset: raw.preset,
      account: raw.account === undefined ? [] : [raw.account],
      region: raw.region ?? [],
      style: "member",
    })
    if (accountProblem !== undefined) return yield* usage(`${at}: ${accountProblem}`)
    const custom = raw.preset === "custom"
    const strays: ReadonlyArray<readonly [string, ReadonlyArray<string> | undefined]> = custom
      ? [["region", raw.region], ["drop_deny", raw.drop_deny]]
      : [["host", raw.host], ["inject", raw.inject], ["ask", raw.ask], ["deny", raw.deny]]
    const stray = strays.find(([, given]) => given !== undefined && given.length > 0)
    if (stray !== undefined) return yield* usage(`${at}: ${stray[0]} goes with ${custom ? "a preset, not with custom" : "the preset custom"}`)
    const hosts = unique((raw.host ?? []).map((host) => host.toLowerCase()))
    const inject: Array<Injection> = []
    for (const line of raw.inject ?? []) {
      const parsed = parseInjection(line, hosts)
      if (typeof parsed === "string") return yield* usage(`${at}: ${parsed}`)
      if (parsed.some((item) => item.place !== undefined)) return yield* usage(`${at}: a batch takes no credential with fields; send it with scro key add custom --field`)
      inject.push(...parsed)
    }
    return {
      value,
      preset: raw.preset,
      label,
      folder: raw.folder ?? "",
      for: unique((raw.for ?? []).map((name) => name.toLowerCase())),
      regions: raw.preset === r2Preset ? (raw.account === undefined ? [] : [raw.account]) : (raw.region ?? []),
      allow: yield* rules(`${at}: allow`, raw.allow ?? []),
      dropDeny: yield* rules(`${at}: drop_deny`, raw.drop_deny ?? []),
      env: unique(raw.env ?? []),
      hosts,
      ask: yield* rules(`${at}: ask`, raw.ask ?? []),
      deny: yield* rules(`${at}: deny`, raw.deny ?? []),
      inject,
      ...(raw.gate === undefined ? {} : { gate: raw.gate }),
    } satisfies BatchEntry
  })

/**
 * The credentials a batch file's text describes. A refusal never repeats a
 * `key_name`: a person may have written the key itself there.
 */
export const parseBatch = (text: string) =>
  Effect.gen(function* () {
    const { credentials } = yield* Schema.decodeUnknownEffect(Schema.fromJsonString(BatchFile), { onExcessProperty: "error" })(text).pipe(
      Effect.mapError(() =>
        usage(
          'the file must be JSON of the form {"credentials": [{"preset": …, "label": …}, …]}, with only the members preset, label, key_name, for, env, folder, region, account, allow, drop_deny, host, inject, ask, deny and gate',
        ),
      ),
    )
    if (credentials.length < 2 || credentials.length > maxEntries) {
      return yield* usage(`a batch holds 2 to ${maxEntries} credentials; send one with scro key add`)
    }
    const named = new Map<string, number>()
    const entries: Array<BatchEntry> = []
    let values = 0
    for (const [i, raw] of credentials.entries()) {
      const at = `credentials[${i}]`
      const name = raw.key_name
      let value = values
      if (name !== undefined) {
        if (!keyNamePattern.test(name)) {
          return yield* usage(
            `${at}: key_name is a short name for a key that several credentials share, 1 to 32 of a-z, 0-9, _ and -, never the key itself. If you wrote a key there, delete it from the file`,
          )
        }
        if (credentials.filter((other) => other.key_name === name).length < 2) {
          return yield* usage(`${at}: no other credential has its key_name. Leave key_name out for a key only one credential stores`)
        }
        value = named.get(name) ?? values
        named.set(name, value)
      }
      if (value === values) values++
      entries.push(yield* readEntry(raw, value, at))
    }
    return entries
  })

const readBatchFile = (file: string) =>
  Effect.gen(function* () {
    const path = resolve((yield* AgentMachine).cwd, file)
    const text = yield* Effect.promise(async () => {
      const handle = await open(path, "r").catch(() => undefined)
      if (handle === undefined) return undefined
      try {
        const buffer = Buffer.alloc(maxFileBytes + 1)
        let total = 0
        while (total <= maxFileBytes) {
          const { bytesRead } = await handle.read(buffer, total, buffer.length - total, null)
          if (bytesRead === 0) break
          total += bytesRead
        }
        return total > maxFileBytes ? undefined : buffer.toString("utf8", 0, total)
      } catch {
        return undefined
      } finally {
        await handle.close()
      }
    })
    return text ?? (yield* usage(`${file} is no file it can read, or is over ${maxFileBytes / 1024} KiB`))
  })

const entryBody = (entry: BatchEntry) => ({
  value: entry.value,
  preset: entry.preset,
  label: entry.label,
  folder: entry.folder,
  for: entry.for,
  regions: entry.regions,
  allow: entry.allow,
  drop_deny: entry.dropDeny,
  ...(entry.env.length === 0 ? {} : { env: entry.env }),
  ...(entry.hosts.length === 0 ? {} : { hosts: entry.hosts }),
  ...(entry.ask.length === 0 ? {} : { ask: entry.ask }),
  ...(entry.deny.length === 0 ? {} : { deny: entry.deny }),
  ...(entry.inject.length === 0 ? {} : { inject: entry.inject }),
  ...(entry.gate === undefined ? {} : { gate: entry.gate }),
})

/** Asks scro, before a key is read, whether every machine is known and every credential could be stored: 0 to go on, else 1 after it printed why. */
const checkBatch = (entries: ReadonlyArray<BatchEntry>, stdin: boolean) =>
  Effect.gen(function* () {
    const client = yield* ScroClient
    const keys = yield* KeyInput
    const unlocked = whileLocked(command)
    yield* say("Checking the credentials with scro. Wait for the key prompt.")
    const check = Effect.gen(function* () {
      if (entries.some((entry) => entry.for.length > 0)) {
        const { agents } = yield* unlocked(client.call("GET", keyPaths.agents, AgentsReply, { noNonce: true }))
        const unknown = unique(entries.flatMap((entry) => entry.for)).filter((name) => !agents.includes(name))
        if (unknown.length > 0) {
          const known = agents.length === 0 ? "No machine has a token yet" : `Known machines: ${agents.map(e).join(", ")}`
          yield* Console.error(`${command}: no machine is named ${listed(unknown.map(e))}. ${known}. Nothing was read or sent.`)
          return yield* new Stopped({ code: 1 })
        }
      }
      yield* unlocked(client.call("POST", keyPaths.batchCheck, Schema.Struct({}), { noNonce: true, body: { credentials: entries.map(entryBody) } }))
    })
    // With --stdin, what arrives while scro checks is the keys: it must stay.
    const answer = yield* Effect.result(stdin ? Effect.as(check, { typed: false }) : keys.muted(check))
    if (Result.isSuccess(answer)) {
      if (answer.success.typed) yield* say("Dropped what you typed while scro checked. Paste the key at the prompt.")
      return 0
    }
    const failure = answer.failure
    if (failure._tag === "Stopped") return failure.code
    if (failure._tag === "KeyInputError") {
      yield* Console.error(`${command} stopped: nothing was read or sent.`)
      return 1
    }
    if (isOlderProxyRoute(failure)) {
      yield* Console.error(`${command}: ${olderProxyMessage}`)
      return 1
    }
    if (failure.status === 400 || failure.status === 409) {
      yield* Console.error(`${command}: ${e(failure.message.replace(/^scro answered \d+: /, "").replace(/^scro: /, ""))}. Nothing was read or sent.`)
      return 1
    }
    return yield* failure
  })

/** The entries that store each key, in the order the person types the keys. */
const byValue = (entries: ReadonlyArray<BatchEntry>): ReadonlyArray<ReadonlyArray<BatchEntry>> => {
  const groups: Array<Array<BatchEntry>> = []
  for (const entry of entries) {
    const group = groups[entry.value]
    if (group === undefined) groups[entry.value] = [entry]
    else group.push(entry)
  }
  return groups
}

const serviceOf = (entry: BatchEntry) => (entry.preset === "custom" ? (entry.hosts[0] ?? "custom") : entry.preset)

/** The keys as typed, one per group: for aws, the access key ID and the secret access key joined with ":". */
const readKeys = (groups: ReadonlyArray<ReadonlyArray<BatchEntry>>, stdin: boolean) =>
  Effect.gen(function* () {
    const keys = yield* KeyInput
    if (stdin) {
      const bytes = yield* keys.all(maxStdinBytes)
      const lines = new TextDecoder().decode(bytes).split("\n").map((line) => line.trim())
      bytes.fill(0)
      if (lines.at(-1) === "") lines.pop()
      if (lines.length !== groups.length || lines.includes("")) {
        yield* Console.error(
          `${command}: --stdin takes ${groups.length} ${groups.length === 1 ? "line" : "lines"}, one for each key in the file's order, none empty; stdin held ${lines.length}. Nothing was sent.`,
        )
        return yield* new Stopped({ code: 1 })
      }
      return lines
    }
    const typed: Array<string> = []
    for (const [i, group] of groups.entries()) {
      const what = `Key ${i + 1} of ${groups.length}: ${unique(group.map(serviceOf)).map(e).join(", ")} for ${listed(group.map((entry) => e(entry.label)))}`
      const parts =
        group[0]?.preset === "aws" || group[0]?.preset === "cloudflare-r2"
          ? [yield* keys.hidden(`${what}, access key ID (hidden, then Enter)`), yield* keys.hidden(`${what}, secret access key (hidden, then Enter)`)]
          : [yield* keys.hidden(`${what} (hidden, then Enter)`)]
      const read = parts.map((part) => Redacted.value(part).trim())
      if (read.includes("")) {
        yield* Console.error(`${command} read no key ${i + 1}, so it sent nothing.`)
        return yield* new Stopped({ code: 1 })
      }
      const key = read.join(":")
      yield* emptyClipboard([key, ...read])
      typed.push(key)
    }
    return typed
  })

/** One line for each stored credential, then whether this machine's env file has the new names. */
const stored = (credentials: ReadonlyArray<StoredCredential>, entries: ReadonlyArray<BatchEntry>) =>
  Effect.gen(function* () {
    yield* say(`Stored ${credentials.length} credentials:`)
    for (const [i, credential] of credentials.entries()) {
      const agents = credential.agents.map(e)
      const gets = agents.length === 1 ? "gets" : "get"
      const use =
        agents.length === 0
          ? "No machine uses it yet."
          : credential.env.length === 0
            ? `${listed(agents)} ${gets} no placeholder name: add one with Edit placeholders under Credentials.`
            : `${listed(agents)} ${gets} ${credential.env.map(e).join(", ")} at the next scro run.`
      yield* say(`  ${e(credential.credential_id)} (${e(entries[i]?.label ?? "")}). ${use}`)
    }
    const own = agentIdOf((yield* readEnvFile(yield* envFileOf(yield* AgentMachine))) ?? "")
    const here = credentials.filter((credential) => own !== undefined && credential.agents.includes(own)).flatMap((credential) => credential.env)
    if (here.length === 0) return
    const names = unique(here).map(e).join(", ")
    const rewrite = yield* Effect.result(setupEnv())
    yield* say(
      Result.isSuccess(rewrite) && rewrite.success.rewrite._tag !== "Refused"
        ? `This machine's env file now sets ${names}.`
        : `Run scro setup env to add ${names} to this machine's env file.`,
    )
  })

/** Reads the batch's result every 2 s until the person decides it or it closes. */
const waitForBatch = (offerId: string, sentAt: number, until: string, entries: ReadonlyArray<BatchEntry>) =>
  Effect.gen(function* () {
    const client = yield* ScroClient
    const again = `Run ${command} again.`
    while (true) {
      yield* Effect.sleep(pollMillis)
      const now = yield* Clock.currentTimeMillis
      const answer = yield* Effect.result(client.call("POST", keyPaths.offerResult, BatchResult, { noNonce: true, body: { offer_id: offerId } }))
      if (Result.isSuccess(answer)) {
        if (answer.success.state === "stored") {
          yield* stored(answer.success.credentials ?? [], entries)
          return 0
        }
        if (answer.success.state === "rejected") {
          yield* say("Nothing was stored: the person rejected the batch.")
          return 1
        }
      } else if (answer.failure.error === "vault_locked") {
        yield* say(`Nothing was stored: the vault locked. Unlock it, then run ${command} again.`)
        return 1
      } else if (answer.failure.status === 404) {
        yield* say(
          now + pollMillis >= sentAt + offerMillis
            ? `Nothing was stored by ${until}. ${again}`
            : `Nothing was stored: the batch no longer waits on the vault page. ${again}`,
        )
        return 1
      } else if (!transient(answer.failure)) {
        return yield* answer.failure
      }
      if (now > sentAt + offerMillis + 30_000) {
        yield* say(`Nothing was stored by ${until}. ${again}`)
        return 1
      }
    }
  })

/** Seals each key for its place in the batch, sends the batch, prints its code and waits. */
const sendBatch = (entries: ReadonlyArray<BatchEntry>, secrets: ReadonlyArray<Uint8Array<ArrayBuffer>>) =>
  Effect.gen(function* () {
    const client = yield* ScroClient
    const unlocked = whileLocked(command)
    const sealKey = yield* unlocked(client.call("GET", keyPaths.sealKey, SealKeyReply, { noNonce: true }))
    const recipient = fromBase64Url(sealKey.seal_key_mlkem768_x25519 ?? sealKey.seal_key)
    const offerId = crypto.getRandomValues(new Uint8Array(16))
    const offerIdText = base64Url(offerId)
    const sealed: ReadonlyArray<Sealed> = yield* Effect.tryPromise({
      try: () => Promise.all(secrets.map((secret, i) => sealOffer({ recipient, offerId: offerIdText, preset: batchValueUse(i), secret }))),
      catch: () => new UsageError({ message: `the proxy process sent an invalid seal key, so ${command} sent nothing` }),
    }).pipe(Effect.ensuring(Effect.sync(() => secrets.forEach((secret) => secret.fill(0)))))
    const code = yield* Effect.promise(async () => offerCode(offerId, await batchSealedSha256(await Promise.all(sealed.map(sealedSha256)))))
    const offer = yield* unlocked(
      client.call("POST", keyPaths.batch, BatchReply, {
        noNonce: true,
        body: {
          offer_id: offerIdText,
          values: sealed.map((one) => ({ enc: base64Url(one.enc), ciphertext: base64Url(one.ciphertext) })),
          credentials: entries.map(entryBody),
        },
      }),
    )
    if (offer.offer_id !== offerIdText || offer.code !== code) {
      yield* Console.error(
        `${command}: the proxy process gives this batch the code ${e(offer.code)}, but the keys it sealed give ${code}. Do not store it: reject it on the vault page, then run ${command} again.`,
      )
      return 1
    }
    const sentAt = yield* Clock.currentTimeMillis
    const until = clockTime(offer.expires_at)
    yield* say(
      `Sealed ${secrets.length} ${secrets.length === 1 ? "key" : "keys"} for ${entries.length} credentials and sent them.`,
      `Code ${code}. Store them on your phone only if the phone shows the same.`,
      `Waiting for you until ${until}. Ctrl-C stops waiting; the batch still waits.`,
    )
    return yield* waitForBatch(offerIdText, sentAt, until, entries).pipe(
      Effect.onInterrupt(() => say(`Stopped waiting. The batch still waits on the vault page until ${until}.`)),
    )
  })

/** `scro key add-batch` with the env file loaded: its exit code, after it printed why. */
const addBatchLoaded = (entries: ReadonlyArray<BatchEntry>, stdin: boolean) =>
  Effect.gen(function* () {
    const checked = yield* checkBatch(entries, stdin)
    if (checked !== 0) return checked
    const groups = byValue(entries)
    const read = yield* Effect.result(readKeys(groups, stdin))
    if (Result.isFailure(read)) {
      if (read.failure._tag === "Stopped") return read.failure.code
      yield* Console.error(
        read.failure.reason === "no_terminal"
          ? `${command} reads the keys at a terminal. Run it there, or pass --stdin.`
          : `${command} stopped: nothing was sent.`,
      )
      return 1
    }
    const encoder = new TextEncoder()
    const secrets = read.success.map((key, i) => encoder.encode(groups[i]?.[0]?.preset === "fly" ? flyMacaroons(key) : key))
    return yield* sendBatch(entries, secrets).pipe(Effect.ensuring(Effect.sync(() => secrets.forEach((secret) => secret.fill(0)))))
  }).pipe(Effect.catchTag("Stopped", (stopped) => Effect.succeed(stopped.code)))

/** `scro key add-batch FILE`: the file is read first, so a fault in it costs no prompt. */
export const addBatch = (args: ReadonlyArray<string>, input: { readonly file: string; readonly stdin: boolean }) =>
  Effect.gen(function* () {
    const entries = yield* parseBatch(yield* readBatchFile(input.file))
    return yield* withEnvFileLoaded(args, addBatchLoaded(entries, input.stdin), noTokenText.replace("scro key add", command))
  })
