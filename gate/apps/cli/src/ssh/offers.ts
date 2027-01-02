/**
 * `scro ssh key create`, `scro ssh key import` and `scro ssh target`: each
 * proposes something the person stores on the vault page with a passkey.
 */
import { readFile } from "node:fs/promises"
import { Clock, Console, Effect, Result, Schema } from "effect"
import { ScroClient } from "../client"
import { AgentMachine } from "../intake/source"
import { say, whileLocked } from "../keys/add-key"
import { agentIdOf, readEnvFile } from "../keys/env-file"
import { KeyInput } from "../keys/key-input"
import { offerCode, sealedSha256, sealOffer } from "../keys/seal"
import { base64Url, clockTime, fromBase64Url, keyPaths, listed, OfferReply, OfferResult, pollMillis, SealKeyReply, transient } from "../keys/wire"
import { UsageError } from "../operations"
import { envFileOf } from "../run"
import { escapeTerminal as e } from "../terminal"
import { publicKeyLine, publicKeyOf, sshFingerprint } from "./public-key"
import { type SshTargetFile, sshTargetBody } from "./targets"

export const sshKeyTypes = ["p384", "mldsa44-ed25519", "p521", "rsa3072"] as const
export type SshKeyType = (typeof sshKeyTypes)[number]

const paths = { keys: "/v1/ssh-key-offers", targets: "/v1/ssh-target-offers" } as const
const maxPrivateKeyBytes = 16 * 1024
/** How long past its end an offer's result is still worth reading. */
const graceMillis = 30_000
const dismissed = "Nothing was stored: the person dismissed it on the vault page."

const SshOffer = Schema.Struct({
  offer_id: Schema.String,
  state: Schema.Literals(["waiting", "stored", "rejected"]),
  code: Schema.String,
  expires_at: Schema.String,
  review_url: Schema.optionalKey(Schema.String),
  stored: Schema.optionalKey(Schema.String),
  public_key: Schema.optionalKey(Schema.String),
  fingerprint_sha256: Schema.optionalKey(Schema.String),
})

/** Sends an offer, prints its code and waits until the person stored it. `onStored` says what comes next. */
const offerAndWait = (path: string, body: unknown, command: string, onStored: (offer: typeof SshOffer.Type) => Effect.Effect<void>) =>
  Effect.gen(function* () {
    const client = yield* ScroClient
    const offer = yield* whileLocked(command)(client.call("POST", path, SshOffer, { noNonce: true, body }))
    const until = clockTime(offer.expires_at)
    yield* say(
      `Code ${e(offer.code)}. Store it on the vault page only if the page shows the same.`,
      ...(offer.review_url === undefined ? [] : [e(offer.review_url)]),
      `Waiting for you until ${until}. Ctrl-C stops waiting; the offer still waits.`,
    )
    const end = Date.parse(offer.expires_at) + graceMillis
    while (true) {
      yield* Effect.sleep(pollMillis)
      const answer = yield* Effect.result(client.call("POST", `${path}/result`, SshOffer, { noNonce: true, body: { offer_id: offer.offer_id } }))
      if (Result.isSuccess(answer)) {
        if (answer.success.state === "stored") {
          yield* onStored(answer.success)
          return 0
        }
        if (answer.success.state === "rejected") {
          yield* say(dismissed)
          return 1
        }
      } else if (answer.failure.error === "vault_locked") {
        yield* say(`Not stored: the vault locked. Unlock it, then run ${command} again.`)
        return 1
      } else if (answer.failure.status === 404) {
        yield* say(`Not stored: the offer no longer waits. Run ${command} again.`)
        return 1
      } else if (!transient(answer.failure)) return yield* answer.failure
      if ((yield* Clock.currentTimeMillis) > end) {
        yield* say(`Not stored by ${until}. Run ${command} again.`)
        return 1
      }
    }
  }).pipe(Effect.catchTag("Stopped", (stopped) => Effect.succeed(stopped.code)))

/** `scro ssh key create`: the vault makes the key, and no machine ever holds it. */
export const createSshKey = (input: { readonly id: string; readonly type: SshKeyType; readonly label: string | undefined }) =>
  offerAndWait(
    paths.keys,
    { id: input.id, type: input.type, ...(input.label === undefined ? {} : { label: input.label }) },
    `scro ssh key create ${e(input.id)}`,
    (stored) =>
      say(
        `Stored as ${e(stored.stored ?? input.id)}.`,
        ...(stored.public_key === undefined ? [] : [`${e(stored.public_key)} ${e(stored.stored ?? input.id)}`]),
        "Add that public key to ~/.ssh/authorized_keys on each server, then run scro setup ssh once on this machine.",
      ),
  )

/** `scro ssh target put` and `add`: proposes an SSH target. */
export const offerSshTarget = (target: SshTargetFile, command: string) =>
  offerAndWait(paths.targets, sshTargetBody(target), command, (stored) => say(`Stored the SSH target ${e(stored.stored ?? "")}.`))

/** What `scro ssh key import` reads: the file, or stdin. */
const readPrivateKey = (file: string | undefined) =>
  Effect.gen(function* () {
    if (file !== undefined && file !== "-") {
      return yield* Effect.tryPromise({
        try: async () => new Uint8Array(await readFile(file)),
        catch: () => new UsageError({ message: `cannot read ${file}` }),
      })
    }
    const input = yield* KeyInput
    if (input.isTTY) return yield* new UsageError({ message: "scro ssh key import reads the key from --file PATH, or from stdin" })
    return yield* input.all(maxPrivateKeyBytes)
  })

export interface ImportSshKeyInput {
  readonly id: string
  readonly file: string | undefined
  readonly label: string | undefined
  /** The agent ids that may use the key; [] names this machine's. */
  readonly for: ReadonlyArray<string>
  /** The one SSH target whose logins may name no host key. */
  readonly legacyTarget: string | undefined
}

const sendSshKey = (input: ImportSshKeyInput, secret: Uint8Array<ArrayBuffer>) =>
  Effect.gen(function* () {
    const client = yield* ScroClient
    const machine = yield* AgentMachine
    const command = `scro ssh key import ${e(input.id)}`
    if (secret.length > maxPrivateKeyBytes) return yield* new UsageError({ message: "a private key file is at most 16 KiB" })
    const key = publicKeyOf(secret)
    if ("problem" in key) return yield* new UsageError({ message: `${key.problem}. Nothing was sent.` })
    const own = agentIdOf((yield* readEnvFile(yield* envFileOf(machine))) ?? "")
    const unlocked = whileLocked(command)
    const sealKey = yield* unlocked(client.call("GET", keyPaths.sealKey, SealKeyReply, { noNonce: true }))
    const offerId = crypto.getRandomValues(new Uint8Array(16))
    const offerIdText = base64Url(offerId)
    const sealed = yield* Effect.tryPromise({
      try: () =>
        sealOffer({ recipient: fromBase64Url(sealKey.seal_key_mlkem768_x25519 ?? sealKey.seal_key), offerId: offerIdText, preset: "ssh", secret }),
      catch: () => new UsageError({ message: `the proxy process sent an invalid seal key, so ${command} sent nothing` }),
    })
    const code = yield* Effect.promise(async () => offerCode(offerId, await sealedSha256(sealed)))
    const offer = yield* unlocked(
      client.call("POST", keyPaths.offers, OfferReply, {
        noNonce: true,
        body: {
          offer_id: offerIdText,
          preset: "ssh",
          gate: "ssh",
          label: input.label ?? input.id,
          folder: "",
          for: input.for.length > 0 ? input.for : own === undefined ? [] : [own],
          regions: [],
          allow: [],
          drop_deny: [],
          ssh: {
            credential_id: input.id,
            public_key: publicKeyLine(key),
            ...(input.legacyTarget === undefined ? {} : { allow_legacy_unbound: true, pinned_target_id: input.legacyTarget }),
          },
          enc: base64Url(sealed.enc),
          ciphertext: base64Url(sealed.ciphertext),
        },
      }),
    )
    if (offer.offer_id !== offerIdText || offer.code !== code) {
      yield* Console.error(
        `scro: the proxy process gives this key the code ${e(offer.code)}, but the key it sealed gives ${code}. Do not store it: dismiss it on the vault page, then run ${command} again.`,
      )
      return 1
    }
    const until = clockTime(offer.expires_at)
    yield* say(
      `Sealed ${sshFingerprint(key.blob)} (${key.algorithm}) for the vault and sent.`,
      `Code ${code}. Store it on your phone only if the phone shows the same.`,
      `Waiting for you until ${until}. Ctrl-C stops waiting; the key still waits.`,
    )
    const end = Date.parse(offer.expires_at) + graceMillis
    while (true) {
      yield* Effect.sleep(pollMillis)
      const answer = yield* Effect.result(client.call("POST", keyPaths.offerResult, OfferResult, { noNonce: true, body: { offer_id: offerIdText } }))
      if (Result.isSuccess(answer)) {
        if (answer.success.state === "stored") {
          const users = answer.success.agents.map(e)
          yield* say(
            `Stored as ${e(answer.success.credential_id)}${users.length === 0 ? ". No machine uses it yet." : ` for ${listed(users)}.`}`,
            ...(input.file === undefined || input.file === "-" ? [] : [`Once a login with it works, delete ${e(input.file)}: a key left on disk needs no approval.`]),
          )
          return 0
        }
        if (answer.success.state === "rejected") {
          yield* say(dismissed)
          return 1
        }
      } else if (answer.failure.error === "vault_locked" || answer.failure.status === 404) {
        yield* say(`Not stored: ${answer.failure.status === 404 ? "the key no longer waits on the vault page" : "the vault locked"}. Run ${command} again.`)
        return 1
      } else if (!transient(answer.failure)) return yield* answer.failure
      if ((yield* Clock.currentTimeMillis) > end) {
        yield* say(`Not stored by ${until}. Run ${command} again.`)
        return 1
      }
    }
  }).pipe(Effect.catchTag("Stopped", (stopped) => Effect.succeed(stopped.code)))

/** `scro ssh key import`: seals a private key for the vault, and sends only the sealed bytes. */
export const importSshKey = (input: ImportSshKeyInput) =>
  Effect.flatMap(readPrivateKey(input.file), (secret) =>
    sendSshKey(input, secret).pipe(Effect.ensuring(Effect.sync(() => secret.fill(0)))),
  )
