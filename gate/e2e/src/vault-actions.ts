/**
 * The vault page's own actions on the proxy process's vault listener, played
 * with the testkit's passkey and the page's own modules,
 * `proxy/internal/admin/assets/vault.js` (the WebCrypto key pair, the HPKE
 * open, the plaintext checks and `putManyAction`) and `dotenv.js` (the AWS
 * key pair's join, the regions its profile's setting entry prefills, the
 * fill of a preset's host templates, and a credential's placeholder): signed
 * changes, the vault lock and unlock, a credential stored from the credential
 * form, and the intake from its open to its seal. Which entries to seal is
 * the caller's choice, where the page has its review.
 */
import { createHash, createHmac } from "node:crypto"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { Schema } from "effect"
import { expect } from "vitest"
import * as dotenv from "../../../proxy/internal/admin/assets/dotenv.js"
import * as page from "../../../proxy/internal/admin/assets/vault.js"
import type { AuthenticationResponseJSON } from "../../apps/web/src/lib/webauthn-json"
import { RequestFailed } from "./approver"
import { waitFor } from "./processes"
import type { Stack } from "./stack"

const Issued = Schema.Struct({ nonce: Schema.String, challenge: Schema.String })
export const Ok = Schema.Struct({ ok: Schema.Literal(true) })
const Opened = Schema.Struct({ intake_id: Schema.String, code: Schema.String, expires_at: Schema.String })
const IntakeState = Schema.Literals(["open", "uploaded", "sealed"])
export const IntakeRecord = Schema.Struct({
  state: IntakeState,
  agent_id: Schema.NullOr(Schema.String),
  agent_addr: Schema.NullOr(Schema.String),
  enc: Schema.NullOr(Schema.String),
  ciphertext: Schema.NullOr(Schema.String),
})
export type IntakeRecord = typeof IntakeRecord.Type
const Rules = Schema.Struct({
  allow: Schema.Array(Schema.Unknown),
  deny: Schema.Array(Schema.Unknown),
  inject: Schema.Array(Schema.Unknown),
})
type Rules = typeof Rules.Type
const Rule = Schema.Struct({ host: Schema.String, methods: Schema.Array(Schema.String), path: Schema.String })
const Injection = Schema.Struct({ host: Schema.String, scheme: Schema.String, name: Schema.optionalKey(Schema.String) })
const Presets = Schema.Struct({
  presets: Schema.Array(
    Schema.Struct({
      name: Schema.String,
      gate: Schema.String,
      allow: Schema.Array(Rule),
      deny: Schema.Array(Rule),
      inject: Schema.Array(Injection),
      setup: Schema.Array(Schema.String),
      host_params: Schema.Record(Schema.String, Schema.String),
      env: Schema.Array(Schema.String),
      placeholder: Schema.String,
    }),
  ),
})
export type Preset = (typeof Presets.Type)["presets"][number]
export const Credentials = Schema.Struct({
  credentials: Schema.Array(
    Schema.Struct({ id: Schema.String, gate: Schema.String, allow: Schema.Array(Rule), inject: Schema.Array(Injection), env: Schema.Array(Schema.String) }),
  ),
})
const WrappedVaultKeys = Schema.Struct({
  wrapped_vault_keys: Schema.Array(
    Schema.Struct({
      credential_id: Schema.String,
      prf_salt: Schema.optional(Schema.String),
      unwrap_key: Schema.optional(Schema.String),
      wrapped_vault_key: Schema.String,
    }),
  ),
})
/** The testkit state file's passkey: its id and the PRF secret softpasskey evaluates the PRF with. */
const TestkitPasskey = Schema.Struct({ passkey: Schema.Struct({ id: Schema.String, prf_secret: Schema.String }) })
const OpenedEntry = Schema.Struct({ index: Schema.Int, source: Schema.String, name: Schema.String, value: Schema.Uint8Array })
const PutMany = Schema.Struct({ action: Schema.Unknown, ciphertexts: Schema.Array(Schema.String) })
const Bytes = Schema.Uint8Array
const Status = Schema.Struct({ seal_key: Schema.optionalKey(Schema.String) })
const Tokens = Schema.Struct({ tokens: Schema.Array(Schema.Struct({ id: Schema.String, agent_id: Schema.String })) })
const Added = Schema.Struct({ id: Schema.String, tokens: Schema.Array(Schema.Struct({ id: Schema.String, agent_id: Schema.String })) })

/** The assertion in the shape the proxy process's `POST /v1/actions` takes (`proxy/docs/formats.md`, "Passkey responses"). */
const proxyAssertion = (a: AuthenticationResponseJSON) => ({
  credential_id: a.rawId,
  client_data_json: a.response.clientDataJSON,
  authenticator_data: a.response.authenticatorData,
  signature: a.response.signature,
})

type PageKeys = Awaited<ReturnType<typeof page.intakeKeyPair>>

export interface PageIntake {
  readonly id: string
  readonly code: string
  readonly keys: PageKeys
}

/**
 * One credential the person keeps: its rules and gate, its placeholder
 * names, and each entry it seals with the name its value answers to. Its
 * secret is the first entry's value, or for a key pair the entries joined
 * as the page joins an AWS key pair.
 */
export interface Kept {
  readonly id: string
  readonly rules: Rules
  readonly gate?: string
  readonly env: ReadonlyArray<string>
  readonly entries: ReadonlyArray<{ readonly name: string; readonly envName: string }>
  readonly keyPair?: boolean
}

export class VaultActions {
  constructor(private readonly stack: Stack) {}

  /**
   * One vault listener call, as the vault page makes it. A list read the
   * proxy process refuses for want of a read cookie gets one `vault.read`
   * tap first, as the page asks for.
   */
  async call<T>(method: string, path: string, schema: Schema.Decoder<T>, body?: unknown): Promise<T> {
    let response = await this.stack.browser.vault.call(method, path, body)
    let text = await response.text()
    if (response.status === 401 && text.includes('"read_tap_needed"')) {
      await this.act({ kind: "vault.read" }, Ok)
      response = await this.stack.browser.vault.call(method, path, body)
      text = await response.text()
    }
    if (!response.ok) throw new RequestFailed(response.status, text, path)
    return Schema.decodeUnknownSync(Schema.fromJsonString(schema))(text)
  }

  /** One signed change: the challenge the page checks itself, one tap of the testkit's passkey, the action. */
  async act<T>(action: unknown, schema: Schema.Decoder<T>, extra: Readonly<Record<string, unknown>> = {}): Promise<T> {
    const issued = await this.call("POST", "/v1/challenges", Issued, { action })
    const challenge = page.b64u(await page.challenge(page.canonicalBytes(action), page.fromB64u(issued.nonce)))
    expect(issued.challenge).toBe(challenge)
    const assertion = await this.stack.browser.vault.tap(this.stack.phone, challenge)
    return this.call("POST", "/v1/actions", schema, { action, nonce: issued.nonce, assertion: proxyAssertion(assertion), ...extra })
  }

  /**
   * The vault key, as the page reads it with the tap that evaluates the
   * passkey's PRF: softpasskey's PRF over the wrapped vault key's PRF salt,
   * HMAC-SHA256(PRF secret, SHA-256("WebAuthn PRF" ‖ 0x00 ‖ salt)), then the
   * page's own KEK and unwrap. The caller zeroes it.
   */
  async readVaultKey(): Promise<Uint8Array> {
    const { passkey } = Schema.decodeUnknownSync(Schema.fromJsonString(TestkitPasskey))(
      readFileSync(join(this.stack.dir, "testkit", "state.json"), "utf8"),
    )
    const { wrapped_vault_keys: wrapped } = await this.call("GET", "/v1/wrapped-vault-keys", WrappedVaultKeys)
    const own = wrapped.find((w) => w.credential_id === passkey.id)
    if (own?.prf_salt === undefined) throw new Error("the testkit's passkey wraps no vault key")
    const input = createHash("sha256").update("WebAuthn PRF\0").update(Buffer.from(own.prf_salt, "base64url")).digest()
    const prf = createHmac("sha256", Buffer.from(passkey.prf_secret, "base64url")).update(input).digest()
    const kek = Schema.decodeUnknownSync(Bytes)(await page.deriveKEK(prf))
    prf.fill(0)
    try {
      return Schema.decodeUnknownSync(Bytes)(await page.unwrapVaultKey(kek, page.fromB64u(own.wrapped_vault_key)))
    } finally {
      kek.fill(0)
    }
  }

  lockVault() {
    return this.act({ kind: "vault.lock" }, Ok)
  }

  async unlockVault() {
    const vaultKey = await this.readVaultKey()
    try {
      await this.act({ kind: "vault.unlock", duration_s: 3600 }, Ok, { vault_key: page.b64u(vaultKey) })
    } finally {
      vaultKey.fill(0)
    }
  }

  /**
   * "Edit secret" under the credential's pencil, the vault page's way to rotate a
   * secret: read the vault key (tap 1), seal `secret` again, then
   * `credential.put` over the stored id with the same rules and `replaces`,
   * which keeps the id and its display label (C149) (tap 2). Each
   * seal draws a fresh nonce, so the credential stamp changes even for the
   * same secret. The caller zeroes `secret`.
   */
  async replace(k: Omit<Kept, "entries" | "keyPair">, secret: Uint8Array) {
    const vaultKey = await this.readVaultKey()
    let ciphertext: Uint8Array
    try {
      ciphertext = Schema.decodeUnknownSync(Bytes)(await page.sealCredential(vaultKey, k.id, secret))
    } finally {
      vaultKey.fill(0)
    }
    const action = {
      kind: "credential.put",
      id: k.id,
      ciphertext_sha256: await page.sha256Hex(ciphertext),
      ...k.rules,
      gate: k.gate ?? "",
      group: "",
      env: k.env,
      replaces: true,
    }
    await this.act(action, Ok, { ciphertext: page.b64u(ciphertext) })
  }

  /** "Import from a machine": a one-time key pair from WebCrypto, then `intake.open` with one tap. */
  async openIntake(): Promise<PageIntake> {
    const keys = await page.intakeKeyPair()
    const opened = await this.act({ kind: "intake.open", public_key: page.b64u(keys.publicKey) }, Opened)
    return { id: opened.intake_id, code: opened.code, keys }
  }

  cancelIntake(intake: PageIntake) {
    return this.act({ kind: "intake.cancel", intake_id: intake.id }, Ok)
  }

  /** `GET /v1/intakes/{intake_id}`'s status: 404 once the intake is closed. */
  async intakeStatus(intake: PageIntake): Promise<number> {
    return (await this.stack.browser.vault.call("GET", `/v1/intakes/${intake.id}`)).status
  }

  /** Polls the intake as the page does until the upload arrives. */
  waitForUpload(intake: PageIntake): Promise<IntakeRecord> {
    return waitFor("the upload", 30_000, async () => {
      const record = await this.call("GET", `/v1/intakes/${intake.id}`, IntakeRecord)
      return record.state === "uploaded" ? record : undefined
    })
  }

  /** The upload opened with the page's private key and through the page's plaintext checks. The caller zeroes the values. */
  async openUpload(intake: PageIntake, record: IntakeRecord) {
    if (record.enc === null || record.ciphertext === null) throw new Error("the intake holds no upload")
    const plaintext = Schema.decodeUnknownSync(Bytes)(
      await page.openIntake({
        ...intake.keys,
        intakeId: intake.id,
        enc: page.fromB64u(record.enc),
        ciphertext: page.fromB64u(record.ciphertext),
      }),
    )
    try {
      return Schema.decodeUnknownSync(Schema.Array(OpenedEntry))(page.parseIntakePlaintext(plaintext))
    } finally {
      plaintext.fill(0)
    }
  }

  /** What the review shows of an upload: each entry's index, source and name, never its value. */
  async reviewUpload(intake: PageIntake, record: IntakeRecord) {
    const entries = await this.openUpload(intake, record)
    for (const e of entries) e.value.fill(0)
    return entries.map((e) => [e.index, e.source, e.name])
  }

  /** The regions the review prefills for a profile's key pair, from its setting entry `[name] region`. */
  async prefilledRegions(intake: PageIntake, record: IntakeRecord, aws: Preset, profile: string) {
    const entries = await this.openUpload(intake, record)
    try {
      return dotenv.profileRegions(aws, entries).get(profile) ?? []
    } finally {
      for (const e of entries) e.value.fill(0)
    }
  }

  /** The preset aws's host templates, filled as the vault page fills them for `regions`. */
  fillPreset(aws: Preset, regions: ReadonlyArray<string>): Rules {
    return dotenv.fillPreset(aws, { r: regions })
  }

  /** The preset cloudflare-r2's host templates, filled as the vault page fills them for `account`. */
  fillAccount(r2: Preset, account: string): Rules {
    return dotenv.fillPreset(r2, { [dotenv.ACCOUNT]: [account] })
  }

  /** The preset gcp's host templates, filled as the vault page fills them for the picked `locations`. */
  fillLocations(gcp: Preset, locations: ReadonlyArray<string>): Rules {
    return dotenv.fillPreset(gcp, { [dotenv.LOCATION]: locations })
  }

  async presets(): Promise<ReadonlyArray<Preset>> {
    return (await this.call("GET", "/v1/presets", Presets)).presets
  }

  async preset(name: string): Promise<Preset> {
    const found = (await this.presets()).find((p) => p.name === name)
    if (found === undefined) throw new Error(`no preset ${name}`)
    return found
  }

  /**
   * The credential form's store of a new credential of `preset`: a fresh
   * id, the placeholder the page gives it, the secret sealed to the seal
   * key, and one tap of a credential.add that adds it to the tokens of
   * `agents`. The caller zeroes `secret`.
   */
  async add(preset: Preset, rules: Rules, secret: Uint8Array, agents: ReadonlyArray<string>, env: ReadonlyArray<string> = preset.env) {
    const id = page.assignCredentialId(preset.name, () => false)
    const placeholder = dotenv.credentialPlaceholder(dotenv.presetPart(await this.presets(), rules.allow), id)
    const { seal_key: sealKey } = await this.call("GET", "/v1/status", Status)
    if (sealKey === undefined) throw new Error("the vault serves no seal key: it is locked")
    const sealed = await page.sealForAdd(page.fromB64u(sealKey), id, secret)
    const tokens = (await this.call("GET", "/v1/tokens", Tokens)).tokens.filter((t) => agents.includes(t.agent_id)).map((t) => t.id).sort()
    const action = {
      kind: "credential.add",
      id,
      sealed_sha256: await page.sealedSha256(sealed.enc, sealed.ciphertext),
      ...rules,
      gate: preset.gate,
      group: "",
      env,
      placeholder,
      ...(tokens.length === 0 ? {} : { tokens }),
    }
    const added = await this.act(action, Added, { sealed: { enc: page.b64u(sealed.enc), ciphertext: page.b64u(sealed.ciphertext) } })
    return { ...added, placeholder }
  }

  async presetRules(name: string): Promise<Rules> {
    const p = await this.preset(name)
    expect(p.gate).toBe("")
    return { allow: p.allow, deny: p.deny, inject: p.inject }
  }

  /**
   * The seal: read the vault key (tap 1), open the upload again, seal each
   * kept credential's value, then `credential.put_many` with the `intake`
   * member naming each sealed entry (tap 2).
   */
  async seal(intake: PageIntake, record: IntakeRecord, kept: ReadonlyArray<Kept>) {
    const vaultKey = await this.readVaultKey()
    const items: Array<unknown> = []
    const sealed: Array<{ readonly credential_id: string; readonly index: number; readonly env_name: string }> = []
    let entries: ReadonlyArray<typeof OpenedEntry.Type> = []
    try {
      entries = await this.openUpload(intake, record)
      const named = (name: string) => {
        const entry = entries.find((e) => e.name === name)
        if (entry === undefined) throw new Error(`the upload holds no ${name}`)
        return entry
      }
      for (const k of kept) {
        const pair = k.keyPair === true ? dotenv.pairAws(k.entries.map((e) => named(e.name))).pairs[0] : undefined
        if (k.keyPair === true && pair === undefined) throw new Error(`the upload holds no key pair for ${k.id}`)
        const secret = pair === undefined ? named(k.entries[0]?.name ?? "").value : pair.value
        items.push({
          id: k.id,
          ciphertext: await page.sealCredential(vaultKey, k.id, secret),
          ...k.rules,
          gate: k.gate ?? "",
          group: "",
          env: k.env,
          replaces: false,
        })
        if (pair !== undefined) secret.fill(0)
        for (const e of k.entries) sealed.push({ credential_id: k.id, index: named(e.name).index, env_name: e.envName })
      }
    } finally {
      vaultKey.fill(0)
      for (const e of entries) e.value.fill(0)
    }
    const { action, ciphertexts } = Schema.decodeUnknownSync(PutMany)(
      await page.putManyAction(items, { id: intake.id, entries: sealed }),
    )
    await this.act(action, Ok, { ciphertexts })
  }
}
