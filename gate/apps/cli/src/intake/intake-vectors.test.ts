/**
 * The seal against `proxy/docs/testdata/intake.json` (`proxy/docs/intake.md`
 * §2, C23), byte for byte: every key pair from its ikm, every key schedule
 * intermediate, `enc` and the ciphertext; the refusals refused; the
 * plaintext checks against the vectors' plaintexts.
 */
import { readFileSync } from "node:fs"
import { assert, describe, it } from "@effect/vitest"
import { Schema } from "effect"
import { aes256Gcm, encapsulate, intakeInfo, keySchedule, sealBase } from "./hpke"
import { deriveKeyPair, importKeyPair, openBase } from "./hpke-test-keys"
import { encodePlaintext, entriesThatFit, entryProblem, intakeBounds } from "./wire"

const path = new URL("../../../../../proxy/docs/testdata/intake.json", import.meta.url)

const KeyPairs = {
  ikm_r: Schema.String,
  sk_r: Schema.String,
  pk_r: Schema.String,
}

const Sealed = Schema.Struct({
  ...KeyPairs,
  name: Schema.String,
  info: Schema.String,
  aad: Schema.String,
  ikm_e: Schema.String,
  sk_e: Schema.String,
  pk_e: Schema.String,
  enc: Schema.String,
  dh: Schema.String,
  shared_secret: Schema.String,
  key_schedule_context: Schema.String,
  secret: Schema.String,
  key: Schema.String,
  base_nonce: Schema.String,
  plaintext: Schema.String,
  ciphertext: Schema.String,
})

const Case = Schema.Struct({ ...Sealed.fields, intake_id: Schema.String })

const Refusal = Schema.Struct({
  ...KeyPairs,
  name: Schema.String,
  refused_by: Schema.Literals(["hpke", "plaintext"]),
  reason: Schema.String,
  intake_id: Schema.String,
  info: Schema.String,
  enc: Schema.String,
  ciphertext: Schema.String,
  plaintext: Schema.optionalKey(Schema.String),
})

const Vectors = Schema.Struct({
  suite: Schema.Struct({ kem_id: Schema.Literal(16), kdf_id: Schema.Literal(1), aead_id: Schema.Literal(2) }),
  rfc9180: Sealed,
  cases: Schema.Array(Case),
  refusals: Schema.Array(Refusal),
})

const vectors = Schema.decodeUnknownSync(Schema.fromJsonString(Vectors))(readFileSync(path, "utf8"))

const b64 = (text: string): Uint8Array<ArrayBuffer> => new Uint8Array(Buffer.from(text, "base64url"))
const out = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64url")
const utf8 = (text: string) => new TextEncoder().encode(text)

const Plaintext = Schema.Struct({
  entries: Schema.Array(Schema.Struct({ index: Schema.Int, source: Schema.String, name: Schema.String, value: Schema.String })),
})
const parsePlaintext = (text: string) => Schema.decodeUnknownSync(Schema.fromJsonString(Plaintext))(text)

/** Every output the CLI computes for a vector, from its ikm. */
const reproduce = async (v: typeof Sealed.Type) => {
  const e = await deriveKeyPair(b64(v.ikm_e))
  const r = await deriveKeyPair(b64(v.ikm_r))
  const ephemeral = await importKeyPair(e)
  const recipient = await importKeyPair(r)
  const dh = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "ECDH", public: recipient.publicKey }, ephemeral.privateKey, 256),
  )
  const { enc, sharedSecret } = await encapsulate(r.pk, ephemeral)
  const schedule = await keySchedule(aes256Gcm, sharedSecret, utf8(v.info))
  const sealed = await sealBase({
    aead: aes256Gcm,
    recipient: r.pk,
    info: utf8(v.info),
    aad: utf8(v.aad),
    plaintext: utf8(v.plaintext),
    ephemeral: await importKeyPair(e),
  })
  return {
    sk_e: out(e.sk),
    pk_e: out(e.pk),
    sk_r: out(r.sk),
    pk_r: out(r.pk),
    enc: out(enc),
    dh: out(dh),
    shared_secret: out(sharedSecret),
    key_schedule_context: out(schedule.context),
    secret: out(schedule.secret),
    key: out(schedule.key),
    base_nonce: out(schedule.baseNonce),
    sealed_enc: out(sealed.enc),
    ciphertext: out(sealed.ciphertext),
  }
}

const expected = (v: typeof Sealed.Type) => ({
  sk_e: v.sk_e,
  pk_e: v.pk_e,
  sk_r: v.sk_r,
  pk_r: v.pk_r,
  enc: v.enc,
  dh: v.dh,
  shared_secret: v.shared_secret,
  key_schedule_context: v.key_schedule_context,
  secret: v.secret,
  key: v.key,
  base_nonce: v.base_nonce,
  sealed_enc: v.enc,
  ciphertext: v.ciphertext,
})

describe("the seal against intake.json", () => {
  it("reproduces RFC 9180's vector for the intake suite", async () => {
    assert.deepStrictEqual(await reproduce(vectors.rfc9180), expected(vectors.rfc9180))
  })

  it("has every case", () => {
    assert.strictEqual(vectors.cases.length, 11)
    assert.strictEqual(vectors.refusals.length, 19)
  })

  for (const c of vectors.cases) {
    it(`reproduces case "${c.name}" byte for byte, and its plaintext as the CLI encodes it`, async () => {
      assert.strictEqual(c.info, new TextDecoder().decode(intakeInfo(c.intake_id)))
      assert.strictEqual(c.aad, "")
      assert.deepStrictEqual(await reproduce(c), expected(c))
      const entries = parsePlaintext(c.plaintext).entries
      assert.deepStrictEqual(
        entries.map((e) => entryProblem(e)),
        entries.map(() => undefined),
      )
      assert.strictEqual(entriesThatFit(entries), entries.length)
      assert.strictEqual(new TextDecoder().decode(encodePlaintext(entries)), c.plaintext)
    })
  }

  for (const r of vectors.refusals) {
    it(`refuses "${r.name}" (${r.refused_by}: ${r.reason})`, async () => {
      const recipient = await importKeyPair(await deriveKeyPair(b64(r.ikm_r)))
      const opened = await openBase({
        aead: aes256Gcm,
        recipient,
        enc: b64(r.enc),
        info: utf8(r.info),
        aad: new Uint8Array(0),
        ciphertext: b64(r.ciphertext),
      }).then(
        (bytes) => new TextDecoder().decode(bytes),
        () => undefined,
      )
      if (r.refused_by === "hpke") {
        assert.isUndefined(opened)
        return
      }
      assert.strictEqual(opened, r.plaintext)
      const parsed = Schema.decodeUnknownOption(Schema.fromJsonString(Plaintext))(opened)
      if (parsed._tag === "None") return
      const entries = parsed.value.entries
      const indexes = entries.every((e, i) => e.index === i)
      const refusedByCli =
        entries.length === 0 ||
        entries.length > intakeBounds.entries ||
        entries.some((e) => entryProblem(e) !== undefined) ||
        entriesThatFit(entries) < entries.length ||
        !indexes ||
        encodePlaintext(entries).length !== utf8(opened ?? "").length ||
        new TextDecoder().decode(encodePlaintext(entries)) !== opened
      assert.isTrue(refusedByCli, "the CLI never builds this plaintext")
    })
  }
})
