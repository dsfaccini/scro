/**
 * The offer's seal against `proxy/docs/testdata/seal_key.json`
 * (`proxy/docs/formats.md`, "Seal key"), byte for byte: the seal key from
 * its ikm, each case's ephemeral key pair, `info`, `enc`, the ciphertext,
 * `sealed_sha256` and the offer code.
 */
import { readFileSync } from "node:fs"
import { assert, describe, it } from "@effect/vitest"
import { Schema } from "effect"
import { aes256Gcm, mlkem768X25519EncLength, sealBase } from "../intake/hpke"
import {
  deriveKeyPair,
  generateMlkem768X25519Recipient,
  importKeyPair,
  importX25519KeyPair,
  openBaseMlkem768X25519,
  toHex,
} from "../intake/hpke-test-keys"
import { batchSealedSha256, batchValueUse, offerCode, offerInfo, sealedSha256, sealOffer } from "./seal"
import { fromBase64Url } from "./wire"

const path = new URL("../../../../../proxy/docs/testdata/seal_key.json", import.meta.url)

const Case = Schema.Struct({
  name: Schema.String,
  offer_id: Schema.optionalKey(Schema.String),
  preset: Schema.optionalKey(Schema.String),
  info: Schema.String,
  ikm_e: Schema.String,
  sk_e: Schema.String,
  pk_e: Schema.String,
  plaintext: Schema.String,
  enc: Schema.String,
  ciphertext: Schema.String,
  sealed_sha256: Schema.String,
  code: Schema.optionalKey(Schema.String),
})

const PqCase = Schema.Struct({
  name: Schema.String,
  offer_id: Schema.optionalKey(Schema.String),
  preset: Schema.optionalKey(Schema.String),
  info: Schema.String,
  ct_pq: Schema.String,
  ss_pq: Schema.String,
  sk_x_e: Schema.String,
  pk_x_e: Schema.String,
  plaintext: Schema.String,
  enc: Schema.String,
  ciphertext: Schema.String,
  sealed_sha256: Schema.String,
  code: Schema.optionalKey(Schema.String),
})

const PqSection = Schema.Struct({
  ikm: Schema.String,
  sk: Schema.String,
  pk: Schema.String,
  cases: Schema.Array(PqCase),
})

const Vectors = Schema.Struct({
  ikm: Schema.String,
  sk: Schema.String,
  pk: Schema.String,
  cases: Schema.Array(Case),
  mlkem768_x25519: PqSection,
  batch: Schema.Struct({
    offer_id: Schema.String,
    value_infos: Schema.Array(Schema.String),
    value_sealed_sha256: Schema.Array(Schema.String),
    sealed_sha256: Schema.String,
    code: Schema.String,
  }),
})

const vectors = Schema.decodeUnknownSync(Vectors)(JSON.parse(readFileSync(path, "utf8")))
const b64u = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64url")
const encoder = new TextEncoder()

describe("the seal key vectors", () => {
  it("derive the seal key from its ikm", async () => {
    const pair = await deriveKeyPair(fromBase64Url(vectors.ikm))
    assert.deepStrictEqual([b64u(pair.sk), b64u(pair.pk)], [vectors.sk, vectors.pk])
  })

  it("has two offers, of which one is aws's", () => {
    assert.deepStrictEqual(
      vectors.cases.flatMap((c) => c.preset ?? []),
      ["typesafe", "aws"],
    )
  })

  for (const c of vectors.cases) {
    it(`seals ${c.name}`, async () => {
      const derived = await deriveKeyPair(fromBase64Url(c.ikm_e))
      assert.deepStrictEqual([b64u(derived.sk), b64u(derived.pk)], [c.sk_e, c.pk_e])
      const ephemeral = await importKeyPair(derived)
      const recipient = fromBase64Url(vectors.pk)
      const plaintext = encoder.encode(c.plaintext)
      const sealed =
        c.offer_id === undefined || c.preset === undefined
          ? await sealBase({ aead: aes256Gcm, recipient, info: encoder.encode(c.info), aad: new Uint8Array(0), plaintext, ephemeral })
          : await sealOffer({ recipient, offerId: c.offer_id, preset: c.preset, secret: plaintext, ephemeral })
      if (c.offer_id !== undefined && c.preset !== undefined) {
        assert.strictEqual(new TextDecoder().decode(offerInfo(c.offer_id, c.preset)), c.info)
      }
      assert.deepStrictEqual([b64u(sealed.enc), b64u(sealed.ciphertext)], [c.enc, c.ciphertext])
      const hash = await sealedSha256(sealed)
      assert.strictEqual(toHex(hash), c.sealed_sha256)
      if (c.offer_id !== undefined) assert.strictEqual(await offerCode(fromBase64Url(c.offer_id), hash), c.code)
    })
  }

  for (const c of vectors.mlkem768_x25519.cases) {
    it(`seals mlkem768_x25519 ${c.name}`, async () => {
      const x25519 = await importX25519KeyPair({ sk: fromBase64Url(c.sk_x_e), pk: fromBase64Url(c.pk_x_e) })
      const recipient = fromBase64Url(vectors.mlkem768_x25519.pk)
      const plaintext = encoder.encode(c.plaintext)
      const offerId = c.offer_id ?? ""
      const preset = c.preset ?? ""
      assert.strictEqual(new TextDecoder().decode(offerInfo(offerId, preset)), c.info)
      const sealed = await sealOffer({
        recipient,
        offerId,
        preset,
        secret: plaintext,
        ephemeralPq: {
          x25519,
          mlkem: { ciphertext: fromBase64Url(c.ct_pq), sharedKey: fromBase64Url(c.ss_pq) },
        },
      })
      assert.strictEqual(sealed.enc.length, mlkem768X25519EncLength)
      assert.deepStrictEqual([b64u(sealed.enc), b64u(sealed.ciphertext)], [c.enc, c.ciphertext])
      const hash = await sealedSha256(sealed)
      assert.strictEqual(toHex(hash), c.sealed_sha256)
      assert.strictEqual(await offerCode(fromBase64Url(offerId), hash), c.code)
    })
  }

  it("round-trips a fresh random MLKEM768-X25519 offer seal", async () => {
    const recipient = await generateMlkem768X25519Recipient()
    const offerId = b64u(crypto.getRandomValues(new Uint8Array(16)))
    const secret = encoder.encode("ts_live_random_pq_roundtrip")
    const sealed = await sealOffer({ recipient: recipient.pk, offerId, preset: "typesafe", secret })
    assert.strictEqual(sealed.enc.length, mlkem768X25519EncLength)
    const opened = await openBaseMlkem768X25519({
      aead: aes256Gcm,
      recipient,
      enc: sealed.enc,
      info: offerInfo(offerId, "typesafe"),
      aad: new Uint8Array(0),
      ciphertext: sealed.ciphertext,
    })
    assert.strictEqual(new TextDecoder().decode(opened), "ts_live_random_pq_roundtrip")
  })

  it("refuses an invalid MLKEM768-X25519 recipient key", async () => {
    const recipient = await generateMlkem768X25519Recipient()
    const zeroX = new Uint8Array(recipient.pk)
    zeroX.fill(0, 1184)
    const offerId = b64u(crypto.getRandomValues(new Uint8Array(16)))
    let failed = false
    try {
      await sealOffer({ recipient: zeroX, offerId, preset: "typesafe", secret: encoder.encode("x") })
    } catch {
      failed = true
    }
    assert.isTrue(failed)
  })
})

describe("a batch's values and code", () => {
  it("reproduce seal_key.json's batch: each value's info by its place, and a code over every value", async () => {
    const { batch } = vectors
    assert.deepStrictEqual(batch.value_infos.map((_, i) => new TextDecoder().decode(offerInfo(batch.offer_id, batchValueUse(i)))), [...batch.value_infos])
    const sealed = await batchSealedSha256(batch.value_sealed_sha256.map((hex) => new Uint8Array(Buffer.from(hex, "hex"))))
    assert.strictEqual(toHex(sealed), batch.sealed_sha256)
    assert.strictEqual(await offerCode(fromBase64Url(batch.offer_id), sealed), batch.code)
  })
})
