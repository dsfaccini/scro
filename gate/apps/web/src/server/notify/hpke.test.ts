import { assert, describe, it } from "@effect/vitest"
import { importKeyPair, openBase } from "../../../test/hpke-keys"
import { aes128Gcm, aes256Gcm, encapsulate, keySchedule, sealBase, sealBaseFromFixedKey } from "./hpke"

/**
 * RFC 9180 Appendix A.3.1, DHKEM(P-256, HKDF-SHA256), HKDF-SHA256,
 * AES-128-GCM, mode base, sequence number 0
 * (https://www.rfc-editor.org/rfc/rfc9180). The RFC has no P-256 vector
 * with AES-256-GCM, which sealed notices use; the CFRG test vectors, `cfrg`
 * below, have one.
 */
const a31 = {
  info: "4f6465206f6e2061204772656369616e2055726e",
  pkEm: "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4",
  skEm: "4995788ef4b9d6132b249ce59a77281493eb39af373d236a1fe415cb0c2d7beb",
  pkRm: "04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0",
  skRm: "f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2",
  enc: "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4",
  sharedSecret: "c0d26aeab536609a572b07695d933b589dcf363ff9d93c93adea537aeabb8cb8",
  keyScheduleContext:
    "00b88d4e6d91759e65e87c470e8b9141113e9ad5f0c8ceefc1e088c82e6980500798e486f9c9c09c9b5c753ac72d6005de254c607d1b534ed11d493ae1c1d9ac85",
  secret: "2eb7b6bf138f6b5aff857414a058a3f1750054a9ba1f72c2cf0684a6f20b10e1",
  key: "868c066ef58aae6dc589b6cfdd18f97e",
  baseNonce: "4e0bc5018beba4bf004cca59",
  pt: "4265617574792069732074727574682c20747275746820626561757479",
  aad: "436f756e742d30",
  ct: "5ad590bb8baa577f8619db35a36311226a896e7342a6d836d8b7bcd2f20b6c7f9076ac232e3ab2523f39513434",
}

/**
 * DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM, mode base (kem_id 16,
 * kdf_id 1, aead_id 2), the suite sealed notices use: the CFRG HPKE test
 * vectors, `test-vectors.json` in https://github.com/cfrg/draft-irtf-cfrg-hpke
 * at commit 5f503c564da00b0687b3de75f1dfbdfc4079ad31, the entry with mode 0
 * and those ids, and its `encryptions[0]`, sequence number 0.
 */
const cfrg = {
  info: "4f6465206f6e2061204772656369616e2055726e",
  pkEm: "04c06b4f6bebc7bb495cb797ab753f911aff80aefb86fd8b6fcc35525f3ab5f03e0b21bd31a86c6048af3cb2d98e0d3bf01da5cc4c39ff5370d331a4f1f7d5a4e0",
  skEm: "90345e3a1d116c1dd39ae76d95ab858c142223a63e44f8f85318cfa91a84858e",
  pkRm: "04abc7e49a4c6b3566d77d0304addc6ed0e98512ffccf505e6a8e3eb25c685136f853148544876de76c0f2ef99cdc3a05ccf5ded7860c7c021238f9e2073d2356c",
  skRm: "317f915db7bc629c48fe765587897e01e282d3e8445f79f27f65d031a88082b2",
  enc: "04c06b4f6bebc7bb495cb797ab753f911aff80aefb86fd8b6fcc35525f3ab5f03e0b21bd31a86c6048af3cb2d98e0d3bf01da5cc4c39ff5370d331a4f1f7d5a4e0",
  sharedSecret: "48893fecd82f7c3456af6a42d8f56325d21e08c10fa81299986aaff54cde7b49",
  keyScheduleContext:
    "008fc3aeb832490a4b5ab3e42023287db29a1f4bc7c222c0df228727b70a4021127f1ff3fd1aa97af7e5d473e1cb01ba74831133d9659b6c26b03a038a49a84074",
  secret: "520da82c752ee6e0be7aafbad57a62535d266b6333513d3eb94cb497dceaf94e",
  key: "ee16802a936d5f544771131900ee6973d0551de9e852ece2ef34bf0d5f9e1d1d",
  baseNonce: "9bc50980832a7b4b58c40161",
  pt: "4265617574792069732074727574682c20747275746820626561757479",
  aad: "436f756e742d30",
  ct: "58c61a45059d0c5704560e9d88b564a8b63f1364b8d1fcb3c4c6ddc1d291742465e902cd216f8908da49f8f96f",
}

const hex = (text: string) => new Uint8Array(Buffer.from(text, "hex"))
const toHex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex")
const ephemeral = () => importKeyPair(hex(a31.skEm), hex(a31.pkEm))
const recipient = () => importKeyPair(hex(a31.skRm), hex(a31.pkRm))

describe("HPKE, RFC 9180 A.3.1", () => {
  it("KEM: Encap with the vector's ephemeral key gives its enc and shared secret", async () => {
    const { enc, sharedSecret } = await encapsulate(hex(a31.pkRm), await ephemeral())
    assert.deepStrictEqual([toHex(enc), toHex(sharedSecret)], [a31.enc, a31.sharedSecret])
  })

  it("key schedule: its context, secret, key and base nonce", async () => {
    const { context, secret, key, baseNonce } = await keySchedule(aes128Gcm, hex(a31.sharedSecret), hex(a31.info))
    assert.deepStrictEqual(
      [toHex(context), toHex(secret), toHex(key), toHex(baseNonce)],
      [a31.keyScheduleContext, a31.secret, a31.key, a31.baseNonce],
    )
  })

  it("AEAD: SealBase with AES-128-GCM gives sequence number 0's ciphertext, which OpenBase opens", async () => {
    const sealed = await sealBaseFromFixedKey(
      { aead: aes128Gcm, recipient: hex(a31.pkRm), info: hex(a31.info), aad: hex(a31.aad), plaintext: hex(a31.pt) },
      await ephemeral(),
    )
    assert.deepStrictEqual([toHex(sealed.enc), toHex(sealed.ciphertext)], [a31.enc, a31.ct])
    const opened = await openBase({ aead: aes128Gcm, recipient: await recipient(), enc: sealed.enc, info: hex(a31.info), aad: hex(a31.aad), ciphertext: sealed.ciphertext })
    assert.strictEqual(toHex(opened), a31.pt)
  })

  it("the AEAD is a parameter: AES-256-GCM keys with 32 bytes under its own suite id and opens only as AES-256-GCM", async () => {
    const { key, baseNonce } = await keySchedule(aes256Gcm, hex(a31.sharedSecret), hex(a31.info))
    assert.strictEqual(key.length, 32)
    assert.notStrictEqual(toHex(baseNonce), a31.baseNonce)
    const sealed = await sealBase({ aead: aes256Gcm, recipient: hex(a31.pkRm), info: hex(a31.info), aad: hex(a31.aad), plaintext: hex(a31.pt) })
    assert.strictEqual(sealed.ciphertext.length, hex(a31.pt).length + 16)
    const open = async (aead = aes256Gcm, info = hex(a31.info)) =>
      openBase({ aead, recipient: await recipient(), enc: sealed.enc, info, aad: hex(a31.aad), ciphertext: sealed.ciphertext }).then(
        toHex,
        () => "refused",
      )
    assert.deepStrictEqual([await open(), await open(aes128Gcm), await open(aes256Gcm, hex("00"))], [a31.pt, "refused", "refused"])
  })

  it("refuses a recipient key off the curve, or compressed, which WebCrypto would import", async () => {
    const offCurve = hex(a31.pkRm)
    offCurve[64] = (offCurve[64] ?? 0) ^ 1
    const point = hex(a31.pkRm)
    const compressed = new Uint8Array([2 + ((point[64] ?? 0) & 1), ...point.subarray(1, 33)])
    assert.strictEqual((await crypto.subtle.importKey("raw", compressed, { name: "ECDH", namedCurve: "P-256" }, true, [])).type, "public")
    const refused = (recipient: Uint8Array<ArrayBuffer>) =>
      sealBase({ aead: aes256Gcm, recipient, info: hex(a31.info), aad: new Uint8Array(0), plaintext: new Uint8Array(1) }).then(
        () => false,
        () => true,
      )
    assert.deepStrictEqual([await refused(offCurve), await refused(compressed)], [true, true])
  })
})

describe("HPKE, the CFRG test vectors' P-256, HKDF-SHA256, AES-256-GCM base mode", () => {
  const cfrgEphemeral = () => importKeyPair(hex(cfrg.skEm), hex(cfrg.pkEm))

  it("KEM: Encap gives its enc and shared secret", async () => {
    const { enc, sharedSecret } = await encapsulate(hex(cfrg.pkRm), await cfrgEphemeral())
    assert.deepStrictEqual([toHex(enc), toHex(sharedSecret)], [cfrg.enc, cfrg.sharedSecret])
  })

  it("key schedule: its context, secret, 32-byte key and base nonce", async () => {
    const { context, secret, key, baseNonce } = await keySchedule(aes256Gcm, hex(cfrg.sharedSecret), hex(cfrg.info))
    assert.deepStrictEqual(
      [toHex(context), toHex(secret), toHex(key), toHex(baseNonce)],
      [cfrg.keyScheduleContext, cfrg.secret, cfrg.key, cfrg.baseNonce],
    )
  })

  it("AEAD: SealBase gives sequence number 0's ciphertext, which OpenBase opens", async () => {
    const sealed = await sealBaseFromFixedKey(
      { aead: aes256Gcm, recipient: hex(cfrg.pkRm), info: hex(cfrg.info), aad: hex(cfrg.aad), plaintext: hex(cfrg.pt) },
      await cfrgEphemeral(),
    )
    assert.deepStrictEqual([toHex(sealed.enc), toHex(sealed.ciphertext)], [cfrg.enc, cfrg.ct])
    const recipientPair = await importKeyPair(hex(cfrg.skRm), hex(cfrg.pkRm))
    const opened = await openBase({ aead: aes256Gcm, recipient: recipientPair, enc: sealed.enc, info: hex(cfrg.info), aad: hex(cfrg.aad), ciphertext: sealed.ciphertext })
    assert.strictEqual(toHex(opened), cfrg.pt)
  })
})
