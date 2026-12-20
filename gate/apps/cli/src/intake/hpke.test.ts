import { assert, describe, it } from "@effect/vitest"
import { aes128Gcm, aes256Gcm, encapsulate, intakeInfo, keySchedule, sealBase, sealIntake } from "./hpke"
import { deriveKeyPair, hex, importKeyPair, openBase, toHex } from "./hpke-test-keys"

/**
 * RFC 9180 Appendix A.3.1, DHKEM(P-256, HKDF-SHA256), HKDF-SHA256,
 * AES-128-GCM, base mode, sequence number 0
 * (https://www.rfc-editor.org/rfc/rfc9180.txt). The RFC has no vector for
 * the intake's AES-256-GCM; this suite shares its KEM, KDF and key schedule
 * and differs only in the AEAD id and key length.
 */
const a31 = {
  info: "4f6465206f6e2061204772656369616e2055726e",
  ikmE: "4270e54ffd08d79d5928020af4686d8f6b7d35dbe470265f1f5aa22816ce860e",
  pkEm: "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4",
  skEm: "4995788ef4b9d6132b249ce59a77281493eb39af373d236a1fe415cb0c2d7beb",
  ikmR: "668b37171f1072f3cf12ea8a236a45df23fc13b82af3609ad1e354f6ef817550",
  pkRm: "04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0",
  skRm: "f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2",
  enc: "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4",
  sharedSecret: "c0d26aeab536609a572b07695d933b589dcf363ff9d93c93adea537aeabb8cb8",
  key: "868c066ef58aae6dc589b6cfdd18f97e",
  baseNonce: "4e0bc5018beba4bf004cca59",
  pt: "4265617574792069732074727574682c20747275746820626561757479",
  aad: "436f756e742d30",
  ct: "5ad590bb8baa577f8619db35a36311226a896e7342a6d836d8b7bcd2f20b6c7f9076ac232e3ab2523f39513434",
}

describe("HPKE seal", () => {
  it("derives RFC 9180 A.3.1's key pairs from their ikm", async () => {
    const e = await deriveKeyPair(hex(a31.ikmE))
    const r = await deriveKeyPair(hex(a31.ikmR))
    assert.deepStrictEqual([toHex(e.sk), toHex(e.pk), toHex(r.sk), toHex(r.pk)], [a31.skEm, a31.pkEm, a31.skRm, a31.pkRm])
  })

  it("matches RFC 9180 A.3.1 byte for byte: enc, shared secret, key, base nonce and ciphertext", async () => {
    const ephemeral = await importKeyPair(await deriveKeyPair(hex(a31.ikmE)))
    const { enc, sharedSecret } = await encapsulate(hex(a31.pkRm), ephemeral)
    const { key, baseNonce } = await keySchedule(aes128Gcm, sharedSecret, hex(a31.info))
    assert.deepStrictEqual(
      [toHex(enc), toHex(sharedSecret), toHex(key), toHex(baseNonce)],
      [a31.enc, a31.sharedSecret, a31.key, a31.baseNonce],
    )
    const sealed = await sealBase({
      aead: aes128Gcm,
      recipient: hex(a31.pkRm),
      info: hex(a31.info),
      aad: hex(a31.aad),
      plaintext: hex(a31.pt),
      ephemeral: await importKeyPair(await deriveKeyPair(hex(a31.ikmE))),
    })
    assert.deepStrictEqual([toHex(sealed.enc), toHex(sealed.ciphertext)], [a31.enc, a31.ct])
  })

  it("seals an intake with AES-256-GCM to info naming the intake, which opens only for that intake", async () => {
    const recipient = await importKeyPair(await deriveKeyPair(hex(a31.ikmR)))
    const plaintext = new TextEncoder().encode('{"entries":[]}')
    const sealed = await sealIntake({ recipient: hex(a31.pkRm), intakeId: "AAAAAAAAAAAAAAAAAAAAAA", plaintext })
    assert.strictEqual(sealed.enc.length, 65)
    assert.strictEqual(sealed.ciphertext.length, plaintext.length + 16)
    assert.strictEqual(new TextDecoder().decode(intakeInfo("x")), "cram/v1/intake\nx")
    const open = (intakeId: string, aead = aes256Gcm) =>
      openBase({ aead, recipient, enc: sealed.enc, info: intakeInfo(intakeId), aad: new Uint8Array(0), ciphertext: sealed.ciphertext })
    assert.deepStrictEqual(await open("AAAAAAAAAAAAAAAAAAAAAA"), plaintext)
    const refused = await open("AAAAAAAAAAAAAAAAAAAAAB").then(
      () => false,
      () => true,
    )
    assert.isTrue(refused)
  })

  it("refuses a recipient key that is not a P-256 point", async () => {
    const bad = hex(a31.pkRm)
    bad[64] = (bad[64] ?? 0) ^ 1
    const refused = await sealIntake({ recipient: bad, intakeId: "x", plaintext: new Uint8Array(1) }).then(
      () => false,
      () => true,
    )
    assert.isTrue(refused)
  })
})
