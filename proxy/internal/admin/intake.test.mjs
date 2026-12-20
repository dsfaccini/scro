// Checks the vault page's intake crypto and plaintext checks in vault.js
// against docs/testdata/intake.json, and the canonical forms
// internal/admin TestIntakeCanonicalForms pins. Run with `make test-js`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as v from "./assets/vault.js";

const vectors = JSON.parse(readFileSync(new URL("../../docs/testdata/intake.json", import.meta.url), "utf8"));
const d = v.fromB64u;
const utf8 = new TextEncoder();

// recipient imports a vector's recipient key pair as WebCrypto keys; the
// page makes its own with intakeKeyPair.
async function recipient(c) {
  const pk = d(c.pk_r);
  const jwk = { kty: "EC", crv: "P-256", d: c.sk_r, x: v.b64u(pk.subarray(1, 33)), y: v.b64u(pk.subarray(33)) };
  const privateKey = await crypto.subtle.importKey("jwk", jwk, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  return { privateKey, publicKey: pk };
}

test("the suite is the intake's", () => {
  assert.deepEqual([vectors.suite.mode, vectors.suite.kem_id, vectors.suite.kdf_id, vectors.suite.aead_id], [0, 0x10, 1, 2]);
});

// Every key schedule intermediate, so a mismatch shows the step it starts at.
async function checkSchedule(c) {
  const ks = await v.hpkeKeySchedule(d(c.dh), d(c.enc), d(c.pk_r), utf8.encode(c.info));
  for (const [name, got] of Object.entries({
    shared_secret: ks.sharedSecret, key_schedule_context: ks.keyScheduleContext, secret: ks.secret, key: ks.key, base_nonce: ks.baseNonce,
  })) {
    assert.equal(v.b64u(got), c[name], `${c.name}: ${name}`);
  }
}

test("RFC 9180's vector for the suite opens", async () => {
  const c = vectors.rfc9180;
  await checkSchedule(c);
  const pt = await v.hpkeOpen({ ...(await recipient(c)), info: utf8.encode(c.info), aad: utf8.encode(c.aad), enc: d(c.enc), ciphertext: d(c.ciphertext) });
  assert.equal(new TextDecoder().decode(pt), c.plaintext);
});

test("every case opens and passes the plaintext checks", async () => {
  assert.ok(vectors.cases.length >= 11);
  for (const c of vectors.cases) {
    await checkSchedule(c);
    const pt = await v.openIntake({ ...(await recipient(c)), intakeId: c.intake_id, enc: d(c.enc), ciphertext: d(c.ciphertext) });
    assert.equal(new TextDecoder().decode(pt), c.plaintext, c.name);
    const entries = v.parseIntakePlaintext(pt);
    const want = JSON.parse(c.plaintext).entries;
    assert.equal(entries.length, want.length, c.name);
    entries.forEach((e, i) => {
      assert.deepEqual([e.index, e.source, e.name], [want[i].index, want[i].source, want[i].name], c.name);
      assert.deepEqual(e.value, utf8.encode(want[i].value), c.name);
    });
  }
});

test("every refusal is refused, by HPKE or by the plaintext checks", async () => {
  assert.ok(vectors.refusals.length >= 19);
  for (const r of vectors.refusals) {
    const keys = await recipient(r);
    const opened = v.openIntake({ ...keys, intakeId: r.intake_id, enc: d(r.enc), ciphertext: d(r.ciphertext) });
    if (r.refused_by === "hpke") {
      await assert.rejects(opened, r.name);
      continue;
    }
    assert.equal(r.refused_by, "plaintext", r.name);
    const pt = await opened;
    assert.equal(new TextDecoder().decode(pt), r.plaintext, r.name);
    assert.throws(() => v.parseIntakePlaintext(pt), v.IntakeRefusal, r.name);
  }
});

test("the info binds the intake id", async () => {
  const c = vectors.cases[0];
  const keys = await recipient(c);
  await assert.rejects(v.openIntake({ ...keys, intakeId: `${c.intake_id}x`, enc: d(c.enc), ciphertext: d(c.ciphertext) }));
  await assert.rejects(v.openIntake({ ...keys, intakeId: c.intake_id, enc: d(c.enc).subarray(0, 64), ciphertext: d(c.ciphertext) }));
});

test("a page key pair opens what is sealed to it", async () => {
  const page = await v.intakeKeyPair();
  assert.equal(page.publicKey.length, 65);
  assert.equal(page.publicKey[0], 4);
  assert.equal(page.privateKey.extractable, false);
  await assert.rejects(crypto.subtle.exportKey("jwk", page.privateKey));
});

const reason = (code) => (err) => err instanceof v.IntakeRefusal && err.code === code;

// The strict JSON edges ParsePlaintext refuses (internal/intake plaintext_test.go).
test("the plaintext checks refuse what ParsePlaintext refuses", () => {
  const parse = (s) => v.parseIntakePlaintext(typeof s === "string" ? utf8.encode(s) : s);
  for (const [name, input] of Object.entries({
    "case-folded member": '{"entries":[{"Index":0,"source":"s","name":"n","value":"v"}]}',
    "null value": '{"entries":[{"index":0,"source":"s","name":"n","value":null}]}',
    "string index": '{"entries":[{"index":"0","source":"s","name":"n","value":"v"}]}',
    "fractional index": '{"entries":[{"index":0.0,"source":"s","name":"n","value":"v"}]}',
    "exponent index": '{"entries":[{"index":0e0,"source":"s","name":"n","value":"v"}]}',
    "negative zero": '{"entries":[{"index":-0,"source":"s","name":"n","value":"v"}]}',
    "leading zero": '{"entries":[{"index":00,"source":"s","name":"n","value":"v"}]}',
    "index past 2^53": '{"entries":[{"index":9007199254740992,"source":"s","name":"n","value":"v"}]}',
    "unknown top-level": '{"entries":[{"index":0,"source":"s","name":"n","value":"v"}],"x":1}',
    "unknown entry member": '{"entries":[{"index":0,"source":"s","name":"n","value":"v","x":1}]}',
    "missing member": '{"entries":[{"index":0,"source":"s","name":"n"}]}',
    "duplicate key": '{"entries":[{"index":0,"source":"s","name":"n","name":"m","value":"v"}]}',
    "trailing data": '{"entries":[{"index":0,"source":"s","name":"n","value":"v"}]} {}',
    "top-level array": '[{"index":0,"source":"s","name":"n","value":"v"}]',
    "invalid UTF-8": Uint8Array.from([...utf8.encode('{"entries":[{"index":0,"source":"s","name":"n","value":"'), 0xff, ...utf8.encode('"}]}')]),
    "overlong UTF-8": Uint8Array.from([...utf8.encode('{"entries":[{"index":0,"source":"s","name":"n","value":"'), 0xc0, 0xaf, ...utf8.encode('"}]}')]),
    "UTF-8 surrogate": Uint8Array.from([...utf8.encode('{"entries":[{"index":0,"source":"s","name":"n","value":"'), 0xed, 0xa0, 0x80, ...utf8.encode('"}]}')]),
    "a BOM": `﻿{"entries":[{"index":0,"source":"s","name":"n","value":"v"}]}`,
    "lone surrogate": '{"entries":[{"index":0,"source":"s","name":"n","value":"\\ud800"}]}',
    "lone low surrogate": '{"entries":[{"index":0,"source":"s","name":"n","value":"\\udc00"}]}',
    "entries not an array": '{"entries":{}}',
    "an entry null": '{"entries":[null]}',
    "a raw newline": '{"entries":[{"index":0,"source":"s","name":"n","value":"a\nb"}]}',
    "an unknown escape": '{"entries":[{"index":0,"source":"s","name":"n","value":"\\x"}]}',
    "too deep": `{"entries":${"[".repeat(40)}${"]".repeat(40)}}`,
  })) {
    assert.throws(() => parse(input), reason("not_strict_json"), name);
  }
  for (const [name, input, code] of [
    ["DEL in source", '{"entries":[{"index":0,"source":"s\\u007f","name":"n","value":"v"}]}', "control_character"],
    ["tab in source", '{"entries":[{"index":0,"source":"s\\t","name":"n","value":"v"}]}', "control_character"],
    ["U+001F in name", '{"entries":[{"index":0,"source":"s","name":"n\\u001f","value":"v"}]}', "control_character"],
    ["NUL in name", '{"entries":[{"index":0,"source":"s","name":"\\u0000","value":"v"}]}', "control_character"],
    ["NUL in value", '{"entries":[{"index":0,"source":"s","name":"n","value":"\\u0000"}]}', "control_character"],
    ["empty source", '{"entries":[{"index":0,"source":"","name":"n","value":"v"}]}', "empty_field"],
    ["entries null", '{"entries":null}', "entry_count"],
    ["index 1 first", '{"entries":[{"index":1,"source":"s","name":"n","value":"v"}]}', "index"],
    ["whitespace past the size bound", `{"entries":[{"index":0,"source":"s","name":"n","value":"v"}]}${" ".repeat(65520)}`, "too_large"],
  ]) {
    assert.throws(() => parse(input), reason(code), name);
  }
  const ok = parse(' {"entries": [{"value": "v", "name": "n", "source": "s", "index": 0}]} ');
  assert.deepEqual(ok.map((e) => [e.index, e.source, e.name, [...e.value]]), [[0, "s", "n", [0x76]]]);
  const c1 = parse('{"entries":[{"index":0,"source":"s\\u0085","name":"n\\u0085","value":"\\u0001\\u001f\\u007f\\n"}]}');
  assert.deepEqual([...c1[0].value], [1, 0x1f, 0x7f, 0x0a], "controls but NUL are allowed in a value");
  const escaped = parse('{"entries":[{"index":0,"source":"\\u00e9\\ud83d\\ude00\\/","name":"n","value":"\\"\\\\\\b\\f\\r"}]}');
  assert.equal(escaped[0].source, "é😀/");
  assert.deepEqual([...escaped[0].value], [0x22, 0x5c, 8, 12, 13]);
});

// The bounds count UTF-8 bytes, not UTF-16 code units: the vectors hold a
// source of 513 bytes and fewer than 512 code units, which is refused.
test("the bounds count UTF-8 bytes", () => {
  const source = "é".repeat(256);
  assert.equal(source.length, 256);
  const pt = utf8.encode(JSON.stringify({ entries: [{ index: 0, source, name: "n", value: "v" }] }));
  assert.equal(v.parseIntakePlaintext(pt)[0].source, source);
  const over = utf8.encode(JSON.stringify({ entries: [{ index: 0, source: `${source}x`, name: "n", value: "v" }] }));
  assert.throws(() => v.parseIntakePlaintext(over), reason("source_too_long"));
});

// The canonical actions and challenges internal/admin
// TestIntakeCanonicalForms pins: nonce 0x00…0x37.
const NONCE = Uint8Array.from({ length: 56 }, (_, i) => i);
const PUBLIC_KEY = "BBU61qNeeiSb_l3Av0CdOaSGmyGi9jURSK9_kWKfA6EHG7DvbB6p1L7Mjz9S6LhfaAcqxiKxSxPN6ZeCrVLS7D0";
const INTAKE_ID = "AAECAwQFBgcICQoLDA0ODw";
const SEAL_ACTION = '{"credentials":[{"allow":[{"host":"api.example.com","methods":["*"],"path":"/v1/**"}],"ciphertext_sha256":"abababababababababababababababababababababababababababababababab","deny":[],"env":["EXAMPLE_API_KEY","EXAMPLE_KEY"],"gate":"","group":"","id":"example","inject":[{"host":"api.example.com","scheme":"bearer"}],"replaces":false}],"intake":{"entries":[{"credential_id":"example","env_name":"EXAMPLE_API_KEY","index":0},{"credential_id":"example","env_name":"EXAMPLE_KEY","index":2}],"id":"AAECAwQFBgcICQoLDA0ODw"},"kind":"credential.put_many"}';

test("intake.open, intake.cancel and a seal canonicalize as Go pins them", async () => {
  const item = {
    id: "example", ciphertext_sha256: "ab".repeat(32), allow: [{ host: "api.example.com", methods: ["*"], path: "/v1/**" }],
    deny: [], inject: [{ host: "api.example.com", scheme: "bearer" }], gate: "", group: "", env: ["EXAMPLE_API_KEY", "EXAMPLE_KEY"], replaces: false,
  };
  for (const [action, canonical, challenge] of [
    [{ kind: "intake.open", public_key: PUBLIC_KEY }, `{"kind":"intake.open","public_key":"${PUBLIC_KEY}"}`, "c2ca943cd797f042208a55a6e8b0e429178ec0b9b8271ac288fbe9621bc0d0b9"],
    [{ kind: "intake.cancel", intake_id: INTAKE_ID }, `{"intake_id":"${INTAKE_ID}","kind":"intake.cancel"}`, "8f156021745f0bfb294ade1d8ef7ec6d2ffddcd30ddd954c2091b901385ea6ac"],
    [{ kind: "credential.put_many", credentials: [item], intake: { id: INTAKE_ID, entries: [
      { index: 0, env_name: "EXAMPLE_API_KEY", credential_id: "example" }, { credential_id: "example", env_name: "EXAMPLE_KEY", index: 2 },
    ] } }, SEAL_ACTION, "e94167405ccf94317c6789b6e5ccb9d849dc157f1ac0097d9a5fed92950765d2"],
  ]) {
    assert.equal(v.canonicalize(action), canonical);
    assert.equal(v.hex(await v.challenge(v.canonicalBytes(action), NONCE)), challenge);
  }
});

test("putManyAction carries the intake member sorted by index, or none", async () => {
  const key = v.randomBytes(32);
  const items = ["openai", "gemini"].map((id) => ({
    id, allow: [], deny: [], inject: [], gate: "", group: "", replaces: false,
    env: id === "gemini" ? ["GOOGLE_API_KEY", "GEMINI_API_KEY"] : ["OPENAI_API_KEY"],
  }));
  for (const it of items) it.ciphertext = await v.sealCredential(key, it.id, "secret");
  const plain = await v.putManyAction(items);
  assert.equal("intake" in plain.action, false);
  const { action } = await v.putManyAction(items, { id: INTAKE_ID, entries: [
    { credential_id: "gemini", index: 4, env_name: "GOOGLE_API_KEY" },
    { credential_id: "openai", index: 1, env_name: "OPENAI_API_KEY" },
    { credential_id: "gemini", index: 2, env_name: "GEMINI_API_KEY" },
  ] });
  assert.deepEqual(action.intake, { id: INTAKE_ID, entries: [
    { credential_id: "openai", index: 1, env_name: "OPENAI_API_KEY" },
    { credential_id: "gemini", index: 2, env_name: "GEMINI_API_KEY" },
    { credential_id: "gemini", index: 4, env_name: "GOOGLE_API_KEY" },
  ] });
  for (const entries of [
    [],
    [{ credential_id: "anthropic", index: 0, env_name: "ANTHROPIC_API_KEY" }],
    [{ credential_id: "openai", index: 0, env_name: "GEMINI_API_KEY" }],
    [{ credential_id: "openai", index: 0, env_name: "OPENAI_API_KEY" }, { credential_id: "gemini", index: 0, env_name: "GEMINI_API_KEY" }],
    [{ credential_id: "openai", index: 64, env_name: "OPENAI_API_KEY" }],
  ]) {
    await assert.rejects(v.putManyAction(items, { id: INTAKE_ID, entries }), TypeError);
  }
});
