// Checks the vault page's crypto and canonical actions against
// docs/testdata/vectors.json. Run with `make test-js`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import * as v from "./assets/vault.js";

const vectors = JSON.parse(readFileSync(new URL("../../docs/testdata/vectors.json", import.meta.url), "utf8"));
const vt = vectors.vault;
const d = v.fromB64u;

test("withArticle picks the article of every preset's title (internal/presets)", () => {
  const cases = [["OpenAI", "an OpenAI"], ["Anthropic", "an Anthropic"], ["AWS", "an AWS"], ["ElevenLabs", "an ElevenLabs"], ["OpenRouter", "an OpenRouter"],
    ["xAI", "an xAI"], ["GitHub", "a GitHub"], ["Hugging Face", "a Hugging Face"], ["Z.ai", "a Z.ai"], ["Railway project token", "a Railway project token"]];
  for (const [word, expected] of cases) assert.equal(v.withArticle(word), expected);
});

test("KEK", async () => {
  assert.equal(v.b64u(await v.deriveKEK(d(vt.prf_output))), vt.kek);
});

test("wrap and unwrap the vault key", async () => {
  const kek = await v.deriveKEK(d(vt.prf_output));
  assert.equal(v.b64u(await v.wrapVaultKey(kek, d(vt.vault_key), d(vt.wrap_nonce))), vt.wrapped_vault_key);
  assert.equal(v.b64u(await v.unwrapVaultKey(kek, d(vt.wrapped_vault_key))), vt.vault_key);
  await assert.rejects(v.unwrapVaultKey(d(vt.vault_key), d(vt.wrapped_vault_key)));
});

test("vault check", async () => {
  assert.equal(v.b64u(await v.sealVaultCheck(d(vt.vault_key), d(vt.check_nonce))), vt.vault_check);
  assert.equal(await v.vaultCheckOpens(d(vt.vault_key), d(vt.vault_check)), true);
  assert.equal(await v.vaultCheckOpens(d(vt.kek), d(vt.vault_check)), false);
});

test("credential sealing", async () => {
  const sealed = await v.sealCredential(d(vt.vault_key), vt.credential_id, vt.secret, d(vt.credential_nonce));
  assert.equal(v.b64u(sealed), vt.credential_ciphertext);
  assert.equal(await v.openCredential(d(vt.vault_key), vt.credential_id, sealed), vt.secret);
  await assert.rejects(v.openCredential(d(vt.vault_key), "other-id", sealed));
});

test("random seals round-trip with a fresh nonce", async () => {
  const key = v.randomBytes(32);
  const a = await v.sealCredential(key, "x", "s");
  const b = await v.sealCredential(key, "x", "s");
  assert.notEqual(v.b64u(a), v.b64u(b));
  assert.equal(await v.openCredential(key, "x", a), "s");
});

for (const a of vectors.actions) {
  test(`canonical action and challenge: ${a.name}`, async () => {
    const canonical = v.canonicalize(JSON.parse(a.input));
    assert.equal(canonical, a.canonical);
    const ch = await v.challenge(v.canonicalBytes(JSON.parse(a.input)), d(a.nonce));
    assert.equal(v.b64u(ch), a.challenge);
  });
}

for (const name of ["passkey_mac", "passkey_mac_synced"]) {
  test(`passkey record MAC: ${name}`, async () => {
    const p = vectors[name];
    const record = {
      credential_id: d(p.credential_id),
      name: p.name,
      public_key: d(p.public_key),
      alg: p.alg,
      prf_salt: d(p.prf_salt),
      wrapped_vault_key: d(p.wrapped_vault_key),
      backup_eligible: p.backup_eligible,
    };
    const msg = v.passkeyMACMessage(record);
    assert.equal(new TextDecoder().decode(msg), p.mac_message);
    assert.equal(v.b64u(await v.recordMAC(d(vt.vault_key), msg)), p.record_mac);
  });
}

test("backupEligible reads the BE flag, bit 3 of the flags byte", () => {
  const flags = (f) => Uint8Array.from([...new Uint8Array(32), f, 0, 0, 0, 0]);
  assert.equal(v.backupEligible(flags(0x05)), false);
  assert.equal(v.backupEligible(flags(0x1d)), true);
  assert.equal(v.backupEligible(new Uint8Array(32)), false);
});

test("credential.put_many: sealing, canonical action, ciphertext order and challenge", async () => {
  const pm = vectors.put_many;
  const items = [];
  for (const it of pm.items) {
    // The page seals from the parsed bytes, not a string.
    const sealed = await v.sealCredential(d(vt.vault_key), it.id, new TextEncoder().encode(it.secret), d(it.seal_nonce));
    assert.equal(v.b64u(sealed), it.ciphertext);
    const { secret, seal_nonce, ...fields } = it;
    items.push({ ...fields, ciphertext: sealed });
  }
  const { action, ciphertexts } = await v.putManyAction(items);
  assert.equal(v.canonicalize(action), pm.canonical);
  assert.deepEqual(ciphertexts, pm.ciphertexts);
  assert.equal(v.b64u(await v.challenge(v.canonicalBytes(action), d(pm.nonce))), pm.challenge);
});

test("credential.put_many refuses what the proxy process refuses", async () => {
  const item = (id) => ({ id, ciphertext: new Uint8Array([1]), allow: [], deny: [], inject: [], gate: "", group: "", env: [], replaces: false });
  await assert.rejects(v.putManyAction([]));
  await assert.rejects(v.putManyAction(Array.from({ length: 33 }, (_, i) => item(`k${i}`))));
  await assert.rejects(v.putManyAction([item("a"), item("a")]));
  await assert.rejects(v.putManyAction([{ ...item("a"), replaces: undefined }]));
  await assert.rejects(v.putManyAction([{ ...item("a"), env: undefined }]));
  await assert.rejects(v.putManyAction([{ ...item("a"), env: ["A", "A"] }]));
  await assert.rejects(v.putManyAction([{ ...item("a"), gate: undefined }]));
  await assert.rejects(v.putManyAction([{ ...item("a"), gate: "Git-Hub" }]));
  await assert.rejects(v.putManyAction([{ ...item("a"), gate: "a".repeat(33) }]));
  const { action } = await v.putManyAction([item("b"), { ...item("a"), env: ["Z_KEY", "A_KEY"] }]);
  assert.deepEqual(action.credentials.map((c) => c.id), ["a", "b"]);
  assert.deepEqual(action.credentials.map((c) => c.env), [["A_KEY", "Z_KEY"], []]);
  const gated = await v.putManyAction([{ ...item("a"), gate: "github" }]);
  assert.equal(gated.action.credentials[0].gate, "github");
  assert.equal("authorizer" in gated.action.credentials[0], false);
  // So are the ask rules, without which a key would run unasked.
  const rule = { host: "a.example", methods: ["POST"], path: "/x" };
  const asking = await v.putManyAction([{ ...item("a"), ask: [rule] }, { ...item("b"), ask: [] }]);
  assert.deepEqual(asking.action.credentials.map((c) => c.ask), [[rule], undefined]);
  // A placeholder and a folder are members only when set (docs/formats.md).
  const placed = await v.putManyAction([{ ...item("a"), placeholder: "scro-a", folder: "folder-1" }, { ...item("b"), placeholder: "", folder: "" }]);
  assert.deepEqual(placed.action.credentials.map((c) => [c.placeholder, c.folder]), [["scro-a", "folder-1"], [undefined, undefined]]);
  assert.equal(v.canonicalize(placed.action).includes('"placeholder":"scro-a"'), true);
  await assert.rejects(v.putManyAction([{ ...item("a"), placeholder: "sk-live-1" }]));
  await assert.rejects(v.putManyAction([{ ...item("a"), placeholder: "scro" }, { ...item("b"), placeholder: "scro" }]));
  await assert.rejects(v.putManyAction([{ ...item("a"), folder: 7 }]));
});

test("placeholders: the proxy process's rule, which the setup lines print as is", () => {
  // cram: a placeholder stored before the scro rename (C147).
  for (const ok of ["scro", "scro-openai", "hf_scro-huggingface", "pylf_v1_eu_scro-paig.eu", `scro${"a".repeat(252)}`, "cram", "cram-github-main"]) assert.equal(v.placeholderValid(ok), true, ok);
  for (const bad of ["", "sk-live-1", "SCRO", "CRAM", "cram openai", `scro${"a".repeat(253)}`, "scro openai", "scro$HOME", "scro'x", 'scro"x', "scro;x", "scro/x", "scro=x", "!~scro", "crém", null]) {
    assert.equal(v.placeholderValid(bad), false, String(bad));
  }
});

test("refused placeholder names: the names and prefixes of refused_env_names.json, which intake.go pins too, in any case (C204)", () => {
  const refused = JSON.parse(readFileSync(new URL("../../docs/testdata/refused_env_names.json", import.meta.url), "utf8"));
  assert.deepEqual([...v.REFUSED_ENV_NAMES].sort(), refused.names);
  assert.deepEqual(v.REFUSED_ENV_PREFIXES, refused.prefixes);
  for (const n of refused.names) assert.equal(v.refusedEnvName(n) && v.refusedEnvName(n.toLowerCase()), true, n);
  for (const p of refused.prefixes) assert.equal(v.refusedEnvName(`${p}X`) && v.refusedEnvName(`${p.toLowerCase()}x`), true, p);
  for (const n of refused.allowed) assert.equal(v.refusedEnvName(n), false, n);
});

test("NO_PROXY: the served entries the setup lines print, less a prefix that holds a credential's IPv4 host or release-assets overlap", () => {
  const served = ["localhost", "::1", "10.0.0.0/8", "100.64.0.0/10", "192.168.0.0/16", v.RELEASE_ASSETS_HOST];
  assert.deepEqual(v.noProxyEntries(served, ["api.github.com", "github.com:443", "objects.githubusercontent.com", "evilrelease-assets.githubusercontent.com", "10.example.com"]), served);
  assert.deepEqual(v.noProxyEntries(served, ["10.1.2.3", "192.168.1.10:8443", "100.63.255.255"]), ["localhost", "::1", "100.64.0.0/10", v.RELEASE_ASSETS_HOST]);
  for (const overlapping of [
    v.RELEASE_ASSETS_HOST,
    `${v.RELEASE_ASSETS_HOST}:8443`,
    `${v.RELEASE_ASSETS_HOST}.`,
    v.RELEASE_ASSETS_HOST.toUpperCase(),
    `sub.${v.RELEASE_ASSETS_HOST}`,
    `a.b.${v.RELEASE_ASSETS_HOST}:443`,
  ]) {
    assert.equal(v.overlapsReleaseAssetsHost(overlapping), true, overlapping);
    assert.deepEqual(
      v.noProxyEntries(["localhost", "::1", "10.0.0.0/8", v.RELEASE_ASSETS_HOST], [overlapping]),
      ["localhost", "::1", "10.0.0.0/8"],
      overlapping,
    );
  }
  // Only localhost, ::1, IPv4 prefixes and RELEASE_ASSETS_HOST, so the line stays one assignment.
  assert.deepEqual(v.noProxyEntries(["localhost", "fc00::/7", "::", ".ts.net", "evil.example", "10.0.0.0/8,x", "$(id)", 7, "10.0.0.256/8", "10.0.0.0/33"], []), ["localhost"]);
  assert.deepEqual(v.noProxyEntries(undefined, ["10.1.2.3"]), []);
  // Node matches no prefix, so 127.0.0.1 follows ::1 while 127.0.0.0/8 stays (C203).
  const loop = ["localhost", "::1", "10.0.0.0/8", "127.0.0.0/8", v.RELEASE_ASSETS_HOST];
  assert.deepEqual(v.noProxyEntries(loop, []), ["localhost", "::1", "127.0.0.1", "10.0.0.0/8", "127.0.0.0/8", v.RELEASE_ASSETS_HOST]);
  assert.deepEqual(v.noProxyEntries(loop, ["127.0.0.1:8443"]), ["localhost", "::1", "10.0.0.0/8", v.RELEASE_ASSETS_HOST]);
  assert.deepEqual(v.noProxyEntries(["10.0.0.0/8", "127.0.0.0/8"], []), ["127.0.0.1", "10.0.0.0/8", "127.0.0.0/8"]);
});

test("source CIDRs: a list widens when it holds an address the old one does not", () => {
  const w = v.widenedCidrs;
  const any = ["0.0.0.0/0", "::/0"];
  assert.deepEqual(w(any, ["127.0.0.1/32", "::1/128"]), []);
  assert.deepEqual(w(["127.0.0.1/32", "::1/128"], any), any);
  assert.deepEqual(w(["10.0.0.0/8"], ["10.1.0.0/16", "10.255.255.255/32"]), []);
  assert.deepEqual(w(["10.0.0.0/8"], ["10.0.0.0/7"]), ["10.0.0.0/7"]);
  assert.deepEqual(w(["10.0.0.0/8"], ["11.0.0.0/8", "10.0.0.0/8"]), ["11.0.0.0/8"]);
  // Covered by two halves together, though by neither alone.
  assert.deepEqual(w(["10.0.0.0/9", "10.128.0.0/9"], ["10.0.0.0/8"]), []);
  assert.deepEqual(w(["10.0.0.0/9", "10.128.0.0/10"], ["10.0.0.0/8"]), ["10.0.0.0/8"]);
  // IPv6, with :: and a final dotted part; the families never cover each other.
  assert.deepEqual(w(["fd7a:115c:a1e0::/48"], ["fd7a:115c:a1e0:1::/64", "fd7a:115c:a1e0::1/128"]), []);
  assert.deepEqual(w(["fd7a:115c:a1e0::/48"], ["fd7a:115c:a1e1::/48"]), ["fd7a:115c:a1e1::/48"]);
  assert.deepEqual(w(["::/0"], ["0.0.0.0/0"]), ["0.0.0.0/0"]);
  assert.deepEqual(w(["0.0.0.0/0"], ["::ffff:10.0.0.1/128"]), ["::ffff:10.0.0.1/128"]);
  assert.deepEqual(w(["::ffff:0:0/96"], ["::ffff:10.0.0.1/128"]), []);
  assert.deepEqual(w(["2001:db8::/32"], ["2001:db8:0:0:0:0:0:1/128"]), []);
  // A prefix the page cannot read counts as new; the proxy process refuses it.
  assert.deepEqual(w(any, ["10.0.0.256/32", "10.0.0.0/33", "1::2::3/128", "nonsense", "1:2:3:4:5:6:7:8:9/128"]),
    ["10.0.0.256/32", "10.0.0.0/33", "1::2::3/128", "nonsense", "1:2:3:4:5:6:7:8:9/128"]);
  assert.deepEqual(w([], ["127.0.0.1/32"]), ["127.0.0.1/32"]);
});

test("placeholder names: the D150 rule, sorted, unique, at most 8", () => {
  assert.deepEqual(v.envMember(["GOOGLE_API_KEY", "GEMINI_API_KEY"]), ["GEMINI_API_KEY", "GOOGLE_API_KEY"]);
  assert.deepEqual(v.envMember([]), []);
  assert.deepEqual(v.envMember(["_x", "a1"]), ["_x", "a1"]);
  for (const bad of [null, "GH_TOKEN", ["1KEY"], ["A-B"], ["A B"], [""], ["A".repeat(65)], ["$(id)"], ["A", "A"], Array.from({ length: 9 }, (_, i) => `K${i}`)]) {
    assert.throws(() => v.envMember(bad), undefined, JSON.stringify(bad));
  }
});

test("machine names: the lowercase rule and the suggestion the mint form offers", () => {
  for (const ok of ["laptop-claude", "a", "9.x_y-z", "a".repeat(64)]) assert.ok(v.AGENT_ID.test(ok), ok);
  for (const bad of ["", "A", "Mac", "laptop-Claude", "-x", ".x", "_x", "a b", "ant+gemini", "é", "a".repeat(65)]) assert.ok(!v.AGENT_ID.test(bad), bad);
  for (const [text, want] of [
    ["Mac", "mac"],
    ["Laptop-Claude", "laptop-claude"],
    ["ant+gemini+openai+paig+xai", "ant-gemini-openai-paig-xai"],
    ["laptop claude!", "laptop-claude-"],
    ["  my  box ", "my-box-"],
    ["--._x", "x"],
    ["café laptop", "caf-laptop"],
    ["+++", ""],
    ["laptop-claude", "laptop-claude"],
    [`b${"+a".repeat(40)}`, `b${"-a".repeat(40)}`.slice(0, 64)],
  ]) {
    const got = v.suggestAgentId(text);
    assert.equal(got, want, text);
    assert.ok(got === "" || v.AGENT_ID.test(got), text);
  }
});

test("link fragments: each link of link_fragments.json reads back, and each refused one is refused", () => {
  const links = JSON.parse(readFileSync(new URL("../../docs/testdata/link_fragments.json", import.meta.url), "utf8"));
  for (const r of links.mint_requests) {
    assert.deepEqual(v.parseLinkFragment(new URL(r.url).hash), { kind: "mint", agentId: r.agent_id, cidr: r.cidr, host: r.host }, r.name);
  }
  for (const r of links.renew) assert.deepEqual(v.parseLinkFragment(new URL(r.url).hash), { kind: "renew", tokenId: r.token_id }, r.url);
  for (const s of links.setup) assert.deepEqual(v.parseLinkFragment(s.fragment), { kind: "setup", code: s.code });
  for (const o of links.offer) assert.deepEqual(v.parseLinkFragment(new URL(o.url).hash), { kind: "offer", offerId: o.offer_id }, o.url);
  for (const r of links.request) assert.deepEqual(v.parseLinkFragment(new URL(r.url).hash), { kind: "request", requestId: r.request_id }, r.url);
  for (const m of links.machine) assert.deepEqual(v.parseLinkFragment(new URL(m.url).hash), { kind: "machine", agentId: m.agent_id, instanceId: m.instance_id, returnPath: m.return_path }, m.url);
  for (const r of links.refused) {
    const got = v.parseLinkFragment(r.fragment);
    assert.equal(typeof got?.refused, "string", `${r.fragment}: ${r.why}`);
    assert.equal(got.kind, r.fragment.slice(1, r.fragment.indexOf("=")), r.fragment);
    assert.deepEqual(Object.keys(got), ["kind", "refused"], r.fragment);
  }
  assert.deepEqual(v.parseLinkFragment("#mint=laptop"), { kind: "mint", agentId: "laptop", cidr: null, host: null });
  assert.deepEqual(v.parseLinkFragment("#mint=laptop&cidr=100.64.0.7%2F32"), { kind: "mint", agentId: "laptop", cidr: "100.64.0.7/32", host: null });
  assert.equal(v.parseLinkFragment(`#mint=laptop&host=${"a".repeat(500)}`).refused, "the link is longer than any scro prints");
  for (const other of ["", "#", "#tokens", "#approval=apr_once000000000000", "#setupx=1", "#minted", "#renewx=AbC-12_xyz0", undefined]) assert.equal(v.parseLinkFragment(other), null, String(other));
});

test("SSH offer links read back, and refuse a bad id or a second member", () => {
  const offerId = "AAECAwQFBgcICQoLDA0ODw";
  for (const kind of ["ssh-key", "ssh-target"]) {
    assert.deepEqual(v.parseLinkFragment(`#${kind}=${offerId}`), { kind, offerId });
    for (const bad of [`#${kind}=short`, `#${kind}=${offerId}&cidr=100.64.0.7%2F32`]) {
      assert.match(v.parseLinkFragment(bad).refused, /^an (SSH|id is 22)/, bad);
    }
  }
});

test("a hosted claim link preserves its exact secret", () => {
  const code = "0123456789ABCDEF0123456789";
  assert.deepEqual(v.parseLinkFragment(`#setup=${code}`), { kind: "setup", code });
  assert.equal(typeof v.parseLinkFragment(`#setup=${code}&setup=${code}`).refused, "string");
});

test("credential deep-links parse valid ids and refuse invalid ones", () => {
  assert.deepEqual(v.parseLinkFragment("#credential=github-k3n9x2ab"), { kind: "credential", credentialId: "github-k3n9x2ab", returnPath: null });
  assert.deepEqual(v.parseLinkFragment("#credential=aws-main&return=/approvals"), { kind: "credential", credentialId: "aws-main", returnPath: "/approvals" });
  assert.equal(typeof v.parseLinkFragment("#credential=INVALID!").refused, "string");
  assert.equal(typeof v.parseLinkFragment("#credential=github-k3n9x2ab&extra=1").refused, "string");
  assert.equal(typeof v.parseLinkFragment("#credential=github-k3n9x2ab&return=https://evil.example").refused, "string");
});

test("rejected CLI-sealed offer switches to manual entry instead of looping passkey (#165)", () => {
  const app = readFileSync(new URL("./assets/app.js", import.meta.url), "utf8");
  const isRejFn = app.match(/^function isRejectedSealedOffer\([^)]*\) \{[\s\S]*?^\}/m);
  const failedBranch = app.match(/^  failed: \(k\) => \{[\s\S]*?^  \},/m);
  assert.ok(isRejFn && failedBranch, "expected isRejectedSealedOffer and ADD_KEY_VIEWS.failed");

  class PageError extends Error {
    constructor(code, message) {
      super(message);
      this.code = code;
    }
  }
  const nodes = [];
  const h = (tag, attrs, ...children) => ({ tag, attrs: attrs || {}, children: children.flat(Infinity) });
  let manualCalls = 0;
  let restartCalls = 0;
  const ctx = runInNewContext(
    `${isRejFn[0]}\nconst views = {\n${failedBranch[0]}\n};\n({ isRejectedSealedOffer, failed: views.failed })`,
    {
      PageError,
      h,
      $: () => ({ hidden: true }),
      fill: (_el, ...items) => { nodes.length = 0; nodes.push(...items.flat(Infinity).filter(Boolean)); },
      showKeyBusy: () => {},
      openManualKeyEntry: () => { manualCalls++; },
      ak: {},
      sendKey: () => { restartCalls++; },
      newKeyRun: (s) => s,
      readKey: () => {},
    },
  );
  const findButtons = (list) => list.flatMap((n) => (n && typeof n === "object" ? [...(n.tag === "button" ? [n] : []), ...findButtons(n.children || [])] : []));

  // CLI-sealed replace offer rejected with bad_request: offers manual entry, never "Start again".
  const cliReplace = {
    source: { offerId: "offer1" },
    offer: { offer_id: "offer1", preset: "fly" },
    replaces: { id: "fly-main" },
    preset: { name: "fly", title: "Fly.io" },
    error: new PageError("bad_request", "the sealed secret is not a Fly token"),
  };
  assert.equal(ctx.isRejectedSealedOffer(cliReplace), true);
  ctx.failed(cliReplace);
  const replaceButtons = findButtons(nodes);
  assert.ok(!replaceButtons.some((b) => b.children.includes("Start again")), "must not render Start again loop");
  const manualBtn = replaceButtons.find((b) => b.attrs.id === "key-enter-manual");
  assert.ok(manualBtn, "must render manual secret entry button");
  manualBtn.attrs.onclick();
  assert.equal(manualCalls, 1);

  // Transient error (e.g. vault_locked) on CLI offer still offers Start again.
  const transient = { ...cliReplace, error: new PageError("vault_locked", "locked") };
  assert.equal(ctx.isRejectedSealedOffer(transient), false);
  ctx.failed(transient);
  const transientButtons = findButtons(nodes);
  assert.ok(transientButtons.some((b) => b.children.includes("Start again")));

  // Pasted secret (offer.sealed set) still offers Start again (returns to paste screen).
  const pasted = { ...cliReplace, offer: { ...cliReplace.offer, sealed: { enc: "AA", ciphertext: "BB" } } };
  assert.equal(ctx.isRejectedSealedOffer(pasted), false);
  ctx.failed(pasted);
  const pastedButtons = findButtons(nodes);
  assert.ok(pastedButtons.some((b) => b.children.includes("Start again")));
  assert.equal(restartCalls, 0);

  // Rejected non-OAuth MCP add offer must NOT offer manual entry (which would strip gate "mcp") or Start again.
  const cliMcpAdd = {
    source: { offerId: "offer2" },
    offer: { offer_id: "offer2", preset: "mcp", gate: "mcp" },
    replaces: null,
    preset: { name: "mcp", title: "MCP Server", gate: "mcp" },
    error: new PageError("bad_request", "invalid MCP secret"),
  };
  assert.equal(ctx.isRejectedSealedOffer(cliMcpAdd), true);
  ctx.failed(cliMcpAdd);
  const mcpAddButtons = findButtons(nodes);
  assert.ok(!mcpAddButtons.some((b) => b.children.includes("Start again")), "MCP add must not render Start again loop");
  assert.ok(!mcpAddButtons.some((b) => b.attrs.id === "key-enter-manual"), "non-OAuth MCP add must not fall back to manual custom form");

  // Replacing an existing MCP credential keeps its stored gate via openCredentialDialog(k.replaces).
  const cliMcpReplace = { ...cliMcpAdd, replaces: { id: "mcp-1", gate: "mcp" } };
  ctx.failed(cliMcpReplace);
  assert.ok(findButtons(nodes).some((b) => b.attrs.id === "key-enter-manual"), "MCP replace keeps manual entry");
});

test("openManualKeyEntry prefills template fields (aws, gcp, azure) and refuses new MCP adds (#165)", () => {
  const app = readFileSync(new URL("./assets/app.js", import.meta.url), "utf8");
  const openManualFn = app.match(/^function openManualKeyEntry\([^)]*\) \{[\s\S]*?^\}/m);
  assert.ok(openManualFn, "expected openManualKeyEntry");

  const awsPreset = { name: "aws", allow: [{ host: "s3.{r}.amazonaws.com", methods: ["GET"], path: "/**" }], deny: [], inject: [] };
  const gcpPreset = { name: "gcp", allow: [{ host: "{l}-aiplatform.googleapis.com", methods: ["POST"], path: "/**" }], deny: [], inject: [] };
  const azurePreset = { name: "azure", allow: [{ host: "{v}.vault.azure.net", methods: ["GET"], path: "/**" }], deny: [], inject: [] };
  const paramByName = { aws: "r", gcp: "l", azure: "v" };
  const fieldByParam = { r: "regions", l: "locations", v: "vaults" };

  for (const [preset, regions] of [[awsPreset, ["us-east-1", "eu-west-1"]], [gcpPreset, ["us-central1"]], [azurePreset, ["prod-kv"]]]) {
    const form = {
      credential_id: { value: "" },
      label: { value: "" },
      env: { value: "" },
      regions: { value: "" },
      locations: { value: "" },
      vaults: { value: "" },
    };
    const rulesDetails = { open: false };
    let closedKeyView = 0;
    let shownDialog = 0;
    let templateCall = null;
    const ctx = runInNewContext(
      `${openManualFn[0]}\nopenManualKeyEntry`,
      {
        CUSTOM_PRESET: "custom",
        LLM_GATE: "llm",
        presetCache: [awsPreset, gcpPreset, azurePreset],
        credentialChoice: preset.name,
        closeKeyView: () => { closedKeyView++; },
        openCredentialDialog: () => { throw new Error("unexpected replace path"); },
        fillCredentialDialog: () => {},
        chooseCredential: () => {},
        $: (id) => (id === "credential-form" ? form : id === "rules-details" ? rulesDetails : {}),
        assignedIdOf: (id) => id,
        hasTemplates: () => true,
        offerParam: (p) => paramByName[p.name],
        showTemplateFields: (p, values) => {
          templateCall = { name: p.name, values };
          for (const [param, field] of Object.entries(fieldByParam)) {
            if (values[param]) form[field].value = values[param].join(" ");
          }
        },
        writeRules: () => {},
        keyRules: () => ({ allow: [], deny: [], inject: [] }),
        keyEnv: () => ["TEST_ENV"],
        widenings: () => [],
        showAgents: () => {},
        syncJwtPlaceholderOptin: () => {},
        updateRulesSummary: () => {},
        saveCredentialDraft: () => {},
        showDialog: () => { shownDialog++; },
        focusCredentialDialog: () => {},
      },
    );
    ctx({
      id: `${preset.name}-abcd1234`,
      label: "Team key",
      preset,
      replaces: null,
      picked: new Set(["tok_1"]),
      offer: { preset: preset.name, regions, allow: [], drop_deny: [], env: ["TEST_ENV"] },
    });
    assert.equal(closedKeyView, 1);
    assert.equal(shownDialog, 1);
    assert.equal(templateCall.name, preset.name);
    assert.deepEqual([...templateCall.values[paramByName[preset.name]]], regions);
    assert.equal(form[fieldByParam[paramByName[preset.name]]].value, regions.join(" "));
    assert.equal(form.label.value, "Team key");
  }

  // Direct call with a new non-OAuth MCP offer must be a no-op (never opens custom form).
  let mcpOpened = 0;
  const mcpCtx = runInNewContext(`${openManualFn[0]}\nopenManualKeyEntry`, {
    closeKeyView: () => { mcpOpened++; },
  });
  mcpCtx({ preset: { name: "mcp" }, replaces: null, offer: { preset: "mcp", gate: "mcp" } });
  assert.equal(mcpOpened, 0);
});

test("queryAdded finds each secret a URL newly carries", () => {
  const at = (value, host = "api.example.com") => [{ host, scheme: "fields", place: [{ in: "query", name: "key", value }] }];
  const fields = (kind) => [{ name: "app_id", kind }, { name: "app_key", kind: "secret" }];
  const added = (stored, inject, next) => v.queryAdded(stored, inject, next, (x) => x.toLowerCase()).map((q) => q.field);
  const stored = { inject: at("{app_id}"), fields: fields("identifier") };
  assert.deepEqual(added(null, at("{app_id}"), fields("identifier")), ["app_id"]);
  assert.deepEqual(added(stored, at("{app_id}", "API.example.com"), fields("identifier")), []);
  assert.deepEqual(added(stored, at("{app_key}"), fields("identifier")), ["app_key"]);
  assert.deepEqual(added(stored, at("{app_id}"), fields("secret")), ["app_id"]);
  assert.deepEqual(added({ ...stored, fields: fields("secret") }, at("{app_id}"), fields("secret")), []);
  assert.deepEqual(added({ inject: at("{app_id}") }, at("{app_key}"), undefined), ["app_key"]);
});

test("custom credential offers preserve ask rules in keyRules and show Ask rules in red widenings", () => {
  const app = readFileSync(new URL("./assets/app.js", import.meta.url), "utf8");
  const keyRulesFn = app.match(/function keyRules\(k\)\s*\{[\s\S]*?\n\}/);
  const wideningsFn = app.match(/function widenings\(o\)\s*\{[\s\S]*?\n\}/);
  assert.ok(keyRulesFn, "keyRules found in app.js");
  assert.ok(wideningsFn, "widenings found in app.js");
  const h = (tag, attrs, children) => ({ tag, attrs, children });
  const queryRowsFn = app.match(/function queryRows\(stored, inject, fields\)\s*\{[\s\S]*?\n\}/);
  assert.ok(queryRowsFn, "queryRows found in app.js");
  const ctx = runInNewContext(`${queryRowsFn[0]}\n${keyRulesFn[0]}\n${wideningsFn[0]}\n({ keyRules, widenings })`, {
    CUSTOM_PRESET: "custom",
    h,
    v,
    pageHost: (x) => x,
    mono: (x) => x,
    ruleText: (r) => `${r.methods.join(",")} ${r.host}${r.path}`,
    injectText: (i) => `${i.host} ${i.scheme}`,
  });

  const allow = [{ host: "team.example.com", methods: ["GET"], path: "/api/**" }];
  const ask = [{ host: "team.example.com", methods: ["DELETE"], path: "/api/devices/*" }];
  const deny = [{ host: "team.example.com", methods: ["*"], path: "/api/admin/**" }];
  const inject = [{ host: "team.example.com", scheme: "bearer" }];

  const plain = (x) => JSON.parse(JSON.stringify(x));
  const mixedOffer = { preset: "custom", hosts: ["team.example.com"], allow, ask, deny, inject, env: ["TEAM_API_KEY"] };
  assert.deepEqual(plain(ctx.keyRules({ preset: { name: "custom" }, offer: mixedOffer })), { allow, ask, deny, inject });
  const mixedRows = plain(ctx.widenings(mixedOffer));
  assert.deepEqual(mixedRows.map(([label]) => label), [
    "Hosts",
    "Allow rules",
    "Ask rules",
    "Deny rules",
    "How the key is sent",
    "Placeholder names",
  ]);

  const askOnlyOffer = { preset: "custom", hosts: ["team.example.com"], allow: [], ask, deny: [], inject, env: [] };
  assert.deepEqual(plain(ctx.keyRules({ preset: { name: "custom" }, offer: askOnlyOffer })), { allow: [], ask, deny: [], inject });
  const askOnlyRows = plain(ctx.widenings(askOnlyOffer));
  assert.deepEqual(askOnlyRows.map(([label]) => label), [
    "Hosts",
    "Ask rules",
    "How the key is sent",
    "Placeholder names",
  ]);

  const addIntroFn = app.match(/function addIntro\(action\)\s*\{[\s\S]*?\n\}/);
  assert.ok(addIntroFn, "addIntro found in app.js");
  const introCtx = runInNewContext(`${addIntroFn[0]}\naddIntro`, {
    originHostname: (x) => x,
    agentNames: (ids) => ids,
  });
  assert.equal(
    introCtx({ allow: [], ask, tokens: ["buildbox"] }),
    "Stores it for team.example.com only and lets buildbox use it. You sign the sealed secret's hash.",
  );
  assert.equal(
    introCtx({
      allow: [{ host: "read.example.com", methods: ["GET"], path: "/v1/**" }],
      ask: [{ host: "write.example.com", methods: ["DELETE"], path: "/v1/*" }],
      tokens: [],
    }),
    "Stores it for read.example.com, write.example.com only and no machine uses it yet. You sign the sealed secret's hash.",
  );
  assert.match(app, /\bask:\s*"Ask rules"/);
  assert.match(app, /case "allow":\s*\n\s*case "ask":\s*\n\s*case "deny":/);
});

test("cloud-job block dialog retains disconnected/linked runs, preselects linked run, and shows run id + hint (#160)", () => {
  const app = readFileSync(new URL("./assets/app.js", import.meta.url), "utf8");
  const shortFn = app.match(/^function shortRunId\([^)]*\) \{[\s\S]*?^\}/m);
  const titleFn = app.match(/^function formatBlockChoiceTitle\([^)]*\) \{[\s\S]*?^\}/m);
  const jobRunsFn = app.match(/^function jobRuns\([^)]*\) \{[\s\S]*?^\}/m);
  const openFn = app.match(/^function openBlockDialog\([^)]*\) \{[\s\S]*?^\}/m);
  assert.ok(shortFn && titleFn && jobRunsFn && openFn);

  const rendered = [];
  const elems = {
    "block-submit": { textContent: "", className: "" },
    "block-dialog-title": { textContent: "" },
    "block-what": { hidden: false },
    "block-targets": { hidden: true },
    "block-choices": {},
    "block-dialog": {},
  };
  const h = (tag, attrs, ...children) => ({ tag, attrs: attrs || {}, children: children.flat(Infinity) });
  const ctx = runInNewContext(
    `let blockPick = null;\n${shortFn[0]}\n${titleFn[0]}\n${jobRunsFn[0]}\n${openFn[0]}\n({ jobRuns, openBlockDialog, getPick: () => blockPick })`,
    {
      rm: { reveal: (s) => s },
      runBlocks: () => [],
      blockLeft: () => "1 h",
      fmtTime: () => "12:00",
      $: (id) => elems[id],
      h,
      fill: (_el, ...items) => { rendered.length = 0; rendered.push(...items.flat(Infinity).filter(Boolean)); },
      showDialog: () => {},
    },
  );
  const trust = {
    id: "web-deploy",
    agent_id: "ci-web",
    runs: [
      { instance_id: "jwt:web-deploy:run:1002", display_hint: "octo/web@refs/heads/main", connected_at: "2026-12-26T12:01:00Z", connected: true },
      { instance_id: "jwt:web-deploy:run:1001", display_hint: "octo/web@refs/heads/main", connected_at: "2026-12-26T12:00:00Z", connected: false },
    ],
  };
  // Disconnected run from approval link that isn't in trust.runs at all (e.g. after proxy restart).
  const runs = ctx.jobRuns(trust, "jwt:web-deploy:run:999");
  assert.deepEqual([...runs.map((r) => r.id)], ["jwt:web-deploy:run:1002", "jwt:web-deploy:run:1001", "jwt:web-deploy:run:999"]);
  ctx.openBlockDialog("ci-web", null, runs, false, "jwt:web-deploy:run:999");
  assert.deepEqual({ ...ctx.getPick().target }, { agent_id: "ci-web", instance_id: "jwt:web-deploy:run:999" });

  // Disconnected run retained in trust.runs is preselected with BOTH run id and display hint.
  const runs2 = ctx.jobRuns(trust, "jwt:web-deploy:run:1001");
  ctx.openBlockDialog("ci-web", null, runs2, false, "jwt:web-deploy:run:1001");
  assert.deepEqual({ ...ctx.getPick().target }, { agent_id: "ci-web", instance_id: "jwt:web-deploy:run:1001" });
  const titles = rendered.map((label) => label.children[1].children[0].children.join(""));
  assert.deepEqual(titles, [
    "Every run",
    "run:1002 · octo/web@refs/heads/main",
    "run:1001 · octo/web@refs/heads/main",
  ]);
  const hints = rendered.map((label) => label.children[1].children[1].children.join(""));
  assert.equal(hints[1], "Connected 12:00");
  assert.equal(hints[2], "Not connected · last seen 12:00");

  // Bare forwarder group link fw:<tok>:g_<group> preselects active fw:<tok>:g_<group>/* choice.
  const fwRuns = [{ id: "fw:tok12345678:g_work/*", hint: "work-session", at: "2026-12-26T12:01:00Z", connected: true, block: null }];
  ctx.openBlockDialog("laptop", null, fwRuns, true, "fw:tok12345678:g_work");
  assert.deepEqual({ ...ctx.getPick().target }, { agent_id: "laptop", instance_id: "fw:tok12345678:g_work/*" });
});

test("setup validates the vault's input format before prompting for a passkey", async () => {
  const app = readFileSync(new URL("./assets/app.js", import.meta.url), "utf8");
  const handler = app.match(/^async function setup\(ev\) \{[\s\S]*?^\}/m);
  assert.ok(handler);
  const hostedSecret = "0123456789ABCDEF0123456789";
  const setupCode = "7WHQ ISYB 6TII A2B3 C4D5 E6F7 GH".toLowerCase();
  for (const [hosted, code, valid] of [
    [true, hostedSecret, true],
    [false, setupCode, true],
    [false, hostedSecret, false],
    [true, setupCode, false],
  ]) {
    const prompt = new Error("first passkey prompt");
    let prompts = 0;
    const setup = runInNewContext(`${handler[0]}\nsetup`, {
      v, status: hosted ? { hosted_setup: true } : {}, markField() {}, PageError: Error,
      tapSteps() {},
      newPasskeyKEK() { prompts++; throw prompt; },
    });
    const form = { code: { value: code }, passkey_name: { value: "Phone" } };
    await assert.rejects(setup({ target: form }), valid ? (err) => err === prompt : /setup_code/);
    assert.equal(prompts, valid ? 1 : 0);
  }
});

test("newPasskeyKEK and prfOutput scope missing-PRF guidance to newly created credentials", async () => {
  const app = readFileSync(new URL("./assets/app.js", import.meta.url), "utf8");
  const prfConst = app.match(/^const NEW_PASSKEY_PRF_UNSUPPORTED = [^\n]+$/m);
  const prfFn = app.match(/^function prfOutput\([^)]*\) \{[\s\S]*?^\}/m);
  const newKeyConst = app.match(/^const NEW_KEY_TAP = [^\n]+$/m);
  const kekFn = app.match(/^async function newPasskeyKEK\([^)]*\) \{[\s\S]*?^\}/m);
  const setupFn = app.match(/^async function setup\(ev\) \{[\s\S]*?^\}/m);
  assert.ok(prfConst && prfFn && newKeyConst && kekFn && setupFn);

  const wantNewMsg = "This passkey can’t unlock the vault because it didn’t provide WebAuthn PRF. Try a hardware security key with PRF in a compatible browser, or a platform passkey that supports PRF. If your password manager saved a passkey during this attempt, delete only that new passkey before trying again.";
  const wantExistingMsg = "the passkey returned no PRF output; use an authenticator with the WebAuthn PRF extension";

  class PageError extends Error {
    constructor(code, message) {
      super(message);
      this.code = code;
    }
  }

  const fakeReg = { credential_id: "new-cred-id", client_data_json: "e30", authenticator_data: "AA", public_key: "AA", alg: -7 };
  const prfSalt = new Uint8Array(32).fill(7);
  const prfBytes = new Uint8Array(32).fill(9);
  const wantKek = await v.deriveKEK(prfBytes);

  function loadHarness({ createExt, followupExt }) {
    let creates = 0;
    let followups = 0;
    let extras = 0;
    let apiCalls = 0;
    const platformPasskeys = new Set();
    const ctx = runInNewContext(
      `${prfConst[0]}\n${prfFn[0]}\n${newKeyConst[0]}\n${kekFn[0]}\n${setupFn[0]}\n({ prfOutput, newPasskeyKEK, setup })`,
      {
        v,
        PageError,
        Uint8Array,
        platformPasskeys,
        status: {},
        markField() {},
        tapSteps() {
          return {
            next: () => ({ n: 1 }),
            extra: () => { extras++; },
          };
        },
        registrationJSON: () => fakeReg,
        async createTap() {
          creates++;
          return { authenticatorAttachment: "cross-platform", getClientExtensionResults: () => createExt };
        },
        async tap(_opts, fn) { return fn(); },
        async getAssertion() {
          followups++;
          return { getClientExtensionResults: () => followupExt };
        },
        async api() { apiCalls++; return {}; },
      },
    );
    return { ...ctx, counts: () => ({ creates, followups, extras, apiCalls }) };
  }

  // Already-enrolled passkey PRF failure keeps its existing message and code.
  const enrolled = loadHarness({ createExt: {}, followupExt: {} });
  assert.throws(
    () => enrolled.prfOutput({ getClientExtensionResults: () => ({}) }),
    (err) => err instanceof PageError && err.code === "prf_unsupported" && err.message === wantExistingMsg,
  );

  // Missing PRF at creation stops after create with the new-credential copy.
  for (const createExt of [{}, { prf: { enabled: false } }]) {
    const h = loadHarness({ createExt, followupExt: {} });
    await assert.rejects(
      h.newPasskeyKEK("Bitwarden", prfSalt, [], { next: () => 1, extra() { throw new Error("unexpected extra tap"); } }),
      (err) => err instanceof PageError && err.code === "prf_unsupported" && err.message === wantNewMsg,
    );
    assert.deepEqual(h.counts(), { creates: 1, followups: 0, extras: 0, apiCalls: 0 });
  }

  // Missing PRF on the new passkey's follow-up tap uses the same new-credential copy.
  for (const followupExt of [{}, { prf: { results: {} } }]) {
    const h = loadHarness({ createExt: { prf: { enabled: true } }, followupExt });
    let extraSteps = 0;
    await assert.rejects(
      h.newPasskeyKEK("Second tap", prfSalt, [], { next: () => 1, extra() { extraSteps++; } }),
      (err) => err instanceof PageError && err.code === "prf_unsupported" && err.message === wantNewMsg,
    );
    assert.equal(extraSteps, 1);
    assert.deepEqual(h.counts(), { creates: 1, followups: 1, extras: 0, apiCalls: 0 });
  }

  // Extra-tap success derives the KEK from the follow-up assertion's PRF output.
  {
    const h = loadHarness({ createExt: { prf: { enabled: true } }, followupExt: { prf: { results: { first: prfBytes.slice().buffer } } } });
    let extraSteps = 0;
    const res = await h.newPasskeyKEK("Extra tap ok", prfSalt, [], { next: () => 1, extra() { extraSteps++; } });
    assert.equal(extraSteps, 1);
    assert.deepEqual(h.counts(), { creates: 1, followups: 1, extras: 0, apiCalls: 0 });
    assert.equal(res.reg, fakeReg);
    assert.deepEqual(res.kek, wantKek);
  }

  // Ordinary create-PRF success needs no follow-up tap.
  {
    const h = loadHarness({ createExt: { prf: { enabled: true, results: { first: prfBytes.slice().buffer } } }, followupExt: {} });
    const res = await h.newPasskeyKEK("Direct ok", prfSalt, [], { next: () => 1, extra() { throw new Error("unexpected extra tap"); } });
    assert.deepEqual(h.counts(), { creates: 1, followups: 0, extras: 0, apiCalls: 0 });
    assert.equal(res.reg, fakeReg);
    assert.deepEqual(res.kek, wantKek);
  }

  // Shared first-setup flow surfaces the same new-credential copy on both PRF failure branches without posting to /v1/actions.
  const setupCode = "7WHQ ISYB 6TII A2B3 C4D5 E6F7 GH";
  for (const [createExt, followupExt, wantFollowups] of [
    [{}, {}, 0],
    [{ prf: { enabled: true } }, {}, 1],
  ]) {
    const h = loadHarness({ createExt, followupExt });
    const form = { code: { value: setupCode }, passkey_name: { value: "Phone" } };
    await assert.rejects(
      h.setup({ target: form }),
      (err) => err instanceof PageError && err.code === "prf_unsupported" && err.message === wantNewMsg,
    );
    assert.deepEqual(h.counts(), { creates: 1, followups: wantFollowups, extras: wantFollowups, apiCalls: 0 });
  }
});

test("tapSteps keeps 4-5 range until create returns, then locks exact 4 or 5 with one-time insertion", async () => {
  const app = readFileSync(new URL("./assets/app.js", import.meta.url), "utf8");
  const tapStepsFn = app.match(/^function tapSteps\([^)]*\) \{[\s\S]*?^\}/m);
  const prfConst = app.match(/^const NEW_PASSKEY_PRF_UNSUPPORTED = [^\n]+$/m);
  const prfFn = app.match(/^function prfOutput\([^)]*\) \{[\s\S]*?^\}/m);
  const newKeyConst = app.match(/^const NEW_KEY_TAP = [^\n]+$/m);
  const kekFn = app.match(/^async function newPasskeyKEK\([^)]*\) \{[\s\S]*?^\}/m);
  assert.ok(tapStepsFn && prfConst && prfFn && newKeyConst && kekFn);

  const prfSalt = new Uint8Array(32).fill(3);
  const prfBytes = new Uint8Array(32).fill(5);
  const fakeReg = { credential_id: "cred-1", client_data_json: "e30", authenticator_data: "AA", public_key: "AA", alg: -7 };

  function loadStepsHarness({ createExt, followupExt }) {
    const seenTaps = [];
    const ctx = runInNewContext(
      `${tapStepsFn[0]}\n${prfConst[0]}\n${prfFn[0]}\n${newKeyConst[0]}\n${kekFn[0]}\n({ tapSteps, newPasskeyKEK, NEW_KEY_TAP })`,
      {
        v,
        PageError: Error,
        Uint8Array,
        platformPasskeys: new Set(),
        registrationJSON: () => fakeReg,
        async createTap(_name, _salt, _excl, step, prompt) {
          seenTaps.push({ kind: "create", step, prompt });
          return { authenticatorAttachment: "cross-platform", getClientExtensionResults: () => createExt };
        },
        async tap(opts, fn) {
          seenTaps.push({ kind: "extra", title: opts.title, step: opts.step, rows: opts.rows, rowsTitle: opts.rowsTitle, describeApprove: opts.describeApprove, prompt: opts.prompt });
          return fn();
        },
        async getAssertion() {
          return { getClientExtensionResults: () => followupExt };
        },
      },
    );
    return { ...ctx, seenTaps };
  }

  // Direct PRF at create: taps 1-2 show max=5 (4-5), taps 3-4 lock exact 4.
  {
    const h = loadStepsHarness({ createExt: { prf: { enabled: true, results: { first: prfBytes.slice().buffer } } }, followupExt: {} });
    const steps = h.tapSteps(["Read the vault key", "Create the new passkey", "Prove you hold the new passkey", "Approve adding the passkey"], { max: 5 });
    const s1 = steps.next();
    assert.equal(s1.n, 1);
    assert.equal(s1.names.length, 4);
    assert.equal(s1.max, 5);
    await h.newPasskeyKEK("Direct Key", prfSalt, [], steps, { createPrompt: "create-p", readPrompt: "read-p" });
    assert.equal(h.seenTaps.length, 1);
    assert.equal(h.seenTaps[0].step.n, 2);
    assert.equal(h.seenTaps[0].step.max, 5);
    assert.equal(h.seenTaps[0].prompt, "create-p");
    const s3 = steps.next();
    const s4 = steps.next();
    assert.equal(s3.n, 3);
    assert.equal(s3.names.length, 4);
    assert.equal(s3.max, undefined);
    assert.equal(s4.n, 4);
    assert.equal(s4.names.length, 4);
    assert.equal(s4.max, undefined);
  }

  // Extra PRF tap: inserts NEW_KEY_TAP once at index 2, clears max, taps 3-5 lock exact 5, includes passkey name row.
  {
    const h = loadStepsHarness({ createExt: { prf: { enabled: true } }, followupExt: { prf: { results: { first: prfBytes.slice().buffer } } } });
    const steps = h.tapSteps(["Read the vault key", "Create the new passkey", "Prove you hold the new passkey", "Approve adding the passkey"], { max: 5 });
    steps.next();
    await h.newPasskeyKEK("Long Backup Key", prfSalt, [], steps, { createPrompt: "create-p", readPrompt: "read-p" });
    assert.equal(h.seenTaps.length, 2);
    assert.equal(h.seenTaps[1].step.n, 3);
    assert.equal(h.seenTaps[1].step.names.length, 5);
    assert.equal(h.seenTaps[1].step.max, undefined);
    assert.equal(h.seenTaps[1].step.names.filter((n) => n === h.NEW_KEY_TAP).length, 1);
    assert.deepEqual(Array.from(h.seenTaps[1].rows, (r) => [...r]), [["Passkey name", "Long Backup Key"]]);
    assert.equal(h.seenTaps[1].rowsTitle, "The new passkey");
    assert.equal(h.seenTaps[1].describeApprove, true);
    assert.equal(h.seenTaps[1].prompt, "read-p");
    const s4 = steps.next();
    const s5 = steps.next();
    assert.equal(s4.n, 4);
    assert.equal(s4.names.length, 5);
    assert.equal(s4.max, undefined);
    assert.equal(s5.n, 5);
    assert.equal(s5.names.length, 5);
    assert.equal(s5.max, undefined);
  }

  // Plain tapSteps without max (first setup, Approve only, other flows) never sets max
  // and keeps shared first setup's late-PRF tap free of Add-passkey rows/aria opt-in.
  {
    const h = loadStepsHarness({ createExt: { prf: { enabled: true } }, followupExt: { prf: { results: { first: prfBytes.slice().buffer } } } });
    const steps = h.tapSteps(["Create the passkey", "Set up the vault"]);
    await h.newPasskeyKEK("First", prfSalt, [], steps);
    assert.equal(h.seenTaps.length, 2);
    assert.equal(h.seenTaps[0].step.max, undefined);
    assert.equal(h.seenTaps[0].prompt, undefined);
    assert.equal(h.seenTaps[1].rows, undefined);
    assert.equal(h.seenTaps[1].rowsTitle, undefined);
    assert.equal(h.seenTaps[1].describeApprove, undefined);
    assert.equal(h.seenTaps[1].prompt, "Tap the new passkey.");
    const s3 = steps.next();
    assert.equal(s3.n, 3);
    assert.equal(s3.names.length, 3);
    assert.equal(s3.max, undefined);
  }

  // Final Add-passkey approval prompt retains eligible unlocking passkey names alongside role and Last tap to submit copy.
  const promptsDef = app.match(/^const ADD_PASSKEY_PROMPTS = \{[\s\S]*?^\};/m);
  assert.ok(promptsDef);
  const prompts = runInNewContext(`${promptsDef[0]}\nADD_PASSKEY_PROMPTS`, {});
  assert.equal(
    prompts.approveAdd(["Phone", "YubiKey 5"]),
    "Use a passkey that already unlocks the vault: Phone, YubiKey 5. Last tap to submit.",
  );
  assert.equal(
    prompts.approveAdd([]),
    "Use a passkey that already unlocks the vault. Last tap to submit.",
  );
});

test("canonicalize rejects what the proxy process rejects", () => {
  for (const bad of [1.5, -0, 2 ** 53, NaN, Infinity, "\ud800", undefined, () => 1]) {
    assert.throws(() => v.canonicalize({ kind: "x", n: bad }));
  }
  let deep = 0;
  for (let i = 0; i < 40; i++) deep = [deep];
  assert.throws(() => v.canonicalize({ kind: "x", deep }));
});

test("base64url", () => {
  const all = Uint8Array.from({ length: 256 }, (_, i) => i);
  assert.deepEqual(d(v.b64u(all)), all);
  assert.throws(() => d("ab+c"));
  assert.throws(() => d("abc="));
  assert.throws(() => d("a"));
});

// internal/webauthn TestOfferVector pins the same output (docs/formats.md, "Passkey offers").
test("passkey offer challenge and code", async () => {
  const offerId = Uint8Array.from({ length: 16 }, (_, i) => i);
  const publicKey = d(vectors.passkey_mac.public_key);
  const challenge = await v.offerChallenge(offerId, publicKey);
  assert.equal(v.hex(challenge), "feb0439a54588791d54302c62f6185cc9c6f12b2471c3a17c143b7ef0867dd05");
  assert.equal(v.offerCode(challenge), "7296 4506");
  assert.equal(v.offerCode(new Uint8Array([0, 0, 0, 7])), "0000 0007");
  assert.equal(v.offerCode(new Uint8Array([255, 255, 255, 255])), "9496 7295");
});

// internal/vault TestVectors pins the app pairing (docs/formats.md, "Passkey
// offers" and "Vault crypto"): the offer challenge over the unwrap key, and
// the vault key sealed to it with the vector's ephemeral key.
test("app pairing: offer challenge, code and sealed vault key", async () => {
  const a = vectors.app_pairing;
  const challenge = await v.offerChallenge(d(a.offer_id), d(a.public_key), d(a.unwrap_key));
  assert.equal(v.b64u(challenge), a.challenge);
  assert.equal(v.offerCode(challenge), a.code);
  assert.equal(new TextDecoder().decode(v.appVaultKeyInfo(a.credential_id)), a.info);
  const ephemeral = await pairOf(d(a.ephemeral_sk), d(a.wrapped_vault_key).subarray(0, 65));
  assert.equal(v.b64u(await v.sealAppVaultKey(d(a.unwrap_key), a.credential_id, d(a.vault_key), ephemeral)), a.wrapped_vault_key);
});

// A vault-assigned credential id (C149): the preset's name, "-" and 8
// characters of the suffix alphabet, never one taken refuses.
test("assignCredentialId", () => {
  const id = v.assignCredentialId("github", () => false);
  assert.match(id, /^github-[abcdefghijkmnpqrstuvwxyz23456789]{8}$/);
  assert.match(id, v.CREDENTIAL_ID);
  const seen = new Set(Array.from({ length: 2000 }, () => v.assignCredentialId("openai", () => false)));
  assert.equal(seen.size, 2000);

  // Each byte picks one of 32 characters by its low five bits.
  const fixed = (...draws) => {
    let i = 0;
    return (n) => Uint8Array.from({ length: n }, () => draws[i++ % draws.length]);
  };
  assert.equal(v.assignCredentialId("aws", () => false, fixed(0)), "aws-aaaaaaaa");
  assert.equal(v.assignCredentialId("aws", () => false, fixed(31, 255)), "aws-99999999");
  // A taken id is drawn again; an id still taken after every draw throws.
  let tries = 0;
  const again = v.assignCredentialId("github", () => ++tries < 3);
  assert.equal(tries, 3);
  assert.match(again, /^github-/);
  assert.throws(() => v.assignCredentialId("github", () => true), /no free credential id/);
  // The prefix keeps the id within the rule's 64 characters.
  assert.equal(v.assignCredentialId("x".repeat(80), () => false).length, 64);
  assert.match(v.assignCredentialId("pydantic-ai-gateway", () => false), /^pydantic-ai-gateway-[a-z2-9]{8}$/);
  assert.match(v.assignCredentialId("", () => false), /^custom-/);
});

test("seal key: the page's seal and the offer code reproduce docs/testdata/seal_key.json", async () => {
  const file = JSON.parse(readFileSync(new URL("../../docs/testdata/seal_key.json", import.meta.url), "utf8"));
  const u = (s) => v.fromB64u(s);
  for (const c of file.cases) {
    const ephemeral = await derivedPair(u(c.ikm_e));
    const info = c.offer_id ? v.credentialOfferInfo(u(c.offer_id), c.preset) : v.addInfo(c.credential_id);
    assert.equal(new TextDecoder().decode(info), c.info, c.name);
    const sealed = c.offer_id
      ? await v.hpkeSeal({ recipient: u(file.pk), info, plaintext: new TextEncoder().encode(c.plaintext), ephemeral })
      : await v.sealForAdd(u(file.pk), c.credential_id, new TextEncoder().encode(c.plaintext), ephemeral);
    assert.equal(v.b64u(sealed.enc), c.enc, c.name);
    assert.equal(v.b64u(sealed.ciphertext), c.ciphertext, c.name);
    assert.equal(await v.sealedSha256(sealed.enc, sealed.ciphertext), c.sealed_sha256, c.name);
    if (c.code) assert.equal(await v.credentialOfferCode(u(c.offer_id), c.sealed_sha256), c.code, c.name);
  }
});

test("seal key: a batch's value infos and code reproduce docs/testdata/seal_key.json", async () => {
  const { batch } = JSON.parse(readFileSync(new URL("../../docs/testdata/seal_key.json", import.meta.url), "utf8"));
  const sealed = await v.batchSealedSha256(batch.value_sealed_sha256);
  assert.equal(sealed, batch.sealed_sha256);
  assert.equal(await v.credentialOfferCode(v.fromB64u(batch.offer_id), sealed), batch.code);
});

// derivedPair imports a vector's ephemeral key pair, sk_e and pk_e, as
// WebCrypto ECDH keys.
async function derivedPair(ikmE) {
  const file = JSON.parse(readFileSync(new URL("../../docs/testdata/seal_key.json", import.meta.url), "utf8"));
  const c = file.cases.find((x) => x.ikm_e === v.b64u(ikmE));
  return pairOf(v.fromB64u(c.sk_e), v.fromB64u(c.pk_e));
}

// pairOf imports a P-256 key pair, the scalar sk and the uncompressed point
// pk, as WebCrypto ECDH keys.
async function pairOf(sk, pk) {
  const jwk = { kty: "EC", crv: "P-256", x: v.b64u(pk.subarray(1, 33)), y: v.b64u(pk.subarray(33)) };
  const alg = { name: "ECDH", namedCurve: "P-256" };
  return {
    privateKey: await crypto.subtle.importKey("jwk", { ...jwk, d: v.b64u(sk) }, alg, false, ["deriveBits"]),
    publicKey: await crypto.subtle.importKey("jwk", jwk, alg, true, []),
  };
}

test("a custom offer with fields shows them and its query placement in red, and signs them", () => {
  const app = readFileSync(new URL("./assets/app.js", import.meta.url), "utf8");
  const fn = (name) => app.match(new RegExp(`function ${name}\\([^\\n]*\\{[\\s\\S]*?\\n\\}`))[0];
  const ctx = runInNewContext(`${["queryRows", "keyRules", "widenings", "addAction"].map(fn).join("\n")}\n({ keyRules, widenings, addAction })`, {
    CUSTOM_PRESET: "custom",
    h: (tag, attrs, ...children) => ({ tag, attrs, children }),
    v,
    pageHost: (x) => x,
    mono: (x) => x,
    ruleText: (r) => r.path,
    injectText: (i) => i.host,
  });
  const fields = [{ name: "app_key", kind: "secret", env: "APP_KEY" }];
  const inject = [{ host: "api.example.com", scheme: "fields", place: [{ in: "query", name: "apikey", value: "{app_key}" }] }];
  const offer = { preset: "custom", hosts: ["api.example.com"], allow: [], ask: [], deny: [], inject, env: ["APP_KEY"], fields };
  const rows = JSON.parse(JSON.stringify(ctx.widenings(offer)));
  assert.deepEqual(rows.map(([label]) => label), ["Hosts", "Sent in the URL", "Fields", "How the key is sent", "Placeholder names"]);
  assert.match(JSON.stringify(rows[1]), /api\.example\.com \?apikey=/);
  const rules = ctx.keyRules({ preset: { name: "custom" }, offer });
  assert.deepEqual(JSON.parse(JSON.stringify(ctx.addAction({ id: "custom-x", ...rules }).fields)), fields);
});

test("field lines round-trip, and a secret typed beside its name is refused without being repeated", () => {
  const text = "client_id identifier abc.access env=CLIENT_ID\napp_key secret env=APP_KEY\npin secret";
  const fields = v.parseFieldLines(`\n${text}\n`);
  assert.deepEqual(fields, [
    { name: "client_id", kind: "identifier", value: "abc.access", env: "CLIENT_ID" },
    { name: "app_key", kind: "secret", env: "APP_KEY" },
    { name: "pin", kind: "secret" },
  ]);
  assert.equal(v.fieldLines(fields), text);
  assert.deepEqual(v.fieldsEnv(fields), ["APP_KEY", "CLIENT_ID"]);
  assert.deepEqual(v.parseFieldLines(""), []);
  for (const bad of ["app_key", "App secret", "app_key secret hunter2", "app_key secret hunter2 env=A", "app_key secret env=1A", "id identifier", "id identifier a b", "a secret\na secret", "a public x"]) {
    assert.throws(() => v.parseFieldLines(bad), (err) => err instanceof v.FieldError && !err.message.includes("hunter2"), bad);
  }
});

test("placement lines round-trip and leave the single-secret lines alone", () => {
  for (const [line, place] of [
    ["header X-App-Key <- app_key", { in: "header", name: "X-App-Key", value: "{app_key}" }],
    ["header Authorization <- Key {id}:{app_key}", { in: "header", name: "Authorization", value: "Key {id}:{app_key}" }],
    ["basic id:app_key", { in: "basic", value: "{id}:{app_key}" }],
    ["query apikey <- app_key", { in: "query", name: "apikey", value: "{app_key}" }],
  ]) {
    assert.deepEqual(v.parsePlace(`api.example.com ${line}`), { host: "api.example.com", place });
    assert.equal(v.placeText(place), line);
  }
  for (const line of ["api.example.com bearer", "api.example.com header x-api-key", "api.example.com basic x-access-token", "api.example.com query apikey"]) assert.equal(v.parsePlace(line), null);
});

test("checkFields and fieldsSecret refuse what the proxy process would", () => {
  const fields = [{ name: "id", kind: "identifier", value: "a" }, { name: "key", kind: "secret" }, { name: "pin", kind: "secret" }];
  const inject = (...values) => [{ host: "a.example.com", scheme: "fields", place: values.map((value, i) => ({ in: "header", name: `X-${i}`, value })) }];
  assert.equal(v.checkFields(fields, inject("{id}", "{key}", "{pin}")), "");
  assert.equal(v.checkFields([], [{ host: "a.example.com", scheme: "bearer" }]), "");
  assert.match(v.checkFields([], inject("{key}")), /name the fields/);
  assert.match(v.checkFields(fields, [{ host: "a.example.com", scheme: "bearer" }]), /what sends each one/);
  assert.match(v.checkFields(fields, inject("{key}")), /nothing sends the field pin/);
  assert.match(v.checkFields(fields, inject("{key}", "{pin}", "{other}")), /no field is named other/);
  assert.match(v.checkFields(fields.slice(0, 1), inject("{id}")), /at least one secret/);
  assert.equal(v.fieldsSecret(fields, new Map([["key", "a\"b"], ["pin", "1"]])), '{"key":"a\\"b","pin":"1"}');
  for (const bad of ["", "secret value ", "secret\nvalue", "s".repeat(4097), "sécret"]) {
    assert.throws(() => v.fieldsSecret(fields, new Map([["key", bad], ["pin", "1"]])), (err) => err instanceof v.FieldError && (!bad || !err.message.includes(bad)));
  }
});
