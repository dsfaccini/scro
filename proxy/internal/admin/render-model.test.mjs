// Runs every case of docs/testdata/render-model.json through the vault
// page's render-model validator, rows, grant and digest
// (docs/vault-relay.md §6), and checks the page's other ceremony logic. Run
// with `make test-js`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as rm from "./assets/render-model.js";
import { b64u, canonicalize } from "./assets/vault.js";

const file = JSON.parse(readFileSync(new URL("../../docs/testdata/render-model.json", import.meta.url), "utf8"));
const REASONS = ["size", "version", "shape", "bound", "canonical", "binding", "pointer", "grant", "reserved"];

// expand appends each pad's copies to the array its pointer names (§6, "Padding").
function expand(model, pads) {
  const out = structuredClone(model);
  for (const pad of pads || []) {
    const list = rm.resolve(out, pad.at);
    assert.ok(Array.isArray(list), `pad ${pad.at} names an array`);
    for (let i = 0; i < pad.copies; i++) list.push(structuredClone(pad.element));
  }
  return out;
}

test("the vectors cover every reason and every ceremony", () => {
  const valid = file.cases.filter((c) => c.verdict === "valid");
  assert.deepEqual([...new Set(valid.map((c) => c.model.ceremony))].sort(), [...rm.CEREMONIES].sort());
  assert.deepEqual([...new Set(file.cases.filter((c) => c.verdict === "invalid").map((c) => c.reason))].sort(), [...REASONS].sort());
  for (const name of ["signin", "signin-nonce-mismatch", "signin-no-origin", "signin-gate"]) {
    assert.ok(file.cases.some((c) => c.name === name), `case ${name}`);
  }
});

for (const c of file.cases) {
  test(`${c.verdict} ${c.name}`, async () => {
    const model = expand(c.model, c.pad);
    if (c.expanded_bytes !== undefined) assert.equal(new TextEncoder().encode(JSON.stringify(model)).length, c.expanded_bytes);
    if (c.verdict === "invalid") {
      assert.throws(() => rm.validateModel(model), (err) => err instanceof rm.Invalid && err.reason === c.reason);
      if (c.pad) assert.doesNotThrow(() => rm.validateModel(model, { skipSize: true }), "only the whole-model bound refuses a padded case");
      return;
    }
    const v = rm.validateModel(model);
    const rows = rm.rowsOf(v.change, "change", v.sections);
    let grant = null;
    if (c.grant_choice) {
      const choice = v.choices.find((x) => x.width === c.grant_choice.width);
      assert.ok(choice, "the picked width is offered");
      grant = rm.grantText(model, choice, c.grant_choice.limit, c.grant_choice.audience);
      rows.push(...rm.rowsOf(JSON.parse(grant), "grant", [{ title: choice.label, items: choice.view }]));
    }
    assert.equal(grant, c.grant);
    assert.deepEqual(rows, c.rows);
    assert.equal(b64u(await rm.digest(model, grant)), c.challenge);
  });
}

const valid = (name) => structuredClone(file.cases.find((c) => c.name === name).model);

test("a model that is not JSON-shaped or carries markup", () => {
  for (const raw of [null, [], "x", 1]) assert.throws(() => rm.validateModel(raw), rm.Invalid);
  const markup = rm.validateModel(valid("markup-is-text"));
  assert.equal(markup.sections[0].title, "Lift <b>now</b>");
  // A lone surrogate in a member name of the signed text is not RFC 8785.
  const m = valid("branch-unfreeze");
  m.signed.change = m.signed.change.replace('"prRepo"', '"\\ud800"');
  assert.throws(() => rm.validateModel(m), (err) => err.reason === "canonical");
});

test("reveal shows invisible characters", () => {
  assert.equal(rm.reveal("main‮​\tx\ny\u0007"), "main⟨U+202E⟩⟨U+200B⟩\tx\ny⟨U+0007⟩");
});

test("the grant limit stays within the cap (including per-width choice.cap)", () => {
  const model = valid("approval-grant");
  const v = rm.validateModel(model);
  for (const limit of [{ minutes: 0, uses: 1 }, { minutes: 61, uses: 1 }, { minutes: 1, uses: 21 }, { minutes: 1.5, uses: 1 }, { minutes: "5", uses: 1 }]) {
    assert.throws(() => rm.grantText(model, v.choices[0], limit), RangeError);
  }
  const widthModel = valid("approval-grant-width-cap");
  const wv = rm.validateModel(widthModel);
  const exact = wv.choices.find((c) => c.width === "exact");
  const anyWorkflow = wv.choices.find((c) => c.width === "anyWorkflow");
  assert.deepEqual(rm.choiceCap(widthModel, exact), { minutes: 60, uses: 20 });
  assert.deepEqual(rm.choiceCap(widthModel, anyWorkflow), { minutes: 1440, uses: 20 });
  assert.throws(() => rm.grantText(widthModel, exact, { minutes: 61, uses: 5 }), RangeError);
  assert.throws(() => rm.grantText(widthModel, exact, { minutes: 60, uses: 21 }), RangeError);
  assert.doesNotThrow(() => rm.grantText(widthModel, exact, { minutes: 60, uses: 5 }));
  assert.doesNotThrow(() => rm.grantText(widthModel, anyWorkflow, { minutes: 1440, uses: 20 }));
});

function loadGrantHelpers() {
  const appSource = readFileSync(new URL("./assets/app.js", import.meta.url), "utf8");
  const chosenMatch = /function chosenGrant\(c\)\s*\{[\s\S]*?\n\}/.exec(appSource);
  const stepsMatch = /const GRANT_USE_STEPS = \[[^\]]+\];/.exec(appSource);
  const countsMatch = /function grantUseCounts\([\s\S]*?\n\}/.exec(appSource);
  assert.ok(chosenMatch && stepsMatch && countsMatch, "chosenGrant and grantUseCounts must exist in app.js");
  return new Function("rm", `${chosenMatch[0]}\n${stepsMatch[0]}\n${countsMatch[0]}\nreturn { chosenGrant, grantUseCounts };`)(rm);
}

test("Vault chosenGrant enforces per-width cap and preserves chosen.uses without &uses= fragment", () => {
  const { chosenGrant, grantUseCounts } = loadGrantHelpers();
  const widthModel = valid("approval-grant-width-cap");
  const v = rm.validateModel(widthModel);

  // Preserves chosen.uses (5) even when handoff has no &uses= fragment.
  const withoutFragment = chosenGrant({ model: widthModel, v, handoff: { kind: "approval" } });
  assert.equal(withoutFragment.choice.width, "exact");
  assert.equal(withoutFragment.minutes, 60);
  assert.equal(withoutFragment.uses, 5);

  // Prefers Gate-signed chosen.uses (5) over a tampered URL fragment (&uses=19).
  const withTamperedFragment = chosenGrant({ model: widthModel, v, handoff: { kind: "approval", uses: 19 } });
  assert.equal(withTamperedFragment.uses, 5);

  // When chosen.uses is absent, falls back to &uses= clamped to choice.cap.uses, else choice.cap.uses.
  const noChosenUses = structuredClone(widthModel);
  delete noChosenUses.grant.chosen.uses;
  noChosenUses.grant.choices.find((c) => c.width === "exact").cap = { minutes: 60, uses: 10 };
  const nv = rm.validateModel(noChosenUses);
  assert.equal(chosenGrant({ model: noChosenUses, v: nv, handoff: { kind: "approval", uses: 20 } }).uses, 10);
  assert.equal(chosenGrant({ model: noChosenUses, v: nv, handoff: { kind: "approval" } }).uses, 10);

  // Rejects chosen.minutes over choice.cap.minutes even when <= offer.cap.minutes.
  const overChoiceMinutes = structuredClone(widthModel);
  overChoiceMinutes.grant.chosen = { width: "exact", minutes: 240 };
  assert.equal(chosenGrant({ model: overChoiceMinutes, v, handoff: { kind: "approval" } }), null);

  // Rejects chosen.uses over choice.cap.uses.
  const overChoiceUses = structuredClone(widthModel);
  overChoiceUses.grant.chosen = { width: "exact", minutes: 60, uses: 21 };
  assert.equal(chosenGrant({ model: overChoiceUses, v, handoff: { kind: "approval" } }), null);

  // Rejects choice.cap exceeding offer.cap.
  const overOfferMinutes = structuredClone(widthModel);
  overOfferMinutes.grant.choices.find((c) => c.width === "exact").cap = { minutes: 1441, uses: 20 };
  assert.throws(() => rm.validateModel(overOfferMinutes), rm.Invalid);
  const overOfferUses = structuredClone(widthModel);
  overOfferUses.grant.choices.find((c) => c.width === "exact").cap = { minutes: 60, uses: 21 };
  assert.throws(() => rm.validateModel(overOfferUses), rm.Invalid);

  // Rejects chosen.minutes exceeding choice.cap.minutes even when <= offer.cap.minutes.
  const overChoiceChosenMinutes = structuredClone(widthModel);
  overChoiceChosenMinutes.grant.chosen = { width: "exact", minutes: 61, uses: 5 };
  assert.throws(() => rm.validateModel(overChoiceChosenMinutes), rm.Invalid);

  // grantUseCounts builds sorted unique steps up to cap including a custom chosen count.
  assert.deepEqual(grantUseCounts(20, 7), [1, 5, 7, 10, 20]);
  assert.deepEqual(grantUseCounts(1, 1), [1]);
});

test("the picker offers the policy's grant durations, or the defaults when the offer names none", () => {
  const appSource = readFileSync(new URL("./assets/app.js", import.meta.url), "utf8");
  const source = (re) => {
    const m = re.exec(appSource);
    assert.ok(m, `${re} is in app.js`);
    return m[0];
  };
  const { grantDurations, grantAllowsCustom, fmtMinutes } = new Function(`${[
    /const DEFAULT_GRANT_DURATIONS = [^\n]+/, /const GRANT_QUICK_PRESETS = [^\n]+/,
    /function grantDurations\([\s\S]*?\n\}/, /function grantAllowsCustom\([\s\S]*?\n\}/,
    /function durationAllowsCustom\([\s\S]*?\n\}/, /function fmtMinutes\([\s\S]*?\n\}/,
  ].map(source).join("\n")}\nreturn { grantDurations, grantAllowsCustom, fmtMinutes };`)();

  const { grant } = valid("approval-grant-policy-durations");
  assert.deepEqual(grant.durations, [30, 120, 600]);
  assert.deepEqual(grantDurations(grant, 1440, 120), [30, 120, 600, 1440]);
  assert.deepEqual(grantDurations(grant, 180, 45), [30, 45, 120, 180], "nothing over the cap, the cap, and the time picked");
  assert.deepEqual(grantDurations(grant, 120, 120), [30, 120], "each once");
  assert.deepEqual(grantDurations(grant, 15, 15), [15]);

  const older = valid("approval-grant-merge-any-pr").grant;
  assert.equal("durations" in older, false);
  assert.deepEqual(grantDurations(older, 1440, 240), [15, 60, 240, 480, 1440]);
  assert.deepEqual(grantDurations(older, 60, 45), [15, 45, 60]);

  // A policy's list may hold nothing under a short cap, so a typed time is there at every cap over 1 min.
  assert.deepEqual([1, 15, 60, 1440].map((cap) => grantAllowsCustom(grant, cap)), [false, true, true, true]);
  assert.deepEqual([1, 15, 60, 1440].map((cap) => grantAllowsCustom(older, cap)), [true, false, false, true]);
  assert.deepEqual([30, 60, 90, 1440].map(fmtMinutes), ["30 min", "1 h", "1 h 30 min", "24 h"]);
});

test("hand-offs", () => {
  assert.deepEqual(rm.parseHandoff("#approval=apr_AbCdEfGhIjKlMnOp"), { kind: "approval", ceremony: "approval", begin: "approval.begin", finish: "approval.finish", body: { approval_id: "apr_AbCdEfGhIjKlMnOp" } });
  assert.deepEqual(rm.parseHandoff("#approval=apr_AbCdEfGhIjKlMnOp&uses=5"), { kind: "approval", ceremony: "approval", begin: "approval.begin", finish: "approval.finish", body: { approval_id: "apr_AbCdEfGhIjKlMnOp" }, uses: 5 });
  for (const bad of ["#approval=apr_AbCdEfGhIjKlMnOp&uses=0", "#approval=apr_AbCdEfGhIjKlMnOp&uses=-1", "#approval=apr_AbCdEfGhIjKlMnOp&uses=abc"]) {
    assert.equal(rm.parseHandoff(bad).invalid, true, bad);
  }
  assert.deepEqual(rm.parseHandoff("#policy=m6KpsLe-xczT2uHo7_b9BA").body, { draft_id: "m6KpsLe-xczT2uHo7_b9BA" });
  assert.deepEqual(rm.parseHandoff("#unfreeze=octo/hello/12/1793533320000").body, { pr_repo: "octo/hello", pr: 12, frozen_at: 1793533320000 });
  assert.deepEqual(rm.parseHandoff("#signin=XWRrcnmAh46VnKOqsbi_xg").body, { nonce: "XWRrcnmAh46VnKOqsbi_xg" });
  for (const h of ["#approval=apr_short", "#approval=apr_AbCdEfGhIjKlMnOp&x", "#policy=xyz", "#unfreeze=octo/hello/0/1", "#unfreeze=Octo/hello/1/1", "#unfreeze=octo/hello/1/99999999999999999", "#signin="]) {
    assert.equal(rm.parseHandoff(h).invalid, true, h);
  }
  for (const h of ["", "#vault", "#passkeys", "#approvalz=x", "#unlock", "#unblock=laptop"]) assert.equal(rm.parseHandoff(h), null, h);
});

test("an approval group: its hand-off, its begin answer, its key and its digest (C487)", () => {
  const a = "apr_AAAAAAAAAAAAAAAA";
  const b = "apr_BBBBBBBBBBBBBBBB";
  assert.deepEqual(rm.parseHandoff(`#approvals=${a},${b}`), { kind: "approvals", ceremony: "approval.group", begin: "approvals.begin", finish: "approvals.finish", body: { approval_ids: [a, b] } });
  const eleven = Array.from({ length: 11 }, (_, i) => `apr_${String(i).padStart(16, "x")}`);
  for (const h of [`#approvals=${a}`, `#approvals=${a},${a}`, `#approvals=${a},apr_short`, `#approvals=${eleven.join(",")}`, `#approvals=${a},${b}&return=/policy`, "#approvals=x"]) {
    assert.deepEqual(rm.parseHandoff(h), { kind: "approvals", invalid: true }, h);
  }
  const model = { v: 1 };
  const id = "AAAAAAAAAAAAAAAAAAAAAA";
  assert.equal(rm.groupBeginAnswer({ ceremony_id: id, members: [{ approval_id: a, model }, { approval_id: b, model }] }, [a, b]).ceremony_id, id);
  for (const bad of [
    { ceremony_id: id, members: [{ approval_id: b, model }, { approval_id: a, model }] },
    { ceremony_id: id, members: [{ approval_id: a, model }] },
    { ceremony_id: id, members: [{ approval_id: a, model }, { approval_id: b, model, extra: 1 }] },
    { ceremony_id: id, model, members: [] },
  ]) assert.throws(() => rm.groupBeginAnswer(bad, [a, b]), rm.Invalid);

  const disable = { action: "workflow.manage", mode: "ask", targets: { repo: "octo/hello", workflow: "ci.yml" } };
  const intent = (actions) => ({ agentId: "laptop-claude", actions });
  const key = rm.groupKey(intent([disable]));
  assert.equal(key, JSON.stringify(["laptop-claude", "workflow.manage", "octo/hello"]));
  assert.equal(rm.groupKey(intent([{ ...disable, targets: { repo: "octo/hello", workflow: "release.yml" } }])), key);
  assert.equal(rm.groupKey(intent([disable, { action: "pr.merge", mode: "ask", targets: { repo: "octo/hello" } }])), null);
  assert.equal(rm.groupKey(intent([disable, { action: "read", mode: "allow", targets: { repo: "octo/other" } }])), null);
  assert.equal(rm.groupKey(intent([{ action: "repo.create", mode: "ask", targets: { owner: "octo" } }])), null);
});

test("the approval group challenge reproduces docs/testdata/approval_group.json", async () => {
  const vector = JSON.parse(readFileSync(new URL("../../docs/testdata/approval_group.json", import.meta.url), "utf8"));
  const members = vector.members.map((m) => ({ id: m.id, digest: Uint8Array.from(Buffer.from(m.digest, "base64url")) }));
  assert.equal(canonicalize({ approvals: vector.members.map((m) => ({ digest: m.digest, id: m.id })), kind: "approval.group" }), vector.change);
  assert.equal(b64u(await rm.approvalGroupChallenge(members)), vector.challenge);
});

test("a policy version or an unfreeze names the page to go back to, and nothing but a return path", () => {
  assert.deepEqual(rm.parseHandoff("#policy=m6KpsLe-xczT2uHo7_b9BA&return=/policy"),
    { kind: "policy", ceremony: "policy.version", begin: "policy.begin", finish: "policy.finish", body: { draft_id: "m6KpsLe-xczT2uHo7_b9BA" }, returnPath: "/policy" });
  assert.equal(rm.parseHandoff("#unfreeze=octo/hello/12/1&return=/approvals/apr_AbCdEfGhIjKlMnOp").returnPath, "/approvals/apr_AbCdEfGhIjKlMnOp");
  assert.deepEqual(rm.parseHandoff("#unfreeze=octo/hello/12/1793533320000&return=/approvals").body, { pr_repo: "octo/hello", pr: 12, frozen_at: 1793533320000 });
  assert.equal(rm.parseHandoff("#policy=m6KpsLe-xczT2uHo7_b9BA").returnPath, undefined);
  for (const h of ["#policy=m6KpsLe-xczT2uHo7_b9BA&return=//evil.example", "#unfreeze=octo/hello/12/1&return=https://evil.example/", "#unfreeze=octo/hello/12/1&return=/a?x=1",
    "#unfreeze=octo/hello/12/1&return=", "#policy=m6KpsLe-xczT2uHo7_b9BA&return=/policy&return=/x"]) {
    assert.deepEqual(rm.parseHandoff(h), { kind: h.slice(1, h.indexOf("=")), invalid: true }, h);
  }
  // An approval goes back to /approvals/<id>/next, and a sign-in to /signin: neither takes a return path.
  for (const h of ["#approval=apr_AbCdEfGhIjKlMnOp&return=/policy", "#signin=XWRrcnmAh46VnKOqsbi_xg&return=/policy"]) assert.equal(rm.parseHandoff(h).invalid, true, h);
});

test("an unlock hand-off goes back only to a page on the UI origin", () => {
  assert.deepEqual(rm.parseHandoff("#unlock=/approvals/apr_AbCdEfGhIjKlMnOp"), { kind: "unlock", ceremony: "vault.unlock", returnPath: "/approvals/apr_AbCdEfGhIjKlMnOp" });
  assert.equal(rm.parseHandoff("#unlock=/").returnPath, "/");
  const hostile = ["#unlock=", "#unlock=passkeys", "#unlock=//evil.example", "#unlock=/\\evil.example", "#unlock=/a//b", "#unlock=/../x", "#unlock=/a/", "#unlock=/a?x=1",
    "#unlock=/a#b", "#unlock=/%2F%2Fevil.example", "#unlock=https://evil.example", "#unlock=/a@evil.example", "#unlock=/a:b", "#unlock=/a b"];
  for (const h of hostile) assert.deepEqual(rm.parseHandoff(h), { kind: "unlock", ceremony: "vault.unlock", invalid: true }, h);
  assert.equal(rm.returnHref("https://scro.example", "/passkeys"), "https://scro.example/passkeys");
  assert.equal(rm.returnHref("https://scro.example", "/"), "https://scro.example/");
  assert.equal(rm.returnHref("http://localhost:3000", "/approvals/apr_AbCdEfGhIjKlMnOp"), "http://localhost:3000/approvals/apr_AbCdEfGhIjKlMnOp");
  for (const path of ["//evil.example", "/\\evil.example", "https://evil.example/", "passkeys", "/a?x", "", null]) assert.equal(rm.returnHref("https://scro.example", path), null, path);
  // No SCRO_PROXY_UI_ORIGIN, or one with more than an origin, goes nowhere.
  for (const ui of ["", "https://scro.example/", "https://scro.example/app", "https://user@scro.example", "https://scro.example?x", "https://scro.example#x", "javascript:alert(1)", "not a url", null]) {
    assert.equal(rm.returnHref(ui, "/passkeys"), null, ui);
  }
});

test("a model must belong to its hand-off", () => {
  const unfreeze = rm.validateModel(valid("branch-unfreeze"));
  const at = unfreeze.change.frozenAt;
  assert.equal(rm.handoffMismatch(rm.parseHandoff(`#unfreeze=octo/hello/12/${at}`), unfreeze.change, unfreeze.ceremony), null);
  assert.match(rm.handoffMismatch(rm.parseHandoff("#approval=apr_AbCdEfGhIjKlMnOp"), unfreeze.change, unfreeze.ceremony), /branch.unfreeze ceremony/);
  assert.match(rm.handoffMismatch(rm.parseHandoff(`#unfreeze=octo/hello/13/${at}`), unfreeze.change, unfreeze.ceremony), /another freeze/);
  const signin = rm.validateModel(valid("signin"));
  assert.equal(rm.signinMismatch(signin.change, "https://scro.example"), null);
  assert.ok(rm.signinMismatch(signin.change, "https://scro.example/"));
  assert.ok(rm.signinMismatch(signin.change, "https://SCRO.example"));
  assert.ok(rm.signinMismatch(signin.change, ""));
  const bt = rm.validateModel(valid("bundle-template-v1"));
  const btp = `bdp_${"B".repeat(22)}`;
  assert.deepEqual(rm.parseHandoff(`#bundle-template=${btp}&return=/approvals`), {
    kind: "bundle-template",
    ceremony: "bundle.template",
    begin: "bundle_template.begin",
    finish: "bundle_template.finish",
    body: { proposal_id: btp },
    returnPath: "/approvals",
  });
  assert.equal(rm.handoffMismatch(rm.parseHandoff(`#bundle-template=${btp}&return=/approvals`), bt.change, bt.ceremony), null);
  assert.match(rm.handoffMismatch(rm.parseHandoff(`#bundle-template=bdp_${"Z".repeat(22)}`), bt.change, bt.ceremony), /another bundle template proposal/);
  const ba = rm.validateModel(valid("bundle-activate"));
  const bai = `bda_${"A".repeat(22)}`;
  assert.deepEqual(rm.parseHandoff(`#bundle-activate=${bai}&return=/approvals`), {
    kind: "bundle-activate",
    ceremony: "bundle.activate",
    begin: "bundle_activate.begin",
    finish: "bundle_activate.finish",
    body: { activation_id: bai },
    returnPath: "/approvals",
  });
  assert.equal(rm.handoffMismatch(rm.parseHandoff(`#bundle-activate=${bai}&return=/approvals`), ba.change, ba.ceremony), null);
  assert.match(rm.handoffMismatch(rm.parseHandoff(`#bundle-activate=bda_${"Z".repeat(22)}`), ba.change, ba.ceremony), /another bundle activation/);
  assert.equal(rm.parseHandoff("#bundle-template=bad").invalid, true);
  assert.equal(rm.parseHandoff("#bundle-activate=bad").invalid, true);
  const br = rm.validateModel(valid("bundle-remove"));
  const bri = `bdr_${"C".repeat(22)}`;
  assert.deepEqual(rm.parseHandoff(`#bundle-remove=${bri}&return=/approvals`), {
    kind: "bundle-remove",
    ceremony: "bundle.remove",
    begin: "bundle_remove.begin",
    finish: "bundle_remove.finish",
    body: { removal_id: bri },
    returnPath: "/approvals",
  });
  assert.equal(rm.handoffMismatch(rm.parseHandoff(`#bundle-remove=${bri}`), br.change, br.ceremony), null);
  assert.match(rm.handoffMismatch(rm.parseHandoff(`#bundle-remove=bdr_${"Z".repeat(22)}`), br.change, br.ceremony), /another bundle removal/);
  assert.equal(rm.parseHandoff("#bundle-remove=bad").invalid, true);
});

test("relay answers", () => {
  assert.doesNotThrow(() => rm.beginAnswer({ ceremony_id: "XWRrcnmAh46VnKOqsbi_xg", model: {} }));
  for (const d of [null, {}, { ceremony_id: "x", model: {} }, { ceremony_id: "XWRrcnmAh46VnKOqsbi_xg", model: {}, extra: 1 }]) assert.throws(() => rm.beginAnswer(d));
  assert.doesNotThrow(() => rm.finishAnswer("approval", { ok: true }));
  assert.doesNotThrow(() => rm.finishAnswer("approval", { ok: true, auto_return: true }));
  assert.doesNotThrow(() => rm.finishAnswer("approval", { ok: true, skip_approval_done: true }));
  assert.doesNotThrow(() => rm.finishAnswer("approval", { ok: true, skip_approval_done: false }));
  assert.doesNotThrow(() => rm.finishAnswer("approval", { ok: true, auto_return: true, skip_approval_done: true }));
  assert.doesNotThrow(() => rm.finishAnswer("approvals", { ok: true, auto_return: true }));
  assert.doesNotThrow(() => rm.finishAnswer("approvals", { ok: true, skip_approval_done: true }));
  assert.doesNotThrow(() => rm.finishAnswer("approvals", { ok: true, auto_return: true, skip_approval_done: true }));
  assert.doesNotThrow(() => rm.finishAnswer("policy", { ok: true, version: 5 }));
  assert.doesNotThrow(() => rm.finishAnswer("bundle-template", { ok: true, name: "release-prep", version: 1, template_digest: "a".repeat(64) }));
  assert.doesNotThrow(() => rm.finishAnswer("bundle-activate", { ok: true, activation_id: `bda_${"A".repeat(22)}`, grant_ids: ["gr_1"], already_allowed_count: 1 }));
  assert.doesNotThrow(() => rm.finishAnswer("bundle-remove", { ok: true, name: "release-prep", version: 1, ended: 0 }));
  assert.doesNotThrow(() => rm.finishAnswer("signin", { code: "XWRrcnmAh46VnKOqsbi_xg" }));
  for (const [k, d] of [["approval", { ok: false }], ["approval", { ok: true, auto_return: false }], ["approval", { ok: true, skip_approval_done: "yes" }], ["approvals", { ok: true, auto_return: false, skip_approval_done: true }], ["approval", { ok: true, x: 1 }], ["policy", { ok: true }], ["policy", { ok: true, version: 0 }], ["policy", { ok: true, version: 5, auto_return: true }], ["policy", { ok: true, version: 5, skip_approval_done: true }], ["unfreeze", { ok: true, auto_return: true }], ["bundle-template", { ok: true, name: "x", version: 1, template_digest: "short" }], ["bundle-activate", { ok: true, activation_id: "bad", grant_ids: [], already_allowed_count: 0 }], ["bundle-remove", { ok: true, name: "release-prep", version: 1 }], ["bundle-remove", { ok: true, name: "Bad Name", version: 1, ended: 0 }], ["signin", { code: "../x" }], ["signin", { ok: true }]]) {
    assert.throws(() => rm.finishAnswer(k, d), undefined, JSON.stringify(d));
  }
  assert.equal(rm.refusalMessage({ error: "not_pending", message: "decided" }), "decided");
  assert.equal(rm.refusalMessage({ error: "x", message: "m", extra: 1 }), null);
  assert.equal(rm.refusalMessage({ error: "x", message: "m".repeat(600) }).length, 500);
});

// The record the proxy process would hold for the approval-grant intent.
function recordFor(model) {
  const intent = JSON.parse(model.signed.change);
  return {
    request_id: model.request_id, gate: model.gate, agent_id: intent.agentId, agent_addr: "203.0.113.7",
    credential_ids: ["github-acme", intent.credential.id], method: intent.request.method, url: intent.request.sentUrl,
    headers: {}, body_hmac: intent.request.bodyHmac, body_truncated: intent.request.bodyTruncated,
    arrived_at: "2026-11-01T12:00:00Z", held: true, viewer_addr: null,
  };
}

test("the request record checks every fact of vault-relay.md §3", () => {
  for (const name of ["approval-once", "approval-grant"]) {
    const model = valid(name);
    const intent = JSON.parse(model.signed.change);
    const record = recordFor(model);
    assert.ok(rm.recordChecks(model, intent, record).every((c) => c.ok), name);
    for (const [field, value] of [["agent_id", "other"], ["gate", "aws"], ["method", "POST "], ["url", intent.request.sentUrl.toLowerCase()],
      ["url", intent.request.sentUrl + "?"], ["body_hmac", "0".repeat(64)], ["body_truncated", true], ["credential_ids", ["github-acme"]], ["method", undefined]]) {
      if (field === "url" && value === intent.request.sentUrl) continue;
      const bad = { ...record, [field]: value };
      assert.ok(rm.recordChecks(model, intent, bad).some((c) => !c.ok), `${name}: ${field} ${JSON.stringify(value)}`);
    }
    assert.ok(rm.recordChecks(model, intent, null).every((c) => !c.ok));
  }
});

// An AWS approval checks the intent's request.signing against the record's
// signing; a record with signing null refuses an intent that carries one, and
// a record with signing refuses an intent without (aws-proxy.md §12).
// The body is checked by the body HMAC alone: an intent that names it by
// bodySha256, from before C86, refuses whatever the record holds.
test("the request record checks the body by its body HMAC", () => {
  const model = valid("approval-once");
  const intent = JSON.parse(model.signed.change);
  const record = recordFor(model);
  for (const held of ["0b".repeat(32), undefined, null]) {
    assert.ok(rm.recordChecks(model, intent, { ...record, body_hmac: held }).some((c) => !c.ok), JSON.stringify(held));
  }
  const { bodyHmac, ...unkeyed } = intent.request;
  const plain = { ...intent, request: { ...unkeyed, bodySha256: "f".repeat(64) } };
  assert.ok(rm.recordChecks(model, plain, { ...record, body_sha256: "f".repeat(64) }).some((c) => !c.ok), "an intent without bodyHmac refuses");
  assert.equal(typeof bodyHmac, "string");
});

test("the request record checks the AWS signing", () => {
  const model = valid("approval-once");
  const intent = JSON.parse(model.signed.change);
  const record = recordFor(model);
  assert.equal(rm.recordChecks(model, intent, { ...record, signing: null }).length, 7, "no signing row off AWS");
  const signing = { service: "bedrock", region: "us-east-1", service_model: "bedrock-runtime" };
  const aws = { ...intent, request: { ...intent.request, signing } };
  assert.ok(rm.recordChecks(model, aws, { ...record, signing: { ...signing } }).every((c) => c.ok));
  for (const held of [null, undefined, { ...signing, region: "eu-west-1" }, { ...signing, service_model: "bedrock" }, { ...signing, extra: "x" }, { service: "bedrock", region: "us-east-1" }]) {
    assert.ok(rm.recordChecks(model, aws, { ...record, signing: held }).some((c) => !c.ok), JSON.stringify(held));
  }
  assert.ok(rm.recordChecks(model, intent, { ...record, signing }).some((c) => !c.ok), "a record with signing and an intent without");
});

test("address match, as the gate's client-address.ts", () => {
  assert.equal(rm.addressMatch("203.0.113.7", null), "no");
  assert.equal(rm.addressMatch("203.0.113.7", "198.51.100.1"), "no");
  assert.equal(rm.addressMatch("203.0.113.7", "203.0.113.7"), "network");
  assert.equal(rm.addressMatch("127.0.0.1", "127.0.0.1"), "host");
  assert.equal(rm.addressMatch("192.168.1.5", "::ffff:192.168.1.5"), "host");
  assert.equal(rm.addressMatch("2001:db8::1", "2001:DB8::1"), "host");
  assert.equal(rm.desktopClass("Mozilla/5.0 (X11; Linux x86_64) Chrome/140", 0), true);
  assert.equal(rm.desktopClass("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Mobile", 5), false);
  assert.equal(rm.desktopClass("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)", 5), false);
});

test("the loosening confirm, C17 included", () => {
  const first = valid("policy-first");
  assert.equal(first.summary.loosens || first.summary.too_large, false);
  assert.equal(rm.looseningConfirm(first, false), true, "a first version always needs the confirm");
  const proposal = valid("policy-proposal");
  assert.equal(rm.looseningConfirm(proposal, true), false);
  assert.equal(rm.looseningConfirm(proposal, false), true, "an unverified base needs the confirm");
  assert.equal(rm.looseningConfirm(valid("policy-normal"), true), true, "a loosening summary needs the confirm");
  assert.equal(rm.looseningConfirm({ ...proposal, summary: { ...proposal.summary, too_large: true } }, true), true);
});

test("policy review requires policy objects in the change and base", () => {
  for (const field of ["signed", "base"]) {
    const model = structuredClone(valid("policy-normal"));
    const change = JSON.parse(model[field].change);
    change.policy = null;
    model[field].change = canonicalize(change);
    assert.throws(() => rm.validateModel(model), /has no policy object/);
  }
});

test("policy edits against the base", () => {
  const m = rm.validateModel(valid("policy-proposal"));
  const edits = rm.policyEdits(m.base.change.policy, m.change.policy);
  assert.deepEqual(edits.lines, [{ key: "gateLabels", kind: "added", text: '"ship-it"' }]);
  assert.equal(edits.unchanged, Object.keys(m.change.policy).length - 1);
  const normal = rm.validateModel(valid("policy-normal"));
  assert.deepEqual(rm.policyEdits(normal.base.change.policy, normal.change.policy).lines, [
    { key: "rules", kind: "added", text: '{"action":"review.approve","mode":"allow","repo":"octo/hello"}' },
  ]);
  const swapped = rm.policyEdits({ a: [1, 1, 2], b: { x: 1 }, gone: true }, { a: [2, 1], b: { x: 2 }, fresh: null });
  assert.deepEqual(swapped.lines, [
    { key: "a", kind: "removed", text: "1" },
    { key: "b", kind: "changed", before: '{"x":1}', after: '{"x":2}' },
    { key: "fresh", kind: "changed", before: null, after: "null" },
    { key: "gone", kind: "changed", before: "true", after: null },
  ]);
});

// withGates re-signs policy-normal's change and base change with the given
// /gate members (undefined leaves the member out) under the model's gate.
function withGates(gate, changeGate, baseGate) {
  const m = valid("policy-normal");
  const named = (text, g) => {
    const { gate: _, ...doc } = JSON.parse(text);
    return canonicalize(g === undefined ? doc : { ...doc, gate: g });
  };
  m.gate = gate;
  m.signed.change = named(m.signed.change, changeGate);
  m.base.change = named(m.base.change, baseGate);
  return m;
}

test("a policy version and its base belong to the model's gate", () => {
  assert.doesNotThrow(() => rm.validateModel(withGates("github", undefined, undefined)));
  assert.doesNotThrow(() => rm.validateModel(withGates("aws", "aws", "aws")));
  const binding = (err) => err instanceof rm.Invalid && err.reason === "binding";
  for (const [what, m] of [
    ["GitHub's change under the AWS gate", withGates("aws", undefined, "aws")],
    ["another gate's change", withGates("aws", "other", "aws")],
    ["GitHub's version as the base of AWS's", withGates("aws", "aws", undefined)],
    ["another gate's version as the base", withGates("aws", "aws", "other")],
    ["a gate member on GitHub's change", withGates("github", "github", undefined)],
    ["a gate member on GitHub's base", withGates("github", undefined, "github")],
    ["an AWS change under the GitHub gate", withGates("github", "aws", undefined)],
  ]) {
    assert.throws(() => rm.validateModel(m), binding, what);
  }
});

test("verifiedForwarderCaSha binds the fetched DER hash to the active authenticated CA fingerprint", () => {
  const shaA = "a".repeat(64);
  const shaB = "b".repeat(64);
  assert.equal(rm.verifiedForwarderCaSha(shaA, shaA), shaA);
  assert.equal(rm.verifiedForwarderCaSha(shaA, shaB), null);
  for (const bad of [null, undefined, "", "a".repeat(63), "A".repeat(64), "g".repeat(64)]) {
    assert.equal(rm.verifiedForwarderCaSha(bad, shaA), null);
    assert.equal(rm.verifiedForwarderCaSha(shaA, bad), null);
  }
});

test("forwarderRefreshCommand validates the CA hash and optional agent id", () => {
  const sha = "a".repeat(64);
  assert.equal(rm.forwarderRefreshCommand(sha), `sudo scro setup forwarder --user NAME --refresh-ca ${sha}`);
  assert.equal(rm.forwarderRefreshCommand(sha, null), `sudo scro setup forwarder --user NAME --refresh-ca ${sha}`);
  assert.equal(rm.forwarderRefreshCommand(sha, ""), `sudo scro setup forwarder --user NAME --refresh-ca ${sha}`);
  assert.equal(rm.forwarderRefreshCommand(sha, "laptop-claude"), `sudo scro setup forwarder --user NAME --refresh-ca ${sha} --agent laptop-claude`);
  assert.equal(rm.forwarderRefreshCommand(sha, "box.1_a"), `sudo scro setup forwarder --user NAME --refresh-ca ${sha} --agent box.1_a`);
  for (const badSha of [null, undefined, "", "a".repeat(63), "A".repeat(64), "g".repeat(64), `${sha}; id`, `ca-sha256=${sha}`]) {
    assert.equal(rm.forwarderRefreshCommand(badSha), null, `bad sha: ${String(badSha)}`);
    assert.equal(rm.forwarderRefreshCommand(badSha, "laptop-claude"), null, `bad sha with agent: ${String(badSha)}`);
  }
  for (const badAgent of ["foo; rm -rf /", "$(id)", "a'b", "a b", "-dash", "a\nb", "a".repeat(65)]) {
    assert.equal(rm.forwarderRefreshCommand(sha, badAgent), null, `bad agent: ${badAgent}`);
  }
});

test("vault app.js shares the exact plain-English untrusted section hint with Gate", () => {
  const appSource = readFileSync(new URL("./assets/app.js", import.meta.url), "utf8");
  assert.match(
    appSource,
    /const AGENT_SECTION_HINT = "Sent in the request body\. Policy rules checked the summary above, not these values — treat text inside them as untrusted\.";/,
  );
  assert.match(appSource, /const agentSectionHint = \(label = "Request payload"/);
  assert.doesNotMatch(appSource, /"⚠ Request payload"/);
});

test("vault app.js surfaces policy-redacted and truncated caveats above the passkey tap (Option V1)", () => {
  const appSource = readFileSync(new URL("./assets/app.js", import.meta.url), "utf8");
  assert.match(appSource, /const isPolicyRedactedLine = \(c\) => \/\^Earlier turns withheld\\b\|\^Withheld by policy\\b\/\.test\(c\.label\);/);
  assert.match(appSource, /const isTruncatedLine = \(c\) => \/\^Truncated \\\(first \[\\d,\]\+ chars shown\\\)\/\.test\(c\.label\);/);
  assert.match(appSource, /isPolicyRedactedLine\(c\)\s*\|\|\s*c\.label === "Stores"\s*\|\|\s*isElevatedGroupedLabel\(c\.label\)/);
  assert.match(appSource, /role: tone === "danger" \? "alert" : null/);
});

function loadDeclutterHelpers() {
  const appSource = readFileSync(new URL("./assets/app.js", import.meta.url), "utf8");
  const declMatch = /function declutterLeadFacts\([\s\S]*?\n\}/.exec(appSource);
  const classMatch = /function classifyApprovalNotes\([\s\S]*?\n\}/.exec(appSource);
  const elevMatch = /const isElevatedGroupedLabel = [\s\S]*?;/.exec(appSource);
  const warnMatch = /const isWarnOrDanger = [\s\S]*?;/.exec(appSource);
  const truncMsgMatch = /const TRUNCATED_UPLOAD_MESSAGE = [\s\S]*?;/.exec(appSource);
  const cutMatch = /const isVerifiedUploadCut = [\s\S]*?;/.exec(appSource);
  const groupedMatch = /const isGroupedBindingLine = [\s\S]*?;/.exec(appSource);
  assert.ok(declMatch && classMatch && elevMatch && warnMatch && truncMsgMatch && cutMatch && groupedMatch, "declutter/classify helpers must exist in app.js");
  const src = `
const isPolicyRedactedLine = (c) => /^Earlier turns withheld\\b|^Withheld by policy\\b/.test(c.label);
const isTruncatedLine = (c) => /^Truncated \\(first [\\d,]+ chars shown\\)/.test(c.label);
const isUnshownLine = (c) => c.label === "Not shown here";
const isChangedSinceLine = (c) => c.label === "Changed since your last approval" || c.label.startsWith("Changed: ");
${elevMatch[0]}
${warnMatch[0]}
${truncMsgMatch[0]}
${cutMatch[0]}
${groupedMatch[0]}
${declMatch[0]}
${classMatch[0]}
return { declutterLeadFacts, classifyApprovalNotes };
`;
  return new Function(src)();
}

test("declutterLeadFacts: all-equal non-directional dedup, directional non-dedup, cross-account/region alerts, and signing mismatch", () => {
  const { declutterLeadFacts } = loadDeclutterHelpers();
  const baseFacts = [
    { label: "Bucket", ref: "/actions/0/targets/bucket/name", style: "agent", value: "team-reports" },
    { label: "Bucket account", ref: "/actions/0/targets/bucket/account", style: "code", value: "111122223333" },
    { label: "Bucket region", ref: "/actions/0/targets/bucket/region", style: "code", value: "us-east-1" },
    { label: "Object key account", ref: "/actions/0/targets/key/account", style: "code", value: "111122223333" },
    { label: "Object key region", ref: "/actions/0/targets/key/region", style: "code", value: "us-east-1" },
    { label: "Creates only (If-None-Match: *)", ref: "/actions/0/facts/createsOnly", style: "code", value: "false" },
    { label: "SDK operation", ref: "/request/operation", style: "code", value: "PutObject" },
    { label: "IAM actions", ref: "/facts/0/value", style: "code", value: "s3:PutObject" },
    { label: "Region", ref: "/request/signing/region", style: "code", value: "us-east-1" },
    { label: "Service model", ref: "/request/signing/service_model", style: "code", value: "s3" },
    { label: "Signing name", ref: "/request/signing/service", style: "code", value: "s3" },
    { label: "AWS credential", ref: "/credential/id", style: "code", value: "aws-main" },
    { label: "Credential's account", ref: "/credential/account", style: "code", value: "111122223333" },
    { label: "Not shown here", ref: "/facts/2/value", style: "plain", value: "the body" },
    { label: "Finding: May replace an object", ref: "/facts/1/value", style: "plain", value: "replaces object" },
  ];
  const changeFacts = [
    { key: "aws:iam-actions", label: "IAM actions", value: "s3:PutObject" },
    { key: "finding:0:may-replace-object", label: "Finding: May replace an object", value: "replaces object" },
    { key: "request:unshown", label: "Not shown here", value: "the body" },
  ];
  const res = declutterLeadFacts(baseFacts, changeFacts, {
    hasNotesUnshown: true,
    hasNotesMayReplace: true,
    credentialInHeader: true,
  });
  assert.deepEqual(res.alerts, []);
  assert.deepEqual(res.metaItems, [
    { label: "SDK", value: "PutObject" },
    { label: "Account", value: "111122223333" },
    { label: "Region", value: "us-east-1" },
  ]);
  assert.deepEqual(res.facts.map((f) => f.label), ["Bucket"]);

  // Directional contrast with equal values must NOT collapse.
  const directional = declutterLeadFacts([
    { label: "Source account", ref: "/a", style: "code", value: "111122223333" },
    { label: "Destination account", ref: "/b", style: "code", value: "111122223333" },
  ], []);
  assert.equal(directional.alerts.length, 0);
  assert.deepEqual(directional.facts.map((f) => f.label), ["Source account", "Destination account"]);

  // Cross-account and cross-region mismatch keep every row and emit Tier-1 alerts.
  const cross = declutterLeadFacts([
    { label: "Bucket account", ref: "/a", style: "code", value: "999988887777" },
    { label: "Credential's account", ref: "/b", style: "code", value: "111122223333" },
    { label: "Bucket region", ref: "/c", style: "code", value: "eu-west-1" },
    { label: "Region", ref: "/d", style: "code", value: "us-east-1" },
  ], []);
  assert.deepEqual(cross.alerts.map((a) => a.kind), ["cross-account", "cross-region"]);
  assert.equal(cross.facts.length, 4);

  // Signing name !== Service model (Bedrock) keeps both visible.
  const bedrock = declutterLeadFacts([
    { label: "Service model", ref: "/m", style: "code", value: "bedrock" },
    { label: "Signing name", ref: "/s", style: "code", value: "bedrock-runtime" },
  ], []);
  assert.deepEqual(bedrock.facts.map((f) => f.label), ["Service model", "Signing name"]);

  // Creates only stays when false without a May replace finding.
  const noReplace = declutterLeadFacts([
    { label: "Creates only (If-None-Match: *)", ref: "/x", style: "code", value: "false" },
  ], []);
  assert.deepEqual(noReplace.facts.map((f) => f.label), ["Creates only (If-None-Match: *)"]);
});

test("classifyApprovalNotes: separates Tier-1 anomalies from Tier-2/3 Notes bar", () => {
  const { classifyApprovalNotes } = loadDeclutterHelpers();
  const res = classifyApprovalNotes({
    warnings: [
      { label: "Not shown here", text: "Approving sends the body unseen.", tone: "warning" },
      { label: "Truncated (first 4,096 chars shown)", text: "Some text was cut.", tone: "warning" },
      { label: "Finding: May replace an object", text: "No If-None-Match header.", tone: "danger" },
      { label: "Finding: High-risk model tools", text: "Request declares mcp_servers", tone: "danger" },
      { label: "Earlier turns withheld", text: "Withheld by policy.", tone: "info" },
      { label: "Changed since your last approval", text: "Changed URL.", tone: "warning" },
      { label: "First time", text: "First time for this agent.", tone: "warning" },
    ],
    changeFacts: [
      { key: "finding:0:may-replace-object", label: "Finding: May replace an object", value: "No If-None-Match header." },
      { key: "finding:1:llm-high-risk-tool", label: "Finding: High-risk model tools", value: "Request declares mcp_servers" },
      { key: "request:unshown", label: "Not shown here", value: "the body" },
    ],
    truncated: true,
    addressInfo: {
      kind: "host",
      summaryLabel: "Same network — approve only if you started this",
      fullLabel: "Same network as the agent",
      fullText: "From the agent's address. Approve only on your own machine, for a prompt you started, never an agent factory.",
    },
  });
  assert.deepEqual(res.tier1Warnings.map((w) => w.label), [
    "Finding: High-risk model tools",
    "Earlier turns withheld",
    "Changed since your last approval",
  ]);
  assert.deepEqual(res.proxyNotes.map((n) => n.kind), ["truncated", "unshown", "truncated", "may-replace", "same-network"]);
  assert.equal(res.proxyNotes[1].summaryLabel, "Not shown: the body");
  assert.equal(res.proxyNotes[4].isAlert, true);
  assert.deepEqual(res.unsignedNotes.map((n) => n.summaryLabel), ["From the gate (unsigned): First time"]);
});

function loadDenseApprovalHelpers() {
  const appSource = readFileSync(new URL("./assets/app.js", import.meta.url), "utf8");
  const secSetMatch = /const SECONDARY_LEAD_LABELS = new Set\(\[[\s\S]*?\]\);/.exec(appSource);
  const isFindingMatch = /const isFindingLeadRow = [\s\S]*?;/.exec(appSource);
  const normMatch = /function normalizeFindingText\([\s\S]*?\n\}/.exec(appSource);
  const docGistMatch = /function documentKindGist\([\s\S]*?\n\}/.exec(appSource);
  const buildFindingMatch = /function buildFindingItem\([\s\S]*?\n\}/.exec(appSource);
  const elevatedReMatch = /const ELEVATED_STORE_BINDING_RE = [\s\S]*?;/.exec(appSource);
  const isStoreMatch = /const isStoreBindingLabel = [\s\S]*?;/.exec(appSource);
  const isElevatedStoreMatch = /const isElevatedStoreBindingRow = [\s\S]*?;/.exec(appSource);
  const isSecretMatch = /const isSecretBindingLabel = [\s\S]*?;/.exec(appSource);
  const isUploadCutMatch = /const isUploadCutFindingLabel = [\s\S]*?;/.exec(appSource);
  const elevMatch = /const isElevatedGroupedLabel = [\s\S]*?;/.exec(appSource);
  const warnMatch = /const isWarnOrDanger = [\s\S]*?;/.exec(appSource);
  const truncMsgMatch = /const TRUNCATED_UPLOAD_MESSAGE = [\s\S]*?;/.exec(appSource);
  const cutMatch = /const isVerifiedUploadCut = [\s\S]*?;/.exec(appSource);
  const groupedResMatch = /const GROUPED_STORES_RE = [\s\S]*?const GROUPED_SECRETS_RE = [\s\S]*?;/.exec(appSource);
  const parseEntriesMatch = /const parseGroupedEntries = [\s\S]*?\n\};/.exec(appSource);
  const extractRowNameMatch = /const extractBindingRowName = [\s\S]*?\n\};/.exec(appSource);
  const verifiedSummaryMatch = /const isVerifiedGroupedSummary = [\s\S]*?\n\};/.exec(appSource);
  const isGroupedLineMatch = /const isGroupedBindingLine = [\s\S]*?;/.exec(appSource);
  const recordFactsMatch = /function recordFacts\([\s\S]*?\n\}/.exec(appSource);
  const toneRankMatch = /const FINDING_TONE_RANK = [\s\S]*?;/.exec(appSource);
  const lookupToneMatch = /function lookupContextTone\([\s\S]*?\n\}/.exec(appSource);
  const isPolicyRedactedMatch = /const isPolicyRedactedLine = [\s\S]*?;/.exec(appSource);
  const isTruncatedMatch = /const isTruncatedLine = [\s\S]*?;/.exec(appSource);
  const isUnshownMatch = /const isUnshownLine = [\s\S]*?;/.exec(appSource);
  const isChangedSinceMatch = /const isChangedSinceLine = [\s\S]*?;/.exec(appSource);
  const sanitizeMatch = /function sanitizeContextLine\([\s\S]*?\n\}/.exec(appSource);
  const approvalWarningsMatch = /const approvalWarnings = [\s\S]*?;/.exec(appSource);
  const gateLineRowMatch = /function gateLineRow\([\s\S]*?\n\}/.exec(appSource);
  const gateLinesMatch = /function gateLines\([\s\S]*?\n\}/.exec(appSource);
  const classifyMatch = /function classifyApprovalNotes\([\s\S]*?\n\}/.exec(appSource);
  const partMatch = /function partitionLeadRows\([\s\S]*?\n\}/.exec(appSource);
  const dedupeMatch = /function dedupeUnsignedWarnings\([\s\S]*?\n\}/.exec(appSource);
  const dedupeNotesMatch = /function dedupeUnsignedNotes\([\s\S]*?\n\}/.exec(appSource);
  const renderFindingsMatch = /function renderFindingRows\([\s\S]*?\n\}/.exec(appSource);
  const renderDocsMatch = /function renderLeadDocuments\([\s\S]*?\n\}/.exec(appSource);
  const isAgentTextMatch = /const isAgentTextRef = [\s\S]*?;/.exec(appSource);
  const llmLabelsMatch = /const LLM_PROSE_LABELS = new Set\(\[[\s\S]*?\]\);/.exec(appSource);
  const isLlmLabelMatch = /const isLlmLabel = [\s\S]*?;/.exec(appSource);
  const isOutboundMatch = /const isOutboundContentRow = [\s\S]*?;/.exec(appSource);
  assert.ok(
    secSetMatch && isFindingMatch && normMatch && docGistMatch && buildFindingMatch
    && elevatedReMatch && isStoreMatch && isElevatedStoreMatch && isSecretMatch && isUploadCutMatch && elevMatch && warnMatch && truncMsgMatch && cutMatch
    && groupedResMatch && parseEntriesMatch && extractRowNameMatch && verifiedSummaryMatch && recordFactsMatch
    && isGroupedLineMatch && toneRankMatch && lookupToneMatch
    && isPolicyRedactedMatch && isTruncatedMatch && isUnshownMatch && isChangedSinceMatch
    && sanitizeMatch && approvalWarningsMatch && gateLineRowMatch && gateLinesMatch
    && classifyMatch && partMatch && dedupeMatch && dedupeNotesMatch && renderFindingsMatch && renderDocsMatch
    && isAgentTextMatch && llmLabelsMatch && isLlmLabelMatch && isOutboundMatch,
    "dense approval helpers must exist in app.js",
  );
  assert.equal(/\bderiveFindingChip\b/.test(appSource), false, "deriveFindingChip allowlist must be deleted from app.js");
  assert.equal(/ceremony-notes-pingpong-/.test(appSource), false, "marquee animation must be removed from app.js");
  const src = `
const rm = { FROM_THE_GATE: "From the gate, not signed", reveal: (s) => String(s ?? "").replace(/\\u202E/g, "⟨U+202E⟩") };
const breakable = (s) => s;
const fmtTime = (t) => String(t ?? "");
function h(tag, attrs, ...children) {
  return { tag, attrs: attrs || {}, children: children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false) };
}
${secSetMatch[0]}
${isFindingMatch[0]}
${normMatch[0]}
${docGistMatch[0]}
${toneRankMatch[0]}
${lookupToneMatch[0]}
${buildFindingMatch[0]}
${elevatedReMatch[0]}
${isStoreMatch[0]}
${isElevatedStoreMatch[0]}
${isSecretMatch[0]}
${isUploadCutMatch[0]}
${elevMatch[0]}
${warnMatch[0]}
${truncMsgMatch[0]}
${cutMatch[0]}
${groupedResMatch[0]}
${parseEntriesMatch[0]}
${extractRowNameMatch[0]}
${verifiedSummaryMatch[0]}
${isGroupedLineMatch[0]}
${recordFactsMatch[0]}
${isPolicyRedactedMatch[0]}
${isTruncatedMatch[0]}
${isUnshownMatch[0]}
${isChangedSinceMatch[0]}
${sanitizeMatch[0]}
${approvalWarningsMatch[0]}
${gateLineRowMatch[0]}
${gateLinesMatch[0]}
${classifyMatch[0]}
${partMatch[0]}
${dedupeMatch[0]}
${dedupeNotesMatch[0]}
${renderFindingsMatch[0]}
${renderDocsMatch[0]}
${isAgentTextMatch[0]}
${llmLabelsMatch[0]}
${isLlmLabelMatch[0]}
${isOutboundMatch[0]}
return { SECONDARY_LEAD_LABELS, normalizeFindingText, documentKindGist, lookupContextTone, buildFindingItem, approvalWarnings, gateLines, classifyApprovalNotes, partitionLeadRows, dedupeUnsignedWarnings, dedupeUnsignedNotes, renderFindingRows, renderLeadDocuments, recordFacts, isAgentTextRef, isOutboundContentRow };
`;
  return new Function(src)();
}

test("Q1 partitionLeadRows: explicit allowlist folds with exact count, excludes ACL and unknown labels, protects signing/cross mismatch", () => {
  const { SECONDARY_LEAD_LABELS, partitionLeadRows } = loadDenseApprovalHelpers();
  assert.equal(SECONDARY_LEAD_LABELS.has("ACL"), false, "ACL must never be folded into More fields");
  assert.equal(SECONDARY_LEAD_LABELS.has("ChecksumAlgorithm"), true);

  // Allowlisted secondary labels fold with exact count N; unknown labels stay inline.
  const dense = partitionLeadRows([
    { label: "Worker", ref: "/actions/0/targets/worker", style: "code", value: "my-worker", section: "Deploy Worker" },
    { label: "ACL", ref: "/facts/0/value", style: "code", value: "public-read", section: "Deploy Worker" },
    { label: "UnknownCustomHeader", ref: "/facts/1/value", style: "code", value: "xyz", section: "Deploy Worker" },
    { label: "Compatibility date", ref: "/facts/2/value", style: "code", value: "2026-12-01", section: "Deploy Worker" },
    { label: "Placement mode", ref: "/facts/3/value", style: "code", value: "smart", section: "Deploy Worker" },
  ], { primarySection: "Deploy Worker" });
  assert.deepEqual(dense.primaryRows.map((r) => r.label), ["Worker", "ACL", "UnknownCustomHeader"]);
  assert.deepEqual(dense.moreFields.map((r) => r.label), ["Compatibility date", "Placement mode"]);

  // Differing Service model / Signing name stay inline in Slot 1.
  const bedrock = partitionLeadRows([
    { label: "Bucket", ref: "/b", style: "agent", value: "team-reports", section: "Invoke model" },
    { label: "Service model", ref: "/m", style: "code", value: "bedrock", section: "Invoke model" },
    { label: "Signing name", ref: "/s", style: "code", value: "bedrock-runtime", section: "Invoke model" },
    { label: "ChecksumAlgorithm", ref: "/c", style: "agent", value: "CRC32", section: "What the request carries" },
  ], { primarySection: "Invoke model" });
  assert.deepEqual(bedrock.primaryRows.map((r) => r.label), ["Bucket", "Service model", "Signing name"]);
  assert.deepEqual(bedrock.moreFields.map((r) => r.label), ["ChecksumAlgorithm"]);

  // Cross-account mismatch rows stay inline in Slot 1.
  const cross = partitionLeadRows([
    { label: "Bucket account", ref: "/a", style: "code", value: "999988887777", section: "Put object" },
    { label: "Credential's account", ref: "/b", style: "code", value: "111122223333", section: "Put object" },
    { label: "ETag", ref: "/e", style: "code", value: "abc", section: "Put object" },
    { label: "Update mask", ref: "/u", style: "code", value: "a,b", section: "Put object" },
  ], { primarySection: "Put object", alerts: [{ kind: "cross-account", title: "Cross-account target", detail: "..." }] });
  assert.deepEqual(cross.primaryRows.map((r) => r.label), ["Bucket account", "Credential's account"]);
  assert.deepEqual(cross.moreFields.map((r) => r.label), ["ETag", "Update mask"]);

  // Multi-row non-primary all-agent section stays grouped (not split into More fields).
  const grouped = partitionLeadRows([
    { label: "Bucket", ref: "/b", style: "agent", value: "team-reports", section: "Put object" },
    { label: "ChecksumAlgorithm", ref: "/f1", style: "agent", value: "CRC32", section: "What the request carries" },
    { label: "ContentEncoding", ref: "/f2", style: "agent", value: "gzip", section: "What the request carries" },
  ], { primarySection: "Put object" });
  assert.equal(grouped.moreFields.length, 0);
  assert.equal(grouped.groupedAgentRows.length, 2);
});

test("Q2 buildFindingItem & renderFindingRows: generic tone-driven rendering, zero hardcoded allowlist, calm info without triangle/alert", () => {
  const { buildFindingItem, renderFindingRows } = loadDenseApprovalHelpers();

  const tools = buildFindingItem({
    label: "Finding: High-risk model tools",
    value: "Request declares high-risk model tools: mcp_servers",
  }, { contextTone: "danger" });
  assert.deepEqual(tools, {
    tier: "danger",
    title: "High-risk model tools",
    label: "Finding: High-risk model tools",
    body: "Request declares high-risk model tools: mcp_servers",
  });

  const warn = buildFindingItem({
    label: "Finding: Brand new warning finding",
    value: "Uses an elevated binding.",
  }, { contextTone: "warning" });
  assert.equal(warn.tier, "warn");
  assert.equal(warn.title, "Brand new warning finding");

  const info = buildFindingItem({
    label: "Finding: Store binding",
    value: 'Code can reach "SESSION_KV" (KV)',
  }, { contextTone: "info" });
  assert.equal(info.tier, "info");
  assert.equal(info.title, "Store binding");

  const unknown = buildFindingItem({
    label: "Finding: Unusual retention policy",
    value: "This object lock rule differs from the bucket default.",
  });
  assert.equal(unknown.tier, "warn", "missing contextTone must fail closed to warn, never calm info");
  assert.equal(unknown.title, "Unusual retention policy");

  // Legacy already-pending loophole rows keep read-compat display.
  const loophole = buildFindingItem({
    label: "Loophole warning: bucket.policy_write",
    value: "A document or permission that names * or another account gives access outside the account.",
  });
  assert.equal(loophole.tier, "warn");
  assert.equal(loophole.title, "Loophole warning: bucket.policy_write");

  // danger carries role="alert" + warning glyph; warning carries glyph without role="alert"; info renders calmly without glyph or role="alert".
  const tree = renderFindingRows([tools, warn, info, loophole]);
  const [toolsNode, warnNode, infoNode, loopholeNode] = tree.children;
  assert.equal(toolsNode.tag, "div");
  assert.equal(toolsNode.attrs.role, "alert");
  assert.equal(toolsNode.children[0].children[0].children[0], "⚠");
  assert.equal(warnNode.tag, "div");
  assert.equal(warnNode.attrs.role, null);
  assert.equal(warnNode.children[0].children[0].children[0], "⚠");
  assert.equal(infoNode.tag, "div");
  assert.equal(infoNode.attrs.role, null);
  assert.equal(infoNode.children[0].children[0].attrs.class, "lead-finding-dot info");
  assert.equal(loopholeNode.tag, "div");
  assert.equal(loopholeNode.attrs.role, null);
  assert.equal(loopholeNode.children[0].children[0].children[0], "⚠");
});

test("Q2b Cloudflare grouped bindings: calm Stores info, amber Secrets & Hyperdrive/AI & Upload cut, fail-open when ungrouped", () => {
  const { approvalWarnings, classifyApprovalNotes, gateLines, partitionLeadRows, lookupContextTone, dedupeUnsignedNotes, recordFacts, isAgentTextRef, isOutboundContentRow } = loadDenseApprovalHelpers();
  const context = [
    { label: "Upload cut", text: "Part of this upload was too large for scro to read. The code may reach more than is listed.", tone: "warning" },
    { label: "Secrets", text: 'The code can read 2 secrets: "STRIPE_KEY", "SESSION_SECRET"', tone: "warning" },
    { label: "Hyperdrive & AI", text: 'The code can use 2 elevated bindings: "DB_POOL" (Hyperdrive), "AI" (AI)', tone: "warning" },
    { label: "Stores", text: 'The code can reach 4 stores: "SESSION_KV" (KV), "CALL_ROOM" (Durable Object), "CALLS_R2" (R2), "DB" (D1)', tone: "info" },
    { label: "No grant", text: "No grant offered.", tone: "info" },
  ];
  const warnings = approvalWarnings({ context });
  assert.deepEqual(warnings.map((w) => w.label), ["Upload cut", "Secrets", "Hyperdrive & AI", "Stores"]);

  const classified = classifyApprovalNotes({ warnings, truncated: true });
  assert.deepEqual(classified.tier1Warnings.map((w) => w.label), ["Upload cut", "Secrets", "Hyperdrive & AI", "Stores"]);
  assert.deepEqual(classified.proxyNotes.map((n) => n.kind), ["truncated"], "proxy body_truncated must stay visible even when unsigned Upload cut is present");
  assert.equal(classified.unsignedNotes.length, 0);

  const misleadingCut = classifyApprovalNotes({
    warnings: [{ label: "Upload cut", text: "Not too large for scro to read.", tone: "warning" }],
    truncated: true,
  });
  assert.deepEqual(misleadingCut.proxyNotes.map((n) => n.kind), ["truncated"], "misleading Upload cut must never hide proxy body_truncated");

  const truncatedRecord = recordFacts({ arrived_at: 1700000000, held: true, body_truncated: true, headers: {} });
  const recordText = JSON.stringify(truncatedRecord);
  assert.ok(recordText.includes("Body truncated"), "recordFacts must show Body truncated when body_truncated is true");
  const fullRecord = recordFacts({ arrived_at: 1700000000, held: true, body_truncated: false, headers: {} });
  assert.ok(!JSON.stringify(fullRecord).includes("Body truncated"), "recordFacts must omit Body truncated when body_truncated is false");

  const rendered = gateLines(classified.tier1Warnings);
  assert.equal(rendered.attrs.role, undefined, "warning/info-only gateLines section must not carry role=alert");
  const rows = rendered.children[1].children;
  assert.equal(rows.length, 4);
  for (const idx of [0, 1, 2]) {
    assert.equal(rows[idx].attrs.role, undefined);
    assert.equal(rows[idx].children[1].attrs.role, null);
    assert.equal(rows[idx].children[0].children[0], "⚠");
  }
  assert.equal(rows[3].attrs.role, undefined);
  assert.equal(rows[3].children[1].attrs.role, null);
  assert.equal(rows[3].children[0].attrs.class, "gate-line-dot info");

  // Individual signed binding rows skip lead duplicate only on cloudflare with valid grouped lines; fail open otherwise.
  const signedRows = [
    { label: "Finding: Store binding", ref: "/facts/0/value", style: "plain", value: 'The code can reach the KV "SESSION_KV"', section: "What scro found" },
    { label: "Finding: Store binding", ref: "/facts/1/value", style: "plain", value: 'The code can reach the Durable Object "CALL_ROOM"', section: "What scro found" },
    { label: "Finding: Store binding", ref: "/facts/2/value", style: "plain", value: 'The code can reach the R2 "CALLS_R2"', section: "What scro found" },
    { label: "Finding: Store binding", ref: "/facts/3/value", style: "plain", value: 'The code can reach the D1 "DB"', section: "What scro found" },
    { label: "Finding: Secret binding", ref: "/facts/4/value", style: "plain", value: 'The code can read the secret "STRIPE_KEY"', section: "What scro found" },
    { label: "Finding: Secret binding", ref: "/facts/5/value", style: "plain", value: 'The code can read the secret "SESSION_SECRET"', section: "What scro found" },
    { label: "Finding: Bindings not read", ref: "/facts/6/value", style: "plain", value: "Cut at 64 KiB", section: "What scro found" },
    { label: "Finding: Body not read past 64 KiB", ref: "/facts/7/value", style: "plain", value: "Body cut", section: "What scro found" },
    { label: "Finding: Public workers.dev", ref: "/facts/8/value", style: "plain", value: "Publicly reachable", section: "What scro found" },
  ];
  const grouped = partitionLeadRows(signedRows, { primarySection: "Deploy Worker", warnings, context, gate: "cloudflare" });
  assert.deepEqual(grouped.findingRows.map((f) => f.title), ["Body not read past 64 KiB", "Public workers.dev"]);
  const otherGate = partitionLeadRows(signedRows, { primarySection: "Deploy Worker", warnings, context, gate: "aws" });
  assert.equal(otherGate.findingRows.length, 9, "non-cloudflare gate must never suppress signed binding findings");
  const ungrouped = partitionLeadRows(signedRows, { primarySection: "Deploy Worker", warnings: [], context: [], gate: "cloudflare" });
  assert.equal(ungrouped.findingRows.length, 9);

  // 1. Partial fallback: signed binding stays visible when an individual fallback line exists in model.context.
  const partialContext = [
    ...context,
    { label: "Finding: Store binding", text: '"SESSION_KV"', tone: "info" },
  ];
  const partial = partitionLeadRows(
    [{ label: "Finding: Store binding", ref: "/facts/0/value", style: "plain", value: '"SESSION_KV"', section: "What scro found" }],
    { primarySection: "Deploy Worker", warnings: approvalWarnings({ context: partialContext }), context: partialContext, gate: "cloudflare" },
  );
  assert.equal(partial.findingRows.length, 1);
  assert.equal(partial.findingRows[0].tier, "info");

  // 2. "Hyperdrive & AI" alone (without "Stores") does NOT drop signed routine Finding: Store binding,
  //    and "Stores" alone (without elevated "Hyperdrive & AI") does NOT drop signed Hyperdrive bindings.
  const elevatedOnlyContext = [
    { label: "Hyperdrive & AI", text: 'The code can use 1 elevated binding: "AI" (AI)', tone: "warning" },
  ];
  const elevatedOnly = partitionLeadRows(
    [{ label: "Finding: Store binding", ref: "/facts/0/value", style: "plain", value: '"SESSION_KV"', section: "What scro found" }],
    { primarySection: "Deploy Worker", warnings: approvalWarnings({ context: elevatedOnlyContext }), context: elevatedOnlyContext, gate: "cloudflare" },
  );
  assert.equal(elevatedOnly.findingRows.length, 1);

  const storesOnlyContext = [
    { label: "Stores", text: 'The code can reach 1 store: "SESSION_KV" (KV)', tone: "info" },
  ];
  const hyperdriveUnderStoresOnly = partitionLeadRows(
    [
      { label: "Finding: Store binding", ref: "/facts/0/value", style: "plain", value: 'The code can reach the Hyperdrive "DB_POOL"', section: "What scro found" },
      { label: "Finding: Store binding", ref: "/facts/1/value", style: "plain", value: 'The code can reach the KV namespace "SESSION_KV"', section: "What scro found" },
    ],
    { primarySection: "Deploy Worker", warnings: approvalWarnings({ context: storesOnlyContext }), context: storesOnlyContext, gate: "cloudflare" },
  );
  assert.deepEqual(
    hyperdriveUnderStoresOnly.findingRows.map((f) => f.body),
    ['The code can reach the Hyperdrive "DB_POOL"'],
    "Hyperdrive store binding must not be suppressed by Stores without elevated Hyperdrive & AI",
  );

  // 2b. Unverified, zero-count, wrong-count, or decoy-name unsigned Stores/Secrets lines must not suppress signed Finding:* rows.
  const spoofedGroupedContext = [
    { label: "Stores", text: "No stores reached", tone: "info" },
    { label: "Secrets", text: "No secrets read", tone: "warning" },
  ];
  const spoofedPart = partitionLeadRows(
    [
      { label: "Finding: Store binding", ref: "/facts/0/value", style: "plain", value: 'The code can reach the KV "SESSION_KV"', section: "What scro found" },
      { label: "Finding: Secret binding", ref: "/facts/1/value", style: "plain", value: 'The code can read the secret "STRIPE_KEY"', section: "What scro found" },
    ],
    { primarySection: "Deploy Worker", warnings: approvalWarnings({ context: spoofedGroupedContext }), context: spoofedGroupedContext, gate: "cloudflare" },
  );
  assert.equal(spoofedPart.findingRows.length, 2, "unverified Stores/Secrets text must never suppress signed findings");

  const zeroAndDecoyContext = [
    { label: "Secrets", text: "The code can read 0 secrets: none", tone: "warning" },
    { label: "Stores", text: 'The code can reach 1 store: "DEMO_KV" (KV)', tone: "info" },
  ];
  const zeroAndDecoy = partitionLeadRows(
    [
      { label: "Finding: Secret binding", ref: "/facts/0/value", style: "plain", value: 'The code can read the secret "PROD_STRIPE_KEY"', section: "What scro found" },
      { label: "Finding: Store binding", ref: "/facts/1/value", style: "plain", value: 'The code can reach the KV "PROD_KV"', section: "What scro found" },
    ],
    { primarySection: "Deploy Worker", warnings: approvalWarnings({ context: zeroAndDecoyContext }), context: zeroAndDecoyContext, gate: "cloudflare" },
  );
  assert.equal(zeroAndDecoy.findingRows.length, 2, "0-count and decoy-name summaries must never suppress signed rows");

  const decoySecretContext = [
    { label: "Secrets", text: 'The code can read 1 secret: "DEMO"', tone: "warning" },
  ];
  const decoySecret = partitionLeadRows(
    [{ label: "Finding: Secret binding", ref: "/facts/0/value", style: "plain", value: 'The code can read the secret "PROD_STRIPE_KEY"', section: "What scro found" }],
    { primarySection: "Deploy Worker", warnings: approvalWarnings({ context: decoySecretContext }), context: decoySecretContext, gate: "cloudflare" },
  );
  assert.equal(decoySecret.findingRows.length, 1, "decoy secret name must never suppress signed PROD_STRIPE_KEY");

  // 2c. Kept elevated Hyperdrive store binding stays visible under Stores-only, collapses cleanly under Hyperdrive & AI.
  const keptHyperdriveRow = {
    label: "Finding: Kept store binding",
    ref: "/facts/0/value",
    style: "plain",
    value: 'The code keeps the live Worker\'s Hyperdrive "DB_POOL"',
    section: "What scro found",
  };
  const keptUnderStoresOnly = partitionLeadRows(
    [keptHyperdriveRow],
    { primarySection: "Deploy Worker", warnings: approvalWarnings({ context: storesOnlyContext }), context: storesOnlyContext, gate: "cloudflare" },
  );
  assert.equal(keptUnderStoresOnly.findingRows.length, 1, "kept Hyperdrive binding must not be hidden by Stores");
  const hyperdriveElevatedContext = [
    { label: "Hyperdrive & AI", text: 'The code can use 2 elevated bindings: "DB_POOL" (Hyperdrive), "AI" (AI)', tone: "warning" },
  ];
  const keptUnderElevated = partitionLeadRows(
    [keptHyperdriveRow],
    { primarySection: "Deploy Worker", warnings: approvalWarnings({ context: hyperdriveElevatedContext }), context: hyperdriveElevatedContext, gate: "cloudflare" },
  );
  assert.equal(keptUnderElevated.findingRows.length, 0, "kept Hyperdrive binding collapses cleanly under verified Hyperdrive & AI");

  // 2d. Contradictory trailing sentence on Upload cut must not suppress Finding: Bindings not read.
  const tamperedCutContext = [
    { label: "Upload cut", text: "Part of this upload was too large for scro to read. Everything is actually fine.", tone: "warning" },
  ];
  const tamperedCutPart = partitionLeadRows(
    [{ label: "Finding: Bindings not read", ref: "/facts/0/value", style: "plain", value: "Cut at 64 KiB", section: "What scro found" }],
    { primarySection: "Deploy Worker", warnings: approvalWarnings({ context: tamperedCutContext }), context: tamperedCutContext, gate: "cloudflare" },
  );
  assert.equal(tamperedCutPart.findingRows.length, 1, "tampered Upload cut text must not suppress Finding: Bindings not read");

  // 2e. Legitimate >5 grouped secrets line with `, and N more` collapses cleanly.
  const sixSecretRows = Array.from({ length: 6 }, (_, i) => ({
    label: "Finding: Secret binding",
    ref: `/facts/${i}/value`,
    style: "plain",
    value: `The code can read the secret "S${i + 1}"`,
    section: "What scro found",
  }));
  const sixSecretContext = [
    { label: "Secrets", text: 'The code can read 6 secrets: "S1", "S2", "S3", "S4", "S5", and 1 more', tone: "warning" },
  ];
  const sixSecretPart = partitionLeadRows(sixSecretRows, {
    primarySection: "Deploy Worker",
    warnings: approvalWarnings({ context: sixSecretContext }),
    context: sixSecretContext,
    gate: "cloudflare",
  });
  assert.equal(sixSecretPart.findingRows.length, 0, "valid >5 grouped summary collapses cleanly");

  // 2f. Airtight parser bypass regressions:
  //     (i) (AI) entry with omitted elevated store binding into `, and N more`,
  //     (ii) premature `, and N more` with <5 shown items,
  //     (iii) oversized type label (>42 chars) or padded/truncated ellipsis name.
  const prodHyperdriveRow = {
    label: "Finding: Store binding",
    ref: "/facts/0/value",
    style: "plain",
    value: 'The code can reach the Hyperdrive "PROD_POSTGRES"',
    section: "What scro found",
  };
  const aiOmittedContext = [
    { label: "Hyperdrive & AI", text: 'The code can use 2 elevated bindings: "FAKE" (AI), and 1 more', tone: "warning" },
  ];
  const aiOmittedPart = partitionLeadRows([prodHyperdriveRow], {
    primarySection: "Deploy Worker",
    warnings: approvalWarnings({ context: aiOmittedContext }),
    context: aiOmittedContext,
    gate: "cloudflare",
  });
  assert.equal(aiOmittedPart.findingRows.length, 1, "(AI) entry with omitted store binding must not suppress PROD_POSTGRES");

  const prematureMoreContext = [
    { label: "Secrets", text: 'The code can read 2 secrets: "S1", and 1 more', tone: "warning" },
  ];
  const prematureMorePart = partitionLeadRows(
    [
      { label: "Finding: Secret binding", ref: "/facts/0/value", style: "plain", value: 'The code can read the secret "S1"', section: "What scro found" },
      { label: "Finding: Secret binding", ref: "/facts/1/value", style: "plain", value: 'The code can read the secret "PROD_STRIPE_KEY"', section: "What scro found" },
    ],
    {
      primarySection: "Deploy Worker",
      warnings: approvalWarnings({ context: prematureMoreContext }),
      context: prematureMoreContext,
      gate: "cloudflare",
    },
  );
  assert.equal(prematureMorePart.findingRows.length, 2, "premature , and N more with <5 entries must not suppress signed secrets");

  const paddedTypeContext = [
    { label: "Hyperdrive & AI", text: `The code can use 1 elevated binding: "P…" (KV ${"x".repeat(420)})`, tone: "warning" },
  ];
  const paddedTypePart = partitionLeadRows([prodHyperdriveRow], {
    primarySection: "Deploy Worker",
    warnings: approvalWarnings({ context: paddedTypeContext }),
    context: paddedTypeContext,
    gate: "cloudflare",
  });
  assert.equal(paddedTypePart.findingRows.length, 1, "oversized type label and ellipsis name must not suppress PROD_POSTGRES");

  const paddedAiContext = [
    { label: "Hyperdrive & AI", text: `The code can use 2 elevated bindings: "P…" (Hyperdrive), "${"A".repeat(420)}" (AI)`, tone: "warning" },
  ];
  const paddedAiPart = partitionLeadRows([prodHyperdriveRow], {
    primarySection: "Deploy Worker",
    warnings: approvalWarnings({ context: paddedAiContext }),
    context: paddedAiContext,
    gate: "cloudflare",
  });
  assert.equal(paddedAiPart.findingRows.length, 1, "padded AI entry with ellipsis name must not suppress PROD_POSTGRES");

  // 3. Malformed tone: "info" on Secrets or Upload cut fails closed (does not suppress signed secrets or proxy body_truncated, renders at warning floor).
  const malformedContext = [
    { label: "Secrets", text: 'The code can read 1 secret: "STRIPE_KEY"', tone: "info" },
    { label: "Upload cut", text: "Part of this upload was too large for scro to read.", tone: "info" },
  ];
  const malformedWarnings = approvalWarnings({ context: malformedContext });
  assert.deepEqual(malformedWarnings.map((w) => w.label), ["Secrets", "Upload cut"]);
  const malformedNotes = classifyApprovalNotes({ warnings: malformedWarnings, truncated: true });
  assert.equal(malformedNotes.proxyNotes.length, 1, "malformed info Upload cut must not suppress proxy body_truncated");
  const malformedRendered = gateLines(malformedNotes.tier1Warnings);
  for (const row of malformedRendered.children[1].children) {
    assert.equal(row.attrs.class, "fact gate-line tone-warning");
    assert.equal(row.children[0].children[0], "⚠");
  }
  const malformedPart = partitionLeadRows(
    [
      { label: "Finding: Secret binding", ref: "/facts/1/value", style: "plain", value: '"STRIPE_KEY"', section: "What scro found" },
      { label: "Finding: Bindings not read", ref: "/facts/2/value", style: "plain", value: "Cut at 64 KiB", section: "What scro found" },
    ],
    { primarySection: "Deploy Worker", warnings: malformedWarnings, context: malformedContext, gate: "cloudflare" },
  );
  assert.equal(malformedPart.findingRows.length, 2, "malformed info Secrets/Upload cut must not suppress signed findings");

  // 4. >500-char truncated context prefix tone lookup picks highest severity; missing context fails closed to warn.
  const longBody = "x".repeat(540);
  const prefixContext = [
    { label: "Finding: Huge detail", text: `${"x".repeat(499)}…`, tone: "info" },
    { label: "Finding: Huge detail", text: `${"x".repeat(499)}…`, tone: "danger" },
  ];
  assert.equal(lookupContextTone({ label: "Finding: Huge detail", value: longBody }, prefixContext), "danger");
  assert.equal(lookupContextTone({ label: "Finding: Sliced past 32", value: "unlisted" }, prefixContext), null);

  // 5. Unmerged tone: "warning" finding dedupes out of unsignedNotes so it never duplicates inside ceremony-notes.
  const warnContext = [{ label: "Finding: Custom risk", text: "Needs attention.", tone: "warning" }];
  const warnPart = partitionLeadRows(
    [{ label: "Finding: Custom risk", ref: "/facts/0/value", style: "plain", value: "Needs attention.", section: "What scro found" }],
    { primarySection: "Deploy Worker", warnings: warnContext, context: warnContext, gate: "cloudflare" },
  );
  assert.equal(warnPart.findingRows[0].tier, "warn");
  const warnNotes = classifyApprovalNotes({ warnings: warnContext });
  assert.equal(dedupeUnsignedNotes(warnNotes.unsignedNotes, warnPart.findingRows).length, 0);

  // WYSIWYS outbound exception: /agentText/ and LLM prose stay outbound; API payload fields collapse.
  assert.equal(isAgentTextRef("/agentText/0/text"), true);
  assert.equal(isAgentTextRef("/facts/0/value"), false);
  assert.equal(isOutboundContentRow({ ref: "/agentText/0/text", label: "Comment body" }), true);
  assert.equal(isOutboundContentRow({ ref: "/facts/4/value", label: "Latest user prompt" }), true);
  assert.equal(isOutboundContentRow({ ref: "/facts/2/value", label: "ChecksumAlgorithm" }), false);
});

test("Q3 dedupeUnsignedWarnings: suppresses exact normalized match only, keeps near-match and gate-only warnings", () => {
  const { buildFindingItem, dedupeUnsignedWarnings } = loadDenseApprovalHelpers();
  const signed = [
    buildFindingItem({
      label: "Finding: High-risk model tools",
      value: "Request declares high-risk model tools: mcp_servers",
    }, { contextTone: "danger" }),
  ];
  const warnings = [
    // Exact duplicate (whitespace + case normalized) -> suppressed.
    { label: "Finding: High-risk model tools", text: "  request declares HIGH-RISK model tools: mcp_servers  ", tone: "danger" },
    // Near-match (different body) -> kept!
    { label: "Finding: High-risk model tools", text: "Request declares high-risk model tools: mcp_servers, computer_use", tone: "danger" },
    // Gate-only unsigned danger warning -> kept!
    { label: "Unsigned gate alert", text: "Extra gate check flagged this request.", tone: "danger" },
  ];
  const kept = dedupeUnsignedWarnings(warnings, signed);
  assert.deepEqual(kept.map((w) => w.text), [
    "Request declares high-risk model tools: mcp_servers, computer_use",
    "Extra gate check flagged this request.",
  ]);
});

test("Q4 renderLeadDocuments: 1-line disclosure with JSON / Signed document gist and full <pre> in DOM", () => {
  const { documentKindGist, renderLeadDocuments } = loadDenseApprovalHelpers();
  assert.equal(documentKindGist('{"Version":"2012-10-17"}'), "JSON");
  assert.equal(documentKindGist('[{"Effect":"Allow"}]'), "JSON");
  assert.equal(documentKindGist("plain policy text"), "Signed document");

  const docs = renderLeadDocuments([
    { label: "Policy, as the request carries it", style: "document", value: '{"Version":"2012-10-17"}' },
    { label: "Script, as the request carries it", style: "document", value: "echo hello" },
  ]);
  assert.equal(docs.children.length, 2);
  const [jsonDoc, textDoc] = docs.children;
  assert.equal(jsonDoc.tag, "details");
  assert.equal(jsonDoc.attrs.class, "lead-doc-row");
  assert.equal(jsonDoc.children[0].children[1].children[0], "JSON");
  assert.equal(jsonDoc.children[1].children[0].tag, "pre");
  assert.equal(jsonDoc.children[1].children[0].children[0], '{"Version":"2012-10-17"}');
  assert.equal(textDoc.children[0].children[1].children[0], "Signed document");
});

function loadRouteSentenceHelpers() {
  const appSource = readFileSync(new URL("./assets/app.js", import.meta.url), "utf8");
  const verbsMatch = /const SENTENCE_VERBS = new Set\([\s\S]*?\);/.exec(appSource);
  const signedMatch = /function signedWords\([\s\S]*?\n\}/.exec(appSource);
  const requestMatch = /function requestWords\([\s\S]*?\n\}/.exec(appSource);
  const titleOnlyMatch = /function titleOnly\([\s\S]*?\n\}/.exec(appSource);
  const titleWordsMatch = /function titleWords\([\s\S]*?\n\}/.exec(appSource);
  const routeLinkMatch = /function routeEditRulesLink\([\s\S]*?\n\}/.exec(appSource);
  assert.ok(verbsMatch && signedMatch && requestMatch && titleOnlyMatch && titleWordsMatch && routeLinkMatch, "route sentence helpers must exist in app.js");
  const h = (tag, attrs, ...children) => ({ tag, attrs: attrs || {}, children: children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false) });
  const breakable = (s) => s;
  const rmStub = { reveal: (s) => rm.reveal(String(s)) };
  const vStub = { CREDENTIAL_ID: /^[a-z0-9][a-z0-9._-]{0,63}$/ };
  const src = `
${verbsMatch[0]}
const lowerFirst = (text) => text.charAt(0).toLowerCase() + text.slice(1);
const said = (value) => h("strong", { translate: "no" }, breakable(rm.reveal(String(value))));
${titleWordsMatch[0]}
${signedMatch[0]}
${requestMatch[0]}
${titleOnlyMatch[0]}
${routeLinkMatch[0]}
return { signedWords, requestWords, routeEditRulesLink };
`;
  return new Function("h", "breakable", "rm", "v", src)(h, breakable, rmStub, vStub);
}

const flattenText = (node) => {
  if (node === null || node === undefined || node === false) return "";
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(flattenText).join("");
  return flattenText(node.children);
};

test("Vault route signedWords/requestWords use verified route:summary facts or targets.path, and routeEditRulesLink targets #credential=<id>", () => {
  const { signedWords, requestWords, routeEditRulesLink } = loadRouteSentenceHelpers();
  const routeRequest = (targets, facts, title = "API request") =>
    flattenText(requestWords(
      { model: { gate: "route" } },
      { title, change: { actions: [{ action: "route.call", targets }], facts } },
    ));

  assert.equal(
    routeRequest(
      { host: "api.tailscale.com", method: "DELETE", path: "/api/v2/device/nX7kq2CNTRL", resource: "device/nX7kq2CNTRL" },
      [{ key: "route:summary", label: "Summary", value: "delete Tailscale device bltest", code: false }],
      "Delete a Tailscale device",
    ),
    "delete Tailscale device bltest",
  );
  assert.equal(
    routeRequest(
      { host: "api.tailscale.com", method: "POST", path: "/api/v2/device/nX7kq2CNTRL/expire", resource: "device/nX7kq2CNTRL" },
      [{ key: "route:summary", label: "Summary", value: "expire Tailscale device bltest's key", code: false }],
      "Expire a Tailscale device's key",
    ),
    "expire Tailscale device bltest's key",
  );
  assert.equal(
    routeRequest(
      { host: "api.hetzner.cloud", method: "DELETE", path: "/v1/servers/42", resource: "server/42" },
      [{ key: "route:summary", label: "Summary", value: "delete Hetzner server bltest-vm", code: false }],
      "Delete a Hetzner server",
    ),
    "delete Hetzner server bltest-vm",
  );
  assert.equal(
    routeRequest(
      { host: "api.polar.sh", method: "POST", path: "/v1/orders/ord_1/finalize" },
      [{ key: "route:summary", label: "Summary", value: "charge Polar order of 12.50 USD for Alice", code: false }],
      "Charge a Polar order",
    ),
    "charge Polar order of 12.50 USD for Alice",
  );
  assert.equal(
    routeRequest(
      { host: "api.example.com", method: "POST", path: "/v1/widgets/fixture" },
      [{ key: "route:summary", label: "Summary", value: "POST api.example.com/v1/widgets/fixture", code: false }],
    ),
    "send a POST request to api.example.com/v1/widgets/fixture",
  );
  assert.equal(
    flattenText(signedWords("github", "git.push", { repo: "octo/hello" }, { wholeRepo: true })),
    "push to any branch but the default branch or release/* of octo/hello",
  );

  const link = routeEditRulesLink({ model: { gate: "route" } }, { credential: { id: "example-key" } });
  assert.ok(link);
  assert.equal(link.tag, "a");
  assert.equal(link.attrs.href, "#credential=example-key");
  assert.equal(link.attrs.target, "_blank");
  assert.equal(link.attrs.rel, "noopener noreferrer");
  assert.equal(link.attrs["aria-label"], "Edit rules for example-key");
  assert.equal(flattenText(link), "Edit rules");
  assert.equal(routeEditRulesLink({ model: { gate: "github" } }, { credential: { id: "github-octo" } }), null);
  assert.equal(routeEditRulesLink({ model: { gate: "route" } }, { credential: { id: "../evil" } }), null);
});

test("analyzeRulesProposal computes canonical diff and warns on host widening, auth-bearing paths, wildcards, inject changes, and stale base", () => {
  assert.equal(rm.isAuthBearingPath("/v1/tokens/**"), true);
  assert.equal(rm.isAuthBearingPath("/oauth2/authorize"), true);
  assert.equal(rm.isAuthBearingPath("/v1/api-keys/create"), true);
  assert.equal(rm.isAuthBearingPath("/-/package/@acme/web/trust"), true);
  assert.equal(rm.isAuthBearingPath("/api/v1/trusted_publishing/**"), true);
  assert.equal(rm.isAuthBearingPath("/v1/projects/123/items"), false);
  for (const path of [
    "/v1/tok*", "/v1/*keys/x", "/v1/s*ts", "/o*2/**", "/v1/api-*", "/v1/access_*", "/v1/api.*", "/v1/api:*",
    "/v1/client-*/x", "/-/package/wait-for-git*/trust",
    "/v1/oauth*token", "/v1/tokens*create", "/v1/keys*rotate", "/v1/my*token", "/v1/foo*admin*bar", "/v1/user*key*", "/v1/auth*x",
  ]) assert.equal(rm.isAuthBearingPath(path), true, path);
  for (const path of ["/v1/*/items", "/v1/**", "/wait-for-git*", "/-/package/wait-for-git*/access", "/v1/monkey*", "/v1/pre*post", "/v1/*.tgz"]) {
    assert.equal(rm.isAuthBearingPath(path), false, path);
  }

  const stored = {
    updated_at: "2026-12-26T10:00:00Z",
    allow: [{ host: "api.example.com", methods: ["GET"], path: "/v1/**" }],
    ask: [],
    deny: [{ host: "api.example.com", methods: ["*"], path: "/v1/tokens/**" }],
    inject: [{ host: "api.example.com", scheme: "bearer" }],
  };
  const proposed = {
    allow: [
      { host: "api.example.com", methods: ["GET"], path: "/v1/**" },
      { host: "api2.example.com", methods: ["*"], path: "/**" },
      { host: "api.example.com", methods: ["POST"], path: "/v1/oauth/token" },
    ],
    ask: [{ host: "api.example.com", methods: ["DELETE"], path: "/v1/items/*" }],
    deny: [],
    inject: [
      { host: "api.example.com", scheme: "bearer" },
      { host: "api2.example.com", scheme: "header", name: "x-api-key" },
    ],
  };

  const out = rm.analyzeRulesProposal(stored, proposed, { replace: true, baseUpdatedAt: "2026-12-26T09:00:00Z" });
  assert.equal(out.replace, true);
  assert.equal(out.changed, true);
  assert.equal(out.widens, true);
  assert.deepEqual(out.hostsAdded, ["api2.example.com"]);
  assert.equal(out.allowAdded.length, 2);
  assert.equal(out.denyRemoved.length, 1);
  assert.equal(out.askAdded.length, 1);
  assert.equal(out.injectAdded.length, 1);
  const kinds = out.warnings.map((w) => w.kind);
  assert.deepEqual(kinds, ["stale_base", "host_widening", "auth_path", "broad_scope", "inject_change"]);
  assert.equal(out.warnings.find((w) => w.kind === "host_widening").tone, "danger");
  assert.equal(out.warnings.find((w) => w.kind === "auth_path").tone, "danger");

  // Narrowing-only change (adding a deny rule, removing an allow rule) does not widen or warn.
  const narrow = rm.analyzeRulesProposal(stored, {
    allow: [{ host: "api.example.com", methods: ["GET"], path: "/v1/**" }],
    ask: [],
    deny: [
      { host: "api.example.com", methods: ["*"], path: "/v1/tokens/**" },
      { host: "api.example.com", methods: ["DELETE"], path: "/v1/items/**" },
    ],
    inject: [{ host: "api.example.com", scheme: "bearer" }],
  }, { replace: false, baseUpdatedAt: "2026-12-26T10:00:00Z" });
  assert.equal(narrow.changed, true);
  assert.equal(narrow.widens, false);
  assert.deepEqual(narrow.warnings, []);

  // Equivalent UTC instant with a non-UTC offset does not emit a false-positive stale_base warning.
  const sameOffset = rm.analyzeRulesProposal(
    { ...stored, updated_at: "2026-12-26T12:00:00+02:00" },
    {
      allow: stored.allow,
      ask: [{ host: "api.example.com", methods: ["DELETE"], path: "/v1/items/*" }],
      deny: stored.deny,
      inject: stored.inject,
    },
    { replace: false, baseUpdatedAt: "2026-12-26T10:00:00Z" },
  );
  assert.equal(sameOffset.warnings.some((w) => w.kind === "stale_base"), false);
});

test("analyzeRulesProposal shows a changed placement, and a new query placement in red", () => {
  const rules = (...place) => ({
    allow: [{ host: "api.example.com", methods: ["GET"], path: "/v1/**" }], ask: [], deny: [],
    inject: [{ host: "api.example.com", scheme: "fields", place }],
  });
  const header = { in: "header", name: "X-App-Key", value: "{app_key}" };
  const query = { in: "query", name: "apikey", value: "{app_key}" };
  assert.equal(rm.analyzeRulesProposal(rules(header), rules(header)).changed, false);
  const moved = rm.analyzeRulesProposal(rules(header), rules({ ...header, name: "X-Other" }));
  assert.equal(moved.changed, true);
  assert.equal(moved.widens, false);
  assert.deepEqual(moved.warnings.map((w) => w.text), ["Changes how the secret is sent: api.example.com header X-Other <- app_key."]);
  const url = rm.analyzeRulesProposal(rules(header), rules(header, query));
  assert.equal(url.widens, true);
  assert.deepEqual(url.warnings.map((w) => [w.kind, w.tone]), [["inject_change", "warn"], ["query_placement", "danger"]]);
  assert.match(url.warnings[1].text, /apikey on api\.example\.com\. The service's logs may keep it/);
  assert.deepEqual(rm.analyzeRulesProposal(rules(query), rules(query, header)).warnings.map((w) => w.kind), ["inject_change"]);
  // The same parameter that starts to carry a secret field needs the second
  // confirmation too; one that turns to an identifier does not.
  const fields = [{ name: "client_id", kind: "identifier", value: "abc" }, { name: "app_key", kind: "secret" }];
  const ident = { ...query, value: "{client_id}" };
  const swapped = rm.analyzeRulesProposal({ ...rules(ident, header), fields }, rules(query, header));
  assert.deepEqual([swapped.widens, swapped.warnings.at(-1).kind], [true, "query_placement"]);
  assert.equal(rm.analyzeRulesProposal({ ...rules(query, header), fields }, rules(ident, header)).widens, false);
});

test("Vault callerSurfacePrefix derives LLM provider strictly from proxy-verified host, reveals bidi, and uses location.replace", () => {
  const appSource = readFileSync(new URL("./assets/app.js", import.meta.url), "utf8");
  const labelsMatch = /const GATE_SURFACE_LABELS = \{[\s\S]*?\};/.exec(appSource);
  const iconsMatch = /const GATE_SURFACE_ICONS = \{[\s\S]*?\};/.exec(appSource);
  const hostsMatch = /const LLM_HOST_PROVIDERS = \{[\s\S]*?\};/.exec(appSource);
  const providerMatch = /function verifiedLlmProvider\([\s\S]*?\n\}/.exec(appSource);
  const surfaceOfMatch = /function callerSurfaceOf\([\s\S]*?\n\}/.exec(appSource);
  const surfaceIconMatch = /function surfaceIcon\([\s\S]*?\n\}/.exec(appSource);
  const prefixMatch = /function callerSurfacePrefix\([\s\S]*?\n\}/.exec(appSource);
  assert.ok(labelsMatch && iconsMatch && hostsMatch && providerMatch && surfaceOfMatch && surfaceIconMatch && prefixMatch, "caller surface helpers must exist in app.js");
  const h = (tag, attrs, ...children) => ({ tag, attrs: attrs || {}, children: children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false) });
  const rmStub = { reveal: (s) => rm.reveal(String(s)) };
  const src = `
${labelsMatch[0]}
${iconsMatch[0]}
${hostsMatch[0]}
${providerMatch[0]}
${surfaceOfMatch[0]}
${surfaceIconMatch[0]}
${prefixMatch[0]}
return { callerSurfaceOf, callerSurfacePrefix };
`;
  const { callerSurfaceOf, callerSurfacePrefix } = new Function("h", "rm", src)(h, rmStub);

  assert.equal(callerSurfaceOf("github").label, "GitHub");
  assert.equal(callerSurfaceOf("cloudflare").label, "Cloudflare");
  assert.equal(callerSurfaceOf("route").label, "API key");
  assert.equal(callerSurfaceOf("route").badge, "KEY");
  assert.equal(callerSurfaceOf("llm", { url: "https://api.openai.com/v1/responses" }).label, "OpenAI · API key");
  assert.equal(callerSurfaceOf("llm", { url: "https://api.anthropic.com/v1/messages" }).label, "Anthropic · API key");
  assert.equal(callerSurfaceOf("llm", { url: "https://generativelanguage.googleapis.com/v1beta/models" }).label, "Google · API key");
  assert.equal(callerSurfaceOf("llm", { url: "https://openrouter.ai/api/v1/chat/completions" }).label, "OpenRouter · API key");
  assert.equal(callerSurfaceOf("llm", null, { request: { sentUrl: "https://api.openai.com/v1/chat/completions" } }).label, "OpenAI · API key");
  // Negative tests: spoofed or bidi actions[0].provider cannot override the verified host or fail open.
  assert.equal(
    callerSurfaceOf("llm", { url: "https://api.openai.com/v1/responses" }, { actions: [{ provider: "anthropic\u202Eevil" }] }).label,
    "OpenAI · API key",
  );
  assert.equal(
    callerSurfaceOf("llm", { url: "https://unmapped.example/v1/chat" }, { actions: [{ provider: "openai" }] }).label,
    "Direct LLM · API key",
  );
  assert.equal(
    callerSurfaceOf("llm", { url: "not a url" }, { actions: [{ provider: "openai\u202E" }] }).label,
    "Direct LLM · API key",
  );
  assert.equal(callerSurfaceOf("mcp").badge, "MCP");
  assert.equal(callerSurfaceOf("pg").label, "PostgreSQL · MCP");
  assert.equal(flattenText(callerSurfacePrefix("mcp")), "MCPMCP server");
  assert.equal(flattenText(callerSurfacePrefix("route")), "API key");
  assert.equal(flattenText(callerSurfacePrefix("llm", { url: "https://api.anthropic.com/v1/messages" })), "Anthropic · API key");
  // Unknown gate label with bidi character is revealed by rm.reveal.
  const revealedUnknown = flattenText(callerSurfacePrefix("bad\u202Egate"));
  assert.equal(revealedUnknown.includes("\u202E"), false);
  assert.equal(revealedUnknown, rm.reveal("bad\u202Egate"));
  // renderGroup guards homogeneous gate across group members before emitting prefix.
  assert.match(appSource, /homogeneousGate\s*=\s*Boolean\(groupGate\)\s*&&\s*c\.members\.every/);

  // Every post-completion return redirect uses location.replace so Back never lands on a dead ceremony.
  assert.match(appSource, /window\.location\.replace\(oauthReturn\)/);
  assert.doesNotMatch(appSource, /window\.location\.assign\(oauthReturn\)/);
  assert.match(appSource, /if \(back\) location\.replace\(back\)/);
  assert.doesNotMatch(appSource, /location\.assign\(ret\)/);
  assert.equal((appSource.match(/location\.replace\(ret\)/g) || []).length, 2);
});

test("generalized approval.batch: hand-off modes, permutation check, challenge and non-GitHub recordChecks", async () => {
  const a = "apr_AAAAAAAAAAAAAAAA";
  const b = "apr_BBBBBBBBBBBBBBBB";
  assert.deepEqual(rm.parseHandoff(`#approvals=${a},${b}&mode=batch`), {
    kind: "approvals",
    ceremony: "approval.batch",
    begin: "approvals.begin",
    finish: "approvals.finish",
    body: { approval_ids: [a, b], mode: "batch" },
  });
  assert.deepEqual(rm.parseHandoff(`#approvals=${a},${b}&mode=group`), {
    kind: "approvals",
    ceremony: "approval.group",
    begin: "approvals.begin",
    finish: "approvals.finish",
    body: { approval_ids: [a, b], mode: "group" },
  });
  for (const bad of [
    `#approvals=${a},${b}&mode=other`,
    `#approvals=${a},${b}&mode=`,
    `#approvals=${a},${b}&mode=batch&return=/approvals`,
    `#approvals=${a},${b}&mode=batch&mode=group`,
  ]) {
    assert.deepEqual(rm.parseHandoff(bad), { kind: "approvals", invalid: true }, bad);
  }

  const cid = "AAAAAAAAAAAAAAAAAAAAAA";
  const model = { v: 1 };
  const batchAnswer = {
    ceremony_id: cid,
    batch_kind: "approval.batch",
    heterogeneous: true,
    has_high_impact: true,
    auto_return_allowed: false,
    members: [
      { approval_id: b, gate: "slack", high_impact: true, model },
      { approval_id: a, gate: "github", high_impact: false, model },
    ],
  };
  assert.equal(rm.groupBeginAnswer(batchAnswer, [a, b], "batch").ceremony_id, cid);
  assert.equal(rm.groupBeginAnswer(batchAnswer, [a, b]).ceremony_id, cid);
  assert.throws(() => rm.groupBeginAnswer(batchAnswer, [a, b], "group"), rm.Invalid);
  assert.throws(
    () => rm.groupBeginAnswer({ ceremony_id: cid, members: [{ approval_id: a, model }, { approval_id: b, model }] }, [a, b], "batch"),
    rm.Invalid,
  );
  // Missing, extra, duplicate, or invalid gate must fail closed.
  for (const badMembers of [
    [{ approval_id: a, gate: "github", high_impact: false, model }, { approval_id: a, gate: "github", high_impact: false, model }],
    [{ approval_id: a, gate: "github", high_impact: false, model }, { approval_id: "apr_CCCCCCCCCCCCCCCC", gate: "slack", high_impact: false, model }],
    [{ approval_id: a, gate: "github", high_impact: false, model }],
    [{ approval_id: a, gate: "BAD!", high_impact: false, model }, { approval_id: b, gate: "slack", high_impact: true, model }],
  ]) {
    assert.throws(() => rm.groupBeginAnswer({ ...batchAnswer, members: badMembers }, [a, b], "batch"), rm.Invalid);
  }

  const members = [
    { id: b, digest: new Uint8Array(32).fill(2) },
    { id: a, digest: new Uint8Array(32).fill(1) },
  ];
  const groupDigest = b64u(await rm.approvalGroupChallenge(members));
  const batchDigest = b64u(await rm.approvalBatchChallenge(members));
  assert.notEqual(batchDigest, groupDigest);
  assert.equal(
    batchDigest,
    b64u(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(
      canonicalize({ approvals: members.map((m) => ({ digest: b64u(m.digest), id: m.id })), kind: "approval.batch" }),
    )))),
  );

  // recordChecks verifies non-GitHub gates (e.g. AWS with signing) and fails closed on mismatch.
  const awsModel = { gate: "aws" };
  const awsIntent = {
    agentId: "ci-runner",
    credential: { id: "aws-prod" },
    request: {
      method: "POST",
      sentUrl: "https://s3.us-east-1.amazonaws.com/bucket/key",
      bodyHmac: "a".repeat(64),
      bodyTruncated: false,
      signing: { service: "s3", region: "us-east-1", service_model: "s3" },
    },
  };
  const awsRecord = {
    agent_id: "ci-runner",
    gate: "aws",
    method: "POST",
    url: "https://s3.us-east-1.amazonaws.com/bucket/key",
    body_hmac: "a".repeat(64),
    body_truncated: false,
    credential_ids: ["aws-prod"],
    signing: { service: "s3", region: "us-east-1", service_model: "s3" },
  };
  assert.ok(rm.recordChecks(awsModel, awsIntent, awsRecord).every((c) => c.ok));
  assert.ok(rm.recordChecks(awsModel, awsIntent, { ...awsRecord, gate: "slack" }).some((c) => !c.ok));
  assert.ok(rm.recordChecks(awsModel, awsIntent, { ...awsRecord, body_hmac: "b".repeat(64) }).some((c) => !c.ok));
  assert.ok(rm.recordChecks(awsModel, awsIntent, { ...awsRecord, signing: { service: "ec2", region: "us-east-1", service_model: "ec2" } }).some((c) => !c.ok));
});

test("bundle.template and bundle.activate accept canonical replacesApprovalIds and requires_escalation_confirm", async () => {
  const a = "apr_AAAAAAAAAAAAAAAA";
  const b = "apr_BBBBBBBBBBBBBBBB";

  const bt = valid("bundle-template-v1");
  const btChange = JSON.parse(bt.signed.change);
  btChange.replacesApprovalIds = [a, b];
  bt.signed.change = canonicalize(btChange);
  bt.view[0].items.push({ ref: "/replacesApprovalIds", label: "Replaces approvals", style: "document" });
  bt.summary.requires_escalation_confirm = true;
  assert.doesNotThrow(() => rm.validateModel(bt));

  // Unsorted or duplicate replacesApprovalIds must fail closed.
  const btUnsorted = structuredClone(bt);
  btUnsorted.signed.change = canonicalize({ ...btChange, replacesApprovalIds: [b, a] });
  assert.throws(() => rm.validateModel(btUnsorted), rm.Invalid);
  const btDup = structuredClone(bt);
  btDup.signed.change = canonicalize({ ...btChange, replacesApprovalIds: [a, a] });
  assert.throws(() => rm.validateModel(btDup), rm.Invalid);
  const btBadEsc = structuredClone(bt);
  btBadEsc.summary.requires_escalation_confirm = "yes";
  assert.throws(() => rm.validateModel(btBadEsc), rm.Invalid);

  const ba = valid("bundle-activate");
  const baChange = JSON.parse(ba.signed.change);
  const origDigest = b64u(await rm.digest(ba));
  baChange.replacesApprovalIds = [a, b];
  ba.signed.change = canonicalize(baChange);
  ba.view[0].items.push({ ref: "/replacesApprovalIds", label: "Replaces approvals", style: "document" });
  ba.requires_escalation_confirm = true;
  assert.doesNotThrow(() => rm.validateModel(ba));
  const replacedDigest = b64u(await rm.digest(ba));
  assert.notEqual(replacedDigest, origDigest);

  // Mutating replacesApprovalIds changes the signed digest.
  const baOther = structuredClone(ba);
  baOther.signed.change = canonicalize({ ...baChange, replacesApprovalIds: [a] });
  assert.notEqual(b64u(await rm.digest(baOther)), replacedDigest);

  // Non-boolean requires_escalation_confirm on bundle.activate must fail.
  const baBadEsc = structuredClone(ba);
  baBadEsc.requires_escalation_confirm = 1;
  assert.throws(() => rm.validateModel(baBadEsc), rm.Invalid);
});

test("verifyBatchSummary derives highImpact, heterogeneous, autoReturnAllowed, and top-pinning order from Proxy records", () => {
  const lowA = {
    id: "apr_AAAAAAAAAAAAAAAA",
    model: { gate: "github", context: [] },
    v: { change: { agentId: "laptop", actions: [{ action: "label.add", mode: "ask", targets: { repo: "octo/hello", label: "bug" } }] } },
    record: { gate: "github", method: "POST", body_truncated: false },
    highImpact: false,
  };
  const lowB = {
    id: "apr_BBBBBBBBBBBBBBBB",
    model: { gate: "github", context: [] },
    v: { change: { agentId: "laptop", actions: [{ action: "label.add", mode: "ask", targets: { repo: "octo/hello", label: "chore" } }] } },
    record: { gate: "github", method: "POST", body_truncated: false },
    highImpact: false,
  };
  // Homogeneous low-impact stays eligible for auto-return.
  const homoLow = rm.verifyBatchSummary([lowA, lowB], true);
  assert.equal(homoLow.ok, true);
  assert.equal(homoLow.heterogeneous, false);
  assert.equal(homoLow.hasHighImpact, false);
  assert.equal(homoLow.autoReturnAllowed, true);

  // Proxy body_truncated upgrades a member Gate marked highImpact: false.
  const trunc = { ...lowA, record: { gate: "github", method: "POST", body_truncated: true } };
  const upgraded = rm.verifyBatchSummary([trunc, lowB], true);
  assert.equal(upgraded.ok, true);
  assert.equal(upgraded.hasHighImpact, true);
  assert.equal(upgraded.members[0].highImpact, true);
  assert.equal(upgraded.autoReturnAllowed, false);

  // Generic route DELETE upgrades even when Gate sent highImpact: false.
  const routeDel = {
    id: "apr_CCCCCCCCCCCCCCCC",
    model: { gate: "route", context: [] },
    v: { change: { agentId: "laptop", actions: [{ action: "request", mode: "ask", targets: { path: "/v1/items/1" } }] } },
    record: { gate: "route", method: "DELETE", body_truncated: false },
    highImpact: false,
  };
  const het = rm.verifyBatchSummary([routeDel, lowA], true);
  assert.equal(het.ok, true);
  assert.equal(het.heterogeneous, true);
  assert.equal(het.hasHighImpact, true);
  assert.equal(het.autoReturnAllowed, false);

  // High-impact member appearing AFTER a low-impact member must fail closed.
  const badOrder = rm.verifyBatchSummary([lowA, routeDel], true);
  assert.equal(badOrder.ok, false);
  assert.match(badOrder.reason, /after a lower-impact request/i);

  // Gate auto_return_allowed: false is never widened back to true.
  const clamped = rm.verifyBatchSummary([lowA, lowB], false);
  assert.equal(clamped.ok, true);
  assert.equal(clamped.autoReturnAllowed, false);
});

test("isMemberHighImpact matches per-gate high-impact sets for shared and non-high-impact actions", () => {
  const member = (gate, action, method = "POST") => ({
    id: "apr_AAAAAAAAAAAAAAAA",
    model: { gate, context: [] },
    v: { change: { agentId: "laptop", actions: [{ action, mode: "ask", targets: {} }] } },
    record: { gate, method, body_truncated: false },
    highImpact: false,
  });

  // Actions that are NOT high-impact in Gate must not be upgraded by Vault Web.
  const nonHighImpact = [
    ["github", "branch.delete"],
    ["cloudflare", "worker.delete"],
    ["cloudflare", "secret.write"],
    ["fly", "secret.write"],
    ["polar", "subscription.cancel"],
    ["route", "request"],
    ["ssh", "ssh.connect"],
  ];
  for (const [gate, action] of nonHighImpact) {
    const m = member(gate, action);
    assert.equal(rm.isMemberHighImpact(m.model, m.v.change, m.record, false), false, `${gate}:${action} must not be high-impact`);
    // A valid batch placing these after a low-impact item must not be refused.
    const low = member("github", "label.add");
    const res = rm.verifyBatchSummary([low, m], true);
    assert.equal(res.ok, true, `${gate}:${action} must not trigger false batch refusal`);
    assert.equal(res.hasHighImpact, false, `${gate}:${action} must stay low-impact`);
  }

  // Per-gate differentiation on shared action names and representative high-impact actions.
  const highImpact = [
    ["github", "pr.merge"],
    ["github", "secret.write"],
    ["aws", "secret.write"],
    ["azure", "subscription.cancel"],
    ["cloudflare", "worker.deploy"],
    ["fly", "app.delete"],
    ["gcp", "iam.act_as"],
    ["googleworkspace", "mail.send"],
    ["hetzner", "server.delete"],
    ["llm", "llm.tool_invoke"],
    ["mcp", "mcp.tool_call"],
    ["pg", "pg.read"],
    ["pg", "pg.mutation"],
    ["polar", "refund.create"],
    ["railway", "service.deploy"],
    ["slack", "message.post"],
    ["ssbroker", "broker.machine.enroll"],
    ["ssh", "ssh.connect_unknown_host"],
    ["ssh", "ssh.forward_auth"],
  ];
  for (const [gate, action] of highImpact) {
    const m = member(gate, action);
    assert.equal(rm.isMemberHighImpact(m.model, m.v.change, m.record, false), true, `${gate}:${action} must be high-impact`);
    const low = member("github", "label.add");
    const res = rm.verifyBatchSummary([low, m], true);
    assert.equal(res.ok, false, `${gate}:${action} after low-impact must fail closed`);
  }
});
