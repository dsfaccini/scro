// The vault page's UI flows against their tables (docs/design/ui-states.md
// §5.3): every state against every event, the shape of each flow, and the
// rules app.js follows to show them. Run with `make test-js`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { addKeyFlow, admissionDisplayMessage, applyCredentialAction, changeCredentialsFlow, createStartupRetryController, handoffFlow, IllegalTransition, isTransientAdmissionError, moves, pathTo, STARTUP_ADMISSION_DELAYS_MS, uiFlow } from "./assets/ui-flows.js";

const app = readFileSync(new URL("./assets/app.js", import.meta.url), "utf8");
const flows = [handoffFlow, addKeyFlow, changeCredentialsFlow];

for (const flow of flows) {
  const states = Object.keys(flow.table);
  const events = [...new Set(moves(flow).map(([, e]) => e))];

  test(`${flow.name}: every state against every event goes where the table says, or is refused`, () => {
    for (const from of states) {
      for (const event of events) {
        const to = flow.table[from][event];
        if (to === undefined) assert.throws(() => flow.step(from, event), IllegalTransition, `${from} --${event}-->`);
        else assert.equal(flow.step(from, event), to, `${from} --${event}--> ${to}`);
      }
    }
    assert.throws(() => flow.step("nowhere", events[0]), IllegalTransition);
    assert.throws(() => flow.step(flow.initial, "toString"), IllegalTransition);
  });

  test(`${flow.name}: every state is reachable, and every one but the final ones has a way on`, () => {
    for (const state of states) assert.ok(pathTo(flow, state) !== null, `${state} is reachable from ${flow.initial}`);
    for (const state of states) {
      const edges = Object.values(flow.table[state]);
      if (edges.length) assert.ok(edges.some((to) => to !== state), `${state} leads somewhere else`);
    }
  });
}

test("handoff: only the way back ends the flow", () => {
  assert.deepEqual(Object.keys(handoffFlow.table).filter((s) => !Object.keys(handoffFlow.table[s]).length), ["goingBack"]);
  assert.deepEqual(pathTo(handoffFlow, "done"), ["begun", "tap", "signed", "finished"]);
});

test("handoff: a review or refusal rechecks read access after session loss", () => {
  for (const state of ["ready", "failed", "refused"]) assert.equal(handoffFlow.step(state, "reauthorize"), "reading");
  assert.equal(handoffFlow.step("reading", "unread"), "readFirst");
});

test("handoff: a finish refused because the request changed reads the new one", () => {
  assert.equal(handoffFlow.step("finishing", "changed"), "reading");
  assert.throws(() => handoffFlow.step("ready", "changed"), IllegalTransition);
});

test("addKey: one tap from the offer to stored, a request waits for a key or hands a stored one to Edit credentials, and a cancelled prompt goes back to the store screen", () => {
  assert.deepEqual(Object.keys(addKeyFlow.table).filter((s) => !Object.keys(addKeyFlow.table[s]).length), ["done", "rejected", "gone", "dismissed", "handedToEdit"]);
  assert.deepEqual(pathTo(addKeyFlow, "handedToEdit"), ["request", "useStored"]);
  assert.equal(addKeyFlow.step("waitingForKey", "pasted"), "ready");
  assert.deepEqual(pathTo(addKeyFlow, "done"), ["offer", "tap", "signed", "stored"]);
  assert.equal(addKeyFlow.step("prompting", "cancelled"), "ready");
  assert.throws(() => addKeyFlow.step("reading", "tap"), IllegalTransition);
});

test("addKey and changeCredentials: a request is rejected before the tap or after a refusal, never while a tap is under way", () => {
  assert.equal(addKeyFlow.step("waitingForKey", "reject"), "rejected");
  assert.equal(changeCredentialsFlow.step("ready", "reject"), "rejected");
  assert.equal(changeCredentialsFlow.step("failed", "reject"), "rejected");
  for (const state of ["prompting", "saving", "done", "gone"]) assert.throws(() => changeCredentialsFlow.step(state, "reject"), IllegalTransition);
});

test("addKey: a batch is rejected from the store screen or after a refusal, never while a tap or a store is under way", () => {
  assert.equal(addKeyFlow.step("ready", "reject"), "rejected");
  assert.equal(addKeyFlow.step("failed", "reject"), "rejected");
  for (const state of ["prompting", "storing", "done"]) assert.throws(() => addKeyFlow.step(state, "reject"), IllegalTransition);
});

test("a flow whose edge leads to no state of its table is refused", () => {
  assert.throws(() => uiFlow("broken", "a", { a: { go: "b" } }), /a leads to no state b/);
  assert.throws(() => uiFlow("broken", "z", { a: {} }), /no initial state z/);
});

test("app.js has one view per state of the hand-off flow", () => {
  const block = /const HANDOFF_VIEWS = \{\n([^]*?)\n\};/.exec(app);
  assert.ok(block, "HANDOFF_VIEWS");
  const keys = [...block[1].matchAll(/^ {2}([A-Za-z]+):/gm)].map((m) => m[1]);
  assert.deepEqual(keys.sort(), Object.keys(handoffFlow.table).sort());
});

test("changeCredentials: one tap from the request screen to saved, cancelled returns to ready, and closed or matched goes to gone", () => {
  assert.deepEqual(Object.keys(changeCredentialsFlow.table).filter((s) => !Object.keys(changeCredentialsFlow.table[s]).length), ["done", "rejected", "gone", "dismissed"]);
  assert.deepEqual(pathTo(changeCredentialsFlow, "done"), ["ready", "tap", "signed", "saved"]);
  assert.equal(changeCredentialsFlow.step("prompting", "cancelled"), "ready");
  assert.equal(changeCredentialsFlow.step("ready", "gone"), "gone");
  assert.throws(() => changeCredentialsFlow.step("reading", "tap"), IllegalTransition);
});

test("app.js has one view per state of the store-a-key flow", () => {
  const block = /const ADD_KEY_VIEWS = \{\n([^]*?)\n\};/.exec(app);
  assert.ok(block, "ADD_KEY_VIEWS");
  const keys = [...block[1].matchAll(/^ {2}([A-Za-z]+):/gm)].map((m) => m[1]);
  assert.deepEqual(keys.sort(), Object.keys(addKeyFlow.table).sort());
});

test("app.js has one view per state of the change-credentials flow", () => {
  const block = /const CHANGE_CREDS_VIEWS = \{\n([^]*?)\n\};/.exec(app);
  assert.ok(block, "CHANGE_CREDS_VIEWS");
  const keys = [...block[1].matchAll(/^ {2}([A-Za-z]+):/gm)].map((m) => m[1]);
  assert.deepEqual(keys.sort(), Object.keys(changeCredentialsFlow.table).sort());
});

test("R7: app.js fills elements only through fill, which drops null", () => {
  const calls = app.split("\n").filter((l) => l.includes("replaceChildren("));
  assert.deepEqual(calls, ["  el.replaceChildren(...nodes.flat(Infinity).filter((n) => n !== null && n !== undefined && n !== false));"]);
});

test("V22: ask rules are preserved across drafts, live summary, Edit-secret replace, diff, and credential details", () => {
  const saveRules = /const saveRulesDraft = \(\) => \{[\s\S]*?\};/.exec(app);
  assert.ok(saveRules && /\bask\s*:/.test(saveRules[0]), "saveRulesDraft must save ask");

  const saveCred = /function saveCredentialDraft\(\) \{[\s\S]*?\n\}/.exec(app);
  assert.ok(saveCred && /\bask\s*:/.test(saveCred[0]), "saveCredentialDraft must save ask");

  const fillCred = /function fillCredentialDialog\(c\) \{[\s\S]*?\n\}/.exec(app);
  assert.ok(fillCred && /draft\.fields\.ask/.test(fillCred[0]), "fillCredentialDialog must restore ask");

  const updateSum = /function updateRulesSummary\(\) \{[\s\S]*?\n\}/.exec(app);
  assert.ok(updateSum && /form\.ask/.test(updateSum[0]) && /r\.ask/.test(updateSum[0]), "updateRulesSummary must include ask");

  assert.ok(/\["allow", "ask", "deny", "inject"\]/.test(app), "input listener must include ask");

  const putCred = /async function putCredential\(ev\) \{[\s\S]*?\n\}/.exec(app);
  assert.ok(putCred && /rules\.ask/.test(putCred[0]), "putCredential replace action must carry rules.ask");

  const diffCred = /function credentialDiff\(stored, action\) \{[\s\S]*?\n\}/.exec(app);
  assert.ok(diffCred && /askRemoved/.test(diffCred[0]) && /Ask rules removed/.test(diffCred[0]), "credentialDiff must detect removed ask rules");

  const credInfo = /function credentialInfo\(c\) \{[\s\S]*?\n\}/.exec(app);
  assert.ok(credInfo && /c\.ask/.test(credInfo[0]) && /"Ask"/.test(credInfo[0]), "credentialInfo must render ask count and Ask section");
});

test("V20/V21/O4-a: no nested button in presetAskUpdatePrompt, no Dismiss in change-creds, direct-WebAuthn key glyph only", () => {
  const style = readFileSync(new URL("./assets/style.css", import.meta.url), "utf8");
  const rowCred = /const row = \(c\) => \{\n[\s\S]*?\n  \};/.exec(app);
  assert.ok(rowCred, "renderCredentials row");
  const openBtn = /h\("button", \{ type: "button", class: "item-main row-open"[\s\S]*?\),\n\s*h\("span", \{ class: "card-right/.exec(rowCred[0]);
  assert.ok(openBtn && !openBtn[0].includes("presetAskUpdatePrompt"), "presetAskUpdatePrompt must not nest inside button.row-open");
  assert.ok(rowCred[0].includes("presetAskUpdatePrompt(c)"), "presetAskUpdatePrompt must still render inside credential li");
  assert.ok(openBtn && !/^\s+copy,/m.test(openBtn[0]), "Copy id must not nest inside button.row-open");

  const ccReady = /function renderChangeCredsReady\(c\) \{[\s\S]*?\n\}/.exec(app);
  assert.ok(ccReady && !ccReady[0].includes('"Dismiss"') && ccReady[0].includes('foldDialog("cc-signed"'), "change-creds drops Dismiss and uses foldDialog");

  const keyGlyphRule = /([^{]+)::before\s*\{\s*content:\s*"";\s*flex:\s*none;\s*width:\s*22px;/.exec(style);
  assert.ok(keyGlyphRule, "direct-WebAuthn passkey key glyph rule");
  for (const id of ["#ceremony-approve", "#tap-approve", "#key-store", "#cc-save"]) {
    assert.ok(keyGlyphRule[1].includes(id), `key glyph must cover direct-WebAuthn ${id}`);
  }
  for (const indirect of ["#ceremony-unlock", "#unlock-button", "#setup-form"]) {
    assert.ok(!keyGlyphRule[1].includes(indirect), `key glyph must not mark indirect ${indirect}`);
  }
});

test("audit log pagination: Show older calls before= without refreshAfter and updates footer", () => {
  const html = readFileSync(new URL("./assets/index.html", import.meta.url), "utf8");
  const style = readFileSync(new URL("./assets/style.css", import.meta.url), "utf8");
  for (const id of ["audit-footer", "audit-status", "audit-more"]) {
    assert.ok(html.includes(`id="${id}"`), `index.html must include #${id}`);
  }
  assert.ok(app.includes('$("audit-more").addEventListener("click", run(loadOlderAudit, { refreshAfter: false }));'));
  assert.ok(app.includes("`/v1/audit?limit=50&fetch=${view}&before=${before}`"));
  assert.ok(app.includes("End of audit log"));
  assert.ok(style.includes("#audit-more") && style.includes("min-height: var(--control)"));
});

test("grant bundles vault UI: formats object-valued scope.targets and uses --destructive-text", () => {
  const style = readFileSync(new URL("./assets/style.css", import.meta.url), "utf8");
  assert.ok(!style.includes("var(--danger-fg)"), "style.css must not reference undefined --danger-fg");
  assert.match(style, /\.bundle-high-impact\s*\{[^}]*color:\s*var\(--destructive-text\)/);
  assert.match(style, /\.bundle-hi-check\s*\{[^}]*color:\s*var\(--destructive-text\)/);

  const fnMatch = /function bundleTargetSummary\(scope\)\s*\{[\s\S]*?\n\}/.exec(app);
  assert.ok(fnMatch, "bundleTargetSummary must exist in app.js");
  const bundleTargetSummary = new Function(`${fnMatch[0]}\nreturn bundleTargetSummary;`)();
  assert.equal(
    bundleTargetSummary({
      targets: {
        bucket: { name: "my-bucket", account: "123456789012", region: "us-east-1" },
        secret: { arn: "arn:aws:secretsmanager:us-west-2:123456789012:secret:db" },
        volume: { id: "vol_123" },
        extra: { key: "val" },
        empty: "",
        missing: null,
        base: "main",
        fork: false,
      },
    }),
    'bucket: my-bucket (us-east-1) · secret: arn:aws:secretsmanager:us-west-2:123456789012:secret:db · volume: vol_123 · extra: {"key":"val"} · base: main · fork: false',
  );
  // Every name of a set, and a member this page has no words for: none is signed unseen (C-observed-values).
  assert.equal(
    bundleTargetSummary({ action: "worker.deploy", width: "anyOperation", targets: { account: "acc" }, resources: ["worker/api", "worker/web"], wholeRepo: false }),
    "anyOperation · account: acc · resources: worker/api, worker/web",
  );
  assert.equal(bundleTargetSummary({ action: "x", later: ["a"], limit: { minutes: 1, uses: 1 } }), 'later: ["a"]');
  assert.ok(!bundleTargetSummary({ targets: { bucket: { name: "b", region: "eu-central-1" } } }).includes("[object Object]"));
  assert.equal(
    bundleTargetSummary({ action: "access.app_write", width: "anyOperation", targets: { account: "acc", resource: "access/app-admin" } }),
    "anyOperation · account: acc · resource: access/app-admin (on any domain)",
  );
  assert.equal(
    bundleTargetSummary({ action: "worker.route_write", width: "anyOperation", targets: { account: "acc", resource: "worker/app-admin", zone: "(unknown)" } }),
    "anyOperation · account: acc · resource: worker/app-admin · zone: (unknown — on any zone)",
  );
});

test("llm gate Slice 2 Vault helpers and compact (i) disclosure invariants", async () => {
  const { LLM_GATE, LLM_TIER1_PRESETS, llmProviderOfAllow, llmWsWarning, canToggleLlmGate } = await import("./assets/dotenv.js");
  assert.equal(LLM_GATE, "llm");
  assert.deepEqual([...LLM_TIER1_PRESETS].sort(), ["anthropic", "gemini", "openai", "openrouter"]);

  assert.equal(llmProviderOfAllow([{ host: "api.openai.com" }]), "openai");
  assert.equal(llmProviderOfAllow([{ host: "api.openai.com:443" }]), "openai");
  assert.equal(llmProviderOfAllow([{ host: "api.anthropic.com" }]), "anthropic");
  assert.equal(llmProviderOfAllow([{ host: "generativelanguage.googleapis.com" }]), "gemini");
  assert.equal(llmProviderOfAllow([{ host: "openrouter.ai" }]), "openrouter");
  assert.equal(llmProviderOfAllow([{ host: "api.groq.com" }]), null);
  assert.equal(llmProviderOfAllow([{ host: "api.openai.com:8443" }]), null);
  assert.equal(llmProviderOfAllow([{ host: "api.openai.com" }], [{ host: "api.anthropic.com" }]), null);
  assert.equal(llmProviderOfAllow([]), null);

  assert.ok(llmWsWarning("openai"));
  assert.ok(llmWsWarning("gemini"));
  assert.equal(llmWsWarning("anthropic"), null);
  assert.equal(llmWsWarning("openrouter"), null);

  assert.equal(canToggleLlmGate({ choice: "openai", replacing: null }), true);
  assert.equal(canToggleLlmGate({ choice: "groq", replacing: null }), false);
  assert.equal(canToggleLlmGate({ choice: null, replacing: { gate: "llm", allow: [{ host: "api.openai.com" }] } }), true);
  assert.equal(canToggleLlmGate({ choice: null, replacing: { gate: "", allow: [{ host: "api.groq.com" }] } }), false);

  const html = readFileSync(new URL("./assets/index.html", import.meta.url), "utf8");
  // Compact checkbox row + sibling (i) disclosure (never nested inside label).
  assert.match(html, /id="cred-llm-optin"[^>]*hidden/);
  const llmLabel = /<label[^>]*for="cred-llm-toggle"[^>]*>([\s\S]*?)<\/label>/.exec(html);
  assert.ok(llmLabel, "cred-llm-toggle label must exist");
  assert.doesNotMatch(llmLabel[1], /<button|<details/);
  assert.ok(html.includes('id="cred-llm-about"'));
  assert.ok(html.includes("Off by default (zero gate latency). Proxy URL deny rules, 600 s Realtime cap, and SIP refusal still apply."));
  assert.ok(html.includes('id="cred-llm-downgrade-warn"'));
  // Zero "No llm gate toggle is shown" notice in Vault UI.
  assert.ok(!html.includes("No llm gate toggle is shown"));
  assert.ok(!app.includes("No llm gate toggle is shown"));
  // Already-gated credentials omit gate in set_rules; enableLlmGate sends one-way C366 upgrade.
  const setRulesFn = /async function setCredentialRules\(\) \{[\s\S]*?\n\}/.exec(app);
  assert.ok(setRulesFn && /const gate = c\.gate \? "" :/.test(setRulesFn[0]));
  assert.ok(app.includes("async function enableLlmGate(c, provider)"));
  // Offer review displays Gate: llm when offer carries gate.
  assert.ok(app.includes("o.gate === LLM_GATE"));
});

test("rulesDiff computes host widening across both allow and ask rules", () => {
  const app = readFileSync(new URL("./assets/app.js", import.meta.url), "utf8");
  const fnMatch = /function rulesDiff\([\s\S]*?\n\}/.exec(app);
  assert.ok(fnMatch, "rulesDiff must exist in app.js");
  // Execute rulesDiff with lightweight stubs to verify --ask host widening populates danger.
  const h = (tag, attrs, ...children) => ({ tag, attrs, children });
  const stubbed = new Function(
    "v", "h", "pageHost", "mono", "ruleText", "injectText", "gateDecides", "rm", "queryRows",
    `${fnMatch[0]}; return rulesDiff;`,
  )(
    { canonicalize: (x) => JSON.stringify(x) },
    h,
    (host) => host.replace(/:443$/, ""),
    (x) => x,
    (r) => `${r.methods.join(" ")} ${r.host}${r.path}`,
    (i) => `${i.host} ${i.scheme}`,
    () => null,
    { isAuthBearingPath: () => false },
    () => [],
  );
  const stored = {
    allow: [{ host: "api.example.com", methods: ["GET"], path: "/v1/**" }],
    ask: [],
    deny: [],
    inject: [{ host: "api.example.com", scheme: "bearer" }],
  };
  const next = {
    allow: [{ host: "api.example.com", methods: ["GET"], path: "/v1/**" }],
    ask: [{ host: "api2.example.com", methods: ["POST"], path: "/v2/jobs" }],
    deny: [],
    inject: [
      { host: "api.example.com", scheme: "bearer" },
      { host: "api2.example.com", scheme: "bearer" },
    ],
  };
  const diff = stubbed(stored, next, "", { warnAuthPaths: true });
  assert.equal(diff.changed, true);
  assert.equal(diff.danger.some(([label]) => label === "Hosts added"), true);
});

test("setCredentialRules ignores oauth2.googleapis.com on google-search-console and keeps Auth-bearing paths warnings", async () => {
  const { serviceRules } = await import("./assets/dotenv.js");
  const { isAuthBearingPath } = await import("./assets/render-model.js");
  const { checkFields } = await import("./assets/vault.js");
  const rulesDiffMatch = /function rulesDiff\([\s\S]*?\n\}/.exec(app);
  const setRulesMatch = /async function setCredentialRules\(\) \{[\s\S]*?\n\}/.exec(app);
  assert.ok(rulesDiffMatch && setRulesMatch, "rulesDiff and setCredentialRules must exist in app.js");

  const runSetRules = async ({ stored, allow, ask = [], deny = [], inject, rulesAsked = null }) => {
    const signedCalls = [];
    const gateDecidesCalls = [];
    const h = (tag, attrs, ...children) => ({ tag, attrs, children });
    const form = {
      allow: { value: JSON.stringify(allow) },
      ask: { value: JSON.stringify(ask) },
      deny: { value: JSON.stringify(deny) },
      inject: { value: JSON.stringify(inject) },
    };
    const dialog = { closed: false, close() { this.closed = true; } };
    const fn = new Function(
      "rulesCredential", "rulesAsked", "$", "markField", "parseRuleLines", "parseInjectLines",
      "RulesError", "PageError", "serviceRules", "gatedPreset", "gateRefusal", "credentialGroup",
      "signed", "clearDraft", "rulesDraftName", "notice", "v", "h", "pageHost", "mono",
      "ruleText", "injectText", "gateDecides", "rm", "queryRows",
      `${rulesDiffMatch[0]}\n${setRulesMatch[0]}\nreturn setCredentialRules;`,
    )(
      stored,
      rulesAsked,
      (id) => (id === "rules-form" ? form : id === "rules-dialog" ? dialog : {}),
      () => {},
      (_f, _l, val) => JSON.parse(val),
      (val) => JSON.parse(val),
      class RulesError extends Error {},
      class PageError extends Error {},
      serviceRules,
      (host) => (host === "oauth2.googleapis.com" || host === "storage.googleapis.com" ? { name: "gcp", gate: "gcp" } : null),
      () => null,
      () => "",
      async (action, opts) => { signedCalls.push({ action, opts }); },
      () => {},
      (id) => `draft.${id}`,
      () => {},
      { canonicalize: (x) => JSON.stringify(x), checkFields },
      h,
      (host) => host.replace(/:443$/, ""),
      (x) => x,
      (r) => `${r.methods.join(" ")} ${r.host}${r.path}`,
      (i) => `${i.host} ${i.scheme}`,
      (gate) => { gateDecidesCalls.push(gate); return gate ? `From now on the gate ${gate} decides these requests.` : null; },
      { isAuthBearingPath },
      () => [],
    );
    await fn();
    return { signedCalls, gateDecidesCalls, closed: dialog.closed };
  };

  const gscInject = [
    { host: "searchconsole.googleapis.com", scheme: "google_oauth" },
    { host: "oauth2.googleapis.com", scheme: "google_oauth" },
  ];
  const gscStored = {
    id: "gsc-1",
    label: "Search Console",
    gate: "",
    allow: [
      { host: "searchconsole.googleapis.com", methods: ["GET"], path: "/webmasters/v3/sites/**" },
      { host: "oauth2.googleapis.com", methods: ["POST"], path: "/token" },
    ],
    ask: [{ host: "searchconsole.googleapis.com", methods: ["PUT", "DELETE"], path: "/webmasters/v3/sites/*" }],
    deny: [{ host: "searchconsole.googleapis.com", methods: ["*"], path: "/v1/tokens/**" }],
    inject: gscInject,
  };

  // Accepting a rules proposal on google-search-console leaves action.gate unset,
  // omits the false gcp gate notice, and still flags Auth-bearing paths.
  const proposed = await runSetRules({
    stored: gscStored,
    allow: [
      ...gscStored.allow,
      { host: "searchconsole.googleapis.com", methods: ["POST"], path: "/v1/oauth/token" },
    ],
    ask: gscStored.ask,
    deny: [],
    inject: gscInject,
    rulesAsked: { id: "req_1" },
  });
  assert.equal(proposed.closed, true);
  assert.equal(proposed.signedCalls.length, 1);
  assert.equal("gate" in proposed.signedCalls[0].action, false);
  assert.deepEqual(proposed.gateDecidesCalls, [""]);
  assert.equal(
    proposed.signedCalls[0].opts.dangerRows.some(([label]) => label === "Auth-bearing paths"),
    true,
  );

  // Regular Edit rules save on google-search-console also leaves action.gate unset.
  const edited = await runSetRules({
    stored: gscStored,
    allow: [
      ...gscStored.allow,
      { host: "searchconsole.googleapis.com", methods: ["POST"], path: "/v1/urlInspection/index:inspect" },
    ],
    ask: gscStored.ask,
    deny: gscStored.deny,
    inject: gscInject,
    rulesAsked: null,
  });
  assert.equal("gate" in edited.signedCalls[0].action, false);

  // Adding a genuinely gated host in ask still upgrades the ungated credential to that gate.
  const upgraded = await runSetRules({
    stored: gscStored,
    allow: gscStored.allow,
    ask: [
      ...gscStored.ask,
      { host: "storage.googleapis.com", methods: ["DELETE"], path: "/storage/v1/b/**" },
    ],
    deny: gscStored.deny,
    inject: gscInject,
    rulesAsked: null,
  });
  assert.equal(upgraded.signedCalls[0].action.gate, "gcp");
});

test("startup admission retry classifies only transient 503 fence_admission_blocked errors", () => {
  const stagedMsg = "gate upstream absent or failed R21 staged admission";
  assert.equal(isTransientAdmissionError({ code: "fence_admission_blocked", status: 503, message: stagedMsg }), true);
  assert.equal(isTransientAdmissionError({ code: "fence_admission_blocked", status: 503, message: stagedMsg }, { enforcementMode: "staged" }), true);
  assert.equal(isTransientAdmissionError({ code: "fence_admission_blocked", status: 503, message: stagedMsg }, { enforcementMode: "enforced" }), true);
  assert.equal(isTransientAdmissionError({ code: "fence_admission_blocked", status: 503, message: "" }, { enforcementMode: "staged" }), true);

  // Never retry client-side errors, non-503/4xx responses, or non-admission codes.
  assert.equal(isTransientAdmissionError({ code: "fence_admission_blocked", message: stagedMsg }), false);
  for (const status of [400, 401, 403, 409, 500, 502]) {
    assert.equal(isTransientAdmissionError({ code: "fence_admission_blocked", status, message: stagedMsg }), false);
  }
  assert.equal(isTransientAdmissionError({ code: "vault_locked", status: 503, message: "locked" }), false);
  assert.equal(isTransientAdmissionError({ code: "vault_not_set_up", status: 503, message: "vault is not set up" }), false);

  // Never retry dedicated views or non-transient fence modes/messages.
  assert.equal(isTransientAdmissionError({ code: "fence_admission_blocked", status: 503, message: stagedMsg }, { dedicatedView: true }), false);
  for (const enforcementMode of ["fenced", "reset_pending", "uninitialized"]) {
    assert.equal(isTransientAdmissionError({ code: "fence_admission_blocked", status: 503, message: stagedMsg }, { enforcementMode }), false);
  }
  for (const message of [
    "vault is fenced; only defensive routes and static review shell are admitted",
    "vault.unlock is closed in reset_pending",
    "vault is uninitialized; only setup routes are admitted",
    "unrecognized external fence mode",
    "external fence unreadable",
    "proxy mode/generation/vault_id/witness disagrees with staged fence",
    "proxy does not match enforced external fence witness",
  ]) {
    assert.equal(isTransientAdmissionError({ code: "fence_admission_blocked", status: 503, message }), false, message);
  }

  // Plain display copy hides internal R21 jargon for transient startup blocks only.
  const plain = admissionDisplayMessage({ code: "fence_admission_blocked", status: 503, message: stagedMsg });
  assert.equal(plain, "the vault is still finishing startup. Wait a moment, then try again.");
  assert.ok(!/R21/i.test(plain));
  for (const stopped of ["refresh", "action"]) {
    const words = admissionDisplayMessage({ code: "fence_admission_blocked", status: 503, message: stagedMsg }, stopped);
    assert.ok(words && !/R21|startup/i.test(words), words);
  }
  assert.equal(admissionDisplayMessage({ code: "fence_admission_blocked", status: 503, message: "vault is fenced and unavailable" }), "vault is fenced and unavailable");
});

test("startup retry controller is bounded and resets cleanly", () => {
  assert.ok(STARTUP_ADMISSION_DELAYS_MS.length > 0);
  assert.ok(STARTUP_ADMISSION_DELAYS_MS.every((d) => Number.isInteger(d) && d > 0));
  const ctrl = createStartupRetryController([100, 200]);
  assert.equal(ctrl.state(), "idle");
  assert.deepEqual(ctrl.onTransientFailure(), { action: "retry", delayMs: 100, attempt: 1 });
  assert.equal(ctrl.state(), "waiting");
  assert.deepEqual(ctrl.onTransientFailure(), { action: "retry", delayMs: 200, attempt: 2 });
  assert.deepEqual(ctrl.onTransientFailure(), { action: "exhausted", attempt: 2 });
  assert.equal(ctrl.state(), "exhausted");
  assert.deepEqual(ctrl.onTransientFailure(), { action: "exhausted", attempt: 2 });
  ctrl.reset();
  assert.equal(ctrl.state(), "idle");
  assert.equal(ctrl.attempt(), 0);
  assert.deepEqual(ctrl.onTransientFailure(), { action: "retry", delayMs: 100, attempt: 1 });

  const html = readFileSync(new URL("./assets/index.html", import.meta.url), "utf8");
  assert.match(html, /<div id="startup-wait" class="banner" role="status" hidden><\/div>/);
});

test("approval.begin tells the gate the page reads grant durations, and an older gate still answers", async () => {
  const source = /async function beginHandoff\(flow\) \{[\s\S]*?\n\}/.exec(app);
  assert.ok(source, "beginHandoff is in app.js");
  class Refusal extends Error {
    constructor(code) {
      super(code);
      this.code = code;
    }
  }
  // begins runs beginHandoff against a gate that answers a body `takes` accepts, and returns the bodies it got.
  const begins = async (takes, code = "bad_request") => {
    const bodies = [];
    const flow = { data: { handoff: { ceremony: "approval", kind: "approval", begin: "approval.begin", body: { approval_id: "apr_AbCdEfGhIjKlMnOp" } }, refusals: [] } };
    const relayCall = async (name, body) => {
      assert.equal(name, "approval.begin");
      bodies.push(body);
      if (!takes(body)) throw new Refusal(code);
      return {};
    };
    const read = new Error("the gate answered");
    const run = new Function(
      "ho", "relayCall", "Refusal", "sendHandoff", "readVaultStatus", "status", "passkeyIds", "rm", "IllegalTransition",
      `${source[0]}; return beginHandoff;`,
    )(flow, relayCall, Refusal, () => {}, async () => true, { vault: "unlocked", passkeys_verified: true }, () => ["pk"],
      { Invalid: class extends Error {}, beginAnswer: () => { throw read; } }, IllegalTransition);
    await run(flow);
    return bodies;
  };
  const id = { approval_id: "apr_AbCdEfGhIjKlMnOp" };
  const current = { ...id, supports_choice_cap: true, client_capabilities: ["choice_cap_v1", "teardown_v1", "grant_durations_v1", "grant_group_v1"] };

  assert.deepEqual(await begins(() => true), [current]);
  assert.deepEqual(await begins((b) => !("client_capabilities" in b)), [current, { ...id, supports_choice_cap: true }]);
  assert.deepEqual(await begins((b) => !("supports_choice_cap" in b)), [current, { ...id, supports_choice_cap: true }, id]);
  assert.deepEqual(await begins(() => false, "not_pending"), [current], "only bad_request falls back");
});

test("parseRuleLines accepts intra-segment * globs and refuses invalid **, dot segments, forbidden chars, and mixed *", async () => {
  const { RULE_METHODS, rulePathError, unknownMethod } = await import("./assets/dotenv.js");
  const linesMatch = /const lines = [\s\S]*?\nfunction parseRuleLines\([\s\S]*?\n\}/.exec(app);
  assert.ok(linesMatch, "lines and parseRuleLines must exist in app.js");
  class RulesError extends Error {
    constructor(field, message) {
      super(message);
      this.field = field;
    }
  }
  const parseRuleLines = new Function(
    "RulesError", "unknownMethod", "RULE_METHODS", "rulePathError",
    `${linesMatch[0]}; return parseRuleLines;`,
  )(RulesError, unknownMethod, RULE_METHODS, rulePathError);

  assert.deepEqual(
    parseRuleLines("allow", "Allow rules", "PUT registry.npmjs.org/wait-for-git*\nGET api.example.com/v1/*.tgz\n* api.example.com/pre*post/**"),
    [
      { host: "registry.npmjs.org", methods: ["PUT"], path: "/wait-for-git*" },
      { host: "api.example.com", methods: ["GET"], path: "/v1/*.tgz" },
      { host: "api.example.com", methods: ["*"], path: "/pre*post/**" },
    ],
  );
  for (const [line, pattern] of [
    ["GET api.example.com/v1/a**", /"\*\*" must be a whole segment/],
    ["GET api.example.com/v1/**b", /"\*\*" must be a whole segment/],
    ["GET api.example.com/v1/a**b", /"\*\*" must be a whole segment/],
    ["GET api.example.com/v1/***", /"\*\*" must be a whole segment/],
    ["GET api.example.com/**/items", /only as the final segment/],
    ["GET api.example.com/a*/../b", /dot segments/],
    ["GET api.example.com/a*%2fb", /forbidden character/],
    ["GET api.example.com/a*\\b", /forbidden character/],
    ["GET api.example.com/a*\x00b", /forbidden character/],
    ["* GET api.example.com/v1/**", /"\*" must be the only method/],
  ]) {
    assert.throws(() => parseRuleLines("allow", "Allow rules", line), pattern, line);
  }
});

test("matrixColumnLabel resolves cross-prefix and twin collisions uniquely", () => {
  const fnMatch = /function matrixColumnLabel\(t, allTokens\) \{[\s\S]*?\n\}/.exec(app);
  assert.ok(fnMatch, "matrixColumnLabel must exist in app.js");
  const matrixColumnLabel = new Function(`${fnMatch[0]}; return matrixColumnLabel;`)();

  const crossPrefix = [
    { id: "1111aaaa", agent_id: "ci-runner" },
    { id: "2222bbbb", agent_id: "prod-ci" },
    { id: "3333cccc", agent_id: "prod-web" },
  ];
  const labels = crossPrefix.map((t) => matrixColumnLabel(t, crossPrefix));
  assert.deepEqual(labels, ["ci (1111)", "ci (2222)", "web"]);
  assert.equal(new Set(labels).size, labels.length);

  const twins = [
    { id: "FDulSK2D8CE", agent_id: "laptop-aws" },
    { id: "sTho2poLZpE", agent_id: "laptop-aws" },
    { id: "9999zzzz", agent_id: "laptop-claude" },
  ];
  assert.deepEqual(twins.map((t) => matrixColumnLabel(t, twins)), ["aws (FDul)", "aws (sTho)", "claude"]);
});

test("diffSyncSnapshot detects credential and machine changes without noise on unchanged snapshots", () => {
  const buildMatch = /function buildSyncSnapshot\(creds, toks\) \{[\s\S]*?\n\}/.exec(app);
  const diffMatch = /function diffSyncSnapshot\(prev, creds, toks\) \{[\s\S]*?\n\}/.exec(app);
  assert.ok(buildMatch && diffMatch, "buildSyncSnapshot and diffSyncSnapshot must exist in app.js");
  const { buildSyncSnapshot, diffSyncSnapshot } = new Function(
    `${buildMatch[0]}\n${diffMatch[0]}\nreturn { buildSyncSnapshot, diffSyncSnapshot };`,
  )();

  const creds = [{ id: "github-1", updated_at: "t1", label: "a" }];
  const toks = [{ id: "tok1", agent_id: "laptop", expires_at: "e1", credentials: ["github-1"] }];
  const snap = buildSyncSnapshot(creds, toks);
  assert.equal(diffSyncSnapshot(null, creds, toks), "");
  assert.equal(diffSyncSnapshot(snap, creds, toks), "");
  assert.equal(diffSyncSnapshot(snap, [...creds, { id: "aws-2", updated_at: "t2", label: "" }], toks), "Live sync: aws-2 added");
  assert.equal(diffSyncSnapshot(snap, [], toks), "Live sync: github-1 removed");
  assert.equal(diffSyncSnapshot(snap, [{ id: "github-1", updated_at: "t2", label: "a" }], toks), "Live sync: github-1 updated");
  assert.equal(diffSyncSnapshot(snap, creds, [...toks, { id: "tok2", agent_id: "ci", expires_at: "e2", credentials: [] }]), "Live sync: ci added");
  assert.equal(diffSyncSnapshot(snap, creds, []), "Live sync: machine list updated");
  assert.equal(diffSyncSnapshot(snap, creds, [{ id: "tok1", agent_id: "laptop", expires_at: "e2", credentials: ["github-1"] }]), "Live sync: laptop updated");
  assert.equal(diffSyncSnapshot(snap, creds, [{ id: "tok1", agent_id: "laptop", expires_at: "e1", credentials: [] }]), "Live sync: laptop assignments updated");
});

test("Vault matrix security, concurrency, and a11y guards hold in app.js and style.css", () => {
  const style = readFileSync(new URL("./assets/style.css", import.meta.url), "utf8");
  const toggleFn = /async function toggleMatrixCell\(c, t\) \{[\s\S]*?\n\}/.exec(app)?.[0] || "";
  assert.ok(toggleFn.includes("if (busy || matrixPendingKey"), "toggleMatrixCell must guard global busy lock");
  assert.ok(toggleFn.includes("busy = true;") && toggleFn.includes("busy = false;"), "toggleMatrixCell must hold busy lock across ceremony");
  assert.ok(toggleFn.includes('err?.name === "AbortError"') && toggleFn.includes('err?.name === "NotAllowedError"'), "toggleMatrixCell must handle AbortError and NotAllowedError quietly");
  assert.match(toggleFn, /\n    needStatusRefresh = true;\n    showMatrixError\(err\);/, "toggleMatrixCell must read the vault again after any refusal");

  const renderStatusFn = /function renderStatus\(\) \{[\s\S]*?if \(!showReadState\) \{[\s\S]*?\n  \}/.exec(app)?.[0] || "";
  assert.ok(renderStatusFn.includes("clearSyncToast();") && renderStatusFn.includes("lastSyncSnapshot = null;"), "renderStatus must clear sync toast and snapshot when signed out");
  assert.ok(renderStatusFn.includes('fill($("cred-egress"))'), "renderStatus must clear cred-egress when signed out");

  const viewLabelFn = /function viewLabel\(\) \{[\s\S]*?\n\}/.exec(app)?.[0] || "";
  assert.ok(viewLabelFn.includes('querySelectorAll(".tab-badge, .subtab-count")'), "viewLabel must strip nav and subtab counts");

  const badgesFn = /function renderTabBadges\(\) \{[\s\S]*?\n\}/.exec(app)?.[0] || "";
  assert.ok(!badgesFn.includes("` ${label}`"), "renderTabBadges must not duplicate count inside sr-only label");

  assert.ok(app.includes('status?.vault === "unlocked"') && app.includes('!document.querySelector("dialog[open]")') && app.includes("syncGen !== vaultReadGeneration"), "syncTask must gate on unlocked vault, no open dialogs, and read generation");
  assert.ok(/button\.chip-btn\s*\{[^}]*overflow:\s*visible;/.test(style), "button.chip-btn must keep overflow: visible so ::after 44px target is not clipped");
  assert.ok(style.includes("button.chip-btn > .chip-label"), "inner .chip-label handles ellipsis truncation");
});

test("sshHostPort brackets IPv6 addresses in sshTargetFacts", () => {
  const hostPortMatch = /function sshHostPort\(host, port\) \{[\s\S]*?\n\}/.exec(app);
  const factsMatch = /function sshTargetFacts\(t\) \{[\s\S]*?\n\}/.exec(app);
  assert.ok(hostPortMatch && factsMatch, "sshHostPort and sshTargetFacts must exist in app.js");
  assert.ok(factsMatch[0].includes("sshHostPort(t.dial_host, t.port)"), "sshTargetFacts must format address via sshHostPort");
  const sshHostPort = new Function(`${hostPortMatch[0]}; return sshHostPort;`)();
  assert.equal(sshHostPort("2001:db8::1", 22), "[2001:db8::1]:22");
  assert.equal(sshHostPort("2001:db8::1", 2222), "[2001:db8::1]:2222");
  assert.equal(sshHostPort("build.example.com", 22), "build.example.com:22");
  assert.equal(sshHostPort("198.51.100.7", 2222), "198.51.100.7:2222");
});

test("applyCredentialAction keeps folders and credentials in sync immediately after confirmed actions", () => {
  const base = [
    { id: "cred-a", allow: [{ host: "api.a.test", methods: ["GET"], path: "/**" }], ask: [], deny: [], inject: [], gate: "", group: "", env: ["A_KEY"], placeholder: "scro-cred-a", folder: "", label: "Alpha", hint: {}, azure: null, updated_at: "2027-01-01T00:00:00Z" },
    { id: "cred-b", allow: [{ host: "api.b.test", methods: ["GET"], path: "/**" }], ask: [], deny: [], inject: [], gate: "", group: "", env: ["B_KEY"], placeholder: "scro-cred-b", folder: "old-folder", label: "Beta", hint: {}, azure: null, updated_at: "2027-01-01T00:00:00Z" },
  ];
  const snapshot = structuredClone(base);

  // Move into a new folder (creates it).
  const created = applyCredentialAction(base, { kind: "credential.set_folder", ids: ["cred-a"], folder: "new-folder" });
  assert.deepEqual(created.map((c) => [c.id, c.folder]), [["cred-a", "new-folder"], ["cred-b", "old-folder"]]);
  assert.deepEqual(base, snapshot, "must not mutate input list");

  // Rename / empty old folder.
  const renamed = applyCredentialAction(created, { kind: "credential.set_folder", ids: ["cred-b"], folder: "renamed-folder" });
  assert.deepEqual(renamed.map((c) => [c.id, c.folder]), [["cred-a", "new-folder"], ["cred-b", "renamed-folder"]]);

  // Move out of every folder.
  const unfiled = applyCredentialAction(renamed, { kind: "credential.set_folder", ids: ["cred-a"], folder: "" });
  assert.deepEqual(unfiled.map((c) => [c.id, c.folder]), [["cred-a", ""], ["cred-b", "renamed-folder"]]);

  // No-op folder move returns same reference.
  assert.equal(applyCredentialAction(unfiled, { kind: "credential.set_folder", ids: ["cred-a"], folder: "" }), unfiled);

  // Delete removes credential (and empties its folder).
  const deleted = applyCredentialAction(unfiled, { kind: "credential.delete", id: "cred-b" });
  assert.deepEqual(deleted.map((c) => c.id), ["cred-a"]);
  assert.equal(applyCredentialAction(deleted, { kind: "credential.delete", id: "missing" }), deleted);

  // Add a credential into a folder.
  const added = applyCredentialAction(deleted, {
    kind: "credential.add",
    id: "cred-c",
    allow: [{ host: "api.c.test", methods: ["GET"], path: "/**" }],
    deny: [],
    inject: [],
    gate: "",
    group: "",
    env: ["C_KEY"],
    placeholder: "scro-cred-c",
    folder: "fresh",
    label: "Gamma",
  }, "2027-01-02T00:00:00Z");
  assert.equal(added.length, 2);
  assert.equal(added[1].folder, "fresh");
  assert.equal(added[1].label, "Gamma");
  assert.equal(added[1].updated_at, "2027-01-02T00:00:00Z");

  // Batch add (credential.add_many).
  const batchAdded = applyCredentialAction(added, {
    kind: "credential.add_many",
    credentials: [
      { id: "cred-d", allow: [], deny: [], inject: [], gate: "", group: "", env: [], folder: "batch-1", label: "Delta" },
      { id: "cred-e", allow: [], deny: [], inject: [], gate: "", group: "", env: [], folder: "batch-1", label: "Epsilon" },
    ],
  }, "2027-01-02T00:01:00Z");
  assert.deepEqual(batchAdded.slice(2).map((c) => [c.id, c.folder, c.label]), [["cred-d", "batch-1", "Delta"], ["cred-e", "batch-1", "Epsilon"]]);

  // .env import (credential.put_many): adds new folder and replaces existing keeping label.
  const imported = applyCredentialAction(base, {
    kind: "credential.put_many",
    credentials: [
      { id: "cred-a", replaces: true, allow: [], deny: [], inject: [], gate: "", group: "", env: ["A_KEY"], placeholder: "scro-cred-a", folder: "folder-1" },
      { id: "cred-f", replaces: false, allow: [], deny: [], inject: [], gate: "", group: "", env: ["F_KEY"], placeholder: "scro-cred-f", folder: "folder-1", label: "Foxtrot" },
    ],
  }, "2027-01-02T00:02:00Z");
  assert.deepEqual(imported.map((c) => [c.id, c.folder, c.label]), [
    ["cred-a", "folder-1", "Alpha"],
    ["cred-b", "old-folder", "Beta"],
    ["cred-f", "folder-1", "Foxtrot"],
  ]);

  // Replace via credential.put preserves label, updates folder when omitted ("").
  const replacedKeep = applyCredentialAction(base, {
    kind: "credential.put",
    id: "cred-b",
    replaces: true,
    allow: [],
    deny: [],
    inject: [],
    gate: "",
    group: "",
    env: ["B_KEY"],
    placeholder: "scro-cred-b",
    folder: "old-folder",
  }, "2027-01-02T00:03:00Z");
  assert.equal(replacedKeep[1].folder, "old-folder");
  assert.equal(replacedKeep[1].label, "Beta");
  const replacedClear = applyCredentialAction(base, {
    kind: "credential.put",
    id: "cred-b",
    replaces: true,
    allow: [],
    deny: [],
    inject: [],
    gate: "",
    group: "",
    env: ["B_KEY"],
    placeholder: "scro-cred-b",
  }, "2027-01-02T00:03:00Z");
  assert.equal(replacedClear[1].folder, "");
  assert.equal(replacedClear[1].label, "Beta");

  // set_label, set_rules, set_env.
  const relabeled = applyCredentialAction(base, { kind: "credential.set_label", id: "cred-a", label: "Alpha 2" });
  assert.equal(relabeled[0].label, "Alpha 2");
  const reruled = applyCredentialAction(relabeled, { kind: "credential.set_rules", id: "cred-a", allow: [], ask: [{ host: "api.a.test", methods: ["POST"], path: "/**" }], deny: [], inject: [], gate: "llm", group: "" });
  assert.equal(reruled[0].gate, "llm");
  assert.equal(reruled[0].ask.length, 1);
  const reenv = applyCredentialAction(reruled, { kind: "credential.set_env", id: "cred-a", env: ["NEW_A"] });
  assert.deepEqual(reenv[0].env, ["NEW_A"]);

  // Unhandled action kinds return exact same reference.
  assert.equal(applyCredentialAction(base, { kind: "token.revoke", id: "tok1" }), base);
  assert.equal(applyCredentialAction(base, null), base);
});

test("app.js wires immediate credential/folder sync into signed, storeKey, renderCredentials, and key reads", () => {
  const signedFn = /async function signed\([\s\S]*?\n\}/.exec(app)?.[0] || "";
  assert.ok(signedFn.includes("applyConfirmedAction(action);"), "signed() must call applyConfirmedAction(action)");

  const storeKeyFn = /async function storeKey\(k\) \{[\s\S]*?\n\}/.exec(app)?.[0] || "";
  assert.ok(storeKeyFn.includes("applyConfirmedAction(ch.action);"), "storeKey() must call applyConfirmedAction(ch.action)");

  const renderCredsFn = /function renderCredentials\(creds\) \{[\s\S]*?\n\}/.exec(app)?.[0] || "";
  assert.ok(renderCredsFn.includes("syncOpenFolderPickers();"), "renderCredentials() must sync open folder pickers");

  const readKeyFn = /async function readKey\(flow\) \{[\s\S]*?\n\}/.exec(app)?.[0] || "";
  assert.ok(readKeyFn.includes('readCurrent(() => Promise.all([readList("/v1/tokens"), readList("/v1/credentials")]))'), "readKey() must guard credential reads with readCurrent()");
  assert.ok(readKeyFn.indexOf("if (!live()) return;") < readKeyFn.indexOf("credentials = lists[1].credentials;"), "readKey() must check live() before assigning credentials");

  const pollKeyFn = /async function pollKeyRequest\(flow\) \{[\s\S]*?\n\}/.exec(app)?.[0] || "";
  assert.ok(pollKeyFn.includes('readCurrent(() => readList("/v1/credentials"))'), "pollKeyRequest() must guard credential reads with readCurrent()");

  const openDeleteFn = /async function openDeleteRequest\(r\) \{[\s\S]*?\n\}/.exec(app)?.[0] || "";
  assert.ok(openDeleteFn.includes('readCurrent(() => Promise.all([readList("/v1/tokens"), readList("/v1/credentials"), readList("/v1/jwt-trusts")]))'), "openDeleteRequest() must guard credential reads with readCurrent()");
});
