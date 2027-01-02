// The fake gate process and Caddy for the vault page's browser check.
//
// Gate (127.0.0.1:62787): /v1/authorize holds each call until the approval
// that names it finishes, then denies it, so nothing goes upstream.
// /v1/vault/{name} serves the valid cases of render-model.json behind the
// real relay, patched only where a live request must match: an approval's
// request_id and the intent's bodyHmac, from the live call's body_sha256 under
// the body key (docs/formats.md, "Body HMAC"); the changed-since approvals also
// take another request's method and URLs and other context lines. Finish verifies the assertion the
// way the gate does: the challenge it computes itself, the vault origin, the
// RP ID hash, UP and UV, and the signature against GET /v1/passkeys.
//
// Caddy (127.0.0.1:62443): TLS for https://broker.test, forwarding to the
// plain vault listener with X-Forwarded-For, as Caddy does.
//
// SCRO_GATE_SEAM_SECRET=… node fakes.mjs RENDER_MODEL_JSON STATE_JSON LOG_JSONL TLS_DIR
import http from "node:http";
import https from "node:https";
import crypto from "node:crypto";
import { readFileSync, appendFileSync } from "node:fs";

const [vectorsPath, statePath, logPath, tlsDir] = process.argv.slice(2);
const SECRET = process.env.SCRO_GATE_SEAM_SECRET;
if (!SECRET) throw new Error("SCRO_GATE_SEAM_SECRET is not set");
const VAULT_ORIGIN = "https://broker.test";
const RP_ID = "broker.test";
const FETCH = "http://127.0.0.1:62082";
const VAULT = { host: "127.0.0.1", port: 62081 };

const cases = Object.fromEntries(JSON.parse(readFileSync(vectorsPath, "utf8")).cases.map((c) => [c.name, c]));
const providerFixtures = JSON.parse(readFileSync(new URL("../../docs/testdata/provider_responses.json", import.meta.url), "utf8"));
const providerFixturesByToken = new Map(
  Object.values(providerFixtures.scenarios).map((sc) => [sc.token, sc]),
);
const log = (event) => appendFileSync(logPath, JSON.stringify({ at: new Date().toISOString(), ...event }) + "\n");

const b64u = (b) => Buffer.from(b).toString("base64url");
const sha256 = (b) => crypto.createHash("sha256").update(b).digest();
// RFC 8785 for the integers-only JSON these vectors hold.
const jcs = (v) => {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(jcs).join(",")}]`;
  return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${jcs(v[k])}`).join(",")}}`;
};
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const d50 = (intent, grant, nonce) => {
  const i = Buffer.from(intent), g = Buffer.from(grant === null ? "null" : grant);
  return sha256(Buffer.concat([u32(i.length), i, u32(g.length), g, Buffer.from(nonce, "base64url")]));
};

// A real assertion by the testkit's passkey over SHA-256 of a base policy
// version's change, as the gate would have stored it.
const state = JSON.parse(readFileSync(statePath, "utf8"));
const privateKey = crypto.createPrivateKey({ key: Buffer.from(state.passkey.private_key, "base64url"), format: "der", type: "pkcs8" });
function baseAssertion(change) {
  const authData = Buffer.concat([sha256(RP_ID), Buffer.from([0x05]), u32(0)]);
  const clientData = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: b64u(sha256(change)), origin: VAULT_ORIGIN, crossOrigin: false }));
  const sig = crypto.sign("sha256", Buffer.concat([authData, sha256(clientData)]), { key: privateKey, dsaEncoding: "der" });
  const id = Buffer.from(state.passkey.id, "base64url");
  return { id: b64u(id), rawId: b64u(id), response: { clientDataJSON: b64u(clientData), authenticatorData: b64u(authData), signature: b64u(sig) }, clientExtensionResults: {}, type: "public-key" };
}

// ---- authorize: hold each call until its approval finishes ----

const calls = []; // {req, release}
function authorize(req, res, body) {
  const call = JSON.parse(body);
  const entry = { call, done: false };
  calls.push(entry);
  log({ event: "authorize", request_id: call.request_id, method: call.method, url: call.url, agent_addr: call.agent_addr });
  const answer = (why) => {
    if (entry.done) return;
    entry.done = true;
    clearTimeout(timer);
    json(res, 200, { decision: "deny", status: 403, content_type: "application/json", body: JSON.stringify({ message: `scro: ${why}` }), pending_approval: false });
  };
  const timer = setTimeout(() => answer("no answer within 90 s"), 90000);
  entry.release = answer;
  // The proxy process aborts the call when the agent leaves (D120).
  res.on("close", () => { entry.done = true; clearTimeout(timer); });
}
const lastCall = (method, url) => [...calls].reverse().find((e) => e.call.method === method && e.call.url === url);

// ---- the vault ceremonies ----

const ceremonies = new Map();
let markupNext = false;
let skipApprovalDone = false;
// The next finish answers as a gate that cannot read the passkey list, as
// after a proxy process restart since the page read its status.
let passkeysUnavailableNext = false;
// The next finish answers as a gate whose approval moved to another request since begin.
let changedNext = false;
let suppressAutoReturnNext = false;
// Active Cloudflare policy state answered by GET /v1/internal/cloudflare/store-choice.
let cloudflarePolicyState = { allows: false, policy_version: null };
const newID = () => b64u(crypto.randomBytes(16));

// An approval of a security advisory's update whose gate lines say what
// changed since the person last approved the same action on the same target,
// with long URLs, the changes of one value merged into one line.
const ADVISORY_URL = "https://api.github.com/repos/pydantic/pydantic-ai/security-advisories/GHSA-0dab-be1e-10ad";
const ADVISORY_REQUEST = { method: "PATCH", sentUrl: ADVISORY_URL, url: ADVISORY_URL };
const CHANGED = [
  { label: "Changed since your last approval", text: "You approved the same action on the same target on 2026-11-25 18:04 UTC.", tone: "warning" },
  { label: "Changed: URL and URL as sent", text: "GHSA-ab1e-0bad-1dea → GHSA-0dab-be1e-10ad, under https://api.github.com/repos/pydantic/pydantic-ai/security-advisories/", tone: "warning" },
  { label: "Not shown here", text: "Approving sends the body unseen.", tone: "warning" },
];

// A yes the merge grant chosen on the approval page would end (C243), and a
// deny of the agent's it would let through that stays (C246).
const REPLACES = { label: "Replaces", text: "laptop-claude may merge #12 into main of octo/hello until 2026-11-27 18:40 UTC", tone: "info" };
const STAYS_DENIED = { label: "Stays denied until 2026-11-27 18:10 UTC", text: "laptop-claude's merge #13 into main of octo/hello", tone: "info" };

function commentEdit(id) {
  const url = `https://api.github.com/repos/octo/hello/issues/comments/${id}`;
  return {
    vector: "approval-once", patch: true, context: [], request: { method: "PATCH", url, sentUrl: url },
    present(model, intent) {
      intent.actions[0] = { action: "comment.edit", mode: "ask", targets: { repo: "octo/hello" } };
      intent.facts = [];
      intent.agentText = [];
      model.grant = null;
      model.view = [{ title: "Edit a comment", items: model.view[0].items.slice(0, 4) }, model.view.at(-1)];
    },
  };
}

function autoMerge(model, intent) {
  intent.actions[0].action = "pr.auto_merge";
  model.grant.action = intent.actions[0].action;
  model.view[0].title = "Enable auto-merge";
  const choice = model.grant.choices[0];
  model.grant.choices = [choice];
  const scope = JSON.parse(choice.scope);
  scope.action = "pr.auto_merge";
  scope.anyCommit = true;
  scope.targets.pr = intent.actions[0].targets.pr;
  choice.width = "anyCommit";
  choice.label = "Turn on auto-merge for #12 of octo/hello at any head. Still asks: PRs that change CI, build or dependency files, PRs from forks";
  choice.scope = jcs(scope);
  choice.view.splice(4, 0,
    { ref: "/anyCommit", label: "Any commit", style: "plain" },
    { ref: "/targets/pr", label: "Pull request", style: "plain" });
}

// A grant of an action the gate has no words for: its line names the action's id.
function unworded(model) {
  model.grant.choices.find((x) => x.width === "exact").label = "Do review.approve in octo/hello: on #12";
}

// A grant whose line opens with a verb and a comma, as "Create, change or delete …" does.
function severalVerbs(model) {
  model.grant.choices.find((x) => x.width === "exact").label = "Reopen, close or edit pull request 12 in octo/hello";
}

// A grant that signs no exclusion, on a name that holds the words that open the list of what still asks.
function asksInName(model) {
  model.grant.choices.find((x) => x.width === "exact").label = 'Edit "notes; still asks.md" in octo/hello';
}

// Grants that sign an exclusion, on a name that holds those words too: before
// the list, after it, and so long that the label ends before the list.
const autoMergeLabeled = (relabel) => ({
  vector: "approval-grant-merge-any-pr", patch: true, context: [],
  present(model, intent) {
    autoMerge(model, intent);
    const [choice] = model.grant.choices;
    choice.label = relabel(choice.label);
  },
  request: { method: "POST", url: "https://api.github.com/graphql", sentUrl: "https://api.github.com/graphql" },
  chosen: { width: "anyCommit", minutes: 60 },
});
const named = (label, name) => label.replace("#12 of octo/hello", `#12 from ${name} of octo/hello`);

// A PR that changes a workflow file, on which only an older gate offers a grant.
function changesWorkflow(_model, intent) {
  intent.actions[0].targets.sensitive = true;
  const fact = intent.facts.find((f) => f.key.endsWith(":sensitive-paths"));
  fact.value = ".github/workflows/ci.yml";
  fact.code = true;
}

// A grant an older gate could still offer: it lets sensitive paths through, and its line says so.
function sensitiveIncluded(model, intent) {
  changesWorkflow(model, intent);
  const choice = model.grant.choices[0];
  model.grant.choices = [choice];
  const scope = JSON.parse(choice.scope);
  delete scope.targets.sensitive;
  choice.scope = jcs(scope);
  choice.label = "Merge any PR into main of octo/hello, PRs that change CI, build or dependency files included. Still asks: PRs from forks";
  choice.view = choice.view.filter((item) => item.ref !== "/targets/sensitive");
}

function cloudflareProposal(model) {
  const base = JSON.parse(model.base.change);
  const next = JSON.parse(model.signed.change);
  const rule = { action: "dns.record_write", zone: "example.com" };
  model.gate = "cloudflare";
  model.base.change = jcs({ ...base, gate: model.gate, policy: { rules: [{ ...rule, mode: "ask" }], grantCaps: [] } });
  model.signed.change = jcs({ ...next, gate: model.gate, edits: [0], policy: { rules: [{ ...rule, mode: "allow" }], grantCaps: [] } });
  model.view[0].items.splice(1, 0, { ref: "/gate", label: "Gate", style: "code" });
  model.summary = { ...model.summary, loosens: true, loosening: ["dns.record_write on example.com: ask → allow"], tightening_count: 0 };
}

function longPayloadApproval(model, intent) {
  intent.agentText[1] = {
    key: "deployment:description",
    text: JSON.stringify({
      environment: "production-eu-central-1",
      ref: "refs/heads/release/2026.12.21-vault-mobile-overflow-regression",
      sha: "8f7e6d5c4b3a29182736455463728190abcdef12",
      payload: {
        rollback_url: "https://deploy.internal.example.com/pipelines/2026-12-21/rollback/8f7e6d5c4b3a29182736455463728190abcdef12",
      },
    }),
  };
}

function bedrockLlmApproval(model, intent) {
  intent.actions[0].action = "bedrock.invoke";
  intent.request.operation = "InvokeModel";
  intent.request.signing = { region: "us-east-1", service: "bedrock-runtime", service_model: "bedrock" };
  intent.request.sentUrl = "https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude-sonnet-4-5/invoke";
  intent.request.url = intent.request.sentUrl;
  intent.facts.push({ code: false, key: "finding:0:llm-high-risk-tool", label: "Finding: High-risk model tools", value: "Request declares high-risk model tools: mcp_servers" });
  model.view[0].title = "Invoke model";
  model.view[0].items.push({ ref: `/facts/${intent.facts.length - 1}/value`, label: "Finding: High-risk model tools", style: "plain" });
  model.context = [
    ...model.context,
    { label: "Finding: High-risk model tools", text: "Request declares high-risk model tools: mcp_servers", tone: "danger" },
    { label: "First time", text: "laptop-claude has not called InvokeModel here before.", tone: "warning" },
  ];
}

function crossAccountApproval(model, intent) {
  intent.actions[0].targets.bucket.account = "999988887777";
  intent.actions[0].targets.key.account = "999988887777";
}

function longNotesApproval(model, intent) {
  const longFields = Array.from({ length: 18 }, (_, i) => `extra_unshown_field_${i}`).join(", ");
  const f = intent.facts.find((x) => x.key === "request:unshown");
  if (f) f.value = longFields;
}

function pgRetryApproval(model, targetIntent) {
  const headline = "Retry failed job 742 · production / Acme · attempt 2 → 3 · once";
  const pgIntent = {
    version: 3,
    gate: "pg",
    agentId: "laptop-claude",
    credential: { id: "pg-jobs-prod-retry-exec" },
    request: {
      method: "POST",
      url: "https://pg.scro.agent/mcp/jobs-prod",
      sentUrl: "https://pg.scro.agent/mcp/jobs-prod",
      bodyHmac: "0".repeat(64),
      bodyTruncated: false,
    },
    actions: [
      {
        action: "pg.mutation",
        targetId: "jobs-prod",
        targetRevision: 1,
        operationId: "job.retry",
        opSha256: "3".repeat(64),
        sqlRevision: "2026-12-22.1",
        expectedObjectSha256: "4".repeat(64),
        contractSha256: "2".repeat(64),
        tlsCaSha256: "1".repeat(64),
        tenantId: "acme",
        requestedRole: "exec",
        resourceType: "job",
        resourceId: "742",
        expectedRevision: "2",
        idempotencyKeySha256: "5".repeat(64),
        displayEffect: headline,
        displayArgsJson: JSON.stringify({ job_id: 742, expected_revision: 2 }, null, 2),
        actionId: "act_pg_browser_1",
        requestCommitment: "6".repeat(64),
      },
    ],
    facts: [
      { key: "pg:target", label: "Target", value: "jobs-prod@rev1", code: true },
      { key: "pg:operation", label: "Operation", value: "job.retry", code: true },
      { key: "pg:expected_revision", label: "Expected revision", value: "2", code: true },
      { key: "pg:sql_revision", label: "SQL revision", value: "2026-12-22.1", code: true },
      { key: "pg:contract_digest", label: "Contract digest", value: "2".repeat(64), code: true },
      { key: "pg:op_digest", label: "Operation digest", value: "3".repeat(64), code: true },
      { key: "pg:tls_ca", label: "TLS CA SHA-256", value: "1".repeat(64), code: true },
      { key: "pg:idem_digest", label: "Idempotency digest", value: "5".repeat(64), code: true },
      { key: "pg:args", label: "Arguments", value: JSON.stringify({ job_id: 742, expected_revision: 2 }, null, 2), code: true },
    ],
    agentText: [],
  };
  for (const k of Object.keys(targetIntent)) delete targetIntent[k];
  Object.assign(targetIntent, pgIntent);
  model.gate = "pg";
  model.grant = null;
  model.context = [];
  model.signed.change = jcs(pgIntent);
  model.view = [
    {
      title: headline,
      items: [
        { label: "Target", ref: "/facts/0/value", style: "code" },
        { label: "Operation", ref: "/facts/1/value", style: "code" },
        { label: "Expected revision", ref: "/facts/2/value", style: "code" },
        { label: "SQL revision", ref: "/facts/3/value", style: "code" },
        { label: "Contract digest", ref: "/facts/4/value", style: "code" },
        { label: "Operation digest", ref: "/facts/5/value", style: "code" },
        { label: "TLS CA SHA-256", ref: "/facts/6/value", style: "code" },
        { label: "Idempotency digest", ref: "/facts/7/value", style: "code" },
        { label: "Arguments", ref: "/facts/8/value", style: "document" },
      ],
    },
  ];
}

function cloudflareDeployApproval(model, targetIntent) {
  const cfIntent = {
    version: 3,
    gate: "cloudflare",
    agentId: "laptop-claude",
    credential: { id: "cloudflare-b4g8t2kq" },
    request: {
      method: "PUT",
      url: "https://api.cloudflare.com/client/v4/accounts/acct_demo_001/workers/scripts/edge-router",
      sentUrl: "https://api.cloudflare.com/client/v4/accounts/acct_demo_001/workers/scripts/edge-router",
      bodyHmac: "a".repeat(64),
      bodyTruncated: true,
    },
    actions: [
      {
        action: "worker.deploy",
        mode: "ask",
        account: "acct_demo_001",
        resource: "edge-router",
        worker: {
          metadata: "partial",
          bindings: [
            { type: "kv_namespace", name: "SESSION_KV" },
            { type: "durable_object_namespace", name: "CALL_ROOM" },
            { type: "r2_bucket", name: "CALLS_R2" },
            { type: "d1", name: "DB" },
            { type: "secret_text", name: "STRIPE_KEY" },
            { type: "secret_text", name: "SESSION_SECRET" },
            { type: "hyperdrive", name: "DB_POOL" },
            { type: "ai", name: "AI" },
          ],
        },
        unknown: [],
      },
    ],
    facts: [
      { key: "finding:0:store-kv", label: "Finding: Store binding", value: 'The code can reach KV "SESSION_KV"', code: false },
      { key: "finding:1:store-do", label: "Finding: Store binding", value: 'The code can reach Durable Object "CALL_ROOM"', code: false },
      { key: "finding:2:store-r2", label: "Finding: Store binding", value: 'The code can reach R2 "CALLS_R2"', code: false },
      { key: "finding:3:store-d1", label: "Finding: Store binding", value: 'The code can reach D1 "DB"', code: false },
      { key: "finding:4:secret-1", label: "Finding: Secret binding", value: 'The code can read secret "STRIPE_KEY"', code: false },
      { key: "finding:5:secret-2", label: "Finding: Secret binding", value: 'The code can read secret "SESSION_SECRET"', code: false },
      { key: "finding:6:bindings-cut", label: "Finding: Bindings not read", value: "Part of the upload exceeded 64 KiB.", code: false },
      { key: "finding:7:edge-route", label: "Finding: Edge route overlap", value: "Replaces the live route on api.example.test/*.", code: false },
    ],
    agentText: [],
  };
  for (const k of Object.keys(targetIntent)) delete targetIntent[k];
  Object.assign(targetIntent, cfIntent);
  model.gate = "cloudflare";
  model.grant = null;
  model.signed.change = jcs(cfIntent);
  model.view = [
    {
      title: "Deploy Worker",
      items: [
        { label: "Action", ref: "/actions/0/action", style: "code" },
        { label: "Mode", ref: "/actions/0/mode", style: "code" },
        { label: "Account", ref: "/actions/0/account", style: "code" },
        { label: "Worker", ref: "/actions/0/resource", style: "code" },
      ],
    },
    {
      title: "What scro found",
      items: cfIntent.facts.map((f, i) => ({ label: f.label, ref: `/facts/${i}/value`, style: "plain" })),
    },
  ];
  model.context = [
    { label: "Upload cut", text: "Part of this upload was too large for scro to read. The code may reach more than is listed.", tone: "warning" },
    { label: "Finding: Edge route overlap", text: "Replaces the live route on api.example.test/*.", tone: "danger" },
    { label: "Secrets", text: 'The code can read 2 secrets: "STRIPE_KEY", "SESSION_SECRET"', tone: "warning" },
    { label: "Hyperdrive & AI", text: 'The code can use 2 elevated bindings: "DB_POOL" (Hyperdrive), "AI" (AI)', tone: "warning" },
    { label: "Stores", text: 'The code can reach 4 stores: "SESSION_KV" (KV), "CALL_ROOM" (Durable Object), "CALLS_R2" (R2), "DB" (D1)', tone: "info" },
  ];
}

const APPROVALS = {
  apr_once000000000000: { vector: "approval-once", patch: true },
  apr_source0000000000: { vector: "approval-text-sources", patch: false },
  apr_longpayload00000: { vector: "approval-text-sources", patch: false, present: longPayloadApproval },
  apr_policydoc0000000: { vector: "aws-approval-policy-document", patch: false },
  apr_upload0000000000: { vector: "aws-approval-media", patch: false },
  apr_bedrockllm000000: { vector: "aws-approval-policy-document", patch: false, present: bedrockLlmApproval },
  apr_crossacct0000000: { vector: "aws-approval-media", patch: false, present: crossAccountApproval },
  apr_longnotes0000000: { vector: "aws-approval-media", patch: false, present: longNotesApproval },
  apr_routepost0000000: { vector: "route-approval-post", patch: false },
  apr_routedelete00000: { vector: "route-approval-delete", patch: false },
  apr_changed000000000: { vector: "approval-once", patch: true, request: ADVISORY_REQUEST, context: CHANGED },
  apr_unchosen00000000: { vector: "approval-grant", patch: true },
  apr_grant00000000000: { vector: "approval-grant", patch: true, chosen: { width: "exact", minutes: 60 } },
  apr_chosen0000000000: { vector: "approval-grant-merge-any-pr", patch: true, context: [...cases["approval-grant-merge-any-pr"].model.context, REPLACES, STAYS_DENIED] },
  apr_oldergate0000000: { vector: "approval-grant-merge-any-pr", patch: true, context: [], present: changesWorkflow },
  apr_durations0000000: { vector: "approval-grant-policy-durations", patch: true },
  apr_severalverbs0000: { vector: "approval-grant", patch: true, chosen: { width: "exact", minutes: 60 }, present: severalVerbs },
  apr_unworded00000000: { vector: "approval-grant", patch: true, chosen: { width: "exact", minutes: 60 }, present: unworded },
  apr_asksinname000000: { vector: "approval-grant", patch: true, chosen: { width: "exact", minutes: 60 }, present: asksInName },
  apr_included00000000: { vector: "approval-grant-merge-any-pr", patch: true, context: [], present: sensitiveIncluded },
  apr_mismatch00000000: { vector: "approval-grant", patch: "request_id" },
  apr_gone000000000000: { vector: "approval-once", patch: false },
  apr_invalid000000000: { vector: "pointer-outside", patch: false },
  // An approval group (C487): merges of PR 12 and PR 13 into main of octo/hello by one agent.
  apr_groupa0000000000: { vector: "approval-once", patch: true },
  apr_groupb0000000000: { vector: "approval-once", patch: true, pr: 13, head: "1207abc071230000000000000000000000000000" },
  apr_groupc0000000000: { vector: "approval-once", patch: true, pr: 13, head: "1207abc071230000000000000000000000000000", base: "release/1.0" },
  apr_commenta00000000: commentEdit(211),
  apr_commentb00000000: commentEdit(222),
  apr_commentc00000000: commentEdit(233),
  apr_autoreturn000000: commentEdit(234),
  apr_automerge0000000: {
    vector: "approval-grant-merge-any-pr", patch: true, context: [], present: autoMerge,
    request: { method: "POST", url: "https://api.github.com/graphql", sentUrl: "https://api.github.com/graphql" },
    chosen: { width: "anyCommit", minutes: 60 },
  },
  apr_asksinlist000000: autoMergeLabeled((label) => named(label, '"fix. Still asks: x"')),
  apr_asksafter0000000: autoMergeLabeled((label) => `${label} on "fix. Still asks: x"`),
  apr_askscutoff000000: autoMergeLabeled((label) => `${named(label, `"fix. Still asks: ${"x".repeat(200)}"`).slice(0, 199)}…`),
  apr_pgretry000000000: { vector: "approval-once", patch: false, present: pgRetryApproval },
  apr_cfdeploy00000000: { vector: "approval-once", patch: false, present: cloudflareDeployApproval },
};
const DRAFTS = {
  firstAAAAAAAAAAAAAAAAA: { vector: "policy-first" },
  resignAAAAAAAAAAAAAAAA: { vector: "policy-resign" },
  nextAAAAAAAAAAAAAAAAAA: { vector: "policy-proposal", sign: true },
  loosenAAAAAAAAAAAAAAAA: { vector: "policy-normal", sign: true },
  badbaseAAAAAAAAAAAAAAA: { vector: "policy-normal", sign: true, badBase: true },
  cfProposalAAAAAAAAAAAA: { vector: "policy-proposal", sign: true, present: cloudflareProposal },
  stopAskingAAAAAAAAAAAA: { vector: "policy-stop-asking", sign: true },
  firstAccountAAAAAAAAAA: { vector: "policy-aws-first-account", sign: true },
};

function approvalModel(id) {
  const a = APPROVALS[id];
  if (!a) return null;
  const model = structuredClone(cases[a.vector].model);
  if (a.context) model.context = a.context;
  if (a.chosen) model.grant.chosen = a.chosen;
  if (a.present && !a.patch) {
    const intent = JSON.parse(model.signed.change);
    if (a.request) Object.assign(intent.request, a.request);
    a.present(model, intent);
    model.signed.change = jcs(intent);
  }
  if (a.patch) {
    const intent = JSON.parse(model.signed.change);
    if (a.request) Object.assign(intent.request, a.request);
    a.present?.(model, intent);
    if (a.pr) {
      intent.actions[0].targets.pr = a.pr;
      intent.actions[0].targets.headSha = a.head;
      if (a.base) intent.actions[0].targets.base = a.base;
      for (const fact of intent.facts) {
        fact.key = fact.key.replace("#12:", `#${a.pr}:`);
        fact.label = fact.label.replace("PR #12", `PR #${a.pr}`);
        if (fact.key.endsWith(":head")) fact.value = a.head;
        if (a.base && fact.key.endsWith(":base")) fact.value = a.base;
        if (fact.key.endsWith(":sensitive-paths")) fact.value = ".github/workflows/release.yml";
      }
      for (const k of ["sentUrl", "url"]) intent.request[k] = intent.request[k].replace("/pulls/12/", `/pulls/${a.pr}/`);
      model.signed.change = jcs(intent);
    }
    const live = lastCall(intent.request.method, intent.request.sentUrl);
    if (!live) return { error: "no authorize call for this approval yet" };
    model.request_id = live.call.request_id;
    if (a.patch === true) {
      const bodyKey = crypto.createHmac("sha256", SECRET).update("cram/v1/body-key").digest();
      intent.request.bodyHmac = crypto.createHmac("sha256", bodyKey).update(live.call.body_sha256).digest("hex");
      model.signed.change = jcs(intent);
    }
  }
  return model;
}

function begin(name, body) {
  if (name === "approval.begin") {
    const model = approvalModel(body.approval_id);
    // As the gate does: a page that does not say it reads grant.durations gets none.
    if (model?.grant && !(body.client_capabilities ?? []).includes("grant_durations_v1")) delete model.grant.durations;
    if (model?.grant?.group && !(body.client_capabilities ?? []).includes("grant_group_v1")) model.grant = null;
    return model;
  }
  if (name === "policy.begin") {
    const d = DRAFTS[body.draft_id];
    if (!d) return null;
    const model = structuredClone(cases[d.vector].model);
    d.present?.(model);
    if (d.sign) model.base.assertion = baseAssertion(d.badBase ? "" : model.base.change);
    return model;
  }
  if (name === "unfreeze.begin") {
    const m = structuredClone(cases[markupNext ? "markup-is-text" : "branch-unfreeze"].model);
    markupNext = false;
    const c = JSON.parse(m.signed.change);
    return body.pr_repo === c.prRepo && body.pr === c.pr && body.frozen_at === c.frozenAt ? m : null;
  }
  if (name === "bundle_template.begin") {
    return body.proposal_id === "bdp_BBBBBBBBBBBBBBBBBBBBBB" ? structuredClone(cases["bundle-template-v1"].model) : null;
  }
  if (name === "bundle_remove.begin") {
    return body.removal_id === "bdr_CCCCCCCCCCCCCCCCCCCCCC" ? structuredClone(cases["bundle-remove"].model) : null;
  }
  if (name === "bundle_activate.begin") {
    return body.activation_id === "bda_AAAAAAAAAAAAAAAAAAAAAA" ? structuredClone(cases["bundle-activate"].model) : null;
  }
  if (name === "audit_export.begin") {
    if (body.export_id !== "exp_ydDX3uXs8_oBCA8WHSQrMg") return null;
    const model = structuredClone(cases["audit-export"].model);
    if (body.scope) {
      const ch = JSON.parse(model.signed.change);
      Object.assign(ch, body.scope);
      model.signed.change = jcs(ch);
    }
    return {
      model,
      export_meta: {
        id: "exp_ydDX3uXs8_oBCA8WHSQrMg",
        known_agents: ["laptop-claude"],
        display_hint: "claude-code / mobile-regression",
        reason: "Inspect recent actions for mobile layout regression check.",
      },
    };
  }
  if (name === "signin.begin") return body.nonce === "signinAAAAAAAAAAAAAAAA" ? structuredClone(cases.signin.model) : null;
  return undefined;
}

let passkeys = null;
// approvalGroupChallenge is SHA-256 of an approval group's change (vault-relay.md §3, C487).
const approvalGroupChallenge = (members) => sha256(jcs({ approvals: members.map((m) => ({ digest: b64u(d50(m.model.signed.change, null, m.model.signed.nonce)), id: m.approval_id })), kind: "approval.group" }));

async function verify(model, grant, assertion, members = null) {
  const r = assertion.response;
  const clientData = JSON.parse(Buffer.from(r.clientDataJSON, "base64url"));
  const authData = Buffer.from(r.authenticatorData, "base64url");
  const want = members ? approvalGroupChallenge(members) : model.ceremony === "approval" ? d50(model.signed.change, grant, model.signed.nonce) : sha256(model.signed.change);
  passkeys = (await (await fetch(`${FETCH}/v1/passkeys`, { headers: { Authorization: `Bearer ${SECRET}` } })).json()).passkeys;
  const key = passkeys.find((p) => p.credential_id === assertion.rawId);
  const checks = {
    shape: assertion.id === assertion.rawId && assertion.type === "public-key" && JSON.stringify(assertion.clientExtensionResults) === "{}",
    type: clientData.type === "webauthn.get",
    challenge: clientData.challenge === b64u(want),
    origin: clientData.origin === VAULT_ORIGIN,
    rpIdHash: authData.subarray(0, 32).equals(sha256(RP_ID)),
    up: (authData[32] & 0x01) === 0x01,
    uv: (authData[32] & 0x04) === 0x04,
    listed: Boolean(key),
  };
  checks.signature = Boolean(key) && crypto.verify("sha256", Buffer.concat([authData, sha256(Buffer.from(r.clientDataJSON, "base64url"))]),
    { key: Buffer.from(key.public_key, "base64url"), format: "der", type: "spki", dsaEncoding: "der" }, Buffer.from(r.signature, "base64url"));
  return { ok: Object.values(checks).every(Boolean), checks, challenge: b64u(want) };
}

async function finish(name, body) {
  const c = ceremonies.get(body.ceremony_id);
  if (!c || c.finish !== name) return [410, { error: "ceremony_gone", message: "this ceremony is unknown or used; start again" }];
  ceremonies.delete(body.ceremony_id);
  if (passkeysUnavailableNext) {
    passkeysUnavailableNext = false;
    log({ event: "finish", name, vector: c.vector, ok: false, passkeys_unavailable: true });
    return [503, { error: "passkeys_unavailable", message: "The gate process cannot read the passkey list from the proxy process." }];
  }
  if (changedNext) {
    changedNext = false;
    log({ event: "finish", name, vector: c.vector, ok: false, intent_changed: true });
    return [409, { error: "intent_changed", message: "The request changed since this page opened it. Nothing was approved. Open the approval again." }];
  }
  const grant = name === "approval.finish" ? body.grant : null;
  const v = await verify(c.model, grant, body.assertion, c.members ?? null);
  log({ event: "finish", name, vector: c.vector, grant, confirm_loosening: body.confirm_loosening, ...v });
  if (!v.ok) return [403, { error: "assertion_refused", message: "the assertion fails a check" }];
  if (name === "approval.finish") {
    const live = calls.find((e) => e.call.request_id === c.model.request_id);
    if (live) live.release(grant === null ? "approved once in the browser check" : "approved with a grant in the browser check");
    const suppress = suppressAutoReturnNext;
    suppressAutoReturnNext = false;
    return [200, skipApprovalDone ? (suppress ? { ok: true, skip_approval_done: true } : { ok: true, auto_return: true, skip_approval_done: true }) : { ok: true }];
  }
  if (name === "approvals.finish") {
    for (const m of c.members) calls.find((e) => e.call.request_id === m.model.request_id)?.release("approved once with its group in the browser check");
    const suppress = suppressAutoReturnNext;
    suppressAutoReturnNext = false;
    return [200, skipApprovalDone ? (suppress ? { ok: true, skip_approval_done: true } : { ok: true, auto_return: true, skip_approval_done: true }) : { ok: true }];
  }
  if (name === "policy.finish") {
    const s = c.model.summary;
    if ((s.loosens || s.too_large || c.model.base === null) && body.confirm_loosening !== true) return [409, { error: "loosening_unconfirmed", message: "this version needs the loosening confirm" }];
    return [200, { ok: true, version: c.model.base === null ? 1 : c.model.base.version + 1 }];
  }
  if (name === "bundle_remove.finish") {
    const { templateName, templateVersion } = JSON.parse(c.model.signed.change);
    return [200, { ok: true, name: templateName, version: templateVersion, ended: 1 }];
  }
  if (name === "signin.finish") {
    const code = newID();
    log({ event: "code", code });
    return [200, { code }];
  }
  return [200, { ok: true }];
}

function json(res, status, v) {
  res.writeHead(status, { "Content-Type": "application/json", "Set-Cookie": "gate=leak" });
  res.end(JSON.stringify(v));
}

http.createServer((req, res) => {
  let body = "";
  req.on("data", (d) => (body += d));
  req.on("end", async () => {
    if (req.url === "/fake/markup") {
      markupNext = true;
      return json(res, 200, {});
    }
    if (req.url === "/fake/passkeys-unavailable") {
      passkeysUnavailableNext = true;
      return json(res, 200, {});
    }
    if (req.url === "/fake/changed") {
      changedNext = true;
      return json(res, 200, {});
    }
    if (req.url === "/fake/suppress-auto-return") {
      suppressAutoReturnNext = true;
      return json(res, 200, {});
    }
    if (req.url === "/fake/cloudflare-policy") {
      const next = body ? JSON.parse(body) : {};
      cloudflarePolicyState = {
        allows: Boolean(next.allows),
        policy_version: typeof next.policy_version === "number" ? next.policy_version : null,
      };
      return json(res, 200, cloudflarePolicyState);
    }
    if (req.headers.authorization !== `Bearer ${SECRET}`) return json(res, 401, { error: "unauthorized", message: "bad bearer" });
    if (req.url === "/v1/authorize") return authorize(req, res, body);
    if (req.method === "GET" && req.url.startsWith("/v1/internal/cloudflare/store-choice")) {
      const u = new URL(req.url, "http://127.0.0.1");
      const account = u.searchParams.get("account") || "";
      if (!/^[0-9a-f]{32}$/.test(account)) return json(res, 400, { error: "bad_request" });
      return json(res, 200, { account, allows: cloudflarePolicyState.allows, policy_version: cloudflarePolicyState.policy_version });
    }
    const m = /^\/v1\/vault\/([a-z._]+)$/.exec(req.url);
    if (!m) return json(res, 404, { error: "not_found", message: "no such route" });
    const name = m[1];
    if (req.headers["x-scro-vault-origin"] !== VAULT_ORIGIN) return json(res, 400, { error: "bad_request", message: "X-Scro-Vault-Origin" });
    log({ event: "relay", name, headers: Object.keys(req.headers).sort() });
    let parsed;
    try {
      parsed = JSON.parse(body);
    } catch {
      return json(res, 400, { error: "bad_request", message: "not JSON" });
    }
    if (name === "settings.skip_approval_done") {
      if (typeof parsed.skip_approval_done !== "boolean") return json(res, 400, { error: "bad_request", message: "skip_approval_done must be boolean" });
      skipApprovalDone = parsed.skip_approval_done;
      log({ event: "skip_approval_done", value: skipApprovalDone });
      return json(res, 200, { ok: true, skip_approval_done: skipApprovalDone });
    }
    if (name.endsWith(".finish")) {
      const [status, out] = await finish(name, parsed);
      return json(res, status, out);
    }
    if (name === "approvals.begin") {
      const members = parsed.approval_ids.map((id) => ({ approval_id: id, model: approvalModel(id) }));
      if (members.some((m) => !m.model)) return json(res, 404, { error: "not_found", message: "One of these approvals does not exist." });
      if (members.some((m) => m.model.error)) return json(res, 409, { error: "not_pending", message: "This approval is no longer pending" });
      for (const m of members) m.model.grant = null;
      const id = newID();
      ceremonies.set(id, { finish: "approvals.finish", members, vector: name });
      log({ event: "begin", name, ceremony_id: id, request_ids: members.map((m) => m.model.request_id) });
      return json(res, 200, { ceremony_id: id, members });
    }
    const model = begin(name, parsed);
    if (model === undefined || model === null) return json(res, 404, { error: "not_found", message: "the object id names nothing" });
    if (model.error) return json(res, 409, { error: "not_pending", message: model.error });
    const id = newID();
    if (name === "audit_export.begin") {
      ceremonies.set(id, { finish: "audit_export.finish", model: model.model, vector: name });
      log({ event: "begin", name, ceremony_id: id });
      return json(res, 200, { ceremony_id: id, model: model.model, export_meta: model.export_meta });
    }
    ceremonies.set(id, { finish: name.replace(".begin", ".finish"), model, vector: name });
    log({ event: "begin", name, ceremony_id: id, request_id: model.request_id });
    json(res, 200, { ceremony_id: id, model });
  });
}).listen(62787, "127.0.0.1");

// ---- Caddy ----
https.createServer({ cert: readFileSync(`${tlsDir}/tls.crt`), key: readFileSync(`${tlsDir}/tls.key`) }, (req, res) => {
  const headers = { ...req.headers, "x-forwarded-for": [req.headers["x-forwarded-for"], req.socket.remoteAddress].filter(Boolean).join(", ") };
  const up = http.request({ ...VAULT, method: req.method, path: req.url, headers }, (r) => {
    res.writeHead(r.statusCode, r.headers);
    r.pipe(res);
  });
  up.on("error", () => { res.writeHead(502); res.end(); });
  req.pipe(up);
}).listen(62443, "127.0.0.1");

// ---- Fake upstreams for pre-store key checks ----
https.createServer({ cert: readFileSync(`${tlsDir}/tls.crt`), key: readFileSync(`${tlsDir}/tls.key`) }, (req, res) => {
  const host = (req.headers.host || "").split(":")[0];
  const auth = req.headers.authorization || "";
  const bearerToken = auth.startsWith("Bearer ") ? auth.slice("Bearer ".length) : "";
  const fixtureToken = bearerToken || (typeof req.headers["xi-api-key"] === "string" ? req.headers["xi-api-key"] : "");
  const fixtureScenario = fixtureToken ? providerFixturesByToken.get(fixtureToken) : undefined;
  if (fixtureScenario) {
    const key = `${req.method} https://${host}${req.url}`;
    const rec = fixtureScenario.responses[key];
    if (rec) {
      res.writeHead(rec.status, { "Content-Type": rec.content_type || "application/json" });
      return res.end(rec.body);
    }
    return json(res, 404, { error: "unrecorded_fixture_route", key });
  }
  if (host === "api.github.com" && req.url === "/user") {
    return json(res, 200, { login: "octocat" });
  }
  if (host === "api.cloudflare.com") {
    if (req.url.startsWith("/client/v4/accounts?per_page=")) {
      return json(res, 200, { success: true, result: [{ id: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4", name: "Acme" }] });
    }
    if (req.url === "/client/v4/accounts/a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4/tokens/verify") {
      return json(res, 200, { success: true, result: { status: "active" } });
    }
    if (req.url.startsWith("/client/v4/accounts/a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4/ai/models/search")) {
      if (auth === "Bearer cf_browser_check_no_ai_key_00000") {
        return json(res, 403, { success: false, errors: [{ code: 10000, message: "Authentication error" }] });
      }
      return json(res, 200, { success: true, result: [] });
    }
    return json(res, 200, { success: true, result: [] });
  }
  if (auth === "Bearer sk-or-v1-browser-check-refused-key") {
    return json(res, 401, { error: { message: "No auth credentials found", code: 401 } });
  }
  if (host === "openrouter.ai" || host === "api.deepseek.com" || host === "api.openai.com" || host === "api.anthropic.com") {
    return json(res, 200, { data: [] });
  }
  if (host === "sts.amazonaws.com") {
    res.writeHead(200, { "Content-Type": "text/xml" });
    return res.end("<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>");
  }
  json(res, 404, { error: "not_found" });
}).listen(62444, "127.0.0.1");

console.log("fakes ready");
