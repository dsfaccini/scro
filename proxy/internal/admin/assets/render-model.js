// The gate ceremonies the vault page runs through the relay
// (docs/vault-relay.md): the render model's validator (§5.4) and rows (§5.5),
// the grant the page builds, the digest it signs, the hand-offs it reads, and
// its checks against what the proxy process holds (docs/seam.md §5). Shared by
// the vault page and internal/admin/render-model.test.mjs, so it uses only Web
// Crypto and no DOM.
import { globMatches } from "./dotenv.js";
import { b64u, canonicalize, fromB64u, placeText, queryAdded as addedQuery, RETURN_PATH, sha256 } from "./vault.js";

const utf8 = new TextEncoder();
const utf8Size = (s) => utf8.encode(s).length;

export const BOUNDS = {
  model: 262144,
  change: {
    approval: 196608,
    "policy.version": 65536,
    "branch.unfreeze": 4096,
    "ui.session": 4096,
    "notice.recover": 4096,
    "audit.export": 8192,
    "bundle.template": 65536,
    "bundle.activate": 65536,
    "bundle.remove": 4096,
  },
  grantScope: 4096,
  baseChange: 65536,
  assertion: 16384,
  title: 80,
  label: 200,
  text: 500,
  ref: 1024,
  leafString: 65536,
  depth: 32,
  sections: 16,
  items: 1024,
  context: 32,
  loosening: 200,
  choices: 8,
  choiceItems: 64,
  durations: 8,
  durationMinutes: 1440,
};

export const CEREMONIES = ["approval", "policy.version", "branch.unfreeze", "ui.session", "notice.recover", "audit.export", "bundle.template", "bundle.activate", "bundle.remove"];
const AUDIT_EXPORT_ID = /^exp_[A-Za-z0-9_-]{22}$/;
const AUDIT_EXPORT_KINDS = new Set(["decisions", "approvals", "grants", "blocks", "policy"]);
const BUNDLE_NAME = /^[a-z0-9][a-z0-9_-]{0,47}$/;
const BUNDLE_PROPOSAL_ID = /^bdp_[A-Za-z0-9_-]{22}$/;
const BUNDLE_ACTIVATION_ID = /^bda_[A-Za-z0-9_-]{22}$/;
const BUNDLE_REMOVAL_ID = /^bdr_[A-Za-z0-9_-]{22}$/;
const BUNDLE_REMOVAL_REASON = /^[^\s\p{Cc}](?:[^\p{Cc}\u2028\u2029]*[^\s\p{Cc}])?$/u;
const BUNDLE_AGENT_ID = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const MAX_BUNDLE_MEMBERS = 12;
const MAX_BUNDLE_ALLOWED_AGENTS = 32;
const MAX_BUNDLE_DESCRIPTION = 200;
const MAX_BUNDLE_REASON = 200;
const MAX_BUNDLE_LOOPHOLE = 512;
const MAX_BUNDLE_REPLACES = 15;
const STYLES = ["plain", "code", "agent", "time", "document"];
const TONES = ["info", "warning", "danger"];
// The page's own boxes; a gate title may not pass for one.
export const ALSO_SIGNED = "Also signed";
export const FROM_THE_GATE = "From the gate, not signed";
const RESERVED = [ALSO_SIGNED.toLowerCase(), FROM_THE_GATE.toLowerCase()];
const MAX_TIME = 8640000000000000;
const NONCE_32 = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
export const ID_16 = /^[A-Za-z0-9_-]{21}[AQgw]$/;
const GATE_ID = /^[a-z][a-z0-9]{0,31}$/;

// Invalid is a model the page refuses; reason is one of §5.4's names.
export class Invalid extends Error {
  constructor(reason, message) {
    super(message);
    this.reason = reason;
  }
}

function fail(reason, message) {
  throw new Invalid(reason, message);
}

const isArray = Array.isArray;
const isObject = (v) => typeof v === "object" && v !== null && !isArray(v);
const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

// isLeaf: null, a boolean, a number, a string, [] or {}.
const isLeaf = (v) => !(isArray(v) || isObject(v)) || (isArray(v) ? v.length === 0 : Object.keys(v).length === 0);

const escapeToken = (t) => t.replaceAll("~", "~0").replaceAll("/", "~1");

// leaves lists every leaf of v with its pointer, in document order: object
// members in RFC 8785 key order, array elements by index.
export function leaves(v, at = "") {
  if (isLeaf(v)) return [{ ref: at, value: v }];
  if (isArray(v)) return v.flatMap((x, i) => leaves(x, `${at}/${i}`));
  return Object.keys(v).sort().flatMap((k) => leaves(v[k], `${at}/${escapeToken(k)}`));
}

// resolve follows an RFC 6901 pointer; undefined when it is malformed or names nothing.
export function resolve(doc, ref) {
  if (typeof ref !== "string" || !ref.startsWith("/")) return undefined;
  let node = doc;
  for (const raw of ref.slice(1).split("/")) {
    if (/~(?![01])/.test(raw)) return undefined;
    const token = raw.replaceAll("~1", "/").replaceAll("~0", "~");
    if (isArray(node)) {
      if (!/^(0|[1-9][0-9]*)$/.test(token) || Number(token) >= node.length) return undefined;
      node = node[Number(token)];
    } else if (isObject(node)) {
      if (!has(node, token)) return undefined;
      node = node[token];
    } else {
      return undefined;
    }
  }
  return node;
}

// reveal shows each format character, and each control character but tab and
// newline, as ⟨U+XXXX⟩ (intent-schema.ts revealInvisible).
export function reveal(s) {
  return String(s).replace(/\p{Cf}|(?![\t\n])\p{Cc}/gu, (c) => `⟨U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}⟩`);
}

// pretty is a document item's value: indented canonical JSON.
export function pretty(v, indent = "") {
  if (isLeaf(v)) return canonicalize(v);
  const inner = `${indent}  `;
  if (isArray(v)) return `[\n${v.map((x) => inner + pretty(x, inner)).join(",\n")}\n${indent}]`;
  const keys = Object.keys(v).sort();
  return `{\n${keys.map((k) => `${inner}${canonicalize(k)}: ${pretty(v[k], inner)}`).join(",\n")}\n${indent}}`;
}

// shown is the text of a row's value in its style (§5.5).
export function shown(v, style) {
  if (style === "time" && typeof v === "number") return new Date(v).toISOString();
  if (style === "document") return reveal(pretty(v));
  return reveal(typeof v === "string" ? v : canonicalize(v));
}

// rowsOf lists the rows of doc: each view item in order, then each leaf no
// item covers under "Also signed", labelled with its pointer.
export function rowsOf(doc, which, sections) {
  const rows = [];
  const covered = new Set();
  for (const section of sections) {
    for (const item of section.items) {
      const node = resolve(doc, item.ref);
      rows.push({ doc: which, section: section.title, label: item.label, ref: item.ref, style: item.style, value: shown(node, item.style) });
      for (const leaf of leaves(node, item.ref)) covered.add(leaf.ref);
    }
  }
  for (const leaf of leaves(doc)) {
    if (!covered.has(leaf.ref)) rows.push({ doc: which, section: ALSO_SIGNED, label: leaf.ref, ref: leaf.ref, style: "code", value: shown(leaf.value, "code") });
  }
  return rows;
}

// ---- the validator (§5.4) ----

function obj(v, where, keys) {
  if (!isObject(v)) fail("shape", `${where} is not an object`);
  for (const k of Object.keys(v)) if (!keys.includes(k)) fail("shape", `${where} has the unknown member ${k}`);
  for (const k of keys) if (!has(v, k)) fail("shape", `${where} lacks ${k}`);
  return v;
}

function str(v, where) {
  if (typeof v !== "string") fail("shape", `${where} is not a string`);
  return v;
}

function text(v, where, max) {
  const s = str(v, where);
  if (s.length < 1 || s.length > max) fail("bound", `${where} has ${s.length} characters, not 1 to ${max}`);
  return s;
}

function int(v, where, min) {
  if (typeof v !== "number" || !Number.isSafeInteger(v)) fail("shape", `${where} is not a safe integer`);
  if (v < min) fail("bound", `${where} is below ${min}`);
  return v;
}

function bool(v, where) {
  if (typeof v !== "boolean") fail("shape", `${where} is not a boolean`);
  return v;
}

function oneOf(v, where, values) {
  if (!values.includes(v)) fail("shape", `${where} is not one of ${values.join(", ")}`);
  return v;
}

function arr(v, where, min, max) {
  if (!isArray(v)) fail("shape", `${where} is not an array`);
  if (v.length < min || v.length > max) fail("bound", `${where} has ${v.length} elements, not ${min} to ${max}`);
  return v;
}

function wellFormed(v, where) {
  if (typeof v === "string" && !v.isWellFormed()) fail("shape", `${where} holds a lone surrogate`);
  if (isArray(v)) v.forEach((x, i) => wellFormed(x, `${where}/${i}`));
  if (isObject(v)) {
    for (const k of Object.keys(v)) {
      if (!k.isWellFormed()) fail("shape", `${where} has a member name with a lone surrogate`);
      wellFormed(v[k], `${where}/${k}`);
    }
  }
}

function notReserved(title, where) {
  if (RESERVED.includes(title.trim().toLowerCase())) fail("reserved", `${where} uses the page's own title`);
}

// signedDoc parses a signed text: RFC 8785, integers only, at most 32 deep,
// strings at most 65 536 long, within its size bound, an object.
export function signedDoc(t, where, maxBytes) {
  if (utf8Size(t) > maxBytes) fail("bound", `${where} is over ${maxBytes} bytes`);
  let doc;
  try {
    doc = JSON.parse(t);
  } catch {
    fail("canonical", `${where} is not JSON`);
  }
  let canonical;
  try {
    // canonicalize refuses numbers that are not safe integers and nesting
    // past 32, both of which the text may not hold.
    canonical = canonicalize(doc);
  } catch (err) {
    fail("canonical", `${where}: ${err.message}`);
  }
  if (canonical !== t) fail("canonical", `${where} is not canonical`);
  // RFC 8785 has no form for a lone surrogate, in a member name either.
  if (!keysOf(doc).every((k) => k.isWellFormed())) fail("canonical", `${where} has a member name with a lone surrogate`);
  for (const leaf of leaves(doc)) {
    if (typeof leaf.value === "string" && leaf.value.length > BOUNDS.leafString) fail("bound", `${where} holds a string over ${BOUNDS.leafString} characters`);
  }
  if (!isObject(doc)) fail("binding", `${where} is not an object`);
  return doc;
}

function keysOf(v) {
  if (isArray(v)) return v.flatMap(keysOf);
  if (isObject(v)) return Object.keys(v).flatMap((k) => [k, ...keysOf(v[k])]);
  return [];
}

function items(v, where, min, max) {
  return arr(v, where, min, max).map((raw, i) => {
    const o = obj(raw, `${where}/${i}`, ["ref", "label", "style"]);
    return {
      ref: text(o.ref, `${where}/${i}/ref`, BOUNDS.ref),
      label: text(o.label, `${where}/${i}/label`, BOUNDS.label),
      style: oneOf(o.style, `${where}/${i}/style`, STYLES),
    };
  });
}

function checkRefs(doc, list, where) {
  list.forEach((item, i) => {
    const node = resolve(doc, item.ref);
    if (node === undefined) fail("pointer", `${where}/${i}: ${item.ref} names nothing in the signed text`);
    if (item.style === "document") return;
    if (!isLeaf(node)) fail("pointer", `${where}/${i}: ${item.ref} is not a leaf`);
    if (item.style === "agent" && typeof node !== "string") fail("pointer", `${where}/${i}: an agent item names no string`);
    if (item.style === "time" && (typeof node !== "number" || node < 0 || node > MAX_TIME)) fail("pointer", `${where}/${i}: a time item names no time`);
  });
}

// namesGate checks that a policy.version change belongs to the model's gate:
// GitHub's change has no /gate (gate D75), every other gate's names its own.
// Each gate numbers its versions from 1, so without this one gate's version
// could pass as the base of another's.
function namesGate(change, gate, where) {
  if (gate === "github" ? has(change, "gate") : resolve(change, "/gate") !== gate) fail("binding", `${where} is not a change of the ${gate} gate`);
}

// groupOf returns the group scope of an instanceId: only canonical forwarder
// instance ids (fw:<tok>:g_<group>[/m_<member>]) are split on '/'; cloud-job
// jwt:... ids (which may contain '/' in repo subjects) are returned whole.
const FW_INSTANCE_RE = /^fw:[A-Za-z0-9_-]{11}:g_[A-Za-z0-9_-]{4,32}(?:\/m_[A-Za-z0-9_-]{1,32})?$/;
export function groupOf(instanceId) {
  if (typeof instanceId !== "string" || instanceId === "") return "";
  if (FW_INSTANCE_RE.test(instanceId)) {
    const slash = instanceId.indexOf("/");
    return slash === -1 ? instanceId : instanceId.slice(0, slash);
  }
  return instanceId;
}

// withLimit is a grant scope with a limit, the document a choice's items
// point into.
const withLimit = (scope, limit) => ({ ...scope, limit });

// validateModel checks a render model as §5.4 says and returns its parsed
// change, view sections and grant choices. It throws Invalid for anything
// else. skipSize leaves out the whole-model bound, for a test.
export function validateModel(raw, { skipSize = false } = {}) {
  if (!skipSize && utf8Size(JSON.stringify(raw)) > BOUNDS.model) fail("size", "the model is over 256 KiB");
  if (!isObject(raw)) fail("shape", "the model is not an object");
  if (raw.v !== 1) fail("version", "this vault page knows render model version 1 only");
  wellFormed(raw, "");
  const ceremony = oneOf(raw.ceremony, "/ceremony", CEREMONIES);
  const extra = {
    approval: ["request_id", "grant"],
    "policy.version": ["summary", "base"],
    "branch.unfreeze": [],
    "ui.session": [],
    "notice.recover": [],
    "audit.export": [],
    "bundle.template": ["summary", "base"],
    "bundle.activate": ["high_impact"],
    "bundle.remove": [],
  };
  const optionalKeys = {
    "bundle.activate": ["requires_escalation_confirm"],
  };
  const extraKeys = extra[ceremony];
  const optKeys = optionalKeys[ceremony] || [];
  if (!isObject(raw)) fail("shape", " is not an object");
  const baseKeys = ["v", "gate", "ceremony", "signed", "view", "context", ...extraKeys];
  for (const k of Object.keys(raw)) if (!baseKeys.includes(k) && !optKeys.includes(k)) fail("shape", ` has the unknown member ${k}`);
  for (const k of baseKeys) if (!has(raw, k)) fail("shape", ` lacks ${k}`);
  const m = raw;
  if (ceremony === "bundle.activate" && has(m, "requires_escalation_confirm")) {
    bool(m.requires_escalation_confirm, "/requires_escalation_confirm");
  }
  if (ceremony === "ui.session" || ceremony === "notice.recover" || ceremony === "audit.export" || ceremony === "bundle.template" || ceremony === "bundle.activate" || ceremony === "bundle.remove") {
    if (m.gate !== null) fail("shape", `/gate is not null for ${ceremony}`);
  } else if (!GATE_ID.test(str(m.gate, "/gate"))) fail("shape", "/gate is not a gate id");
  const signed = obj(m.signed, "/signed", ["change", "nonce"]);
  const nonce = str(signed.nonce, "/signed/nonce");
  if (!(ceremony === "approval" ? NONCE_32 : ID_16).test(nonce)) fail("shape", "/signed/nonce has the wrong form");
  const sections = arr(m.view, "/view", 1, BOUNDS.sections).map((s, i) => {
    const o = obj(s, `/view/${i}`, ["title", "items"]);
    const title = text(o.title, `/view/${i}/title`, BOUNDS.title);
    notReserved(title, `/view/${i}/title`);
    return { title, items: items(o.items, `/view/${i}/items`, 1, BOUNDS.items) };
  });
  if (sections.reduce((n, s) => n + s.items.length, 0) > BOUNDS.items) fail("bound", `the view has over ${BOUNDS.items} items`);
  arr(m.context, "/context", 0, BOUNDS.context).forEach((c, i) => {
    const o = obj(c, `/context/${i}`, ["label", "text", "tone"]);
    text(o.label, `/context/${i}/label`, BOUNDS.label);
    text(o.text, `/context/${i}/text`, BOUNDS.text);
    oneOf(o.tone, `/context/${i}/tone`, TONES);
  });
  const change = signedDoc(str(signed.change, "/signed/change"), "/signed/change", BOUNDS.change[ceremony]);
  const choices = [];

  if (ceremony === "approval") {
    if (!/^req_[A-Za-z0-9_-]{22}$/.test(str(m.request_id, "/request_id"))) fail("shape", "/request_id has the wrong form");
    if (resolve(change, "/version") !== 3) fail("binding", "the intent is not version 3");
    const agentId = resolve(change, "/agentId");
    if (typeof agentId !== "string") fail("binding", "the intent has no agentId");
    const instanceId = has(change, "instanceId") ? resolve(change, "/instanceId") : undefined;
    if (instanceId !== undefined && (typeof instanceId !== "string" || instanceId === "")) fail("binding", "the intent has an invalid instanceId");
    if (typeof resolve(change, "/request/sentUrl") !== "string") fail("binding", "the intent has no request.sentUrl");
    const actions = resolve(change, "/actions");
    if (!isArray(actions)) fail("binding", "the intent has no actions");
    if (m.grant !== null) {
      const grantKeys = ["action", "cap", "choices", "chosen", ...(has(m.grant, "group") ? ["group"] : []), ...(has(m.grant, "durations") ? ["durations"] : [])];
      const g = obj(m.grant, "/grant", grantKeys);
      let grantGroup = null;
      if (has(g, "group")) {
        const go = obj(g.group, "/grant/group", ["id", "label"]);
        const gid = text(go.id, "/grant/group/id", BOUNDS.label);
        const glabel = text(go.label, "/grant/group/label", BOUNDS.label);
        if (typeof instanceId !== "string" || gid !== groupOf(instanceId)) {
          fail("grant", "/grant/group/id does not match the intent's session or run");
        }
        grantGroup = { id: gid, label: glabel };
      }
      const action = text(g.action, "/grant/action", BOUNDS.label);
      const cap = obj(g.cap, "/grant/cap", ["minutes", "uses"]);
      int(cap.minutes, "/grant/cap/minutes", 1);
      int(cap.uses, "/grant/cap/uses", 1);
      if (has(g, "durations")) {
        let last = 0;
        arr(g.durations, "/grant/durations", 1, BOUNDS.durations).forEach((d, i) => {
          const minutes = int(d, `/grant/durations/${i}`, 1);
          if (minutes > BOUNDS.durationMinutes) fail("bound", `/grant/durations/${i} is over 24 h`);
          if (minutes <= last) fail("grant", "/grant/durations is not in ascending order, each once");
          last = minutes;
        });
      }
      const asked = actions.filter((a) => isObject(a) && a.mode === "ask");
      if (asked.length !== 1 || asked[0].action !== action) fail("grant", "/grant/action is not the intent's one ask action");
      const widthCaps = new Map();
      arr(g.choices, "/grant/choices", 1, BOUNDS.choices).forEach((c, i) => {
        const where = `/grant/choices/${i}`;
        const choiceKeys = ["width", "label", "tone", "scope", "view", ...(isObject(c) && has(c, "cap") ? ["cap"] : [])];
        const o = obj(c, where, choiceKeys);
        const width = str(o.width, `${where}/width`);
        if (!/^[A-Za-z][A-Za-z0-9]{0,31}$/.test(width)) fail("shape", `${where}/width is not a width key`);
        if (widthCaps.has(width)) fail("grant", `${where}/width repeats ${width}`);
        let perChoiceCap;
        if (has(o, "cap")) {
          const cc = obj(o.cap, `${where}/cap`, ["minutes", "uses"]);
          const cMin = int(cc.minutes, `${where}/cap/minutes`, 1);
          const cUses = int(cc.uses, `${where}/cap/uses`, 1);
          if (cMin > cap.minutes || cUses > cap.uses) fail("grant", `${where}/cap exceeds /grant/cap`);
          perChoiceCap = { minutes: cMin, uses: cUses };
        }
        widthCaps.set(width, perChoiceCap ?? { minutes: cap.minutes, uses: cap.uses });
        const label = text(o.label, `${where}/label`, BOUNDS.label);
        notReserved(label, `${where}/label`);
        const tone = oneOf(o.tone, `${where}/tone`, TONES);
        const scope = signedDoc(str(o.scope, `${where}/scope`), `${where}/scope`, BOUNDS.grantScope);
        if (has(scope, "limit")) fail("grant", `${where}/scope already has a limit`);
        if (scope.agentId !== agentId) fail("grant", `${where}/scope names another machine`);
        if (scope.action !== action) fail("grant", `${where}/scope names another action`);
        if (has(scope, "groupId")) {
          if (typeof scope.groupId !== "string" || typeof instanceId !== "string" || scope.groupId !== groupOf(instanceId)) {
            fail("grant", `${where}/scope names another session or group`);
          }
        }
        const view = items(o.view, `${where}/view`, 1, BOUNDS.choiceItems);
        checkRefs(withLimit(scope, { minutes: 1, uses: 1 }), view, `${where}/view`);
        choices.push({ width, label, tone, scope, view, ...(perChoiceCap ? { cap: perChoiceCap } : {}) });
      });
      // The person's pick on the approval page, which the page preselects (approval-options §6.9).
      if (g.chosen !== null) {
        const chosenKeys = [
          "width",
          "minutes",
          ...(isObject(g.chosen) && has(g.chosen, "uses") ? ["uses"] : []),
          ...(isObject(g.chosen) && has(g.chosen, "audience") ? ["audience"] : []),
        ];
        const o = obj(g.chosen, "/grant/chosen", chosenKeys);
        const chosenWidth = str(o.width, "/grant/chosen/width");
        const activeCap = widthCaps.get(chosenWidth);
        if (!activeCap) fail("grant", "/grant/chosen/width is not one of the choices");
        if (int(o.minutes, "/grant/chosen/minutes", 1) > activeCap.minutes) fail("grant", "/grant/chosen/minutes is over the cap");
        if (has(o, "uses") && int(o.uses, "/grant/chosen/uses", 1) > activeCap.uses) fail("grant", "/grant/chosen/uses is over the cap");
        if (has(o, "audience")) {
          const aud = oneOf(o.audience, "/grant/chosen/audience", ["group", "machine"]);
          if (aud === "group" && !grantGroup) fail("grant", "/grant/chosen/audience is group without /grant/group");
        }
      }
    }
  } else {
    if (resolve(change, "/kind") !== ceremony) fail("binding", `/kind is not ${ceremony}`);
    if (resolve(change, "/nonce") !== nonce) fail("binding", "/nonce differs from /signed/nonce");
    if (ceremony === "ui.session" && typeof resolve(change, "/origin") !== "string") fail("binding", "the ui.session change has no origin");
    if (ceremony === "notice.recover") {
      if (!ID_16.test(str(resolve(change, "/recovery_id"), "/recovery_id"))) fail("binding", "notice.recover recovery_id invalid");
      if (!ID_16.test(str(resolve(change, "/pairing_id"), "/pairing_id"))) fail("binding", "notice.recover pairing_id invalid");
      if (!ID_16.test(str(resolve(change, "/launch_generation"), "/launch_generation"))) fail("binding", "notice.recover launch_generation invalid");
      const succ = obj(resolve(change, "/successor"), "/successor", ["epoch", "key_id", "public_key"]);
      if (!/^[1-9][0-9]*$/.test(str(succ.epoch, "/successor/epoch"))) fail("binding", "notice.recover successor epoch invalid");
      if (!/^[A-Za-z0-9_-]{43}$/.test(str(succ.key_id, "/successor/key_id"))) fail("binding", "notice.recover successor key_id invalid");
      if (!/^[A-Za-z0-9_-]{130}$/.test(str(succ.public_key, "/successor/public_key"))) fail("binding", "notice.recover successor public_key invalid");
    }
    if (ceremony === "audit.export") {
      if (resolve(change, "/version") !== 1) fail("binding", "audit.export version must be 1");
      if (!AUDIT_EXPORT_ID.test(str(resolve(change, "/exportId"), "/exportId"))) fail("binding", "audit.export exportId invalid");
      if (str(resolve(change, "/requestingAgentId"), "/requestingAgentId").length === 0) fail("binding", "audit.export requestingAgentId invalid");
      const reqInst = resolve(change, "/requestingInstanceId");
      if (reqInst !== null && (typeof reqInst !== "string" || reqInst.length === 0)) fail("binding", "audit.export requestingInstanceId invalid");
      const agents = resolve(change, "/agents");
      if (agents !== "all" && (!isArray(agents) || agents.length === 0 || !agents.every((a) => typeof a === "string" && a.length > 0))) {
        fail("binding", "audit.export agents invalid");
      }
      const gates = resolve(change, "/gates");
      if (gates !== "all" && (!isArray(gates) || gates.length === 0 || !gates.every((g) => typeof g === "string" && g.length > 0))) {
        fail("binding", "audit.export gates invalid");
      }
      const kinds = resolve(change, "/kinds");
      if (!isArray(kinds) || kinds.length === 0 || !kinds.every((k) => typeof k === "string" && AUDIT_EXPORT_KINDS.has(k))) {
        fail("binding", "audit.export kinds invalid or excluded");
      }
      const since = resolve(change, "/since");
      if (since !== null && (typeof since !== "number" || !Number.isSafeInteger(since) || since < 0)) fail("binding", "audit.export since invalid");
      const until = resolve(change, "/until");
      if (typeof until !== "number" || !Number.isSafeInteger(until) || until < 0) fail("binding", "audit.export until invalid");
      if (typeof resolve(change, "/includeDenyReasons") !== "boolean") fail("binding", "audit.export includeDenyReasons must be boolean");
      const snap = resolve(change, "/snapshotAuditId");
      if (typeof snap !== "number" || !Number.isSafeInteger(snap) || snap < 0) fail("binding", "audit.export snapshotAuditId invalid");
    }
    if (ceremony === "bundle.template") {
      if (!BUNDLE_NAME.test(str(resolve(change, "/name"), "/name"))) fail("binding", "bundle.template name invalid");
      if (!Number.isSafeInteger(resolve(change, "/version")) || resolve(change, "/version") < 1) fail("binding", "bundle.template version invalid");
      if (!BUNDLE_PROPOSAL_ID.test(str(resolve(change, "/proposalId"), "/proposalId"))) fail("binding", "bundle.template proposalId invalid");
      const desc = resolve(change, "/description");
      if (desc !== null && (typeof desc !== "string" || desc.length === 0 || desc.length > MAX_BUNDLE_DESCRIPTION || RESERVED.includes(desc.trim().toLowerCase()))) {
        fail("binding", "bundle.template description invalid");
      }
      const agents = resolve(change, "/allowedAgents");
      if (!isArray(agents) || agents.length === 0 || agents.length > MAX_BUNDLE_ALLOWED_AGENTS) fail("binding", "bundle.template allowedAgents invalid");
      for (let i = 0; i < agents.length; i++) {
        if (typeof agents[i] !== "string" || !BUNDLE_AGENT_ID.test(agents[i]) || agents[i] === "all" || agents[i] === "any") {
          fail("binding", "bundle.template allowedAgents entry invalid");
        }
        if (i > 0 && agents[i] <= agents[i - 1]) fail("binding", "bundle.template allowedAgents must be sorted and unique");
      }
      const members = resolve(change, "/members");
      if (!isArray(members) || members.length === 0 || members.length > MAX_BUNDLE_MEMBERS) fail("binding", "bundle.template members invalid");
      let anyHi = false;
      for (let i = 0; i < members.length; i++) {
        const mem = members[i];
        if (!isObject(mem)) fail("binding", `bundle.template member ${i} must be an object`);
        if (mem.memberKey !== `m${i}`) fail("binding", `bundle.template member ${i} memberKey invalid`);
        if (typeof mem.gate !== "string" || !GATE_ID.test(mem.gate)) fail("binding", `bundle.template member ${i} gate invalid`);
        if (typeof mem.action !== "string" || mem.action.length === 0) fail("binding", `bundle.template member ${i} action invalid`);
        if (!isObject(mem.scope)) fail("binding", `bundle.template member ${i} scope must be an object`);
        if (!isObject(mem.defaultLimit) || !Number.isSafeInteger(mem.defaultLimit.minutes) || mem.defaultLimit.minutes < 1 || !Number.isSafeInteger(mem.defaultLimit.uses) || mem.defaultLimit.uses < 1) {
          fail("binding", `bundle.template member ${i} defaultLimit invalid`);
        }
        if (!isObject(mem.maxLimit) || !Number.isSafeInteger(mem.maxLimit.minutes) || mem.maxLimit.minutes < 1 || !Number.isSafeInteger(mem.maxLimit.uses) || mem.maxLimit.uses < 1) {
          fail("binding", `bundle.template member ${i} maxLimit invalid`);
        }
        if (mem.defaultLimit.minutes > mem.maxLimit.minutes || mem.defaultLimit.uses > mem.maxLimit.uses) {
          fail("binding", `bundle.template member ${i} defaultLimit exceeds maxLimit`);
        }
        if (typeof mem.highImpact !== "boolean") fail("binding", `bundle.template member ${i} highImpact must be boolean`);
        if (mem.highImpact) anyHi = true;
        if (has(mem, "loophole")) {
          if (!isObject(mem.loophole)) fail("binding", `bundle.template member ${i} loophole must be an object`);
          const lk = Object.keys(mem.loophole);
          if (lk.some((k) => k !== "risk" && k !== "narrower")) fail("binding", `bundle.template member ${i} loophole has unknown key`);
          if (typeof mem.loophole.risk !== "string" || mem.loophole.risk.length === 0 || mem.loophole.risk.length > MAX_BUNDLE_LOOPHOLE) {
            fail("binding", `bundle.template member ${i} loophole.risk invalid`);
          }
          if (has(mem.loophole, "narrower") && (typeof mem.loophole.narrower !== "string" || mem.loophole.narrower.length === 0 || mem.loophole.narrower.length > MAX_BUNDLE_LOOPHOLE)) {
            fail("binding", `bundle.template member ${i} loophole.narrower invalid`);
          }
        }
      }
      if (typeof resolve(change, "/highImpact") !== "boolean" || resolve(change, "/highImpact") !== anyHi) {
        fail("binding", "bundle.template highImpact mismatch");
      }
      if (has(change, "replacesApprovalIds")) checkReplacesApprovalIds(change.replacesApprovalIds, "bundle.template");
      if (!isObject(m.summary)) fail("shape", "/summary is not an object");
      const summaryReq = ["loosens", "high_impact", "added_count", "removed_count", "changed_count"];
      const summaryOpt = ["requires_escalation_confirm"];
      for (const k of Object.keys(m.summary)) {
        if (!summaryReq.includes(k) && !summaryOpt.includes(k)) fail("shape", `/summary has the unknown member ${k}`);
      }
      for (const k of summaryReq) if (!has(m.summary, k)) fail("shape", `/summary lacks ${k}`);
      const s = m.summary;
      bool(s.loosens, "/summary/loosens");
      bool(s.high_impact, "/summary/high_impact");
      int(s.added_count, "/summary/added_count", 0);
      int(s.removed_count, "/summary/removed_count", 0);
      int(s.changed_count, "/summary/changed_count", 0);
      if (has(s, "requires_escalation_confirm")) bool(s.requires_escalation_confirm, "/summary/requires_escalation_confirm");
      if (s.high_impact !== anyHi) fail("binding", "bundle.template summary.high_impact mismatch");
    }
    if (ceremony === "bundle.remove") {
      if (resolve(change, "/version") !== 1) fail("binding", "bundle.remove version must be 1");
      if (!BUNDLE_REMOVAL_ID.test(str(resolve(change, "/removalId"), "/removalId"))) fail("binding", "bundle.remove removalId invalid");
      if (!BUNDLE_NAME.test(str(resolve(change, "/templateName"), "/templateName"))) fail("binding", "bundle.remove templateName invalid");
      if (!Number.isSafeInteger(resolve(change, "/templateVersion")) || resolve(change, "/templateVersion") < 1) fail("binding", "bundle.remove templateVersion invalid");
      if (!/^[0-9a-f]{64}$/.test(str(resolve(change, "/templateDigest"), "/templateDigest"))) fail("binding", "bundle.remove templateDigest invalid");
      if (!BUNDLE_AGENT_ID.test(str(resolve(change, "/agentId"), "/agentId"))) fail("binding", "bundle.remove agentId invalid");
      const reason = str(resolve(change, "/reason"), "/reason");
      if ([...reason].length > MAX_BUNDLE_REASON || !BUNDLE_REMOVAL_REASON.test(reason)) fail("binding", "bundle.remove reason invalid");
    }
    if (ceremony === "bundle.activate") {
      if (resolve(change, "/version") !== 1) fail("binding", "bundle.activate version must be 1");
      if (!BUNDLE_ACTIVATION_ID.test(str(resolve(change, "/activationId"), "/activationId"))) fail("binding", "bundle.activate activationId invalid");
      if (!BUNDLE_NAME.test(str(resolve(change, "/templateName"), "/templateName"))) fail("binding", "bundle.activate templateName invalid");
      if (!Number.isSafeInteger(resolve(change, "/templateVersion")) || resolve(change, "/templateVersion") < 1) fail("binding", "bundle.activate templateVersion invalid");
      if (!/^[0-9a-f]{64}$/.test(str(resolve(change, "/templateDigest"), "/templateDigest"))) fail("binding", "bundle.activate templateDigest invalid");
      if (!BUNDLE_AGENT_ID.test(str(resolve(change, "/agentId"), "/agentId"))) fail("binding", "bundle.activate agentId invalid");
      const gid = resolve(change, "/groupId");
      if (gid !== null && (typeof gid !== "string" || gid.length === 0 || gid.length > BOUNDS.label)) fail("binding", "bundle.activate groupId invalid");
      const desc = resolve(change, "/description");
      if (desc !== null && (typeof desc !== "string" || desc.length === 0 || desc.length > MAX_BUNDLE_DESCRIPTION || RESERVED.includes(desc.trim().toLowerCase()))) {
        fail("binding", "bundle.activate description invalid");
      }
      const members = resolve(change, "/members");
      if (!isArray(members) || members.length === 0 || members.length > MAX_BUNDLE_MEMBERS) fail("binding", "bundle.activate members invalid");
      let anyHi = false;
      for (let i = 0; i < members.length; i++) {
        const mem = members[i];
        if (!isObject(mem)) fail("binding", `bundle.activate member ${i} must be an object`);
        if (mem.memberKey !== `m${i}`) fail("binding", `bundle.activate member ${i} memberKey invalid`);
        if (typeof mem.gate !== "string" || !GATE_ID.test(mem.gate)) fail("binding", `bundle.activate member ${i} gate invalid`);
        if (typeof mem.action !== "string" || mem.action.length === 0) fail("binding", `bundle.activate member ${i} action invalid`);
        if (mem.disposition !== "mint" && mem.disposition !== "already_allowed") fail("binding", `bundle.activate member ${i} disposition invalid`);
        if (mem.disposition === "mint" && !isObject(mem.scope)) fail("binding", `bundle.activate member ${i} scope must be an object`);
        if (mem.disposition === "already_allowed" && mem.scope !== null) fail("binding", `bundle.activate member ${i} scope must be null when already_allowed`);
        if (!isObject(mem.limit) || !Number.isSafeInteger(mem.limit.minutes) || mem.limit.minutes < 1 || !Number.isSafeInteger(mem.limit.uses) || mem.limit.uses < 1) {
          fail("binding", `bundle.activate member ${i} limit invalid`);
        }
        if (typeof mem.highImpact !== "boolean") fail("binding", `bundle.activate member ${i} highImpact must be boolean`);
        if (mem.highImpact) anyHi = true;
        if (has(mem, "loophole")) {
          if (!isObject(mem.loophole)) fail("binding", `bundle.activate member ${i} loophole must be an object`);
          const lk = Object.keys(mem.loophole);
          if (lk.some((k) => k !== "risk" && k !== "narrower")) fail("binding", `bundle.activate member ${i} loophole has unknown key`);
          if (typeof mem.loophole.risk !== "string" || mem.loophole.risk.length === 0 || mem.loophole.risk.length > MAX_BUNDLE_LOOPHOLE) {
            fail("binding", `bundle.activate member ${i} loophole.risk invalid`);
          }
          if (has(mem.loophole, "narrower") && (typeof mem.loophole.narrower !== "string" || mem.loophole.narrower.length === 0 || mem.loophole.narrower.length > MAX_BUNDLE_LOOPHOLE)) {
            fail("binding", `bundle.activate member ${i} loophole.narrower invalid`);
          }
        }
      }
      if (typeof resolve(change, "/highImpact") !== "boolean" || resolve(change, "/highImpact") !== anyHi || m.high_impact !== anyHi) {
        fail("binding", "bundle.activate highImpact mismatch");
      }
      if (has(change, "replacesApprovalIds")) checkReplacesApprovalIds(change.replacesApprovalIds, "bundle.activate");
    }
  }

  let base = null;
  if (ceremony === "policy.version") {
    if (!isObject(resolve(change, "/policy"))) fail("binding", "the change has no policy object");
    const s = obj(m.summary, "/summary", ["loosens", "too_large", "baseline", "loosening", "loosening_omitted", "tightening_count"]);
    bool(s.loosens, "/summary/loosens");
    bool(s.too_large, "/summary/too_large");
    oneOf(s.baseline, "/summary/baseline", ["in_force", "adopted_defaults"]);
    arr(s.loosening, "/summary/loosening", 0, BOUNDS.loosening).forEach((l, i) => text(l, `/summary/loosening/${i}`, BOUNDS.text));
    int(s.loosening_omitted, "/summary/loosening_omitted", 0);
    int(s.tightening_count, "/summary/tightening_count", 0);
    namesGate(change, m.gate, "/signed/change");
    const signedBase = resolve(change, "/base");
    if (m.base === null) {
      if (signedBase !== null) fail("binding", "/base is null but the change names a base");
    } else {
      const b = obj(m.base, "/base", ["version", "change", "assertion"]);
      const version = int(b.version, "/base/version", 1);
      if (signedBase !== version) fail("binding", "the change's base is not /base/version");
      const baseChange = signedDoc(str(b.change, "/base/change"), "/base/change", BOUNDS.baseChange);
      if (resolve(baseChange, "/kind") !== "policy.version") fail("binding", "/base/change is not a policy.version change");
      if (!isObject(resolve(baseChange, "/policy"))) fail("binding", "/base/change has no policy object");
      namesGate(baseChange, m.gate, "/base/change");
      const before = resolve(baseChange, "/base");
      if (!(before === null ? version === 1 : typeof before === "number" && before + 1 === version)) fail("binding", "/base/change does not make /base/version");
      if (b.assertion !== null) {
        if (!isObject(b.assertion)) fail("shape", "/base/assertion is not an object or null");
        if (utf8Size(JSON.stringify(b.assertion)) > BOUNDS.assertion) fail("bound", "/base/assertion is over 16 KiB");
      }
      base = { version, change: baseChange };
    }
  }

  if (ceremony === "bundle.template") {
    const signedBase = resolve(change, "/baseVersion");
    const ver = resolve(change, "/version");
    if (m.base === null) {
      if (signedBase !== null || ver !== 1) fail("binding", "bundle.template baseVersion mismatch");
    } else {
      const b = obj(m.base, "/base", ["version", "change", "assertion"]);
      const version = int(b.version, "/base/version", 1);
      if (signedBase !== version || ver !== version + 1) fail("binding", "bundle.template baseVersion mismatch");
      const baseChange = signedDoc(str(b.change, "/base/change"), "/base/change", BOUNDS.baseChange);
      if (resolve(baseChange, "/kind") !== "bundle.template") fail("binding", "/base/change is not a bundle.template change");
      if (resolve(baseChange, "/name") !== resolve(change, "/name") || resolve(baseChange, "/version") !== version) {
        fail("binding", "/base/change does not match bundle name or base version");
      }
      if (b.assertion !== null) {
        if (!isObject(b.assertion)) fail("shape", "/base/assertion is not an object or null");
        if (utf8Size(JSON.stringify(b.assertion)) > BOUNDS.assertion) fail("bound", "/base/assertion is over 16 KiB");
      }
      base = { version, change: baseChange };
    }
  }

  checkRefs(change, sections.flatMap((s) => s.items), "/view");
  return { ceremony, change, sections, choices, base };
}

// ---- the grant and the digest ----

// choiceCap returns the effective cap for a grant choice: its per-width cap
// when present, else the offer's cap.
export function choiceCap(model, choice) {
  return choice?.cap ?? model.grant.cap;
}

// grantText builds the grant the person picked: the choice's scope with
// limit {minutes, uses} (and optional groupId when audience is "group") added,
// as RFC 8785 text. Both are integers from 1 to the choice's effective cap.
/**
 * @param {unknown} model
 * @param {{ scope: Record<string, unknown>; cap?: { minutes: number; uses: number } }} choice
 * @param {{ minutes: number; uses: number }} limit
 * @param {"group" | "machine" | undefined} [audience]
 */
export function grantText(model, choice, limit, audience) {
  const cap = choiceCap(model, choice);
  for (const k of ["minutes", "uses"]) {
    const n = limit[k];
    if (!Number.isSafeInteger(n) || n < 1 || n > cap[k]) throw new RangeError(`${k} must be a whole number from 1 to ${cap[k]}`);
  }
  const base = audience === "group" && model.grant.group
    ? { ...choice.scope, groupId: model.grant.group.id }
    : choice.scope;
  return canonicalize(withLimit(base, { minutes: limit.minutes, uses: limit.uses }));
}

const u32be = (n) => new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

// digest is what the passkey signs: for an approval the gate D50 digest over
// the intent, the grant text (null to approve once) and the nonce
// (intent.ts challengeMessage); for every other ceremony SHA-256 of the change.
export async function digest(model, grant = null) {
  const change = utf8.encode(model.signed.change);
  if (model.ceremony !== "approval") return sha256(change);
  const nonce = fromB64u(model.signed.nonce);
  if (nonce.length !== 32) throw new TypeError("an approval nonce is 32 bytes");
  const g = utf8.encode(grant === null ? "null" : grant);
  return sha256(concat(u32be(change.length), change, u32be(g.length), g, nonce));
}

// ---- approval groups (vault-relay.md §3, C487) ----

// MAX_GROUP is the most approvals one group tap approves (core maxGroupSize).
export const MAX_GROUP = 10;
const APPROVAL_ID = /^apr_[A-Za-z0-9_-]{16}$/;

function checkReplacesApprovalIds(ids, label) {
  if (!isArray(ids) || ids.length === 0 || ids.length > MAX_BUNDLE_REPLACES) {
    fail("binding", `${label} replacesApprovalIds invalid`);
  }
  for (let i = 0; i < ids.length; i++) {
    if (typeof ids[i] !== "string" || !APPROVAL_ID.test(ids[i])) {
      fail("binding", `${label} replacesApprovalIds entry invalid`);
    }
    if (i > 0 && ids[i] <= ids[i - 1]) {
      fail("binding", `${label} replacesApprovalIds must be sorted and unique`);
    }
  }
}

// groupKey is the key two approvals share when one tap may approve both, as
// gate/packages/core/src/approval-group.ts approvalGroupKey builds it from a
// signed intent: its agent id, the one action it asks for and the one repo
// every action names; null otherwise.
export function groupKey(intent) {
  if (!isObject(intent) || typeof intent.agentId !== "string" || !isArray(intent.actions) || !intent.actions.length) return null;
  const asked = new Set();
  const repos = new Set();
  for (const a of intent.actions) {
    if (!isObject(a) || !has(a, "action") || !has(a, "mode") || !has(a, "targets")) return null;
    repos.add(isObject(a.targets) && has(a.targets, "repo") ? a.targets.repo : undefined);
    if (a.mode === "ask" && typeof a.action === "string") asked.add(a.action);
  }
  const [action] = asked;
  const [repo] = repos;
  if (asked.size !== 1 || repos.size !== 1 || typeof repo !== "string") return null;
  return JSON.stringify([intent.agentId, action, repo]);
}

// approvalGroupChallenge is what a group tap signs: SHA-256 of the approval group change, each
// member's approval id and D50 digest in order (testdata/approval_group.json).
export async function approvalGroupChallenge(members) {
  const change = canonicalize({ approvals: members.map((m) => ({ digest: b64u(m.digest), id: m.id })), kind: "approval.group" });
  return sha256(utf8.encode(change));
}

// approvalBatchChallenge is what a generalized same-agent burst batch tap signs:
// SHA-256 of the canonical approval.batch change, each member's approval id and D50 digest in order.
export async function approvalBatchChallenge(members) {
  const change = canonicalize({ approvals: members.map((m) => ({ digest: b64u(m.digest), id: m.id })), kind: "approval.batch" });
  return sha256(utf8.encode(change));
}

// Per-gate high-impact action sets matching Gate's policyPages.agentGuide.highImpact
// (gate/packages/core/src/*/actions.ts and policy-diff.ts). For gate "pg", every
// action is high-impact; for gate "route", DELETE is handled in isMemberHighImpact.
const HIGH_IMPACT_ACTIONS_BY_GATE = {
  aws: new Set([
    "bedrock.job_create", "bedrock.logging_write", "bedrock.spend_commit",
    "bucket.acl_write", "bucket.export_write", "bucket.lifecycle_write",
    "bucket.policy_write", "bucket.public_access_write",
    "ec2.data_read", "ec2.instance_write", "ec2.key_pair_mint",
    "ec2.key_pair_write", "ec2.network_write", "ec2.policy_write",
    "ec2.storage_write", "ec2.tag_write",
    "iam.account_write", "iam.credential_remove", "iam.credential_write",
    "iam.federation_remove", "iam.federation_write", "iam.pass_role",
    "iam.policy_create", "iam.policy_grant", "iam.policy_revoke",
    "iam.principal_write",
    "object.read", "parameter.read", "parameter.write", "s3.session",
    "secret.policy_write", "secret.read", "secret.write",
    "ssm.credential_mint", "ssm.data_read", "ssm.node_write",
    "ssm.policy_write", "ssm.run", "ssm.session", "ssm.snapshot_url",
    "sts.credential_mint", "write.other",
  ]),
  azure: new Set([
    "access.grant", "access.grant_broad", "code.run", "credential.read",
    "credential.rotate", "group.delete", "identity.use", "lock.delete",
    "network.expose", "secret.export", "secret.purge", "shell.open",
    "spend.commit", "subscription.cancel", "template.deploy", "vault.access_write",
  ]),
  cloudflare: new Set([
    "access.app_delete", "access.app_write", "access.grant", "billing.write",
    "credential.mint", "dns.record_delete", "dns.record_write",
    "dns.settings_write", "email.routing_write", "logs.export_write",
    "network.write", "pages.deploy", "r2.public_write", "secret.read",
    "security.write", "spend.commit", "store.destroy", "traffic.write",
    "tunnel.write", "user.write", "worker.deploy", "worker.route_write",
    "worker.settings_write", "zerotrust.write", "zone.code_write", "zone.write",
  ]),
  fly: new Set([
    "access.grant", "app.delete", "build.remote", "credential.mint",
    "machine.exec", "machine.write", "network.write", "postgres.restore",
    "secret.read", "spend.commit", "store.destroy", "user.write",
    "volume.delete", "wireguard.connect",
  ]),
  gcp: new Set([
    "bucket.policy_write", "iam.act_as", "iam.credential_read",
    "iam.credential_write", "iam.federation_write", "iam.policy_grant",
    "iam.principal_write", "object.write", "project.delete",
    "project.org_policy_write", "resource.policy_write",
    "storage.hmac_key_write", "vertex.job_create", "vertex.token_mint",
  ]),
  github: new Set([
    "access.invite", "access.remove", "advisory.collaborators",
    "advisory.publish", "bot.invoke", "codespace.access", "credential.remove",
    "credential.write", "deployment.create", "environment.approve",
    "git.push", "pr.auto_merge", "pr.merge", "release.delete",
    "release.publish", "repo.delete", "repo.make_public", "repo.transfer",
    "review.approve", "secret.write", "status.set", "tag.delete", "tag.push",
    "variable.write", "webhook.write", "workflow.approve", "workflow.dispatch",
    "workflow.manage", "workflow.rerun", "workflow.token_permissions",
  ]),
  googleworkspace: new Set([
    "calendar.clear", "calendar.destroy", "calendar.share", "drive.destroy",
    "event.invite", "file.convert", "file.delete", "file.share",
    "file.share_public", "file.token_mint", "file.transfer", "file.write",
    "mail.delegate_write", "mail.delete", "mail.forward_write", "mail.insert",
    "mail.read", "mail.send", "mail.sender_write", "mail.settings_write", "watch",
  ]),
  hetzner: new Set(["server.create", "server.delete", "server.rename"]),
  llm: new Set([
    "llm.file_write", "llm.job_create", "llm.other", "llm.token_mint", "llm.tool_invoke",
  ]),
  mcp: new Set(["mcp.resource_read", "mcp.tool_call"]),
  polar: new Set([
    "catalog.publish", "customer.delete", "customer_session.create",
    "dispute.accept", "order.charge", "organization.write", "payout.write",
    "refund.create", "subscription.change", "subscription.revoke",
    "token.mint", "webhook.write",
  ]),
  railway: new Set([
    "access.grant", "backup.delete", "billing.write", "cloud_agent.dispatch",
    "credential.mint", "dns.record_delete", "dns.record_write",
    "dns.settings_write", "edge.security_write", "email.routing_write",
    "environment.delete", "environment.write", "network.expose",
    "notification.write", "project.delete", "project.make_public",
    "project.transfer", "project.write", "sandbox.exec", "sandbox.write",
    "secret.read", "service.create", "service.deploy", "service.source_write",
    "shell.service", "store.destroy", "template.publish", "user.write",
    "variable.write", "workspace.policy_write",
  ]),
  slack: new Set([
    "app.write", "automation.write", "connect.write", "file.publish",
    "member.write", "message.delete", "message.edit", "message.post",
    "message.search", "share.write",
  ]),
  ssbroker: new Set([
    "broker.directory.publish", "broker.machine.enroll", "broker.machine.revoke",
  ]),
  ssh: new Set([
    "ssh.connect_unknown_host", "ssh.forward_auth",
  ]),
};

// isMemberHighImpact derives Proxy-verified high-impact status for a batch or
// group member. Gate can mark stricter (declaredHighImpact === true), never
// downgrade a Proxy-verified high-impact item.
export function isMemberHighImpact(model, intent, record, declaredHighImpact = false) {
  if (declaredHighImpact === true) return true;
  if (isObject(record) && record.body_truncated === true) return true;
  const req = isObject(intent) && isObject(intent.request) ? intent.request : null;
  if (req && req.bodyTruncated === true) return true;
  const gate = (isObject(record) && typeof record.gate === "string" ? record.gate : null) || (isObject(model) && typeof model.gate === "string" ? model.gate : null);
  const method = (isObject(record) && typeof record.method === "string" ? record.method : null) || (req && typeof req.method === "string" ? req.method : null);
  if (gate === "route" && method !== null && method.toUpperCase() === "DELETE") return true;
  if (gate === "pg") return true;
  if (isObject(model) && isArray(model.context) && model.context.some((entry) => isObject(entry) && entry.tone === "danger")) return true;
  const gateHighImpact = gate !== null && has(HIGH_IMPACT_ACTIONS_BY_GATE, gate) ? HIGH_IMPACT_ACTIONS_BY_GATE[gate] : null;
  if (isObject(intent) && isArray(intent.actions)) {
    for (const a of intent.actions) {
      if (!isObject(a)) continue;
      if (gateHighImpact && typeof a.action === "string" && gateHighImpact.has(a.action)) return true;
      if (isObject(a.targets) && (a.targets.forced === true || a.targets.sensitive === true)) return true;
    }
  }
  return false;
}

// verifyBatchSummary recomputes highImpact, heterogeneous, top-pinning order,
// and autoReturnAllowed on Vault Web strictly after Proxy records are fetched.
export function verifyBatchSummary(members, begunAutoReturnAllowed = true) {
  const verified = members.map((m) => ({
    ...m,
    highImpact: isMemberHighImpact(m.model, m.v && m.v.change, m.record, m.highImpact === true),
  }));
  let seenLow = false;
  for (const m of verified) {
    if (!m.highImpact) seenLow = true;
    else if (seenLow) {
      return {
        ok: false,
        reason: "A high-impact request appears after a lower-impact request, so this batch cannot be signed.",
      };
    }
  }
  const first = verified[0];
  const firstKey = first && first.v ? groupKey(first.v.change) : null;
  const firstGate = first && first.model ? first.model.gate : null;
  const heterogeneous = firstKey === null || !firstGate || verified.some((m) => m.model.gate !== firstGate || groupKey(m.v.change) !== firstKey);
  const hasHighImpact = verified.some((m) => m.highImpact);
  const autoReturnAllowed = begunAutoReturnAllowed !== false && !heterogeneous && !hasHighImpact;
  return { ok: true, members: verified, heterogeneous, hasHighImpact, autoReturnAllowed };
}

// ---- hand-offs (ui-merge.md §3) ----

const SAFE = (s) => /^[1-9][0-9]{0,15}$/.test(s) && Number.isSafeInteger(Number(s));

// The hand-offs whose fragment may end in &return=<return path>, the page
// that sent the person (ui-states R8); an approval goes back to the page
// after it, /approvals/<id>/next (C217), which no fragment can change.
const RETURNS = new Set(["policy", "unfreeze", "bundle-template", "bundle-activate", "bundle-remove"]);

// parseHandoff reads the URL fragment of a hand-off into the ceremony it
// starts and its begin body, or null when the fragment is not one. An
// unlock hand-off, #unlock=<return path>, starts no gate ceremony: the page
// unlocks the vault and goes back to the return path. A policy version or an
// unfreeze may name its return path in &return=; one that is not a return path
// makes the whole hand-off invalid.
export function parseHandoff(hash) {
  const m = /^#(approvals|approval|policy|unfreeze|notice-recovery|audit-export|bundle-template|bundle-activate|bundle-remove|signin|unlock)=(.*)$/s.exec(hash || "");
  if (!m) return null;
  const [, kind] = m;
  let value = m[2];
  let returnPath;
  let uses;
  const at = RETURNS.has(kind) ? value.indexOf("&return=") : -1;
  if (at !== -1) {
    returnPath = value.slice(at + "&return=".length);
    value = value.slice(0, at);
    if (!RETURN_PATH.test(returnPath)) return { kind, invalid: true };
  }
  if (kind === "approval") {
    const usesAt = value.indexOf("&uses=");
    if (usesAt !== -1) {
      const rawUses = value.slice(usesAt + "&uses=".length);
      value = value.slice(0, usesAt);
      if (!SAFE(rawUses)) return { kind, invalid: true };
      uses = Number(rawUses);
    }
  }
  const handoff = (ceremony, body) => ({
    kind,
    ceremony,
    begin: `${kind}.begin`,
    finish: `${kind}.finish`,
    body,
    ...(returnPath === undefined ? {} : { returnPath }),
    ...(uses === undefined ? {} : { uses }),
  });
  switch (kind) {
    case "unlock":
      return RETURN_PATH.test(value) ? { kind, ceremony: "vault.unlock", returnPath: value } : { kind, ceremony: "vault.unlock", invalid: true };
    case "approval":
      return APPROVAL_ID.test(value) ? handoff("approval", { approval_id: value }) : { kind, invalid: true };
    case "approvals": {
      const modeAt = value.indexOf("&mode=");
      let mode;
      if (modeAt !== -1) {
        const rawMode = value.slice(modeAt + "&mode=".length);
        value = value.slice(0, modeAt);
        if (rawMode !== "group" && rawMode !== "batch") return { kind, invalid: true };
        mode = rawMode;
      }
      const ids = value.split(",");
      const ok = ids.length >= 2 && ids.length <= MAX_GROUP && new Set(ids).size === ids.length && ids.every((id) => APPROVAL_ID.test(id));
      if (!ok) return { kind, invalid: true };
      const ceremony = mode === "batch" ? "approval.batch" : "approval.group";
      const body = mode === undefined ? { approval_ids: ids } : { approval_ids: ids, mode };
      return handoff(ceremony, body);
    }
    case "policy":
      return ID_16.test(value) ? handoff("policy.version", { draft_id: value }) : { kind, invalid: true };
    case "notice-recovery":
      return ID_16.test(value) ? handoff("notice.recover", { recovery_id: value }) : { kind, invalid: true };
    case "audit-export":
      return AUDIT_EXPORT_ID.test(value)
        ? { kind, ceremony: "audit.export", begin: "audit_export.begin", finish: "audit_export.finish", body: { export_id: value } }
        : { kind, invalid: true };
    case "bundle-template":
      return BUNDLE_PROPOSAL_ID.test(value)
        ? { kind, ceremony: "bundle.template", begin: "bundle_template.begin", finish: "bundle_template.finish", body: { proposal_id: value }, ...(returnPath === undefined ? {} : { returnPath }) }
        : { kind, invalid: true };
    case "bundle-activate":
      return BUNDLE_ACTIVATION_ID.test(value)
        ? { kind, ceremony: "bundle.activate", begin: "bundle_activate.begin", finish: "bundle_activate.finish", body: { activation_id: value }, ...(returnPath === undefined ? {} : { returnPath }) }
        : { kind, invalid: true };
    case "bundle-remove":
      return BUNDLE_REMOVAL_ID.test(value)
        ? { kind, ceremony: "bundle.remove", begin: "bundle_remove.begin", finish: "bundle_remove.finish", body: { removal_id: value }, ...(returnPath === undefined ? {} : { returnPath }) }
        : { kind, invalid: true };
    case "unfreeze": {
      const u = /^([a-z0-9_.-]+\/[a-z0-9_.-]+)\/([0-9]+)\/([0-9]+)$/.exec(value);
      if (!u || !SAFE(u[2]) || !SAFE(u[3])) return { kind, invalid: true };
      return handoff("branch.unfreeze", { pr_repo: u[1], pr: Number(u[2]), frozen_at: Number(u[3]) });
    }
    default:
      return ID_16.test(value) ? handoff("ui.session", { nonce: value }) : { kind, invalid: true };
  }
}

// handoffMismatch says why a valid model does not belong to its hand-off, or
// returns null: its ceremony must be the hand-off's, and the signed change
// must name the object the hand-off named where it carries it.
export function handoffMismatch(handoff, change, ceremony) {
  if (ceremony !== handoff.ceremony) return `the gate process answered a ${ceremony} ceremony for a ${handoff.kind} hand-off`;
  const b = handoff.body;
  if (ceremony === "branch.unfreeze" && (change.prRepo !== b.pr_repo || change.pr !== b.pr || change.frozenAt !== b.frozen_at)) {
    return "the signed change names another freeze than the hand-off";
  }
  if (ceremony === "notice.recover" && change.recovery_id !== b.recovery_id) {
    return "the signed change names another recovery than the hand-off";
  }
  if (ceremony === "audit.export" && change.exportId !== b.export_id) {
    return "the signed change names another audit export than the hand-off";
  }
  if (ceremony === "bundle.template" && change.proposalId !== b.proposal_id) {
    return "the signed change names another bundle template proposal than the hand-off";
  }
  if (ceremony === "bundle.activate" && change.activationId !== b.activation_id) {
    return "the signed change names another bundle activation than the hand-off";
  }
  if (ceremony === "bundle.remove" && change.removalId !== b.removal_id) {
    return "the signed change names another bundle removal than the hand-off";
  }
  return null;
}

// signinMismatch says why a ui.session change may not be signed, or returns
// null: its origin must be this proxy process's SCRO_PROXY_UI_ORIGIN, byte
// for byte (vault-relay.md §3, "UI sign-in").
export function signinMismatch(change, uiOrigin) {
  if (typeof uiOrigin !== "string" || uiOrigin === "") return "this proxy process has no SCRO_PROXY_UI_ORIGIN, so it cannot tell where the session would go";
  if (change.origin !== uiOrigin) return "the signed change names another origin than this proxy process's SCRO_PROXY_UI_ORIGIN";
  return null;
}

// returnHref is the address a hand-off goes back to: returnPath on
// uiOrigin, SCRO_PROXY_UI_ORIGIN, which the proxy process checked is an
// origin; null when it is unset, holds more than an origin, or returnPath is
// not a return path. The fragment never names the origin (ui-merge.md §3).
export function returnHref(uiOrigin, returnPath) {
  if (typeof uiOrigin !== "string" || !/^https?:\/\/[^/?#\\@\s]+$/.test(uiOrigin)) return null;
  return typeof returnPath === "string" && RETURN_PATH.test(returnPath) ? uiOrigin + returnPath : null;
}

// ---- relay answers (§1) ----

const exactly = (v, keys) => isObject(v) && Object.keys(v).length === keys.length && keys.every((k) => has(v, k));

// beginAnswer checks a begin answer: {ceremony_id, model} or, for audit_export.begin, {ceremony_id, model, export_meta}.
export function beginAnswer(data) {
  const plain = exactly(data, ["ceremony_id", "model"]);
  const withMeta = exactly(data, ["ceremony_id", "model", "export_meta"]) && isObject(data.export_meta);
  if ((!plain && !withMeta) || typeof data.ceremony_id !== "string" || !ID_16.test(data.ceremony_id)) {
    throw new Invalid("shape", "the begin answer is not {ceremony_id, model}");
  }
  return data;
}

// groupBeginAnswer checks an approvals.begin answer:
// - Legacy approval.group: exactly {ceremony_id, members}, each member
//   {approval_id, model} in the hand-off's exact order.
// - Generalized approval.batch: {ceremony_id, batch_kind: "approval.batch",
//   heterogeneous, has_high_impact, auto_return_allowed, members} where each
//   member is {approval_id, gate, high_impact, model} and the returned
//   approval_id set is an exact permutation of ids (no missing, added, or
//   duplicate ids). When mode === "group", batch answers are refused.
// The page validates each model itself.
export function groupBeginAnswer(data, ids, mode = undefined) {
  if (!isObject(data) || typeof data.ceremony_id !== "string" || !ID_16.test(data.ceremony_id) || !isArray(data.members) || data.members.length !== ids.length) {
    throw new Invalid("shape", "the begin answer is not a valid approvals.begin response");
  }
  const isBatch = has(data, "batch_kind");
  if (isBatch) {
    if (mode === "group") {
      throw new Invalid("shape", "the gate process answered approval.batch for an explicit group hand-off");
    }
    const ok = exactly(data, ["ceremony_id", "batch_kind", "heterogeneous", "has_high_impact", "auto_return_allowed", "members"])
      && data.batch_kind === "approval.batch"
      && typeof data.heterogeneous === "boolean"
      && typeof data.has_high_impact === "boolean"
      && typeof data.auto_return_allowed === "boolean";
    if (!ok) throw new Invalid("shape", "the approval.batch begin answer has the wrong members");
    const expected = new Set(ids);
    const seen = new Set();
    for (const m of data.members) {
      if (
        !exactly(m, ["approval_id", "gate", "high_impact", "model"])
        || typeof m.approval_id !== "string"
        || !expected.has(m.approval_id)
        || seen.has(m.approval_id)
        || typeof m.gate !== "string"
        || !GATE_ID.test(m.gate)
        || typeof m.high_impact !== "boolean"
      ) {
        throw new Invalid("shape", "the approval.batch begin answer members do not match the requested set");
      }
      seen.add(m.approval_id);
    }
    if (seen.size !== expected.size) {
      throw new Invalid("shape", "the approval.batch begin answer members do not match the requested set");
    }
    return data;
  }
  if (mode === "batch") {
    throw new Invalid("shape", "the gate process did not answer approval.batch for a batch hand-off");
  }
  const ok = exactly(data, ["ceremony_id", "members"])
    && data.members.every((m, i) => exactly(m, ["approval_id", "model"]) && m.approval_id === ids[i]);
  if (!ok) throw new Invalid("shape", "the begin answer is not {ceremony_id, members} with one member for each approval, in order");
  return data;
}

// finishAnswer checks a finish answer for the hand-off kind and returns it.
export function finishAnswer(kind, data) {
  const ok = kind === "signin"
    ? exactly(data, ["code"]) && typeof data.code === "string" && ID_16.test(data.code)
    : kind === "policy"
      ? exactly(data, ["ok", "version"]) && data.ok === true && Number.isSafeInteger(data.version) && data.version >= 1
      : kind === "audit-export"
        ? exactly(data, ["ok", "export_id"]) && data.ok === true && typeof data.export_id === "string" && AUDIT_EXPORT_ID.test(data.export_id)
        : kind === "bundle-template"
          ? exactly(data, ["ok", "name", "version", "template_digest"]) && data.ok === true && typeof data.name === "string" && Number.isSafeInteger(data.version) && data.version >= 1 && /^[0-9a-f]{64}$/.test(data.template_digest)
          : kind === "bundle-activate"
            ? exactly(data, ["ok", "activation_id", "grant_ids", "already_allowed_count"]) && data.ok === true && BUNDLE_ACTIVATION_ID.test(data.activation_id) && isArray(data.grant_ids) && Number.isSafeInteger(data.already_allowed_count)
            : kind === "bundle-remove"
              ? exactly(data, ["ok", "name", "version", "ended"]) && data.ok === true && typeof data.name === "string" && BUNDLE_NAME.test(data.name) && Number.isSafeInteger(data.version) && data.version >= 1 && Number.isSafeInteger(data.ended) && data.ended >= 0
              : kind === "approval" || kind === "approvals"
          ? isObject(data)
            && data.ok === true
            && Object.keys(data).every((k) => k === "ok" || k === "auto_return" || k === "skip_approval_done")
            && (!has(data, "auto_return") || data.auto_return === true)
            && (!has(data, "skip_approval_done") || typeof data.skip_approval_done === "boolean")
          : exactly(data, ["ok"]) && data.ok === true;
  if (!ok) throw new Invalid("shape", "the finish answer has the wrong members");
  return data;
}

// refusalMessage is the message of a gate or relay refusal {error, message},
// or null when the body is not one.
export function refusalMessage(data) {
  if (!exactly(data, ["error", "message"]) || typeof data.error !== "string" || typeof data.message !== "string") return null;
  return data.message.slice(0, 500);
}

// ---- checks against what the proxy process holds ----

// recordChecks compares an approval's signed intent with the proxy process's
// request record (vault-relay.md §3): each check {what, ok, signed, held}.
// The body is checked by its body HMAC (docs/formats.md, "Body HMAC"): an
// intent that names it by request.bodySha256 alone, from before C86, refuses.
// The AWS signing is checked when either side has one: an intent's
// request.signing must equal the record's signing, all three members
// (docs/design/aws-proxy.md §12).
export function recordChecks(model, intent, record) {
  const r = isObject(record) ? record : {};
  const ids = isArray(r.credential_ids) ? r.credential_ids : [];
  const req = isObject(intent.request) ? intent.request : {};
  const credential = isObject(intent.credential) ? intent.credential.id : undefined;
  const same = (what, signed, held) => ({ what, ok: typeof signed === typeof held && signed === held, signed, held });
  const checks = [
    same("Machine name", intent.agentId, r.agent_id),
    same("Gate", model.gate, r.gate),
    same("Method", req.method, r.method),
    same("URL, byte for byte", req.sentUrl, r.url),
    same("Body HMAC", req.bodyHmac, r.body_hmac),
    same("Body cut short", req.bodyTruncated, r.body_truncated),
    { what: "Credential among the request's candidates", ok: typeof credential === "string" && ids.includes(credential), signed: credential, held: ids.join(", ") },
  ];
  const signedInstance = has(intent, "instanceId") ? intent.instanceId : null;
  const heldInstance = typeof r.instance_id === "string" && r.instance_id !== "" ? r.instance_id : null;
  if (signedInstance !== null || heldInstance !== null) {
    checks.push(same("Session / run instance", signedInstance, heldInstance));
  }
  const signedSigning = req.signing ?? null;
  const heldSigning = r.signing ?? null;
  if (signedSigning !== null || heldSigning !== null) {
    checks.push({ what: "AWS service, region and service model", ok: sameSigning(signedSigning, heldSigning), signed: signedSigning, held: heldSigning });
  }
  return checks;
}

// sameSigning: both are {service, region, service_model}, three strings, equal.
function sameSigning(a, b) {
  const keys = ["region", "service", "service_model"];
  const shaped = (s) => isObject(s) && Object.keys(s).sort().join() === keys.join() && keys.every((k) => typeof s[k] === "string");
  return shaped(a) && shaped(b) && keys.every((k) => a[k] === b[k]);
}

// normalizeAddress is one textual form per address, as the gate's
// client-address.ts: lower case, IPv4-mapped unmapped, no zone.
export const normalizeAddress = (a) => a.trim().toLowerCase().replace(/%.*$/, "").replace(/^::ffff:(?=[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$)/, "");

// singleHostAddress: an address one machine has, not a whole home network.
export function singleHostAddress(a) {
  const v4 = /^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/.exec(a);
  if (!v4) return a.includes(":");
  const [x, y] = [Number(v4[1]), Number(v4[2])];
  return x === 127 || x === 10 || (x === 172 && y >= 16 && y <= 31) || (x === 192 && y === 168) || (x === 169 && y === 254);
}

// addressMatch compares the approver's address with the agent's: "no" when
// they differ or either is unknown, "host" for the same address one machine
// has, "network" for the same public IPv4 address a home network shares.
export function addressMatch(agentAddr, viewerAddr) {
  if (typeof agentAddr !== "string" || typeof viewerAddr !== "string") return "no";
  const agent = normalizeAddress(agentAddr);
  if (agent !== normalizeAddress(viewerAddr)) return "no";
  return singleHostAddress(agent) ? "host" : "network";
}

// desktopClass: a desktop or laptop browser, not a phone or tablet (gate
// lib/device.ts). A hint for the same-address warning only.
export const desktopClass = (userAgent, maxTouchPoints) =>
  !/Mobi|Android|iPhone|iPad|iPod/i.test(userAgent) && !(/Macintosh/.test(userAgent) && maxTouchPoints > 1);

// ---- policy versions (vault-page-rendering.md §5) ----

// looseningConfirm reports whether a policy version needs the loosening
// confirm: the gate says it loosens or is too large to compare, or the base
// is null (C17) or does not verify.
export const looseningConfirm = (model, baseVerified) =>
  model.summary.loosens || model.summary.too_large || model.base === null || !baseVerified;

// policyEdits compares the base's policy with the new one, member by member:
// arrays as multisets of canonical elements, so each rule added or removed
// is one line; other members before and after. Unchanged members count.
export function policyEdits(before, after) {
  const lines = [];
  let unchanged = 0;
  const b = isObject(before) ? before : {};
  const a = isObject(after) ? after : {};
  for (const key of [...new Set([...Object.keys(b), ...Object.keys(a)])].sort()) {
    const x = b[key];
    const y = a[key];
    if (isArray(x) && isArray(y)) {
      const left = x.map((e) => canonicalize(e));
      const added = [];
      for (const e of y.map((v) => canonicalize(v))) {
        const i = left.indexOf(e);
        if (i >= 0) left.splice(i, 1);
        else added.push(e);
      }
      for (const e of added) lines.push({ key, kind: "added", text: e });
      for (const e of left) lines.push({ key, kind: "removed", text: e });
      if (!added.length && !left.length) unchanged += 1;
      continue;
    }
    const cx = has(b, key) ? canonicalize(x) : null;
    const cy = has(a, key) ? canonicalize(y) : null;
    if (cx === cy) unchanged += 1;
    else lines.push({ key, kind: "changed", before: cx, after: cy });
  }
  return { lines, unchanged };
}

const FORWARDER_CA_SHA_RE = /^[0-9a-f]{64}$/;
const FORWARDER_AGENT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

// verifiedForwarderCaSha returns fetchedSha only when it is a valid
// 64-character lowercase hex SHA-256 and matches the fresh, authenticated
// active CA fingerprint reported by /v1/status.
export function verifiedForwarderCaSha(fetchedSha, activeStatusSha) {
  if (typeof fetchedSha !== "string" || !FORWARDER_CA_SHA_RE.test(fetchedSha)) return null;
  if (typeof activeStatusSha !== "string" || !FORWARDER_CA_SHA_RE.test(activeStatusSha)) return null;
  return fetchedSha === activeStatusSha ? fetchedSha : null;
}

// forwarderRefreshCommand builds the admin command that re-pins a token
// forwarder to a validated 64-character lowercase hex proxy CA SHA-256.
// Returns null if caSha is unavailable/invalid or if a supplied agentId fails
// validation, so the UI withholds any unsafe or unverified copyable command.
export function forwarderRefreshCommand(caSha, agentId = null) {
  if (typeof caSha !== "string" || !FORWARDER_CA_SHA_RE.test(caSha)) return null;
  if (agentId === null || agentId === undefined || agentId === "") {
    return `sudo scro setup forwarder --user NAME --refresh-ca ${caSha}`;
  }
  if (typeof agentId !== "string" || !FORWARDER_AGENT_ID_RE.test(agentId)) return null;
  return `sudo scro setup forwarder --user NAME --refresh-ca ${caSha} --agent ${agentId}`;
}

// ---- rules proposal diff and warnings (scro key rules propose) ----

const AUTH_PATH_SEGMENTS = new Set([
  "auth", "oauth", "oauth2", "token", "tokens", "secret", "secrets",
  "key", "keys", "apikey", "apikeys", "credential", "credentials",
  "password", "passwd", "session", "sessions", "login", "signin",
  "sso", "saml", "oidc", "jwt", "cookie", "cookies", "grant", "grants",
  "permission", "permissions", "role", "roles", "iam", "jwks",
  "cert", "certs", "certificate", "certificates", "ssh", "gpg", "pgp",
  "signing", "impersonate", "sudo", "admin", "trust", "trusted",
]);

// AUTH_PATH_NAMES are common names of auth-bearing routes in several words,
// which a glob such as "api-*" takes.
const AUTH_PATH_NAMES = [
  "api-key", "api-keys", "api-token", "api-tokens", "access-key", "access-keys", "access-token", "access-tokens",
  "auth-token", "auth-tokens", "client-secret", "client-secrets", "deploy-key", "deploy-keys", "refresh-token",
  "refresh-tokens", "service-token", "service-tokens", "signing-key", "signing-keys", "ssh-key", "ssh-keys",
];

// isAuthBearingPath reports whether rule path names an auth-bearing word,
// holds a glob that takes one, such as "tok*", joins one with "*", such as
// "oauth*token" or "tokens*create", or takes one of AUTH_PATH_NAMES, such as
// "api-*". A whole "*" does not count.
export function isAuthBearingPath(path) {
  if (typeof path !== "string") return false;
  const lower = path.toLowerCase();
  const authWords = [...AUTH_PATH_SEGMENTS];
  const takes = (glob, words) => glob.includes("*") && /[^*]/.test(glob) && words.some((word) => globMatches(glob, word));
  return lower.split(/[/._:-]+/).filter(Boolean).some((p) =>
    AUTH_PATH_SEGMENTS.has(p) || takes(p, authWords) || (p.includes("*") && p.split("*").some((sub) => AUTH_PATH_SEGMENTS.has(sub))))
    || lower.split("/").some((seg) => takes(seg.replace(/[._:]/g, "-"), AUTH_PATH_NAMES));
}

function canonicalRuleHost(host) {
  const h = String(host || "").trim().toLowerCase();
  return h.includes(":") ? h : `${h}:443`;
}

function displayRuleHost(host) {
  const h = String(host || "").trim().toLowerCase();
  return h.endsWith(":443") ? h.slice(0, -4) : h;
}

function ruleSetKey(r) {
  const methods = [...(r.methods || [])].map((m) => String(m).toUpperCase()).sort();
  return canonicalize({ host: canonicalRuleHost(r.host), methods, path: r.path });
}

function injectSetKey(i) {
  return canonicalize({ host: canonicalRuleHost(i.host), scheme: String(i.scheme || "").toLowerCase(), name: i.name || "", place: i.place || [] });
}

function formatRuleBrief(r) {
  return `${(r.methods || []).join(" ")} ${displayRuleHost(r.host)}${r.path}`;
}

function formatInjectBrief(i) {
  if (i.place) return `${displayRuleHost(i.host)} ${i.place.map(placeText).join("; ")}`;
  return [displayRuleHost(i.host), i.scheme, i.name].filter(Boolean).join(" ");
}

function sameTimestampInstant(a, b) {
  const ta = Date.parse(a);
  const tb = Date.parse(b);
  if (Number.isFinite(ta) && Number.isFinite(tb)) return ta === tb;
  return a === b;
}

// analyzeRulesProposal computes the canonical set diff between a stored
// credential and a proposed credential.set_rules payload, plus warnings when
// hosts widen, auth-bearing paths change, broad wildcards are added,
// injections change, or the credential changed since the proposal opened.
export function analyzeRulesProposal(stored, proposed, { replace = false, baseUpdatedAt = null } = {}) {
  const minus = (a, b, keyFn) => {
    const keep = new Set((b || []).map(keyFn));
    return (a || []).filter((x) => !keep.has(keyFn(x)));
  };
  const storedAllow = stored?.allow || [];
  const storedAsk = stored?.ask || [];
  const storedDeny = stored?.deny || [];
  const storedInject = stored?.inject || [];
  const nextAllow = proposed?.allow || [];
  const nextAsk = proposed?.ask || [];
  const nextDeny = proposed?.deny || [];
  const nextInject = proposed?.inject || [];

  const hadHosts = new Set([...storedAllow, ...storedAsk].map((r) => canonicalRuleHost(r.host)));
  const hostsAdded = [];
  const seenAdded = new Set();
  for (const r of [...nextAllow, ...nextAsk]) {
    const canon = canonicalRuleHost(r.host);
    if (!hadHosts.has(canon) && !seenAdded.has(canon)) {
      seenAdded.add(canon);
      hostsAdded.push(displayRuleHost(r.host));
    }
  }

  const allowAdded = minus(nextAllow, storedAllow, ruleSetKey);
  const allowRemoved = minus(storedAllow, nextAllow, ruleSetKey);
  const askAdded = minus(nextAsk, storedAsk, ruleSetKey);
  const askRemoved = minus(storedAsk, nextAsk, ruleSetKey);
  const denyAdded = minus(nextDeny, storedDeny, ruleSetKey);
  const denyRemoved = minus(storedDeny, nextDeny, ruleSetKey);
  const injectAdded = minus(nextInject, storedInject, injectSetKey);
  const injectRemoved = minus(storedInject, nextInject, injectSetKey);

  const warnings = [];
  if (baseUpdatedAt && stored?.updated_at && !sameTimestampInstant(baseUpdatedAt, stored.updated_at)) {
    warnings.push({
      kind: "stale_base",
      tone: "warn",
      text: "This credential's rules changed after the request was opened. Review every field before saving.",
    });
  }
  if (hostsAdded.length > 0) {
    warnings.push({
      kind: "host_widening",
      tone: "danger",
      text: `Widens this credential to new host${hostsAdded.length === 1 ? "" : "s"}: ${hostsAdded.join(", ")}. Requests to ${hostsAdded.length === 1 ? "this host" : "these hosts"} will carry its secret.`,
    });
  }
  const authWidening = [...allowAdded, ...denyRemoved, ...askRemoved].filter((r) => isAuthBearingPath(r.path));
  if (authWidening.length > 0) {
    warnings.push({
      kind: "auth_path",
      tone: "danger",
      text: `Touches auth-bearing path${authWidening.length === 1 ? "" : "s"}: ${authWidening.map(formatRuleBrief).join(", ")}. Allowing these routes can mint tokens, read secrets, or change access.`,
    });
  }
  const broadAllow = allowAdded.filter((r) => r.path === "/**" || (r.methods || []).includes("*"));
  if (broadAllow.length > 0) {
    warnings.push({
      kind: "broad_scope",
      tone: "warn",
      text: `Broadens scope with wildcard method or root path: ${broadAllow.map(formatRuleBrief).join(", ")}.`,
    });
  }
  if (injectAdded.length > 0 || injectRemoved.length > 0) {
    const desc = injectAdded.length > 0
      ? injectAdded.map(formatInjectBrief).join(", ")
      : `removes ${injectRemoved.map(formatInjectBrief).join(", ")}`;
    warnings.push({
      kind: "inject_change",
      tone: "warn",
      text: `Changes how the secret is sent: ${desc}.`,
    });
  }

  const queryAdded = addedQuery({ inject: storedInject, fields: stored.fields }, nextInject, stored.fields, canonicalRuleHost);
  if (queryAdded.length > 0) {
    warnings.push({
      kind: "query_placement",
      tone: "danger",
      text: `Sends a field in the URL: ${queryAdded.map((q) => `${q.name} on ${displayRuleHost(q.host)}`).join(", ")}. The service's logs may keep it.`,
    });
  }

  const changed = [allowAdded, allowRemoved, askAdded, askRemoved, denyAdded, denyRemoved, injectAdded, injectRemoved]
    .some((x) => x.length > 0);
  const widens = hostsAdded.length > 0 || allowAdded.length > 0 || askRemoved.length > 0 || denyRemoved.length > 0 || queryAdded.length > 0;

  return {
    replace: Boolean(replace),
    hostsAdded,
    allowAdded,
    allowRemoved,
    askAdded,
    askRemoved,
    denyAdded,
    denyRemoved,
    injectAdded,
    injectRemoved,
    warnings,
    changed,
    widens,
  };
}
