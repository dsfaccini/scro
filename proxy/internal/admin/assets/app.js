// The vault page: the passkey ceremonies, the vault crypto in this browser, and
// the admin API calls (docs/ARCHITECTURE.md, "Admin API"). The proxy process never
// receives a PRF output; it receives the vault key only in the unlock body.
import * as v from "./vault.js";
import * as dk from "./device-key.js";
import { qrMatrix, qrPath } from "./qr.js";
import * as rm from "./render-model.js";
import { addKeyFlow, admissionDisplayMessage, applyCredentialAction, changeCredentialsFlow, createStartupRetryController, deviceEnrollFlow, deviceReviewFlow, handoffFlow, IllegalTransition, isTransientAdmissionError } from "./ui-flows.js";
import {
  ACCOUNT, anyHost, askMember, AWS_ENV, AZURE_ROOT_MAX, BUCKET, GATEWAY_PRESET, GIT_CREDENTIAL_LINES, GOOGLE_ROOT_MAX, LOCATION, REGION, VAULT, checkAzureRoot, checkGoogleRoot, classifyEnv, credentialMatches, credentialPlaceholder, entryEnv, fillPreset, fillSetup,
  gatewayKeyHost, gatewayPlaceholder, gatewayRegion, hasTemplates, HOST, importFolder, namedServices, namesHost, offerParam, pairAws, pairPlanetScale, paramError, paramValues, parseDotenv,
  placeholderLines as placeholderLinesOf,
  mintNoteWarnings, placeholderOf as placeholderOfIn, planImport, presetAskUpdate, presetAskUpdateRules, presetForEnv, presetPart as presetPartOf, presetServices, presetSocketUpdate,
  presetsNaming, presetTitle, profileRegions, rehost, RULE_METHODS, rulePathError, serviceRules, setupLinesFor, setupNames as setupNamesOf, skippedGate as skippedGateOf, slackTokenProblem, SOCKET_METHOD,
  STORE_CHOICE_GATES, offersStoreChoice, storeChoicePath, cloudflareAccountLabel, cloudflarePolicyAllows, cloudflarePolicyHref, cloudflarePolicyStatusText, unknownMethod, upgradeRules, wipe,
  LLM_GATE, canToggleLlmGate, llmProviderOfAllow, llmWsWarning, isJwtPlaceholder, supportsJwtPlaceholder,
} from "./dotenv.js";

// LINKED_VIEW names the view a link leaves in the address bar in place of its
// fragment; a refused one and a setup link leave none.
const LINKED_VIEW = { mint: "#tokens", renew: "#tokens", machine: "#tokens", "machine-offer": "#tokens", offer: "#credentials", request: "#credentials", credential: "#credentials", "pg-target": "#vault", "ssh-key": "#credentials", "ssh-target": "#credentials" };

// takeLink takes a fragment that fills a form, #setup=…, a mint request's
// #mint=… or an expiry alert's #renew=…, or names a machine (vault.js
// parseLinkFragment), and replaces it in the address bar and the history: a
// fragment never reaches the server, but it stays in the history until
// replaced. Null for any other fragment.
function takeLink() {
  const l = v.parseLinkFragment(location.hash);
  if (l) history.replaceState(null, "", !l.refused && LINKED_VIEW[l.kind] ? LINKED_VIEW[l.kind] : `${location.pathname}${location.search}`);
  return l;
}

// linked is the link the page acts on next (openLinked). The one the page
// loads with is taken before any other code of the page runs.
let linked = takeLink();

const $ = (id) => document.getElementById(id);

// h builds an element. Children are nodes or strings; strings become text, never HTML.
function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, val] of Object.entries(attrs || {})) {
    if (val === false || val === null || val === undefined) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), val);
    else if (k === "class") el.className = val;
    else el.setAttribute(k, val === true ? "" : String(val));
  }
  for (const c of children.flat(Infinity)) {
    if (c !== null && c !== undefined && c !== false) el.append(c);
  }
  return el;
}

// fill replaces el's children with nodes, dropping null, undefined and false,
// which replaceChildren would show as the text "null" (ui-states R7). It is
// the only way this page fills an element; a test fails on any other
// replaceChildren call in this file.
function fill(el, ...nodes) {
  el.replaceChildren(...nodes.flat(Infinity).filter((n) => n !== null && n !== undefined && n !== false));
  return el;
}

// showFromTop shows an outcome where the person looks: the page scrolled to
// its top, el focused (ui-states R5).
function showFromTop(el) {
  window.scrollTo(0, 0);
  el.focus({ preventScroll: true });
}

class PageError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

class Cancelled extends Error {}
// Declined says the person pressed a tap's decline button.
class Declined extends Error {}

// ---- API ----

// API_WAIT bounds each call: past the admin listener's 30 s WriteTimeout no
// answer can come, and a stalled request would hold the page's flow forever.
const API_WAIT = 35000;

const r21EnforcementGuard = dk.createEnforcementGuard();
const r21ConfirmTracker = dk.createConfirmAttemptTracker();
let r21AuthorityEpoch = 0;
let r21AuthorityKey = "";
let r21AuthorityEstablished = false;
let r21IdentityLost = false;
let pendingDevicesList = [];
let knownDevicesReqSeq = 0;
let r21ObservedOriginRev = "";
let r21RejectedAuthorityError = null;
let r21ResetPresentationEpoch = 0;
let r21ResetViewShown = false;
let r21ResetInFlight = false;
let statusReadSeq = 0;
let statusAppliedSeq = 0;
let statusFloorSeq = 0;
const r21AuthorityWarningSeqs = new WeakMap();
let r21ShownAuthorityWarningSeq = null;

function retireEarlierStatusReads() {
  statusFloorSeq = statusReadSeq + 1;
}
const R21_PASSKEY_ONLY_ACTIONS = new Set([
  "vault.lock",
  "security.cancel",
  "device.review.read",
  "device.enroll.stop",
  "device.forget",
  "session.end_all",
]);

const R21_DEVICE_BOUND_ACTIONS = new Set([
  "vault.setup",
  "vault.reset_enroll",
  "device.enroll.initial_start",
  "device.enroll.start",
  "device.enroll.confirm",
  "device.enroll.recover",
  "device.attempt.refresh_number",
]);

function r21Ctx() {
  const curOrig = r21EnforcementGuard.originRestrictionState();
  if (r21IdentityLost || curOrig.restricted || curOrig.revision !== r21ObservedOriginRev || !status || typeof status.vault_id !== "string" || !/^[0-9a-f]{64}$/.test(status.vault_id)) return null;
  const mode = status.enforcement_mode;
  if (mode !== "enforced" && mode !== "staged" && mode !== "fenced" && mode !== "reset_pending") return null;
  const hasRawSessionBinding = status.session_binding !== undefined && status.session_binding !== null;
  let sessionBinding = null;
  let sessionBindingError = null;
  if (hasRawSessionBinding) {
    try {
      sessionBinding = dk.parseStatusSessionBinding(status);
    } catch (err) {
      sessionBindingError = err;
    }
  }
  return {
    vaultId: status.vault_id,
    mode,
    enforced: mode === "enforced",
    fenced: mode === "fenced" || mode === "reset_pending",
    generation: status.enforcement_generation,
    deviceRevocationVersion: sessionBinding ? sessionBinding.deviceRevocationVersion : undefined,
    globalSignoutEpoch: status.global_signout_epoch,
    vaultBindingId: sessionBinding ? sessionBinding.vaultBindingId : null,
    bindingDeviceId: sessionBinding ? sessionBinding.deviceId : null,
    sessionBinding,
    sessionBindingError,
    hasRawSessionBinding,
    uiOrigin: typeof status.ui_origin === "string" ? status.ui_origin : "",
  };
}

function isProtectedVaultPath(method, path) {
  const upper = String(method || "GET").toUpperCase();
  const pathname = String(path || "").split("?")[0];
  // Pre-enrollment / Type A self-status & Type B attempt ops never take a vault.read Type C header.
  if (pathname === "/v1/devices/self") return false;
  if (/^\/v1\/devices\/attempts\/[^/]+\/(?:status|cancel|claim)$/.test(pathname)) return false;
  // PR 99 unpaired iOS POST /v1/passkey-offers*, /possession, /status stay proof-free; only GET /v1/passkey-offers is protected.
  if (pathname === "/v1/passkey-offers" || pathname.startsWith("/v1/passkey-offers/")) {
    return upper === "GET" && pathname === "/v1/passkey-offers";
  }
  return /^\/v1\/(?:credentials|tokens|jwt-trusts|blocks|audit|intakes|credential-offers|credential-requests|requests\/|devices(?:$|\/)|verify-assertion|check-key|canaries|machine-offers|pg-targets|pg-target-offers|ssh-targets|ssh-key-offers|ssh-target-offers)/.test(pathname);
}

function typedWireVal(val) {
  if (val === undefined) return "u";
  if (val === null) return "n";
  return `${typeof val}:${JSON.stringify(val)}`;
}

function r21SessionBindingKey(s) {
  const sb = s?.session_binding;
  if (sb === undefined) return "u";
  if (sb === null) return "n";
  if (typeof sb !== "object" || Array.isArray(sb)) return `bad:${typedWireVal(sb)}`;
  let validFlag = "ok";
  try {
    dk.parseStatusSessionBinding(s);
  } catch (err) {
    validFlag = `err:${err instanceof Error ? err.message : String(err)}`;
  }
  return [
    validFlag,
    typedWireVal(sb.device_id),
    typedWireVal(sb.vault_binding_id),
    typedWireVal(sb.device_revocation_version),
    typedWireVal(sb.enforcement_generation),
    typedWireVal(sb.global_signout_epoch),
    typedWireVal(sb.ui_key_bound),
    typedWireVal(sb.vault_id),
  ].join("|");
}

function r21StatusAuthorityKey(s) {
  if (!s || typeof s !== "object" || Array.isArray(s)) return "none";
  return [
    typedWireVal(s.vault_id),
    typedWireVal(s.enforcement_mode),
    typedWireVal(s.enforcement_generation),
    typedWireVal(s.global_signout_epoch),
    typedWireVal(s.ui_origin),
    typedWireVal(s.ui_key_bound),
    r21SessionBindingKey(s),
  ].join("||");
}

function captureTypeCAuthority() {
  if (r21RejectedAuthorityError) {
    throw new PageError("status_authority_rejected", "vault status authority was rejected; refresh valid status before reading protected vault state");
  }
  const curOrigin = r21EnforcementGuard.originRestrictionState();
  if (curOrigin.revision === "unreadable") {
    throw new PageError("shared_authority_persistence_failed", "shared vault authority storage could not be read; refresh or reload before reading protected vault state");
  }
  if (r21IdentityLost || curOrigin.restricted) {
    throw new PageError("fence_admission_blocked", "vault is fenced and unavailable");
  }
  if (curOrigin.revision !== r21ObservedOriginRev) {
    throw new PageError("session_authority_changed", "vault origin restriction state changed; refresh valid status before reading protected vault state");
  }
  if (!status && (r21AuthorityEstablished || r21EnforcementGuard.hasAnySeenAuthority())) {
    throw new PageError("status_authority_rejected", "vault status authority has not been established; refresh valid status before reading protected vault state");
  }
  if (status && (status.enforcement_mode === "fenced" || status.enforcement_mode === "reset_pending")) {
    throw new PageError("fence_admission_blocked", "vault is fenced; protected reads are closed");
  }
  if (status && status.enforcement_mode === "enforced") {
    const ctx = r21Ctx();
    if (!ctx) {
      throw new PageError("bad_status", "vault status declared enforced mode with an invalid vault context");
    }
    const binding = dk.parseStatusSessionBinding(status);
    if (!binding) {
      throw new PageError("session_binding_required", "sign in to the vault before reading protected vault state");
    }
    if (
      !r21EnforcementGuard.isTupleCurrent({
        vaultId: binding.vaultId,
        mode: "enforced",
        generation: binding.enforcementGeneration,
        globalSignoutEpoch: binding.globalSignoutEpoch,
      })
    ) {
      throw new PageError("session_authority_changed", "vault authority was superseded by a newer observation; refresh before reading protected vault state");
    }
    return {
      kind: "enforced",
      epoch: r21AuthorityEpoch,
      originRestrictionRev: curOrigin.revision,
      uiOrigin: ctx.uiOrigin,
      binding,
    };
  }
  if (status && status.enforcement_mode === "staged") {
    if (
      !r21EnforcementGuard.isTupleCurrent({
        vaultId: status.vault_id,
        mode: "staged",
        generation: status.enforcement_generation,
        globalSignoutEpoch: status.global_signout_epoch,
      })
    ) {
      throw new PageError("session_authority_changed", "vault authority was superseded by a newer observation; refresh before reading protected vault state");
    }
  } else if (r21AuthorityEstablished || r21EnforcementGuard.hasAnySeenAuthority()) {
    // Cached legacy (mode === null) or uninitialized status cannot dispatch no_proof once R21 authority exists.
    throw new PageError("session_authority_changed", "vault authority was established in another tab; refresh before reading protected vault state");
  }
  return {
    kind: "no_proof",
    epoch: r21AuthorityEpoch,
    originRestrictionRev: curOrigin.revision,
    mode: status?.enforcement_mode ?? null,
    vaultId: typeof status?.vault_id === "string" ? status.vault_id : null,
    generation: status?.enforcement_generation ?? null,
    globalSignoutEpoch: status?.global_signout_epoch ?? null,
  };
}

function isSameTypeCAuthority(snap, expectedDeviceId = null) {
  const curOrigin = r21EnforcementGuard.originRestrictionState();
  if (
    r21RejectedAuthorityError ||
    r21IdentityLost ||
    curOrigin.restricted ||
    !snap ||
    r21AuthorityEpoch !== snap.epoch ||
    curOrigin.revision !== snap.originRestrictionRev ||
    curOrigin.revision !== r21ObservedOriginRev
  ) {
    return false;
  }
  if (snap.kind === "no_proof") {
    if (status && (status.enforcement_mode === "enforced" || status.enforcement_mode === "fenced" || status.enforcement_mode === "reset_pending")) return false;
    if ((status?.enforcement_mode ?? null) !== snap.mode) return false;
    if (snap.mode === "staged") {
      return r21EnforcementGuard.isTupleCurrent({
        vaultId: snap.vaultId,
        mode: "staged",
        generation: snap.generation,
        globalSignoutEpoch: snap.globalSignoutEpoch,
      });
    }
    if (r21AuthorityEstablished || r21EnforcementGuard.hasAnySeenAuthority()) return false;
    return true;
  }
  const ctx = r21Ctx();
  if (!ctx || !ctx.enforced || ctx.uiOrigin !== snap.uiOrigin) return false;
  let current;
  try {
    current = dk.parseStatusSessionBinding(status, { expectedDeviceId });
  } catch {
    return false;
  }
  if (!current) return false;
  const b = snap.binding;
  if (
    !r21EnforcementGuard.isTupleCurrent({
      vaultId: b.vaultId,
      mode: "enforced",
      generation: b.enforcementGeneration,
      globalSignoutEpoch: b.globalSignoutEpoch,
    })
  ) {
    return false;
  }
  return (
    current.deviceId === b.deviceId &&
    current.vaultId === b.vaultId &&
    current.vaultBindingId === b.vaultBindingId &&
    current.uiKeyBound === b.uiKeyBound &&
    current.enforcementGeneration === b.enforcementGeneration &&
    current.deviceRevocationVersion === b.deviceRevocationVersion &&
    current.globalSignoutEpoch === b.globalSignoutEpoch
  );
}

function isSameAuthorityBindingWithdrawal(capturedSnap) {
  if (!capturedSnap || capturedSnap.kind !== "enforced" || !capturedSnap.binding) return false;
  if (r21IdentityLost || r21RejectedAuthorityError) return false;
  const curOrigin = r21EnforcementGuard.originRestrictionState();
  if (
    curOrigin.restricted ||
    curOrigin.revision !== capturedSnap.originRestrictionRev ||
    curOrigin.revision !== r21ObservedOriginRev
  ) {
    return false;
  }
  const curCtx = r21Ctx();
  if (!curCtx || !curCtx.enforced || curCtx.sessionBindingError || curCtx.vaultBindingId) {
    return false;
  }
  if (
    curCtx.vaultId !== capturedSnap.binding.vaultId ||
    curCtx.generation !== capturedSnap.binding.enforcementGeneration ||
    curCtx.globalSignoutEpoch !== capturedSnap.binding.globalSignoutEpoch ||
    curCtx.uiOrigin !== capturedSnap.uiOrigin
  ) {
    return false;
  }
  return r21EnforcementGuard.isTupleCurrent({
    vaultId: curCtx.vaultId,
    mode: "enforced",
    generation: curCtx.generation,
    globalSignoutEpoch: curCtx.globalSignoutEpoch,
  });
}

function captureDefensiveScope() {
  const curOrigin = r21EnforcementGuard.originRestrictionState();
  if (r21IdentityLost || r21RejectedAuthorityError || curOrigin.revision === "unreadable" || curOrigin.restricted || curOrigin.revision !== r21ObservedOriginRev) return null;
  const ctx = r21Ctx();
  if (!ctx) return null;
  const liveAuth = r21EnforcementGuard.seenAuthority(ctx.vaultId, { strict: true });
  if (!liveAuth) return null;
  if (
    liveAuth.generation !== String(ctx.generation) ||
    liveAuth.globalSignoutEpoch !== String(ctx.globalSignoutEpoch) ||
    liveAuth.mode !== ctx.mode
  ) {
    return null;
  }
  return {
    vaultId: ctx.vaultId,
    mode: ctx.mode,
    generation: ctx.generation,
    globalSignoutEpoch: ctx.globalSignoutEpoch,
    phase: liveAuth.phase,
    originRestrictionRev: curOrigin.revision,
  };
}

function isSameDefensiveScope(scope) {
  const curOrigin = r21EnforcementGuard.originRestrictionState();
  if (
    !scope ||
    r21IdentityLost ||
    r21RejectedAuthorityError ||
    curOrigin.revision === "unreadable" ||
    curOrigin.restricted ||
    curOrigin.revision !== scope.originRestrictionRev ||
    curOrigin.revision !== r21ObservedOriginRev
  ) {
    return false;
  }
  const ctx = r21Ctx();
  if (!ctx) return false;
  if (
    ctx.vaultId !== scope.vaultId ||
    ctx.mode !== scope.mode ||
    ctx.generation !== scope.generation ||
    ctx.globalSignoutEpoch !== scope.globalSignoutEpoch
  ) {
    return false;
  }
  const liveAuth = r21EnforcementGuard.seenAuthority(scope.vaultId, { strict: true });
  if (!liveAuth) return false;
  return (
    liveAuth.generation === String(scope.generation) &&
    liveAuth.globalSignoutEpoch === String(scope.globalSignoutEpoch) &&
    liveAuth.phase === scope.phase
  );
}

async function attachVaultReadProof(headers, method, path, rawBody, capturedSnap = null) {
  const snap = capturedSnap ?? captureTypeCAuthority();
  if (!isSameTypeCAuthority(snap)) {
    throw new PageError("session_authority_changed", "vault session authority changed before preparing protected request");
  }
  if (snap.kind === "no_proof") {
    return { snap, deviceId: null };
  }
  const key = await dk.loadDeviceKey();
  if (!key) {
    throw new PageError("device_key_missing", "this browser has no local installation key for the active session binding");
  }
  if (!isSameTypeCAuthority(snap, key.deviceId)) {
    throw new PageError("session_authority_changed", "vault session binding changed or did not match this installation before signing");
  }
  const signed = await dk.signHttpHeader(key, {
    purpose: "vault.read",
    origin: location.origin,
    peerOrigin: snap.uiOrigin,
    vaultId: snap.binding.vaultId,
    method,
    pathAndQuery: path,
    rawBody,
    enforcementGeneration: snap.binding.enforcementGeneration,
    deviceRevocationVersion: snap.binding.deviceRevocationVersion,
    globalSignoutEpoch: snap.binding.globalSignoutEpoch,
    sessionBindingId: snap.binding.vaultBindingId,
  });
  if (!isSameTypeCAuthority(snap, key.deviceId)) {
    throw new PageError("session_authority_changed", "vault session binding changed during proof signing; request not sent");
  }
  headers["X-Scro-Device-Proof"] = signed.header;
  return { snap, deviceId: key.deviceId };
}

async function attachActionDeviceProof(action, nonceB64u, payload, { vaultIdOverride = null } = {}) {
  if (R21_PASSKEY_ONLY_ACTIONS.has(action.kind)) return;
  const ctx = r21Ctx();
  const uninitializedSetup = action.kind === "vault.setup" && typeof vaultIdOverride === "string" && vaultIdOverride.length === 64 && status?.enforcement_mode === "uninitialized";
  if (!ctx && !uninitializedSetup) return;
  if (ctx && !ctx.enforced && !R21_DEVICE_BOUND_ACTIONS.has(action.kind)) return;
  const vaultId = uninitializedSetup ? vaultIdOverride : ctx.vaultId;
  const uiOrigin = uninitializedSetup ? (typeof status?.ui_origin === "string" ? status.ui_origin : "") : ctx.uiOrigin;
  const key = action.kind === "vault.setup" || action.kind === "device.enroll.start" || action.kind === "device.enroll.initial_start" || action.kind === "vault.reset_enroll"
    ? await dk.ensureDeviceKey()
    : await dk.loadDeviceKey();
  if (!key) return;
  const ch = await v.challenge(v.canonicalBytes(action), v.fromB64u(nonceB64u));
  payload.device_proof = await dk.signActionBodyProof(key, {
    purpose: action.kind,
    origin: location.origin,
    peerOrigin: uiOrigin,
    vaultId,
    challengeB32: v.b64u(ch),
    action,
  });
}

// changesConfirmed counts the changes the server confirmed to this page, so a
// read can tell that its answer may be older than one.
let changesConfirmed = 0;

// readCurrent runs read again until no change was confirmed while it ran.
async function readCurrent(read) {
  for (;;) {
    const before = changesConfirmed;
    const answer = await read();
    if (before === changesConfirmed) return answer;
  }
}

async function api(method, path, body, { cookieFree = false, noRedirect = false } = {}) {
  const init = {
    method,
    cache: "no-store",
    credentials: cookieFree ? "omit" : "same-origin",
    headers: {},
    signal: AbortSignal.timeout(API_WAIT),
  };
  if (noRedirect) {
    init.redirect = "error";
  }
  let rawBody = "";
  if (body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    rawBody = JSON.stringify(body);
    init.body = rawBody;
  }
  let typeCAuth = null;
  if (!cookieFree && isProtectedVaultPath(method, path)) {
    typeCAuth = await attachVaultReadProof(init.headers, method, path, rawBody);
    if (typeCAuth && !isSameTypeCAuthority(typeCAuth.snap, typeCAuth.deviceId)) {
      throw new PageError("session_authority_changed", "vault session binding changed before dispatching protected request");
    }
  }
  let res;
  let text;
  try {
    res = await fetch(path, init);
    if (noRedirect && (res.redirected || res.type === "opaqueredirect" || (res.status >= 300 && res.status < 400))) {
      throw new PageError("redirect_refused", "the proxy process answered with a redirect, which was refused. Check the vault status before trying again");
    }
    text = await res.text();
  } catch (err) {
    if (err instanceof PageError) throw err;
    if (err && err.name === "TimeoutError") throw new PageError("no_answer", "the proxy process did not answer in 35 s. A change you made may be stored: check before you try again");
    if (noRedirect) {
      throw new PageError(
        "request_outcome_uncertain",
        "the connection failed, the response ended early, or a redirect was refused. The proxy process may already have received or committed this request; check the vault status before trying again",
      );
    }
    throw err;
  }
  if (typeCAuth && !isSameTypeCAuthority(typeCAuth.snap, typeCAuth.deviceId)) {
    throw new PageError("session_authority_changed", "vault session authority changed while awaiting protected response; reply discarded");
  }
  let data = null;
  let jsonOk = false;
  if (text.trim().length > 0) {
    try {
      data = JSON.parse(text);
      jsonOk = true;
    } catch {
      data = null;
    }
  }
  if (!res.ok) {
    const err = new PageError(data && data.error ? data.error : `http_${res.status}`, data && data.message ? data.message : res.statusText);
    err.status = res.status;
    err.body = data;
    throw err;
  }
  if (method !== "GET" && path !== "/v1/challenges") changesConfirmed += 1;
  if (noRedirect && (!jsonOk || !data || typeof data !== "object" || Array.isArray(data))) {
    throw new PageError(
      "request_outcome_uncertain",
      "the proxy process returned an incomplete or malformed answer. It may already have received or committed this request; check the vault status before trying again",
    );
  }
  return data;
}

// ---- messages ----

// openFormDialog is the form dialog on screen, if any. Its backdrop hides the
// page's banners, so messages for its flow go into the dialog.
function openFormDialog() {
  return [...document.querySelectorAll("dialog.form-dialog")].find((d) => d.open) || null;
}

// UNCERTAIN_CODES are the errors after which a change may be stored: the page
// lost the answer, so it never says Not done.
const UNCERTAIN_CODES = new Set([
  "no_answer",
  "request_outcome_uncertain",
  "fence_uncertain",
  "fence_upstream_closed",
  "fenced_journal_unexpected_tail",
]);

function errorLead(code) {
  return UNCERTAIN_CODES.has(code) ? "No answer: " : "Not done: ";
}

// showError leads with what went wrong in words, then the next step as a
// button where there is one, and keeps the proxy process's error code under
// Details, for a bug report or the docs (F18). retry runs the failed flow
// again: a cancelled passkey prompt offers it as Try again. said replaces the
// error's own words, and lead the "Not done: " before them.
function showError(err, retry = null, { said = null, lead = null } = {}) {
  if (err instanceof Cancelled) return;
  const dialog = openFormDialog();
  const box = (dialog && dialogErrorBox(dialog)) || $("error");
  if (box === $("error")) {
    const seq = r21AuthorityWarningSeqs.get(err) ?? null;
    if (seq !== null && seq < statusAppliedSeq) return;
    r21ShownAuthorityWarningSeq = seq;
    startupErrorShown = false;
    const waitBox = $("startup-wait");
    if (waitBox) waitBox.hidden = true;
  }
  let code;
  let text;
  if (err instanceof PageError) [code, text] = [err.code, err.code === "fence_admission_blocked" && err.status === 503 ? admissionDisplayMessage(err, "action") : err.message];
  else if (err && (err.name === "NotAllowedError" || err.name === "AbortError")) [code, text] = ["passkey_cancelled", "the passkey prompt was cancelled or timed out. Nothing changed; try again."];
  else if (err && err.name === "InvalidStateError") [code, text] = ["passkey_exists", "this authenticator already holds a passkey for this vault. Use another device or security key."];
  else if (err && err.name) [code, text] = [err.name, err.message];
  else [code, text] = ["error", String(err)];
  if (said) text = said;
  fill(box,
    h("p", null, h("strong", null, lead || errorLead(err?.code)), text ? `${text.charAt(0).toUpperCase()}${text.slice(1)}${/[.!?]$/.test(text) ? "" : "."}` : ""),
    errorAction(code, retry, dialog, err),
    h("details", { class: "error-details" }, h("summary", null, "Details"), h("p", { class: "code" }, h("code", { translate: "no" }, code)),
      code === "fence_admission_blocked" ? h("p", { class: "code", translate: "no" }, err.message) : null),
  );
  box.hidden = false;
  // Keep focus on an invalid field (inside an open dialog or a page form); role="alert" still announces the error (V12).
  const active = document.activeElement;
  const keepFieldFocus = Boolean(
    active instanceof HTMLElement
    && (!dialog || dialog.contains(active))
    && active.matches("input, textarea, select")
    && (active.getAttribute("aria-invalid") === "true" || !active.validity.valid),
  );
  if (!keepFieldFocus) {
    box.scrollIntoView({ block: "nearest" });
    box.focus({ preventScroll: true });
  }
}

// newDialogErrorBox is the error box of a form dialog the page builds itself.
const newDialogErrorBox = () => h("div", { class: "dialog-error banner danger", role: "alert", tabindex: "-1", hidden: true });

// dialogErrorBox is a form dialog's error box, moved into the footer on
// screen, just above its Save button, where the person looks after tapping
// it: a refusal before any tap, such as nothing to save, then never reads
// as the view having closed (C473). Without a footer on screen it sits
// under the dialog's head.
function dialogErrorBox(dialog) {
  const box = dialog.querySelector(".dialog-error");
  if (!box) return null;
  const foot = [...dialog.querySelectorAll(".dialog-foot")].find((f) => f.getClientRects().length > 0);
  if (foot) foot.prepend(box);
  else dialog.querySelector(".dialog-head").after(box);
  return box;
}

// errorAction is the next step of an error with a known one, as a button: a
// cancelled prompt's Try again, a startup admission wait's Retry, a locked
// vault's Unlock; null for none.
function errorAction(code, retry, dialog, err = null) {
  if (code === "passkey_cancelled" && retry) return h("p", null, h("button", { type: "button", onclick: retry }, "Try again"));
  if (code === "fence_admission_blocked" && retry && isTransientAdmissionError(err)) return h("p", null, h("button", { type: "button", onclick: retry }, "Retry"));
  if (code === "vault_locked") {
    return h("p", null, h("button", { type: "button", onclick: () => {
      if (dialog) {
        hashAfterPop = "#vault";
        dialog.close();
      } else {
        location.hash = "#vault";
      }
      $("unlock-form").querySelector("button[type=submit]").focus();
    } }, "Unlock"));
  }
  return null;
}

// notice says a flow is done; more are nodes after the text, such as the
// button to the next step. It floats, so it moves nothing. It leaves after
// NOTICE_MS; one that names a next step stays until the person closes it, acts
// or leaves the view.
const NOTICE_MS = 8000;
let noticeTimer = 0;
function notice(text, ...next) {
  $("error").hidden = true;
  clearTimeout(noticeTimer);
  const box = $("notice");
  const steps = next.filter(Boolean);
  fill(box, steps.length ? h("p", null, text) : text, ...steps);
  box.hidden = false;
  const close = () => { box.hidden = true; };
  // It can float over what the person wants to tap.
  box.onclick = close;
  if (steps.length) keepNotice();
  else noticeTimer = setTimeout(close, NOTICE_MS);
}

// keepNotice leaves the notice up, with a button to close it.
function keepNotice() {
  clearTimeout(noticeTimer);
  const box = $("notice");
  box.onclick = null;
  box.append(h("button", { type: "button", class: "icon-button notice-close", "aria-label": "Close", onclick: () => { box.hidden = true; } }, icon("icon-close")));
}

function clearMessages() {
  startupErrorShown = false;
  for (const box of document.querySelectorAll("#error, #notice, .dialog-error")) box.hidden = true;
}

function setBusyNotes(on) {
  for (const note of document.querySelectorAll(".busy-note")) note.hidden = !on;
}

function isDedicatedR21OrCeremonyView() {
  return Boolean(ho || r21Review || r21Enroll || r21ResetViewShown || status?.enforcement_mode === "reset_pending");
}

const startupRetry = createStartupRetryController();
let startupRetryTimer = 0;
// startupErrorShown: #error says only that the page is not loaded or not up to
// date, which a refresh may hide. Any other message there is the person's to read, such as
// an action that was not done.
let startupErrorShown = false;
let openLinkedAfterStartup = false;
// dashboardLoaded: a refresh drew the views' lists. From then on the page says
// nothing about startup, and a refused read is tried again quietly.
let dashboardLoaded = false;
// waitAsked: the person's own action or Retry started the refresh, so a loaded
// page tells them too that it is not up to date.
let waitAsked = false;
const NOT_UP_TO_DATE = "Not up to date: ";

function clearStartupWait() {
  if (startupRetryTimer) {
    clearTimeout(startupRetryTimer);
    startupRetryTimer = 0;
  }
  startupRetry.reset();
  openLinkedAfterStartup = false;
  waitAsked = false;
  delete $("startup-wait").dataset.said;
  hideStartupMessages();
}

// hideStartupMessages hides what the startup wait itself shows, and no other
// message.
function hideStartupMessages() {
  $("startup-wait").hidden = true;
  if (startupErrorShown) {
    $("error").hidden = true;
    startupErrorShown = false;
  }
}

// renderStartupWait says that the page waits, unless another message is on
// screen or the page is loaded and nobody asked.
function renderStartupWait() {
  hideStartupMessages();
  if (!$("error").hidden || (dashboardLoaded && !waitAsked)) return;
  const waitBox = $("startup-wait");
  const said = dashboardLoaded ? "This page is not up to date yet. " : "Finishing startup… ";
  // Each retry comes here again: a redraw would start the loader's motion over.
  if (waitBox.dataset.said !== said) {
    waitBox.dataset.said = said;
    fill(waitBox, h("p", null, h("span", { class: "wait" }, loader(), h("span", null, h("strong", null, said), h("span", { class: "meta" }, "Retrying automatically.")))));
  }
  waitBox.hidden = false;
}

function dashboardDrawn() {
  if (!dashboardLoaded) hideStartupMessages();
  dashboardLoaded = true;
}

function runStartupRefresh() {
  const runLinked = openLinkedAfterStartup;
  refresh()
    .then((read) => {
      if (runLinked && read) openLinked();
    })
    .catch((err) => showDashboardError(err, { runOpenLinked: runLinked }));
}

function scheduleStartupRetryTick(delayMs) {
  startupRetryTimer = setTimeout(() => {
    startupRetryTimer = 0;
    if (isDedicatedR21OrCeremonyView()) {
      clearStartupWait();
      listsWaiting = true;
      return;
    }
    if (busy) {
      scheduleStartupRetryTick(1000);
      return;
    }
    runStartupRefresh();
  }, delayMs);
}

function retryStartupLoad() {
  const runLinked = openLinkedAfterStartup;
  clearStartupWait();
  openLinkedAfterStartup = runLinked;
  waitAsked = true;
  renderStartupWait();
  runStartupRefresh();
}

function handleTransientAdmissionFailure(err, { runOpenLinked = false } = {}) {
  if (runOpenLinked) openLinkedAfterStartup = true;
  if (startupRetryTimer) {
    renderStartupWait();
    return;
  }
  const step = startupRetry.onTransientFailure();
  if (step.action === "retry") {
    renderStartupWait();
    scheduleStartupRetryTick(step.delayMs);
    return;
  }
  $("startup-wait").hidden = true;
  // The page's poll keeps trying, so this can wait until nothing else is on screen.
  if (openFormDialog() || !$("error").hidden) return;
  showError(err, retryStartupLoad, dashboardLoaded
    ? { said: admissionDisplayMessage(err, "refresh"), lead: NOT_UP_TO_DATE }
    : { said: admissionDisplayMessage(err) });
  startupErrorShown = true;
}

// acted: the person's action before this read is done, so the read's failure is
// not the action's.
function showDashboardError(err, { runOpenLinked = false, acted = false } = {}) {
  // Background dashboard reads must not focus the global error banner during an active ceremony/review/enrollment/reset view.
  if (isDedicatedR21OrCeremonyView()) {
    // The views load once that view closes.
    clearStartupWait();
    listsWaiting = true;
    return;
  }
  if (isTransientAdmissionError(err, { enforcementMode: status?.enforcement_mode ?? null, dedicatedView: false })) {
    if (acted) waitAsked = true;
    handleTransientAdmissionFailure(err, { runOpenLinked });
    return;
  }
  clearStartupWait();
  const stale = acted && !r21AuthorityWarningSeqs.has(err);
  showError(err, null, { lead: stale ? NOT_UP_TO_DATE : null });
  startupErrorShown = stale;
}

// run wraps a form handler: one flow at a time, buttons disabled while it runs.
let busy = false;
function run(flow, { refreshAfter = true } = {}) {
  const wrapped = async (ev) => {
    if (ev) ev.preventDefault();
    if (busy) return;
    busy = true;
    document.body.classList.add("busy");
    setBusyNotes(true);
    clearMessages();
    let acted = false;
    try {
      await flow(ev);
      acted = true;
    } catch (err) {
      showError(err, () => wrapped(ev));
    } finally {
      busy = false;
      document.body.classList.remove("busy");
      setBusyNotes(false);
      if (linkWaits) {
        linkWaits = false;
        followLinked({ acted });
      } else if (refreshAfter) refresh().catch((err) => showDashboardError(err, { acted }));
    }
  };
  return wrapped;
}

// ---- formatting ----

function fmtDuration(s) {
  const d = Math.floor(s / 86400);
  const hr = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  const parts = [];
  if (d) parts.push(`${d} d`);
  if (hr) parts.push(`${hr} h`);
  if (m) parts.push(`${m} min`);
  if (!parts.length) parts.push(`${s} s`);
  return parts.join(" ");
}

function fmtTime(t) {
  return new Date(t).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

const ALG_NAMES = { "-7": "ES256", "-8": "Ed25519" };
const UNBOUND = new Set(["0.0.0.0/0", "::/0"]);

function cidrNodes(cidrs) {
  return cidrs.map((c) => h("span", { class: UNBOUND.has(c) ? "danger cidr" : "cidr" }, UNBOUND.has(c) ? `${c} (unbound)` : c));
}

// ANY_ADDRESS is what a token that names no source CIDRs works from.
const ANY_ADDRESS = ["0.0.0.0/0", "::/0"];
const FIRST_USE = "the address of its first use";

// whereNodes shows where token t works from: its source CIDRs, with when its
// first use bound them, or that it waits for its first use (C159).
function whereNodes(t) {
  if (t.bind_first_use) return `${FIRST_USE}, once it connects`;
  if (t.key_tier && (!t.source_cidrs || !t.source_cidrs.length)) return "any address (machine key)";
  const cidrs = h("span", { translate: "no" }, cidrNodes(t.source_cidrs.length ? t.source_cidrs : ANY_ADDRESS));
  return t.bound_at ? [cidrs, `, bound at its first use ${fmtTime(t.bound_at)}`] : cidrs;
}

// cidrMode is the form's "Where it works from" choice: "first-use" or
// "cidrs". setCidrMode picks one and shows the CIDR field only for "cidrs".
const cidrMode = (form) => (form.cidr_mode.value === "first-use" ? "first-use" : "cidrs");
function setCidrMode(form, mode) {
  form.cidr_mode.value = mode;
  showCidrField(form);
}
function showCidrField(form) {
  form.cidrs.closest(".field").hidden = cidrMode(form) !== "cidrs";
}

function ruleText(r) {
  return `${r.methods.join(" ")} ${r.host}${r.path}`;
}

function injectText(i) {
  if (i.place) return `${i.host}: ${i.place.map(v.placeText).join("; ")}`;
  return i.name ? `${i.host}: ${i.scheme} (${i.name})` : `${i.host}: ${i.scheme}`;
}

// ---- describing an action before a tap ----

const KIND_TITLES = {
  "vault.setup": "Set up the vault with this passkey",
  "vault.unlock": "Unlock the vault",
  "vault.extend": "Extend the window",
  "vault.lock": "Lock the vault",
  "vault.read": "Let this browser read the vault",
  "ca.replace": "Replace the proxy CA",
  "credential.put": "Store a credential",
  "credential.add": "Store a credential",
  "credential.add_many": "Store credentials",
  "credential.replace": "Replace a credential",
  "credential.put_many": "Store credentials",
  "credential.delete": "Delete a credential",
  "credential.set_folder": "Move credentials to a folder",
  "credential.set_label": "Change a credential's label",
  "credential.set_rules": "Change a credential's rules",
  "credential.set_env": "Change a credential's placeholder names",
  "credential.set_tokens": "Change which machines use a credential",
  "token.mint": "Add a machine",
  "token.replace": "Replace a machine's token",
  "token.revoke": "Revoke a machine's token",
  "token.renew": "Renew a machine's token",
  "token.set_credentials": "Change a machine's credentials",
  "token.set_label": "Change a machine's label",
  "token.set_cidrs": "Change a machine's source CIDRs",
  "token.set_alerts": "Change a machine's expiry alerts",
  "token.set_canary_policy": "Change breach detection",
  "canary.ack_incident": "Acknowledge security incident",
  "canary.rotate_remote": "Retire enrolled breach canaries",
  "passkey.add": "Add a passkey",
  "passkey.remove": "Remove a passkey",
  "passkey.recovery_enable": "Set up a recovery passkey",
  "passkey.recovery_disable": "Turn off the recovery role",
  "intake.open": "Open an intake",
  "intake.cancel": "Close an intake",
  "security.cancel": "Cancel a passkey change",
  "security.finish": "Finish a passkey change",
  "jwt_trust.put": "Save a cloud job",
  "jwt_trust.remove": "Remove a cloud job",
  "pg_target.put": "Save a PostgreSQL target",
  "pg_target.remove": "Remove a PostgreSQL target",
  "ssh_key.generate": "Make an SSH key",
  "ssh_target.put": "Save an SSH target",
  "ssh_target.delete": "Delete an SSH target",
  "block.lift": "Lift a block",
};

// What each action does, in words, above the members the tap signs.
const KIND_INTROS = {
  "vault.setup": "Creates the vault with the new passkey as its first key. Starting over ends every grant and pending approval from an earlier vault.",
  "vault.unlock": "Your passkey unwraps the vault key on this device and signs the unlock. The page sends the vault key to the proxy process, which holds it in memory until the window ends.",
  "vault.extend": "The window ends after the duration below, counted from now, in place of its current end. The vault key stays in the proxy process, so agents' requests go on.",
  "vault.lock": "The proxy process drops the vault key now. Agents get “vault locked” until the next unlock.",
  "vault.read": "This tap lets this browser read the vault and review requests for 30 days. Each approval takes its own passkey tap.",
  "ca.replace": "Creates a new ECDSA P-384 proxy CA and serves new TLS certificates from it without restarting. Machine tokens stay valid; refresh direct machines with the CA command and forwarded machines with the forwarder refresh command.",
  "credential.put": "Stores the credential below. You sign the sealed secret's hash.",
  "credential.add": "Stores the new credential below for the machines it names. You sign the sealed secret's hash.",
  "credential.add_many": "Stores every new credential below for the machines each names, or none. You sign each sealed secret's hash.",
  "credential.replace": "Replaces the stored credential's secret in place, keeping its id, rules, placeholder names, machines and policies. You sign the sealed secret's hash.",
  "credential.delete": "Deletes this credential and its sealed secret, and every machine that uses it drops it. No request can use it after this.",
  "token.mint": "Creates a machine token for this machine. The page shows it once, right after.",
  "token.replace": "Creates a machine token for this machine and revokes the old one in the same change, so the old one stops working at once. The page shows the new one once, right after.",
  "token.renew": "Moves this machine's expiry. Its token's secret stays the same, so the machine changes nothing.",
  "token.revoke": "Deletes this machine's token for good: its requests fail from now on. To bring the machine back, you add it again.",
  "token.set_credentials": "Replaces the credentials this machine may use with the list below. Its token's secret, source CIDRs and expiry stay, so it keeps its proxy line.",
  "credential.set_folder": "A folder only groups credentials on this page: the proxy process never reads it, and no machine changes.",
  "token.set_label": "Replaces the label this page shows under the machine's name. The name stays the machine's identity, so the machine and the gate see no change.",
  "credential.set_label": "Replaces the note this page shows beside the credential's id. The label decides nothing: the id stays the credential's identity, and its secret, rules, placeholder and machines stay as they are.",
  "credential.set_rules": "Replaces which requests get this credential's secret and how it is sent. Its sealed secret, id, label, gate and placeholder stay, so its machines change nothing.",
  "credential.set_env": "Replaces the environment variable names a machine sets to this credential's placeholder. Its sealed secret, rules and placeholder stay; each machine needs its setup lines again.",
  "credential.set_tokens": "Each machine's token keeps its secret, source CIDRs and expiry.",
  "token.set_cidrs": "Replaces the addresses this machine's token works from with the list below. Its secret, credentials and expiry stay, so the machine keeps its proxy line. A narrower list applies from the next request.",
  "token.set_alerts": "Replaces when your devices get a notice before this machine's token expires. The token works as before.",
  "token.set_canary_policy": "Sets what scro does when a verified active breach canary for this machine is used. Network anomalies always alert only.",
  "canary.ack_incident": "Marks this security incident reviewed while keeping its redacted audit record.",
  "canary.rotate_remote": "Retires enrolled breach canaries for this machine and advances its canary generation so older decoys stop enforcing or alerting while still denying on the wire.",
  "passkey.add": "Adds the new passkey as another key that opens the vault and approves changes.",
  "passkey.remove": "This passkey can no longer open the vault or approve changes.",
  "passkey.recovery_enable": "Starts a 24-hour wait to enroll this passkey for recovery.",
  "passkey.recovery_disable": "Starts a 24-hour wait to end recovery enrollment for this passkey.",
  "intake.open": "Opens an intake for 10 minutes. scro key import on the machine seals what it finds to this page's one-time public key, below as its hash, and uploads it through the proxy process.",
  "intake.cancel": "Closes the intake. What it holds is dropped, and its code no longer works.",
  "jwt_trust.put": "Lets a job exchange a JWT that this issuer signed, and that matches the pinned claims below, for an ephemeral token.",
  "jwt_trust.remove": "Deletes this cloud job for good: the proxy process refuses its JWTs, and every ephemeral token it got stops working at once.",
  "ssh_key.generate": "scro makes the key inside the vault. No machine ever holds its private half.",
  "ssh_target.put": "scro recognizes this server by its host keys. Each login to it still needs an approval.",
  "ssh_target.delete": "Logins to this server then count as logins to an unknown host.",
  "block.lift": "Its requests go through to your policy again.",
  "security.cancel": "Stops the passkey change below. The passkey that started it can start another after 24 h.",
  "security.finish": "Applies the passkey change below, now that its 24 h wait is over.",
};

// The intro of a credential.set_rules that adds a gate to a credential stored
// with none (C366).
const SET_RULES_GATE_INTRO = "Replaces which requests get this credential's secret and how it is sent, and adds the gate below, which decides each request. Its sealed secret, id, label and placeholder stay, so its machines change nothing.";

// The intros of a passkey.add and a passkey.remove for a passkey that approves only (C2).
const APPROVES_ONLY_INTROS = {
  "passkey.add": "Adds the new passkey as a key that approves requests and changes that widen nothing. It holds no wrapped vault key, so it can never unlock the vault, and it cannot add a machine, store a credential, or add or remove passkeys.",
  "passkey.remove": "This passkey can no longer approve changes.",
};

// The intro of a passkey.add that names a passkey offer (docs/design/ui-merge.md §8).
const OFFER_INTRO = "Adds the offered passkey as a key that approves requests and changes that widen nothing. Approve only if the code below matches the one the offering machine printed. It holds no wrapped vault key, so it can never unlock the vault, and it cannot add a machine, store a credential, or add or remove passkeys.";

const BINARY_FIELDS = new Set(["credential_id", "public_key", "prf_salt", "unwrap_key", "wrapped_vault_key", "vault_check", "intake_id"]);

const FIELD_LABELS = {
  add: "Machines that gain it",
  agent_id: "Machine name",
  alerts_s: "Expiry alerts",
  alg: "Algorithm",
  allow: "Allow rules",
  ask: "Ask rules",
  canary_policy: "Breach detection policy",
  incident_id: "Incident id",
  ciphertext_sha256: "Sealed secret",
  credential_id: "Passkey credential id",
  credentials: "Credentials",
  deny: "Deny rules",
  duration_s: "Window",
  env: "Placeholder names",
  folder: "Folder",
  gate: "Gate",
  group: "Credential group",
  id: "Id",
  ids: "Credentials",
  inject: "Injections",
  fields: "Fields",
  instance_id: "Run",
  intake_id: "Intake",
  label: "Label",
  mcp_oauth: "OAuth 2.1 binding",
  name: "Passkey name",
  offer: "Passkey offer",
  offer_id: "Offer",
  ssh: "SSH key",
  target: "Target",
  type: "Key type",
  placeholder: "Placeholder",
  prf_salt: "PRF salt",
  unwrap_key: "Unwrap key",
  public_key: "Public key",
  remove: "Machines that lose it",
  replaces: "Replaces",
  revokes: "Revokes",
  sealed_sha256: "Sealed secret",
  stamp: "Token stamp",
  tokens: "Machines that use it",
  source_cidrs: "Source CIDRs",
  bind_first_use: "Binds to",
  ttl_s: "Lifetime",
  vault_check: "Vault check",
  wrapped_vault_key: "Wrapped vault key",
  profile: "Profile",
  issuer: "Issuer",
  jwks_uri: "JWKS URL",
  algorithms: "Algorithms",
  require_typ: "Required typ",
  require_jti: "Single-use jti",
  claims: "Pinned claims",
  sub_prefix: "Subject prefix",
  control_sub: "Control subject",
};

function list(items) {
  if (!items.length) return h("em", null, "none");
  return h("ul", { class: "plain" }, items.map((i) => h("li", null, i)));
}

// mono shows a name, such as a credential id, as monospace text.
const mono = (text) => h("span", { class: "mono", translate: "no" }, text);

// NO_CREDENTIALS is what the page shows for a token with no credentials, which
// reaches only the agent host, scro import's intake among it, and blind
// tunnels (C138).
const NO_CREDENTIALS = "No credentials: scro key import and blind tunnels only";
// tokenUses words a token's credential ids after "now".
const tokenUses = (ids) => (ids.length ? `uses ${ids.join(", ")}` : "has no credentials: scro key import and blind tunnels only");

// envNodes shows placeholder names as text in a monospace list; a name is data
// the page never runs or parses as markup.
function envNodes(names) {
  return list((names || []).map((n) => h("span", { class: "mono", translate: "no" }, n)));
}

// tokenNodes names the machine token id: its label and machine name, then the id.
function tokenNodes(id) {
  const t = tokens.find((x) => x.id === id);
  return t ? [h("span", null, tokenName(t)), " ", h("span", { class: "meta mono", translate: "no" }, `token ${id}`)] : mono(`token ${id}`);
}

async function describeField(key, value, action) {
  if (BINARY_FIELDS.has(key)) {
    return h("code", { class: "hash" }, `SHA-256 ${await v.sha256Hex(v.fromB64u(value))}`);
  }
  switch (key) {
    case "duration_s":
      return `${fmtDuration(value)}, until about ${fmtTime(Date.now() + value * 1000)}`;
    case "ttl_s":
      return `${fmtDuration(value)}, until about ${fmtTime(Date.now() + value * 1000)}`;
    case "alerts_s":
      return alertsText(value);
    case "alg":
      return ALG_NAMES[String(value)] || String(value);
    case "allow":
    case "ask":
    case "deny":
      return list(value.map(ruleText));
    case "inject":
      return list(value.map((i) => (v.queryPlacements([i]).length ? h("span", { class: "warn-text" }, injectText(i)) : injectText(i))));
    case "fields":
      return list(value.map((f) => mono(v.fieldText(f))));
    case "gate":
      return value ? h("span", { class: "mono", translate: "no" }, value) : "none";
    case "group":
      return value || "none";
    case "ciphertext_sha256":
    case "sealed_sha256":
      return h("code", { class: "hash" }, `SHA-256 ${value}`);
    case "tokens":
      return list(value.map(tokenNodes));
    case "add":
    case "remove":
      // Each token's stamp only ties the change to the token as the page read it.
      return list(value.map((t) => tokenNodes(t.id)));
    case "ssh":
      return factList(await sshKeyFacts(value));
    case "target":
      return action.kind === "ssh_target.put" ? factList(sshTargetFacts(value)) : JSON.stringify(value);
    case "type":
      return mono(value);
    case "offer":
    case "offer_id":
    case "stamp":
      return mono(value);
    case "name":
      // Whoever opened a passkey offer wrote its name.
      return action.offer ? uncheckedText(rm.reveal(value), "Unverified name", OFFER_NAME_EXPLANATION) : value;
    case "credentials":
      return value.length ? list(value) : NO_CREDENTIALS;
    case "ids":
      // A move names each credential that leaves another folder.
      return list(value.map((id) => {
        const from = action.kind === "credential.set_folder" ? (credentials.find((c) => c.id === id) || { folder: "" }).folder : "";
        return from && from !== action.folder ? [mono(id), ` leaves ${from}`] : mono(id);
      }));
    case "env":
      return envNodes(value);
    case "placeholder":
      return value ? mono(value) : "none";
    case "folder":
      return value || (action.kind === "credential.set_folder" ? "No folder" : "none");
    case "label":
      return rm.reveal(value) || (action.kind === "credential.set_label" ? "none: the label is cleared" : "none");
    case "replaces":
      return h("span", { class: "warn-text" }, `yes: the stored credential ${action.id}, whose id and label stay`);
    case "source_cidrs":
      return action.bind_first_use ? "none until its first use" : list(cidrNodes(value));
    case "bind_first_use":
      return action.kind === "token.set_cidrs" ? "the address of its next use, which binds it again" : `${FIRST_USE}, the address its first connection comes from`;
    case "id":
      return action.kind.startsWith("token.") ? `token ${value}` : value;
    case "revokes":
      return h("span", { class: "warn-text" }, `token ${value}, which stops working at once`);
    default:
      return typeof value === "string" ? value : JSON.stringify(value);
  }
}

async function describeAction(action, notes) {
  if (action.kind === "credential.put_many") return describePutMany(action, notes);
  if (action.kind === "credential.add_many") return describeAddMany(action);
  const fold = ["credential.put", "credential.add", "credential.set_rules"].includes(action.kind) ? presetFold(action) : null;
  const rows = [["Action", h("code", null, action.kind)]];
  for (const key of Object.keys(action).sort()) {
    if (key === "kind") continue;
    const label = (action.kind === "credential.add" || action.kind === "credential.replace") && key === "offer" ? "Credential offer"
      : action.kind === "credential.set_tokens" && key === "id" ? "Credential"
        : action.kind === "jwt_trust.put" && key === "agent_id" ? "Name in approvals"
          : action.kind === "block.lift" && key === "agent_id" ? "Name" : FIELD_LABELS[key] || key;
    if (fold && (key === "allow" || key === "deny")) rows.push([key === "allow" ? "Allows" : "Denies", foldedRules(key, fold)]);
    else rows.push([label, await describeField(key, action[key], action)]);
  }
  // A move states where it goes first.
  if (action.kind === "credential.set_folder") rows.unshift(...rows.splice(rows.findIndex(([label]) => label === FIELD_LABELS.folder), 1));
  // A change of a credential's agents names the credential first.
  if (action.kind === "credential.set_tokens") rows.splice(1, 0, ...rows.splice(rows.findIndex(([label]) => label === "Credential"), 1));
  const intro = action.kind === "credential.set_rules" && action.gate ? SET_RULES_GATE_INTRO : KIND_INTROS[action.kind];
  return { title: KIND_TITLES[action.kind] || action.kind, intro, rows, foldable: Boolean(fold) };
}

// describePutMany shows every member of each credential.put_many item, one
// block per credential with its "new" or "replaces" label and its rules folded
// against a preset as for credential.put (D131). notes maps an id to where the
// page read its secret, shown as context; it is not part of the action.
async function describePutMany(action, notes = new Map()) {
  const n = action.credentials.length;
  const items = [];
  for (const c of action.credentials) {
    const fold = presetFold(c);
    const rows = [];
    if (notes.has(c.id)) rows.push(["Read from", notes.get(c.id)]);
    rows.push(["Replaces", c.replaces ? h("span", { class: "warn-text" }, `yes: the stored credential ${c.id}`) : "no: a new credential"]);
    if (c.label) rows.push([FIELD_LABELS.label, c.label]);
    rows.push(["Sealed secret", h("details", { class: "hash-fold" },
      h("summary", null, h("code", null, `SHA-256 ${c.ciphertext_sha256.slice(0, 8)}…`)),
      h("code", { class: "hash" }, c.ciphertext_sha256))]);
    for (const k of ["allow", "deny"]) {
      rows.push(fold ? [k === "allow" ? "Allows" : "Denies", foldedRules(k, fold)] : [FIELD_LABELS[k], await describeField(k, c[k], action)]);
    }
    for (const k of ["inject", "gate", "group", "env", "placeholder", "folder"]) rows.push([FIELD_LABELS[k], await describeField(k, c[k], action)]);
    items.push(h("section", { class: "bulk-item", "aria-label": `Credential ${c.id}` },
      h("h4", { class: "bulk-item-title" },
        h("span", { class: "mono", translate: "no" }, c.id),
        c.replaces ? h("span", { class: "badge warn" }, `replaces ${c.id}`) : h("span", { class: "badge" }, "new")),
      factList(rows)));
  }
  const rows = [["Action", h("code", null, action.kind)], ["Credentials", h("div", { class: "bulk-items" }, items)]];
  if (action.intake) {
    rows.push(["Seals the intake", h("code", { class: "hash" }, `SHA-256 ${await v.sha256Hex(v.fromB64u(action.intake.id))}`)],
      ["Entries it seals", list(action.intake.entries.map((e) => h("span", null, `entry ${e.index} → `, mono(e.credential_id), " as ", mono(e.env_name))))]);
  }
  return {
    title: `Store ${count(n, "credential")}`,
    intro: `This tap signs all ${count(n, "credential")} below at once: the proxy process stores every one or none. It receives only the sealed secrets; their hashes are part of what you sign.${action.intake ? " It also seals the intake: scro key import then replaces exactly the entries listed with placeholders." : ""}`,
    rows,
    foldable: true,
  };
}

// describeAddMany shows every member of each credential.add_many item, one
// block per credential.
async function describeAddMany(action) {
  const items = [];
  for (const c of action.credentials) {
    const { rows } = await describeAction({ kind: "credential.add", ...c });
    items.push(h("section", { class: "bulk-item", "aria-label": `Credential ${c.id}` },
      h("h3", { class: "bulk-item-title" }, mono(c.id)),
      factList(rows.slice(1).filter(([label]) => label !== FIELD_LABELS.id))));
  }
  return {
    title: `Store ${count(items.length, "credential")}`,
    intro: KIND_INTROS[action.kind],
    rows: [["Action", h("code", null, action.kind)], ["Batch", mono(action.offer)], ["Credentials", h("div", { class: "bulk-items" }, items)]],
    foldable: true,
  };
}

// ---- folding preset rules in the credential.put dialog ----


// RULE_TOPICS names in plain words what a preset rule covers, keyed by the
// last two literal path segments, then the last one. The fold summary lists
// the topics of the rules it folds, so it follows the rules; a rule that names
// only WebSockets is shown as that, and a rule with no entry as the prefix it
// covers, and its methods unless any, when its path ends in "**", else as its
// last segment.
const RULE_TOPICS = {
  "releases/assets": "release uploads",
  "info/refs": "git over HTTPS",
  "git-upload-pack": "git over HTTPS",
  "git-receive-pack": "git over HTTPS",
  "app": "GitHub App credentials",
  "app-manifests": "GitHub App credentials",
  "applications": "OAuth tokens",
  "authorizations": "OAuth tokens",
  "login": "OAuth tokens",
  "registration-token": "runner tokens",
  "remove-token": "runner tokens",
  "generate-jitconfig": "runner tokens",
  "codespaces": "codespaces",
  "vscs_internal": "codespaces",
  "copilot_internal": "Copilot tokens",
  "keys": "adding keys",
  "ssh_signing_keys": "adding keys",
  "gpg_keys": "adding keys",
  "collaborators": "adding collaborators and members",
  "invitations": "adding collaborators and members",
  "memberships": "adding collaborators and members",
  "teams/repos": "adding collaborators and members",
  "hooks": "webhooks",
  "transfer": "repository transfer",
  "installations/repositories": "app installations",
  "info/lfs": "Git LFS",
  "organization": "the Admin API",
  "organizations": "the Admin API",
  "projects": "project roles",
  "realtime": "ephemeral keys",
  "realtime/sessions": "ephemeral keys",
  "realtime/transcription_sessions": "ephemeral keys",
  "realtime/token": "ephemeral keys",
  "realtime/calls": "realtime calls",
  "calls/accept": "SIP calls",
  "calls/reject": "SIP calls",
  "calls/refer": "SIP calls",
  "sessions/accept": "SIP calls",
  "sessions/reject": "SIP calls",
  "sessions/refer": "SIP calls",
  "chatkit/sessions": "ChatKit client secrets",
  "webhook_endpoints": "webhooks",
  "checkpoints/permissions": "sharing a model with another account",
  "tunnels": "tunnel tokens",
  "environments/work": "environment work secrets",
  "oauth": "OAuth tokens",
  "auth_tokens": "ephemeral keys",
  "tunedModels/permissions": "sharing a model with another account",
  "corpora/permissions": "sharing a corpus with another account",
  "admin": "the Admin API",
  "service_accounts": "service account roles",
  "libraries/share": "sharing a library with another account",
  "connectors/share": "sharing a connector with the workspace",
  "v1/keys": "API keys",
  "api-tokens": "API keys",
  "scoped-jwt": "scoped JWTs",
  "v1/agents": "hosted agents and their keys",
  "ssh_keys": "SSH keys on hosted machines",
  "v1/me": "the account and its team",
  "vibe/sign-in": "Vibe's sign-in, which mints a key",
  "v1/auth": "OAuth key exchange",
  "byok": "provider keys",
  "vault": "workspace secrets",
  "guardrails": "spend guardrails",
  "workspaces": "workspaces and budgets",
  "scim": "SCIM provisioning",
  "external-users": "organization users",
  "private-endpoints": "private endpoints",
  "credits": "credits and billing",
  "observability": "trace destinations",
  "resolve": "file downloads",
  "xet-read-token": "Xet storage tokens",
  "xet-write-token": "Xet storage tokens",
  "jwt": "repository tokens",
  "registry": "registry tokens",
  "files/public-url": "public file links",
  "org-usage": "organization usage",
  "logs": "request logs of every key",
  "v1/traces": "telemetry export",
  "v1/metrics": "telemetry export",
  "v1/logs": "telemetry export",
  "v1/info": "the token check",
  "v2/query": "SQL queries",
  "read-token-info": "the token check",
  "schemas": "table schemas",
  "shrink": "image compression",
  "output": "compressed images",
  "invoke-with-bidirectional-stream": "bidirectional streams, which the proxy process cannot sign",
};

function ruleTopic(r) {
  if (r.methods.every((m) => m === SOCKET_METHOD)) return "WebSockets";
  const words = r.path.split("/").filter((s) => s && s !== "*" && s !== "**");
  if (!words.length) return r.methods.includes("*") ? `all of ${r.host}` : `${r.methods.join(" ")} on all of ${r.host}`;
  const last = words[words.length - 1];
  const topic = RULE_TOPICS[words.slice(-2).join("/")] || RULE_TOPICS[last];
  if (topic) return topic;
  if (!r.path.endsWith("/**")) return last;
  const prefix = `all of ${r.host}${r.path.slice(0, -3)}`;
  return r.methods.includes("*") ? prefix : `${r.methods.join(" ")} on ${prefix}`;
}

// presetFold compares a credential.put's allow and deny rules with each
// preset. The preset with the most identical rules matches when those are at
// least as many as the rules that differ from it; null means no preset matches
// and the dialog lists every rule. Display only: the action is unchanged.
function presetFold(action) {
  const key = (r) => v.canonicalize(r);
  let best = null;
  for (const served of presetCache || []) {
    // A preset with host templates compares as filled with the action's own
    // regions and buckets, on every service.
    const p = hasTemplates(served) ? { ...served, ...fillPreset(served, paramValues(served, action.allow)) } : served;
    const lists = {};
    let same = 0;
    let differ = 0;
    for (const k of ["allow", "deny"]) {
      const inPreset = new Set(p[k].map(key));
      const inAction = new Set(action[k].map(key));
      const added = action[k].filter((r) => !inPreset.has(key(r)));
      const removed = p[k].filter((r) => !inAction.has(key(r)));
      // An added rule on the host and path of a removed one is a changed rule.
      const changed = [];
      for (const r of [...added]) {
        const i = removed.findIndex((x) => x.host === r.host && x.path === r.path);
        if (i < 0) continue;
        changed.push({ from: removed.splice(i, 1)[0], to: r });
        added.splice(added.indexOf(r), 1);
      }
      const identical = action[k].filter((r) => inPreset.has(key(r)));
      lists[k] = { rules: action[k], identical, added, removed, changed, differs: new Map([...added.map((r) => [r, "not in preset"]), ...changed.map((c) => [c.to, "changed from preset"])]) };
      same += identical.length;
      differ += added.length + removed.length + changed.length;
    }
    if (same > 0 && same >= differ && (!best || same > best.same)) {
      best = { title: presetTitle(p), same, lists };
    }
  }
  return best;
}

// foldedRules shows one rule list against the matched preset: a sentence that
// says what the list allows or denies, every rule that differs from the
// preset, and the full list behind a button.
let foldSeq = 0;
function foldedRules(k, fold) {
  const l = fold.lists[k];
  const preset = `the ${fold.title} preset`;
  const topics = [...new Set(l.identical.map(ruleTopic))].join(", ");
  const n = l.rules.length;
  let sentence;
  if (!l.added.length && !l.changed.length && !l.removed.length) {
    sentence = `${count(n, "rule")}, identical to ${preset}: ${topics}.`;
  } else {
    const parts = [
      l.added.length ? `${l.added.length} added` : null,
      l.changed.length ? `${l.changed.length} changed` : null,
      l.removed.length ? `${count(l.removed.length, "preset rule")} removed` : null,
    ].filter(Boolean).join(", ");
    const head = l.identical.length ? `${l.identical.length} identical to ${preset} (${topics})` : `none identical to ${preset}`;
    sentence = `${count(n, "rule")}: ${head}; ${parts}. Every rule that differs from the preset is listed below.`;
  }
  const mark = (text) => h("span", { class: "badge warn" }, text);
  const differing = [
    ...l.added.map((r) => h("li", null, mark("not in preset"), " ", ruleText(r))),
    ...l.changed.map((c) => h("li", null, mark("changed from preset"), " ", ruleText(c.to), h("span", { class: "meta" }, ` (preset: ${c.from.methods.join(" ")})`))),
    ...l.removed.map((r) => h("li", null, mark("removed from preset"), " ", ruleText(r))),
  ];
  const id = `fold-${k}-${++foldSeq}`;
  const all = h("ul", { class: "plain fold-list", id, hidden: true }, l.rules.map((r) => h("li", null,
    l.differs.has(r) ? [mark(l.differs.get(r)), " "] : null, ruleText(r))));
  const word = k === "allow" ? "allow" : "deny";
  const toggle = h("button", { type: "button", class: "link fold-toggle", "aria-expanded": "false", "aria-controls": id, onclick: () => setFold(toggle, toggle.getAttribute("aria-expanded") !== "true") });
  toggle.dataset.show = `Show all ${count(n, `${word} rule`)}`;
  toggle.dataset.hide = `Hide the ${count(n, `${word} rule`)}`;
  toggle.textContent = toggle.dataset.show;
  return h("div", { class: "fold" },
    h("p", { class: "fold-summary" }, sentence),
    differing.length ? h("div", { class: "fold-differs" },
      h("p", { class: "fold-differs-title" }, `Differs from ${preset}`),
      h("ul", { class: "plain" }, differing)) : null,
    n ? toggle : null,
    all);
}

function setFold(toggle, open) {
  toggle.setAttribute("aria-expanded", String(open));
  toggle.textContent = open ? toggle.dataset.hide : toggle.dataset.show;
  toggle.parentElement.querySelector(".fold-list").hidden = !open;
}

// The tap dialog's view, "summary" or "every", kept per device. Storage can be
// unavailable; the dialog then opens as a summary.
const TAP_VIEW_KEY = "scro.tap_view";
function readTapView() {
  try {
    return localStorage.getItem(TAP_VIEW_KEY) === "every" ? "every" : "summary";
  } catch {
    return "summary";
  }
}
function writeTapView(view) {
  try {
    localStorage.setItem(TAP_VIEW_KEY, view);
  } catch {
    // Storage blocked: the choice lasts until the dialog closes.
  }
}

// viewSwitch switches every fold in body between the summary and every field.
function viewSwitch(body) {
  const buttons = [["summary", "Summary"], ["every", "Every field"]].map(([view, label]) => h("button", {
    type: "button",
    class: "secondary small",
    "data-view": view,
    onclick: () => {
      writeTapView(view);
      apply(view);
    },
  }, label));
  const apply = (view) => {
    for (const b of buttons) b.setAttribute("aria-pressed", String(b.dataset.view === view));
    for (const t of body.querySelectorAll(".fold-toggle")) setFold(t, view === "every");
  };
  apply(readTapView());
  return h("div", { class: "view-switch", role: "group", "aria-label": "Show rules as" }, buttons);
}

function factList(rows) {
  return h("dl", { class: "facts-dl" }, rows.flatMap(([k, val]) => [h("dt", null, k), h("dd", null, val)]));
}

// tapSteps names the taps of a flow that needs more than one, each of them
// required, so every dialog of the flow lists them: those done, marked done
// and with no button, the one it asks for, and those after. Its approve
// button carries its tap's name. extra(name) adds a tap the flow learns of
// midway, after the current one.
function tapSteps(names, { max = null } = {}) {
  const all = [...names];
  let n = 0;
  let upper = max;
  return {
    next: () => ({ n: ++n, names: [...all], ...(upper && upper > all.length ? { max: upper } : {}) }),
    extra: (name) => {
      upper = null;
      all.splice(n, 0, name);
    },
    exact: () => {
      upper = null;
    },
  };
}

// tapStepList shows where step is in its flow.
function tapStepList(step, withId = false) {
  const total = step.max && step.max > step.names.length ? `${step.names.length}–${step.max}` : String(step.names.length);
  return [
    h("p", { id: withId ? "tap-step" : null, class: "tap-step" }, `Passkey tap ${step.n} of ${total}`),
    h("ol", { class: "tap-steps", "aria-label": "The passkey taps of this change" }, step.names.map((name, i) => (i + 1 < step.n
      ? h("li", { class: "done" }, name, h("span", { class: "tap-done" }, " · done"))
      : h("li", i + 1 === step.n ? { "aria-current": "step" } : null, name)))),
  ];
}

// tap shows what the next passkey tap does and calls start() from the click
// itself, so the browser sees the WebAuthn call as a user gesture. rows are
// what the tap signs or creates. warnings stay in view under the intro, each a
// line the person reads before the tap. With danger, dangerRows lead in red
// and the approve button stays disabled until the person also ticks a second
// confirmation of them. The rows of what a tap signs carry a note that they
// are there to check, not to keep. The button names its action, never a bare
// Approve (D6): a tap of a flow its tap's name, any other its approveLabel.
const SIGNS_TITLE = "What this tap signs";
// cancelTap cancels the tap that waits for its Approve, if any.
let cancelTap = () => {};

function tap({ title, intro, rows = [], rowsTitle = SIGNS_TITLE, warnings = [], dangerRows = [], danger = false, deletes = false, foldable = false, step, prompt, describeApprove = false, approveLabel, decline }, start) {
  const dialog = $("tap");
  dialog.classList.toggle("deletes", deletes);
  const named = step ? step.names[step.n - 1] : approveLabel;
  // A tap that still waits when another starts is stale: cancel it, so its
  // flow ends instead of waiting forever.
  cancelTap();
  return new Promise((resolve, reject) => {
    let waiting = true;
    const cancel = () => {
      if (!waiting) return;
      waiting = false;
      reject(new Cancelled());
    };
    cancelTap = cancel;
    const close = () => dialog.close();
    const promptText = prompt || "";
    const approveDescribedBy = describeApprove ? [step && "tap-step", promptText && "tap-prompt"].filter(Boolean).join(" ") : "";
    const approve = h("button", { type: "button", id: "tap-approve", disabled: danger, "aria-describedby": approveDescribedBy || null, onclick: () => {
      if (!waiting) return;
      waiting = false;
      close();
      try {
        Promise.resolve(start()).then(resolve, reject);
      } catch (err) {
        reject(err);
      }
    } }, named || "Confirm with passkey");
    const dangerBlock = danger
      ? h("section", { class: "tap-danger", "aria-labelledby": "tap-danger-title" },
        h("h3", { id: "tap-danger-title", tabindex: "-1" }, "Changes that widen access"),
        dangerRows.length ? factList(dangerRows) : null,
        h("label", { class: "check confirm" },
          h("input", { type: "checkbox", onchange: (ev) => { approve.disabled = !ev.target.checked; } }),
          h("span", null, "I reviewed the changes in red and want them")))
      : null;
    let body = null;
    if (rows.length) {
      const facts = factList(rows);
      body = h("section", { class: "tap-body", "aria-label": rowsTitle },
        h("div", { class: "tap-body-head" },
          h("div", { class: "tap-body-title" },
            h("h3", null, rowsTitle),
            null),
          foldable ? viewSwitch(facts) : null),
        facts);
    }
    const cancelBtn = danger ? h("button", { type: "button", class: "secondary", onclick: () => cancelDialog(dialog) }, "Cancel") : null;
    // decline is the tap's No, such as Reject on a request: it runs in place of the prompt.
    const declineBtn = decline ? h("button", { type: "button", class: "secondary", id: "tap-decline", onclick: () => {
      if (!waiting) return;
      waiting = false;
      close();
      reject(new Declined());
    } }, decline) : null;
    fill(dialog, ...[
      h("header", { class: "tap-head" },
        step ? tapStepList(step, describeApprove) : null,
        h("h2", { id: "tap-title" }, title),
        h("p", { id: "tap-intro" }, intro || ""),
        warningBlock(warnings, "tap-warn")),
      dangerBlock,
      body,
      h("footer", { class: "tap-foot" },
        h("p", { id: describeApprove && promptText ? "tap-prompt" : null, class: "hint" }, promptText),
        h("div", { class: "row" }, approve, declineBtn, cancelBtn)),
    ].filter(Boolean));
    dialog.dataset.presentation = !danger && !foldable && rows.length <= 4 ? "sheet" : "view";
    dialog.setAttribute("aria-describedby", warnings.length ? "tap-intro tap-warn" : "tap-intro");
    dialog.oncancel = (ev) => {
      ev.preventDefault();
      close();
      cancel();
    };
    // Any other close cancels too; the close event of an earlier tap's
    // dialog, which fires after this one opened, does not.
    dialog.onclose = () => {
      if (!dialog.open) cancel();
    };
    showDialog(dialog);
    dialog.scrollTop = 0;
    if (danger) $("tap-danger-title").focus({ preventScroll: true });
    else approve.focus({ preventScroll: true });
  });
}

// ---- WebAuthn ----

const rpId = () => location.hostname;
const PASSKEY_WAIT = 120000;

// passkeySignal ends the passkey ask still open from an earlier tap, which is
// stale, and ends this one a little after its timeout, which a browser may
// let it outlive.
let passkeyAsk = null;
const platformPasskeys = new Set();
function passkeySignal() {
  if (passkeyAsk) passkeyAsk.abort();
  const ask = new AbortController();
  passkeyAsk = ask;
  setTimeout(() => ask.abort(), PASSKEY_WAIT + 5000);
  return ask.signal;
}

function getAssertion(challenge, credentialIds, prfByCredential) {
  const publicKey = {
    challenge,
    rpId: rpId(),
    userVerification: "required",
    timeout: PASSKEY_WAIT,
    allowCredentials: credentialIds.map((id) => ({ type: "public-key", id: v.fromB64u(id) })),
  };
  if (prfByCredential) publicKey.extensions = { prf: { evalByCredential: prfByCredential } };
  return navigator.credentials.get({ publicKey, signal: passkeySignal() });
}

// createPasskey asks for a new passkey. prfSalt is null for one that
// approves only, which needs no PRF extension.
function createPasskey(name, prfSalt, excludeIds) {
  const extensions = prfSalt ? { prf: { eval: { first: prfSalt } } } : {};
  return navigator.credentials.create({
    signal: passkeySignal(),
    publicKey: {
      rp: { id: rpId(), name: "scro" },
      user: { id: v.randomBytes(16), name, displayName: name },
      // The registration's challenge is the page's choice (docs/formats.md);
      // possession over the action's challenge is the proof.
      challenge: v.randomBytes(32),
      pubKeyCredParams: [
        { type: "public-key", alg: -7 },
        { type: "public-key", alg: -8 },
      ],
      authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
      attestation: "none",
      excludeCredentials: excludeIds.map((id) => ({ type: "public-key", id: v.fromB64u(id) })),
      timeout: PASSKEY_WAIT,
      extensions,
    },
  });
}

// The exact shapes internal/webauthn accepts. Never toJSON(): it carries
// clientExtensionResults, which holds the PRF output.
function assertionJSON(cred) {
  const r = cred.response;
  return {
    credential_id: v.b64u(cred.rawId),
    client_data_json: v.b64u(r.clientDataJSON),
    authenticator_data: v.b64u(r.authenticatorData),
    signature: v.b64u(r.signature),
  };
}

function registrationJSON(cred) {
  const r = cred.response;
  const publicKey = typeof r.getPublicKey === "function" ? r.getPublicKey() : null;
  const alg = typeof r.getPublicKeyAlgorithm === "function" ? r.getPublicKeyAlgorithm() : 0;
  if (!publicKey || (alg !== -7 && alg !== -8)) {
    throw new PageError("unsupported_passkey", "the new passkey is not ES256 or Ed25519, or this browser cannot export its public key");
  }
  return {
    credential_id: v.b64u(cred.rawId),
    client_data_json: v.b64u(r.clientDataJSON),
    authenticator_data: v.b64u(r.getAuthenticatorData()),
    public_key: v.b64u(publicKey),
    alg,
  };
}

const NEW_PASSKEY_PRF_UNSUPPORTED = "This passkey can’t unlock the vault because it didn’t provide WebAuthn PRF. Try a hardware security key with PRF in a compatible browser, or a platform passkey that supports PRF. If your password manager saved a passkey during this attempt, delete only that new passkey before trying again.";

function prfOutput(cred, message = "the passkey returned no PRF output; use an authenticator with the WebAuthn PRF extension") {
  const prf = cred.getClientExtensionResults().prf;
  const first = prf && prf.results && prf.results.first;
  if (!first) throw new PageError("prf_unsupported", message);
  return new Uint8Array(first);
}

// ---- flows ----

let status = null;
let vaultReadGeneration = 0;
let credentials = [];
let jwtTrusts = [];
let jwtTrustPresets = [];
// retiredIds are the ids of deleted credentials, which the page never
// assigns again (C149).
let retiredIds = [];

// newCredentialId draws a vault-assigned credential id, `{prefix}-{suffix}`
// (C149), that no stored credential has, no deleted one had and more does
// not hold. prefix is the preset's name, or "custom".
const newCredentialId = (prefix, more = []) =>
  v.assignCredentialId(prefix, (id) => credentials.some((c) => c.id === id) || retiredIds.includes(id) || more.includes(id));

// credentialName shows a credential by its id, with its display label beside
// it when it has one. The label is a note that decides nothing, so the id is
// always shown with it.
const credentialName = (c) => (c && c.label ? [mono(c.id), ` (${c.label})`] : mono(c ? c.id : ""));

// The highest state_seq this approver device has seen. A decrease means
// state.json was replaced by an older copy (D82). Storage can be unavailable;
// the check then covers only this page load.
const STATE_SEQ_KEY = "scro.state_seq";
let seenStateSeq = 0;
function readSeenStateSeq() {
  try {
    return Number(localStorage.getItem(STATE_SEQ_KEY)) || 0;
  } catch {
    return seenStateSeq;
  }
}
function writeSeenStateSeq(n) {
  seenStateSeq = n;
  try {
    localStorage.setItem(STATE_SEQ_KEY, String(n));
  } catch {
    // Storage blocked: keep the in-memory value.
  }
}

function checkStateSeq(s) {
  const box = $("state-warning");
  if (s.setup_needed) {
    box.hidden = true;
    return;
  }
  const seen = Math.max(readSeenStateSeq(), seenStateSeq);
  if (s.state_seq < seen) {
    fill(box,
      h("strong", null, "State rolled back? "),
      `This device last saw state ${seen}; the proxy process now reports state ${s.state_seq}. `
        + "Someone may have restored an older state.json, which can bring back revoked machines or removed rules. ",
      h("button", { type: "button", class: "secondary", onclick: () => {
        writeSeenStateSeq(s.state_seq);
        box.hidden = true;
      } }, "I restored it on purpose"),
    );
    box.hidden = false;
    return;
  }
  box.hidden = true;
  writeSeenStateSeq(s.state_seq);
}

// wrappedVaultKeys are the vault keys this page can unwrap: each wrapped
// under a passkey's PRF. A scro app passkey's is sealed to its unwrap key,
// which only the app holds, so the page leaves it out.
async function wrappedVaultKeys() {
  const { wrapped_vault_keys: all } = await api("GET", "/v1/wrapped-vault-keys");
  if (!all.length) throw new PageError("not_set_up", "the vault has no passkey");
  const wks = all.filter((w) => w.prf_salt);
  if (!wks.length) throw new PageError("app_only", "only the scro app's passkeys unlock this vault; unlock in the app");
  return wks;
}

function prfInputs(wks) {
  return Object.fromEntries(wks.map((w) => [w.credential_id, { first: v.fromB64u(w.prf_salt) }]));
}

async function unwrapWith(cred, wks) {
  const id = v.b64u(cred.rawId);
  const wk = wks.find((w) => w.credential_id === id);
  if (!wk) throw new PageError("unknown_passkey", "the passkey that answered wraps no vault key here");
  const kek = await v.deriveKEK(prfOutput(cred));
  try {
    return await v.unwrapVaultKey(kek, v.fromB64u(wk.wrapped_vault_key));
  } catch {
    throw new PageError("unwrap_failed", "this passkey's PRF output does not unwrap its wrapped vault key");
  } finally {
    kek.fill(0);
  }
}

const READ_KEY_TAP = "Read the vault key";

// readVaultKey evaluates an existing passkey's PRF and unwraps the vault key in
// this browser. Nothing is signed or sent. why says what the key is for and
// next what the following tap does.
async function readVaultKey(wks, step, why, next, prompt) {
  const cred = await tap(
    {
      title: "Read the vault key",
      step,
      intro: `Your passkey unwraps the vault key here on this device, ${why} Nothing is signed or sent to the proxy process, and the page forgets the key when this flow ends. ${next}`,
      prompt: prompt || "Follow your device's passkey prompt.",
      describeApprove: Boolean(prompt),
    },
    () => byUnlocks("read the vault key", () => getAssertion(v.randomBytes(32), wks.map((w) => w.credential_id), prfInputs(wks))),
  );
  return unwrapWith(cred, wks);
}

// createTap shows the create tap and creates the passkey: one that unlocks
// with prfSalt, one that approves only without (null).
function createTap(name, prfSalt, excludeIds, step, prompt) {
  return tap(
    {
      title: "Create a passkey",
      step,
      intro: "Your device asks where to save the new passkey: this device, a phone nearby, or a security key.",
      rows: [["Passkey name", name], ["Kind", prfSalt ? "unlocks" : "approves only"], ["Relying party", h("span", { translate: "no" }, rpId())]],
      rowsTitle: "The new passkey",
      prompt: prompt || "Follow your device's prompt to create the passkey.",
      describeApprove: Boolean(prompt),
    },
    () => createPasskey(name, prfSalt, excludeIds),
  );
}

const NEW_KEY_TAP = "Read the new passkey's key";

// newPasskeyKEK creates a passkey that unlocks and returns its registration
// and KEK. It asks for one more tap when the authenticator does not evaluate
// PRF at create.
async function newPasskeyKEK(name, prfSalt, excludeIds, steps, { createPrompt, readPrompt } = {}) {
  const created = await createTap(name, prfSalt, excludeIds, steps.next(), createPrompt);
  const reg = registrationJSON(created);
  if (created.authenticatorAttachment === "platform") platformPasskeys.add(reg.credential_id);
  const prf = created.getClientExtensionResults().prf;
  let out = prf && prf.results && prf.results.first ? new Uint8Array(prf.results.first) : null;
  if (!out) {
    if (!prf || prf.enabled !== true) {
      throw new PageError("prf_unsupported", NEW_PASSKEY_PRF_UNSUPPORTED);
    }
    steps.extra(NEW_KEY_TAP);
    const cred = await tap(
      {
        title: NEW_KEY_TAP,
        step: steps.next(),
        intro: "This authenticator gives its PRF output only on a second tap. It derives the new passkey's KEK on this device. Nothing is signed or sent.",
        ...(readPrompt ? { rows: [["Passkey name", name]], rowsTitle: "The new passkey", describeApprove: true } : {}),
        prompt: readPrompt || "Tap the new passkey.",
      },
      () => getAssertion(v.randomBytes(32), [reg.credential_id], { [reg.credential_id]: { first: prfSalt } }),
    );
    out = prfOutput(cred, NEW_PASSKEY_PRF_UNSUPPORTED);
  } else if (steps.exact) {
    steps.exact();
  }
  try {
    return { reg, kek: await v.deriveKEK(out) };
  } finally {
    out.fill(0);
  }
}

// challengeFor gets a challenge for action and checks it against the action
// this page built, so a tap never signs a different action.
async function challengeFor(action, { cookieFree = false, resetCode = null, noRedirect = false } = {}) {
  const canonical = v.canonicalBytes(action);
  // Under operator-reset v5, reset_code is carried ONLY on vault.reset_enroll and
  // omitted completely on every other action kind.
  const reqBody = action.kind === "vault.reset_enroll" && typeof resetCode === "string" && resetCode.length > 0
    ? { action, reset_code: resetCode }
    : { action };
  const issued = await api("POST", "/v1/challenges", reqBody, { cookieFree, noRedirect });
  const nonce = v.fromB64u(issued.nonce);
  const challenge = await v.challenge(canonical, nonce);
  if (v.b64u(challenge) !== issued.challenge) {
    throw new PageError("challenge_mismatch", "the proxy process returned a challenge for a different action; nothing was signed");
  }
  const out = { nonce: issued.nonce, challenge };
  if (action.kind === "vault.reset_enroll") {
    out.wrappedVaultKeys = dk.parseResetChallengeWrappedKeys(issued.wrapped_vault_keys);
  }
  return out;
}

function passkeyIds() {
  return (status?.passkeys || []).map((p) => p.credential_id);
}

// The passkeys that unlock (C2): only they unlock the vault, read the vault
// key, add or remove passkeys, and sign the kinds in WIDENING.
function unlocksPasskeys() {
  return status.passkeys.filter((p) => p.kind === "unlocks");
}

function unlocksIds() {
  return unlocksPasskeys().map((p) => p.credential_id);
}

// The kinds only a passkey that unlocks signs, since each widens what an
// agent can do with the stored credentials (C275), by what completes
// "Only a passkey that unlocks can …". The proxy process refuses them from a
// passkey that approves only (checkSignerKind).
const WIDENING = {
  "token.mint": "add a machine",
  "token.replace": "replace a machine's token",
  "token.renew": "renew a machine's token",
  "token.set_credentials": "change a machine's credentials",
  "token.set_cidrs": "change a machine's addresses",
  "token.set_canary_policy": "change a machine's breach-detection policy",
  "canary.rotate_remote": "retire enrolled breach canaries",
  "credential.put": "store a credential",
  "credential.put_many": "store credentials",
  "credential.add": "store a credential",
  "credential.add_many": "store credentials",
  "credential.replace": "replace a credential",
  "credential.set_rules": "change a credential's rules",
  "credential.set_tokens": "give a credential to a machine",
  "jwt_trust.put": "add or change a cloud job",
  "jwt_trust.remove": "remove a cloud job",
  "pg_target.put": "add or change a PostgreSQL target",
  "pg_target.remove": "remove a PostgreSQL target",
  "ssh_key.generate": "make an SSH key",
  "ssh_target.put": "add or change an SSH target",
  "ssh_target.delete": "delete an SSH target",
  "block.lift": "lift a block",
};

// unlocksPrompt asks for a passkey that unlocks, by name.
const unlocksPrompt = () => `Needs a passkey that unlocks: ${unlocksPasskeys().map((p) => p.name).join(", ")}.`;

// byUnlocks runs a WebAuthn call that only a passkey that unlocks may
// answer, and says why when none did. what completes "Only a passkey that
// unlocks can …".
async function byUnlocks(what, call) {
  try {
    return await call();
  } catch (err) {
    if (err && err.name === "NotAllowedError") {
      throw new PageError("passkey_cancelled", `no passkey that unlocks answered: the prompt was cancelled or timed out, or this device holds only a passkey that approves only. Only a passkey that unlocks can ${what}: ${unlocksPasskeys().map((p) => p.name).join(", ")}`);
    }
    throw err;
  }
}

// The button of each change's tap, by the verb of its action (D6). A change of
// several taps names each tap instead (tapSteps).
const TAP_VERBS = {
  "vault.unlock": "Unlock with passkey",
  "vault.extend": "Extend with passkey",
  "vault.lock": "Lock with passkey",
  "vault.read": "Read with passkey",
  "ca.replace": "Replace with passkey",
  "credential.put": "Store with passkey",
  "credential.add": "Store with passkey",
  "credential.add_many": "Store with passkey",
  "credential.replace": "Replace with passkey",
  "credential.put_many": "Store with passkey",
  "credential.delete": "Delete with passkey",
  "credential.set_folder": "Move with passkey",
  "credential.set_label": "Change the label with passkey",
  "credential.set_rules": "Change the rules with passkey",
  "credential.set_env": "Change the names with passkey",
  "credential.set_tokens": "Change the machines with passkey",
  "token.mint": "Add with passkey",
  "token.revoke": "Revoke with passkey",
  "token.renew": "Renew with passkey",
  "token.set_credentials": "Change the credentials with passkey",
  "token.set_label": "Change the label with passkey",
  "token.set_cidrs": "Change the CIDRs with passkey",
  "token.set_alerts": "Change the alerts with passkey",
  "token.set_canary_policy": "Save policy with passkey",
  "canary.ack_incident": "Acknowledge with passkey",
  "canary.rotate_remote": "Retire decoys with passkey",
  "passkey.remove": "Remove with passkey",
  "security.cancel": "Cancel with passkey",
  "security.finish": "Finish with passkey",
  "intake.open": "Open the intake with passkey",
  "intake.cancel": "Close the intake with passkey",
  "jwt_trust.put": "Save with passkey",
  "jwt_trust.remove": "Remove with passkey",
  "pg_target.put": "Save with passkey",
  "pg_target.remove": "Remove with passkey",
  "ssh_key.generate": "Make with passkey",
  "ssh_target.put": "Save with passkey",
  "ssh_target.delete": "Delete with passkey",
  "block.lift": "Lift with passkey",
};

// DELETES are the kinds that delete for good: their approve button is red.
const DELETES = new Set(["token.revoke", "jwt_trust.remove", "credential.delete", "passkey.remove", "ssh_target.delete"]);

// signed runs the common case: show the action, one assertion by any passkey,
// post. The action's mint note warnings stay in view; title and intro replace
// the kind's; contextRows go before the action's members; with danger, dangerRows lead in red and need a second
// confirmation. needsUnlocks names what only a passkey that unlocks may sign,
// and asks only those; a kind in WIDENING asks only those too. only names the
// one passkey that may sign, by id.
async function signed(action, { extra = {}, contextRows = [], dangerRows = [], danger = false, step, notes, title: titleOverride, intro: introOverride, needsUnlocks, approveLabel, only, warning, decline } = {}) {
  const { title, intro, rows, foldable } = await describeAction(action, notes);
  const warnings = warning ? [warning] : action.kind.startsWith("credential.") ? actionMintWarnings(await loadPresets(), action) : [];
  const ch = await challengeFor(action);
  const unlocksOnly = needsUnlocks === false ? false : (needsUnlocks || WIDENING[action.kind]);
  const assert = () => getAssertion(ch.challenge, only ? [only] : unlocksOnly ? unlocksIds() : passkeyIds());
  const onlyName = only ? (status.passkeys.find((p) => p.credential_id === only) || { name: "the passkey that started it" }).name : null;
  const prompt = onlyName ? `Then confirm with ${onlyName}, the passkey that started it.` : unlocksOnly ? unlocksPrompt() : undefined;
  const cred = await tap(
    { title: titleOverride || title, intro: introOverride || intro, step, rows: [...contextRows, ...rows], warnings, dangerRows, danger, deletes: DELETES.has(action.kind), foldable, prompt, approveLabel: approveLabel || TAP_VERBS[action.kind], decline },
    unlocksOnly ? () => byUnlocks(unlocksOnly, assert) : assert,
  );
  const payload = { action, nonce: ch.nonce, assertion: assertionJSON(cred), ...extra };
  await attachActionDeviceProof(action, ch.nonce, payload);
  const done = await api("POST", "/v1/actions", payload);
  applyConfirmedAction(action);
  return done;
}

// applyConfirmedAction applies a confirmed action to the in-memory lists and
// visible views right away; the refresh after the action confirms the rest.
function applyConfirmedAction(action) {
  if (action.kind === "token.revoke") {
    keepListFocus("token-list", () => renderTokens(tokens.filter((t) => t.id !== action.id)));
  } else if (action.kind === "jwt_trust.remove") {
    jwtTrusts = jwtTrusts.filter((t) => t.id !== action.id);
    keepListFocus("jwt-trust-list", renderJwtTrusts);
  } else {
    const next = applyCredentialAction(credentials, action, new Date().toISOString());
    if (next !== credentials) {
      keepListFocus("credential-list", () => renderCredentials(next));
      if (action.kind === "credential.delete" || action.kind === "credential.set_folder") renderDrafts();
    }
  }
}

// keepListFocus draws a list again without losing the focus inside it: it
// stays on the same control, or moves to the row that took its place, or to
// the view's Add button once the list is empty.
function keepListFocus(id, draw) {
  const el = $(id);
  const active = document.activeElement;
  const controls = () => [...el.querySelectorAll("button, summary")];
  const nameOf = (control) => control.getAttribute("aria-label") || control.textContent;
  const rows = () => [...el.querySelectorAll("li:not(.folder-row)")];
  const inside = active !== null && el.contains(active);
  const name = inside ? nameOf(active) : "";
  const nth = inside ? controls().filter((c) => nameOf(c) === name).indexOf(active) : -1;
  const row = inside ? rows().indexOf(active.closest("li")) : -1;
  draw();
  if (!inside || el.contains(document.activeElement)) return;
  const left = rows();
  const next = controls().filter((c) => nameOf(c) === name)[nth]
    || left[Math.min(Math.max(row, 0), left.length - 1)]?.querySelector("button")
    || [...el.closest(".view").querySelectorAll(".view-head .fab")].find((b) => !b.hidden);
  next?.focus({ preventScroll: true });
}

async function setup(ev) {
  const form = ev.target;
  const hosted = status?.hosted_setup === true;
  const code = v.setupInput(form.code.value, hosted);
  const name = form.passkey_name.value.trim();
  const codeProblem = code ? "" : hosted ? "Open a current claim link to set up the vault." : "the setup code is 26 letters and digits 2–7, as printed in the proxy process log";
  markField(form.code, "setup-code-error", codeProblem, true);
  if (codeProblem) throw new PageError("setup_code", codeProblem);
  const nameProblem = name ? "" : "name this passkey";
  markField(form.passkey_name, "setup-name-error", nameProblem, true);
  if (nameProblem) throw new PageError("bad_request", nameProblem);
  const vaultKey = v.randomBytes(v.VAULT_KEY_SIZE);
  const prfSalt = v.randomBytes(v.PRF_SALT_SIZE);
  try {
    const steps = tapSteps(["Create the passkey", "Set up the vault"]);
    const { reg, kek } = await newPasskeyKEK(name, prfSalt, [], steps);
    let action;
    let passkeyMAC;
    let derivedVaultId = null;
    try {
      const wrapped = await v.wrapVaultKey(kek, vaultKey);
      const rawVaultCheck = await v.sealVaultCheck(vaultKey);
      derivedVaultId = v.hex(await v.sha256(rawVaultCheck));
      action = {
        kind: "vault.setup",
        credential_id: reg.credential_id,
        name,
        public_key: reg.public_key,
        alg: reg.alg,
        prf_salt: v.b64u(prfSalt),
        wrapped_vault_key: v.b64u(wrapped),
        vault_check: v.b64u(rawVaultCheck),
      };
      if (status?.enforcement_mode === "uninitialized" || r21Ctx()) {
        const devKey = await dk.ensureDeviceKey();
        action.setup_auth_digest = await dk.setupAuthDigest(code);
        action.device_id = devKey.deviceId;
        action.device_key_alg = dk.BROWSER_KEY_ALG;
        action.device_public_key = devKey.publicKeyB97;
        action.device_kind = "browser";
      }
      // The proxy process cannot MAC the first passkey record: it never sees the vault
      // key at setup. This page can, and the first unlock checks it (D76).
      passkeyMAC = await v.recordMAC(vaultKey, v.passkeyMACMessage({
        credential_id: v.fromB64u(reg.credential_id),
        name,
        public_key: v.fromB64u(reg.public_key),
        alg: reg.alg,
        prf_salt: prfSalt,
        wrapped_vault_key: wrapped,
        // The proxy process records the BE flag of the registration (C280).
        backup_eligible: v.backupEligible(v.fromB64u(reg.authenticator_data)),
      }));
    } finally {
      kek.fill(0);
    }
    const { title, intro, rows } = await describeAction(action);
    const ch = await challengeFor(action);
    const possession = await tap(
      { title, intro, rows, step: steps.next(), prompt: "Tap the new passkey to prove you hold it." },
      () => getAssertion(ch.challenge, [reg.credential_id]),
    );
    const setupBody = {
      action,
      nonce: ch.nonce,
      registration: reg,
      possession: assertionJSON(possession),
      setup_code: code,
      passkey_mac: v.b64u(passkeyMAC),
    };
    await attachActionDeviceProof(action, ch.nonce, setupBody, { vaultIdOverride: derivedVaultId });
    await api("POST", "/v1/actions", setupBody);
  } finally {
    vaultKey.fill(0);
  }
  form.reset();
  notice("The vault is set up and locked. Next: unlock it.");
  keepNotice();
  location.hash = "#vault";
}

// openWindow unlocks the vault for the duration field picks, with one tap of
// a passkey that unlocks, and returns that duration. A duration the field
// refuses stops it before any tap, with null; the field says what to fix.
async function openWindow(field) {
  const duration = field.checked();
  if (duration === null) return null;
  const action = { kind: "vault.unlock", duration_s: duration };
  const wks = await wrappedVaultKeys();
  const { title, intro, rows } = await describeAction(action);
  const ch = await challengeFor(action);
  const cred = await tap({ title, intro, rows, approveLabel: TAP_VERBS["vault.unlock"] }, () => byUnlocks("unlock the vault", () => getAssertion(ch.challenge, wks.map((w) => w.credential_id), prfInputs(wks))));
  const vaultKey = await unwrapWith(cred, wks);
  try {
    const unlockBody = { action, nonce: ch.nonce, assertion: assertionJSON(cred), vault_key: v.b64u(vaultKey) };
    await attachActionDeviceProof(action, ch.nonce, unlockBody);
    await api("POST", "/v1/actions", unlockBody);
    if (cred.authenticatorAttachment === "platform") platformPasskeys.add(v.b64u(cred.rawId));
  } finally {
    vaultKey.fill(0);
  }
  return duration;
}

async function unlock() {
  const duration = await openWindow(unlockField);
  if (duration === null) throw new Cancelled();
  notice(`The vault is unlocked for ${fmtDuration(duration)}.`);
  linkWaits = Boolean(linked);
}

// extend sets the open window's end with one tap of a passkey that unlocks;
// the vault key stays in the proxy process.
async function extend() {
  const duration = extendField.checked();
  if (duration === null) throw new Cancelled();
  await signed({ kind: "vault.extend", duration_s: duration }, { needsUnlocks: "extend the window" });
  $("extend-dialog").close();
  notice(`The window now ends about ${fmtTime(Date.now() + duration * 1000)}.`);
}

// initTapColours keeps the passkey buttons black on this device when the
// person ticks Black passkey buttons on the Vault tab.
const TAPS_BLACK_KEY = "scro.taps_black";
function initTapColours() {
  let black = false;
  try {
    black = localStorage.getItem(TAPS_BLACK_KEY) === "1";
  } catch {
    // Storage blocked: the buttons keep their colours.
  }
  document.documentElement.classList.toggle("taps-black", black);
  const box = $("taps-black");
  box.checked = black;
  box.addEventListener("change", () => {
    document.documentElement.classList.toggle("taps-black", box.checked);
    try {
      if (box.checked) localStorage.setItem(TAPS_BLACK_KEY, "1");
      else localStorage.removeItem(TAPS_BLACK_KEY);
    } catch {
      // Storage blocked: the choice lasts until the page closes.
    }
  });
}

// initTextSize scales type on this device from the Vault tab (O2-a).
const TEXT_SIZE_KEY = "scro-vault-text-size";
const TEXT_SIZES = new Set(["small", "default", "large", "larger"]);
function applyTextSize(size) {
  const clean = TEXT_SIZES.has(size) ? size : "default";
  if (clean === "default") delete document.documentElement.dataset.textSize;
  else document.documentElement.dataset.textSize = clean;
  return clean;
}
function initTextSize() {
  let saved = "default";
  try {
    saved = applyTextSize(localStorage.getItem(TEXT_SIZE_KEY) || "default");
  } catch {
    saved = applyTextSize("default");
  }
  const select = $("text-size");
  if (!select) return;
  select.value = saved;
  select.addEventListener("change", () => {
    const picked = applyTextSize(select.value);
    try {
      if (picked === "default") localStorage.removeItem(TEXT_SIZE_KEY);
      else localStorage.setItem(TEXT_SIZE_KEY, picked);
    } catch {
      // Storage blocked: choice lasts until the page closes.
    }
  });
}

// initLongPressTips delegates touch long-press tooltips across static and
// dynamic icon buttons and FABs, cancelling on scroll and dismissing on Escape (V13).
function initLongPressTips() {
  const selector = ".icon-button[data-tip], button.fab[data-tip]";
  let pressTimer = null;
  let hideTimer = null;
  let pressed = null;
  let shownBtn = null;
  let startX = 0;
  let startY = 0;
  const clearTips = () => {
    clearTimeout(hideTimer);
    hideTimer = null;
    for (const el of document.querySelectorAll(".tip-open")) el.classList.remove("tip-open");
  };
  const stopPress = () => {
    clearTimeout(pressTimer);
    pressTimer = null;
    pressed = null;
  };
  document.addEventListener("pointerdown", (ev) => {
    if (ev.pointerType !== "touch") return;
    const b = ev.target instanceof Element ? ev.target.closest(selector) : null;
    if (!b) return;
    stopPress();
    shownBtn = null;
    pressed = b;
    startX = ev.clientX;
    startY = ev.clientY;
    pressTimer = setTimeout(() => {
      pressTimer = null;
      shownBtn = b;
      clearTips();
      b.classList.add("tip-open");
      hideTimer = setTimeout(() => {
        b.classList.remove("tip-open");
        hideTimer = null;
      }, 1500);
    }, 450);
  });
  document.addEventListener("pointermove", (ev) => {
    if (!pressTimer) return;
    if (Math.hypot(ev.clientX - startX, ev.clientY - startY) > 10) stopPress();
  });
  for (const type of ["pointerup", "pointercancel"]) document.addEventListener(type, stopPress);
  document.addEventListener("click", (ev) => {
    const b = ev.target instanceof Element ? ev.target.closest(selector) : null;
    if (!b || b !== shownBtn) return;
    shownBtn = null;
    ev.preventDefault();
    ev.stopImmediatePropagation();
  }, true);
  document.addEventListener("contextmenu", (ev) => {
    if (ev.target instanceof Element && ev.target.closest(selector)) ev.preventDefault();
  });
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") clearTips();
  });
}

async function lock() {
  await signed({ kind: "vault.lock" });
  // The vault's own view says so where it unlocks again.
  if (currentView().sub !== "vault") notice("The vault is locked.");
}

function caSummaryText(s) {
  if (!s || !s.ca_curve) return "";
  const fp = s.ca_sha256 ? ` · SHA-256 ${s.ca_sha256.slice(0, 12)}…` : "";
  return `ECDSA ${s.ca_curve}${fp}`;
}

const legacyCA = (s) => Boolean(s) && s.ca_curve === "P-256";
const LEGACY_CA = "Older P-256 CA. Replace to move to P-384.";

function renderNetworkSubstrate(s) {
  const card = $("network-substrate-card");
  if (!card) return;
  const sub = s && s.network_substrate;
  const hasCA = Boolean(sub && sub.upstream_ca && sub.upstream_ca.cert_count > 0);
  const hasProxy = Boolean(sub && typeof sub.upstream_proxy_url === "string" && sub.upstream_proxy_url.length > 0);
  const cidrs = sub && Array.isArray(sub.jwks_allow_cidrs) ? sub.jwks_allow_cidrs.filter((c) => typeof c === "string" && c.length > 0) : [];
  const hasCIDRs = cidrs.length > 0;
  if (!hasCA && !hasProxy && !hasCIDRs) {
    card.hidden = true;
    fill(card);
    return;
  }
  const rows = [];
  if (hasCA) {
    const ca = sub.upstream_ca;
    const sha = typeof ca.sha256 === "string" ? ca.sha256 : "";
    const fp = sha.length >= 12 ? `sha256:${sha.slice(0, 8)}…${sha.slice(-4)}` : sha ? `sha256:${sha}` : "";
    const parts = [
      ca.label || "custom CA bundle",
      count(ca.cert_count, "cert"),
      fp,
    ].filter(Boolean);
    rows.push(
      h("li", { class: "substrate-row" },
        h("div", { class: "substrate-info" },
          h("span", { class: "substrate-k" }, "Custom upstream CA"),
          h("span", { class: "substrate-v mono", translate: "no" }, parts.join(" · "))),
        h("span", { class: "badge ok" }, "Loaded")),
    );
  }
  if (hasProxy) {
    rows.push(
      h("li", { class: "substrate-row" },
        h("div", { class: "substrate-info" },
          h("span", { class: "substrate-k" }, "Upstream egress proxy"),
          h("span", { class: "substrate-v mono", translate: "no" }, sub.upstream_proxy_url)),
        h("span", { class: "badge" }, "Chained")),
    );
  }
  if (hasCIDRs) {
    rows.push(
      h("li", { class: "substrate-row" },
        h("div", { class: "substrate-info" },
          h("span", { class: "substrate-k" }, "Internal OIDC / JWKS allowlist"),
          h("span", { class: "substrate-v mono", translate: "no" }, cidrs.join(", ")),
          h("span", { class: "meta" }, "OIDC/JWKS fetchers only — general SSRF guard intact")),
        h("span", { class: "badge outline" }, "Scoped")),
    );
  }
  const cmdRow = (caption, command) => {
    const [copyBtn] = copyButton(`Copy ${caption}`, () => command, { tip: "Copy command" });
    copyBtn.className = "secondary substrate-copy";
    return h("div", { class: "substrate-cmd-item" },
      h("span", { class: "substrate-cmd-caption" }, caption),
      h("div", { class: "substrate-cmd-box" },
        h("code", { translate: "no" }, command),
        copyBtn));
  };
  card.hidden = false;
  fill(card,
    h("div", { class: "substrate-head" },
      h("h2", null, "Upstream egress & trust"),
      h("span", { class: "badge outline" }, "Read-only")),
    h("ul", { class: "substrate-list", "aria-label": "Corporate network overrides" }, ...rows),
    h("div", { class: "substrate-cmds" },
      cmdRow("Agent machine", "scro doctor"),
      cmdRow("Vault host", "SCRO_PROXY_DATA_DIR=/var/lib/scro scro-proxy audit verify")),
  );
}

function renderCA(s) {
  const card = $("ca-card");
  if (!card) return;
  const summary = $("ca-summary");
  const warn = $("ca-warn");
  const text = caSummaryText(s);
  summary.textContent = text;
  summary.hidden = !text;
  warn.textContent = legacyCA(s) ? LEGACY_CA : "";
  warn.hidden = !legacyCA(s);
}

async function activeCAInfo() {
  const res = await fetch("/v1/status", {
    method: "GET",
    cache: "no-store",
    credentials: "same-origin",
    redirect: "error",
    signal: AbortSignal.timeout(API_WAIT),
  });
  if (res.redirected || !res.ok) return null;
  if (res.url !== `${location.origin}/v1/status`) return null;
  const data = await res.json();
  if (!data || typeof data.ca_sha256 !== "string") return null;
  if (typeof data.ca_hash !== "string" || !/^[0-9a-f]{8}$/.test(data.ca_hash)) return null;
  return { sha256: data.ca_sha256, hash: data.ca_hash };
}

async function loadFetchedCA() {
  try {
    const [pem, active] = await Promise.all([caPEM(), activeCAInfo()]);
    if (!active) return { ca: null, caWrite: null, caSha: null, caHash: null };
    const caWrite = caWriteLines(pem, active.hash);
    const fetchedSha = caWrite ? await caSha256(pem) : null;
    const caSha = rm.verifiedForwarderCaSha(fetchedSha, active.sha256);
    return {
      ca: caSha ? withEnvLockShell([caWrite]) : null,
      caWrite: caSha ? caWrite : null,
      caSha,
      caHash: caSha ? active.hash : null,
    };
  } catch {
    return { ca: null, caWrite: null, caSha: null, caHash: null };
  }
}

function forwarderRefreshBlock(caSha, agentId, onRetry, loading = false) {
  const cmd = rm.forwarderRefreshCommand(caSha, agentId);
  if (cmd) {
    return [
      h("p", null, h("strong", null, "Token forwarder: "),
        "from an admin terminal (not an agent's), run this and replace ", h("code", { translate: "no" }, "NAME"),
        agentId ? ":" : [" (add ", h("code", { translate: "no" }, "--agent ID"), " if that user has several):"]),
      codeBox("Command that refreshes the token forwarder CA", "Copy the forwarder CA command", cmd),
    ];
  }
  return [
    h("p", null, h("strong", null, "Token forwarder: "),
      loading
        ? "reading the proxy CA hash…"
        : "could not verify the proxy CA hash, so the copyable refresh command is withheld."),
    loading
      ? null
      : h("button", { type: "button", class: "secondary small", onclick: onRetry }, "Retry reading proxy CA"),
  ];
}

async function showCACommandDialog(replaced) {
  const slot = h("div", null);
  let seq = 0;
  const render = ({ ca, caSha }, loading = false) => {
    const restartHint = h("p", { class: "hint" }, "Restart long-running clients that retain proxy trust (such as MCP servers and running agents). New commands through scro run or after reloading the env file use the replaced CA.");
    if (!ca || !caSha) {
      fill(slot,
        h("p", null, loading
          ? waitLine("Reading and verifying the proxy CA…")
          : "Could not verify the proxy CA against the active vault fingerprint, so the direct and token forwarder commands are withheld."),
        loading
          ? null
          : h("button", { type: "button", class: "secondary small", onclick: () => { void reload(); } }, "Retry reading proxy CA"),
        restartHint);
      return;
    }
    fill(slot,
      h("p", null, h("strong", null, "Direct machines: "), "paste this there. It writes ", h("code", { translate: "no" }, "~/.config/scro/ca.pem"),
        " and leaves the env files as they are."),
      codeBox("Command that writes the proxy CA", "Copy the CA command", ca),
      ...forwarderRefreshBlock(caSha, null, () => { void reload(); }, false),
      restartHint);
  };
  const reload = async () => {
    const gen = ++seq;
    render({ ca: null, caSha: null }, true);
    const fetched = await loadFetchedCA();
    if (gen !== seq) return;
    render(fetched, false);
  };
  const initial = await loadFetchedCA();
  render(initial, false);
  openSetupDialog(replaced ? "Proxy CA replaced" : "Proxy CA command", [
    replaced
      ? h("p", { class: "banner ok" }, "The new ECDSA P-384 proxy CA is active. Machine tokens stay valid.")
      : null,
    slot,
  ], []);
}

async function replaceCA() {
  const current = caSummaryText(status) || "Current proxy CA";
  await signed({ kind: "ca.replace" }, {
    needsUnlocks: "replace the proxy CA",
    contextRows: [
      ["Current CA", current],
      ["After the tap", "Run the CA command on direct machines and the forwarder refresh on forwarded ones, then restart long-running clients."],
    ],
  });
  await refreshAfterAction();
  await showCACommandDialog(true);
}

function jwtTrustPresetByKey(key) {
  return jwtTrustPresets.find((p) => p.key === key) || jwtTrustPresets[0] || {
    key: "oidc",
    profile: "oidc",
    issuer: "",
    algorithms: ["RS256", "ES256", "EdDSA"],
    require_typ: "",
    require_jti: false,
    claims_hint: "",
    ttl_s: 900,
  };
}

function applyJwtTrustPreset(key) {
  const p = jwtTrustPresetByKey(key);
  const form = $("jwt-trust-form");
  form.issuer.value = p.issuer || "";
  form.issuer.placeholder = p.issuer_hint || "OIDC or WAG issuer URL";
  form.jwks_uri.value = "";
  form.algorithms.value = (p.algorithms || ["RS256"]).join(", ");
  form.require_typ.value = p.require_typ || "";
  form.require_jti.checked = Boolean(p.require_jti);
  form.claims.value = p.claims_hint || "";
  form.ttl_s.value = String(p.ttl_s || 900);
}

function openJwtTrustDialog(existing = null) {
  const form = $("jwt-trust-form");
  form.reset();
  if (existing) {
    $("jwt-trust-dialog-title").textContent = `Edit cloud job ${existing.id}`;
    form.preset.value = jwtTrustPresets.some((p) => p.key === existing.profile) ? existing.profile : "oidc";
    form.id.value = existing.id;
    form.agent_id.value = existing.agent_id;
    form.label.value = existing.label || "";
    form.issuer.value = existing.issuer;
    form.jwks_uri.value = existing.jwks_uri || "";
    form.algorithms.value = (existing.algorithms || []).join(", ");
    form.require_typ.value = existing.require_typ || "";
    form.require_jti.checked = Boolean(existing.require_jti);
    form.claims.value = Object.entries(existing.claims || {}).sort(([a], [b]) => a.localeCompare(b)).map(([k, val]) => `${k}=${val}`).join("\n");
    form.sub_prefix.value = existing.sub_prefix || "";
    form.control_sub.value = existing.control_sub || "";
    form.ttl_s.value = String(existing.ttl_s || 900);
  } else {
    $("jwt-trust-dialog-title").textContent = "Add a cloud job";
    form.preset.value = "github-actions";
    applyJwtTrustPreset("github-actions");
  }
  const picked = new Set(existing ? existing.credentials || [] : []);
  fill($("jwt-trust-credentials"), ...(credentials.length
    ? credentialChecks("jwt-trust", credentials, picked)
    : [h("p", { class: "hint" }, "No credentials stored yet.")]));
  showDialog($("jwt-trust-dialog"));
}

function parseJwtTrustClaims(raw) {
  const out = {};
  for (const [line, n] of lines(raw)) {
    const eq = line.indexOf("=");
    if (eq <= 0 || eq === line.length - 1) {
      throw new PageError("bad_claims", `pinned claims, line ${n}: write key=value`);
    }
    const k = line.slice(0, eq).trim();
    const val = line.slice(eq + 1).trim();
    if (!k || !val) throw new PageError("bad_claims", `pinned claims, line ${n}: key and value must be non-empty`);
    out[k] = val;
  }
  return out;
}

async function saveJwtTrust(ev) {
  const form = ev.target;
  const algs = form.algorithms.value.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
  const claims = parseJwtTrustClaims(form.claims.value);
  const creds = [...form.querySelectorAll('input[name="credential"]:checked')].map((el) => el.value).sort();
  const rawTTL = form.ttl_s.value.trim();
  const ttlS = /^\d+$/.test(rawTTL) ? Number(rawTTL) : Number.NaN;
  if (!Number.isSafeInteger(ttlS) || ttlS < 60 || ttlS > 3600) {
    throw new PageError("bad_ttl", "ephemeral token lifetime must be a whole number from 60 to 3600 seconds");
  }
  const action = {
    kind: "jwt_trust.put",
    id: form.id.value.trim(),
    issuer: form.issuer.value.trim(),
    profile: form.preset.value,
    algorithms: algs,
    agent_id: form.agent_id.value.trim(),
    credentials: creds,
    ttl_s: ttlS,
  };
  if (form.label.value.trim()) action.label = form.label.value.trim();
  if (form.jwks_uri.value.trim()) action.jwks_uri = form.jwks_uri.value.trim();
  if (form.require_typ.value.trim()) action.require_typ = form.require_typ.value.trim();
  if (form.require_jti.checked) action.require_jti = true;
  if (Object.keys(claims).length) action.claims = claims;
  if (form.sub_prefix.value.trim()) action.sub_prefix = form.sub_prefix.value.trim();
  if (form.control_sub.value.trim()) action.control_sub = form.control_sub.value.trim();
  await signed(action);
  $("jwt-trust-dialog").close();
  notice(`Saved cloud job ${action.id}.`);
}

async function removeJwtTrust(trust) {
  await signed({ kind: "jwt_trust.remove", id: trust.id }, { title: `Remove ${trust.id}` });
  notice(`Removed cloud job ${trust.id}.`);
}

async function checkJwtTrust(trust) {
  const res = await api("POST", "/v1/jwt-trusts/check", { id: trust.id });
  if (res.ok) notice(`Cloud job ${trust.id}: JWKS reachable (${res.key_count} keys).`);
  else showError(new PageError("jwt_trust_check", `the check of cloud job ${trust.id} failed: ${res.error || "unreachable"}`));
}

// idNames lists credential ids on a card, each wrapped whole.
const idNames = (ids) => ids.flatMap((id, i) => (i ? [", ", mono(id)] : [mono(id)]));

function renderJwtTrusts() {
  const locked = status.vault !== "unlocked";
  const row = (t) => h("li", { class: cardClass("trust-card", t.agent_id) },
    h("button", { type: "button", class: "item-main row-open", onclick: () => jobInfo(t) },
      h("span", { class: "row-text" },
        h("span", { class: "item-title mono", translate: "no" }, t.id),
        h("span", { class: "meta" }, h("span", { class: "job-kind" }, jobKind(t), " ·"), mono(t.agent_id), blockBadge(t.agent_id, t.id)),
        h("span", { class: "meta token-uses" }, t.credentials.length ? h("span", null, idNames(t.credentials)) : "No credentials"),
      ),
    ),
    h("div", { class: "item-actions icon-actions" },
      iconButton("icon-check", `Check ${t.id}`, "Check", run(() => checkJwtTrust(t))),
      iconButton("icon-pencil", `Edit ${t.id}`, "Edit", () => openJwtTrustDialog(t), { disabled: locked }),
      blockButton(t.agent_id, t),
      iconButton("icon-trash", `Remove ${t.id}`, "Remove", run(() => removeJwtTrust(t)), { disabled: locked }),
    ),
  );
  fill($("jwt-trust-list"), ...(jwtTrusts.length
    ? jwtTrusts.map(row)
    : [h("li", { class: "empty" },
      h("p", null, "No cloud jobs yet."),
      h("p", { class: "hint" }, "Add one for each job that runs elsewhere, such as in GitHub Actions."))]));
  fill($("jwt-trust-count"), jwtTrusts.length ? String(jwtTrusts.length) : "");
  renderBlocks();
}

// jobKind is a JWT trust's preset by the name the form gives it.
const jobKind = (t) => [...$("jwt-trust-preset").options].find((o) => o.value === t.profile)?.textContent || t.profile;

const jobInfo = (t) => openInfo(t.id, factList([
  t.label ? ["Label", t.label] : null,
  ["Kind", jobKind(t)],
  ["Name in approvals", mono(t.agent_id)],
  ["Uses", t.credentials.length ? mono(t.credentials.join(", ")) : "No credentials"],
  ["Issuer", mono(t.issuer)],
  Object.keys(t.claims || {}).length ? ["Pinned claims", list(Object.entries(t.claims).sort(([a], [b]) => a.localeCompare(b)).map(([k, val]) => mono(`${k}=${val}`)))] : null,
  t.sub_prefix ? ["Subject prefix", mono(t.sub_prefix)] : null,
  ["Token lifetime", fmtDuration(t.ttl_s)],
].filter(Boolean)));

// The rule editor holds one rule per line in the form the tap dialog shows it,
// "GET POST api.example.com/v1/**", and one injection per line,
// "host scheme [name]", or one per field sent (vault.js parsePlace). A line that
// does not parse names its list and number.
class RulesError extends PageError {
  constructor(field, message) {
    super("bad_rules", message);
    this.field = field;
  }
}

const lines = (text) => text.split("\n").map((l, i) => [l.trim(), i + 1]).filter(([l]) => l);

function parseRuleLines(field, label, text) {
  return lines(text).map(([line, n]) => {
    const words = line.split(/\s+/);
    const target = words.pop();
    const slash = target.indexOf("/");
    if (!words.length || slash <= 0) {
      throw new RulesError(field, `${label}, line ${n}: write the methods, a space, then host and path, e.g. GET POST api.example.com/v1/**`);
    }
    const unknown = unknownMethod(words);
    if (unknown) throw new RulesError(field, `${label}, line ${n}: ${unknown} is not a method; write ${RULE_METHODS.slice(0, -1).join(", ")} or *`);
    const methods = words.map((m) => m.toUpperCase());
    if (methods.includes("*") && methods.length > 1) {
      throw new RulesError(field, `${label}, line ${n}: "*" must be the only method`);
    }
    const path = target.slice(slash);
    const pathProblem = rulePathError(path);
    if (pathProblem) throw new RulesError(field, `${label}, line ${n}: ${pathProblem}`);
    return { host: target.slice(0, slash).toLowerCase(), methods, path };
  });
}

// An empty injection name is absent in the proxy process's encoding (docs/formats.md).
// The lines that send a field to one host make one injection, in their order.
function parseInjectLines(text) {
  const out = [];
  for (const [line, n] of lines(text)) {
    const placed = v.parsePlace(line);
    const i = placed ? { host: injectHost(placed.host), scheme: "fields", place: [placed.place] } : parseInjectLine(line, n);
    const same = placed && out.find((x) => x.host === i.host && x.place);
    if (same) same.place.push(placed.place);
    else out.push(i);
  }
  return out;
}

const injectHost = (host) => host.replace(/:$/, "").toLowerCase();

function parseInjectLine(line, n) {
  const words = line.split(/\s+/);
  if (words.length < 2 || words.length > 3) {
    throw new RulesError("inject", `how the secret is sent, line ${n}: write the host, the scheme and, for basic or header, a name, e.g. api.anthropic.com header x-api-key`);
  }
  const [host, scheme, name] = words;
  const i = { host: injectHost(host), scheme: scheme.toLowerCase() };
  if (name) i.name = name;
  return i;
}

const rulesText = (rules) => rules.map(ruleText).join("\n");
const injectLines = (inject) =>
  inject.flatMap((i) => (i.place ? i.place.map((p) => `${i.host} ${v.placeText(p)}`) : [[i.host, i.scheme, i.name].filter(Boolean).join(" ")])).join("\n");

// readFields reads the credential form's fields, [] for a single secret.
function readFields(form) {
  try {
    return v.parseFieldLines(form.fields.value);
  } catch (err) {
    if (err instanceof v.FieldError) throw new RulesError("fields", err.message);
    throw err;
  }
}

// fieldInputs are the credential form's inputs of the secret fields, by name.
const fieldInputs = () => new Map([...$("cred-field-secrets").querySelectorAll("input")].map((i) => [i.dataset.field, i]));

// syncFields shows one box per secret field in place of the secret and the
// placeholder names, which the fields hold; a box keeps its value while its
// field stays. Lines that do not parse yet change nothing.
function syncFields() {
  const form = $("credential-form");
  $("cred-fields-field").hidden = Boolean(credentialTemplate || credentialGate);
  let fields;
  try {
    fields = readFields(form);
  } catch {
    return;
  }
  const names = fields.filter((f) => f.kind === "secret").map((f) => f.name);
  const box = $("cred-field-secrets");
  const inputs = fieldInputs();
  $("cred-env-field").hidden = fields.length > 0;
  const own = keyPairPreset(credentialTemplate) || Boolean(rootPreset(credentialTemplate));
  $("cred-secret-field").hidden = own || names.length > 0;
  form.secret.required = !own && !names.length;
  if (names.join(" ") === [...inputs.keys()].join(" ")) return;
  fill(box, names.map((name) => {
    const old = inputs.get(name);
    if (old) return old.closest(".field");
    const id = `cred-field-${name}`;
    const input = h("input", { id, name: "field_secret", "data-field": name, type: "password", required: true, autocomplete: "off", spellcheck: "false", autocapitalize: "none", "aria-describedby": `${id}-error` });
    input.addEventListener("input", () => markField(input, `${id}-error`, ""));
    return h("div", { class: "field" }, h("label", { for: id, translate: "no" }, name),
      h("div", { class: "secret-wrap" }, input, secretToggleButton(input, name)),
      h("p", { class: "field-error", id: `${id}-error`, "aria-live": "polite" }));
  }));
}

// readFieldSecrets is the secret of a credential with fields, from its boxes.
function readFieldSecrets(fields) {
  const inputs = fieldInputs();
  try {
    return v.fieldsSecret(fields, new Map([...inputs].map(([name, i]) => [name, i.value.trim()])));
  } catch (err) {
    if (!(err instanceof v.FieldError)) throw err;
    const input = [...inputs].find(([name]) => err.message.split(" ").includes(name))?.[1];
    if (input) markField(input, `${input.id}-error`, err.message, true);
    throw new PageError("bad_request", err.message);
  }
}

// clearSecretInputs empties every box of the credential form that holds a secret.
function clearSecretInputs(form) {
  for (const f of [form.secret, form.key_id, form.secret_key, form.google_root, form.azure_root, ...fieldInputs().values()]) {
    f.value = "";
    f._resetSecretMask?.();
  }
}

// queryRows are the red rows of what inject, over fields, puts in a URL and
// stored does not.
function queryRows(stored, inject, fields) {
  const added = v.queryAdded(stored, inject, fields, pageHost);
  return added.length ? [["Sent in the URL", [h("ul", { class: "plain danger" }, added.map((q) => h("li", null, mono(`${q.host} ?${q.name}=`)))),
    h("p", null, "The service's logs may keep it.")]]] : [];
}

// readRules reads the allowlist and injections from the rule editor.
function readRules(form) {
  const ask = form.ask ? parseRuleLines("ask", "Ask rules", form.ask.value) : [];
  const rules = {
    allow: parseRuleLines("allow", "Allow rules", form.allow.value),
    ...(ask.length ? { ask } : {}),
    deny: parseRuleLines("deny", "Deny rules", form.deny.value),
    inject: parseInjectLines(form.inject.value),
  };
  if (!rules.allow.length && !ask.length) throw new RulesError("allow", "the credential has no allow rules yet; pick a preset or write them under Edit hosts and rules");
  if (!rules.inject.length) throw new RulesError("inject", "say how the secret is sent, under Edit hosts and rules");
  const fields = readFields(form);
  const problem = v.checkFields(fields, rules.inject);
  if (problem) throw new RulesError("inject", problem);
  if (fields.length) rules.fields = fields;
  return rules;
}

function writeRules(form, r) {
  form.allow.value = rulesText(r.allow);
  if (form.ask) form.ask.value = rulesText(r.ask || []);
  form.deny.value = rulesText(r.deny);
  form.inject.value = injectLines(r.inject);
  form.fields.value = v.fieldLines(r.fields);
  updateRulesSummary();
}

// parseEnv reads placeholder names typed with spaces or commas between them
// and returns them sorted, as the action carries them (D160). A name the setup
// lines set themselves is refused (setupNames), and so is one that can turn a
// TLS check off or make a program run a file (vault.js refusedEnvName, C204).
function parseEnv(text) {
  const names = text.split(/[\s,]+/).filter(Boolean);
  const reserved = setupNames();
  const taken = names.find((n) => reserved.has(n.toUpperCase()));
  if (taken) throw new PageError("bad_request", `${taken} is set by the setup lines themselves; use the name the CLI or SDK reads its key from`);
  const unsafe = names.find(v.refusedEnvName);
  if (unsafe) {
    throw new PageError("bad_request", `no placeholder takes ${unsafe}: it can turn a TLS check off or make a shell, git or the loader run a file. Use the name the CLI or SDK reads its key from`);
  }
  try {
    return v.envMember(names);
  } catch (err) {
    throw new PageError("bad_request", err.message);
  }
}

// checkEnvField shows why the credential form's placeholder names are refused,
// next to the field, and returns the parsed names or null.
function checkEnvField(scroll = false) {
  const field = $("cred-env");
  try {
    const env = parseEnv(field.value);
    markField(field, "cred-env-error", "");
    return env;
  } catch (err) {
    markField(field, "cred-env-error", err.message, scroll);
    return null;
  }
}

async function putCredential(ev) {
  const form = ev.target;
  // A Replace keeps the stored id; an added credential gets the id the page
  // assigned, drawn again should another one have taken it meanwhile (C149).
  const stored = credentialReplacing ? credentials.find((c) => c.id === credentialReplacing.id) : null;
  if (credentialReplacing && !stored) throw new PageError("not_found", `credential ${credentialReplacing.id} is no longer stored`);
  if (!stored) form.credential_id.value = assignedIdOf(form.credential_id.value.trim(), credentialChoice);
  const id = stored ? stored.id : form.credential_id.value;
  const label = stored ? "" : checkLabel(form.label, "cred-label-error");
  let secret = form.secret.value.trim();
  const gate = credentialGate;
  const group = credentialGroup(gate, stored);
  markField(form.secret, "cred-secret-error", "");
  markField(form.secret_key, "cred-secret-key-error", "");
  $("cred-services-error").textContent = "";
  if (credentialTemplate) checkTemplateFields();
  for (const f of ["fields", "allow", "ask", "deny", "inject"]) if (form[f]) markField(form[f], `cred-${f}-error`, "");
  let rules;
  try {
    rules = readRules(form);
  } catch (err) {
    if (err instanceof RulesError) {
      $("rules-details").open = true;
      markField(form[err.field], `cred-${err.field}-error`, err.message, true);
    }
    throw err;
  }
  let env;
  if (rules.fields) {
    markField($("cred-env"), "cred-env-error", "");
  } else {
    checkEnvField(true);
    env = parseEnv(form.env.value);
  }
  const gateProblem = gateRefusal(rules.allow.concat(rules.ask || []), gate);
  if (gateProblem) {
    $("rules-details").open = true;
    markField(form.allow, "cred-allow-error", gateProblem, true);
    throw new PageError("gate_required", gateProblem);
  }
  if (keyPairPreset(credentialTemplate)) secret = readKeyPair();
  if (rootPreset(credentialTemplate)) secret = readRoot();
  if (rules.inject.some((i) => i.scheme === "flyv1")) secret = flyToken(secret);
  if (rules.fields) {
    try {
      env = parseEnv(v.fieldsEnv(rules.fields).join(" "));
    } catch (err) {
      $("rules-details").open = true;
      markField(form.fields, "cred-fields-error", err.message, true);
      throw err;
    }
    secret = readFieldSecrets(rules.fields);
  }
  if (!secret) {
    if (!keyPairPreset(credentialTemplate) && !rootPreset(credentialTemplate)) {
      markField(form.secret, "cred-secret-error", "paste the secret", true);
    }
    throw new PageError("bad_request", "paste the secret");
  }
  syncJwtPlaceholderOptin();
  const jwtFormat = !stored && form.jwt_placeholder && form.jwt_placeholder.checked && !form.jwt_placeholder.disabled ? "jwt" : "";
  if (!stored && jwtFormat === "jwt" && jwtPlaceholderIncompatibility(credentialChoice, gate, rules)) {
    throw new PageError("bad_request", jwtPlaceholderIncompatibility(credentialChoice, gate, rules));
  }
  const placeholder = stored && stored.placeholder && v.placeholderValid(stored.placeholder)
    ? stored.placeholder
    : proposePlaceholder(rules, id, stored ? presetsOf(stored)[0]?.name : credentialChoice, jwtFormat);
  const slackProblem = gate === "slack" ? slackTokenProblem(placeholder, secret) : "";
  if (slackProblem) {
    markField(form.secret, "cred-secret-error", slackProblem, true);
    throw new PageError("bad_request", slackProblem);
  }
  const holder = heldBy(placeholder, id);
  if (holder) throw new PageError("placeholder_taken", `the stored credential ${holder.id} already holds the placeholder ${placeholder}, which the page builds from the preset and the credential id`);
  if (!stored) return addCredential(form, { id, label, secret, rules, gate, group, env, placeholder });
  const wks = await wrappedVaultKeys();
  const steps = tapSteps([READ_KEY_TAP, "Replace the credential"]);
  const vaultKey = await readVaultKey(wks, steps.next(), "so this device can seal the secret before upload.", "The next tap approves replacing the credential; it signs the sealed secret's hash, so it can only come after this one.");
  let ciphertext;
  try {
    ciphertext = await v.sealCredential(vaultKey, id, secret);
  } finally {
    vaultKey.fill(0);
  }
  clearSecretInputs(form);
  const action = {
    kind: "credential.put",
    id,
    ciphertext_sha256: await v.sha256Hex(ciphertext),
    allow: rules.allow,
    ...(rules.ask && rules.ask.length ? { ask: rules.ask } : {}),
    deny: rules.deny,
    inject: rules.inject,
    ...(rules.fields ? { fields: rules.fields } : {}),
    gate,
    group,
    env,
  };
  if (placeholder) action.placeholder = placeholder;
  // A put carries the folder the record gets (C95), so a Replace keeps the
  // stored credential's. It says whether it replaces, and a Replace carries
  // no label: the proxy process keeps the stored one (C149).
  if (stored && stored.folder) action.folder = stored.folder;
  if (stored) action.replaces = true;
  if (label) action.label = label;
  const diff = credentialDiff(stored, action);
  await signed(action, {
    extra: { ciphertext: v.b64u(ciphertext) },
    contextRows: [replacesRow(stored), ...(diff.danger ? [] : diff.rows)],
    dangerRows: diff.danger ? diff.rows : [],
    danger: diff.danger,
    step: steps.next(),
  }).catch((err) => {
    throw placeholderTaken(err);
  });
  clearDraft(credentialDraft);
  $("credential-dialog").close();
  if (tokens.some((t) => t.credentials.includes(id))) {
    notice(`Credential ${id} replaced; its id stays.`);
    return;
  }
  notice(`Credential ${id} replaced; its id stays. A machine uses it once you pick it.`,
    h("button", { type: "button", onclick: () => mintFor([id]) }, `Add a machine for ${id}`));
}

// ---- storing a new credential: credential.add (docs/design/key-onboarding.md §4.1, §4.2) ----

// checkSealedKey calls POST /v1/check-key before the store tap;
// network errors fall back to a failed check so
// the person still sees the store screen and may store anyway.
async function checkSealedKey(body) {
  try {
    return await api("POST", "/v1/check-key", body);
  } catch (err) {
    return { status: "failed", summary: err instanceof PageError ? err.message : "Could not check the key." };
  }
}

function keyCheckRow(res) {
  if (!res || res.status === "not_checked") return ["Key check", res && res.summary ? res.summary : "Not checked for this service."];
  if (res.status === "ok") return ["Key check", h("span", { class: "ok-text" }, res.summary)];
  return ["Key check", h("span", { class: "warn-text" }, `${res.summary} You can still store it.`)];
}

// addCredential stores a new credential from the form with one tap: this
// device seals the secret to the seal key, GET /v1/status's seal_key, checks
// it against its service before the tap, and the tap signs a credential.add
// that names the sealed secret's hash and the tokens ticked under "Agents that
// use it", which gain it in the same change.
async function addCredential(form, { id, label, secret, rules, gate, group, env, placeholder }) {
  if (!status.seal_key) throw new PageError("vault_locked", "storing a credential needs an unlocked vault");
  const picked = agentsPicked($("cred-agents-list"));
  const sealed = await v.sealForAdd(v.fromB64u(status.seal_key), id, secret);
  const sealedBody = { enc: v.b64u(sealed.enc), ciphertext: v.b64u(sealed.ciphertext) };
  const presetName = presetsOf({ ...rules, placeholder })[0]?.name || CUSTOM_PRESET;
  const choiceAllowed = offersStoreChoice(gate, presetName);
  const letAgents = choiceAllowed && form.store_choice instanceof RadioNodeList && form.store_choice.value === "allow";
  const check = presetName === CUSTOM_PRESET
    ? { status: "not_checked", summary: "Not checked." }
    : await checkSealedKey({ preset: presetName, id, sealed: sealedBody, env });
  const action = addAction({ id, sealed_sha256: await v.sealedSha256(sealed.enc, sealed.ciphertext), ...rules, gate, group, env, placeholder, label, tokens: picked });
  const res = await signed(action, {
    extra: { sealed: sealedBody },
    contextRows: [keyCheckRow(check)],
    dangerRows: queryRows(null, rules.inject, rules.fields),
    danger: v.queryPlacements(rules.inject).length > 0,
    intro: addIntro(action),
    approveLabel: storeLabel(picked),
  }).catch((err) => {
    throw placeholderTaken(err);
  });
  // Stored: the secret leaves the form now, not at the dialog's close event.
  clearSecretInputs(form);
  clearDraft(credentialDraft);
  $("credential-dialog").close();
  const named = label ? `${id} (${label})` : id;
  const alreadyAllows = choiceAllowed && gate === "cloudflare" && cloudflarePolicyAllows(check && check.cloudflare_policy);
  const next = !alreadyAllows && letAgents ? storeChoiceNext(gate, id) : null;
  const policyNote = alreadyAllows
    ? ` ${cloudflarePolicyStatusText(check.cloudflare_policy)}`
    : next ? " Default asks stay in force until you sign the policy on scro (one more passkey tap)." : "";
  if (res.tokens.length) return notice(`Stored as ${named}. ${pickUp(res.tokens, env)}${policyNote}`, next);
  notice(`Stored as ${named}. No machine uses it yet.${policyNote}`,
    next, h("button", { type: "button", class: next ? "secondary" : null, onclick: () => mintFor([id]) }, `Add a machine for ${id}`));
}

// addAction is a credential.add: members with no value are left out, as the
// proxy process's canonical form leaves them (docs/formats.md).
function addAction({ id, sealed_sha256, allow, ask, deny, inject, fields, gate, group, env, placeholder, folder, label, tokens: ids = [], offer, mcp_oauth }) {
  const action = { kind: "credential.add", id, sealed_sha256, allow, deny, inject, gate, group, env };
  if (ask && ask.length) action.ask = ask;
  if (fields && fields.length) action.fields = fields;
  if (placeholder) action.placeholder = placeholder;
  if (folder) action.folder = folder;
  if (label) action.label = label;
  if (ids.length) action.tokens = [...new Set(ids)].sort();
  if (offer) action.offer = offer;
  if (mcp_oauth) action.mcp_oauth = mcp_oauth;
  return action;
}

// ---- the store choice (C365, docs/design/service-onboarding.md P9) ----

// storeChoiceField is the store screen's choice for a key whose gate is in
// STORE_CHOICE_GATES: "Ask me before changes", the default, which signs
// nothing more, or "Let agents do what this token allows", whose policy
// version the gate app signs once the key is stored (storeChoiceNext). For
// Cloudflare, when the gate confirms the active policy already allows actions
// on the account, it shows that state and a link to narrow rules instead of
// offering a no-op sign choice. null for another gate, or with no UI origin.
function storeChoiceField(gate, name, onPick, { policy = null, selected = "ask", preset = "" } = {}) {
  if (!offersStoreChoice(gate, preset) || !status || !status.ui_origin) return null;
  const option = (value, text, extra = {}) => h("label", { class: "check choice" },
    h("input", { type: "radio", name, value, checked: value === selected, onchange: () => onPick && onPick(value), ...extra }), h("span", null, text));
  if (gate === "mcp") {
    return h("fieldset", { class: "choices" }, h("legend", null, "What agents may do"),
      option("ask", "Ask me before tool calls"),
      h("div", { class: "choice-about" }, option("allow", "Allow all tools on this MCP server"), aboutHint("About what agents may do",
        h("p", null, "Allow all tools on this MCP server: once the key is stored, scro opens the policy version that allows every MCP tool call on this server credential without pinning tool inputSchemas, and you sign it there with one more tap."),
        h("p", null, "Warning: new or modified tools run without asking. To keep schema drift checks, leave Ask me before tool calls selected and use Stop asking per tool."))));
  }
  const policyHref = cloudflarePolicyHref(status.ui_origin);
  const policyStatus = cloudflarePolicyStatusText(policy);
  const accountTarget = policy ? `account ${cloudflareAccountLabel(policy)}` : "that account";
  if (cloudflarePolicyAllows(policy)) {
    return h("fieldset", { class: "choices", "data-cloudflare-policy": "allows" },
      h("legend", null, "What agents may do"),
      h("p", { class: "choice-state ok-text", role: "status" }, policyStatus),
      h("p", { class: "hint choice-scope-full" },
        `Every Cloudflare action on ${accountTarget} runs without asking for every machine holding a key there. Locked actions, deleting an Access app, billing, and user profile writes stay denied. `,
        policyHref ? ["To narrow to one machine or read-only rules, edit the ", h("a", { class: "dashboard-link", href: policyHref, rel: "noreferrer" }, "Cloudflare policy"), "."] : null));
  }
  const scopeId = `${name}-allow-scope`;
  return h("fieldset", { class: "choices", "data-cloudflare-policy": policy ? "asks" : "unknown" },
    h("legend", null, "What agents may do"),
    policyStatus ? h("p", { class: "choice-state hint", role: "status" }, policyStatus) : null,
    option("ask", "Ask me before changes"),
    h("div", { class: "choice-about" },
      option("allow", "Let agents do what this token allows", { "aria-describedby": scopeId }),
      aboutHint("About what agents may do",
        h("p", null, "Once the key is stored, scro opens the policy version for you to sign with one more passkey tap."),
        h("p", null, "A GraphQL analytics query without a single readable target, and any call outside the account, still asks."))),
    h("p", { class: "hint choice-scope", id: scopeId },
      `Allows every Cloudflare action on ${accountTarget} for every machine holding a key there. Locked actions, deleting an Access app, billing, and user profile writes stay denied. `,
      policyHref ? ["For machine-scoped or read-only rules, edit the ", h("a", { class: "dashboard-link", href: policyHref, rel: "noreferrer" }, "Cloudflare policy"), "."] : null));
}

let credChoicePolicy = null;
let credChoiceCheckSeq = 0;

// showStoreChoice puts the choice for gate on the credential form, or hides
// its place.
function showStoreChoice(gate, policy = null, preset = credentialChoice) {
  const allowed = offersStoreChoice(gate, preset);
  credChoicePolicy = allowed && gate === "cloudflare" ? policy : null;
  const form = $("credential-form");
  const selected = form && form.store_choice instanceof RadioNodeList && form.store_choice.value === "allow" ? "allow" : "ask";
  const field = storeChoiceField(gate, "store_choice", null, { policy: credChoicePolicy, selected, preset });
  fill($("cred-choice"), field).hidden = !field;
}

// checkManualCloudflarePolicy reads the Cloudflare account policy state once a
// token is entered in the manual credential form so the store choice reflects
// the active policy before storing.
async function checkManualCloudflarePolicy() {
  const form = $("credential-form");
  if (!form || form.hidden || credentialReplacing || credentialChoice !== "cloudflare" || !status || !status.seal_key) return;
  const secret = form.secret.value.trim();
  if (!secret) return;
  const id = form.credential_id.value.trim();
  if (!v.CREDENTIAL_ID.test(id)) return;
  const seq = ++credChoiceCheckSeq;
  try {
    const sealed = await v.sealForAdd(v.fromB64u(status.seal_key), id, secret);
    const sealedBody = { enc: v.b64u(sealed.enc), ciphertext: v.b64u(sealed.ciphertext) };
    const res = await checkSealedKey({ preset: "cloudflare", id, sealed: sealedBody, env: words(form.env.value) });
    if (seq !== credChoiceCheckSeq || form.hidden || credentialReplacing || credentialChoice !== "cloudflare") return;
    showStoreChoice("cloudflare", res && res.cloudflare_policy ? res.cloudflare_policy : null);
  } catch {
    // Non-blocking: the form still submits and runs checkSealedKey before tap.
  }
}

// storeChoiceNext goes on to the gate app's page that signs "Let agents do
// what this token allows" for the stored credential id, or is null.
function storeChoiceNext(gate, id) {
  const href = rm.returnHref(status && status.ui_origin, storeChoicePath(gate, id));
  return href ? h("a", { class: "button", href, rel: "noreferrer" }, "Next: sign policy to allow") : null;
}

// tokenName shows a token by its label, with its agent id, or by the agent id.
const tokenName = (t) => (t.label ? `${t.label} (${t.agent_id})` : t.agent_id);

// agentNames are the machine names of the tokens ids names, once each.
const agentNames = (ids) => [...new Set(ids.map((id) => tokens.find((t) => t.id === id)).filter(Boolean).map(machineName))];

// storeLabel is the button of a credential.add's tap, named for its reach.
function storeLabel(ids) {
  const names = agentNames(ids);
  if (!names.length) return "Store with passkey";
  if (names.length > 2) return `Store for ${names.length} machines with passkey`;
  return `Store for ${names.join(" and ")} with passkey`;
}

// originHostname extracts the host portion from an origin URL without default :443 port noise.
function originHostname(raw) {
  return String(raw || "").replace(/^https?:\/\//i, "").replace(/[/?#].*$/, "").replace(/:443$/, "");
}

// addIntro is the one line of what a credential.add does.
function addIntro(action) {
  if (action.mcp_oauth) {
    const host = originHostname(action.mcp_oauth.resource_origin)
      || [...new Set(action.allow.map((r) => r.host.replace(/:443$/, "")))].join(", ") || "no host";
    const names = agentNames(action.tokens || []);
    return `Stores this OAuth 2.1 credential for ${names.length ? names.join(", ") : host}. You sign the sealed secret's hash.`;
  }
  const hosts = [...new Set([...action.allow, ...(action.ask || [])].map((r) => r.host))];
  const names = agentNames(action.tokens || []);
  const reach = names.length ? `lets ${names.join(", ")} use it` : "no machine uses it yet";
  return `Stores it for ${hosts.join(", ") || "no host"} only and ${reach}. You sign the sealed secret's hash.`;
}

// pickUp says when each machine of the tokens that gained a credential gets
// its placeholder names: an expired token only once it is renewed.
function pickUp(added, env) {
  const expired = ({ id }) => tokens.some((t) => t.id === id && expiry(t.expires_at).expired);
  const names = [...new Set(added.filter((t) => !expired(t)).map(machineName))];
  const later = [...new Set(added.map(machineName))].filter((a) => !names.includes(a));
  const who = names.join(", ");
  const now = !names.length ? ""
    : !env.length ? `${who} may use it now; it has no placeholder names, so it needs none there.`
      : `${who} ${names.length > 1 ? "get" : "gets"} ${env.join(", ")} at ${names.length > 1 ? "their" : "its"} next scro run, or with scro setup env there.`;
  return [now, later.length ? `${andList(later)} can use it once you renew ${later.length > 1 ? "their expired tokens" : "its expired token"}.` : ""].filter(Boolean).join(" ");
}

// tokenTitle names a token, with its id when another token has its name; tokenTitleText says it as text.
const tokenTitleText = (t) => tokens.some((x) => x.id !== t.id && tokenName(x) === tokenName(t)) ? `${tokenName(t)} token ${t.id}` : tokenName(t);
const tokenTitle = (t) => tokens.some((x) => x.id !== t.id && tokenName(x) === tokenName(t)) ? tokenNodes(t.id) : tokenName(t);

// agentChecks are the token checkboxes of "Agents that use it", the ids in
// picked ticked and those in proposed marked so.
function agentChecks(picked, proposed = new Set()) {
  return tokens.map((t) => h("label", { class: "check" },
    h("input", { type: "checkbox", name: "token", value: t.id, checked: picked.has(t.id) }),
    h("span", null, tokenTitle(t),
      expiry(t.expires_at).expired ? [" ", h("span", { class: "badge danger" }, "Expired")] : null,
      proposed.has(t.id) ? [" ", h("span", { class: "badge outline" }, "proposed")] : null)));
}

const agentsPicked = (box) => [...box.querySelectorAll("input[name=token]:checked")].map((i) => i.value);

// updateSecondGithubWarning warns when a token is about to hold more than one
// GitHub credential: picked names the tokens that gain one, a token once for
// each it gains. With more than one candidate the
// GitHub gate stops falling back to the single token, so every owner must be
// mapped in the GitHub policy.
function updateSecondGithubWarning(el, gate, picked) {
  if (!el) return;
  const ids = [...picked];
  const gh = new Set(credentials.filter((c) => c.gate === "github").map((c) => c.id));
  const added = (t) => (gate === "github" ? ids.filter((id) => id === t.id).length : 0);
  const has = (t) => t.credentials.some((id) => gh.has(id));
  const gaining = tokens.filter((t) => added(t) > 1 || (added(t) === 1 && has(t)));
  const who = [...new Set(gaining.map((t) => t.agent_id))];
  el.hidden = !who.length;
  fill(el, ...(who.length ? [
    h("strong", null, gaining.every(has)
      ? `${andList(who)} already ${who.length === 1 ? "has" : "have"} a GitHub credential.`
      : `${andList(who)} ${who.length === 1 ? "gets" : "get"} more than one GitHub credential.`),
    " With more than one on a machine, GitHub requests go through only for owners mapped in the GitHub policy. To rotate a key instead, use Edit secret under its pencil in Credentials.",
  ] : []));
}

// showAgents fills the credential form's "Agents that use it" for a new
// credential, ticked as picked; a Replace keeps the tokens that use the
// credential, and with token.set_credentials off the store has no tokens
// (D135).
function showAgents(replacing, picked = []) {
  const shown = !replacing && setCredentialsOn() && tokens.length > 0;
  $("cred-agents").hidden = !shown;
  fill($("cred-agents-list"), shown ? agentChecks(new Set(picked)) : []);
  updateSecondGithubWarning($("cred-github-warning"), replacing ? "" : credentialGate, shown ? picked : []);
  fill($("cred-taps"), replacing
    ? [h("strong", null, "Replacing takes two passkey taps."), " The first reads the vault key and seals the secret; the second approves storing it."]
    : h("strong", null, "Storing takes one passkey tap."));
}

// replacesRow describes the stored credential c that a credential.put with
// replaces replaces: its label, gate, last change and the tokens that use it,
// which get the new secret under the same id (C129, C149).
function replacesRow(c) {
  const users = tokens.filter((t) => t.credentials.includes(c.id)).map((t) => t.agent_id);
  return ["Stored now", h("span", { class: "warn-text" }, "the credential ", credentialName(c),
    `, ${c.gate ? `gate ${c.gate}` : "no gate"}, updated ${fmtTime(c.updated_at)}. `,
    users.length ? ["Used by ", mono(users.join(", ")), "."] : "No machine uses it.")];
}

// credentialDiff compares a credential.put with the stored credential: a gate
// removed or changed, a credential group changed, deny rules removed and allow
// rules added are shown in red and need a second confirmation (D92, D110).
function credentialDiff(stored, action) {
  if (!stored) return { rows: [["Change", "new credential"]], danger: false };
  const key = (r) => v.canonicalize(r);
  const minus = (a, b) => {
    const keep = new Set(b.map(key));
    return a.filter((r) => !keep.has(key(r)));
  };
  const rows = [];
  if (stored.gate && stored.gate !== action.gate) {
    rows.push([action.gate ? "Gate changed" : "Gate removed", h("span", { class: "danger" }, `${stored.gate} → ${action.gate || "none"}`)]);
  }
  if ((stored.group || "") !== action.group) {
    rows.push(["Credential group changed", h("span", { class: "danger" }, `${stored.group || "none"} → ${action.group || "none"}`)]);
  }
  const askRemoved = minus(stored.ask || [], action.ask || []);
  if (askRemoved.length) {
    rows.push(["Ask rules removed", h("ul", { class: "plain danger" }, askRemoved.map((r) => h("li", null, ruleText(r))))]);
  }
  const denyRemoved = minus(stored.deny, action.deny);
  if (denyRemoved.length) {
    rows.push(["Deny rules removed", [h("ul", { class: "plain danger" }, denyRemoved.map((r) => h("li", null, ruleText(r)))), stored.gate ? null : gateDecides(action.gate)]]);
  }
  const allowAdded = minus(action.allow, stored.allow);
  if (allowAdded.length) rows.push(["Allow rules added", h("ul", { class: "plain danger" }, allowAdded.map((r) => h("li", null, ruleText(r))))]);
  rows.push(...queryRows(stored, action.inject, action.fields));
  if (!rows.length) return { rows: [["Change", "no gate, group, ask, deny or allow widening against the stored credential"]], danger: false };
  return { rows, danger: true };
}

let presetCache = null;

// pageHost is a rule's host as the proxy process compares it: lower case,
// without the default port.
const pageHost = (host) => String(host).toLowerCase().replace(/:443$/, "");

// gatedPreset returns the preset with a gate that names host, as one of its
// hosts or by filling one of its host templates, or null (C4).
const gatedPreset = (host) => (presetCache || []).find((p) => p.gate && namesHost(p, host)) || null;

// skippedGate is the preset whose gate the stored credential c skips, since
// c was stored before the preset gained it, or null (C315).
const skippedGate = (c) => skippedGateOf(presetCache, c);

function askUpgradeWhat(preset) {
  if (preset.name === "tailscale") return "deleting a device";
  if (preset.name === "hetzner-cloud") return "deleting a server";
  if (preset.name === "npm") return "publishing or changing dist-tags, visibility, collaborators or trusted publishers";
  if (preset.name === "pypi") return "uploading a package file";
  if (preset.name === "crates-io") return "publishing, yanking or unyanking a crate";
  return "destructive routes";
}

function presetAskUpdatePrompt(c) {
  const p = presetAskUpdate(presetCache, c);
  if (!p) return null;
  return h("div", { class: "row-prompt" },
    h("span", null, `The ${p.title} preset now asks before ${askUpgradeWhat(p)}.`),
    h("button", { type: "button", class: "small secondary", onclick: run(() => applyPresetAskUpdate(c, p)) }, `Apply it to ${c.id}`));
}

async function applyPresetAskUpdate(c, preset) {
  const { rules } = presetAskUpdateRules(c, preset);
  const diff = rulesDiff(c, rules, "");
  const action = { kind: "credential.set_rules", id: c.id, ...rules };
  await signed(action, {
    contextRows: [["Credential", c.id], ...diff.rows],
    dangerRows: diff.danger,
    danger: false,
    needsUnlocks: WIDENING["credential.set_rules"],
  });
  notice(`Applied ${preset.title}'s ask rules to ${c.id}.`);
}

// presetSocketUpdatePrompt offers on stored credential c's row the rules with
// which its preset carries WebSockets or narrows a deny rule
// (presetSocketUpdate), and warns of the mint notes they open.
function presetSocketUpdatePrompt(c) {
  const update = presetSocketUpdate(presetCache, c);
  if (!update) return null;
  const warnings = mintNoteWarnings(presetCache, update.rules, c);
  return h("div", { class: "row-prompt" },
    h("span", null, update.sockets ? `The ${update.preset.title} preset now carries WebSockets.` : `The ${update.preset.title} preset now denies fewer routes.`),
    warnings.length ? h("ul", { class: "plain warn-text" }, warnings.map((w) => h("li", null, w))) : null,
    h("button", { type: "button", class: "small secondary", onclick: run(() => applyPresetSocketUpdate(c, update)) }, `Apply it to ${c.id}`));
}

// applyPresetSocketUpdate signs credential.set_rules with the rules of
// update, what widens access in red with the second confirmation (C205).
async function applyPresetSocketUpdate(c, { preset, rules }) {
  const diff = rulesDiff(c, rules, "");
  await signed({ kind: "credential.set_rules", id: c.id, ...rules }, {
    contextRows: [["Credential", c.id], ...diff.rows],
    dangerRows: diff.danger,
    danger: diff.danger.length > 0,
  });
  notice(`Applied ${preset.title}'s rules to ${c.id}.`);
}

// actionMintWarnings are the mint note warnings of action, for each credential
// it stores rules for: those its rules open that the stored credential's
// did not, for a Replace or a rules change, else all its rules open.
function actionMintWarnings(presets, action) {
  const items = ["credential.put_many", "credential.add_many"].includes(action.kind) ? action.credentials
    : ["credential.add", "credential.put", "credential.set_rules"].includes(action.kind) ? [action] : [];
  const stored = (c) => (c.replaces || action.kind === "credential.set_rules" ? credentials.find((x) => x.id === c.id) || null : null);
  return [...new Set(items.flatMap((c) => mintNoteWarnings(presets, c, stored(c))))];
}

// warningBlock shows warnings the person reads before a tap, one line each,
// or is null for none.
function warningBlock(warnings, id) {
  return warnings.length ? h("div", { class: "banner warn", id }, warnings.map((w) => h("p", null, w))) : null;
}

// gateDecides explains, beside the deny rules a change removes, that the gate
// it adds decides those requests, or is null when it adds no gate.
const gateDecides = (gate) => (gate ? aboutHint("About the deny rules removed", "From now on the gate ", mono(gate), " decides these requests.") : null);

// gateRefusal says why the proxy process refuses a credential with these allow
// rules and gate, as credential.put checks it, or returns null: a host of a
// preset with a gate needs that gate, and one credential holds the hosts of one
// gate only.
function gateRefusal(allow, gate) {
  if (gate === LLM_GATE) {
    if (!allow.length) return null;
    if (!llmProviderOfAllow(allow)) {
      return "gate llm accepts a single Tier-1 provider on port 443 only (api.anthropic.com, api.openai.com, generativelanguage.googleapis.com, openrouter.ai)";
    }
    return null;
  }
  const named = serviceRules(allow).map((r) => r && gatedPreset(r.host) && [pageHost(r.host), gatedPreset(r.host)]).filter(Boolean);
  if (!named.length) return null;
  const [host, p] = named[0];
  const other = named.find(([, q]) => q.gate !== p.gate);
  if (other) return `the allow rules name ${host} and ${other[0]}, hosts of presets with different gates; store them as separate credentials`;
  if (gate === p.gate) return null;
  return `the allow rules name ${host}, a host of the ${presetTitle(p)} preset, so this credential must carry its gate, ${p.gate}; add it from the ${presetTitle(p)} preset`;
}

async function loadPresets() {
  if (!presetCache) presetCache = (await api("GET", "/v1/presets")).presets;
  return presetCache;
}


// PUT_MANY_GATES are the gates credential.put_many takes a new credential
// with (C31): an import stores a new AWS credential, never a GitHub one (D134).
const PUT_MANY_GATES = new Set(["aws"]);

// importRefuses reports whether rules name a host of a preset with a gate an
// import never stores.
const importRefuses = (rules) => rules.some((r) => r && gatedPreset(r.host) && !PUT_MANY_GATES.has(gatedPreset(r.host).gate));

// ---- a preset with host templates and a key pair: AWS ----

// SERVICE_TITLES names the services of the preset aws: the service models of
// the sigv4 host table.
const SERVICE_TITLES = {
  "bedrock-runtime": "Bedrock runtime",
  bedrock: "Bedrock",
  iam: "IAM",
  sts: "STS",
  secretsmanager: "Secrets Manager",
  ssm: "SSM",
  ec2: "EC2",
  servicequotas: "Service Quotas",
  s3: "S3",
  // The preset gcp's: the Google host table, and its token host, which is no service.
  aiplatform: "Vertex AI",
  speech: "Speech-to-Text",
  storage: "Cloud Storage",
  cloudresourcemanager: "Resource Manager",
  oauth2: "",
  // The preset azure's: the Azure host table, and its token host, which is no service.
  management: "Resource Manager",
  vault: "Key Vault",
  login: "",
};
const serviceTitle = (svc) => SERVICE_TITLES[svc] ?? svc;

// keyPairPreset reports whether p's secret is a key pair, {access key
// id}:{secret access key}, which the form takes as two fields: the presets aws
// (proxy docs/design/aws-proxy.md §6) and cloudflare-r2.
const keyPairPreset = (p) => Boolean(p) && Object.hasOwn(KEY_PAIRS, p.name);
// KEY_PAIRS are the shapes of each key pair preset's two parts, as the proxy
// process checks them once the secret opens (sigv4.ParseSecretOn): for aws a
// long-term access key id (C31).
const KEY_PAIRS = {
  aws: {
    id: /^AKIA[A-Za-z0-9_]{12,124}$/, idHint: ["A long-term access key ID, which starts ", h("code", null, "AKIA"), "."],
    idProblem: "A long-term access key ID is AKIA and 12 to 124 more letters, digits or '_'.",
    key: /^[!-~]{1,128}$/, keyProblem: "the secret access key is 1 to 128 printable characters with no space",
  },
  "cloudflare-r2": {
    id: /^[0-9a-f]{32}$/, idHint: ["From the R2 API token's page, under S3 clients."],
    idProblem: "An R2 access key ID is 32 letters a-f and digits.",
    key: /^[0-9a-f]{64}$/, keyProblem: "an R2 secret access key is 64 letters a-f and digits",
  },
};

// GOOGLE_ROOT are the members of ROOT_PRESETS the presets gcp and
// google-workspace share: one field of the form.
const GOOGLE_ROOT = { field: "google_root", el: "cred-google-root", fields: "google-root-fields", what: "Google credential file", max: GOOGLE_ROOT_MAX,
  shown: (r) => [r.type, ", ", r.client_id ? "client id " : "client email ", mono(r.client_id || r.client_email)] };
// ROOT_PRESETS are the presets whose secret is a root, JSON the form takes in
// a field of its own, with optional names of one host param in place of
// regions and services: the preset gcp's Google root and Vertex AI locations
// (docs/design/google-cloud.md §5.2), the preset google-workspace's Google root,
// and the preset azure's service principal and Key Vaults. field and names are form fields; el and namesEl start the
// ids of their elements.
const ROOT_PRESETS = {
  gcp: { ...GOOGLE_ROOT, check: (text) => checkGoogleRoot(text, "gcp"),
    param: LOCATION, names: "locations", namesEl: "cred-locations", namesFields: "location-fields" },
  "google-workspace": { ...GOOGLE_ROOT, check: (text) => checkGoogleRoot(text, "google-workspace") },
  "google-search-console": { ...GOOGLE_ROOT, check: (text) => checkGoogleRoot(text, "google-search-console") },
  azure: { field: "azure_root", el: "cred-azure-root", fields: "azure-root-fields", what: "service principal", max: AZURE_ROOT_MAX, check: checkAzureRoot,
    shown: (r) => [r.type === "certificate" ? "certificate" : "client secret", ", client id ", mono(r.client_id)],
    param: VAULT, names: "vaults", namesEl: "cred-vaults", namesFields: "vault-fields" },
};
const rootPreset = (p) => (p && Object.hasOwn(ROOT_PRESETS, p.name) ? ROOT_PRESETS[p.name] : null);

// What a host param's field says of a value its pattern refuses.
const PARAM_REFUSALS = {
  [REGION]: "not a region of the aws partition, such as us-east-1 or eu-west-1",
  [BUCKET]: "not a bucket name of one DNS label: 3 to 63 of a-z, 0-9 and '-', with no dot",
  [LOCATION]: "not a Vertex AI location, such as us-central1, us or eu",
  [VAULT]: "not a Key Vault name: 3 to 24 of a-z, 0-9 and '-', starting with a letter",
  [HOST]: "not a host name in lowercase with no port, such as broker-admin.example.com",
  [ACCOUNT]: "not a Cloudflare account ID: 32 letters a-f and digits",
};

// ONE_VALUE are the host params whose preset takes exactly one value, in a form
// field of its own, in place of regions and services.
const ONE_VALUE = {
  [HOST]: { field: "host", el: "cred-host", fields: "host-fields", need: "name one host, such as broker-admin.example.com", refusal: "name one admin host" },
  [ACCOUNT]: { field: "account", el: "cred-account", fields: "account-fields", need: "enter one account ID", refusal: "enter one Cloudflare account ID" },
};
const oneValueParam = (p) => Object.keys(ONE_VALUE).find((param) => p && p.host_params && p.host_params[param]) || null;
const oneValue = (p) => ONE_VALUE[oneValueParam(p)] || null;

// ownFields reports whether the credential form shows fields of p's own.
const ownFields = (p) => hasTemplates(p) || Boolean(rootPreset(p));

// credentialTemplate is the preset with fields of its own the open credential
// form fills, or null.
let credentialTemplate = null;

// words splits a field into its values, separated by spaces or commas, each once.
const words = (text) => [...new Set(String(text).split(/[\s,]+/).filter(Boolean))];

// templateOf returns the served preset with fields of its own for credential c:
// by its gate when the preset takes any host, else by one of its hosts, or null.
const templateOf = (c) => (presetCache || []).find((p) => ownFields(p) && (anyHost(p) ? Boolean(c.gate && p.gate === c.gate) : serviceRules(c.allow).some((r) => namesHost(p, r.host)))) || null;

// showTemplateFields shows the regions, services and bucket fields for p, a
// preset with host templates, filled from values and with services ticked
// (every one when null), and the key pair's two fields in place of the
// secret for a preset whose secret is one; for any other p it hides them.
function showTemplateFields(p, values = {}, services = null) {
  const form = $("credential-form");
  credentialTemplate = ownFields(p) ? p : null;
  const pair = keyPairPreset(credentialTemplate);
  const root = rootPreset(credentialTemplate);
  const one = oneValue(credentialTemplate);
  $("template-fields").hidden = !credentialTemplate || Boolean(root) || Boolean(one);
  for (const [param, f] of Object.entries(ONE_VALUE)) {
    $(f.fields).hidden = f !== one;
    form[f.field].required = f === one;
    form[f.field].value = (values[param] || []).join(" ");
    form[f.field].removeAttribute("aria-invalid");
    $(`${f.el}-error`).textContent = "";
  }
  $("key-pair-fields").hidden = !pair;
  if (pair) fill($("cred-key-id-hint"), ...KEY_PAIRS[credentialTemplate.name].idHint);
  $("cred-secret-field").hidden = pair || Boolean(root);
  form.secret.required = !pair && !root;
  form.key_id.required = pair;
  form.secret_key.required = pair;
  form.regions.value = (values[REGION] || []).join(" ");
  form.buckets.value = (values[BUCKET] || []).join(" ");
  $("buckets-details").open = Boolean(form.buckets.value);
  for (const r of Object.values(ROOT_PRESETS)) {
    // Two presets share the Google root's field, so each element shows by its
    // own id, not by the preset that names it.
    $(r.fields).hidden = r.fields !== root?.fields;
    form[r.field].required = r.field === root?.field;
    if (r.names) {
      $(r.namesFields).hidden = r.namesFields !== root?.namesFields;
      form[r.names].value = (values[r.param] || []).join(" ");
    }
    $(`${r.el}-kind`).textContent = "";
  }
  fill($("cred-services-list"), ...(credentialTemplate && !root && !one ? presetServices(p).map((svc) => h("label", { class: "check" },
    h("input", { type: "checkbox", name: "service", value: svc, checked: services === null || services.includes(svc) }),
    h("span", null, serviceTitle(svc)))) : []));
  for (const [field, error] of [[form.regions, "cred-regions-error"], [form.buckets, "cred-buckets-error"], [form.key_id, "cred-key-id-error"],
    [form.secret_key, "cred-secret-key-error"], [form.secret, "cred-secret-error"],
    ...Object.values(ROOT_PRESETS).flatMap((r) => [...(r.names ? [[form[r.names], `${r.namesEl}-error`]] : []), [form[r.field], `${r.el}-error`]])]) {
    field.removeAttribute("aria-invalid");
    $(error).textContent = "";
  }
  $("cred-services-error").textContent = "";
  updateRulesSummary();
}

const pickedServices = () => [...$("cred-services-list").querySelectorAll("input:checked")].map((i) => i.value);

// readTemplateFields reads the regions and bucket names, and says next to
// each field the first value its host param does not take. It returns the
// values, the ticked services and the first field with a problem, or null.
function readTemplateFields() {
  const form = $("credential-form");
  const values = {};
  let bad = null;
  const root = rootPreset(credentialTemplate);
  const one = oneValue(credentialTemplate);
  const fields = root ? (root.names ? [[root.param, form[root.names], `${root.namesEl}-error`]] : [])
    : one ? [[oneValueParam(credentialTemplate), form[one.field], `${one.el}-error`]]
      : [[REGION, form.regions, "cred-regions-error"], [BUCKET, form.buckets, "cred-buckets-error"]];
  for (const [param, field, error] of fields) {
    values[param] = words(field.value);
    const refused = values[param].map((x) => [x, paramError(credentialTemplate, param, x)]).find(([, e]) => e);
    const message = refused ? `${refused[0]}: ${refused[1].startsWith("a suffix") ? "ends with a suffix S3 reserves for another kind of resource, such as an access point alias" : PARAM_REFUSALS[param]}.` : "";
    field.setAttribute("aria-invalid", String(Boolean(refused)));
    $(error).textContent = message;
    if (refused && !bad) bad = { field, error, message };
  }
  return { values, services: root || one ? null : pickedServices(), bad };
}

// fillTemplateRules writes the rules the template fields give into the rule
// editor, so its summary and Edit hosts and rules show the hosts the
// credential will name. While a field holds a value its param does not take,
// the rules stay as they were.
function fillTemplateRules() {
  if (!credentialTemplate) return;
  const t = readTemplateFields();
  if (!t.bad) writeRules($("credential-form"), fillPreset(credentialTemplate, t.values, t.services));
}

// checkTemplateFields refuses, before any tap, regions or bucket names their
// params do not take, no region, and no service.
function checkTemplateFields() {
  const form = $("credential-form");
  const t = readTemplateFields();
  if (t.bad) {
    if (t.bad.field === form.buckets) $("buckets-details").open = true;
    markField(t.bad.field, t.bad.error, t.bad.message, true);
    throw new PageError("bad_request", t.bad.message.replace(/\.$/, ""));
  }
  // A root preset has hosts that are always on, so it needs no name.
  if (rootPreset(credentialTemplate)) return;
  const one = oneValue(credentialTemplate);
  if (one) {
    if (t.values[oneValueParam(credentialTemplate)].length === 1) return;
    markField(form[one.field], `${one.el}-error`, one.need, true);
    throw new PageError("bad_request", one.refusal);
  }
  if (!t.values[REGION].length) {
    markField(form.regions, "cred-regions-error", "name at least one region, such as us-east-1", true);
    throw new PageError("bad_request", "name at least one AWS region");
  }
  if (!t.services.length) {
    $("cred-services-error").textContent = "Tick at least one service.";
    $("cred-services").scrollIntoView({ block: "center", behavior: "smooth" });
    $("cred-services-list").querySelector("input")?.focus({ preventScroll: true });
    throw new PageError("bad_request", "tick at least one service");
  }
}

// checkKeyID says next to the access key ID field why the vault would refuse
// it, before any tap: at once for a temporary AWS key, and, when complete,
// for anything but the shape KEY_PAIRS gives. It returns the message, "" for none.
function checkKeyID(complete) {
  const field = $("credential-form").key_id;
  const id = field.value.trim();
  const shape = KEY_PAIRS[credentialTemplate?.name] || KEY_PAIRS.aws;
  let message = "";
  if (shape === KEY_PAIRS.aws && id.startsWith("ASIA")) message = "This is a temporary access key ID (ASIA…), which expires with its session. The vault stores only long-term keys: create an access key for an IAM user; its ID starts AKIA.";
  else if (complete && !id) message = "Paste the access key ID.";
  else if (complete && !shape.id.test(id)) message = shape.idProblem;
  field.setAttribute("aria-invalid", String(Boolean(message)));
  $("cred-key-id-error").textContent = message;
  return message;
}

// readKeyPair returns the key pair's secret, {access key id}:{secret access
// key}, or refuses before any tap what the proxy process would refuse.
function readKeyPair() {
  const form = $("credential-form");
  const problem = checkKeyID(true);
  if (problem) {
    markField(form.key_id, "cred-key-id-error", problem, true);
    throw new PageError("bad_request", problem.replace(/\.$/, "").replace(/^./, (c) => c.toLowerCase()));
  }
  const key = form.secret_key.value.trim();
  const shape = KEY_PAIRS[credentialTemplate.name];
  if (!shape.key.test(key)) {
    const msg = key ? shape.keyProblem : "paste the secret access key";
    markField(form.secret_key, "cred-secret-key-error", msg, true);
    throw new PageError("bad_request", msg);
  }
  markField(form.secret_key, "cred-secret-key-error", "");
  return `${form.key_id.value.trim()}:${key}`;
}

// checkRootField says next to the field of root, one of ROOT_PRESETS, what the
// file is, or why the vault would refuse it, before any tap: at once for a
// file that parses, and, when complete, for one that does not. It returns the
// message, "" for none.
function checkRootField(root, complete) {
  const field = $("credential-form")[root.field];
  const text = field.value.trim();
  const r = text ? root.check(text) : { error: complete ? "paste the file or pick it" : "" };
  const message = r.error && (complete || r.error !== "not one JSON object") ? `${r.error.charAt(0).toUpperCase()}${r.error.slice(1)}.` : "";
  field.setAttribute("aria-invalid", String(Boolean(message)));
  $(`${root.el}-error`).textContent = message;
  fill($(`${root.el}-kind`), ...(r.error ? [] : root.shown(r)));
  return message;
}

// readRoot returns the open form's root's text, or refuses before any tap
// what the proxy process would refuse.
function readRoot() {
  const root = rootPreset(credentialTemplate);
  const field = $("credential-form")[root.field];
  const problem = checkRootField(root, true);
  if (problem) {
    markField(field, `${root.el}-error`, problem, true);
    throw new PageError("bad_request", `the ${root.what}: ${problem.replace(/\.$/, "").replace(/^./, (c) => c.toLowerCase())}`);
  }
  return field.value.trim();
}

// readRootFile puts a picked file's text in root's field.
async function readRootFile(root, file) {
  if (!file) return;
  if (file.size > root.max) throw new PageError("file_too_large", `${file.name} holds ${count(file.size, "byte")}; a ${root.what} is at most 8 KiB`);
  const field = $("credential-form")[root.field];
  field.value = await file.text();
  checkRootField(root, true);
  field.focus();
}

// secretInput is the form's first secret field: the first secret field box for
// a credential with fields, the access key ID for a key pair, the root's field
// for a root preset.
const secretInput = (form) => fieldInputs().values().next().value || (keyPairPreset(credentialTemplate) ? form.key_id : form[rootPreset(credentialTemplate)?.field || "secret"]);

// ---- the credential chooser ----

// The add flow starts from one search box over what the secret unlocks: the
// presets the proxy process serves, then Custom and the .env import, which every
// query lists (D169). It is an ARIA 1.2 editable combobox with list
// autocomplete: focus stays in the box, aria-activedescendant names the
// active option, and each new list starts at its first option.
const SUGGESTED_PRESETS = ["github", "openai", "anthropic"];

// presetMatches lists the served presets a query finds: for an empty query
// the suggested ones, else each whose title, name, an allow host or a
// placeholder name holds the query in any case, title-prefix matches first,
// then the rest in preset order. A query without a dot skips each host's last
// label, so "co" finds Cohere and not every ".com" host.
function presetMatches(query) {
  const presets = presetCache || [];
  const q = query.toLowerCase();
  if (!q) return SUGGESTED_PRESETS.map((name) => presets.find((p) => p.name === name)).filter(Boolean);
  const host = (s) => (q.includes(".") ? s : s.slice(0, s.lastIndexOf(".")));
  const found = presets.filter((p) => [presetTitle(p), p.name, ...allowAndAsk(p).map((r) => host(r.host)), ...(p.env || [])].some((s) => String(s).toLowerCase().includes(q)));
  const prefix = (p) => presetTitle(p).toLowerCase().startsWith(q);
  return [...found.filter(prefix), ...found.filter((p) => !prefix(p))];
}

// chooser is the listed options, {key, el, pick}, the active one's index, and
// what the live region says once typing pauses.
const chooser = { items: [], active: -1, open: false, said: "", timer: 0 };

// renderChoices lists the options for the search box's query and keeps the
// active option while it is still listed.
function renderChoices() {
  const query = $("credential-search").value.trim();
  const kept = chooser.active >= 0 ? chooser.items[chooser.active].key : null;
  const presets = presetMatches(query);
  const sub = (text, mono) => h("span", { class: mono ? "combo-option-sub mono" : "combo-option-sub", translate: mono ? "no" : null }, text);
  const rows = [
    ...presets.map((p) => [p.name, presetTitle(p), anyHost(p) ? sub("On the admin host you name.") : oneValue(p) ? sub("Uploads over 64 MiB, on one account.") : hasTemplates(p)
      ? sub(`${andList(presetServices(p).map(serviceTitle).filter(Boolean))}${rootPreset(p) ? "." : ", in the regions you pick."}`)
      : sub([...new Set(allowAndAsk(p).map((r) => r.host))].join(", "), true),
      null, () => chooseCredential(p)]),
    ["custom", "Custom", sub("Any other API: you write the hosts and rules."), null, () => chooseCredential(null)],
    ["dotenv", "Paste a .env file", sub("Several API keys at once, with two passkey taps."), null, openImport],
    ["intake", "Import from a machine", sub("scro key import on the machine uploads the keys it finds, sealed to this page."), null, openIntakeFlow],
  ];
  chooser.items = rows.map(([key, title, line, badge, pick], i) => {
    const item = { key, pick };
    item.el = h("li", { role: "option", id: `credential-choice-${i}`, class: key === "custom" ? "combo-option split" : "combo-option", "data-choice": key, "aria-selected": "false", onclick: () => pickChoice(item) },
      h("span", { class: "combo-option-title" }, title, badge), line);
    return item;
  });
  fill($("credential-choices"), ...chooser.items.map((it) => it.el));
  const none = $("credential-no-match");
  none.hidden = presets.length > 0;
  none.textContent = `No preset matches “${query}”.`;
  if (!query) chooser.said = `${count(presets.length, "suggested preset")}.`;
  else if (presets.length) chooser.said = `${count(presets.length, "preset")} ${presets.length === 1 ? "matches" : "match"}.`;
  else chooser.said = "No preset matches. Custom, Paste a .env file and Import from a machine are still listed.";
  const at = chooser.items.findIndex((it) => it.key === kept);
  showChoices(chooser.open, Math.max(at, 0));
}

// showChoices opens the list with option i active, or closes it. The live
// region says how many presets are listed once typing pauses.
function showChoices(open, i) {
  chooser.open = open;
  $("credential-search").setAttribute("aria-expanded", String(open));
  $("credential-popup").hidden = !open;
  setActiveChoice(open ? i : -1);
  clearTimeout(chooser.timer);
  const live = $("credential-search-count");
  if (!open) live.textContent = "";
  else chooser.timer = setTimeout(() => {
    live.textContent = chooser.said;
  }, 500);
}

function setActiveChoice(i) {
  chooser.active = i;
  chooser.items.forEach((it, j) => it.el.setAttribute("aria-selected", String(j === i)));
  const input = $("credential-search");
  if (i < 0) {
    input.removeAttribute("aria-activedescendant");
    return;
  }
  input.setAttribute("aria-activedescendant", chooser.items[i].el.id);
  chooser.items[i].el.scrollIntoView({ block: "nearest" });
}

// openChoices lists the options for the query from its first one.
function openChoices() {
  chooser.open = true;
  chooser.active = -1;
  renderChoices();
}

function pickChoice(item) {
  showChoices(false);
  item.pick();
}

// focusChooser puts focus in the search box with its text selected, so typing
// starts a new query and Down walks the last one.
function focusChooser() {
  const input = $("credential-search");
  input.focus();
  input.select();
}

// chooserKey: Down and Up move the active option and open a closed list,
// Enter picks, Escape closes an open list; with the list closed, Escape
// reaches the dialog, which closes. Tab leaves without picking.
function chooserKey(ev) {
  if (ev.isComposing) return;
  const n = chooser.items.length;
  if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
    ev.preventDefault();
    const down = ev.key === "ArrowDown";
    if (!chooser.open) {
      openChoices();
      if (!down) setActiveChoice(chooser.items.length - 1);
    } else setActiveChoice((chooser.active + (down ? 1 : n - 1)) % n);
  } else if (ev.key === "Enter" && chooser.open && chooser.active >= 0) {
    ev.preventDefault();
    pickChoice(chooser.items[chooser.active]);
  } else if (ev.key === "Escape" && chooser.open) {
    ev.preventDefault();
    showChoices(false);
  }
}

function initChooser() {
  const input = $("credential-search");
  input.addEventListener("focus", openChoices);
  input.addEventListener("click", () => {
    if (!chooser.open) openChoices();
  });
  input.addEventListener("input", openChoices);
  input.addEventListener("blur", () => showChoices(false));
  input.addEventListener("keydown", chooserKey);
  // A press on the list keeps focus in the search box, so the click picks.
  $("credential-popup").addEventListener("mousedown", (ev) => ev.preventDefault());
}

// ---- drafts ----

// A form dialog keeps its unsent fields as a draft in localStorage for 24 h,
// so a dialog closed by mistake, a flow that failed or a reload loses only the
// secret. A draft holds named non-secret fields only: never a credential's
// secret, a machine token, the setup code, the vault key or a PRF output
// (D72). Restoring fills the form; nothing is sent until the person submits
// and approves the same tap dialogs. Storage can be unavailable; the page then
// keeps no drafts.
const DRAFT_TTL_MS = 24 * 3600 * 1000;
const DRAFT_PREFIX = "scro.draft.";

function readDraft(name) {
  try {
    const d = JSON.parse(localStorage.getItem(DRAFT_PREFIX + name) || "null");
    if (!d || typeof d.saved_at !== "number" || !d.fields || typeof d.fields !== "object") return null;
    if (Date.now() - d.saved_at > DRAFT_TTL_MS) {
      localStorage.removeItem(DRAFT_PREFIX + name);
      return null;
    }
    return d;
  } catch {
    return null;
  }
}

function writeDraft(name, fields) {
  try {
    localStorage.setItem(DRAFT_PREFIX + name, JSON.stringify({ saved_at: Date.now(), fields }));
  } catch {
    // Storage blocked: no draft.
  }
}

function clearDraft(name) {
  try {
    localStorage.removeItem(DRAFT_PREFIX + name);
  } catch {
    // Storage blocked: there is no draft to clear.
  }
}

function draftNames(prefix) {
  const names = [];
  try {
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      if (k && k.startsWith(DRAFT_PREFIX + prefix)) names.push(k.slice(DRAFT_PREFIX.length));
    }
  } catch {
    // Storage blocked: no drafts.
  }
  return names;
}

const str = (v) => (typeof v === "string" ? v : "");

// showDraftNote says, at the top of a reopened form, that it holds a restored
// draft and what was not kept, with a control that drops the draft.
function showDraftNote(id, draft, secretWord, startOver) {
  const el = $(id);
  el.hidden = !draft;
  if (!draft) return;
  fill(el,
    h("p", null, h("strong", null, "Restored your unsent draft"), ` from ${fmtTime(draft.saved_at)}.`,
      secretWord ? ` Paste the ${secretWord} again; it is never saved.` : ""),
    h("button", { type: "button", class: "link", onclick: startOver }, "Start over"));
}

// ---- the credential dialog ----

// credentialDraft names the draft the open credential dialog writes: one for
// adding, one per credential being replaced. credentialChoice is the preset
// name or "custom" the add flow started from. credentialReplacing is the
// stored credential a Replace replaces, null while adding.
let credentialDraft = "credential.add";
let credentialChoice = null;
let credentialReplacing = null;

function saveCredentialDraft() {
  const f = $("credential-form");
  writeDraft(credentialDraft, {
    choice: credentialChoice,
    credential_id: f.credential_id.value,
    label: f.label.value,
    allow: f.allow.value,
    ask: f.ask ? f.ask.value : "",
    deny: f.deny.value,
    inject: f.inject.value,
    fields: draftFields(f),
    env: f.env.value,
    regions: f.regions.value,
    buckets: f.buckets.value,
    locations: f.locations.value,
    vaults: f.vaults.value,
    host: f.host.value,
    account: f.account.value,
    services: credentialTemplate ? pickedServices().join(" ") : "",
    agents: credentialReplacing ? "" : agentsPicked($("cred-agents-list")).join(" "),
    ...(!$("cred-llm-optin").hidden && f.llm_gate ? { llm_gate: f.llm_gate.checked } : {}),
    ...(!credentialReplacing && f.jwt_placeholder && !f.jwt_placeholder.disabled ? { jwt_placeholder: f.jwt_placeholder.checked } : {}),
  });
}

// draftFields is the text of the form's fields, "" while a line does not
// parse, since it may hold a secret pasted in the wrong box.
function draftFields(form) {
  try {
    readFields(form);
    return form.fields.value;
  } catch {
    return "";
  }
}

function choiceTitle(choice) {
  const p = (presetCache || []).find((x) => x.name === choice);
  return p ? `the ${presetTitle(p)} preset` : "Custom";
}

function setChosenText(choice) {
  const p = (presetCache || []).find((x) => x.name === choice);
  fill($("credential-chosen-text"), p ? `Preset: ${presetTitle(p)}. Every field ${p.gate ? "but the gate " : ""}stays editable.` : "Custom: write the hosts and rules below.");
  setSecretPage(p);
}

// What the credential form says beside a preset's secret page, by preset.
// `warning` and `steps` also show on the page of a scro key request, so they
// name no place on the form. `ip` says how the provider limits a key to the
// vault egress IPs, for egressBox: `text`, and a `guide` where it has a filter.
// AWS's steps are those of docs.aws.amazon.com/IAM/latest/UserGuide/access-keys-admin-managed.html.
const SECRET_PAGE_COPY = {
  github: {
    label: "Create a fine-grained token on GitHub",
    how: "GitHub's page opens with the name, description and permissions filled in. Pick the resource owner and the repositories there, generate the token, and paste it above.",
    ip: { text: "GitHub has no IP filter for one token. An Enterprise Cloud organization can add these addresses to its IP allow list." },
  },
  gcp: {
    label: "Create a service account key in the Cloud console",
    how: "Or pick the file gcloud auth application-default login writes on your computer.",
  },
  "google-workspace": {
    label: "Create an OAuth client in the Cloud console",
    how: "scro key add google-workspace on your computer signs in with that client and sends the sign-in here.",
    ip: { text: "Google has no IP filter for an OAuth client." },
  },
  "google-search-console": {
    label: "Create a service account key in the Cloud console",
    how: "Paste a service account JSON key or authorized_user OAuth JSON file scoped to webmasters.readonly or webmasters. A zero-IAM-role service account added as a Restricted user on a Search Console property is enough for all read-only queries, kept separate from broad gcp ADC.",
  },
  fishaudio: {
    label: "Create an API key on Fish Audio",
    how: "Create an API key scoped to the voice-agent, inference, or model permissions the agent needs, and paste it above.",
  },
  scaleway: {
    label: "Create an API key in the Scaleway console",
    how: "Scaleway IAM generates an Access Key (SCW...) and a Secret Key. Paste only the Secret Key here (X-Auth-Token uses only the Secret Key; the Access Key is a public identifier for Object Storage). Scope the key to a least-privilege IAM Application.",
  },
  meta: {
    label: "Open Meta Model API docs",
    how: "Paste your Meta Model API key, or the key minted by Muse Code sign-in, into the vault so clients send the placeholder and do not keep a real key on the machine.",
  },
  npm: {
    label: "Create a granular access token on npm",
    how: "Scope the token to the packages the agent publishes, and paste it above. Approvals of staged publishes on npmjs.com are outside scro's audit log, and a trusted publisher lets CI publish without scro.",
    ip: { text: "Add each address under Allowed IP Ranges: IPv4 as /32, IPv6 as /128.", guide: "https://docs.npmjs.com/creating-and-viewing-access-tokens/" },
  },
  pypi: {
    label: "Create an API token on PyPI",
    how: "Scope the token to one project where possible, and paste it above. Each uploaded file asks for approval.",
  },
  testpypi: {
    label: "Create an API token on TestPyPI",
    how: "Scope the token to the test project and paste it above. Uploads to TestPyPI run without asking; keep production PyPI on the PyPI preset.",
  },
  "crates-io": {
    label: "Create an API token on crates.io",
    how: "Scope the token to the crates and actions the agent needs, and paste it above. Publish, yank and unyank ask for approval.",
  },
  azure: {
    label: "Create a client secret in the Entra admin center",
    how: "Or paste what az ad sp create-for-rbac prints. Give the service principal the narrowest role that works, such as Contributor on one resource group, never Owner.",
  },
  cloudflare: {
    label: "Create an account API token on Cloudflare",
    how: "Cloudflare's page opens with the name filled in. Pick the permissions and zones, allow the vault egress IPs under Client IP Address Filtering, create the token, and paste it above.",
    ip: { text: "Under Client IP Address Filtering, allow each address with Is in: IPv4 as /32, IPv6 as /128 or its /64. Then check it with a real API call: for a user token, /user/tokens/verify ignores the filter.", guide: "https://developers.cloudflare.com/fundamentals/api/get-started/create-token/" },
  },
  "cloudflare-r2": {
    label: "Create an R2 API token on Cloudflare",
    how: "Give it Object Read & Write on only the buckets the agent uploads to, and allow the vault egress IPs under Client IP Address Filtering. Copy the access key ID and the secret access key shown for S3 clients.",
    ip: { text: "Under Client IP Address Filtering on the R2 token page, allow each address. Then check it with an S3 call.", guide: "https://developers.cloudflare.com/r2/api/tokens/" },
  },
  railway: {
    label: "Create a workspace token on Railway",
    how: "Pick the workspace the agent works in, create the token, and paste it above. If the agent runs railway whoami, init, link, list or delete, which fail with a workspace token, pick No workspace instead. That account token reaches all your workspaces.",
  },
  "railway-project": {
    label: "Create a project token on Railway",
    how: "Open the project, then Settings, Tokens. Pick the environment the agent works in, create the token, and paste it above.",
  },
  fly: {
    label: "Create a token on Fly.io",
    how: "Create an org token with an expiry, or a deploy token for one app, and paste it above as printed.",
  },
  polar: {
    label: "Create an organization access token on Polar",
    how: "Paste an organization access token (polar_oat_), not a personal or OAuth token. Leave out refunds:write, disputes:write, customer_sessions:write and webhooks:write unless the agent needs them. events:write can raise what customers owe.",
    ip: { text: "Polar has no IP filter for a token." },
  },
  "polar-sandbox": {
    label: "Create a sandbox organization access token on Polar",
    how: "Paste an organization access token (polar_oat_) of the sandbox, which has its own accounts and data.",
    ip: { text: "Polar has no IP filter for a token." },
  },
  slack: {
    label: "Open your Slack apps",
    steps: "Create an app or pick one. Add the bot scopes the agent needs, with channels:read, groups:read, im:read, mpim:read and users:read so scro can show who sees a message, and files:read for files. Leave token rotation off, install the app, and copy its Bot User OAuth Token (xoxb-).",
  },
  "slack-user": {
    label: "Open your Slack apps",
    warning: "This token reads everything you can see in Slack, direct messages included, and posts as you.",
    instead: { form: "To use a bot token, choose another preset above.", request: "To use a bot token, store nothing here and tell the agent to run scro key request slack." },
    steps: "Create an app or pick one. Add the user scopes the agent needs, with channels:read, groups:read, im:read, mpim:read and users:read so scro can show who sees a message, and files:read for files. Leave token rotation off, install the app, and copy its User OAuth Token (xoxp-).",
  },
  aws: {
    label: "Create an access key in the IAM console",
    how: "Choose Users, then the IAM user scro signs as, and on its Security credentials tab choose Create access key, with Other as the use case. Give scro a user of its own with a narrow policy, never the root user.",
    ip: { text: "Access keys have no IP field. In the IAM user's policy, deny every call whose aws:SourceIp is not one of these addresses and whose aws:ViaAWSService is false, as the DenyOffTheVM statement in scro's proxy deploy guide does.", guide: "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html" },
  },
  vultr: {
    ip: { text: "In the API user's access control list, add each address, IPv4 and IPv6. Then disable the default entries 0.0.0.0/0 and ::/0.", guide: "https://docs.vultr.com/platform/iam/organizations/manage-user-api-access/how-to-manage-vultr-api-access-control-for-users" },
  },
};

// egressBox shows the vault egress IPs, each with its Copy button, and behind
// its hint how the provider of p limits a key to them; p is undefined for a
// custom key. The CLI sends the person here, so the box also shows when scro
// knows no address, with what to set (C-vault-egress-ips).
function egressBox(p) {
  const ips = status?.egress_ips || [];
  const ip = p && Object.hasOwn(SECRET_PAGE_COPY, p.name) ? SECRET_PAGE_COPY[p.name].ip : undefined;
  const row = (addr) => {
    const [copy, copied] = copyButton(`Copy ${addr}`, () => addr, { tip: "Copy address", failed: "Not copied: select the address." });
    return h("li", null, h("span", { class: "mono", translate: "no" }, addr), copy, copied);
  };
  return h("div", { class: "egress-box", role: "group", "aria-label": "Vault egress IPs" },
    h("div", { class: "choice-about" }, h("span", { class: "egress-title" }, "Vault egress IPs"),
      aboutHint("About the vault egress IPs",
        h("p", null, "Providers see scro's requests come from these addresses. A key limited to them fails anywhere else. Allow every one. If the scro VM is behind NAT, set ", mono("SCRO_EGRESS_IPS"), " there, or the list may lack an address."),
        h("p", null, ip ? ip.text : `If ${p ? presetTitle(p) : "the service"} can limit a key by IP address, allow each address there.`),
        ip && ip.guide ? h("p", null, externalLink(ip.guide, "How to set the IP filter")) : null)),
    ips.length ? h("ul", { class: "egress-list" }, ips.map(row))
      : h("p", { class: "hint" }, "Unknown. Set ", mono("SCRO_EGRESS_IPS"), " on the scro VM to show them."));
}

// setSecretPage links the chosen preset's secret page, in a new tab, from the
// secret field, or from the key pair's fields for a preset with a key pair;
// an https URL only.
function setSecretPage(p) {
  const pair = Boolean(p && keyPairPreset(p));
  const root = rootPreset(p);
  for (const [id, mine] of [["cred-secret-page", !pair && !root], ["cred-key-pair-page", pair],
    ...Object.values(ROOT_PRESETS).map((r) => [`${r.el}-page`, r.el === root?.el])]) {
    const el = $(id);
    const href = mine && p && typeof p.secret_page === "string" && p.secret_page.startsWith("https://") ? p.secret_page : null;
    el.hidden = !href;
    if (!href) {
      fill(el);
      continue;
    }
    const copy = Object.hasOwn(SECRET_PAGE_COPY, p.name) ? SECRET_PAGE_COPY[p.name] : {};
    const label = copy.label || `Create the secret at ${presetTitle(p)}`;
    const how = copy.how || copy.steps || "";
    fill(el, copy.warning ? [h("span", { class: "warn-text" }, copy.warning), ` ${copy.instead.form} `] : null, externalLink(href, label), how ? ` ${how}` : "");
  }
  fill($("cred-egress"), egressBox(p));
}

// fillCredentialDialog fills the dialog for adding, or for replacing c, and
// then applies the matching draft, if any.
function fillCredentialDialog(c) {
  const form = $("credential-form");
  form.reset();
  $("credential-search").value = "";
  credentialDraft = c ? `credential.replace.${c.id}` : "credential.add";
  credentialReplacing = c || null;
  const draft = readDraft(credentialDraft);
  credentialChoice = !c && draft ? str(draft.fields.choice) || "custom" : null;
  if (c) {
    form.credential_id.value = c.id;
    // A Replace of a credential stored before its preset gained a gate
    // stores the preset's rules with the gate (C367).
    writeRules(form, skippedGate(c) ? upgradeRules(skippedGate(c), c) : c);
    form.env.value = (c.env || []).join(" ");
  }
  // A Replace keeps the stored label, which only Edit label changes (C149).
  $("cred-label-field").hidden = Boolean(c);
  // The gate is the stored credential's, or the chosen preset's; a draft
  // never sets it except the explicit opt-in llm toggle. A Replace of a
  // credential stored before its preset gained a gate stores it with that gate (C315).
  const llmEligible = canToggleLlmGate({ choice: credentialChoice, replacing: c });
  const llmChecked = llmEligible && (draft && typeof draft.fields.llm_gate === "boolean" ? draft.fields.llm_gate : Boolean(c && c.gate === LLM_GATE));
  if (form.llm_gate) form.llm_gate.checked = llmChecked;
  const baseGate = c ? c.gate || (skippedGate(c) || { gate: "" }).gate : presetGate(credentialChoice);
  setGate(llmEligible ? (llmChecked ? LLM_GATE : (c && c.gate === LLM_GATE ? "" : baseGate)) : baseGate);
  syncLlmOptin();
  // A credential that fills a preset's host templates shows that preset's
  // fields, from its own hosts.
  const template = c ? templateOf(c) : (presetCache || []).find((p) => p.name === credentialChoice && ownFields(p)) || null;
  showTemplateFields(template, c && template ? paramValues(template, c.allow) : {}, c && template ? namedServices(template, c.allow) : null);
  for (const f of ["fields", "allow", "ask", "deny", "inject"]) if (form[f]) markField(form[f], `cred-${f}-error`, "");
  if (draft) {
    for (const k of ["allow", "deny", "inject", "fields"]) form[k].value = str(draft.fields[k]);
    if (form.ask && typeof draft.fields.ask === "string") form.ask.value = draft.fields.ask;
    // An added credential keeps the id its draft was assigned while that id
    // is still free (C149).
    if (!c) {
      form.credential_id.value = assignedIdOf(str(draft.fields.credential_id), credentialChoice);
      form.label.value = str(draft.fields.label);
    }
    // A draft saved before placeholder names existed keeps the stored ones.
    if (typeof draft.fields.env === "string") form.env.value = draft.fields.env;
    if (template) {
      form.regions.value = str(draft.fields.regions);
      form.buckets.value = str(draft.fields.buckets);
      form.locations.value = str(draft.fields.locations);
      form.vaults.value = str(draft.fields.vaults);
      form.host.value = str(draft.fields.host);
      form.account.value = str(draft.fields.account);
      $("buckets-details").open = Boolean(form.buckets.value);
      const ticked = words(str(draft.fields.services));
      if (ticked.length) for (const box of $("cred-services-list").querySelectorAll("input")) box.checked = ticked.includes(box.value);
    }
    updateRulesSummary();
  }
  showAgents(c, !c && draft ? words(str(draft.fields.agents)) : []);
  credChoiceCheckSeq++;
  showStoreChoice(c ? "" : presetGate(credentialChoice), null, credentialChoice);
  if (credentialChoice) setChosenText(credentialChoice);
  else setSecretPage(null);
  if (c) fill($("cred-egress"), egressBox(presetsOf(c)[0]));
  $("rules-details").open = credentialChoice === "custom";
  syncJwtPlaceholderOptin();
  if (!c && draft && typeof draft.fields.jwt_placeholder === "boolean" && form.jwt_placeholder && !form.jwt_placeholder.disabled) {
    form.jwt_placeholder.checked = draft.fields.jwt_placeholder;
  }
  $("credential-dialog-title").textContent = c ? `Edit the secret of ${c.id}` : "Add a credential";
  $("credential-chosen").hidden = Boolean(c);
  showCredentialStep(c || draft ? "form" : "choose");
  showDraftNote("credential-draft-note", draft, "secret", () => {
    clearDraft(credentialDraft);
    renderDrafts();
    fillCredentialDialog(c);
    focusCredentialDialog(c);
  });
}

function focusCredentialDialog(c) {
  const form = $("credential-form");
  if (form.hidden) {
    if (matchMedia("(pointer: fine)").matches) focusChooser();
  } else if (oneValue(credentialTemplate)) {
    const first = form[oneValue(credentialTemplate).field];
    focusOnFine(first.value ? secretInput(form) : first);
  }
  else if (credentialTemplate && !rootPreset(credentialTemplate) && !c && !form.regions.value) focusOnFine(form.regions);
  else focusOnFine(secretInput(form));
}

// assignedIdOf is id when a new credential may still take it, else a new
// vault-assigned id for choice, a preset's name or "custom" (C149).
function assignedIdOf(id, choice) {
  const free = v.CREDENTIAL_ID.test(id) && !credentials.some((c) => c.id === id) && !retiredIds.includes(id);
  return free ? id : newCredentialId(choice || "custom");
}

// openCredentialDialog opens the add flow at its choice, or with c at the form
// to replace that credential; a draft reopens at the form.
function openCredentialDialog(c) {
  fillCredentialDialog(c);
  showDialog($("credential-dialog"));
  focusCredentialDialog(c);
}

const STEP_TITLES = { import: "Import a .env file", intake: "Import from a machine" };

function showCredentialStep(step) {
  $("credential-choose").hidden = step !== "choose";
  $("credential-form").hidden = step !== "form";
  $("import-form").hidden = step !== "import";
  $("intake-form").hidden = step !== "intake";
  const title = $("credential-dialog-title");
  if (STEP_TITLES[step]) title.textContent = STEP_TITLES[step];
  else if (Object.values(STEP_TITLES).includes(title.textContent)) title.textContent = "Add a credential";
  if (step !== "import") resetImport();
  if (step !== "intake") resetIntake();
  for (const box of $("credential-dialog").querySelectorAll(".dialog-error")) box.hidden = true;
}

// chooseCredential fills the form from preset p, or leaves it empty for
// Custom. The credential carries p's gate; Custom carries none (C4).
function chooseCredential(p) {
  const form = $("credential-form");
  form.reset();
  $("credential-draft-note").hidden = true;
  credentialChoice = p ? p.name : "custom";
  credentialReplacing = null;
  $("cred-label-field").hidden = false;
  showTemplateFields(p);
  // The page assigns the id: the preset's name and a random suffix, never one
  // a stored or deleted credential has (C129, C149).
  form.credential_id.value = newCredentialId(credentialChoice);
  if (p) {
    // A host template is not a host: the rules follow the template fields,
    // which leave a root preset its hosts that are no template.
    writeRules(form, !hasTemplates(p) ? p : rootPreset(p) ? fillPreset(p, {}) : { allow: [], deny: [], inject: [] });
    form.env.value = (p.env || []).join(" ");
  }
  if (form.llm_gate) form.llm_gate.checked = false;
  if (form.jwt_placeholder) form.jwt_placeholder.checked = false;
  setGate(p ? p.gate || "" : "");
  syncLlmOptin();
  syncJwtPlaceholderOptin();
  setChosenText(credentialChoice);
  showAgents(null);
  credChoiceCheckSeq++;
  showStoreChoice(p ? p.gate || "" : "", null, p ? p.name : "");
  $("rules-details").open = !p;
  showCredentialStep("form");
  saveCredentialDraft();
  (!p ? form.label : oneValue(p) ? form[oneValue(p).field] : hasTemplates(p) && !rootPreset(p) ? form.regions : secretInput(form)).focus();
}

// ---- the .env import ----

// The import reads a .env file in this browser, maps provider keys to presets
// (assets/dotenv.js) and stores them with one credential.put_many: two taps for
// up to 32 keys (D148). The review is computed from a parse whose values are
// wiped at once; the store flow parses again and wipes the values right after
// sealing them. The pasted text or the picked file's bytes stay until the
// import succeeds, is left or the dialog closes. No draft is kept (D154).
const IMPORT_FILE_MAX = 256 << 10;

const imp = {
  phase: "paste",
  // file is a picked or dropped file, {name, bytes}; null means the textarea.
  file: null,
  // excluded holds the names the person left out: a base URL whose host
  // they dropped for the preset's or the key's own (hostNote).
  excluded: new Set(),
  // moved maps a name the person moved to "settings" (ignored) or "unmapped"
  // (not imported), against classifyEnv; it lasts for one review.
  moved: new Map(),
  // settingsOpen keeps the ignored settings expanded across re-renders.
  settingsOpen: false,
  // review is what the last parse found, without values.
  review: null,
  // rows maps each credential's key, its planned id, to its row: {id,
  // preset, env, selected, regions, input, envInput, regionsInput, status}.
  rows: new Map(),
  // failed is the key and reason of the item the proxy process refused.
  failed: null,
};

// Where to replace each imported key at its provider (D136): the page that
// regenerates a key with the same scopes where the provider has one, else its
// API keys page.
const ROTATION = {
  // OpenAI has no regenerate: create a replacement and delete the old key.
  // The API keys page is linked from
  // developers.openai.com/api/docs/api-reference/authentication.
  openai: {
    href: "https://platform.openai.com/settings/organization/api-keys",
    label: "OpenAI API keys",
    how: "create a key in the same project with the same permissions, then delete the old one.",
  },
  // Anthropic has no regenerate: platform.claude.com/docs/en/get-api-key
  // creates keys on the Console's API keys page.
  anthropic: {
    href: "https://platform.claude.com/settings/keys",
    label: "Claude Console API keys",
    how: "create a key in the same workspace, then disable the old one.",
  },
  // A setup token works for a year; `claude setup-token` makes another
  // (code.claude.com/docs/en/authentication).
  "claude-code": {
    href: "https://code.claude.com/docs/en/authentication",
    label: "Claude Code authentication",
    how: "run claude setup-token on a computer where you watch the agents, not on a machine they work on, and store the new token here with Replace.",
  },
  // A Gemini API key is a Google Cloud API key (ai.google.dev/gemini-api/docs/api-key
  // replaces and disables a leaked key in the Cloud console). "Rotate key" on
  // the Credentials page creates a new key with the same restrictions
  // (docs.cloud.google.com/docs/authentication/api-keys, "Rotate an API key").
  gemini: {
    href: "https://console.cloud.google.com/apis/credentials",
    label: "Google Cloud credentials",
    how: "open the key and choose Rotate key, which keeps its restrictions; delete the old key once the new one is stored here.",
  },
  // Groq has no regenerate: console.groq.com/docs/production-readiness/security-onboarding
  // says to revoke a key on the keys page and rotate to a new one.
  groq: {
    href: "https://console.groq.com/keys",
    label: "Groq API keys",
    how: "create a key, then delete the old one.",
  },
  // Mistral rotates "by creating a new key and deleting the old one"; a key's
  // workspace, connector access and expiry are fixed at creation
  // (docs.mistral.ai/admin/identity-access/api-keys, "Manage your own API keys").
  mistral: {
    href: "https://console.mistral.ai/home?profile_dialog=api-keys",
    label: "Mistral Studio API keys",
    how: "create a key in the same workspace with the same connector access, then delete the old one.",
  },
  // Cohere has no regenerate; keys live on the dashboard's API keys page
  // (docs.cohere.com/reference/about, docs.cohere.com/reference/teams-and-roles).
  cohere: {
    href: "https://dashboard.cohere.com/api-keys",
    label: "Cohere API keys",
    how: "create a key of the same type, then delete the old one.",
  },
  // OpenRouter: delete the exposed key and create a new one on the key
  // settings page (openrouter.ai/docs/api_reference/authentication).
  openrouter: {
    href: "https://openrouter.ai/settings/keys",
    label: "OpenRouter API keys",
    how: "create a key with the same credit limit, then delete the old one.",
  },
  // Hugging Face refreshes a token from its Manage button
  // (huggingface.co/docs/hub/security-tokens).
  huggingface: {
    href: "https://huggingface.co/settings/tokens",
    label: "Hugging Face access tokens",
    how: "open the token's Manage menu and refresh it, then store the new value here.",
  },
  // DeepSeek has no regenerate; keys live on the platform's API keys page
  // (api-docs.deepseek.com).
  deepseek: {
    href: "https://platform.deepseek.com/api_keys",
    label: "DeepSeek API keys",
    how: "create a key, then delete the old one.",
  },
  // Cerebras keys do not expire and have no regenerate: create a key, then
  // delete the old one (inference-docs.cerebras.ai/console/api-keys).
  cerebras: {
    href: "https://cloud.cerebras.ai/",
    label: "Cerebras Cloud",
    how: "under API Keys, create a key, then delete the old one.",
  },
  // An update changes only a key's display name and expiry; rotation is
  // create then delete (docs.fireworks.ai/tools-sdks/firectl/commands/api-key-create).
  fireworks: {
    href: "https://app.fireworks.ai/settings/users/api-keys",
    label: "Fireworks API keys",
    how: "create a key for the same user or service account, then delete the old one.",
  },
  // Project keys are created and revoked; only the legacy organization key
  // regenerates in place (docs.together.ai/docs/api-keys-authentication).
  together: {
    href: "https://api.together.ai/settings/projects/~current/api-keys",
    label: "Together AI API keys",
    how: "create a key in the same project, then revoke the old one; a legacy organization key has Regenerate.",
  },
  // Keys are made and deleted on the dashboard's Keys page
  // (docs.deepinfra.com/account/authentication.md).
  deepinfra: {
    href: "https://deepinfra.com/dash/keys",
    label: "DeepInfra API keys",
    how: "create a key with the same scopes, then delete the old one.",
  },
  // The docs only say to create a new key (platform.kimi.ai/docs/llms-full.txt).
  moonshotai: {
    href: "https://platform.kimi.ai/console/api-keys",
    label: "Kimi API keys",
    how: "create a key in the same project, then delete the old one.",
  },
  // The console disables or deletes a key and creates a new one
  // (docs.x.ai/console/faq/security); rotating in place takes a management
  // key, which stays off the machine.
  xai: {
    href: "https://console.x.ai/team/default/api-keys",
    label: "xAI API keys",
    how: "create a key with the same endpoints and models, then delete the old one.",
  },
  // A standard key and a Coding Plan key bill differently whatever the
  // endpoint (docs.z.ai/devpack/notice/api-key-management); the docs only
  // create keys.
  zai: {
    href: "https://z.ai/manage-apikey/apikey-list",
    label: "Z.ai API keys",
    how: "create a key of the same type, standard or Coding Plan, then delete the old one.",
  },
  // A Coding Plan key bills at the plan's rates whatever the endpoint
  // (docs.z.ai/devpack/notice/api-key-management); the docs only create keys.
  "zai-coding-plan": {
    href: "https://z.ai/manage-apikey/apikey-list",
    label: "Z.ai API keys",
    how: "create a Coding Plan key, then delete the old one.",
  },
  // platform.minimax.io/docs/guides/quickstart-preparation creates a secret
  // key on this page; no doc names a regenerate.
  minimax: {
    href: "https://platform.minimax.io/user-center/basic-information/interface-key",
    label: "MiniMax API keys",
    how: "create a secret key, then delete the old one.",
  },
  // docs.typesafe.ai links this page to create a key; its API manages none.
  typesafe: {
    href: "https://console.typesafe.ai/keys",
    label: "TypeSafe API keys",
    how: "create a key, then delete the old one.",
  },
  // Gateway keys are made in the organization's Gateway settings in Logfire
  // (pydantic.dev/docs/ai/overview/gateway).
  "pydantic-ai-gateway": {
    href: "https://logfire.pydantic.dev/",
    label: "Logfire",
    how: "in the organization's Gateway settings, create a key with the same limits, then delete the old one.",
  },
  // Keys are managed in the console (docs.refuseless.com/quickstart.md).
  refuseless: {
    href: "https://refuseless.com",
    label: "Refuseless console",
    how: "open the console, create a key, then revoke or delete the old one.",
  },
  // Keys live on the console's Keys page (docs.orcarouter.ai/privacy/key-rotation.md,
  // orcarouter-ai-sdk-provider).
  orcarouter: {
    href: "https://www.orcarouter.ai/console/keys",
    label: "OrcaRouter API keys",
    how: "create a key with the same limits and policies, then revoke the old one, or rotate it in place.",
  },
  // Write and read tokens are made in a project's Settings
  // (pydantic.dev/docs/logfire/manage/query-api for read tokens).
  logfire: {
    href: "https://logfire.pydantic.dev/",
    label: "Logfire",
    how: "in the project's Settings, create a write token, then delete the old one.",
  },
  "logfire-read": {
    href: "https://logfire.pydantic.dev/",
    label: "Logfire",
    how: "in the project's Settings under Read tokens, create a read token, then delete the old one.",
  },
  // Generate a new key, deploy it, then revoke the old one
  // (docs.tavily.com/documentation/best-practices/api-key-management).
  tavily: {
    href: "https://app.tavily.com/",
    label: "Tavily dashboard",
    how: "create a key, then delete the old one.",
  },
  // tinypng.com/developers links the dashboard, where new keys are made;
  // whether a key can be disabled there is not documented.
  tinify: {
    href: "https://tinify.com/dashboard/api",
    label: "Tinify API dashboard",
    how: "create a key, then remove the old one.",
  },
  // An IAM user holds at most two access keys: make a second one, then
  // deactivate and delete the old one
  // (docs.aws.amazon.com/IAM/latest/UserGuide/access-keys-admin-managed.html).
  aws: {
    href: "https://console.aws.amazon.com/iam/",
    label: "IAM console",
    how: "under Users, open the IAM user, create a second access key on its Security credentials tab and store it here with Edit secret, then deactivate and delete the old key.",
  },
  // Rotation is create a key, then delete the old one
  // (docs.pinecone.io/guides/projects/manage-api-keys).
  pinecone: {
    href: "https://app.pinecone.io/organizations/-/projects/-/keys",
    label: "Pinecone API keys",
    how: "create a key in the same project with the same permissions, then delete the old one.",
  },
  // Rotation is create a key, move over to it, then delete the old one
  // (elevenlabs.io/docs/overview/administration/workspaces/api-keys).
  elevenlabs: {
    href: "https://elevenlabs.io/app/settings/api-keys",
    label: "ElevenLabs API keys",
    how: "create a key with the same permissions, then delete the old one.",
  },
  // Roll gives a token a new value with the same permissions and invalidates
  // the old one (developers.cloudflare.com/fundamentals/api/how-to/roll-token/).
  cloudflare: {
    href: "https://dash.cloudflare.com/profile/api-tokens",
    label: "Cloudflare API tokens",
    how: "open the token's menu and choose Roll, which keeps its permissions and invalidates the old value, then store the new value here with Edit secret.",
  },
  // Removing the app ends every sign-in made with its client
  // (support.google.com/accounts/answer/13533235).
  "google-workspace": {
    href: "https://myaccount.google.com/connections",
    label: "Google Account connections",
    how: "remove the app, which ends every sign-in made with it, then run scro key replace with the credential's id and sign in again.",
  },
  // A token is made in a project's Security, API tokens, and is bound to that
  // project; the API manages none (docs.hetzner.cloud, Authentication).
  "hetzner-cloud": {
    href: "https://console.hetzner.com/",
    label: "Hetzner Console",
    how: "in the project's Security, API tokens, generate a token with the same permission, then delete the old one.",
  },
  // User access tokens are made and revoked on the admin console's Keys page
  // (tailscale.com/api, Authentication).
  tailscale: {
    href: "https://login.tailscale.com/admin/settings/keys",
    label: "Tailscale keys",
    how: "generate an access token, then revoke the old one.",
  },
  // Account and workspace tokens are made and deleted on the tokens page,
  // project tokens in a project's settings (docs.railway.com/integrations/api).
  railway: {
    href: "https://railway.com/account/tokens",
    label: "Railway tokens",
    how: "create a token for the same workspace, or with No workspace for an account token, then delete the old one.",
  },
  "railway-project": {
    href: "https://railway.com/dashboard",
    label: "Railway dashboard",
    how: "in the project's Settings, Tokens, create a token for the same environment, then delete the old one.",
  },
  // Tokens are listed and revoked on the dashboard's tokens page
  // (docs.fly.io/security/tokens).
  fly: {
    href: "https://fly.io/tokens",
    label: "Fly.io tokens",
    how: "create a token for the same org, then revoke the old one.",
  },
  // Revoking a bot token also removes the bot from its channels
  // (docs.slack.dev/reference/methods/auth.revoke).
  slack: {
    href: "https://api.slack.com/apps",
    label: "Your Slack apps",
    how: "under the app's OAuth & Permissions, revoke the tokens and reinstall the app, store the new bot token here with Edit secret, and add the bot to its channels again. Leave token rotation off.",
  },
  "slack-user": {
    href: "https://api.slack.com/apps",
    label: "Your Slack apps",
    how: "under the app's OAuth & Permissions, revoke the tokens and reinstall the app, then store the new user token here with Edit secret. Leave token rotation off.",
  },
  // API keys are managed in Customer Portal Settings, API
  // (my.vultr.com/settings/#settingsapi).
  vultr: {
    href: "https://my.vultr.com/settings/#settingsapi",
    label: "Vultr API settings",
    how: "enable or regenerate the API key in Settings, API, then store the new key here with Edit secret.",
  },
  // Team API keys are created and deleted on the API Keys tab
  // (e2b.dev/dashboard?tab=keys, e2b-dev/E2B packages/js-sdk/src/api/index.ts).
  e2b: {
    href: "https://e2b.dev/dashboard?tab=keys",
    label: "E2B API keys",
    how: "create a new API key on the API Keys tab, store it here with Edit secret, then delete the old one.",
  },
  // Organization access tokens are made and revoked in the organization's
  // settings (polar.sh/docs/integrate/oat).
  polar: {
    href: "https://polar.sh/to/dashboard/settings/access-tokens",
    label: "Polar access tokens",
    how: "create a token with the same scopes, store it here with Edit secret, then revoke the old one.",
  },
  "polar-sandbox": {
    href: "https://sandbox.polar.sh/to/dashboard/settings/access-tokens",
    label: "Polar sandbox access tokens",
    how: "create a token with the same scopes, store it here with Edit secret, then revoke the old one.",
  },
  // API keys are created and revoked in the fal dashboard (fal.ai/dashboard/keys).
  fal: {
    href: "https://fal.ai/dashboard/keys",
    label: "fal.ai API keys",
    how: "create a new API-scoped key, store it here with Edit secret, then delete the old one.",
  },
  // Personal/team/project access tokens live in Vercel account settings
  // (vercel.com/account/settings/tokens).
  vercel: {
    href: "https://vercel.com/account/settings/tokens",
    label: "Vercel access tokens",
    how: "create a new token with the narrowest scope needed, store it here with Edit secret, then revoke the old one.",
  },
  // Service tokens are created per organization in the PlanetScale dashboard
  // (app.planetscale.com); store the combined <id>:<token> string.
  planetscale: {
    href: "https://app.planetscale.com",
    label: "PlanetScale service tokens",
    how: "create a new service token in your organization settings, store <id>:<token> here with Edit secret, then delete the old one.",
  },
  // API keys live in the ScrapeCreators dashboard (app.scrapecreators.com).
  scrapecreators: {
    href: "https://app.scrapecreators.com",
    label: "ScrapeCreators API keys",
    how: "rotate or generate a new API key in your account dashboard, then store it here with Edit secret.",
  },
  // Workspace API keys live in the Agent37 dashboard
  // (www.agent37.com/dashboard/cloud/api-keys) and apply across the workspace.
  agent37: {
    href: "https://www.agent37.com/dashboard/cloud/api-keys",
    label: "Agent37 workspace API keys",
    how: "create a new workspace key (permissions apply across the whole workspace), store it here with Edit secret, then revoke the old one.",
  },
  // API keys are created and revoked in the Fish Audio dashboard
  // (fish.audio/app/api-keys/).
  fishaudio: {
    href: "https://fish.audio/app/api-keys/",
    label: "Fish Audio API keys",
    how: "create a new API key with the same scopes, store it here with Edit secret, then revoke the old one.",
  },
  // Scaleway IAM API keys are managed in the Scaleway console
  // (console.scaleway.com/iam/api-keys); paste only the Secret Key.
  scaleway: {
    href: "https://console.scaleway.com/iam/api-keys",
    label: "Scaleway IAM API keys",
    how: "create a new API key on the same least-privilege IAM Application, store only the Secret Key here with Edit secret, then delete the old key.",
  },
  // Meta Model API / Muse Code keys (dev.meta.ai/docs/models).
  meta: {
    href: "https://dev.meta.ai/docs/models",
    label: "Meta Model API docs",
    how: "create or mint a new Meta Model API key, store it here with Edit secret so clients keep sending the placeholder, then revoke the old key.",
  },
  // A token's value cannot change: create one, then delete the old one
  // (docs.npmjs.com/creating-and-viewing-access-tokens).
  npm: {
    href: "https://www.npmjs.com/settings/~/tokens",
    label: "npm access tokens",
    how: "create a granular token for the same packages, store it here with Edit secret, then delete the old one.",
  },
  // API tokens are listed on the account settings page (pypi.org/help/#apitoken).
  pypi: {
    href: "https://pypi.org/manage/account/#api-tokens",
    label: "PyPI API tokens",
    how: "create a token with the same project scope, store it here with Edit secret, then remove the old one.",
  },
  testpypi: {
    href: "https://test.pypi.org/manage/account/#api-tokens",
    label: "TestPyPI API tokens",
    how: "create a token with the same project scope, store it here with Edit secret, then remove the old one.",
  },
  // crates.io/settings/tokens lists, creates and revokes tokens
  // (doc.rust-lang.org/cargo/reference/publishing.html).
  "crates-io": {
    href: "https://crates.io/settings/tokens",
    label: "crates.io API tokens",
    how: "create a token with the same scopes and crates, store it here with Edit secret, then revoke the old one.",
  },
  // Google Search Console uses a dedicated service account JSON key or OAuth
  // root kept separate from broad gcp ADC.
  "google-search-console": {
    href: "https://console.cloud.google.com/iam-admin/serviceaccounts",
    label: "Cloud console service accounts",
    how: "create a new key on the Search Console service account, store it here with Edit secret, then delete the old key.",
  },
};

function externalLink(href, text) {
  return h("a", { class: "dashboard-link", href, target: "_blank", rel: "noopener noreferrer" },
    text, h("span", { class: "sr-only" }, " (opens in a new tab)"), h("span", { class: "external", "aria-hidden": "true" }, "↗"));
}

const servedPreset = (name) => (presetCache || []).find((p) => p.name === name) || null;

function parseImportSource() {
  return parseDotenv(imp.file ? imp.file.bytes : $("import-text").value);
}

// hostFor returns the host the SDK sends credential c of preset p to, in
// place of p's hosts: the base URL entry it reads, the first of p's host_env
// names the file sets with the suffix of one of c's names
// (PYDANTIC_AI_GATEWAY_API_KEY_STAGING reads
// PYDANTIC_AI_GATEWAY_BASE_URL_STAGING), as {name, line, host} or {name,
// line, reason} when it is not a URL whose host the page takes; else the
// host the key names by its region, {host, key: true}; else null.
function hostFor(p, c, hosts) {
  for (const suffix of new Set(c.names.map((n) => presetForEnv(n).suffix || ""))) {
    for (const name of p.host_env || []) {
      const x = hosts.find((y) => y.name === `${name}${suffix}` && y.preset === p.name);
      if (x) return x;
    }
  }
  return c.keyHost ? { host: c.keyHost, key: true } : null;
}

// presetRules are preset p's allow, ask and deny rules and injections, with the
// host of a base URL in the file in place of p's hosts.
const presetRules = (p, host) => (host && host.host ? rehost(p, host.host) : { allow: p.allow, ...askMember(p.ask), deny: p.deny, inject: p.inject });

// allowAndAsk are the rules that let a request through, alone or once approved.
const allowAndAsk = (rules) => [...(rules.allow || []), ...(rules.ask || [])];

// readReview parses the source and keeps names, lines and value lengths only;
// a base URL's host is not secret and is kept.
function readReview() {
  const { entries, diagnostics } = parseImportSource();
  let plan = null;
  try {
    plan = planImport(entries.filter((e) => !imp.excluded.has(e.name)));
    const unmapped = plan.unmapped.map((u) => ({ ...u, reason: u.reason || "no preset for this name" }));
    const creds = [];
    for (const c of plan.credentials) {
      const p = servedPreset(c.preset);
      if (!p) {
        c.names.forEach((name, i) => unmapped.push({ name, line: c.lines[i], reason: "this proxy process serves no preset for it" }));
        continue;
      }
      // A row's key is its planned credential id, unique in the plan.
      const host = hostFor(p, c, plan.hosts);
      creds.push({ key: c.id, preset: c.preset, id: c.id, names: c.names, lines: c.lines, length: c.value.length, host, uses: allowAndAsk(presetRules(p, host)), keyHost: c.keyHost || null, regions: c.regions || [] });
    }
    const left = [...unmapped, ...plan.settings.map((s) => ({ ...s, reason: "marked a secret by you", setting: true }))];
    const ignored = (u) => (imp.moved.get(u.name) ?? (u.setting ? "settings" : "unmapped")) === "settings";
    const byLine = (a, b) => a.line - b.line;
    return {
      credentials: creds,
      single: plan.single,
      refused: plan.refused,
      unmapped: left.filter((u) => !ignored(u)).sort(byLine),
      settings: left.filter(ignored).map(({ name, line }) => ({ name, line })).sort(byLine),
      excluded: entries.filter((e) => imp.excluded.has(e.name)).map(({ name, line }) => ({ name, line })),
      diagnostics,
      entries: entries.length,
    };
  } finally {
    wipe(entries);
    // An AWS key pair's joined value is bytes of its own.
    if (plan) wipe(plan.credentials);
  }
}

function resetImport() {
  setImportFile(null);
  $("import-text").value = "";
  imp.excluded.clear();
  imp.moved.clear();
  imp.settingsOpen = false;
  imp.rows.clear();
  imp.review = null;
  imp.failed = null;
  fill($("import-review"));
  fill($("import-done"));
  setImportPhase("paste");
}

function openImport() {
  showCredentialStep("import");
  resetImport();
  $("import-text").focus();
}

// setImportFile replaces the source with a picked or dropped file, or with the
// textarea when f is null, zeroing the bytes of the file it drops.
function setImportFile(f) {
  if (imp.file) imp.file.bytes.fill(0);
  imp.file = f;
  if (f) $("import-text").value = "";
  $("import-text-field").hidden = Boolean(f);
  const chip = $("import-file-chip");
  chip.hidden = !f;
  fill(chip, ...(f ? [
    h("p", null, "Read ", h("strong", { class: "mono", translate: "no" }, f.name), `, ${count(f.bytes.length, "byte")}, on this device.`),
    h("button", { type: "button", class: "link", onclick: () => {
      setImportFile(null);
      $("import-text").focus();
    } }, "Paste text instead"),
  ] : []));
}

async function readImportFile(file) {
  if (!file) return;
  if (file.size > IMPORT_FILE_MAX) {
    throw new PageError("file_too_large", `${file.name} holds ${count(file.size, "byte")}; a .env file of API keys is far below 256 KiB`);
  }
  setImportFile({ name: file.name, bytes: new Uint8Array(await file.arrayBuffer()) });
  $("import-submit").focus();
}

function setImportPhase(phase) {
  imp.phase = phase;
  $("import-paste").hidden = phase !== "paste";
  $("import-review").hidden = phase !== "review";
  $("import-done").hidden = phase !== "done";
  $("import-form").querySelector(".chosen").hidden = phase === "done";
  const submit = $("import-submit");
  submit.hidden = phase === "done";
  submit.disabled = false;
  if (phase === "paste") submit.textContent = "Review the keys";
  if (phase === "review") updateImport();
}

function reviewImport() {
  if (!imp.file && !$("import-text").value.trim()) throw new PageError("empty_import", "paste the lines of a .env file, or pick the file");
  imp.excluded.clear();
  imp.moved.clear();
  imp.settingsOpen = false;
  imp.rows.clear();
  imp.failed = null;
  renderReview();
  setImportPhase("review");
  $("import-review").querySelector("h3").focus();
}

const lineList = (names, lines) => names.map((n, i) => `${n}, line ${lines[i]}`).join("; ");

function importSection(title, lede, ...children) {
  return h("section", { class: "import-section" },
    h("h3", { tabindex: "-1" }, title),
    lede ? h("p", { class: "hint" }, lede) : null,
    ...children);
}

// leaveImport ends the import for the single-credential form: preset p, or
// Custom labelled with the name the file held the key under.
function leaveImport(p, name) {
  chooseCredential(p);
  if (!p && name) {
    $("credential-form").label.value = name;
    saveCredentialDraft();
    $("credential-form").secret.focus();
  }
}

// singleButton leaves the import for the form of preset, which stores the key
// on its own with the preset's gate (D134).
function singleButton(preset) {
  const p = servedPreset(preset);
  return p ? h("button", { type: "button", class: "secondary small", onclick: () => leaveImport(p) }, `Add with the ${presetTitle(p)} flow`) : null;
}

// singleGroups groups the keys an import stores on their own by preset, in
// review order, each with the preset's title.
function singleGroups(single) {
  const groups = new Map();
  for (const s of single) groups.set(s.preset, [...(groups.get(s.preset) || []), s]);
  return [...groups].map(([preset, keys]) => ({ preset, title: presetTitle(servedPreset(preset) || { name: preset }), keys }));
}

// moveLeftover moves a name the import leaves between "not imported" and the
// ignored settings, for this review, and focuses its button in the new place.
function moveLeftover(name, to) {
  imp.moved.set(name, to);
  if (to === "settings") imp.settingsOpen = true;
  renderReview();
  updateImport();
  const moved = [...$("import-review").querySelectorAll("[data-move]")].find((b) => b.dataset.move === name);
  if (moved) moved.focus();
}

// renderReview lists what the import would store and what it leaves, by name
// and line; a value is never shown, only its length.
function renderReview() {
  const r = readReview();
  imp.review = r;
  for (const key of [...imp.rows.keys()]) if (!r.credentials.some((c) => c.key === key)) imp.rows.delete(key);
  // A row's placeholder names start as the names the file held the key under
  // (D160); an AWS key pair's regions as AWS_REGION and AWS_DEFAULT_REGION
  // name them.
  for (const c of r.credentials) {
    if (!imp.rows.has(c.key)) imp.rows.set(c.key, { ...importRowIds(c.id, c.preset, imp.rows), preset: c.preset, env: c.names.join(" "), selected: true, regions: c.regions.join(" ") });
  }

  const sections = [];
  const heading = r.credentials.length
    ? `${count(r.credentials.length, "key")} to store`
    : "No provider key to store";
  // The keys sit under the new folder the import stores them in, shown, since
  // the review is for reading each row.
  const folder = importFolder(folderNames());
  sections.push(importSection(heading,
    r.credentials.length ? `${storeLede(r.credentials.map((c) => c.preset))} They go into a new folder, ${folder}. Untick a key to leave it out, or pick a stored credential it replaces.` : (r.entries ? "None of the names below is a provider key this page knows." : "The text holds no NAME=value line this page could read."),
    r.credentials.length ? folderGroup("import", folder, r.credentials.length, h("ul", { class: "import-list" }, r.credentials.map(importRow)), { pick: true, open: true, noun: "key" }) : null));

  if (r.excluded.length) {
    sections.push(importSection("Left out by you", null,
      h("ul", { class: "import-list" },
        r.excluded.map((e) => h("li", { class: "import-item" },
          h("p", null, `${e.name}, line ${e.line}: left out by you.`),
          h("button", { type: "button", class: "link", onclick: () => {
            imp.excluded.delete(e.name);
            renderReview();
            updateImport();
          } }, `Consider ${e.name} again`))))));
  }

  for (const g of singleGroups(r.single)) {
    sections.push(importSection(`${g.title} tokens`,
      `A ${g.title} token is stored on its own, with its gate, not in an import. Store the keys above first: the ${g.title} flow leaves this import.`,
      h("ul", { class: "import-list" }, g.keys.map((s) => h("li", { class: "import-item" },
        h("p", { class: "mono", translate: "no" }, `${s.name}, line ${s.line}`),
        singleButton(s.preset))))));
  }

  if (r.refused.length) {
    sections.push(importSection("Not for agents: keys that manage other keys", null,
      h("p", { class: "banner warn" }, h("strong", null, "Remove these from the machine."),
        " Each can create or manage other keys, so it should never reach an agent, and the import does not store it. If an agent could have read one, revoke it at the provider."),
      h("ul", { class: "import-list" }, r.refused.map((m) => h("li", { class: "import-item warn" },
        h("p", null, h("span", { class: "mono", translate: "no" }, `${m.name}, line ${m.line}`), `: ${m.reason}`))))));
  }

  if (r.unmapped.length) {
    sections.push(importSection("Not imported: secrets with no preset",
      "These look like secrets, and this proxy process has no preset for them. Each stays in the file on the machine, where an agent can read it, until you remove it. Custom stores one with rules you write; it leaves this import.",
      h("ul", { class: "import-list" }, r.unmapped.map((u) => h("li", { class: "import-item" },
        h("p", null, h("span", { class: "mono", translate: "no" }, `${u.name}, line ${u.line}`), h("span", { class: "meta" }, `: ${u.reason}`)),
        h("div", { class: "row" },
          h("button", { type: "button", class: "link", onclick: () => leaveImport(null, u.name) }, `Add ${u.name} with Custom`),
          h("button", { type: "button", class: "link", "data-move": u.name, onclick: () => moveLeftover(u.name, "settings") },
            "Not a secret, ignore it", h("span", { class: "sr-only" }, `: ${u.name}`))))))));
  }

  if (r.settings.length) {
    sections.push(h("details", { class: "import-section ignored", open: imp.settingsOpen, ontoggle: (ev) => { imp.settingsOpen = ev.target.open; } },
      h("summary", null, `Ignored: local settings (${r.settings.length})`),
      h("p", { class: "hint" }, "These look like settings for the tools on the machine, not secrets. Their values stay there, the proxy process sends them nowhere, and they need no change. If one holds a secret, list it as one."),
      h("ul", { class: "import-list" }, r.settings.map((s) => h("li", { class: "import-item compact" },
        h("p", { class: "mono", translate: "no" }, `${s.name}, line ${s.line}`),
        h("button", { type: "button", class: "link", "data-move": s.name, onclick: () => moveLeftover(s.name, "unmapped") },
          "It is a secret", h("span", { class: "sr-only" }, `: ${s.name}`)))))));
  }

  if (r.diagnostics.length) {
    sections.push(importSection(`${count(r.diagnostics.length, "line")} not read`,
      "Fix these in the file and paste it again if a key is among them.",
      h("ul", { class: "plain diagnostics" }, r.diagnostics.map((d) => h("li", null,
        h("strong", null, d.end_line ? `Lines ${d.line}–${d.end_line}` : `Line ${d.line}`),
        d.name && !d.reason.includes(d.name) ? [" ", h("span", { class: "mono", translate: "no" }, d.name)] : null,
        `: ${d.reason}`)))));
  }

  const advice = h("div", { id: "import-advice" });
  sections.push(advice,
    h("p", { class: "two-taps" }, h("strong", null, "Storing takes two passkey taps for all the keys."),
      " The first lets this device read the vault key and seal each key; nothing is signed or sent. The second approves storing them all at once, all or none."),
    h("p", { class: "hint needs-unlock" }, "Storing credentials needs an unlocked vault. ", h("a", { href: "#vault", "data-close": true }, "Unlock")),
    h("button", { type: "button", class: "link", onclick: () => {
      setImportPhase("paste");
      (imp.file ? $("import-submit") : $("import-text")).focus();
    } }, "Edit the text"));
  fill($("import-review"), ...sections);
  syncFolders($("import-review"));
}

// storeLede says which gate the credentials an import stores carry.
function storeLede(presets) {
  const gated = [...new Set(presets.map(servedPreset).filter((p) => p && p.gate))];
  if (!gated.length) return "Each becomes a credential with its provider's preset and no gate.";
  return `Each becomes a credential with its provider's preset: ${andList(gated.map((p) => `an ${presetTitle(p)} key pair carries the ${p.gate} gate`))}, every other key no gate.`;
}

// regionsField is the regions input of an import row for a preset with
// host templates: the AWS regions its credential names.
function regionsField(row, key, update) {
  row.regionsInput = h("input", { id: `${key}-regions`, class: "mono", value: row.regions, spellcheck: "false", autocapitalize: "none", autocomplete: "off", placeholder: "e.g. us-east-1", "aria-describedby": `${key}-status`, oninput: (ev) => {
    row.regions = ev.target.value;
    update();
  } });
  return h("div", { class: "field import-id" }, h("label", { for: row.regionsInput.id }, "Regions"), row.regionsInput);
}

// importRowIds are the ids of a new import or intake row: newId, the id the
// page assigns its credential (C149), drawn apart from every other row's in
// rows; id, the one it is stored under, newId until the person picks a stored
// credential to replace; and label, the planned name when it says more than
// the preset's, such as an AWS profile's.
function importRowIds(planned, preset, rows) {
  const newId = newCredentialId(preset, [...rows.values()].map((r) => r.newId));
  return { id: newId, newId, label: planned !== preset ? planned : "" };
}

// storeAsFields let a row store its key as a new credential under the id the
// page assigned, with an optional label, or replace a stored credential of
// its preset p that carries no gate, which an import may replace (D134). The
// person never types an id (C149).
function storeAsFields(row, key, p, update) {
  const replaceable = p && !p.gate ? credentials.filter((c) => !c.gate && presetsOf(c).some((q) => q.name === p.name)) : [];
  row.labelInput = h("input", { id: `${key}-label`, value: row.label, autocomplete: "off", "aria-describedby": `${key}-status`, oninput: (ev) => {
    row.label = ev.target.value;
    update();
  } });
  const labelField = h("div", { class: "field import-id", hidden: row.id !== row.newId },
    h("label", { for: row.labelInput.id }, "Label ", h("span", { class: "optional" }, "optional")), row.labelInput);
  row.input = h("select", { id: `${key}-id`, "aria-describedby": `${key}-status`, onchange: (ev) => {
    row.id = ev.target.value;
    labelField.hidden = row.id !== row.newId;
    update();
  } },
  h("option", { value: row.newId, selected: row.id === row.newId }, `New credential ${row.newId}`),
  replaceable.map((c) => h("option", { value: c.id, selected: row.id === c.id }, `Replace ${c.id}${c.label ? ` (${c.label})` : ""}`)));
  return [h("div", { class: "field import-id" }, h("label", { for: row.input.id }, "Store as"), row.input), labelField];
}

// rowLabel is the label a row's new credential gets, trimmed, or "" for a
// row that replaces a stored credential, which keeps its own (C149).
const rowLabel = (row) => (row.id === row.newId ? row.label.trim() : "");

function importRow(c) {
  const row = imp.rows.get(c.key);
  const key = `import-${c.key}`;
  const box = h("input", { type: "checkbox", id: `${key}-pick`, checked: row.selected, onchange: (ev) => {
    row.selected = ev.target.checked;
    updateImport();
  } });
  const storeAs = storeAsFields(row, key, servedPreset(c.preset), updateImport);
  row.status = h("p", { class: "import-status", id: `${key}-status`, "aria-live": "polite" });
  row.envInput = h("input", { id: `${key}-env`, class: "mono", value: row.env, spellcheck: "false", autocapitalize: "none", autocomplete: "off", "aria-describedby": `${key}-status`, oninput: (ev) => {
    row.env = ev.target.value;
    updateImport();
  } });
  return h("li", { class: "import-item", "data-preset": c.preset },
    h("label", { class: "check", for: box.id }, box, h("span", { class: "item-title" }, presetTitle(servedPreset(c.preset)))),
    h("p", { class: "meta" }, h("span", { class: "mono", translate: "no" }, lineList(c.names, c.lines)), ` · value hidden, ${count(c.length, "character")}`),
    c.host ? hostNote(c) : null,
    storeAs,
    hasTemplates(servedPreset(c.preset)) ? regionsField(row, key, updateImport) : null,
    h("div", { class: "field import-id" }, h("label", { for: row.envInput.id }, "Placeholder names"), row.envInput, row.status));
}

// hostNote says which host a base URL in the file, or the key's own region,
// sends the key to instead of the preset's hosts. The file sat on the agent
// machine, so a URL's host that neither the preset nor the key names is
// marked, and the person can drop the URL.
function hostNote(c) {
  const host = h("span", { class: "mono", translate: "no" }, c.host.host);
  if (c.host.key) return h("p", { class: "meta" }, "Sends the key only to ", host, ", the host its region prefix names, as pydantic-ai reads it.");
  if (!c.host.host) {
    return h("p", { class: "meta" }, `${c.host.name}, line ${c.host.line}: ${c.host.reason}, so the key goes to the preset's hosts.`);
  }
  const own = c.host.host === c.keyHost || allowAndAsk(servedPreset(c.preset)).some((r) => r.host === c.host.host);
  return h("p", { class: own ? "meta" : "meta warn-text" },
    "Sends the key only to ", host, `, from ${c.host.name}, line ${c.host.line}`,
    own ? ". " : `, which is not a host of the preset${c.keyHost ? " or of the key" : ""}. Keep it only if you set that URL yourself. `,
    h("button", { type: "button", class: "link", onclick: () => {
      imp.excluded.add(c.host.name);
      renderReview();
      updateImport();
    } }, c.keyHost ? "Use the key's own host" : "Use the preset's hosts"));
}

// importProblem says why a row of preset p, whose credential gets the allow
// and ask rules uses, cannot be stored under its id, with its placeholder names or, for a
// preset with host templates, in its regions, or null. A credential with a
// gate is stored only as a new one (C31), and its placeholder must be its own.
function importProblem(row, ids, p, uses) {
  try {
    parseEnv(row.env);
  } catch (err) {
    return `Placeholder names: ${err.message}.`;
  }
  if (!v.CREDENTIAL_ID.test(row.id)) return "A credential id is 1 to 64 of a-z, 0-9, '.', '_', '-'.";
  if (ids.filter((x) => x === row.id).length > 1) return "Another key here replaces this credential. Store this one as a new credential.";
  const stored = credentials.find((x) => x.id === row.id);
  if (stored && stored.gate) return `The stored ${row.id} carries the gate ${stored.gate}, which an import never replaces. Store this one as a new credential.`;
  if (stored && p && p.gate) return `An import stores an ${presetTitle(p)} credential only as a new one, and ${row.id} is stored. Store this one as a new credential.`;
  if (!stored && row.id !== row.newId) return `${row.id} is no longer stored. Store this one as a new credential.`;
  const labelProblem = textProblem("label", rowLabel(row), 100);
  if (labelProblem) return `Label: ${labelProblem}.`;
  let proposed = "";
  try {
    proposed = proposePlaceholder({ allow: uses, inject: p && p.inject }, row.id);
  } catch (err) {
    return err.message;
  }
  const holder = heldBy(proposed, row.id);
  if (holder) return `The stored ${holder.id} holds the placeholder the page builds from the preset and this id.`;
  if (hasTemplates(p)) {
    const regions = words(row.regions);
    if (!regions.length) return "Regions: name at least one, such as us-east-1.";
    const bad = regions.find((r) => paramError(p, REGION, r));
    if (bad) return `Regions: ${bad} is ${PARAM_REFUSALS[REGION]}.`;
  }
  return null;
}

// markRow marks the field of an import row that problem is about.
function markRow(row, problem) {
  const about = (prefix) => Boolean(problem) && problem.startsWith(prefix);
  row.envInput.setAttribute("aria-invalid", String(about("Placeholder names")));
  if (row.regionsInput) row.regionsInput.setAttribute("aria-invalid", String(about("Regions")));
  row.labelInput.setAttribute("aria-invalid", String(about("Label")));
  row.input.setAttribute("aria-invalid", String(Boolean(problem) && !about("Placeholder names") && !about("Regions") && !about("Label") && problem !== "Pick the key to seal."));
  for (const f of [row.input, row.labelInput, row.envInput, row.regionsInput]) if (f) f.disabled = !row.selected;
}

// updateImport labels each row "new" or "replaces <id>", or says what to fix,
// lists the rotation advice for the ticked providers and sets the store button.
function updateImport() {
  if (imp.phase !== "review" || !imp.review) return;
  const picked = [...imp.rows].filter(([, row]) => row.selected);
  const ids = picked.map(([, row]) => row.id);
  let problems = 0;
  for (const c of imp.review.credentials) {
    const row = imp.rows.get(c.key);
    if (!row.status) continue;
    const problem = row.selected ? importProblem(row, ids, servedPreset(c.preset), c.uses) : null;
    const refused = imp.failed && imp.failed.key === c.key ? imp.failed.message : null;
    if (problem) problems += 1;
    markRow(row, problem);
    const stored = credentials.some((x) => x.id === row.id);
    row.status.className = `import-status${problem || refused ? " field-error" : ""}`;
    fill(row.status, ...(!row.selected ? ["Left out."]
      : problem ? [problem]
        : [stored ? h("span", { class: "badge warn" }, `replaces ${row.id}`) : h("span", { class: "badge" }, "new"),
          stored ? " The stored secret and rules are replaced; the second tap shows anything that widens access." : "",
          refused ? h("span", { class: "refused" }, ` The proxy process refused this one: ${refused}`) : ""]));
  }
  fill($("import-advice"), ...(picked.length ? [rotationAdvice([...new Set(picked.map(([, row]) => row.preset))].sort())] : []));
  const submit = $("import-submit");
  submit.textContent = picked.length ? `Store ${count(picked.length, "credential")}` : "Store credentials";
  submit.disabled = !picked.length || problems > 0 || picked.length > v.PUT_MANY_MAX || !status || status.vault !== "unlocked";
}

// rotationAdvice says, per provider, that its key sat on the machine and
// where to replace it (D136). Rotation is advised, not required.
function rotationAdvice(presets) {
  return importSection("Rotate these keys afterwards",
    "Each key sat in plain text in a .env file on the machine, where an agent could read it. Once it is stored here, make a new key at the provider, store it here with Replace, and remove the old one.",
    h("ul", { class: "plain advice" }, presets.map((preset) => {
      const r = ROTATION[preset];
      const title = presetTitle(servedPreset(preset) || { name: preset });
      return h("li", null, h("strong", null, title), r ? [`: ${r.how} `, externalLink(r.href, r.label)] : ": replace the key at the provider.");
    })),
    h("p", { class: "hint" }, "The proxy process does not limit what an agent spends with these keys; set a spend limit at each provider."));
}

// storeImport reads the vault key (tap 1 of 2), parses the source again,
// seals each picked key and wipes the values, then signs credential.put_many
// (tap 2 of 2). The proxy process stores all of them or none.
async function storeImport() {
  const picked = [...imp.rows].filter(([, row]) => row.selected);
  const ids = picked.map(([, row]) => row.id);
  const reviewed = new Map(imp.review.credentials.map((c) => [c.key, c]));
  if (!picked.length) throw new PageError("bad_request", "tick at least one key to store");
  if (picked.length > v.PUT_MANY_MAX) throw new PageError("bad_request", `an import stores at most ${v.PUT_MANY_MAX} credentials`);
  for (const [key, row] of picked) {
    const problem = importProblem(row, ids, servedPreset(row.preset), reviewed.get(key).uses);
    if (problem) throw new PageError("bad_request", `${row.id}: ${problem}`);
  }
  imp.failed = null;
  updateImport();
  // Every credential the import stores goes into one new folder, a replaced
  // one too (import-and-mint.md §3).
  const folder = importFolder(folderNames());
  const wks = await wrappedVaultKeys();
  const steps = tapSteps([READ_KEY_TAP, `Store ${count(picked.length, "credential")}`]);
  const vaultKey = await readVaultKey(wks, steps.next(), `so this device can seal all ${count(picked.length, "key")} before upload.`,
    "The next tap approves storing them all at once; it signs each sealed key's hash, so it can only come after this one.");
  const items = [];
  let entries = [];
  let plan = null;
  try {
    entries = parseImportSource().entries;
    plan = planImport(entries.filter((e) => !imp.excluded.has(e.name)));
    for (const [key, row] of picked) {
      const c = plan.credentials.find((x) => x.id === key);
      const p = servedPreset(row.preset);
      const host = c ? hostFor(p, c, plan.hosts) : null;
      const was = reviewed.get(key);
      if (!c || c.preset !== row.preset || c.names.join() !== was.names.join() || (host && host.host) !== (was.host && was.host.host)) {
        throw new PageError("import_changed", "the text no longer matches the review; review the keys again");
      }
      // A preset with host templates fills them with the row's regions, on
      // every service. The credential carries its preset's gate (C4), which
      // only an AWS key pair has here (C31).
      const rules = hasTemplates(p) ? fillPreset(p, { [REGION]: words(row.regions) }) : presetRules(p, host);
      if (importRefuses(allowAndAsk(rules))) throw new PageError("bad_request", `${row.id}: ${host && host.name ? host.name : row.id} names a host of a preset with a gate, which an import never stores`);
      items.push({
        id: row.id,
        ciphertext: await v.sealCredential(vaultKey, row.id, c.value),
        allow: rules.allow,
        ...askMember(rules.ask),
        deny: rules.deny,
        inject: rules.inject,
        gate: p.gate,
        group: credentialGroup(p.gate, null),
        env: parseEnv(row.env),
        placeholder: proposePlaceholder(rules, row.id),
        folder,
        label: rowLabel(row),
        replaces: credentials.some((x) => x.id === row.id),
      });
    }
  } finally {
    vaultKey.fill(0);
    wipe(entries);
    if (plan) wipe(plan.credentials);
  }
  const { action, ciphertexts } = await v.putManyAction(items);
  const keyOf = new Map(picked.map(([key, row]) => [row.id, key]));
  const notes = new Map(picked.map(([key, row]) => [row.id, lineList(reviewed.get(key).names, reviewed.get(key).lines)]));
  const dangerRows = [];
  for (const c of action.credentials) {
    const d = credentialDiff(credentials.find((x) => x.id === c.id), c);
    if (d.danger) dangerRows.push(...d.rows.map(([k, val]) => [`${c.id}: ${k}`, val]));
  }
  try {
    await signed(action, { extra: { ciphertexts }, dangerRows, danger: dangerRows.length > 0, step: steps.next(), notes });
  } catch (err) {
    throw placeholderTaken(itemError(err, action, keyOf));
  }
  const stored = action.credentials.map((c) => ({ id: c.id, replaces: c.replaces, preset: imp.rows.get(keyOf.get(c.id)).preset, env: c.env, allow: c.allow, ...(c.ask && c.ask.length ? { ask: c.ask } : {}), inject: c.inject, placeholder: c.placeholder, from: notes.get(c.id) }));
  const leftovers = { single: imp.review.single, refused: imp.review.refused, unmapped: imp.review.unmapped };
  setImportFile(null);
  $("import-text").value = "";
  renderDone(stored, leftovers, folder);
  setImportPhase("done");
  $("import-done").focus();
  notice(`Stored ${count(stored.length, "credential")} in the folder ${folder}: ${stored.map((s) => s.id).join(", ")}.`);
}

// itemError names the credential whose item the proxy process refused, as
// "credentials[i]: …" in the action's order, and marks its row; keyOf maps
// each credential id to its row's key.
function itemError(err, action, keyOf) {
  const m = err instanceof PageError ? /^credentials\[(\d+)\]: ([\s\S]*)$/.exec(err.message) : null;
  const c = m ? action.credentials[Number(m[1])] : null;
  if (!c) return err;
  imp.failed = { key: keyOf.get(c.id), message: m[2] };
  updateImport();
  return new PageError(err.code, `the proxy process refused ${c.id}, so none of the ${count(action.credentials.length, "credential")} was stored: ${m[2]}`);
}

// renderDone leads with the next step, a token that names the credentials and
// the placeholders on the machine, then lists what was stored, the
// rotation advice and the names the import left.
function renderDone(stored, leftovers, folder) {
  const left = [
    ...leftovers.single.map((s) => h("li", { class: "import-item" }, h("p", { class: "mono", translate: "no" }, `${s.name}, line ${s.line}`), singleButton(s.preset))),
    ...leftovers.refused.map((m) => h("li", { class: "import-item warn" },
      h("p", null, h("span", { class: "mono", translate: "no" }, `${m.name}, line ${m.line}`), `: ${m.reason}. Remove it; never store it for an agent.`))),
    ...leftovers.unmapped.map((u) => h("li", { class: "import-item" },
      h("p", { class: "mono", translate: "no" }, `${u.name}, line ${u.line}`),
      h("button", { type: "button", class: "link", onclick: () => leaveImport(null, u.name) }, `Add ${u.name} with Custom`))),
  ];
  const placeholders = placeholderLines(stored.flatMap((s) => s.env.map((n) => [n, placeholderOf(s)]))).join("\n");
  fill($("import-done"),
    h("p", { class: "banner ok" }, `Stored ${count(stored.length, "credential")} in the folder ${folder}. The page dropped the text and every key it read.`),
    importSection("Next: let a machine use them",
      setCredentialsOn()
        ? "A machine uses only the credentials you pick for it. Add one with these ticked, or tick them with Edit credentials under Machines."
        : "A machine uses only the credentials you pick for it. Add one with these ticked.",
      h("button", { type: "button", onclick: () => mintFor(stored.map((s) => s.id)) }, "Add a machine for them"),
      h("p", { class: "hint" }, "On the machine, set each name to a placeholder instead of the key, and delete the keys from every .env file there:"),
      codeBox("Placeholder lines for the machine", "Copy the placeholder lines", placeholders)),
    importSection("Stored", null, h("ul", { class: "import-list" }, stored.map((s) => h("li", { class: "import-item" },
      h("p", { class: "item-title" }, h("span", { class: "mono", translate: "no" }, s.id), h("span", { class: s.replaces ? "badge warn" : "badge" }, s.replaces ? "replaced" : "new")),
      h("p", { class: "meta" }, `${presetTitle(servedPreset(s.preset) || { name: s.preset })} preset · from ${s.from}`))))),
    rotationAdvice([...new Set(stored.map((s) => s.preset))]),
    ...(left.length ? [importSection("Still on the machine", "The import left these names. Each stays a leak there until you store it here or remove it.", h("ul", { class: "import-list" }, left))] : []),
  );
}

// ---- the intake: import from a machine (docs/intake.md) ----

// An intake carries the keys scro import finds on the machine to this
// page. One tap opens it for a one-time HPKE key pair whose private key
// WebCrypto keeps non-extractable; scro import seals what it finds to the
// public key and uploads it through the proxy process, which cannot open it.
// The page opens the upload, reviews it as the .env import does (D155) and
// seals the kept keys with credential.put_many's two taps; the action's
// intake member names each entry it seals, so scro import replaces exactly
// those. The review zeroes the values once it has names and lengths; sealing
// opens the upload again after tap 1 and zeroes the values after sealing.
// Closing the dialog drops the private key and the flow; only the intake id
// stays in sessionStorage, so the page can cancel an intake it lost the key
// to. No draft is kept (D154).
const INTAKE_POLL_MS = 2000;
const INTAKE_SESSION = "scro.intake";

const ik = {
  phase: "start",
  // keys is the one-time key pair, {privateKey, publicKey}; null once dropped.
  keys: null,
  id: null,
  code: null,
  expiresAt: null,
  // record is GET /v1/intakes/{id}'s answer once uploaded: agent id and
  // addr, enc and ciphertext.
  record: null,
  // review is what the upload holds, without values.
  review: null,
  // rows maps each credential's key, its preset or one AWS key pair, to its
  // row: {id, env, selected, regions, input, envInput, regionsInput, status}.
  rows: new Map(),
  // picked maps a credential whose entries hold different keys to the group kept.
  picked: new Map(),
  timer: 0,
  failed: null,
};

const formatCode = (code) => `${code.slice(0, 5)} ${code.slice(5)}`;
const entryPlace = (e) => `${e.source} · ${e.name}`;

function readStaleIntake() {
  try {
    const s = JSON.parse(sessionStorage.getItem(INTAKE_SESSION) || "null");
    if (s && typeof s.id === "string" && typeof s.expires_at === "string" && Date.parse(s.expires_at) > Date.now()) return s;
  } catch {
    // Storage blocked: no intake to offer to cancel.
  }
  return null;
}

function writeStaleIntake(s) {
  try {
    if (s) sessionStorage.setItem(INTAKE_SESSION, JSON.stringify(s));
    else sessionStorage.removeItem(INTAKE_SESSION);
  } catch {
    // Storage blocked: a reload forgets the intake, which closes on its own.
  }
}

function stopIntakePoll() {
  clearTimeout(ik.timer);
  ik.timer = 0;
}

// resetIntake drops the flow: the key pair, the upload and the review. An
// intake still open on the proxy process stays in sessionStorage.
function resetIntake() {
  stopIntakePoll();
  Object.assign(ik, { phase: "start", keys: null, id: null, code: null, expiresAt: null, record: null, review: null, failed: null });
  ik.rows.clear();
  ik.picked.clear();
  for (const id of ["intake-wait", "intake-review", "intake-done"]) fill($(id));
  setIntakePhase("start");
}

function openIntakeFlow() {
  showCredentialStep("intake");
  resetIntake();
  $("intake-submit").focus();
}

function setIntakePhase(phase) {
  ik.phase = phase;
  for (const p of ["start", "wait", "review", "done"]) $(`intake-${p}`).hidden = p !== phase;
  $("intake-form").querySelector(".chosen").hidden = phase !== "start";
  const submit = $("intake-submit");
  submit.hidden = phase === "wait" || phase === "done";
  submit.disabled = false;
  if (phase === "start") {
    submit.textContent = "Open an intake";
    renderStaleIntake();
  }
  const cancel = $("intake-cancel");
  cancel.hidden = phase === "start";
  cancel.textContent = phase === "done" ? "Close the intake" : "Cancel the intake";
  if (phase === "review") updateIntake();
}

// renderStaleIntake offers to cancel an intake this page opened before a
// reload or a closed dialog: its key is gone, so its upload cannot be read.
function renderStaleIntake() {
  const stale = readStaleIntake();
  const box = $("intake-stale");
  box.hidden = !stale;
  fill(box, ...(stale ? [
    h("p", null, h("strong", null, "An intake this page opened is still open"), `, until about ${fmtTime(stale.expires_at)}. This page no longer holds its key, so it cannot read what arrives. Cancel it to open a new one now, or wait until it closes.`),
    h("button", { type: "button", class: "secondary small", onclick: run(() => cancelStaleIntake(stale)) }, "Cancel that intake"),
  ] : []));
}

async function cancelStaleIntake(stale) {
  await cancelIntakeById(stale.id);
  writeStaleIntake(null);
  renderStaleIntake();
  notice("The intake is cancelled. scro key import gets “no intake” and rewrites nothing.");
}

function cancelIntakeById(id) {
  return signed({ kind: "intake.cancel", intake_id: id }, {
    contextRows: [["What it does", "Closes the intake. Whatever it holds is dropped, and scro key import's code stops working."]],
  }).catch((err) => {
    if (err instanceof PageError && err.code === "not_found") return null;
    throw err;
  });
}

// openIntake makes the key pair and signs intake.open (one tap).
async function openIntake() {
  if (!status || status.vault !== "unlocked") throw new PageError("vault_locked", "an intake needs an unlocked vault; unlock it first");
  const keys = await v.intakeKeyPair();
  const res = await signed({ kind: "intake.open", public_key: v.b64u(keys.publicKey) }, {
    contextRows: [["What it does", "Opens an intake for 10 minutes for this page's one-time key. Only this page can read what scro key import uploads to it."]],
  });
  Object.assign(ik, { keys, id: res.intake_id, code: res.code, expiresAt: res.expires_at });
  writeStaleIntake({ id: res.intake_id, expires_at: res.expires_at });
  renderIntakeWait();
  setIntakePhase("wait");
  $("intake-wait").querySelector("h3").focus();
  pollIntake();
}

function renderIntakeWait() {
  fill($("intake-wait"),
    importSection("Run scro key import on the machine", "Type this code when it asks, or pass it with --code. It works for this intake only, for 10 minutes, and five wrong codes close the intake.",
      h("p", { class: "intake-code mono", id: "intake-code", translate: "no", "aria-label": `Code ${[...ik.code].join(" ")}` }, formatCode(ik.code)),
      h("p", { class: "meta" }, `Open until about ${fmtTime(ik.expiresAt)}.`),
      codeBox("The command on the machine", "Copy the command", `scro key import --code ${formatCode(ik.code).replace(" ", "-")}`)),
    h("p", { class: "hint", id: "intake-wait-status", role: "status" }, "Waiting for the upload…"),
  );
}

// pollIntake reads the intake until the upload arrives, then opens it.
async function pollIntake() {
  stopIntakePoll();
  if (ik.phase !== "wait" || !ik.id) return;
  const id = ik.id;
  let rec = null;
  try {
    rec = await api("GET", `/v1/intakes/${id}`);
  } catch (err) {
    if (ik.id !== id) return;
    if (err instanceof PageError && err.code === "not_found") {
      writeStaleIntake(null);
      resetIntake();
      showError(new PageError("intake_closed", "the intake closed before anything arrived: it expired, five wrong codes closed it, or the vault locked. Open a new one"));
      return;
    }
    $("intake-wait-status").textContent = "The proxy process did not answer; trying again…";
  }
  if (ik.id !== id || ik.phase !== "wait") return;
  if (rec && rec.state === "uploaded" && !busy) {
    ik.record = rec;
    try {
      await reviewIntake();
    } catch (err) {
      showError(err);
    }
    return;
  }
  ik.timer = setTimeout(pollIntake, INTAKE_POLL_MS);
}

// openUpload opens the upload with the page's private key and runs the
// plaintext checks. The caller zeroes the values.
async function openUpload() {
  if (!ik.keys || !ik.record) throw new PageError("intake_gone", "this page no longer holds the intake's key; open a new intake");
  let pt;
  try {
    pt = await v.openIntake({ ...ik.keys, intakeId: ik.id, enc: v.fromB64u(ik.record.enc), ciphertext: v.fromB64u(ik.record.ciphertext) });
  } catch {
    throw new PageError("intake_unreadable", "the upload does not open with this page's key: it was not sealed to this intake. Cancel the intake and check the machine name below");
  }
  try {
    return v.parseIntakePlaintext(pt);
  } catch (err) {
    throw new PageError(err.code || "intake_refused", `the upload opened, but ${err.message}; cancel the intake`);
  } finally {
    pt.fill(0);
  }
}

const sameBytes = (a, b) => a.length === b.length && a.every((c, i) => c === b[i]);

// planIntake sorts opened entries as the .env import sorts names
// (classifyEnv): per preset, the entries that hold one key become one
// credential; different keys for one preset are a conflict the person
// settles. Each AWS key pair, the two keys of one profile or .env file,
// becomes one credential of the preset aws (pairAws), with regions, the
// regions its profile's [name] region entries name (profileRegions); one
// pairAws refuses is listed with its reason. GitHub and Cloudflare names go
// to their preset's single-key flow (D134). A Pydantic AI Gateway key whose
// region names a host the preset lacks is listed too: the intake seals with
// the preset's hosts.
// Each entry carries env, the placeholder name its value answers to. No other
// value leaves it.
function planIntake(entries) {
  const byPreset = new Map();
  const r = { single: [], refused: [], unmapped: [], settings: [] };
  const place = (e) => ({ index: e.index, source: e.source, name: e.name, length: e.value.length });
  const aws = pairAws(entries);
  const pscale = pairPlanetScale(aws.rest);
  const regions = servedPreset("aws") ? profileRegions(servedPreset("aws"), entries) : new Map();
  try {
    for (const l of aws.listed) r.unmapped.push({ ...place(l.entry), reason: l.reason });
    for (const l of pscale.listed) r.unmapped.push({ ...place(l.entry), reason: l.reason });
    for (const e of pscale.rest) {
      const m = classifyEnv(e.name, e.value);
      const keyHost = m.kind === "bulk" && m.preset === GATEWAY_PRESET ? gatewayKeyHost(e.value) : null;
      if (keyHost && servedPreset(m.preset) && !servedPreset(m.preset).allow.some((x) => x.host === keyHost)) {
        r.unmapped.push({ ...place(e), reason: `a Pydantic AI Gateway key for ${keyHost}, which the intake cannot seal yet; store it with Paste a .env file` });
      } else if (m.kind === "bulk" && servedPreset(m.preset)) byPreset.set(m.preset, [...(byPreset.get(m.preset) || []), e]);
      else if (m.kind === "single") r.single.push({ ...place(e), preset: m.preset });
      else if (m.kind === "refuse") r.refused.push({ ...place(e), reason: m.reason });
      else if (m.kind === "setting" || m.kind === "host") r.settings.push(place(e));
      else r.unmapped.push({ ...place(e), reason: m.reason || (m.kind === "bulk" ? "this proxy process serves no preset for it" : "no preset for this name") });
    }
    const credentials = [];
    aws.pairs.forEach((pair, n) => {
      const keys = pair.entries.map((e, i) => ({ ...place(e), env: i === 0 ? AWS_ENV.id : AWS_ENV.secret }));
      if (!servedPreset("aws")) {
        r.unmapped.push(...keys.map((k) => ({ ...k, reason: "this proxy process serves no preset for it" })));
        return;
      }
      const id = pair.profile ? `aws-${pair.profile}`.toLowerCase().replace(/[^a-z0-9._-]+/g, "-").slice(0, 64) : "aws";
      credentials.push({ key: `aws-${n}`, preset: "aws", id, groups: [keys], regions: regions.get(pair.profile) || [] });
    });
    pscale.pairs.forEach((pair, n) => {
      const keys = pair.entries.map((e) => ({ ...place(e), env: e.name }));
      if (!servedPreset("planetscale")) {
        r.unmapped.push(...keys.map((k) => ({ ...k, reason: "this proxy process serves no preset for it" })));
        return;
      }
      credentials.push({ key: `planetscale-${n}`, preset: "planetscale", id: "planetscale", groups: [keys] });
    });
    for (const preset of [...byPreset.keys()].sort()) {
      const groups = [];
      for (const e of byPreset.get(preset)) {
        const g = groups.find((x) => sameBytes(x.value, e.value));
        if (g) g.entries.push(e);
        else groups.push({ value: e.value, entries: [e] });
      }
      credentials.push({ key: preset, preset, id: preset, groups: groups.map((g) => g.entries.map((e) => ({ ...place(e), env: entryEnv(e.name) }))) });
    }
    credentials.sort((a, b) => (a.preset < b.preset ? -1 : a.preset > b.preset ? 1 : 0));
    r.unmapped.sort((a, b) => a.index - b.index);
    return { credentials, ...r, count: entries.length };
  } finally {
    wipe(aws.pairs);
    wipe(pscale.pairs);
  }
}

// The entries a credential row seals: its one group, or the group the
// person picked of several.
const rowEntries = (c) => (c.groups.length === 1 ? c.groups[0] : c.groups[ik.picked.get(c.key)] || null);

async function reviewIntake() {
  const entries = await openUpload();
  try {
    ik.review = planIntake(entries);
  } finally {
    wipe(entries);
  }
  ik.rows.clear();
  ik.picked.clear();
  for (const c of ik.review.credentials) {
    const names = [...new Set(c.groups.flat().map((e) => e.env))].sort();
    ik.rows.set(c.key, { ...importRowIds(c.id, c.preset, ik.rows), env: names.join(" "), selected: true, regions: (c.regions || []).join(" ") });
  }
  stopIntakePoll();
  renderIntakeReview();
  setIntakePhase("review");
  $("intake-review").querySelector("h3").focus();
}

function placeList(entries) {
  return h("ul", { class: "plain mono intake-places", translate: "no" }, entries.map((e) => h("li", null, `${entryPlace(e)} · ${count(e.length, "byte")}`)));
}

// intakeSingleButton stores a key of preset on its own, through the form of
// the preset, prefilled with its value, which leaves this review (D134,
// docs/intake.md §4).
function intakeSingleButton(index, preset) {
  const p = servedPreset(preset);
  return p ? h("button", { type: "button", class: "secondary small", onclick: run(() => storeIntakeSingle(p, index)) }, `Store with the ${presetTitle(p)} flow`) : null;
}

// INTAKE_LEAVES says what scro import leaves on the machine for a key
// of the preset that the intake does not seal (docs/intake.md §2).
const INTAKE_LEAVES = {
  github: "scro key import leaves the token on disk as it is: replace its value with the placeholder there by hand.",
  cloudflare: "scro key import leaves the token on disk as it is: replace its value with the placeholder there by hand.",
};

async function storeIntakeSingle(p, index) {
  const entries = await openUpload();
  try {
    const e = entries.find((x) => x.index === index);
    if (!e) throw new PageError("intake_changed", "the upload no longer holds that entry");
    chooseCredential(p);
    $("credential-form").secret.value = new TextDecoder().decode(e.value);
  } finally {
    wipe(entries);
  }
  stopIntakePoll();
}

function renderIntakeReview() {
  const r = ik.review;
  const rec = ik.record;
  const sections = [
    importSection(`Uploaded by ${rec.agent_id}`, null,
      factList([
        ["Machine name", h("span", { class: "mono", translate: "no", id: "intake-agent-id" }, rec.agent_id)],
        ["Machine address", h("span", { class: "mono", translate: "no", id: "intake-agent-addr" }, rec.agent_addr)],
        ["Arrived", fmtTime(rec.uploaded_at)],
        ["Entries", String(r.count)],
      ]),
      h("p", { class: "hint" }, "That machine's token uploaded these entries. If you did not just run scro key import there, cancel the intake.")),
  ];
  sections.push(importSection(r.credentials.length ? `${count(r.credentials.length, "key")} to seal` : "No provider key to seal",
    r.credentials.length
      ? `${storeLede(r.credentials.map((c) => c.preset))} Untick a key to leave it on the machine, or pick a stored credential it replaces.`
      : "None of the entries is a provider key this page stores in bulk.",
    r.credentials.length ? h("ul", { class: "import-list" }, r.credentials.map(intakeRow)) : null));
  for (const g of singleGroups(r.single)) {
    sections.push(importSection(`${g.title} tokens`,
      `A ${g.title} token is stored on its own, with its gate, never through the intake. ${r.credentials.length
        ? `Seal the keys above first: the ${g.title} flow leaves this review.`
        : `The ${g.title} flow leaves this review; afterwards, open Import from a machine again to cancel this intake.`} ${INTAKE_LEAVES[g.preset] || ""}`.trim(),
      h("ul", { class: "import-list" }, g.keys.map((s) => h("li", { class: "import-item" },
        h("p", { class: "mono", translate: "no" }, `${entryPlace(s)} · ${count(s.length, "byte")}`),
        intakeSingleButton(s.index, s.preset))))));
  }
  if (r.refused.length) {
    sections.push(importSection("Not for agents: keys that manage other keys", null,
      h("p", { class: "banner warn" }, h("strong", null, "Remove these from the machine."),
        " Each can create or manage other keys, so it should never reach an agent, and the intake does not seal it. If an agent could have read one, revoke it at the provider."),
      h("ul", { class: "import-list" }, r.refused.map((m) => h("li", { class: "import-item warn" },
        h("p", null, h("span", { class: "mono", translate: "no" }, entryPlace(m)), `: ${m.reason}`))))));
  }
  if (r.unmapped.length) {
    sections.push(importSection("Not sealed: secrets with no preset",
      "These stay on the machine as they are, where an agent can read them, until you remove them there or store each with Custom.",
      h("ul", { class: "import-list" }, r.unmapped.map((u) => h("li", { class: "import-item" },
        h("p", null, h("span", { class: "mono", translate: "no" }, entryPlace(u)), h("span", { class: "meta" }, `: ${u.reason}`)))))));
  }
  if (r.settings.length) {
    sections.push(h("details", { class: "import-section ignored" },
      h("summary", null, `Ignored: local settings (${r.settings.length})`),
      h("p", { class: "hint" }, "These look like settings, not secrets. They stay on the machine and need no change."),
      h("ul", { class: "import-list" }, r.settings.map((s) => h("li", { class: "import-item compact" }, h("p", { class: "mono", translate: "no" }, entryPlace(s)))))));
  }
  sections.push(h("div", { id: "intake-advice" }),
    h("p", { class: "two-taps" }, h("strong", null, "Sealing takes two passkey taps for all the keys."),
      " The first lets this device read the vault key and seal each key; nothing is signed or sent. The second approves storing them all at once, all or none, and names the entries scro key import replaces."),
    h("p", { class: "hint needs-unlock" }, "Sealing needs an unlocked vault. ", h("a", { href: "#vault", "data-close": true }, "Unlock")));
  fill($("intake-review"), ...sections);
}

function intakeRow(c) {
  const row = ik.rows.get(c.key);
  const key = `intake-${c.key}`;
  const box = h("input", { type: "checkbox", id: `${key}-pick`, checked: row.selected, onchange: (ev) => {
    row.selected = ev.target.checked;
    updateIntake();
  } });
  const storeAs = storeAsFields(row, key, servedPreset(c.preset), updateIntake);
  row.envInput = h("input", { id: `${key}-env`, class: "mono", value: row.env, spellcheck: "false", autocapitalize: "none", autocomplete: "off", "aria-describedby": `${key}-status`, oninput: (ev) => {
    row.env = ev.target.value;
    updateIntake();
  } });
  row.status = h("p", { class: "import-status", id: `${key}-status`, "aria-live": "polite" });
  const groups = c.groups.length === 1
    ? [placeList(c.groups[0])]
    : [h("p", { class: "banner warn" }, "These entries hold different keys. One credential holds one key: pick the one to seal; the others stay on the machine."),
      h("fieldset", { class: "choices" }, h("legend", { class: "sr-only" }, `Which ${presetTitle(servedPreset(c.preset))} key to seal`),
        c.groups.map((g, i) => h("label", { class: "check choice" },
          h("input", { type: "radio", name: `${key}-group`, value: String(i), checked: ik.picked.get(c.key) === i, onchange: () => {
            ik.picked.set(c.key, i);
            updateIntake();
          } }),
          h("span", { class: "choice-text" }, placeList(g)))))];
  return h("li", { class: "import-item", "data-preset": c.preset, "data-key": c.key },
    h("label", { class: "check", for: box.id }, box, h("span", { class: "item-title" }, presetTitle(servedPreset(c.preset)))),
    h("p", { class: "meta" }, (keyPairPreset(servedPreset(c.preset)) || (c.preset === "planetscale" && c.groups[0]?.length === 2)) ? "One key pair, joined from these two entries. Values hidden; only their lengths show." : "Values hidden; only their lengths show."),
    ...groups,
    storeAs,
    hasTemplates(servedPreset(c.preset)) ? regionsField(row, key, updateIntake) : null,
    h("div", { class: "field import-id" }, h("label", { for: row.envInput.id }, "Placeholder names"), row.envInput, row.status));
}

// intakeProblem says why a row cannot be sealed, or null. Its placeholder
// names must keep each sealed entry's name: scro import gives that name the
// placeholder, and the seal maps the entry to it.
function intakeProblem(c, row, ids) {
  const p = servedPreset(c.preset);
  const problem = importProblem(row, ids, p, allowAndAsk(p));
  if (problem) return problem;
  const picked = rowEntries(c);
  if (!picked) return "Pick the key to seal.";
  const env = parseEnv(row.env);
  const missing = picked.find((e) => !env.includes(e.env));
  return missing ? `Placeholder names: keep ${missing.env}, the name scro key import sets to the placeholder.` : null;
}

function updateIntake() {
  if (ik.phase !== "review" || !ik.review) return;
  const picked = ik.review.credentials.filter((c) => ik.rows.get(c.key).selected);
  const ids = picked.map((c) => ik.rows.get(c.key).id);
  let problems = 0;
  for (const c of ik.review.credentials) {
    const row = ik.rows.get(c.key);
    if (!row.status) continue;
    const problem = row.selected ? intakeProblem(c, row, ids) : null;
    const refused = ik.failed && ik.failed.key === c.key ? ik.failed.message : null;
    if (problem) problems += 1;
    markRow(row, problem);
    const stored = credentials.some((x) => x.id === row.id);
    row.status.className = `import-status${problem || refused ? " field-error" : ""}`;
    fill(row.status, ...(!row.selected ? ["Left on the machine."]
      : problem ? [problem]
        : [stored ? h("span", { class: "badge warn" }, `replaces ${row.id}`) : h("span", { class: "badge" }, "new"),
          stored ? " The stored secret and rules are replaced; the second tap shows anything that widens access." : "",
          refused ? h("span", { class: "refused" }, ` The proxy process refused this one: ${refused}`) : ""]));
  }
  fill($("intake-advice"), ...(picked.length ? [rotationAdvice(picked.map((c) => c.preset).sort())] : []));
  const submit = $("intake-submit");
  submit.textContent = picked.length ? `Seal ${count(picked.length, "credential")}` : "Seal credentials";
  submit.disabled = !picked.length || problems > 0 || picked.length > v.PUT_MANY_MAX || !status || status.vault !== "unlocked";
}

// sealIntake reads the vault key (tap 1 of 2), opens the upload again,
// seals each picked key and wipes the values, then signs credential.put_many
// with the intake member (tap 2 of 2). The proxy process stores all of them
// or none and seals the intake on commit.
async function sealIntake() {
  const picked = ik.review.credentials.filter((c) => ik.rows.get(c.key).selected);
  const ids = picked.map((c) => ik.rows.get(c.key).id);
  if (!picked.length) throw new PageError("bad_request", "tick at least one key to seal");
  if (picked.length > v.PUT_MANY_MAX) throw new PageError("bad_request", `one seal stores at most ${v.PUT_MANY_MAX} credentials`);
  for (const c of picked) {
    const problem = intakeProblem(c, ik.rows.get(c.key), ids);
    if (problem) throw new PageError("bad_request", `${ik.rows.get(c.key).id}: ${problem}`);
  }
  ik.failed = null;
  updateIntake();
  const wks = await wrappedVaultKeys();
  const steps = tapSteps([READ_KEY_TAP, `Seal ${count(picked.length, "credential")}`]);
  const vaultKey = await readVaultKey(wks, steps.next(), `so this device can seal all ${count(picked.length, "key")} before upload.`,
    "The next tap approves storing them all at once and names the entries scro key import replaces; it signs each sealed key's hash, so it can only come after this one.");
  const items = [];
  const mapping = [];
  const notes = new Map();
  let entries = [];
  try {
    entries = await openUpload();
    for (const c of picked) {
      const row = ik.rows.get(c.key);
      const group = rowEntries(c);
      const opened = group.map((g) => entries.find((e) => e.index === g.index));
      const p = servedPreset(c.preset);
      const pair = keyPairPreset(p);
      const pscalePair = p && p.name === "planetscale";
      if (opened.some((e, i) => !e || e.name !== group[i].name || e.source !== group[i].source || (!pair && !pscalePair && !sameBytes(e.value, opened[0].value)))) {
        throw new PageError("intake_changed", "the upload no longer matches the review; review it again");
      }
      // An AWS key pair's two entries join into one secret, which the
      // credential holds with the preset's hosts filled for the row's
      // regions and the preset's gate (C31). PlanetScale's service token id
      // and token join into <id>:<token> the same way.
      const joined = pair ? pairAws(opened).pairs[0] : pscalePair ? pairPlanetScale(opened).pairs[0] : null;
      if ((pair || pscalePair) && !joined) throw new PageError("intake_changed", "the upload no longer holds that key pair; review it again");
      const rules = hasTemplates(p) ? fillPreset(p, { [REGION]: words(row.regions) }) : p;
      if (importRefuses(allowAndAsk(rules))) throw new PageError("bad_request", `${row.id}: a host of a preset with a gate is never sealed through the intake`);
      const stored = credentials.find((x) => x.id === row.id);
      try {
        items.push({
          id: row.id,
          ciphertext: await v.sealCredential(vaultKey, row.id, joined ? joined.value : opened[0].value),
          allow: rules.allow,
          ...askMember(rules.ask),
          deny: rules.deny,
          inject: rules.inject,
          gate: p.gate,
          group: credentialGroup(p.gate, null),
          env: parseEnv(row.env),
          placeholder: proposePlaceholder(rules, row.id),
          // A replaced credential keeps its folder (C95) and its label (C149).
          folder: stored ? stored.folder : "",
          label: rowLabel(row),
          replaces: Boolean(stored),
        });
      } finally {
        if (joined) joined.value.fill(0);
      }
      for (const e of group) mapping.push({ credential_id: row.id, index: e.index, env_name: e.env });
      notes.set(row.id, group.map(entryPlace).join("; "));
    }
  } finally {
    vaultKey.fill(0);
    wipe(entries);
  }
  const { action, ciphertexts } = await v.putManyAction(items, { id: ik.id, entries: mapping });
  const presetOf = new Map(picked.map((c) => [ik.rows.get(c.key).id, c.preset]));
  const keyOf = new Map(picked.map((c) => [ik.rows.get(c.key).id, c.key]));
  const dangerRows = [];
  for (const c of action.credentials) {
    const d = credentialDiff(credentials.find((x) => x.id === c.id), c);
    if (d.danger) dangerRows.push(...d.rows.map(([k, val]) => [`${c.id}: ${k}`, val]));
  }
  try {
    await signed(action, { extra: { ciphertexts }, dangerRows, danger: dangerRows.length > 0, step: steps.next(), notes });
  } catch (err) {
    throw placeholderTaken(intakeItemError(err, action, keyOf));
  }
  let sealed = true;
  try {
    sealed = (await api("GET", `/v1/intakes/${ik.id}`)).state === "sealed";
  } catch {
    sealed = false;
  }
  const stored = action.credentials.map((c) => ({ id: c.id, replaces: c.replaces, preset: presetOf.get(c.id), from: notes.get(c.id) }));
  renderIntakeDone(stored, action.intake.entries, sealed);
  setIntakePhase("done");
  if (!sealed) {
    writeStaleIntake(null);
    $("intake-cancel").hidden = true;
  }
  $("intake-done").focus();
  notice(`Stored ${count(stored.length, "credential")} from the intake: ${stored.map((s) => s.id).join(", ")}.`);
}

function intakeItemError(err, action, keyOf) {
  const m = err instanceof PageError ? /^credentials\[(\d+)\]: ([\s\S]*)$/.exec(err.message) : null;
  const c = m ? action.credentials[Number(m[1])] : null;
  if (!c) return err;
  ik.failed = { key: keyOf.get(c.id), message: m[2] };
  updateIntake();
  return new PageError(err.code, `the proxy process refused ${c.id}, so none of the ${count(action.credentials.length, "credential")} was stored: ${m[2]}`);
}

// renderIntakeDone leads with the next step, a token for the uploading agent,
// then lists what was stored, the rotation advice and what stays on the agent
// machine.
function renderIntakeDone(stored, sealedEntries, sealed) {
  const agentId = ik.record.agent_id;
  const newIds = stored.map((s) => s.id);
  const theirs = tokens.filter((t) => t.agent_id === agentId);
  const lacking = theirs.filter((t) => newIds.some((id) => !t.credentials.includes(id)));
  const sealedIdx = new Set(sealedEntries.map((e) => e.index));
  const left = [
    ...ik.review.credentials.flatMap((c) => c.groups.flat()).filter((e) => !sealedIdx.has(e.index)),
    ...ik.review.unmapped, ...ik.review.refused,
  ].sort((a, b) => a.index - b.index);
  const editToken = (t) => {
    $("credential-dialog").close();
    location.hash = "#tokens";
    openEditTokenDialog(t);
    for (const box of $("edit-token-credentials").querySelectorAll("input[name=credential]")) if (newIds.includes(box.value)) box.checked = true;
    syncFolders($("edit-token-credentials"));
  };
  let tokenSection;
  if (lacking.length && setCredentialsOn()) {
    tokenSection = importSection(`Next: let ${agentId} use them`,
      `${agentId} may not use the new credentials yet: add them with one tap.`,
      h("div", { class: "row" }, lacking.map((t) => h("button", { type: "button", onclick: () => editToken(t) }, `Add them to token ${t.id}`))));
  } else if (lacking.length || !theirs.length) {
    tokenSection = importSection(`Next: let ${agentId} use them`,
      theirs.length ? "It may not use the new credentials yet, and changing a machine's credentials is off here: add it again with them." : `No machine is named ${agentId}: add one with the new credentials.`,
      h("button", { type: "button", onclick: () => mintFor(newIds) }, "Add a machine for them"));
  } else {
    tokenSection = importSection("It may use them already", `${agentId} may use every new credential.`);
  }
  fill($("intake-done"),
    h("p", { class: sealed ? "banner ok" : "banner warn" }, sealed
      ? `Sealed ${sealedEntries.length} ${sealedEntries.length === 1 ? "entry" : "entries"} into ${count(stored.length, "credential")}. scro key import on ${agentId} now replaces exactly these with placeholders and leaves the rest on disk. The page dropped every value it read.`
      : "Stored, but the intake closed before the seal: scro key import rewrites nothing. Replace each sealed value with its placeholder on the machine by hand."),
    tokenSection,
    importSection("Stored", null, h("ul", { class: "import-list" }, stored.map((s) => h("li", { class: "import-item" },
      h("p", { class: "item-title" }, h("span", { class: "mono", translate: "no" }, s.id), h("span", { class: s.replaces ? "badge warn" : "badge" }, s.replaces ? "replaced" : "new")),
      h("p", { class: "meta" }, `${presetTitle(servedPreset(s.preset) || { name: s.preset })} preset · from `, h("span", { class: "mono", translate: "no" }, s.from)))))),
    rotationAdvice([...new Set(stored.map((s) => s.preset))]),
    ...singleGroups(ik.review.single).map((g) => importSection(`${g.title} tokens, still to store`,
      `Store each with the ${g.title} flow; it carries the ${g.title} gate. ${INTAKE_LEAVES[g.preset] || ""}`.trim(),
      h("ul", { class: "import-list" }, g.keys.map((s) => h("li", { class: "import-item" },
        h("p", { class: "mono", translate: "no" }, entryPlace(s)), intakeSingleButton(s.index, s.preset)))))),
    left.length ? importSection("Left on the machine", "scro key import leaves these as they are. Each stays a leak there until you store it here or remove it.",
      h("ul", { class: "import-list" }, left.map((e) => h("li", { class: "import-item compact" }, h("p", { class: "mono", translate: "no" }, entryPlace(e)))))) : null,
    sealed ? h("p", { class: "hint" }, "scro key import reads the result within seconds. Once it says it replaced the entries, close the intake; it also closes on its own 10 minutes after it opened.") : null,
  );
}

// cancelIntake closes the flow's intake with one tap: while waiting or in
// review, or once sealed and read by scro import.
async function cancelIntake() {
  const id = ik.id;
  if (!id) return;
  const sealed = ik.phase === "done";
  await cancelIntakeById(id);
  writeStaleIntake(null);
  resetIntake();
  notice(sealed ? "The intake is closed." : "The intake is cancelled. scro key import gets “no intake” and rewrites nothing.");
}

function initIntake() {
  $("intake-form").addEventListener("submit", run(() => (ik.phase === "start" ? openIntake() : sealIntake())));
  $("intake-cancel").addEventListener("click", run(cancelIntake));
  $("intake-back").addEventListener("click", () => {
    showCredentialStep("choose");
    focusChooser();
  });
  $("credential-dialog").addEventListener("close", resetIntake);
}

// ---- the token and passkey dialogs ----

// mintFor opens the mint dialog with the credential ids just stored ticked,
// once the page lists them.
async function mintFor(ids) {
  try {
    if (!ids.every((id) => credentials.some((c) => c.id === id))) await refresh();
    $("credential-dialog").close();
    location.hash = "#tokens";
    openTokenDialog();
    for (const box of $("token-form").querySelectorAll("input[name=credential]")) box.checked = ids.includes(box.value);
    syncFolders($("token-credentials"));
    updateMintLifetime();
  } catch (err) {
    showError(err);
  }
}

function saveTokenDraft() {
  const f = $("token-form");
  writeDraft("token", {
    agent: f.agent.value,
    label: f.label.value,
    credentials: mintCredentialIds(),
    ttl: $("token-ttl").value,
    ttl_custom: mintField.input.value,
    cidr_mode: cidrMode(f),
    cidrs: f.cidrs.value,
    host: f.host.value,
    alerts: mintAlerts,
  });
}

// fillTokenDialog empties the mint form, then fills it from draft, the form
// draft kept for it unless the caller passes null.
function fillTokenDialog(draft = readDraft("token")) {
  const f = $("token-form");
  f.reset();
  fill($("token-agent-ids"), ...[...new Set(tokens.map((t) => t.agent_id))].sort().map((id) => h("option", { value: id })));
  againToken = null;
  for (const id of ["token-again-note", "token-again-old", "token-request-note", "token-cidrs-proposed"]) $(id).hidden = true;
  // Disabled, the old token's choice is not required of a plain mint.
  $("token-again-old").disabled = true;
  updateAgainSubmit();
  if (draft) {
    const d = draft.fields;
    f.agent.value = str(d.agent);
    f.label.value = str(d.label);
    if (str(d.cidr_mode) === "cidrs") f.cidr_mode.value = "cidrs";
    if (str(d.cidrs)) f.cidrs.value = d.cidrs;
    if (str(d.host)) f.host.value = d.host;
    const ids = new Set(Array.isArray(d.credentials) ? d.credentials : []);
    for (const box of f.querySelectorAll("input[name=credential]")) box.checked = ids.has(box.value);
    mintField.input.value = str(d.ttl_custom);
    if (Array.isArray(d.alerts)) mintAlerts = d.alerts.filter(Number.isSafeInteger);
    if ([...$("token-ttl").options].some((o) => o.value === str(d.ttl))) {
      $("token-ttl").value = d.ttl;
      mintTTLPicked = true;
    }
    updateMintLifetime();
  }
  syncFolders($("token-credentials"));
  // The token binds at its first use (index.html, C159) unless the draft names CIDRs.
  showCidrField(f);
  updateCidrWarning();
  checkAgentId();
  markField(f.label, "token-label-error", "");
  markField(f.host, "token-host-error", "");
  showDraftNote("token-draft-note", draft, null, () => {
    clearDraft("token");
    renderDrafts();
    fillTokenDialog();
    f.agent.focus();
  });
}

function openTokenDialog() {
  activeMachineOffer = null;
  fillTokenDialog();
  const offerNote = $("token-offer-note");
  if (offerNote) offerNote.hidden = true;
  const fwHint = $("token-forwarder-hint");
  if (fwHint) {
    fwHint.hidden = false;
    const cmd = $("token-enroll-cmd");
    if (cmd) cmd.textContent = `sudo scro setup forwarder --enroll --user NAME --vault ${location.origin}`;
  }
  $("token-where").hidden = false;
  showDialog($("token-dialog"));
  focusOnFine($("token-form").agent);
}

// passkeyKind is the kind the passkey form picks: "unlocks" or "approves only".
function passkeyKind(form) {
  return form.passkey_kind.value === "approves only" ? "approves only" : "unlocks";
}

// The taps of adding a passkey, by kind, as the dialog lists them before the first.
const PASSKEY_TAPS = {
  unlocks: [
    "An existing passkey that unlocks reads the vault key on this device.",
    "The new passkey is created, on this device or a security key.",
    "The new passkey proves you hold it.",
    "An existing passkey that unlocks approves adding it.",
  ],
  "approves only": [
    "The new passkey is created, on this device or a security key.",
    "The new passkey proves you hold it.",
    "An existing passkey that unlocks approves adding it.",
  ],
};

const PASSKEY_TAPS_HINT = {
  unlocks: "4–5 taps to submit. 2 with a passkey that already unlocks the vault, and 2–3 with the new passkey.",
  "approves only": "3 taps to submit. 1 with a passkey that already unlocks the vault, and 2 with the new passkey.",
};

function renderPasskeyTaps() {
  const kind = passkeyKind($("passkey-form"));
  const taps = PASSKEY_TAPS[kind];
  $("passkey-taps-hint").textContent = PASSKEY_TAPS_HINT[kind];
  fill($("passkey-taps"), ...taps.map((t) => h("li", null, t)));
}

function savePasskeyDraft() {
  const f = $("passkey-form");
  writeDraft("passkey", { passkey_name: f.passkey_name.value, kind: passkeyKind(f) });
}

function fillPasskeyDialog() {
  const f = $("passkey-form");
  f.reset();
  const draft = readDraft("passkey");
  if (draft) {
    f.passkey_name.value = str(draft.fields.passkey_name);
    if (str(draft.fields.kind) === "approves only") f.passkey_kind.value = "approves only";
  }
  renderPasskeyTaps();
  markField(f.passkey_name, "passkey-name-error", "");
  showDraftNote("passkey-draft-note", draft, null, () => {
    clearDraft("passkey");
    renderDrafts();
    fillPasskeyDialog();
    f.passkey_name.focus();
  });
}

function openPasskeyDialog() {
  fillPasskeyDialog();
  showDialog($("passkey-dialog"));
  focusOnFine($("passkey-form").passkey_name);
}

// renderDrafts offers, in each view, to resume an unsent draft, e.g. after a
// reload. A draft for a credential that no longer exists is dropped.
function renderDrafts() {
  if (!status || status.setup_needed) return;
  const banner = (text, label, open, name) => h("div", { class: "draft-banner" },
    h("p", null, text),
    h("div", { class: "row" },
      h("button", { type: "button", class: "secondary small", onclick: open }, label),
      h("button", { type: "button", class: "ghost small", onclick: () => {
        clearDraft(name);
        renderDrafts();
      } }, "Discard")));
  const put = (id, items) => {
    fill($(id), ...items);
    $(id).hidden = !items.length;
  };
  const creds = [];
  const add = readDraft("credential.add");
  if (add) {
    const id = str(add.fields.credential_id);
    creds.push(banner(`Unsent credential from ${choiceTitle(str(add.fields.choice))}${id ? `, ${id}` : ""}, saved ${fmtTime(add.saved_at)}.`,
      "Resume adding a credential", () => openCredentialDialog(null), "credential.add"));
  }
  for (const name of draftNames("credential.replace.")) {
    const id = name.slice("credential.replace.".length);
    const c = credentials.find((x) => x.id === id);
    const d = readDraft(name);
    if (!d) continue;
    if (!c) {
      clearDraft(name);
      continue;
    }
    creds.push(banner(`Unsent changes to credential ${id}, saved ${fmtTime(d.saved_at)}.`, `Resume replacing ${id}`, () => openCredentialDialog(c), name));
  }
  for (const name of draftNames(credentialLabelDraftName(""))) {
    const c = credentials.find((x) => credentialLabelDraftName(x.id) === name);
    const d = readDraft(name);
    if (!d) continue;
    if (!c) {
      clearDraft(name);
      continue;
    }
    creds.push(banner(`Unsent label for credential ${c.id}, saved ${fmtTime(d.saved_at)}.`, `Resume the label of ${c.id}`, () => openCredentialLabelDialog(c), name));
  }
  for (const name of draftNames(rulesDraftName(""))) {
    const c = credentials.find((x) => rulesDraftName(x.id) === name);
    const d = readDraft(name);
    if (!d) continue;
    if (!c) {
      clearDraft(name);
      continue;
    }
    creds.push(banner(`Unsent rules for credential ${c.id}, saved ${fmtTime(d.saved_at)}.`, `Resume the rules of ${c.id}`, () => openRulesDialog(c), name));
  }
  for (const name of draftNames(envDraftName(""))) {
    const c = credentials.find((x) => envDraftName(x.id) === name);
    const d = readDraft(name);
    if (!d) continue;
    if (!c) {
      clearDraft(name);
      continue;
    }
    creds.push(banner(`Unsent placeholder names for credential ${c.id}, saved ${fmtTime(d.saved_at)}.`, `Resume the placeholder names of ${c.id}`, () => openEnvDialog(c), name));
  }
  for (const name of draftNames(agentsDraftName(""))) {
    const c = credentials.find((x) => agentsDraftName(x.id) === name);
    const d = readDraft(name);
    if (!d) continue;
    if (!c || !setCredentialsOn()) {
      clearDraft(name);
      continue;
    }
    if (!agentsDraft(c)) continue;
    creds.push(banner(`Unsent change to the machines that use ${c.id}, saved ${fmtTime(d.saved_at)}.`, `Resume choosing the machines for ${c.id}`, () => openAgentsDialog(c), name));
  }
  const move = readDraft(folderDraftName(null));
  const moveOne = move && typeof move.fields.one === "string" ? move.fields.one : null;
  if (moveOne && !credentials.some((c) => c.id === moveOne)) clearDraft(folderDraftName(null));
  else if (move) creds.push(banner(`Unsent move to a folder, saved ${fmtTime(move.saved_at)}.`, moveOne ? `Resume moving ${moveOne}` : "Resume moving credentials", () => openFolderDialog(null, moveOne), folderDraftName(null)));
  for (const name of draftNames(folderDraftName(""))) {
    const folder = name.slice(folderDraftName("").length);
    const d = readDraft(name);
    if (!d) continue;
    if (!credentials.some((c) => c.folder === folder)) {
      clearDraft(name);
      continue;
    }
    creds.push(banner(`Unsent new name for the folder ${folder}, saved ${fmtTime(d.saved_at)}.`, `Resume renaming ${folder}`, () => openFolderDialog(folder), name));
  }
  put("credential-drafts", creds);
  const tok = readDraft("token");
  const agent = tok ? str(tok.fields.agent) : "";
  const toks = tok ? [banner(`Unsent machine${agent ? ` ${agent}` : ""}, saved ${fmtTime(tok.saved_at)}.`, "Resume adding a machine", openTokenDialog, "token")] : [];
  for (const [draftName, what, label, open] of [
    [editDraftName, "credential changes", (t) => `Resume editing ${machineName(t)}`, openEditTokenDialog],
    [labelDraftName, "label", (t) => `Resume the label of ${machineName(t)}`, openLabelDialog],
    [cidrsDraftName, "source CIDRs", (t) => `Resume the source CIDRs of ${machineName(t)}`, openCidrsDialog],
    [alertsDraftName, "expiry alerts", (t) => `Resume the expiry alerts of ${machineName(t)}`, openAlertsDialog],
  ]) {
    for (const name of draftNames(draftName(""))) {
      const t = tokens.find((x) => draftName(x.id) === name);
      const d = readDraft(name);
      if (!d) continue;
      if (!t) {
        clearDraft(name);
        continue;
      }
      toks.push(banner(`Unsent ${what} to ${machineName(t)}, saved ${fmtTime(d.saved_at)}.`, label(t), () => open(t), name));
    }
  }
  put("token-drafts", toks);
  const pk = readDraft("passkey");
  const pkName = pk ? str(pk.fields.passkey_name) : "";
  put("passkey-drafts", pk ? [banner(`Unsent passkey${pkName ? ` ${pkName}` : ""}, saved ${fmtTime(pk.saved_at)}.`, "Resume adding a passkey", openPasskeyDialog, "passkey")] : []);
}

// deleteCredential names what else the delete changes before the tap: the
// tokens that drop it (C463) and, for a gated credential, the policy that
// may name it.
async function deleteCredential(id, { rows: asked = [], decline, request, title } = {}) {
  const c = credentials.find((x) => x.id === id);
  const users = tokens.filter((t) => t.credentials.includes(id));
  const jobs = c ? trustsUsing(c) : [];
  const policy = rm.returnHref(status && status.ui_origin, "/policy");
  const rows = [
    ...asked,
    ["Machines", users.length ? [mono(users.map(tokenName).join(", ")), users.length === 1 ? " drops it." : " drop it."] : "No machine uses it."],
    jobs.length ? ["Cloud jobs", [mono(jobs.map((t) => t.id).join(", ")), jobs.length === 1 ? " drops it." : " drop it."]] : null,
    c && c.gate === "github" ? ["GitHub policy", ["If it maps this credential or reads GitHub with it, change it first: the gate's reads with it fail. ",
      policy ? h("a", { href: policy, rel: "noreferrer" }, "Open the policy") : null]] : null,
    c && c.gate ? ["To rotate", "Edit secret keeps the id, its machines and the policy that names it."] : null,
  ].filter(Boolean);
  await signed({ kind: "credential.delete", id }, { contextRows: rows, decline, title, extra: request ? { request } : {} });
  notice(`Credential ${id} deleted.`);
}

function cidrLines(text) {
  return text.split(/[\s,]+/).filter(Boolean);
}

// AGENT_ID_RULE is the agent id rule in the proxy process's words.
const AGENT_ID_RULE = "a machine name is 1 to 64 of a-z, 0-9, '.', '_', '-', starting with a lowercase letter or digit";

// checkAgentId says next to the agent id field why the proxy process would
// refuse it, in place of the browser's pattern message, with a valid id to
// click instead (import-and-mint.md §6). It returns whether the id passes; an
// empty field is the browser's required check.
function checkAgentId() {
  const field = $("token-form").agent;
  const id = field.value.trim();
  const bad = id !== "" && !v.AGENT_ID.test(id);
  const fix = bad ? v.suggestAgentId(id) : "";
  field.setAttribute("aria-invalid", String(bad));
  const use = fix ? h("button", { type: "button", class: "link", onclick: () => {
    field.value = fix;
    field.dispatchEvent(new Event("input", { bubbles: true }));
    field.focus();
  } }, "Use ", h("span", { class: "mono", translate: "no" }, fix)) : null;
  fill($("token-agent-error"), ...(bad ? [`${AGENT_ID_RULE.charAt(0).toUpperCase()}${AGENT_ID_RULE.slice(1)}.`, ...(use ? [" ", use] : [])] : []));
  return !bad;
}

// CIDR_CHOICES are the source CIDRs' common choices (import-and-mint.md §6).
const CIDR_CHOICES = [
  ["This machine only", ["127.0.0.1/32", "::1/128"]],
  ["Private networks", ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]],
  ["Tailscale", ["100.64.0.0/10", "fd7a:115c:a1e0::/48"]],
  ["Any address", ["0.0.0.0/0", "::/0"]],
];

// cidrChoices renders CIDR_CHOICES as inline quick-pick chips under field;
// clicking a chip replaces field and updates the unbound warning and draft.
function cidrChoices(box, field) {
  fill(box, ...CIDR_CHOICES.map(([label, cidrs]) => h("button", {
    type: "button",
    class: "secondary cidr-chip",
    "data-cidrs": cidrs.join(" "),
    title: cidrs.join(", "),
  }, label)));
  box.addEventListener("click", (ev) => {
    const choice = ev.target instanceof Element ? ev.target.closest("button[data-cidrs]") : null;
    if (!choice) return;
    field.value = choice.dataset.cidrs.split(" ").join("\n");
    field.dispatchEvent(new Event("input", { bubbles: true }));
    field.focus();
  });
}

async function mintToken(ev) {
  const form = ev.target;
  const agentId = form.agent.value.trim();
  if (!agentId) {
    const msg = "fill in the machine name first";
    markField(form.agent, "token-agent-error", msg, true);
    throw new PageError("bad_request", msg);
  }
  if (!checkAgentId()) {
    form.agent.scrollIntoView({ block: "center", behavior: "smooth" });
    form.agent.focus({ preventScroll: true });
    throw new PageError("bad_request", AGENT_ID_RULE);
  }
  const offer = activeMachineOffer;
  const label = checkLabel(form.label, "token-label-error");
  const host = form.host.value.trim();
  const credentials = [...form.querySelectorAll("input[name=credential]:checked")].map((i) => i.value);
  const ttl = mintField.checked();
  if (ttl === null) throw new Cancelled();
  if (offer && offer.replace_token_id && !offer.replaced) {
    throw new PageError("not_found", `token ${offer.replace_token_id} is gone, so nothing was enrolled. ${REPLACED_GONE}`);
  }
  const firstUse = !offer && cidrMode(form) === "first-use";
  markField(form.cidrs, "token-cidrs-error", "");
  let cidrs = [];
  if (!offer && !firstUse) {
    try {
      cidrs = cidrLines(form.cidrs.value);
    } catch (err) {
      markField(form.cidrs, "token-cidrs-error", err.message, true);
      throw err;
    }
  }
  if (!offer && !firstUse && !cidrs.length) {
    const msg = "name at least one source CIDR, or pick the address of its first use";
    markField(form.cidrs, "token-cidrs-error", msg, true);
    throw new PageError("bad_request", msg);
  }
  markField(form.host, "token-host-error", "");
  if (!offer && !host) {
    const msg = "fill in the proxy host first";
    markField(form.host, "token-host-error", msg, true);
    throw new PageError("bad_request", msg);
  }
  // "New token like this" asks what happens to the old token before any
  // tap; revoking it makes the one tap a token.replace (C176).
  const old = againToken;
  const revokeId = offer && offer.replace_token_id ? offer.replace_token_id : (Boolean(old) && form.again_old.value === "revoke" ? old.id : "");
  const revoke = Boolean(revokeId);
  const action = {
    kind: revoke ? "token.replace" : "token.mint",
    agent_id: agentId,
    credentials,
    ttl_s: ttl,
    source_cidrs: cidrs,
  };
  // C159: a mint that names its CIDRs leaves bind_first_use out, so its canonical action stays.
  if (firstUse) action.bind_first_use = true;
  // A mint without a label leaves it out, so its canonical action stays.
  if (label) action.label = label;
  // Likewise alerts (C179).
  const alerts = tickedAlerts($("token-alert-choices"));
  if (alerts.length) action.alerts_s = alerts;
  if (revoke) action.revokes = revokeId;
  if (offer) {
    action.offer = offer.offer_id;
    action.public_key = offer.public_key;
    action.key_tier = offer.key_tier;
    action.secret_sha256 = offer.secret_sha256;
  }
  const tapOpts = offer
    ? {
        approveLabel: revoke ? "Enroll and replace old token" : "Enroll machine",
        contextRows: [
          ["Verification code", mono(offer.code)],
          ["Key custody (reported)", v.keyTierLabel(offer.key_tier) || offer.key_tier],
          ...(offer.replace_token_id ? [["Replaces token", mono(offer.replace_token_id)]] : []),
          ...(offer.remote_addr ? [["Enrolling from", mono(offer.remote_addr)]] : []),
        ],
      }
    : (revoke ? { approveLabel: REPLACE_LABEL, contextRows: [["Old token added", fmtTime(old.created_at)]] } : {});
  const res = await signed(action, tapOpts);
  writeLifetime(credentials, action.ttl_s);
  if (offer) {
    activeMachineOffer = null;
    $("token-dialog").close();
    machineOffers = machineOffers.filter((o) => o.offer_id !== offer.offer_id);
    renderMachineOffers();
    notice(`${res.agent_id} enrolled (${v.keyTierLabel(res.key_tier) || res.key_tier}). The machine finishes setup on its own.`);
    return;
  }
  // The next mint in this page load starts from the host used here.
  form.host.defaultValue = host;
  clearDraft("token");
  $("token-dialog").close();
  showMinted(res, host, { source_cidrs: cidrs, bind_first_use: firstUse }, credentials, old && !revoke ? old : null);
}

// REPLACE_LABEL names the mint form's submit button and the tap's approve
// button once the person chose to revoke the old token.
const REPLACE_LABEL = "Add and revoke the old token";

// updateAgainSubmit names the mint form's submit button after the choice for
// the old token.
function updateAgainSubmit() {
  const f = $("token-form");
  f.querySelector("button[type=submit]").textContent = againToken && f.again_old.value === "revoke" ? REPLACE_LABEL : "Add machine";
}

// againToken is the stored token "New token like this" prefilled the mint
// form from, or null for a plain mint (C142).
let againToken = null;

// fillFromToken fills the mint form with what a token that replaces t keeps:
// its machine name, label, alerts (C179) and the credentials still stored. The
// lifetime does not carry over. It returns the credential ids it ticked, and
// those no longer stored.
function fillFromToken(t) {
  const f = $("token-form");
  f.agent.value = t.agent_id;
  f.label.value = t.label || "";
  for (const box of f.querySelectorAll("input[name=credential]")) box.checked = t.credentials.includes(box.value);
  syncFolders($("token-credentials"));
  mintTTLPicked = false;
  mintAlerts = [...t.alerts_s];
  updateMintLifetime();
  checkAgentId();
  const kept = t.credentials.filter((id) => credentials.some((c) => c.id === id));
  return { kept, gone: t.credentials.filter((id) => !kept.includes(id)) };
}

// mintAgain opens the mint form prefilled from stored token t, from this
// page's own token list: agent id, label, source CIDRs and the credentials
// still stored. The lifetime starts as in any mint: the one last used for
// these credentials, else the maximum (C159, C176). Every field stays
// editable. The person picks whether the one tap also revokes t (C176).
function mintAgainDirect(t) {
  openTokenDialog();
  againToken = t;
  const f = $("token-form");
  const { kept, gone } = fillFromToken(t);
  // A token its first use bound mints again to bind at the new one's (C159).
  const firstUse = t.bind_first_use || Boolean(t.bound_at);
  setCidrMode(f, firstUse ? "first-use" : "cidrs");
  f.cidrs.value = firstUse ? "" : (t.source_cidrs.length ? t.source_cidrs : ANY_ADDRESS).join("\n");
  updateCidrWarning();
  $("token-draft-note").hidden = true;
  // The note names what the new token gets as prefilled, since a ticked
  // credential may sit in a folded folder below.
  fill($("token-again-note"), h("strong", null, "Prefilled from token ", mono(t.id), ` for ${t.agent_id}. `),
    "As prefilled, the new token gets ", ...(kept.length ? ["the credentials ", mono(kept.join(", "))] : [NO_CREDENTIALS.charAt(0).toLowerCase() + NO_CREDENTIALS.slice(1)]),
    " and works from ", firstUse ? FIRST_USE : h("span", { translate: "no" }, cidrNodes(t.source_cidrs.length ? t.source_cidrs : ANY_ADDRESS)), ".",
    ...(gone.length ? [" No longer stored, so left out: ", mono(gone.join(", ")), "."] : []),
    " Change any field below before you add it, and pick what happens to this token at the end of the form.");
  $("token-again-note").hidden = false;
  fill($("token-again-old-hint"), "Token ", mono(t.id), `, added ${fmtTime(t.created_at)}, works until you revoke it or it expires.`);
  $("token-again-old").hidden = false;
  $("token-again-old").disabled = false;
  f.agent.focus();
}

function mintAgain(t) {
  if (t.key_tier) {
    const cmd = `sudo scro setup forwarder --enroll --user NAME --vault ${location.origin} --replace ${t.id}`;
    openSetupDialog(`Replace key-bound token for ${machineName(t)}`, [
      h("p", null, "This machine uses a key-bound forwarder token (", v.keyTierLabel(t.key_tier) || t.key_tier, "). Run this command on the machine to generate a fresh key and atomically replace ", mono(t.id), " with one passkey tap:"),
      codeBox("Re-enrollment command", "Copy re-enrollment command", cmd),
      h("p", { class: "hint" }, "Replace NAME with the agent OS user on that machine. No secret crosses the clipboard."),
      h("p", { class: "row" },
        h("button", {
          type: "button",
          class: "secondary small",
          onclick: () => {
            $("setup-dialog").close();
            mintAgainDirect(t);
          },
        }, "Mint direct bearer token instead")),
    ], []);
    return;
  }
  mintAgainDirect(t);
}

// ---- links that fill a form (C150) ----

// openLinked acts on the fragment the page took, once the status read that
// follows is in: it names a refused one; a setup link fills Setup code
// while the vault needs setup; a mint request opens the mint form, and a
// renew link its token's Renew, once the vault is set up and unlocked, after
// the unlock while it is locked; a machine link shows its machine or cloud
// job, locked or not.
function openLinked() {
  const l = linked;
  if (!l) return;
  if (!status.setup_needed && !hasReadStatus(status) && !["offer", "request"].includes(l.kind)) return;
  if (l.refused) {
    linked = null;
    const what = { setup: "this link's setup code", mint: "this link's request", renew: "this link's token id", offer: "this link's key", request: "this link's request", machine: "this link's machine", "machine-offer": "this link's machine offer", credential: "this link's credential id", "pg-target": "this link's PostgreSQL target offer", "ssh-key": "this link's SSH key offer", "ssh-target": "this link's SSH target offer" }[l.kind];
    showError(new PageError("link_refused", `${what} was refused, and nothing was filled: ${l.refused}`));
  } else if (l.kind === "pg-target") {
    if (status.vault !== "unlocked" && !status.setup_needed) {
      history.replaceState(null, "", "#vault");
      showView();
      notice("Unlock the vault, and the PostgreSQL target enrollment opens.");
      keepNotice();
    } else {
      const id = l.offerId;
      linked = null;
      history.replaceState(null, "", "#vault");
      showView();
      openPGTargetOffer(id).catch(showError);
    }
  } else if (l.kind === "ssh-key" || l.kind === "ssh-target") {
    // A lock drops the offer, so while locked it reads as gone.
    linked = null;
    history.replaceState(null, "", "#credentials");
    showView();
    (l.kind === "ssh-key" ? openSSHKeyOffer : openSSHTargetOffer)(l.offerId).catch(showError);
  } else if (l.kind === "machine-offer") {
    if (status.vault !== "unlocked" && !status.setup_needed) {
      history.replaceState(null, "", "#vault");
      showView();
      notice("Unlock the vault, and the machine enrollment opens.");
      keepNotice();
    } else {
      const id = l.offerId;
      linked = null;
      history.replaceState(null, "", "#tokens");
      showView();
      const found = machineOffers.find((o) => o.offer_id === id);
      if (!found) {
        showError(new PageError("not_found", "this machine enrollment expired or was already completed"));
      } else {
        openMachineOffer(found).catch(showError);
      }
    }
  } else if (l.kind === "renew" && status.vault !== "unlocked" && !status.setup_needed) {
    history.replaceState(null, "", "#vault");
    showView();
    notice("Unlock the vault, and Renew opens.");
    keepNotice();
  } else if (l.kind === "renew") {
    openRenewLink();
  } else if (l.kind === "credential" && status.vault !== "unlocked" && !status.setup_needed) {
    history.replaceState(null, "", "#vault");
    showView();
    notice("Unlock the vault, and the credential opens.");
    keepNotice();
  } else if (l.kind === "credential") {
    openCredentialLink();
  } else if (l.kind === "offer") {
    // An offer lives in the window it was sent in: while locked it reads as gone.
    linked = null;
    showView();
    openKey({ offerId: l.offerId });
  } else if (l.kind === "request") {
    linked = null;
    showView();
    openKey({ requestId: l.requestId });
  } else if (l.kind === "setup") {
    linked = null;
    if (!status.setup_needed) return notice("The vault is already set up, so this link's setup code was not used.");
    $("setup-form").code.value = l.code;
    $("setup-form").passkey_name.focus();
  } else if (status.setup_needed) {
    linked = null;
    showError(new PageError("setup_needed", "set up the vault first. This link's request was not used"));
  } else if (l.kind === "machine") {
    linked = null;
    machineLinked = l;
    machineFocus = true;
    showLinkedMachine();
  } else if (status.vault !== "unlocked") {
    history.replaceState(null, "", "#vault");
    showView();
    notice(h("span", null, "Unlock the vault, and the form to add ", mono(l.agentId), " opens."));
    keepNotice();
  } else {
    openMintRequest();
  }
}

// linkWaits: a link opens once the running flow ends: it arrived while the
// flow ran, which may still use the form the link fills, or the flow was the
// unlock or the read tap it needs.
let linkWaits = false;

// linkFollows counts the calls of followLinked: only the latest acts on the
// link, since an earlier one may have read its lists before the link arrived.
let linkFollows = 0;

// followLinked acts on the link once the page has read its lists. A read that
// a newer status read overtook read no list, so it is done again, once.
async function followLinked({ acted = false } = {}) {
  const follow = ++linkFollows;
  if (busy) {
    linkWaits = true;
    return;
  }
  // A flow that has just ended may have kept its dialog open.
  closeLayers(0);
  queueSync();
  try {
    let read = await refresh();
    if (!read && follow === linkFollows && !busy) read = await refresh();
    if (follow !== linkFollows) return;
    if (busy) linkWaits = Boolean(linked);
    else if (read) openLinked();
  } catch (err) {
    showDashboardError(err, { runOpenLinked: follow === linkFollows, acted });
  }
}

// openMintRequest opens the mint form filled from the mint request the page
// took: its agent id, source CIDR and proxy host, never a credential,
// a label or a lifetime, and not the form draft. Whoever got the person to
// open the link wrote it, an agent among them: the note lists each value it
// proposed, and token.mint keeps its passkey tap, which shows what it signs.
function openMintRequest() {
  const r = linked;
  linked = null;
  history.replaceState(null, "", "#tokens");
  showView();
  fillTokenDialog(null);
  const f = $("token-form");
  f.agent.value = r.agentId;
  setCidrMode(f, r.cidr ? "cidrs" : "first-use");
  f.cidrs.value = r.cidr || "";
  if (r.host) f.host.value = r.host;
  updateCidrWarning();
  checkAgentId();
  const proposed = [["Machine name", r.agentId], ["Source CIDR", r.cidr], ["Proxy host", r.host]].filter(([, val]) => val);
  const note = (...nodes) => h("p", null, ...nodes);
  fill($("token-request-note"), ...[
    note(h("strong", null, "Prefilled from a request"), ", which an agent can write. Check each value it proposes:"),
    h("ul", { class: "plain" }, proposed.map(([k, val]) => h("li", null, `${k} `, mono(val)))),
    r.cidr ? null : note("It proposes no source CIDR, so the token binds to the address of its first use."),
    tokens.some((t) => t.agent_id === r.agentId) ? note("A machine is already named ", mono(r.agentId), ": until you revoke one, the gate sees both as one.") : null,
    r.host && r.host !== location.hostname ? note("The proxy host is not this page's host, ", mono(location.hostname), ": the setup lines send the token to ", mono(r.host), ".") : null,
    note("No credential is ticked: tick only what this machine needs."),
  ].filter(Boolean));
  $("token-request-note").hidden = false;
  $("token-cidrs-proposed").hidden = !r.cidr;
  showDialog($("token-dialog"));
  focusOnFine(f.agent);
}

// renewLinked is the token id of the renew link the page took, whose
// row shows Renew whatever the token's time left; renewFocus asks the next
// draw of the token list while unlocked to open its dial (C179).
let renewLinked = null;
let renewFocus = false;

// openRenewLink shows the token an expiry alert's link names, with its renew
// dial open. The link names a token id only, and Renew keeps its tap, which
// shows what it signs.
function openRenewLink() {
  const id = linked.tokenId;
  linked = null;
  history.replaceState(null, "", "#tokens");
  showView();
  if (!tokens.some((t) => t.id === id)) {
    showError(new PageError("not_found", "the machine this link names is gone: it was revoked or replaced. Add it again"));
    return;
  }
  renewLinked = id;
  renewFocus = true;
  renderTokens(tokens);
}

// ---- blocks (docs/ARCHITECTURE.md, "Blocks") ----

// blocks are the blocks in force at the last read.
let blocks = [];
const inForce = (b) => Date.parse(b.ends_at) > Date.now();
const sameTarget = (a, b) => a.agent_id === b.agent_id && (a.instance_id || "") === (b.instance_id || "");
// blockOf is the block of a machine, or of every run of a cloud job;
// runBlocks are those of single runs of the cloud job trustId.
const blockOf = (agentId) => blocks.find((b) => b.agent_id === agentId && !b.instance_id && inForce(b));
const runBlocks = (agentId, trustId) => blocks.filter((b) => b.agent_id === agentId && b.instance_id && b.instance_id.startsWith(`jwt:${trustId}:`) && inForce(b));
const sessionBlocks = (agentId, tokenId) => blocks.filter((b) => b.agent_id === agentId && b.instance_id && b.instance_id.startsWith(`fw:${tokenId}:`) && inForce(b));

// machineSessions are the active forwarder sessions/groups of a machine token
// to choose from in the Block modal, plus any already-blocked or linked ones.
function machineSessions(tok, linkedInstanceId = null) {
  const blocked = sessionBlocks(tok.agent_id, tok.id);
  const byGroup = new Map();
  for (const s of (tok.sessions || [])) {
    const groupSel = `${s.group_id || s.instance_id}/*`;
    if (!byGroup.has(groupSel)) {
      byGroup.set(groupSel, { id: groupSel, hint: s.display_hint, at: s.last_seen, connected: true, block: blocked.find((b) => b.instance_id === groupSel) });
    }
  }
  const active = [...byGroup.values()];
  const gone = blocked.filter((b) => !active.some((r) => r.id === b.instance_id)).map((b) => ({ id: b.instance_id, hint: "", at: null, connected: false, block: b }));
  const list = [...active, ...gone];
  const prefix = `fw:${tok.id}:`;
  if (linkedInstanceId && linkedInstanceId.startsWith(prefix) && !list.some((r) => r.id === linkedInstanceId)) {
    const group = linkedInstanceId.includes("/") ? linkedInstanceId.slice(0, linkedInstanceId.indexOf("/")) : linkedInstanceId;
    const groupSel = `${group}/*`;
    if (!list.some((r) => r.id === groupSel)) {
      list.push({ id: linkedInstanceId, hint: "", at: null, connected: false, block: blocked.find((b) => b.instance_id === linkedInstanceId) });
    }
  }
  return list;
}

// blockLeft says how long a block still holds.
function blockLeft(b) {
  const min = Math.max(1, Math.ceil((Date.parse(b.ends_at) - Date.now()) / 60000));
  return min >= 60 ? "1 h" : `${min} min`;
}

// blockBadge and blockButton are a card's badge and lock icon for a block.
// renderBlocks fills them in place, so a read of the blocks redraws no card.
const blockBadge = (agentId, trustId = "") => h("span", { class: "badge warn block-badge", "data-agent": agentId, "data-trust": trustId, hidden: true });
const blockButton = (agentId, trust = null) => iconButton("icon-block", "", "", () => tapBlock(agentId, trust),
  { class: "icon-button block-button", "data-agent": agentId, "data-trust": trust ? trust.id : "" });

function renderBlocks() {
  for (const badge of document.querySelectorAll(".block-badge")) {
    const { agent, trust, tokenId } = badge.dataset;
    const whole = blockOf(agent);
    const runs = trust ? runBlocks(agent, trust) : tokenId ? sessionBlocks(agent, tokenId) : [];
    badge.hidden = !whole && !runs.length;
    if (whole) {
      badge.textContent = `Blocked ${blockLeft(whole)}`;
    } else if (runs.length) {
      if (trust) {
        badge.textContent = `${count(runs.length, "run")} blocked`;
      } else {
        const groups = runs.filter((b) => (b.instance_id || "").endsWith("/*")).length;
        const sessions = runs.length - groups;
        if (groups > 0 && sessions === 0) badge.textContent = `${count(groups, "group")} blocked`;
        else if (sessions > 0 && groups === 0) badge.textContent = `${count(sessions, "session")} blocked`;
        else badge.textContent = `${count(groups, "group")}, ${count(sessions, "session")} blocked`;
      }
    } else {
      badge.textContent = "";
    }
  }
  for (const button of document.querySelectorAll(".block-button")) {
    const { agent, trust, tokenId } = button.dataset;
    const whole = blockOf(agent);
    const label = whole ? `Lift the block on ${agent}` : `Block ${agent} for 1 h`;
    const scopedBlocked = trust ? runBlocks(agent, trust).length : tokenId ? sessionBlocks(agent, tokenId).length : 0;
    button.classList.toggle("on", Boolean(whole) || Boolean(scopedBlocked));
    button.setAttribute("aria-label", label);
    button.dataset.tip = label;
  }
}

// loadBlocks reads the blocks again, for what the proxy process or another
// browser changed.
async function loadBlocks() {
  if (canRead === false || !status || status.setup_needed) return;
  const read = await readCurrent(() => readList("/v1/blocks"));
  if (!read) return;
  blocks = read.blocks;
  renderBlocks();
}

// shortRunId strips the "jwt:<trust_id>:" or "fw:<token_id>:" prefix from an
// instance id, leaving the run id (such as "run:12345") or forwarder suffix.
function shortRunId(id) {
  const first = id.indexOf(":");
  if (first < 0) return id;
  const second = id.indexOf(":", first + 1);
  return second >= 0 ? id.slice(second + 1) : id;
}

// formatBlockChoiceTitle formats a run or session choice in the block dialog.
// Cloud-job runs always show their verified run id alongside any untrusted
// display hint (e.g. "run:12345 · octo/web@refs/heads/main") so sibling runs
// of the same workflow are unambiguous.
function formatBlockChoiceTitle(r, isMachine) {
  const short = rm.reveal(shortRunId(r.id));
  const hint = r.hint ? rm.reveal(r.hint) : "";
  if (isMachine) return hint || short;
  return hint && hint !== short ? `${short} · ${hint}` : short;
}

// jobRuns are the runs of a cloud job to choose from: connected and recently
// seen runs, runs blocked since, and any run named by the approval link.
function jobRuns(trust, linkedInstanceId = null) {
  const blocked = runBlocks(trust.agent_id, trust.id);
  const known = (trust.runs || []).map((r) => ({
    id: r.instance_id,
    hint: r.display_hint,
    at: r.connected_at,
    connected: r.connected !== false,
    block: blocked.find((b) => b.instance_id === r.instance_id),
  }));
  const gone = blocked.filter((b) => !known.some((r) => r.id === b.instance_id)).map((b) => ({ id: b.instance_id, hint: "", at: null, connected: false, block: b }));
  const list = [...known, ...gone];
  const prefix = `jwt:${trust.id}:`;
  if (linkedInstanceId && linkedInstanceId.startsWith(prefix) && !list.some((r) => r.id === linkedInstanceId)) {
    list.push({ id: linkedInstanceId, hint: "", at: null, connected: false, block: blocked.find((b) => b.instance_id === linkedInstanceId) });
  }
  return list;
}

// tapBlock lifts the block of a machine or a cloud job; with none it asks
// before it starts one, and for a cloud job with runs or a machine with active
// forwarder sessions, of which.
function tapBlock(agentId, trust, tok = null) {
  const whole = blockOf(agentId);
  const linkedInstance = machineLinked && machineLinked.agentId === agentId ? machineLinked.instanceId : null;
  const runs = trust ? jobRuns(trust, linkedInstance) : tok ? machineSessions(tok, linkedInstance) : [];
  if (whole && !runs.some((r) => r.block) && !linkedInstance) return run(() => liftBlock(whole))();
  openBlockDialog(agentId, whole, runs, Boolean(tok), linkedInstance);
}

// blockPick is what the block dialog acts on: the target and its block, if any.
let blockPick = null;

function openBlockDialog(agentId, whole, runs, isMachine = false, preferredInstance = null) {
  const choices = [
    { target: { agent_id: agentId }, block: whole, title: isMachine ? `All of ${agentId}` : "Every run", hint: isMachine ? "Every session on this machine until then." : "Those running now, and any that starts until then." },
    ...runs.map((r) => ({
      target: { agent_id: agentId, instance_id: r.id },
      block: r.block,
      title: formatBlockChoiceTitle(r, isMachine),
      hint: r.connected && r.at
        ? `${isMachine ? "Active" : "Connected"} ${fmtTime(r.at)}`
        : r.at ? `Not connected · last seen ${fmtTime(r.at)}` : "Not connected",
    })),
  ];
  const pick = (c) => {
    blockPick = c;
    $("block-submit").textContent = c.block ? "Lift the block" : "Block for 1 h";
    $("block-submit").className = c.block ? "" : "warn-button";
  };
  $("block-dialog-title").textContent = `Block ${agentId}`;
  $("block-what").hidden = Boolean(runs.length);
  $("block-targets").hidden = !runs.length;
  const matchPreferred = () => {
    if (!preferredInstance) return null;
    const exact = choices.find((c) => c.target.instance_id === preferredInstance);
    if (exact) return exact;
    if (isMachine && preferredInstance.startsWith("fw:")) {
      const group = preferredInstance.includes("/") ? preferredInstance.slice(0, preferredInstance.indexOf("/")) : preferredInstance;
      return choices.find((c) => c.target.instance_id === `${group}/*`) || null;
    }
    return null;
  };
  const start = matchPreferred() || (runs.length ? choices.find((c) => c.block) || choices[0] : choices[0]);
  fill($("block-choices"), ...(runs.length ? choices.map((c, i) => h("label", { class: "check choice" },
    h("input", { type: "radio", name: "block-target", checked: c === start, "aria-describedby": `block-target-${i}`, onchange: () => pick(c) }),
    h("span", { class: "choice-text" },
      h("span", { class: "choice-title" }, c.title),
      h("span", { class: "hint", id: `block-target-${i}` }, c.block ? `Blocked for ${blockLeft(c.block)} more` : c.hint)))) : []));
  pick(start);
  showDialog($("block-dialog"));
}

async function submitBlock() {
  const { target, block } = blockPick;
  if (block) {
    $("block-dialog").close();
    return liftBlock(block);
  }
  const b = await api("POST", "/v1/blocks", target);
  $("block-dialog").close();
  blocks = [...blocks.filter((o) => !sameTarget(o, b)), b];
  renderBlocks();
  blockNotice(b, `${b.instance_id ? `A run of ${b.agent_id}` : b.agent_id} is blocked until ${clock(b.ends_at)}.`);
}

async function liftBlock(b) {
  if (status.vault !== "unlocked") return notice("Unlock the vault to lift this block.");
  await signed({ kind: "block.lift", agent_id: b.agent_id, ...(b.instance_id ? { instance_id: b.instance_id } : {}) }, { title: `Lift the block on ${b.agent_id}` });
  blocks = blocks.filter((o) => !sameTarget(o, b));
  renderBlocks();
  blockNotice(b, `${b.instance_id ? `A run of ${b.agent_id}` : b.agent_id} is no longer blocked.`);
}

// machineLinked is the machine link the page took, whose card shows marked;
// machineFocus asks the next draw of the lists to bring its card into view.
let machineLinked = null;
let machineFocus = false;
const cardClass = (name, agentId) => (machineLinked && machineLinked.agentId === agentId ? `${name} linked` : name);

// blockNotice says what a block's change did, with the way back to the page
// whose link showed the machine.
function blockNotice(b, text) {
  const back = machineLinked && machineLinked.agentId === b.agent_id && machineLinked.returnPath !== null ? rm.returnHref(status.ui_origin, machineLinked.returnPath) : null;
  if (back) notice(text, h("a", { class: "button secondary", href: back, rel: "noreferrer" }, "Back to scro"));
  else notice(text);
}

// showLinkedMachine shows the machine or the cloud job a machine link names,
// with the focus on its lock icon, which the person still has to tap.
function showLinkedMachine() {
  if (!machineFocus || canRead !== true) return;
  machineFocus = false;
  const id = machineLinked.agentId;
  const sub = tokens.some((t) => t.agent_id === id) ? "tokens" : jwtTrusts.some((t) => t.agent_id === id) ? "cloud-jobs" : null;
  if (!sub) {
    machineLinked = null;
    showError(new PageError("not_found", `no machine or cloud job is named ${id}: it was revoked or removed`));
    return;
  }
  history.replaceState(history.state, "", `#${sub}`);
  showView();
  renderTokens(tokens);
  renderJwtTrusts();
  const button = [...$(sub === "tokens" ? "token-list" : "jwt-trust-list").querySelectorAll(".block-button")].find((b) => b.dataset.agent === id);
  button.scrollIntoView({ block: "center" });
  button.focus({ preventScroll: true });
}

// ---- setup lines for the machine ----

const CA_DIR = "$HOME/.config/scro";
const CA_PEM = `${CA_DIR}/ca.pem`;
const CA_BUNDLE = "$HOME/.config/scro/ca-bundle.pem";
// CA_CERTS is the machine's SSL_CERT_DIR: a link to a hashed
// certificate directory that holds only the proxy CA, under the name OpenSSL
// looks it up by, GET /v1/status's ca_hash. curl checks the proxy listener against it
// (C202). caHash is that name, or null when the proxy process serves none.
const CA_CERTS = `${CA_DIR}/certs`;
const caHash = () => (status && /^[0-9a-f]{8}$/.test(status.ca_hash || "") ? status.ca_hash : null);
// hashCommand copies the proxy CA into a directory named by caHash and points
// the link CA_CERTS at it, or is null without caHash. A proxy CA replaced
// under another subject keeps its copy in its own directory, which nothing
// names any more, so it is no longer trusted, and the command deletes
// nothing.
const hashCommand = (h = caHash()) =>
  (h && /^[0-9a-f]{8}$/.test(h)
    ? `mkdir -p "${CA_DIR}/certs.${h}" && scro_h_t=$(mktemp "${CA_DIR}/certs.${h}/${h}.0.XXXXXX") && { cp "${CA_PEM}" "$scro_h_t" && chmod 644 "$scro_h_t" && [ ! -d "${CA_DIR}/certs.${h}/${h}.0" ] && [ ! -L "${CA_DIR}/certs.${h}/${h}.0" ] && mv -f "$scro_h_t" "${CA_DIR}/certs.${h}/${h}.0" || { rm -f "$scro_h_t"; false; }; } && { [ -L "${CA_CERTS}" ] || [ ! -d "${CA_CERTS}" ]; } && ln -sfn "certs.${h}" "${CA_CERTS}"`
    : null);
// An env file holds one machine token's setup lines on the machine,
// readable only by its owner since its HTTPS_PROXY line holds the token.
// ENV_FILE is the one of the token the machine set up first; any other
// token's is ENV_FILE.<agent id> beside it, so a second token never replaces
// the first (C426). Only a shell that loads one uses scro: one the person
// picks, or with "Every shell" every new one, through the shell's rc file,
// which loads ENV_FILE alone.
const ENV_FILE = `${CA_DIR}/env`;
const ENV_LOCK = `${CA_DIR}/.env-lock`;
const LOCK_BUSY = "Another scro env update may be running (CLI or vault shell command). Retry after it finishes. If none is running, remove ~/.config/scro/.env-lock (rm -rf ~/.config/scro/.env-lock) and retry";
const CA_PEM_FAILED = "scro: failed to write ~/.config/scro/ca.pem; nothing further was updated";
const CA_CERTS_FAILED = "scro: wrote ~/.config/scro/ca.pem, but failed to update ~/.config/scro/certs; fix ~/.config/scro/certs and retry";
const CERTS_ONLY_FAILED = "scro: failed to update ~/.config/scro/certs; env was not updated";
const ENV_AFTER_CA_FAILED = "scro: wrote ~/.config/scro/ca.pem and ~/.config/scro/certs, but failed to write env file; fix it and retry";
const ENV_KEEP_PROXY_FAILED = "scro: failed to update existing env file; fix the env file and retry";
const FORWARDER_REFUSED = "scro: this machine uses a token forwarder; run sudo scro setup forwarder --user NAME instead so the machine token never lands in the env file";
const FORWARDER_HOST_REFUSED = "scro: a token forwarder is installed on this machine; run scro setup env --connect or sudo scro setup forwarder --user NAME instead";
const ENV_INSPECT_REFUSED = "scro: could not safely inspect existing env file; run scro setup env --connect instead";
const shQuote = (s) => `'${s.replaceAll("'", "'\\''")}'`;
const OPT_QUOTE = '["\']?';
const LABEL_OPT = '(\\+[^:@/[:space:]"\']*)?';
const LOOPBACK_HOST = '(localhost|127\\.0\\.0\\.1|\\[::1\\])';
const FWD_SECRET = 'scrofw_[A-Za-z0-9_-]+';
const AGENT_PAT = '[A-Za-z0-9][A-Za-z0-9._-]*';
const DIRECT_REST = '[^@[:space:]"\']+@[^/[:space:]"\']+';
const ANY_PROXY_LINE_PAT = shQuote('^[[:space:]]*(export[[:space:]]+)?(HTTPS_PROXY|https_proxy)=');
const ANY_FORWARDER_PAT = shQuote(`^export HTTPS_PROXY=${OPT_QUOTE}http://${AGENT_PAT}${LABEL_OPT}:${FWD_SECRET}@${LOOPBACK_HOST}:[0-9]+${OPT_QUOTE}[[:space:]]*$`);
const KNOWN_PROXY_LINE_PAT = shQuote(
  `^export HTTPS_PROXY=(https://${AGENT_PAT}${LABEL_OPT}:${DIRECT_REST}|"https://${AGENT_PAT}${LABEL_OPT}:${DIRECT_REST}"|'https://${AGENT_PAT}${LABEL_OPT}:${DIRECT_REST}'|http://${AGENT_PAT}${LABEL_OPT}:${FWD_SECRET}@${LOOPBACK_HOST}:[0-9]+|"http://${AGENT_PAT}${LABEL_OPT}:${FWD_SECRET}@${LOOPBACK_HOST}:[0-9]+"|'http://${AGENT_PAT}${LABEL_OPT}:${FWD_SECRET}@${LOOPBACK_HOST}:[0-9]+')[[:space:]]*$`,
);
const LOAD_ENV = `. "${ENV_FILE}"`;
// hintLines tell how to use the env file a setup command wrote, the agent
// id's beside ENV_FILE or with null ENV_FILE: load it in one shell, start one
// agent with it through the scro CLI's run wrapper (C151), one line per
// harness, or an MCP server, for a harness that starts it, and start an agent
// without the CLI. everyShell says that no rc file loads the agent id's.
function hintLines(agentId, everyShell = false) {
  const file = agentId ? `~/.config/scro/env.${agentId}` : "~/.config/scro/env";
  const run = agentId ? `scro run --agent ${agentId} --` : "scro run --";
  return [
    agentId ? `scro: wrote ${file}, since ~/.config/scro/env holds another machine token${everyShell ? "; no rc file loads it" : ""}. Load it in one shell:` : `scro: wrote ${file}. Load it in one shell:`,
    `  . ${file}`,
    "or start one agent with it, with the scro CLI:",
    ...["claude", "codex", "opencode"].map((c) => `  ${run} ${c}`),
    "and an MCP server, as the command its harness starts:",
    `  ${run} scro mcp`,
    "or, without the scro CLI:",
    `  (. ${file} && exec claude)`,
  ];
}
// printHints is the shell line that prints hintLines on the machine.
const printHints = (agentId, everyShell) => `printf '%s\\n' ${hintLines(agentId, everyShell).map((l) => `'${l}'`).join(" ")}`;
// directProxyPattern matches agentId's canonical direct HTTPS proxy line
// (bare or matching outer quotes, optional +label).
function directProxyPattern(agentId) {
  const id = agentId.replaceAll(".", "\\.");
  const u = `https://${id}${LABEL_OPT}:${DIRECT_REST}`;
  return shQuote(`^export HTTPS_PROXY=(${u}|"${u}"|'${u}')[[:space:]]*$`);
}
// sameAgentForwarderPattern matches agentId's local loopback token-forwarder
// proxy line (bare or quoted, optional +label).
function sameAgentForwarderPattern(agentId) {
  const id = agentId.replaceAll(".", "\\.");
  return shQuote(`^export HTTPS_PROXY=${OPT_QUOTE}http://${id}${LABEL_OPT}:${FWD_SECRET}@${LOOPBACK_HOST}:[0-9]+${OPT_QUOTE}[[:space:]]*$`);
}
// ownProxyPattern matches the selected machine's HTTPS_PROXY line in an env
// file: either a direct HTTPS proxy URL or the local loopback token-forwarder
// HTTP URL (rejecting other agents and remote plaintext HTTP proxies).
function ownProxyPattern(agentId) {
  const id = agentId.replaceAll(".", "\\.");
  const d = `https://${id}${LABEL_OPT}:${DIRECT_REST}`;
  const f = `http://${id}${LABEL_OPT}:${FWD_SECRET}@${LOOPBACK_HOST}:[0-9]+`;
  return shQuote(`^export HTTPS_PROXY=(${d}|"${d}"|'${d}'|${f}|"${f}"|'${f}')[[:space:]]*$`);
}
// pickEnvFile is the shell line that sets scro_env to agentId's env file for
// keepProxy updates: ENV_FILE when it is a readable regular file naming agentId
// in its proxy line, else ENV_FILE.<agent id>.
function pickEnvFile(agentId) {
  return `scro_env="${ENV_FILE}"; [ -f "$scro_env" ] && [ ! -L "$scro_env" ] && [ -r "$scro_env" ] && grep -qiE ${ownProxyPattern(agentId)} "$scro_env" || scro_env="$scro_env.${agentId}"`;
}
// TOKEN_SLOT stands where the machine token goes; the page never keeps one.
const TOKEN_SLOT = "<machine token>";

const setCredentialsOn = () => Boolean(status) && status.token_set_credentials !== "off";

// proxyHost is the proxy process host the setup lines name: the one the last mint in
// this page load used, else this page's host.
const proxyHost = () => $("token-form").host.defaultValue || location.hostname;
const proxyPrefix = (agentId) => `export HTTPS_PROXY=https://${agentId}:`;
// proxyPort is the port machines dial, GET /v1/status's proxy_port (C98):
// SCRO_PROXY_PROXY_PORT, else the proxy listener's port; else proxy D74's 8080.
const proxyPort = () => (status && Number.isInteger(status.proxy_port) && status.proxy_port > 0 ? status.proxy_port : 8080);
const proxySuffix = (host) => `@${host}:${proxyPort()}`;

// The page's own wrappers of the setup line helpers of dotenv.js, over the
// served presets and status and the stored credentials.
const presetsOf = (c) => presetsNaming(presetCache, c);
const presetPart = (rules, inject, chosen) => presetPartOf(presetCache, rules, inject, chosen);
const placeholderOf = (c) => placeholderOfIn(presetCache, c);
const setupNames = () => setupNamesOf(presetCache);
const placeholderLines = (pairs) => placeholderLinesOf(presetCache, pairs);

// proposePlaceholder is the placeholder the page gives a credential with
// rules, its allow and ask rules and injections, and id id, {preset part}-{id}
// (import-and-mint.md §1), or "" for none when that breaks the proxy
// process's rule. chosen names the preset the person picked, if any. The
// person never types one.
function proposePlaceholder(rules, id, chosen, format = "") {
  const p = credentialPlaceholder(presetPart(allowAndAsk(rules), rules.inject, chosen), id, format);
  if (!v.placeholderValid(p)) {
    throw new PageError("bad_request", `the proposed placeholder for ${id} is invalid (must be 1 to 256 of A-Z, a-z, 0-9, '_', '.' and '-', holding scro)`);
  }
  return p;
}
// heldBy is the stored credential other than id that holds placeholder p, or
// null: the proxy process refuses a put that leaves one placeholder held twice.
const heldBy = (p, id) => (p ? credentials.find((c) => c.id !== id && c.placeholder === p) || null : null);
// placeholderTaken words the proxy process's 409 placeholder_taken: the page
// builds each placeholder from the preset and the credential id, so another
// credential id is the way out.
function placeholderTaken(err) {
  if (!(err instanceof PageError) || err.code !== "placeholder_taken") return err;
  return new PageError(err.code, `another stored credential already holds a placeholder this change gives (${err.message.split(";")[0]}). The page builds each placeholder from the preset and the credential id: store under another credential id`);
}
// setupLines are the lines after HTTPS_PROXY for a token over credential
// ids, in the token's order (dotenv.js setupLinesFor, D161, D163): the
// agent host serves the refresh lines with a legacy bundle line (GET /v1/setup-lines, C220).
function setupLines(ids, hash = caHash()) {
  const creds = ids.map((id) => credentials.find((c) => c.id === id)).filter(Boolean);
  return setupLinesFor({ credentials: creds, presets: presetCache || [], caHash: hash, noProxy: status && status.no_proxy });
}

// setupCommand is one shell command for the machine
// (import-and-mint.md §5): ca, the command that writes the proxy CA, or one
// that makes its directory and copies the proxy CA already there to CA_CERTS;
// then lines written to agentId's env file (pickEnvFile), readable only by
// its owner. Then, with everyShell and ENV_FILE, ENV_FILE loaded from the
// shell's rc file, added there once, and in this shell; else the hints
// printed. With keepProxy the env file keeps the HTTPS_PROXY line it holds,
// which the page does not know, and the lines follow it; its temporary file
// starts with a dot, so it is never another agent's env file. A line that
// could end the heredoc is left out, so the file holds exactly the lines the
// page checked.
function withEnvLockShell(steps) {
  return [
    "(",
    `mkdir -p "${CA_DIR}" || exit 1`,
    `scro_lock="${ENV_LOCK}"`,
    `mkdir -m 700 "$scro_lock" 2>/dev/null || { printf '%s\\n' '${LOCK_BUSY}' >&2; exit 1; }`,
    `trap 'rmdir "$scro_lock" 2>/dev/null' EXIT`,
    "trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP",
    ...steps,
    ")",
  ].filter(Boolean).join("\n");
}

function setupCommand(ca, lines, agentId, { keepProxy = false, everyShell = false } = {}) {
  const body = `${lines.filter((l) => !/[\r\n]/.test(l) && l !== "EOF").join("\n")}\nEOF`;
  const own = ownProxyPattern(agentId);
  const write = keepProxy
    ? `(umask 077; [ -f "$scro_env" ] && [ ! -L "$scro_env" ] && scro_env_t=$(mktemp "${CA_DIR}/.env.new.XXXXXX") && { { grep -iE ${own} "$scro_env" && cat <<'EOF'\n${body}\n} > "$scro_env_t" && chmod 600 "$scro_env_t" && [ -f "$scro_env" ] && [ ! -L "$scro_env" ] && mv -f "$scro_env_t" "$scro_env" || { rm -f "$scro_env_t"; exit 1; }; })`
    : `(umask 077; [ ! -d "$scro_env" ] && [ ! -L "$scro_env" ] && scro_env_t=$(mktemp "${CA_DIR}/.env.new.XXXXXX") && { cat > "$scro_env_t" <<'EOF' && chmod 600 "$scro_env_t" && [ ! -d "$scro_env" ] && [ ! -L "$scro_env" ] && mv -f "$scro_env_t" "$scro_env" || { rm -f "$scro_env_t"; exit 1; }; }\n${body}\n)`;
  const rcSteps = [
    `rc="$HOME/.$(basename "$SHELL")rc"`,
    `grep -qxF '${LOAD_ENV}' "$rc" 2>/dev/null || echo '${LOAD_ENV}' >> "$rc"`,
  ];
  const certsOnly = hashCommand();
  const trustSteps = ca
    ? [ca]
    : (certsOnly ? [`{ ${certsOnly}; } || { printf '%s\\n' '${CERTS_ONLY_FAILED}' >&2; exit 1; }`] : []);
  const custodyAndPick = !keepProxy
    ? [
        `for scro_fw in "/var/lib/scro/status.json" "/var/lib/scro/tokens" "/Library/Application Support/scro/status.json" "/Library/Application Support/scro/tokens"; do`,
        `if [ -e "$scro_fw" ] || [ -L "$scro_fw" ]; then printf '%s\\n' '${FORWARDER_HOST_REFUSED}' >&2; exit 1; fi`,
        `done`,
        `scro_env="${ENV_FILE}"`,
        `for scro_f in "${ENV_FILE}" "${ENV_FILE}.${agentId}"; do`,
        `if [ -e "$scro_f" ] || [ -L "$scro_f" ]; then`,
        `[ -f "$scro_f" ] && [ ! -L "$scro_f" ] && [ -r "$scro_f" ] && scro_txt=$(cat "$scro_f") || { printf '%s\\n' '${ENV_INSPECT_REFUSED}' >&2; exit 1; }`,
        `printf '%s\\n' "$scro_txt" | grep -qiE ${sameAgentForwarderPattern(agentId)}; case $? in 0) printf '%s\\n' '${FORWARDER_REFUSED}' >&2; exit 1 ;; 1) ;; *) printf '%s\\n' '${ENV_INSPECT_REFUSED}' >&2; exit 1 ;; esac`,
        `if [ "$scro_f" = "${ENV_FILE}.${agentId}" ]; then printf '%s\\n' "$scro_txt" | grep -qiE ${ANY_FORWARDER_PAT}; case $? in 0) printf '%s\\n' '${FORWARDER_REFUSED}' >&2; exit 1 ;; 1) ;; *) printf '%s\\n' '${ENV_INSPECT_REFUSED}' >&2; exit 1 ;; esac; fi`,
        `scro_px=$(printf '%s\\n' "$scro_txt" | grep -E ${ANY_PROXY_LINE_PAT}); case $? in 0) printf '%s\\n' "$scro_px" | grep -qiEv ${KNOWN_PROXY_LINE_PAT}; case $? in 1) ;; *) printf '%s\\n' '${ENV_INSPECT_REFUSED}' >&2; exit 1 ;; esac; if [ "$scro_f" = "${ENV_FILE}" ]; then printf '%s\\n' "$scro_px" | grep -qiEv ${directProxyPattern(agentId)}; case $? in 0) scro_env="${ENV_FILE}.${agentId}" ;; 1) ;; *) printf '%s\\n' '${ENV_INSPECT_REFUSED}' >&2; exit 1 ;; esac; fi ;; 1) ;; *) printf '%s\\n' '${ENV_INSPECT_REFUSED}' >&2; exit 1 ;; esac`,
        `fi`,
        `done`,
      ]
    : [pickEnvFile(agentId)];
  const writeFail = ca
    ? `{ printf '%s\\n' '${ENV_AFTER_CA_FAILED}' >&2; exit 1; }`
    : (keepProxy ? `{ printf '%s\\n' '${ENV_KEEP_PROXY_FAILED}' >&2; exit 1; }` : "exit 1");
  const locked = withEnvLockShell([
    ...custodyAndPick,
    ...trustSteps,
    `${write} || ${writeFail}`,
    `if [ "$scro_env" = "${ENV_FILE}" ]; then`,
    ...(everyShell ? rcSteps : [printHints(null)]),
    "else",
    printHints(agentId, everyShell),
    "fi",
  ]);
  return everyShell
    ? `${locked} && if [ -f "${ENV_FILE}" ] && [ ! -L "${ENV_FILE}" ] && [ -r "${ENV_FILE}" ] && grep -qiE ${own} "${ENV_FILE}"; then ${LOAD_ENV}; fi`
    : locked;
}

// SETUP_VARIANTS are the setup command's two variants (C137): the env file
// only, the default, or also the line that loads it in every new shell.
const SETUP_VARIANTS = [
  { everyShell: false, title: "Env file only", hint: "Only the shells and agents you load it in use scro." },
  { everyShell: true, title: "Every shell", hint: "Adds a line to your shell's rc file, for the machine's first token only. Once the token expires or you revoke it, HTTPS from every new shell fails, an agent's own model calls included." },
];

// MINTED_WAYS are the commands beside the default, the token forwarder, that
// take a minted token's setup line, for containers and machines without admin.
const MINTED_WAYS = [
  { ...SETUP_VARIANTS[0], hint: `${SETUP_VARIANTS[0].hint} Use for containers or machines without admin.`, command: "scro setup env --connect" },
  { ...SETUP_VARIANTS[1], hint: `${SETUP_VARIANTS[1].hint} Restart any agent already running there.`, command: "scro setup env --connect --every-shell" },
];

// loadHint says how to start an agent with agentId's env file after the env
// file only command, which prints the other ways; --agent finds the file
// whichever it is.
const loadHint = (agentId) => {
  const code = (text) => h("code", { translate: "no" }, text);
  return h("p", { class: "hint" }, "Then start one agent with it: ", code(`scro run --agent ${agentId} -- claude`), ". The command prints the other ways.");
};

// nodeHint says that the env file sends Node through the proxy, and how a
// command or a machine opts out (C203).
const nodeHint = () => {
  const code = (text) => h("code", { translate: "no" }, text);
  return h("details", { class: "help" }, h("summary", null, "Keep a Node program off the proxy"),
    h("p", { class: "hint" }, "Node programs use the proxy too, through ", code("NODE_USE_ENV_PROXY"), ". To keep one command or the whole machine off it, set ",
      code("NODE_USE_ENV_PROXY=0"), " before the env file loads, such as ", code("NODE_USE_ENV_PROXY=0 scro run -- claude"), "."));
};

// setupChoice shows the choice of SETUP_VARIANTS, radios named name, then
// what box(everyShell) returns for the variant picked: start at first, the
// env file only unless the person picked the other before a redraw.
function setupChoice(name, box, start = false) {
  const nodes = (everyShell) => [box(everyShell)].flat(Infinity).filter(Boolean);
  const shown = h("div", { class: "setup-variant" }, nodes(start));
  const choices = h("fieldset", { class: "choices" }, h("legend", null, "Where scro applies"),
    SETUP_VARIANTS.map(({ everyShell, title, hint }) => {
      const hintId = `${name}-${everyShell ? "every-shell" : "env-file"}-hint`;
      return h("label", { class: "check choice" },
        h("input", { type: "radio", name, checked: everyShell === start, "aria-describedby": hintId, onchange: () => fill(shown, ...nodes(everyShell)) }),
        h("span", { class: "choice-text" }, h("span", { class: "choice-title" }, title), h("span", { class: "hint", id: hintId }, hint)));
    }));
  return [choices, shown];
}

// ---- code boxes ----

// icon clones one of index.html's icon templates.
const icon = (id) => $(id).content.firstElementChild.cloneNode(true);

// loader draws the brand's mark for a wait: one of three animations, picked at
// random (C-brand-loaders). run, the data of a flow, keeps its pick, so the
// finish is the one its wait began. state "done" plays the finish, and only a
// view the vault's confirmed answer opened may show it. It plays once: a redraw
// of that view shows the mark at rest.
const LOADERS = ["turn", "trace", "relay"];
const pickLoader = () => LOADERS[Math.floor(Math.random() * LOADERS.length)];
function loader(run = null, state = "working") {
  const mark = icon("loader");
  if (run) run.loader ??= pickLoader();
  mark.dataset.kind = run ? run.loader : pickLoader();
  mark.dataset.state = state === "done" && run?.finished ? "rest" : state;
  if (run && state === "done") run.finished = true;
  return mark;
}

// waitLine is a wait's words with a loader beside them. pageWait is the wait of
// a view with nothing else to show yet: the loader in the middle, over the words.
const waitLine = (words, run) => h("span", { class: "wait" }, loader(run), h("span", null, words));
const pageWait = (words, run) => h("p", { class: "hint wait-page", role: "status" }, loader(run), h("span", null, words));

// iconButton is a button that shows an icon, named by label and tip.
const iconButton = (id, label, tip, onclick, attrs = {}) => h("button", { type: "button", class: "icon-button", "aria-label": label, "data-tip": tip, onclick, ...attrs }, icon(id));

// copyIcon copies text exactly and says so beside the icon for 3 s.
function copyIcon(label, text) {
  const state = h("span", { class: "copy-state", role: "status" });
  let timer = 0;
  const button = h("button", { type: "button", class: "ghost icon copy-icon", "aria-label": label, title: label, onclick: async () => {
    clearTimeout(timer);
    let ok = true;
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      ok = false;
    }
    state.textContent = ok ? "Copied" : "Not copied: select the text";
    fill(button, icon(ok ? "icon-copied" : "icon-copy"));
    timer = setTimeout(() => {
      state.textContent = "";
      fill(button, icon("icon-copy"));
    }, 3000);
  } }, icon("icon-copy"));
  return [button, state];
}

// codeBox shows text to paste on the machine, with a copy icon in its
// top-right corner named copyLabel. content is the text, or nodes that show
// it with marks; then text is the exact text the icon copies.
function codeBox(label, copyLabel, content, text = content) {
  return h("div", { class: "code-box" },
    h("pre", { class: "setup-lines", translate: "no", "aria-label": label }, content),
    copyIcon(copyLabel, text));
}

// caWriteLines returns fail-stop shell lines that atomically write the proxy CA
// and update its hashed copy in CA_CERTS (used inside setupCommand's single
// .env-lock acquisition), or null when pem is not valid PEM certificates.
function caWriteLines(pem, hash = caHash()) {
  const body = String(pem).replace(/\r\n/g, "\n").replace(/\n*$/, "\n");
  if (!/^(?:-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]{1,76}\n)+-----END CERTIFICATE-----\n)+$/.test(body) || body.split("\n").includes("EOF")) return null;
  const pemLines = [
    `mkdir -p "${CA_DIR}" && scro_ca_t=$(mktemp "${CA_PEM}.XXXXXX") || { printf '%s\\n' '${CA_PEM_FAILED}' >&2; exit 1; }`,
    `cat > "$scro_ca_t" <<'EOF' && chmod 644 "$scro_ca_t" && [ ! -d "${CA_PEM}" ] && mv -f "$scro_ca_t" "${CA_PEM}" || { rm -f "$scro_ca_t"; printf '%s\\n' '${CA_PEM_FAILED}' >&2; exit 1; }\n${body}EOF`,
  ];
  const hCmd = hashCommand(hash);
  const certsStep = hCmd ? `{ ${hCmd}; } || { printf '%s\\n' '${CA_CERTS_FAILED}' >&2; exit 1; }` : null;
  return [...pemLines, certsStep].filter(Boolean).join("\n");
}

// caCommand is the standalone shell command that writes the proxy CA and its
// hashed copy under ~/.config/scro/.env-lock, or null when pem is invalid.
function caCommand(pem, hash = caHash()) {
  const write = caWriteLines(pem, hash);
  return write ? withEnvLockShell([write]) : null;
}

async function caPEM() {
  const res = await fetch("/v1/ca.pem", {
    cache: "no-store",
    credentials: "same-origin",
    redirect: "error",
    signal: AbortSignal.timeout(API_WAIT),
  });
  if (res.redirected || !res.ok) throw new PageError(`http_${res.status}`, "the proxy process did not serve its CA");
  if (res.url !== `${location.origin}/v1/ca.pem`) {
    throw new PageError("ca_origin", "the proxy CA response left the vault origin");
  }
  return res.text();
}

// openSetupDialog fills the setup lines dialog and opens it.
function openSetupDialog(title, body, actions) {
  $("setup-dialog-title").textContent = title;
  fill($("setup-dialog-body"), ...body.flat(Infinity).filter(Boolean));
  fill($("setup-dialog-actions"), ...actions);
  $("setup-dialog").querySelector(".dialog-foot").hidden = !actions.length;
  showDialog($("setup-dialog"));
  $("setup-dialog-body").querySelector("pre, p").scrollIntoView({ block: "nearest" });
}

// keptProxyChoice is the setup command for the credentials ids of agentId's
// stored token, in both variants, which keeps the proxy line of its env file
// on the machine.
const keptProxyChoice = (agentId, ids) => setupChoice("setup-dialog-variant", (everyShell) => [
  codeBox("Setup command that keeps the proxy line", "Copy the setup command", setupCommand(null, [...GIT_CREDENTIAL_LINES, ...setupLines(ids)], agentId, { keepProxy: true, everyShell })),
  everyShell ? null : loadHint(agentId),
]);
// envPath is ENV_FILE, or with agentId the env file of that agent's token beside it.
const envPath = (agentId) => h("code", { translate: "no" }, agentId ? `~/.config/scro/env.${agentId}` : "~/.config/scro/env");

// showSetup prints a stored token's setup command. The machine token was
// shown once at mint and the page keeps none, so the proxy line shows where it
// goes, and the command keeps the one the env file holds.
function showSetup(t) {
  openSetupDialog(`Setup lines for ${machineName(t)}`, [
    h("p", null, "On the machine, paste this into a terminal (bash or zsh). It writes this token's env file again, for its credentials as stored now."),
    h("pre", { class: "setup-lines", translate: "no", "aria-label": "The proxy line" },
      proxyPrefix(t.agent_id), h("mark", { class: "token-slot" }, TOKEN_SLOT), proxySuffix(proxyHost())),
    h("p", { class: "hint" }, h("strong", null, "This page never keeps the machine token. "),
      "The command keeps the HTTPS_PROXY line the machine already has. If that is lost, revoke this machine and add it again."),
    keptProxyChoice(t.agent_id, t.credentials),
    caSection(t.agent_id),
  ], []);
}

// caSection offers the command that writes the proxy CA and the token forwarder
// refresh command, for a machine whose token still works after the proxy CA
// changed, such as a rotate, which keeps the vault and so every token (C140).
// The CA is public and comes from this page's own origin, as at mint; the
// commands touch neither the env file nor its HTTPS_PROXY line. Until the page
// has verified the CA against authenticated /v1/status, or if verification
// fails, both copyable commands and any raw download are withheld, leaving only
// a retry button.
function caSection(agentId = null) {
  const slot = h("div", null);
  let seq = 0;
  const render = ({ ca, caSha }, loading = false) => {
    if (!ca || !caSha) {
      fill(slot,
        h("p", null, loading
          ? waitLine("Reading and verifying the proxy CA…")
          : "Could not verify the proxy CA against the active vault fingerprint, so the direct and token forwarder commands are withheld."),
        loading
          ? null
          : h("button", { type: "button", class: "secondary small", onclick: () => { void load(); } }, "Retry reading proxy CA"));
      return;
    }
    fill(slot,
      codeBox("Command that writes the proxy CA", "Copy the CA command", ca),
      ...forwarderRefreshBlock(caSha, agentId, () => { void load(); }, false));
  };
  const load = async () => {
    const gen = ++seq;
    render({ ca: null, caSha: null }, true);
    const fetched = await loadFetchedCA();
    if (gen !== seq) return;
    render(fetched, false);
  };
  void load();
  return [
    h("details", { class: "help" }, h("summary", null, "After the proxy CA changed"),
      h("p", null, h("strong", null, "After the proxy CA changed, such as a rotate: "), "the token still works, and the machine needs only the new proxy CA. Paste this on a direct machine to write ",
        h("code", { translate: "no" }, "~/.config/scro/ca.pem"), " without changing its env files, or run the token forwarder command below. Then restart long-running clients that keep proxy trust open."),
      slot),
  ];
}

// showChangedLines says what the machine needs after token.set_credentials:
// when the setup lines change, the setup command that writes them.
function showChangedLines(t, ids) {
  const name = machineName(t);
  const before = new Set(setupLines(t.credentials));
  const after = setupLines(ids);
  const changed = after.length !== before.size || after.some((l) => !before.has(l));
  openSetupDialog(`Credentials changed for ${name}`, [
    h("p", { class: "banner ok" }, `${name} now ${tokenUses(ids)}. Its proxy line stays as it is.`),
    changed
      ? [h("p", null, `${name} picks it up at its next scro run, or with scro setup env there.`),
        h("details", { class: "older-cli", id: "setup-older-cli" }, h("summary", null, "Show setup lines, for a scro CLI without scro setup env"),
          h("p", null, "On the machine, paste this into a terminal (bash or zsh). It writes this token's env file again with the lines for these credentials and keeps its proxy line."),
          keptProxyChoice(t.agent_id, ids)),
        h("p", { class: "hint" }, "Then restart any agent running there, and delete the real keys from every .env file there.")]
      : h("p", null, "The machine needs no new line."),
  ], []);
}

// showMinted shows the token once. Nothing stores it; dismissing drops it.
// One button copies the one setup line, the proxy URL and the SHA-256 of the
// proxy CA, which each `scro setup` command reads at a hidden prompt, keeping the
// token out of argv and shell history (C-one-setup-line). The page names the
// token forwarder's command; MINTED_WAYS fold away, each with the setup command
// that does the same without the scro CLI. The line folds away with the token
// marked in it, so the person can tell it from the rest, which holds no secret.
// Copy waits for the page's verified read of the proxy CA and active
// status (fingerprint and subject hash); if verification fails, CA-bearing
// output is withheld and a retry button is offered. kept is the token "New
// token like this" was prefilled from when the person kept it.
function showMinted(res, host, where, ids, kept = null) {
  const box = $("minted");
  const proxy = `https://${res.agent_id}:${res.token}@${host}:${proxyPort()}`;
  let ca = null;
  let caSha = null;
  let freshCaHash = null;
  let caLoaded = false;
  const line = () => `${proxy} ca-sha256=${caSha}`;
  const lines = () => [`export HTTPS_PROXY=${proxy}`, ...GIT_CREDENTIAL_LINES, ...setupLines(ids, freshCaHash)];
  const needsCa = () => !caSha || !ca || !freshCaHash;
  const copied = () => (needsCa() ? "" : line());
  const marked = (text) => {
    const at = text.indexOf(res.token);
    if (at < 0) return [text];
    return [text.slice(0, at), h("mark", { class: "token" }, res.token), text.slice(at + res.token.length)];
  };
  const code = (text) => h("code", { translate: "no" }, text);
  const shown = h("pre", { class: "setup-lines", translate: "no", "aria-label": "Setup line for the machine" });
  const runHint = h("p", { id: "minted-run-command", hidden: true },
    "From an admin terminal (not an agent's), run ", code("sudo scro setup forwarder --user NAME"), " and paste the setup line at the prompt.");
  const ways = MINTED_WAYS.map((way) => ({ ...way, summary: h("summary", null), box: h("div", null) }));
  const otherWays = h("details", { class: "help setup-fold", id: "minted-ways", hidden: true }, h("summary", null, "Other ways to set it up"),
    h("p", null, "The setup line stays the same. Run one of these instead, as the user the agents run under, and paste the line at its prompt."),
    ways.map((way) => h("section", { class: "setup-way", "aria-label": way.title },
      h("h4", null, way.title),
      h("p", null, code(way.command)),
      h("p", { class: "hint" }, way.hint),
      h("details", { class: "help" }, way.summary, way.box))));
  const [copy, copyState] = copyButton("Copy setup line", copied);
  copy.disabled = true;
  // caMissing offers a retry whenever the verified proxy CA pair is unavailable.
  const caMissing = h("div", null);
  const draw = () => {
    const missing = needsCa();
    runHint.hidden = missing;
    otherWays.hidden = missing;
    copy.disabled = !caLoaded || missing;
    fill(shown, missing
      ? (caLoaded ? "Could not verify the proxy CA; retry reading the proxy CA to copy the setup line." : waitLine("Reading and verifying the proxy CA…"))
      : marked(line()));
    for (const { everyShell, title, summary, box: slot } of ways) {
      const text = missing ? "" : setupCommand(ca, lines(), res.agent_id, { everyShell });
      fill(summary, text ? `Without the scro CLI, ${text.split("\n").length} lines` : "");
      fill(slot, text ? codeBox(`Setup command for the machine: ${title}`, `Copy the command without the scro CLI: ${title}`, marked(text), text) : null);
    }
    fill(caMissing, ...(caLoaded && missing ? [
      h("p", null, "Could not verify the proxy CA against the active vault fingerprint, so the setup line and commands are withheld."),
      h("button", { type: "button", class: "secondary small", onclick: () => loadCA() }, "Retry reading proxy CA"),
    ] : []));
  };
  // On a touch screen only (style.css): from a phone, the copy reaches a Mac through Universal Clipboard.
  const handoff = aboutHint("About copying to your Mac",
    h("p", null, "Copy here, then paste on your Mac. That works when Handoff is on for both, with the same Apple Account and Bluetooth and Wi-Fi on."),
    h("p", null, "This page cannot tell whether it is on. If your Mac pastes something else, turn Handoff on and copy again."));
  handoff.classList.add("handoff-hint");
  const old = kept ? h("p", { id: "minted-kept" }, "Once the machine uses this token, revoke token ", mono(kept.id),
    `, added ${fmtTime(kept.created_at)}, from its row.`) : null;
  let loadSeq = 0;
  const loadCA = () => {
    const gen = ++loadSeq;
    ca = null;
    caSha = null;
    freshCaHash = null;
    caLoaded = false;
    draw();
    loadFetchedCA().then((fetched) => {
      if (gen !== loadSeq) return;
      ca = fetched.caWrite;
      caSha = fetched.caSha;
      freshCaHash = fetched.caHash;
    }).finally(() => {
      if (gen !== loadSeq) return;
      caLoaded = true;
      draw();
    });
  };
  loadCA();
  fill(box,
    h("h2", { id: "minted-title" }, `Machine token for ${res.agent_id}`),
    h("p", { class: "minted-once" }, "Shown once: this page keeps no copy."),
    factList([
      ["Expires", fmtTime(res.expires_at)],
      ["Works from", whereNodes(where)],
      ...(res.revoked ? [["Replaces", h("span", null, "token ", mono(res.revoked), ", revoked")]] : []),
    ]),
    h("div", { class: "title-row" }, h("h3", null, "Setup line"),
      aboutHint("About the setup line",
        h("p", null, "Each scro setup command takes this same line, at a hidden prompt, so the token stays out of the process list and shell history. The CLI reads the proxy CA from the proxy process and keeps it only if its SHA-256 is the one in the line."),
        h("p", null, h("strong", null, "Token forwarder: "), "the default on macOS and Linux with admin. It keeps the machine token under its own OS user (_scro or scro) so agents cannot read it."),
        h("p", null, h("strong", null, "Other ways to set it up: "), "for containers or machines without admin. They write the token to ", envPath(), ", or ", envPath(res.agent_id), " when the first holds another token. Only that user can read it."))),
    h("p", { class: "secret-note" }, h("strong", null, "It holds the token. "), "Move it only over SSH or a password manager, never chat or email."),
    caMissing,
    h("p", null, "First, on that machine: ", h("code", { translate: "no" }, "env -u GH_TOKEN -u GITHUB_TOKEN -u GH_ENTERPRISE_TOKEN -u GITHUB_ENTERPRISE_TOKEN gh auth logout --no-revoke"), ". --no-revoke leaves gh's refresh token valid, so revoke the GitHub CLI grant at GitHub if an agent may have read gh's credentials."),
    runHint,
    h("div", { class: "copy-row" }, copy, handoff),
    copyState,
    h("details", { class: "help setup-fold", id: "minted-line" }, h("summary", null, "Show the setup line"), shown),
    otherWays,
    nodeHint(),
    h("p", null, "Then delete the real keys from its .env files. Rotate any key an agent could read."),
    old,
    h("div", { class: "row" }, h("button", { type: "button", class: "secondary", onclick: () => {
      fill(box);
      box.hidden = true;
    } }, "Done, hide the token")),
  );
  box.hidden = false;
  box.scrollIntoView({ block: "start" });
}

// caSha256 is the SHA-256 of the proxy CA's DER in lower-case hex, what the
// setup line pins, or null unless pem holds exactly one certificate.
async function caSha256(pem) {
  const certs = String(pem).match(/-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----/g) || [];
  if (certs.length !== 1) return null;
  try {
    const der = Uint8Array.from(atob(certs[0].replace(/-----(?:BEGIN|END) CERTIFICATE-----|\s/g, "")), (c) => c.charCodeAt(0));
    if (!der.length) return null;
    return [...new Uint8Array(await crypto.subtle.digest("SHA-256", der))].map((b) => b.toString(16).padStart(2, "0")).join("");
  } catch {
    return null;
  }
}

// aboutHint is an info icon that opens text under its row, as a view's
// title does.
function aboutHint(label, ...body) {
  const icon = document.querySelector("details.about .about-icon").cloneNode(true);
  return h("details", { class: "about" }, h("summary", { "aria-label": label }, icon), h("div", { class: "about-body" }, body));
}

// copyButton copies what text() returns at the tap. Its label turns to
// Copied inside the button, which keeps its width, so nothing moves; a
// failure shows in the status beside it. With a tip, the button shows only its
// icon, and label is its accessible name.
function copyButton(label, text, { tip = "", failed = "Not copied: open the fold below and select it." } = {}) {
  const words = h("span", { class: "copy-words" },
    h("span", { class: "copy-idle" }, icon("icon-copy"), tip ? null : label),
    h("span", { class: "copy-done", "aria-hidden": "true" }, icon("icon-copied"), tip ? null : "Copied"));
  const state = h("p", { class: "sr-only", role: "status" });
  let timer = 0;
  const button = h("button", { type: "button", class: tip ? "icon-button copy-button" : "copy-button", ...(tip ? { "aria-label": label, "data-tip": tip } : {}), onclick: async () => {
    clearTimeout(timer);
    let ok = true;
    try {
      await navigator.clipboard.writeText(text());
    } catch {
      ok = false;
    }
    button.classList.toggle("copied", ok);
    state.className = ok ? "sr-only" : "hint";
    state.textContent = ok ? "Copied" : failed;
    timer = setTimeout(() => {
      button.classList.remove("copied");
      state.className = "sr-only";
      state.textContent = "";
    }, 3000);
  } }, words);
  return [button, state];
}

// renewToken moves the token's expiry; its id and secret stay, so the agent
// machine changes nothing (D122).
async function renewToken(t, ttl) {
  const ends = Date.now() + ttl * 1000;
  const res = await signed({ kind: "token.renew", id: t.id, ttl_s: ttl }, {
    title: `Renew ${machineName(t)}`,
    contextRows: [["Machine name", t.agent_id]],
    warning: ends < Date.parse(t.expires_at) ? `This shortens the token: it then ends about ${fmtTime(ends)}.` : null,
  });
  writeLifetime(t.credentials, ttl);
  // A renew link's token shows Renew by its time left again (C179).
  if (renewLinked === t.id) renewLinked = null;
  renderTokens(tokens.map((x) => (x.id === t.id ? { ...x, expires_at: res.expires_at } : x)));
  notice(`${machineName(t)} renewed; it expires ${fmtTime(res.expires_at)}. The machine needs no change.`);
}

// ---- the renew dial ----

// spokenDuration says s in full words, such as "2 hours 30 minutes".
const spokenDuration = (s) => fmtDuration(s).replace(/(\d+) (d|h|min)\b/g, (_, n, unit) => count(Number(n), { d: "day", h: "hour", min: "minute" }[unit]));

// dialWords says s in a tick, such as "30 d", or "2h" over "30m".
const dialWords = (s) => (fmtDuration(s).split(" ").length > 2 ? typedDuration(s).replaceAll(" ", "\n") : fmtDuration(s));

// dialTurn places a time left of s seconds on the dial of values, from 0 at
// its top to 1 at the top again: each value lies on its own tick, and the time
// between two ticks runs evenly from one to the next.
function dialTurn(values, s) {
  const k = values.findIndex((value) => s <= value);
  const slots = values.length + 1;
  if (k === -1) return values.length / slots;
  const from = k ? values[k - 1] : 0;
  return Math.max(0, k + (s - from) / (values[k] - from)) / slots;
}

// openRenewDial opens a clock face around t's renew icon. Its ticks are the
// lifetimes a renewal offers, clockwise from the shortest, with the custom one
// at the top; its ring is filled to the time the token has left. It marks the
// lifetime last used for the token's credentials, else the longest, and the
// longest too where the last one would shorten the token: a renewal must not,
// unless the person picks a shorter one. A tick goes straight to the tap that
// signs it, and the icon at the center to the marked one's.
let dialToken = null;
function openRenewDial(t) {
  const dial = $("renew-dial");
  const last = readLifetime(t.credentials);
  const values = durationChoices(TTL_CHOICES, status.max_token_ttl_s, last);
  const left = (Date.parse(t.expires_at) - Date.now()) / 1000;
  const marked = values.includes(last) && last > left ? last : status.max_token_ttl_s;
  const slots = values.length + 1;
  const opened = performance.now();
  const renewFor = (s) => run(() => renewToken(t, s));
  const tick = (slot, name, words, act) => {
    const on = values[slot - 1] === marked;
    const b = h("button", { type: "button", class: "dial-tick", role: "radio", "aria-checked": String(on), "aria-label": name, tabindex: on ? "0" : "-1", onclick: () => {
      dial.close();
      act();
    } }, words);
    b.style.setProperty("--slot", String(slot / slots));
    return b;
  };
  const ticks = [
    ...values.map((s, i) => tick(i + 1, `Renew for ${spokenDuration(s)}`, dialWords(s), renewFor(s))),
    tick(slots, "Renew for another time", "…", () => openRenewDialog(t, marked)),
  ];
  const ring = h("div", { class: "dial-ring" });
  ring.style.setProperty("--left", `${dialTurn(values, left)}turn`);
  fill(dial,
    ring,
    h("div", { role: "radiogroup", "aria-label": `Renew ${machineName(t)} for`, onkeydown: (ev) => {
      const at = ticks.indexOf(document.activeElement);
      const to = { ArrowRight: at + 1, ArrowDown: at + 1, ArrowLeft: at - 1, ArrowUp: at - 1, Home: 0, End: ticks.length - 1 }[ev.key];
      if (to === undefined) return;
      ev.preventDefault();
      const next = ticks[(to + ticks.length) % ticks.length];
      for (const b of ticks) b.tabIndex = b === next ? 0 : -1;
      next.focus();
    } }, ticks),
    h("button", { type: "button", class: "icon-button dial-renew", "aria-label": `Renew ${machineName(t)} for ${spokenDuration(marked)}`, onclick: (ev) => {
      // The second tap of a double tap on the icon must not renew.
      if (ev.timeStamp - opened < 300) return;
      dial.close();
      renewFor(marked)();
    } }, icon("icon-renew")),
    h("p", { class: "dial-label", id: "renew-dial-label" }, "Renew ", mono(machineName(t)), " for"));
  dialToken = t;
  // Closing returns focus here, which Safari does not give a tapped button.
  $(`renew-${t.id}`).focus({ preventScroll: true });
  // Opening focuses a tick, which must not scroll the page to where the dial last was.
  dial.style.left = `${scrollX}px`;
  dial.style.top = `${scrollY}px`;
  showDialog(dial);
  placeRenewDial();
  ticks.find((b) => b.tabIndex === 0).focus({ preventScroll: true });
}

// placeRenewDial centers the dial on its icon, or as near as the screen
// allows with the dial's label above it. It scrolls with the page.
function placeRenewDial() {
  const dial = $("renew-dial");
  const renewIcon = $(`renew-${dialToken.id}`);
  if (!renewIcon) return;
  const at = renewIcon.getBoundingClientRect();
  const near = (middle, size, screen, start = 0) => Math.max(start + 8, Math.min(middle - size / 2, screen - size - 8));
  dial.style.left = `${near(at.left + at.width / 2, dial.offsetWidth, document.documentElement.clientWidth) + scrollX}px`;
  dial.style.top = `${near(at.top + at.height / 2, dial.offsetHeight, innerHeight, dial.querySelector(".dial-label").offsetHeight + 8) + scrollY}px`;
}

function initRenewDial() {
  const dial = $("renew-dial");
  // A click beside the disc closes it.
  dial.addEventListener("click", (ev) => {
    const r = dial.getBoundingClientRect();
    if (ev.target === dial && Math.hypot(ev.clientX - r.left - r.width / 2, ev.clientY - r.top - r.height / 2) > r.width / 2) cancelDialog(dial);
  });
  // A refresh of the list replaces the icon that closing returns focus to, and
  // focus can still sit on a tick of the closed dial when this runs.
  dial.addEventListener("close", () => {
    const at = document.activeElement;
    if (!at || at === document.body || dial.contains(at)) $(`renew-${dialToken.id}`)?.focus({ preventScroll: true });
  });
  window.addEventListener("resize", () => {
    if (dial.open) placeRenewDial();
  });
  renewField = durationField($("renew-ttl"), { choices: TTL_CHOICES, label: "Lifetime", ends: expiresAbout });
  $("renew-ttl").before(renewField.limit);
  $("renew-ttl").after(renewField.custom, renewField.ends);
  $("renew-form").addEventListener("submit", run(async () => {
    const ttlS = renewField.checked();
    if (ttlS === null) return;
    await renewToken(dialToken, ttlS);
    $("renew-dialog").close();
  }));
}

// openRenewDialog asks for a lifetime the dial has no tick for.
function openRenewDialog(t, start) {
  $("renew-dialog-title").textContent = `Renew ${machineName(t)}`;
  renewField.setCap(status.max_token_ttl_s);
  if (renewField.allowCustom) {
    $("renew-ttl").value = CUSTOM;
    renewField.input.value = typedDuration(start);
  }
  renewField.update();
  showDialog($("renew-dialog"));
  focusOnFine(renewField.input);
}

// ---- folders (import-and-mint.md §3) ----

// folderNames lists the folders the stored credentials sit in, sorted naturally.
const folderNames = () => [...new Set(credentials.map((c) => c.folder).filter(Boolean))].sort((a, b) => a.localeCompare(b, "en", { numeric: true }));

// secretToggleButton builds the trailing eye button that toggles a password
// input between masked and visible text, and attaches _resetSecretMask on input.
function secretToggleButton(input, what = "secret") {
  const btn = h("button", {
    type: "button",
    class: "icon-button secret-toggle",
    "aria-label": `Show ${what}`,
    "aria-pressed": "false",
    "data-tip": "Show",
  }, icon("icon-eye"));
  const setShown = (shown) => {
    input.type = shown ? "text" : "password";
    btn.setAttribute("aria-pressed", String(shown));
    btn.setAttribute("aria-label", shown ? `Hide ${what}` : `Show ${what}`);
    btn.dataset.tip = shown ? "Hide" : "Show";
    fill(btn, icon(shown ? "icon-eye-off" : "icon-eye"));
  };
  btn.addEventListener("click", () => {
    setShown(input.type === "password");
    input.focus({ preventScroll: true });
  });
  input._resetSecretMask = () => setShown(false);
  return btn;
}

// byFolder splits creds into their folders, by name with numbers in order
// (folder-2 before folder-10), and the loose ones, which come last.
function byFolder(creds) {
  const folders = new Map();
  const loose = [];
  for (const c of creds) {
    if (c.folder) folders.set(c.folder, [...(folders.get(c.folder) || []), c]);
    else loose.push(c);
  }
  const names = [...folders.keys()].sort((a, b) => a.localeCompare(b, "en", { numeric: true }));
  return { folders: names.map((name) => [name, folders.get(name)]), loose };
}

// folderShown keeps, per list and folder, whether its items are shown across
// renders; a folder starts collapsed unless its list says otherwise.
const folderShown = new Map();
let folderSeq = 0;

// folderGroup puts body, a folder's checkboxes or rows, under a head with the
// folder's name, how many items of noun it holds, actions, and a button that
// shows or hides them. With pick the head carries the folder's checkbox,
// which ticks or clears every box in the folder and shows the mixed state
// for a partial pick (folderTicks, syncFolders); with every it says so on
// screen, not only to a screen reader. list names the list, so the folder
// stays shown or hidden when the list renders again.
function folderGroup(list, name, n, body, { pick = false, every = false, open = false, forceOpen = false, noun = "credential", actions = [] } = {}) {
  const key = `${list}\n${name}`;
  const shown = forceOpen ? true : folderShown.has(key) ? folderShown.get(key) : open;
  const what = count(n, noun);
  body.id = `folder-items-${++folderSeq}`;
  body.classList.add("folder-items");
  body.hidden = !shown;
  const word = document.createTextNode(shown ? "Hide" : "Show");
  const toggle = h("button", { type: "button", class: "link folder-toggle", "aria-expanded": String(shown), "aria-controls": body.id, onclick: () => {
    const now = toggle.getAttribute("aria-expanded") !== "true";
    if (!forceOpen) folderShown.set(key, now);
    toggle.setAttribute("aria-expanded", String(now));
    word.textContent = now ? "Hide" : "Show";
    body.hidden = !now;
  } }, word, h("span", { class: "sr-only" }, ` the ${what} in ${name}`));
  const title = [h("span", { class: "folder-name" }, name), h("span", { class: "meta" }, ` · ${what}`)];
  const head = pick
    ? h("label", { class: "check" }, h("input", { type: "checkbox", class: "folder-box" }), h("span", null, h("span", { class: every ? null : "sr-only" }, "Every one in "), title))
    : h("p", { class: "folder-title" }, icon("icon-folder"), title);
  return h("div", { class: "folder-group" }, h("div", { class: "folder-head" }, head, h("div", { class: "row" }, actions, toggle)), body);
}

// folderBoxes are the boxes of the folder that folder checkbox fb heads.
const folderBoxes = (fb) => [...fb.closest(".folder-group").querySelectorAll("input[type=checkbox]:not(.folder-box)")];

// syncFolders sets each folder checkbox in root from the boxes of its
// folder: ticked when every one is, mixed when some are.
function syncFolders(root) {
  for (const fb of root.querySelectorAll("input.folder-box")) {
    const boxes = folderBoxes(fb);
    const on = boxes.filter((b) => b.checked).length;
    fb.checked = on > 0 && on === boxes.length;
    fb.indeterminate = on > 0 && on < boxes.length;
  }
}

// folderTicks wires the folder checkboxes in root: one ticks or clears every
// box of its folder, each firing change as a click does, so drafts and import
// rows follow, and any box's change updates its folder's state. Each of those
// changes resets the folder checkbox mid-loop, so the loop reads its state
// once.
function folderTicks(root) {
  root.addEventListener("change", (ev) => {
    const t = ev.target;
    if (t instanceof HTMLInputElement && t.classList.contains("folder-box")) {
      const on = t.checked;
      for (const b of folderBoxes(t)) {
        if (b.disabled || b.checked === on) continue;
        b.checked = on;
        b.dispatchEvent(new Event("change", { bubbles: true }));
      }
    }
    syncFolders(root);
  });
}

// credentialChecks lists creds as checkboxes named credential, ticked when
// picked holds the id: each folder's under folderGroup with its checkbox, the
// loose ones last. note(c) follows an id. list names the list for
// folderGroup; with every, each folder's checkbox says it ticks every one.
function credentialChecks(list, creds, picked, note = () => null, { every = false } = {}) {
  const box = (c) => h("label", { class: "check" },
    h("input", { type: "checkbox", name: "credential", value: c.id, checked: picked.has(c.id) }),
    h("span", null, credentialName(c), note(c)));
  const { folders, loose } = byFolder(creds);
  return [...folders.map(([name, cs]) => folderGroup(list, name, cs.length, h("div", { class: "checks" }, cs.map(box)), { pick: true, every })), ...loose.map(box)];
}

// rangeTicks lets a shift-click on a checkbox in box tick or clear every
// checkbox from the one clicked before it, as the clicked one now is
// (import-and-mint.md §3). Each box it changes fires change, as a click does,
// so drafts and import rows follow. A shift-press selects no text there. A
// folder checkbox and the boxes of a hidden folder are outside every range.
function rangeTicks(box) {
  let last = null;
  box.addEventListener("mousedown", (ev) => {
    if (ev.shiftKey && ev.target instanceof Element && ev.target.closest("label.check")) ev.preventDefault();
  });
  box.addEventListener("click", (ev) => {
    const t = ev.target;
    if (!(t instanceof HTMLInputElement) || t.type !== "checkbox" || t.classList.contains("folder-box")) return;
    const all = [...box.querySelectorAll("input[type=checkbox]:not(.folder-box)")].filter((c) => !c.closest(".folder-items[hidden]"));
    const from = all.indexOf(last);
    if (ev.shiftKey && from >= 0 && last !== t) {
      const to = all.indexOf(t);
      for (const c of all.slice(Math.min(from, to), Math.max(from, to) + 1)) {
        if (c === t || c.disabled || c.checked === t.checked) continue;
        c.checked = t.checked;
        c.dispatchEvent(new Event("change", { bubbles: true }));
      }
    }
    last = t;
  });
}

// ---- editing a token's credentials (D135) ----

// editToken is the token the edit credentials dialog changes.
let editToken = null;
const editDraftName = (id) => `token.credentials.${id}`;

function editPicked() {
  return [...$("edit-token-credentials").querySelectorAll("input[name=credential]:checked")].map((i) => i.value);
}

function credentialPickerSnapshot(creds) {
  return creds.map((c) => `${c.id}\0${c.folder || ""}\0${c.label || ""}`).join("\n");
}

function editTokenNotYet(t) {
  return (c) => (t.credentials.includes(c.id) ? null : h("span", { class: "meta" }, " · not on this machine yet"));
}

function fillEditTokenCredentials(t, picked) {
  const box = $("edit-token-credentials");
  fill(box, ...(credentials.length ? credentialChecks("edit", credentials, picked, editTokenNotYet(t))
    : [h("p", { class: "hint" }, "No credential is stored yet.")]));
  syncFolders(box);
  box.dataset.credsKey = credentialPickerSnapshot(credentials);
  const gone = t.credentials.filter((id) => !credentials.some((c) => c.id === id));
  $("edit-token-gone").hidden = !gone.length;
  fill($("edit-token-gone"), `No longer stored, so saving drops it from the machine: ${gone.join(", ")}.`);
}

// fillEditTokenDialog lists the stored credentials, ticked as the token uses
// them or as the draft left them.
function fillEditTokenDialog(t) {
  const form = $("edit-token-form");
  form.reset();
  editToken = t;
  const draft = readDraft(editDraftName(t.id));
  const fromDraft = draft && Array.isArray(draft.fields.credentials) ? draft.fields.credentials.filter((x) => typeof x === "string") : null;
  const picked = new Set(fromDraft || t.credentials);
  $("edit-token-dialog-title").textContent = `Edit credentials of ${machineName(t)}`;
  fill($("edit-token-lede"), "Tick the credentials ", mono(t.agent_id), " may use from now on.");
  fillEditTokenCredentials(t, picked);
  showDraftNote("edit-token-draft-note", draft, null, () => {
    clearDraft(editDraftName(t.id));
    renderDrafts();
    fillEditTokenDialog(t);
    focusEditTokenDialog();
  });
}

function focusEditTokenDialog() {
  focusOnFine($("edit-token-credentials").querySelector("input"));
}

function openEditTokenDialog(t) {
  fillEditTokenDialog(t);
  showDialog($("edit-token-dialog"));
  focusEditTokenDialog();
}

// editTokenCredentials signs token.set_credentials. The tap shows the
// credentials added in red with the second confirmation, since adding one
// widens what the agent reaches (D92), and the ones removed in plain text.
async function editTokenCredentials() {
  const t = editToken;
  const picked = editPicked();
  // Kept credentials stay in the token's order; added ones follow in the list's.
  const ids = [...t.credentials.filter((id) => picked.includes(id)), ...picked.filter((id) => !t.credentials.includes(id))];
  const added = ids.filter((id) => !t.credentials.includes(id));
  const removed = t.credentials.filter((id) => !ids.includes(id));
  if (!added.length && !removed.length) throw new PageError("no_change", "the machine already uses exactly these credentials");
  const idList = (xs, cls) => h("ul", { class: cls }, xs.map((id) => h("li", null, h("span", { class: "mono", translate: "no" }, id))));
  await signed({ kind: "token.set_credentials", id: t.id, credentials: ids }, {
    contextRows: [["Machine name", t.agent_id], ["Credentials removed", removed.length ? idList(removed, "plain") : "none"]],
    dangerRows: added.length ? [["Credentials added", idList(added, "plain danger")]] : [],
    danger: added.length > 0,
    needsUnlocks: added.length > 0 ? WIDENING["token.set_credentials"] : false,
  });
  clearDraft(editDraftName(t.id));
  $("edit-token-dialog").close();
  showChangedLines(t, ids);
  notice(`${machineName(t)} now ${tokenUses(ids)}.`);
}

// ---- a token's label and source CIDRs (import-and-mint.md §4) ----

// sentence turns a page message into the sentence a field's error line shows.
const sentence = (m) => (m ? `${m.charAt(0).toUpperCase()}${m.slice(1)}${/[.!?]$/.test(m) ? "" : "."}` : "");

// markField says next to field, in the line errorId names, why the proxy
// process would refuse its value, or clears that for "". When scroll is true
// and message is non-empty, it scrolls the field smoothly into view and focuses it.
function markField(field, errorId, message, scroll = false) {
  field.setAttribute("aria-invalid", String(Boolean(message)));
  const errEl = errorId ? $(errorId) : null;
  if (errEl) errEl.textContent = sentence(message);
  if (message && scroll) {
    field.scrollIntoView({ block: "center", behavior: "smooth" });
    field.focus({ preventScroll: true });
  }
}

// textProblem says why the proxy process would refuse what, a token label of
// at most 100 characters or a folder name of at most 64, or returns ""
// (internal/store checkText); the page trims it first.
function textProblem(what, text, max) {
  if ([...text].length > max) return `a ${what} is at most ${max} characters`;
  if (/\p{Cc}/u.test(text)) return `a ${what} holds no control character, such as a tab`;
  return "";
}

// checkLabel returns a token label field's text, trimmed, or says next to it
// why the proxy process would refuse it and stops the flow before any tap.
function checkLabel(field, errorId) {
  const label = field.value.trim();
  const problem = textProblem("label", label, 100);
  markField(field, errorId, problem, true);
  if (problem) throw new PageError("bad_request", problem);
  return label;
}

// labelTarget is what the label dialog changes: a token's label or a
// credential's display label (C149), each with a D154 draft per item.
// cidrsToken is the token the source CIDR dialog changes.
let labelTarget = null;
let cidrsToken = null;
const labelDraftName = (id) => `token.label.${id}`;
const credentialLabelDraftName = (id) => `credential.label.${id}`;
const cidrsDraftName = (id) => `token.cidrs.${id}`;

// LABEL_KINDS are the label dialog's words and action per kind of target.
const LABEL_KINDS = {
  token: {
    draft: labelDraftName,
    title: (t) => `Label of ${machineName(t)}`,
    placeholder: "e.g. Laptop, Claude Code",
    hint: "Up to 100 characters, shown on this page only. Empty clears it.",
  },
  credential: {
    draft: credentialLabelDraftName,
    title: (c) => `Label of credential ${c.id}`,
    placeholder: "e.g. acme org, rotates in March",
    hint: "Up to 100 characters, shown on this page only. Empty clears it. It decides nothing.",
  },
};

function fillLabelDialog(kind, item) {
  const form = $("label-form");
  form.reset();
  labelTarget = { kind, item };
  const k = LABEL_KINDS[kind];
  const draft = readDraft(k.draft(item.id));
  form.label.value = draft ? str(draft.fields.label) : item.label || "";
  form.label.placeholder = k.placeholder;
  $("label-field-hint").textContent = k.hint;
  $("label-dialog-title").textContent = k.title(item);
  markField(form.label, "label-field-error", "");
  showDraftNote("label-draft-note", draft, null, () => {
    clearDraft(k.draft(item.id));
    renderDrafts();
    fillLabelDialog(kind, item);
    form.label.focus();
  });
}

// ---- expiry alerts (C179) ----

// ALERT_CHOICES are the expiry alerts the mint form and Edit alerts offer, in
// seconds before the expiry, longest first; a token's own alerts outside them
// are offered too. A lifetime of ALERT_DEFAULT_FROM_S or more starts with one
// a day before.
const ALERT_CHOICES = [3 * 86400, 86400, 4 * 3600, 3600];
const ALERT_DEFAULT_FROM_S = 3 * 86400;
const defaultAlerts = (ttl) => (ttl >= ALERT_DEFAULT_FROM_S ? [86400] : []);
const alertsText = (alerts) => (alerts.length ? `${andList(alerts.map(fmtDuration))} before it expires` : "none");

// renderAlertChoices fills box with a checkbox for each alert of
// ALERT_CHOICES and picked shorter than below, ticking those of picked.
function renderAlertChoices(box, picked, below) {
  const all = [...new Set([...ALERT_CHOICES, ...picked])].filter((s) => s < below).sort((a, b) => b - a);
  fill(box, ...all.map((s) => h("label", { class: "check" },
    h("input", { type: "checkbox", name: "alert", value: String(s), checked: picked.includes(s) }),
    h("span", null, fmtDuration(s)))));
}

// tickedAlerts reads the alerts ticked in box, longest first.
const tickedAlerts = (box) => [...box.querySelectorAll("input[name=alert]:checked")].map((i) => Number(i.value)).sort((a, b) => b - a);

// The mint form's alerts: null for the default of its lifetime, until the
// person ticks or clears one. A choice not shorter than the lifetime is not
// offered, and stays picked for a longer one.
let mintAlerts = null;
function updateMintAlerts() {
  const ttl = mintField.seconds();
  if (ttl === null) return;
  const box = $("token-alert-choices");
  renderAlertChoices(box, mintAlerts ?? defaultAlerts(ttl), ttl);
  $("token-alerts").hidden = !box.children.length;
}
function pickMintAlerts() {
  const ttl = mintField.seconds() ?? Infinity;
  mintAlerts = [...(mintAlerts ?? defaultAlerts(ttl)).filter((s) => s >= ttl), ...tickedAlerts($("token-alert-choices"))].sort((a, b) => b - a);
}

let alertsToken = null;
const alertsDraftName = (id) => `token.alerts.${id}`;
function saveAlertsDraft() {
  if (alertsToken) writeDraft(alertsDraftName(alertsToken.id), { alerts_s: tickedAlerts($("alerts-choices")) });
}
function fillAlertsDialog(t) {
  alertsToken = t;
  $("alerts-form").reset();
  const draft = readDraft(alertsDraftName(t.id));
  const picked = draft && Array.isArray(draft.fields.alerts_s) ? draft.fields.alerts_s.map(Number).filter(Number.isFinite) : t.alerts_s;
  $("alerts-dialog-title").textContent = `Expiry alerts of ${machineName(t)}`;
  renderAlertChoices($("alerts-choices"), picked, status.max_token_ttl_s + 1);
  $("alerts-field-error").textContent = "";
  showDraftNote("alerts-draft-note", draft, null, () => {
    clearDraft(alertsDraftName(t.id));
    renderDrafts();
    fillAlertsDialog(t);
    focusOnFine($("alerts-choices").querySelector("input"));
  });
}
function openAlertsDialog(t) {
  fillAlertsDialog(t);
  showDialog($("alerts-dialog"));
  focusOnFine($("alerts-choices").querySelector("input"));
}

// setAlerts signs token.set_alerts with the ticked alerts, [] for none.
async function setAlerts() {
  const t = alertsToken;
  const alerts = tickedAlerts($("alerts-choices"));
  $("alerts-field-error").textContent = "";
  if (alerts.join() === t.alerts_s.join()) {
    const msg = alerts.length ? "the machine already has these alerts" : "the machine has no alerts";
    $("alerts-field-error").textContent = sentence(msg);
    $("alerts-choices").scrollIntoView({ block: "center", behavior: "smooth" });
    throw new PageError("no_change", msg);
  }
  await signed({ kind: "token.set_alerts", id: t.id, alerts_s: alerts }, { contextRows: [["Machine name", t.agent_id], ["Alerts now", alertsText(t.alerts_s)]] });
  clearDraft(alertsDraftName(t.id));
  $("alerts-dialog").close();
  notice(alerts.length ? `${machineName(t)} now alerts ${alertsText(alerts)}.` : `${machineName(t)} has no expiry alerts now.`);
}

let canaryState = { incidents: [], policies: [], decoys: [], diagnostics: {} };
let canaryPolicyToken = null;

function breachCanariesEnabled() {
  return Boolean(status && status.breach_canaries_enabled);
}

const CANARY_POLICY_LABELS = {
  alert: "Alert only",
  block_session: "Block session group (1 h)",
  block_machine: "Block machine (1 h)",
  lock_vault: "Lock entire vault",
};

const CANARY_KIND_LABELS = {
  "anomaly.key_proof": "Machine key proof mismatch",
  "anomaly.source_cidr": "Source address mismatch",
  "canary.forwarder_token": "Forwarder canary used",
  "canary.proxy_token": "Proxy canary used",
  "canary.placeholder": "Placeholder canary used",
};

const CANARY_SURFACE_LABELS = {
  proxy_connect: "Proxy CONNECT",
  local_forwarder: "Token forwarder",
  proxy_http_header: "Service placeholder",
  machine_key: "Machine key proof",
  source_cidr: "Source address",
};

const CANARY_DISPOSITION_LABELS = {
  alert: "Alerted — no block",
  block_session: "Session group blocked (1 h)",
  block_machine: "Machine blocked (1 h)",
  lock_vault: "Vault locked",
  alert_only_unattributed_session: "Alerted — unattributed session",
};

function canaryHealthForToken(tokenId) {
  const rows = (canaryState.decoys || []).filter((d) => d.token_id === tokenId && d.state === "active");
  if (!rows.length) return "none";
  if (rows.some((d) => d.health === "modified")) return "modified";
  if (rows.some((d) => d.health === "missing")) return "missing";
  if (rows.every((d) => d.health === "healthy")) return "healthy";
  return "unknown";
}

function updateCanaryLockWarning() {
  const form = $("canary-policy-form");
  const picked = form.querySelector("input[name=canary_policy]:checked");
  $("canary-lock-warning").hidden = !picked || picked.value !== "lock_vault";
}

function renderSecurityIncidents() {
  const section = $("security-incidents");
  const list = $("security-incident-list");
  if (!breachCanariesEnabled()) {
    section.hidden = true;
    fill(list);
    return;
  }
  const items = canaryState.incidents || [];
  section.hidden = items.length === 0;
  if (!items.length) {
    fill(list);
    return;
  }
  const locked = status.vault !== "unlocked";
  fill(list, ...items.map((inc) => {
    const acked = Boolean(inc.acknowledged_at);
    const kindLabel = CANARY_KIND_LABELS[inc.kind] || inc.kind;
    const peerParts = [];
    if (inc.source_ip) peerParts.push(`IP ${inc.source_ip}`);
    if (inc.local_peer) {
      if (inc.local_peer.uid !== undefined && inc.local_peer.uid !== null) peerParts.push(`UID ${inc.local_peer.uid}`);
      if (inc.local_peer.pid !== undefined && inc.local_peer.pid !== null) peerParts.push(`PID ${inc.local_peer.pid}`);
      if (inc.local_peer.executable_path) peerParts.push(inc.local_peer.executable_path);
    }
    const provenance = peerParts.length ? peerParts.join(" · ") : "Not available";
    const blockBtn = h("button", {
      type: "button",
      class: "secondary",
      onclick: run(async () => {
        await api("POST", "/v1/blocks", { agent_id: inc.agent_id, instance_id: "" });
        notice(`Blocked ${inc.agent_id} for 1 hour.`);
      }),
    }, "Block machine (1 h)");
    const lockBtn = h("button", {
      type: "button",
      class: "secondary",
      disabled: locked,
      onclick: run(lock),
    }, "Lock vault");
    const ackBtn = acked ? null : h("button", {
      type: "button",
      class: "secondary",
      onclick: run(async () => {
        await signed({ kind: "canary.ack_incident", incident_id: inc.incident_id }, {
          contextRows: [["Machine", inc.agent_id], ["Signal", kindLabel]],
        });
        notice(`Acknowledged incident for ${inc.agent_id}.`);
      }),
    }, "Acknowledge");
    return h("li", { class: `incident-card${acked ? " is-acked" : ""}`, "data-incident-id": inc.incident_id },
      h("div", { class: "incident-head" },
        h("h2", { class: "incident-title" }, `${kindLabel} — ${inc.agent_id}`),
        h("span", { class: acked ? "badge outline" : "badge danger" }, acked ? "Acknowledged" : "Active")),
      h("dl", { class: "incident-facts" },
        h("dt", null, "Surface"), h("dd", null, CANARY_SURFACE_LABELS[inc.surface] || inc.surface),
        h("dt", null, "Hits"), h("dd", null, String(inc.hit_count)),
        h("dt", null, "First seen"), h("dd", null, fmtTime(inc.first_occurred_at)),
        h("dt", null, "Last seen"), h("dd", null, fmtTime(inc.last_occurred_at)),
        h("dt", null, "Disposition"), h("dd", null, CANARY_DISPOSITION_LABELS[inc.disposition] || inc.disposition),
        h("dt", null, "Provenance"), h("dd", { class: "mono" }, provenance)),
      h("div", { class: "incident-actions" }, blockBtn, lockBtn, ackBtn));
  }));
}

async function refreshCanaries() {
  if (!breachCanariesEnabled()) {
    canaryState = { incidents: [], policies: [], decoys: [], diagnostics: {} };
    renderSecurityIncidents();
    return;
  }
  const data = await readList("/v1/canaries");
  if (!data) return;
  canaryState = data;
  renderSecurityIncidents();
}

function openCanaryPolicyDialog(t) {
  if (!breachCanariesEnabled()) return;
  canaryPolicyToken = t;
  const form = $("canary-policy-form");
  form.reset();
  const current = t.canary_policy || "alert";
  for (const input of form.querySelectorAll("input[name=canary_policy]")) {
    input.checked = input.value === current;
  }
  $("canary-policy-dialog-title").textContent = `Breach detection for ${machineName(t)}`;
  $("canary-policy-field-error").textContent = "";
  const health = canaryHealthForToken(t.id);
  const badge = $("canary-health-badge");
  badge.textContent = health === "none" ? "None enrolled" : health;
  badge.className = health === "healthy" ? "badge allow" : (health === "missing" || health === "modified") ? "badge warn" : "badge outline";
  const rows = (canaryState.decoys || []).filter((d) => d.token_id === t.id && d.state !== "retired");
  const rotateBtn = $("canary-rotate-btn");
  rotateBtn.hidden = rows.length === 0;
  rotateBtn.disabled = rows.length === 0;
  rotateBtn.textContent = "Retire enrolled decoys";
  fill($("canary-decoy-list"), ...(rows.length ? rows.map((d) =>
    h("li", { class: "canary-decoy-item" },
      h("span", { class: "mono" }, `${CANARY_SURFACE_LABELS[d.surface] || d.surface} (gen ${d.generation})`),
      h("span", { class: d.health === "healthy" ? "badge allow" : "badge warn" }, `${d.state} · ${d.health}`))) : [
    h("li", { class: "hint" }, "No active decoys enrolled. Opt in with ", h("code", { class: "canary-cmd" }, "sudo scro setup forwarder --user NAME --canaries"), "."),
  ]));
  updateCanaryLockWarning();
  showDialog($("canary-policy-dialog"));
}

async function saveCanaryPolicy() {
  const t = canaryPolicyToken;
  const picked = $("canary-policy-form").querySelector("input[name=canary_policy]:checked");
  const policy = picked ? picked.value : "alert";
  $("canary-policy-field-error").textContent = "";
  if (policy === (t.canary_policy || "alert")) {
    const msg = "this machine already uses that breach-detection policy";
    $("canary-policy-field-error").textContent = sentence(msg);
    throw new PageError("no_change", msg);
  }
  await signed({ kind: "token.set_canary_policy", id: t.id, canary_policy: policy }, {
    contextRows: [["Machine name", t.agent_id], ["Policy now", CANARY_POLICY_LABELS[t.canary_policy || "alert"] || t.canary_policy]],
  });
  $("canary-policy-dialog").close();
  notice(`${machineName(t)} breach detection set to ${CANARY_POLICY_LABELS[policy] || policy}.`);
}

async function rotateTokenCanaries() {
  const t = canaryPolicyToken;
  if (!t) return;
  await signed({ kind: "canary.rotate_remote", id: t.id }, {
    contextRows: [["Machine name", t.agent_id]],
  });
  notice(`Retired enrolled breach canaries for ${machineName(t)}.`);
  await refreshAfterAction({ read: refreshCanaries });
  if ($("canary-policy-dialog").open) openCanaryPolicyDialog(t);
}

function openLabelDialog(t) {
  openLabelDialogFor("token", t);
}

function openCredentialLabelDialog(c) {
  openLabelDialogFor("credential", c);
}

function openLabelDialogFor(kind, item) {
  fillLabelDialog(kind, item);
  showDialog($("label-dialog"));
  focusOnFine($("label-form").label);
}

// setLabel signs token.set_label or credential.set_label with the field's
// label, "" to clear it.
async function setLabel() {
  const { kind, item } = labelTarget;
  const field = $("label-form").label;
  const label = checkLabel(field, "label-field-error");
  const now = item.label || "";
  if (label === now) {
    const msg = label ? `the ${kind} already has this label` : `the ${kind} has no label`;
    markField(field, "label-field-error", msg, true);
    throw new PageError("no_change", msg);
  }
  if (kind === "token") {
    await signed({ kind: "token.set_label", id: item.id, label }, { contextRows: [["Machine name", item.agent_id], ["Label now", now || "none"]] });
  } else {
    await signed({ kind: "credential.set_label", id: item.id, label }, { contextRows: [["Label now", now || "none"]] });
  }
  clearDraft(LABEL_KINDS[kind].draft(item.id));
  $("label-dialog").close();
  const what = kind === "token" ? machineName(item) : `Credential ${item.id}`;
  notice(label ? `${what} now has the label ${label}.` : `${what} has no label now.`);
}

// ---- a credential's rules (C205) ----

// rulesCredential is the stored credential the rules dialog changes, with a
// D154 draft per credential. rulesAsked is the rules request being reviewed,
// or null when opened directly from Credentials.
let rulesCredential = null;
let rulesAsked = null;
const rulesDraftName = (id) => `credential.rules.${id}`;

function renderRulesProposal(c, asked) {
  const box = $("rules-proposal");
  if (!box) return;
  if (!asked || !asked.rules_proposal) {
    box.hidden = true;
    fill(box);
    return;
  }
  const p = asked.rules_proposal;
  const analysis = rm.analyzeRulesProposal(c, p, {
    replace: Boolean(p.replace),
    baseUpdatedAt: p.base_updated_at || null,
  });
  const group = (title, items, fmt, prefix, cls = "") => items.length
    ? h("div", { class: "rules-diff-group" },
      h("h3", null, title),
      h("ul", { class: "rules-diff-list" }, items.map((x) => h("li", { class: cls || null, translate: "no" }, `${prefix}${fmt(x)}`))))
    : null;
  const groups = [
    group("Hosts added", analysis.hostsAdded, (x) => x, "+ ", "danger-text"),
    group("Allow rules added", analysis.allowAdded, ruleText, "+ ", "danger-text"),
    group("Ask rules removed", analysis.askRemoved, ruleText, "− ", "danger-text"),
    group("Deny rules removed", analysis.denyRemoved, ruleText, "− ", "danger-text"),
    group("Allow rules removed", analysis.allowRemoved, ruleText, "− "),
    group("Ask rules added", analysis.askAdded, ruleText, "+ "),
    group("Deny rules added", analysis.denyAdded, ruleText, "+ "),
    group("Injections added", analysis.injectAdded, injectText, "+ "),
    group("Injections removed", analysis.injectRemoved, injectText, "− "),
  ].filter(Boolean);
  fill(box,
    h("div", { class: "rules-proposal-head" },
      h("span", null, p.replace ? "Proposed full replacement" : "Proposed diff"),
      p.replace ? h("span", { class: "badge warn" }, "Replaces all rules") : null),
    analysis.warnings.map((w) => h("div", { class: `banner ${w.tone === "danger" ? "danger" : "warn"}`, role: "alert" }, h("p", null, w.text))),
    groups.length ? groups : h("p", { class: "hint" }, "No difference from the credential's current rules."),
  );
  box.hidden = false;
}

function fillRulesDialog(c, asked = null) {
  const form = $("rules-form");
  form.reset();
  rulesCredential = c;
  rulesAsked = asked;
  const draft = asked ? null : readDraft(rulesDraftName(c.id));
  // A credential stored before its preset gained a gate opens on the
  // preset's rules, which the change stores with the gate (C366, C368).
  const skipped = asked ? null : skippedGate(c);
  const r = asked && asked.rules_proposal ? asked.rules_proposal : skipped ? upgradeRules(skipped, c) : c;
  form.allow.value = draft ? str(draft.fields.allow) : rulesText(r.allow || []);
  if (form.ask) form.ask.value = draft && typeof draft.fields.ask === "string" ? draft.fields.ask : rulesText(r.ask || []);
  form.deny.value = draft ? str(draft.fields.deny) : rulesText(r.deny || []);
  form.inject.value = draft ? str(draft.fields.inject) : injectLines(r.inject || []);
  for (const f of ["allow", "ask", "deny", "inject"]) if (form[f]) markField(form[f], `rules-${f}-error`, "");
  $("rules-dialog-title").textContent = `Rules of credential ${c.id}`;
  fill($("rules-lede"), ...(asked && asked.rules_proposal
    ? [`${requesterName(asked)} asks to ${asked.rules_proposal.replace ? "replace all rules" : "change rules"} of `, mono(c.id), ". Review the diff, edit if needed, then save with your passkey."]
    : skipped
      ? ["Adds the gate ", mono(skipped.gate), ". Its secret, placeholder and machines stay as they are."]
      : ["Its secret, ", c.gate ? ["gate ", mono(c.gate), ", "] : null, "placeholder and machines stay as they are."]));
  renderRulesProposal(c, asked);
  showDraftNote("rules-draft-note", draft, null, () => {
    clearDraft(rulesDraftName(c.id));
    renderDrafts();
    fillRulesDialog(c, null);
    focusOnFine(form.allow);
  });
}

function openRulesDialog(c, asked = null) {
  fillRulesDialog(c, asked);
  showDialog($("rules-dialog"));
  focusOnFine($("rules-form").allow);
}

// openRulesRequest opens Edit rules of the credential rules request r names,
// prefilled with the proposed rules and showing the diff and widening warnings.
// The rules come from the request the proxy process holds, never from a link;
// the person's credential.set_rules passkey tap decides.
async function openRulesRequest(r) {
  const held = await readList("/v1/credentials");
  if (held === null) return;
  const c = held.credentials.find((x) => x.id === r.rules_of);
  if (!c) throw new PageError("not_found", `${r.rules_of} is no longer stored`);
  openRulesDialog(c, r);
}

// rulesDiff compares rules with stored's as sets. Hosts and allow rules
// added and deny rules removed widen which requests get the secret (danger);
// allow rules removed, deny rules added and changed injections do not (rows).
// gate is the gate the change adds, "" for none.
function rulesDiff(stored, rules, gate = "", { warnAuthPaths = false } = {}) {
  const key = (r) => v.canonicalize(r);
  const minus = (a, b) => {
    const keep = new Set(b.map(key));
    return a.filter((r) => !keep.has(key(r)));
  };
  const items = (xs, text, cls = "plain") => h("ul", { class: cls }, xs.map((x) => h("li", null, text(x))));
  const storedAsk = stored.ask || [];
  const nextAsk = rules.ask || [];
  const had = new Set([...stored.allow, ...storedAsk].map((r) => pageHost(r.host)));
  const hosts = [...new Set([...rules.allow, ...nextAsk].map((r) => pageHost(r.host)))].filter((x) => !had.has(x));
  const change = {
    allowAdded: minus(rules.allow, stored.allow),
    askRemoved: minus(storedAsk, nextAsk),
    denyRemoved: minus(stored.deny, rules.deny),
    allowRemoved: minus(stored.allow, rules.allow),
    askAdded: minus(nextAsk, storedAsk),
    denyAdded: minus(rules.deny, stored.deny),
    injectRemoved: minus(stored.inject, rules.inject),
    injectAdded: minus(rules.inject, stored.inject),
  };
  const authWidening = warnAuthPaths && !gate
    ? [...change.allowAdded, ...change.askRemoved, ...change.denyRemoved].filter((r) => rm.isAuthBearingPath(r.path))
    : [];
  const danger = [
    hosts.length ? ["Hosts added", items(hosts, mono, "plain danger")] : null,
    authWidening.length ? ["Auth-bearing paths", items(authWidening, ruleText, "plain danger")] : null,
    change.allowAdded.length ? ["Allow rules added", items(change.allowAdded, ruleText, "plain danger")] : null,
    change.askRemoved.length ? ["Ask rules removed", items(change.askRemoved, ruleText, "plain danger")] : null,
    change.denyRemoved.length ? ["Deny rules removed", [items(change.denyRemoved, ruleText, "plain danger"), gateDecides(gate)]] : null,
    ...queryRows(stored, rules.inject, stored.fields),
  ].filter(Boolean);
  const rows = [
    change.allowRemoved.length ? ["Allow rules removed", items(change.allowRemoved, ruleText)] : null,
    change.askAdded.length ? ["Ask rules added", items(change.askAdded, ruleText)] : null,
    change.denyAdded.length ? ["Deny rules added", items(change.denyAdded, ruleText)] : null,
    change.injectRemoved.length ? ["Injections removed", items(change.injectRemoved, injectText)] : null,
    change.injectAdded.length ? ["Injections added", items(change.injectAdded, injectText)] : null,
  ].filter(Boolean);
  return { danger, rows, changed: Object.values(change).some((x) => x.length) };
}

// setCredentialRules signs credential.set_rules with the dialog's rules,
// which the proxy process checks against the credential's gate as it checks
// a credential.put. A credential stored with no gate gains the gate its new
// hosts carry, in the group a new credential with it gets (C149, C366). What
// widens access shows in red with the second confirmation, as for a Replace
// (D92, D110).
async function setCredentialRules() {
  const c = rulesCredential;
  const form = $("rules-form");
  for (const f of ["allow", "ask", "deny", "inject"]) if (form[f]) markField(form[f], `rules-${f}-error`, "");
  let rules;
  try {
    const ask = form.ask ? parseRuleLines("ask", "Ask rules", form.ask.value) : [];
    rules = {
      allow: parseRuleLines("allow", "Allow rules", form.allow.value),
      ...(ask.length ? { ask } : {}),
      deny: parseRuleLines("deny", "Deny rules", form.deny.value),
      inject: parseInjectLines(form.inject.value),
    };
    if (!rules.allow.length && !ask.length) throw new RulesError("allow", "keep at least one allow rule; to stop every use of the credential, delete it");
    if (!rules.inject.length) throw new RulesError("inject", "say how the secret is sent, one host per line, e.g. api.example.com bearer");
    const problem = v.checkFields(c.fields || [], rules.inject);
    if (problem) throw new RulesError("inject", problem);
  } catch (err) {
    if (err instanceof RulesError) {
      markField(form[err.field], `rules-${err.field}-error`, err.message, true);
    }
    throw err;
  }
  const gate = c.gate ? "" : (serviceRules(rules.allow.concat(rules.ask || [])).map((r) => gatedPreset(r.host)).find(Boolean) || { gate: "" }).gate;
  const gateProblem = gateRefusal(rules.allow.concat(rules.ask || []), c.gate || gate);
  if (gateProblem) {
    markField(form.allow, "rules-allow-error", gateProblem, true);
    throw new PageError("gate_required", gateProblem);
  }
  const diff = rulesDiff(c, rules, gate, { warnAuthPaths: Boolean(rulesAsked) });
  if (!diff.changed && !gate) throw new PageError("no_change", "the credential already has exactly these rules");
  const action = { kind: "credential.set_rules", id: c.id, ...rules };
  const group = credentialGroup(gate, c);
  if (gate) action.gate = gate;
  if (group) action.group = group;
  const grouped = group ? [["Credential group changed", h("span", { class: "danger" }, `none → ${group}`)]] : [];
  await signed(action, {
    contextRows: diff.rows,
    dangerRows: [...grouped, ...diff.danger],
    danger: grouped.length + diff.danger.length > 0,
  });
  clearDraft(rulesDraftName(c.id));
  rulesAsked = null;
  $("rules-dialog").close();
  notice(`Rules of credential ${c.label ? `${c.id} (${c.label})` : c.id} changed${gate ? `, with the gate ${gate}` : ""}. Its secret and machines stay as they were.`);
}

// ---- a credential's placeholder names (C209) ----

// envCredential is the stored credential the names dialog changes.
let envCredential = null;
let envAsked = null;
const envDraftName = (id) => `credential.env.${id}`;
function saveEnvDraft() {
  if (envCredential && !envAsked) writeDraft(envDraftName(envCredential.id), { env: $("env-form").env.value });
}

function fillEnvDialog(c, asked = null) {
  const form = $("env-form");
  form.reset();
  envCredential = c;
  envAsked = asked;
  const draft = asked ? null : readDraft(envDraftName(c.id));
  form.env.value = asked ? requestEnv(asked).join(" ") : draft ? str(draft.fields.env) : (c.env || []).join(" ");
  markField(form.env, "env-field-error", null);
  $("env-dialog-title").textContent = `Placeholder names of ${c.id}`;
  fill($("env-lede"), asked
    ? [`${requesterName(asked)} asks for `, h("span", { class: "danger-text mono", id: "env-asked", translate: "no" }, requestEnv(asked).join(" ")),
      ` in place of ${(c.env || []).join(" ") || "none"}. Each name a machine sets to `, mono(placeholderOf(c)), "."]
    : ["Each name a machine sets to ", mono(placeholderOf(c)), ". Its secret, rules and machines stay as they are."]);
  showDraftNote("env-draft-note", draft, null, () => {
    clearDraft(envDraftName(c.id));
    renderDrafts();
    fillEnvDialog(c, null);
    focusOnFine(form.env);
  });
}

function openEnvDialog(c, asked = null) {
  fillEnvDialog(c, asked);
  showDialog($("env-dialog"));
  focusOnFine($("env-form").env);
}

// openNamesRequest opens Edit placeholders of the credential names request r
// names, with the names its agent asked for filled in and shown in red.
// The names come from the request the proxy process holds, never from
// a link; the person's tap decides, and the request is answered once the
// credential has them.
async function openNamesRequest(r) {
  const held = await readList("/v1/credentials");
  if (held === null) return;
  const c = held.credentials.find((x) => x.id === r.names_of);
  if (!c) throw new PageError("not_found", `${r.names_of} is no longer stored`);
  openEnvDialog(c, r);
}

// envFieldProblem is why the names dialog's names are refused, or null.
function envFieldProblem(text) {
  try {
    parseEnv(text);
    return null;
  } catch (err) {
    return err.message;
  }
}

// setCredentialEnv signs credential.set_env with the dialog's names, which
// the page and the proxy process check as a credential.put's env, C204's
// refused names included. A placeholder name decides no request, so the tap
// has no second confirmation: it only says where the placeholder lands.
async function setCredentialEnv() {
  const c = envCredential;
  const form = $("env-form");
  const problem = envFieldProblem(form.env.value);
  if (problem) {
    markField(form.env, "env-field-error", problem, true);
    throw new PageError("bad_request", problem);
  }
  const env = parseEnv(form.env.value);
  const before = c.env || [];
  if (env.length === before.length && env.every((n, i) => n === before[i])) throw new PageError("no_change", "the credential already has exactly these names");
  const users = tokens.filter((t) => t.credentials.includes(c.id)).map((t) => t.agent_id);
  await signed({ kind: "credential.set_env", id: c.id, env }, {
    contextRows: [["Names now", before.length ? mono(before.join(", ")) : "none"], ...(users.length ? [["Machines that use it", mono(users.join(", "))]] : [])],
  });
  clearDraft(envDraftName(c.id));
  $("env-dialog").close();
  const named = c.label ? `${c.id} (${c.label})` : c.id;
  notice(users.length
    ? `Placeholder names of ${named} changed. ${users.join(", ")} ${users.length === 1 ? "picks them up at its" : "pick them up at their"} next scro run, or with scro setup env there.`
    : `Placeholder names of ${named} changed.`);
}

// ---- the machines that use a credential ----

// agentsCredential is the stored credential the agents dialog changes, and
// agentsRead the tokens it lists, as the page read them: the change names
// each with its stamp.
let agentsCredential = null;
let agentsRead = [];
const agentsDraftName = (id) => `credential.agents.${id}`;

// agentsChange is what the dialog's ticks change: the tokens that gain the
// credential and those that lose it.
function agentsChange() {
  const picked = new Set(agentsPicked($("agents-list")));
  const uses = (t) => t.credentials.includes(agentsCredential.id);
  return { add: agentsRead.filter((t) => picked.has(t.id) && !uses(t)), remove: agentsRead.filter((t) => !picked.has(t.id) && uses(t)) };
}

// saveAgentsDraft keeps the change, not the ticks, so a token that changes
// elsewhere meanwhile shows as it then is.
function saveAgentsDraft() {
  if (!agentsCredential) return;
  const { add, remove } = agentsChange();
  if (add.length || remove.length) writeDraft(agentsDraftName(agentsCredential.id), { add: add.map((t) => t.id), remove: remove.map((t) => t.id) });
  else clearDraft(agentsDraftName(agentsCredential.id));
}

const warnAgentsGithub = () => updateSecondGithubWarning($("agents-github-warning"), agentsCredential.gate, agentsChange().add.map((t) => t.id));

// agentsDraft is the unsent change to the tokens that use the credential c: the
// ids it still gives it to and takes it from. One with none left is dropped.
function agentsDraft(c) {
  const draft = readDraft(agentsDraftName(c.id));
  if (!draft) return null;
  const left = (key, uses) => new Set(tokens
    .filter((t) => Array.isArray(draft.fields[key]) && draft.fields[key].includes(t.id) && t.credentials.includes(c.id) === uses)
    .map((t) => t.id));
  const change = { saved_at: draft.saved_at, add: left("add", false), remove: left("remove", true) };
  if (change.add.size || change.remove.size) return change;
  clearDraft(agentsDraftName(c.id));
  return null;
}

// fillAgentsDialog lists the tokens, ticked as they use the credential c or
// as the draft left them.
function fillAgentsDialog(c) {
  $("agents-form").reset();
  agentsCredential = c;
  agentsRead = tokens;
  const draft = agentsDraft(c);
  const picked = new Set(tokens.filter((t) => (t.credentials.includes(c.id) ? !draft?.remove.has(t.id) : draft?.add.has(t.id))).map((t) => t.id));
  $("agents-dialog-title").textContent = `Machines that use ${c.id}`;
  fill($("agents-list"), ...(tokens.length ? agentChecks(picked) : [h("p", null, "No machines yet.")]));
  $("agents-mint").hidden = tokens.length > 0;
  $("agents-dialog").querySelector(".dialog-foot").hidden = !tokens.length;
  const trusts = trustsUsing(c);
  $("agents-trusts").hidden = !trusts.length;
  $("agents-trusts").textContent = trusts.length ? `The cloud ${trusts.length === 1 ? "job" : "jobs"} ${andList(trusts.map((t) => t.id))} also ${trusts.length === 1 ? "uses" : "use"} it.` : "";
  warnAgentsGithub();
  showDraftNote("agents-draft-note", draft, null, () => {
    clearDraft(agentsDraftName(c.id));
    renderDrafts();
    fillAgentsDialog(c);
    focusAgentsDialog();
  });
}

function focusAgentsDialog() {
  focusOnFine($("agents-list").querySelector("input"));
}

function openAgentsDialog(c) {
  fillAgentsDialog(c);
  showDialog($("agents-dialog"));
  focusAgentsDialog();
}

// setCredentialTokens signs credential.set_tokens: one tap gives the
// credential to the tokens ticked and takes it from those cleared. The tap
// shows the ones that gain it in red with the second confirmation, since that
// widens what their agents reach (D92).
async function setCredentialTokens() {
  const c = agentsCredential;
  const { add, remove } = agentsChange();
  if (!add.length && !remove.length) throw new PageError("no_change", "the same machines already use it");
  const named = (ts) => ts.map(({ id, stamp }) => ({ id, stamp })).sort((a, b) => (a.id < b.id ? -1 : 1));
  const action = { kind: "credential.set_tokens", id: c.id };
  if (add.length) action.add = named(add);
  if (remove.length) action.remove = named(remove);
  try {
    await signed(action, {
      dangerRows: add.length ? [["Machines that gain it", h("ul", { class: "plain danger" }, add.map((t) => h("li", null, tokenTitle(t))))]] : [],
      danger: add.length > 0,
      title: `Change which machines use ${c.id}`,
      needsUnlocks: add.length > 0 ? WIDENING[action.kind] : false,
    });
  } catch (err) {
    // A token changed since the page read it: the list shows it as it now is,
    // with the person's ticks kept, for the next Save.
    if (err instanceof PageError && err.code === "token_changed") {
      const read = await readList("/v1/tokens");
      if (read) {
        renderTokens(read.tokens);
        fillAgentsDialog(c);
      }
    }
    throw err;
  }
  clearDraft(agentsDraftName(c.id));
  $("agents-dialog").close();
  // A machine that still uses it through another token loses it on this one only.
  const keep = agentsRead.filter((t) => !remove.includes(t) && (add.includes(t) || t.credentials.includes(c.id))).map((t) => t.agent_id);
  const lost = [...new Set(remove.map((t) => (keep.includes(t.agent_id) ? `${t.agent_id}'s token ${t.id}` : t.agent_id)))];
  notice([add.length ? pickUp(add, c.env || []) : "", lost.length ? `${andList(lost)} can no longer use ${c.id}.` : ""].filter(Boolean).join(" "));
}

function fillCidrsDialog(t) {
  const form = $("cidrs-form");
  form.reset();
  cidrsToken = t;
  const keyBound = Boolean(t.key_tier);
  $("cidrs-where").hidden = keyBound;
  const draft = readDraft(cidrsDraftName(t.id));
  const mode = keyBound ? "cidrs" : (draft ? (str(draft.fields.cidr_mode) === "first-use" ? "first-use" : "cidrs") : t.bind_first_use ? "first-use" : "cidrs");
  setCidrMode(form, mode);
  form.cidrs.placeholder = keyBound ? "Leave empty for any address (machine key required)" : "";
  form.cidrs.value = draft
    ? str(draft.fields.cidrs)
    : keyBound
      ? t.source_cidrs.join("\n")
      : t.bind_first_use
        ? ""
        : (t.source_cidrs.length ? t.source_cidrs : ANY_ADDRESS).join("\n");
  $("cidrs-dialog-title").textContent = `Source CIDRs of ${machineName(t)}`;
  updateCidrWarning(form.cidrs, $("cidrs-warning"));
  markField(form.cidrs, "cidrs-field-error", "");
  showDraftNote("cidrs-draft-note", draft, null, () => {
    clearDraft(cidrsDraftName(t.id));
    renderDrafts();
    fillCidrsDialog(t);
    focusCidrsDialog();
  });
}

function focusCidrsDialog() {
  const form = $("cidrs-form");
  focusOnFine($("cidrs-field-box").hidden ? form.querySelector('input[name="cidr_mode"]:checked') : form.cidrs);
}

function openCidrsDialog(t) {
  fillCidrsDialog(t);
  showDialog($("cidrs-dialog"));
  focusCidrsDialog();
}

// setTokenCidrs signs token.set_cidrs. A list that holds an address the
// token's did not widens what a copied secret reaches, so the tap shows the
// prefixes that add one in red with the second confirmation, as for
// token.set_credentials (D92, C97).
async function setTokenCidrs() {
  const t = cidrsToken;
  const form = $("cidrs-form");
  const keyBound = Boolean(t.key_tier);
  // C159: binding again at the next use lets whichever machine uses the token
  // next bind it, so the tap carries the second confirmation. Key-bound tokens
  // never use bind_first_use.
  if (!keyBound && cidrMode(form) === "first-use") {
    if (t.bind_first_use) throw new PageError("no_change", "the token already waits for its first use");
    await signed({ kind: "token.set_cidrs", id: t.id, source_cidrs: [], bind_first_use: true }, {
      contextRows: [["Machine name", t.agent_id], ["Works from now", whereNodes(t)]],
      dangerRows: [["Binds again", "to the address of the token's next use, whichever machine that is"]],
      danger: true,
    });
    clearDraft(cidrsDraftName(t.id));
    $("cidrs-dialog").close();
    notice(`${machineName(t)} binds again to the address of its next use. Its proxy line stays as it is.`);
    return;
  }
  markField(form.cidrs, "cidrs-field-error", "");
  let next;
  try {
    next = cidrLines(form.cidrs.value);
  } catch (err) {
    markField(form.cidrs, "cidrs-field-error", err.message, true);
    throw err;
  }
  if (!keyBound && !next.length) {
    const msg = "name at least one prefix; any address is 0.0.0.0/0 and ::/0";
    markField(form.cidrs, "cidrs-field-error", msg, true);
    throw new PageError("bad_request", msg);
  }
  // A token that waits for its first use could bind to any address, so naming CIDRs narrows it.
  // For a key-bound token, empty source_cidrs means any address while requiring the machine key.
  const before = t.source_cidrs.length ? t.source_cidrs : ANY_ADDRESS;
  const sameAsBefore = keyBound
    ? next.length === t.source_cidrs.length && next.every((c) => t.source_cidrs.includes(c))
    : !t.bind_first_use && next.length === before.length && next.every((c) => before.includes(c));
  if (sameAsBefore) throw new PageError("no_change", "the token already works from exactly these addresses");
  const effectiveNext = next.length ? next : ANY_ADDRESS;
  const wider = v.widenedCidrs(before, effectiveNext);
  await signed({ kind: "token.set_cidrs", id: t.id, source_cidrs: next }, {
    contextRows: [["Machine name", t.agent_id], ["Works from now", whereNodes(t)]],
    dangerRows: wider.length ? [["Addresses added", h("ul", { class: "plain danger" }, wider.map((c) => h("li", null, c)))]] : [],
    danger: wider.length > 0,
  });
  clearDraft(cidrsDraftName(t.id));
  $("cidrs-dialog").close();
  notice(`${machineName(t)} now works from ${next.length ? next.join(", ") : "any address (machine key required)"}. Its proxy line stays as it is.`);
}

// ---- moving credentials to a folder (import-and-mint.md §3) ----

// folderRename is the folder the folder dialog renames, or null while it
// moves credentials: folderOne alone, from its folder icon, or else those
// ticked. Each keeps a D154 draft.
let folderRename = null;
let folderOne = null;
const folderDraftName = (rename) => (rename === null ? "folder.move" : `folder.rename.${rename}`);

// folderDestination is where the dialog moves credentials: "f:" and a
// folder's name, "new" for the name typed (a rename's too), "none" for no
// folder, or "" while the person has picked none.
const folderDestination = () => (folderRename !== null ? "new" : $("folder-form").querySelector("input[name=destination]:checked")?.value || "");

function saveFolderDraft() {
  const form = $("folder-form");
  writeDraft(folderDraftName(folderRename), {
    one: folderOne,
    destination: folderDestination(),
    folder: form.folder.value,
    credentials: folderOne ? [folderOne] : [...form.querySelectorAll("input[name=credential]:checked")].map((i) => i.value),
  });
}

// renderFolderChoices lists the destinations as radios: each folder, then No
// folder and New folder, with the name field under it. here is the folder of
// the one credential moved, "" for none, whose choice is disabled; null while
// moving those ticked. The choice made stays.
const HERE_NOW = "Where it is now";
function renderFolderChoices(here) {
  const was = folderDestination();
  const now = here === null ? null : here ? `f:${here}` : "none";
  const names = folderNames();
  const choice = (value, title, meta) => h("label", { class: "check choice" },
    h("input", { type: "radio", name: "destination", value, checked: value === was && value !== now, disabled: value === now }),
    h("span", { class: "choice-text" }, h("span", { class: "choice-title" }, title), meta ? h("span", { class: "meta" }, meta) : null));
  const box = $("folder-choices");
  fill(box,
    names.map((name) => choice(`f:${name}`, name, `f:${name}` === now ? HERE_NOW : null)),
    choice("none", "No folder", now === "none" ? HERE_NOW : null),
    choice("new", "New folder"));
  box.dataset.choicesKey = JSON.stringify([now, names]);
}

function fillFolderCredentials(picked) {
  const box = $("folder-credentials");
  fill(box, ...credentialChecks("folder", credentials, picked, undefined, { every: true }));
  syncFolders(box);
  box.dataset.credsKey = credentialPickerSnapshot(credentials);
}

// syncOpenFolderPickers updates any open folder/credential picker in place
// when credentials or folders change, preserving user selections and focus.
function syncOpenFolderPickers() {
  const credsKey = credentialPickerSnapshot(credentials);
  if ($("folder-dialog").open) {
    const form = $("folder-form");
    if (folderRename === null) {
      const here = folderOne ? (credentials.find((c) => c.id === folderOne) || { folder: "" }).folder || "" : null;
      const now = here === null ? null : here ? `f:${here}` : "none";
      const choicesBox = $("folder-choices");
      const choicesKey = JSON.stringify([now, folderNames()]);
      if (choicesBox.dataset.choicesKey !== choicesKey) {
        const focusedVal = choicesBox.contains(document.activeElement) && document.activeElement instanceof HTMLInputElement ? document.activeElement.value : null;
        renderFolderChoices(here);
        if (focusedVal !== null) {
          const next = [...choicesBox.querySelectorAll("input[name=destination]")].find((r) => r.value === focusedVal && !r.disabled);
          next?.focus({ preventScroll: true });
        }
      }
      const credsBox = $("folder-credentials");
      if (credsBox.dataset.credsKey !== credsKey) {
        const picked = new Set([...form.querySelectorAll("input[name=credential]:checked")].map((i) => i.value));
        const focusedVal = credsBox.contains(document.activeElement) && document.activeElement instanceof HTMLInputElement ? document.activeElement.value : null;
        fillFolderCredentials(picked);
        if (focusedVal !== null) {
          const next = [...credsBox.querySelectorAll("input[name=credential]")].find((b) => b.value === focusedVal && !b.disabled);
          next?.focus({ preventScroll: true });
        }
      }
    }
    syncFolderDestination();
  }
  const keyFolder = ak && ak.state === "ready" ? $("key-folder") : null;
  if (keyFolder) {
    const cur = keyFolder.value;
    const names = [...new Set([...folderNames(), ...(cur ? [cur] : [])])];
    const want = ["", ...names];
    const have = [...keyFolder.options].map((o) => o.value);
    if (want.length !== have.length || want.some((val, i) => val !== have[i])) {
      fill(keyFolder, h("option", { value: "" }, "None"), names.map((f) => h("option", { value: f, selected: f === cur }, f)));
      keyFolder.value = cur;
    }
  }
  if ($("edit-token-dialog").open && editToken) {
    const box = $("edit-token-credentials");
    if (box.dataset.credsKey !== credsKey) {
      const picked = new Set(editPicked());
      const focusedVal = box.contains(document.activeElement) && document.activeElement instanceof HTMLInputElement ? document.activeElement.value : null;
      fillEditTokenCredentials(editToken, picked);
      if (focusedVal !== null) {
        const next = [...box.querySelectorAll("input[name=credential]")].find((b) => b.value === focusedVal && !b.disabled);
        next?.focus({ preventScroll: true });
      }
    }
  }
}

// syncFolderDestination shows the name field for a new folder or a rename,
// holds the submit button until the dialog names where the credentials go
// and at least one goes, and names on it what moves where.
function syncFolderDestination() {
  const form = $("folder-form");
  const dest = folderDestination();
  const name = dest === "none" ? "No folder" : dest === "new" ? form.folder.value.trim() : dest.slice(2);
  const n = folderOne ? 1 : form.querySelectorAll("input[name=credential]:checked").length;
  // A move of the ticked credentials with none ticked moves nothing.
  const ready = Boolean(name) && (folderRename !== null || n > 0);
  const submit = $("folder-submit");
  $("folder-name-field").hidden = dest !== "new";
  submit.disabled = !status || status.vault !== "unlocked" || !ready;
  submit.textContent = folderRename !== null ? "Rename" : !ready ? "Move" : folderOne ? `Move to ${name}` : `Move ${count(n, "credential")} to ${name}`;
}

function fillFolderDialog(rename, one = null) {
  const form = $("folder-form");
  form.reset();
  folderRename = rename;
  folderOne = one;
  const saved = readDraft(folderDraftName(rename));
  // A credential's folder icon restores only a draft of that credential's move.
  const draft = saved && (rename !== null || (typeof saved.fields.one === "string" ? saved.fields.one : null) === one) ? saved : null;
  const picked = new Set(one ? [one] : draft && Array.isArray(draft.fields.credentials) ? draft.fields.credentials : []);
  $("folder-dialog-title").textContent = rename !== null ? `Rename the folder ${rename}` : one ? `Move ${one} to a folder` : "Move credentials to a folder";
  $("folder-field-label").textContent = rename === null ? "New folder's name" : "New name";
  $("folder-destination").hidden = rename !== null;
  // The name field sits under New folder, or alone for a rename.
  if (rename === null) $("folder-destination").append($("folder-name-field"));
  else $("folder-destination").after($("folder-name-field"));
  $("folder-more").hidden = rename !== null || one === null;
  $("folder-pick").hidden = rename !== null || one !== null;
  fill($("folder-choices"));
  delete $("folder-choices").dataset.choicesKey;
  if (rename === null) {
    renderFolderChoices(one ? (credentials.find((c) => c.id === one) || { folder: "" }).folder || "" : null);
    const dest = draft ? str(draft.fields.destination) : "";
    const radio = [...form.querySelectorAll("input[name=destination]")].find((r) => r.value === dest && !r.disabled);
    if (radio) radio.checked = true;
  }
  fillFolderCredentials(picked);
  form.folder.value = draft ? str(draft.fields.folder) : rename || "";
  markField(form.folder, "folder-field-error", "");
  $("folder-pick-error").textContent = "";
  syncFolderDestination();
  showDraftNote("folder-draft-note", draft, null, () => {
    clearDraft(folderDraftName(rename));
    renderDrafts();
    fillFolderDialog(rename, one);
  });
}

// openFolderDialog opens the folder dialog to rename the folder rename, to
// move the one credential one, or, for neither, to move those ticked.
function openFolderDialog(rename = null, one = null) {
  fillFolderDialog(rename, one);
  showDialog($("folder-dialog"));
  const form = $("folder-form");
  focusOnFine(rename !== null ? form.folder : form.querySelector("input[name=destination]:checked") || form.querySelector("input[name=destination]:not(:disabled)"));
}

// pickMoreFolderCredentials turns the move of one credential into a move of
// those ticked, with it ticked: the list shows only on the person's tap.
function pickMoreFolderCredentials() {
  folderOne = null;
  $("folder-dialog-title").textContent = "Move credentials to a folder";
  $("folder-more").hidden = true;
  $("folder-pick").hidden = false;
  renderFolderChoices(null);
  syncFolderDestination();
  saveFolderDraft();
  $("folder-credentials").querySelector("input")?.focus({ preventScroll: true });
}

// windowChips shows a window select's choices as chips; the select stays the
// form's control, hidden, and a chip sets it. sync redraws the chips when the
// select's choices or value change, always retaining the cap option (V7).
const CHIP_CHOICES = new Set(["3600", "14400", "86400", "604800", "custom"]);
function windowChips(select) {
  const label = select.parentElement.querySelector(`label[for="${select.id}"]`);
  label.id = `${select.id}-label`;
  label.removeAttribute("for");
  const described = select.getAttribute("aria-describedby");
  const group = h("div", {
    class: "chips",
    role: "radiogroup",
    "aria-labelledby": label.id,
    ...(described ? { "aria-describedby": described } : {}),
  });
  select.classList.add("chip-source", "sr-only");
  select.setAttribute("aria-hidden", "true");
  select.tabIndex = -1;
  const sync = () => {
    const all = [...select.options];
    const cap = all.filter((o) => o.value !== "custom").at(-1);
    const opts = all.filter((o) => CHIP_CHOICES.has(o.value) || o.value === select.value || (cap && o === cap));
    if (group.children.length !== opts.length || opts.some((o, i) => group.children[i].dataset.value !== o.value)) {
      fill(group, ...opts.map((o) => h("label", { class: "chip", "data-value": o.value },
        h("input", { type: "radio", name: `${select.id}-chip`, value: o.value, onchange: () => {
          select.value = o.value;
          select.dispatchEvent(new Event("change", { bubbles: true }));
        } }),
        h("span", null, o.textContent))));
    }
    for (const r of group.querySelectorAll("input")) r.checked = r.value === select.value;
  };
  select.addEventListener("change", sync);
  sync();
  return { group, sync };
}

// rowMenu is a row's pencil: a menu of its edits. One menu is open at a
// time; a tap outside it or Escape closes it. Items take [text, act, opts?].
let rowMenuSeq = 0;
function rowMenu(name, items) {
  const listId = `row-menu-list-${++rowMenuSeq}`;
  const list = h("div", { id: listId, class: "row-menu-list", role: "group", "aria-label": name }, items.map(([text, act, opts = {}]) => h("button", {
    type: "button",
    class: opts.danger ? "danger-item" : null,
    disabled: Boolean(opts.disabled),
    onclick: () => {
      menu.open = false;
      // The view the item opens returns focus to the pencil when it closes.
      menu.querySelector("summary").focus();
      act();
    },
  }, text)));
  const summary = h("summary", { class: "icon-button", "aria-label": name, "data-tip": "Edit", "aria-controls": listId, "aria-expanded": "false" }, icon("icon-pencil"));
  const menu = h("details", { class: "row-menu" }, summary);
  // Open, a transparent backdrop over the page and under the list takes a
  // tap outside the menu, which only closes it: the pointer down closes the
  // menu, and the click of its release goes nowhere (swallowClick). Every way
  // of closing the menu drops the open attribute at once, and the observer
  // removes the backdrop before the next event; the toggle event comes a
  // task later. The backdrop is absolute and spans the document, sized again
  // whenever the document or the window changes size; fixed, it would cover
  // the same, but axe would not count it as covering the cards' icons, since
  // axe compares a fixed element only with other fixed ones.
  const backdrop = h("div", { class: "row-menu-backdrop", "aria-hidden": "true" });
  const coverPage = () => {
    const mr = menu.getBoundingClientRect();
    const doc = document.documentElement;
    const width = Math.min(doc.clientWidth, doc.getBoundingClientRect().width);
    Object.assign(backdrop.style, { left: `${-mr.left - scrollX}px`, top: `${-mr.top - scrollY}px`, width: `${width}px`, height: `${Math.max(doc.offsetHeight, innerHeight)}px` });
  };
  const pageResize = new ResizeObserver(coverPage);
  new MutationObserver(() => {
    if (menu.open) return;
    backdrop.remove();
    pageResize.disconnect();
    removeEventListener("resize", coverPage);
  }).observe(menu, { attributes: true, attributeFilter: ["open"] });
  backdrop.addEventListener("pointerdown", (ev) => {
    ev.preventDefault();
    swallowClick = true;
    menu.open = false;
    summary.focus({ preventScroll: true });
  });
  // Open, the list anchors as a compact popover on the pencil button,
  // flipping upward or left if needed to stay within the viewport (C531).
  menu.addEventListener("toggle", () => {
    summary.setAttribute("aria-expanded", menu.open ? "true" : "false");
    if (!menu.open) {
      list.classList.remove("flip-up", "align-left");
      return list.remove();
    }
    for (const other of document.querySelectorAll("details.row-menu[open]")) if (other !== menu) other.open = false;
    menu.append(backdrop, list);
    coverPage();
    pageResize.observe(document.documentElement);
    addEventListener("resize", coverPage);
    const r = list.getBoundingClientRect();
    const mr = menu.getBoundingClientRect();
    if (r.bottom > window.innerHeight - 76 && mr.top > window.innerHeight - mr.bottom) list.classList.add("flip-up");
    if (r.left < 8) list.classList.add("align-left");
    list.querySelector("button:not(:disabled)")?.focus({ preventScroll: true });
  });
  menu.addEventListener("focusout", (ev) => {
    if (menu.open && ev.relatedTarget instanceof Node && !menu.contains(ev.relatedTarget)) menu.open = false;
  });
  return menu;
}
// swallowClick is set by a row menu's backdrop on a pointer down, so the
// click of that pointer's release does nothing; the next pointer down or key
// clears it, so a drag that ends in no click leaves nothing behind.
let swallowClick = false;
document.addEventListener("pointerdown", () => { swallowClick = false; }, { capture: true });
document.addEventListener("keydown", () => { swallowClick = false; }, { capture: true });
document.addEventListener("click", (ev) => {
  if (!swallowClick || !ev.isTrusted) return;
  swallowClick = false;
  ev.preventDefault();
  ev.stopPropagation();
}, { capture: true });
document.addEventListener("click", (ev) => {
  if (ev.target instanceof Element && ev.target.closest(".row-menu-list")) return;
  for (const menu of document.querySelectorAll("details.row-menu[open]")) if (!menu.contains(ev.target)) menu.open = false;
});
document.addEventListener("keydown", (ev) => {
  if (ev.key !== "Escape") return;
  for (const menu of document.querySelectorAll("details.row-menu[open]")) {
    menu.open = false;
    menu.querySelector("summary").focus();
  }
});

// setFolder signs credential.set_folder: the one credential, the ticked
// ones, or every one in the folder renamed, into the destination the dialog
// names. A folder adds no authority (C95), so the tap needs no second
// confirmation; it states the destination first and names each credential
// that leaves another folder (describeAction).
async function setFolder() {
  const form = $("folder-form");
  const rename = folderRename;
  const dest = folderDestination();
  if (!dest) throw new PageError("bad_request", "pick where to move them");
  const folder = dest === "none" ? "" : dest === "new" ? form.folder.value.trim() : dest.slice(2);
  if (dest === "new") {
    const problem = folder ? textProblem("folder name", folder, 64) : "name the folder";
    markField(form.folder, "folder-field-error", problem, true);
    if (problem) throw new PageError("bad_request", problem);
  }
  $("folder-pick-error").textContent = "";
  const ids = (rename !== null ? credentials.filter((c) => c.folder === rename).map((c) => c.id)
    : folderOne ? [folderOne]
    : [...form.querySelectorAll("input[name=credential]:checked")].map((i) => i.value)).sort();
  if (!ids.length) {
    const msg = rename === null ? "tick at least one credential" : `no stored credential is in ${rename}`;
    $("folder-pick-error").textContent = sentence(msg);
    if (rename === null) {
      $("folder-pick").scrollIntoView({ block: "center", behavior: "smooth" });
      $("folder-credentials").querySelector("input")?.focus({ preventScroll: true });
    }
    throw new PageError("bad_request", msg);
  }
  const folderOf = (id) => (credentials.find((c) => c.id === id) || { folder: "" }).folder;
  if (ids.every((id) => folderOf(id) === folder)) throw new PageError("no_change", folder ? `every one is in ${folder} already` : "none of them is in a folder");
  const exists = folderNames().includes(folder);
  await signed({ kind: "credential.set_folder", ids, folder }, {
    title: !folder ? "Move to No folder" : rename !== null && !exists ? `Rename the folder ${rename} to ${folder}` : exists ? `Move to the folder ${folder}` : `Move to a new folder, ${folder}`,
  });
  clearDraft(folderDraftName(rename));
  $("folder-dialog").close();
  if (rename !== null && !exists) notice(`The folder ${rename} is now ${folder}.`);
  else notice(folder ? `Moved ${ids.join(", ")} to the folder ${folder}.` : `Moved ${ids.join(", ")} out of every folder.`);
}

async function revokeToken(t) {
  const name = machineName(t);
  await signed({ kind: "token.revoke", id: t.id }, { title: `Revoke ${name}`, contextRows: [["Machine name", t.agent_id], ["Added", fmtTime(t.created_at)]] });
  notice(`${name} revoked.`);
}

// The taps of adding a passkey both kinds share, as each tap dialog names them.
const ADD_PASSKEY_TAPS = ["Create the new passkey", "Prove you hold the new passkey", "Approve adding the passkey"];

const ADD_PASSKEY_PROMPTS = {
  readVaultKey: "Use a passkey that already unlocks the vault. After this tap, 2–3 with the new passkey and 1 with a passkey that unlocks.",
  createUnlocks: "Choose where to save the new passkey. After this tap, 1–2 with the new passkey and 1 with a passkey that unlocks.",
  createApprovesOnly: "Choose where to save the new passkey. After this tap, 1 with the new passkey and 1 with a passkey that unlocks.",
  readNewKey: "Use the new passkey. After this tap, 1 with the new passkey and 1 with a passkey that unlocks.",
  proveNewKey: "Use the new passkey. After this tap, 1 with a passkey that unlocks.",
  approveAdd: (names) => (names.length
    ? `Use a passkey that already unlocks the vault: ${names.join(", ")}. Last tap to submit.`
    : "Use a passkey that already unlocks the vault. Last tap to submit."),
};

// addPasskey adds a passkey of the kind the form picks (C2): one that unlocks
// in 4 taps (read the vault key, create, possession, approve; 5 when the
// authenticator gives PRF only on a second tap), one that approves only in 3
// (create, possession, approve). The approving tap is always by a passkey
// that unlocks.
async function addPasskey(ev) {
  const form = ev.target;
  const name = form.passkey_name.value.trim();
  markField(form.passkey_name, "passkey-name-error", name ? "" : "name this passkey", true);
  if (!name) throw new PageError("bad_request", "name this passkey");
  const unlocks = passkeyKind(form) === "unlocks";
  const exclude = passkeyIds();
  let action;
  let reg;
  let steps;
  if (unlocks) {
    const wks = await wrappedVaultKeys();
    steps = tapSteps([READ_KEY_TAP, ...ADD_PASSKEY_TAPS], { max: 5 });
    const vaultKey = await readVaultKey(
      wks,
      steps.next(),
      "so this device can wrap it for the new passkey.",
      "Next you create the new passkey.",
      ADD_PASSKEY_PROMPTS.readVaultKey,
    );
    try {
      const prfSalt = v.randomBytes(v.PRF_SALT_SIZE);
      const created = await newPasskeyKEK(name, prfSalt, exclude, steps, {
        createPrompt: ADD_PASSKEY_PROMPTS.createUnlocks,
        readPrompt: ADD_PASSKEY_PROMPTS.readNewKey,
      });
      reg = created.reg;
      try {
        action = {
          kind: "passkey.add",
          credential_id: reg.credential_id,
          name,
          public_key: reg.public_key,
          alg: reg.alg,
          prf_salt: v.b64u(prfSalt),
          wrapped_vault_key: v.b64u(await v.wrapVaultKey(created.kek, vaultKey)),
        };
      } finally {
        created.kek.fill(0);
      }
    } finally {
      vaultKey.fill(0);
    }
  } else {
    steps = tapSteps(ADD_PASSKEY_TAPS);
    reg = registrationJSON(await createTap(name, null, exclude, steps.next(), ADD_PASSKEY_PROMPTS.createApprovesOnly));
    // No prf_salt and no wrapped_vault_key: the passkey approves only.
    action = { kind: "passkey.add", credential_id: reg.credential_id, name, public_key: reg.public_key, alg: reg.alg };
  }
  const described = await describeAction(action);
  const { title, rows } = described;
  const intro = unlocks ? described.intro : APPROVES_ONLY_INTROS["passkey.add"];
  const kindRow = [["Kind", unlocks ? "unlocks" : "approves only"]];
  const ch = await challengeFor(action);
  const possession = await tap(
    { title, intro, rows: [...kindRow, ...rows], step: steps.next(), prompt: ADD_PASSKEY_PROMPTS.proveNewKey, describeApprove: true },
    () => getAssertion(ch.challenge, [reg.credential_id]),
  );
  const assertion = await tap(
    {
      title,
      intro,
      rows: [...kindRow, ...rows],
      step: steps.next(),
      prompt: ADD_PASSKEY_PROMPTS.approveAdd(unlocksPasskeys().map((p) => p.name)),
      describeApprove: true,
    },
    () => byUnlocks("add or remove a passkey", () => getAssertion(ch.challenge, unlocksIds())),
  );
  const res = await api("POST", "/v1/actions", {
    action,
    nonce: ch.nonce,
    assertion: assertionJSON(assertion),
    registration: reg,
    possession: assertionJSON(possession),
  });
  clearDraft("passkey");
  $("passkey-dialog").close();
  if (res && res.pending) return pendingNotice(`add passkey ${name}`, res.pending);
  notice(`Passkey ${name} added; it ${unlocks ? "unlocks" : "approves only"}.`);
}

// ---- passkey offers (docs/design/ui-merge.md §8) ----

// offers are the possessed passkey offers GET /v1/passkey-offers lists, each
// with the code this page derives from its id and public key.
let offers = [];
// dismissedOffers are offer ids the person dismissed on this page. The proxy
// process keeps an offer open until it is added, expires or the vault locks.
const dismissedOffers = new Set();

async function loadOffers() {
  if (!hasReadStatus(status) || status.setup_needed) {
    offers = [];
  } else {
    const list = (await readCurrent(() => api("GET", "/v1/passkey-offers"))).offers;
    offers = await Promise.all(list.map(async (o) => ({
      ...o,
      code: v.offerCode(await v.offerChallenge(v.fromB64u(o.offer_id), v.fromB64u(o.public_key), o.unwrap_key ? v.fromB64u(o.unwrap_key) : undefined)),
    })));
  }
  renderOffers();
}

function renderOffers() {
  $("offers-on").hidden = !status || status.setup_needed || !status.passkey_offers;
  const shown = offers.filter((o) => !dismissedOffers.has(o.offer_id));
  $("passkey-offers").hidden = !shown.length;
  const unlocked = Boolean(status) && status.vault === "unlocked";
  fill($("passkey-offer-list"), ...shown.map((o) => h("li", null,
    h("div", { class: "item-main" },
      h("p", { class: "item-title" }, h("span", { class: "offer-code" }, h("span", { class: "mono", translate: "no" }, o.code)), " ", h("span", { class: "badge outline" }, o.unwrap_key ? "unlocks" : "approves only")),
      h("p", null, `Add it only if ${o.unwrap_key ? "the scro app shows" : "the offering machine printed"} this code: anyone who reaches this page can offer a passkey.`),
      uncheckedText(rm.reveal(o.name), "Unverified name", OFFER_NAME_EXPLANATION),
      h("p", { class: "meta" }, `${ALG_NAMES[String(o.alg)] || o.alg} · open until about ${fmtTime(o.expires_at)}`),
      h("p", { class: "meta mono", translate: "no" }, `id ${o.credential_id.slice(0, 16)}…`)),
    h("div", { class: "item-actions" },
      h("button", { type: "button", class: "small", disabled: !unlocked, onclick: run(() => addOffer(o)) }, o.unwrap_key ? "Add with two taps" : "Add with one tap"),
      h("button", { type: "button", class: "secondary small", onclick: () => dismissOffer(o) }, "Dismiss")),
  )));
}

// addOffer adds an offered passkey with one tap of a passkey that unlocks: a
// passkey.add that names the offer, whose possession the proxy process holds.
async function addOffer(o) {
  if (o.unwrap_key) return addAppOffer(o);
  const action = { kind: "passkey.add", credential_id: o.credential_id, name: o.name, public_key: o.public_key, alg: o.alg, offer: o.offer_id };
  const res = await signed(action, {
    contextRows: [["Code", h("span", { class: "offer-code mono", translate: "no" }, o.code)], ["Kind", "approves only"]],
    intro: OFFER_INTRO,
    needsUnlocks: "add or remove a passkey",
  });
  if (res && res.pending) return pendingNotice(`add the passkey offered with code ${o.code}`, res.pending);
  notice(`Passkey ${o.name} added from the offer; it approves only.`);
}

const APP_OFFER_INTRO = "Approve only if the scro app shows the code below. Adds the offered passkey as a key that unlocks: the app approves with Face ID and opens the vault with the vault key sealed to it on this device.";

// addAppOffer adds the scro app's offered passkey as one that unlocks
// (docs/design/native-app.md §3.5), in two taps of a passkey that unlocks:
// read the vault key and seal it to the app's unwrap key, then approve the
// passkey.add that names the offer.
async function addAppOffer(o) {
  const wks = await wrappedVaultKeys();
  const steps = tapSteps([READ_KEY_TAP, "Approve adding the offered passkey"]);
  const vaultKey = await readVaultKey(wks, steps.next(), "so this device can seal it to the offer's unwrap key.", "Next you approve adding the offered passkey.");
  let sealed;
  try {
    sealed = await v.sealAppVaultKey(v.fromB64u(o.unwrap_key), o.credential_id, vaultKey);
  } finally {
    vaultKey.fill(0);
  }
  const action = {
    kind: "passkey.add",
    credential_id: o.credential_id,
    name: o.name,
    public_key: o.public_key,
    alg: o.alg,
    offer: o.offer_id,
    unwrap_key: o.unwrap_key,
    wrapped_vault_key: v.b64u(sealed),
  };
  const res = await signed(action, {
    step: steps.next(),
    contextRows: [["Code", h("span", { class: "offer-code mono", translate: "no" }, o.code)], ["Kind", "unlocks"]],
    intro: APP_OFFER_INTRO,
    needsUnlocks: "add or remove a passkey",
  });
  if (res && res.pending) return pendingNotice(`add the passkey offered with code ${o.code}`, res.pending);
  notice(`Passkey ${o.name} added from the offer; it unlocks.`);
}

// openAppDialog shows the scro app's pairing link, scro://pair with this
// vault's origin, as a link and as a QR code. It carries no secret.
function openAppDialog() {
  const link = `scro://pair?vault=${location.origin}`;
  const m = qrMatrix(link);
  $("app-pair-link").setAttribute("href", link);
  $("app-pair-url").textContent = link;
  $("app-pair-qr").setAttribute("viewBox", `0 0 ${m.length + 8} ${m.length + 8}`);
  $("app-pair-qr-path").setAttribute("d", qrPath(m));
  showDialog($("app-dialog"));
}

function dismissOffer(o) {
  dismissedOffers.add(o.offer_id);
  renderOffers();
  notice(`Offer ${o.code} dismissed on this page. The proxy process keeps it open until about ${fmtTime(o.expires_at)}, or until you lock the vault.`);
}

// ---- machine offers: 1-tap hardware-bound machine enrollment ----
let machineOffers = [];
let activeMachineOffer = null;

async function loadMachineOffers() {
  if (!hasReadStatus(status) || status.setup_needed) {
    machineOffers = [];
  } else {
    const read = await readCurrent(() => readList("/v1/machine-offers"));
    const list = read ? (read.offers || []) : [];
    machineOffers = await Promise.all(list.map(async (o) => ({
      ...o,
      code: await v.machineOfferCode(v.fromB64u(o.offer_id), v.fromB64u(o.public_key), v.fromB64u(o.secret_sha256), o.replace_token_id || ""),
    })));
  }
  renderMachineOffers();
}

function renderMachineOffers() {
  const sec = $("machine-offers");
  if (!sec) return;
  sec.hidden = !machineOffers.length;
  const unlocked = Boolean(status) && status.vault === "unlocked";
  fill($("machine-offer-list"), ...machineOffers.map((o) => h("li", { class: "machine-offer-card" },
    h("div", { class: "item-main" },
      h("p", { class: "item-title" },
        h("span", { class: "offer-code mono", translate: "no" }, o.code), " ",
        h("span", { class: "badge outline" }, v.keyTierLabel(o.key_tier) || o.key_tier)),
      uncheckedText(rm.reveal(o.agent_id), "Unverified proposed name", OFFER_NAME_EXPLANATION),
      h("p", { class: "hint" }, `Enroll only if your terminal shows code ${o.code}. Expires ${fmtTime(o.expires_at)}.`)),
    h("div", { class: "item-actions" },
      h("button", { type: "button", class: "small", disabled: !unlocked, onclick: run(() => openMachineOffer(o), { refreshAfter: false }) }, "Enroll"),
      h("button", { type: "button", class: "secondary small", onclick: run(() => dismissMachineOffer(o)) }, "Dismiss")))));
}

// REPLACED_GONE says how to go on when the token an offer replaces is no longer stored.
const REPLACED_GONE = "It was revoked or replaced. Stop setup on the machine, then run it again without --replace.";

// replacementNodes fills the mint form from the token offer replaces, and says
// what the new token keeps before the person enrolls it. A replacement keeps
// the old token's machine name: the proxy process refuses any other.
function replacementNodes(offer) {
  const old = offer.replaced;
  if (!old) return [h("p", { class: "danger-text", role: "alert" }, h("strong", null, "Token ", mono(offer.replace_token_id), " is gone. "), REPLACED_GONE)];
  const { kept, gone } = fillFromToken(old);
  return [
    h("p", null, "Replaces token ", mono(old.id), ` for ${old.agent_id}. As prefilled, the new token `,
      ...(kept.length ? [`keeps ${count(kept.length, "credential")}: `, mono(kept.join(", "))] : ["has no credentials"]), ".",
      ...(gone.length ? [" No longer stored, so left out: ", mono(gone.join(", ")), "."] : []),
      " It works from any address with the machine's key."),
    offer.agent_id === old.agent_id.toLowerCase() ? null
      : h("p", null, "The machine proposes the name ", mono(offer.agent_id), ". A replacement keeps the old name."),
  ];
}

// openMachineOffer reads the lists again before it fills the form from the
// token an offer replaces: the page may have read them before that token
// changed. mintToken refuses the offer when the form was not filled from it.
async function openMachineOffer(waiting) {
  let offer = waiting;
  if (waiting.replace_token_id) {
    const lists = await Promise.all([readList("/v1/tokens"), readList("/v1/credentials")]);
    if (lists.includes(null)) return;
    renderTokens(lists[0].tokens);
    renderCredentials(lists[1].credentials);
    offer = { ...waiting, replaced: tokens.find((t) => t.id === waiting.replace_token_id) };
  }
  activeMachineOffer = offer;
  againToken = null;
  fillTokenDialog(null);
  const f = $("token-form");
  f.agent.value = offer.agent_id;
  checkAgentId();
  $("token-forwarder-hint").hidden = true;
  $("token-where").hidden = true;
  const note = $("token-offer-note");
  fill(note,
    h("p", null, h("strong", null, "Code "), h("span", { class: "mono offer-code", translate: "no" }, offer.code), " · Key custody (reported): ", h("span", { class: "badge outline" }, v.keyTierLabel(offer.key_tier) || offer.key_tier)),
    h("p", null, `Confirm this 8-digit code matches your terminal${offer.replaced ? "" : " and verify the proposed machine name below"} before tapping. No secret leaves the machine.`),
    ...(offer.replace_token_id ? replacementNodes(offer) : []));
  note.hidden = false;
  f.querySelector("button[type=submit]").textContent = offer.replace_token_id ? "Enroll and replace old token" : "Enroll machine";
  showDialog($("token-dialog"));
  focusOnFine(f.agent);
}

async function openPGTargetOffer(offerId) {
  const offer = await api("GET", `/v1/pg-target-offers/${encodeURIComponent(offerId)}`);
  const t = offer.target;
  const old = $("pg-target-dialog");
  if (old) old.remove();
  const fact = (label, value, isMono = false, isHash = false) => h("div", { class: "fact" },
    h("dt", null, label),
    h("dd", isMono ? { class: isHash ? "mono hash" : "mono", translate: "no" } : null, rm.reveal(String(value ?? ""))));
  const privateWarn = t.endpoint && t.endpoint.allow_private_endpoint === true
    ? h("div", { class: "tier1-alert", role: "alert", id: "pg-target-private-warn" },
      h("span", { class: "tier1-alert-icon", "aria-hidden": "true" }, "⚠"),
      h("span", null, h("strong", null, "Private endpoint enabled: "),
        "This target permits connecting to private or tailnet addresses. Loopback, link-local metadata, multicast, and scro subnets remain blocked."))
    : null;
  const opItems = (t.operations || []).map((op) => {
    const digest = (offer.op_digests && offer.op_digests[op.operation_id]) || "";
    return h("details", { class: "lead-more-fields pg-op-details" },
      h("summary", null,
        h("span", { class: "lead-row-title" }, rm.reveal(op.operation_id)),
        h("span", { class: "lead-row-count" }, `${rm.reveal(op.kind)} · ${rm.reveal(op.mcp_tool_name)}`)),
      h("div", { class: "lead-row-body" },
        h("dl", { class: "facts-dl" },
          fact("SQL revision", op.sql_revision, true),
          fact("Operation digest", digest, true, true),
          fact("SQL template", op.sql_template, true),
          fact("Object kind", op.target_object && op.target_object.kind),
          fact("Object", op.target_object ? `${op.target_object.schema}.${op.target_object.name}` : "", true),
          fact("Expected owner", op.target_object && op.target_object.expected_owner, true),
          fact("Object SHA-256", op.target_object && op.target_object.expected_object_sha256, true, true),
          fact("Limits", op.limits ? `rows <= ${op.limits.max_rows}, bytes <= ${op.limits.max_bytes}, timeout ${op.limits.timeout_ms} ms` : ""))));
  });
  const tenantRows = Object.entries(t.tenant_by_agent || {}).map(([agent, entry]) =>
    fact(`Tenant (${agent})`, `${entry.display_name} (${entry.tenant_id})`));
  const dlg = h("dialog", { id: "pg-target-dialog", class: "form-dialog", "data-presentation": "view", "aria-labelledby": "pg-target-title" },
    h("header", { class: "dialog-head" },
      h("h2", { id: "pg-target-title" }, "Enroll PostgreSQL target")),
    newDialogErrorBox(),
    h("div", { class: "dialog-body" },
      h("p", { class: "meta" }, "Code ", h("strong", { class: "offer-code mono", translate: "no" }, rm.reveal(offer.code)),
        ` · expires ${fmtTime(offer.expires_at)}`),
      privateWarn,
      h("section", { class: "card", "aria-label": "Target details" },
        h("dl", { class: "facts-dl" },
          fact("Target ID", t.target_id, true),
          fact("Target revision", t.target_revision, true),
          fact("Environment", t.environment),
          fact("Endpoint", t.endpoint ? `${t.endpoint.host}:${t.endpoint.port}/${t.endpoint.database}` : "", true),
          fact("TLS mode", t.tls && t.tls.mode, true),
          fact("TLS server name", t.tls && t.tls.server_name, true),
          fact("TLS CA SHA-256", t.tls && t.tls.ca_sha256, true, true),
          fact("Auth", t.auth ? `${t.auth.method} (channel_binding=${t.auth.channel_binding})` : "", true),
          fact("Read principal", t.principals ? `${t.principals.read_credential_id} (${t.principals.read_db_user})` : "", true),
          fact("Exec principal", t.principals ? `${t.principals.exec_credential_id} (${t.principals.exec_db_user})` : "", true),
          fact("Contract digest", offer.contract_sha256, true, true),
          ...tenantRows)),
      h("div", { class: "stack" },
        h("h3", null, `Operations (${(t.operations || []).length})`),
        ...opItems)),
    h("footer", { class: "dialog-foot" },
      h("div", { class: "row" },
        h("button", { type: "button", class: "secondary", onclick: () => { dlg.close(); dlg.remove(); } }, "Cancel"),
        h("button", {
          type: "button",
          id: "pg-target-enroll-btn",
          onclick: run(async () => {
            await signed({ kind: "pg_target.put", offer_id: offer.offer_id, target: t }, { needsUnlocks: true });
            dlg.close();
            dlg.remove();
            notice(`Enrolled PostgreSQL target ${t.target_id}.`);
          }),
        }, "Enroll with passkey"))));
  document.body.appendChild(dlg);
  showDialog(dlg);
}

// ---- SSH keys and targets (docs/design/ssh-keys.md) ----

const SSH_APPROVERS = {
  ios_if_paired: "Phone passkey, once paired",
  ios_required: "Only a phone passkey",
  any_passkey: "Any passkey",
};

// sshTargets are the servers GET /v1/ssh-targets lists.
let sshTargets = [];

// sshKeyFacts are the details of an SSH key's public half: the fingerprint is
// computed here, from the key the tap signs.
async function sshKeyFacts(ssh) {
  const [type, blob] = ssh.public_key.split(" ");
  const bytes = Uint8Array.from(atob(blob), (ch) => ch.charCodeAt(0));
  const digest = btoa(String.fromCharCode(...await v.sha256(bytes))).replace(/=+$/, "");
  return [
    ["Type", mono(rm.reveal(type))],
    ["Fingerprint", h("code", { class: "hash" }, `SHA256:${digest}`)],
    ssh.deprecated_after ? ["Replace it by", ssh.deprecated_after] : null,
    ssh.allow_legacy_unbound ? ["Older servers", h("span", { class: "warn-text" }, `signs logins that name no host key, shown as ${rm.reveal(ssh.pinned_target_id)}`)] : null,
  ].filter(Boolean);
}

function sshHostPort(host, port) {
  return host.includes(":") && !host.startsWith("[") ? `[${host}]:${port}` : `${host}:${port}`;
}

function sshTargetFacts(t) {
  return [
    ["Id", mono(rm.reveal(t.id))],
    t.label !== t.id ? ["Label", rm.reveal(t.label)] : null,
    ["Environment", t.env],
    ["Address", t.dial_host ? mono(rm.reveal(sshHostPort(t.dial_host, t.port))) : `any, port ${t.port}`],
    ["Host keys", list(t.host_keys.map((k) => h("span", null, mono(k.algorithm), " ", h("code", { class: "hash" }, k.fingerprint_sha256))))],
    ["Log in as", list(t.allowed_users.map((u) => mono(rm.reveal(u))))],
    ["SSH keys", (t.allowed_credential_ids || []).length ? list(t.allowed_credential_ids.map(mono)) : "any SSH key the machine may use"],
    ["Who approves", SSH_APPROVERS[t.approver_requirement]],
  ].filter(Boolean);
}

// sshTargetChanges lists what an offer changes of the stored target.
function sshTargetChanges(before, after) {
  const show = (val) => (val === undefined || val === "" || (Array.isArray(val) && !val.length) ? "none" : Array.isArray(val) ? val.map((x) => x.fingerprint_sha256 || x).join(", ") : String(val));
  return [["label", "Label"], ["env", "Environment"], ["dial_host", "Address"], ["port", "Port"], ["host_keys", "Host keys"], ["allowed_users", "Log in as"], ["allowed_credential_ids", "SSH keys"], ["approver_requirement", "Who approves"]]
    .filter(([key]) => show(before[key]) !== show(after[key]))
    .map(([key, label]) => [label, h("span", { class: "warn-text" }, rm.reveal(`${show(before[key])} → ${show(after[key])}`))]);
}

// sshReview shows one SSH offer a machine sent. Its button opens the tap.
// Dismiss ends the offer of the list path, which frees its slot and tells the
// machine; back leaves it waiting.
function sshReview({ title, offer, path, about, parts, button, approve }) {
  $("ssh-offer-dialog")?.remove();
  const close = () => { dlg.close(); dlg.remove(); };
  const dlg = h("dialog", { id: "ssh-offer-dialog", class: "form-dialog", "data-presentation": "view", "aria-labelledby": "ssh-offer-title" },
    h("header", { class: "dialog-head" }, h("h2", { id: "ssh-offer-title" }, title), about),
    newDialogErrorBox(),
    h("div", { class: "dialog-body" },
      h("p", { class: "meta" }, "From ", mono(offer.agent_id), " · code ", h("strong", { class: "offer-code mono", translate: "no" }, offer.code), ` · waits until ${clock(offer.expires_at)}`),
      ...parts),
    h("footer", { class: "dialog-foot" },
      h("div", { class: "row" },
        h("button", { type: "button", class: "secondary", id: "ssh-offer-dismiss", onclick: run(async () => {
          await api("DELETE", `${path}/${encodeURIComponent(offer.offer_id)}`);
          close();
          notice(`Dismissed ${offer.code}. Nothing was stored.`);
        }) }, "Dismiss"),
        h("button", { type: "button", id: "ssh-offer-approve", onclick: run(async () => { await approve(); close(); }) }, button))));
  document.body.appendChild(dlg);
  showDialog(dlg);
}

const sshCodeHint = () => aboutHint("About the code", h("p", null, "Go on only when the terminal that asked shows this code."));

// sshGive are the checkboxes that give the key to the machines the offer
// names, or to the machine that asked when it names none. It lists a named
// machine with no token, and with no token to change it says where to do it
// later.
function sshGive(offer) {
  const named = offer.for || [];
  const proposed = named.length ? proposedTokens(named) : setCredentialsOn() ? tokens.filter((t) => t.id === offer.token_id) : [];
  const missing = setCredentialsOn() ? named.filter((a) => !tokens.some((t) => t.agent_id === a)) : [];
  const boxes = proposed.map((t) => h("input", { type: "checkbox", value: t.id, checked: true }));
  return {
    node: [
      boxes.length
        ? h("fieldset", { id: "ssh-offer-give" }, h("legend", null, "Machines that may ask to use it"),
          h("div", { class: "checks" }, boxes.map((box) => h("label", { class: "check" }, box, h("span", null, tokenNodes(box.value))))))
        : h("p", { class: "hint" }, "Then give it to a machine with Machines that use it."),
      missing.length ? h("p", { class: "hint" }, `No machine is named ${andList(missing)}.`) : null,
    ],
    ids: () => {
      const ids = boxes.filter((box) => box.checked).map((box) => box.value).sort();
      return ids.length ? { tokens: ids } : {};
    },
  };
}

async function openSSHKeyOffer(offerId) {
  const offer = await api("GET", `/v1/ssh-key-offers/${encodeURIComponent(offerId)}`);
  if (offer.state !== "waiting") throw new PageError("not_found", `this SSH key was already ${offer.state}`);
  const { id, type, label } = offer.key;
  const give = sshGive(offer);
  sshReview({
    title: "Make an SSH key", offer, path: "/v1/ssh-key-offers", about: sshCodeHint(), button: "Make key",
    parts: [factList([["Id", mono(id)], ["Type", mono(type)], label ? ["Label", rm.reveal(label)] : null].filter(Boolean)), give.node],
    approve: async () => {
      await signed({ kind: "ssh_key.generate", id, type, offer_id: offer.offer_id, ...(label ? { label } : {}), ...give.ids() });
      notice(`Made the SSH key ${id}. Open it in the list to copy its public key.`);
      keepNotice();
    },
  });
}

async function openSSHImport(o) {
  const give = sshGive(o);
  const facts = await sshKeyFacts(o.ssh);
  sshReview({
    title: "Store an SSH key", offer: o, path: "/v1/credential-offers", about: sshCodeHint(), button: "Store key",
    parts: [factList([["Id", mono(o.ssh.credential_id)], ...facts, o.label ? ["Label", rm.reveal(o.label)] : null].filter(Boolean)), give.node],
    approve: async () => {
      const { public_key, allow_legacy_unbound, pinned_target_id } = o.ssh;
      await signed({
        kind: "credential.add", id: o.ssh.credential_id, sealed_sha256: o.sealed_sha256, offer: o.offer_id,
        allow: [], deny: [], inject: [], env: [], gate: "ssh", group: "",
        ssh: { public_key, ...(allow_legacy_unbound ? { allow_legacy_unbound, pinned_target_id } : {}) },
        ...(o.label ? { label: o.label } : {}), ...give.ids(),
      });
      notice(`Stored the SSH key ${o.ssh.credential_id}. Delete the key file on the machine.`);
      keepNotice();
    },
  });
}

async function openSSHTargetOffer(offerId) {
  const offer = await api("GET", `/v1/ssh-target-offers/${encodeURIComponent(offerId)}`);
  if (offer.state !== "waiting") throw new PageError("not_found", `this SSH target was already ${offer.state}`);
  const changes = offer.replaces ? sshTargetChanges(offer.replaces, offer.target) : [];
  sshReview({
    title: offer.replaces ? `Change SSH target ${offer.target.id}` : "Add an SSH target", offer, path: "/v1/ssh-target-offers", button: offer.replaces ? "Change target" : "Add target",
    about: aboutHint("About the host keys", h("p", null, "Compare each fingerprint with the one the server shows: run ssh-keygen -lf on its host key file, or read your provider's console. A server that holds this host key gets the login.")),
    parts: [changes.length ? h("section", { "aria-label": "Changes" }, h("h3", null, "Changes"), factList(changes)) : null, factList(sshTargetFacts(offer.target))].filter(Boolean),
    approve: async () => {
      await signed({ kind: "ssh_target.put", offer_id: offer.offer_id, target: offer.target }, { contextRows: changes });
      notice(`Saved the SSH target ${offer.target.id}.`);
      keepNotice();
    },
  });
}

function renderSSHTargets() {
  $("ssh-targets").hidden = !sshTargets.length;
  const locked = status.vault !== "unlocked";
  fill($("ssh-target-list"), ...sshTargets.map((t) => h("li", null,
    h("div", { class: "card-row-1" },
      h("button", { type: "button", class: "item-main row-open", onclick: () => openInfo(t.id, factList([...sshTargetFacts(t), ["Revision", String(t.revision)], ["Updated", fmtTime(t.updated_at)]])) },
        h("span", { class: "card-id" }, gateMarkFor("ssh"), h("span", { class: "item-title mono", translate: "no" }, t.id))),
      h("div", { class: "item-actions icon-actions" },
        iconButton("icon-trash", `Delete ${t.id}`, "Delete", run(async () => {
          await signed({ kind: "ssh_target.delete", id: t.id });
          notice(`Deleted the SSH target ${t.id}.`);
        }), { disabled: locked }))))));
}

async function dismissMachineOffer(o) {
  await api("DELETE", `/v1/machine-offers/${o.offer_id}`);
  machineOffers = machineOffers.filter((x) => x.offer_id !== o.offer_id);
  renderMachineOffers();
  notice(`Machine offer ${o.code} dismissed.`);
}

// ---- credential offers: store a key (docs/design/key-onboarding.md §5.3, §6.5) ----

// keyOffers are the credential offers GET /v1/credential-offers lists, each
// with the code this page derives from its id and sealed SHA-256.
let keyOffers = [];
// keyRequests are the open credential requests GET /v1/credential-requests
// lists, the ones no credential of the asking token answers yet.
let keyRequests = [];

// offerCodeOf derives an offer's code from what its tap signs: its id and its
// sealed SHA-256, or for a batch those of its values.
async function offerCodeOf(o) {
  const values = [];
  for (const e of o.batch || []) values[e.value] = e.sealed_sha256;
  return v.credentialOfferCode(v.fromB64u(o.offer_id), o.batch ? await v.batchSealedSha256(values) : o.sealed_sha256);
}

// offerNoun names what an offer holds: "OpenAI key", or a batch's "3 credentials".
const offerNoun = (o) => (o.batch || o.ssh ? o.title : `${o.title} key`);

// loadKeys reads the waiting offers. A proxy process with no agent host takes
// none, and a locked vault holds none.
async function loadKeys() {
  keyOffers = [];
  keyRequests = [];
  if (canRead !== false && status && !status.setup_needed && status.vault === "unlocked") {
    try {
      const offered = await readList("/v1/credential-offers");
      const asked = offered && await readList("/v1/credential-requests");
      if (asked) {
        keyOffers = await Promise.all(offered.offers.map(async (o) => ({ ...o, code: await offerCodeOf(o) })));
        keyRequests = asked.requests;
      }
    } catch (err) {
      if (!(err instanceof PageError) || err.code !== "keys_off") throw err;
    }
  }
  renderKeysWaiting();
}

// senderName is who sent an offer: its token's label and machine, else its machine.
const senderName = (o) => {
  const name = requesterName(o);
  return o.token_label ? `${o.token_label} (${name})` : name;
};
// clock is a time as the pages show it, "18:40", with the day when it is not
// today, "27 Nov, 18:40", in the person's locale, as the gate app's clockTime.
const clock = (t) => {
  const date = new Date(t);
  return date.toDateString() === new Date().toDateString()
    ? date.toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" })
    : date.toLocaleString(undefined, { day: "numeric", month: "short", hour: "numeric", minute: "2-digit" });
};

function changeCountWords(add, remove) {
  const parts = [];
  if (add) parts.push(`Add ${add}`);
  if (remove) parts.push(`remove ${remove}`);
  return parts.join(", ") || "No change";
}

function rulesRequestSummary(p) {
  if (!p) return "rules change";
  if (p.replace) {
    const parts = [];
    if ((p.allow || []).length) parts.push(`${p.allow.length} allow`);
    if ((p.ask || []).length) parts.push(`${p.ask.length} ask`);
    if ((p.deny || []).length) parts.push(`${p.deny.length} deny`);
    if ((p.added_hosts || []).length) parts.push(`+${p.added_hosts.length} host${p.added_hosts.length === 1 ? "" : "s"}`);
    return `replace (${parts.join(", ") || "rules"})`;
  }
  const parts = [];
  if ((p.added_hosts || []).length) parts.push(`+${p.added_hosts.length} host${p.added_hosts.length === 1 ? "" : "s"}`);
  if ((p.add_allow || []).length) parts.push(`+${p.add_allow.length} allow`);
  if ((p.add_ask || []).length) parts.push(`+${p.add_ask.length} ask`);
  if ((p.add_deny || []).length) parts.push(`+${p.add_deny.length} deny`);
  const removed = (p.remove_allow || []).length + (p.remove_ask || []).length + (p.remove_deny || []).length;
  if (removed) parts.push(`−${removed} rule${removed === 1 ? "" : "s"}`);
  return parts.join(", ") || "rules change";
}

// isChangeRequest reports whether r changes the asking token's credentials: it adds, releases or both.
const isChangeRequest = (r) => (r.credentials || []).length + (r.release || []).length > 0;

function renderKeysWaiting() {
  $("keys-waiting").hidden = !keyOffers.length && !keyRequests.length;
  renderTabBadges();
  fill($("keys-waiting-list"), keyOffers.map((o) => h("li", null,
    h("div", { class: "item-main" },
      h("p", { class: "item-title" }, o.replaces ? `Replace ${o.replaces} from ${senderName(o)}` : `${offerNoun(o)} from ${senderName(o)}`),
      h("p", { class: "meta" }, `${clock(o.sent_at)} · code `, h("span", { class: "mono", translate: "no" }, o.code), o.gate === LLM_GATE ? " · gate llm" : "", ` · waits until ${clock(o.expires_at)}`)),
    h("div", { class: "item-actions" },
      h("button", { type: "button", class: "small", onclick: () => openKey({ offerId: o.offer_id }) }, "Review")))),
  keyRequests.map((r) => r.delete_of ? h("li", null,
    h("div", { class: "item-main" },
      h("p", { class: "item-title" }, `${requesterName(r)} asks to delete ${r.delete_of}`),
      h("p", { class: "meta" }, `${clock(r.asked_at)} · open until ${clock(r.expires_at)}`)),
    h("div", { class: "item-actions" },
      h("button", { type: "button", class: "small", onclick: run(() => openDeleteRequest(r)) }, "Review"))) : r.custom ? h("li", null,
    h("div", { class: "item-main" },
      h("p", { class: "item-title" }, `${requesterName(r)} asks for a custom key for ${r.custom.hosts.join(", ")}`),
      h("p", { class: "meta" }, `${clock(r.asked_at)} · open until ${clock(r.expires_at)}`)),
    h("div", { class: "item-actions" },
      h("button", { type: "button", class: "small", onclick: () => openKey({ requestId: r.request_id }) }, "Review"))) : isChangeRequest(r) ? h("li", null,
    h("div", { class: "item-main" },
      ...((r.credentials || []).length === 0
        ? [h("p", { class: "item-title" }, `${requesterName(r)} asks to release ${(r.release || []).length === 1 ? "a credential" : `${(r.release || []).length} credentials`}`),
          h("p", { class: "meta" }, `${clock(r.asked_at)} · open until ${clock(r.expires_at)}`)]
        : [h("p", { class: "item-title" }, `${requesterName(r)} asks to change its credentials`),
          h("p", { class: "meta" }, `${changeCountWords(r.credentials.length, (r.release || []).length)} · open until ${clock(r.expires_at)}`)])),
    h("div", { class: "item-actions" },
      h("button", { type: "button", class: "small", onclick: () => openChangeCredentials(r.request_id) }, "Review"))) : r.rules_of && r.rules_proposal ? h("li", null,
    h("div", { class: "item-main" },
      h("p", { class: "item-title" }, `${requesterName(r)} asks to ${r.rules_proposal.replace ? "replace" : "change"} ${r.rules_of}'s rules`),
      h("p", { class: "meta" }, `${rulesRequestSummary(r.rules_proposal)} · open until ${clock(r.expires_at)}`)),
    h("div", { class: "item-actions" },
      h("button", { type: "button", class: "small", onclick: run(() => openRulesRequest(r)) }, "Review"))) : r.names_of ? h("li", null,
    h("div", { class: "item-main" },
      h("p", { class: "item-title" }, `${requesterName(r)} asks to rename ${r.names_of}'s names`),
      h("p", { class: "meta" }, `${requestEnv(r).join(", ")} · open until ${clock(r.expires_at)}`)),
    h("div", { class: "item-actions" },
      h("button", { type: "button", class: "small", onclick: run(() => openNamesRequest(r)) }, "Review"))) : h("li", null,
    h("div", { class: "item-main" },
      h("p", { class: "item-title" }, `${requesterName(r)} asks for ${v.withArticle(r.title)} key`, requestEnv(r).length ? ` as ${requestEnv(r).join(", ")}` : ""),
      h("p", { class: "meta" }, `${clock(r.asked_at)} · open until ${clock(r.expires_at)}`)),
    h("div", { class: "item-actions" },
      h("button", { type: "button", class: "small", onclick: () => openKey({ requestId: r.request_id }) }, "Add")))));
}

// ak is the store-a-key flow on screen: its state of addKeyFlow and its data.
let ak = null;

// Keeps one candidate credential id per offer/request across reopens and
// "Start again" so an id shown before storing is never silently discarded.
const offerCredentialIds = new Map();

function credentialIdForKeyRun(source, presetName, used = []) {
  const key = source.offerId ? `offer:${source.offerId}` : source.requestId ? `request:${source.requestId}` : null;
  const cached = key ? offerCredentialIds.get(key) : null;
  if (cached && !credentials.some((c) => c.id === cached) && !retiredIds.includes(cached) && !used.includes(cached)) return cached;
  const id = newCredentialId(presetName, used);
  if (key) offerCredentialIds.set(key, id);
  return id;
}

// A run's source is { offerId } or { requestId }. offer is the key it stores:
// the offer's view, or a key pasted on this page for a request.
function newKeyRun(source) {
  return { source, offer: null, request: null, preset: null, id: null, replaces: null, picked: new Set(), proposed: new Set(), label: "", folder: "", widened: false, choice: "ask", ch: null, error: null, res: null };
}

// sendKey moves the store-a-key flow by event, shows the new state's view, and
// marks the view with the state and the event, as sendHandoff does.
function sendKey(event, data = ak.data) {
  const from = ak.state;
  ak.state = addKeyFlow.step(from, event);
  ak.data = data;
  const root = $("key-view");
  root.dataset.event = event;
  root.dataset.state = ak.state;
  ADD_KEY_VIEWS[ak.state](data, from);
}

// openKey opens the store-a-key navigable view for the offer or request source names.
function openKey(source) {
  clearTimeout(keyChallengeTimer);
  stopKeyPoll();
  if (cc) closeChangeCredsView({ dismiss: false });
  ak = { state: addKeyFlow.initial, data: newKeyRun(source) };
  const root = $("key-view");
  delete root.dataset.event;
  root.dataset.state = ak.state;
  ADD_KEY_VIEWS.reading(ak.data);
  showView();
  layerOpened(root, () => closeKeyView({ fromPop: true }));
  window.scrollTo(0, 0);
  $("key-dialog-title").focus({ preventScroll: true });
  readKey(ak);
}

// closeKeyView leaves the store-a-key view and returns to the active tab view.
// Returns false while a passkey tap is in flight so Back cannot drop it.
function closeKeyView({ dismiss = true, fromPop = false } = {}) {
  if (!ak) return true;
  if (ak.state === "prompting" || ak.state === "storing") return false;
  clearTimeout(keyChallengeTimer);
  stopKeyPoll();
  const root = $("key-view");
  const was = ak;
  if (dismiss && (was.state === "ready" || was.state === "waitingForKey")) {
    sendKey("dismiss");
  }
  ak = null;
  if (!fromPop) layerClosed(root);
  showView();
  if (/^#(offer|request)=/.test(location.hash)) {
    replaceHashAfterPop = "#credentials";
    queueSync();
  }
  return true;
}

// readKey runs the reading state: the offer by id, its preset, the tokens it
// proposes. The page derives the code itself from what the tap signs.
async function readKey(flow) {
  const k = flow.data;
  const live = () => ak === flow && flow.data === k;
  const gone = (err) => {
    if (live()) sendKey("gone");
    if (!(err instanceof PageError) || err.code !== "not_found") showError(err);
  };
  let o = null;
  try {
    // The tokens propose the agents that get the key, and the credentials say
    // whether a picked token already holds a GitHub credential, so both are
    // read afresh.
    const lists = await readCurrent(() => Promise.all([readList("/v1/tokens"), readList("/v1/credentials")]));
    if (lists.includes(null)) return live() && sendKey("unread");
    if (!live()) return;
    tokens = lists[0].tokens;
    credentials = lists[1].credentials;
    retiredIds = lists[1].retired_credential_ids || [];
    if (k.source.requestId) {
      k.request = await api("GET", `/v1/credential-requests/${k.source.requestId}`);
      if (k.request.answered) return live() && sendKey("gone");
      // A change-by-ids request opens the change-credentials view (docs/design/credential-prompts.md §5.2).
      if (isChangeRequest(k.request)) {
        if (!live()) return;
        closeKeyView({ dismiss: false });
        return openChangeCredentials(k.source.requestId);
      }
      if (k.request.delete_of) {
        if (!live()) return;
        closeKeyView({ dismiss: false });
        return openDeleteRequest(k.request).catch(showError);
      }
      // A rules request opens Edit rules prefilled with the proposed diff.
      if (k.request.rules_of && k.request.rules_proposal) {
        if (!live()) return;
        closeKeyView({ dismiss: false });
        return openRulesRequest(k.request).catch(showError);
      }
      // A names request opens Edit placeholders, not the store view.
      if (k.request.names_of) {
        if (!live()) return;
        closeKeyView({ dismiss: false });
        return openNamesRequest(k.request).catch(showError);
      }
      o = await answeringOffer(k.source.requestId);
    } else {
      o = await api("GET", `/v1/credential-offers/${k.source.offerId}`);
      if (o.state !== "waiting") return live() && sendKey("gone");
    }
  } catch (err) {
    return gone(err);
  }
  if (!live()) return;
  if (!presetCache) await loadPresets();
  if (o && o.ssh) {
    const code = await offerCodeOf(o);
    if (!live()) return;
    closeKeyView({ dismiss: false });
    return openSSHImport({ ...o, code });
  }
  if (o && o.batch) {
    if (!takeBatch(k, o)) return sendKey("gone");
    k.offer = { ...o, code: await offerCodeOf(o) };
    if (live()) sendKey("offer");
    return;
  }
  const p = o && o.preset === CUSTOM_PRESET
    ? customPreset(o)
    : !o && k.request.custom
      ? customPreset(k.request)
    : o && o.preset === "mcp"
      ? mcpOfferPreset(o)
      : (presetCache || []).find((x) => x.name === (o ? o.preset : k.request.preset));
  if (!p) return sendKey("gone");
  k.preset = p;
  if (o && o.replaces) {
    const stored = credentials.find((c) => c.id === o.replaces);
    if (!stored) return sendKey("gone");
    k.replaces = stored;
    k.id = stored.id;
    k.label = stored.label || "";
  } else {
    k.id = credentialIdForKeyRun(k.source, p.name);
  }
  if (!o && k.request.custom) k.label = k.request.custom.label;
  if (o) await takeOffer(k, o);
  else {
    k.placeholderFormat = (k.request && k.request.placeholder_format) || "";
    if (setCredentialsOn() && tokens.some((t) => t.id === k.request.token_id)) k.proposed.add(k.request.token_id);
  }
  k.picked = new Set(k.proposed);
  if (!live()) return;
  sendKey(o ? "offer" : "request");
}

// takeOffer makes the offer o the key the run stores, with its proposals.
// The offer's label wins over one typed while the request waited.
async function takeOffer(k, o) {
  k.offer = { ...o, code: await offerCodeOf(o) };
  k.label = o.label || k.label;
  k.folder = o.folder || "";
  for (const t of proposedTokens(o.for)) k.proposed.add(t.id);
  k.placeholderFormat = o.placeholder_format || "";
}

// proposedTokens are the tokens of the machines an offer names, which its
// screen ticks at first; none while the page may not change a token.
const proposedTokens = (names) => (setCredentialsOn() ? tokens.filter((t) => names.includes(t.agent_id)) : []);

// takeBatch makes each entry of the batch offer o a run of its own in k.batch,
// as the entry proposes it, and reports whether the page knows every preset.
// missing are the machines an entry names that have no token.
function takeBatch(k, o) {
  k.preset = { name: "batch", title: o.title, gate: "", env: [] };
  const used = [];
  k.batch = o.batch.map((e, i) => {
    const preset = e.preset === CUSTOM_PRESET ? customPreset(e) : (presetCache || []).find((p) => p.name === e.preset);
    const run = newKeyRun({ offerId: `${o.offer_id}:${i}` });
    if (!preset) return null;
    const id = credentialIdForKeyRun(run.source, preset.name, used);
    used.push(id);
    const machines = proposedTokens(e.for);
    return { ...run, preset, offer: e, id, label: e.label, folder: e.folder || "",
      picked: new Set(machines.map((t) => t.id)), missing: e.for.filter((a) => !machines.some((t) => t.agent_id === a)), check: null };
  });
  return !k.batch.includes(null);
}

// CUSTOM_PRESET is the preset a credential offer for a service with no preset
// names (scro add-key custom, C297). The offer brings its own hosts, rules,
// injections and placeholder names, and the store screen shows each in red.
const CUSTOM_PRESET = "custom";

// customPreset is a Custom offer as the store screen reads a preset: none of
// the rules are a preset's, so keyRules takes the offer's alone.
const customPreset = (o) => ({ name: CUSTOM_PRESET, title: o.title, allow: [], deny: [], inject: [], env: o.env, gate: "" });

const mcpOfferPreset = (o) => ({ name: "mcp", title: o.title, allow: o.allow || [], deny: o.deny || [], inject: o.inject || [], env: o.env || [], gate: "mcp" });

// keyRules are the offer's preset's rules, its host templates filled with
// the offer's regions, plus the allow rules the offer adds and less the deny
// rules it drops: what the person sees in red before the tap. A Custom
// offer's rules are its own.
function keyRules(k) {
  const p = k.preset;
  if (p.name === CUSTOM_PRESET || (k.offer && p.name === "mcp")) {
    return {
      allow: k.offer.allow,
      ...(k.offer.ask && k.offer.ask.length ? { ask: k.offer.ask } : {}),
      deny: k.offer.deny,
      inject: k.offer.inject,
      ...((k.offer.fields || []).length ? { fields: k.offer.fields } : {}),
    };
  }
  const base = hasTemplates(p) ? fillPreset(p, { [offerParam(p)]: k.offer.regions }) : { allow: p.allow, ...askMember(p.ask), deny: p.deny, inject: p.inject };
  const key = (r) => v.canonicalize(r);
  const dropped = new Set(k.offer.drop_deny.map(key));
  const have = new Set(base.allow.map(key));
  return {
    allow: [...base.allow, ...k.offer.allow.filter((r) => !have.has(key(r)))],
    ...(base.ask && base.ask.length ? { ask: base.ask } : {}),
    deny: base.deny.filter((r) => !dropped.has(key(r))),
    inject: base.inject,
  };
}

// keyEnv are the placeholder names the store screen gives the key: the
// offer's own, which replace its preset's (scro add-key --env), else
// the preset's.
const keyEnv = (k) => ((k.offer.env || []).length ? k.offer.env : k.preset.env || []);

function keyAction(k) {
  if (k.batch) {
    const credentials = k.batch.map((e) => {
      const { kind: _kind, offer: _offer, ...item } = keyAction(e);
      return item;
    });
    return { kind: "credential.add_many", offer: k.offer.offer_id, credentials };
  }
  if (k.replaces) {
    const action = { kind: "credential.replace", id: k.replaces.id, sealed_sha256: k.offer.sealed_sha256 };
    if (!k.offer.sealed) action.offer = k.offer.offer_id;
    return action;
  }
  const rules = keyRules(k);
  const gate = (k.offer && k.offer.gate) || k.preset.gate || "";
  const mo = k.offer && k.offer.mcp_oauth ? {
    resource_origin: k.offer.mcp_oauth.resource_origin,
    token_endpoint: k.offer.mcp_oauth.token_endpoint,
    client_id: k.offer.mcp_oauth.client_id,
    ...((k.offer.mcp_oauth.scopes || []).length ? { scopes: k.offer.mcp_oauth.scopes } : {}),
  } : undefined;
  return addAction({
    id: k.id, sealed_sha256: k.offer.sealed_sha256, ...rules, gate, group: credentialGroup(gate, null), env: keyEnv(k),
    placeholder: proposePlaceholder(rules, k.id, k.preset.name, k.placeholderFormat || (k.offer && k.offer.placeholder_format) || ""), folder: k.folder, label: k.label, tokens: [...k.picked], offer: k.offer.sealed ? null : k.offer.offer_id,
    mcp_oauth: mo,
  });
}

// widenings are the offer's rule changes against its preset, each a row in
// red; for a Custom offer, every host, rule, injection and placeholder name.
// MCP OAuth offers carry their own fixed host and scheme shown in offer facts.
function widenings(o) {
  if (o.mcp_oauth) return [];
  const red = (items, text) => h("ul", { class: "plain danger" }, items.map((x) => h("li", null, text(x))));
  if (o.preset === CUSTOM_PRESET || o.preset === "mcp") {
    return [
      ["Hosts", red(o.hosts, mono)],
      ...(o.allow.length ? [["Allow rules", red(o.allow, ruleText)]] : []),
      ...((o.ask || []).length ? [["Ask rules", red(o.ask, ruleText)]] : []),
      ...(o.deny.length ? [["Deny rules", red(o.deny, ruleText)]] : []),
      ...queryRows(null, o.inject, o.fields),
      ...((o.fields || []).length ? [["Fields", red(o.fields, (f) => mono(v.fieldText(f)))]] : []),
      ["How the key is sent", red(o.inject, injectText)],
      ["Placeholder names", o.env.length ? red(o.env, mono) : h("p", { class: "danger" }, "None")],
    ];
  }
  return [
    ...(o.allow.length ? [["Allow rules added", h("ul", { class: "plain danger" }, o.allow.map((r) => h("li", null, ruleText(r))))]] : []),
    ...(o.drop_deny.length ? [["Deny rules removed", h("ul", { class: "plain danger" }, o.drop_deny.map((r) => h("li", null, ruleText(r))))]] : []),
  ];
}

// prepareKey gets a challenge for the store screen's action as it stands, so
// the button calls the passkey prompt from the click itself. A challenge
// lasts 5 minutes; the screen asks for a new one after 4.
let keyChallengeTimer = 0;
async function prepareKey(k) {
  clearTimeout(keyChallengeTimer);
  const action = keyAction(k);
  k.ch = null;
  updateKeyButton(k);
  if (k.batch && !batchChecked(k)) return;
  if (!k.replaces && findKeyClash(k)) return;
  const ch = await challengeFor(action);
  if (!ak || ak.data !== k || v.canonicalize(keyAction(k)) !== v.canonicalize(action)) return;
  k.ch = { ...ch, action };
  updateKeyButton(k);
  keyChallengeTimer = setTimeout(() => {
    if (ak && ak.data === k && ak.state === "ready") prepareKey(k).catch(showError);
  }, 4 * 60 * 1000);
}

// findKeyClash reports the first placeholder-name clash when storing k as a
// new credential for k.picked.
function findKeyClash(k) {
  if (k.replaces || !k.picked.size) return null;
  const byId = new Map(credentials.map((c) => [c.id, c]));
  const gate = (k.offer && k.offer.gate) || k.preset.gate || "";
  const env = keyEnv(k);
  const gatePicks = (a, b) => a && a === b && (a === "github" || a === "aws");
  for (const tid of k.picked) {
    const tok = tokens.find((t) => t.id === tid);
    if (!tok) continue;
    for (const name of env) {
      for (const cid of tok.credentials) {
        const old = byId.get(cid);
        if (!old || !(old.env || []).includes(name) || gatePicks(old.gate, gate)) continue;
        return { old, tok, name };
      }
    }
  }
  return null;
}

// canReplaceWithOffer reports whether k's add offer can rotate old in place.
function canReplaceWithOffer(k, old) {
  if (!k.offer || k.offer.sealed || widenings(k.offer).length > 0) return false;
  if (k.offer.preset === CUSTOM_PRESET || k.offer.preset === "mcp") return false;
  if (isJwtPlaceholder(old.placeholder) !== ((k.offer.placeholder_format || "") === "jwt")) return false;
  const names = presetsOf(old);
  return names.length > 0 && names[0].name === k.offer.preset && Boolean(k.offer.google_root) === (old.gate === "gcp" || old.gate === "googleworkspace" || (old.inject || []).some((i) => i.scheme === "google_oauth"))
    && Boolean(k.offer.azure_root) === (old.gate === "azure");
}

function updateKeyClash(k) {
  const box = $("key-clash");
  if (!box) return;
  const clash = findKeyClash(k);
  if (!clash) {
    box.hidden = true;
    fill(box);
    return;
  }
  const { old, tok, name } = clash;
  const why = `${name} is already used by ${old.id} on ${tokenTitleText(tok)}.`;
  const replaceBtn = canReplaceWithOffer(k, old)
    ? h("button", { type: "button", class: "small", id: "key-clash-replace", onclick: () => {
        k.replaces = old;
        k.id = old.id;
        renderKeyReady(k);
        $("key-dialog-title").focus({ preventScroll: true });
      } }, `Replace ${old.id} instead`)
    : null;
  fill(box,
    h("p", null, h("strong", null, "Name clash. "), why, " Replace ", mono(old.id), " in place, untick ", mono(tokenTitleText(tok)), ", or send the new key with ", h("code", { translate: "no" }, "--env"), "."),
    replaceBtn ? h("div", { class: "row" }, replaceBtn) : null);
  box.hidden = false;
}

function enableBatchReject() {
  for (const id of ["key-reject", "key-reject-confirm", "key-reject-cancel"]) {
    const el = $(id);
    if (el) el.disabled = false;
  }
}

function updateKeyButton(k) {
  const button = $("key-store");
  if (!button) return;
  if (k.batch) {
    button.disabled = !k.ch || (!k.widened && k.batch.some(batchWidens));
    enableBatchReject();
    return;
  }
  if (k.replaces) {
    button.textContent = `Replace ${k.replaces.id} with passkey`;
    button.disabled = !k.ch;
    fill($("key-line"), `Replaces ${k.replaces.id}'s secret in place.`);
    return;
  }
  button.textContent = storeLabel([...k.picked]);
  button.disabled = !k.ch || !k.label || (widenings(k.offer).length > 0 && !k.widened) || (k.unresolved && k.unresolved.size > 0);
  const reject = $("key-request-reject");
  if (reject) reject.disabled = false;
  fill($("key-line"), addIntro(keyAction(k)).split(". ")[0] + ".");
  updateSecondGithubWarning($("key-github-warning"), (k.offer && k.offer.gate) || k.preset.gate, k.picked);
  updateKeyClash(k);
}

// editDistance is Levenshtein distance on lowercased strings, used to order
// known agent ids closest to a mistyped --for name.
function editDistance(a, b) {
  a = a.toLowerCase();
  b = b.toLowerCase();
  const row = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    let prev = row[0];
    row[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const next = row[j];
      row[j] = a[i - 1] === b[j - 1] ? prev : 1 + Math.min(prev, row[j], row[j - 1]);
      prev = next;
    }
  }
  return row[b.length];
}

function rankAgents(name, known) {
  const q = name.toLowerCase();
  return [...known].sort((a, b) => {
    const al = a.toLowerCase(), bl = b.toLowerCase();
    const ap = al.startsWith(q) || q.startsWith(al) ? 0 : al.includes(q) || q.includes(al) ? 1 : 2;
    const bp = bl.startsWith(q) || q.startsWith(bl) ? 0 : bl.includes(q) || q.includes(bl) ? 1 : 2;
    if (ap !== bp) return ap - bp;
    const da = editDistance(q, al), db = editDistance(q, bl);
    return da !== db ? da - db : a.localeCompare(b);
  });
}

async function renderKeyFold(k) {
  const { rows } = await describeAction(keyAction(k));
  if (ak && ak.data === k) fill($("key-fold-rows"), factList(rows));
}

function renderKeyChoice(k) {
  const box = $("key-choice");
  if (!box) return;
  const field = storeChoiceField(k.preset.gate, "key-choice", (value) => {
    k.choice = value;
  }, { policy: k.cfPolicy || null, selected: k.choice === "allow" ? "allow" : "ask", preset: k.preset.name });
  fill(box, field).hidden = !field;
  if (offersStoreChoice(k.preset.gate, k.preset.name) && k.preset.gate === "cloudflare" && cloudflarePolicyAllows(k.cfPolicy)) {
    k.choice = "ask";
  }
}

// runKeyCheck verifies the offer or pasted key against its service before the
// store tap; a failure warns without blocking store.
async function runKeyCheck(k) {
  if (k.batch) return runBatchCheck(k);
  const box = $("key-check");
  if (!box) return;
  if (k.preset.name === CUSTOM_PRESET || k.preset.name === "mcp" || (k.offer && k.offer.mcp_oauth)) {
    fill(box, h("p", { class: "hint" }, k.offer && k.offer.mcp_oauth ? "Exchanged with the upstream OAuth server." : "Not checked."));
    return;
  }
  fill(box, h("p", { class: "hint" }, waitLine(`Checking key against ${k.offer.title}…`)));
  const body = k.offer.sealed
    ? { preset: k.preset.name, id: k.id, sealed: k.offer.sealed, env: keyEnv(k), ...(k.source.requestId ? { request: k.source.requestId } : {}) }
    : { offer: k.offer.offer_id };
  const res = await checkSealedKey(body);
  if (!ak || ak.data !== k) return;
  const hasCfStoreChoice = offersStoreChoice(k.preset.gate, k.preset.name) && k.preset.gate === "cloudflare";
  if (hasCfStoreChoice) {
    k.cfPolicy = res && res.cloudflare_policy ? res.cloudflare_policy : null;
  }
  if (ak.state === "done" && hasCfStoreChoice && cloudflarePolicyAllows(k.cfPolicy)) {
    ADD_KEY_VIEWS.done(k);
    return;
  }
  if (ak.state === "ready" && hasCfStoreChoice) renderKeyChoice(k);
  // The answer shows in every state that keeps the box, such as at the passkey
  // prompt: a cancelled prompt runs no new check.
  if (!box.isConnected) return;
  if (res.status === "ok") fill(box, h("p", { class: "hint ok-text" }, res.summary));
  else if (res.status === "not_checked") fill(box, h("p", { class: "hint" }, res.summary || "Not checked for this service."));
  else fill(box, h("p", { class: "banner warn" }, h("strong", null, "Key check failed. "), res.summary, " You can still store it."));
}

// keyChanged follows a change on the store screen: a ticked agent, the label
// or the folder. The tap signs the action as it stands.
function keyChanged(k) {
  sendKey("change");
  prepareKey(k).catch(showError);
  renderKeyFold(k).catch(showError);
}

// googleAccess names Google scopes, most of which are a URL whose last part
// after /auth/ says what they reach.
const googleAccess = (scopes) => scopes.map((s) => s.split("/auth/").pop()).join(", ");

// googleOfferFacts are what an offer that seals a Google root names beside
// its code: the root the tap stores only if the key is that root, with the
// account and access of a Google Workspace sign-in, and the preset gcp's
// Vertex AI locations.
const googleOfferFacts = (o) => [
  ...(o.google_root ? [["Google root", h("span", null, o.google_root.type, ", ", mono(o.google_root.client_id || o.google_root.client_email || ""))]] : []),
  ...(o.google_root && o.google_root.account ? [["Google account", mono(o.google_root.account)], ["Google access", googleAccess(o.google_root.scopes)]]
    : [["Vertex AI locations", ["global", ...o.regions].join(", ")]]),
];

// azureOfferFacts are what an offer of the preset azure names beside its code:
// the service principal the tap stores only if the key is its own, and the Key
// Vaults.
const azureOfferFacts = (o) => [
  ...(o.azure_root ? [["Service principal", h("span", null, ROOT_PRESETS.azure.shown(o.azure_root))], ["Tenant", mono(o.azure_root.tenant_id)]] : []),
  ["Key Vaults", o.regions.length ? o.regions.join(", ") : "none"],
];

// AZURE_ROLE_ADVICE says what bounds a service principal beside its gate.
const AZURE_ROLE_ADVICE = "Best with a narrow Azure role, such as Contributor on one resource group, never Owner.";

// mcpOAuthHost extracts the resource hostname without default :443 port noise.
function mcpOAuthHost(o) {
  if (o.mcp_oauth && o.mcp_oauth.resource_origin) return originHostname(o.mcp_oauth.resource_origin);
  return String(o.title || (o.hosts && o.hosts[0]) || "").replace(/:443$/, "");
}

// mcpOAuthOfferFacts displays the immutable OAuth 2.1 binding shown on the
// vault store screen before the passkey tap.
const mcpOAuthOfferFacts = (o) => {
  const m = o.mcp_oauth;
  if (!m) return [];
  return [
    ["Resource origin", mono(m.resource_origin)],
    ["Token endpoint", mono(m.token_endpoint)],
    ["Scopes", (m.scopes || []).length ? mono(m.scopes.join(" ")) : "Default"],
  ];
};

const OAUTH_LOOPBACK_RETURN = /^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::[0-9]{1,5})?(?:\/[^#\s]*)?$/;
const OAUTH_HOSTED_RETURN = new RegExp(`^https:${"//"}antigravity\\.google\\/oauth-callback(?:\\?[^#\\s]*)?$`);

function safeOAuthReturnHref(raw) {
  if (typeof raw !== "string" || !raw) return null;
  if (OAUTH_LOOPBACK_RETURN.test(raw) || OAUTH_HOSTED_RETURN.test(raw)) return raw;
  return null;
}

// ---- a batch: every credential in full, one tap for all (C-batch-key-add) ----

// batchChecked reports whether every entry's key passed its service's check,
// which the proxy process asks before it signs a batch's challenge.
const batchChecked = (k) => k.batch.every((e) => e.check && e.check.status !== "failed");

// batchWidens reports whether entry e widens its preset, which the person
// confirms before the tap. Names of its own show in red without that, as on
// the single key's screen.
const batchWidens = (e) => widenings(e.offer).length > 0;

// batchMachines names the machines an entry goes to and marks an expired one.
function batchMachines(e) {
  const picked = tokens.filter((t) => e.picked.has(t.id));
  return picked.length
    ? h("ul", { class: "plain" }, picked.map((t) => h("li", null, tokenTitle(t),
        expiry(t.expires_at).expired ? [" ", h("span", { class: "badge danger" }, "Expired")] : null)))
    : "None";
}

// batchKeyLine names the key an entry stores by its place among the keys the
// person pasted, and the entries that store the same one.
function batchKeyLine(k, e) {
  const others = k.batch.filter((x) => x !== e && x.offer.value === e.offer.value).map((x) => x.label);
  return `Key ${e.offer.value + 1}, ${e.offer.length} characters${others.length ? `, shared with ${andList(others)}` : ""}`;
}

function batchEntry(k, e, i) {
  const o = e.offer;
  const rules = keyRules(e);
  const fold = presetFold(rules);
  const wide = widenings(o);
  const custom = o.preset === CUSTOM_PRESET;
  const rule = (key, one, many) => (rules[key] && rules[key].length ? [[one, fold && key !== "ask" ? foldedRules(key, fold) : list(rules[key].map(ruleText))]] : many);
  const sockets = o.gate === LLM_GATE ? llmWsWarning(llmProviderOfAllow(rules.allow, rules.ask || [])) : null;
  return h("section", { class: "bulk-item", "aria-labelledby": `batch-${i}-title` },
    h("h2", { class: "bulk-item-title", id: `batch-${i}-title` }, e.label, h("span", { class: "badge outline" }, custom ? "Custom" : o.title)),
    factList([
      ["Key", batchKeyLine(k, e)],
      ["Key check", h("span", { id: `batch-${i}-check` }, "Checking…")],
      ["Machines", batchMachines(e)],
      ...(custom ? wide : [
        ["Hosts", list([...new Set([...rules.allow, ...(rules.ask || [])].map((r) => r.host))].map(mono))],
        ["Placeholder names", (o.env || []).length ? h("ul", { class: "plain danger" }, o.env.map((n) => h("li", null, mono(n)))) : envNodes(keyEnv(e))],
        ...wide,
        ...rule("allow", "Allows", []),
        ...rule("ask", "Asks", []),
        ...rule("deny", "Denies", []),
      ]),
      ...(o.gate ? [["Gate", mono(o.gate)]] : []),
      ...(e.folder ? [["Folder", e.folder]] : []),
      ["Credential id", mono(e.id)],
    ]),
    sockets ? h("p", { class: "banner warn" }, h("strong", null, "WebSockets disabled while gated: "), `${sockets} are refused on gated credentials.`) : null);
}

function renderBatchReady(k) {
  const o = k.offer;
  const n = k.batch.length;
  $("key-dialog-title").textContent = `Store ${count(n, "credential")}`;
  const red = k.batch.filter(batchWidens).map((e) => e.label);
  const missing = setCredentialsOn() ? [...new Set(k.batch.flatMap((e) => e.missing))] : [];
  const ask = h("div", { id: "key-reject-ask", hidden: true },
    h("p", null, h("strong", null, `Reject all ${n}?`), " To store them later, send them again from your computer."),
    h("div", { class: "row" },
      h("button", { type: "button", class: "danger-button", id: "key-reject-confirm", onclick: run(() => rejectBatch(k)) }, `Reject all ${n}`),
      h("button", { type: "button", class: "secondary", id: "key-reject-cancel", onclick: () => askReject(false) }, "Cancel")));
  const askReject = (on) => {
    ask.hidden = !on;
    $("key-actions").hidden = on;
    $(on ? "key-reject-cancel" : "key-reject").focus();
  };
  const github = h("p", { id: "key-github-warning", class: "banner warn", role: "status", hidden: true });
  updateSecondGithubWarning(github, "github", k.batch.filter((e) => e.preset.gate === "github").flatMap((e) => [...e.picked]));
  fill($("key-main"),
    h("p", null, `From ${senderName(o)} at ${clock(o.sent_at)}.`),
    h("p", null, "Code ", h("span", { class: "offer-code mono", translate: "no", id: "key-code" }, o.code), ". Store them only if your terminal shows the same."),
    h("div", { id: "key-check", role: "status" }),
    h("div", { class: "bulk-items", id: "batch-entries" }, k.batch.map((e, i) => batchEntry(k, e, i))),
    setCredentialsOn() ? null : h("p", { class: "hint" }, "Changing a machine's credentials is off on this proxy process, so this stores the keys alone; add a machine for them after."),
    missing.length ? h("p", { class: "banner warn", id: "batch-missing" },
      h("strong", null, `No machine is named ${andList(missing)}.`),
      ` ${andList(k.batch.filter((e) => e.missing.length).map((e) => e.label))} ${k.batch.filter((e) => e.missing.length).length === 1 ? "is" : "are"} stored without ${missing.length === 1 ? "it" : "them"}.`) : null,
    github,
    warningBlock(actionMintWarnings(presetCache, keyAction(k)), "key-warn"),
    red.length ? h("section", { class: "tap-danger", "aria-label": "Changes in red" },
      h("label", { class: "check confirm" },
        h("input", { type: "checkbox", id: "key-widen", onchange: (ev) => {
          k.widened = ev.target.checked;
          updateKeyButton(k);
        } }),
        h("span", null, `I reviewed what is red in ${andList(red)} and want it`))) : null,
    foldDialog("key-signed", "Everything the passkey signs", h("div", { id: "key-fold-rows" })),
    h("div", { class: "key-foot-meta" },
      h("p", { class: "hint", id: "key-tap-note" }, unlocksPrompt()),
      h("div", { id: "key-failed", tabindex: "-1", hidden: true })),
    h("footer", { class: "tap-foot key-foot in-flow" },
      h("div", { class: "row", id: "key-actions" },
        h("button", { type: "button", id: "key-store", disabled: true, onclick: run(() => storeKey(k)) }, `Store all ${n} with passkey`),
        h("button", { type: "button", class: "secondary", id: "key-reject", onclick: () => askReject(true) }, `Reject all ${n}`)),
      ask));
  updateKeyButton(k);
  renderKeyFold(k).catch(showError);
  runBatchCheck(k).catch(showError);
}

// runBatchCheck checks every key of the batch and then gets the challenge. A
// key its service refuses holds the whole batch: the proxy process stores all
// of it or nothing.
async function runBatchCheck(k) {
  const box = $("key-check");
  const keys = count(new Set(k.batch.map((e) => e.offer.value)).size, "key");
  const again = $("batch-recheck");
  if (again) {
    again.disabled = true;
    again.textContent = "Checking…";
    k.batch.forEach((_, i) => fill($(`batch-${i}-check`), "Checking…"));
  } else fill(box, h("p", { class: "hint" }, waitLine(`Checking ${keys}…`)));
  let entries;
  try {
    ({ entries } = await api("POST", "/v1/check-key", { offer: k.offer.offer_id }));
  } catch (err) {
    const failed = { status: "failed", summary: err instanceof PageError ? err.message : "Could not check the key." };
    entries = k.batch.map(() => failed);
  }
  if (!ak || ak.data !== k || ak.state !== "ready") return;
  k.batch.forEach((e, i) => {
    e.check = entries[i];
    fill($(`batch-${i}-check`), e.check.status === "ok" ? h("span", { class: "ok-text" }, e.check.summary)
      : e.check.status === "failed" ? h("span", { class: "danger-text" }, e.check.summary)
        : e.check.summary || "Not checked for this service.");
  });
  const failed = k.batch.filter((e) => e.check.status === "failed").map((e) => e.label);
  if (!failed.length) {
    fill(box, h("p", { class: "hint" }, `Checked ${keys}.`));
    return prepareKey(k);
  }
  fill(box, h("div", { class: "banner danger" },
    h("p", null, h("strong", null, "Key check failed "), `for ${andList(failed)}, so none can be stored. Check again, or reject all and send them again.`),
    h("div", { class: "row" }, h("button", { type: "button", class: "small secondary", id: "batch-recheck", onclick: run(() => runBatchCheck(k)) }, "Check again"))));
}

// rejectBatch drops the batch: nothing of it can be stored any more. It needs
// no passkey, since it only takes away what waits.
async function rejectBatch(k) {
  await api("DELETE", `/v1/credential-offers/${k.offer.offer_id}`);
  clearTimeout(keyChallengeTimer);
  sendKey("reject");
}

function renderKeyReady(k) {
  if (k.batch) return renderBatchReady(k);
  const o = k.offer;
  if (k.replaces) {
    const stored = k.replaces;
    $("key-dialog-title").textContent = `Replace ${stored.id}`;
    const store = h("button", { type: "button", id: "key-store", disabled: true, onclick: run(() => storeKey(k)) }, `Replace ${stored.id} with passkey`);
    fill($("key-main"),
      h("p", null, `From ${senderName(o)} at ${clock(o.sent_at)}, ${o.length} characters.`),
      h("p", null, "Code ", h("span", { class: "offer-code mono", translate: "no", id: "key-code" }, o.code), ". Replace it only if your terminal shows the same."),
      h("div", { id: "key-check", role: "status" }),
      factList([
        replacesRow(stored),
        ["Keeps", "Id, rules, placeholder names, machines and policies stay as they are."],
        ...(o.google_root ? googleOfferFacts(o) : []),
        ...(o.azure_root ? azureOfferFacts(o) : []),
      ]),
      foldDialog("key-signed", "Everything the passkey signs", h("div", { id: "key-fold-rows" })),
      h("div", { class: "key-foot-meta" },
        h("p", { id: "key-line" }),
        h("p", { class: "hint", id: "key-tap-note" }, unlocksPrompt()),
        h("div", { id: "key-failed", hidden: true })),
      h("footer", { class: "tap-foot key-foot" },
        h("div", { class: "row" }, store)));
    updateKeyButton(k);
    prepareKey(k).catch(showError);
    renderKeyFold(k).catch(showError);
    runKeyCheck(k).catch(showError);
    return;
  }
  $("key-dialog-title").textContent = o.mcp_oauth
    ? `Store ${mcpOAuthHost(o)} OAuth`
    : `Store ${v.withArticle(o.title)} key`;
  const wide = widenings(o);
  const knownAgents = [...new Set(tokens.map((t) => t.agent_id))].sort();
  const missing = setCredentialsOn() && knownAgents.length
    ? o.for.filter((a) => !knownAgents.includes(a))
    : [];
  k.unresolved = new Set(missing);
  const label = h("input", { id: "key-label", name: "label", autocomplete: "off", required: true, value: k.label, "aria-describedby": "key-label-hint" });
  label.addEventListener("input", () => {
    k.label = label.value.trim();
    keyChanged(k);
  });
  const folder = h("select", { id: "key-folder", name: "folder" },
    h("option", { value: "" }, "None"),
    [...new Set([...folderNames(), ...(k.folder ? [k.folder] : [])])].map((f) => h("option", { value: f, selected: f === k.folder }, f)));
  folder.addEventListener("change", () => {
    k.folder = folder.value;
    keyChanged(k);
  });
  const agents = h("div", { class: "checks", id: "key-agents" }, agentChecks(k.picked, k.proposed));
  agents.addEventListener("change", () => {
    k.picked = new Set(agentsPicked(agents));
    keyChanged(k);
  });
  const chosenMissing = new Map();
  const missingBox = missing.length
    ? h("div", { id: "key-missing-agents", class: "banner warn", role: "region", "aria-label": "Unknown machine names" },
        h("p", null, h("strong", null, missing.length === 1 ? "Unknown machine in --for." : "Unknown machines in --for."), " Pick a known machine or skip before storing."),
        missing.map((name, idx) => {
          const id = `key-missing-${idx}`;
          const ranked = rankAgents(name, knownAgents);
          const sel = h("select", { id, "data-missing": name },
            h("option", { value: "", selected: true, disabled: true }, "Pick a known machine…"),
            ranked.map((a) => h("option", { value: a }, a)),
            h("option", { value: "\x00skip" }, `Skip ${name}`));
          sel.addEventListener("change", () => {
            const picked = sel.value;
            if (!picked) return;
            const prev = chosenMissing.get(name);
            let changed = false;
            if (prev && prev !== picked && !o.for.includes(prev) && ![...chosenMissing.entries()].some(([m, a]) => m !== name && a === prev)) {
              for (const t of tokens) {
                if (t.agent_id === prev) {
                  k.picked.delete(t.id);
                  changed = true;
                }
              }
            }
            k.unresolved.delete(name);
            if (picked === "\x00skip") {
              chosenMissing.delete(name);
            } else {
              chosenMissing.set(name, picked);
              for (const t of tokens) {
                if (t.agent_id === picked) {
                  k.picked.add(t.id);
                  changed = true;
                }
              }
            }
            for (const box of agents.querySelectorAll("input[name=token]")) {
              box.checked = k.picked.has(box.value);
            }
            if (changed) keyChanged(k);
            else updateKeyButton(k);
          });
          return h("div", { class: "field" }, h("label", { for: id }, "Replace ", mono(name)), sel);
        }))
    : null;
  const store = h("button", { type: "button", id: "key-store", disabled: true, onclick: run(() => storeKey(k)) }, storeLabel([...k.picked]));
  fill($("key-main"),
    o.sealed ? h("p", null, `Pasted on this page, ${o.length} characters.`)
      : o.mcp_oauth ? h("p", null, `From ${senderName(o)} at ${clock(o.sent_at)}.`) : [
        h("p", null, `From ${senderName(o)} at ${clock(o.sent_at)}, ${o.length} characters.`),
        h("p", null, "Code ", h("span", { class: "offer-code mono", translate: "no", id: "key-code" }, o.code), ". Store it only if your terminal shows the same.")],
    h("div", { id: "key-check", role: "status" }),
    rootPreset(k.preset)?.field === "google_root" ? factList(googleOfferFacts(o)) : null,
    k.preset.name === "azure" ? [factList(azureOfferFacts(o)), h("p", { class: "hint" }, AZURE_ROLE_ADVICE)] : null,
    anyHost(k.preset) ? factList([["Admin host", mono(o.regions[0] || "")]]) : null,
    oneValueParam(k.preset) === ACCOUNT ? factList([["Account ID", mono(o.regions[0] || "")]]) : null,
    o.mcp_oauth && o.mcp_oauth.cross_site_token_endpoint
      ? h("p", { class: "banner warn", id: "key-oauth-cross-site", role: "alert" },
          h("strong", null, "Cross-site token endpoint. "),
          "This MCP server's token endpoint is on a different domain than the resource origin. Confirm you trust it before storing.")
      : null,
    o.mcp_oauth ? factList(mcpOAuthOfferFacts(o)) : null,
    o.gate === LLM_GATE ? [
      factList([["Gate", mono(LLM_GATE)]]),
      (() => {
        const ws = llmWsWarning(llmProviderOfAllow(keyRules(k).allow, keyRules(k).ask || []));
        return ws ? h("p", { class: "banner warn optin-ws-warn", role: "status" }, h("strong", null, "WebSockets disabled while gated: "), `${ws} are refused on gated credentials.`) : null;
      })(),
    ] : null,
    o.preset !== CUSTOM_PRESET && o.preset !== "mcp" && (o.env || []).length
      ? factList([["Placeholder names", h("ul", { class: "plain danger", id: "key-env" }, o.env.map((n) => h("li", null, mono(n))))]]) : null,
    (k.placeholderFormat || o.placeholder_format) === "jwt"
      ? factList([["Placeholder format", mono("jwt")]]) : null,
    warningBlock(actionMintWarnings(presetCache, keyAction(k)), "key-warn"),
    wide.length ? h("section", { class: "tap-danger", "aria-labelledby": "key-danger-title" },
      h("h2", { id: "key-danger-title" }, o.preset === CUSTOM_PRESET || o.preset === "mcp" ? "Everything this key reaches" : "Changes that widen access"),
      o.preset === CUSTOM_PRESET || o.preset === "mcp" ? null : h("p", null, `The offer changes the ${o.title} preset's rules:`),
      factList(wide),
      h("label", { class: "check confirm" },
        h("input", { type: "checkbox", id: "key-widen", onchange: (ev) => {
          k.widened = ev.target.checked;
          updateKeyButton(k);
        } }),
        h("span", null, "I reviewed the changes in red and want them"))) : null,
    setCredentialsOn() && tokens.length
      ? h("fieldset", null, h("legend", null, "Machines that use it"), missingBox, agents,
        h("div", { id: "key-clash", class: "banner warn", role: "region", "aria-label": "Name clash", hidden: true }),
        h("p", { id: "key-github-warning", class: "banner warn", role: "status", hidden: true }))
      : h("p", { class: "hint" }, setCredentialsOn() ? "No machines yet: store the key, then add a machine for it." : "Changing a machine's credentials is off on this proxy process, so this stores the key alone; add a machine for it after."),
    h("div", { class: "field" }, h("label", { for: "key-label" }, "Label"), label,
      h("p", { class: "hint", id: "key-label-hint" }, "Shown beside the credential id, ", mono(k.id), ", on this page.")),
    h("div", { id: "key-choice", hidden: !offersStoreChoice(k.preset.gate, k.preset.name) || !status || !status.ui_origin },
      storeChoiceField(k.preset.gate, "key-choice", (value) => {
        k.choice = value;
      }, { policy: k.cfPolicy || null, selected: k.choice === "allow" ? "allow" : "ask", preset: k.preset.name })),
    h("details", { class: "more", open: Boolean(k.folder) }, h("summary", null, "More: folder"),
      h("div", { class: "field" }, h("label", { for: "key-folder" }, "Folder"), folder)),
    foldDialog("key-signed", "Everything the passkey signs", h("div", { id: "key-fold-rows" })),
    // Back dismisses the offer (initKeyView); the tap is the last thing on the screen.
    h("div", { class: "key-foot-meta" },
      h("p", { id: "key-line" }),
      h("p", { class: "hint", id: "key-tap-note" }, unlocksPrompt()),
      h("div", { id: "key-failed", hidden: true })),
    h("footer", { class: "tap-foot key-foot" },
      h("div", { class: "row" }, store, k.request && k.request.custom ? keyRequestReject(k) : null)));
  updateKeyButton(k);
  prepareKey(k).catch(showError);
  renderKeyFold(k).catch(showError);
  runKeyCheck(k).catch(showError);
}

// storeKey signs the store screen's credential.add with the challenge it
// holds: the passkey prompt opens from the click, before any await.
async function storeKey(k) {
  const ch = k.ch;
  if (!ch || v.canonicalize(ch.action) !== v.canonicalize(keyAction(k))) return;
  const prompt = getAssertion(ch.challenge, unlocksIds());
  const sealed = k.offer.sealed ? { sealed: k.offer.sealed } : {};
  sendKey("tap");
  let cred;
  try {
    cred = await prompt;
  } catch (err) {
    if (err && err.name === "NotAllowedError") return sendKey("cancelled");
    throw err;
  }
  sendKey("signed");
  try {
    const payload = { action: ch.action, nonce: ch.nonce, assertion: assertionJSON(cred), ...sealed, ...(k.request && k.request.custom ? { request: k.request.request_id } : {}) };
    await attachActionDeviceProof(ch.action, ch.nonce, payload);
    k.res = await api("POST", "/v1/actions", payload);
  } catch (err) {
    k.error = err;
    return sendKey("refused");
  }
  applyConfirmedAction(ch.action);
  sendKey("stored");
  refresh().catch(() => {});
}

function showKeyBusy(k, on, note) {
  if (on) for (const button of $("key-main").querySelectorAll(".key-foot button")) button.disabled = true;
  else updateKeyButton(k);
  fill($("key-tap-note"), note || null);
}

// isRejectedSealedOffer reports whether a failed key-store run came from an
// immutable CLI-sealed offer whose secret failed validation (bad_request), so
// re-reading the same offer would loop on the exact same rejected secret.
function isRejectedSealedOffer(k) {
  return Boolean(k && k.offer && !k.offer.sealed && k.error instanceof PageError && k.error.code === "bad_request");
}

// openManualKeyEntry closes the rejected CLI offer view and opens the manual
// replace or add credential form with the offer's target/preset metadata.
// New MCP adds (OAuth or non-OAuth) cannot be entered via the manual custom
// form because that would strip gate "mcp".
function openManualKeyEntry(k) {
  if (!k.replaces && ((k.offer && k.offer.mcp_oauth) || (k.preset && k.preset.name === "mcp"))) return;
  closeKeyView({ dismiss: false });
  if (k.replaces) {
    openCredentialDialog(k.replaces);
    return;
  }
  const preset = k.preset && k.preset.name !== CUSTOM_PRESET && k.preset.name !== "mcp"
    ? (presetCache || []).find((x) => x.name === k.preset.name) || null
    : null;
  fillCredentialDialog(null);
  chooseCredential(preset);
  const form = $("credential-form");
  form.credential_id.value = assignedIdOf(k.id, credentialChoice);
  if (k.label) form.label.value = k.label;
  if (preset && hasTemplates(preset) && (k.offer.regions || []).length) {
    showTemplateFields(preset, { [offerParam(preset)]: k.offer.regions });
  }
  writeRules(form, keyRules(k));
  form.env.value = keyEnv(k).join(" ");
  if (k.offer.gate === LLM_GATE && form.llm_gate) {
    form.llm_gate.checked = true;
    setGate(LLM_GATE);
    syncLlmOptin();
  }
  syncJwtPlaceholderOptin();
  if ((k.placeholderFormat === "jwt" || k.offer.placeholder_format === "jwt") && form.jwt_placeholder && !form.jwt_placeholder.disabled) {
    form.jwt_placeholder.checked = true;
  }
  if (!preset || widenings(k.offer).length > 0) $("rules-details").open = true;
  showAgents(null, [...k.picked]);
  updateRulesSummary();
  saveCredentialDraft();
  showDialog($("credential-dialog"));
  focusCredentialDialog(null);
}

// One view per state of addKeyFlow. reading, done and gone fill the dialog
// whole, so nothing of the state before stays (R1); the prompt's states only
// change the foot under the button the person pressed.
const ADD_KEY_VIEWS = {
  reading: (k) => {
    $("key-dialog-title").textContent = "Store a key";
    fill($("key-main"), pageWait("Reading the key…", k));
  },
  // The read tap first (C302); once read, the run reads again.
  readFirst: (k) => {
    const flow = ak;
    fill($("key-main"),
      h("p", null, "First, show the vault's machines, to pick which get the key. Then you store it here, with a second tap."),
      h("p", null, h("button", { type: "button", id: "key-read", onclick: run(async () => {
        await readVault();
        if (ak !== flow) return;
        sendKey("read", newKeyRun(k.source));
        readKey(flow);
      }) }, "Show the machines")));
  },
  waitingForKey: renderKeyWaiting,
  handedToEdit: handToEdit,
  ready: (k, from) => {
    if (from === "reading" || from === "waitingForKey") renderKeyReady(k);
    else if (from === "prompting") {
      showKeyBusy(k, false, unlocksPrompt());
      if (offersStoreChoice(k.preset.gate, k.preset.name) && k.preset.gate === "cloudflare") renderKeyChoice(k);
    }
  },
  prompting: (k) => showKeyBusy(k, true, "Follow your device's passkey prompt."),
  storing: (k) => showKeyBusy(k, true, waitLine("Storing…", k)),
  done: (k) => {
    if (k.batch) {
      $("key-dialog-title").textContent = `Stored ${count(k.batch.length, "credential")}`;
      fill($("key-main"), h("div", { id: "key-done", tabindex: "-1" },
        h("ul", { class: "plain" }, k.res.credentials.map((c, i) => h("li", null, mono(c.id), ` (${k.batch[i].label}). `,
          c.tokens.length ? pickUp(c.tokens, keyEnv(k.batch[i])) : "No machine uses it yet."))),
        h("div", { class: "row" }, h("button", { type: "button", "data-close": "" }, "Done"))));
      $("key-done").focus();
      return;
    }
    const id = k.res.id;
    if (k.replaces) {
      const agents = [...new Set((k.res.tokens || []).map((t) => t.agent_id))];
      fill($("key-main"), h("div", { id: "key-done", tabindex: "-1" },
        h("p", { class: "done-line" }, loader(k, "done"), h("strong", null, `Replaced ${id}.`)),
        h("p", null, agents.length
          ? `Used by ${agents.join(", ")}. Its id, rules and placeholders stayed, so nothing changes on those machines.`
          : "No machine uses it yet."),
        h("div", { class: "row" }, h("button", { type: "button", "data-close": "" }, "Done"))));
      $("key-done").focus();
      return;
    }
    const env = keyAction(k).env;
    const choiceAllowed = offersStoreChoice(k.preset.gate, k.preset.name);
    const alreadyAllows = choiceAllowed && k.preset.gate === "cloudflare" && cloudflarePolicyAllows(k.cfPolicy);
    const next = !alreadyAllows && choiceAllowed && k.choice === "allow" ? storeChoiceNext(k.preset.gate, id) : null;
    const alreadyAllowsNote = alreadyAllows ? cloudflarePolicyStatusText(k.cfPolicy) : null;
    const oauthReturn = safeOAuthReturnHref(k.res && k.res.redirect_url);
    fill($("key-main"), h("div", { id: "key-done", tabindex: "-1" },
      h("p", { class: "done-line" }, loader(k, "done"), h("strong", null, `Stored as ${id}.`)),
      h("p", null, k.res.tokens.length ? pickUp(k.res.tokens, env) : "No machine uses it yet."),
      alreadyAllowsNote ? h("p", null, alreadyAllowsNote)
        : next ? h("p", null, "Default asks stay in force until you sign the policy on scro (one more passkey tap).") : null,
      h("div", { class: "row" },
        oauthReturn ? h("a", { class: "button", id: "key-oauth-return", href: oauthReturn, rel: "noreferrer" }, "Return to app") : null,
        next,
        k.res.tokens.length ? null : h("button", { type: "button", class: "secondary", onclick: () => {
          closeKeyView({ dismiss: false });
          mintFor([id]);
        } }, "Let a machine use it"),
        h("button", { type: "button", "data-close": "" }, "Done"))));
    $("key-done").focus();
    if (oauthReturn && !next && typeof window !== "undefined" && window.location && typeof window.location.replace === "function") {
      try {
        window.location.replace(oauthReturn);
      } catch {}
    }
  },
  failed: (k) => {
    showKeyBusy(k, true, "");
    const err = k.error;
    const text = err instanceof PageError ? err.message : String(err);
    const box = $("key-failed");
    if (k.batch) enableBatchReject();
    else {
      const reject = $("key-request-reject");
      if (reject) reject.disabled = false;
    }
    if (!k.batch && isRejectedSealedOffer(k)) {
      const cliCmd = k.replaces ? `scro key replace ${k.replaces.id}` : `scro key add ${(k.preset && k.preset.name) || "custom"}`;
      if (k.offer.mcp_oauth || (!k.replaces && k.preset && k.preset.name === "mcp")) {
        fill(box,
          h("p", { class: "danger-text" }, `Not stored: ${text}`),
          h("p", { class: "hint" }, "This offer's sealed secret cannot be changed. Run ", h("code", { translate: "no" }, cliCmd), " again."),
          h("p", null, h("button", { type: "button", "data-close": "" }, "Back to credentials")),
          h("details", { class: "error-details" }, h("summary", null, "Details"), h("p", { class: "code" }, h("code", { translate: "no" }, err.code))));
      } else {
        fill(box,
          h("p", { class: "danger-text" }, `Not stored: ${text}`),
          h("p", { class: "hint" }, "This offer's sealed secret cannot be changed. Enter a valid key here, or run ", h("code", { translate: "no" }, cliCmd), " again."),
          h("div", { class: "row" },
            h("button", { type: "button", id: "key-enter-manual", onclick: () => openManualKeyEntry(k) }, k.replaces ? "Enter new secret manually" : "Enter key manually"),
            h("button", { type: "button", class: "secondary", "data-close": "" }, "Back to credentials")),
          h("details", { class: "error-details" }, h("summary", null, "Details"), h("p", { class: "code" }, h("code", { translate: "no" }, err.code))));
      }
      box.hidden = false;
      return;
    }
    fill(box,
      h("p", { class: "danger-text" }, `Not stored: ${text}`),
      h("p", null, h("button", { type: "button", onclick: () => {
        const flow = ak;
        sendKey("restart", newKeyRun(k.source));
        readKey(flow);
      } }, "Start again")),
      h("details", { class: "error-details" }, h("summary", null, "Details"), h("p", { class: "code" }, h("code", { translate: "no" }, err instanceof PageError ? err.code : "error"))));
    box.hidden = false;
    if (k.batch) box.focus();
  },
  rejected: (k) => {
    stopKeyPoll();
    $("key-dialog-title").textContent = k.batch ? `Rejected ${count(k.batch.length, "credential")}` : "Rejected";
    fill($("key-main"), h("div", { id: "key-done", tabindex: "-1" },
      h("p", null, "Nothing was stored."),
      h("div", { class: "row" }, h("button", { type: "button", "data-close": "" }, "Done"))));
    $("key-done").focus();
    loadKeys().catch(showError);
  },
  gone: (k) => {
    stopKeyPoll();
    $("key-dialog-title").textContent = "Store a key";
    const r = k.request;
    fill($("key-main"),
      h("p", null, r && r.delete_of
        ? `This request is closed: ${r.delete_of} was deleted, it was rejected, it was not answered by ${clock(r.expires_at)}, or the vault locked.`
        : r
        ? `This request is closed: ${requesterName(r)} has ${v.withArticle(r.title)} key, it was rejected, it was not answered by ${clock(r.expires_at)}, or the vault locked.`
        : "This offer no longer waits: it was stored or rejected, it was not stored within 10 minutes of sending, or the vault locked."),
      h("p", null, h("button", { type: "button", "data-close": "" }, "Back to credentials")));
  },
  dismissed: (k) => {
    stopKeyPoll();
    renderKeysWaiting();
    if (k.offer && !k.offer.sealed) {
      const o = k.offer;
      notice(`The ${offerNoun(o)} from ${senderName(o)} ${o.batch ? "wait" : "waits"} until ${clock(o.expires_at)}, or until you lock the vault. Review ${o.batch ? "them" : "it"} under Waiting.`);
    } else if (k.request) {
      notice(`${requesterName(k.request)}'s request for ${v.withArticle(k.request.title)} key stays open until ${clock(k.request.expires_at)}, or until you lock the vault.`);
    }
  },
};
for (const state of Object.keys(addKeyFlow.table)) {
  if (typeof ADD_KEY_VIEWS[state] !== "function") throw new Error(`the store-a-key flow has no view for ${state}`);
}

// initKeyView wires Back and [data-close] buttons on the store-a-key view.
function initKeyView() {
  $("key-view-back").addEventListener("click", () => closeKeyView());
  $("key-view").addEventListener("click", (ev) => {
    const closer = ev.target instanceof Element ? ev.target.closest("[data-close]") : null;
    if (!closer || busy) return;
    closeKeyView({ dismiss: false });
  });
}

// ---- change-credentials flow: request-key by ids (docs/design/credential-prompts.md §5.2) ----

let cc = null;
let ccChallengeTimer = null;

function newChangeCredsRun(requestId) {
  return { requestId, request: null, token: null, picked: new Set(), ch: null, error: null, res: null };
}

function sendChangeCreds(event, data = cc.data) {
  const from = cc.state;
  cc.state = changeCredentialsFlow.step(from, event);
  cc.data = data;
  const root = $("change-creds-view");
  root.dataset.event = event;
  root.dataset.state = cc.state;
  CHANGE_CREDS_VIEWS[cc.state](data, from);
}

function openChangeCredentials(requestId) {
  clearTimeout(ccChallengeTimer);
  if (ak) closeKeyView({ dismiss: false });
  cc = { state: changeCredentialsFlow.initial, data: newChangeCredsRun(requestId) };
  const root = $("change-creds-view");
  delete root.dataset.event;
  root.dataset.state = cc.state;
  CHANGE_CREDS_VIEWS.reading(cc.data);
  showView();
  layerOpened(root, () => closeChangeCredsView({ fromPop: true }));
  window.scrollTo(0, 0);
  $("change-creds-title").focus({ preventScroll: true });
  readChangeCreds(cc);
}

function closeChangeCredsView({ dismiss = true, fromPop = false } = {}) {
  if (!cc) return true;
  if (cc.state === "prompting" || cc.state === "saving") return false;
  clearTimeout(ccChallengeTimer);
  const root = $("change-creds-view");
  const was = cc;
  if (dismiss && was.state === "ready") {
    sendChangeCreds("dismiss");
  }
  cc = null;
  if (!fromPop) layerClosed(root);
  showView();
  if (/^#request=/.test(location.hash)) {
    replaceHashAfterPop = "#credentials";
    queueSync();
  }
  return true;
}

function changeCredsAction(c) {
  const stored = c.token.credentials;
  const picked = [...c.picked];
  const ids = [...stored.filter((id) => picked.includes(id)), ...picked.filter((id) => !stored.includes(id))];
  return { kind: "token.set_credentials", id: c.token.id, credentials: ids, request: c.requestId, stamp: c.token.stamp };
}

function changeCredsDiff(c) {
  const stored = new Set(c.token.credentials);
  const added = [...c.picked].filter((id) => !stored.has(id));
  const removed = c.token.credentials.filter((id) => !c.picked.has(id));
  return { added, removed };
}

function changeCredsLine(c) {
  const { added, removed } = changeCredsDiff(c);
  if (!added.length && !removed.length) return `No change to ${machineName(c.token)}'s credentials.`;
  if (added.length && removed.length) return `Lets ${machineName(c.token)} use ${added.length} more and stop using ${removed.length}.`;
  if (added.length) return `Lets ${machineName(c.token)} use ${added.length} more.`;
  return `${machineName(c.token)} stops using ${andList(removed.map((id) => rm.reveal(credLabelOrId(id))))}. The vault keeps ${removed.length === 1 ? "it" : "them"}.`;
}

function changeCredsButtonLabel(c) {
  const { added, removed } = changeCredsDiff(c);
  if (added.length && removed.length) return `Add ${added.length}, remove ${removed.length} with passkey`;
  if (added.length) return `Add ${added.length} with passkey`;
  if (removed.length) return `Remove ${removed.length} with passkey`;
  return "No change";
}

function changeCredsPrompt(c) {
  const { added } = changeCredsDiff(c);
  return added.length ? `Then confirm with a passkey that unlocks: ${unlocksPasskeys().map((p) => p.name).join(", ")}.` : "Then confirm with your passkey. Any passkey on this vault can sign it.";
}

async function prepareChangeCreds(c) {
  clearTimeout(ccChallengeTimer);
  c.ch = null;
  const { added, removed } = changeCredsDiff(c);
  updateChangeCredsFooter(c);
  if (!added.length && !removed.length) return;
  const action = changeCredsAction(c);
  const want = v.canonicalize(action);
  const ch = await challengeFor(action);
  if (!cc || cc.data !== c || cc.state !== "ready") return;
  if (v.canonicalize(changeCredsAction(c)) !== want) return;
  c.ch = { ...ch, action };
  updateChangeCredsFooter(c);
  ccChallengeTimer = setTimeout(() => {
    if (cc && cc.data === c && cc.state === "ready") prepareChangeCreds(c).catch(showError);
  }, 90_000);
}

async function renderChangeCredsFold(c) {
  const { rows } = await describeAction(changeCredsAction(c));
  if (cc && cc.data === c) fill($("cc-fold-rows"), factList(rows));
}

function updateChangeCredsFooter(c) {
  const line = $("cc-line");
  const btn = $("cc-save");
  const note = $("cc-tap-note");
  if (!line || !btn || !note) return;
  const { added, removed } = changeCredsDiff(c);
  line.textContent = changeCredsLine(c);
  btn.textContent = changeCredsButtonLabel(c);
  const action = changeCredsAction(c);
  const ready = (added.length > 0 || removed.length > 0) && c.ch !== null && v.canonicalize(c.ch.action) === v.canonicalize(action);
  btn.disabled = !ready;
  note.textContent = added.length || removed.length ? changeCredsPrompt(c) : "";
}

function showChangeCredsBusy(c, on, note) {
  const btn = $("cc-save");
  const el = $("cc-tap-note");
  const reject = $("cc-reject");
  if (btn) btn.disabled = on || !c.ch;
  if (reject) reject.disabled = on && cc.state !== "failed";
  if (el) fill(el, note || null);
  if (!on) updateChangeCredsFooter(c);
}

async function readChangeCreds(flow) {
  const c = flow.data;
  const live = () => cc === flow && flow.data === c;
  const gone = (err) => {
    if (live()) sendChangeCreds("gone");
    if (err && (!(err instanceof PageError) || err.code !== "not_found")) showError(err);
  };
  try {
    const lists = await Promise.all([readList("/v1/tokens"), readList("/v1/credentials")]);
    if (lists.includes(null)) return live() && sendChangeCreds("unread");
    tokens = lists[0].tokens;
    credentials = lists[1].credentials;
    retiredIds = lists[1].retired_credential_ids || [];
    c.request = await api("GET", `/v1/credential-requests/${c.requestId}`);
    if (c.request.answered) return live() && sendChangeCreds("gone");
    c.token = tokens.find((t) => t.id === c.request.token_id) || null;
    if (!c.token) return live() && sendChangeCreds("gone");
  } catch (err) {
    return gone(err);
  }
  if (!live()) return;
  const next = new Set(c.token.credentials);
  for (const id of c.request.credentials || []) next.add(id);
  for (const id of c.request.release || []) next.delete(id);
  c.picked = next;
  sendChangeCreds("ready");
}

// renderChangeCredsRow is a credential's box: ticked, the machine uses it. With
// removes, in a request that only releases, ticked takes it away.
function renderChangeCredsRow(c, id, onToggle, removes = false) {
  const cred = credentials.find((x) => x.id === id);
  const input = h("input", {
    type: "checkbox",
    checked: c.picked.has(id) !== removes,
    onchange: () => {
      if (input.checked !== removes) c.picked.add(id);
      else c.picked.delete(id);
      sendChangeCreds("change");
      onToggle();
    },
  });
  return h("label", { class: "check" },
    input,
    h("span", null,
      cred && cred.label ? [h("strong", null, cred.label), " ", h("span", { class: "mono meta", translate: "no" }, id)] : h("span", { class: "mono", translate: "no" }, id)));
}

function renderChangeCredsReady(c) {
  const r = c.request;
  const t = c.token;
  const addIds = r.credentials || [];
  const removeIds = r.release || [];
  const releaseOnly = !addIds.length;
  $("change-creds-title").textContent = releaseOnly ? `Remove credentials from ${machineName(t)}` : `Change ${machineName(t)}'s credentials`;
  const named = new Set([...addIds, ...removeIds]);
  const otherCreds = credentials.filter((x) => !named.has(x.id));
  const otherSummary = h("summary", null, "");
  const updateOtherSummary = () => {
    let on = 0;
    let off = 0;
    for (const x of otherCreds) {
      if (c.picked.has(x.id)) on++;
      else off++;
    }
    otherSummary.textContent = `Other credentials: ${on} stay on, ${off} off`;
  };
  const onToggle = () => {
    updateOtherSummary();
    prepareChangeCreds(c).catch(showError);
    renderChangeCredsFold(c).catch(showError);
  };
  updateOtherSummary();
  const save = h("button", { type: "button", id: "cc-save", disabled: true, onclick: run(() => saveChangeCreds(c)) }, changeCredsButtonLabel(c));
  fill($("change-creds-main"),
    h("p", { class: "meta" }, `${machineName(t)} asked at ${clock(r.asked_at)}.`),
    addIds.length ? h("fieldset", null, h("legend", null, "Add"), h("div", { class: "checks" }, addIds.map((id) => renderChangeCredsRow(c, id, onToggle)))) : null,
    removeIds.length ? h("fieldset", null, h("legend", null, "Remove"), h("div", { class: "checks" }, removeIds.map((id) => renderChangeCredsRow(c, id, onToggle, releaseOnly)))) : null,
    otherCreds.length ? h("details", { class: "fold" }, otherSummary, h("div", { class: "checks" }, otherCreds.map((x) => renderChangeCredsRow(c, x.id, onToggle)))) : null,
    foldDialog("cc-signed", "Everything the passkey signs", h("div", { id: "cc-fold-rows" })),
    h("div", { class: "key-foot-meta" },
      h("p", { id: "cc-line" }),
      h("p", { class: "hint", id: "cc-tap-note" }),
      h("div", { id: "cc-failed", hidden: true })),
    h("footer", { class: "tap-foot key-foot" },
      h("div", { class: "row" }, save,
        h("button", { type: "button", class: "secondary", id: "cc-reject", onclick: run(async () => {
          await rejectKeyRequest(c.requestId);
          if (cc && cc.data === c) sendChangeCreds("reject");
        }) }, "Reject"))));
  updateChangeCredsFooter(c);
  prepareChangeCreds(c).catch(showError);
  renderChangeCredsFold(c).catch(showError);
}

async function saveChangeCreds(c) {
  const ch = c.ch;
  if (!ch || v.canonicalize(ch.action) !== v.canonicalize(changeCredsAction(c))) return;
  const { added } = changeCredsDiff(c);
  const prompt = getAssertion(ch.challenge, added.length ? unlocksIds() : passkeyIds());
  sendChangeCreds("tap");
  let cred;
  try {
    cred = await prompt;
  } catch (err) {
    if (err && err.name === "NotAllowedError") return sendChangeCreds("cancelled");
    throw err;
  }
  sendChangeCreds("signed");
  try {
    const payload = { action: ch.action, nonce: ch.nonce, assertion: assertionJSON(cred) };
    await attachActionDeviceProof(ch.action, ch.nonce, payload);
    c.res = await api("POST", "/v1/actions", payload);
  } catch (err) {
    c.error = err;
    return sendChangeCreds("refused");
  }
  sendChangeCreds("saved");
  refresh().catch(() => {});
}

function credLabelOrId(id) {
  const cred = credentials.find((x) => x.id === id);
  return cred && cred.label ? cred.label : id;
}

function summarizeUsed(ids, requestedAdd) {
  if (!ids.length) return "no credentials";
  const lead = requestedAdd.filter((id) => ids.includes(id)).map(credLabelOrId);
  const rest = ids.length - lead.length;
  if (!lead.length) return ids.map(credLabelOrId).join(", ");
  if (rest <= 0) return lead.join(", ");
  return `${lead.join(", ")} and ${count(rest, "other")}`;
}

const CHANGE_CREDS_VIEWS = {
  reading: (c) => {
    $("change-creds-title").textContent = "Change credentials";
    fill($("change-creds-main"), pageWait("Reading the request…", c));
  },
  readFirst: (c) => {
    const flow = cc;
    fill($("change-creds-main"),
      h("p", null, "First, show the vault's machines and credentials. Then you sign the change here, with a second tap."),
      h("p", null, h("button", { type: "button", id: "cc-read", onclick: run(async () => {
        await readVault();
        if (cc !== flow) return;
        sendChangeCreds("read", newChangeCredsRun(c.requestId));
        readChangeCreds(flow);
      }) }, "Show the machines")));
  },
  ready: (c, from) => {
    if (from === "reading") renderChangeCredsReady(c);
    else if (from === "prompting") showChangeCredsBusy(c, false, changeCredsPrompt(c));
  },
  prompting: (c) => showChangeCredsBusy(c, true, "Follow your device's passkey prompt."),
  saving: (c) => showChangeCredsBusy(c, true, waitLine("Saving…", c)),
  done: (c) => {
    const list = (c.res && c.res.credentials) || [];
    fill($("change-creds-main"), h("div", { id: "cc-done", tabindex: "-1" },
      h("p", { class: "done-line" }, loader(c, "done"),
        h("span", null, `${machineName(c.token)} now uses ${summarizeUsed(list, (c.request && c.request.credentials) || [])}. It picks up the names at its next scro run.`)),
      h("div", { class: "row" }, h("button", { type: "button", "data-close": "" }, "Done"))));
    $("cc-done").focus();
  },
  failed: (c) => {
    showChangeCredsBusy(c, true, "");
    const err = c.error;
    const text = err instanceof PageError ? err.message : String(err);
    const box = $("cc-failed");
    fill(box,
      h("p", { class: "danger-text" }, `Not saved: ${text}`),
      h("p", null, h("button", { type: "button", onclick: () => {
        const flow = cc;
        sendChangeCreds("restart", newChangeCredsRun(c.requestId));
        readChangeCreds(flow);
      } }, "Start again")),
      h("details", { class: "error-details" }, h("summary", null, "Details"), h("p", { class: "code" }, h("code", { translate: "no" }, err instanceof PageError ? err.code : "error"))));
    box.hidden = false;
  },
  rejected: (c) => {
    clearTimeout(ccChallengeTimer);
    $("change-creds-title").textContent = "Rejected";
    fill($("change-creds-main"), h("div", { id: "cc-done", tabindex: "-1" },
      h("p", null, `${machineName(c.token)} keeps the credentials it has.`),
      h("div", { class: "row" }, h("button", { type: "button", "data-close": "" }, "Done"))));
    $("cc-done").focus();
    loadKeys().catch(showError);
  },
  gone: (c) => {
    clearTimeout(ccChallengeTimer);
    $("change-creds-title").textContent = "Change credentials";
    const r = c.request;
    fill($("change-creds-main"),
      h("p", null, r
        ? `This request is closed: ${requesterName(r)}'s list already matches it, it was rejected, it was not decided by ${clock(r.expires_at)}, or the vault locked.`
        : "This request is closed: it was not decided within an hour, or the vault locked."),
      h("p", null, h("button", { type: "button", "data-close": "" }, "Back to credentials")));
  },
  dismissed: (c) => {
    clearTimeout(ccChallengeTimer);
    renderKeysWaiting();
    if (c.request) {
      notice(`${requesterName(c.request)}'s credential change request stays open until ${clock(c.request.expires_at)}, or until you lock the vault.`);
    }
  },
};
for (const state of Object.keys(changeCredentialsFlow.table)) {
  if (typeof CHANGE_CREDS_VIEWS[state] !== "function") throw new Error(`the change-credentials flow has no view for ${state}`);
}

function initChangeCredsView() {
  $("change-creds-back").addEventListener("click", () => closeChangeCredsView());
  $("change-creds-view").addEventListener("click", (ev) => {
    const closer = ev.target instanceof Element ? ev.target.closest("[data-close]") : null;
    if (!closer || busy) return;
    closeChangeCredsView({ dismiss: false });
  });
}

// ---- credential requests: an agent asks for a key (docs/design/key-onboarding.md §4.4, §6.5) ----

// answeringOffer is the waiting offer that answers the request requestId
// names, as the vault listener reads it, or null.
async function answeringOffer(requestId) {
  const { offers: list } = await api("GET", "/v1/credential-offers");
  const o = list.find((x) => x.answers === requestId);
  return o || null;
}

// storedOfPreset is a stored credential on a host of preset p that the
// token asking request r does not use, with every name r asks for,
// which "Let it use this" offers that token; none for a preset with host
// templates.
function storedOfPreset(p, r, token) {
  if (hasTemplates(p)) return null;
  const hosts = new Set(allowAndAsk(p).map((x) => x.host));
  const env = requestEnv(r);
  const wantJWT = r.placeholder_format === "jwt";
  return credentials.find((c) => allowAndAsk(c).some((x) => hosts.has(x.host)) && !(token && token.credentials.includes(c.id))
    && env.every((n) => (c.env || []).includes(n))
    && isJwtPlaceholder(c.placeholder) === wantJWT) || null;
}

// The request's screen reads it every 2 s while visible: an offer that
// answers it fills the store screen; answered or closed, it is gone (R4).
let keyPollTimer = 0;
function stopKeyPoll() {
  clearInterval(keyPollTimer);
  keyPollTimer = 0;
}

async function pollKeyRequest(flow) {
  const k = flow.data;
  const live = () => ak === flow && flow.data === k && ak.state === "waitingForKey";
  if (document.hidden || busy) return;
  try {
    const r = await api("GET", `/v1/credential-requests/${k.source.requestId}`);
    if (!live()) return;
    if (r.answered) return sendKey("gone");
    const o = await answeringOffer(k.source.requestId);
    if (!o || !live()) return;
    const credsList = await readCurrent(() => readList("/v1/credentials"));
    if (!live()) return;
    if (credsList) {
      credentials = credsList.credentials;
      retiredIds = credsList.retired_credential_ids || [];
    }
    if (!live()) return;
    await takeOffer(k, o);
    k.picked = new Set(k.proposed);
    if (live()) sendKey("offer");
  } catch (err) {
    if (!live()) return;
    if (err instanceof PageError && err.code === "not_found") sendKey("gone");
    else showError(err);
  }
}

// flyToken strips the FlyV1 or Bearer scheme word a Fly.io token is pasted
// with, as fly tokens create prints it: the proxy process stores the
// macaroons alone and refuses any other secret on a flyv1 injection, which
// writes the word itself (docs/design/fly.md §5.1).
function flyToken(secret) {
  let s = secret.trim();
  for (let m = /^(flyv1|bearer)\s+/i.exec(s); m; m = /^(flyv1|bearer)\s+/i.exec(s)) s = s.slice(m[0].length).trim();
  return s;
}

// customOffer is what a custom request proposes, in the members a custom credential offer has.
const customOffer = (c) => ({ preset: CUSTOM_PRESET, hosts: c.hosts, allow: c.allow, ask: c.ask, deny: c.deny, inject: c.inject, fields: [] });

// pasteKey seals a key pasted on this page to the seal key for the run's
// credential id: the store screen then signs a credential.add with it.
async function pasteKey(k, field) {
  const secret = k.request.preset === "fly" ? flyToken(field.value) : field.value.trim();
  if (!secret) throw new PageError("bad_request", "paste the key");
  const slackProblem = k.preset.gate === "slack" ? slackTokenProblem(k.preset.placeholder, secret) : "";
  if (slackProblem) throw new PageError("bad_request", slackProblem);
  if (!status.seal_key) throw new PageError("vault_locked", "storing a key needs an unlocked vault");
  const { enc, ciphertext } = await v.sealForAdd(v.fromB64u(status.seal_key), k.id, secret);
  field.value = "";
  field._resetSecretMask?.();
  const r = k.request;
  k.offer = { pasted: true, sealed: { enc: v.b64u(enc), ciphertext: v.b64u(ciphertext) }, sealed_sha256: await v.sealedSha256(enc, ciphertext),
    length: secret.length, title: r.title, preset: r.preset, regions: [], allow: [], drop_deny: [], env: requestEnv(r), for: [r.agent_id],
    placeholder_format: k.placeholderFormat || "",
    ...(r.custom ? customOffer(r.custom) : {}) };
  if (ak && ak.data === k && ak.state === "waitingForKey") sendKey("pasted");
}

// requestPage is the page a credential request asked for, which the proxy
// process built from the agent's params on its preset's own base: a link
// under the origin of the preset's secret page only, since an agent wrote
// the request. Null for none.
function requestPage(r, p) {
  const origin = typeof p.secret_page === "string" ? /^https:\/\/[a-z0-9.-]+\//.exec(p.secret_page) : null;
  return origin && typeof r.secret_page === "string" && r.secret_page.startsWith(origin[0]) ? r.secret_page : null;
}

// requestEnv are the placeholder names a credential request asks its key
// to take (scro request-key --env), each by D150, since an agent wrote
// them; [] for the preset's.
const requestEnv = (r) => (r.env || []).filter((n) => v.ENV_NAME.test(n));

// shellWord is s as one shell word: bare when it holds only characters a
// shell leaves alone, else in single quotes.
const shellWord = (s) => (/^[A-Za-z0-9_.,:/@%+=-]+$/.test(s) ? s : `'${s.replace(/'/g, "'\\''")}'`);

// addKeyCommand is the scro add-key command that answers request r with the
// label the person typed; LABEL until they type one, since add-key needs a
// label.
const addKeyCommand = (p, r, label) =>
  [
    `scro key add ${p.name}`,
    ...(anyHost(p) ? ["--host HOST"] : oneValueParam(p) === ACCOUNT ? ["--account ACCOUNT_ID"] : []),
    `--label ${label ? shellWord(label) : "LABEL"}`,
    ...requestEnv(r).map((n) => `--env ${n}`),
    ...(r.placeholder_format === "jwt" ? ["--placeholder-format", "jwt"] : []),
  ].join(" ");

// rejectKeyRequest ends a change, custom or delete request. It needs no tap: nothing changes.
const rejectKeyRequest = (id) => api("DELETE", `/v1/credential-requests/${id}`);

// renderCustomWaiting is the screen of a custom request: everything the agent
// proposes in red, then the field the person pastes the key into. The store
// screen shows the same again, with the confirmation the tap needs.
function renderCustomWaiting(k) {
  const r = k.request;
  $("key-dialog-title").textContent = "Add a custom key";
  const field = h("input", { id: "key-paste", type: "password", autocomplete: "off", spellcheck: "false", autocapitalize: "none" });
  fill($("key-main"),
    h("p", null, `${requesterName(r)} proposed all of this at ${clock(r.asked_at)}.`),
    uncheckedText(rm.reveal(r.custom.label), "Label from the agent"),
    r.placeholder_format === "jwt" ? factList([["Placeholder format", mono("jwt")]]) : null,
    h("section", { class: "tap-danger", "aria-labelledby": "key-danger-title" },
      h("h2", { id: "key-danger-title" }, "Everything this key reaches"),
      factList(widenings({ ...customOffer(r.custom), env: requestEnv(r) }))),
    h("div", { class: "field" }, h("label", { for: "key-paste" }, "Paste the key"),
      h("div", { class: "control-row" },
        h("div", { class: "secret-wrap" }, field, secretToggleButton(field, "key")),
        h("button", { type: "button", id: "key-paste-use", onclick: run(() => pasteKey(k, field)) }, "Use this key"))),
    egressBox(),
    h("footer", { class: "tap-foot key-foot" }, h("div", { class: "row" }, keyRequestReject(k))));
}

// keyRequestReject is the No of a custom request, on both of its screens.
const keyRequestReject = (k) => h("button", { type: "button", class: "secondary", id: "key-request-reject", onclick: run(async () => {
  if (!ak || ak.data !== k || !["waitingForKey", "ready", "failed"].includes(ak.state)) return;
  await rejectKeyRequest(k.request.request_id);
  if (ak && ak.data === k) sendKey("reject");
}) }, "Reject");

// openDeleteRequest shows the tap that deletes the credential an agent asked
// to delete, with why it asks and each machine that loses it, or Reject.
async function openDeleteRequest(r) {
  const lists = await readCurrent(() => Promise.all([readList("/v1/tokens"), readList("/v1/credentials"), readList("/v1/jwt-trusts")]));
  if (lists.includes(null)) return;
  tokens = lists[0].tokens;
  credentials = lists[1].credentials;
  jwtTrusts = lists[2].jwt_trusts || [];
  const c = credentials.find((x) => x.id === r.delete_of);
  if (!c) throw new PageError("not_found", `${r.delete_of} is already deleted`);
  try {
    await deleteCredential(c.id, {
      decline: "Reject",
      request: r.request_id,
      title: `Delete ${c.label ? rm.reveal(c.label) : c.id}?`,
      rows: [
        ["Asked by", mono(requesterName(r))],
        ["Reason", uncheckedText(rm.reveal(r.reason))],
      ],
    });
  } catch (err) {
    if (!(err instanceof Declined)) throw err;
    await rejectKeyRequest(r.request_id);
    notice(`Rejected. ${c.id} stays.`);
  }
  await loadKeys();
}

function renderKeyWaiting(k) {
  if (k.request.custom) {
    renderCustomWaiting(k);
    return pollWhileWaiting();
  }
  const r = k.request;
  const p = k.preset;
  $("key-dialog-title").textContent = `Add ${v.withArticle(r.title)} key`;
  const rot = ROTATION[p.name];
  const asked = requestPage(r, p);
  const page = asked ? externalLink(asked, `${r.title}'s key page with ${requesterName(r)}'s permissions`)
    : rot ? externalLink(rot.href, rot.label) : typeof p.secret_page === "string" && p.secret_page.startsWith("https://") ? externalLink(p.secret_page, `${r.title}'s key page`) : r.title;
  const copy = SECRET_PAGE_COPY[p.name] || {};
  const token = tokens.find((t) => t.id === r.token_id);
  const stored = storedOfPreset(p, r, token);
  const field = h("input", { id: "key-paste", type: "password", autocomplete: "off", spellcheck: "false", autocapitalize: "none" });
  const label = h("input", { id: "key-request-label", name: "label", autocomplete: "off", required: true, value: k.label });
  const command = h("div", { id: "key-command" });
  const showCommand = () => fill(command, codeBox("Command", "Copy the command", addKeyCommand(p, r, k.label)));
  label.addEventListener("input", () => {
    k.label = label.value.trim();
    showCommand();
  });
  showCommand();
  fill($("key-main"),
    h("p", null, `${requesterName(r)} asked at ${clock(r.asked_at)}.`),
    r.placeholder_format === "jwt" ? factList([["Placeholder format", mono("jwt")]]) : null,
    h("div", { class: "field" }, h("label", { for: "key-request-label" }, "Label"), label),
    copy.warning ? h("div", { class: "banner warn", id: "key-request-warning" }, h("p", null, copy.warning), h("p", null, copy.instead.request)) : null,
    egressBox(p),
    h("p", null, "On your computer, make a key at ", page, ", then run"),
    command,
    copy.steps ? h("details", { class: "help", id: "key-steps" }, h("summary", null, "How to make the key"), h("p", { class: "hint" }, copy.steps)) : null,
    h("p", { class: "hint" }, "This page fills in when it arrives."),
    ownFields(p) ? null : h("div", { class: "field" }, h("label", { for: "key-paste" }, "Or paste it here"),
      h("div", { class: "control-row" },
        h("div", { class: "secret-wrap" }, field, secretToggleButton(field, "key")),
        h("button", { type: "button", class: "secondary", id: "key-paste-use", onclick: run(() => pasteKey(k, field)) }, "Use this key"))),
    stored && token && setCredentialsOn() ? h("p", null, `Or let ${requesterName(r)} use `, credentialName(stored), " ",
      h("button", { type: "button", class: "secondary small", id: "key-use-stored", onclick: () => {
        k.stored = stored;
        sendKey("useStored");
      } }, "Let it use this")) : null);
  pollWhileWaiting();
}

function pollWhileWaiting() {
  stopKeyPoll();
  const flow = ak;
  keyPollTimer = setInterval(() => pollKeyRequest(flow), 2000);
}

// handToEdit opens Edit credentials of the asking token with the stored
// credential ticked: the change keeps D92's second confirmation.
function handToEdit(k) {
  stopKeyPoll();
  const t = tokens.find((x) => x.id === k.request.token_id);
  closeKeyView({ dismiss: false });
  openEditTokenDialog(t);
  const box = $("edit-token-credentials").querySelector(`input[name=credential][value="${CSS.escape(k.stored.id)}"]`);
  if (box && !box.checked) box.click();
}

async function removePasskey(p) {
  const res = await signed({ kind: "passkey.remove", credential_id: p.credential_id }, {
    contextRows: [["Passkey", `${p.name} (${p.kind})`]],
    intro: p.kind === "unlocks" ? null : APPROVES_ONLY_INTROS["passkey.remove"],
    needsUnlocks: "add or remove a passkey",
  });
  if (res && res.pending) return pendingNotice(`remove passkey ${p.name}`, res.pending);
  notice(`Passkey ${p.name} removed.`);
}

async function changeRecoveryRole(p) {
  const kind = p.recovery ? "passkey.recovery_disable" : "passkey.recovery_enable";
  const separateKey = "Use a separate security key you keep away from this device.";
  const res = await signed({ kind, credential_id: p.credential_id }, {
    contextRows: [["Passkey", p.name]],
    needsUnlocks: "change the recovery role",
    warning: p.recovery ? undefined : platformPasskeys.has(p.credential_id) ? `This passkey reports that it belongs to a platform authenticator. ${separateKey}` : separateKey,
  });
  pendingNotice(p.recovery ? `turn off the recovery role for ${p.name}` : `set up ${p.name} as a recovery passkey`, res.pending);
}

// ---- security changes (C289, docs/design/recovery.md §6.2) ----

// pendingNotice says that a passkey change waits the security delay, and
// when it can finish. Every device and the ntfy topic get a notice of it.
function pendingNotice(what, pending) {
  notice(`Waiting: ${what}. You can finish after ${fmtTime(pending.earliest_finish_at)}, with the same passkey. Any passkey can cancel it while it waits.`);
}

// changeWhat names what a waiting passkey change does. The name of a passkey
// it adds came from whoever started it or opened its passkey offer, so until
// the add finishes the page shows that name apart, as text scro did not check.
const changeWhat = (c) => ({
  "passkey.add": "adding a passkey",
  "passkey.remove": `removing passkey ${c.target_name}`,
  "passkey.recovery_enable": `setting up ${c.target_name} as a recovery passkey`,
  "passkey.recovery_disable": `turning off the recovery role for ${c.target_name}`,
})[c.kind];
const addedName = (c, note) => (c.kind === "passkey.add" ? uncheckedText(rm.reveal(c.target_name), note, PASSKEY_NAME_EXPLANATION) : null);

// renderSecurityChanges shows each passkey change that waits: who started
// it, what it does and when it can finish, with Cancel, which any passkey
// signs, and Finish, which only the passkey that started it signs.
function renderSecurityChanges(s) {
  const el = $("security-changes");
  const changes = s.security_changes || [];
  el.hidden = !changes.length;
  const unlocked = s.vault === "unlocked";
  fill(el, ...changes.map((c) => {
    const due = Date.parse(c.earliest_finish_at) <= Date.now();
    return h("div", { class: "security-change" },
      h("p", null, h("strong", null, `${c.signer_name} started ${changeWhat(c)}`), ` at ${fmtTime(c.started_at)}. `,
        due ? `It can finish until ${fmtTime(c.latest_finish_at)}.` : `It can finish after ${fmtTime(c.earliest_finish_at)}, in ${roundedLeft(c.earliest_finish_at)}.`,
        " Not you? Cancel it."),
      addedName(c, "Unverified name"),
      h("div", { class: "row" },
        h("button", { type: "button", class: "secondary small", onclick: run(() => cancelChange(c)) }, "Cancel"),
        h("button", { type: "button", class: "secondary small", disabled: !unlocked || !due, onclick: run(() => finishChange(c)) }, "Finish")));
  }));
}

const changeRows = (c) => [["Change", `${c.signer_name} ${changeWhat(c)}`], ...(c.kind === "passkey.add" ? [["Passkey name", addedName(c, "Unverified name")]] : []), ["Started", fmtTime(c.started_at)]];

async function cancelChange(c) {
  await signed({ kind: "security.cancel", id: c.id }, { contextRows: changeRows(c) });
  notice(`Cancelled: ${c.signer_name} ${changeWhat(c)}.`);
}

async function finishChange(c) {
  await signed({ kind: "security.finish", id: c.id }, { contextRows: changeRows(c), only: c.signer });
  notice({
    "passkey.add": `Finished: passkey ${c.target_name} added.`,
    "passkey.remove": `Finished: passkey ${c.target_name} removed.`,
    "passkey.recovery_enable": `${c.target_name} enrolled for recovery.`,
    "passkey.recovery_disable": `Recovery role turned off for ${c.target_name}.`,
  }[c.kind]);
}

// ---- gate ceremonies (docs/vault-relay.md) ----

// The UI origin hands one tap to this page in the URL fragment, e.g.
// #approval=<id> (ui-merge.md §3). The page reads the render model through
// the relay, checks it and what the proxy process holds, shows what the
// passkey signs, computes the digest and builds the assertion options itself,
// and finishes through the relay. Gate text is text: every string goes in
// through h(), which appends text nodes only.

const CEREMONY_TEXT = {
  approval: {
    title: "Approve a request",
    // None: what the request does comes first, then the tap (D1).
    lede: "",
    approve: "Approve once with passkey",
  },
  // An approval group (C487) or generalized batch: its title and button name the count.
  "approval.group": {
    title: "Approve requests",
    lede: "",
    approve: "Approve all with passkey",
  },
  "approval.batch": {
    title: "Approve requests",
    lede: "",
    approve: "Approve all with passkey",
  },
  "policy.version": {
    title: "Change the policy",
    lede: "",
    approve: "Change the policy with passkey",
  },
  "branch.unfreeze": {
    title: "Unfreeze a branch",
    lede: "Unfreeze only if nothing will merge what the branch holds.",
    approve: "Unfreeze with passkey",
  },
  "audit.export": {
    title: "Export audit history",
    lede: "One-off frozen snapshot, collectible once within 15 minutes.",
    approve: "Approve export with passkey",
  },
  "bundle.template": {
    title: "Sign bundle template",
    lede: "",
    approve: "Sign template with passkey",
  },
  "bundle.activate": {
    title: "Activate bundle",
    lede: "",
    approve: "Activate grants with passkey",
  },
  "bundle.remove": {
    title: "Remove bundle template",
    lede: "",
    approve: "Remove template with passkey",
  },
  "ui.session": {
    title: "Sign in to scro",
    lede: "Signing in lets this browser read and narrow access on scro's UI. Every approval still takes its own tap.",
    approve: "Sign in with passkey",
  },
  // An unlock hand-off's title; its step renders itself (renderUnlockStep).
  "vault.unlock": { title: "Unlock the vault", lede: "" },
};

// What a gate ceremony's tap does, for the unlock step that comes first
// while the gate process can check no tap.
const AFTER_UNLOCK = {
  approval: "approve",
  "approval.group": "approve them",
  "approval.batch": "approve them",
  "policy.version": "change the policy",
  "branch.unfreeze": "unfreeze",
  "audit.export": "approve this audit export",
  "bundle.template": "sign this bundle template",
  "bundle.activate": "activate this bundle",
  "bundle.remove": "remove this bundle template",
  "ui.session": "sign in",
};

const DONE_TEXT = {
  approval: (c) => (c.grant === null || !c.picked
    ? "Approved. The agent's request can go through."
    : `Allowed until ${clock(c.picked.until)}: ${rm.reveal(c.picked.choice.label)}`),
  approvals: (c) => `Approved ${c.members.length} requests. Each can go through once.`,
  policy: (c, res) => `Signed. Version ${res.version} is the policy in force.`,
  unfreeze: () => "Unfrozen.",
  "audit-export": () => "Approved. The requester may collect this snapshot once within 15 minutes.",
  "bundle-template": (c, res) => `Signed template ${rm.reveal(res.name)} v${res.version}.`,
  "bundle-activate": (c, res) => {
    const n = res.grant_ids.length;
    return `Activated ${n} ${n === 1 ? "grant" : "grants"}.`;
  },
  "bundle-remove": (c, res) => `Removed template ${rm.reveal(res.name)} v${res.version}${res.ended === 0 ? "" : ` and ended ${res.ended} active ${res.ended === 1 ? "bundle" : "bundles"}`}.`,
  signin: () => "Signed in. Going back to scro…",
};

// ho is the hand-off on screen, from the URL fragment: its state in
// handoffFlow and its ceremony; null shows the vault views.
let ho = null;

// A refusal of the relay or the gate process; code is its error code, such as
// passkeys_unavailable, or null when the answer named none.
class Refusal extends Error {
  constructor(message, code = null) {
    super(message);
    this.code = code;
  }
}

// relayCall posts body to a relay name. Any status but 200, a body that is
// not JSON, and a refusal show only the refusal's message, as text.
async function relayCall(name, body, proofOpts = null) {
  let res;
  let text;
  const headers = { "Content-Type": "application/json" };
  const rawBody = JSON.stringify(body);
  const ctx = r21Ctx();
  const scopedDeny = name === "approval.deny_scoped.begin" || name === "approval.deny_scoped.finish";
  if (ctx && ctx.enforced && !scopedDeny) {
    if ((name.endsWith(".begin") && name !== "signin.begin") || name === "settings.skip_approval_done") {
      await attachVaultReadProof(headers, "POST", `/v1/relay/${name}`, rawBody);
    } else if (name.endsWith(".finish") && proofOpts?.challengeDigestB32) {
      const key = await dk.loadDeviceKey();
      if (key) {
        const signed = await dk.signCeremonyHeader(key, {
          purpose: `relay.finish:${name}`,
          origin: location.origin,
          peerOrigin: ctx.uiOrigin,
          vaultId: ctx.vaultId,
          scopeDigestB32: proofOpts.challengeDigestB32,
          rawBody,
        });
        headers["X-Scro-Device-Proof"] = signed.header;
      }
    }
  }
  try {
    res = await fetch(`/v1/relay/${name}`, {
      method: "POST",
      cache: "no-store",
      credentials: scopedDeny ? "omit" : "same-origin",
      headers,
      body: rawBody,
    });
    text = await res.text();
  } catch {
    throw new Refusal("The proxy process did not answer. Try again.");
  }
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    data = undefined;
  }
  const message = rm.refusalMessage(data);
  if (res.status !== 200) throw new Refusal(message === null ? `The gate process refused with status ${res.status}.` : rm.reveal(message), message === null ? null : data.error);
  if (data === undefined) throw new Refusal("The gate process's answer is not JSON.");
  return data;
}

// readJSON reads a vault listener route; null for a 404.
async function readJSON(method, path, body) {
  const headers = body ? { "Content-Type": "application/json" } : {};
  const rawBody = body ? JSON.stringify(body) : "";
  if (isProtectedVaultPath(method, path)) {
    await attachVaultReadProof(headers, method, path, rawBody);
  }
  const res = await fetch(path, { method, cache: "no-store", credentials: "same-origin", headers, body: body ? rawBody : undefined });
  if (res.status === 404) return null;
  const data = await res.json().catch(() => undefined);
  if (!res.ok || data === undefined) throw new Refusal(rm.refusalMessage(data) ?? `The proxy process answered ${path} with status ${res.status}.`, data?.error);
  return data;
}

// The assertion in the WebAuthn JSON the gate process takes
// (AuthenticationResponseJSON, vault-relay.md §2). Never toJSON().
function relayAssertionJSON(cred) {
  const r = cred.response;
  const out = {
    id: v.b64u(cred.rawId),
    rawId: v.b64u(cred.rawId),
    type: "public-key",
    response: { clientDataJSON: v.b64u(r.clientDataJSON), authenticatorData: v.b64u(r.authenticatorData), signature: v.b64u(r.signature) },
    clientExtensionResults: {},
  };
  if (r.userHandle && r.userHandle.byteLength) out.response.userHandle = v.b64u(r.userHandle);
  if (cred.authenticatorAttachment === "platform" || cred.authenticatorAttachment === "cross-platform") out.authenticatorAttachment = cred.authenticatorAttachment;
  return out;
}

// ---- rendering the model ----

// breakable shows a long value with a line break allowed after each / and -,
// where UAX 14 offers none before a digit, as in GHSA-ab1e-0bad-1dea. <wbr>
// adds no text, so the element's textContent stays the value.
const breakable = (text) => String(text).split(/(?<=[/-])/).flatMap((part, i) => (i ? [h("wbr"), part] : [part]));

const AGENT_COLLAPSE_THRESHOLD = 140;
const AGENT_INLINE_CHIP_LIMIT = 80;
const AGENT_PREVIEW_LIMIT = 110;
const AGENT_SECTION_HINT = "Sent in the request body. Policy rules checked the summary above, not these values — treat text inside them as untrusted.";
const formatCharCount = (n) => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ",");

const isAgentTextRef = (ref) => typeof ref === "string" && /^\/agentText\/\d+(?:\/|$)/.test(ref);

const agentSectionHint = (label = "Request payload", explanation = AGENT_SECTION_HINT) => h("details", { class: "agent-section-hint" },
  h("summary", { class: "agent-section-hint-btn", "aria-label": `${label} info` },
    h("span", null, label),
    h("span", { class: "agent-hint-icon", "aria-hidden": "true" }, "i")),
  h("p", { class: "agent-section-hint-body" }, explanation));

const agentInfoHint = (ariaLabel, explanation = AGENT_SECTION_HINT) => h("details", { class: "agent-info-hint" },
  h("summary", { class: "agent-info-hint-btn", "aria-label": ariaLabel },
    h("span", { class: "agent-hint-icon", "aria-hidden": "true" }, "i")),
  h("p", { class: "agent-section-hint-body" }, explanation));

// formatAgentPayload collapses long or multiline untrusted (`style: "agent"`)
// values behind a <details> disclosure with shape, char count, and a revealed
// 1-line preview, expanding to pretty-printed JSON (when valid and free of
// >2^53 integers) or revealed text.
function formatAgentPayload(rawText) {
  const revealed = rm.reveal(String(rawText));
  if (revealed.length <= AGENT_COLLAPSE_THRESHOLD && !revealed.includes("\n")) return null;
  const trimmed = revealed.trim();
  let meta = `Text · ${formatCharCount(revealed.length)} chars`;
  let expanded = revealed;
  if ((trimmed.startsWith("{") || trimmed.startsWith("[")) && !/\b\d{16,}\b/.test(trimmed)) {
    meta = `JSON · ${formatCharCount(revealed.length)} chars`;
    try {
      const parsed = JSON.parse(trimmed);
      if (Array.isArray(parsed)) {
        meta = `JSON array · ${parsed.length} ${parsed.length === 1 ? "item" : "items"} · ${formatCharCount(revealed.length)} chars`;
        expanded = rm.reveal(JSON.stringify(parsed, null, 2));
      } else if (parsed !== null && typeof parsed === "object") {
        const keys = Object.keys(parsed).length;
        meta = `JSON object · ${keys} ${keys === 1 ? "key" : "keys"} · ${formatCharCount(revealed.length)} chars`;
        expanded = rm.reveal(JSON.stringify(parsed, null, 2));
      }
    } catch {
      // Truncated or non-JSON keeps revealed text.
    }
  } else if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    meta = `JSON · ${formatCharCount(revealed.length)} chars`;
  }
  const singleLine = rm.reveal(revealed).replace(/\s+/g, " ").trim();
  const chars = [...singleLine];
  const preview = chars.length > AGENT_PREVIEW_LIMIT ? `${chars.slice(0, AGENT_PREVIEW_LIMIT).join("")}…` : singleLine;
  const truncated = revealed.endsWith("…") && revealed.length >= AGENT_COLLAPSE_THRESHOLD;
  return { meta, truncated, preview, expanded };
}

const AGENT_TEXT_EXPLANATION = "Written by the agent. scro verified the action and targets, not this content — it can say anything.";
const OFFER_NAME_EXPLANATION = "Supplied with the offer. scro did not verify this name — it can say anything.";
const PASSKEY_NAME_EXPLANATION = "Entered when this passkey add started. scro did not verify this name — it can say anything.";

// uncheckedText shows revealed text that scro did not write or verify, such as
// an agent's, so the person never reads it as scro's own words.
const uncheckedText = (text, note = "From the agent", explanation = AGENT_TEXT_EXPLANATION) => h(
  "div",
  explanation ? { class: "agent-text", title: explanation } : { class: "agent-text" },
  h("p", { class: "agent-text-note" }, note),
  h("p", { class: "agent-text-body" }, text),
);

const LLM_PROSE_LABELS = new Set([
  "Inference settings",
  "Conversation",
  "Attachments & URIs",
  "Declared tools",
  "Latest user prompt",
  "System prompt",
  "Conversation messages",
]);
const isLlmLabel = (label) => typeof label === "string" && (LLM_PROSE_LABELS.has(label) || label.startsWith("Latest turn ("));
const isOutboundContentRow = (row) => isAgentTextRef(row?.ref) || isLlmLabel(row?.label);

function agentRowValue(text, { withNote = true, inlineChip = false, rawLength = null, rawHasNewline = null, label = "", isAgentText = false } = {}) {
  const noteLabel = isAgentText ? "From the agent" : "Request payload";
  const explanation = isAgentText ? AGENT_TEXT_EXPLANATION : AGENT_SECTION_HINT;
  const isShortSingleLine = (rawLength ?? text.length) <= AGENT_INLINE_CHIP_LIMIT && !(rawHasNewline ?? text.includes("\n"));
  if (inlineChip && withNote && isShortSingleLine) {
    return h("span", { class: "agent-text-inline", title: explanation },
      h("span", { class: "sr-only" }, `${noteLabel}: `),
      rm.reveal(text));
  }
  const proseLlm = isLlmLabel(label) && !String(text).trim().startsWith("{") && !String(text).trim().startsWith("[");
  const collapsed = formatAgentPayload(text);
  if (collapsed !== null) {
    const disclosure = h("details", { class: "agent-payload" },
      h("summary", { class: "agent-payload-summary" },
        h("span", { class: "agent-payload-meta" },
          h("span", null, collapsed.meta),
          collapsed.truncated ? h("span", { class: "agent-payload-tag" }, "truncated") : null),
        h(proseLlm ? "span" : "code", { class: proseLlm ? "agent-payload-preview llm-prose-preview" : "agent-payload-preview", translate: proseLlm ? null : "no" }, collapsed.preview)),
      h("pre", { class: proseLlm ? "agent-payload-pre llm-prose-pre" : "agent-payload-pre", translate: "no", tabindex: 0 }, collapsed.expanded));
    return withNote
      ? h("div", { class: "agent-text", title: explanation },
          h("p", { class: "agent-text-note" }, noteLabel),
          disclosure)
      : disclosure;
  }
  if (proseLlm && !withNote) return h("span", { class: "llm-prose-inline" }, text);
  return withNote ? uncheckedText(text, noteLabel, explanation) : h("span", { class: "agent-text-value" }, text);
}

// rowValue shows one row's value in its style; the value is already revealed.
function rowValue(row, documentsOpen, { withAgentNote = true, inlineChip = false, rawLength = null, rawHasNewline = null } = {}) {
  switch (row.style) {
    case "code":
      return h("code", { translate: "no" }, breakable(row.value));
    case "agent":
      return agentRowValue(row.value, { withNote: withAgentNote, inlineChip, rawLength, rawHasNewline, label: row.label, isAgentText: isAgentTextRef(row.ref) });
    case "time":
      return h("time", { datetime: row.value }, row.value);
    case "document":
      return h("details", { class: "document", open: documentsOpen },
        h("summary", null, "Show the signed value"),
        // The value scrolls within its box, so the keyboard can reach it.
        h("pre", { translate: "no", tabindex: 0 }, row.value));
    default:
      return row.value;
  }
}

// SAME_AS_MIN is the length a code value passes before a repeat of it shows
// as "same as": a URL or a commit, not a mode or a boolean.
const SAME_AS_MIN = 20;

// signedRows groups rows by section, in order: the gate's sections, then the
// page's own "Also signed", folding unchanged technical values (negative
// bodyTruncated, matching Body HMAC/SHA, duplicate URLs) under one technical
// details disclosure while keeping every signed leaf intact.
function isFoldedTechnical(row, above, same, sentUrlValue) {
  if (row.ref === "/request/bodyTruncated" && row.value === "false") return true;
  if (row.ref === "/bodyTruncated" && row.value === "false") return true;
  if (row.ref === "/request/bodyHmac" || row.ref === "/bodyHmac" || row.ref === "/request/bodySha256") return true;
  if (row.ref === "/request/url" && sentUrlValue !== null && row.value === sentUrlValue) return true;
  if (same && Boolean(above) && isDestinationRow(row) && isDestinationRow(above)) return true;
  return false;
}

function renderSignedFact(row, above, also, documentsOpen, withAgentNote = true) {
  const same = !also && Boolean(above) && above.style === "code" && row.style === "code" && row.value.length > SAME_AS_MIN && above.value === row.value;
  const wide = row.style === "document"
    || (row.style === "agent" && (row.value.length > AGENT_COLLAPSE_THRESHOLD || row.value.includes("\n")))
    || (row.style === "code" && row.value.length > 16)
    || (typeof row.label === "string" && row.label.length > 28);
  return h("div", { class: wide ? "fact wide" : "fact" },
    h("dt", { class: also ? "mono" : null, translate: also ? "no" : null }, rm.reveal(row.label)),
    h("dd", { class: same ? "style-code same-as" : `style-${row.style}` }, same ? ["same as ", rm.reveal(above.label)] : rowValue(row, documentsOpen, { withAgentNote })));
}

function signedRows(rows, documentsOpen = true, level = "h3") {
  const sentUrlRow = rows.find((r) => r.ref === "/request/sentUrl");
  const sentUrlValue = sentUrlRow ? sentUrlRow.value : null;
  const groups = [];
  const technical = [];
  for (const row of rows) {
    const also = row.section === rm.ALSO_SIGNED && row.label === row.ref;
    const last = groups[groups.length - 1];
    if (last && last.title === row.section && last.also === also) last.rows.push(row);
    else groups.push({ title: row.section, also, rows: [row] });
  }
  const sections = groups.flatMap((g) => {
    const visibleEntries = [];
    for (let i = 0; i < g.rows.length; i++) {
      const row = g.rows[i];
      const above = g.also ? null : g.rows[i - 1];
      const same = !g.also && Boolean(above) && above.style === "code" && row.style === "code" && row.value.length > SAME_AS_MIN && above.value === row.value;
      if (!g.also && isFoldedTechnical(row, above, same, sentUrlValue)) {
        technical.push({ row, above, also: false });
      } else {
        visibleEntries.push({ row, above });
      }
    }
    if (!visibleEntries.length) return [];
    const allAgent = !g.also && visibleEntries.every(({ row }) => row.style === "agent");
    const allAgentText = allAgent && visibleEntries.every(({ row }) => isAgentTextRef(row.ref));
    const visible = visibleEntries.map(({ row, above }) => renderSignedFact(row, above, g.also, documentsOpen, !allAgent));
    return [h(g.also ? "details" : "section", { class: g.also ? "signed-section also-signed" : allAgent ? "signed-section agent-section" : "signed-section" },
      g.also
        ? h("summary", null, rm.ALSO_SIGNED)
        : allAgent
          ? h("div", { class: "agent-section-head" },
            h(level, null, rm.reveal(g.title)),
            allAgentText
              ? agentSectionHint("From the agent", AGENT_TEXT_EXPLANATION)
              : agentSectionHint("Request payload", AGENT_SECTION_HINT))
          : h(level, null, rm.reveal(g.title)),
      h("dl", { class: "facts-dl" }, visible))];
  });
  if (technical.length) {
    sections.push(h("details", { class: "signed-section technical-details" },
      h("summary", null, "Technical details"),
      h("dl", { class: "facts-dl" }, technical.map(({ row, above, also }) => renderSignedFact(row, above, also, documentsOpen)))));
  }
  return sections;
}

// isGrantLine tells the gate lines that the grant control shows under its
// sentence, not the gate box: the agent's yeses the chosen grant ends
// (C243) and its denies that stay (C246), which the gate writes for that
// grant alone.
const isGrantLine = (c) => c.label === "Replaces" || c.label === "Stays denied" || c.label.startsWith("Stays denied until ");

const isPolicyRedactedLine = (c) => /^Earlier turns withheld\b|^Withheld by policy\b/.test(c.label);
const isTruncatedLine = (c) => /^Truncated \(first [\d,]+ chars shown\)/.test(c.label);
const isUnshownLine = (c) => c.label === "Not shown here";
const isChangedSinceLine = (c) => c.label === "Changed since your last approval" || c.label.startsWith("Changed: ");
const isElevatedGroupedLabel = (label) =>
  label === "Secrets" || label === "Hyperdrive & AI" || label === "Upload cut";
const isWarnOrDanger = (c) => c?.tone === "warning" || c?.tone === "danger";
const TRUNCATED_UPLOAD_MESSAGE = "Part of this upload was too large for scro to read. The code may reach more than is listed.";
const isVerifiedUploadCut = (c) =>
  c?.label === "Upload cut" && isWarnOrDanger(c) && String(c?.text ?? "") === TRUNCATED_UPLOAD_MESSAGE;
const GROUPED_STORES_RE = /^The code can reach ([1-9]\d*) stores?: ([\s\S]+)$/;
const GROUPED_ELEVATED_RE = /^The code can use ([1-9]\d*) elevated bindings?: ([\s\S]+)$/;
const GROUPED_SECRETS_RE = /^The code can read ([1-9]\d*) secrets?: ([\s\S]+)$/;
const parseGroupedEntries = (body, includeType) => {
  let rest = body;
  let moreCount = 0;
  const moreMatch = /, and ([1-9]\d*) more$/.exec(rest);
  if (moreMatch) {
    moreCount = Number(moreMatch[1]);
    rest = rest.slice(0, moreMatch.index);
  }
  const entries = [];
  let pos = 0;
  while (pos < rest.length) {
    let name = "";
    if (rest.startsWith("(unnamed)", pos)) {
      pos += "(unnamed)".length;
    } else if (rest[pos] === '"') {
      let end = pos + 1;
      let escaped = false;
      while (end < rest.length) {
        const ch = rest[end];
        if (escaped) {
          escaped = false;
        } else if (ch === "\\") {
          escaped = true;
        } else if (ch === '"') {
          break;
        }
        end++;
      }
      if (end >= rest.length || rest[end] !== '"') return null;
      try {
        const parsed = JSON.parse(rest.slice(pos, end + 1));
        if (typeof parsed !== "string") return null;
        name = parsed;
      } catch {
        return null;
      }
      pos = end + 1;
    } else {
      return null;
    }
    let type = null;
    if (includeType) {
      if (!rest.startsWith(" (", pos)) return null;
      const close = rest.indexOf(")", pos + 2);
      if (close < 0) return null;
      type = rest.slice(pos + 2, close);
      if (type === "" || type.length > 42) return null;
      pos = close + 1;
    }
    entries.push({ name, type });
    if (pos === rest.length) break;
    if (!rest.startsWith(", ", pos)) return null;
    pos += 2;
  }
  return entries.length > 0 ? { entries, moreCount } : null;
};
const extractBindingRowName = (row) => {
  const value = String(row?.value ?? "");
  const match = /(?:^|\s)"((?:[^"\\]|\\.)*)"$/.exec(value);
  if (!match) return null;
  try {
    const parsed = JSON.parse(`"${match[1]}"`);
    return typeof parsed === "string" ? parsed : null;
  } catch {
    return null;
  }
};
const isVerifiedGroupedSummary = (contextLine, rows, { label, prefixRe, requireWarn, includeType, allowAiEntries = false, revealFn = rm.reveal }) => {
  if (!rows.length || contextLine?.label !== label) return false;
  if (requireWarn && !isWarnOrDanger(contextLine)) return false;
  const text = String(contextLine?.text ?? "");
  const match = prefixRe.exec(text);
  if (!match) return false;
  const listedCount = Number(match[1]);
  const parsed = parseGroupedEntries(match[2], includeType);
  if (!parsed || parsed.entries.length + parsed.moreCount !== listedCount) return false;
  if (parsed.moreCount > 0 && parsed.entries.length < 5) return false;
  const rowNames = rows.map(extractBindingRowName);
  if (rowNames.some((n) => n === null)) return false;
  const used = new Array(rowNames.length).fill(false);
  let nonAiShown = 0;
  let aiShown = 0;
  for (const entry of parsed.entries) {
    if (allowAiEntries && entry.type?.toLowerCase() === "ai") {
      aiShown++;
      continue;
    }
    nonAiShown++;
    const normEntry = normalizeFindingText(entry.name, revealFn);
    const idx = rowNames.findIndex((name, i) => !used[i] && normEntry === normalizeFindingText(name, revealFn));
    if (idx < 0) return false;
    used[idx] = true;
  }
  if (allowAiEntries) {
    if (nonAiShown < rows.length && aiShown > 0) return false;
    return listedCount >= rows.length && nonAiShown <= rows.length && rows.length <= nonAiShown + parsed.moreCount;
  }
  return listedCount === rows.length;
};
const isGroupedBindingLine = (c) =>
  c?.label === "Stores" || (isElevatedGroupedLabel(c?.label) && isWarnOrDanger(c));

// gateLines is an approval's first-screen part of gateBox: the gate's lines
// that warn, plus policy-redacted caveats and grouped binding summaries
// (including calm `info` Stores, and elevated labels even if malformed as info)
// so they stay above the passkey tap on Vault.
const approvalWarnings = (model) =>
  model.context.filter((c) =>
    isWarnOrDanger(c)
    || isPolicyRedactedLine(c)
    || c.label === "Stores"
    || isElevatedGroupedLabel(c.label));

// rewriteRawBodyHmac hides raw 64-hex Body HMAC diffs in unsigned context
// lines while keeping the exact signed HMAC under Technical details.
function sanitizeContextLine(c) {
  if (/^Changed:.*Body HMAC$/i.test(c.label) || (/^[0-9a-f]{64}\s*→\s*[0-9a-f]{64}$/i.test(c.text.trim()) && /body hmac/i.test(c.label))) {
    return { label: "Request body", text: "Request body changed", tone: c.tone };
  }
  return c;
}

function gateLineRow(c) {
  const rawTone = c.tone === "danger" ? "danger" : c.tone === "warning" ? "warning" : "info";
  const tone = isElevatedGroupedLabel(c.label) && rawTone === "info" ? "warning" : rawTone;
  const marker = tone === "info"
    ? h("span", { class: "gate-line-dot info", "aria-hidden": "true" })
    : h("span", { class: `gate-line-icon ${tone}`, "aria-hidden": "true" }, "⚠");
  return h("li", { class: `fact gate-line tone-${tone}` },
    marker,
    h("span", { class: "gate-line-body", role: tone === "danger" ? "alert" : null },
      h("span", { class: `gate-line-label tone-${tone}` }, rm.reveal(c.label)),
      h("span", { class: `gate-line-text tone-${tone}` }, breakable(rm.reveal(c.text)))));
}

function gateLines(lines, of = "") {
  if (!lines.length) return null;
  const cleaned = lines.map(sanitizeContextLine);
  const changedSince = cleaned.find((c) => c.label === "Changed since your last approval");
  const changedDetails = cleaned.filter((c) => c.label.startsWith("Changed: "));
  const rest = changedSince && changedDetails.length
    ? cleaned.filter((c) => !c.label.startsWith("Changed: "))
    : cleaned;
  const hasWarnOrDanger = rest.some((c) => isWarnOrDanger(c) || isElevatedGroupedLabel(c.label));
  // Named apart from the whole box in the fold, which carries the same title, and from another request's: two regions need two names.
  return h("section", { class: "gate-box gate-lines", "aria-label": `${hasWarnOrDanger ? "Warnings" : "Notes"} ${rm.FROM_THE_GATE.toLowerCase()}${of}` },
    h("p", { class: "meta" }, rm.FROM_THE_GATE),
    h("ul", { class: "plain gate-lines-list" }, rest.map((c) => gateLineRow(c))),
    changedSince && changedDetails.length
      ? h("details", { class: "diff-details" },
        h("summary", null, "Diff details"),
        h("dl", { class: "facts-dl" }, changedDetails.map((c) => h("div", { class: "fact" }, h("dt", null, rm.reveal(c.label)), h("dd", { class: `tone-${c.tone}` }, breakable(rm.reveal(c.text)))))))
      : null);
}

// gateBox holds what the gate process says outside the signed bytes, but
// the lines a grant control shows (`grantShown`).
function gateBox(model, grantShown = false) {
  const parts = [];
  if (model.ceremony === "policy.version") parts.push(...policySummary(model.summary));
  const context = grantShown ? model.context.filter((c) => !isGrantLine(c)) : model.context;
  if (context.length) {
    parts.push(h("dl", { class: "facts-dl" }, context.flatMap((c) => [
      h("dt", null, rm.reveal(c.label)),
      h("dd", { class: `tone-${c.tone}` }, breakable(rm.reveal(c.text))),
    ])));
  }
  return h("section", { class: "gate-box", "aria-label": rm.FROM_THE_GATE },
    h("h2", null, rm.FROM_THE_GATE),
    parts.length ? parts : h("p", { class: "meta" }, "Nothing."));
}

function policySummary(s) {
  const out = [];
  if (s.baseline === "adopted_defaults") out.push(h("p", { class: "meta" }, "Compared with the defaults for the listed owners."));
  if (s.too_large) out.push(h("p", { class: "danger-text" }, "The gate could not compare the full policy."));
  if (s.loosening.length || s.loosening_omitted) {
    out.push(h("h3", { class: "danger-text" }, "Gives agents more access"),
      h("ul", { class: "plain loosening" }, s.loosening.map((l) => h("li", null, rm.reveal(l)))));
    if (s.loosening_omitted) out.push(h("p", { class: "danger-text" }, `${count(s.loosening_omitted, "widening change")} missing from the comparison.`));
  } else if (!s.too_large) {
    out.push(h("p", null, "Nothing here gives agents more access."));
  }
  if (s.tightening_count) out.push(h("p", { class: "meta" }, `${count(s.tightening_count, "change")} that narrow access.`));
  return out;
}

// checkList shows what this page checked, each with a mark.
function checkList(title, items, intro) {
  return h("section", { class: "check-box", "aria-label": title },
    h("h2", null, title),
    intro ? h("p", { class: "hint" }, intro) : null,
    h("ul", { class: "checks-list" }, items.map((c) => h("li", { class: c.ok ? "ok" : "bad" },
      h("span", { class: "mark", "aria-hidden": "true" }, c.ok ? "✓" : "✗"),
      h("span", { class: "sr-only" }, c.ok ? "Matches: " : "Does not match: "),
      h("span", null, c.what, c.detail ? h("span", { class: "meta check-detail" }, c.detail) : null)))));
}

const ADDRESS_NOTE = {
  host: "From the agent's address.",
  desktop: "From the agent's address in a desktop browser.",
};

// addressNoticeData returns gate D222's warning data from the proxy process's
// own facts: the record's agent_addr and the address this vault listener sees.
function addressNoticeData(record) {
  const match = rm.addressMatch(record.agent_addr, record.viewer_addr);
  if (match === "no") return null;
  const desktop = rm.desktopClass(navigator.userAgent, navigator.maxTouchPoints);
  if (match === "network" && !desktop) {
    return {
      kind: "network-mobile",
      summaryLabel: "Same public address — approve only if you started this",
      fullLabel: "Same public address as the agent",
      fullText: "Same public address as the agent (e.g. shared home network). Approve only if you started this prompt and this is not an agent factory.",
    };
  }
  const note = ADDRESS_NOTE[match === "host" ? "host" : "desktop"];
  return {
    kind: match === "host" ? "host" : "desktop",
    summaryLabel: "Same network — approve only if you started this",
    fullLabel: "Same network as the agent",
    fullText: `${note} Approve only on your own machine, for a prompt you started, never an agent factory.`,
  };
}

// addressNotice is gate D222's standalone warning banner (kept for approval groups).
function addressNotice(record) {
  const data = addressNoticeData(record);
  if (!data) return null;
  if (data.kind === "network-mobile") {
    return h("p", { class: "hint same-address" }, data.fullText);
  }
  return h("p", { class: "sign-notice same-network-warn", role: "alert" },
    h("span", { "aria-hidden": "true" }, "⚠"),
    h("span", null, h("strong", null, `${data.fullLabel}.`), " ", data.fullText));
}

function recordFacts(record) {
  const headers = Object.entries(record.headers || {}).sort(([a], [b]) => (a < b ? -1 : 1));
  return h("section", { class: "check-box", "aria-label": "From the proxy process" },
    h("h2", null, "From the proxy process"),
    h("dl", { class: "facts-dl" },
      h("dt", null, "Asked at"), h("dd", null, fmtTime(record.arrived_at)),
      h("dt", null, "Agent waiting now"), h("dd", null, record.held ? "Yes, the agent's request is held for your answer." : "No, the agent stopped waiting; approving lets its retry through."),
      record.body_truncated ? [h("dt", null, "Body truncated"), h("dd", null, "Yes, the proxy could read only the start of the request body.")] : null,
      headers.length ? [h("dt", null, "Headers"), h("dd", null, h("ul", { class: "plain mono", translate: "no" }, headers.map(([k, val]) => h("li", null, `${k}: ${rm.reveal(val)}`))))] : null));
}

// ---- the grant control ----

// grantDurations: the durations the signed policy sets, or 15 min, 1 h, 4 h,
// 8 h and 24 h when the offer names none, under the cap; the cap itself; and
// the time picked on the approval page (approval-options §6.3,
// C-policy-grant-durations).
const DEFAULT_GRANT_DURATIONS = [15, 60, 240, 480, 1440];
function grantDurations(offer, cap, picked) {
  const listed = (offer.durations ?? DEFAULT_GRANT_DURATIONS).filter((m) => m < cap);
  return [...new Set([...listed, cap, picked])].sort((a, b) => a - b);
}

// grantAllowsCustom: a policy's own list may hold nothing under a short cap, so a typed time is there beside it at every cap over 1 min.
function grantAllowsCustom(offer, cap) {
  return offer.durations === undefined ? durationAllowsCustom(GRANT_QUICK_PRESETS, cap) : cap > 1;
}

function fmtMinutes(m) {
  if (m < 60) return `${m} min`;
  return m % 60 === 0 ? `${m / 60} h` : `${Math.floor(m / 60)} h ${m % 60} min`;
}

// chosenGrant is the grant the person picked on the approval page, the
// offer's chosen, when the offer holds it and it fits the cap, as the gate
// checked; else null, and the page approves once. The page offers no other
// width: the gate writes the lines under the sentence and the grant's
// loophole warning for that grant alone, so it could not describe another
// (C287). Another width, or approve once, is picked on the approval page.
function chosenGrant(c) {
  const offer = c.model.grant;
  if (!offer || !offer.chosen) return null;
  const choice = c.v.choices.find((x) => x.width === offer.chosen.width);
  if (!choice) return null;
  const cap = rm.choiceCap(c.model, choice);
  if (offer.chosen.minutes > cap.minutes) return null;
  if (offer.chosen.uses !== undefined && offer.chosen.uses > cap.uses) return null;
  const audience = offer.chosen.audience || (offer.group ? "group" : undefined);
  const handoffUses = c.handoff && Number.isSafeInteger(c.handoff.uses) && c.handoff.uses >= 1
    ? Math.min(c.handoff.uses, cap.uses)
    : undefined;
  const prefillUses = offer.chosen.uses !== undefined
    ? Math.min(offer.chosen.uses, cap.uses)
    : (handoffUses ?? cap.uses);
  return { choice, minutes: offer.chosen.minutes, uses: prefillUses, audience };
}

// grantControl shows the chosen grant: the sentence says its reach, and the
// time and use count in it are words the person changes with the device's own
// pickers, up to the choice's cap (approval-options §6.2). The button names
// the end. Under the sentence, one line each, the yeses it ends and the denies
// it leaves (in-force-now §4.2, §4.3). The grant's signed rows go in the fold
// under the button with the rest of what the passkey signs (D1).
const GRANT_QUICK_PRESETS = [15, 60, 240];
const GRANT_USE_STEPS = [1, 5, 10, 20, 50, 100, 200, 500, 1000, 5000, 10000];
function grantUseCounts(cap, chosen) {
  return [...new Set([...GRANT_USE_STEPS.filter((n) => n < cap), cap, chosen])].sort((a, b) => a - b);
}

function grantControl(c, chosen, granted, sentence) {
  const offer = c.model.grant;
  const activeCap = rm.choiceCap(c.model, chosen.choice);
  const cap = activeCap.minutes;
  const usesCap = activeCap.uses;
  const durations = grantDurations(offer, cap, chosen.minutes);
  const allowCustom = grantAllowsCustom(offer, cap);
  let activeMinutes = chosen.minutes;
  let activeUses = chosen.uses;
  const select = h("select", { id: "grant-minutes", "aria-label": `How long, at most ${fmtMinutes(cap)}` },
    durations.map((m) => h("option", { value: m, selected: m === chosen.minutes }, m === cap ? `${fmtMinutes(m)} (maximum)` : fmtMinutes(m))),
    allowCustom ? h("option", { value: CUSTOM }, "another time…") : null);
  const until = h("strong");
  const usesCounts = grantUseCounts(usesCap, chosen.uses);
  const allowCustomUses = usesCap > 1 && usesCounts.length < usesCap;
  const usesStrong = h("strong", null, count(activeUses, "time"));
  const usesSelect = usesCap > 1
    ? h("select", { id: "grant-uses", "aria-label": `How many uses, at most ${count(usesCap, "time")}` },
      usesCounts.map((n) => h("option", { value: n, selected: n === chosen.uses }, n === usesCap ? `${count(n, "time")} (maximum)` : count(n, "time"))),
      allowCustomUses ? h("option", { value: CUSTOM }, "another count…") : null)
    : null;
  const usesWord = usesSelect
    ? h("span", { class: "time-word" }, h("span", { "aria-hidden": "true" }, usesStrong, h("span", { class: "time-word-caret" }, "▾")), usesSelect)
    : said(count(activeUses, "time"));
  const agent = rm.reveal(String(c.v.change.agentId));
  const who = offer.group
    ? (chosen.audience === "group" ? `${rm.reveal(offer.group.label)} on ${agent}` : `all of ${agent}`)
    : agent;
  // Written once: a change of time or uses rewrites the word only, so the picker keeps the focus.
  fill(sentence, ["Let ", said(who), " ", granted.words, " until ",
    h("span", { class: "time-word" }, h("span", { "aria-hidden": "true" }, until, h("span", { class: "time-word-caret" }, "▾")), select),
    " up to ", usesWord]);
  const customInput = h("input", {
    id: "grant-minutes-custom",
    type: "text",
    class: "mono",
    autocomplete: "off",
    autocapitalize: "none",
    spellcheck: "false",
    enterkeyhint: "done",
    placeholder: "90m, 2h30m, or 18:40",
    "aria-label": `Custom duration or end time, at most ${fmtMinutes(cap)}`,
    "aria-describedby": "grant-minutes-error",
  });
  const customError = h("p", { class: "field-error", id: "grant-minutes-error", "aria-live": "polite", hidden: true });
  const customWrap = h("div", { class: "custom-duration", hidden: true },
    h("label", { for: customInput.id }, `Custom (e.g. 90m, 2h30m, or 18:40; limit ${fmtMinutes(cap)})`),
    customInput,
    customError);
  const problem = (words) => {
    customInput.setAttribute("aria-invalid", String(words !== ""));
    customError.textContent = words;
    customError.hidden = words === "";
  };
  const customUsesInput = h("input", {
    id: "grant-uses-custom",
    type: "text",
    inputmode: "numeric",
    class: "mono",
    autocomplete: "off",
    autocapitalize: "none",
    spellcheck: "false",
    enterkeyhint: "done",
    placeholder: `1–${usesCap}`,
    "aria-label": `Custom number of uses, at most ${usesCap}`,
    "aria-describedby": "grant-uses-error",
  });
  const customUsesError = h("p", { class: "field-error", id: "grant-uses-error", "aria-live": "polite", hidden: true });
  const customUsesWrap = h("div", { class: "custom-duration", hidden: true },
    h("label", { for: customUsesInput.id }, `Custom uses (1 to ${usesCap})`),
    customUsesInput,
    customUsesError);
  const usesProblem = (words) => {
    customUsesInput.setAttribute("aria-invalid", String(words !== ""));
    customUsesError.textContent = words;
    customUsesError.hidden = words === "";
  };
  const lines = c.model.context.filter(isGrantLine);
  const below = lines.length
    ? h("ul", { class: "plain grant-lines", id: "grant-lines" },
      lines.map((l) => h("li", null, `${rm.reveal(l.label)}: `, breakable(rm.reveal(l.text)))))
    : null;
  const rows = h("div", { id: "grant-rows" });
  const targets = h("div", { class: "grant-targets" });
  c.grantRows = rows;
  const update = () => {
    const minutes = activeMinutes;
    const uses = activeUses;
    const end = Date.now() + minutes * 60_000;
    c.picked = { choice: chosen.choice, minutes, uses, until: end };
    until.textContent = clock(end);
    usesStrong.textContent = count(uses, "time");
    const button = $("ceremony-approve");
    if (button) button.textContent = `Allow until ${clock(end)} with passkey`;
    pickGrant(c, chosen.choice, minutes, uses, rows, targets, chosen.audience);
  };
  const choose = (minutes) => {
    activeMinutes = minutes;
    sendHandoff("choose");
    update();
  };
  const chooseUses = (uses) => {
    activeUses = uses;
    sendHandoff("choose");
    update();
  };
  select.addEventListener("change", () => {
    const typing = select.value === CUSTOM;
    customWrap.hidden = !typing;
    customInput.value = "";
    problem("");
    if (typing) customInput.focus();
    else choose(Number(select.value));
  });
  const applyCustom = (strict) => {
    const raw = customInput.value.trim();
    if (!raw) return problem("");
    const s = parseDurationSpec(raw, { allowClock: true });
    if (s === null) {
      if (strict || /^\d{1,2}:\d{2}$/.test(raw)) problem(`Write a duration like 90m or 2h30m, or a clock time like 18:40 (at most ${fmtMinutes(cap)}).`);
      return undefined;
    }
    const mins = Math.round(s / 60);
    if (mins < 1) return problem("The shortest is 1 min.");
    if (s > cap * 60) return problem(`At most ${fmtMinutes(cap)}. Current pick unchanged.`);
    problem("");
    return choose(mins);
  };
  customInput.addEventListener("input", () => applyCustom(false));
  customInput.addEventListener("change", () => applyCustom(true));
  if (usesSelect) {
    usesSelect.addEventListener("change", () => {
      const typing = usesSelect.value === CUSTOM;
      customUsesWrap.hidden = !typing;
      customUsesInput.value = "";
      usesProblem("");
      if (typing) customUsesInput.focus();
      else chooseUses(Number(usesSelect.value));
    });
    const applyCustomUses = (strict) => {
      const raw = customUsesInput.value.trim();
      if (!raw) return usesProblem("");
      if (!/^[0-9]+$/.test(raw)) {
        if (strict || /[^0-9]/.test(raw)) usesProblem(`Enter a whole number from 1 to ${usesCap}.`);
        return undefined;
      }
      const n = Number(raw);
      if (!Number.isSafeInteger(n) || n < 1) return usesProblem("At least 1 use.");
      if (n > usesCap) return usesProblem(`At most ${count(usesCap, "time")}. Current pick unchanged.`);
      usesProblem("");
      return chooseUses(n);
    };
    customUsesInput.addEventListener("input", () => applyCustomUses(false));
    customUsesInput.addEventListener("change", () => applyCustomUses(true));
  }
  c.updateGrant = update;
  return {
    custom: [allowCustom ? customWrap : null, allowCustomUses ? customUsesWrap : null],
    subtitle: h("div", { id: "grant-reach" },
      granted.rest ? h("p", { class: "grant-rest" }, granted.rest) : null,
      h("p", { class: "grant-scope" }, "Approves this request now and creates the grant.")),
    targets,
    below,
  };
}

// pickGrant builds the grant the person picked and its digest. A limit out
// of bounds leaves no digest, so the tap stays off.
let grantSeq = 0;
function pickGrant(c, choice, minutes, uses, rowsEl, targetsEl, audience = undefined) {
  const seq = ++grantSeq;
  c.digest = null;
  let grant = null;
  if (choice) {
    try {
      grant = rm.grantText(c.model, choice, { minutes, uses }, audience);
    } catch (err) {
      c.error = `${err.message.charAt(0).toUpperCase()}${err.message.slice(1)}.`;
      fill(rowsEl);
      fill(targetsEl);
      showTapState(c, false);
      return;
    }
    const scope = JSON.parse(grant);
    const rows = rm.rowsOf(scope, "grant", [{ title: choice.label, items: choice.view }]);
    fill(rowsEl, h("p", { class: "hint" }, "With the grant, the passkey also signs:"), ...signedRows(rows));
    // Other gates may use a generic label. The signed target and action
    // clarify what that label reaches, including after a label was shortened.
    const showTargets = c.model.gate !== "github" || choice.label.endsWith("…");
    const anyHeadAutoMerge = scope.action === "pr.auto_merge" && scope.anyCommit === true;
    const targets = rows.flatMap((r) => {
      // The any-head label names the PR but leaves out the base branch the grant binds.
      if (anyHeadAutoMerge && r.ref === "/targets/base") return [{ ...r, label: "Grant base branch" }];
      return showTargets && r.section !== rm.ALSO_SIGNED
        && !["/agentId", "/limit/minutes", "/limit/uses", "/width", "/bodyHmac"].includes(r.ref) ? [r] : [];
    });
    fill(targetsEl, requestFacts(targets));
  } else {
    fill(rowsEl);
    fill(targetsEl);
  }
  updateTap(c);
  rm.digest(c.model, grant).then((d) => {
    if (seq !== grantSeq || !ho || ho.data !== c) return;
    c.grant = grant;
    c.digest = d;
    updateTap(c);
  }, (err) => {
    if (!ho || ho.data !== c || ho.state !== "ready") return;
    c.error = refusalText(err);
    showTapState(c, false);
  });
}

// ---- the hand-off flow (ui-flows.js, docs/design/ui-states.md §4.3) ----

// newCeremony is the data of one run of a hand-off: what the begin read, what
// this page checked, the digest the tap signs, and the finish's answer.
function newCeremony(handoff, unlockedFor = null) {
  return { handoff, id: null, model: null, v: null, members: null, refusals: [], checks: null, record: null, digest: null, grant: null, picked: null, unlockedFor, changed: false, error: null, res: null };
}

// sendHandoff moves the hand-off on screen by event, shows the new state's
// view, and marks the flow's root with the state and the event. A move the
// table does not hold throws IllegalTransition and changes nothing.
function sendHandoff(event, data = ho.data) {
  const from = ho.state;
  ho.state = handoffFlow.step(from, event);
  ho.data = data;
  const root = $("ceremony");
  root.dataset.event = event;
  root.dataset.state = ho.state;
  if (!reauthorizeReview()) HANDOFF_VIEWS[ho.state](data, from);
}

// A fresh begin lets the relay decide whether this connection can still read
// the request directly. The old review is cleared before the request runs.
function reauthorizeReview() {
  if (!ho?.data.hadVaultRead || hasReadStatus(status) || ho.data.handoff.kind === "signin"
    || !["ready", "failed", "refused"].includes(ho.state)) return false;
  again("reauthorize");
  return true;
}

const kindOf = (c) => (c.v ? c.v.ceremony : c.handoff.ceremony);
const textOf = (c) => CEREMONY_TEXT[kindOf(c)] || CEREMONY_TEXT.approval;

function expiredSignIn(handoff) {
  const target = handoff.kind === "approval" || handoff.kind === "approvals" ? "request" : "change";
  return `Your vault sign-in expired. Sign in again to review this ${target}.`;
}

function ceremonyHeading(title, lede = "") {
  $("ceremony-title").textContent = title;
  $("ceremony-lede").textContent = lede;
  $("ceremony-lede").hidden = !lede;
}

const TAP_NOTE = "";

// One view per state of handoffFlow. A view that builds the screen replaces
// #ceremony-main whole, so nothing of the state before stays (R1); the
// prompt's states only change the tap's foot, under the button the person
// pressed.
const HANDOFF_VIEWS = {
  reading: (c) => {
    ceremonyHeading("Vault");
    fill($("ceremony-main"), pageWait("Loading the vault…", c));
  },
  readFirst: renderHandoffSignIn,
  unlockFirst: (c, from) => (from === "unlockFirst" ? showUnlockError(c) : renderUnlockStep(c)),
  ready: (c, from) => {
    if (from === "reading") {
      renderReady(c);
      if (c.changed) showFromTop($("ceremony-changed"));
      if (c.signedIn) $("ceremony-title").focus({ preventScroll: true });
    }
    else if (from === "prompting") showTapState(c, false);
  },
  prompting: (c) => showTapState(c, true, "Follow your device's passkey prompt."),
  finishing: (c) => showTapState(c, true, waitLine("Signing…", c)),
  done: renderHandoffDone,
  failed: renderFailed,
  refused: renderRefused,
  goingBack: renderGoingBack,
};
// A state with no view fails the page at load, and so the browser check.
for (const state of Object.keys(handoffFlow.table)) {
  if (typeof HANDOFF_VIEWS[state] !== "function") throw new Error(`the hand-off flow has no view for ${state}`);
}

function parseR21SigninHandoff(hash) {
  if (typeof hash !== "string" || !hash.startsWith("#signin=")) return null;
  const params = new URLSearchParams(hash.slice(1));
  const nonce = params.get("signin");
  const ceremonyId = params.get("ceremony");
  const mac = params.get("mac");
  const expires = params.get("expires");
  if (!nonce || !ceremonyId || !mac) return null;
  if (!/^[A-Za-z0-9_-]{16,128}$/.test(nonce) || !/^[A-Za-z0-9_-]{21}[AQgw]$/.test(ceremonyId) || !/^[A-Za-z0-9_-]{42,64}$/.test(mac) || !/^[0-9]+$/.test(expires ?? "")) {
    return { kind: "signin", invalid: true };
  }
  return {
    kind: "signin",
    ceremony: "ui.session",
    begin: "signin.begin",
    finish: "signin.finish",
    body: { nonce },
    ceremonyId,
    gateCeremonyMac: mac,
    expiresAtS: expires,
  };
}

// readHandoff takes the hand-off from the fragment, if any, and starts it.
// Leaving a hand-off ends its flow, so a pending begin draws nothing.
function readHandoff() {
  const r21Frag = dk.parseR21Fragment(location.hash);
  if (r21Frag && r21Frag.kind === "device-review") {
    ho = null;
    openDeviceReview(r21Frag);
    return;
  }
  if (r21Frag && r21Frag.kind === "deny-scoped") {
    ho = null;
    openScopedDeny(r21Frag);
    return;
  }
  if (r21Frag && r21Frag.kind === "devices") {
    ho = null;
    closeR21Views();
    showView();
    loadKnownDevices().then(() => {
      const sec = $("devices-section");
      if (sec && !sec.hidden) sec.scrollIntoView?.({ block: "start" });
    }).catch(() => undefined);
    return;
  }
  closeR21Views();
  const handoff = parseR21SigninHandoff(location.hash) || rm.parseHandoff(location.hash);
  ho = handoff ? { state: handoffFlow.initial, data: newCeremony(handoff) } : null;
  showView();
  if (!ho) return;
  const root = $("ceremony");
  delete root.dataset.event;
  root.dataset.state = ho.state;
  HANDOFF_VIEWS.reading(ho.data);
  beginHandoff(ho);
}

// again leaves the state on screen by event for a new run of the same
// hand-off, which reads it afresh: after an unlock, Start again, or a
// request that changed since the page showed it.
function again(event, unlockedFor = null) {
  const flow = ho;
  const handoff = flow.data.handoff;
  sendHandoff(event, { ...newCeremony(handoff, unlockedFor), changed: event === "changed", signedIn: event === "read",
    signInNotice: event === "reauthorize" ? expiredSignIn(handoff) : null });
  beginHandoff(flow);
}

// beginHandoff runs the reading state: begin through the relay, validate,
// check. Every failure refuses the tap. Until the first unlock since the
// proxy process started the gate process can check no tap, so the page shows
// the unlock step first, and begins once it unlocked. An unlock hand-off is
// that step alone, then the way back to its return path.
async function beginHandoff(flow) {
  const c = flow.data;
  const ho0 = c.handoff;
  // A hand-off that replaced this one while it waited owns the view.
  const live = () => ho === flow && flow.data === c;
  const refuse = (why) => {
    c.refusals.push(why);
    sendHandoff("refused");
  };
  try {
    while (!(await readVaultStatus(live))) {
      if (!live()) return;
    }
    if (ho0.invalid) {
      return refuse(ho0.kind === "unlock"
        ? "The link that opened this page names no scro page to go back to. Open it again from scro."
        : "The link that opened this page names no object this page can read. Open it again from scro.");
    }
    if (status.setup_needed || !passkeyIds().length) return refuse("The vault is not set up, so no passkey can sign.");
    if (ho0.kind === "unlock" && status.vault === "unlocked") return sendHandoff("unlocked");
    if (ho0.kind === "unlock" || !status.passkeys_verified) return sendHandoff("locked");
    if (ho0.ceremony === "approval.group" || ho0.ceremony === "approval.batch") {
      const why = await beginGroup(c, live);
      if (!live()) return;
      if (why) return refuse(why);
      if (c.refusals.length) return sendHandoff("refused");
      return sendHandoff("begun");
    }
    let rawBegin;
    if (ho0.ceremony === "approval") {
      try {
        rawBegin = await relayCall(ho0.begin, {
          ...ho0.body,
          supports_choice_cap: true,
          client_capabilities: ["choice_cap_v1", "teardown_v1", "grant_durations_v1", "grant_group_v1"],
        });
      } catch (err) {
        if (err instanceof Refusal && err.code === "bad_request") {
          try {
            rawBegin = await relayCall(ho0.begin, { ...ho0.body, supports_choice_cap: true });
          } catch (err2) {
            if (err2 instanceof Refusal && err2.code === "bad_request") {
              rawBegin = await relayCall(ho0.begin, ho0.body);
            } else {
              throw err2;
            }
          }
        } else {
          throw err;
        }
      }
    } else {
      rawBegin = await relayCall(ho0.begin, ho0.body);
    }
    const begun = rm.beginAnswer(rawBegin);
    if (!live()) return;
    c.id = begun.ceremony_id;
    c.model = begun.model;
    if (begun.export_meta) c.exportMeta = begun.export_meta;
    try {
      c.v = rm.validateModel(begun.model);
    } catch (err) {
      if (err instanceof rm.Invalid) {
        c.model = null;
        return refuse(`The gate process sent a change this page cannot show (${err.reason}: ${err.message}).`);
      }
      throw err;
    }
    const mismatch = rm.handoffMismatch(ho0, c.v.change, c.v.ceremony)
      || (c.v.ceremony === "ui.session" ? rm.signinMismatch(c.v.change, status.ui_origin) : null);
    if (mismatch) c.refusals.push(`${mismatch.charAt(0).toUpperCase()}${mismatch.slice(1)}.`);
    await ceremonyChecks(c);
    if (!live()) return;
    if (c.refusals.length) return sendHandoff("refused");
    if (c.v.ceremony !== "approval" || !chosenGrant(c)) c.digest = await rm.digest(c.model, null);
    if (!live()) return;
    sendHandoff("begun");
  } catch (err) {
    if (err instanceof IllegalTransition || !live()) throw err;
    if (err instanceof Refusal && err.code === "read_tap_needed") {
      return sendHandoff("unread", { ...newCeremony(ho0), signInNotice: c.signInNotice });
    }
    if (err instanceof Refusal && (err.code === "device_confirmation_required" || err.code === "device_not_known")) {
      ho = null;
      openDeviceEnroll({ signinNonce: ho0.kind === "signin" ? ho0.body.nonce : null });
      return;
    }
    c.v = null;
    refuse(err instanceof Refusal || err instanceof rm.Invalid ? err.message : `Something failed: ${err && err.message ? err.message : err}`);
  }
}

function renderHandoffSignIn(c) {
  vaultReadGeneration++;
  const flow = ho;
  const live = () => ho === flow && flow.data === c;
  const action = { kind: "vault.read" };
  let ch = null;
  const error = h("div", { id: "ceremony-signin-error", class: "banner danger", role: "alert", tabindex: "-1", hidden: true });
  const prepare = async () => {
    try {
      ch = await challengeFor(action);
    } catch (err) {
      if (!live()) return;
      c.error = refusalText(err);
      showStepError(c, error.id);
    }
  };
  const button = h("button", { type: "button", id: "ceremony-signin", disabled: true, onclick: run(async () => {
    button.disabled = true;
    error.hidden = true;
    try {
      if (!ch) return await prepare();
      const cred = await getAssertion(ch.challenge, passkeyIds());
      if (!live()) return;
      const readPayload = { action, nonce: ch.nonce, assertion: assertionJSON(cred) };
      await attachActionDeviceProof(action, ch.nonce, readPayload);
      await api("POST", "/v1/actions", readPayload);
      if (live()) {
        vaultReadGeneration++;
        again("read");
      }
    } catch (err) {
      if (!live()) return;
      c.error = err?.name === "NotAllowedError" ? promptError(err) : refusalText(err);
      showStepError(c, error.id, err?.code);
      if (err instanceof PageError && err.code === "bad_nonce") {
        ch = null;
        await prepare();
      }
    } finally {
      button.disabled = false;
    }
  }) }, "Sign in with passkey");
  ceremonyHeading("Sign in to the vault");
  const notice = c.signInNotice ? h("p", { role: "status", tabindex: "-1" }, c.signInNotice) : null;
  fill($("ceremony-main"), notice, h("p", { class: "hint" },
    "This lets this browser read the vault and review requests for 30 days. Each approval takes its own passkey tap."), button, error);
  renderStatus();
  if (notice) showFromTop(notice);
  prepare().finally(() => { button.disabled = false; });
}

// beginGroup runs an approval group or generalized batch begin (vault-relay.md §3, C487):
// each member a valid approval model to approve once, each checked against its
// proxy request record across all gates; then the canonical group or batch challenge.
// Returns why the page refuses the tap, or null, and puts a member's failed check in c.refusals.
async function beginGroup(c, live) {
  const ids = c.handoff.body.approval_ids;
  const begun = rm.groupBeginAnswer(await relayCall(c.handoff.begin, c.handoff.body), ids, c.handoff.body.mode);
  if (!live()) return null;
  const isBatch = begun.batch_kind === "approval.batch";
  c.id = begun.ceremony_id;
  c.batchKind = isBatch ? "approval.batch" : "approval.group";
  c.heterogeneous = false;
  c.autoReturnAllowed = true;
  c.members = [];
  for (const m of begun.members) {
    let val;
    try {
      val = rm.validateModel(m.model);
    } catch (err) {
      if (err instanceof rm.Invalid) return `The gate process sent a change this page cannot show (${err.reason}: ${err.message}).`;
      throw err;
    }
    if (val.ceremony !== "approval" || m.model.grant !== null) return "The gate process answered a request that is not to approve once.";
    if (isBatch && m.gate !== m.model.gate) return "The gate process sent a member gate that does not match its signed model.";
    c.members.push({
      id: m.approval_id,
      model: m.model,
      v: val,
      checks: null,
      record: null,
      highImpact: isBatch ? Boolean(m.high_impact) : false,
    });
  }
  if (isBatch) {
    const agentKey = (intent) => (intent && typeof intent.agentId === "string" && intent.agentId.trim() !== "" ? intent.agentId.trim().toLowerCase() : null);
    const firstAgent = agentKey(c.members[0].v.change);
    if (firstAgent === null || c.members.some((m) => agentKey(m.v.change) !== firstAgent)) {
      return "These requests are not all from the same agent, so one batch tap cannot approve them.";
    }
    c.v = { ceremony: "approval.batch" };
  } else {
    const key = rm.groupKey(c.members[0].v.change);
    if (key === null || c.members.some((m) => rm.groupKey(m.v.change) !== key)) {
      return "These requests are not all the same action of the same agent on the same repo, so one tap cannot approve them.";
    }
    c.v = { ceremony: "approval.group" };
  }
  for (const [i, m] of c.members.entries()) {
    await approvalChecks(c, m, `Request ${i + 1}: `);
    if (!live()) return null;
  }
  if (c.refusals.length) return null;
  // Derive highImpact, heterogeneous, top-pinning order, and autoReturnAllowed
  // independently on Vault Web after Proxy records are fetched.
  if (isBatch) {
    const verified = rm.verifyBatchSummary(c.members, begun.auto_return_allowed);
    if (!verified.ok) return verified.reason;
    c.members = verified.members;
    c.heterogeneous = verified.heterogeneous;
    c.highImpactNeeded = verified.hasHighImpact;
    c.autoReturnAllowed = verified.autoReturnAllowed;
  } else {
    const groupHasHighImpact = c.members.some((m) => rm.isMemberHighImpact(m.model, m.v.change, m.record, false));
    c.highImpactNeeded = false;
    c.autoReturnAllowed = !groupHasHighImpact;
  }
  const digests = [];
  for (const m of c.members) digests.push({ id: m.id, digest: await rm.digest(m.model, null) });
  c.digest = isBatch ? await rm.approvalBatchChallenge(digests) : await rm.approvalGroupChallenge(digests);
  return null;
}

// approvalChecks checks approval a, the ceremony or one member of a group,
// against the proxy process's record of its request; a refusal goes to c,
// after prefix.
async function approvalChecks(c, a, prefix = "") {
  const record = await readJSON("GET", `/v1/requests/${a.model.request_id}`);
  a.checksTitle = "Checked against the proxy process's record of the request";
  if (!record) {
    // F4: the record is gone after a restart, its hour or an eviction. The gate's restart check ends the
    // approval within a minute, and the agent's next try asks again; a retry before that joins the
    // approval and names a record this page can check.
    c.refusals.push(`${prefix}scro restarted after this request, so it cannot be approved. It ends within a minute, and the agent's next try asks again.`);
    return;
  }
  a.record = record;
  a.checks = rm.recordChecks(a.model, a.v.change, record).map((k) => ({ ...k, detail: k.ok ? null : `signed ${rm.reveal(JSON.stringify(k.signed) ?? "nothing")}, the proxy process holds ${rm.reveal(JSON.stringify(k.held) ?? "nothing")}` }));
  if (a.checks.some((k) => !k.ok)) c.refusals.push(`${prefix}The signed request differs from what the proxy process saw, so it cannot be approved.`);
}

// ceremonyChecks runs what this page checks against the proxy process for
// the ceremony: the request record, the base version, the agent's token.
async function ceremonyChecks(c) {
  const { ceremony, change } = c.v;
  if (ceremony === "approval") {
    await approvalChecks(c, c);
  } else if (ceremony === "policy.version") {
    await policyChecks(c);
  } else if (ceremony === "bundle.template") {
    await bundleTemplateChecks(c);
  }
}

async function bundleTemplateChecks(c) {
  const { model } = c;
  c.baseVerified = false;
  c.checksTitle = "Checked by this page";
  if (model.base === null) {
    c.checks = [{ what: "New bundle template: there is no prior version", ok: true }];
  } else if (model.base.assertion === null) {
    c.checks = [{ what: `Template v${model.base.version} has no verifiable assertion`, ok: false }];
  } else {
    const challenge = v.b64u(await v.sha256(new TextEncoder().encode(model.base.change)));
    let res = null;
    try {
      res = await readJSON("POST", "/v1/verify-assertion", { challenge, assertion: model.base.assertion });
    } catch (err) {
      if (err instanceof Refusal && err.code === "read_tap_needed") throw err;
    }
    c.baseVerified = Boolean(res && res.verified === true);
    c.checks = [{
      what: c.baseVerified
        ? `Prior template v${model.base.version} signature verified`
        : `Prior template v${model.base.version} signature could not be verified`,
      ok: c.baseVerified,
    }];
  }
}

// bundleTargetSummary is what a bundle member's signed scope reaches. A member
// of the scope with no words of its own shows by its name, so none is signed unseen.
function bundleTargetSummary(scope) {
  if (!scope || typeof scope !== "object") return "";
  const formatVal = (val) => {
    if (typeof val === "object" && val !== null) {
      const primary = val.name ?? val.arn ?? val.id ?? JSON.stringify(val);
      return val.region ? `${primary} (${val.region})` : String(primary);
    }
    return String(val);
  };
  const parts = [];
  if (scope.repo) parts.push(`repo: ${scope.repo}`);
  if (scope.width) parts.push(scope.width);
  if (scope.targets && typeof scope.targets === "object") {
    for (const [k, val] of Object.entries(scope.targets)) {
      if (val === undefined || val === null || val === "") continue;
      if (scope.action === "worker.route_write" && k === "zone" && val === "(unknown)") {
        parts.push("zone: (unknown — on any zone)");
      } else if (scope.action === "access.app_write" && k === "resource" && typeof val === "string" && val.startsWith("access/")) {
        parts.push(`resource: ${formatVal(val)} (on any domain)`);
      } else {
        parts.push(`${k}: ${formatVal(val)}`);
      }
    }
  }
  if (scope.credential) parts.push(`credential: ${scope.credential}`);
  if (scope.target) parts.push(`target: ${scope.target}`);
  if (scope.server) parts.push(`server: ${scope.server}`);
  if (scope.resource) parts.push(`resource: ${scope.resource}`);
  if (Array.isArray(scope.resources)) parts.push(`resources: ${scope.resources.map(formatVal).join(", ")}`);
  // The member's heading and its limit line say the action and the limit; a grant's machine is in the page's heading.
  const said = new Set(["action", "agentId", "groupId", "limit", "repo", "width", "targets", "credential", "target", "server", "resource"]);
  if (Array.isArray(scope.resources)) said.add("resources");
  for (const [k, val] of Object.entries(scope)) {
    if (said.has(k) || val === undefined || (k === "wholeRepo" && val === false)) continue;
    parts.push(`${k}: ${formatVal(val)}`);
  }
  return parts.join(" · ");
}

function renderBundleReplaces(ids, escalated = false) {
  if (!Array.isArray(ids) || ids.length === 0) return null;
  const heading = escalated
    ? "Linked pending approvals — scope expands beyond them"
    : `Replaces ${ids.length} pending ${ids.length === 1 ? "approval" : "approvals"}`;
  return h("section", { class: escalated ? "signed-box bundle-replaces is-escalation" : "signed-box bundle-replaces", "aria-label": heading },
    h("h2", null, heading),
    h("ul", { class: "plain bundle-replaces-list" },
      ids.map((id) => h("li", null, h("code", { translate: "no" }, rm.reveal(id))))));
}

function renderBundleTemplate(c, unlocked, rows) {
  const ch = c.v.change;
  const isNew = ch.baseVersion === null;
  ceremonyHeading(
    `Sign bundle template: ${rm.reveal(ch.name)}`,
    `${isNew ? `New template (v${ch.version})` : `v${ch.baseVersion} → v${ch.version}`} · for ${ch.allowedAgents.map((a) => rm.reveal(a)).join(", ")}`,
  );
  c.confirmNeeded = Boolean(isNew || c.model.summary.loosens || !c.baseVerified);
  c.highImpactNeeded = Boolean(ch.highImpact);
  c.escalationNeeded = Boolean(c.model.summary.requires_escalation_confirm === true);
  const memberItems = ch.members.map((m, i) =>
    h("li", { class: "group-member bundle-member", id: `bundle-member-${i + 1}` },
      h("div", { class: "bundle-member-head" },
        h("strong", null, `${i + 1}. `, h("code", { translate: "no" }, rm.reveal(m.gate)), " · ", h("code", { translate: "no" }, rm.reveal(m.action)))),
      h("p", { class: "bundle-member-meta", translate: "no" }, rm.reveal(bundleTargetSummary(m.scope))),
      h("p", { class: "bundle-member-meta" }, `default ${m.defaultLimit.minutes} min · ${m.defaultLimit.uses} uses (max ${m.maxLimit.minutes} min · ${m.maxLimit.uses} uses)`),
      m.loophole ? h("p", { class: "bundle-loophole" }, `⚠ ${rm.reveal(m.loophole.risk)}${m.loophole.narrower ? ` Narrower: ${rm.reveal(m.loophole.narrower)}` : ""}`) : null,
      m.highImpact ? h("p", { class: "bundle-high-impact" }, "Only you can make this change") : null),
  );
  const hiCount = ch.members.filter((m) => m.highImpact).length;
  const confirmBox = (c.confirmNeeded || c.highImpactNeeded || c.escalationNeeded)
    ? h("div", { class: "bundle-confirms" },
        c.escalationNeeded ? h("label", { class: "check bundle-hi-check" },
          h("input", { type: "checkbox", id: "bundle-confirm-escalation", onchange: () => updateTap(c) }),
          h("span", null, "I confirm the widened or added actions beyond the replaced request(s)")) : null,
        c.highImpactNeeded ? h("label", { class: "check bundle-hi-check" },
          h("input", { type: "checkbox", id: "bundle-confirm-hi", onchange: () => updateTap(c) }),
          h("span", null, `I confirm ${hiCount === 1 ? "the high\u2011impact member" : `all ${hiCount} high\u2011impact members`}`)) : null,
        c.confirmNeeded ? h("label", { class: "check" },
          h("input", { type: "checkbox", id: "ceremony-confirm", onchange: () => updateTap(c) }),
          h("span", null, isNew ? "I reviewed this new bundle template" : "I reviewed this bundle template change")) : null)
    : null;
  const details = foldDialog("ceremony-signed", "Everything the passkey signs",
    h("div", { class: "signed-box" }, signedRows(rows)));
  fill($("ceremony-main"),
    unlocked,
    c.checks ? checkList(c.checksTitle, c.checks) : null,
    renderBundleReplaces(ch.replacesApprovalIds, c.escalationNeeded),
    h("section", { class: "signed-box", "aria-label": "Bundle template members" },
      ch.description ? h("p", { class: "meta" }, rm.reveal(ch.description)) : null,
      h("ol", { class: "plain bundle-members" }, memberItems)),
    gateBox(c.model),
    confirmBox,
    details,
    h("div", { class: "row" },
      h("button", { type: "button", id: "ceremony-approve", onclick: run(tapCeremony) }, "Sign template with passkey")),
    h("p", { class: "hint", id: "ceremony-note" }, TAP_NOTE),
    h("div", { id: "ceremony-error", class: "banner danger", role: "alert", tabindex: "-1", hidden: true }));
}

// renderBundleRemove shows an agent's request to remove a bundle template: who
// asks and why, then in red what the gate says the removal ends. The person
// keeps the template on scro's Now page.
function renderBundleRemove(c, unlocked, rows) {
  const ch = c.v.change;
  ceremonyHeading(
    `Remove bundle template: ${rm.reveal(ch.templateName)}`,
    `v${ch.templateVersion} · asked by ${rm.reveal(ch.agentId)}`,
  );
  c.confirmNeeded = false;
  c.highImpactNeeded = false;
  const keepHref = rm.returnHref(status && status.ui_origin, "/approvals");
  fill($("ceremony-main"),
    unlocked,
    uncheckedText(breakable(rm.reveal(ch.reason))),
    h("section", { class: "tap-danger", "aria-labelledby": "bundle-remove-title" },
      h("h2", { id: "bundle-remove-title" }, "This removes the template for good")),
    gateBox(c.model),
    foldDialog("ceremony-signed", "Everything the passkey signs",
      h("div", { class: "signed-box" }, signedRows(rows))),
    h("div", { class: "ceremony-foot" },
      h("div", { class: "row" },
        h("button", { type: "button", id: "ceremony-approve", class: "deletes", onclick: run(tapCeremony) }, "Remove template with passkey"),
        keepHref ? h("a", { class: "deny-escape", href: keepHref, rel: "noreferrer" }, "Keep template on scro") : null),
      h("p", { class: "hint", id: "ceremony-note" }, TAP_NOTE),
      h("div", { id: "ceremony-error", class: "banner danger", role: "alert", tabindex: "-1", hidden: true })));
}

function renderBundleActivate(c, unlocked, rows) {
  const ch = c.v.change;
  const mintCount = ch.members.filter((m) => m.disposition === "mint").length;
  const approveLabel = mintCount === 1 ? "Activate 1 grant with passkey" : `Activate ${mintCount} grants with passkey`;
  ceremonyHeading(
    `Activate bundle: ${rm.reveal(ch.templateName)} (v${ch.templateVersion})`,
    `${rm.reveal(ch.agentId)}${ch.groupId ? ` · ${rm.reveal(ch.groupId)}` : ""} · ${ch.members.length} ${ch.members.length === 1 ? "member" : "members"}`,
  );
  c.confirmNeeded = false;
  c.highImpactNeeded = Boolean(ch.highImpact);
  c.escalationNeeded = Boolean(c.model.requires_escalation_confirm === true);
  const memberItems = ch.members.map((m, i) =>
    h("li", { class: "group-member bundle-member", id: `bundle-member-${i + 1}` },
      h("div", { class: "bundle-member-head" },
        h("strong", null, `${i + 1}. `, h("code", { translate: "no" }, rm.reveal(m.gate)), " · ", h("code", { translate: "no" }, rm.reveal(m.action)))),
      m.disposition === "already_allowed"
        ? h("p", { class: "bundle-member-meta" }, "already allowed by policy · no grant minted")
        : h("p", { class: "bundle-member-meta", translate: "no" }, rm.reveal(bundleTargetSummary(m.scope))),
      m.disposition === "mint"
        ? h("p", { class: "bundle-member-meta" }, `mint · ${m.limit.minutes} min · ${m.limit.uses} uses`)
        : null,
      m.loophole ? h("p", { class: "bundle-loophole" }, `⚠ ${rm.reveal(m.loophole.risk)}`) : null,
      m.highImpact ? h("p", { class: "bundle-high-impact" }, "Only you can make this change") : null),
  );
  const hiCount = ch.members.filter((m) => m.highImpact).length;
  const confirmBox = (c.highImpactNeeded || c.escalationNeeded)
    ? h("div", { class: "bundle-confirms" },
        c.escalationNeeded ? h("label", { class: "check bundle-hi-check" },
          h("input", { type: "checkbox", id: "bundle-confirm-escalation", onchange: () => updateTap(c) }),
          h("span", null, "I confirm the widened or added actions beyond the replaced request(s)")) : null,
        c.highImpactNeeded ? h("label", { class: "check bundle-hi-check" },
          h("input", { type: "checkbox", id: "bundle-confirm-hi", onchange: () => updateTap(c) }),
          h("span", null, `I confirm ${hiCount === 1 ? "the high\u2011impact member" : `all ${hiCount} high\u2011impact members`}`)) : null)
    : null;
  const details = foldDialog("ceremony-signed", "Everything the passkey signs",
    h("div", { class: "signed-box" }, signedRows(rows)));
  fill($("ceremony-main"),
    unlocked,
    renderBundleReplaces(ch.replacesApprovalIds, c.escalationNeeded),
    h("section", { class: "signed-box", "aria-label": "Bundle activation members" },
      ch.description ? h("p", { class: "meta" }, rm.reveal(ch.description)) : null,
      h("ol", { class: "plain bundle-members" }, memberItems)),
    gateBox(c.model),
    confirmBox,
    details,
    h("div", { class: "row" },
      h("button", { type: "button", id: "ceremony-approve", onclick: run(tapCeremony) }, approveLabel)),
    h("p", { class: "hint", id: "ceremony-note" }, TAP_NOTE),
    h("div", { id: "ceremony-error", class: "banner danger", role: "alert", tabindex: "-1", hidden: true }));
}

// policyChecks verifies the base version's assertion with the proxy process
// and computes the edits against a verified base (vault-page-rendering.md §5).
async function policyChecks(c) {
  const { model, v: val } = c;
  c.baseVerified = false;
  c.checksTitle = "Checked by this page";
  if (model.base === null) {
    c.checks = [{ what: "First policy version: there is no base to compare with", ok: true }];
    c.confirmWhy = "This is the first policy version. Only the gate's unsigned comparison says what it adds to the defaults, so read the whole policy.";
  } else if (model.base.assertion === null) {
    c.checks = [{ what: `Version ${model.base.version} was signed before this vault page held your passkeys, so its signature cannot be checked`, ok: false }];
    c.confirmWhy = `Version ${model.base.version}'s signature cannot be checked here, so this page shows no edits. Read the whole policy.`;
  } else {
    const challenge = v.b64u(await v.sha256(new TextEncoder().encode(model.base.change)));
    let res = null;
    let why = "";
    try {
      res = await readJSON("POST", "/v1/verify-assertion", { challenge, assertion: model.base.assertion });
    } catch (err) {
      if (err instanceof Refusal && err.code === "read_tap_needed") throw err;
      why = err.message;
    }
    c.baseVerified = Boolean(res && res.verified === true);
    const signer = c.baseVerified ? status.passkeys.find((p) => p.credential_id === res.credential_id) : null;
    c.checks = [{
      what: c.baseVerified
        ? `Version ${model.base.version}'s signature verifies with your passkey ${signer ? signer.name : res.credential_id} (${res.kind})`
        : `Version ${model.base.version}'s signature does not verify with a passkey on this vault${why ? `: ${why}` : ""}`,
      ok: c.baseVerified,
    }];
    if (c.baseVerified) c.edits = editsBox(model.base.version, val.base.change.policy, val.change.policy);
    else c.confirmWhy = `Version ${model.base.version}'s signature does not verify, so this page shows no edits. Read the whole policy.`;
  }
  c.confirmNeeded = rm.looseningConfirm(model, c.baseVerified);
  if (c.confirmNeeded && !c.confirmWhy) {
    c.confirmWhy = model.summary.too_large
      ? "The gate cannot compare this version with the one in force. Read the whole policy."
      : "The gate says this version gives agents more access.";
  }
}

function editsBox(version, before, after) {
  const { lines, unchanged } = rm.policyEdits(before, after);
  const item = (l) => {
    if (l.kind === "changed") {
      return h("li", { class: "edit-changed" }, h("code", { translate: "no" }, rm.reveal(l.key)), ": ",
        h("code", { translate: "no" }, rm.reveal(l.before ?? "absent")), " → ", h("code", { translate: "no" }, rm.reveal(l.after ?? "absent")));
    }
    return h("li", { class: `edit-${l.kind}` }, h("span", { class: "edit-sign", "aria-hidden": "true" }, l.kind === "added" ? "+ " : "− "),
      h("span", { class: "sr-only" }, l.kind === "added" ? "Added: " : "Removed: "),
      h("code", { translate: "no" }, rm.reveal(l.key)), " ", h("code", { translate: "no" }, rm.reveal(l.text)));
  };
  return h("section", { class: "check-box", "aria-label": "Edits" },
    h("h2", null, `Edits since version ${version}`),
    h("p", { class: "hint" }, "Computed on this page from the signed policy and the verified base."),
    lines.length ? h("ul", { class: "plain edits mono" }, lines.map(item)) : h("p", null, "No member changed."),
    h("p", { class: "meta" }, `${count(unchanged, "member")} unchanged.`));
}

// checksFold is the record checks in one line, "Everything here matches the proxy's own record.",
// whose list opens on a tap (D1). When any check fails it opens as an alert.
function checksFold(c) {
  if (!c.checks) return null;
  const ok = c.checks.filter((k) => k.ok).length;
  const allMatch = ok === c.checks.length;
  return h("details", { class: allMatch ? "checks-fold all-match" : "checks-fold", open: !allMatch },
    h("summary", null, allMatch ? "Everything here matches the proxy's own record." : `${ok} of ${c.checks.length} checks match the proxy's record`),
    checkList(c.checksTitle, c.checks, c.checksIntro));
}

const requestTechnicalFields = new Set(["/agentId", "/request/method", "/request/sentUrl", "/request/url",
  "/request/bodyHmac", "/bodyHmac", "/request/bodySha256", "/request/bodyTruncated", "/bodyTruncated", "/request/userAgent"]);
const isDestinationRow = (row) => row.ref === "/request/sentUrl" || row.ref === "/request/url";

// Pure helper: deduplicate all-equal non-directional Account/Region rows and
// fold low-signal provider plumbing out of .lead-box while surfacing Tier-1
// cross-account / cross-region alerts when values differ.
function declutterLeadFacts(facts, changeFacts, { hasNotesUnshown = false, hasNotesMayReplace = false, credentialInHeader = false } = {}) {
  const isAccountRow = (r) => r.style === "code" && (r.label === "Account" || r.label === "Credential's account" || / account$/i.test(r.label));
  const isRegionRow = (r) => r.style === "code" && (r.label === "Region" || / region$/i.test(r.label));
  const hasDirectionalContrast = (rows) => {
    const hasSource = rows.some((r) => /\b(?:source|original|from)\b/i.test(r.label));
    const hasDest = rows.some((r) => /\b(?:destination|dest|target|new|to)\b/i.test(r.label));
    return hasSource && hasDest;
  };
  const factsArr = Array.isArray(changeFacts) ? changeFacts : [];
  const iamRefs = new Set(factsArr.map((f, i) => (f?.key === "aws:iam-actions" ? `/facts/${i}/value` : null)).filter(Boolean));
  const unshownRefs = new Set(factsArr.map((f, i) => (f?.key === "request:unshown" ? `/facts/${i}/value` : null)).filter(Boolean));
  const mayReplaceRefs = new Set(factsArr.map((f, i) => (/^finding:\d+:may-replace-object$/.test(f?.key ?? "") ? `/facts/${i}/value` : null)).filter(Boolean));
  const hasMayReplace = facts.some((r) => r.label === "Finding: May replace an object") || mayReplaceRefs.size > 0;
  const serviceModel = facts.find((r) => r.label === "Service model" && r.style === "code");
  const signingName = facts.find((r) => r.label === "Signing name" && r.style === "code");
  const foldSigningPair = Boolean(serviceModel && signingName && serviceModel.value === signingName.value);

  const accountRows = facts.filter(isAccountRow);
  const regionRows = facts.filter(isRegionRow);
  const collapseAccounts = accountRows.length >= 2 && accountRows.every((r) => r.value === accountRows[0].value) && !hasDirectionalContrast(accountRows);
  const collapseRegions = regionRows.length >= 2 && regionRows.every((r) => r.value === regionRows[0].value) && !hasDirectionalContrast(regionRows);
  const crossAccount = accountRows.length >= 2 && !accountRows.every((r) => r.value === accountRows[0].value);
  const crossRegion = regionRows.length >= 2 && !regionRows.every((r) => r.value === regionRows[0].value);

  const alerts = [];
  if (crossAccount) {
    alerts.push({
      kind: "cross-account",
      title: "Cross-account target",
      detail: accountRows.map((r) => `${r.label}: ${r.value}`).join(" · "),
    });
  }
  if (crossRegion) {
    alerts.push({
      kind: "cross-region",
      title: "Cross-region target",
      detail: regionRows.map((r) => `${r.label}: ${r.value}`).join(" · "),
    });
  }

  const metaItems = [];
  let sdkValue = null;
  const remaining = [];
  for (const row of facts) {
    if (credentialInHeader && row.ref === "/credential/id") continue;
    if (row.label === "IAM actions" || iamRefs.has(row.ref)) continue;
    if (foldSigningPair && (row.label === "Service model" || row.label === "Signing name")) continue;
    if (row.label === "Creates only (If-None-Match: *)" && row.value === "false" && hasMayReplace) continue;
    if (hasNotesUnshown && (row.label === "Not shown here" || unshownRefs.has(row.ref))) continue;
    if (hasNotesMayReplace && (row.label === "Finding: May replace an object" || mayReplaceRefs.has(row.ref))) continue;
    if (collapseAccounts && isAccountRow(row)) continue;
    if (collapseRegions && isRegionRow(row)) continue;
    if (row.label === "SDK operation" && row.style === "code") {
      sdkValue = row.value;
      continue;
    }
    remaining.push(row);
  }
  if (sdkValue !== null) metaItems.push({ label: "SDK", value: sdkValue });
  if (collapseAccounts) metaItems.push({ label: "Account", value: accountRows[0].value });
  if (collapseRegions) metaItems.push({ label: "Region", value: regionRows[0].value });
  return { facts: remaining, metaItems, alerts };
}

// Explicit enumerated allowlist of secondary/auxiliary lead labels eligible
// for folding into "More fields". Unknown labels stay inline by default, and
// ACL is intentionally excluded because it can grant public access.
const SECONDARY_LEAD_LABELS = new Set([
  "ChecksumAlgorithm",
  "CacheControl",
  "ContentDisposition",
  "ContentEncoding",
  "StorageClass",
  "ServerSideEncryption",
  "SSECustomerAlgorithm",
  "Compatibility date",
  "Compatibility flags",
  "Placement mode",
  "Logpush",
  "Usage model",
  "ETag",
  "Update mask",
  "If-Match",
  "If-None-Match",
  "Contract digest",
  "Operation digest",
  "TLS CA SHA-256",
  "Idempotency digest",
]);

const isFindingLeadRow = (row) =>
  typeof row?.label === "string"
  && (row.label.startsWith("Finding: ") || row.label.startsWith("Loophole warning: "));

function normalizeFindingText(text, revealFn = rm.reveal) {
  return revealFn(String(text ?? "")).replace(/\s+/g, " ").trim().toLowerCase();
}

function documentKindGist(value) {
  const trimmed = String(value ?? "").trim();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) return "JSON";
  try {
    const parsed = JSON.parse(trimmed);
    if (parsed !== null && typeof parsed === "object") return "JSON";
  } catch {
    // Non-JSON document keeps the generic signed document label.
  }
  return "Signed document";
}

const FINDING_TONE_RANK = { info: 1, warning: 2, danger: 3 };

function lookupContextTone(row, context, revealFn = rm.reveal) {
  const normLabel = normalizeFindingText(row?.label, revealFn);
  const normValue = normalizeFindingText(row?.value, revealFn);
  let matched = null;
  for (const c of context) {
    if (normalizeFindingText(c?.label, revealFn) !== normLabel) continue;
    const cText = normalizeFindingText(c?.text, revealFn);
    const exact = cText === normValue;
    const prefix = cText.endsWith("…") && cText.length > 1 && normValue.startsWith(cText.slice(0, -1));
    if (exact || prefix) {
      const tone = c?.tone === "danger" || c?.tone === "warning" || c?.tone === "info" ? c.tone : null;
      if (tone !== null && (matched === null || FINDING_TONE_RANK[tone] > FINDING_TONE_RANK[matched])) {
        matched = tone;
      }
    }
  }
  return matched;
}

// Build a finding row directly from the structured RenderModel row and its
// matching context tone — zero hardcoded label allowlist. Missing or
// unrecognized context tones fail closed to "warn"; calm "info" requires an
// explicit contextTone === "info".
function buildFindingItem(row, { contextTone = null } = {}) {
  const label = String(row?.label ?? "");
  const body = String(row?.value ?? "");
  const toneTier = contextTone === "danger" ? "danger" : contextTone === "info" ? "info" : "warn";
  if (label.startsWith("Loophole warning: ")) {
    return { tier: toneTier === "danger" ? "danger" : "warn", title: label, label, body };
  }
  const rest = label.startsWith("Finding: ") ? label.slice("Finding: ".length).trim() : label;
  return { tier: toneTier, title: rest || label, label, body };
}

const ELEVATED_STORE_BINDING_RE = /^(?:The code can reach the|The code keeps the live Worker's) (?:"(?:hyperdrive|ai_search_namespace|ai_search|agent_memory|ai)"|Hyperdrive|AI Search namespace|AI Search|AI|Agent Memory)(?:\s|$)/i;
const isStoreBindingLabel = (label) =>
  label === "Finding: Store binding" || label === "Finding: Kept store binding";
const isElevatedStoreBindingRow = (row) =>
  isStoreBindingLabel(row.label) && ELEVATED_STORE_BINDING_RE.test(String(row?.value ?? ""));
const isSecretBindingLabel = (label) =>
  label === "Finding: Secret binding" || label === "Finding: Kept secret binding";
const isUploadCutFindingLabel = (label) =>
  label === "Finding: Bindings not read";

// Partition lead rows into the 3-slot visual budget:
// Slot 1: primary rows + explicit-allowlist More fields overflow
// Slot 2: Finding / legacy loophole rows rendered directly from RenderModel
// Slot 3: style: "document" rows as 1-line disclosures
function partitionLeadRows(rows, { primarySection = null, warnings = [], context = null, gate = null, alerts = [], revealFn = rm.reveal } = {}) {
  const allContext = Array.isArray(context) ? context : warnings;
  const firstSection = primarySection ?? (rows.find((r) => typeof r.section === "string")?.section ?? null);
  const sectionCounts = new Map();
  const sectionAllAgent = new Map();
  for (const row of rows) {
    if (typeof row.section !== "string") continue;
    sectionCounts.set(row.section, (sectionCounts.get(row.section) ?? 0) + 1);
    sectionAllAgent.set(row.section, (sectionAllAgent.get(row.section) ?? true) && row.style === "agent");
  }
  const inGroupedAgentSection = (row) =>
    typeof row.section === "string"
    && row.section !== firstSection
    && sectionAllAgent.get(row.section) === true
    && (sectionCounts.get(row.section) ?? 0) >= 2;

  const hasCrossAlert = alerts.some((a) => a.kind === "cross-account" || a.kind === "cross-region");
  const isMismatchProtected = (row) =>
    hasCrossAlert && (row.label === "Account" || row.label === "Credential's account" || / account$/i.test(row.label)
      || row.label === "Region" || / region$/i.test(row.label));

  const isCloudflare = gate === "cloudflare";
  const hasIndividualFallback = (row) => {
    const normLabel = normalizeFindingText(row.label, revealFn);
    const normValue = normalizeFindingText(row.value, revealFn);
    return allContext.some((c) => {
      if (normalizeFindingText(c?.label, revealFn) !== normLabel) return false;
      const cText = normalizeFindingText(c?.text, revealFn);
      return cText === normValue || (cText.endsWith("…") && cText.length > 1 && normValue.startsWith(cText.slice(0, -1)));
    });
  };
  const findingCandidates = rows.filter((row) => row.style !== "document" && isFindingLeadRow(row) && !hasIndividualFallback(row));
  const routineStoreRows = findingCandidates.filter((row) => isStoreBindingLabel(row.label) && !isElevatedStoreBindingRow(row));
  const elevatedStoreRows = findingCandidates.filter((row) => isElevatedStoreBindingRow(row));
  const secretRows = findingCandidates.filter((row) => isSecretBindingLabel(row.label));
  const hasGroupedStores = isCloudflare && allContext.some((c) =>
    isVerifiedGroupedSummary(c, routineStoreRows, { label: "Stores", prefixRe: GROUPED_STORES_RE, requireWarn: false, includeType: true, revealFn }));
  const hasGroupedElevated = isCloudflare && allContext.some((c) =>
    isVerifiedGroupedSummary(c, elevatedStoreRows, { label: "Hyperdrive & AI", prefixRe: GROUPED_ELEVATED_RE, requireWarn: true, includeType: true, allowAiEntries: true, revealFn }));
  const hasGroupedSecrets = isCloudflare && allContext.some((c) =>
    isVerifiedGroupedSummary(c, secretRows, { label: "Secrets", prefixRe: GROUPED_SECRETS_RE, requireWarn: true, includeType: false, revealFn }));
  const hasVerifiedUploadCut = isCloudflare && allContext.some(isVerifiedUploadCut);

  const slot1Candidates = [];
  const findingRows = [];
  const documentRows = [];
  const groupedAgentRows = [];
  for (const row of rows) {
    if (row.style === "document") {
      documentRows.push(row);
    } else if (isFindingLeadRow(row)) {
      const suppressedStore = isElevatedStoreBindingRow(row)
        ? hasGroupedElevated
        : isStoreBindingLabel(row.label) && hasGroupedStores;
      if ((suppressedStore
        || (hasGroupedSecrets && isSecretBindingLabel(row.label))
        || (hasVerifiedUploadCut && isUploadCutFindingLabel(row.label)))
        && !hasIndividualFallback(row)) {
        // Grouped summary line renders in gateLines above the tap; every
        // individual signed row stays inside "Everything the passkey signs".
        continue;
      }
      findingRows.push(buildFindingItem(row, { contextTone: lookupContextTone(row, allContext, revealFn) }));
    } else if (inGroupedAgentSection(row)) {
      groupedAgentRows.push(row);
    } else {
      slot1Candidates.push(row);
    }
  }

  const eligibleSecondary = slot1Candidates.filter((row) =>
    SECONDARY_LEAD_LABELS.has(row.label)
    && row.style !== "document"
    && !isFindingLeadRow(row)
    && row.label !== "Service model"
    && row.label !== "Signing name"
    && !isMismatchProtected(row));
  const totalLeadItems = slot1Candidates.length + findingRows.length + documentRows.length;
  const shouldFoldSecondary = eligibleSecondary.length >= 2 || (eligibleSecondary.length >= 1 && totalLeadItems >= 4);
  const foldedSet = shouldFoldSecondary ? new Set(eligibleSecondary) : new Set();
  const primaryRows = slot1Candidates.filter((row) => !foldedSet.has(row));
  const moreFields = shouldFoldSecondary ? eligibleSecondary : [];

  return { primaryRows, moreFields, findingRows, documentRows, groupedAgentRows };
}

// Suppress an unsigned gateLines warning or notes item only when both its
// normalized title and normalized body exactly match a visibly rendered signed
// finding in .lead-findings. Near-matches and gate-only findings remain visible.
function dedupeUnsignedWarnings(tier1Warnings, visibleSignedFindings, revealFn = rm.reveal) {
  if (!tier1Warnings.length || !visibleSignedFindings.length) return tier1Warnings;
  const signedPairs = new Set(
    visibleSignedFindings.map((f) =>
      `${normalizeFindingText(f.label, revealFn)}\0${normalizeFindingText(f.body, revealFn)}`),
  );
  return tier1Warnings.filter((w) => {
    const key = `${normalizeFindingText(w.label, revealFn)}\0${normalizeFindingText(w.text, revealFn)}`;
    return !signedPairs.has(key);
  });
}

function dedupeUnsignedNotes(unsignedNotes, visibleSignedFindings, revealFn = rm.reveal) {
  if (!unsignedNotes.length || !visibleSignedFindings.length) return unsignedNotes;
  const signedPairs = new Set(
    visibleSignedFindings.map((f) =>
      `${normalizeFindingText(f.label, revealFn)}\0${normalizeFindingText(f.body, revealFn)}`),
  );
  return unsignedNotes.filter((n) => {
    const key = `${normalizeFindingText(n.fullLabel, revealFn)}\0${normalizeFindingText(n.fullText, revealFn)}`;
    return !signedPairs.has(key);
  });
}

function renderFindingRows(items) {
  if (!items.length) return null;
  return h("div", { class: "lead-findings", "aria-label": "Findings" }, items.map((item) => {
    const tierClass = item.tier === "danger" ? "tier-danger" : item.tier === "warn" ? "tier-warn" : "tier-info";
    const isDanger = item.tier === "danger";
    const isWarn = item.tier === "warn";
    const marker = isDanger || isWarn
      ? h("span", { class: `lead-finding-glyph ${item.tier}`, "aria-hidden": "true" }, "⚠")
      : h("span", { class: "lead-finding-dot info", "aria-hidden": "true" });
    return h("div", { class: `lead-finding-row lead-finding-expanded ${tierClass}`, role: isDanger ? "alert" : null },
      h("div", { class: "lead-finding-expanded-head" },
        marker,
        h("span", { class: isDanger || isWarn ? `lead-finding-title ${item.tier}` : "lead-finding-title" }, rm.reveal(item.title))),
      h("p", { class: "lead-finding-expanded-body" }, breakable(rm.reveal(item.body))));
  }));
}

function renderLeadDocuments(docRows) {
  if (!docRows.length) return null;
  return h("div", { class: "lead-docs" }, docRows.map((row) =>
    h("details", { class: "lead-doc-row" },
      h("summary", null,
        h("span", { class: "lead-row-title" }, rm.reveal(row.label)),
        h("span", { class: "lead-row-count" }, documentKindGist(row.value))),
      h("div", { class: "lead-row-body" },
        h("pre", { class: "lead-doc-pre", translate: "no", tabindex: 0 }, row.value)))));
}

function renderMoreFields(moreRows, { change = null } = {}) {
  if (!moreRows.length) return null;
  return h("details", { class: "lead-more-fields" },
    h("summary", null,
      h("span", { class: "lead-row-title" }, "More fields"),
      h("span", { class: "lead-row-count" }, count(moreRows.length, "field"))),
    h("div", { class: "lead-row-body" },
      requestFacts(moreRows, { inlineAgent: true, change })));
}

// Pure helper: classify approval caveats into Tier 1 (expanded & colored) vs
// Tier 2 & 3 (collapsed into one calm neutral 1-line Notes bar).
function classifyApprovalNotes({ warnings = [], changeFacts = [], truncated = false, addressInfo = null } = {}) {
  const factsArr = Array.isArray(changeFacts) ? changeFacts : [];
  const mayReplaceLabels = new Set(
    factsArr
      .filter((f) => typeof f?.key === "string" && /^finding:\d+:may-replace-object$/.test(f.key) && typeof f?.label === "string")
      .map((f) => f.label),
  );
  const unshownFact = factsArr.find((f) => f?.key === "request:unshown" && typeof f?.value === "string");

  const tier1Warnings = [];
  const proxyNotes = [];
  const unsignedNotes = [];

  // Proxy-attested body_truncated must never be suppressed by unsigned gate context.
  if (truncated) {
    proxyNotes.push({
      kind: "truncated",
      summaryLabel: "Body cut short (proxy saw only the start)",
      fullLabel: "Body cut short",
      fullText: "The proxy could read only the start of the request body.",
      isAlert: false,
    });
  }

  for (const c of warnings) {
    if (isPolicyRedactedLine(c) || isChangedSinceLine(c) || isGroupedBindingLine(c) || isElevatedGroupedLabel(c.label)) {
      tier1Warnings.push(c);
      continue;
    }
    if (isUnshownLine(c)) {
      const target = unshownFact ? unshownFact.value : null;
      proxyNotes.push({
        kind: "unshown",
        summaryLabel: target ? `Not shown: ${target}` : `Not shown: ${c.text}`,
        fullLabel: "Not shown here",
        fullText: target ? `${c.text} (${target})` : c.text,
        isAlert: false,
      });
      continue;
    }
    if (isTruncatedLine(c)) {
      proxyNotes.push({
        kind: "truncated",
        summaryLabel: c.label,
        fullLabel: c.label,
        fullText: c.text,
        isAlert: false,
      });
      continue;
    }
    if (mayReplaceLabels.has(c.label)) {
      proxyNotes.push({
        kind: "may-replace",
        summaryLabel: "May replace an object",
        fullLabel: "May replace an object",
        fullText: c.text,
        isAlert: false,
      });
      continue;
    }
    if (c.tone === "danger") {
      tier1Warnings.push(c);
      continue;
    }
    unsignedNotes.push({
      kind: "gate-line",
      summaryLabel: `From the gate (unsigned): ${c.label}`,
      fullLabel: c.label,
      fullText: c.text,
    });
  }

  if (addressInfo) {
    proxyNotes.push({
      kind: "same-network",
      summaryLabel: addressInfo.summaryLabel,
      fullLabel: addressInfo.fullLabel,
      fullText: addressInfo.fullText,
      isAlert: true,
    });
  }

  return { tier1Warnings, proxyNotes, unsignedNotes };
}

function buildCeremonyNotesBar(classified, of = "") {
  const allLabels = [...classified.proxyNotes, ...classified.unsignedNotes].map((n) => rm.reveal(n.summaryLabel));
  if (!allLabels.length) return null;
  const summaryText = allLabels.join(" · ");
  const total = allLabels.length;
  const autoOpen = summaryText.length > 220;
  const proxyItems = classified.proxyNotes.map((n) =>
    h("div", { class: "ceremony-note-item", role: n.isAlert ? "alert" : null },
      h("strong", null, `${rm.reveal(n.fullLabel)}: `),
      breakable(rm.reveal(n.fullText))));
  const unsignedBlock = classified.unsignedNotes.length
    ? h("div", { class: "ceremony-notes-unsigned" },
      h("span", { class: "ceremony-notes-prov" }, rm.FROM_THE_GATE),
      classified.unsignedNotes.map((n) =>
        h("div", { class: "ceremony-note-unsigned-item" },
          h("strong", null, `${rm.reveal(n.fullLabel)}: `),
          breakable(rm.reveal(n.fullText)))))
    : null;
  return h("details", { class: "ceremony-notes", open: autoOpen, "aria-label": `Notes${of}` },
    h("summary", null,
      classified.proxyNotes.some((n) => n.isAlert) ? h("span", { class: "notice-icon", "aria-hidden": "true" }, "⚠") : null,
      h("span", { class: "ceremony-notes-title" }, count(total, "note")),
      h("span", { class: "ceremony-notes-summary" }, summaryText)),
    h("div", { class: "ceremony-notes-list" }, proxyItems, unsignedBlock));
}

function includeRequestDestination(facts, change) {
  const value = rm.reveal(change.request.sentUrl);
  if (!facts.some((row) => isDestinationRow(row) && row.value === value)) {
    facts.unshift({ label: "Destination", ref: "/request/sentUrl", style: "code", value });
  }
}

// Read the summary and Details from the same signed values. Only the summary
// shortens identifiers or suppresses redundant fields.
function requestReview(c, rows) {
  const { change, sections } = c.v;
  const isRoute = c.model.gate === "route";
  const action = change.actions.findIndex((a) => a?.mode === "ask");
  const prefix = `/actions/${action}`;
  const facts = rows.filter((row) => {
    const fact = change.facts?.[Number(/^\/facts\/(\d+)\/value$/.exec(row.ref)?.[1])];
    const target = change.actions[action]?.targets;
    const pr = target?.pr;
    const key = `pr:${target?.repo}#${pr}`;
    if (pr && ((fact?.key === `${key}:base` && fact.value === target.base)
      || (fact?.key === `${key}:head` && fact.value === target.headSha))) return false;
    const agentText = change.agentText?.[Number(/^\/agentText\/(\d+)\/text$/.exec(row.ref)?.[1])];
    const decidingUrl = !isRoute && row.section === sections[0].title && isDestinationRow(row);
    return row.section !== rm.ALSO_SIGNED && (decidingUrl || !requestTechnicalFields.has(row.ref))
      && row.ref !== `${prefix}/action` && row.ref !== `${prefix}/mode`
      && !(c.model.gate === "github" && /^pr:.*:title$/.test(agentText?.key ?? ""));
  });
  const hasResource = facts.some(({ ref }) =>
    /^\/actions\/\d+\/targets\/(?!repo(?:\/|$))/.test(ref)
    || (/^\/actions\/\d+\/targets$/.test(ref) && Object.keys(rm.resolve(change, ref) ?? {}).some((key) => key !== "repo")));
  if (isRoute || !hasResource) includeRequestDestination(facts, change);
  if (isRoute) facts.unshift({ label: "Method", ref: "/request/method", style: "code", value: rm.reveal(change.request.method) });
  const actionId = typeof change.actions[action]?.action === "string" ? rm.reveal(change.actions[action].action) : null;
  const credentialId = typeof change.credential?.id === "string" ? rm.reveal(change.credential.id) : null;
  const warnings = approvalWarnings(c.model);
  const addressInfo = addressNoticeData(c.record);
  const notes = classifyApprovalNotes({ warnings, changeFacts: change.facts, truncated: c.record.body_truncated, addressInfo });
  return { title: rm.reveal(sections[0].title), primarySection: sections[0].title, rows, facts, warnings, notes, change,
    machine: rm.reveal(c.record.agent_id), credentialId, actionId, prefix, address: addressNotice(c.record), truncated: c.record.body_truncated };
}

// ---- the signing sentence (C-sentence-approval-form) ----

// The words a title opens with when it already reads as something to do, the
// same list as the gate app's (gate/packages/core/src/sentence.ts); a gate
// test compares the two.
const SENTENCE_VERBS = new Set((
  "abort accept activate add advertise allocate apply approve archive assign associate attach authorize backup batch begin bulk " +
  "bundle buy cancel change charge clear close comment commit complete configure confirm control converse convert copy count create " +
  "deactivate deallocate decode decrypt delete deploy deprovision deregister describe destroy detach disable disassociate dispatch " +
  "dismiss download edit embed enable encrypt enroll execute expire export extend expose fetch finish fork generate get give import insert " +
  "install invalidate invite invoke issue join kick label leave list lock make manage mark merge mint modify monitor move open organize pass " +
  "patch pause pin post predict provision publish purchase purge push put query re-run read reboot rebuild register reject " +
  "release remove rename renew reopen replace replicate report request rerun reset resize resolve restart restore resume retry " +
  "revoke roll rotate run scale schedule search select send set share sign start stop stream submit subscribe suspend swap sync " +
  "tag tail take terminate transfer trash trigger turn unarchive unassign undelete undeploy uninstall unlabel unlink unlock unmerge " +
  "unmonitor unpin unpublish unshare unsubscribe untag unwrap update upgrade upload use validate verify watch withdraw wrap " +
  "write"
).split(" "));

const lowerFirst = (text) => text.charAt(0).toLowerCase() + text.slice(1);
const said = (value) => h("strong", { translate: "no" }, breakable(rm.reveal(String(value))));

// titleWords turns a title into what follows the machine's name: "Delete a
// Hetzner server" reads as is, and a title without a verb gets "run".
function titleWords(title) {
  const [first] = title.split(/[\s,]/, 1);
  return SENTENCE_VERBS.has(first.toLowerCase()) ? lowerFirst(title) : `run ${title}`;
}

// signedWords says what an action on its signed targets does, for the GitHub
// actions with words of their own and for the route gate; null for any other.
// targets is a request's or a grant's, and a target a grant leaves out is any.
function signedWords(gate, action, targets, { wholeRepo = false, pulls = null, facts = null } = {}) {
  if (gate === "route" && action === "route.call" && typeof targets.host === "string" && typeof targets.method === "string") {
    const summaryFact = Array.isArray(facts)
      ? facts.find((f) => f && f.key === "route:summary" && typeof f.value === "string" && f.value.trim() !== "")
      : null;
    const summary = summaryFact ? summaryFact.value.trim() : null;
    const path = typeof targets.path === "string" && targets.path !== "" ? targets.path : null;
    const genericSummary = path ? `${targets.method} ${targets.host}${path}` : `${targets.method} ${targets.host}`;
    if (summary && summary !== genericSummary) {
      const [first] = summary.split(/[\s,]/, 1);
      if (SENTENCE_VERBS.has(first.toLowerCase())) return [said(lowerFirst(summary))];
    }
    const target = path ? `${targets.host}${path}` : targets.host;
    return ["send a ", said(targets.method), " request to ", said(target)];
  }
  if (gate !== "github" || typeof targets.repo !== "string") return null;
  const repo = said(targets.repo);
  if (action === "pr.merge" || action === "pr.auto_merge") {
    if (!pulls && targets.pr !== undefined && !Number.isSafeInteger(targets.pr)) return null;
    const pr = said(pulls ? `${pulls} pull requests` : targets.pr === undefined ? "any pull request" : `pull request ${targets.pr}`);
    return [action === "pr.merge" ? "merge " : "turn on auto-merge for ", pr, " into ", said(targets.base ?? "any branch"), " of ", repo];
  }
  if (action === "git.push") {
    return ["push to ", said(wholeRepo || targets.branch === undefined ? "any branch but the default branch or release/*" : targets.branch), " of ", repo];
  }
  return null;
}

// requestWords is what the request does, in the sentence; pulls counts the
// pull requests of a group that merges several into one branch.
function requestWords(c, review, pulls = null) {
  const { change } = review;
  const [action] = change.actions;
  const targets = action?.targets ?? {};
  const plain = change.actions.length === 1 && targets.command === undefined && targets.bot === undefined;
  const words = plain ? signedWords(c.model.gate, action.action, targets, { pulls, facts: change.facts }) : null;
  return words ?? titleOnly(c, review);
}

// titleOnly says what a request does by its title and its repo alone.
function titleOnly(c, review) {
  const { actions } = review.change;
  const repo = actions.length === 1 ? actions[0]?.targets?.repo : null;
  return [said(titleWords(review.title)), ...(c.model.gate === "github" && typeof repo === "string" ? [" in ", said(repo)] : [])];
}

// What a GitHub grant leaves asking, by the target it signs as false, in the
// words and the order of the gate's label.
const STILL_ASKS = {
  forced: (action) => action === "tag.push" ? "moving an existing tag" : "force pushes",
  sensitive: (action) => action === "git.push" ? "pushes that change CI, build or dependency files" : "PRs that change CI, build or dependency files",
  fork: () => "PRs from forks",
  tagRun: () => "reruns of runs on a tag",
};

const ciStillAsks = (forks) => `Pull requests that change CI, build or dependency files${forks ? ", or come from forks," : ""} still ask.`;

// stillAsksLine says what a grant leaves asking: a merge's in the words of
// the approval page, anything else as the gate lists it.
function stillAsksLine(keys, phrases) {
  if (!phrases.length) return "";
  const [forks, ci] = [keys.includes("fork"), phrases.includes(STILL_ASKS.sensitive("pr.merge"))];
  if (phrases.length > Number(forks) + Number(ci)) return `Still asks: ${phrases.join(", ")}`;
  return ci ? ciStillAsks(forks) : "Pull requests from forks still ask.";
}

// grantWords is what a grant lets the agent do, and what it leaves asking.
// Without words of its own it reads the gate's label; a label that does not
// read on from the machine's name stays whole under the sentence.
function grantWords(c, review, choice) {
  const label = rm.reveal(choice.label);
  const scope = choice.scope;
  const targets = scope?.targets && typeof scope.targets === "object" ? scope.targets : null;
  // The signed targets say what still asks. The label gives up only that list,
  // at its end: a name in it can hold any words, and a long name can cut the
  // list off.
  const keys = c.model.gate === "github" && targets ? Object.keys(STILL_ASKS).filter((key) => targets[key] === false) : [];
  const phrases = keys.map((key) => STILL_ASKS[key](scope.action));
  const tail = `. Still asks: ${phrases.join(", ")}`;
  const reach = phrases.length && label.endsWith(tail) ? label.slice(0, -tail.length) : label;
  const rest = stillAsksLine(keys, phrases);
  // The shorter words lose nothing for these two, unless the grant lets
  // sensitive paths through, as an older gate can offer: only its line says so.
  const short = targets && (targets.sensitive === false ? ["pr.merge", "git.push"].includes(scope.action)
    : scope.action === "git.push" && !/\bincluded\b/i.test(label));
  const words = short
    ? signedWords(c.model.gate, scope.action, { repo: scope.repo, ...scope.targets }, { wholeRepo: scope.wholeRepo === true }) : null;
  if (words) return { words, rest };
  const [first] = reach.split(/[\s,]/, 1);
  // "Do review.approve …" names no more than the action, so the request's title stays in view.
  if (first === "Do") return { words: [said(lowerFirst(reach))], rest, title: review.title };
  if (SENTENCE_VERBS.has(first.toLowerCase())) return { words: [said(lowerFirst(reach))], rest };
  return { words: requestWords(c, review), rest: label };
}

const sentenceOf = (who, words, end) => h("h2", { class: "sign-sentence", id: "sign-sentence" }, "Let ", said(who), " ", words, end);

// saidRow: whether the sentence of a request already gives this signed row.
function saidRow(c, review, row, words) {
  const pulls = new Set([`${review.prefix}/targets/repo`, `${review.prefix}/targets/pr`, `${review.prefix}/targets/base`, `${review.prefix}/targets/branch`]);
  return c.model.gate === "github" && pulls.has(row.ref)
    && words.some((w) => w instanceof Element && (w.textContent === row.value || w.textContent === `pull request ${row.value}`));
}

const UNCHECKED_PATHS = /^(?:\d+ renamed: old paths not checked|only the first \d+ of \d+ files checked)$/;

// sensitiveChange is the pull request's signed fact that names the CI, build
// or dependency files it changes; null without a file, whose row says why.
function sensitiveChange(change) {
  for (const [i, fact] of (change.facts ?? []).entries()) {
    const pr = /^pr:[^:#]+#(\d+):sensitive-paths$/.exec(fact?.key ?? "")?.[1];
    if (pr === undefined || fact.code !== true || typeof fact.value !== "string") continue;
    const lines = fact.value.split("\n");
    const files = lines.filter((line) => !UNCHECKED_PATHS.test(line));
    if (files.length) return { ref: `/facts/${i}/value`, pr, files, unchecked: lines.filter((line) => UNCHECKED_PATHS.test(line)) };
  }
  return null;
}

const DECIDES_CI = /^\.github\/(?:workflows|actions)\//;
const listed = (items) => items.length < 2 ? items.join("") : `${items.slice(0, -1).join(", ")} and ${items.at(-1)}`;

// sensitiveNotice names the pull requests that change those files, above the
// tap; files names each file for one pull request, and a group's rows do for it.
function sensitiveNotice(changes, { widened = null } = {}) {
  if (!changes.length) return null;
  const ci = changes.every((s) => s.files.every((file) => DECIDES_CI.test(file)));
  const [one] = changes;
  const what = changes.length > 1
    ? [`Pull requests ${listed(changes.map((s) => s.pr))} change files that ${ci ? "decide what runs in CI" : "can decide what CI, a build or an install runs"}.`]
    : [`Pull request ${one.pr} changes `, one.files.flatMap((file, i) => [i ? ", " : null, h("code", { translate: "no" }, breakable(rm.reveal(file)))]),
      ci ? ", which decides what runs in CI." : ", which can decide what CI, a build or an install runs.",
      one.unchecked.length ? ` scro did not check all of it: ${one.unchecked.join(", ")}.` : null];
  return h("p", { class: "sign-notice", role: "alert" }, h("span", { "aria-hidden": "true" }, "⚠"),
    h("span", null, what, widened ? ` You allow it now, but others like it${widened.forks ? ", and ones from forks," : ""} still ask.` : null));
}

// pullLink opens the signed pull request on GitHub; null for any other request.
function pullLink(c, change) {
  const targets = change.actions.length === 1 ? change.actions[0]?.targets : null;
  if (c.model.gate !== "github" || !targets || !Number.isSafeInteger(targets.pr) || !/^(?!\.+\/)[\w.-]+\/(?!\.+$)[\w.-]+$/.test(targets.repo ?? "")) return null;
  return h("a", { class: "pull-link", href: `https://github.com/${targets.repo}/pull/${targets.pr}`, target: "_blank", rel: "noopener noreferrer" },
    `Open pull request ${targets.pr} on GitHub`);
}

// routeEditRulesLink opens the credential on the vault page to edit ask rules; null for any other gate.
function routeEditRulesLink(c, change) {
  if (c.model.gate !== "route") return null;
  const id = typeof change.credential?.id === "string" ? change.credential.id : "";
  if (!v.CREDENTIAL_ID.test(id)) return null;
  return h("a", {
    class: "pull-link",
    href: `#credential=${encodeURIComponent(id)}`,
    target: "_blank",
    rel: "noopener noreferrer",
    "aria-label": `Edit rules for ${rm.reveal(id)}`,
  }, "Edit rules");
}

const GATE_SURFACE_LABELS = {
  github: "GitHub",
  aws: "AWS",
  gcp: "Google Cloud",
  googleworkspace: "Google Workspace",
  azure: "Azure",
  cloudflare: "Cloudflare",
  railway: "Railway",
  fly: "Fly.io",
  hetzner: "Hetzner Cloud",
  slack: "Slack",
  ssbroker: "Session Syncer broker",
  polar: "Polar",
  llm: "Direct LLM",
  mcp: "MCP",
  pg: "PostgreSQL",
  ssh: "SSH",
  route: "API key",
};
const GATE_SURFACE_ICONS = {
  github: "icon-gate-github",
  aws: "icon-gate-aws",
  gcp: "icon-gate-gcp",
  googleworkspace: "icon-gate-googleworkspace",
  azure: "icon-gate-azure",
  cloudflare: "icon-gate-cloudflare",
  railway: "icon-gate-railway",
  fly: "icon-gate-fly",
  hetzner: "icon-gate-hetzner",
  slack: "icon-gate-slack",
  ssbroker: "icon-gate-ssbroker",
  polar: "icon-gate-polar",
  pg: "icon-gate-pg",
  ssh: "icon-gate-ssh",
};
const LLM_HOST_PROVIDERS = {
  "api.openai.com": "OpenAI",
  "api.anthropic.com": "Anthropic",
  "generativelanguage.googleapis.com": "Google",
  "openrouter.ai": "OpenRouter",
};

function verifiedLlmProvider(record, change) {
  const raw = (record && typeof record.url === "string" && record.url) || (change && change.request && typeof change.request.sentUrl === "string" && change.request.sentUrl) || "";
  if (!raw) return "";
  const match = /^https:\/\/([^/?#:@]+)(?::443)?(?:[/?#]|$)/i.exec(raw);
  if (!match) return "";
  const host = match[1].toLowerCase();
  return Object.hasOwn(LLM_HOST_PROVIDERS, host) ? LLM_HOST_PROVIDERS[host] : "";
}

function callerSurfaceOf(gate, record, change) {
  if (gate === "route") return { kind: "api-key", label: "API key", badge: "KEY", iconId: "icon-key" };
  if (gate === "llm") {
    const provider = verifiedLlmProvider(record, change);
    return { kind: "api-key", label: provider ? `${provider} · API key` : "Direct LLM · API key", badge: "KEY", iconId: "icon-key" };
  }
  if (gate === "mcp") return { kind: "mcp", label: "MCP server", badge: "MCP", iconId: null };
  if (gate === "pg") return { kind: "mcp", label: "PostgreSQL · MCP", badge: null, iconId: "icon-gate-pg" };
  const label = Object.hasOwn(GATE_SURFACE_LABELS, gate) ? GATE_SURFACE_LABELS[gate] : (gate || "");
  const iconId = Object.hasOwn(GATE_SURFACE_ICONS, gate) ? GATE_SURFACE_ICONS[gate] : null;
  return { kind: "service", label, badge: null, iconId };
}

function surfaceIcon(iconId) {
  if (!iconId) return null;
  const tpl = typeof document !== "undefined" ? document.getElementById(iconId) : null;
  return tpl && tpl.content && tpl.content.firstElementChild ? tpl.content.firstElementChild.cloneNode(true) : null;
}

function callerSurfacePrefix(gate, record, change) {
  if (!gate) return null;
  const s = callerSurfaceOf(gate, record, change);
  if (s.badge === "MCP") {
    return h("span", { class: "sign-surface" },
      h("span", { class: "surface-tag", "aria-hidden": "true" }, "MCP"),
      h("span", null, rm.reveal(s.label)));
  }
  return h("span", { class: "sign-surface" },
    s.iconId ? h("span", { class: "surface-mark", "aria-hidden": "true" }, surfaceIcon(s.iconId)) : null,
    h("span", null, rm.reveal(s.label)));
}

const requestAction = (action) => action ? h("code", { class: "meta", translate: "no" }, breakable(action)) : null;

const requestFactSources = new Map([["GitHub lookups", "from GitHub"], ["From the request", "from the request"]]);

function requestFacts(rows, { inlineAgent = false, change = null, primarySection = null, afterPrimary = null } = {}) {
  if (!rows.length) return afterPrimary ? [afterPrimary] : null;
  const firstSection = primarySection ?? (rows.find((r) => typeof r.section === "string")?.section ?? null);
  const sectionCounts = new Map();
  const sectionAllAgent = new Map();
  for (const row of rows) {
    if (typeof row.section !== "string") continue;
    sectionCounts.set(row.section, (sectionCounts.get(row.section) ?? 0) + 1);
    sectionAllAgent.set(row.section, (sectionAllAgent.get(row.section) ?? true) && row.style === "agent");
  }
  const renderRow = (row, withAgentNote) => {
    const shortHead = (row.label === "Head commit" || /^PR #\d+ head commit$/.test(row.label)) && /^[a-f0-9]{40,64}$/i.test(row.value);
    const source = requestFactSources.get(row.section);
    const rawVal = row.style === "agent" && change && typeof row.ref === "string" ? rm.resolve(change, row.ref) : null;
    const rawLength = typeof rawVal === "string" ? rawVal.length : null;
    const rawHasNewline = typeof rawVal === "string" ? rawVal.includes("\n") : null;
    return h("div", { class: "fact" }, h("dt", null, rm.reveal(row.label), source === undefined ? null : ` (${source})`),
      h("dd", null, rowValue(shortHead ? { ...row, value: row.value.slice(0, 12) } : row, false, {
        withAgentNote,
        inlineChip: inlineAgent && withAgentNote,
        rawLength,
        rawHasNewline,
      })));
  };
  const blocks = [];
  let pending = [];
  let placedAfterPrimary = false;
  const flush = () => {
    if (!pending.length) return;
    blocks.push(h("dl", { class: "review-facts" }, pending));
    pending = [];
  };
  for (let i = 0; i < rows.length; ) {
    const sec = rows[i].section;
    if (typeof sec === "string" && sec !== firstSection && sectionAllAgent.get(sec) === true && (sectionCounts.get(sec) ?? 0) >= 2) {
      flush();
      if (afterPrimary && !placedAfterPrimary) {
        blocks.push(afterPrimary);
        placedAfterPrimary = true;
      }
      const run = [];
      while (i < rows.length && rows[i].section === sec) run.push(rows[i++]);
      const allAgentText = run.every((row) => isAgentTextRef(row.ref));
      const hasOutboundContent = run.some(isOutboundContentRow);
      const groupTitle = allAgentText ? rm.reveal(sec) : "Request payload";
      const noteText = allAgentText ? AGENT_TEXT_EXPLANATION : AGENT_SECTION_HINT;
      const hintLabel = allAgentText ? `${groupTitle} info` : "Request payload info";
      const showOrigin = !allAgentText && sec !== "Request payload";
      blocks.push(h("div", { class: "agent-review-wrap" },
        h("details", { class: "agent-review-group", open: hasOutboundContent },
          h("summary", { class: "agent-review-summary" },
            h("span", { class: "agent-review-title" }, `${groupTitle} (${count(run.length, "field")})`),
            h("span", { class: "agent-review-hint-spacer", "aria-hidden": "true" })),
          h("div", { class: "agent-review-body" },
            showOrigin ? h("p", { class: "agent-review-origin" }, rm.reveal(sec)) : null,
            h("p", { class: "agent-review-note" }, noteText),
            h("dl", { class: "review-facts" }, run.map((row) => renderRow(row, false))))),
        agentInfoHint(hintLabel, noteText)));
    } else {
      pending.push(renderRow(rows[i++], true));
    }
  }
  flush();
  if (afterPrimary && !placedAfterPrimary) blocks.push(afterPrimary);
  return blocks;
}

function requestReviewNotes(review, of = "") {
  return [
    review.truncated ? h("p", { class: "banner warn" }, "The proxy could read only the start of the request body.") : null,
    gateLines(review.warnings, of),
  ];
}

function requestDetails(c, review, id, title, { withGrant = false, withChecks = false } = {}) {
  return foldDialog(id, title,
    h("div", { class: "signed-box" }, signedRows(review.rows), c.grantRows || null),
    withChecks ? checksFold(c) : null,
    recordFacts(c.record), gateBox(c.model, withGrant));
}

function renderPolicy(c, unlocked, rows) {
  const summary = c.model.summary;
  const readWhole = !c.baseVerified || summary.too_large || summary.loosening_omitted > 0;
  const policy = { style: "document", value: rm.shown(c.v.change.policy, "document") };
  const { gate, proposal } = c.v.change;
  const identity = [["Gate", gate], ["Proposal", proposal]].flatMap(([label, value]) =>
    typeof value === "string" ? [{ label, style: "code", value: rm.reveal(value) }] : []);
  const details = foldDialog("ceremony-signed", "Policy details",
    c.edits,
    h("section", { class: "signed-box" }, h("h2", null, "What the passkey signs"), signedRows(rows, false)));
  fill($("ceremony-main"),
    unlocked,
    requestFacts(identity),
    h("ul", { class: "checks-list policy-base" }, c.checks.map((check) =>
      h("li", { class: check.ok ? "ok" : "bad" }, check.what))),
    gateBox(c.model),
    readWhole ? h("section", { class: "signed-box" },
      h("h2", null, "The whole signed policy"), rowValue(policy, true)) : null,
    tapFoot(c, { details, readWhole }));
}

// tapFoot is the tap's button with its note and error; lead, an approval's
// grant choice, sits right above the button (approval-options §6.9).
function tapFoot(c, { lead = null, denyHref = null, readWhole = true, details = null } = {}) {
  const confirm = c.confirmNeeded
    ? h("div", { class: "tap-danger confirm-block" },
      readWhole ? h("p", null, h("strong", null, c.confirmWhy || "Read the whole policy before confirming.")) : null,
      h("label", { class: "check confirm" },
        h("input", { type: "checkbox", id: "ceremony-confirm", onchange: () => {
          sendHandoff("choose");
          updateTap(c);
        } }),
        h("span", null, readWhole ? "I read the whole policy and confirm this change" : "I reviewed and confirm the wider access")))
    : null;
  return h("div", { class: "ceremony-foot", id: "ceremony-foot" },
    lead,
    confirm,
    details,
    h("div", { class: "row" },
      h("button", { type: "button", id: "ceremony-approve", onclick: run(tapCeremony) },
        c.members ? `Approve all ${c.members.length} with passkey` : CEREMONY_TEXT[c.v.ceremony].approve),
      denyHref ? h("a", { class: "deny-escape", href: denyHref, rel: "noreferrer" }, "Deny on scro") : null),
    h("p", { class: "hint", id: "ceremony-note" }, TAP_NOTE),
    h("div", { id: "ceremony-error", class: "banner danger", role: "alert", tabindex: "-1", hidden: true }));
}

// renderReady shows what the tap signs and the verb's button. An approval
// puts the request, its risks and the reach of the tap ahead of the action.
function renderReady(c) {
  const kind = c.v.ceremony;
  const text = CEREMONY_TEXT[kind];
  let lede = text.lede;
  if (kind === "ui.session") lede = `Sign in to scro at ${rm.reveal(c.v.change.origin)}.`;
  // The version step from the signed /base (vault-page-rendering.md §5).
  if (kind === "policy.version") lede = c.v.change.base === null ? "The first version." : `Version ${c.v.change.base} → ${c.v.change.base + 1}.`;
  ceremonyHeading(text.title, lede);
  const unlocked = c.unlockedFor
    ? h("p", { class: "banner ok", role: "status", id: "ceremony-unlocked" }, `The vault is unlocked for ${fmtDuration(c.unlockedFor)}. Next: ${AFTER_UNLOCK[kind]}.`)
    : null;
  const isGroupOrBatch = kind === "approval.group" || kind === "approval.batch";
  const changed = c.changed
    ? h("p", { class: "banner warn", role: "alert", tabindex: "-1", id: "ceremony-changed" },
      isGroupOrBatch ? "The agent changed one of these requests meanwhile, so nothing was approved. Check them, then approve again." : "The agent changed this request meanwhile, so nothing was approved. Check it, then approve again.")
    : null;
  if (isGroupOrBatch) {
    renderGroup(c, [changed, unlocked]);
    updateTap(c);
    return;
  }
  const rows = rm.rowsOf(c.v.change, "change", c.v.sections);
  if (kind === "approval") {
    const chosen = chosenGrant(c);
    const review = requestReview(c, rows);
    // The foot first: its grant control builds the grant rows the fold shows.
    const denyHref = status && status.ui_origin && c.handoff && c.handoff.body && c.handoff.body.approval_id
      ? rm.returnHref(status.ui_origin, `/approvals/${encodeURIComponent(c.handoff.body.approval_id)}`)
      : null;
    const granted = chosen ? grantWords(c, review, chosen.choice) : null;
    const words = granted ? granted.words : requestWords(c, review);
    const sentence = sentenceOf(review.machine, words, ", once");
    const sensitive = sensitiveChange(review.change);
    // The notice then says what still asks, so no other line does.
    const excluded = chosen?.choice.scope?.targets;
    const widened = sensitive && excluded?.sensitive === false && excluded.pr === undefined ? { forks: excluded.fork === false } : null;
    if (widened && granted.rest === ciStillAsks(widened.forks)) granted.rest = "";
    const reach = chosen ? grantControl(c, chosen, granted, sentence) : null;
    const foot = tapFoot(c, { denyHref });
    const pull = pullLink(c, review.change);
    const editRules = routeEditRulesLink(c, review.change);
    // The link names the pull request, so its row would say it again.
    const unsaid = review.facts.filter((f) => f.ref !== sensitive?.ref && !(pull && f.ref === `${review.prefix}/targets/pr`) && !saidRow(c, review, f, words));
    const rawFacts = c.model.gate === "github"
      ? unsaid.filter((f) => !["/credential/id", "/credential/owner"].includes(f.ref))
      : unsaid;
    const showCredInHeader = Boolean(review.credentialId) && c.model.gate !== "github";
    const hasNotesUnshown = review.notes.proxyNotes.some((n) => n.kind === "unshown");
    const hasNotesMayReplace = review.notes.proxyNotes.some((n) => n.kind === "may-replace");
    const { facts, metaItems, alerts } = declutterLeadFacts(rawFacts, review.change.facts, {
      hasNotesUnshown,
      hasNotesMayReplace,
      credentialInHeader: showCredInHeader,
    });
    const partitioned = partitionLeadRows(facts, {
      primarySection: review.primarySection,
      warnings: review.warnings,
      context: c.model.context,
      gate: c.model.gate,
      alerts,
    });
    const metaGrid = metaItems.length
      ? h("div", { class: "lead-meta-grid" }, metaItems.map((m) =>
        h("span", null, `${m.label} `, h("strong", { translate: "no" }, m.value))))
      : null;
    const alertBanners = alerts.map((a) =>
      h("div", { class: "tier1-alert", role: "alert" },
        h("span", { class: "tier1-alert-icon", "aria-hidden": "true" }, "⚠"),
        h("span", null, h("strong", null, `${a.title}: `), breakable(a.detail))));
    const findingsStack = renderFindingRows(partitioned.findingRows);
    const docsStack = renderLeadDocuments(partitioned.documentRows);
    const moreFieldsRow = renderMoreFields(partitioned.moreFields, { change: review.change });
    const dedupedTier1Warnings = dedupeUnsignedWarnings(review.notes.tier1Warnings, partitioned.findingRows);
    const notesBar = buildCeremonyNotesBar({
      ...review.notes,
      unsignedNotes: dedupeUnsignedNotes(review.notes.unsignedNotes, partitioned.findingRows),
    });
    fill($("ceremony-main"),
      changed,
      unlocked,
      h("section", { class: "lead-box", "aria-label": "What the request does" },
        sentence,
        reach ? reach.custom : null,
        reach ? reach.subtitle : null,
        sensitiveNotice(sensitive ? [sensitive] : [], { widened }),
        ...alertBanners,
        h("p", { class: "meta sign-meta" }, callerSurfacePrefix(c.model.gate, c.record, review.change), granted?.title ? h("span", null, granted.title) : null, requestAction(review.actionId), showCredInHeader ? h("code", { translate: "no" }, review.credentialId) : null),
        requestFacts(partitioned.primaryRows, { inlineAgent: true, change: review.change, primarySection: review.primarySection, afterPrimary: metaGrid }),
        findingsStack,
        docsStack,
        moreFieldsRow,
        requestFacts(partitioned.groupedAgentRows, { inlineAgent: true, change: review.change, primarySection: review.primarySection }),
        pull,
        editRules,
        checksFold(c)),
      gateLines(dedupedTier1Warnings),
      notesBar,
      reach ? reach.targets : null,
      reach ? reach.below : null,
      requestDetails(c, review, "ceremony-signed", "Everything the passkey signs", { withGrant: chosen !== null }),
      foot);
  } else if (kind === "policy.version") {
    renderPolicy(c, unlocked, rows);
  } else if (kind === "audit.export") {
    renderAuditExport(c, unlocked, rows);
  } else if (kind === "bundle.template") {
    renderBundleTemplate(c, unlocked, rows);
  } else if (kind === "bundle.activate") {
    renderBundleActivate(c, unlocked, rows);
  } else if (kind === "bundle.remove") {
    renderBundleRemove(c, unlocked, rows);
  } else {
    const signedBox = h("section", { class: "signed-box", "aria-labelledby": "signed-title" },
      h("h2", { id: "signed-title" }, "What the passkey signs"),
      signedRows(rows));
    fill($("ceremony-main"),
      unlocked,
      c.checks ? checkList(c.checksTitle, c.checks, c.checksIntro) : null,
      signedBox, gateBox(c.model),
      tapFoot(c));
  }
  if (c.updateGrant) c.updateGrant();
  updateTap(c);
}

// A group shares source and action eligibility. A generalized batch shares the
// agent identity and may span heterogeneous gates and actions, with high-impact
// members pinned to the top and zero agent-written text rendered on the vault origin.
function renderGroup(c, notices) {
  const n = c.members.length;
  const isBatch = c.batchKind === "approval.batch";
  ceremonyHeading(CEREMONY_TEXT[isBatch ? "approval.batch" : "approval.group"].title);
  const reviews = c.members.map((m) => requestReview(m, rm.rowsOf(m.v.change, "change", m.v.sections)));
  const first = reviews[0];
  const sameTitle = reviews.every((r) => r.title === first.title);
  const sameAddressNotice = reviews.every((r) => r.address?.textContent === first.address?.textContent);
  const shared = isBatch ? [] : first.facts.filter((row) => [`${first.prefix}/targets/repo`, `${first.prefix}/targets/base`].includes(row.ref)
    && reviews.every((r) => r.facts.some((f) => f.ref === r.prefix + row.ref.slice(first.prefix.length)
      && f.value === row.value && f.label === row.label && f.style === row.style)));
  const sharedCredentials = isBatch ? [] : first.facts.filter((row) => ["/credential/id", "/credential/owner"].includes(row.ref)
    && reviews.every((r) => r.facts.some((f) => f.ref === row.ref && f.value === row.value)));
  const sharedFirstTime = first.warnings.find((w) => w.label === "First time" && reviews.every((r) =>
    r.warnings.some((x) => x.label === w.label && x.tone === w.tone && x.text === w.text)));
  const pulls = !isBatch && sameTitle && reviews.every((r) => r.change.actions.length === 1
    && Number.isSafeInteger(r.change.actions[0]?.targets?.pr)) && ["repo", "base"].every((key) => reviews.every((r) =>
    r.change.actions[0].targets[key] === first.change.actions[0].targets[key]));
  const each = c.members.map((m, i) => requestWords(m, reviews[i], pulls ? n : null));
  const spoken = (parts) => h("span", null, parts).textContent;
  const same = !isBatch && each.every((parts) => spoken(parts) === spoken(each[0]));
  const words = same ? each[0] : titleOnly(c.members[0], first);
  const counted = same && pulls && ["pr.merge", "pr.auto_merge"].includes(first.actionId);
  const sentence = sentenceOf(first.machine, sameTitle && !isBatch ? words : [said(`make these ${n} requests`)], !sameTitle || isBatch || counted ? ", each once" : `, once for each of these ${n} requests`);
  const sharedUnsaid = shared.filter((row) => !sameTitle || !saidRow(c.members[0], first, row, words));
  const items = c.members.map((m, i) => {
    const r = reviews[i];
    const pr = r.facts.find((f) => f.ref === `${r.prefix}/targets/pr` && /^\d+$/.test(f.value));
    const facts = r.facts.filter((f) => f !== pr
      && !shared.some((row) => f.ref === r.prefix + row.ref.slice(first.prefix.length))
      && !sharedCredentials.some((row) => f.ref === row.ref));
    if (!pr) includeRequestDestination(facts, m.v.change);
    const warnings = r.warnings.filter((w) => !sharedFirstTime || w.label !== sharedFirstTime.label
      || w.tone !== sharedFirstTime.tone || w.text !== sharedFirstTime.text);
    const memberHead = isBatch
      ? h("div", { class: "batch-member-head" },
          h("h2", null, `${i + 1}. `, h("code", { translate: "no" }, rm.reveal(m.model.gate)), " · ", pr ? `Pull request ${pr.value}` : r.title),
          m.highImpact ? h("span", { class: "batch-hi-pill" }, "high\u2011impact") : null)
      : h("h2", null, pr ? `Pull request ${pr.value}` : `Request ${i + 1} of ${n}`);
    return h("li", { class: m.highImpact ? "group-member is-high-impact" : "group-member", id: `ceremony-member-${i + 1}` },
      memberHead,
      sameTitle || isBatch ? null : h("p", null, r.title),
      isBatch ? h("p", { class: "meta sign-meta" }, callerSurfacePrefix(m.model.gate, m.record, r.change), requestAction(r.actionId)) : null,
      requestFacts(facts),
      sameAddressNotice ? null : r.address,
      requestReviewNotes({ ...r, warnings }, ` for request ${i + 1}`),
      h("div", { class: "member-links" }, pullLink(m, m.v.change), routeEditRulesLink(m, m.v.change),
        requestDetails(m, r, `ceremony-signed-${i + 1}`, `Details for request ${i + 1}`, { withChecks: true })));
  });
  const denyHref = rm.returnHref(status && status.ui_origin, "/approvals");
  const groupGate = c.members[0]?.model?.gate;
  const homogeneousGate = Boolean(groupGate) && c.members.every((m) => m?.model?.gate === groupGate);
  const hiCount = c.members.filter((m) => m.highImpact).length;
  const batchHiConfirm = isBatch && c.highImpactNeeded
    ? h("div", { class: "bundle-confirms" },
        h("label", { class: "check bundle-hi-check" },
          h("input", { type: "checkbox", id: "bundle-confirm-hi", onchange: () => updateTap(c) }),
          h("span", null, `I confirm ${hiCount === 1 ? "the high\u2011impact request" : `all ${hiCount} high\u2011impact requests`} in this batch`)))
    : null;
  fill($("ceremony-main"), notices,
    h("section", { class: "group-summary", "aria-label": isBatch ? "Batch request summary" : "Shared request facts" },
      sentence,
      sensitiveNotice(reviews.map((r) => sensitiveChange(r.change)).filter(Boolean)),
      isBatch
        ? h("p", { class: "meta sign-meta" }, `${n} requests · ${c.heterogeneous ? "multiple actions" : "same action"}${c.highImpactNeeded ? " · includes high\u2011impact" : ""}`)
        : h("p", { class: "meta sign-meta" }, homogeneousGate ? callerSurfacePrefix(groupGate, c.members[0]?.record, first.change) : null, requestAction(first.actionId)),
      requestFacts([...sharedUnsaid, ...sharedCredentials]),
      h("p", { class: "meta" }, "Each request matches the proxy’s record.")),
    h("ol", { class: "plain group-list" }, items),
    sameAddressNotice ? first.address : null,
    sharedFirstTime ? gateLines([sharedFirstTime]) : null,
    batchHiConfirm,
    tapFoot(c, { denyHref }));
}

// tapReady: the digest is computed and every required confirmation checkbox ticked.
function tapReady(c) {
  const confirm = $("ceremony-confirm");
  const confirmHi = $("bundle-confirm-hi");
  const confirmEscalation = $("bundle-confirm-escalation");
  return Boolean(c.digest)
    && !(c.confirmNeeded && !(confirm && confirm.checked))
    && !(c.highImpactNeeded && !(confirmHi && confirmHi.checked))
    && !(c.escalationNeeded && !(confirmEscalation && confirmEscalation.checked));
}

function updateTap(c) {
  const b = $("ceremony-approve");
  if (b && ho && ho.state === "ready") b.disabled = !tapReady(c);
}

// showTapState shows the tap's foot while its prompt or finish runs, and
// once back in ready, the error of a cancelled prompt under the button.
function showTapState(c, running, note = TAP_NOTE) {
  const b = $("ceremony-approve");
  if (b) b.disabled = running || !tapReady(c);
  fill($("ceremony-note"), note || null);
  const box = $("ceremony-error");
  box.hidden = running || !c.error;
  if (box.hidden) return;
  fill(box, h("p", null, c.error));
  box.scrollIntoView({ block: "nearest" });
  box.focus({ preventScroll: true });
}

// promptError says why the device's passkey prompt gave no assertion.
function promptError(err) {
  if (err && err.name === "NotAllowedError") return "The passkey prompt was cancelled or timed out. Nothing was signed.";
  if (err instanceof PageError) return `${sentence(err.message)} Nothing was signed.`;
  return `The passkey prompt failed: ${err && err.message ? err.message : err}. Nothing was signed.`;
}

function refusalText(err) {
  if (err instanceof Refusal || err instanceof rm.Invalid) return err.message;
  if (err instanceof PageError) return sentence(err.message);
  return String(err && err.message ? err.message : err);
}

// tapCeremony asks for the assertion over the digest this page computed,
// from the click itself, then finishes through the relay.
async function renderAuditExport(c, unlocked, rows) {
  const meta = c.exportMeta || {};
  const ch = c.v.change;
  const reqAgent = ch.requestingAgentId;
  const allKinds = ["decisions", "approvals", "grants", "blocks", "policy"];
  const denyHref = status && status.ui_origin && meta.id
    ? rm.returnHref(status.ui_origin, `/audit-exports/${encodeURIComponent(meta.id)}`)
    : null;
  const currentScope = {
    agents: ch.agents === "all" ? "all" : [...ch.agents],
    gates: ch.gates === "all" ? "all" : [...ch.gates],
    kinds: [...ch.kinds],
    since: ch.since,
    until: ch.until,
    includeDenyReasons: Boolean(ch.includeDenyReasons),
  };
  let updating = false;
  const warnBox = h("div", { class: "banner warn", id: "audit-export-warn", role: "status", hidden: true });
  const summaryLine = h("p", { class: "audit-export-summary", id: "audit-export-summary" });
  const updatingLine = h("p", { class: "hint", role: "status", hidden: true }, waitLine("Updating signed scope…"));

  const isWidened = (scope) => scope.agents === "all" || scope.agents.some((a) => a !== reqAgent);
  const describeScope = (scope) => {
    const machines = scope.agents === "all" ? "all machines" : scope.agents.join(", ");
    const gates = scope.gates === "all" ? "all gates" : scope.gates.join(", ");
    const kinds = scope.kinds.join(", ");
    const from = scope.since === null ? "start of history" : new Date(scope.since).toISOString();
    const to = new Date(scope.until).toISOString();
    const notes = scope.includeDenyReasons ? "including free-text deny notes" : "without deny notes";
    return `Signs a one-off snapshot (15 min collection window) for ${machines}; gates: ${gates}; kinds: ${kinds}; ${from} to ${to}; ${notes}.`;
  };
  const syncStatus = (scope) => {
    const warnings = [];
    if (isWidened(scope)) warnings.push("Widened beyond the requesting machine: exposes other machines' history and action previews.");
    if (scope.includeDenyReasons) warnings.push("Includes your deny notes: deny notes are free text and may contain anything you pasted.");
    warnBox.hidden = warnings.length === 0;
    warnBox.textContent = warnings.join(" ");
    summaryLine.textContent = describeScope(scope);
  };
  syncStatus(currentScope);

  const rebegin = async (nextScope) => {
    if (!nextScope.kinds.length) return;
    updating = true;
    updatingLine.hidden = false;
    const btn = $("ceremony-approve");
    if (btn) btn.disabled = true;
    try {
      const begun = rm.beginAnswer(await relayCall("audit_export.begin", { export_id: ch.exportId, scope: nextScope }));
      const vModel = rm.validateModel(begun.model);
      const mismatch = rm.handoffMismatch(c.handoff, vModel.change, vModel.ceremony);
      if (mismatch) throw new Error(mismatch);
      c.id = begun.ceremony_id;
      c.model = begun.model;
      c.v = vModel;
      c.digest = await rm.digest(c.model, null);
      if (begun.export_meta) c.exportMeta = begun.export_meta;
      syncStatus(nextScope);
    } catch (err) {
      c.error = refusalText(err);
      showStepError(c, "ceremony-error");
    } finally {
      updating = false;
      updatingLine.hidden = true;
      if (btn && tapReady(c)) btn.disabled = false;
    }
  };

  // 1. Who asked (verified identity beside boxed untrusted prose).
  const whoItems = [
    h("p", null, "Machine: ", h("code", { translate: "no" }, rm.reveal(reqAgent))),
    ch.requestingInstanceId
      ? h("p", null, "Session: ", h("code", { translate: "no" }, rm.reveal(ch.requestingInstanceId)))
      : null,
    meta.display_hint ? uncheckedText(rm.reveal(meta.display_hint), "Session label — from the agent") : null,
    meta.reason ? uncheckedText(rm.reveal(meta.reason), "Reason given — from the agent") : null,
  ].filter(Boolean);
  const whoBox = h("section", { class: "lead-box", "aria-label": "Requester" },
    h("h2", null, "Who asked"),
    ...whoItems);

  // 2. Editable scope controls (narrowest safe defaults).
  const knownAgents = Array.isArray(meta.known_agents) && meta.known_agents.length ? meta.known_agents : [reqAgent];
  const machineSelect = h("select", { id: "audit-export-machines", class: "audit-export-select" },
    h("option", { value: "self" }, `Only ${reqAgent}`),
    h("option", { value: "all" }, "All machines"));
  machineSelect.value = currentScope.agents === "all" ? "all" : "self";
  machineSelect.addEventListener("change", () => {
    currentScope.agents = machineSelect.value === "all" ? "all" : [reqAgent];
    syncStatus(currentScope);
    rebegin(currentScope);
  });

  const gatesInput = h("input", {
    type: "text",
    id: "audit-export-gates",
    class: "audit-export-input",
    value: currentScope.gates === "all" ? "all" : currentScope.gates.join(","),
    placeholder: "all (or github,aws)",
  });
  gatesInput.addEventListener("change", () => {
    const raw = gatesInput.value.trim().toLowerCase();
    currentScope.gates = !raw || raw === "all" ? "all" : raw.split(",").map((s) => s.trim()).filter(Boolean);
    syncStatus(currentScope);
    rebegin(currentScope);
  });

  const kindChecks = allKinds.map((k) => {
    const cb = h("input", { type: "checkbox", value: k, checked: currentScope.kinds.includes(k) });
    cb.addEventListener("change", () => {
      const picked = kindChecks.filter((el) => el.input.checked).map((el) => el.kind);
      if (!picked.length) {
        cb.checked = true;
        return;
      }
      currentScope.kinds = picked;
      syncStatus(currentScope);
      rebegin(currentScope);
    });
    return { kind: k, input: cb, label: h("label", { class: "check audit-export-check" }, cb, h("span", null, k)) };
  });

  const denyNotesCb = h("input", {
    type: "checkbox",
    id: "audit-export-deny-notes",
    checked: currentScope.includeDenyReasons,
  });
  denyNotesCb.addEventListener("change", () => {
    currentScope.includeDenyReasons = denyNotesCb.checked;
    syncStatus(currentScope);
    rebegin(currentScope);
  });

  const scopeBox = h("section", { class: "signed-box audit-export-controls", "aria-label": "Export scope" },
    h("h2", null, "Scope"),
    h("label", { class: "audit-export-field", for: "audit-export-machines" },
      h("span", null, "Machines"),
      machineSelect),
    knownAgents.length > 1 && meta.requested_all_machines
      ? h("p", { class: "hint" }, "The requester asked for all machines; this defaults to the requesting machine only.")
      : null,
    h("label", { class: "audit-export-field", for: "audit-export-gates" },
      h("span", null, "Gates (all, or comma-separated)"),
      gatesInput),
    h("fieldset", { class: "audit-export-fieldset" },
      h("legend", null, "Record kinds (session, push, recovery, and passkey logs are permanently excluded)"),
      h("div", { class: "audit-export-kind-grid" }, ...kindChecks.map((k) => k.label))),
    h("label", { class: "check audit-export-check", for: "audit-export-deny-notes" },
      denyNotesCb,
      h("span", null, "Include your deny notes (free text; may contain anything you pasted)")),
    updatingLine);

  // 3. Amber warning, 4. Signed summary directly above CTA, 5. Passkey CTA + Deny escape link.
  fill($("ceremony-main"),
    unlocked,
    whoBox,
    scopeBox,
    warnBox,
    h("details", { class: "fold" },
      h("summary", null, "Everything the passkey signs"),
      signedRows(rows)),
    summaryLine,
    tapFoot(c, { denyHref }));
  const btn = $("ceremony-approve");
  if (btn && updating) btn.disabled = true;
}

async function tapCeremony() {
  const flow = ho;
  const c = flow.data;
  const live = () => ho === flow && flow.data === c;
  if (!tapReady(c)) return;
  const ho0 = c.handoff;
  if ((ho0.kind === "policy" || ho0.kind === "unfreeze" || ho0.kind === "audit-export" || ho0.kind === "bundle-template" || ho0.kind === "bundle-activate" || ho0.kind === "bundle-remove") && !hasReadStatus(status)) {
    sendHandoff("unread", { ...newCeremony(ho0), signInNotice: expiredSignIn(ho0) });
    return;
  }
  const { digest, grant } = c;
  const confirmed = Boolean(c.confirmNeeded && $("ceremony-confirm") && $("ceremony-confirm").checked);
  const confirmedHi = Boolean(c.highImpactNeeded && $("bundle-confirm-hi") && $("bundle-confirm-hi").checked);
  const confirmedEscalation = Boolean(c.escalationNeeded && $("bundle-confirm-escalation") && $("bundle-confirm-escalation").checked);
  c.error = null;
  sendHandoff("tap");
  let cred;
  try {
    const unlocksFor = { policy: "sign a policy version", unfreeze: "unfreeze a branch", "audit-export": "export audit history", "bundle-template": "sign a bundle template" }[ho0.kind];
    cred = await (unlocksFor ? byUnlocks(unlocksFor, () => getAssertion(digest, unlocksIds())) : getAssertion(digest, passkeyIds()));
  } catch (err) {
    if (!live()) return;
    c.error = promptError(err);
    sendHandoff("cancelled");
    return;
  }
  if (!live()) return;
  sendHandoff("signed");
  const body = { ceremony_id: c.id, assertion: relayAssertionJSON(cred) };
  if (ho0.kind === "approval") body.grant = grant;
  if (ho0.kind === "approvals" && c.batchKind === "approval.batch" && c.highImpactNeeded) {
    body.confirm_high_impact = confirmedHi;
  }
  if (ho0.kind === "policy") body.confirm_loosening = confirmed;
  if (ho0.kind === "bundle-template") {
    body.confirm_loosening = confirmed;
    body.confirm_high_impact = confirmedHi;
    if (c.escalationNeeded) body.confirm_escalation = confirmedEscalation;
  }
  if (ho0.kind === "bundle-activate") {
    body.confirm_high_impact = confirmedHi;
    if (c.escalationNeeded) body.confirm_escalation = confirmedEscalation;
  }
  if (ho0.kind === "signin" && ho0.gateCeremonyMac) {
    body.gate_ceremony_mac = ho0.gateCeremonyMac;
    if (ho0.expiresAtS !== undefined) body.expires_at_s = ho0.expiresAtS;
    if (c.v?.change?.uiBindNonceHash !== undefined) body.ui_bind_nonce_hash = c.v.change.uiBindNonceHash;
    if (c.v?.change?.uiDeviceId !== undefined) body.ui_device_id = c.v.change.uiDeviceId;
  }
  try {
    c.res = rm.finishAnswer(ho0.kind, await relayCall(ho0.finish, body, { challengeDigestB32: v.b64u(digest) }));
  } catch (err) {
    if (!live()) return;
    if (err instanceof Refusal && (err.code === "device_confirmation_required" || err.code === "device_not_known")) {
      ho = null;
      openDeviceEnroll({ signinNonce: ho0.kind === "signin" ? ho0.body.nonce : null });
      return;
    }
    if (err instanceof Refusal && err.code === "ui_key_bind_required") {
      try {
        await startVaultRootedUiKeyBind();
      } catch (bindErr) {
        if (!live()) return;
        if (bindErr instanceof PageError && bindErr.code === "read_tap_needed") {
          sendHandoff("unread", { ...newCeremony(ho0), signInNotice: expiredSignIn(ho0) });
          return;
        }
        c.error = refusalText(bindErr);
        sendHandoff("refused");
      }
      return;
    }
    if (err instanceof Refusal && err.code === "read_tap_needed") {
      sendHandoff("unread", { ...newCeremony(ho0), signInNotice: expiredSignIn(ho0) });
      return;
    }
    // The proxy process restarted since this page read its status: unlock first.
    if (err instanceof Refusal && err.code === "passkeys_unavailable") {
      const current = await readVaultStatus(live).catch(() => false);
      if (!live()) return;
      if (current && !status.setup_needed && !status.passkeys_verified) {
        sendHandoff("locked");
        return;
      }
    }
    if (err instanceof Refusal && err.code === "intent_changed") {
      again("changed");
      return;
    }
    // A finish takes the ceremony, so a new one starts from begin.
    c.error = refusalText(err);
    c.errorCode = err instanceof Refusal ? err.code : null;
    sendHandoff("refused");
    return;
  }
  if (!live()) return;
  c.grant = grant;
  sendHandoff("finished");
  // Sign-in always returns at once to /signin; approval signings return at once
  // to /approvals/<id>/next when the person enabled skip_approval_done.
  const isApproval = ho0.kind === "approval" || ho0.kind === "approvals";
  if (ho0.kind === "signin" || (isApproval && c.res?.auto_return === true && c.autoReturnAllowed !== false)) sendHandoff("back");
}

// backHref is where the hand-off goes back to on SCRO_PROXY_UI_ORIGIN, never
// to an address from the fragment alone (R8): its return path, the page
// that sent the person; a sign-in's /signin with its code; for an approval,
// /approvals/<id>/next, where the app goes on to the next request or the
// list, as the person's setting says (C217); else scro's root. null without
// a UI origin.
function backHref(c) {
  const ho0 = c.handoff;
  if (ho0.kind === "signin") {
    if (!status.ui_origin || !c.res) return null;
    const suffix = ho0.ceremonyId ? `&ceremony=${encodeURIComponent(ho0.ceremonyId)}` : "";
    return `${status.ui_origin}/signin#code=${c.res.code}${suffix}`;
  }
  if (ho0.returnPath !== undefined) return rm.returnHref(status.ui_origin, ho0.returnPath);
  if (ho0.kind === "approval") return rm.returnHref(status.ui_origin, `/approvals/${ho0.body.approval_id}/next`);
  if (ho0.kind === "approvals") return rm.returnHref(status.ui_origin, `/approvals/${ho0.body.approval_ids[0]}/next`);
  return rm.returnHref(status.ui_origin, "/");
}

// renderHandoffDone replaces the hand-off with its outcome, at the top and focused:
// what happened and Back to scro. No signed row or warning of the decision
// stays (F3), and no backup-passkey ask: the gate's home page asks (C185).
function renderHandoffDone(c) {
  ceremonyHeading(textOf(c).title);
  const back = backHref(c);
  const isApproval = c.handoff.kind === "approval" || c.handoff.kind === "approvals";
  const skipOn = c.res?.skip_approval_done === true || c.res?.auto_return === true;
  const showSkipToggle = isApproval && c.autoReturnAllowed !== false && !skipOn;
  const showSkipNote = isApproval && c.autoReturnAllowed === false && skipOn;
  let savingSkip = null;
  const skipStatus = showSkipToggle ? h("span", { class: "skip-done-status", role: "status", "aria-live": "polite" }) : null;
  const skipToggle = showSkipToggle
    ? h("div", { class: "skip-done-wrap" },
        h("label", { class: "check skip-done-check", for: "skip-approval-done" },
          h("input", {
            type: "checkbox",
            id: "skip-approval-done",
            onchange: (ev) => {
              const input = ev.currentTarget;
              const next = input.checked;
              input.disabled = true;
              if (skipStatus) skipStatus.textContent = "Saving…";
              const req = relayCall("settings.skip_approval_done", { skip_approval_done: next }).then(
                () => {
                  if (skipStatus) skipStatus.textContent = next ? "Saved — next approval skips this screen." : "Saved.";
                },
                (err) => {
                  input.checked = !next;
                  if (skipStatus) skipStatus.textContent = refusalText(err);
                },
              ).finally(() => {
                input.disabled = false;
                if (savingSkip === req) savingSkip = null;
              });
              savingSkip = req;
            },
          }),
          h("span", null, "Skip this screen next time")),
        skipStatus)
    : showSkipNote
      ? h("p", { class: "skip-done-note" }, "Mixed or high-impact approvals always show confirmation.")
      : null;
  fill($("ceremony-main"), h("div", { class: "banner ok", role: "status", tabindex: "-1", id: "ceremony-done" },
    h("p", { class: "done-line" }, loader(c, "done"), h("span", null, DONE_TEXT[c.handoff.kind](c, c.res))),
    back ? h("a", { class: "button", href: back, rel: "noreferrer", onclick: async (ev) => {
      ev.preventDefault();
      if (savingSkip) await savingSkip;
      sendHandoff("back");
    } }, "Back to scro") : null,
    skipToggle));
  showFromTop($("ceremony-done"));
}

// renderFailed puts the finish's refusal under the button, in place of it,
// with Start again, which begins a new ceremony (R6).
function renderFailed(c) {
  const box = h("div", { id: "ceremony-error", class: "banner danger", role: "alert", tabindex: "-1" },
    h("p", null, h("strong", null, errorLead(c.errorCode)), c.error),
    c.errorCode ? h("details", { class: "error-details" }, h("summary", null, "Details"), h("p", { class: "code" }, h("code", { translate: "no" }, c.errorCode))) : null);
  // A group finish may stop partway (vault-relay.md §3): Back to scro leads to the members still pending.
  const back = c.handoff.kind === "approvals" && status ? backHref(c) : null;
  fill($("ceremony-foot"), box, h("div", { class: "row" }, h("button", { type: "button", id: "ceremony-restart", onclick: () => again("restart") }, "Start again"),
    back ? h("a", { class: "button secondary", href: back, rel: "noreferrer" }, "Back to scro") : null));
  box.scrollIntoView({ block: "nearest" });
  box.focus({ preventScroll: true });
}

// renderRefused says in a sentence why the page will not sign, what failed,
// and the way out: for an approval, Deny on scro, its page on the UI
// origin, and Back to scro, the queue; for any other, Back to scro. No
// signed row stays (F4).
function renderRefused(c) {
  ceremonyHeading(textOf(c).title);
  const ui = status ? status.ui_origin : null;
  const approval = (c.handoff.kind === "approval" || c.handoff.kind === "approvals") && !c.handoff.invalid;
  const deny = approval ? rm.returnHref(ui, `/approvals/${c.handoff.kind === "approval" ? c.handoff.body.approval_id : c.handoff.body.approval_ids[0]}`) : null;
  const back = rm.returnHref(ui, approval ? "/approvals" : c.handoff.returnPath ?? "/");
  const bad = [c, ...(c.members || [])].flatMap((a) => (a.checks || []).filter((k) => !k.ok));
  fill($("ceremony-main"), h("div", { class: "banner danger", role: "alert", tabindex: "-1", id: "ceremony-refused" },
    c.refusals.map((r) => h("p", null, r)),
    bad.length ? h("ul", { class: "plain checks-list" }, bad.map((k) => h("li", { class: "bad" },
      h("span", { class: "mark", "aria-hidden": "true" }, "✗"), h("span", null, `${k.what} does not match`, k.detail ? h("span", { class: "check-detail" }, k.detail) : null)))) : null,
    deny || back ? h("div", { class: "row" },
      deny ? h("a", { class: "button", href: deny, rel: "noreferrer" }, "Deny on scro") : null,
      back ? h("a", { class: deny ? "button secondary" : "button", href: back, rel: "noreferrer" }, "Back to scro") : null) : null));
  showFromTop($("ceremony-refused"));
}

// renderGoingBack ends the hand-off on its way back to scro. It replaces this
// page in the history: Back from scro would load the hand-off again, which
// goes straight forward once the vault is unlocked.
function renderGoingBack(c) {
  const unlock = c.handoff.kind === "unlock";
  ceremonyHeading(unlock ? CEREMONY_TEXT["vault.unlock"].title : textOf(c).title);
  const back = backHref(c);
  const said = unlock ? (c.unlockedFor ? `The vault is unlocked for ${fmtDuration(c.unlockedFor)}.` : "The vault is unlocked.") : "";
  fill($("ceremony-main"), h("div", { class: "banner ok", role: "status", tabindex: "-1", id: "ceremony-done" },
    h("p", null, back ? `${said} Going back to scro…`.trim() : said || "Done."),
    back ? h("a", { class: "button", href: back, rel: "noreferrer" }, "Back to scro") : null));
  showFromTop($("ceremony-done"));
  if (back) location.replace(back);
}

// renderUnlockStep shows the unlock the hand-off waits for: what the lock
// stops, the window field and the button. Its tap runs from the button's
// click, as every tap does. Once unlocked, the hand-off reads again: a gate
// ceremony begins on this view, and an unlock hand-off goes back to its
// return path. A vault unlocked elsewhere meanwhile, on another device or
// tab, needs no tap: the button reads the status first, and a refused unlock
// (not_locked) reads it again.
function renderUnlockStep(c) {
  const ho0 = c.handoff;
  const gate = ho0.kind !== "unlock";
  const select = h("select", { name: "duration", id: "ceremony-unlock-duration", "aria-describedby": "ceremony-unlock-duration-ends" });
  const button = h("button", { type: "submit", id: "ceremony-unlock" }, "Unlock");
  let chips = null;
  const field = durationField(select, {
    choices: WINDOW_CHOICES,
    start: WINDOW_START_S,
    label: "Custom window",
    ends: windowEnds,
    allowClock: true,
    onUpdate: (s) => {
      button.textContent = s ? `Unlock for ${fmtDuration(s)}` : "Unlock";
      chips?.sync();
    },
  });
  const why = status.passkeys_verified
    ? "Agents' requests fail until you unlock."
    : "Agents' requests fail, and scro cannot check a tap, until you unlock.";
  const reason = lockReason(status);
  const form = h("form", { class: "card", id: "ceremony-unlock-form", "aria-labelledby": "ceremony-unlock-title" },
    h("span", { class: "lock-emblem", "aria-hidden": "true" }, icon("icon-lock")),
    h("h2", { id: "ceremony-unlock-title" }, gate ? "First, unlock the vault" : "The vault is locked"),
    reason ? h("p", { class: reason.warn ? "banner warn" : "hint", role: reason.warn ? "alert" : null }, reason.text) : null,
    h("p", null, why),
    h("div", { class: "field" }, h("label", { for: select.id }, "Window"), field.limit, select, field.custom, field.ends),
    h("p", { class: "hint" }, gate
      ? `Then you ${AFTER_UNLOCK[ho0.ceremony]} here: two taps in all.`
      : ""),
    button,
    h("div", { id: "ceremony-unlock-error", class: "banner danger", role: "alert", tabindex: "-1", hidden: true }));
  chips = windowChips(select);
  select.after(chips.group);
  const flow = ho;
  const live = () => ho === flow && flow.data === c;
  const waiting = (s) => (gate ? !s.passkeys_verified : s.vault !== "unlocked");
  form.addEventListener("submit", run(async () => {
    $("ceremony-unlock-error").hidden = true;
    const now = await api("GET", "/v1/status");
    if (!live()) return;
    if (!waiting(now)) return again("unlocked");
    let duration = null;
    try {
      duration = await openWindow(field);
    } catch (err) {
      if (!live()) return;
      if (err instanceof PageError && err.code === "not_locked") return again("unlocked");
      if (err instanceof Cancelled) return;
      c.error = err && err.name === "NotAllowedError" ? promptError(err) : refusalText(err);
      c.errorCode = err?.code ?? null;
      sendHandoff("unlockFailed");
      return;
    }
    if (duration === null || !live()) return;
    again("unlocked", duration);
  }));
  ceremonyHeading(gate ? textOf(c).title : CEREMONY_TEXT["vault.unlock"].title, gate
    ? ""
    : status.ui_origin ? "Then this page takes you back to scro." : "");
  fill($("ceremony-main"), form);
  field.setCap(status.max_window_s);
}

// showUnlockError shows why the unlock failed under its button.
function showUnlockError(c) {
  showStepError(c, "ceremony-unlock-error", c.errorCode);
}

// showStepError shows why the step's tap failed in its error box.
function showStepError(c, id, code = null) {
  const box = $(id);
  fill(box, h("p", null, h("strong", null, errorLead(code)), c.error));
  box.hidden = false;
  // Keep focus on an invalid field (inside an open dialog or a page form); role="alert" still announces the error (V12).
  const active = document.activeElement;
  const keepFieldFocus = Boolean(
    active instanceof HTMLElement
    && active.matches("input, textarea, select")
    && (active.getAttribute("aria-invalid") === "true" || !active.validity.valid),
  );
  if (!keepFieldFocus) {
    box.scrollIntoView({ block: "nearest" });
    box.focus({ preventScroll: true });
  }
}

// ---- rendering ----

const VIEWS = ["vault", "credentials", "tokens", "matrix", "passkeys", "audit"];
// SUB_TABS are the hashes of the views with sub-tabs, the one each opens on
// first; that one is the view's own hash.
const SUB_TABS = { vault: ["vault", "proxy-ca"], tokens: ["tokens", "cloud-jobs"] };
let tokens = [];

// machineName names t's machine, and its token where two share the name.
const machineName = (t) => (tokens.some((o) => o.id !== t.id && o.agent_id === t.agent_id) ? `${t.agent_id} token ${t.id}` : t.agent_id);

// requesterName names the machine an agent's request came from, by its token when the page has it.
const requesterName = (r) => {
  const t = tokens.find((x) => x.id === r.token_id);
  return t ? machineName(t) : r.agent_id;
};

const count = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
const andList = (items) => (items.length < 2 ? items.join("") : `${items.slice(0, -1).join(", ")} and ${items.at(-1)}`);

// currentView is the view the hash names and its open sub-tab.
function currentView() {
  const name = location.hash.slice(1);
  if (name === "devices") return { view: "passkeys", sub: "passkeys" };
  const view = VIEWS.find((id) => id === name || SUB_TABS[id]?.includes(name));
  return view ? { view, sub: name } : { view: "vault", sub: "vault" };
}

function selectTab(hash) {
  if (location.hash === hash) return;
  history.replaceState({ layer: 0, boot: BOOT_ID }, "", hash);
  $("notice").hidden = true;
  showView();
  if (!ho && listsWaiting) refresh().catch(showDashboardError);
  window.scrollTo(0, 0);
}

// showView shows one section at a time, and one sub-tab of it. The hash names
// them, so the back button and a link such as #passkeys work.
function showView() {
  const setupNeeded = !status || status.setup_needed;
  const signedOut = !hasReadStatus(status);
  const { view, sub } = currentView();
  // A hand-off shows its ceremony alone: no other view, no tab, and the one
  // link back to the UI origin (ui-merge.md §4).
  const ceremony = Boolean(ho);
  const enrollView = !ceremony && Boolean(r21Enroll);
  const reviewView = !ceremony && !enrollView && Boolean(r21Review);
  const resetView = !ceremony && !enrollView && !reviewView && !setupNeeded && status?.enforcement_mode === "reset_pending";
  if (resetView !== r21ResetViewShown) {
    r21ResetViewShown = resetView;
    r21ResetPresentationEpoch += 1;
  }
  const keyFlow = !ceremony && !enrollView && !reviewView && !resetView && !setupNeeded && Boolean(ak);
  const ccFlow = !ceremony && !enrollView && !reviewView && !resetView && !setupNeeded && !keyFlow && Boolean(cc);
  const subView = keyFlow || ccFlow || enrollView || reviewView || resetView;
  $("ceremony").hidden = !ceremony;
  $("device-enroll").hidden = !enrollView;
  $("device-review").hidden = !reviewView;
  if ($("device-reset-view")) $("device-reset-view").hidden = !resetView;
  $("key-view").hidden = !keyFlow;
  $("change-creds-view").hidden = !ccFlow;
  $("setup").hidden = ceremony || enrollView || reviewView || resetView || !(status && status.setup_needed);
  for (const id of VIEWS) $(id).hidden = ceremony || setupNeeded || signedOut || subView || id !== view;
  $("nav").hidden = ceremony || setupNeeded || signedOut || subView;
  const noShell = ceremony || enrollView || reviewView || resetView || setupNeeded || signedOut;
  const menuDialog = $("menu-dialog");
  if (noShell && menuDialog?.open) cancelDialog(menuDialog);
  if ($("menu-trigger")) $("menu-trigger").hidden = noShell;
  if ($("brand-static")) $("brand-static").hidden = !noShell;
  $("header-unlock").hidden = noShell || sub === "vault" || status.vault === "unlocked";
  $("header-extend").hidden = noShell || status.vault !== "unlocked";
  $("header-lock").hidden = noShell || status.vault !== "unlocked";
  const drawerVer = $("drawer-version");
  if (drawerVer) drawerVer.textContent = `scro ${status?.version || status?.build || "dev"}`;
  const approvalsHref = !noShell && status && status.ui_origin ? rm.returnHref(status.ui_origin, "/approvals") : null;
  const approvalsEl = $("drawer-approvals");
  const crossSep = $("drawer-cross-sep");
  if (approvalsEl && crossSep) {
    if (approvalsHref) {
      approvalsEl.setAttribute("href", approvalsHref);
      approvalsEl.hidden = false;
      crossSep.hidden = false;
    } else {
      approvalsEl.removeAttribute("href");
      approvalsEl.hidden = true;
      crossSep.hidden = true;
    }
  }
  for (const nav of document.querySelectorAll(".subtabs")) nav.hidden = $(nav.dataset.view).hidden;
  for (const part of document.querySelectorAll("[data-sub]")) part.hidden = part.dataset.sub !== sub;
  for (const a of document.querySelectorAll("#nav a, .subtabs a, #drawer-nav a[href^='#']")) {
    const open = a.closest("#nav") ? view : sub;
    if (a.getAttribute("href") === `#${open}`) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  renderReadNeeded();
  renderPendingDevices(pendingDevicesList);
  renderTabBadges();
  if (view === "matrix" && !noShell && !signedOut) renderMatrix();
}

// ---- durations ----

// A duration field offers quick choices and "Custom…", which shows a text field
// for any duration from 1 min to the proxy process's cap. The text is one or more whole
// numbers, each followed by a unit, spaces optional: "90m", "2h30m", "1d 4h",
// "2 h 30 min".
const DURATION_UNITS = new Map([
  ["d", 86400], ["day", 86400], ["days", 86400],
  ["h", 3600], ["hr", 3600], ["hrs", 3600], ["hour", 3600], ["hours", 3600],
  ["m", 60], ["min", 60], ["mins", 60], ["minute", 60], ["minutes", 60],
]);
const MIN_DURATION_S = 60;
const CUSTOM = "custom";
const WINDOW_CHOICES = [900, 3600, 4 * 3600, 12 * 3600, 86400, 3 * 86400];
// An unlock and an extension start at 24 h, or at the cap below it (F3).
const WINDOW_START_S = 86400;
const TTL_CHOICES = [3600, 8 * 3600, 86400, 3 * 86400, 7 * 86400];

// parseDuration returns the seconds text names, or null when it does not parse.
function parseDuration(text) {
  const t = text.trim().toLowerCase();
  const part = /(\d{1,7})\s*([a-z]+)\s*/y;
  let total = 0;
  while (t && part.lastIndex < t.length) {
    const m = part.exec(t);
    if (!m || !DURATION_UNITS.has(m[2])) return null;
    total += Number(m[1]) * DURATION_UNITS.get(m[2]);
  }
  return t ? total : null;
}

// parseDurationSpec accepts unit durations ("90m", "2h30m", "1d 4h") and,
// when allowClock is true, 24-hour wall-clock end times ("18:40").
function parseDurationSpec(text, { allowClock = false, now = Date.now() } = {}) {
  const t = text.trim();
  if (!t) return null;
  if (allowClock) {
    const cm = /^(\d{1,2}):(\d{2})$/.exec(t);
    if (cm) {
      const hh = Number(cm[1]);
      const mm = Number(cm[2]);
      if (hh < 0 || hh > 23 || mm < 0 || mm > 59) return null;
      const target = new Date(now);
      target.setHours(hh, mm, 0, 0);
      if (target.getTime() <= now) target.setDate(target.getDate() + 1);
      return Math.max(MIN_DURATION_S, Math.round((target.getTime() - now) / 1000));
    }
  }
  return parseDuration(t);
}

// Unified cap-visibility rule: offer custom input only when max reaches past
// the largest preset at or below max.
function durationAllowsCustom(choices, max) {
  const largestPreset = Math.max(0, ...choices.filter((c) => c <= max));
  return max > largestPreset;
}

// typedDuration writes s as the custom field reads it, e.g. "1d 4h".
const typedDuration = (s) => fmtDuration(s).replace(/ (d|h)\b/g, "$1").replace(/ min\b/, "m");

// durationChoices are the quick choices below max, max itself and extra while
// it lies within the cap, shortest first.
function durationChoices(choices, max, extra) {
  const within = extra >= MIN_DURATION_S && extra <= max ? [extra] : [];
  return [...new Set([...choices.filter((c) => c < max), max, ...within])].sort((a, b) => a - b);
}

// durationField builds, for select, the custom text field with its error and
// the line that says when the duration ends. ends(s) words that line;
// onUpdate(s) runs after every change, with null while Custom holds no valid
// duration. name, when given, is the text field's accessible name; start is
// the choice picked first, or the cap when it lies above it.
function durationField(select, { choices, label, name, ends, start = 3600, allowClock = false, onUpdate = () => {} }) {
  const id = select.id;
  const input = h("input", { id: `${id}-custom`, type: "text", class: "mono", autocomplete: "off", autocapitalize: "none", spellcheck: "false", enterkeyhint: "done", "aria-label": name, "aria-describedby": `${id}-error ${id}-grammar ${id}-ends` });
  const error = h("p", { class: "field-error", id: `${id}-error`, "aria-live": "polite" });
  const grammar = h("p", { class: "hint", id: `${id}-grammar` });
  const limitLine = h("p", { class: "hint duration-limit", id: `${id}-limit`, hidden: true });
  const custom = h("div", { class: "custom-duration", hidden: true }, h("label", { for: input.id }, label), input, error, grammar);
  const endsLine = h("p", { class: "hint", id: `${id}-ends` });
  let max = 0;
  let extra = 0;
  let lastChoice = 0;
  let allowCustom = true;
  const parse = (value) => parseDurationSpec(value, { allowClock });
  const f = {
    input,
    custom,
    limit: limitLine,
    ends: endsLine,
    get allowCustom() { return allowCustom; },
    problem() {
      if (select.value !== CUSTOM) return null;
      if (!input.value.trim()) return allowClock ? "Enter a duration (such as 2h30m) or end time (such as 18:40)." : "Enter a duration, such as 2h30m.";
      const s = parse(input.value);
      if (s === null) {
        return allowClock
          ? "Write whole numbers with d, h or m (such as 90m or 2h30m) or a clock time (18:40)."
          : "Write whole numbers with d, h or m, such as 90m, 2h30m or 1d 4h.";
      }
      if (s < MIN_DURATION_S) return "The shortest is 1 min.";
      if (s > max) return `The proxy process allows at most ${fmtDuration(max)}.`;
      return null;
    },
    // seconds is the chosen duration, or null while Custom holds no valid one.
    seconds() {
      if (select.value !== CUSTOM) return Number(select.value) || null;
      return f.problem() ? null : parse(input.value);
    },
    pick(s) {
      if (![...select.options].some((o) => o.value === String(s))) return false;
      select.value = String(s);
      f.update();
      return true;
    },
    // setCap offers the quick choices below max, max itself and newExtra, the
    // remembered lifetime (D132), while it lies within the cap. A choice still
    // offered stays picked, else start.
    setCap(newMax, newExtra = extra) {
      if (newMax === max && newExtra === extra && select.options.length) {
        f.update();
        return;
      }
      [max, extra] = [newMax, newExtra];
      allowCustom = durationAllowsCustom(choices, max);
      const prev = select.value;
      const values = durationChoices(choices, max, extra);
      fill(select,
        ...values.map((s) => h("option", { value: s }, s === max ? `${fmtDuration(s)} (maximum)` : fmtDuration(s))),
        ...(allowCustom ? [h("option", { value: CUSTOM }, "Custom…")] : []));
      limitLine.textContent = `limit ${fmtDuration(max)}`;
      limitLine.hidden = false;
      grammar.textContent = allowClock
        ? `Whole numbers with d, h or m (90m, 2h30m, 1d 4h) or clock time (18:40). From 1 min to ${fmtDuration(max)}.`
        : `Whole numbers with d, h or m, such as 90m, 2h30m or 1d 4h. From 1 min to ${fmtDuration(max)}.`;
      if (!f.pick(prev) && !f.pick(Math.min(start, max))) f.update();
    },
    // update shows the custom field, its problem and the end time. Text that
    // does not parse yet is flagged once the person leaves the field or
    // submits; a duration out of range, at once.
    update(check = false) {
      const isCustom = allowCustom && select.value === CUSTOM;
      if (!isCustom) lastChoice = Number(select.value);
      custom.hidden = !isCustom;
      const problem = f.problem();
      const show = Boolean(problem) && (check || input.getAttribute("aria-invalid") === "true" || parse(input.value) !== null);
      error.textContent = show ? problem : "";
      input.setAttribute("aria-invalid", String(show));
      const s = f.seconds();
      endsLine.textContent = s ? ends(s) : "";
      endsLine.hidden = !endsLine.textContent;
      onUpdate(s);
    },
    // checked returns the chosen duration, or shows what to fix, moves focus
    // to the text field and returns null.
    checked() {
      f.update(true);
      const s = f.seconds();
      if (s === null) {
        input.scrollIntoView({ block: "center", behavior: "smooth" });
        input.focus({ preventScroll: true });
      }
      return s;
    },
  };
  // Custom starts from the choice it replaces, so the person edits a valid
  // duration in the accepted form. Focus stays on the select.
  select.addEventListener("change", () => {
    if (select.value === CUSTOM && !input.value.trim() && lastChoice && lastChoice % 60 === 0) input.value = typedDuration(lastChoice);
    f.update();
  });
  input.addEventListener("input", () => f.update());
  input.addEventListener("change", () => f.update(true));
  return f;
}

const windowEnds = (s) => `The window ends about ${fmtTime(Date.now() + s * 1000)}.`;
const expiresAbout = (s) => `Expires about ${fmtTime(Date.now() + s * 1000)}.`;

// The lifetime the person last minted or renewed with, kept per device and per
// set of credential ids. Storage can be unavailable; the fields then start at
// their fallback, the maximum (C159): renewing keeps the secret, so a short
// lifetime replaces nothing.
const lifetimeKey = (ids) => `scro.lifetime.${[...ids].sort().join(",")}`;
function readLifetime(ids) {
  if (!ids.length) return 0;
  try {
    return Number(localStorage.getItem(lifetimeKey(ids))) || 0;
  } catch {
    return 0;
  }
}
function writeLifetime(ids, ttl) {
  try {
    localStorage.setItem(lifetimeKey(ids), String(ttl));
  } catch {
    // Storage blocked: the next mint starts at the default.
  }
}

// selectLifetime offers and picks the lifetime last used for ids while it lies
// within max_token_ttl_s, a custom one included, else fallback.
function selectLifetime(field, ids, hint, fallback = status.max_token_ttl_s) {
  const remembered = readLifetime(ids);
  field.setCap(status.max_token_ttl_s, remembered);
  if (!(remembered && field.pick(remembered))) field.pick(fallback);
  updateLifetimeHint(field, ids, hint);
}

function updateLifetimeHint(field, ids, hint) {
  const remembered = readLifetime(ids);
  hint.hidden = !(remembered && field.seconds() === remembered);
}

let unlockField = null;
let extendField = null;
let mintField = null;
let renewField = null;

// The mint form preselects a remembered lifetime until the person picks one.
let mintTTLPicked = false;
function mintCredentialIds() {
  return [...$("token-form").querySelectorAll("input[name=credential]:checked")].map((i) => i.value);
}
function updateMintLifetime() {
  if (mintTTLPicked) mintField.update();
  else selectLifetime(mintField, mintCredentialIds(), $("token-ttl-remembered"));
}

// updateCidrWarning shows the unbound warning while field, the mint form's
// source CIDRs or the source CIDR editor's, names any address.
function updateCidrWarning(field = $("token-form").cidrs, warning = $("cidr-warning")) {
  const unbound = cidrLines(field.value).some((c) => UNBOUND.has(c));
  warning.hidden = !unbound;
  field.classList.toggle("danger-input", unbound);
}

// updateRulesSummary says in one line what the rule editor holds, so the
// editor can stay folded away, and says when the rules need a gate the
// credential does not carry.
function updateRulesSummary() {
  const form = $("credential-form");
  const el = $("rules-summary");
  syncFields();
  updateGateRefused();
  syncJwtPlaceholderOptin();
  if (![form.allow, form.ask, form.deny, form.inject].some((f) => f && f.value.trim())) {
    el.className = "rules-summary empty";
    el.textContent = credentialTemplate ? "No hosts yet: name a region above." : "No rules yet. Pick a preset, or write them under Edit hosts and rules.";
    return;
  }
  let r;
  try {
    r = readRules(form);
  } catch (err) {
    el.className = "rules-summary invalid";
    el.textContent = `Not usable yet: ${err.message}.`;
    return;
  }
  const hosts = [...new Set([...r.allow, ...(r.ask || [])].map((x) => x && x.host).filter(Boolean))];
  el.className = "rules-summary";
  const askPart = r.ask && r.ask.length ? `, ${count(r.ask.length, "ask rule")}` : "";
  fill(el, ...[
    `${count(r.allow.length, "allow rule")}${askPart}, ${count(r.deny.length, "deny rule")} and ${count(r.inject.length, "injection")}`,
    hosts.length ? h("span", { class: "meta", translate: "no" }, `on ${hosts.join(", ")}`) : null,
  ].filter(Boolean));
}

// updateGateRefused shows, while the rule editor's allow rules name a host of
// a preset with a gate the credential does not carry, why the proxy process
// refuses it (C4); lines that do not parse yet name no host.
function updateGateRefused() {
  let problem = null;
  try {
    const form = $("credential-form");
    const allow = parseRuleLines("allow", "Allow rules", form.allow.value);
    const ask = form.ask ? parseRuleLines("ask", "Ask rules", form.ask.value) : [];
    problem = gateRefusal(allow.concat(ask), credentialGate);
  } catch {
    problem = null;
  }
  const el = $("gate-refused");
  el.hidden = !problem;
  el.textContent = problem ? `${problem.charAt(0).toUpperCase()}${problem.slice(1)}.` : "";
}

// credentialGate is the gate the open credential form stores: the chosen
// preset's, or the replaced credential's. The person never types it.
let credentialGate = "";

function presetGate(choice) {
  const p = (presetCache || []).find((x) => x.name === choice);
  return p && p.gate ? p.gate : "";
}

// setGate shows gate in the credential form and whether this proxy process
// asks a gate process about it, and rechecks the rules against it.
function setGate(gate) {
  credentialGate = gate;
  const configured = status ? status.gates.includes(gate) : true;
  fill($("cred-gate"), gate ? h("span", { class: "mono", translate: "no" }, gate) : "none");
  const note = $("cred-gate-unconfigured");
  note.hidden = !gate || configured;
  note.textContent = gate && !configured ? `This proxy process has no gate process configured for the ${gate} gate, so it refuses each request that would use this credential until one is.` : "";
  updateGateRefused();
  syncFields();
  renderGateHelp();
  showGroup();
  syncJwtPlaceholderOptin();
}

// syncLlmOptin keeps the opt-in llm gate checkbox, disclosures, WebSocket
// warning (OpenAI/Gemini only), and Replace-form downgrade warning in sync.
function syncLlmOptin() {
  const box = $("cred-llm-optin");
  const form = $("credential-form");
  if (!box || !form || !form.llm_gate) return;
  const eligible = canToggleLlmGate({ choice: credentialChoice, replacing: credentialReplacing });
  box.hidden = !eligible;
  const about = $("cred-llm-about");
  if (!eligible) {
    if (about) about.open = false;
    $("cred-llm-disclosure").hidden = true;
    $("cred-llm-ws-warn").hidden = true;
    $("cred-llm-downgrade-warn").hidden = true;
    return;
  }
  const checked = form.llm_gate.checked;
  const provider = credentialReplacing
    ? llmProviderOfAllow(credentialReplacing.allow, credentialReplacing.ask || [])
    : credentialChoice;
  const ws = checked ? llmWsWarning(provider) : null;
  $("cred-llm-disclosure").hidden = !checked;
  const wsEl = $("cred-llm-ws-warn");
  wsEl.hidden = !ws;
  if (ws) fill(wsEl, h("strong", null, "WebSockets disabled while gated: "), `${ws} are refused on gated credentials. Keep this key ungated if your tools use WebSocket Realtime.`);
  $("cred-llm-downgrade-warn").hidden = !(credentialReplacing && credentialReplacing.gate === LLM_GATE && !checked);
}

// jwtPlaceholderIncompatibility returns a concise reason when presetName,
// effective gate, injection schemes, or rules forbid JWT-shaped placeholders,
// or "" when allowed.
function jwtPlaceholderIncompatibility(presetName, gate, rules) {
  if (presetName && !supportsJwtPlaceholder(presetName)) {
    return `Not available for ${presetName}.`;
  }
  if (["aws", "slack", "mcp", "pg"].includes(gate || "")) {
    return `Not available for gate ${gate}.`;
  }
  const inject = (rules && rules.inject) || [];
  for (const inj of inject) {
    if (["sigv4", "mcp_oauth", "pg_password"].includes(inj && inj.scheme)) {
      return `Not available for ${inj.scheme} credentials.`;
    }
  }
  const allow = (rules && rules.allow) || [];
  const ask = (rules && rules.ask) || [];
  const deny = (rules && rules.deny) || [];
  for (const p of presetsNaming(presetCache, { allow, ask, deny, inject, gate: gate || "" })) {
    if (!supportsJwtPlaceholder(p.name)) {
      return `Not available for ${p.name}.`;
    }
  }
  const hosts = [
    ...allow.map((r) => r && r.host),
    ...ask.map((r) => r && r.host),
    ...deny.map((r) => r && r.host),
    ...inject.map((i) => i && i.host),
  ].filter(Boolean);
  if (hosts.some((host) => gatewayRegion(host) !== null)) {
    return "Not available for pydantic-ai-gateway.";
  }
  return "";
}

// syncJwtPlaceholderOptin disables the collapsed JWT placeholder toggle for
// presets, gates, or injection schemes that require a non-JWT placeholder shape.
function syncJwtPlaceholderOptin() {
  const form = $("credential-form");
  const hint = $("cred-jwt-placeholder-hint");
  if (!form || !form.jwt_placeholder) return;
  const presetName = credentialReplacing ? (presetsOf(credentialReplacing)[0]?.name || "custom") : credentialChoice;
  let reason = "";
  if (credentialReplacing) {
    reason = "Replacement keeps the existing placeholder.";
  } else if (presetName) {
    let rules = null;
    try {
      rules = readRules(form);
    } catch {
      const p = (presetCache || []).find((x) => x.name === presetName);
      if (p) rules = { allow: p.allow || [], ask: p.ask || [], inject: p.inject || [] };
    }
    reason = jwtPlaceholderIncompatibility(presetName, credentialGate, rules);
  }
  const ok = !credentialReplacing && Boolean(presetName) && !reason;
  form.jwt_placeholder.disabled = !ok;
  if (!ok) form.jwt_placeholder.checked = false;
  if (hint) {
    hint.textContent = reason;
    hint.hidden = !reason;
  }
}

// enableLlmGate runs the one-way C366 credential.set_rules ceremony adding
// gate "llm" to an existing ungated Tier-1 credential without re-entering its secret.
async function enableLlmGate(c, provider) {
  const ws = llmWsWarning(provider);
  const group = credentialGroup(LLM_GATE, c);
  const action = {
    kind: "credential.set_rules",
    id: c.id,
    allow: c.allow,
    ...(c.ask && c.ask.length ? { ask: c.ask } : {}),
    deny: c.deny,
    inject: c.inject,
    gate: LLM_GATE,
    ...(group ? { group } : {}),
  };
  const contextRows = [
    ["Gate added", [mono(LLM_GATE), " (one-way; to return to ungated, store or replace the key)"]],
    ...(group ? [["Credential group", `none → ${group}`]] : []),
    ...(ws ? [["WebSockets", h("span", { class: "warn-text" }, `${ws} stop working on this credential; HTTPS streaming continues normally.`)]] : []),
  ];
  await signed(action, {
    intro: `${SET_RULES_GATE_INTRO}${ws ? ` ${ws} stop working on this credential.` : ""}`,
    contextRows,
    danger: false,
  });
  $("info-dialog").close();
  notice(`Enabled the llm gate on ${c.label ? `${c.id} (${c.label})` : c.id}. Its secret and machines stay as they were.`);
}

// credentialGroup is the credential group a credential with gate gets by
// itself (C149): none without a gate; for a Replace, the stored credential's
// group when it has one; else the group the other stored credentials with
// that gate share, so an older group keeps its name; else the gate's id, the
// preset's group, e.g. github. stored is the credential a Replace replaces.
function credentialGroup(gate, stored) {
  if (!gate) return "";
  if (stored && stored.group) return stored.group;
  const groups = [...new Set(credentials.filter((c) => c.gate === gate && c.group && (!stored || c.id !== stored.id)).map((c) => c.group))];
  return groups.length === 1 ? groups[0] : gate;
}

// groupPickedGates are the gates whose gate process selects among several
// credentials in one credential group (only GitHub, by repository owner).
// Every other gate selects in the proxy process (by placeholder or PG target
// contract), so a credential group changes nothing for them (presets.GatePicks).
const groupPickedGates = new Set(["github"]);

// showGroup shows the group the open credential form stores, and names the
// stored credentials with the same gate outside it when the gate picks inside
// a credential group: a token that holds one of them and this one is refused,
// since several credentials match (D106).
function showGroup() {
  const group = credentialGroup(credentialGate, credentialReplacing);
  fill($("cred-group"), group ? h("span", { class: "mono", translate: "no" }, group) : "none");
  const outside = group && groupPickedGates.has(credentialGate) ? credentials.filter((c) => c.gate === credentialGate && c.group !== group && (!credentialReplacing || c.id !== credentialReplacing.id)) : [];
  const note = $("cred-group-note");
  note.hidden = !outside.length;
  fill(note, ...(outside.length ? [
    andList(outside.map((c) => c.id)), ` ${outside.length === 1 ? "is" : "are"} not in the group ${group}. A machine that holds this credential and `,
    outside.length === 1 ? "it" : "one of them",
    " is refused, since several credentials match. Replace ",
    outside.length === 1 ? "it" : "each",
    ` to put it in the group ${group}.`,
  ] : []));
  updateSecondGithubWarning($("cred-github-warning"), credentialReplacing ? "" : credentialGate, agentsPicked($("cred-agents-list")));
}

// renderGateHelp ends "What is a gate?" with the gates this proxy process
// asks its gate process about.
function renderGateHelp() {
  if (!status) return;
  const el = $("gate-help-configured");
  const names = status.gates;
  el.hidden = false;
  if (!names.length) {
    fill(el, "This proxy process has no gate process configured. A credential with a gate is still stored, and every request that would use it is refused until a gate process is configured on the VM.");
    return;
  }
  fill(el,
    `This proxy process asks its gate process about ${names.length === 1 ? "one gate" : `${names.length} gates`}: `,
    h("span", { class: "mono", translate: "no" }, names.join(", ")),
    ".",
  );
}

function secondsLeft(at) {
  return Math.max(0, Math.round((Date.parse(at) - Date.now()) / 1000));
}

function roundedLeft(at) {
  const left = secondsLeft(at);
  return fmtDuration(left >= 60 ? left - (left % 60) : left);
}

function fmtUtcHM(at) {
  const ms = at ? Date.parse(at) : NaN;
  return Number.isFinite(ms) ? `${new Date(ms).toISOString().slice(11, 16)} UTC` : "";
}

// lockReason returns what the unlock screen says about why the vault is locked:
// a planned upgrade names the version and time, and an unplanned start warns
// the person to find out why before unlocking (docs/design/upgrade-robustness.md §3.3, Q8).
function lockReason(s) {
  if (!s || s.vault !== "locked") return null;
  if (s.unlock_warning) {
    return { text: "Find out why the vault locked before you unlock.", warn: true };
  }
  if (s.locked_by === "upgrade") {
    const at = fmtUtcHM(s.locked_since);
    const ver = s.upgrade_version ? ` to ${s.upgrade_version}` : "";
    return { text: `Locked by the upgrade${ver}${at ? ` at ${at}` : ""}.`, warn: false };
  }
  if (s.locked_by === "start") {
    return { text: "The proxy process restarted, and no upgrade announced it. Find out why before you unlock.", warn: true };
  }
  if (s.locked_by === "window") {
    return { text: "Its unlock window ended.", warn: false };
  }
  if (s.locked_by === "error") {
    return { text: "The proxy process locked the vault after a failed write. Check its log before you unlock.", warn: true };
  }
  return null;
}

function hasReadStatus(s) {
  return s !== null && Object.hasOwn(s, "state_seq");
}

const R21_VALID_MODES = new Set(["uninitialized", "staged", "enforced", "fenced", "reset_pending"]);
const R21_HEX64 = /^[0-9a-f]{64}$/;

function retireActiveSignedInReview({ withdrawn = false, errorMessage = "Your vault session changed. Open this review again under the current session." } = {}) {
  if (!r21Review) return;
  const hadSignedIn = Boolean(r21Review.publishedAuth || r21Review.pendingAuth || r21Review.ctrl?.snapshot().mode === "signed_in");
  r21Review.publishedAuth = null;
  r21Review.pendingAuth = null;
  r21Review.data.enteredNumber = "";
  if (!hadSignedIn) return;
  // Terminal review results (`alreadyEnded`, `stopped`, `refused`) hold no active confirmer controls;
  // retire cached authority cleanly without throwing or clobbering the terminal result on screen.
  if (r21Review.state === "alreadyEnded" || r21Review.state === "stopped" || r21Review.state === "refused") {
    r21Review.ctrl?.enterFencedFallback();
    return;
  }
  r21Review.ctrl?.enterFencedFallback();
  if (withdrawn) {
    triggerReviewFencedFallback({ force: true });
  } else {
    setReviewState("sessionChanged", { error: errorMessage });
  }
}

function retireActiveDefensiveReview(errorMessage = "vault is fenced and unavailable") {
  if (!r21Review) return;
  r21Review.publishedAuth = null;
  r21Review.pendingAuth = null;
  r21Review.defensiveScope = null;
  r21Review.data.enteredNumber = "";
  r21Review.ctrl?.enterFencedFallback();
  if (r21Review.state === "alreadyEnded" || r21Review.state === "stopped" || r21Review.state === "refused") {
    return;
  }
  setReviewState("sessionChanged", { error: errorMessage });
}

function rejectStatusAuthority(seq, err, { identityLost = false } = {}) {
  // Withdraw usable authority, raise the sequence floor so older in-flight status
  // replies cannot restore the prior observation, and synchronously retire any
  // active signed-in review/Confirm (or any defensive review when Vault identity is lost)
  // while keeping the last valid watermark.
  statusAppliedSeq = seq;
  statusFloorSeq = Math.max(statusFloorSeq, seq + 1);
  r21RejectedAuthorityError = err;
  if (err instanceof PageError && err.code === "shared_authority_persistence_failed") {
    r21AuthorityWarningSeqs.set(err, seq);
  }
  if (identityLost) r21IdentityLost = true;
  r21AuthorityKey = `rejected:${err instanceof Error ? err.name : "err"}:${r21AuthorityEpoch + 1}`;
  r21AuthorityEpoch += 1;
  const resetRoot = $("device-reset-view");
  if (resetRoot) {
    resetRoot.dataset.authorityEpoch = String(r21AuthorityEpoch);
    resetRoot.dataset.vaultBindingId = "";
  }
  const reviewRoot = $("device-review");
  if (reviewRoot) {
    reviewRoot.dataset.authorityEpoch = String(r21AuthorityEpoch);
    reviewRoot.dataset.vaultBindingId = "";
  }
  if (identityLost) {
    retireActiveDefensiveReview(err instanceof Error ? err.message : "vault is fenced and unavailable");
  } else {
    retireActiveSignedInReview({
      withdrawn: false,
      errorMessage: err instanceof Error ? err.message : "Vault status authority was rejected.",
    });
  }
}

// Cross the read boundary before applying a response from the new session.
// A status request can be in flight while a refusal clears the review.
async function readVaultStatus(live = () => true, { isFreshRetry = false } = {}) {
  const generation = vaultReadGeneration;
  const seq = ++statusReadSeq;
  const stillCurrent = () =>
    generation === vaultReadGeneration && seq >= statusFloorSeq && seq >= statusAppliedSeq && live();
  const prevObservedOriginRev = r21ObservedOriginRev;
  const preShared = r21EnforcementGuard.capturePreRequestSnapshot();
  const s = await api("GET", "/v1/status");
  if (!stillCurrent()) return false;
  const readable = hasReadStatus(s);
  if (readable && ho?.state === "readFirst") return false;
  // If another tab recorded or cleared an origin-wide identity-less fence AFTER this status
  // request started (including clearing a pre-existing active mark without adding a new one),
  // do not let this older in-flight response mutate shared restriction state or authority;
  // verify current state with one fresh read started at the new state token.
  const curOrigin = r21EnforcementGuard.originRestrictionState();
  if (curOrigin.stateToken !== preShared.originStateToken) {
    return isFreshRetry ? false : readVaultStatus(live, { isFreshRetry: true });
  }
  const hasAnyR21Field = Boolean(
    s &&
    typeof s === "object" &&
    !Array.isArray(s) &&
    (s.vault_id !== undefined ||
      s.enforcement_mode !== undefined ||
      s.enforcement_generation !== undefined ||
      s.global_signout_epoch !== undefined ||
      s.session_binding !== undefined),
  );
  const requireR21 = hasAnyR21Field || r21RejectedAuthorityError !== null || r21AuthorityEstablished || r21EnforcementGuard.hasAnySeenAuthority();
  if (requireR21) {
    const modeValid = Boolean(s && typeof s.enforcement_mode === "string" && R21_VALID_MODES.has(s.enforcement_mode));
    const vaultIdValid = Boolean(s && typeof s.vault_id === "string" && R21_HEX64.test(s.vault_id));
    const identitylessFenced =
      s?.enforcement_mode === "fenced" &&
      (s.vault_id === undefined || s.vault_id === null || s.vault_id === "");
    if (identitylessFenced) {
      // Producer identity-less fenced bootstrap is restricted/unavailable, never legacy,
      // propagates across tabs by origin (zero guessed Vault ID or counters), serializes
      // under the exclusive origin authority lock, coalesces repeated steady-fence polls,
      // and fails explicitly if shared storage cannot persist the fence.
      let markOutcome;
      try {
        markOutcome = await r21EnforcementGuard.markOriginRestrictedAsync({
          coalesce: preShared.originRestricted,
          preRequestSnapshot: preShared,
          isCurrent: stillCurrent,
        });
      } catch (err) {
        if (!stillCurrent()) return false;
        const liveAfterMarkErr = r21EnforcementGuard.originRestrictionState();
        const persistedMarkId =
          err instanceof dk.SharedAuthorityPersistenceError &&
          (typeof err.persistedMarkId === "string" || typeof err.uncertainMarkId === "string")
            ? (err.persistedMarkId ?? err.uncertainMarkId)
            : null;
        if (
          liveAfterMarkErr.revision !== "unreadable" &&
          !liveAfterMarkErr.restricted &&
          (
            (persistedMarkId !== null && !liveAfterMarkErr.activeMarks.includes(persistedMarkId)) ||
            liveAfterMarkErr.stateToken !== preShared.originStateToken
          )
        ) {
          // A sibling completed verified recovery (clearing our persisted mark or advancing shared
          // origin state) while this error was held: verify live server state via one fresh read
          // instead of rejecting an already-recovered origin.
          return isFreshRetry ? false : readVaultStatus(live, { isFreshRetry: true });
        }
        r21AuthorityEstablished = true;
        const persistErr = new PageError(
          "shared_authority_persistence_failed",
          "vault is fenced and unavailable, and this browser could not save the shared fence state for other tabs; close other vault tabs before continuing",
        );
        rejectStatusAuthority(seq, persistErr, { identityLost: true });
        throw persistErr;
      }
      if (markOutcome.aborted || !stillCurrent()) return false;
      if (markOutcome.superseded) {
        return isFreshRetry ? false : readVaultStatus(live, { isFreshRetry: true });
      }
      const liveAfterMark = r21EnforcementGuard.originRestrictionState();
      if (liveAfterMark.revision === "unreadable") {
        r21AuthorityEstablished = true;
        const err = new PageError(
          "shared_authority_persistence_failed",
          "vault is fenced and unavailable, and this browser could not verify the shared fence state; reload before continuing",
        );
        rejectStatusAuthority(seq, err, { identityLost: true });
        throw err;
      }
      if (
        !liveAfterMark.restricted ||
        (markOutcome.markId && !liveAfterMark.activeMarks.includes(markOutcome.markId))
      ) {
        // A sibling cleared our fence mark after lock release while this page's local sequence stayed current:
        // verify current state with one fresh read instead of applying a stale fence refusal.
        return isFreshRetry ? false : readVaultStatus(live, { isFreshRetry: true });
      }
      r21AuthorityEstablished = true;
      const err = new PageError("fence_admission_blocked", "vault is fenced and unavailable");
      rejectStatusAuthority(seq, err, { identityLost: true });
      throw err;
    }
    if (!modeValid || (!vaultIdValid && s?.enforcement_mode !== "uninitialized")) {
      const msg = s?.enforcement_mode === "enforced"
        ? "vault status declared enforced mode with an invalid vault context"
        : "vault status did not establish a valid enforcement authority";
      const err = new PageError("bad_status", msg);
      rejectStatusAuthority(seq, err);
      throw err;
    }
    if (
      s.enforcement_mode === "uninitialized" &&
      (r21RejectedAuthorityError !== null || r21AuthorityEstablished || r21EnforcementGuard.hasAnySeenAuthority())
    ) {
      const err = new PageError("bad_status", "uninitialized status cannot replace an established or rejected enforcement authority");
      rejectStatusAuthority(seq, err);
      throw err;
    }
    let recovery;
    try {
      recovery = await r21EnforcementGuard.observeAndCommitOriginAsync({
        vaultId: vaultIdValid ? s.vault_id : "",
        mode: s.enforcement_mode,
        generation: s.enforcement_generation,
        globalSignoutEpoch: s.global_signout_epoch,
        preRequestSnapshot: preShared,
        isCurrent: stillCurrent,
      });
    } catch (err) {
      if (!stillCurrent()) return false;
      if (err instanceof dk.StalePreRecoveryFenceError) {
        // Older pre-recovery fenced reply arrived after a sibling recorded Step B enforced recovery:
        // do not promote to post-recovery fence; verify current state with one fresh read.
        return isFreshRetry ? false : readVaultStatus(live, { isFreshRetry: true });
      }
      if (err instanceof dk.SharedAuthorityPersistenceError) {
        const persistErr = new PageError(
          "shared_authority_persistence_failed",
          "this browser could not save the recovered vault state for other tabs; clear browser storage or reload before continuing",
        );
        rejectStatusAuthority(seq, persistErr, { identityLost: true });
        throw persistErr;
      }
      rejectStatusAuthority(seq, err);
      throw err;
    }
    if (recovery.aborted || !stillCurrent()) return false;
    if (!recovery.ok) {
      return isFreshRetry ? false : readVaultStatus(live, { isFreshRetry: true });
    }
    if (s.enforcement_mode !== "uninitialized") {
      const liveAfterLock = r21EnforcementGuard.originRestrictionState();
      if (liveAfterLock.revision === "unreadable") {
        const persistErr = new PageError(
          "shared_authority_persistence_failed",
          "this browser could not verify shared vault authority after saving status; reload before continuing",
        );
        rejectStatusAuthority(seq, persistErr, { identityLost: true });
        throw persistErr;
      }
      const liveAuthAfterLock = r21EnforcementGuard.seenAuthority(s.vault_id, { strict: true });
      const tupleMatchesLive =
        liveAuthAfterLock !== null &&
        liveAuthAfterLock.generation === String(s.enforcement_generation) &&
        liveAuthAfterLock.globalSignoutEpoch === String(s.global_signout_epoch) &&
        (recovery.phase ? liveAuthAfterLock.phase === recovery.phase : true) &&
        r21EnforcementGuard.isTupleCurrent({
          vaultId: s.vault_id,
          mode: s.enforcement_mode,
          generation: s.enforcement_generation,
          globalSignoutEpoch: s.global_signout_epoch,
        });
      if (liveAfterLock.restricted || liveAfterLock.revision !== recovery.revision || !tupleMatchesLive) {
        return isFreshRetry ? false : readVaultStatus(live, { isFreshRetry: true });
      }
      r21AuthorityEstablished = true;
      r21ObservedOriginRev = recovery.revision;
    }
  }
  if (!stillCurrent()) return false;
  r21RejectedAuthorityError = null;
  r21IdentityLost = false;
  statusAppliedSeq = seq;
  if (hasReadStatus(status) && !readable) vaultReadGeneration++;
  status = s;
  // A verified status supersedes only the global warning from an older failed
  // shared-authority observation. Other errors have no recovery sequence.
  if (requireR21 && s.enforcement_mode !== "uninitialized" &&
      r21ShownAuthorityWarningSeq !== null && r21ShownAuthorityWarningSeq < seq) {
    $("error").hidden = true;
    r21ShownAuthorityWarningSeq = null;
  }
  const originRevChanged = r21ObservedOriginRev !== prevObservedOriginRev;
  const nextAuthKey = r21StatusAuthorityKey(s);
  const authorityChanged = nextAuthKey !== r21AuthorityKey || originRevChanged;
  if (authorityChanged) {
    r21AuthorityKey = nextAuthKey;
    r21AuthorityEpoch += 1;
  }
  const resetRoot = $("device-reset-view");
  if (resetRoot) {
    resetRoot.dataset.enforcementMode = String(s.enforcement_mode || "");
    resetRoot.dataset.enforcementGeneration = String(s.enforcement_generation ?? "");
    resetRoot.dataset.globalSignoutEpoch = String(s.global_signout_epoch ?? "");
    resetRoot.dataset.authorityEpoch = String(r21AuthorityEpoch);
    resetRoot.dataset.vaultBindingId = String(s.session_binding?.vault_binding_id ?? "");
  }
  const reviewRoot = $("device-review");
  if (reviewRoot) {
    reviewRoot.dataset.authorityEpoch = String(r21AuthorityEpoch);
    reviewRoot.dataset.vaultBindingId = String(s.session_binding?.vault_binding_id ?? "");
  }
  canRead = readable;
  if (r21Review) {
    if (r21Review.defensiveScope && !isSameDefensiveScope(r21Review.defensiveScope)) {
      retireActiveDefensiveReview("Vault fence authority changed. Read the request again under the current state.");
    } else if (s.enforcement_mode === "fenced" || s.enforcement_mode === "reset_pending") {
      r21Review.publishedAuth = null;
      r21Review.pendingAuth = null;
      const mode = r21Review.ctrl?.snapshot().mode;
      if (mode !== "fenced_fallback" && mode !== "external_fence") {
        triggerReviewFencedFallback();
      }
    } else if (authorityChanged && r21Review.publishedAuth && !isSameTypeCAuthority(r21Review.publishedAuth)) {
      const withdrawn = isSameAuthorityBindingWithdrawal(r21Review.publishedAuth);
      retireActiveSignedInReview({ withdrawn });
    } else if (authorityChanged && r21Review.pendingAuth && !isSameTypeCAuthority(r21Review.pendingAuth)) {
      // Retire a pending signed-in loader immediately on any non-withdrawal authority change
      // (such as same-tuple binding replacement), so a later withdrawal cannot classify the
      // replaced session as a direct withdrawal of the captured binding.
      if (!isSameAuthorityBindingWithdrawal(r21Review.pendingAuth)) {
        retireActiveSignedInReview({ withdrawn: false });
      }
    }
  }
  if (ho && canRead) ho.data.hadVaultRead = true;
  reauthorizeReview();
  return true;
}

function renderStatus() {
  const s = status;
  const el = $("vault-status");
  const setupCode = $("setup-code");
  if (s.hosted_setup && setupCode.placeholder) {
    setupCode.placeholder = "";
    fill($("setup-code-hint"), "Open a current claim link.");
  }
  const unlocked = s.vault === "unlocked";
  const showReadState = hasReadStatus(s) && ho?.state !== "readFirst";
  el.className = `status ${s.setup_needed ? "setup" : s.vault}`;
  if (s.setup_needed) fill(el, "Not set up");
  else if (showReadState && unlocked && s.window_ends_at) {
    fill(el, h("span", { class: "status-detail" }, `Unlocked · ${roundedLeft(s.window_ends_at)}`));
  } else fill(el, s.vault.charAt(0).toUpperCase() + s.vault.slice(1));
  if (!showReadState) {
    pendingDevicesList = [];
    clearSyncToast();
    lastSyncSnapshot = null;
    for (const id of ["state-warning", "security-changes", "pending-devices"]) fill($(id)).hidden = true;
    if ($("cred-egress")) fill($("cred-egress"));
    showView();
    return;
  }
  checkStateSeq(s);

  $("nav").hidden = s.setup_needed;
  showView();
  if (s.setup_needed) return;

  const unlocking = unlocksPasskeys();
  $("single-passkey").hidden = unlocking.length !== 1 || Boolean(ho);
  renderSecurityChanges(s);
  // A synced passkey goes wherever its sync account goes (C280).
  $("all-sync").hidden = !unlocking.length || !unlocking.every((p) => p.backup_eligible === true) || Boolean(ho);
  renderUnlockKinds(unlocking);
  const reasonEl = $("unlock-reason");
  const reason = lockReason(s);
  reasonEl.hidden = unlocked || !reason;
  if (reason && !unlocked) {
    reasonEl.className = reason.warn ? "banner warn" : "hint";
    if (reason.warn) reasonEl.setAttribute("role", "alert");
    else reasonEl.removeAttribute("role");
    reasonEl.textContent = reason.text;
  }
  $("unlock-card").hidden = unlocked;
  $("lock-card").hidden = !unlocked;
  if (unlocked && s.window_ends_at) {
    $("window-left").textContent = `Until ${fmtTime(s.window_ends_at)}, ${roundedLeft(s.window_ends_at)} from now.`;
  }
  renderWindowNotice();
  renderCA(s);
  renderNetworkSubstrate(s);
  document.body.classList.toggle("unlocked", unlocked);
  for (const b of document.querySelectorAll(".needs-unlock-button")) b.disabled = !unlocked;
  syncFolderDestination();
  updateImport();

  $("token-host-port").textContent = String(proxyPort());
  unlockField.setCap(s.max_window_s);
  extendField.setCap(s.max_window_s);
  mintField.setCap(s.max_token_ttl_s);

  setGate(credentialGate);

  const only = s.passkeys.length < 2;
  fill($("passkey-list"), ...s.passkeys.map((p) => {
    const lastUnlocks = !only && p.kind === "unlocks" && unlocking.length === 1;
    const recovery = s.passkeys_verified && p.recovery;
    const manageRecovery = s.passkeys_verified && p.kind === "unlocks" && p.backup_eligible === false && !p.app;
    const canRemove = !only && !lastUnlocks;
    // No Remove while removing cannot work: the banner above asks for a second passkey that unlocks (F17).
    return h("li", null,
      h("div", { class: "item-main" },
        h("p", { class: "item-title" }, p.name, " ", h("span", { class: p.kind === "unlocks" ? "badge" : "badge outline" }, p.kind),
          p.backup_eligible === undefined ? null : [" ", h("span", { class: "badge outline" }, p.backup_eligible ? "can sync" : "this device only")],
          recovery ? [" ", h("span", { class: "badge outline" }, "recovery enrolled")] : null),
        h("p", { class: "meta" }, `${ALG_NAMES[String(p.alg)] || p.alg} · added ${fmtTime(p.created_at)}`),
        h("p", { class: "meta mono", translate: "no" }, `id ${p.credential_id.slice(0, 16)}…`)),
      manageRecovery || canRemove ? h("div", { class: "item-actions" },
        manageRecovery ? h("button", { type: "button", class: "link", disabled: !unlocked, onclick: run(() => changeRecoveryRole(p)) }, recovery ? "Turn off recovery" : "Set up recovery") : null,
        canRemove ? h("button", { type: "button", class: "link danger-link", disabled: !unlocked && p.kind === "unlocks", title: !unlocked && p.kind === "unlocks" ? "Unlock the vault to remove a passkey that unlocks." : null, onclick: run(() => removePasskey(p)) }, "Remove") : null) : null,
    );
  }));
  renderOverview();
  renderTabBadges();
  renderMatrix();
  const r21Mode = r21Ctx()?.mode;
  if (!r21Review && !r21Enroll && !ho && (r21Mode === "enforced" || r21Mode === "staged")) loadKnownDevices().catch(() => undefined);
}
// machine token outlives the open window: when the vault locks, the latest
// expiry, and that the tokens stop at the lock and work again after the next
// unlock. A token's lifetime reads as a promise the window does not keep.
function renderWindowNotice() {
  const ends = status && status.vault === "unlocked" && status.window_ends_at ? Date.parse(status.window_ends_at) : NaN;
  const now = Date.now();
  const latest = Math.max(0, ...tokens.map((t) => Date.parse(t.expires_at)).filter((at) => at > now));
  const show = Number.isFinite(ends) && latest > ends;
  // The warning says when the window ends too.
  $("window-left").hidden = show;
  for (const id of ["window-notice-vault", "window-notice-tokens"]) {
    const el = $(id);
    el.hidden = !show;
    fill(el, ...(show ? [
      h("p", null, h("strong", null, `Locks ${fmtTime(ends)}`), ", before your machine tokens expire.", id === "window-notice-tokens" ? [" Agents get ", h("code", { translate: "no" }, "vault_locked"), " until you unlock again."] : null),
    ] : []));
  }
}

// renderUnlockKinds says on the unlock card which passkeys can unlock, once
// one that approves only exists (C2).
function renderUnlockKinds(unlocking) {
  const el = $("unlock-kinds");
  const approving = status.passkeys.filter((p) => p.kind !== "unlocks");
  el.hidden = !approving.length;
  if (!approving.length) return;
  fill(el,
    `Only a passkey that unlocks can open the vault: ${unlocking.map((p) => p.name).join(", ")}. `
      + `A passkey that approves only cannot: ${approving.map((p) => p.name).join(", ")}.`,
  );
}

// renderOverview lists what the vault holds, each row a link to its section.
// The proxy CA's warning shows here too, on the sub-tab the view opens on.
function renderOverview() {
  if (!status || status.setup_needed) return;
  const now = Date.now();
  const live = tokens.filter((t) => Date.parse(t.expires_at) > now);
  const soon = live.filter((t) => Date.parse(t.expires_at) - now < 86400 * 1000);
  const expired = tokens.length - live.length;
  const tokenNote = [soon.length ? `${soon.length} ${soon.length === 1 ? "expires" : "expire"} within a day` : null, expired ? `${expired} expired` : null].filter(Boolean).join(", ");
  const row = (href, label, value, note, warn) => h("li", null,
    h("a", { href },
      h("span", { class: "summary-label" }, label),
      h("span", { class: "summary-value" }, value),
      note ? h("span", { class: warn ? "summary-note warn-text" : "summary-note" }, note) : null));
  const n = status.passkeys.length;
  const nUnlocks = unlocksPasskeys().length;
  const names = status.gates;
  // Not a link row: no section of this page lists the gates.
  const gates = h("li", { class: "static" },
    h("div", null,
      h("span", { class: "summary-label" }, names.length === 1 ? "Gate" : "Gates"),
      h("span", { class: "summary-value", translate: "no" }, names.length ? names.join(", ") : "none configured"),
      names.length ? null : h("span", { class: "summary-note" }, "No gate process is configured, so a credential with a gate is refused on use.")));
  const listed = canRead !== false;
  const machines = row("#tokens", "Machines", live.length ? `${live.length} active` : "none active", tokenNote || null, Boolean(tokenNote));
  const passkeys = row("#passkeys", "Passkeys", n === nUnlocks ? count(n, "passkey") : `${count(n, "passkey")}, ${nUnlocks} that ${nUnlocks === 1 ? "unlocks" : "unlock"}`, nUnlocks === 1 ? "Add a second one that unlocks" : null, nUnlocks === 1);
  fill($("overview"),
    legacyCA(status) ? row("#proxy-ca", "Proxy CA", caSummaryText(status), LEGACY_CA, true) : null,
    listed ? row("#credentials", "Credentials", credentials.length ? count(credentials.length, "credential") : "none", credentials.length ? null : "Add one from a preset", false) : null,
    listed ? machines : null,
    passkeys,
    gates,
    row("#audit", "Audit log", "Vault and access changes", null, false),
  );
}

// keyHint is a credential row's key hint line (C472), or null without one.
function keyHint(c) {
  const parts = [c.hint && c.hint.last4 ? `…${c.hint.last4}` : "", c.hint && c.hint.provider_id ? c.hint.provider_id : "", c.google_grant ? c.google_grant.account : ""].filter(Boolean);
  return parts.length ? h("span", { class: "meta mono key-hint", translate: "no" }, parts.join(" · ")) : null;
}

// trustsUsing are the JWT trusts that name a credential.
const trustsUsing = (c) => jwtTrusts.filter((t) => t.credentials.includes(c.id));

// agentsOf names the agents that use a credential: by their capability
// tokens, then by the JWT trusts that name it.
const agentsOf = (c) => [
  ...tokens.filter((t) => t.credentials.includes(c.id)).map((t) => [tokenTitle(t), expiry(t.expires_at).expired ? " (expired)" : ""]),
  ...trustsUsing(c).map((t) => `${t.id} (cloud job)`),
];

const credentialFilter = { timer: 0, hadQuery: false };
let selectedMachineFilter = "all";
let matrixPendingKey = null;
let lastSyncSnapshot = null;
let syncToastTimer = 0;

function gateMarkFor(gate) {
  if (gate === "mcp") return h("span", { class: "surface-tag", title: "MCP server" }, "MCP");
  if (gate && gate !== "route" && gate !== "llm" && Object.hasOwn(GATE_SURFACE_ICONS, gate)) {
    const label = Object.hasOwn(GATE_SURFACE_LABELS, gate) ? GATE_SURFACE_LABELS[gate] : gate;
    return h("span", { class: "mark-box", title: label }, surfaceIcon(GATE_SURFACE_ICONS[gate]));
  }
  const title = gate === "llm" ? "Direct LLM · API key" : "API key";
  return h("span", { class: "surface-tag", title }, surfaceIcon("icon-key"), h("span", null, "KEY"));
}

function expiryShort(expiresAt) {
  const left = Math.floor((Date.parse(expiresAt) - Date.now()) / 1000);
  if (left <= 0) return { expired: true, soon: false, short: "Expired", full: "Expired" };
  const d = Math.floor(left / 86400);
  const hr = Math.floor(left / 3600);
  const m = Math.max(1, Math.floor(left / 60));
  const short = d ? `${d}d` : hr ? `${hr}h` : `${m}m`;
  const full = expiry(expiresAt).text;
  return { expired: false, soon: left < 86400, short, full };
}

function renderTabBadges() {
  const credBadge = $("nav-cred-badge");
  if (credBadge) {
    const pending = keyOffers.length + keyRequests.length;
    credBadge.hidden = pending === 0;
    if (pending > 0) {
      const label = `${pending} pending ${pending === 1 ? "offer" : "offers"}`;
      credBadge.title = label;
      fill(credBadge, String(pending), h("span", { class: "sr-only" }, pending === 1 ? " pending offer" : " pending offers"));
    } else fill(credBadge);
  }
  const machBadge = $("nav-machine-badge");
  if (machBadge) {
    const expSoon = tokens.filter((t) => {
      const e = expiryShort(t.expires_at);
      return !e.expired && e.soon;
    }).length;
    machBadge.hidden = expSoon === 0;
    if (expSoon > 0) {
      const label = `${expSoon} expiring soon`;
      machBadge.title = label;
      fill(machBadge, String(expSoon), h("span", { class: "sr-only" }, " expiring soon"));
    } else fill(machBadge);
  }
}

function clearSyncToast() {
  clearTimeout(syncToastTimer);
  syncToastTimer = 0;
  const el = $("sync-toast");
  if (el) el.hidden = true;
}

function showSyncToast(text) {
  const el = $("sync-toast");
  const msg = $("sync-toast-text");
  if (!el || !msg || !text) return;
  msg.textContent = `✓ ${text}`;
  el.hidden = false;
  clearTimeout(syncToastTimer);
  syncToastTimer = setTimeout(() => { el.hidden = true; syncToastTimer = 0; }, 6000);
}

function buildSyncSnapshot(creds, toks) {
  return {
    creds: new Map(creds.map((c) => [c.id, `${c.updated_at || ""}|${c.label || ""}`])),
    toks: new Map(toks.map((t) => [t.id, `${t.expires_at || ""}|${[...(t.credentials || [])].sort().join(",")}`])),
  };
}

function diffSyncSnapshot(prev, creds, toks) {
  if (!prev) return "";
  const addedCreds = creds.filter((c) => !prev.creds.has(c.id));
  if (addedCreds.length) return `Live sync: ${addedCreds[0].id} added`;
  const removedCredIds = [...prev.creds.keys()].filter((id) => !creds.some((c) => c.id === id));
  if (removedCredIds.length) return `Live sync: ${removedCredIds[0]} removed`;
  const updatedCred = creds.find((c) => prev.creds.get(c.id) !== `${c.updated_at || ""}|${c.label || ""}`);
  if (updatedCred) return `Live sync: ${updatedCred.id} updated`;
  const addedToks = toks.filter((t) => !prev.toks.has(t.id));
  if (addedToks.length) return `Live sync: ${addedToks[0].agent_id} added`;
  const removedTokIds = [...prev.toks.keys()].filter((id) => !toks.some((t) => t.id === id));
  if (removedTokIds.length) return "Live sync: machine list updated";
  const changedTok = toks.find((t) => prev.toks.get(t.id) !== `${t.expires_at || ""}|${[...(t.credentials || [])].sort().join(",")}`);
  if (changedTok) {
    const oldVal = prev.toks.get(changedTok.id) || "";
    const oldExp = oldVal.split("|")[0];
    if (oldExp !== (changedTok.expires_at || "")) return `Live sync: ${changedTok.agent_id} updated`;
    return `Live sync: ${changedTok.agent_id} assignments updated`;
  }
  return "";
}

function syncMachineFilterOptions() {
  const sel = $("credential-machine-filter");
  if (!sel) return;
  if (selectedMachineFilter !== "all" && !tokens.some((t) => t.id === selectedMachineFilter)) {
    selectedMachineFilter = "all";
  }
  const currentOpts = [
    h("option", { value: "all" }, "All machines"),
    ...tokens.map((t) => h("option", { value: t.id }, machineName(t))),
  ];
  fill(sel, ...currentOpts);
  sel.value = selectedMachineFilter;
}

function jumpToMachine(tokenId) {
  selectTab("#tokens");
  const list = $("token-list");
  const card = list ? [...list.querySelectorAll("li[data-token-id]")].find((el) => el.dataset.tokenId === tokenId) : null;
  if (card) {
    for (const prev of list.querySelectorAll("li.linked")) prev.classList.remove("linked");
    card.classList.add("linked");
    card.scrollIntoView({ block: "center" });
    setTimeout(() => card.classList.remove("linked"), 2200);
  }
}

function jumpToCredsFor(tokenId) {
  selectedMachineFilter = tokens.some((t) => t.id === tokenId) ? tokenId : "all";
  const sel = $("credential-machine-filter");
  if (sel) sel.value = selectedMachineFilter;
  selectTab("#credentials");
  renderCredentialList({ announce: true });
}

function matrixErrorBox() {
  return $("matrix-error");
}

function showMatrixError(err) {
  const box = matrixErrorBox();
  if (!box) {
    showError(err);
    return;
  }
  const code = err instanceof PageError ? err.code : "error";
  const msg = err instanceof Error ? err.message : String(err);
  fill(box, h("p", null, h("strong", null, errorLead(code)), ` ${sentence(msg)}`));
  box.hidden = false;
  box.scrollIntoView({ block: "nearest" });
  box.focus({ preventScroll: true });
}

function clearMatrixError() {
  const box = matrixErrorBox();
  if (box) {
    fill(box);
    box.hidden = true;
  }
}

function matrixColumnLabel(t, allTokens) {
  const baseOf = (tok) => tok.agent_id || tok.id;
  const firstOf = (base) => (base.includes("-") ? base.split("-")[0] : base);
  const firstCounts = new Map();
  for (const tok of allTokens) {
    const f = firstOf(baseOf(tok));
    firstCounts.set(f, (firstCounts.get(f) || 0) + 1);
  }
  const shortOf = (tok) => {
    const b = baseOf(tok);
    const f = firstOf(b);
    return (firstCounts.get(f) || 0) > 1 && b.includes("-") ? b.slice(f.length + 1) : f;
  };
  const label = shortOf(t);
  let dupes = 0;
  for (const tok of allTokens) {
    if (shortOf(tok) === label) dupes++;
  }
  return dupes > 1 ? `${label} (${t.id.slice(0, 4)})` : label;
}

function updateMatrixScrollCue() {
  const wrap = $("matrix-body")?.querySelector(".matrix-wrap");
  const cue = $("matrix-body")?.querySelector(".matrix-scroll-cue");
  if (!wrap || !cue) return;
  const overflowing = wrap.scrollWidth > wrap.clientWidth + 1;
  wrap.classList.toggle("is-overflowing", overflowing);
  cue.hidden = !overflowing;
}

async function toggleMatrixCell(c, t) {
  if (busy || matrixPendingKey || !setCredentialsOn() || status.vault !== "unlocked") return;
  clearMatrixError();
  const adding = !t.credentials.includes(c.id);
  const key = `${c.id}:${t.id}`;
  busy = true;
  matrixPendingKey = key;
  document.body.classList.add("busy");
  setBusyNotes(true);
  renderMatrix();
  const action = { kind: "credential.set_tokens", id: c.id };
  const ref = [{ id: t.id, stamp: t.stamp }];
  if (adding) action.add = ref;
  else action.remove = ref;
  let needStatusRefresh = false;
  try {
    await signed(action, {
      dangerRows: adding ? [["Machines that gain it", h("ul", { class: "plain danger" }, h("li", null, tokenTitle(t)))]] : [],
      danger: adding,
      title: adding ? `Give ${c.id} to ${machineName(t)}` : `Remove ${c.id} from ${machineName(t)}`,
      needsUnlocks: adding ? WIDENING[action.kind] : false,
    });
    notice(adding ? `${machineName(t)} can now use ${c.id}.` : `${machineName(t)} can no longer use ${c.id}.`);
    needStatusRefresh = true;
  } catch (err) {
    if (err instanceof Cancelled || (err instanceof PageError && (err.code === "cancelled" || err.code === "passkey_cancelled")) || err?.name === "NotAllowedError" || err?.name === "AbortError") {
      // User dismissed or timed out the passkey prompt; leave state unchanged without an error banner.
      return;
    }
    // The refusal may mean the page is behind the vault: a lock, an ended
    // session, a fence or a changed token.
    needStatusRefresh = true;
    showMatrixError(err);
  } finally {
    busy = false;
    matrixPendingKey = null;
    document.body.classList.remove("busy");
    setBusyNotes(false);
    if (needStatusRefresh) await refreshAfterAction();
    renderMatrix();
  }
}

function renderMatrix() {
  const body = $("matrix-body");
  if (!body || !status || status.setup_needed) return;
  const off = !setCredentialsOn();
  const locked = status.vault !== "unlocked";
  const offEl = $("matrix-off");
  const lockEl = $("matrix-locked");
  if (offEl) offEl.hidden = !off;
  if (lockEl) lockEl.hidden = off || !locked || canRead === false;
  if (canRead === false) {
    fill(body);
    return;
  }
  if (!credentials.length) {
    fill(body, h("div", { class: "matrix-empty" },
      h("p", null, "No credentials yet."),
      h("p", { class: "hint" }, "Add a credential to assign it across machines."),
      h("a", { class: "button secondary small", href: "#credentials" }, "Go to Credentials")));
    return;
  }
  if (!tokens.length) {
    fill(body, h("div", { class: "matrix-empty" },
      h("p", null, "No machines yet."),
      h("p", { class: "hint" }, "Add a machine to control which credentials it may use."),
      h("a", { class: "button secondary small", href: "#tokens" }, "Go to Machines")));
    return;
  }
  const headRow = h("tr", null,
    h("th", { scope: "col" }, "Credential"),
    ...tokens.map((t) => {
      const e = expiryShort(t.expires_at);
      const name = machineName(t);
      const short = matrixColumnLabel(t, tokens);
      return h("th", { scope: "col", class: "cell-center", title: `${name} (${e.full})` },
        h("span", { class: "matrix-machine-head", "aria-hidden": "true" },
          e.soon || e.expired ? h("span", { class: "matrix-warn-dot" }, "⚠") : null,
          h("span", { translate: "no" }, short)),
        h("span", { class: "sr-only" }, `${name}, ${e.full}`));
    }));
  const rows = credentials.map((c) => h("tr", null,
    h("th", { scope: "row" },
      h("div", { class: "card-id" },
        gateMarkFor(c.gate),
        h("span", { class: "matrix-cred-title", title: c.id, translate: "no" }, c.id))),
    ...tokens.map((t) => {
      const on = t.credentials.includes(c.id);
      const key = `${c.id}:${t.id}`;
      const isBusy = matrixPendingKey === key;
      const disabled = locked || off || busy || matrixPendingKey !== null;
      return h("td", { class: "cell-center" },
        h("button", {
          type: "button",
          class: `cell-toggle${on ? " on" : ""}`,
          "aria-pressed": String(on),
          "aria-label": `${c.id} on ${machineName(t)}`,
          "aria-busy": isBusy ? "true" : null,
          disabled,
          onclick: () => { toggleMatrixCell(c, t).catch(showMatrixError); },
        }, isBusy ? "…" : on ? "✓" : "—"));
    })));
  fill(body,
    h("p", { class: "matrix-scroll-cue", hidden: true }, `Swipe → to see all ${tokens.length} machines`),
    h("div", { class: "matrix-wrap" },
      h("table", { class: "matrix", "aria-label": "Credential and machine access matrix" },
        h("thead", null, headRow),
        h("tbody", null, ...rows))));
  updateMatrixScrollCue();
}

function credentialInfo(c) {
  if (c.ssh) {
    sshCredentialInfo(c).catch(showError);
    return;
  }
  const llmProvider = !c.gate ? llmProviderOfAllow(c.allow, c.ask || []) : null;
  const wsWarn = llmProvider ? llmWsWarning(llmProvider) : null;
  const upgradeRow = llmProvider
    ? h("div", { class: "choice-about optin-upgrade-row" },
        h("button", {
          type: "button",
          class: "secondary small optin-upgrade-btn",
          id: "cred-enable-llm-gate",
          disabled: status.vault !== "unlocked",
          onclick: run(() => enableLlmGate(c, llmProvider)),
        }, "Enable llm gate"),
        aboutHint("About enabling the llm gate",
          h("p", null, "Adds model-level policy, high-risk tool approvals, and Redacted prompt visibility in one passkey tap without re-entering your API key. One-way via rule edits; to return to ungated, store or replace the key."),
          wsWarn ? h("p", null, h("strong", null, "WebSockets disabled once gated: "), `${wsWarn} stop working on this credential; HTTPS streaming continues normally.`) : null))
    : null;
  openInfo(c.id,
    factList([
      ["Service", serviceOf(c)],
      ["Machines that use it", list(agentsOf(c))],
      c.label ? ["Label", c.label] : null,
      ...keyHintFacts(c),
      c.folder ? ["Folder", c.folder] : null,
      c.group ? ["Group", c.group] : null,
      ["Gate", c.gate ? h("span", { translate: "no" }, c.gate) : "none"],
      ["Placeholder", (c.env || []).length ? [mono(placeholderOf(c)), " for ", mono(c.env.join(", "))] : "no placeholder names"],
      ["Rules", `${count(c.allow.length, "allow rule")}${c.ask && c.ask.length ? `, ${count(c.ask.length, "ask rule")}` : ""}, ${count(c.deny.length, "deny rule")}, ${count(c.inject.length, "injection")}`],
      ["Updated", fmtTime(c.updated_at)],
    ].filter(Boolean)),
    upgradeRow,
    h("h3", null, "Allow"), list(c.allow.map(ruleText)),
    c.ask && c.ask.length ? [h("h3", null, "Ask"), list(c.ask.map(ruleText))] : null,
    h("h3", null, "Deny"), list(c.deny.map(ruleText)),
    c.fields && c.fields.length ? [h("h3", null, "Fields"), list(c.fields.map((f) => mono(v.fieldText(f))))] : null,
    h("h3", null, "Injections"), list(c.inject.map(injectText)));
}

async function sshCredentialInfo(c) {
  const [copy, copyState] = copyButton("Copy the public key", () => c.ssh.public_key, { tip: "Copy public key", failed: "Not copied: select the key below." });
  openInfo(c.id,
    factList([
      ["Service", "SSH"],
      ...await sshKeyFacts(c.ssh),
      ["Machines that use it", list(agentsOf(c))],
      c.label ? ["Label", c.label] : null,
      c.folder ? ["Folder", c.folder] : null,
      ["Updated", fmtTime(c.updated_at)],
    ].filter(Boolean)),
    h("h3", null, "Public key"),
    h("p", { class: "hint" }, "Add this line to the server's authorized_keys file."),
    h("div", { class: "row" }, copy, copyState),
    h("code", { class: "hash" }, c.ssh.public_key));
}

function openCredentialLink() {
  const id = linked.credentialId;
  linked = null;
  history.replaceState(null, "", "#credentials");
  showView();
  const found = credentials.find((c) => c.id === id);
  if (!found) {
    showError(new PageError("not_found", `credential ${id} was not found in the vault`));
    return;
  }
  credentialInfo(found);
}

function renderCredentialList({ announce = false } = {}) {
  const locked = status.vault !== "unlocked";
  const input = $("credential-filter");
  const live = $("credential-filter-count");
  const query = input ? input.value.trim() : "";
  const searching = query.length > 0;
  const activeToken = selectedMachineFilter !== "all" ? tokens.find((t) => t.id === selectedMachineFilter) : null;
  const machineFiltered = Boolean(activeToken);
  const pool = activeToken ? credentials.filter((c) => activeToken.credentials.includes(c.id)) : credentials;
  const shown = searching ? credentialMatches(presetCache, pool, query) : pool;
  // Rigid 2-row credential cards: Row 1 = provider mark + id + machine count; Row 2 = clickable machine chips + actions.
  const row = (c) => {
    const [copy, copyState] = copyButton(`Copy ${c.id}`, () => c.id, { tip: "Copy id", failed: "Not copied: open the credential and select its id." });
    const usingTokens = tokens.filter((t) => t.credentials.includes(c.id));
    const usingTrusts = trustsUsing(c);
    const totalMachines = usingTokens.length + usingTrusts.length;
    const hint = keyHint(c);
    const skipped = skippedGate(c);
    const hasSubmeta = Boolean(c.label || hint || skipped);
    return h("li", null,
      h("div", { class: "card-row-1" },
        h("button", { type: "button", class: "item-main row-open", onclick: () => credentialInfo(c) },
          h("span", { class: "card-id" },
            gateMarkFor(c.gate),
            h("span", { class: "item-title mono credential-id", translate: "no" }, c.id))),
        h("span", { class: "card-right card-count" }, `${totalMachines} ${totalMachines === 1 ? "machine" : "machines"}`)),
      h("div", { class: "card-row-2" },
        h("div", { class: "card-chips" },
          ...(totalMachines > 0 ? [
            ...usingTokens.map((t) => h("button", {
              type: "button",
              class: "chip-btn machine",
              title: expiry(t.expires_at).expired ? `${machineName(t)} (expired)` : `View ${machineName(t)}`,
              onclick: () => jumpToMachine(t.id),
            }, h("span", { class: "chip-label" }, machineName(t)))),
            ...usingTrusts.map((jt) => h("span", { class: "cloud-chip", title: `Cloud job: ${jt.id}` }, jt.id)),
          ] : [h("span", { class: "meta" }, "Unassigned")])),
        // Sibling of the row's open button, so actions never trigger rowInfo.
        h("div", { class: "item-actions icon-actions" },
          copy,
          rowMenu(`Edit ${c.id}`, [
            ...(setCredentialsOn() ? [["Machines that use it", () => openAgentsDialog(c)]] : []),
            [c.label ? "Edit label" : "Add a label", () => openCredentialLabelDialog(c)],
            ...(c.ssh ? [] : [["Edit rules", () => openRulesDialog(c)]]),
            ...(c.ssh || (c.fields && c.fields.length) ? [] : [["Edit placeholders", () => openEnvDialog(c)]]),
            ...(c.ssh ? [] : [["Edit secret", () => openCredentialDialog(c)]]),
            ["Delete", run(() => deleteCredential(c.id)), { danger: true, disabled: locked }],
          ]),
          h("button", { type: "button", class: "icon-button", "aria-label": `Move ${c.id} to a folder`, "data-tip": "Folder", onclick: () => openFolderDialog(null, c.id) }, icon("icon-folder")))),
      hasSubmeta ? h("div", { class: "card-submeta" },
        c.label ? h("span", { class: "label-chip credential-label" }, c.label) : null,
        hint,
        skipped ? h("span", { class: "meta warn-text" }, "Skips the gate ", mono(skipped.gate), ". Edit rules or Edit secret stores it with the gate.") : null) : null,
      copyState,
      presetAskUpdatePrompt(c),
      presetSocketUpdatePrompt(c),
    );
  };
  // Credentials sit under their folder, collapsed (or expanded while filtering), and loose ones come last.
  const { folders, loose } = byFolder(shown);
  fill($("credential-list"), ...(shown.length ? [
    ...folders.map(([name, cs]) => h("li", { class: "folder-row" }, folderGroup("credentials", name, cs.length, h("ul", { class: "rows" }, cs.map(row)), {
      forceOpen: searching || machineFiltered,
      actions: [h("button", { type: "button", class: "icon-button", "aria-label": `Rename ${name}`, "data-tip": "Rename", onclick: () => openFolderDialog(name) }, icon("icon-pencil"))],
    }))),
    ...loose.map(row),
  ] : searching || machineFiltered ? [h("li", { class: "empty" },
    h("p", null, searching && machineFiltered
      ? `No credentials on ${machineName(activeToken)} match “${query}”.`
      : machineFiltered
        ? `No credentials assigned to ${machineName(activeToken)}.`
        : `No credentials match “${query}”.`),
    h("button", { type: "button", class: "secondary small", onclick: () => {
      input.value = "";
      selectedMachineFilter = "all";
      const sel = $("credential-machine-filter");
      if (sel) sel.value = "all";
      renderCredentialList({ announce: true });
      input.focus();
    } }, machineFiltered ? "Clear filters" : "Clear search"))]
  : [h("li", { class: "empty" },
    h("p", null, "No credentials yet."),
    h("p", { class: "hint" }, "Add one for each token or API key an agent needs: GitHub, an LLM provider, or any other API."))]));
  if (announce && live) {
    clearTimeout(credentialFilter.timer);
    if (searching || machineFiltered) {
      credentialFilter.hadQuery = true;
      const said = shown.length
        ? `${count(shown.length, "credential")} ${shown.length === 1 ? "matches" : "match"}.`
        : "No credentials match.";
      credentialFilter.timer = setTimeout(() => { live.textContent = said; }, 500);
    } else if (credentialFilter.hadQuery) {
      credentialFilter.hadQuery = false;
      const said = `Showing all ${count(credentials.length, "credential")}.`;
      credentialFilter.timer = setTimeout(() => { live.textContent = said; }, 500);
    } else {
      live.textContent = "";
    }
  }
}

function initCredentialFilter() {
  const input = $("credential-filter");
  input.addEventListener("input", () => renderCredentialList({ announce: true }));
  input.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && input.value) {
      ev.preventDefault();
      input.value = "";
      renderCredentialList({ announce: true });
    }
  });
  const sel = $("credential-machine-filter");
  if (sel) {
    sel.addEventListener("change", () => {
      selectedMachineFilter = sel.value || "all";
      renderCredentialList({ announce: true });
    });
  }
  $("sync-toast-close")?.addEventListener("click", clearSyncToast);
  window.addEventListener("resize", updateMatrixScrollCue);
}

function renderCredentials(creds) {
  credentials = creds;
  const bar = $("credential-filter-bar");
  const input = $("credential-filter");
  if (bar) bar.hidden = creds.length === 0;
  if (!creds.length && input && input.value) {
    input.value = "";
    selectedMachineFilter = "all";
    credentialFilter.hadQuery = false;
    clearTimeout(credentialFilter.timer);
    const live = $("credential-filter-count");
    if (live) live.textContent = "";
  }
  syncMachineFilterOptions();
  renderCredentialList();
  renderTabBadges();
  renderMatrix();

  const box = $("token-credentials");
  const checked = new Set([...box.querySelectorAll("input[name=credential]:checked")].map((i) => i.value));
  if (creds.length === 1) checked.add(creds[0].id);
  fill(box, ...(creds.length ? credentialChecks("mint", creds, checked)
    : [h("p", { class: "hint" }, "No credential is stored yet.")]));
  syncFolders(box);
  syncOpenFolderPickers();
  updateMintLifetime();
  updateImport();
  updateIntake();
}

// expiry says coarsely how long a token has left.
function expiry(expiresAt) {
  const left = Math.floor((Date.parse(expiresAt) - Date.now()) / 1000);
  if (left <= 0) return { expired: true, soon: false, text: "Expired" };
  const d = Math.floor(left / 86400);
  const hr = Math.floor(left / 3600);
  const span = d ? `${d} ${d === 1 ? "day" : "days"}` : hr ? `${hr} h` : `${Math.max(1, Math.floor(left / 60))} min`;
  return { expired: false, soon: left < 86400, text: `Expires in ${span}` };
}

// A token minted before C463 may still list a deleted credential's id.
const deletedIds = (t) => t.credentials.filter((id) => retiredIds.includes(id));
const storedIds = (t) => t.credentials.filter((id) => !retiredIds.includes(id));

// Renew shows only when it adds time that matters: on a token that expired or
// has less than half the longest lifetime left, so that a renewal at the
// longest adds at least half of it (C176), and on the token an expiry alert's
// link names (C179).
const tokenInfo = (t) => openInfo(t.agent_id, factList([
  t.label ? ["Label", t.label] : null,
  ["Key custody (reported)", t.key_tier ? (v.keyTierLabel(t.key_tier) || t.key_tier) : "Direct token (no hardware key)"],
  [Date.parse(t.expires_at) < Date.now() ? "Expired" : "Until", fmtTime(t.expires_at)],
  ["Added", fmtTime(t.created_at)],
  ["Uses", storedIds(t).length ? h("span", { class: "mono", translate: "no" }, storedIds(t).join(", ")) : NO_CREDENTIALS],
  deletedIds(t).length ? ["Deleted", [mono(deletedIds(t).join(", ")), ". Edit credentials drops it."]] : null,
  ["From", whereNodes(t)],
  ["Alerts", t.alerts_s.length ? alertsText(t.alerts_s) : "none"],
  ["Token id", h("span", { class: "mono", translate: "no" }, t.id)],
].filter(Boolean)));

function renderTokens(items) {
  tokens = items;
  const locked = status.vault !== "unlocked";
  const max = status.max_token_ttl_s;
  fill($("token-list"), ...(items.length ? items.map((t) => {
    const e = expiryShort(t.expires_at);
    const urgent = e.soon || e.expired;
    const renewable = t.id === renewLinked || Date.parse(t.expires_at) - Date.now() < (max / 2) * 1000;
    const live = storedIds(t);
    const gone = deletedIds(t);
    const unbound = !t.key_tier && !t.bind_first_use && (!t.source_cidrs.length || t.source_cidrs.some((c) => UNBOUND.has(c)));
    const twin = items.some((o) => o.id !== t.id && o.agent_id === t.agent_id);
    const tierBadge = t.key_tier ? h("span", { class: "badge outline key-tier-badge" }, v.keyTierLabel(t.key_tier) || t.key_tier) : null;
    const renewIcon = renewable ? iconButton("icon-renew", `Renew ${t.agent_id}`, "Renew", () => openRenewDial(t), {
      id: `renew-${t.id}`,
      class: urgent ? "icon-button ico-btn primary" : "icon-button ico-btn",
      disabled: locked,
      "aria-haspopup": "dialog",
    }) : null;
    const mBadge = h("span", { class: "badge warn block-badge", "data-agent": t.agent_id, "data-trust": "", "data-token-id": t.id, hidden: true });
    const mBlockBtn = iconButton("icon-block", "", "", () => tapBlock(t.agent_id, null, t),
      { class: "icon-button block-button", "data-agent": t.agent_id, "data-trust": "", "data-token-id": t.id });
    const hasSubmeta = Boolean(tierBadge || t.label || gone.length || unbound || twin);
    return h("li", { class: cardClass("token-card", t.agent_id), "data-token-id": t.id },
      h("div", { class: "card-row-1" },
        h("button", { type: "button", class: "item-main row-open", onclick: () => tokenInfo(t) },
          h("span", { class: "card-id" },
            h("span", { class: "item-title" }, mono(t.agent_id)))),
        h("div", { class: "card-right" },
          h("span", { class: `expiry-badge expiry-pill ${e.expired ? "danger" : e.soon ? "warn" : "ok"}`, title: e.full },
            e.soon ? "⚠ " : "",
            e.short),
          mBadge,
          renewIcon)),
      h("div", { class: "card-row-2" },
        h("div", { class: "card-chips token-uses" },
          ...(live.length
            ? live.map((credId) => h("button", {
              type: "button",
              class: "chip-btn cred",
              title: `Filter credentials to ${machineName(t)}`,
              onclick: () => jumpToCredsFor(t.id),
            }, h("span", { class: "chip-label" }, credId)))
            : [h("span", { class: "meta" }, "No credentials")])),
        h("div", { class: "item-actions icon-actions" },
          rowMenu(`Edit ${t.agent_id}`, [
            ["Show setup lines", () => showSetup(t)],
            ["New token like this", () => mintAgain(t)],
            setCredentialsOn() ? ["Edit credentials", () => openEditTokenDialog(t)] : null,
            [t.label ? "Edit label" : "Add a label", () => openLabelDialog(t)],
            ["Edit source CIDRs", () => openCidrsDialog(t)],
            ["Edit alerts", () => openAlertsDialog(t)],
            breachCanariesEnabled() ? ["Breach detection", () => openCanaryPolicyDialog(t)] : null,
          ].filter(Boolean)),
          mBlockBtn,
          iconButton("icon-trash", `Revoke ${t.agent_id}`, "Revoke", run(() => revokeToken(t)), { disabled: locked }))),
      hasSubmeta ? h("div", { class: "card-submeta" },
        tierBadge,
        t.label ? h("span", { class: "label-chip token-label" }, t.label) : null,
        gone.length ? h("span", { class: "meta warn-text" }, mono(gone.join(", ")), " deleted") : null,
        unbound ? h("span", { class: "meta" }, "From ", whereNodes(t)) : null,
        // The mint time tells apart tokens with one agent id (C176).
        twin ? h("span", { class: "meta" }, `Added ${fmtTime(t.created_at)}`) : null) : null);
  }) : [h("li", { class: "empty" },
    h("p", null, "No machines yet."),
    h("p", { class: "hint" }, "Add one for each machine your agents work on."))]));
  fill($("token-count"), items.length ? String(items.length) : "");
  syncMachineFilterOptions();
  if (credentials.length && !$("credential-list")?.querySelector(".row-menu[open]")) {
    keepListFocus("credential-list", () => renderCredentialList());
  }
  renderTabBadges();
  renderMatrix();
  renderBlocks();
  $("set-credentials-off").hidden = setCredentialsOn() || !items.length;
  const linkedRenew = renewFocus && !locked ? items.find((t) => t.id === renewLinked) : null;
  if (linkedRenew) {
    renewFocus = false;
    $(`renew-${renewLinked}`).scrollIntoView({ block: "center" });
    openRenewDial(linkedRenew);
  }
  renderWindowNotice();
  renderOverview();
  const r21Mode = r21Ctx()?.mode;
  if (!r21Review && !r21Enroll && !ho && (r21Mode === "enforced" || r21Mode === "staged")) loadKnownDevices().catch(() => undefined);
}

const AUDIT_LABELS = {
  "vault.setup": "Vault set up",
  "vault.unlock": "Vault unlocked",
  "vault.extend": "Window extended",
  "vault.lock": "Vault locked",
  "vault.expire": "Unlock window ended",
  "ca.replace": "Proxy CA replaced",
  "credential.put": "Credential stored",
  "credential.add": "Credential stored",
  "credential.add_many": "Credentials stored",
  "credential.replace": "Credential replaced",
  "credential.put_many": "Credentials stored",
  "credential.delete": "Credential deleted",
  "token.mint": "Machine added",
  "token.replace": "Machine token replaced",
  "token.renew": "Machine renewed",
  "token.set_credentials": "Machine credentials changed",
  "credential.set_folder": "Credentials moved",
  "token.set_label": "Machine label changed",
  "credential.set_label": "Credential label changed",
  "credential.set_rules": "Credential rules changed",
  "credential.set_env": "Credential placeholder names changed",
  "credential.set_tokens": "Credential machines changed",
  "token.set_cidrs": "Machine source CIDRs changed",
  "token.set_alerts": "Machine expiry alerts changed",
  "token.set_canary_policy": "Machine breach-detection policy changed",
  "canary.ack_incident": "Security incident acknowledged",
  "canary.rotate_remote": "Enrolled breach canaries retired",
  "canary.block_start": "Canary policy started a block",
  "canary.vault_lock": "Canary policy locked the vault",
  "token.bind": "Machine bound at its first use",
  "token.release_credentials": "Machine credentials released",
  "token.revoke": "Machine revoked",
  "passkey.add": "Passkey added",
  "passkey.remove": "Passkey removed",
  "security.start": "Passkey change started",
  "security.cancel": "Passkey change cancelled",
  "security.finish": "Passkey change finished",
  "fetch.get": "Fetch GET",
  "fetch.call": "Fetch call",
  "jwt_trust.put": "Cloud job saved",
  "jwt_trust.remove": "Cloud job removed",
  "jwt_trust.exchange": "JWT exchanged",
  "block.start": "Block started",
  "block.lift": "Block lifted",
};

// A fetch.get or fetch.call record (D118) names the gate's read, not a
// passkey: its path, with an S3 GET's subresource, or its AWS operation.
function fetchLine(a) {
  const host = a.host.endsWith(":443") ? a.host.slice(0, -4) : a.host;
  const what = a.kind === "fetch.call" ? ` ${a.operation}` : a.subresource ? `${a.path}?${a.subresource}` : a.path;
  return `${host}${what} by ${a.gate} with ${a.credential_id}`;
}

let auditRecords = [];
let auditNextBefore = null;
let auditView = null;
let auditLoadingMore = false;
let auditGeneration = 0;

function auditRecordKey(r) {
  return `${r && r.prev ? r.prev : ""}\0${r && r.time ? r.time : ""}\0${r && r.kind ? r.kind : ""}`;
}

function auditRow(r, names) {
  const item = (rec, detail, unchecked) => h("li", null,
    h("p", { class: "audit-head" },
      h("span", { class: "audit-what" }, AUDIT_LABELS[rec.kind] || rec.kind),
      h("time", { class: "meta", datetime: rec.time }, fmtTime(rec.time))),
    h("p", { class: "meta", translate: "no" }, detail),
    unchecked);
  if ((r.kind === "fetch.get" || r.kind === "fetch.call") && r.action) return item(r, fetchLine(r.action));
  const who = r.kind === "token.bind" || r.kind === "jwt_trust.exchange" ? "the proxy process" : r.kind === "token.release_credentials" ? `machine ${r.action.agent_addr}` : r.passkey_id ? names.get(r.passkey_id) || `removed passkey ${r.passkey_id.slice(0, 12)}…` : "no passkey";
  const detail = [];
  if (r.duration_s) detail.push(fmtDuration(r.duration_s));
  if (r.action && r.action.id) detail.push(r.action.id);
  if (r.kind === "jwt_trust.exchange" && r.action) {
    detail.push(r.action.trust_id, r.action.instance_id, r.action.result || "ok");
  }
  if (r.kind === "credential.put_many" || r.kind === "credential.add_many") detail.push(`${count(r.action.credentials.length, "credential")}: ${r.action.credentials.map((c) => c.id).join(", ")}`);
  if (r.kind === "token.set_credentials") detail.push(`now ${r.action.credentials.join(", ") || "none"}`);
  if (r.kind === "credential.set_folder") detail.push(`${r.action.ids.join(", ")} ${r.action.folder ? `to ${r.action.folder}` : "out of every folder"}`);
  if (r.kind === "token.set_label" || r.kind === "credential.set_label") detail.push(r.action.label ? `label ${r.action.label}` : "label cleared");
  if (r.kind === "credential.put" && r.action.replaces) detail.push("replaced");
  if (r.kind === "credential.set_rules") detail.push(`now ${count(r.action.allow.length, "allow rule")}${r.action.ask && r.action.ask.length ? `, ${count(r.action.ask.length, "ask rule")}` : ""}, ${count(r.action.deny.length, "deny rule")}, ${count(r.action.inject.length, "injection")}`);
  if (r.kind === "credential.set_env") detail.push(`now ${r.action.env.join(", ") || "none"}`);
  if (r.kind === "credential.set_tokens") {
    const tokenNames = (ts) => ts.map(({ id }) => {
      const tok = tokens.find((t) => t.id === id);
      if (!tok) return `token ${id}`;
      return tokens.some((t) => t.id !== id && t.agent_id === tok.agent_id) ? `${tok.agent_id} token ${id}` : tok.agent_id;
    }).join(", ");
    if (r.action.add) detail.push(`given to ${tokenNames(r.action.add)}`);
    if (r.action.remove) detail.push(`taken from ${tokenNames(r.action.remove)}`);
  }
  if (r.kind === "token.set_cidrs") detail.push(r.action.bind_first_use ? "binds again at its next use" : `now ${r.action.source_cidrs.join(", ")}`);
  if (r.kind === "token.bind") detail.push(`to ${r.action.source_cidrs.join(", ")}`);
  if (r.kind === "token.release_credentials") detail.push(`released ${r.action.credentials.join(", ")}`);
  if (r.kind === "token.replace") detail.push(`revokes ${r.action.revokes}`);
  if (r.action && r.action.agent_id) detail.push(r.action.agent_id);
  if ((r.kind === "block.start" || r.kind === "block.lift") && r.action.instance_id) detail.push(r.action.instance_id);
  // A started add has not added its passkey: its name is text scro did not check (changeWhat).
  const startedAdd = r.kind === "security.start" && r.action && r.action.name;
  if (r.action && r.action.name && !startedAdd) detail.push(r.action.name);
  if (r.kind === "passkey.remove") detail.push(names.get(r.action.credential_id) || `passkey ${r.action.credential_id.slice(0, 12)}…`);
  return item(r, [`by ${who}`, ...detail].join(" · "), startedAdd ? uncheckedText(rm.reveal(r.action.name), "Unverified name", PASSKEY_NAME_EXPLANATION) : null);
}

function renderAuditFooter() {
  const footer = $("audit-footer");
  const statusEl = $("audit-status");
  const more = $("audit-more");
  const viewSelect = $("audit-view");
  if (!footer || !statusEl || !more) return;
  if (viewSelect) viewSelect.disabled = auditLoadingMore;
  if (!auditRecords.length) {
    footer.hidden = true;
    statusEl.textContent = "";
    more.hidden = true;
    more.disabled = false;
    more.textContent = "Show older";
    return;
  }
  footer.hidden = false;
  const hasMore = auditNextBefore !== null;
  statusEl.textContent = hasMore ? `Showing ${auditRecords.length}` : `Showing ${auditRecords.length} · End of audit log`;
  const moveFocus = !hasMore && document.activeElement === more;
  more.hidden = !hasMore;
  more.disabled = auditLoadingMore;
  more.textContent = auditLoadingMore ? "Loading…" : "Show older";
  if (moveFocus) statusEl.focus({ preventScroll: true });
}

function renderAudit(records) {
  const names = new Map(status.passkeys.map((p) => [p.credential_id, p.name]));
  fill($("audit-list"), ...(records.length ? records.slice().reverse().map((r) => auditRow(r, names)) : [h("li", { class: "empty" }, h("p", null, "No records in this view."))]));
  renderAuditFooter();
}

async function refreshAudit() {
  const view = $("audit-view").value;
  const gen = ++auditGeneration;
  auditLoadingMore = false;
  const read = await readList(`/v1/audit?limit=50&fetch=${view}`);
  if (gen !== auditGeneration || view !== $("audit-view").value) return;
  if (!read) return;
  auditView = view;
  auditRecords = Array.isArray(read.records) ? read.records.slice() : [];
  auditNextBefore = Number.isInteger(read.next_before) && read.next_before > 0 ? read.next_before : null;
  renderAudit(auditRecords);
}

async function loadOlderAudit() {
  if (auditLoadingMore || auditNextBefore === null) return;
  if (auditView !== null && auditView !== $("audit-view").value) return;
  const view = auditView ?? $("audit-view").value;
  const before = auditNextBefore;
  const gen = auditGeneration;
  auditLoadingMore = true;
  renderAuditFooter();
  try {
    const read = await readList(`/v1/audit?limit=50&fetch=${view}&before=${before}`);
    if (gen !== auditGeneration || view !== $("audit-view").value) return;
    if (!read) return;
    const seen = new Set(auditRecords.map(auditRecordKey));
    const incoming = Array.isArray(read.records) ? read.records : [];
    const older = incoming.filter((r) => {
      const k = auditRecordKey(r);
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    });
    const next = Number.isInteger(read.next_before) && read.next_before > 0 && read.next_before < before ? read.next_before : null;
    if (older.length) {
      auditRecords = older.concat(auditRecords);
      const names = new Map(status.passkeys.map((p) => [p.credential_id, p.name]));
      const list = $("audit-list");
      const hadEmpty = Boolean(list.querySelector("li.empty"));
      if (hadEmpty) renderAudit(auditRecords);
      else list.append(...older.slice().reverse().map((r) => auditRow(r, names)));
    }
    auditNextBefore = next;
  } finally {
    if (gen === auditGeneration) {
      auditLoadingMore = false;
      renderAuditFooter();
    }
  }
}

// canRead: whether this browser's read cookie lets it list the vault, null
// until a list read answered (C302). Any tap on this page sets the
// cookie for 30 days.
let canRead = null;

// readList reads one list the proxy process serves only with a read
// cookie, or returns null when this browser has none.
async function readList(path) {
  try {
    const read = await api("GET", path);
    canRead = true;
    return read;
  } catch (err) {
    if (!(err instanceof PageError) || err.code !== "read_tap_needed") throw err;
    canRead = false;
    return null;
  } finally {
    renderReadNeeded();
  }
}

function renderReadNeeded() {
  document.body.classList.toggle("unread", canRead === false);
  const resetPending = status?.enforcement_mode === "reset_pending";
  $("read-needed").hidden = canRead !== false || !status || status.setup_needed || resetPending || Boolean(ho || ak || cc || r21Enroll || r21Review);
}

// readVault is the read tap: it signs vault.read, which changes nothing, so
// the proxy process sets this browser's read cookie.
async function readVault() {
  try {
    await signed({ kind: "vault.read" });
  } catch (err) {
    if (err instanceof PageError && (err.code === "device_confirmation_required" || err.code === "device_not_known")) {
      openDeviceEnroll();
      return;
    }
    throw err;
  }
  if (linked) linkWaits = true;
  else await refreshAfterAction();
}

// listsWaiting: the views' lists were left out of the first refresh while a
// hand-off was on screen. A hand-off shows only its ceremony, and on a slow
// link the lists would share the line with its begin; they load once the
// views show.
let listsWaiting = false;

// refresh reads the status, then the views' lists. It returns false when a
// newer status read overtook its own, so it read nothing.
async function refresh() {
  if (!(await readVaultStatus())) {
    // A newer status read overtook this one, so it read nothing: a wait in
    // progress still needs its next try.
    if ((startupRetry.state() === "waiting" || !$("startup-wait").hidden) && !startupRetryTimer) scheduleStartupRetryTick(1000);
    return false;
  }
  renderStatus();
  if (status.setup_needed) {
    clearStartupWait();
    return true;
  }
  if (isDedicatedR21OrCeremonyView()) {
    clearStartupWait();
    listsWaiting = true;
    return true;
  }
  listsWaiting = false;
  if (!canRead) {
    clearStartupWait();
    return true;
  }
  const readLists = () => Promise.all([
    readList("/v1/credentials"),
    readList("/v1/tokens"),
    readList("/v1/jwt-trusts"),
    readList("/v1/blocks"),
    breachCanariesEnabled() ? readList("/v1/canaries") : { incidents: [], policies: [], decoys: [], diagnostics: {} },
    readList("/v1/ssh-targets"),
  ]);
  const [lists] = await readCurrent(() => Promise.all([readLists(), loadPresets(), loadOffers(), loadMachineOffers()]));
  if (isDedicatedR21OrCeremonyView()) {
    clearStartupWait();
    listsWaiting = true;
    return true;
  }
  renderChoices();
  if (lists.includes(null)) {
    renderOverview();
    clearStartupWait();
    return true;
  }
  const [{ credentials: loadedCredentials, retired_credential_ids: retired }, { tokens: loadedTokens }, { jwt_trusts: trusts, presets: trustPresets }, { blocks: blocksNow }, canariesNow, { ssh_targets: sshTargetsNow }] = lists;
  retiredIds = retired || [];
  jwtTrusts = trusts || [];
  jwtTrustPresets = trustPresets || [];
  blocks = blocksNow;
  canaryState = canariesNow || { incidents: [], policies: [], decoys: [], diagnostics: {} };
  renderSecurityIncidents();
  tokens = loadedTokens;
  keepListFocus("credential-list", () => renderCredentials(loadedCredentials));
  sshTargets = sshTargetsNow;
  renderSSHTargets();
  keepListFocus("token-list", () => renderTokens(loadedTokens));
  keepListFocus("jwt-trust-list", renderJwtTrusts);
  lastSyncSnapshot = buildSyncSnapshot(loadedCredentials, loadedTokens);
  showLinkedMachine();
  renderDrafts();
  dashboardDrawn();
  await Promise.all([loadKeys(), refreshAudit()]);
  clearStartupWait();
  return true;
}

// refreshAfterAction runs read inside a flow whose action is done, for what the
// flow shows next. A read that fails is the page's to report, never the
// action's failure, and this returns false.
async function refreshAfterAction({ read = refresh } = {}) {
  try {
    await read();
    return true;
  } catch (err) {
    showDashboardError(err, { acted: true });
    return false;
  }
}

// L opens the same lock flow as the header's Lock button; locking still needs
// its passkey tap. A single letter with no modifier takes no browser shortcut
// in Chrome, Safari or Firefox; it is ignored while the person types, while a
// dialog is open, and while the vault is not unlocked.
function lockShortcut(ev) {
  if (ev.key !== "l" && ev.key !== "L") return;
  if (ev.ctrlKey || ev.metaKey || ev.altKey || ev.repeat || ev.isComposing || ev.defaultPrevented) return;
  const t = ev.target;
  if (t instanceof Element && (t.closest("input, textarea, select") || t.isContentEditable)) return;
  if (document.querySelector("dialog[open]")) return;
  if (busy || ho || ak || cc || !status || status.setup_needed || status.vault !== "unlocked") return;
  ev.preventDefault();
  run(lock)();
}

// ---- views ----

// Each open dialog (including fold-view dialogs) is a step in the page's
// history tagged with BOOT_ID so reloads never desync depth vs. layers (V5).
// Presentation is declared statically via data-presentation="sheet" | "view" (V4).
const BOOT_ID = v.b64u(v.randomBytes(8));
const layers = [];
let traversing = false;
let syncQueued = false;
let hashAfterPop = null;
let replaceHashAfterPop = null;
let tabAfterPop = null;
let dialogObserver = null;
const attachedDialogs = new WeakSet();
const depthOf = (state) => (state && state.boot === BOOT_ID && Number.isInteger(state.layer) ? state.layer : 0);
const focusOnFine = (el) => {
  if (el && matchMedia("(pointer: fine)").matches) el.focus();
};

// syncHistory makes the history entries above the page's own match the open
// layers: one entry each. Opens and closes in one task share one sync.
function syncHistory() {
  syncQueued = false;
  if (traversing) return;
  const depth = depthOf(history.state);
  if (depth > layers.length) {
    traversing = true;
    history.go(layers.length - depth);
    return;
  }
  for (let k = depth + 1; k <= layers.length; k++) history.pushState({ layer: k, boot: BOOT_ID }, "");
  if (!layers.length && replaceHashAfterPop) {
    const hash = replaceHashAfterPop;
    replaceHashAfterPop = null;
    history.replaceState({ layer: 0, boot: BOOT_ID }, "", hash);
  }
  if (!layers.length && tabAfterPop) {
    const hash = tabAfterPop;
    tabAfterPop = null;
    selectTab(hash);
  }
  if (hashAfterPop && !layers.length) {
    const hash = hashAfterPop;
    hashAfterPop = null;
    location.hash = hash;
  }
}

function queueSync() {
  if (syncQueued) return;
  syncQueued = true;
  // Record new layers before the next task. A Back traversal still ends in popstate.
  queueMicrotask(syncHistory);
}

function layerOpened(el, cancel) {
  if (layers.some((l) => l.el === el)) return;
  layers.push({ el, cancel });
  queueSync();
}

// layerClosed drops a layer the page closed itself without discarding a
// still-open hand-off dialog above it (such as key-dialog -> change-creds-dialog).
function layerClosed(el) {
  const i = layers.findIndex((l) => l.el === el);
  if (i === -1) return;
  layers.splice(i, 1);
  queueSync();
}

// closeLayers leaves each layer above depth, as Escape would; a layer a flow
// keeps stays.
function closeLayers(depth) {
  while (layers.length > depth) {
    const top = layers.pop();
    if (!top.cancel()) {
      layers.push(top);
      break;
    }
  }
}

// arrivedLink is a link popstate took, for the hashchange that follows it.
let arrivedLink = null;

addEventListener("popstate", () => {
  // A new fragment fires popstate, then hashchange. The link is taken first:
  // the entry of a layer a flow keeps open would copy its fragment.
  arrivedLink = takeLink() ?? arrivedLink;
  // A traversal that closes a dialog leaves the page where it is: restoring the
  // scroll, Chrome would scroll to the view the URL's fragment names and drop
  // the focus the dialog gave back. Chrome reads the mode after popstate.
  history.scrollRestoration = traversing || layers.length > depthOf(history.state) ? "manual" : "auto";
  if (traversing) {
    traversing = false;
    syncHistory();
    return;
  }
  // The person went back: leave each layer above the entry they reached.
  closeLayers(depthOf(history.state));
  queueSync();
});

// A reload, or a return to the page, restores the scroll as the browser does.
addEventListener("pagehide", () => {
  history.scrollRestoration = "auto";
});

// cancelDialog leaves a dialog as Escape does; false while a flow keeps it.
function cancelDialog(d) {
  const ev = new Event("cancel", { cancelable: true });
  d.dispatchEvent(ev);
  if (!ev.defaultPrevented) d.close();
  return !d.open;
}

// viewLabel names the view behind the dialogs: its open sub-tab, unless that
// is the one it opens on, else its tab, without the count beside either.
function viewLabel() {
  const tab = document.querySelector('#nav a[aria-current="page"]');
  if (tab && !$("nav").hidden) {
    const open = document.querySelector('.subtabs:not([hidden]) a[aria-current="page"]');
    const name = (open && open.hash !== tab.hash ? open : tab).cloneNode(true);
    for (const counter of name.querySelectorAll(".tab-badge, .subtab-count")) counter.remove();
    return name.textContent.trim();
  }
  const h1 = document.querySelector(".view:not([hidden]) h1");
  return h1 ? h1.textContent.trim() : "Back";
}

// backLabel names where the back button of layer i goes.
function backLabel(i) {
  const below = layers[i - 1];
  const title = below && below.el.querySelector("h2");
  return title ? title.textContent.trim() : viewLabel();
}

function backButton(d, i) {
  const label = backLabel(i);
  return h("button", { type: "button", class: "view-back", "aria-label": `Back to ${label}`, onclick: () => cancelDialog(d) }, label);
}

function sheetCloseButton(d) {
  return h("button", { type: "button", class: "sheet-close", "aria-label": "Close", onclick: () => cancelDialog(d) }, "×");
}

// prepareDialog applies static presentation and synchronously attaches
// .view-back / .sheet-close before showModal() so initial focus always lands
// inside the dialog (V4, V12).
function prepareDialog(d) {
  attachDialog(d);
  if (d.id === "menu-dialog") return;
  const isSheet = d.dataset.presentation === "sheet";
  d.classList.toggle("as-sheet", isSheet);
  const head = d.querySelector(".dialog-head, .tap-head");
  for (const old of d.querySelectorAll(".view-back, .sheet-close")) old.remove();
  if (head) {
    const openLayers = layers.filter((l) => l.el !== d && (l.el.tagName === "DIALOG" ? l.el.open : !l.el.hidden));
    const below = openLayers.at(-1);
    const title = below && below.el.querySelector("h1, h2");
    const label = title ? title.textContent.trim() : viewLabel();
    head.prepend(h("button", { type: "button", class: "view-back", "aria-label": `Back to ${label}`, onclick: () => cancelDialog(d) }, label));
    if (isSheet) head.append(sheetCloseButton(d));
  }
}

function showDialog(d) {
  prepareDialog(d);
  if (!d.open) {
    d.showModal();
    layerOpened(d, () => cancelDialog(d));
  }
}

function attachDialog(d) {
  if (attachedDialogs.has(d)) return;
  attachedDialogs.add(d);
  if (dialogObserver) dialogObserver.observe(d, { attributes: true, attributeFilter: ["open"] });
  // A close event fires a task after the dialog closed. When back closed
  // it and the dialog opened again before that task, the close handlers
  // would reset the dialog now open: stop them.
  d.addEventListener("close", (ev) => {
    if (d.open) ev.stopImmediatePropagation();
  }, { capture: true });
  d.addEventListener("click", (ev) => {
    if (!d.classList.contains("as-sheet") || ev.target !== d) return;
    const r = d.getBoundingClientRect();
    if (ev.clientX < r.left || ev.clientX > r.right || ev.clientY < r.top || ev.clientY > r.bottom) cancelDialog(d);
  });
}

function initViews() {
  // Normalize stale layer state after a page reload so Back never leaves the app (V5).
  if (history.state && Number.isInteger(history.state.layer) && history.state.boot !== BOOT_ID) {
    history.replaceState({ layer: 0, boot: BOOT_ID }, "");
  }
  dialogObserver = new MutationObserver((records) => {
    for (const { target: d } of records) {
      if (!d.open) {
        if (d.id === "tap") d.classList.remove("as-sheet");
        layerClosed(d);
        continue;
      }
      if (!d.querySelector(".view-back")) prepareDialog(d);
      layerOpened(d, () => cancelDialog(d));
    }
  });
  for (const d of document.querySelectorAll("dialog")) attachDialog(d);
  // A tab view's title stays for screen readers; its explanation moves to a fold
  // at the end of the view. #setup keeps its visible title and inline about hint (V2).
  for (const about of document.querySelectorAll(".view:not(#setup) > .title-row details.about, .view:not(#setup) > .view-head .title-row details.about")) {
    about.classList.add("about-end");
    about.closest(".view").append(about);
  }
}

// foldDialog renders "Everything the passkey signs" as a button opening a
// native modal <dialog> with focus trap, Escape, inert background and scroll containment (V3).
function foldDialog(id, triggerLabel, ...bodyNodes) {
  const titleId = `${id}-title`;
  const dialog = h("dialog", { id, class: "fold-view-dialog", "data-presentation": "view", "aria-labelledby": titleId },
    h("header", { class: "dialog-head" }, h("h2", { id: titleId }, triggerLabel)),
    h("div", { class: "dialog-body" }, ...bodyNodes));
  attachDialog(dialog);
  const trigger = h("button", { type: "button", class: "fold-view-btn", "data-fold-for": id, onclick: () => showDialog(dialog) }, triggerLabel);
  return h("div", { class: "signed-fold-wrap" }, trigger, dialog);
}

// openInfo shows a row's details in a view.
function openInfo(title, ...nodes) {
  $("info-dialog-title").textContent = title;
  fill($("info-dialog-body"), ...nodes);
  showDialog($("info-dialog"));
}

// serviceOf names what a credential is for: its preset, else its first host.
function serviceOf(c) {
  if (c.ssh) return "SSH";
  const p = presetsOf(c)[0];
  return p ? presetTitle(p) : (allowAndAsk(c)[0] || { host: "" }).host;
}

// providerIdName names the provider id of a credential's key hint (C472).
function providerIdName(c) {
  const schemes = c.inject.map((i) => i.scheme);
  const hosts = c.inject.map((i) => i.host);
  if (schemes.includes("sigv4")) return "AWS access key";
  if (schemes.includes("google_oauth")) return "Service account";
  if (schemes.includes("azure_oauth")) return "Service principal";
  if (schemes.includes("mcp_oauth")) return "OAuth 2.1";
  if (hosts.includes("api.github.com")) return "GitHub login";
  if (hosts.includes("api.cloudflare.com")) return "Cloudflare token id";
  return "Provider id";
}

// keyHintFacts are the details rows of a credential's key hint, which finds
// the key on its provider's page (C472).
const keyHintFacts = (c) => [
  c.hint && c.hint.last4 ? ["Key ends", mono(`…${c.hint.last4}`)] : null,
  c.hint && c.hint.provider_id ? [providerIdName(c), mono(c.hint.provider_id)] : null,
  ...(c.google_grant ? [["Google account", mono(c.google_grant.account)], ["Google access", googleAccess(c.google_grant.scopes)]] : []),
];

// Form dialogs close on their Close and Cancel buttons and on Escape, never
// while a flow runs. Closing resets the form, so a pasted secret does not wait
// in a hidden field; the draft of the other fields stays for the next open.
function initFormDialogs() {
  for (const dialog of document.querySelectorAll("dialog.form-dialog")) {
    dialog.addEventListener("click", (ev) => {
      const closer = ev.target instanceof Element ? ev.target.closest("[data-close]") : null;
      if (!closer || busy) return;
      if (closer.matches("a[href^='#']")) {
        ev.preventDefault();
        hashAfterPop = closer.getAttribute("href");
      }
      dialog.close();
    });
    dialog.addEventListener("cancel", (ev) => {
      if (busy) ev.preventDefault();
    });
    // A Save over a required field left empty says so beside Save and
    // focuses the field, in place of the browser's bubble, which some
    // browsers do not show in a dialog (C473).
    dialog.addEventListener("invalid", (ev) => {
      ev.preventDefault();
      const field = ev.target;
      if (!field.form || field !== [...field.form.elements].find((el) => el.willValidate && !el.validity.valid)) return;
      const name = (field.labels[0]?.textContent || field.name).trim().toLowerCase();
      const msg = field.validity.valueMissing ? `fill in the ${name} first` : `the ${name}: ${field.validationMessage}`;
      const errEl = field.closest(".field")?.querySelector(".field-error");
      field.setAttribute("aria-invalid", "true");
      if (errEl) errEl.textContent = sentence(msg);
      field.scrollIntoView({ block: "center", behavior: "smooth" });
      showError(new PageError("field_invalid", msg));
      field.focus({ preventScroll: true });
    }, true);
    dialog.addEventListener("close", () => {
      for (const form of dialog.querySelectorAll("form")) {
        if (form.id === "extend-form") continue;
        form.reset();
      }
      for (const box of dialog.querySelectorAll(".dialog-error")) box.hidden = true;
      // The draft, if any, stays; the view offers to resume it.
      renderDrafts();
    });
  }
}

// initImport wires the .env import: review, then store. A picked or dropped
// file is read here and the file input cleared at once; closing the dialog
// drops the text, the file's bytes and the review.
function initImport() {
  $("import-form").addEventListener("submit", run(() => (imp.phase === "paste" ? reviewImport() : storeImport())));
  $("import-back").addEventListener("click", () => {
    showCredentialStep("choose");
    focusChooser();
  });
  const input = $("import-file");
  input.addEventListener("change", () => {
    const file = input.files[0];
    input.value = "";
    run(() => readImportFile(file))();
  });
  const zone = $("import-paste");
  const hasFiles = (ev) => Boolean(ev.dataTransfer) && [...ev.dataTransfer.types].includes("Files");
  zone.addEventListener("dragover", (ev) => {
    if (!hasFiles(ev)) return;
    ev.preventDefault();
    zone.classList.add("dropping");
  });
  zone.addEventListener("dragleave", () => zone.classList.remove("dropping"));
  zone.addEventListener("drop", (ev) => {
    zone.classList.remove("dropping");
    if (!hasFiles(ev) || !ev.dataTransfer.files.length) return;
    ev.preventDefault();
    const file = ev.dataTransfer.files[0];
    run(() => readImportFile(file))();
  });
  $("credential-dialog").addEventListener("close", resetImport);
}

// ---- R21 known-device enrollment, scoped review, recovery, and device list ----

let r21Enroll = null;
let r21Review = null;
let r21DenyEpoch = 0;

function clearEnrollTimer(flow) {
  if (flow && flow.expiryTimer) {
    clearTimeout(flow.expiryTimer);
    flow.expiryTimer = null;
  }
}

function closeR21Views() {
  clearEnrollTimer(r21Enroll);
  r21Enroll = null;
  r21Review = null;
  r21DenyEpoch += 1;
}

async function vaultDeviceFetch(method, path, body, { deviceProof = null, emptyBody = false, typeCSnap = null } = {}) {
  const headers = {};
  let rawBody = "";
  if (!emptyBody && body !== undefined) {
    headers["Content-Type"] = "application/json";
    rawBody = JSON.stringify(body);
  }
  let typeCAuth = null;
  if (deviceProof) {
    headers["X-Scro-Device-Proof"] = deviceProof;
  } else if (isProtectedVaultPath(method, path)) {
    typeCAuth = await attachVaultReadProof(headers, method, path, rawBody, typeCSnap);
    if (typeCAuth && !isSameTypeCAuthority(typeCAuth.snap, typeCAuth.deviceId)) {
      throw new PageError("session_authority_changed", "vault session binding changed before dispatching protected request");
    }
  }
  const init = {
    method,
    cache: "no-store",
    credentials: "same-origin",
    headers,
    signal: AbortSignal.timeout(API_WAIT),
  };
  if (!emptyBody && body !== undefined) init.body = rawBody;
  const res = await fetch(path, init);
  const text = await res.text();
  if (typeCAuth && !isSameTypeCAuthority(typeCAuth.snap, typeCAuth.deviceId)) {
    const err = new PageError("session_authority_changed", "vault session authority changed while awaiting protected response; reply discarded");
    err.afterResponse = true;
    throw err;
  }
  let data = null;
  try {
    data = JSON.parse(text);
  } catch {
    data = null;
  }
  return { status: res.status, ok: res.ok, data };
}

function browserDisplayLabel() {
  const ua = typeof navigator !== "undefined" ? navigator.userAgent : "";
  const browser = /Firefox\//.test(ua) ? "Firefox" : /Edg\//.test(ua) ? "Edge" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "Browser";
  const os = /iPhone|iPad/.test(ua) ? "iPhone" : /Mac OS X/.test(ua) ? "Mac" : /Windows/.test(ua) ? "Windows" : /Linux/.test(ua) ? "Linux" : "device";
  return `${browser} on ${os}`;
}

function formatSixDigitCode(code) {
  const digits = String(code || "").replace(/\D/g, "").slice(0, 6);
  return digits.length === 6 ? `${digits.slice(0, 3)} ${digits.slice(3)}` : digits;
}

const WebHref = globalThis.URL;

function validateUiOriginHref(targetHref, expectedUiOrigin) {
  if (!targetHref || !expectedUiOrigin) return null;
  try {
    const parsed = new WebHref(targetHref);
    const expected = new WebHref(expectedUiOrigin);
    if ((parsed.protocol !== "https:" && parsed.protocol !== "http:") || parsed.username || parsed.password) {
      return null;
    }
    return parsed.origin === expected.origin ? parsed.href : null;
  } catch {
    return null;
  }
}

async function startVaultRootedUiKeyBind() {
  const ctx = r21Ctx();
  if (!ctx || !ctx.enforced || !ctx.vaultBindingId) {
    throw new PageError("read_tap_needed", "sign in to the vault before binding this browser");
  }
  const out = await vaultDeviceFetch("POST", "/v1/devices/ui-key-bind/begin", undefined, { emptyBody: true });
  if (!out.ok || !out.data) {
    throw new PageError(out.data?.error || `http_${out.status}`, out.data?.message || "could not start browser sign-in key binding");
  }
  const safeHref = validateUiOriginHref(out.data.bind_url, ctx.uiOrigin);
  if (!safeHref) {
    throw new PageError("bad_origin", "vault returned a bind link outside the configured UI origin");
  }
  location.assign(safeHref);
}

function scheduleMatchExpiryTimer(flow) {
  clearEnrollTimer(flow);
  if (!flow || (flow.state !== "waiting" && flow.state !== "recoveryEligible")) return;
  const expiresAt = flow.data.matchExpiresAt;
  if (!expiresAt) return;
  if (flow.state === "recoveryEligible" && !flow.data.matchNumber) return;
  const targetMs = Date.parse(expiresAt);
  if (!Number.isFinite(targetMs)) return;
  const delayMs = targetMs - Date.now();
  const expireNow = () => {
    if (r21Enroll !== flow) return;
    flow.expiryTimer = null;
    if (flow.state === "waiting") {
      flow.sync.recordMutation();
      setEnrollState("numberExpired", { matchNumber: null, matchExpiresAt: null });
    } else if (flow.state === "recoveryEligible") {
      // Clear the expired comparison code in place while keeping recovery available.
      flow.sync.recordMutation();
      flow.data.matchNumber = null;
      flow.data.matchExpiresAt = null;
      renderDeviceEnroll(false);
    }
  };
  if (delayMs <= 0) {
    expireNow();
    return;
  }
  flow.expiryTimer = setTimeout(expireNow, Math.min(delayMs, 2147483647));
}

function setEnrollState(eventName, patch = {}) {
  if (!r21Enroll) return;
  const prevState = r21Enroll.state;
  const next = deviceEnrollFlow.step(prevState, eventName);
  r21Enroll.state = next;
  r21Enroll.event = eventName;
  Object.assign(r21Enroll.data, patch);
  const root = $("device-enroll");
  root.dataset.event = eventName;
  root.dataset.state = next;
  if (next === "waiting" && r21Enroll.data.matchExpiresAt) {
    const targetMs = Date.parse(r21Enroll.data.matchExpiresAt);
    if (Number.isFinite(targetMs) && targetMs <= Date.now()) {
      clearEnrollTimer(r21Enroll);
      r21Enroll.sync.recordMutation();
      const expiredNext = deviceEnrollFlow.step(next, "numberExpired");
      r21Enroll.state = expiredNext;
      r21Enroll.event = "numberExpired";
      r21Enroll.data.matchNumber = null;
      r21Enroll.data.matchExpiresAt = null;
      root.dataset.event = "numberExpired";
      root.dataset.state = expiredNext;
      renderDeviceEnroll(prevState !== expiredNext);
      return;
    }
  }
  if (next === "recoveryEligible" && r21Enroll.data.matchExpiresAt) {
    const targetMs = Date.parse(r21Enroll.data.matchExpiresAt);
    if (Number.isFinite(targetMs) && targetMs <= Date.now()) {
      r21Enroll.data.matchNumber = null;
      r21Enroll.data.matchExpiresAt = null;
    }
  }
  scheduleMatchExpiryTimer(r21Enroll);
  renderDeviceEnroll(prevState !== next);
}

function openDeviceEnroll({ signinNonce = null } = {}) {
  clearEnrollTimer(r21Enroll);
  r21Review = null;
  r21Enroll = {
    state: deviceEnrollFlow.initial,
    event: null,
    sync: dk.createEnrollSyncController(),
    expiryTimer: null,
    data: {
      signinNonce,
      attemptId: null,
      matchNumber: null,
      matchExpiresAt: null,
      recoveryEligibleAt: null,
      expiresAt: null,
      matchClosed: false,
      recoveryAvailable: false,
      error: null,
    },
  };
  const root = $("device-enroll");
  delete root.dataset.event;
  root.dataset.state = r21Enroll.state;
  showView();
  renderDeviceEnroll(true);
  checkSelfDeviceStatus().catch((err) => {
    if (!r21Enroll) return;
    setEnrollState("refused", { error: err instanceof Error ? err.message : String(err) });
  });
}

async function checkSelfDeviceStatus() {
  const flow = r21Enroll;
  const ctx = r21Ctx();
  if (!flow || !ctx) return;
  const key = await dk.ensureDeviceKey();
  const body = await dk.signDeviceSelfStatusBody(key, {
    origin: location.origin,
    peerOrigin: ctx.uiOrigin,
    vaultId: ctx.vaultId,
  });
  const res = await vaultDeviceFetch("POST", "/v1/devices/self", body);
  if (r21Enroll !== flow) return;
  if (!res.ok || !res.data) {
    setEnrollState("refused", { error: res.data?.message || res.data?.error || `status ${res.status}` });
    return;
  }
  const d = res.data;
  if (d.status === "known") {
    if (d.ui_key_bound === false && ctx.vaultBindingId) {
      await startVaultRootedUiKeyBind();
      return;
    }
    setEnrollState("known");
    return;
  }
  if (d.status === "blocked") {
    setEnrollState("blocked");
    return;
  }
  if (d.status === "pending" && d.attempt_id) {
    flow.data.attemptId = d.attempt_id;
    await pollOwnAttemptStatus(flow);
    return;
  }
  setEnrollState("needStart");
}

async function pollOwnAttemptStatus(flow) {
  const ctx = r21Ctx();
  const key = await dk.loadDeviceKey();
  if (!ctx || !key || !flow || !flow.data.attemptId) return;
  const token = flow.sync.beginPoll();
  const scopeDigestB32 = await dk.attemptOpScopeDigest("device.attempt.read", ctx.vaultId, flow.data.attemptId);
  const rawBody = "{}";
  const proof = await dk.signCeremonyHeader(key, {
    purpose: "device.attempt.read",
    origin: location.origin,
    peerOrigin: ctx.uiOrigin,
    vaultId: ctx.vaultId,
    scopeDigestB32,
    rawBody,
  });
  const res = await vaultDeviceFetch("POST", `/v1/devices/attempts/${flow.data.attemptId}/status`, {}, { deviceProof: proof.header });
  if (r21Enroll !== flow || !flow.sync.acceptPoll(token) || !res.ok || !res.data) return;
  const a = res.data;
  const nextMatchExpiresAt = a.match_expires_at || flow.data.matchExpiresAt;
  const eventName = dk.resolveEnrollStatusEvent(a, { knownMatchExpiresAt: nextMatchExpiresAt });
  const patch = {
    matchExpiresAt: nextMatchExpiresAt,
    recoveryEligibleAt: a.recovery_eligible_at || flow.data.recoveryEligibleAt,
    expiresAt: a.expires_at || flow.data.expiresAt,
    matchClosed: Boolean(a.match_closed),
    recoveryAvailable: Boolean(a.recovery_available),
  };
  if (typeof a.has_security_destination === "boolean") {
    patch.hasSecurityDestination = a.has_security_destination;
  }
  if (eventName === "numberExpired" || eventName === "matchExhausted" || eventName === "cancel" || eventName === "blocked" || eventName === "expired") {
    patch.matchNumber = null;
  }
  setEnrollState(eventName, patch);
}

async function startDeviceEnrollAction() {
  const flow = r21Enroll;
  const ctx = r21Ctx();
  if (!flow || !ctx) return;
  const key = await dk.ensureDeviceKey();
  const action = {
    kind: "device.enroll.start",
    vault_id: ctx.vaultId,
    device_id: key.deviceId,
    device_key_alg: dk.BROWSER_KEY_ALG,
    device_public_key: key.publicKeyB97,
    device_kind: "browser",
    label: browserDisplayLabel(),
  };
  if (flow.data.signinNonce) {
    action.signin_nonce_hash = v.b64u(await v.sha256(new TextEncoder().encode(flow.data.signinNonce)));
  }
  flow.sync.recordMutation();
  setEnrollState("tap", { error: null });
  try {
    const ch = await challengeFor(action);
    const cred = await getAssertion(ch.challenge, passkeyIds());
    const payload = { action, nonce: ch.nonce, assertion: assertionJSON(cred) };
    await attachActionDeviceProof(action, ch.nonce, payload);
    const out = await api("POST", "/v1/actions", payload);
    if (r21Enroll !== flow) return;
    flow.sync.recordMutation();
    const patch = {
      attemptId: out.attempt_id,
      matchNumber: out.match_number || null,
      matchExpiresAt: out.match_expires_at || null,
      recoveryEligibleAt: out.recovery_eligible_at || null,
      expiresAt: out.expires_at || null,
      matchClosed: Boolean(out.match_closed),
      recoveryAvailable: Boolean(out.recovery_available),
      hasSecurityDestination: typeof out.has_security_destination === "boolean" ? out.has_security_destination : undefined,
    };
    const nextEvent = dk.resolveEnrollStatusEvent(out, { knownMatchExpiresAt: patch.matchExpiresAt });
    setEnrollState(nextEvent, patch);
  } catch (err) {
    if (r21Enroll !== flow) return;
    if (err && (err.name === "NotAllowedError" || err.name === "AbortError")) {
      setEnrollState("cancelled", { error: "The passkey prompt was cancelled." });
      return;
    }
    setEnrollState("refused", { error: err instanceof Error ? err.message : String(err) });
  }
}

async function refreshEnrollNumber() {
  const flow = r21Enroll;
  const ctx = r21Ctx();
  const key = await dk.loadDeviceKey();
  if (!flow || !ctx || !key || !flow.data.attemptId) return;
  const action = {
    kind: "device.attempt.refresh_number",
    vault_id: ctx.vaultId,
    attempt_id: flow.data.attemptId,
    device_id: key.deviceId,
  };
  const ch = await challengeFor(action);
  const cred = await getAssertion(ch.challenge, passkeyIds());
  const payload = { action, nonce: ch.nonce, assertion: assertionJSON(cred) };
  await attachActionDeviceProof(action, ch.nonce, payload);
  try {
    const out = await api("POST", "/v1/actions", payload);
    if (r21Enroll !== flow) return;
    flow.sync.recordMutation();
    setEnrollState("refresh", {
      matchNumber: out.match_number || null,
      matchExpiresAt: out.match_expires_at || null,
    });
  } catch (err) {
    if (r21Enroll !== flow) return;
    if (err instanceof PageError && err.code === "match_attempts_exhausted") {
      flow.sync.recordMutation();
      setEnrollState("matchExhausted", { matchNumber: null, matchClosed: true });
      return;
    }
    throw err;
  }
}

async function cancelOwnEnrollAttempt() {
  const flow = r21Enroll;
  const ctx = r21Ctx();
  const key = await dk.loadDeviceKey();
  if (!flow || !ctx || !key || !flow.data.attemptId) return;
  const body = { operation_id: dk.freshNonce16() };
  const rawBody = JSON.stringify(body);
  const scopeDigestB32 = await dk.attemptOpScopeDigest("device.attempt.cancel", ctx.vaultId, flow.data.attemptId);
  const proof = await dk.signCeremonyHeader(key, {
    purpose: "device.attempt.cancel",
    origin: location.origin,
    peerOrigin: ctx.uiOrigin,
    vaultId: ctx.vaultId,
    scopeDigestB32,
    rawBody,
  });
  const res = await vaultDeviceFetch("POST", `/v1/devices/attempts/${flow.data.attemptId}/cancel`, body, { deviceProof: proof.header });
  if (r21Enroll !== flow) return;
  if (!res.ok) throw new PageError(res.data?.error || `http_${res.status}`, res.data?.message || "could not cancel attempt");
  flow.sync.recordMutation();
  setEnrollState("cancel", { matchNumber: null });
}

async function claimConfirmedAttempt() {
  const flow = r21Enroll;
  const ctx = r21Ctx();
  const key = await dk.loadDeviceKey();
  if (!flow || !ctx || !key || !flow.data.attemptId) return;
  if (!flow.data.claimOperationId) {
    flow.data.claimOperationId = dk.freshNonce16();
  }
  const operationId = flow.data.claimOperationId;
  const body = { attempt_id: flow.data.attemptId, device_id: key.deviceId, operation_id: operationId };
  const rawBody = JSON.stringify(body);
  const scopeDigestB32 = await dk.attemptClaimScopeDigest(ctx.vaultId, flow.data.attemptId, operationId);
  const proof = await dk.signCeremonyHeader(key, {
    purpose: "device.attempt.claim",
    origin: location.origin,
    peerOrigin: ctx.uiOrigin,
    vaultId: ctx.vaultId,
    scopeDigestB32,
    rawBody,
  });
  const res = await vaultDeviceFetch("POST", `/v1/devices/attempts/${flow.data.attemptId}/claim`, body, { deviceProof: proof.header });
  if (r21Enroll !== flow) return;
  flow.sync.recordMutation();
  if (!res.ok) {
    const code = res.data?.error || `http_${res.status}`;
    if (code === "attempt_blocked") {
      flow.data.claimOperationId = null;
      setEnrollState("blocked");
      return;
    }
    if (code === "attempt_expired") {
      flow.data.claimOperationId = null;
      setEnrollState("expired");
      return;
    }
    if (code === "confirmer_revoked" || code === "attempt_cancelled") {
      flow.data.claimOperationId = null;
      setEnrollState("refused", { error: res.data?.message || "This confirmation is no longer valid. Start a new sign-in." });
      return;
    }
    throw new PageError(code, res.data?.message || "could not claim confirmation");
  }
  flow.data.claimOperationId = null;
  await readVaultStatus().catch(() => undefined);
  if (res.data?.ui_key_bound === false && r21Ctx()?.vaultBindingId) {
    await startVaultRootedUiKeyBind();
    return;
  }
  if (res.data?.code && status?.ui_origin) {
    const ceremony = res.data.ceremony_id ? `&ceremony=${res.data.ceremony_id}` : "";
    const ret = validateUiOriginHref(`${status.ui_origin}/signin#code=${res.data.code}${ceremony}`, status.ui_origin);
    if (ret) {
      location.replace(ret);
      return;
    }
  }
  setEnrollState("claim");
}

async function recoverWithC268Passkey() {
  const flow = r21Enroll;
  const ctx = r21Ctx();
  const key = await dk.loadDeviceKey();
  if (!flow || !ctx || !key || !flow.data.attemptId) return;
  const action = {
    kind: "device.enroll.recover",
    vault_id: ctx.vaultId,
    attempt_id: flow.data.attemptId,
    device_id: key.deviceId,
    device_public_key: key.publicKeyB97,
  };
  flow.sync.recordMutation();
  setEnrollState("tapRecovery", { error: null });
  let vaultKey = null;
  try {
    const ch = await challengeFor(action);
    const locked = status?.vault !== "unlocked";
    let cred;
    if (locked) {
      const wks = await wrappedVaultKeys();
      cred = await getAssertion(ch.challenge, wks.map((w) => w.credential_id), prfInputs(wks));
      vaultKey = await unwrapWith(cred, wks);
    } else {
      const unlocks = unlocksIds();
      cred = await getAssertion(ch.challenge, unlocks.length > 0 ? unlocks : passkeyIds());
    }
    const payload = { action, nonce: ch.nonce, assertion: assertionJSON(cred) };
    if (vaultKey) payload.vault_key = v.b64u(vaultKey);
    await attachActionDeviceProof(action, ch.nonce, payload);
    const out = await api("POST", "/v1/actions", payload);
    if (r21Enroll !== flow) return;
    flow.sync.recordMutation();
    await readVaultStatus().catch(() => undefined);
    if (out?.ui_key_bound === false && r21Ctx()?.vaultBindingId) {
      await startVaultRootedUiKeyBind();
      return;
    }
    if (out?.code && status?.ui_origin) {
      const ceremony = out.ceremony_id ? `&ceremony=${out.ceremony_id}` : "";
      const ret = validateUiOriginHref(`${status.ui_origin}/signin#code=${out.code}${ceremony}`, status.ui_origin);
      if (ret) {
        location.replace(ret);
        return;
      }
    }
    setEnrollState("finished");
  } catch (err) {
    if (r21Enroll !== flow) return;
    if (err && (err.name === "NotAllowedError" || err.name === "AbortError")) {
      setEnrollState("cancelled", { error: "The passkey prompt was cancelled." });
      return;
    }
    setEnrollState("refused", { error: err instanceof Error ? err.message : String(err) });
  } finally {
    if (vaultKey) vaultKey.fill(0);
  }
}

function renderDeviceEnroll(stateChanged = false) {
  if (!r21Enroll) return;
  const { state, data } = r21Enroll;
  const title = $("device-enroll-title");
  const main = $("device-enroll-main");
  if (state === "checking") {
    title.textContent = "Checking this browser…";
    fill(main, pageWait("Checking whether this browser is already recognized."));
    return;
  }
  if (state === "start" || state === "prompting") {
    title.textContent = "Confirm this browser";
    fill(main,
      h("div", { class: "card" },
        h("p", null, "Sign in with a passkey on this browser to show a six-digit number for a known device to confirm."),
        data.error ? h("p", { class: "banner danger", role: "alert" }, data.error) : null,
        h("button", { type: "button", id: "device-enroll-start", disabled: state === "prompting", onclick: run(startDeviceEnrollAction) },
          state === "prompting" ? "Follow your device's passkey prompt…" : "Start browser confirmation"),
      ));
    if (stateChanged && state === "start") showFromTop(title);
    return;
  }
  if (state === "waiting") {
    title.textContent = "Confirm on another device";
    fill(main,
      h("div", { class: "card" },
        data.matchNumber ? h("div", { class: "match-code-box" },
          h("span", { class: "meta" }, "Comparison number"),
          h("p", { class: "match-code", translate: "no", id: "device-enroll-code" }, formatSixDigitCode(data.matchNumber)),
          data.matchExpiresAt ? h("p", { class: "meta" }, `Expires ${fmtTime(data.matchExpiresAt)}`) : null) : null,
        data.recoveryEligibleAt ? h("p", { class: "meta" }, `Recovery eligible ${fmtTime(data.recoveryEligibleAt)}`) : null,
        data.hasSecurityDestination === false ? h("div", { class: "banner warn", role: "status", id: "device-enroll-no-notice-warning" },
          h("p", null, "No security notice destination is configured. Open your vault on a known device to confirm this sign-in.")) : null,
        data.signinNonce ? h("p", { class: "hint" }, "You’ll return to this request after signing in.") : null,
        h("div", { class: "row" },
          h("button", { type: "button", id: "device-enroll-refresh", class: "secondary", onclick: run(refreshEnrollNumber) }, "Show a new number"),
          h("button", { type: "button", id: "device-enroll-check", class: "secondary", onclick: run(() => pollOwnAttemptStatus(r21Enroll)) }, "Check status"),
          h("button", { type: "button", id: "device-enroll-cancel", class: "secondary danger-outline", onclick: run(cancelOwnEnrollAttempt) }, "Cancel sign-in"),
        )));
    if (stateChanged) showFromTop(title);
    return;
  }
  if (state === "numberExpired") {
    title.textContent = "Comparison number expired";
    fill(main,
      h("div", { class: "card" },
        h("div", { class: "banner warn", role: "status" },
          h("p", null, "This six-digit number expired. Show a new number to confirm from a known device.")),
        data.recoveryEligibleAt ? h("p", { class: "meta" }, `Recovery eligible ${fmtTime(data.recoveryEligibleAt)}`) : null,
        data.hasSecurityDestination === false ? h("div", { class: "banner warn", role: "status", id: "device-enroll-no-notice-warning" },
          h("p", null, "No security notice destination is configured. Open your vault on a known device to confirm this sign-in.")) : null,
        data.signinNonce ? h("p", { class: "hint" }, "You’ll return to this request after signing in.") : null,
        h("div", { class: "row" },
          h("button", { type: "button", id: "device-enroll-refresh", onclick: run(refreshEnrollNumber) }, "Show a new number"),
          h("button", { type: "button", id: "device-enroll-check", class: "secondary", onclick: run(() => pollOwnAttemptStatus(r21Enroll)) }, "Check status"),
          h("button", { type: "button", id: "device-enroll-cancel", class: "secondary danger-outline", onclick: run(cancelOwnEnrollAttempt) }, "Cancel sign-in"),
        )));
    if (stateChanged) showFromTop(title);
    return;
  }
  if (state === "matchExhausted") {
    title.textContent = "Number matching ended";
    fill(main,
      h("div", { class: "card" },
        h("div", { class: "banner warn", role: "alert" },
          h("p", null, h("strong", null, "This attempt can no longer be confirmed by number.")),
          data.recoveryAvailable && data.recoveryEligibleAt ? h("p", null, `Recovery passkey eligible ${fmtTime(data.recoveryEligibleAt)}.`) : h("p", null, "Start a new sign-in from a known device.")),
        h("div", { class: "row" },
          h("button", { type: "button", id: "device-enroll-check", class: "secondary", onclick: run(() => pollOwnAttemptStatus(r21Enroll)) }, "Check status"),
          h("button", { type: "button", id: "device-enroll-cancel", class: "secondary danger-outline", onclick: run(cancelOwnEnrollAttempt) }, "Cancel sign-in"))));
    if (stateChanged) showFromTop(title);
    return;
  }
  if (state === "recoveryEligible" || state === "recovering") {
    title.textContent = "Use recovery passkey";
    fill(main,
      h("div", { class: "card" },
        status?.vault !== "unlocked" ? h("div", { class: "banner warn", role: "status", id: "device-recover-locked-warning" }, h("p", null, "The vault stays locked during recovery. No unlock window opens.")) : null,
        data.hasSecurityDestination === false ? h("div", { class: "banner warn", role: "status", id: "device-enroll-no-notice-warning" },
          h("p", null, "No security notice destination is configured. Open your vault on a known device to confirm this sign-in.")) : null,
        !data.matchClosed && data.matchNumber ? h("div", { class: "match-code-box" },
          h("span", { class: "meta" }, "Comparison number"),
          h("p", { class: "match-code", translate: "no", id: "device-enroll-code" }, formatSixDigitCode(data.matchNumber)),
          data.matchExpiresAt ? h("p", { class: "meta" }, `Expires ${fmtTime(data.matchExpiresAt)}`) : null) : null,
        data.error ? h("p", { class: "banner danger", role: "alert" }, data.error) : null,
        h("div", { class: "row" },
          h("button", { type: "button", id: "device-recover-tap", disabled: state === "recovering", onclick: run(recoverWithC268Passkey) },
            state === "recovering" ? "Follow your device's passkey prompt…" : "Use recovery passkey"),
          !data.matchClosed ? h("button", { type: "button", id: "device-enroll-refresh", class: "secondary", disabled: state === "recovering", onclick: run(refreshEnrollNumber) }, "Show a new number") : null,
          h("button", { type: "button", id: "device-enroll-cancel", class: "secondary danger-outline", disabled: state === "recovering", onclick: run(cancelOwnEnrollAttempt) }, "Cancel sign-in"))));
    if (stateChanged && state === "recoveryEligible") showFromTop(title);
    return;
  }
  if (state === "confirmedClaim") {
    title.textContent = "Confirmed on another device";
    fill(main,
      h("div", { class: "card" },
        h("div", { class: "banner ok", role: "status" }, h("p", null, "Finish sign-in to claim this confirmation once.")),
        h("button", { type: "button", id: "device-claim-submit", onclick: run(claimConfirmedAttempt) }, "Finish sign-in")));
    if (stateChanged) showFromTop(title);
    return;
  }
  if (state === "done") {
    title.textContent = "Browser recognized";
    const backHref = status?.ui_origin
      ? (data.signinNonce ? `${status.ui_origin.replace(/\/+$/, "")}/login` : status.ui_origin)
      : null;
    fill(main,
      h("div", { class: "card" },
        h("div", { class: "banner ok", role: "status" }, h("p", null, data.signinNonce ? "This browser is now recognized. Continue to finish signing in." : "This browser is now a known device.")),
        backHref ? h("a", { class: "button", id: "device-enroll-back", href: backHref, rel: "noreferrer" }, data.signinNonce ? "Continue sign-in" : "Back to scro") : null));
    if (stateChanged) showFromTop(title);
    return;
  }
  title.textContent = state === "blocked" ? "Sign-in blocked" : state === "expired" ? "Sign-in expired" : state === "cancelled" ? "Sign-in cancelled" : "Could not continue";
  fill(main,
    h("div", { class: "card" },
      h("div", { class: state === "blocked" || state === "refused" ? "banner danger" : "banner warn", role: "alert" },
        h("p", null, data.error || (state === "blocked" ? "Stopped from another device. This browser cannot enroll from this attempt." : state === "expired" ? "This pending sign-in expired." : "This sign-in attempt was cancelled."))),
      state !== "blocked" ? h("button", { type: "button", onclick: run(() => openDeviceEnroll({ signinNonce: data.signinNonce })) }, "Try again") : null));
  if (stateChanged) showFromTop(title);
}

// ---- Scoped review (/ #device-review=<attempt_id>) with held-response fenced fallback ----

function setReviewState(eventName, patch = {}) {
  if (!r21Review) return;
  const next = deviceReviewFlow.step(r21Review.state, eventName);
  r21Review.state = next;
  r21Review.event = eventName;
  Object.assign(r21Review.data, patch);
  const root = $("device-review");
  root.dataset.event = eventName;
  root.dataset.state = next;
  renderDeviceReview();
}

function triggerReviewFencedFallback({ force = false } = {}) {
  if (!r21Review || !r21Review.ctrl) return;
  r21Review.publishedAuth = null;
  if (force) {
    r21Review.ctrl.enterFencedFallback();
  } else {
    // Preserve an already-verified passkey-only external_fence preview and its
    // stop_target_binding across repeat fenced status refreshes; only discard
    // signed-in fields when entering fallback from a signed-in/loading state.
    const synced = r21Review.ctrl.syncFencedStatus();
    if (!synced.enteredFallback) return;
  }
  r21Review.data.enteredNumber = "";
  r21Review.data.error = null;
  if (
    r21Review.state === "loading" ||
    r21Review.state === "reviewing" ||
    r21Review.state === "mismatch" ||
    r21Review.state === "confirming" ||
    r21Review.state === "limited" ||
    r21Review.state === "matchExhausted" ||
    r21Review.state === "confirmingStop" ||
    r21Review.state === "confirmed" ||
    (force && (r21Review.state === "fencedPreview" || r21Review.state === "stopping"))
  ) {
    setReviewState("fencedFallback");
  }
}

function openDeviceReview(frag) {
  r21Enroll = null;
  if (frag.invalid) {
    r21Review = {
      state: "refused",
      event: "refused",
      ctrl: null,
      data: { attemptId: null, error: "This review link is invalid. Open the link from your security notice again." },
    };
    const root = $("device-review");
    root.dataset.state = "refused";
    showView();
    renderDeviceReview();
    return;
  }
  const ctrl = dk.createScopedReviewController(frag.attemptId);
  const flow = {
    state: deviceReviewFlow.initial,
    event: null,
    ctrl,
    publishedAuth: null,
    pendingAuth: null,
    data: {
      attemptId: frag.attemptId,
      enteredNumber: "",
      error: null,
      stopReturnState: "reviewing",
    },
  };
  r21Review = flow;
  const root = $("device-review");
  delete root.dataset.event;
  root.dataset.state = flow.state;
  showView();
  renderDeviceReview();
  loadScopedReview(flow).catch((err) => {
    if (r21Review !== flow) return;
    if (
      flow.state === "refused" ||
      flow.state === "fencedPrompt" ||
      flow.state === "fencedReading" ||
      flow.state === "fencedPreview" ||
      flow.state === "stopping" ||
      flow.state === "stopped"
    ) {
      return;
    }
    setReviewState("refused", { error: err instanceof Error ? err.message : String(err), errorCode: err?.code });
  });
}

async function loadScopedReview(flow) {
  try {
    await readVaultStatus(() => r21Review === flow);
  } catch (err) {
    if (
      err instanceof dk.EnforcedDowngradeError ||
      err instanceof RangeError ||
      err instanceof TypeError ||
      (err instanceof PageError &&
        (err.code === "bad_status" ||
          err.code === "status_authority_rejected" ||
          err.code === "fence_admission_blocked" ||
          err.code === "shared_authority_persistence_failed"))
    ) {
      throw err;
    }
  }
  if (r21Review !== flow) return;
  const ctx = r21Ctx();
  if (ctx?.sessionBindingError) {
    throw ctx.sessionBindingError;
  }
  if (!ctx || ctx.fenced || !ctx.vaultBindingId) {
    triggerReviewFencedFallback();
    return;
  }
  const typeCSnap = captureTypeCAuthority();
  const requestToken = flow.ctrl.beginSignedInReview();
  if (requestToken === null) return;
  flow.pendingAuth = typeCSnap;
  const startedAttemptId = flow.data.attemptId;
  let res;
  try {
    try {
      res = await vaultDeviceFetch("POST", `/v1/devices/attempts/${startedAttemptId}/review`, undefined, {
        emptyBody: true,
        typeCSnap,
      });
    } catch (err) {
      if (r21Review !== flow || flow.data.attemptId !== startedAttemptId) return;
      const ctrlMode = flow.ctrl?.snapshot().mode;
      if (flow.state !== "loading" || ctrlMode === "fenced_fallback" || ctrlMode === "external_fence") {
        // An established defensive, retired, or terminal review flow already owns presentation:
        // discard this superseded signed-in reply without resetting the controller or UI state.
        return;
      }
      if (err instanceof PageError && err.code === "session_authority_changed" && err.afterResponse) {
        const curOrigin = r21EnforcementGuard.originRestrictionState();
        if (
          !r21IdentityLost &&
          !r21RejectedAuthorityError &&
          !curOrigin.restricted &&
          curOrigin.revision === typeCSnap.originRestrictionRev &&
          curOrigin.revision === r21ObservedOriginRev &&
          r21Ctx()?.fenced
        ) {
          flow.publishedAuth = null;
          triggerReviewFencedFallback();
        } else if (flow.pendingAuth === typeCSnap && isSameAuthorityBindingWithdrawal(typeCSnap)) {
          flow.publishedAuth = null;
          flow.ctrl.enterFencedFallback();
          triggerReviewFencedFallback({ force: true });
        } else {
          flow.publishedAuth = null;
          flow.ctrl.enterFencedFallback();
          setReviewState("sessionChanged", {
            error: "Your vault session changed while loading this review. Open the review again to continue.",
          });
        }
        return;
      }
      throw err;
    }
    if (r21Review !== flow || flow.data.attemptId !== startedAttemptId) return;
    const ctrlMode = flow.ctrl?.snapshot().mode;
    if (flow.state !== "loading" || ctrlMode === "fenced_fallback" || ctrlMode === "external_fence") {
      return;
    }
    const curOrigin = r21EnforcementGuard.originRestrictionState();
    if (
      !r21IdentityLost &&
      !r21RejectedAuthorityError &&
      !curOrigin.restricted &&
      curOrigin.revision === typeCSnap.originRestrictionRev &&
      curOrigin.revision === r21ObservedOriginRev &&
      r21Ctx()?.fenced
    ) {
      flow.publishedAuth = null;
      triggerReviewFencedFallback();
      return;
    }
    if (typeCSnap && !isSameTypeCAuthority(typeCSnap)) {
      flow.publishedAuth = null;
      flow.ctrl.enterFencedFallback();
      if (flow.pendingAuth === typeCSnap && isSameAuthorityBindingWithdrawal(typeCSnap)) {
        triggerReviewFencedFallback({ force: true });
      } else {
        setReviewState("sessionChanged", {
          error: "Your vault session changed while loading this review. Open the review again to continue.",
        });
      }
      return;
    }
    if (res.status === 503 || (res.status === 409 && res.data?.error === "fence_mismatch")) {
      triggerReviewFencedFallback();
      return;
    }
    if (res.status === 401 || res.status === 403 || res.status === 409) {
      triggerReviewFencedFallback();
      return;
    }
    if (!res.ok || !res.data) {
      setReviewState("refused", { error: res.data?.message || res.data?.error || `status ${res.status}`, errorCode: res.data?.error });
      return;
    }
    const applied = flow.ctrl.applySignedInReview(requestToken, res.data);
    if (!applied.applied) {
      // Older held signed-in response arrived after fenced fallback: ignore completely.
      return;
    }
    const rev = applied.state.review;
    if (rev.status === "blocked" || rev.status === "expired" || rev.status === "cancelled" || rev.status === "enrolled") {
      flow.publishedAuth = null;
      setReviewState("alreadyEnded");
    } else if (rev.match_closed) {
      flow.publishedAuth = typeCSnap;
      setReviewState("exhausted");
    } else if (rev.can_confirm) {
      flow.publishedAuth = typeCSnap;
      setReviewState("confirmer");
    } else {
      flow.publishedAuth = typeCSnap;
      setReviewState("limited");
    }
  } finally {
    if (flow.pendingAuth === typeCSnap) flow.pendingAuth = null;
  }
}

async function runPasskeyOnlyReviewRead() {
  const flow = r21Review;
  if (!flow || !flow.ctrl) return;
  const defScope = captureDefensiveScope();
  if (!defScope) {
    retireActiveDefensiveReview("Vault fence authority changed. Read the request again under the current state.");
    return;
  }
  const startedVaultId = defScope.vaultId;
  const startedAttemptId = flow.data.attemptId;
  const reqToken = flow.ctrl.beginPasskeyReview();
  flow.defensiveScope = defScope;
  const action = { kind: "device.review.read", vault_id: startedVaultId, attempt_id: startedAttemptId };
  setReviewState("tapRead", { error: null });
  const stillCurrent = () =>
    r21Review === flow &&
    flow.data.attemptId === startedAttemptId &&
    flow.defensiveScope === defScope &&
    isSameDefensiveScope(defScope) &&
    flow.ctrl.snapshot().epoch === reqToken;
  const retireIfScopeChanged = () => {
    if (stillCurrent()) return false;
    if (r21Review === flow && flow.defensiveScope === defScope && !isSameDefensiveScope(defScope)) {
      retireActiveDefensiveReview("Vault fence authority changed. Read the request again under the current state.");
    }
    return true;
  };
  try {
    // Strictly cookie-free and proof-free transport for both challenge and action (§4.3.1, §5.4).
    const ch = await challengeFor(action, { cookieFree: true });
    if (retireIfScopeChanged()) return;
    const cred = await getAssertion(ch.challenge, passkeyIds());
    if (retireIfScopeChanged()) return;
    const out = await api("POST", "/v1/actions", { action, nonce: ch.nonce, assertion: assertionJSON(cred) }, { cookieFree: true });
    if (retireIfScopeChanged()) return;
    if (out.authority_source === "external_fence") {
      const applied = flow.ctrl.applyExternalFenceReview(reqToken, out);
      if (!applied.applied) return;
      setReviewState("preview");
      return;
    }
    if (r21Ctx()?.fenced) {
      // Posture fenced while an unfenced live_store read was in flight: never publish live_store.
      triggerReviewFencedFallback({ force: true });
      return;
    }
    const applied = flow.ctrl.applyLiveStorePasskeyReview(reqToken, out);
    if (!applied.applied) return;
    const rev = applied.state.review;
    if (rev.status === "blocked" || rev.status === "expired" || rev.status === "cancelled" || rev.status === "enrolled") {
      setReviewState("alreadyEnded");
    } else if (rev.match_closed) {
      setReviewState("exhausted");
    } else {
      setReviewState("limited");
    }
  } catch (err) {
    if (!stillCurrent()) return;
    if (err && (err.name === "NotAllowedError" || err.name === "AbortError")) {
      setReviewState("cancelled", { error: "The passkey prompt was cancelled." });
      return;
    }
    setReviewState("refused", { error: err instanceof Error ? err.message : String(err), errorCode: err?.code });
  }
}

async function submitKnownDeviceConfirm() {
  const flow = r21Review;
  if (!flow || !flow.ctrl) return;
  const preAuth = flow.publishedAuth;
  if (!preAuth || preAuth.kind !== "enforced" || !isSameTypeCAuthority(preAuth)) {
    if (preAuth) retireActiveSignedInReview({ withdrawn: false });
    return;
  }
  const preSnap = flow.ctrl.snapshot();
  const rev = preSnap.review;
  const preEpoch = preSnap.epoch;
  const preAttemptId = preSnap.attemptId;
  const preVaultId = preAuth.binding.vaultId;
  const num = String(flow.data.enteredNumber || "").replace(/\D/g, "");
  if (!/^[0-9]{6}$/.test(num)) {
    setReviewState("mismatch", { error: "Enter the 6-digit number shown on the new device." });
    $("device-match-number")?.focus();
    return;
  }
  const key = await dk.loadDeviceKey();
  if (!key) return;
  const sameConfirmTarget = () =>
    r21Review === flow &&
    flow.publishedAuth === preAuth &&
    isSameTypeCAuthority(preAuth, key.deviceId) &&
    flow.ctrl.snapshot().epoch === preEpoch &&
    flow.ctrl.snapshot().attemptId === preAttemptId;
  const retireIfSuperseded = () => {
    if (sameConfirmTarget()) return false;
    if (r21Review === flow && flow.publishedAuth === preAuth && !isSameTypeCAuthority(preAuth, key.deviceId)) {
      retireActiveSignedInReview({ withdrawn: false });
    }
    return true;
  };
  if (retireIfSuperseded()) return;
  const operationId = r21ConfirmTracker.operationIdFor(rev.attempt_id, rev.match_generation, num);
  const action = {
    kind: "device.enroll.confirm",
    vault_id: preVaultId,
    attempt_id: rev.attempt_id,
    operation_id: operationId,
    target_device_id: rev.target_device_id,
    target_device_public_key: rev.target_device_public_key,
    confirmer_device_id: key.deviceId,
    match_generation: String(rev.match_generation),
  };
  setReviewState("tapConfirm", { error: null });
  try {
    const ch = await challengeFor(action);
    if (retireIfSuperseded()) return;
    const cred = await getAssertion(ch.challenge, passkeyIds());
    if (retireIfSuperseded()) return;
    const payload = { action, nonce: ch.nonce, assertion: assertionJSON(cred), match_number: num };
    await attachActionDeviceProof(action, ch.nonce, payload);
    if (retireIfSuperseded()) return;
    await api("POST", "/v1/actions", payload);
    if (retireIfSuperseded()) return;
    r21ConfirmTracker.clear();
    setReviewState("confirmed");
  } catch (err) {
    if (retireIfSuperseded()) return;
    if (err && (err.name === "NotAllowedError" || err.name === "AbortError")) {
      setReviewState("cancelled", { error: "The passkey prompt was cancelled." });
      return;
    }
    if (err instanceof PageError) {
      const refusal = dk.decodeConfirmRefusal(err.status || 400, err.body);
      if (refusal.kind === "match_exhausted") {
        r21ConfirmTracker.clear();
        flow.data.recoveryAvailable = refusal.recoveryAvailable;
        flow.data.recoveryEligibleAt = refusal.recoveryEligibleAt;
        flow.data.expiresAt = refusal.expiresAt;
        setReviewState("exhausted", { enteredNumber: "" });
        return;
      }
      if (refusal.kind === "attempt_blocked" || refusal.kind === "attempt_expired" || refusal.kind === "already_ended") {
        r21ConfirmTracker.clear();
        const msg = refusal.kind === "attempt_blocked"
          ? "This sign-in attempt was stopped."
          : refusal.kind === "attempt_expired"
            ? "This sign-in attempt expired."
            : "This sign-in attempt has already ended.";
        setReviewState("alreadyEnded", { error: msg });
        return;
      }
      if (refusal.kind === "match_wrong") {
        setReviewState("mismatch", { error: "That number does not match. Check the new screen and try again." });
        $("device-match-number")?.focus();
        return;
      }
      if (err.status === 503 || err.code === "fence_mismatch") {
        triggerReviewFencedFallback();
        return;
      }
    }
    setReviewState("refused", { error: err instanceof Error ? err.message : String(err), errorCode: err?.code });
  }
}

async function submitDefensiveStop() {
  const flow = r21Review;
  if (!flow || !flow.ctrl) return;
  const prePublishedAuth = flow.publishedAuth;
  const preDefensiveScope = prePublishedAuth ? null : (flow.defensiveScope ?? captureDefensiveScope());
  if (prePublishedAuth) {
    if (!isSameTypeCAuthority(prePublishedAuth)) {
      retireActiveSignedInReview({ withdrawn: false });
      return;
    }
  } else if (!preDefensiveScope || !isSameDefensiveScope(preDefensiveScope)) {
    retireActiveDefensiveReview("Vault fence authority changed. Read the request again under the current state.");
    return;
  }
  const preSnap = flow.ctrl.snapshot();
  const rev = preSnap.review;
  const preEpoch = preSnap.epoch;
  const preAttemptId = rev.attempt_id;
  const preBinding = rev.stop_target_binding;
  const preVaultId = prePublishedAuth ? prePublishedAuth.binding.vaultId : preDefensiveScope.vaultId;
  if (!preBinding) {
    triggerReviewFencedFallback({ force: true });
    return;
  }
  const action = {
    kind: "device.enroll.stop",
    vault_id: preVaultId,
    attempt_id: preAttemptId,
    stop_target_binding: preBinding,
    operation_id: dk.freshNonce16(),
  };
  const sameStopTarget = () =>
    r21Review === flow &&
    (prePublishedAuth
      ? flow.publishedAuth === prePublishedAuth && isSameTypeCAuthority(prePublishedAuth)
      : isSameDefensiveScope(preDefensiveScope)) &&
    flow.ctrl.isCurrentStopTarget(preEpoch, preAttemptId, preBinding);
  const retireStopIfChanged = () => {
    if (sameStopTarget()) return false;
    if (r21Review === flow) {
      if (prePublishedAuth && flow.publishedAuth === prePublishedAuth && !isSameTypeCAuthority(prePublishedAuth)) {
        retireActiveSignedInReview({ withdrawn: false });
      } else if (!prePublishedAuth && !isSameDefensiveScope(preDefensiveScope)) {
        retireActiveDefensiveReview("Vault fence authority changed. Read the request again under the current state.");
      }
    }
    return true;
  };
  setReviewState("tapStop", { error: null });
  try {
    // Strictly cookie-free and proof-free transport for both challenge and action (§4.3.4, §5.4).
    const ch = await challengeFor(action, { cookieFree: true });
    if (retireStopIfChanged()) return;
    const cred = await getAssertion(ch.challenge, passkeyIds());
    // Re-check displayed attempt, epoch, authority scope, and bound target AFTER tap before dispatching Stop.
    if (retireStopIfChanged()) return;
    await api("POST", "/v1/actions", { action, nonce: ch.nonce, assertion: assertionJSON(cred) }, { cookieFree: true });
    if (retireStopIfChanged()) return;
    flow.publishedAuth = null;
    flow.defensiveScope = null;
    setReviewState("stopped");
  } catch (err) {
    if (retireStopIfChanged()) return;
    if (err && (err.name === "NotAllowedError" || err.name === "AbortError")) {
      setReviewState("cancelled", { error: "The passkey prompt was cancelled." });
      return;
    }
    if (err instanceof PageError && err.code === "stop_attempt_unverified") {
      triggerReviewFencedFallback({ force: true });
      return;
    }
    setReviewState("refused", { error: err instanceof Error ? err.message : String(err), errorCode: err?.code });
  }
}

function renderDeviceReview() {
  if (!r21Review) return;
  const { state, data, ctrl } = r21Review;
  const rev = ctrl ? ctrl.snapshot().review : null;
  const title = $("device-review-title");
  const main = $("device-review-main");

  if (state === "loading") {
    title.textContent = "Loading sign-in review…";
    fill(main, pageWait("Checking the pending sign-in attempt."));
    return;
  }
  if (state === "reviewing" || state === "mismatch" || state === "confirming") {
    const busyConfirm = state === "confirming";
    title.textContent = "Confirm new sign-in";
    fill(main,
      h("div", { class: "card" },
        h("p", { class: "meta" }, `Device: ${rev.label || "New browser"}`),
        rev.started_at ? h("p", { class: "meta" }, `Started ${fmtTime(rev.started_at)}`) : null,
        h("div", { class: "field" },
          h("label", { for: "device-match-number" }, "Six-digit number from the new device"),
          h("input", {
            id: "device-match-number",
            class: "code-input",
            type: "text",
            inputmode: "numeric",
            autocomplete: "one-time-code",
            pattern: "[0-9]{6}",
            maxlength: "6",
            value: data.enteredNumber || "",
            disabled: busyConfirm,
            "aria-invalid": state === "mismatch" ? "true" : null,
            oninput: (ev) => {
              data.enteredNumber = String(ev.target.value).replace(/\D/g, "").slice(0, 6);
            },
          }),
          data.error ? h("p", { class: "field-error", role: "alert" }, data.error) : null),
        h("button", { type: "button", id: "device-confirm-tap", disabled: busyConfirm, onclick: run(submitKnownDeviceConfirm) },
          busyConfirm ? "Follow your device's passkey prompt…" : "Confirm sign-in"),
        h("button", {
          type: "button",
          id: "device-stop-request",
          class: "secondary danger-outline",
          disabled: busyConfirm,
          onclick: () => {
            data.stopReturnState = "back";
            setReviewState("requestStop");
          },
        }, "This wasn't me")));
    return;
  }
  if (state === "matchExhausted") {
    title.textContent = "Number matching ended";
    const recAvail = data.recoveryAvailable !== undefined ? data.recoveryAvailable : Boolean(rev?.recovery_available);
    const recAt = data.recoveryEligibleAt || rev?.recovery_eligible_at;
    fill(main,
      h("div", { class: "card" },
        h("div", { class: "banner warn", role: "alert" },
          h("p", null, h("strong", null, "Matching is closed for this attempt.")),
          h("p", null, recAvail && recAt ? `Recovery passkey eligible ${fmtTime(recAt)}.` : "No recovery passkey is eligible.")),
        h("button", {
          type: "button",
          id: "device-stop-request",
          class: "secondary danger-outline",
          onclick: () => {
            data.stopReturnState = "backExhausted";
            setReviewState("requestStop");
          },
        }, "This wasn't me")));
    showFromTop(title);
    return;
  }
  if (state === "limited") {
    title.textContent = "Pending sign-in";
    fill(main,
      h("div", { class: "card" },
        rev?.started_at ? h("p", { class: "meta" }, `Started ${fmtTime(rev.started_at)}`) : null,
        h("p", { class: "hint" }, "This device cannot confirm this attempt, but you can stop it."),
        h("button", {
          type: "button",
          id: "device-stop-request",
          class: "secondary danger-outline",
          onclick: () => {
            data.stopReturnState = "backLimited";
            setReviewState("requestStop");
          },
        }, "This wasn't me")));
    return;
  }
  if (state === "fencedPrompt" || state === "fencedReading") {
    title.textContent = "Review sign-in with passkey";
    fill(main,
      h("div", { class: "card" },
        h("div", { class: "banner warn", role: "status" },
          h("p", null, "Use a current passkey to inspect this pending sign-in and stop it if it was not you.")),
        data.error ? h("p", { class: "banner danger", role: "alert" }, data.error) : null,
        h("button", { type: "button", id: "device-review-read-tap", disabled: state === "fencedReading", onclick: run(runPasskeyOnlyReviewRead) },
          state === "fencedReading" ? "Follow your device's passkey prompt…" : "Review with passkey")));
    showFromTop(title);
    return;
  }
  if (state === "fencedPreview") {
    title.textContent = "Pending sign-in";
    fill(main,
      h("div", { class: "card" },
        rev?.started_at ? h("p", { class: "meta" }, `Started ${fmtTime(rev.started_at)}`) : null,
        h("p", { class: "hint" }, "Confirmation is unavailable right now. Stop this attempt if you did not start it."),
        h("button", {
          type: "button",
          id: "device-stop-request",
          class: "secondary danger-outline",
          onclick: () => {
            data.stopReturnState = "backFenced";
            setReviewState("requestStop");
          },
        }, "This wasn't me")));
    showFromTop(title);
    return;
  }
  if (state === "confirmingStop" || state === "stopping") {
    title.textContent = "Stop this sign-in?";
    fill(main,
      h("div", { class: "card" },
        h("div", { class: "banner danger", role: "alert" },
          h("p", null, "This cancels the attempt and blocks that device from enrolling.")),
        data.error ? h("p", { class: "banner danger", role: "alert" }, data.error) : null,
        h("div", { class: "actions-pair" },
          h("button", { type: "button", id: "device-stop-cancel", class: "secondary", disabled: state === "stopping", onclick: () => setReviewState(data.stopReturnState || "back") }, "Cancel"),
          h("button", { type: "button", id: "device-stop-tap", disabled: state === "stopping", onclick: run(submitDefensiveStop) },
            state === "stopping" ? "Follow your device's passkey prompt…" : "Stop sign-in"))));
    showFromTop(title);
    return;
  }
  if (state === "confirmed") {
    title.textContent = "Sign-in confirmed";
    fill(main,
      h("div", { class: "card" },
        h("div", { class: "banner ok", role: "status" }, h("p", null, "The new browser can finish signing in. You can still stop it until claimed.")),
        h("button", {
          type: "button",
          id: "device-stop-request",
          class: "secondary danger-outline",
          onclick: () => {
            data.stopReturnState = "backConfirmed";
            setReviewState("requestStop");
          },
        }, "This wasn't me")));
    showFromTop(title);
    return;
  }
  if (state === "stopped") {
    title.textContent = "Sign-in stopped";
    fill(main,
      h("div", { class: "card" },
        h("div", { class: "banner danger", role: "alert" }, h("p", null, "Attempt cancelled and device blocked.")),
        h("div", { class: "row" },
          h("button", { type: "button", class: "secondary danger-outline", onclick: run(() => signed({ kind: "vault.lock" })) }, "Lock vault"),
          h("button", { type: "button", class: "secondary danger-outline", onclick: run(signOutEverywhereVault) }, "Sign out everywhere"))));
    showFromTop(title);
    return;
  }
  title.textContent = state === "alreadyEnded" ? "Sign-in already ended" : UNCERTAIN_CODES.has(data.errorCode) ? "No answer" : "Could not open review";
  fill(main,
    h("div", { class: "card" },
      h("div", { class: state === "refused" ? "banner danger" : "banner", role: "status" },
        h("p", null, data.error || "This sign-in attempt is no longer pending.")),
      state === "refused" && ctrl ? h("button", { type: "button", onclick: run(() => openDeviceReview({ kind: "device-review", attemptId: data.attemptId })) }, "Try again") : null));
  showFromTop(title);
}

// ---- Passkey-only scoped approval deny (#deny=<approval_id>) ----

async function openScopedDeny(frag) {
  r21Enroll = null;
  r21Review = null;
  const denyEpoch = ++r21DenyEpoch;
  const stillSameDeny = () => r21DenyEpoch === denyEpoch && location.hash === `#deny=${frag.approvalId}`;
  if (frag.invalid) {
    showError(new PageError("bad_request", "invalid approval link"));
    return;
  }
  if (!status || typeof status.ui_origin !== "string" || !status.ui_origin) {
    await readVaultStatus().catch(() => false);
    if (!stillSameDeny()) return;
  }
  const expectedUiOrigin = typeof status?.ui_origin === "string" ? status.ui_origin : "";
  if (!expectedUiOrigin) {
    showError(new PageError("origin_mismatch", "vault status did not provide a paired Gate UI origin"));
    return;
  }
  const begun = await relayCall("approval.deny_scoped.begin", { approval_id: frag.approvalId });
  if (!stillSameDeny()) return;
  if (!begun || typeof begun.ceremony_id !== "string" || !begun.model || typeof begun.model !== "object") {
    showError(new PageError("bad_response", "vault returned an invalid deny ceremony"));
    return;
  }
  let scoped;
  try {
    scoped = await dk.parseAndDigestScopedDenyModel(begun.model, {
      expectedApprovalId: frag.approvalId,
      expectedUiOrigin,
      vaultOrigin: location.origin,
    });
  } catch (err) {
    showError(new PageError("model_mismatch", err instanceof Error ? err.message : "invalid scoped deny model"));
    return;
  }
  if (!stillSameDeny()) return;
  const cred = await tap(
    { title: "Deny request", intro: "Denying stops this agent request without confirming this browser.", rows: [], approveLabel: "Deny with passkey" },
    () => getAssertion(scoped.challengeBytes, passkeyIds()),
  );
  if (!stillSameDeny()) return;
  // Strictly passkey-only, cookie-free: ZERO device proof, ZERO cookie, binding exact approval_id (§5.3.7).
  await relayCall("approval.deny_scoped.finish", {
    approval_id: frag.approvalId,
    ceremony_id: begun.ceremony_id,
    assertion: relayAssertionJSON(cred),
  });
  if (!stillSameDeny()) return;
  notice("Request denied.");
  keepNotice();
}

// ---- Known devices list, Forget, UI-key rebind, and Sign out everywhere ----

async function startStagedInitialEnroll() {
  const ctx = r21Ctx();
  if (!ctx || ctx.mode !== "staged") return;
  const key = await dk.ensureDeviceKey();
  const action = {
    kind: "device.enroll.initial_start",
    vault_id: ctx.vaultId,
    device_id: key.deviceId,
    device_key_alg: dk.BROWSER_KEY_ALG,
    device_public_key: key.publicKeyB97,
    device_kind: "browser",
    label: browserDisplayLabel(),
  };
  await signed(action, {
    title: "Enroll this browser (staged)",
    intro: "Starts known-device enrollment for this browser before enforcement activates.",
    approveLabel: "Enroll browser",
  });
  notice("Staged browser enrollment started.");
}

async function submitFenceResetEnroll(resetCodeRaw) {
  if (r21RejectedAuthorityError) {
    throw new PageError("status_authority_rejected", "vault status authority was rejected; refresh valid status before re-enrolling");
  }
  const preOrigin = r21EnforcementGuard.originRestrictionState();
  if (r21IdentityLost || preOrigin.restricted) {
    throw new PageError("fence_admission_blocked", "vault is fenced and unavailable");
  }
  if (preOrigin.revision !== r21ObservedOriginRev) {
    throw new PageError("session_authority_changed", "vault origin restriction state changed; refresh valid status before re-enrolling");
  }
  const ctx = r21Ctx();
  if (!ctx || ctx.mode !== "reset_pending" || !r21ResetViewShown) return;
  const resetCode = String(resetCodeRaw || "").trim();
  if (!resetCode) throw new PageError("bad_request", "enter the one-use reset code from scro-proxy fence-reset");
  const preEpoch = r21AuthorityEpoch;
  const preOriginRev = preOrigin.revision;
  const prePresentationEpoch = r21ResetPresentationEpoch;
  const preVaultId = ctx.vaultId;
  const preUiOrigin = ctx.uiOrigin;
  let preGeneration;
  let preGlobalSignoutEpoch;
  try {
    preGeneration = dk.parseWireDecimal(ctx.generation, { positive: true, label: "enforcement_generation" });
    preGlobalSignoutEpoch = dk.parseWireDecimal(ctx.globalSignoutEpoch, { positive: true, label: "global_signout_epoch" });
  } catch {
    throw new PageError("bad_status", "vault status did not provide a valid bounded enforcement generation and global sign-out epoch");
  }
  if (
    !r21EnforcementGuard.isTupleCurrent({
      vaultId: preVaultId,
      mode: "reset_pending",
      generation: preGeneration,
      globalSignoutEpoch: preGlobalSignoutEpoch,
    })
  ) {
    const seen = r21EnforcementGuard.seenAuthority(preVaultId)?.generation ?? r21EnforcementGuard.seenGeneration(preVaultId) ?? "0";
    throw new dk.EnforcedDowngradeError(preVaultId, seen, "reset_pending", preGeneration);
  }
  const sameResetAuthority = () => {
    const nowOrigin = r21EnforcementGuard.originRestrictionState();
    if (
      r21RejectedAuthorityError ||
      r21IdentityLost ||
      nowOrigin.restricted ||
      nowOrigin.revision !== preOriginRev ||
      nowOrigin.revision !== r21ObservedOriginRev
    ) {
      return false;
    }
    if (
      !r21EnforcementGuard.isTupleCurrent({
        vaultId: preVaultId,
        mode: "reset_pending",
        generation: preGeneration,
        globalSignoutEpoch: preGlobalSignoutEpoch,
      })
    ) {
      return false;
    }
    const cur = r21Ctx();
    return (
      r21AuthorityEpoch === preEpoch &&
      r21ResetPresentationEpoch === prePresentationEpoch &&
      r21ResetViewShown &&
      cur !== null &&
      cur.mode === "reset_pending" &&
      cur.vaultId === preVaultId &&
      cur.generation === preGeneration &&
      cur.globalSignoutEpoch === preGlobalSignoutEpoch &&
      cur.uiOrigin === preUiOrigin
    );
  };
  let vaultKey = null;
  r21ResetInFlight = true;
  try {
    const key = await dk.ensureDeviceKey();
    if (!sameResetAuthority()) return;
    // Exact frozen v12 7-field vault.reset_enroll action (§2.2 Step B, zero label).
    const action = {
      kind: "vault.reset_enroll",
      vault_id: preVaultId,
      device_id: key.deviceId,
      device_key_alg: dk.BROWSER_KEY_ALG,
      device_public_key: key.publicKeyB97,
      device_kind: "browser",
      reset_auth_digest: await dk.resetAuthDigest(resetCode),
    };
    if (!sameResetAuthority()) return;
    // Operator-reset v5: send { action, reset_code } cookie-free and redirect-free
    // to POST /v1/challenges and use only its validated 3-field wrapped_vault_keys.
    const ch = await challengeFor(action, { cookieFree: true, resetCode, noRedirect: true });
    if (!sameResetAuthority()) return;
    const wks = ch.wrappedVaultKeys;
    const cred = await tap(
      {
        title: "Re-enroll this browser after fence reset",
        intro: "Consumes the one-use reset code, unwraps the vault key once, and activates the new enforcement generation.",
        rows: [],
        approveLabel: "Complete reset enrollment",
      },
      () => {
        if (!sameResetAuthority()) throw new Cancelled();
        return getAssertion(ch.challenge, wks.map((w) => w.credential_id), prfInputs(wks));
      },
    );
    if (!sameResetAuthority()) return;
    vaultKey = await unwrapWith(cred, wks);
    if (!sameResetAuthority()) return;
    const payload = {
      action,
      nonce: ch.nonce,
      reset_code: resetCode,
      vault_key: v.b64u(vaultKey),
      assertion: assertionJSON(cred),
    };
    await attachActionDeviceProof(action, ch.nonce, payload);
    if (!sameResetAuthority()) return;
    let finishRes;
    try {
      finishRes = await api("POST", "/v1/actions", payload, { noRedirect: true });
    } catch (err) {
      if (err instanceof PageError && UNCERTAIN_CODES.has(err.code)) {
        r21ResetInFlight = false;
        retireEarlierStatusReads();
        await readVaultStatus().then((ok) => { if (ok) renderStatus(); }).catch(() => undefined);
        const curMode = status?.enforcement_mode;
        throw new PageError(
          err.code,
          curMode === "enforced"
            ? "the reset response was interrupted or ambiguous, and the vault now reports enforced mode. Check the vault status before trying again"
            : "the proxy process may already have committed this reset; check the vault status before trying again",
        );
      }
      throw err;
    }
    try {
      dk.validateResetEnrollResponse(finishRes, {
        expectedVaultId: preVaultId,
        expectedDeviceId: key.deviceId,
        expectedGeneration: preGeneration,
        expectedGlobalSignoutEpoch: preGlobalSignoutEpoch,
        expectedUiKeyBound: false,
      });
    } catch {
      r21ResetInFlight = false;
      retireEarlierStatusReads();
      await readVaultStatus().then((ok) => { if (ok) renderStatus(); }).catch(() => undefined);
      const curMode = status?.enforcement_mode;
      throw new PageError(
        "request_outcome_uncertain",
        curMode === "enforced"
          ? "the reset confirmation was incomplete or mismatched, and the vault now reports enforced mode. Check the vault status before trying again"
          : "the proxy process returned an incomplete or mismatched reset confirmation. It may already have committed this request; check the vault status before trying again",
      );
    }
    if (!sameResetAuthority()) return;
    retireEarlierStatusReads();
  } finally {
    r21ResetInFlight = false;
    if (vaultKey) vaultKey.fill(0);
  }
  const form = $("device-reset-form");
  if (form) form.reset();
  notice("Browser re-enrolled for the new enforcement generation.");
}

function deviceKindLabel(kind) {
  return kind === "ios" ? "iPhone app" : kind === "browser" ? "Browser" : "Device";
}

function pendingDeviceHeading(a) {
  if (a.status === "confirmed") return "New device confirmed (not yet claimed)";
  if (a.match_closed) return "New device number matching ended";
  if (a.status === "recovery_ready") return "New device recovery eligible";
  return "New device sign-in waiting";
}

function renderPendingDevices(items) {
  const el = $("pending-devices");
  if (!el) return;
  const visible = hasReadStatus(status) && !status.setup_needed && !isDedicatedR21OrCeremonyView();
  const actionable = (Array.isArray(items) ? items : []).filter((a) =>
    a && typeof a.attempt_id === "string" && /^[A-Za-z0-9_-]{22}$/.test(a.attempt_id) &&
    (a.status === "waiting" || a.status === "recovery_ready" || a.status === "confirmed"));
  if (!visible || !actionable.length) {
    fill(el).hidden = true;
    return;
  }
  el.hidden = false;
  fill(el, ...actionable.map((a) =>
    h("div", { class: "security-change", "data-attempt-id": a.attempt_id },
      h("p", null,
        h("strong", null, pendingDeviceHeading(a)),
        `: ${a.label || deviceKindLabel(a.device_kind)}`,
        a.started_at ? ` · Started ${fmtTime(a.started_at)}` : ""),
      h("div", { class: "row" },
        h("a", { class: "button secondary small", href: `#device-review=${a.attempt_id}` }, "Review")))));
}

async function loadKnownDevices() {
  const section = $("devices-section");
  const ctx = r21Ctx();
  if (!section || !ctx) {
    pendingDevicesList = [];
    renderPendingDevices([]);
    if (section) section.hidden = true;
    return;
  }
  const rebindBtn = $("device-rebind-ui");
  if (ctx.mode === "staged") {
    pendingDevicesList = [];
    renderPendingDevices([]);
    section.hidden = false;
    if (rebindBtn) rebindBtn.hidden = true;
    fill($("device-list"),
      h("li", null,
        h("div", { class: "item-main" },
          h("p", { class: "item-title" }, "Known-device enforcement is staged"),
          h("p", { class: "meta" }, "Enroll this browser now to transition into enforced mode.")),
        h("div", { class: "item-actions" },
          h("button", { type: "button", id: "device-initial-enroll-start", onclick: run(startStagedInitialEnroll) }, "Enroll this browser"))));
    return;
  }
  if (ctx.mode === "reset_pending") {
    pendingDevicesList = [];
    renderPendingDevices([]);
    section.hidden = true;
    return;
  }
  if (!ctx.enforced || !ctx.vaultBindingId) {
    pendingDevicesList = [];
    renderPendingDevices([]);
    section.hidden = true;
    return;
  }
  const reqSeq = ++knownDevicesReqSeq;
  const res = await vaultDeviceFetch("GET", "/v1/devices");
  if (reqSeq !== knownDevicesReqSeq) return;
  if (!hasReadStatus(status) || !r21Ctx()?.enforced || !res.ok || !res.data || (!Array.isArray(res.data.known_devices) && !Array.isArray(res.data.blocked_devices))) {
    pendingDevicesList = [];
    renderPendingDevices([]);
    section.hidden = true;
    return;
  }
  const known = Array.isArray(res.data.known_devices) ? res.data.known_devices : [];
  const blocked = Array.isArray(res.data.blocked_devices) ? res.data.blocked_devices : [];
  pendingDevicesList = Array.isArray(res.data.pending_attempts) ? res.data.pending_attempts : [];
  renderPendingDevices(pendingDevicesList);
  section.hidden = false;
  if (rebindBtn) rebindBtn.hidden = false;
  const rows = [
    ...known.map((d) =>
      h("li", null,
        h("div", { class: "item-main" },
          h("p", { class: "item-title" }, d.label || deviceKindLabel(d.device_kind), " ",
            h("span", { class: d.status === "known" ? "badge" : "badge outline" }, d.status === "known" ? "Can sign in" : d.status)),
          d.enrolled_at ? h("p", { class: "meta" }, `Enrolled ${fmtTime(d.enrolled_at)}`) : null),
        d.status === "known" ? h("div", { class: "item-actions" },
          h("button", { type: "button", class: "link danger-link", onclick: run(() => forgetKnownDevice(d)) }, "Forget device")) : null)),
    ...blocked.map((b) =>
      h("li", null,
        h("div", { class: "item-main" },
          h("p", { class: "item-title" }, "Blocked device ",
            h("span", { class: "badge outline" }, "Blocked")),
          b.blocked_at ? h("p", { class: "meta" }, `Blocked ${fmtTime(b.blocked_at)}${b.reason === "stopped" ? " · Stopped from another device" : b.reason ? ` · ${b.reason}` : ""}`) : null,
          b.device_id ? h("p", { class: "meta mono", translate: "no" }, `id ${b.device_id.slice(0, 16)}…`) : null))),
  ];
  fill($("device-list"), ...(rows.length ? rows : [h("li", { class: "empty" }, h("p", null, "No known devices."))]));
}

async function forgetKnownDevice(device) {
  const ctx = r21Ctx();
  if (!ctx) return;
  await signed(
    { kind: "device.forget", vault_id: ctx.vaultId, device_id: device.device_id, operation_id: dk.freshNonce16() },
    { title: `Forget ${device.label || "device"}`, intro: "Revokes sign-in trust and sessions for this device. Security notices remain active.", danger: true, approveLabel: "Forget device" },
  );
  notice(`Forgot ${device.label || "device"}.`);
  await loadKnownDevices();
}

async function rebindBrowserUiKey() {
  const ctx = r21Ctx();
  const key = await dk.loadDeviceKey();
  if (!ctx || !key) return;
  await signed(
    { kind: "device.ui_key.rebind", vault_id: ctx.vaultId, device_id: key.deviceId },
    { title: "Rebind browser sign-in key", intro: "Ends existing Gate sessions for this browser and binds a fresh sign-in key.", approveLabel: "Rebind with passkey" },
  );
  await startVaultRootedUiKeyBind();
}

async function signOutEverywhereVault() {
  const ctx = r21Ctx();
  if (!ctx) return;
  await signed(
    { kind: "session.end_all", vault_id: ctx.vaultId, operation_id: dk.freshNonce16() },
    { title: "Sign out everywhere", intro: "Ends sessions on both origins and cancels pending sign-ins.", danger: true, approveLabel: "Sign out everywhere" },
  );
  notice("Signed out everywhere.");
}

let unlockChips = null;
let extendChips = null;

function init() {
  if (!window.PublicKeyCredential) {
    showError(new PageError("webauthn_unavailable", "this browser has no passkey support, or the page is not on HTTPS"));
  }
  $("brand-host").textContent = location.host;
  $("drawer-logo-close")?.setAttribute("aria-label", `Close menu, scro.dev ${location.host}`);
  unlockField = durationField($("unlock-duration"), {
    choices: WINDOW_CHOICES,
    start: WINDOW_START_S,
    label: "Custom window",
    ends: windowEnds,
    allowClock: true,
    onUpdate: (s) => {
      $("unlock-button").textContent = s ? `Unlock for ${fmtDuration(s)}` : "Unlock";
      unlockChips?.sync();
    },
  });
  $("unlock-duration").before(unlockField.limit);
  $("unlock-duration").after(unlockField.custom, unlockField.ends);
  unlockChips = windowChips($("unlock-duration"));
  $("unlock-duration").after(unlockChips.group);
  extendField = durationField($("extend-duration"), {
    choices: WINDOW_CHOICES,
    start: WINDOW_START_S,
    label: "Custom window",
    ends: windowEnds,
    allowClock: true,
    onUpdate: () => {
      extendChips?.sync();
    },
  });
  $("extend-duration").before(extendField.limit);
  $("extend-duration").after(extendField.custom, extendField.ends);
  extendChips = windowChips($("extend-duration"));
  $("extend-duration").after(extendChips.group);
  mintField = durationField($("token-ttl"), {
    choices: TTL_CHOICES,
    start: Infinity,
    label: "Custom lifetime",
    ends: expiresAbout,
    onUpdate: () => {
      updateLifetimeHint(mintField, mintCredentialIds(), $("token-ttl-remembered"));
      updateMintAlerts();
    },
  });
  $("token-ttl").before(mintField.limit);
  $("token-ttl").after(mintField.custom, mintField.ends);
  initRenewDial();
  $("block-form").addEventListener("submit", run(submitBlock));
  $("setup-form").addEventListener("submit", run(setup));
  $("device-reset-form")?.addEventListener("submit", run(async (ev) => {
    await submitFenceResetEnroll(ev.target.reset_code.value);
  }));
  $("setup-form").addEventListener("invalid", (ev) => {
    ev.preventDefault();
    const field = ev.target;
    if (!field.form || field !== [...field.form.elements].find((el) => el.willValidate && !el.validity.valid)) return;
    const name = (field.labels[0]?.textContent || field.name).trim().toLowerCase();
    const msg = field.validity.valueMissing ? `fill in the ${name} first` : `the ${name}: ${field.validationMessage}`;
    const errId = field.id === "setup-code" ? "setup-code-error" : field.id === "setup-name" ? "setup-name-error" : null;
    markField(field, errId, msg, true);
    showError(new PageError("field_invalid", msg));
  }, true);
  $("setup-code").addEventListener("input", () => markField($("setup-code"), "setup-code-error", ""));
  $("setup-name").addEventListener("input", () => markField($("setup-name"), "setup-name-error", ""));
  $("unlock-form").addEventListener("submit", run(unlock));
  $("extend-form").addEventListener("submit", run(extend));
  $("ca-replace").addEventListener("click", run(replaceCA));
  $("ca-command").addEventListener("click", run(() => showCACommandDialog(false)));
  $("jwt-trust-add").addEventListener("click", () => openJwtTrustDialog());
  $("device-rebind-ui")?.addEventListener("click", run(rebindBrowserUiKey));
  $("device-signout-all")?.addEventListener("click", run(signOutEverywhereVault));
  $("jwt-trust-preset").addEventListener("change", (ev) => applyJwtTrustPreset(ev.target.value));
  $("jwt-trust-form").addEventListener("submit", run(saveJwtTrust));
  // The header's Extend opens the extend sheet and focuses its extend chips.
  $("header-extend").addEventListener("click", () => {
    if (status) extendField.setCap(status.max_window_s);
    showDialog($("extend-dialog"));
    const chip = $("extend-form").querySelector(".chips input:checked") || $("extend-form").querySelector(".chips input") || $("extend-duration");
    chip.focus();
  });
  $("header-lock").addEventListener("click", run(lock));
  const menuTrigger = $("menu-trigger");
  const menuDialog = $("menu-dialog");
  const syncMenuTrigger = (open) => {
    if (!menuTrigger) return;
    menuTrigger.setAttribute("aria-expanded", String(open));
    menuTrigger.setAttribute("aria-label", open ? "Close menu, scro.dev" : "Open menu, scro.dev");
    menuTrigger.title = open ? "Close menu" : "Open menu";
    const svg = menuTrigger.querySelector(".scro-mark-svg");
    if (svg) svg.classList.toggle("is-open", open);
  };
  if (menuTrigger && menuDialog) {
    menuTrigger.addEventListener("click", () => {
      if (menuDialog.open) {
        cancelDialog(menuDialog);
      } else {
        showDialog(menuDialog);
        syncMenuTrigger(true);
      }
    });
    menuDialog.addEventListener("close", () => syncMenuTrigger(false));
    let menuBackdropDown = false;
    menuDialog.addEventListener("pointerdown", (ev) => {
      menuBackdropDown = ev.target === menuDialog;
    });
    menuDialog.addEventListener("click", (ev) => {
      if (menuBackdropDown && ev.target === menuDialog) cancelDialog(menuDialog);
      menuBackdropDown = false;
    });
    $("menu-close")?.addEventListener("click", () => cancelDialog(menuDialog));
    $("drawer-logo-close")?.addEventListener("click", () => cancelDialog(menuDialog));
    $("drawer-settings")?.addEventListener("click", () => {
      cancelDialog(menuDialog);
      showDialog($("settings-dialog"));
    });
  }
  initLongPressTips();
  initTapColours();
  initTextSize();
  initViews();
  initFormDialogs();
  initKeyView();
  initChangeCredsView();
  for (const [id, what] of [["cred-secret", "secret"], ["cred-key-id", "access key ID"], ["cred-secret-key", "secret access key"]]) {
    const input = $(id);
    if (input && input.parentElement?.classList.contains("secret-wrap")) {
      input.parentElement.append(secretToggleButton(input, what));
    }
  }
  document.addEventListener("keydown", (ev) => {
    if (ev.key !== "Escape" || ev.defaultPrevented || busy || document.querySelector("dialog[open]")) return;
    if (ak) {
      ev.preventDefault();
      closeKeyView();
    } else if (cc) {
      ev.preventDefault();
      closeChangeCredsView();
    }
  });
  $("credential-add").addEventListener("click", () => openCredentialDialog(null));
  $("credential-back").addEventListener("click", () => {
    showCredentialStep("choose");
    focusChooser();
  });
  $("credential-form").addEventListener("submit", run(putCredential));
  initChooser();
  initCredentialFilter();
  initImport();
  initIntake();
  $("credential-form").addEventListener("reset", () => {
    $("rules-details").open = false;
    for (const id of ["cred-secret", "cred-key-id", "cred-secret-key"]) $(id)?._resetSecretMask?.();
    // The reset event fires before the fields clear.
    setTimeout(() => {
      updateRulesSummary();
      checkEnvField();
      syncLlmOptin();
    }, 0);
  });
  $("cred-llm-toggle").addEventListener("change", (ev) => {
    const checked = ev.target.checked;
    const baseGate = credentialReplacing
      ? (credentialReplacing.gate === LLM_GATE ? "" : credentialReplacing.gate || (skippedGate(credentialReplacing) || { gate: "" }).gate)
      : presetGate(credentialChoice);
    setGate(checked ? LLM_GATE : baseGate);
    syncLlmOptin();
  });
  for (const f of ["fields", "allow", "ask", "deny", "inject"]) {
    const field = $("credential-form")[f];
    if (!field) continue;
    field.addEventListener("input", () => {
      markField(field, `cred-${f}-error`, "");
      updateRulesSummary();
    });
  }
  for (const f of ["allow", "ask", "deny", "inject"]) {
    const field = $("rules-form")[f];
    if (field) field.addEventListener("input", () => markField(field, `rules-${f}-error`, ""));
  }
  for (const f of ["regions", "buckets", "locations", "vaults", ...Object.values(ONE_VALUE).map((o) => o.field)]) $("credential-form")[f].addEventListener("input", fillTemplateRules);
  // Two presets share the Google root's field, so the chosen preset checks it.
  for (const { field: name, el } of [GOOGLE_ROOT, ROOT_PRESETS.azure]) {
    const field = $("credential-form")[name];
    const check = (complete) => {
      const root = rootPreset(credentialTemplate);
      if (root) checkRootField(root, complete);
    };
    field.addEventListener("input", () => check(false));
    field.addEventListener("change", () => check(true));
    const picker = $(`${el}-file`);
    picker.addEventListener("change", () => {
      const file = picker.files[0];
      picker.value = "";
      run(() => readRootFile(rootPreset(credentialTemplate), file))();
    });
  }
  $("cred-services-list").addEventListener("change", () => {
    $("cred-services-error").textContent = "";
    fillTemplateRules();
  });
  $("cred-agents-list").addEventListener("change", () => updateSecondGithubWarning($("cred-github-warning"), credentialReplacing ? "" : credentialGate, agentsPicked($("cred-agents-list"))));
  $("credential-form").key_id.addEventListener("input", () => checkKeyID(false));
  $("credential-form").secret.addEventListener("input", () => {
    markField($("credential-form").secret, "cred-secret-error", "");
    if (credentialChoice === "cloudflare" && !credentialReplacing) {
      credChoiceCheckSeq++;
      if (credChoicePolicy !== null) showStoreChoice("cloudflare", null);
    }
  });
  $("credential-form").secret.addEventListener("change", () => {
    checkManualCloudflarePolicy().catch(() => {});
  });
  $("credential-form").secret_key.addEventListener("input", () => markField($("credential-form").secret_key, "cred-secret-key-error", ""));
  $("token-add").addEventListener("click", openTokenDialog);
  $("passkey-add").addEventListener("click", openPasskeyDialog);
  $("app-pair").addEventListener("click", openAppDialog);
  // Every edit saves the form's draft. The secret is not part of it.
  const SECRET_FIELDS = new Set(["field_secret", "secret", "key_id", "secret_key", "google_root", "azure_root"]);
  const saveLabelDraft = () => labelTarget && writeDraft(LABEL_KINDS[labelTarget.kind].draft(labelTarget.item.id), { label: $("label-form").label.value });
  const saveCidrsDraft = () => cidrsToken && writeDraft(cidrsDraftName(cidrsToken.id), { cidr_mode: cidrMode($("cidrs-form")), cidrs: $("cidrs-form").cidrs.value });
  const saveRulesDraft = () => {
    const f = $("rules-form");
    if (rulesCredential && !rulesAsked) writeDraft(rulesDraftName(rulesCredential.id), { allow: f.allow.value, ask: f.ask ? f.ask.value : "", deny: f.deny.value, inject: f.inject.value });
  };
  for (const [form, save] of [["credential-form", saveCredentialDraft], ["token-form", saveTokenDraft], ["passkey-form", savePasskeyDraft],
    ["label-form", saveLabelDraft], ["cidrs-form", saveCidrsDraft], ["folder-form", saveFolderDraft], ["rules-form", saveRulesDraft],
    ["env-form", saveEnvDraft], ["agents-form", saveAgentsDraft], ["alerts-form", saveAlertsDraft]]) {
    for (const type of ["input", "change"]) {
      $(form).addEventListener(type, (ev) => {
        if (ev.target instanceof Element && SECRET_FIELDS.has(ev.target.getAttribute("name"))) return;
        // A field of a closed dialog that blurs after the close reset its
        // form fires change: saving then would empty the draft.
        if (!$(form).closest("dialog")?.open) return;
        save();
      });
    }
  }
  $("token-form").addEventListener("submit", run(mintToken));
  for (const radio of $("token-form").querySelectorAll("input[name=again_old]")) radio.addEventListener("change", updateAgainSubmit);
  $("label-form").addEventListener("submit", run(setLabel));
  $("rules-form").addEventListener("submit", run(setCredentialRules));
  $("env-form").addEventListener("submit", run(setCredentialEnv));
  $("env-form").env.addEventListener("input", (ev) => markField(ev.target, "env-field-error", envFieldProblem(ev.target.value)));
  $("agents-form").addEventListener("submit", run(setCredentialTokens));
  $("agents-form").addEventListener("change", warnAgentsGithub);
  $("agents-mint").addEventListener("click", () => {
    $("agents-dialog").close();
    mintFor([agentsCredential.id]);
  });
  $("cidrs-form").addEventListener("submit", run(setTokenCidrs));
  $("folder-form").addEventListener("submit", run(setFolder));
  $("folder-form").addEventListener("change", (ev) => {
    syncFolderDestination();
    if (ev.target instanceof HTMLInputElement && ev.target.name === "destination" && ev.target.value === "new") $("folder-form").folder.focus();
  });
  $("folder-form").folder.addEventListener("input", syncFolderDestination);
  $("folder-more").addEventListener("click", pickMoreFolderCredentials);
  // A label or folder name the proxy process refuses is named as it is typed.
  for (const [field, error, what, max] of [[$("token-form").label, "token-label-error", "label", 100], [$("label-form").label, "label-field-error", "label", 100],
    [$("credential-form").label, "cred-label-error", "label", 100],
    [$("folder-form").folder, "folder-field-error", "folder name", 64]]) {
    field.addEventListener("input", () => markField(field, error, textProblem(what, field.value.trim(), max)));
  }
  $("edit-token-form").addEventListener("submit", run(editTokenCredentials));
  $("edit-token-form").addEventListener("change", () => {
    if (editToken) writeDraft(editDraftName(editToken.id), { credentials: editPicked() });
  });
  $("credential-form").env.addEventListener("input", checkEnvField);
  $("token-credentials").addEventListener("change", updateMintLifetime);
  for (const [el, type] of [[$("token-ttl"), "change"], [mintField.input, "input"]]) {
    el.addEventListener(type, () => {
      mintTTLPicked = true;
    });
  }
  $("token-form").addEventListener("reset", () => {
    mintTTLPicked = false;
    mintAlerts = null;
    setTimeout(updateMintLifetime, 0);
  });
  $("token-alert-choices").addEventListener("change", pickMintAlerts);
  $("alerts-choices").addEventListener("change", () => { $("alerts-field-error").textContent = ""; });
  $("alerts-form").addEventListener("submit", run(setAlerts));
  $("canary-policy-form").addEventListener("submit", run(saveCanaryPolicy));
  $("canary-policy-form").addEventListener("change", updateCanaryLockWarning);
  $("canary-rotate-btn").addEventListener("click", run(rotateTokenCanaries));
  $("folder-credentials").addEventListener("change", () => { $("folder-pick-error").textContent = ""; });
  $("token-form").host.addEventListener("input", () => markField($("token-form").host, "token-host-error", ""));
  $("passkey-form").passkey_name.addEventListener("input", () => markField($("passkey-form").passkey_name, "passkey-name-error", ""));
  document.addEventListener("keydown", lockShortcut);
  $("token-form").cidrs.addEventListener("input", () => {
    markField($("token-form").cidrs, "token-cidrs-error", "");
    updateCidrWarning();
  });
  // "Where it works from" shows the CIDR field only for named CIDRs (C159).
  for (const form of [$("token-form"), $("cidrs-form")]) {
    for (const radio of form.querySelectorAll("input[name=cidr_mode]")) radio.addEventListener("change", () => showCidrField(form));
  }
  $("cidrs-form").cidrs.addEventListener("input", () => {
    markField($("cidrs-form").cidrs, "cidrs-field-error", "");
    updateCidrWarning($("cidrs-form").cidrs, $("cidrs-warning"));
  });
  $("token-form").agent.addEventListener("input", checkAgentId);
  cidrChoices($("cidr-choices"), $("token-form").cidrs);
  cidrChoices($("cidrs-choices"), $("cidrs-form").cidrs);
  $("token-form").host.defaultValue = location.hostname;
  $("token-form").addEventListener("reset", () => setTimeout(() => {
    showCidrField($("token-form"));
    updateCidrWarning();
    checkAgentId();
  }, 0));
  for (const id of ["token-credentials", "edit-token-credentials", "folder-credentials", "agents-list", "import-review", "intake-review"]) rangeTicks($(id));
  for (const id of ["token-credentials", "edit-token-credentials", "folder-credentials", "import-review"]) folderTicks($(id));
  $("passkey-form").addEventListener("submit", run(addPasskey));
  $("passkey-form").addEventListener("change", renderPasskeyTaps);
  $("audit-refresh").addEventListener("click", run(refreshAudit));
  $("audit-more").addEventListener("click", run(loadOlderAudit, { refreshAfter: false }));
  $("read-button").addEventListener("click", run(readVault, { refreshAfter: false }));
  $("audit-view").addEventListener("change", run(refreshAudit));
  for (const nav of document.querySelectorAll("#nav, .subtabs, #drawer-nav")) nav.addEventListener("click", (e) => {
    const a = e.target.closest("a[href^='#']");
    if (!a || e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    const hash = a.getAttribute("href");
    if (!hash) return;
    e.preventDefault();
    const menu = $("menu-dialog");
    if (a.closest("#drawer-nav") && menu?.open) {
      hashAfterPop = null;
      tabAfterPop = hash;
      cancelDialog(menu);
      return;
    }
    if (traversing) {
      // Replace the root entry after Back leaves the dialog's entry.
      hashAfterPop = null;
      tabAfterPop = hash;
      return;
    }
    selectTab(hash);
  });
  const loadView = () => {
    readHandoff();
    followLinked();
  };
  window.addEventListener("hashchange", () => {
    $("notice").hidden = true;
    // A link may land in a page already open. It is read as a page load reads
    // it: the lists are read again first, since a list this page drew earlier
    // may lack the machine or credential the link names.
    const l = arrivedLink ?? takeLink();
    arrivedLink = null;
    if (l) {
      linked = l;
      loadView();
      return;
    }
    if (ak) closeKeyView();
    if (cc) closeChangeCredsView();
    readHandoff();
    if (!isDedicatedR21OrCeremonyView() && listsWaiting) refresh().catch(showDashboardError);
    window.scrollTo(0, 0);
  });
  updateRulesSummary();
  loadView();
  setInterval(() => {
    if (document.hidden) return;
    if (busy) {
      if (r21ResetInFlight) {
        readVaultStatus().then((current) => {
          if (current) showView();
        }).catch(() => undefined);
      }
      return;
    }
    readVaultStatus().then((current) => {
      if (!current) return;
      renderStatus();
      if (r21Enroll && (r21Enroll.state === "waiting" || r21Enroll.state === "numberExpired" || r21Enroll.state === "matchExhausted")) {
        pollOwnAttemptStatus(r21Enroll).catch(() => undefined);
      }
      if (isDedicatedR21OrCeremonyView()) {
        clearStartupWait();
        listsWaiting = true;
        return;
      }
      if (status?.enforcement_mode === "fenced" || status?.enforcement_mode === "reset_pending" || status?.setup_needed || !canRead) {
        clearStartupWait();
      }
      if (startupRetry.state() === "waiting") return;
      if (startupRetry.state() === "exhausted") return refresh();
      const r21Mode = r21Ctx()?.mode;
      const devicesTask = (r21Mode === "enforced" || r21Mode === "staged") ? loadKnownDevices() : Promise.resolve();
      const canSync = () => canRead && hasReadStatus(status) && status?.vault === "unlocked" && !status?.setup_needed && !busy && !matrixPendingKey && !document.querySelector("dialog[open]") && !isDedicatedR21OrCeremonyView();
      const syncGen = vaultReadGeneration;
      const syncConfirmed = changesConfirmed;
      const syncTask = canSync()
        ? readCurrent(() => Promise.all([readList("/v1/credentials"), readList("/v1/tokens")])).then(([credRes, tokRes]) => {
          if (!credRes || !tokRes || syncGen !== vaultReadGeneration || syncConfirmed !== changesConfirmed || !canSync()) return;
          const nextCreds = credRes.credentials || [];
          const nextToks = tokRes.tokens || [];
          const credMenuOpen = Boolean($("credential-list")?.querySelector(".row-menu[open]"));
          const tokMenuOpen = Boolean($("token-list")?.querySelector(".row-menu[open]"));
          if (credMenuOpen || tokMenuOpen) return;
          retiredIds = credRes.retired_credential_ids || [];
          const msg = diffSyncSnapshot(lastSyncSnapshot, nextCreds, nextToks);
          if (msg) {
            tokens = nextToks;
            keepListFocus("credential-list", () => renderCredentials(nextCreds));
            keepListFocus("token-list", () => renderTokens(nextToks));
            lastSyncSnapshot = buildSyncSnapshot(nextCreds, nextToks);
            showSyncToast(msg);
          }
        }).catch(() => undefined)
        : Promise.resolve();
      return Promise.all([loadOffers(), loadMachineOffers(), loadKeys(), loadBlocks(), devicesTask, syncTask]);
    }).catch(showDashboardError);
  }, 15000);
  const onReturnToView = () => {
    const curOrig = r21EnforcementGuard.originRestrictionState();
    if (document.hidden || (!r21Enroll && !r21Review && !r21ResetInFlight && !r21Ctx() && !r21RejectedAuthorityError && !r21AuthorityEstablished && !curOrig.restricted && curOrig.revision === r21ObservedOriginRev)) return;
    readVaultStatus().then((current) => {
      if (!current) return undefined;
      if (r21ResetInFlight || r21ResetViewShown || status?.enforcement_mode === "enforced" || status?.enforcement_mode === "fenced" || status?.enforcement_mode === "reset_pending") {
        renderStatus();
      }
      if (r21Enroll && (r21Enroll.state === "waiting" || r21Enroll.state === "numberExpired" || r21Enroll.state === "matchExhausted")) {
        return pollOwnAttemptStatus(r21Enroll);
      }
      const r21Mode = r21Ctx()?.mode;
      if (!isDedicatedR21OrCeremonyView() && canRead && (r21Mode === "enforced" || r21Mode === "staged")) {
        return loadKnownDevices();
      }
      return undefined;
    }).catch((err) => {
      if (err instanceof PageError && err.code === "shared_authority_persistence_failed") {
        showDashboardError(err);
      }
    });
  };
  window.addEventListener("storage", (ev) => {
    const key = ev.key;
    if (typeof key !== "string") return;
    if (key.startsWith("scro.r21.origin_mark.") || key.startsWith("scro.r21.origin_clear.")) {
      const curOrig = r21EnforcementGuard.originRestrictionState();
      if (!curOrig.restricted && curOrig.revision === r21ObservedOriginRev) return;
      r21AuthorityEpoch += 1;
      const resetRoot = $("device-reset-view");
      if (resetRoot) {
        resetRoot.dataset.authorityEpoch = String(r21AuthorityEpoch);
        resetRoot.dataset.vaultBindingId = "";
      }
      const reviewRoot = $("device-review");
      if (reviewRoot) {
        reviewRoot.dataset.authorityEpoch = String(r21AuthorityEpoch);
        reviewRoot.dataset.vaultBindingId = "";
      }
      retireActiveDefensiveReview("vault is fenced and unavailable");
      return;
    }
    let eventVaultId = null;
    if (key.startsWith("scro.r21.enforced_gen.")) {
      eventVaultId = key.slice("scro.r21.enforced_gen.".length);
    } else if (key.startsWith("scro.r21.authority_floor.")) {
      eventVaultId = key.slice("scro.r21.authority_floor.".length);
    } else {
      return;
    }
    // Keep origin-wide retirement of cached legacy or uninitialized no-proof state on first R21 authority.
    if (!r21AuthorityEstablished && (!status || !status.enforcement_mode || status.enforcement_mode === "uninitialized")) {
      if (r21EnforcementGuard.hasAnySeenAuthority()) {
        r21AuthorityEpoch += 1;
        const resetRoot = $("device-reset-view");
        if (resetRoot) resetRoot.dataset.authorityEpoch = String(r21AuthorityEpoch);
        const reviewRoot = $("device-review");
        if (reviewRoot) reviewRoot.dataset.authorityEpoch = String(r21AuthorityEpoch);
      }
      return;
    }
    // Scope invalidation strictly to the active Vault and to an actual superseding change BEFORE bumping epoch.
    const currentVaultId = typeof status?.vault_id === "string" ? status.vault_id : "";
    if (!currentVaultId || eventVaultId !== currentVaultId) return;
    const signedInSuperseded = Boolean(
      (r21Review?.publishedAuth && !isSameTypeCAuthority(r21Review.publishedAuth)) ||
      (r21Review?.pendingAuth && !isSameTypeCAuthority(r21Review.pendingAuth)),
    );
    const defensiveSuperseded = Boolean(r21Review?.defensiveScope && !isSameDefensiveScope(r21Review.defensiveScope));
    const statusSuperseded = Boolean(
      status &&
      status.enforcement_mode &&
      status.enforcement_mode !== "uninitialized" &&
      !r21EnforcementGuard.isTupleCurrent({
        vaultId: status.vault_id,
        mode: status.enforcement_mode,
        generation: status.enforcement_generation,
        globalSignoutEpoch: status.global_signout_epoch,
      }),
    );
    if (!signedInSuperseded && !defensiveSuperseded && !statusSuperseded) return;
    r21AuthorityEpoch += 1;
    const resetRoot = $("device-reset-view");
    if (resetRoot) {
      resetRoot.dataset.authorityEpoch = String(r21AuthorityEpoch);
    }
    const reviewRoot = $("device-review");
    if (reviewRoot) {
      reviewRoot.dataset.authorityEpoch = String(r21AuthorityEpoch);
    }
    if (signedInSuperseded) {
      if (reviewRoot) reviewRoot.dataset.vaultBindingId = "";
      retireActiveSignedInReview({ withdrawn: false });
    } else if (defensiveSuperseded) {
      retireActiveDefensiveReview("Vault fence authority changed in another tab. Read the request again under the current state.");
    }
  });
  document.addEventListener("visibilitychange", onReturnToView);
  window.addEventListener("pageshow", onReturnToView);
}

init();
