// The vault page's UI flows (docs/design/ui-states.md §3, §5.2): pure, no
// DOM. A flow is a table, state → event → next state. app.js keeps each
// flow's state and changes it only through step, which throws on a move the
// table does not hold; the flow's root element carries data-flow and
// data-state, and each move sets data-event, so the browser check logs every
// move and lists the ones no check drove.

export class IllegalTransition extends Error {}

// uiFlow checks that every edge leads to a state of the table and returns the
// frozen flow. A state with no edges is final.
export function uiFlow(name, initial, table) {
  if (!(initial in table)) throw new Error(`${name}: no initial state ${initial}`);
  for (const [from, edges] of Object.entries(table)) {
    for (const to of Object.values(edges)) if (!(to in table)) throw new Error(`${name}: ${from} leads to no state ${to}`);
  }
  const step = (state, event) => {
    const to = Object.hasOwn(table, state) && Object.hasOwn(table[state], event) ? table[state][event] : undefined;
    if (to === undefined) throw new IllegalTransition(`ui flow ${name}: no ${event} from ${state}`);
    return to;
  };
  return Object.freeze({ name, initial, table, step });
}

// moves lists a flow's moves as [from, event, to].
export const moves = (flow) => Object.entries(flow.table).flatMap(([from, edges]) => Object.entries(edges).map(([event, to]) => [from, event, to]));

// pathTo is the shortest event path from the flow's initial state to state,
// by a breadth-first search over the table, or null when it is unreachable.
export function pathTo(flow, state) {
  const paths = new Map([[flow.initial, []]]);
  const queue = [flow.initial];
  while (queue.length) {
    const at = queue.shift();
    for (const [event, to] of Object.entries(flow.table[at])) {
      if (!paths.has(to)) {
        paths.set(to, [...paths.get(at), event]);
        queue.push(to);
      }
    }
  }
  return paths.get(state) ?? null;
}

// The hand-off flow: a gate ceremony or an unlock the UI origin handed off in
// the fragment, #approval=<id> and the rest (ui-states §4.3).
//
//   reading      the begin and the checks run
//   unlockFirst  the vault is locked since the proxy process started, or the
//                hand-off is an unlock: the unlock step
//   ready        what the tap signs and the verb's button
//   prompting    the device's passkey prompt is open
//   finishing    the finish runs
//   done         the outcome, in place of everything, and the way back
//   failed       the finish refused: why, under the button, and Start again;
//                a request that changed since begin reads again instead
//   refused      the page refuses the tap: why, and the way back
//   goingBack    the page leaves for the return path on the UI origin
export const handoffFlow = uiFlow("handoff", "reading", {
  reading: { begun: "ready", refused: "refused", locked: "unlockFirst", unlocked: "goingBack", unread: "readFirst" },
  unlockFirst: { unlocked: "reading", unlockFailed: "unlockFirst" },
  readFirst: { read: "reading" },
  ready: { choose: "ready", tap: "prompting", unread: "readFirst", reauthorize: "reading" },
  prompting: { cancelled: "ready", signed: "finishing" },
  finishing: { finished: "done", locked: "unlockFirst", changed: "reading", refused: "failed", unread: "readFirst" },
  failed: { restart: "reading", reauthorize: "reading" },
  done: { back: "goingBack" },
  refused: { reauthorize: "reading" },
  goingBack: {},
});

// The store-a-key flow: a credential offer scro add-key sent, or a
// credential request scro request-key asked, opened by #offer=<id>,
// #request=<id>, or Review and Add on the Credentials view
// (docs/design/key-onboarding.md §5.3).
//
//   reading        the offer or the request is read, an offer's code derived
//   readFirst      a browser that cannot read the vault's tokens, which the
//                  agents that get the key come from: the read tap
//   waitingForKey  a request with no key yet: the command, a paste field,
//                  a stored credential of the preset to use; for a custom
//                  request, what it proposes in red, a paste field and Reject
//   handedToEdit   Edit credentials of the asking token, the stored one ticked
//   ready          the store screen: the code, the agents, what the tap signs
//   prompting  the device's passkey prompt is open
//   storing    the credential.add, or a batch's credential.add_many, runs
//   done       in place of everything: the credential id, who gets which names
//   failed     the proxy process refused: why, under the button, and Start again
//   rejected   the person rejected a batch or a custom request: nothing of it is stored
//   gone       the offer no longer waits, and the way back
//   dismissed  the person left it; the offer waits until it closes
export const addKeyFlow = uiFlow("addKey", "reading", {
  reading: { offer: "ready", request: "waitingForKey", gone: "gone", unread: "readFirst" },
  readFirst: { read: "reading" },
  waitingForKey: { offer: "ready", pasted: "ready", gone: "gone", useStored: "handedToEdit", reject: "rejected", dismiss: "dismissed" },
  ready: { change: "ready", tap: "prompting", reject: "rejected", dismiss: "dismissed" },
  prompting: { cancelled: "ready", signed: "storing" },
  storing: { stored: "done", refused: "failed" },
  failed: { restart: "reading", reject: "rejected" },
  done: {},
  rejected: {},
  gone: {},
  dismissed: {},
  handedToEdit: {},
});

// The change-credentials flow: a credential request by stored ids from
// `scro request-key ID... [--release ...]`, opened by #request=<id> or
// Review under Waiting (docs/design/credential-prompts.md §5.2).
//
//   reading    the request, tokens and credentials are read
//   readFirst  a browser without a read cookie: the read tap first
//   ready      the Add / Remove / Other boxes and the direct passkey button
//   prompting  the device's passkey prompt is open
//   saving     the token.set_credentials runs
//   done       in place of everything: the token's new list and Done
//   failed     the proxy process refused: why, and Start again
//   rejected   the person rejected the request: nothing changed
//   gone       the request closed or the token's list already matches it
//   dismissed  the person left it; the request waits until it closes
export const changeCredentialsFlow = uiFlow("changeCredentials", "reading", {
  reading: { ready: "ready", gone: "gone", unread: "readFirst" },
  readFirst: { read: "reading" },
  ready: { change: "ready", tap: "prompting", reject: "rejected", gone: "gone", dismiss: "dismissed" },
  prompting: { cancelled: "ready", signed: "saving" },
  saving: { saved: "done", refused: "failed" },
  failed: { restart: "reading", reject: "rejected" },
  done: {},
  rejected: {},
  gone: {},
  dismissed: {},
});

// New-device confirmation and delayed C268 recovery flow (R21).
export const deviceEnrollFlow = uiFlow("deviceEnroll", "checking", {
  checking: {
    needStart: "start",
    waiting: "waiting",
    numberExpired: "numberExpired",
    matchExhausted: "matchExhausted",
    recoveryReady: "recoveryEligible",
    confirmed: "confirmedClaim",
    blocked: "blocked",
    expired: "expired",
    cancel: "cancelled",
    cancelled: "cancelled",
    known: "done",
    refused: "refused",
  },
  start: { tap: "prompting", refused: "refused" },
  prompting: {
    cancelled: "start",
    waiting: "waiting",
    matchExhausted: "matchExhausted",
    recoveryReady: "recoveryEligible",
    refused: "refused",
  },
  waiting: {
    waiting: "waiting",
    refresh: "waiting",
    numberExpired: "numberExpired",
    matchExhausted: "matchExhausted",
    recoveryReady: "recoveryEligible",
    confirmed: "confirmedClaim",
    cancel: "cancelled",
    blocked: "blocked",
    expired: "expired",
  },
  numberExpired: {
    waiting: "waiting",
    numberExpired: "numberExpired",
    refresh: "waiting",
    matchExhausted: "matchExhausted",
    recoveryReady: "recoveryEligible",
    confirmed: "confirmedClaim",
    cancel: "cancelled",
    blocked: "blocked",
    expired: "expired",
  },
  matchExhausted: {
    matchExhausted: "matchExhausted",
    recoveryReady: "recoveryEligible",
    cancel: "cancelled",
    blocked: "blocked",
    expired: "expired",
  },
  recoveryEligible: {
    recoveryReady: "recoveryEligible",
    refresh: "recoveryEligible",
    matchExhausted: "matchExhausted",
    confirmed: "confirmedClaim",
    tapRecovery: "recovering",
    cancel: "cancelled",
    blocked: "blocked",
    expired: "expired",
  },
  recovering: {
    cancelled: "recoveryEligible",
    finished: "done",
    refused: "recoveryEligible",
    blocked: "blocked",
    expired: "expired",
  },
  confirmedClaim: {
    claim: "done",
    blocked: "blocked",
    expired: "expired",
    refused: "refused",
  },
  cancelled: { restart: "start" },
  blocked: {},
  expired: { restart: "start" },
  refused: { retry: "checking" },
  done: {},
});

// Scoped review & known-device number matching / defensive Stop flow (R21).
export const deviceReviewFlow = uiFlow("deviceReview", "loading", {
  loading: {
    confirmer: "reviewing",
    limited: "limited",
    exhausted: "matchExhausted",
    fencedFallback: "fencedPrompt",
    alreadyEnded: "alreadyEnded",
    sessionChanged: "refused",
    refused: "refused",
  },
  reviewing: {
    editNumber: "reviewing",
    mismatch: "mismatch",
    exhausted: "matchExhausted",
    tapConfirm: "confirming",
    fencedFallback: "fencedPrompt",
    requestStop: "confirmingStop",
    alreadyEnded: "alreadyEnded",
    sessionChanged: "refused",
  },
  mismatch: {
    editNumber: "reviewing",
    mismatch: "mismatch",
    exhausted: "matchExhausted",
    tapConfirm: "confirming",
    fencedFallback: "fencedPrompt",
    requestStop: "confirmingStop",
    alreadyEnded: "alreadyEnded",
    sessionChanged: "refused",
  },
  confirming: {
    cancelled: "reviewing",
    confirmed: "confirmed",
    mismatch: "mismatch",
    exhausted: "matchExhausted",
    fencedFallback: "fencedPrompt",
    alreadyEnded: "alreadyEnded",
    sessionChanged: "refused",
    refused: "reviewing",
  },
  limited: {
    fencedFallback: "fencedPrompt",
    requestStop: "confirmingStop",
    alreadyEnded: "alreadyEnded",
    sessionChanged: "refused",
  },
  matchExhausted: {
    fencedFallback: "fencedPrompt",
    requestStop: "confirmingStop",
    alreadyEnded: "alreadyEnded",
    sessionChanged: "refused",
  },
  fencedPrompt: {
    tapRead: "fencedReading",
    sessionChanged: "refused",
    refused: "refused",
  },
  fencedReading: {
    cancelled: "fencedPrompt",
    preview: "fencedPreview",
    limited: "limited",
    exhausted: "matchExhausted",
    alreadyEnded: "alreadyEnded",
    sessionChanged: "refused",
    refused: "refused",
  },
  fencedPreview: {
    fencedFallback: "fencedPrompt",
    requestStop: "confirmingStop",
    alreadyEnded: "alreadyEnded",
    sessionChanged: "refused",
  },
  confirmingStop: {
    back: "reviewing",
    backLimited: "limited",
    backExhausted: "matchExhausted",
    backConfirmed: "confirmed",
    backFenced: "fencedPreview",
    fencedFallback: "fencedPrompt",
    sessionChanged: "refused",
    tapStop: "stopping",
  },
  stopping: {
    cancelled: "confirmingStop",
    fencedFallback: "fencedPrompt",
    stopped: "stopped",
    sessionChanged: "refused",
    refused: "refused",
  },
  confirmed: {
    fencedFallback: "fencedPrompt",
    requestStop: "confirmingStop",
    sessionChanged: "refused",
  },
  stopped: {},
  alreadyEnded: {},
  refused: { retry: "loading" },
});

// Bounded exponential backoff delays for transient post-unlock / startup
// HTTP 503 fence_admission_blocked responses during dashboard reads.
export const STARTUP_ADMISSION_DELAYS_MS = Object.freeze([1000, 2000, 4000, 8000, 8000, 8000, 8000, 8000]);

const NON_TRANSIENT_ADMISSION_RE = /fenced|reset_pending|uninitialized|unrecognized|external fence unreadable|disagrees with staged fence|does not match enforced/i;

export function isTransientAdmissionError(err, { enforcementMode = null, dedicatedView = false } = {}) {
  if (dedicatedView) return false;
  if (!err || err.code !== "fence_admission_blocked" || err.status !== 503) return false;
  if (enforcementMode === "fenced" || enforcementMode === "reset_pending" || enforcementMode === "uninitialized") return false;
  if (typeof err.message === "string" && NON_TRANSIENT_ADMISSION_RE.test(err.message)) return false;
  return true;
}

// What a transient refusal stopped: the page's first load, a refresh of the
// loaded page, or the person's own action. The action's words stay true after
// the vault answers again, since they stay on screen until the person acts.
const ADMISSION_WORDS = Object.freeze({
  startup: "the vault is still finishing startup. Wait a moment, then try again.",
  refresh: "this page could not refresh. Wait a moment, then try again.",
  action: "the vault was not ready for this. Wait a moment, then try again.",
});

export function admissionDisplayMessage(err, stopped = "startup") {
  if (isTransientAdmissionError(err)) return ADMISSION_WORDS[stopped];
  return err && typeof err.message === "string" ? err.message : "";
}

// Explicit state machine for bounded startup admission retries:
//   idle -> waiting -> waiting -> exhausted
//   waiting | exhausted -> idle (on success or manual retry reset)
export function createStartupRetryController(delaysMs = STARTUP_ADMISSION_DELAYS_MS) {
  let state = "idle";
  let attempt = 0;
  return {
    state: () => state,
    attempt: () => attempt,
    onTransientFailure() {
      if (state === "exhausted") return { action: "exhausted", attempt };
      if (attempt < delaysMs.length) {
        const delayMs = delaysMs[attempt];
        attempt += 1;
        state = "waiting";
        return { action: "retry", delayMs, attempt };
      }
      state = "exhausted";
      return { action: "exhausted", attempt };
    },
    reset() {
      state = "idle";
      attempt = 0;
    },
  };
}

function credentialFromAction(item, existing, now, isPut) {
  const base = existing || {
    id: item.id,
    allow: [],
    ask: [],
    deny: [],
    inject: [],
    gate: "",
    group: "",
    env: [],
    placeholder: "",
    folder: "",
    label: "",
    hint: {},
    azure: null,
    updated_at: now,
  };
  const next = {
    ...base,
    id: item.id,
    allow: Array.isArray(item.allow) ? item.allow : base.allow,
    ask: Array.isArray(item.ask) ? item.ask : [],
    deny: Array.isArray(item.deny) ? item.deny : base.deny,
    inject: Array.isArray(item.inject) ? item.inject : base.inject,
    gate: typeof item.gate === "string" ? item.gate : base.gate,
    group: typeof item.group === "string" ? item.group : base.group,
    env: Array.isArray(item.env) ? item.env : base.env,
    placeholder: typeof item.placeholder === "string" ? item.placeholder : (isPut ? "" : base.placeholder),
    folder: typeof item.folder === "string" ? item.folder : "",
    label: typeof item.label === "string" && item.label ? item.label : (existing ? base.label : ""),
    updated_at: now || base.updated_at,
  };
  if (Array.isArray(item.fields)) next.fields = item.fields;
  else delete next.fields;
  if (item.ssh && typeof item.ssh === "object") next.ssh = item.ssh;
  return next;
}

function upsertCredential(creds, item, now, isPut) {
  if (!item || typeof item.id !== "string" || !item.id) return creds;
  const idx = creds.findIndex((c) => c.id === item.id);
  const next = credentialFromAction(item, idx >= 0 ? creds[idx] : null, now, isPut);
  if (idx >= 0) {
    const copy = creds.slice();
    copy[idx] = next;
    return copy;
  }
  return [...creds, next];
}

// applyCredentialAction applies a confirmed credential mutation to the in-memory
// credential list so folder lists, pickers, and rows stay current before the
// confirming refresh finishes. Unhandled action kinds return creds unchanged.
export function applyCredentialAction(creds, action, now = "") {
  if (!Array.isArray(creds) || !action || typeof action.kind !== "string") return creds;
  switch (action.kind) {
    case "credential.set_folder": {
      const moved = new Set(Array.isArray(action.ids) ? action.ids : []);
      if (!moved.size) return creds;
      const folder = typeof action.folder === "string" ? action.folder : "";
      let changed = false;
      const next = creds.map((c) => {
        if (!moved.has(c.id) || (c.folder || "") === folder) return c;
        changed = true;
        return { ...c, folder };
      });
      return changed ? next : creds;
    }
    case "credential.delete": {
      const next = creds.filter((c) => c.id !== action.id);
      return next.length === creds.length ? creds : next;
    }
    case "credential.add":
      return upsertCredential(creds, action, now, false);
    case "credential.add_many": {
      if (!Array.isArray(action.credentials) || !action.credentials.length) return creds;
      let next = creds;
      for (const item of action.credentials) next = upsertCredential(next, item, now, false);
      return next;
    }
    case "credential.put":
      return upsertCredential(creds, action, now, true);
    case "credential.put_many": {
      if (!Array.isArray(action.credentials) || !action.credentials.length) return creds;
      let next = creds;
      for (const item of action.credentials) next = upsertCredential(next, item, now, true);
      return next;
    }
    case "credential.set_label": {
      const label = typeof action.label === "string" ? action.label : "";
      let changed = false;
      const next = creds.map((c) => {
        if (c.id !== action.id || (c.label || "") === label) return c;
        changed = true;
        return { ...c, label };
      });
      return changed ? next : creds;
    }
    case "credential.set_rules": {
      let changed = false;
      const next = creds.map((c) => {
        if (c.id !== action.id) return c;
        changed = true;
        return {
          ...c,
          allow: Array.isArray(action.allow) ? action.allow : c.allow,
          ask: Array.isArray(action.ask) ? action.ask : [],
          deny: Array.isArray(action.deny) ? action.deny : c.deny,
          inject: Array.isArray(action.inject) ? action.inject : c.inject,
          gate: typeof action.gate === "string" ? action.gate : c.gate,
          group: typeof action.group === "string" ? action.group : c.group,
        };
      });
      return changed ? next : creds;
    }
    case "credential.set_env": {
      const env = Array.isArray(action.env) ? action.env : [];
      let changed = false;
      const next = creds.map((c) => {
        if (c.id !== action.id) return c;
        changed = true;
        return { ...c, env };
      });
      return changed ? next : creds;
    }
    default:
      return creds;
  }
}
