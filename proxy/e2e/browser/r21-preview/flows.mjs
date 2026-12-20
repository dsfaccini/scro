// Detached R21 browser preview UI flows (docs/design/ui-states.md §3,
// docs/design/devices-and-notifications.md §1). Pure state tables with zero
// DOM, storage, crypto or network dependencies, kept outside shipped Vault
// (`proxy/internal/admin/assets/`) and Gate (`gate/apps/web/src/`) entry
// points.

export class IllegalTransition extends Error {}

/**
 * Validate a state -> event -> nextState table and return a frozen flow.
 * Matches the uiFlow contract used by the vault page.
 */
export function uiFlow(name, initial, table) {
  if (!(initial in table)) {
    throw new Error(`${name}: no initial state ${initial}`);
  }
  for (const [from, edges] of Object.entries(table)) {
    for (const to of Object.values(edges)) {
      if (!(to in table)) {
        throw new Error(`${name}: ${from} leads to no state ${to}`);
      }
    }
  }
  const step = (state, event) => {
    const to =
      Object.hasOwn(table, state) && Object.hasOwn(table[state], event)
        ? table[state][event]
        : undefined;
    if (to === undefined) {
      throw new IllegalTransition(`ui flow ${name}: no ${event} from ${state}`);
    }
    return to;
  };
  return Object.freeze({ name, initial, table, step });
}

/** List every legal move as [from, event, to]. */
export const moves = (flow) =>
  Object.entries(flow.table).flatMap(([from, edges]) =>
    Object.entries(edges).map(([event, to]) => [from, event, to]),
  );

/** Shortest event path from flow.initial to state, or null if unreachable. */
export function pathTo(flow, state) {
  const paths = new Map([[flow.initial, []]]);
  const queue = [flow.initial];
  while (queue.length > 0) {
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

/**
 * Vault surface: atomic first-passkey setup + first known-device enrollment,
 * including interrupted setup where protected access remains closed.
 */
export const firstSetupEnrollmentFlow = uiFlow("r21FirstSetup", "ready", {
  ready: { tap: "prompting", interrupt: "interrupted" },
  prompting: { cancelled: "ready", signed: "enrolling" },
  enrolling: { finished: "done", interrupted: "interrupted", refused: "ready" },
  interrupted: { retry: "ready" },
  done: {},
});

/**
 * Vault surface: new browser waiting for confirmation from a known device,
 * number expiry, fifth-mismatch exhaustion (matching ended while preserving
 * eligible recovery), delayed 24 h recovery (unlocked and locked vault),
 * single-use claim, terminal outcomes, and missing installation storage.
 */
export const newDevicePendingFlow = uiFlow("r21NewDevicePending", "waiting", {
  waiting: {
    refresh: "waiting",
    numberExpired: "numberExpired",
    matchExhausted: "matchExhausted",
    recoveryReady: "recoveryEligible",
    recoveryLocked: "recoveryLocked",
    confirmed: "confirmedClaim",
    cancel: "cancelled",
    blocked: "blocked",
    expired: "expired",
    storageLost: "storageLost",
  },
  numberExpired: {
    refresh: "waiting",
    matchExhausted: "matchExhausted",
    recoveryReady: "recoveryEligible",
    cancel: "cancelled",
    blocked: "blocked",
    expired: "expired",
  },
  // After 5 wrong comparisons, number matching ends for this attempt: no
  // refresh and no confirmation edge remain, while recovery and cancel stay.
  matchExhausted: {
    recoveryReady: "recoveryEligible",
    recoveryLocked: "recoveryLocked",
    cancel: "cancelled",
    blocked: "blocked",
    expired: "expired",
  },
  recoveryEligible: {
    refresh: "recoveryEligible",
    tapRecovery: "promptingRecovery",
    cancel: "cancelled",
    blocked: "blocked",
    expired: "expired",
    matchExhausted: "matchExhausted",
  },
  recoveryLocked: {
    tapRecovery: "promptingRecovery",
    cancel: "cancelled",
    blocked: "blocked",
    expired: "expired",
  },
  promptingRecovery: {
    cancelled: "recoveryEligible",
    cancelledLocked: "recoveryLocked",
    finished: "confirmedClaim",
    refused: "recoveryEligible",
  },
  confirmedClaim: {
    claim: "resumedApproval",
    blocked: "blocked",
    expired: "expired",
  },
  resumedApproval: {},
  cancelled: { restart: "waiting" },
  blocked: {},
  expired: { restart: "waiting" },
  storageLost: { restart: "waiting" },
});

/**
 * Vault surface: existing known device reviewing a pending sign-in attempt,
 * entering the 6-digit comparison number, handling mismatch and fifth-mismatch
 * exhaustion, confirming with a passkey, or stopping with "This wasn't me".
 */
export const knownDeviceMatchingFlow = uiFlow("r21KnownDeviceMatch", "reviewing", {
  reviewing: {
    editNumber: "reviewing",
    submitWrong: "mismatch",
    submitFifthWrong: "matchExhausted",
    tapConfirm: "promptingConfirm",
    requestStop: "confirmingStop",
    alreadyEnded: "alreadyEnded",
  },
  mismatch: {
    editNumber: "reviewing",
    submitWrong: "mismatch",
    submitFifthWrong: "matchExhausted",
    tapConfirm: "promptingConfirm",
    requestStop: "confirmingStop",
    alreadyEnded: "alreadyEnded",
  },
  promptingConfirm: {
    cancelled: "reviewing",
    signed: "confirmed",
    wrongNumber: "mismatch",
    fifthWrong: "matchExhausted",
    alreadyEnded: "alreadyEnded",
  },
  // Fifth mismatch ends number matching; only defensive Stop or terminal read
  // remain available on this attempt.
  matchExhausted: {
    requestStop: "confirmingStop",
    alreadyEnded: "alreadyEnded",
  },
  confirmingStop: {
    back: "reviewing",
    backExhausted: "matchExhausted",
    confirmStop: "stopped",
    alreadyEnded: "alreadyEnded",
  },
  // "This wasn't me" stays available until the new device claims the result.
  confirmed: {
    requestStop: "confirmingStop",
  },
  stopped: {},
  alreadyEnded: {},
});

/**
 * Gate surface: pending sign-in hand-off (without exposing comparison numbers
 * or sensitive request details), exact saved approval resumption, pending-
 * device scoped Deny, and known-device management (Forget device, Sign out
 * everywhere).
 */
export const gateDeviceSessionFlow = uiFlow("r21GateDeviceSession", "pendingSignIn", {
  pendingSignIn: {
    openVault: "pendingSignIn",
    resumeApproval: "resumedApproval",
    resumeSettled: "resumedApprovalEnded",
    scopedDeny: "scopedDeny",
    showDevices: "deviceList",
    expired: "signInExpired",
    blocked: "signInBlocked",
  },
  resumedApproval: {
    approveHandoff: "resumedApproval",
    deny: "resumedApprovalEnded",
  },
  resumedApprovalEnded: {},
  scopedDeny: {
    confirmDeny: "resumedApprovalEnded",
    cancel: "pendingSignIn",
  },
  deviceList: {
    requestForget: "confirmForget",
    requestSignOutAll: "confirmSignOutAll",
  },
  confirmForget: {
    cancel: "deviceList",
    confirm: "deviceForgotten",
  },
  deviceForgotten: {
    back: "deviceList",
  },
  confirmSignOutAll: {
    cancel: "deviceList",
    confirm: "signedOutEverywhere",
  },
  signedOutEverywhere: {},
  signInExpired: {
    restart: "pendingSignIn",
  },
  signInBlocked: {},
});

export const previewFlows = Object.freeze({
  firstSetup: firstSetupEnrollmentFlow,
  newDevicePending: newDevicePendingFlow,
  knownDeviceMatch: knownDeviceMatchingFlow,
  gateDeviceSession: gateDeviceSessionFlow,
});
