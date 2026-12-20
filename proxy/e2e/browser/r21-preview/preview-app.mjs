// Detached preview controller. Uses synthetic inputs and local in-memory
// transitions only: no network calls, no WebAuthn, no cookies, no storage,
// no real navigation.

import { PREVIEW_SCENARIOS, SCENARIO_BY_ID, SYNTHETIC_ENV } from "./fixtures.mjs";
import { previewFlows } from "./flows.mjs";
import { renderPreviewView } from "./views.mjs";

const mainEl = document.getElementById("main");
const scenarioSelect = document.getElementById("scenario-select");
const textSizeSelect = document.getElementById("text-size-select");
const brandHostEl = document.getElementById("brand-host");
const surfaceCueEl = document.getElementById("surface-cue");

const THEME_COLORS = Object.freeze({
  vault: { light: "#ffffff", dark: "#111111" },
  gate: { light: "#f4f5f7", dark: "#0d1015" },
});

let current = null;

function syncSurfaceMeta(surface) {
  document.documentElement.dataset.surface = surface;
  brandHostEl.textContent = surface === "gate" ? SYNTHETIC_ENV.gateHost : SYNTHETIC_ENV.vaultHost;
  surfaceCueEl.textContent = surface === "gate" ? "Gate preview" : "Vault preview";

  const colors = THEME_COLORS[surface] ?? THEME_COLORS.vault;
  for (const meta of document.querySelectorAll('meta[name="theme-color"]')) {
    const media = meta.getAttribute("media") ?? "";
    if (media.includes("dark")) meta.setAttribute("content", colors.dark);
    else meta.setAttribute("content", colors.light);
  }
}

function cloneData(data) {
  return structuredClone(data);
}

function loadScenario(scenarioId) {
  const scenario = SCENARIO_BY_ID[scenarioId] ?? PREVIEW_SCENARIOS[0];
  const flow = previewFlows[scenario.flowKey];
  current = {
    scenario,
    flow,
    state: scenario.state,
    event: null,
    data: cloneData(scenario.data),
  };
  scenarioSelect.value = scenario.id;
  syncSurfaceMeta(scenario.surface);
  render({ focusHeading: false });
}

function transition(eventName, mutate, { focusHeading = false, focusSelector = null } = {}) {
  const nextState = current.flow.step(current.state, eventName);
  current.state = nextState;
  current.event = eventName;
  if (typeof mutate === "function") mutate(current.data);
  render({ focusHeading, focusSelector });
}

function buildCallbacks() {
  return {
    noop: () => {},
    startSetup: () => {
      transition("tap");
      transition("signed");
      transition("finished", null, { focusHeading: true });
    },
    retrySetup: () => {
      transition("retry", null, { focusHeading: true });
    },
    refreshNumber: () => {
      transition("refresh", (d) => {
        const flipped = d.comparisonNumber === SYNTHETIC_ENV.comparisonNumber;
        d.comparisonNumber = flipped ? SYNTHETIC_ENV.refreshedNumber : SYNTHETIC_ENV.comparisonNumber;
        d.comparisonNumberDisplay = flipped
          ? SYNTHETIC_ENV.refreshedNumberDisplay
          : SYNTHETIC_ENV.comparisonNumberDisplay;
        d.numberExpiresLabel = "00:10 UTC";
      });
    },
    cancelAttempt: () => {
      transition("cancel", null, { focusHeading: true });
    },
    tapRecovery: () => {
      transition("tapRecovery");
      transition("finished", (d) => {
        d.confirmedByLabel = d.recoveryPasskeyName ?? SYNTHETIC_ENV.recoveryPasskeyName;
      }, { focusHeading: true });
    },
    claimResult: () => {
      transition("claim", null, { focusHeading: true });
    },
    restart: () => {
      transition("restart", (d) => {
        d.comparisonNumber = SYNTHETIC_ENV.comparisonNumber;
        d.comparisonNumberDisplay = SYNTHETIC_ENV.comparisonNumberDisplay;
        d.numberExpiresLabel = SYNTHETIC_ENV.numberExpiresLabel;
        d.recoveryEligibleLabel = SYNTHETIC_ENV.recoveryEligibleLabel;
        d.recoveryPasskeyAvailable = true;
        d.deviceLabel = SYNTHETIC_ENV.newDeviceLabel;
      }, { focusHeading: true });
    },
    updateNumber: (raw) => {
      const cleaned = String(raw).replace(/\D/g, "").slice(0, 6);
      current.data.enteredNumber = cleaned;
    },
    submitMatch: () => {
      const entered = String(current.data.enteredNumber ?? "").trim();
      const expected = String(current.data.expectedNumber ?? SYNTHETIC_ENV.comparisonNumber);
      if (entered === expected) {
        transition("tapConfirm");
        transition("signed", null, { focusHeading: true });
        return;
      }
      const maxAttempts = current.data.maxAttempts ?? 5;
      const nextUsed = (current.data.attemptsUsed ?? 0) + 1;
      if (nextUsed >= maxAttempts) {
        transition(
          "submitFifthWrong",
          (d) => {
            d.attemptsUsed = nextUsed;
          },
          { focusHeading: true },
        );
      } else {
        const left = maxAttempts - nextUsed;
        transition(
          "submitWrong",
          (d) => {
            d.attemptsUsed = nextUsed;
            d.errorMessage = `That number does not match. ${left} ${left === 1 ? "try" : "tries"} left.`;
          },
          { focusSelector: "#match-number-input" },
        );
      }
    },
    requestStop: () => {
      current.data.stopReturnExhausted = current.state === "matchExhausted";
      transition("requestStop", null, { focusHeading: true });
    },
    cancelStop: () => {
      transition(current.data.stopReturnExhausted ? "backExhausted" : "back", null, { focusHeading: true });
    },
    confirmStop: () => {
      transition(
        "confirmStop",
        (d) => {
          d.cooldownEndsLabel = d.cooldownEndsLabel ?? SYNTHETIC_ENV.cooldownEndsLabel;
        },
        { focusHeading: true },
      );
    },
    openVault: () => {
      transition("openVault");
    },
    openScopedDeny: () => {
      transition("scopedDeny", null, { focusHeading: true });
    },
    cancelScopedDeny: () => {
      transition("cancel", null, { focusHeading: true });
    },
    confirmScopedDeny: () => {
      transition("confirmDeny", null, { focusHeading: true });
    },
    denyResumed: () => {
      transition("deny", null, { focusHeading: true });
    },
    requestForget: (dev) => {
      transition(
        "requestForget",
        (d) => {
          d.selectedDeviceId = dev.id;
          d.selectedDeviceLabel = dev.label;
        },
        { focusHeading: true },
      );
    },
    cancelForget: () => {
      transition("cancel", null, { focusHeading: true });
    },
    confirmForget: () => {
      transition(
        "confirm",
        (d) => {
          d.devices = (d.devices ?? []).map((item) =>
            item.id === d.selectedDeviceId ? { ...item, canSignIn: false, enrolledAt: null, enrolledBy: null } : item,
          );
        },
        { focusHeading: true },
      );
    },
    requestSignOutAll: () => {
      transition("requestSignOutAll", null, { focusHeading: true });
    },
    cancelSignOutAll: () => {
      transition("cancel", null, { focusHeading: true });
    },
    confirmSignOutAll: () => {
      transition("confirm", null, { focusHeading: true });
    },
    restartGate: () => {
      transition("restart", null, { focusHeading: true });
    },
  };
}

function render({ focusHeading, focusSelector } = {}) {
  const view = renderPreviewView(document, {
    surface: current.scenario.surface,
    flowName: current.flow.name,
    state: current.state,
    event: current.event,
    data: current.data,
    callbacks: buildCallbacks(),
  });
  mainEl.replaceChildren(view);

  if (focusSelector) {
    const target = mainEl.querySelector(focusSelector);
    if (target) target.focus();
  } else if (focusHeading) {
    const heading = mainEl.querySelector("#view-heading");
    if (heading) heading.focus();
  }
}

function init() {
  for (const scenario of PREVIEW_SCENARIOS) {
    const opt = document.createElement("option");
    opt.value = scenario.id;
    opt.textContent = scenario.title;
    scenarioSelect.appendChild(opt);
  }

  const params = new URLSearchParams(window.location.search);
  const mode = params.get("mode");
  if (mode === "capture") {
    document.body.dataset.mode = "capture";
  }

  const textSize = params.get("textSize");
  if (textSize && ["small", "default", "large", "larger"].includes(textSize)) {
    document.documentElement.dataset.textSize = textSize;
    textSizeSelect.value = textSize;
  }

  scenarioSelect.addEventListener("change", () => {
    loadScenario(scenarioSelect.value);
  });

  textSizeSelect.addEventListener("change", () => {
    const val = textSizeSelect.value;
    if (val === "default") delete document.documentElement.dataset.textSize;
    else document.documentElement.dataset.textSize = val;
  });

  const initialId = params.get("scenario") ?? PREVIEW_SCENARIOS[0].id;
  loadScenario(initialId);
}

init();
