// Zero-dependency single-file unit tests for the detached R21 browser preview.
// Run with Node 24+: `node --test proxy/e2e/browser/r21-preview/preview.test.mjs`

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  STRICT_CSP,
  TEST_AXE_PATH,
  closeServer,
  startStaticServer,
  withPreviewSession,
} from "./check-preview-browser.mjs";
import { DESIGN_CAPTURE_IDS, PREVIEW_SCENARIOS, SCENARIO_BY_ID, SYNTHETIC_ENV } from "./fixtures.mjs";
import {
  IllegalTransition,
  firstSetupEnrollmentFlow,
  gateDeviceSessionFlow,
  knownDeviceMatchingFlow,
  moves,
  newDevicePendingFlow,
  pathTo,
  previewFlows,
} from "./flows.mjs";
import { el, renderPreviewView } from "./views.mjs";

// Minimal deterministic virtual DOM so views.mjs can be verified in Node
// without Playwright or JSDOM.
function createMockDocument() {
  class MockText {
    constructor(value) {
      this.nodeType = 3;
      this.textContent = String(value);
    }
  }
  class MockElement {
    constructor(tagName, namespace = null) {
      this.nodeType = 1;
      this.tagName = namespace ? tagName : tagName.toUpperCase();
      this.namespace = namespace;
      this.attributes = new Map();
      this.children = [];
      this.listeners = new Map();
    }
    setAttribute(name, value) {
      this.attributes.set(name, String(value));
    }
    getAttribute(name) {
      return this.attributes.has(name) ? this.attributes.get(name) : null;
    }
    appendChild(child) {
      this.children.push(child);
      return child;
    }
    addEventListener(type, fn) {
      const list = this.listeners.get(type) ?? [];
      list.push(fn);
      this.listeners.set(type, list);
    }
    set textContent(v) {
      this.children = [new MockText(v)];
    }
    get textContent() {
      return this.children.map((c) => c.textContent).join("");
    }
  }
  return {
    createElement: (tag) => new MockElement(tag),
    createElementNS: (ns, tag) => new MockElement(tag, ns),
    createTextNode: (text) => new MockText(text),
  };
}

function walkElements(root, out = []) {
  if (root.nodeType === 1) {
    out.push(root);
    for (const child of root.children) walkElements(child, out);
  }
  return out;
}

function walkTextNodes(root, out = []) {
  if (root.nodeType === 3) out.push(root.textContent);
  else if (root.nodeType === 1) {
    for (const child of root.children) walkTextNodes(child, out);
  }
  return out;
}

describe("R21 detached preview UI flows", () => {
  it("every state in every flow is reachable from initial via pathTo", () => {
    for (const flow of Object.values(previewFlows)) {
      for (const state of Object.keys(flow.table)) {
        const path = pathTo(flow, state);
        assert.notEqual(path, null, `${flow.name}: state ${state} is unreachable`);
        let cur = flow.initial;
        for (const ev of path) cur = flow.step(cur, ev);
        assert.equal(cur, state);
      }
      assert.ok(moves(flow).length > 0, `${flow.name} has moves`);
    }
  });

  it("rejects illegal transitions with IllegalTransition (ui-states R2)", () => {
    assert.throws(() => firstSetupEnrollmentFlow.step("done", "tap"), IllegalTransition);
    assert.throws(() => newDevicePendingFlow.step("blocked", "claim"), IllegalTransition);
    assert.throws(() => knownDeviceMatchingFlow.step("stopped", "tapConfirm"), IllegalTransition);
    assert.throws(() => gateDeviceSessionFlow.step("signedOutEverywhere", "requestForget"), IllegalTransition);
  });

  it("enforces fifth-mismatch exhaustion in both pending and matching flows", () => {
    // New device: after exhaustion, number refresh and confirmation are illegal,
    // while recovery eligibility and cancel remain legal.
    assert.throws(() => newDevicePendingFlow.step("matchExhausted", "refresh"), IllegalTransition);
    assert.throws(() => newDevicePendingFlow.step("matchExhausted", "confirmed"), IllegalTransition);
    assert.equal(newDevicePendingFlow.step("matchExhausted", "recoveryReady"), "recoveryEligible");
    assert.equal(newDevicePendingFlow.step("matchExhausted", "recoveryLocked"), "recoveryLocked");
    assert.equal(newDevicePendingFlow.step("matchExhausted", "cancel"), "cancelled");

    // Known device: after exhaustion, confirming or editing number is illegal,
    // while "This wasn't me" (requestStop) remains legal.
    assert.throws(() => knownDeviceMatchingFlow.step("matchExhausted", "tapConfirm"), IllegalTransition);
    assert.throws(() => knownDeviceMatchingFlow.step("matchExhausted", "editNumber"), IllegalTransition);
    assert.equal(knownDeviceMatchingFlow.step("matchExhausted", "requestStop"), "confirmingStop");
    assert.equal(knownDeviceMatchingFlow.step("confirmingStop", "confirmStop"), "stopped");
  });

  it("keeps 'This wasn't me' available on confirmed state until claimed", () => {
    assert.equal(knownDeviceMatchingFlow.step("confirmed", "requestStop"), "confirmingStop");
  });
});

describe("R21 detached preview synthetic fixtures and DOM invariants", () => {
  it("uses synthetic-only hosts (.invalid) and covers all required Design-review captures", () => {
    assert.match(SYNTHETIC_ENV.vaultHost, /\.invalid$/);
    assert.match(SYNTHETIC_ENV.gateHost, /\.invalid$/);
    assert.ok(DESIGN_CAPTURE_IDS.length >= 9, "covers full Design-review capture list");
    for (const requiredId of [
      "vault-first-setup-enroll",
      "vault-new-device-waiting",
      "vault-new-device-match-exhausted",
      "vault-new-device-recovery-locked",
      "vault-new-device-expired",
      "vault-known-device-matching",
      "vault-known-device-exhausted",
      "vault-known-device-stopped",
      "gate-pending-signin",
      "gate-approval-resumed",
    ]) {
      assert.ok(SCENARIO_BY_ID[requiredId], `missing required scenario ${requiredId}`);
    }
  });

  it("renders every scenario cleanly with zero null text, zero inline styles, valid labels, and zero secret/number leaks", () => {
    const doc = createMockDocument();
    for (const scenario of PREVIEW_SCENARIOS) {
      const flow = previewFlows[scenario.flowKey];
      assert.ok(flow, `unknown flow ${scenario.flowKey}`);
      assert.ok(Object.hasOwn(flow.table, scenario.state), `${scenario.id}: state ${scenario.state} not in ${flow.name}`);

      const root = renderPreviewView(doc, {
        surface: scenario.surface,
        flowName: flow.name,
        state: scenario.state,
        event: null,
        data: structuredClone(scenario.data),
      });

      assert.equal(root.getAttribute("data-surface"), scenario.surface);
      assert.equal(root.getAttribute("data-flow"), flow.name);
      assert.equal(root.getAttribute("data-state"), scenario.state);

      const elements = walkElements(root);
      const texts = walkTextNodes(root);
      const fullText = texts.join(" ");

      // R7: no unchecked null/undefined text nodes.
      for (const t of texts) {
        assert.notEqual(t.trim(), "null", `${scenario.id}: rendered literal 'null'`);
        assert.notEqual(t.trim(), "undefined", `${scenario.id}: rendered literal 'undefined'`);
      }

      // Every view carries an explicit h1 heading for orientation & screen readers.
      const h1s = elements.filter((n) => n.tagName === "H1");
      assert.equal(h1s.length, 1, `${scenario.id}: expected exactly 1 <h1>`);
      assert.ok(h1s[0].textContent.trim().length > 0, `${scenario.id}: empty <h1>`);

      // CSP: zero inline style attributes.
      for (const node of elements) {
        assert.equal(node.getAttribute("style"), null, `${scenario.id}: inline style on <${node.tagName}>`);
      }

      // Direct-WebAuthn Key-Icon Rule: Gate views NEVER render a key glyph.
      const keyIcons = elements.filter((n) => n.getAttribute("data-icon") === "key");
      if (scenario.surface === "gate") {
        assert.equal(keyIcons.length, 0, `${scenario.id}: Gate surface must never render a WebAuthn key icon`);
      }

      // Every button has an accessible name (textContent or aria-label).
      for (const btn of elements.filter((n) => n.tagName === "BUTTON")) {
        const name = (btn.getAttribute("aria-label") ?? btn.textContent).trim();
        assert.ok(name.length > 0, `${scenario.id}: button missing accessible name`);
      }

      // Every input has an explicit associated <label for="...">.
      const labelFors = new Set(
        elements.filter((n) => n.tagName === "LABEL").map((n) => n.getAttribute("for")),
      );
      for (const input of elements.filter((n) => n.tagName === "INPUT")) {
        const id = input.getAttribute("id");
        assert.ok(id && labelFors.has(id), `${scenario.id}: input #${id} lacks explicit <label for>`);
      }

      // Leakage checks: comparison number and sensitive details must never appear
      // in Gate/signed-out/known-device/terminal views.
      for (const forbidden of scenario.forbiddenText ?? []) {
        assert.equal(
          fullText.includes(forbidden),
          false,
          `${scenario.id}: forbidden text "${forbidden}" leaked into rendered view`,
        );
      }
    }
  });

  it("keeps the exact saved request out of both pending views", () => {
    const doc = createMockDocument();
    const resumedApproval = SCENARIO_BY_ID["gate-approval-resumed"].data.approvalId;

    for (const id of ["vault-new-device-waiting", "gate-pending-signin"]) {
      const scenario = SCENARIO_BY_ID[id];
      assert.equal(scenario.data.savedApprovalId, resumedApproval);
      const root = renderPreviewView(doc, {
        surface: scenario.surface,
        flowName: previewFlows[scenario.flowKey].name,
        state: scenario.state,
        data: scenario.data,
      });
      assert.ok(walkTextNodes(root).includes("You’ll return to this request after signing in."));
      for (const element of walkElements(root)) {
        for (const value of element.attributes.values()) {
          assert.ok(!value.includes(resumedApproval), `${id}: approval ID in rendered attributes`);
          assert.ok(!value.includes(SYNTHETIC_ENV.savedApprovalTarget), `${id}: approval target in rendered attributes`);
        }
      }
    }
  });

  it("enforces number-matching input attributes and fifth-mismatch exhaustion DOM controls", () => {
    const doc = createMockDocument();

    // Reviewing state: numeric 6-digit input + Vault passkey Confirm button + Stop button.
    const matchScenario = SCENARIO_BY_ID["vault-known-device-matching"];
    const matchRoot = renderPreviewView(doc, {
      surface: matchScenario.surface,
      flowName: previewFlows[matchScenario.flowKey].name,
      state: matchScenario.state,
      data: structuredClone(matchScenario.data),
    });
    const matchEls = walkElements(matchRoot);
    const input = matchEls.find((n) => n.getAttribute("data-testid") === "r21.match.input");
    assert.ok(input, "matching view has 6-digit number input");
    assert.equal(input.getAttribute("inputmode"), "numeric");
    assert.equal(input.getAttribute("maxlength"), "6");
    assert.equal(input.getAttribute("pattern"), "[0-9]{6}");
    const confirmBtn = matchEls.find((n) => n.getAttribute("data-testid") === "r21.match.submit");
    assert.ok(confirmBtn, "matching view has Confirm sign-in button");
    assert.equal(confirmBtn.getAttribute("data-webauthn-cta"), "true");
    assert.ok(matchEls.find((n) => n.getAttribute("data-testid") === "r21.match.stop"), "matching view has Stop button");

    // Exhausted known-device state: input & Confirm button are removed; Stop remains.
    const exhaustedKnown = SCENARIO_BY_ID["vault-known-device-exhausted"];
    const exhRoot = renderPreviewView(doc, {
      surface: exhaustedKnown.surface,
      flowName: previewFlows[exhaustedKnown.flowKey].name,
      state: exhaustedKnown.state,
      data: structuredClone(exhaustedKnown.data),
    });
    const exhEls = walkElements(exhRoot);
    assert.equal(exhEls.find((n) => n.getAttribute("data-testid") === "r21.match.input"), undefined);
    assert.equal(exhEls.find((n) => n.getAttribute("data-testid") === "r21.match.submit"), undefined);
    assert.ok(exhEls.find((n) => n.getAttribute("data-testid") === "r21.match.stop"));
    assert.ok(exhRoot.textContent.includes(SYNTHETIC_ENV.recoveryEligibleLabel));

    // Exhausted new-device state: no number, no refresh button; recovery deadline & cancel stay.
    const exhaustedNew = SCENARIO_BY_ID["vault-new-device-match-exhausted"];
    const newExhRoot = renderPreviewView(doc, {
      surface: exhaustedNew.surface,
      flowName: previewFlows[exhaustedNew.flowKey].name,
      state: exhaustedNew.state,
      data: structuredClone(exhaustedNew.data),
    });
    const newExhEls = walkElements(newExhRoot);
    assert.equal(newExhEls.find((n) => n.getAttribute("data-testid") === "r21.wait.code"), undefined);
    assert.equal(newExhEls.find((n) => n.getAttribute("data-testid") === "r21.wait.refresh"), undefined);
    assert.ok(newExhEls.find((n) => n.getAttribute("data-testid") === "r21.wait.cancel"));
    assert.ok(newExhRoot.textContent.includes(SYNTHETIC_ENV.recoveryEligibleLabel));

    // Defensive stop outcome shows Lock vault and Sign out everywhere.
    const stoppedScenario = SCENARIO_BY_ID["vault-known-device-stopped"];
    const stoppedRoot = renderPreviewView(doc, {
      surface: stoppedScenario.surface,
      flowName: previewFlows[stoppedScenario.flowKey].name,
      state: stoppedScenario.state,
      data: structuredClone(stoppedScenario.data),
    });
    const stoppedEls = walkElements(stoppedRoot);
    assert.ok(stoppedEls.find((n) => n.getAttribute("data-testid") === "r21.stop.lockVault"));
    assert.ok(stoppedEls.find((n) => n.getAttribute("data-testid") === "r21.stop.signOutEverywhere"));

    // Gate devices view distinguishes Can sign in vs Notices only and keeps Forget + Sign out everywhere.
    const devicesScenario = SCENARIO_BY_ID["gate-devices-list"];
    const devicesRoot = renderPreviewView(doc, {
      surface: devicesScenario.surface,
      flowName: previewFlows[devicesScenario.flowKey].name,
      state: devicesScenario.state,
      data: structuredClone(devicesScenario.data),
    });
    const devicesText = devicesRoot.textContent;
    assert.ok(devicesText.includes("Can sign in"));
    assert.ok(devicesText.includes("Gets notices"));
    assert.ok(devicesText.includes("Notices only"));
    const devicesEls = walkElements(devicesRoot);
    assert.ok(devicesEls.find((n) => n.getAttribute("data-testid") === "r21.devices.signOutEverywhere"));
  });

  it("rejects inline style in el() helper", () => {
    const doc = createMockDocument();
    assert.throws(() => el(doc, "div", { style: "color: red" }), /forbidden by CSP/);
  });
});

describe("R21 preview capture runner server and cleanup", () => {
  it("serves preview assets and test-only same-origin axe script under strict script-src 'self' CSP", async () => {
    assert.match(STRICT_CSP, /(?:^|;\s*)script-src 'self'(?:;|$)/);
    assert.doesNotMatch(STRICT_CSP, /unsafe-inline/);

    const fakeAxe = "window.axe = { run: async () => ({ violations: [] }) };";
    const { server, origin } = await startStaticServer({ axeSource: fakeAxe });
    try {
      const indexRes = await fetch(`${origin}/`);
      assert.equal(indexRes.status, 200);
      assert.equal(indexRes.headers.get("content-security-policy"), STRICT_CSP);
      assert.match(indexRes.headers.get("content-type") ?? "", /^text\/html/);

      const axeRes = await fetch(`${origin}${TEST_AXE_PATH}`);
      assert.equal(axeRes.status, 200);
      assert.equal(axeRes.headers.get("content-security-policy"), STRICT_CSP);
      assert.equal(axeRes.headers.get("content-type"), "text/javascript; charset=utf-8");
      assert.equal(axeRes.headers.get("x-content-type-options"), "nosniff");
      assert.equal(await axeRes.text(), fakeAxe);

      const missingRes = await fetch(`${origin}/does-not-exist.js`);
      assert.equal(missingRes.status, 404);
    } finally {
      await closeServer(server);
    }
  });

  it("closes the fixture server when Chromium launch fails", async () => {
    let startedServer = null;
    let startedOrigin = null;
    let bodyRan = false;
    await assert.rejects(
      withPreviewSession(
        {
          axeSource: "// synthetic axe",
          launchBrowser: async ({ server, origin }) => {
            startedServer = server;
            startedOrigin = origin;
            assert.equal(server.listening, true);
            throw new Error("synthetic chromium launch failure");
          },
        },
        async () => {
          bodyRan = true;
        },
      ),
      /synthetic chromium launch failure/,
    );
    assert.equal(bodyRan, false);
    assert.ok(startedServer);
    assert.equal(startedServer.listening, false);
    await assert.rejects(fetch(`${startedOrigin}/`));
  });
});
