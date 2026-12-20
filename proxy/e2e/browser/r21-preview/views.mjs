// Pure DOM view renderers for the detached R21 browser preview.
// - Safe DOM construction only (createElement/createElementNS/textContent;
//   zero innerHTML, zero unchecked null children per ui-states.md R7, zero
//   inline styles for self-only CSP).
// - Enforces docs/design/design-system.md:
//   * Direct-WebAuthn Key-Icon Rule: key glyph ONLY on Vault buttons that
//     directly start a WebAuthn passkey ceremony, NEVER on Gate hand-off buttons.
//   * Text on screen: terse actionable copy, explanations tucked into
//     details.about or details.help.
//   * One state, one view (R1): controls exist only in states that can act.
//   * Five-mismatch limit: fifth mismatch removes number input/refresh/confirm
//     while preserving eligible recovery status and "This wasn't me".

const SVG_NS = "http://www.w3.org/2000/svg";
const SAVED_REQUEST_RETURN = "You’ll return to this request after signing in.";

/** Create an element, skipping null/undefined/false children (ui-states R7). */
export function el(doc, tag, attrs = {}, ...children) {
  const node = doc.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "style") {
      throw new Error("inline style attributes are forbidden by CSP");
    }
    if (k === "className") {
      node.setAttribute("class", v);
    } else if (k === "text") {
      node.textContent = String(v);
    } else if (k.startsWith("on") && typeof v === "function") {
      node.addEventListener(k.slice(2).toLowerCase(), v);
    } else if (v === true) {
      node.setAttribute(k, "");
    } else {
      node.setAttribute(k, String(v));
    }
  }
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    if (typeof child === "string" || typeof child === "number") {
      node.appendChild(doc.createTextNode(String(child)));
    } else {
      node.appendChild(child);
    }
  }
  return node;
}

function svgIcon(doc, kind) {
  const svg = doc.createElementNS(SVG_NS, "svg");
  svg.setAttribute("class", "icon");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "2");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("focusable", "false");

  const add = (tag, attrs) => {
    const child = doc.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) child.setAttribute(k, String(v));
    svg.appendChild(child);
  };

  if (kind === "key") {
    svg.setAttribute("data-icon", "key");
    add("circle", { cx: 8, cy: 15, r: 4 });
    add("path", { d: "M11 12l9-9M17 6l3 3M15 8l2 2" });
  } else if (kind === "info") {
    add("circle", { cx: 12, cy: 12, r: 9 });
    add("path", { d: "M12 11v5M12 8h.01" });
  } else if (kind === "alert") {
    add("path", { d: "M10.3 3.9 1.8 18.4A2 2 0 0 0 3.5 21h17a2 2 0 0 0 1.7-2.6L13.7 3.9a2 2 0 0 0-3.4 0Z" });
    add("path", { d: "M12 9v4M12 17h.01" });
  }
  return svg;
}

function aboutHint(doc, label, paragraphs) {
  return el(
    doc,
    "details",
    { className: "about" },
    el(doc, "summary", { "aria-label": label }, svgIcon(doc, "info")),
    el(
      doc,
      "div",
      { className: "about-body stack-sm" },
      ...paragraphs.map((text) => el(doc, "p", {}, text)),
    ),
  );
}

function helpFold(doc, summary, paragraphs) {
  return el(
    doc,
    "details",
    { className: "help" },
    el(doc, "summary", {}, summary),
    el(
      doc,
      "div",
      { className: "help-body stack-sm" },
      ...paragraphs.map((text) => el(doc, "p", {}, text)),
    ),
  );
}

function factList(doc, rows) {
  const items = [];
  for (const [label, value, mono] of rows) {
    if (value === null || value === undefined) continue;
    items.push(el(doc, "dt", {}, label));
    items.push(
      el(
        doc,
        "dd",
        {
          className: mono ? "mono" : undefined,
          translate: mono ? "no" : undefined,
        },
        value,
      ),
    );
  }
  return el(doc, "dl", { className: "facts" }, ...items);
}

function titleRow(doc, id, headingText, aboutLabel, aboutParagraphs) {
  return el(
    doc,
    "div",
    { className: "title-row" },
    el(doc, "h1", { id, tabindex: "-1" }, headingText),
    aboutLabel ? aboutHint(doc, aboutLabel, aboutParagraphs) : null,
  );
}

function vaultPasskeyButton(doc, { id, testId, label, variant = "primary", disabled = false, onClick }) {
  return el(
    doc,
    "button",
    {
      type: "button",
      id,
      "data-testid": testId,
      "data-webauthn-cta": "true",
      className: `btn btn-${variant} btn-block`,
      disabled,
      onClick,
    },
    svgIcon(doc, "key"),
    label,
  );
}

function plainButton(doc, { id, testId, label, variant = "secondary", block = true, disabled = false, icon, onClick }) {
  const classes = ["btn"];
  if (variant !== "secondary") classes.push(`btn-${variant}`);
  if (block) classes.push("btn-block");
  return el(
    doc,
    "button",
    {
      type: "button",
      id,
      "data-testid": testId,
      className: classes.join(" "),
      disabled,
      onClick,
    },
    icon ? svgIcon(doc, icon) : null,
    label,
  );
}

function banner(doc, { tone, title, body, testId, alert = false }) {
  const cls = tone ? `banner banner-${tone}` : "banner";
  return el(
    doc,
    "div",
    {
      className: cls,
      "data-testid": testId,
      role: alert ? "alert" : "status",
    },
    title ? el(doc, "p", { className: "banner-title" }, title) : null,
    body ? el(doc, "p", {}, body) : null,
  );
}

/**
 * Render the detached view for the given flow, state, and synthetic payload.
 * Returns a <section> element with `data-flow`, `data-state`, and optional
 * `data-event` attributes, ready to mount into <main>.
 */
export function renderPreviewView(doc, { surface, flowName, state, event, data, callbacks = {} }) {
  const call = (name, arg) => () => {
    if (typeof callbacks[name] === "function") callbacks[name](arg);
  };

  let content;
  if (flowName === "r21FirstSetup") {
    content = renderFirstSetup(doc, state, data, call);
  } else if (flowName === "r21NewDevicePending") {
    content = renderNewDevicePending(doc, state, data, call);
  } else if (flowName === "r21KnownDeviceMatch") {
    content = renderKnownDeviceMatch(doc, state, data, call, callbacks);
  } else if (flowName === "r21GateDeviceSession") {
    content = renderGateDeviceSession(doc, state, data, call);
  } else {
    throw new Error(`unknown preview flow: ${flowName}`);
  }

  return el(
    doc,
    "section",
    {
      className: "stack",
      "data-surface": surface,
      "data-flow": flowName,
      "data-state": state,
      "data-event": event ?? undefined,
      "aria-labelledby": "view-heading",
    },
    content,
  );
}

function renderFirstSetup(doc, state, data, call) {
  if (state === "ready" || state === "prompting" || state === "enrolling") {
    const busy = state !== "ready";
    return el(
      doc,
      "div",
      { className: "card stack" },
      titleRow(doc, "view-heading", "Set up the vault", "About first-device setup", [
        "First-passkey setup enrolls this browser as your first known device in one step.",
        "Future sign-ins from another browser require confirmation from a known device or a recovery passkey after 24 hours.",
      ]),
      factList(doc, [
        ["Authorization", data.setupMode === "hosted-claim" ? "Hosted claim link" : "One-time setup code", false],
        ["First known device", data.deviceLabel, false],
      ]),
      el(
        doc,
        "div",
        { className: "field" },
        el(doc, "label", { for: "setup-passkey-name" }, "Name for this passkey"),
        el(doc, "input", {
          id: "setup-passkey-name",
          className: "text-input",
          type: "text",
          value: data.passkeyName ?? "",
          autocomplete: "off",
          "data-testid": "r21.setup.name",
          disabled: busy,
        }),
      ),
      busy
        ? banner(doc, {
            tone: "allow",
            title: state === "prompting" ? "Follow your device's passkey prompt." : "Enrolling passkey and device…",
            testId: "r21.setup.busy",
          })
        : null,
      el(
        doc,
        "div",
        { className: "actions" },
        vaultPasskeyButton(doc, {
          id: "setup-submit",
          testId: "r21.setup.submit",
          label: busy ? "Setting up…" : "Create passkey and enroll device",
          disabled: busy,
          onClick: call("startSetup"),
        }),
      ),
      helpFold(doc, "Next step after setup", [
        "Add a separate device-bound recovery passkey once setup finishes so you can recover if you lose every known device.",
      ]),
    );
  }

  if (state === "interrupted") {
    return el(
      doc,
      "div",
      { className: "card stack" },
      titleRow(doc, "view-heading", "Setup did not finish", "About interrupted setup", [
        "No partial passkey or unverified device gains access if setup stops midway.",
      ]),
      banner(doc, {
        tone: "warn",
        title: "Protected access stays closed.",
        body: data.reason,
        testId: "r21.setup.interrupted",
        alert: true,
      }),
      el(
        doc,
        "div",
        { className: "actions" },
        plainButton(doc, {
          id: "setup-retry",
          testId: "r21.setup.retry",
          label: "Try setup again",
          variant: "primary",
          onClick: call("retrySetup"),
        }),
      ),
    );
  }

  return el(
    doc,
    "div",
    { className: "card stack" },
    titleRow(doc, "view-heading", "Vault ready"),
    banner(doc, {
      tone: "allow",
      title: "Passkey created and this browser is now a known device.",
      body: "Known-device confirmation is on for new browsers.",
      testId: "r21.setup.done",
    }),
    factList(doc, [
      ["Passkey", data.passkeyName, false],
      ["Known device", data.deviceLabel, false],
    ]),
    el(
      doc,
      "div",
      { className: "actions" },
      plainButton(doc, {
        id: "setup-add-recovery",
        testId: "r21.setup.addRecovery",
        label: "Add a recovery passkey",
        variant: "primary",
        onClick: call("noop"),
      }),
    ),
  );
}

function renderNewDevicePending(doc, state, data, call) {
  if (state === "waiting") {
    return el(
      doc,
      "div",
      { className: "card stack" },
      titleRow(doc, "view-heading", "Confirm on another device", "About confirming a new device", [
        "Enter this six-digit number on a device that is already known to scro, then tap with a current passkey.",
        "This number appears only on this screen and expires after 5 minutes.",
      ]),
      data.noSecurityDestinations
        ? banner(doc, {
            tone: "warn",
            title: "No security notification destination is configured.",
            body: `Open scro on a known device to confirm, or wait for recovery at ${data.recoveryEligibleLabel}.`,
            testId: "r21.wait.noDestinations",
          })
        : null,
      el(
        doc,
        "div",
        { className: "match-code-box", "data-testid": "r21.wait.codeBox" },
        el(doc, "span", { className: "small muted" }, "Comparison number"),
        el(
          doc,
          "p",
          {
            className: "match-code",
            "data-testid": "r21.wait.code",
            translate: "no",
          },
          data.comparisonNumberDisplay,
        ),
        el(
          doc,
          "p",
          { className: "small muted tabular", "data-testid": "r21.wait.numberExpiry" },
          `Expires at ${data.numberExpiresLabel}`,
        ),
      ),
      factList(doc, [
        ["This browser", data.deviceLabel, false],
        [
          "Recovery eligible",
          data.recoveryPasskeyAvailable ? data.recoveryEligibleLabel : "No recovery passkey enrolled",
          true,
        ],
        ["Held request", data.savedApprovalId ? SAVED_REQUEST_RETURN : null, false],
      ]),
      el(
        doc,
        "div",
        { className: "actions" },
        plainButton(doc, {
          id: "wait-refresh-number",
          testId: "r21.wait.refresh",
          label: "Show a new number",
          variant: "secondary",
          onClick: call("refreshNumber"),
        }),
        plainButton(doc, {
          id: "wait-cancel",
          testId: "r21.wait.cancel",
          label: "Cancel sign-in",
          variant: "danger-outline",
          onClick: call("cancelAttempt"),
        }),
      ),
    );
  }

  if (state === "numberExpired") {
    return el(
      doc,
      "div",
      { className: "card stack" },
      titleRow(doc, "view-heading", "Comparison number expired", "About expired numbers", [
        "Each number works for 5 minutes. Showing a new number keeps your original 24-hour recovery time.",
      ]),
      banner(doc, {
        tone: "warn",
        title: "Your sign-in is still waiting.",
        body: `Recovery eligible at ${data.recoveryEligibleLabel}.`,
        testId: "r21.wait.numberExpired",
      }),
      el(
        doc,
        "div",
        { className: "actions" },
        plainButton(doc, {
          id: "wait-new-number",
          testId: "r21.wait.refresh",
          label: "Show a new number",
          variant: "primary",
          onClick: call("refreshNumber"),
        }),
        plainButton(doc, {
          id: "wait-cancel",
          testId: "r21.wait.cancel",
          label: "Cancel sign-in",
          variant: "danger-outline",
          onClick: call("cancelAttempt"),
        }),
      ),
    );
  }

  if (state === "matchExhausted") {
    return el(
      doc,
      "div",
      { className: "card stack" },
      titleRow(doc, "view-heading", "Number matching ended", "About matching limits", [
        "Five incorrect numbers end matching for this attempt so guesses cannot continue. Your original 24-hour recovery clock stays in place.",
      ]),
      banner(doc, {
        tone: "warn",
        title: "This attempt can no longer be confirmed by number.",
        body: data.recoveryPasskeyAvailable
          ? `Use your enrolled recovery passkey starting ${data.recoveryEligibleLabel}.`
          : "No recovery passkey was enrolled when this attempt began. Start a new sign-in from a known device.",
        testId: "r21.exhausted.banner",
        alert: true,
      }),
      factList(doc, [
        ["This browser", data.deviceLabel, false],
        ["Recovery eligible", data.recoveryPasskeyAvailable ? data.recoveryEligibleLabel : "Unavailable", true],
        ["Attempt expires", data.attemptExpiresLabel, true],
      ]),
      el(
        doc,
        "div",
        { className: "actions" },
        plainButton(doc, {
          id: "exhausted-cancel",
          testId: "r21.wait.cancel",
          label: "Cancel sign-in",
          variant: "danger-outline",
          onClick: call("cancelAttempt"),
        }),
      ),
    );
  }

  if (state === "recoveryEligible" || state === "recoveryLocked" || state === "promptingRecovery") {
    const busy = state === "promptingRecovery";
    const locked = state === "recoveryLocked" || Boolean(data.vaultLocked);
    return el(
      doc,
      "div",
      { className: "card stack" },
      titleRow(doc, "view-heading", "Use recovery passkey", "About recovery enrollment", [
        "After 24 hours, an independent device-bound recovery passkey already enrolled before this attempt started can authorize this browser.",
        "This enrolls the device only. Unlock and approvals keep their own passkey checks.",
      ]),
      locked
        ? banner(doc, {
            tone: "warn",
            title: "The vault stays locked during recovery.",
            body: "Verifying your recovery passkey enrolls this browser without unlocking the vault or releasing stored credentials.",
            testId: "r21.recovery.lockedBanner",
          })
        : null,
      factList(doc, [
        ["Recovery passkey", data.recoveryPasskeyName ?? "Enrolled recovery passkey", false],
        ["This browser", data.deviceLabel, false],
        ["Attempt expires", data.attemptExpiresLabel, true],
      ]),
      el(
        doc,
        "div",
        { className: "actions" },
        vaultPasskeyButton(doc, {
          id: "recovery-tap",
          testId: "r21.recovery.submit",
          label: busy ? "Follow your device's passkey prompt…" : "Use recovery passkey",
          disabled: busy,
          onClick: call("tapRecovery"),
        }),
        plainButton(doc, {
          id: "recovery-cancel",
          testId: "r21.wait.cancel",
          label: "Cancel sign-in",
          variant: "danger-outline",
          disabled: busy,
          onClick: call("cancelAttempt"),
        }),
      ),
    );
  }

  if (state === "confirmedClaim") {
    return el(
      doc,
      "div",
      { className: "card stack" },
      titleRow(doc, "view-heading", "Confirmed on another device"),
      banner(doc, {
        tone: "allow",
        title: `Confirmed by ${data.confirmedByLabel}.`,
        body: "Finish sign-in on this browser to claim the confirmation once.",
        testId: "r21.claim.banner",
      }),
      factList(doc, [["Return to", data.savedReturnLabel ?? "scro overview", false]]),
      el(
        doc,
        "div",
        { className: "actions" },
        plainButton(doc, {
          id: "claim-finish",
          testId: "r21.claim.submit",
          label: "Finish sign-in",
          variant: "primary",
          onClick: call("claimResult"),
        }),
      ),
    );
  }

  if (state === "cancelled") {
    return el(
      doc,
      "div",
      { className: "card stack" },
      titleRow(doc, "view-heading", "Sign-in cancelled"),
      banner(doc, {
        title: "This sign-in attempt was cancelled.",
        body: "This browser was not enrolled.",
        testId: "r21.cancelled.banner",
      }),
      el(
        doc,
        "div",
        { className: "actions" },
        plainButton(doc, {
          id: "cancelled-restart",
          testId: "r21.restart",
          label: "Sign in again",
          variant: "primary",
          onClick: call("restart"),
        }),
      ),
    );
  }

  if (state === "blocked") {
    return el(
      doc,
      "div",
      { className: "card stack" },
      titleRow(doc, "view-heading", "Sign-in blocked"),
      banner(doc, {
        tone: "danger",
        title: "Stopped from another device.",
        body: `This device cannot enroll from this attempt. Recovery fallback is paused until ${data.cooldownEndsLabel}.`,
        testId: "r21.blocked.banner",
        alert: true,
      }),
      helpFold(doc, "What you can do", [
        "If this was you, sign in on an existing known device or wait for the cooldown to end.",
      ]),
    );
  }

  if (state === "expired") {
    return el(
      doc,
      "div",
      { className: "card stack" },
      titleRow(doc, "view-heading", "Sign-in expired"),
      banner(doc, {
        tone: "warn",
        title: "This pending sign-in expired.",
        body: `Ended at ${data.endedLabel}. Start a new sign-in to try again.`,
        testId: "r21.expired.banner",
      }),
      el(
        doc,
        "div",
        { className: "actions" },
        plainButton(doc, {
          id: "expired-restart",
          testId: "r21.restart",
          label: "Sign in again",
          variant: "primary",
          onClick: call("restart"),
        }),
      ),
    );
  }

  if (state === "storageLost") {
    return el(
      doc,
      "div",
      { className: "card stack" },
      titleRow(doc, "view-heading", "Browser not recognized", "About browser recognition", [
        "Clearing site storage or restoring a browser profile removes its device key. Confirm the browser again on a known device.",
      ]),
      banner(doc, {
        tone: "warn",
        title: "This browser needs confirmation again.",
        body: "No protected pages open until enrollment finishes.",
        testId: "r21.storageLost.banner",
      }),
      el(
        doc,
        "div",
        { className: "actions" },
        plainButton(doc, {
          id: "storage-restart",
          testId: "r21.restart",
          label: "Start sign-in confirmation",
          variant: "primary",
          onClick: call("restart"),
        }),
      ),
    );
  }

  return el(
    doc,
    "div",
    { className: "card stack" },
    titleRow(doc, "view-heading", "Sign-in complete"),
    banner(doc, {
      tone: "allow",
      title: "This browser is now a known device.",
      testId: "r21.wait.resumed",
    }),
  );
}

function renderKnownDeviceMatch(doc, state, data, call, callbacks) {
  if (state === "reviewing" || state === "mismatch" || state === "promptingConfirm") {
    const busy = state === "promptingConfirm";
    const isMismatch = state === "mismatch";
    const remaining = Math.max(0, (data.maxAttempts ?? 5) - (data.attemptsUsed ?? 0));
    return el(
      doc,
      "div",
      { className: "card stack" },
      titleRow(doc, "view-heading", "Confirm new sign-in", "About confirming sign-in", [
        "Check that you started this sign-in, enter the six-digit number shown on the new screen, and tap with your passkey.",
        "If you did not start it, choose This wasn't me to stop it and block that device.",
      ]),
      factList(doc, [
        ["Device", data.requestingDeviceLabel, false],
        ["Started", data.attemptTimeLabel, true],
      ]),
      el(
        doc,
        "div",
        { className: "field" },
        el(doc, "label", { for: "match-number-input" }, "Six-digit number from the new device"),
        el(doc, "input", {
          id: "match-number-input",
          name: "match_number",
          className: "code-input",
          type: "text",
          inputmode: "numeric",
          autocomplete: "one-time-code",
          pattern: "[0-9]{6}",
          maxlength: "6",
          placeholder: "000000",
          value: data.enteredNumber ?? "",
          disabled: busy,
          "aria-invalid": isMismatch ? "true" : undefined,
          "aria-describedby": isMismatch ? "match-number-error" : "match-number-hint",
          "data-testid": "r21.match.input",
          onInput: (ev) => {
            if (typeof callbacks.updateNumber === "function") {
              callbacks.updateNumber(ev.target.value);
            }
          },
        }),
        isMismatch
          ? el(
              doc,
              "p",
              {
                id: "match-number-error",
                className: "field-error",
                role: "alert",
                "data-testid": "r21.match.error",
              },
              data.errorMessage ?? `That number does not match. ${remaining} tries left.`,
            )
          : el(
              doc,
              "p",
              { id: "match-number-hint", className: "small muted" },
              "Enter the 6 digits shown on the other screen.",
            ),
      ),
      el(
        doc,
        "div",
        { className: "actions" },
        vaultPasskeyButton(doc, {
          id: "match-confirm",
          testId: "r21.match.submit",
          label: busy ? "Follow your device's passkey prompt…" : "Confirm sign-in",
          variant: "approve",
          disabled: busy,
          onClick: call("submitMatch"),
        }),
        plainButton(doc, {
          id: "match-stop",
          testId: "r21.match.stop",
          label: "This wasn't me",
          variant: "danger-outline",
          icon: "alert",
          disabled: busy,
          onClick: call("requestStop"),
        }),
      ),
    );
  }

  if (state === "matchExhausted") {
    return el(
      doc,
      "div",
      { className: "card stack" },
      titleRow(doc, "view-heading", "Number matching ended", "About matching limits", [
        "Five wrong numbers stopped number matching for this sign-in attempt. You can still stop the entire attempt below.",
      ]),
      factList(doc, [
        ["Device", data.requestingDeviceLabel, false],
        ["Started", data.attemptTimeLabel, true],
        [
          "Recovery status",
          data.recoveryPasskeyAvailable
            ? `Eligible at ${data.recoveryEligibleLabel}`
            : "No recovery passkey enrolled",
          true,
        ],
      ]),
      banner(doc, {
        tone: "warn",
        title: "Matching is closed for this attempt.",
        body: "No new number can be issued or confirmed. Stop the attempt if you do not recognize it.",
        testId: "r21.exhausted.banner",
        alert: true,
      }),
      el(
        doc,
        "div",
        { className: "actions" },
        plainButton(doc, {
          id: "exhausted-stop",
          testId: "r21.match.stop",
          label: "This wasn't me",
          variant: "danger",
          icon: "alert",
          onClick: call("requestStop"),
        }),
      ),
    );
  }

  if (state === "confirmingStop") {
    return el(
      doc,
      "div",
      { className: "card stack" },
      titleRow(doc, "view-heading", "Stop this sign-in?"),
      banner(doc, {
        tone: "danger",
        title: "This cancels the attempt and blocks that device from enrolling.",
        body: "Any unspent confirmation or hand-off code is invalidated at once.",
        testId: "r21.stop.confirmBanner",
      }),
      factList(doc, [
        ["Device", data.requestingDeviceLabel, false],
        ["Started", data.attemptTimeLabel, true],
      ]),
      el(
        doc,
        "div",
        { className: "actions-pair" },
        plainButton(doc, {
          id: "stop-cancel",
          testId: "r21.stop.back",
          label: "Cancel",
          variant: "secondary",
          onClick: call("cancelStop"),
        }),
        plainButton(doc, {
          id: "stop-confirm",
          testId: "r21.stop.confirm",
          label: "Stop sign-in",
          variant: "danger",
          icon: "alert",
          onClick: call("confirmStop"),
        }),
      ),
    );
  }

  if (state === "confirmed") {
    return el(
      doc,
      "div",
      { className: "card stack" },
      titleRow(doc, "view-heading", "Sign-in confirmed"),
      banner(doc, {
        tone: "allow",
        title: `${data.requestingDeviceLabel} can finish signing in.`,
        body: "You can still stop it below until the new device claims the result.",
        testId: "r21.match.confirmed",
      }),
      el(
        doc,
        "div",
        { className: "actions" },
        plainButton(doc, {
          id: "confirmed-stop",
          testId: "r21.match.stop",
          label: "This wasn't me",
          variant: "danger-outline",
          icon: "alert",
          onClick: call("requestStop"),
        }),
      ),
    );
  }

  if (state === "stopped") {
    return el(
      doc,
      "div",
      { className: "card stack" },
      titleRow(doc, "view-heading", "Sign-in stopped"),
      banner(doc, {
        tone: "danger",
        title: "Attempt cancelled and device blocked.",
        body: `Recovery fallback for that passkey is paused until ${data.cooldownEndsLabel}.`,
        testId: "r21.stop.doneBanner",
        alert: true,
      }),
      factList(doc, [
        ["Blocked device", data.requestingDeviceLabel, false],
        ["Started", data.attemptTimeLabel, true],
      ]),
      el(
        doc,
        "div",
        { className: "actions" },
        plainButton(doc, {
          id: "stopped-lock-vault",
          testId: "r21.stop.lockVault",
          label: "Lock vault",
          variant: "danger",
          icon: "alert",
          onClick: call("noop"),
        }),
        plainButton(doc, {
          id: "stopped-sign-out-all",
          testId: "r21.stop.signOutEverywhere",
          label: "Sign out everywhere",
          variant: "danger-outline",
          onClick: call("noop"),
        }),
      ),
    );
  }

  return el(
    doc,
    "div",
    { className: "card stack" },
    titleRow(doc, "view-heading", "Sign-in already ended"),
    banner(doc, {
      title: "This sign-in attempt is no longer pending.",
      body: "No confirmation is needed.",
      testId: "r21.match.alreadyEnded",
    }),
    el(
      doc,
      "div",
      { className: "actions" },
      plainButton(doc, {
        id: "ended-back",
        testId: "r21.match.back",
        label: "Back to scro",
        variant: "secondary",
        onClick: call("noop"),
      }),
    ),
  );
}

function renderGateDeviceSession(doc, state, data, call) {
  if (state === "pendingSignIn") {
    return el(
      doc,
      "div",
      { className: "card stack" },
      titleRow(doc, "view-heading", "Waiting for device confirmation", "About pending sign-in", [
        "Finish confirming this browser on the vault page. Your Gate session stays held until a known device confirms.",
      ]),
      data.fromApproval
        ? banner(doc, {
            tone: "warn",
            title: "An approval is waiting once you finish signing in.",
            body: SAVED_REQUEST_RETURN,
            testId: "r21.gate.pendingBanner",
          })
        : null,
      // Gate NEVER shows a WebAuthn key icon on hand-off buttons.
      el(
        doc,
        "div",
        { className: "actions" },
        plainButton(doc, {
          id: "gate-open-vault",
          testId: "r21.gate.openVault",
          label: "Open vault page",
          variant: "primary",
          onClick: call("openVault"),
        }),
        data.fromApproval
          ? plainButton(doc, {
              id: "gate-scoped-deny",
              testId: "r21.gate.scopedDeny",
              label: "Deny this request without signing in",
              variant: "danger-outline",
              onClick: call("openScopedDeny"),
            })
          : null,
      ),
      helpFold(doc, "Why is this held?", [
        "New browsers do not receive a Gate session or request details until confirmed on a known device.",
      ]),
    );
  }

  if (state === "resumedApproval") {
    return el(
      doc,
      "div",
      { className: "stack" },
      banner(doc, {
        tone: "allow",
        title: data.resumedNote,
        testId: "r21.gate.resumedBanner",
      }),
      el(
        doc,
        "div",
        { className: "card stack" },
        titleRow(doc, "view-heading", `Approve ${data.action}`),
        factList(doc, [
          ["Target", data.target, true],
          ["Agent", data.agent, true],
          ["Approval", data.approvalId, true],
        ]),
        // Gate approval hand-off: NO key icon; Approve and Deny same size.
        el(
          doc,
          "div",
          { className: "actions-pair" },
          plainButton(doc, {
            id: "gate-approve",
            testId: "r21.gate.approve",
            label: "Review and approve",
            variant: "approve",
            onClick: call("noop"),
          }),
          plainButton(doc, {
            id: "gate-deny",
            testId: "r21.gate.deny",
            label: "Deny",
            variant: "danger-outline",
            onClick: call("denyResumed"),
          }),
        ),
      ),
    );
  }

  if (state === "resumedApprovalEnded") {
    return el(
      doc,
      "div",
      { className: "card stack" },
      titleRow(doc, "view-heading", "Request ended"),
      banner(doc, {
        title: "This approval is no longer waiting.",
        body: "Nothing was approved.",
        testId: "r21.gate.endedBanner",
      }),
      el(
        doc,
        "div",
        { className: "actions" },
        plainButton(doc, {
          id: "gate-back-now",
          testId: "r21.gate.backNow",
          label: "Back to approvals",
          variant: "secondary",
          onClick: call("noop"),
        }),
      ),
    );
  }

  if (state === "scopedDeny") {
    return el(
      doc,
      "div",
      { className: "card stack" },
      titleRow(doc, "view-heading", "Deny linked approval", "About denying from an unconfirmed browser", [
        "Denying narrows access, so you can deny a linked request after a passkey check even before this browser is confirmed.",
      ]),
      factList(doc, [["Approval", data.approvalId, true]]),
      el(
        doc,
        "div",
        { className: "actions-pair" },
        plainButton(doc, {
          id: "scoped-deny-cancel",
          testId: "r21.gate.scopedDenyCancel",
          label: "Back",
          variant: "secondary",
          onClick: call("cancelScopedDeny"),
        }),
        plainButton(doc, {
          id: "scoped-deny-confirm",
          testId: "r21.gate.scopedDenyConfirm",
          label: "Deny on vault page",
          variant: "danger",
          icon: "alert",
          onClick: call("confirmScopedDeny"),
        }),
      ),
    );
  }

  if (state === "deviceList" || state === "confirmForget" || state === "deviceForgotten" || state === "confirmSignOutAll") {
    const devices = data.devices ?? [];
    const targetDevice = data.selectedDeviceLabel ?? devices[1]?.label ?? "device";
    return el(
      doc,
      "div",
      { className: "stack" },
      titleRow(doc, "view-heading", "Devices", "About known devices", [
        "Known devices can sign in and approve requests. Forgetting a device revokes its sign-in trust and sessions while keeping its security notices.",
      ]),
      state === "deviceForgotten"
        ? banner(doc, {
            tone: "allow",
            title: `Forgot ${targetDevice}.`,
            body: "Its sign-in trust and sessions were revoked. Security notices remain active.",
            testId: "r21.devices.forgottenBanner",
          })
        : null,
      state === "confirmForget"
        ? el(
            doc,
            "div",
            { className: "card stack", "data-testid": "r21.devices.confirmForgetCard" },
            el(doc, "h2", {}, `Forget ${targetDevice}?`),
            el(
              doc,
              "p",
              { className: "muted" },
              "Revokes sign-in trust and ends sessions for this device. Security notices stay active.",
            ),
            el(
              doc,
              "div",
              { className: "actions-pair" },
              plainButton(doc, {
                id: "forget-cancel",
                testId: "r21.devices.forgetCancel",
                label: "Cancel",
                variant: "secondary",
                onClick: call("cancelForget"),
              }),
              plainButton(doc, {
                id: "forget-confirm",
                testId: "r21.devices.forgetConfirm",
                label: "Forget device",
                variant: "danger",
                icon: "alert",
                onClick: call("confirmForget"),
              }),
            ),
          )
        : null,
      state === "confirmSignOutAll"
        ? el(
            doc,
            "div",
            { className: "card stack", "data-testid": "r21.devices.confirmSignOutAllCard" },
            el(doc, "h2", {}, "Sign out everywhere?"),
            el(
              doc,
              "p",
              { className: "muted" },
              "Ends sessions on both origins and cancels pending sign-ins.",
            ),
            el(
              doc,
              "div",
              { className: "actions-pair" },
              plainButton(doc, {
                id: "signout-all-cancel",
                testId: "r21.devices.signOutAllCancel",
                label: "Cancel",
                variant: "secondary",
                onClick: call("cancelSignOutAll"),
              }),
              plainButton(doc, {
                id: "signout-all-confirm",
                testId: "r21.devices.signOutAllConfirm",
                label: "Sign out everywhere",
                variant: "danger",
                icon: "alert",
                onClick: call("confirmSignOutAll"),
              }),
            ),
          )
        : null,
      el(
        doc,
        "ul",
        { className: "card-list", "aria-label": "Devices" },
        ...devices.map((dev) =>
          el(
            doc,
            "li",
            { className: "device-card", "data-device-id": dev.id },
            el(
              doc,
              "div",
              { className: "row" },
              el(doc, "strong", {}, dev.label),
              dev.current ? el(doc, "span", { className: "badge badge-accent" }, "This device") : null,
              dev.canSignIn
                ? el(doc, "span", { className: "badge badge-allow" }, "Can sign in")
                : el(doc, "span", { className: "badge" }, "Notices only"),
              dev.getsNotices ? el(doc, "span", { className: "badge" }, "Gets notices") : null,
            ),
            dev.enrolledAt
              ? el(doc, "p", { className: "small muted" }, `Enrolled ${dev.enrolledAt} · ${dev.enrolledBy}`)
              : el(doc, "p", { className: "small muted" }, "Receives security notices; not enrolled for sign-in."),
            dev.canSignIn && state === "deviceList"
              ? el(
                  doc,
                  "div",
                  { className: "row" },
                  plainButton(doc, {
                    testId: `r21.devices.forget.${dev.id}`,
                    label: `Forget ${dev.label}`,
                    variant: "danger-outline",
                    block: false,
                    onClick: call("requestForget", dev),
                  }),
                )
              : null,
          ),
        ),
      ),
      state === "deviceList"
        ? plainButton(doc, {
            id: "devices-sign-out-all",
            testId: "r21.devices.signOutEverywhere",
            label: "Sign out everywhere",
            variant: "danger-outline",
            onClick: call("requestSignOutAll"),
          })
        : null,
    );
  }

  if (state === "signedOutEverywhere") {
    return el(
      doc,
      "div",
      { className: "card stack" },
      titleRow(doc, "view-heading", "Signed out everywhere"),
      banner(doc, {
        tone: "allow",
        title: "All sessions ended and pending sign-ins were cancelled.",
        testId: "r21.devices.signedOutEverywhere",
      }),
    );
  }

  return el(
    doc,
    "div",
    { className: "card stack" },
    titleRow(doc, "view-heading", state === "signInBlocked" ? "Sign-in blocked" : "Sign-in expired"),
    banner(doc, {
      tone: state === "signInBlocked" ? "danger" : "warn",
      title:
        state === "signInBlocked"
          ? "Stopped from another device."
          : "This pending sign-in expired.",
      testId: state === "signInBlocked" ? "r21.gate.blockedBanner" : "r21.gate.expiredBanner",
    }),
    state === "signInExpired"
      ? plainButton(doc, {
          id: "gate-restart",
          testId: "r21.gate.restart",
          label: "Sign in again",
          variant: "primary",
          onClick: call("restartGate"),
        })
      : null,
  );
}
