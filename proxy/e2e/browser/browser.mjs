// Drives the vault page's gate ceremonies in headless Chromium with a CDP
// virtual authenticator that holds the testkit's passkey, against the real
// proxy process and relay and the fake gate of fakes.mjs.
// node browser.mjs WORK RENDER_MODEL_JSON
import { chromium } from "playwright-core";
import { existsSync, mkdirSync, readdirSync, readFileSync, readlinkSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { spawn, spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, sign, X509Certificate } from "node:crypto";
import * as vault from "../../internal/admin/assets/vault.js";
import { addKeyFlow, changeCredentialsFlow, handoffFlow, moves as flowMoves, pathTo } from "../../internal/admin/assets/ui-flows.js";
import {
  checkActiveFocusNotObscured,
  checkInputFontSizes,
  checkNoHorizontalOverflow,
  checkNoNestedInteractive,
  checkSigningReview,
  checkThemeColorMatchesTopEdge,
  checkTouchTargets,
} from "../../../scripts/browser-a11y-checks.mjs";
import { clearAllTargetRoutes, clearTargetRoute, setTargetRoute } from "./route.mjs";

const [work, vectorsPath] = process.argv.slice(2);
const out = `${work}/shots`;
mkdirSync(out, { recursive: true });
const state = JSON.parse(readFileSync(`${work}/testkit/state.json`, "utf8"));
const boot = JSON.parse(readFileSync(`${work}/bootstrap.json`, "utf8"));
const cases = Object.fromEntries(JSON.parse(readFileSync(vectorsPath, "utf8")).cases.map((c) => [c.name, c]));
const axeSource = readFileSync(new URL("./node_modules/axe-core/axe.min.js", import.meta.url), "utf8");
const fakeLog = () => {
  try {
    return readFileSync(`${work}/fakes.jsonl`, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l));
  } catch {
    return [];
  }
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const checks = {};
const fail = [];
const expect = (name, ok, detail) => {
  checks[name] = ok ? "ok" : detail;
  if (!ok) fail.push(`${name}: ${JSON.stringify(detail)}`);
};
const problems = [];
// settle polls probe until done(state) holds, about 10 s at most, and returns
// whether it held and the last state seen: an effect the page renders after
// an await lands later than the action that caused it.
async function settle(probe, done, ms = 10000) {
  const until = Date.now() + ms;
  let last;
  for (;;) {
    last = await probe();
    if (done(last)) return { ok: true, last };
    if (Date.now() > until) return { ok: false, last };
    await sleep(100);
  }
}
// vaultRead reads the vault listener with the browser's read cookie, as the page does.
const vaultRead = async (path) => {
  const cookie = (await context.cookies("https://broker.test")).map((c) => `${c.name}=${c.value}`).join("; ");
  return (await fetch(`http://127.0.0.1:62081${path}`, { headers: cookie ? { cookie } : {} })).json();
};
const setRoute = (url, handler, options) => setTargetRoute(page, url, handler, options);
const clearRoute = (url) => clearTargetRoute(page, url);
// assigned matches a vault-assigned credential id of the preset (C149): its
// name, "-" and 8 of the suffix alphabet, which has no 0, 1, l or o.
const assigned = (preset) => new RegExp(`^${preset}-[a-kmnp-z2-9]{8}$`);
// storedCredential is the stored credential with id, as the vault listener serves it.
const storedCredential = async (id) => (await vaultRead("/v1/credentials")).credentials.find((c) => c.id === id);

// agentShell runs a script in shell, sh or bash, as the machine runs a
// setup command the page printed: HOME is agentHome, and SHELL bash, so the
// rc file is .bashrc.
const agentHome = `${work}/agent-home`;
const noForwarderRoot = `${work}/no-forwarder-root`;
const withSystemRoot = (script, root) => script
  .replaceAll('"/var/lib/scro/', `"${root}/var/lib/scro/`)
  .replaceAll('"/Library/Application Support/scro/', `"${root}/Library/Application Support/scro/`);
function agentShell(shell, script, { systemRoot = noForwarderRoot } = {}) {
  const effective = systemRoot === null ? script : withSystemRoot(script, systemRoot);
  const r = spawnSync(shell, ["-c", effective], { env: { PATH: process.env.PATH, HOME: agentHome, SHELL: "/bin/bash" }, encoding: "utf8" });
  return { status: r.status, err: r.stderr, out: r.stdout };
}
const ENV_FILE = `${agentHome}/.config/scro/env`;
const LOAD_ENV = '. "$HOME/.config/scro/env"';
const gitCredentialLines = JSON.parse(readFileSync(new URL("../../docs/testdata/git_credential_lines.json", import.meta.url), "utf8")).lines;
const rcLoads = () => readFileSync(`${agentHome}/.bashrc`, "utf8").split("\n").filter((l) => l === LOAD_ENV).length;
// envBody returns the lines a setup command writes to the env file.
function envBody(command) {
  const lines = command.split("\n");
  const at = lines.findIndex((l) => l.startsWith("(umask 077;"));
  return lines.slice(at + 1, lines.indexOf("EOF", at + 1));
}
// ticks reads the checkboxes in sel but the folder checkboxes, in page order,
// as [value or id, checked]; looseTicks those of the credentials in no folder.
const ticks = (sel) => page.evaluate((x) => [...document.querySelectorAll(`${x} input[type=checkbox]:not(.folder-box)`)].map((i) => [i.value === "on" ? i.id : i.value, i.checked]), sel);
const looseTicks = (sel) => page.evaluate((x) => [...document.querySelectorAll(`${x} > label.check input`)].map((i) => [i.value, i.checked]), sel);
const ticked = (t) => t.map(([, on]) => on);
// folderBox reads the folder checkbox of folder in the list sel.
const folderBox = (sel, folder) => page.evaluate(([x, f]) => {
  const box = [...document.querySelectorAll(`${x} .folder-group`)].find((g) => g.querySelector(".folder-name").textContent === f)?.querySelector("input.folder-box");
  return box ? { checked: box.checked, mixed: box.indeterminate } : null;
}, [sel, folder]);
// rangeClicks clicks the checkboxes of the credentials in no folder of the
// list sel, by position from 1, a shift-click for each one marked shift, and
// returns what the page shows after each click with what the range rule says
// it should: a click toggles its box, and a shift-click sets every box from
// the one clicked before it to the same.
async function rangeClicks(sel, clicks) {
  let want = ticked(await looseTicks(sel));
  let last = null;
  const steps = [];
  for (const [n, shift, label] of clicks) {
    const i = n - 1;
    want = [...want];
    want[i] = !want[i];
    if (shift && last !== null) for (let k = Math.min(last, i); k <= Math.max(last, i); k++) want[k] = want[i];
    last = i;
    await page.click(`${sel} > label.check:nth-of-type(${n}) ${label ? "span" : "input"}`, shift ? { modifiers: ["Shift"] } : {});
    steps.push({ got: ticked(await looseTicks(sel)), want });
  }
  return steps;
}
const rangeHolds = (steps) => steps.every((x) => JSON.stringify(x.got) === JSON.stringify(x.want));

// agent sends one request through the proxy listener as the machine does.
function agent(method, url, body) {
  return new Promise((resolve) => {
    const p = spawn("curl", ["-sS", "--max-time", "150", "--proxy", boot.https_proxy, "--proxy-cacert", boot.ca_pem_path, "--cacert", boot.ca_pem_path,
      "-X", method, "-H", "Content-Type: application/json", "-H", "User-Agent: gh/2.62.0", "--data-binary", body, "-w", "\n%{http_code}", url]);
    let text = "";
    p.stdout.on("data", (d) => (text += d));
    p.stderr.on("data", (d) => (text += d));
    p.on("close", () => resolve(text));
  });
}
async function waitAuthorize(url, after) {
  for (let i = 0; i < 100; i++) {
    const e = fakeLog().filter((x) => x.event === "authorize" && x.url === url);
    if (e.length > after) return e[e.length - 1];
    await sleep(100);
  }
  throw new Error(`no authorize call for ${url}`);
}

const browser = await chromium.launch({ args: ["--host-resolver-rules=MAP broker.test 127.0.0.1:62443"] });
const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 900 } });
await setTargetRoute(context, "https://scro.example/**", (r) => r.fulfill({ status: 200, contentType: "text/html", body: "<!doctype html><title>scro</title><p>the UI origin</p>" }));
// Chrome's virtual authenticator keeps its own hmac-secret, which CDP cannot
// set, and the testkit's passkey wraps the vault key under softpasskey's PRF:
// HMAC-SHA256(PRF secret, SHA-256("WebAuthn PRF" ‖ 0x00 ‖ salt)). So the check
// answers the PRF extension of the testkit's passkey with that construction;
// the virtual authenticator still makes and signs every assertion.
await context.addInitScript(({ id, secret }) => {
  if (!navigator.credentials) return;
  const b64u = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const fromB64u = (t) => Uint8Array.from(atob(t.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (t.length % 4)) % 4)), (c) => c.charCodeAt(0));
  const create = navigator.credentials.create.bind(navigator.credentials);
  const get = navigator.credentials.get.bind(navigator.credentials);
  async function syntheticPRF(secretB64u, firstSalt) {
    const input = await crypto.subtle.digest("SHA-256", Uint8Array.from([...new TextEncoder().encode("WebAuthn PRF"), 0, ...new Uint8Array(firstSalt)]));
    const key = await crypto.subtle.importKey("raw", fromB64u(secretB64u), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return crypto.subtle.sign("HMAC", key, input);
  }
  const newKeySecret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
  navigator.credentials.create = async (options) => {
    const cred = await create(options);
    window.scroCreateCount = (window.scroCreateCount || 0) + 1;
    window.scroLastCreatedId = b64u(cred.rawId);
    const mode = window.scroNewPasskeyPRF;
    if (mode) {
      const results = { ...cred.getClientExtensionResults() };
      delete results.prf;
      const evalFirst = options && options.publicKey && options.publicKey.extensions && options.publicKey.extensions.prf
        && options.publicKey.extensions.prf.eval && options.publicKey.extensions.prf.eval.first;
      if (mode === "missing-at-create") {
        cred.getClientExtensionResults = () => results;
      } else if (mode === "missing-at-followup" || mode === "extra-tap") {
        cred.getClientExtensionResults = () => ({ ...results, prf: { enabled: true } });
      } else if (mode === "at-create" && evalFirst) {
        const first = await syntheticPRF(newKeySecret, evalFirst);
        cred.getClientExtensionResults = () => ({ ...results, prf: { enabled: true, results: { first } } });
      }
    }
    return cred;
  };
  navigator.credentials.get = async (options) => {
    // The ids the page offered, for the passkey picker's check.
    window.scroOffered = ((options && options.publicKey && options.publicKey.allowCredentials) || []).map((c) => b64u(c.id));
    const cred = await get(options);
    const credId = b64u(cred.rawId);
    const salt = options && options.publicKey && options.publicKey.extensions && options.publicKey.extensions.prf
      && options.publicKey.extensions.prf.evalByCredential && options.publicKey.extensions.prf.evalByCredential[credId];
    if (salt && credId === id) {
      const first = await syntheticPRF(secret, salt.first);
      const results = cred.getClientExtensionResults();
      cred.getClientExtensionResults = () => ({ ...results, prf: { results: { first } } });
    } else if (salt && window.scroNewPasskeyPRF) {
      window.scroFollowupGetCount = (window.scroFollowupGetCount || 0) + 1;
      const results = { ...cred.getClientExtensionResults() };
      delete results.prf;
      if (window.scroNewPasskeyPRF === "missing-at-followup") {
        cred.getClientExtensionResults = () => results;
      } else if (window.scroNewPasskeyPRF === "extra-tap") {
        const first = await syntheticPRF(newKeySecret, salt.first);
        cred.getClientExtensionResults = () => ({ ...results, prf: { results: { first } } });
      }
    }
    return cred;
  };
}, { id: state.passkey.id, secret: state.passkey.prf_secret });
// Every move of a UI flow on the page (docs/design/ui-states.md §5.3, 4):
// each move sets the root's data-event, then data-state, so a data-state
// record's new value and its event are the old values of the next records
// of each attribute on that root, else the attributes as they are.
const flowLog = [];
await context.exposeBinding("scroFlowMove", (_source, move) => { flowLog.push(move); });
await context.addInitScript(() => {
  new MutationObserver((records) => {
    records.forEach((record, i) => {
      const root = record.target;
      if (record.attributeName !== "data-state" || record.oldValue === null || !root.dataset) return;
      const after = (name) => records.slice(i + 1).find((r) => r.target === root && r.attributeName === name);
      window.scroFlowMove({ flow: root.dataset.flow, from: record.oldValue, event: after("data-event")?.oldValue ?? root.dataset.event, to: after("data-state")?.oldValue ?? root.dataset.state });
    });
  }).observe(document, { subtree: true, attributes: true, attributeFilter: ["data-state", "data-event"], attributeOldValue: true });
});
const page = await context.newPage();
page.on("console", (m) => /Content Security Policy|Refused to|Trusted Type|alert/i.test(m.text()) && problems.push(m.text()));
page.on("pageerror", (e) => problems.push(`pageerror: ${e.message}`));
page.on("dialog", (d) => { problems.push(`dialog: ${d.message()}`); d.dismiss(); });
await page.addInitScript(() => document.addEventListener("securitypolicyviolation", (e) => console.error(`Refused to: ${e.violatedDirective} ${e.blockedURI}`)));
const cdp = await context.newCDPSession(page);
await cdp.send("WebAuthn.enable");
const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", { options: {
  protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true,
} });
await cdp.send("WebAuthn.addCredential", { authenticatorId, credential: {
  credentialId: Buffer.from(state.passkey.id, "base64url").toString("base64"),
  isResidentCredential: false,
  rpId: "broker.test",
  privateKey: Buffer.from(state.passkey.private_key, "base64url").toString("base64"),
  signCount: state.passkey.sign_count,
} });

const SCHEMES = ["light", "dark"];
const VIEWS = [["desktop", 1280, 900], ["phone", 390, 844]];
const axeFindings = {};
const shots = [];
const PHONE_TOUCH_WAIVERS = [
  { selector: "a.dashboard-link", reason: "WCAG 2.5.8 inline link inside prose sentence" },
];
const usedPhoneWaivers = new Set();
// With CI set, capture() takes no screenshot: no CI job uploads or compares
// them. The scroll, shared a11y, and axe checks run either way.
const keepShots = !process.env.CI;
/** The captures that showed the review of an approval, so the check of its pattern ran. */
const signingReviews = new Set();
const nextPaint = () => page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));
async function capture(name) {
  const nested = await checkNoNestedInteractive(page);
  expect(`no nested interactive ${name}`, nested.length === 0, nested);
  for (const [vname, wd, ht] of VIEWS) {
    await page.setViewportSize({ width: wd, height: ht });
    for (const scheme of SCHEMES) {
      await page.emulateMedia({ colorScheme: scheme, reducedMotion: "reduce" });
      await nextPaint();
      if (keepShots) {
        const file = `${out}/${name}-${vname}-${scheme}.png`;
        // A full-screen view covers the screen only: a full-page shot would show the page under it.
        const view = await page.evaluate(() => Boolean(document.querySelector("dialog[open]:not(.as-sheet)")));
        await page.screenshot({ path: file, fullPage: !view });
        shots.push(file);
      }
      const themeMatch = await checkThemeColorMatchesTopEdge(page, scheme);
      expect(`theme-color matches top-edge ${name} ${vname} ${scheme}`, themeMatch.ok, themeMatch);
      const review = await checkSigningReview(page);
      if (review !== null) signingReviews.add(name);
      expect(`signing review ${name} ${vname} ${scheme}`, review === null || review.length === 0, review);
      if (scheme === "light") {
        const fit = await checkNoHorizontalOverflow(page);
        expect(`no horizontal scroll ${name} ${vname}`, fit.ok, fit);
        const smallInputs = await checkInputFontSizes(page, 16);
        expect(`inputs >= 16px ${name} ${vname} ${scheme}`, smallInputs.length === 0, smallInputs);
        const focusOk = await checkActiveFocusNotObscured(page, [".top-edge", ".fab", ".ceremony-foot > .row"]);
        expect(`active focus not obscured ${name} ${vname} ${scheme}`, focusOk.ok, focusOk);
        if (vname === "phone") {
          const tt = await checkTouchTargets(page, { minSize: 43.5, waivers: PHONE_TOUCH_WAIVERS });
          for (const w of tt.usedWaivers) usedPhoneWaivers.add(w);
          expect(`touch targets >= 44px ${name} phone ${scheme}`, tt.failures.length === 0, tt.failures);
        }
      }
      if (!(await page.evaluate(() => Boolean(window.axe)))) {
        await cdp.send("Page.setBypassCSP", { enabled: true });
        await page.evaluate(axeSource);
      }
      // Dark mode only alters CSS color tokens, so full WCAG + best-practice runs on light
      // and color-contrast runs on dark.
      const res = scheme === "light"
        ? await page.evaluate(() => window.axe.run(document, { runOnly: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"] }))
        : await page.evaluate(() => window.axe.run(document, { runOnly: { type: "rule", values: ["color-contrast"] } }));
      for (const v of res.violations) (axeFindings[`${name} ${vname} ${scheme}`] ||= []).push(`${v.id}: ${v.nodes.map((x) => x.target.join(" ")).join(" | ")}`);
    }
  }
  await page.emulateMedia({ colorScheme: "light" });
  await page.setViewportSize({ width: 1280, height: 900 });
}


// back leaves the top view, as the back swipe does, and waits for sel to close.
async function back(sel) {
  await page.evaluate(() => history.back());
  await page.waitForFunction((s) => {
    const el = document.querySelector(s);
    return el && (el.tagName === "DIALOG" ? !el.open : el.hidden);
  }, sel, { timeout: 15000 });
}

// rowAction opens a row's pencil menu and taps the edit named.
async function rowAction(row, text) {
  const li = `${row}:not(.folder-row)`;
  await page.click(`${li} details.row-menu > summary`);
  await page.click(`${li} .row-menu-list button:has-text("${text}")`);
}

async function open(hash) {
  await page.goto("about:blank");
  await page.goto(`https://broker.test/${hash}`);
  await page.waitForFunction(() => {
    const state = document.getElementById("ceremony").dataset.state;
    return state && state !== "reading";
  }, null, { timeout: 15000 });
  await page.waitForTimeout(400);
}
const text = (sel) => page.evaluate((s) => [...document.querySelectorAll(s)].map((e) => e.textContent.replace(/\s+/g, " ").trim()), sel);
// The signing sentence as it reads on screen, without its picker's options.
const sentenceText = () => page.evaluate(() => {
  const el = document.getElementById("sign-sentence").cloneNode(true);
  for (const x of el.querySelectorAll("select, .time-word-caret")) x.remove();
  return el.textContent.replace(/\s+/g, " ").trim();
});
// egressBox reads the egress IPs box in the element sel names: null for none.
const EGRESS_IPS = ["8.8.4.4", "2001:4860:4860::8844"];
const egressBox = (sel) => page.evaluate((s) => {
  const box = document.querySelector(`${s} .egress-box`);
  return box && { shown: box.checkVisibility(), ips: [...box.querySelectorAll("li .mono")].map((x) => x.textContent), copies: [...box.querySelectorAll("li button")].map((x) => x.getAttribute("aria-label")),
    about: box.querySelector(".about-body").textContent, guide: box.querySelector(".about-body a")?.href ?? null, hint: box.querySelector(":scope > .hint")?.textContent ?? null };
}, sel);
const showsEgress = (box) => Boolean(box && box.shown && box.hint === null && JSON.stringify(box.ips) === JSON.stringify(EGRESS_IPS) && JSON.stringify(box.copies) === JSON.stringify(EGRESS_IPS.map((ip) => `Copy ${ip}`)));
const visible = (sel) => page.evaluate((s) => { const e = document.querySelector(s); return Boolean(e && !e.hidden && (e.offsetParent !== null || (getComputedStyle(e).position === "fixed" && e.checkVisibility()))); }, sel);
const enabled = (sel) => page.evaluate((s) => { const e = document.querySelector(s); return Boolean(e && !e.disabled); }, sel);
async function approve() {
  await page.click("#ceremony-approve");
  await page.waitForFunction(() => {
    const d = document.getElementById("ceremony-done");
    const e = document.getElementById("ceremony-error");
    return (d && !d.hidden) || (e && !e.hidden);
  }, null, { timeout: 30000 });
  await page.waitForTimeout(300);
  return { done: await text("#ceremony-done"), error: await visible("#ceremony-error") ? await text("#ceremony-error") : null };
}
const lastFinish = () => fakeLog().filter((e) => e.event === "finish").at(-1);
// atPhone measures the page at 390 × 844: the bottom of sel, from the top of
// the page, and the page's height and words, as the design review counts
// them (docs/reviews/design-review-2026-11-26.md).
async function atPhone(sel) {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.waitForTimeout(150);
  const m = await page.evaluate((s) => {
    const el = s ? document.querySelector(s) : null;
    const r = el ? el.getBoundingClientRect() : null;
    return { bottom: r ? Math.round(r.bottom + scrollY) : null, height: document.documentElement.scrollHeight, words: document.body.innerText.split(/\s+/).filter(Boolean).length };
  }, sel);
  await page.setViewportSize({ width: 1280, height: 900 });
  return m;
}
// The links a person can follow on screen; the skip link stays in the page.
const viewLinks = () => page.evaluate(() => [...document.querySelectorAll("a:not(.skip)")].filter((a) => a.offsetParent !== null).map((a) => a.getAttribute("href")));

// ---- approval once ----
const mergeURL = JSON.parse(cases["approval-once"].model.signed.change).request.sentUrl;
const merge = agent("PUT", mergeURL, '{"merge_method":"squash"}');
await waitAuthorize(mergeURL, 0);
const firstApproval = "#approval=apr_once000000000000";
const approvalBegins = () => fakeLog().filter((e) => e.event === "begin").length;
let approvalFinishes = 0;
const countApprovalFinish = (req) => {
  if (req.method() === "POST" && new URL(req.url()).pathname === "/v1/relay/approval.finish") approvalFinishes++;
};
page.on("request", countApprovalFinish);
const signInCopy = "This lets this browser read the vault and review requests for 30 days. Each approval takes its own passkey tap.";
const expiredNotice = "Your vault sign-in expired. Sign in again to review this request.";
async function checkApprovalSignIn(name) {
  const tree = await page.locator("body").ariaSnapshot();
  const review = "#ceremony-approve, #ceremony-signed, .signed-box, .checks-list, .check-box, .gate-box, .banner.warn, .same-network-warn";
  expect(`${name}: the sign-in copy is visible at phone width`,
    await page.locator("#ceremony-title").isVisible() && (await text("#ceremony-title"))[0] === "Sign in to the vault"
    && await page.locator("#ceremony-main > p.hint").isVisible() && (await text("#ceremony-main > p.hint"))[0] === signInCopy
    && await page.getByRole("button", { name: "Sign in with passkey", exact: true }).isVisible()
    && page.viewportSize().width === 390, tree);
  expect(`${name}: the DOM and accessibility tree contain only the sign-in, without request or machine details`,
    await page.locator(`#ceremony :is(${review})`).count() === 0
    && (await text("#state-warning, #security-changes")).every((banner) => banner === "")
    && !await visible("#state-warning") && !await visible("#security-changes")
    && !/laptop-claude|octo\/hello|apr_once|Same network as the agent|Approve with passkey|Deny on scro|Previous vault status/i.test(tree), tree);
}
const beginsBeforeFirstApproval = approvalBegins();
await page.setViewportSize({ width: 390, height: 844 });
await open(firstApproval);
await checkApprovalSignIn("first public approval");
expect("first public approval: the Vault prompts before it reads the request",
  approvalBegins() === beginsBeforeFirstApproval && approvalFinishes === 0, await text("#ceremony-main"));
await capture("approval-signin");
await page.setViewportSize({ width: 390, height: 844 });
await cdp.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: false });
await page.click("#ceremony-signin");
await page.waitForSelector("#ceremony-signin-error:not([hidden])", { timeout: 15000 });
await cdp.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: true });
expect("first public approval: cancelling the prompt leaves the same link available to retry",
  /cancelled or timed out/.test((await text("#ceremony-signin-error"))[0]) && await enabled("#ceremony-signin")
  && new URL(page.url()).hash === firstApproval && approvalBegins() === beginsBeforeFirstApproval
  && !(await context.cookies("https://broker.test")).some((c) => c.name === "__Host-scro-read"), await text("#ceremony-signin-error"));
await page.click("#ceremony-signin");
await page.waitForSelector("#ceremony-approve", { timeout: 15000 });
expect("first public approval: the read tap resumes the same link",
  new URL(page.url()).hash === firstApproval && Boolean((await context.cookies("https://broker.test")).find((c) => c.name === "__Host-scro-read")), page.url());
expect("first public approval: sign-in fetches the review and waits for an explicit approval tap",
  approvalBegins() === beginsBeforeFirstApproval + 1 && approvalFinishes === 0 && !lastFinish() && await enabled("#ceremony-approve"), lastFinish());
expect("first public approval: the resumed review heading has focus",
  await page.evaluate(() => document.activeElement.id === "ceremony-title"), null);
await page.setViewportSize({ width: 1280, height: 900 });
checks.onceChecks = await text(".checks-list li");
expect("approval once: every record check matches", checks.onceChecks.length === 7 && (await page.locator(".checks-list li.ok").count()) === 7, checks.onceChecks);
expect("D1: the record checks in one line, folded", (await text(".checks-fold > summary"))[0] === "Everything here matches the proxy's own record."
  && !(await page.evaluate(() => document.querySelector(".checks-fold").open)), await text(".checks-fold > summary"));
expect("approval once: the same-address amber warning from the record",
  (await text(".ceremony-notes > summary")).some((t) => /Same network — approve only if you started this/.test(t))
  && (await text(".ceremony-notes .ceremony-note-item[role=alert]")).some((t) => /^Same network as the agent:/.test(t)),
  [await text(".ceremony-notes > summary"), await text(".ceremony-notes .ceremony-note-item")]);
expect("approval once: agent waiting now", (await text(".check-box")).some((t) => /Agent waiting now\s*Yes/.test(t)), await text(".check-box"));
expect("approval once: also signed lists the uncovered leaves", (await text(".also-signed dt")).includes("/agentText/0/key"), await text(".also-signed dt"));
expect("D1: everything else the passkey signs in a fold dialog above the button, closed, that opens as its own modal view", await page.evaluate(() => {
  const fold = document.getElementById("ceremony-signed");
  const trigger = document.querySelector('button[data-fold-for="ceremony-signed"]');
  const button = document.getElementById("ceremony-approve");
  return Boolean(fold && fold.tagName === "DIALOG" && !fold.open && trigger && fold.querySelector(".also-signed") && fold.querySelector(".check-box")
    && (trigger.compareDocumentPosition(button) & Node.DOCUMENT_POSITION_FOLLOWING));
}), null);
expect("approval once: the gate box", (await text(".gate-box h2")).includes("From the gate, not signed"), await text(".gate-box h2"));
expect("approval once: the signed pull request on GitHub, and quiet Deny on scro, which points to the approval on the gate",
  JSON.stringify(await viewLinks()) === JSON.stringify(["https://github.com/octo/hello/pull/12", "https://scro.example/approvals/apr_once000000000000"]), await viewLinks());
expect("approval once: tap enabled", await enabled("#ceremony-approve"), null);
checks.approvalOncePhone = await atPhone("#ceremony-approve");
expect("D1: Approve with passkey on the phone's first screen <= 812px (C292 32px margin)", checks.approvalOncePhone.bottom !== null && checks.approvalOncePhone.bottom <= 812, checks.approvalOncePhone);
const fullHead = JSON.parse(cases["approval-once"].model.signed.change).actions[0].targets.headSha;
const onceSummary = (await text(".lead-box"))[0];
expect("approval once: verified source, target, short head, and risks before the tap",
  ["Let laptop-claude merge pull request 12 into main of octo/hello, once", "Pull request 12 changes .github/workflows/ci.yml, which decides what runs in CI.", "pr.merge", fullHead.slice(0, 12), "3 files", "(from GitHub)"]
    .every((value) => onceSummary.includes(value)) && !onceSummary.includes(fullHead)
  && (await text("#ceremony-approve"))[0] === "Approve once with passkey", onceSummary);
await capture("ceremony-approval-once");
for (const scheme of SCHEMES) {
  await page.setViewportSize({ width: 320, height: 700 });
  await page.emulateMedia({ colorScheme: scheme, reducedMotion: "reduce" });
  await nextPaint();
  if (keepShots) await page.screenshot({ path: `${out}/ceremony-approval-once-320-${scheme}.png`, fullPage: true });
}
await page.setViewportSize({ width: 390, height: 844 });
expect("the signing review check runs on one approval", signingReviews.has("ceremony-approval-once"), [...signingReviews]);
await page.click('button[data-fold-for="ceremony-signed"]');
await page.waitForSelector("#ceremony-signed[open]");
expect("approval once: Details keeps the exact pinned head", (await text("#ceremony-signed"))[0].includes(fullHead), null);
await capture("approval-signed");
await page.keyboard.press("Escape");
await page.waitForSelector("#ceremony-signed:not([open])", { state: "attached" });
// A tap refused because the agent changed the request: the page reads it again, says so at the top, and takes a new tap.
await fetch("http://127.0.0.1:62787/fake/changed", { method: "POST" });
await page.click("#ceremony-approve");
await page.waitForSelector("#ceremony-changed", { timeout: 15000 });
await page.waitForTimeout(300);
checks.onceChanged = { said: (await text("#ceremony-changed"))[0], focus: await page.evaluate(() => document.activeElement?.id), y: await page.evaluate(() => scrollY), tap: await enabled("#ceremony-approve"), error: await visible("#ceremony-error") };
expect("approval once: a request that changed since the page showed it refuses the tap and shows the new one", checks.onceChanged.said === "The agent changed this request meanwhile, so nothing was approved. Check it, then approve again."
  && checks.onceChanged.focus === "ceremony-changed" && checks.onceChanged.y === 0 && checks.onceChanged.tap && !checks.onceChanged.error, checks.onceChanged);
await capture("approval-changed");
// The cookie can expire while a review is open. The proxy must refuse the
// finish, and the browser must replace the review before signing in again.
const finishesBeforeSignIn = fakeLog().filter((e) => e.event === "finish").length;
const beginsBeforeReauth = approvalBegins();
await page.setViewportSize({ width: 390, height: 844 });
// Hold a response issued with the old cookie until the new review is ready.
const statusURL = "https://broker.test/v1/status";
const statusWithChange = (s, name) => ({ ...s, security_changes: [{ kind: "passkey.remove", target_name: name,
  signer_name: "Fixture approver", started_at: new Date().toISOString(), earliest_finish_at: new Date().toISOString(),
  latest_finish_at: new Date(Date.now() + 3600000).toISOString() }] });
const { promise: statusMayResume, resolve: resumeStatus } = Promise.withResolvers();
const { promise: statusCaptured, resolve: capturedStatus } = Promise.withResolvers();
let capturedOldStatus = false;
let serveFreshStatus = false;
await setRoute(statusURL, async (route) => {
  if (!capturedOldStatus) {
    capturedOldStatus = true;
    const real = await vaultRead("/v1/status");
    capturedStatus(real);
    await statusMayResume;
    await route.fulfill({ json: statusWithChange(real, "Previous vault status"), headers: { "x-fixture-status": "old" } });
    return;
  }
  if (serveFreshStatus) {
    const real = await vaultRead("/v1/status");
    await route.fulfill({ json: Object.hasOwn(real, "state_seq") ? statusWithChange(real, "Fresh vault status") : real });
    return;
  }
  await route.fallback();
});
const oldStatus = await Promise.race([statusCaptured, sleep(20000).then(() => { throw new Error("no authenticated status poll"); })]);
expect("approval after session loss: the delayed response was authenticated", Object.hasOwn(oldStatus, "state_seq"), null);
await page.evaluate(() => {
  for (const id of ["state-warning", "security-changes"]) {
    const banner = document.getElementById(id);
    banner.textContent = "Previous vault status";
    banner.hidden = false;
  }
});
await context.clearCookies({ name: "__Host-scro-read" });
const unsignedFinish = page.waitForResponse((res) => new URL(res.url()).pathname === "/v1/relay/approval.finish" && res.status() === 401, { timeout: 15000 });
await page.click("#ceremony-approve");
await unsignedFinish;
await page.waitForSelector("#ceremony-signin", { timeout: 15000 });
expect("approval after session loss: the proxy holds the finish and clears the review",
  fakeLog().filter((e) => e.event === "finish").length === finishesBeforeSignIn
  && !(await visible("#ceremony-approve")) && (await text(".checks-list li")).length === 0, await text("#ceremony-main"));
await checkApprovalSignIn("approval after session loss");
expect("approval after session loss: the outcome has focus",
  await page.evaluate((notice) => document.activeElement.textContent === notice, expiredNotice), await text("#ceremony-main"));
await capture("approval-signin-expired");
await page.setViewportSize({ width: 390, height: 844 });
const finishesAfterRefusal = approvalFinishes;
serveFreshStatus = true;
await page.click("#ceremony-signin");
await page.waitForSelector("#ceremony-approve", { timeout: 15000 });
await page.locator("#security-changes").getByText(/Fresh vault status/).waitFor({ timeout: 15000 });
const oldStatusDelivered = page.waitForResponse((res) => res.headers()["x-fixture-status"] === "old", { timeout: 15000 });
resumeStatus();
await (await oldStatusDelivered).finished();
await nextPaint();
const reauthorizedStatus = (await text("#security-changes"))[0];
const reauthorizedTree = await page.locator("body").ariaSnapshot();
expect("approval after session loss: only the fresh authenticated response renders protected banners",
  reauthorizedStatus.includes("Fresh vault status") && !reauthorizedStatus.includes("Previous vault status")
  && !reauthorizedTree.includes("Previous vault status"), reauthorizedStatus);
await clearRoute(statusURL);
expect("approval after session loss: the read tap fetches a fresh review for the same link and waits for approval",
  new URL(page.url()).hash === firstApproval && approvalBegins() === beginsBeforeReauth + 1
  && approvalFinishes === finishesAfterRefusal && fakeLog().filter((e) => e.event === "finish").length === finishesBeforeSignIn
  && await enabled("#ceremony-approve"), page.url());

// An idle review also clears when a status poll detects the expired session.
await context.clearCookies({ name: "__Host-scro-read" });
await page.waitForSelector("#ceremony-signin", { timeout: 20000 });
await checkApprovalSignIn("approval after idle session loss");
expect("approval after idle session loss: the notice has focus and the gate has not read the request again",
  await page.evaluate((notice) => document.activeElement.textContent === notice, expiredNotice)
  && approvalBegins() === beginsBeforeReauth + 1 && approvalFinishes === finishesAfterRefusal, await text("#ceremony-main"));
await page.click("#ceremony-signin");
await page.waitForSelector("#ceremony-approve", { timeout: 15000 });
expect("approval after idle session loss: sign-in resumes the original link without starting approval",
  new URL(page.url()).hash === firstApproval && approvalBegins() === beginsBeforeReauth + 2 && approvalFinishes === finishesAfterRefusal, page.url());

// The refresh after a cancelled approval prompt can discover session loss.
await cdp.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: false });
await context.clearCookies({ name: "__Host-scro-read" });
await page.click("#ceremony-approve");
await page.waitForSelector("#ceremony-signin", { timeout: 12000 });
await cdp.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: true });
await checkApprovalSignIn("approval after cancellation and session loss");
await page.click("#ceremony-signin");
await page.waitForSelector("#ceremony-approve", { timeout: 15000 });
expect("approval after cancellation and session loss: sign-in resumes the original link without starting approval",
  new URL(page.url()).hash === firstApproval && approvalBegins() === beginsBeforeReauth + 3 && approvalFinishes === finishesAfterRefusal, page.url());
page.off("request", countApprovalFinish);
// Item 8: the person taps at the end of the page on a phone; the outcome shows at the top, focused.
await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight));
// C-brand-loaders: every loader the tap draws, in order, with the view that holds it.
await page.evaluate(() => {
  window.loadersSeen = [];
  new MutationObserver((changes) => {
    for (const change of changes) for (const node of change.addedNodes) {
      if (!(node instanceof Element)) continue;
      for (const el of [node, ...node.querySelectorAll(".loader")]) {
        if (el.matches(".loader")) window.loadersSeen.push({ in: el.closest("[id]")?.id ?? null, state: el.dataset.state, kind: el.dataset.kind });
      }
    }
  }).observe(document.getElementById("ceremony"), { childList: true, subtree: true });
});
let releaseFinish;
const finishReleased = new Promise((resolve) => { releaseFinish = resolve; });
await setRoute("**/v1/relay/approval.finish", async (route) => {
  await finishReleased;
  await route.continue();
});
await page.click("#ceremony-approve");
await page.waitForSelector("#ceremony-note .loader[data-state=working]");
expect("C-brand-loaders: while it signs, the line under the button is the one wait on screen",
  await page.evaluate(() => getComputedStyle(document.getElementById("busy-note")).visibility === "hidden"));
checks.signingLine = await page.evaluate(() => {
  const note = document.getElementById("ceremony-note");
  return { height: note.getBoundingClientRect().height, line: parseFloat(getComputedStyle(note).lineHeight) };
});
expect("C-brand-loaders: the loader keeps its line of text its height", checks.signingLine.height <= checks.signingLine.line + 1, checks.signingLine);
if (keepShots) for (const colorScheme of ["light", "dark"]) {
  await page.emulateMedia({ colorScheme, reducedMotion: "reduce" });
  await page.screenshot({ path: `${out}/approval-once-signing-phone-${colorScheme}.png`, fullPage: true });
}
releaseFinish();
await page.waitForSelector("#ceremony-done, #ceremony-error:not([hidden])", { timeout: 30000 });
await clearTargetRoute(page, "**/v1/relay/approval.finish");
await page.waitForTimeout(300);
let r = { done: await text("#ceremony-done"), error: await visible("#ceremony-error") ? await text("#ceremony-error") : null };
checks.loadersSeen = await page.evaluate(() => window.loadersSeen);
expect("C-brand-loaders: the tap shows a working loader while it signs, and the vault's answer finishes the same one",
  checks.loadersSeen.length === 2 && checks.loadersSeen[0].state === "working"
    && checks.loadersSeen[1].in === "ceremony-done" && checks.loadersSeen[1].state === "done"
    && checks.loadersSeen[0].kind === checks.loadersSeen[1].kind && ["turn", "trace", "relay"].includes(checks.loadersSeen[0].kind),
  checks.loadersSeen);
checks.onceDoneAt = await page.evaluate(() => ({ y: Math.round(scrollY), focus: document.activeElement && document.activeElement.id }));
await page.setViewportSize({ width: 1280, height: 900 });
expect("approval once: done", /Approved\./.test(r.done.join()) && !r.error, r);
expect("item 8: the outcome shows at the top of the page, focused", checks.onceDoneAt.y === 0 && checks.onceDoneAt.focus === "ceremony-done", checks.onceDoneAt);
expect("approval once: the gate verified the assertion over its own digest", lastFinish()?.ok === true && lastFinish()?.grant === null, lastFinish());
// C185: with one passkey that unlocks, the done view still asks for no backup; the gate's home page does.
expect("approval once: the done view asks for no second passkey, and links only the page after the approval (C217)",
  !/second passkey/.test(r.done.join()) && JSON.stringify(await viewLinks()) === JSON.stringify(["https://scro.example/approvals/apr_once000000000000/next"]), [r.done, await viewLinks()]);
checks.onceDone = await page.evaluate(() => ({ signed: document.querySelectorAll("#ceremony .signed-box, #ceremony .check-box, #ceremony .gate-box").length,
  warning: document.querySelectorAll("#ceremony .banner.danger, #ceremony .banner.warn, #ceremony .same-network-warn").length, tap: document.querySelectorAll("#ceremony-approve").length, text: document.getElementById("ceremony").textContent }));
expect("F3: the done view holds the outcome alone, with no signed row, warning or tap, and no null", checks.onceDone.signed === 0 && checks.onceDone.warning === 0
  && checks.onceDone.tap === 0 && !/\bnull\b/.test(checks.onceDone.text), checks.onceDone);
checks.mergeAnswer = await merge;
expect("approval once: the held request got its answer", /approved once/.test(checks.mergeAnswer), checks.mergeAnswer);
checks.approvalOnceDonePhone = await atPhone(null);
await capture("approval-once-done");
// Back to scro replaces the hand-off with the page after the approval, where the app goes on as the person's setting says.
await page.click("#ceremony-done a.button");
await page.waitForURL("https://scro.example/approvals/apr_once000000000000/next", { timeout: 15000 });

async function openApprovalFixture(id, name, check, mutateIntent = null) {
  const { model } = cases[name];
  const intent = JSON.parse(model.signed.change);
  if (mutateIntent) mutateIntent(intent);
  const recordURL = `https://broker.test/v1/requests/${model.request_id}`;
  await setRoute(recordURL, (route) => route.fulfill({ json: {
    gate: model.gate, agent_id: intent.agentId, credential_ids: [intent.credential.id],
    method: intent.request.method, url: intent.request.sentUrl, body_hmac: intent.request.bodyHmac,
    body_truncated: intent.request.bodyTruncated, signing: intent.request.signing, held: true, arrived_at: Date.now(),
  } }));
  try {
    const finishes = fakeLog().filter((item) => item.event === "finish").length;
    await page.setViewportSize({ width: 390, height: 844 });
    await open(`#approval=${id}`);
    await page.locator("#ceremony-approve").waitFor();
    await check();
    expect(`${name}: the review appears before any approval tap`, await enabled("#ceremony-approve")
      && fakeLog().filter((item) => item.event === "finish").length === finishes, await text("#ceremony-main"));
  } finally {
    await clearRoute(recordURL);
  }
}

await openApprovalFixture("apr_source0000000000", "approval-text-sources", async () => {
  const lead = await text(".lead-box .review-facts .fact");
  expect("GitHub request and lookup text carry distinct sources before the tap",
    lead.some((row) => /Issue #19 title \(from GitHub\).*Fetched fixture title/.test(row))
    && lead.some((row) => /Mutation 2: Deployment description \(from the request\).*Supplied fixture description/.test(row)), lead);
  await page.click('button[data-fold-for="ceremony-signed"]');
  await page.waitForSelector("#ceremony-signed[open]");
  const details = await text("#ceremony-signed .signed-section");
  expect("GitHub signed Details keep request descriptions apart from fetched titles",
    details.some((section) => section.startsWith("GitHub lookups") && section.includes("PR #12 title") && !section.includes("Supplied fixture description"))
    && details.some((section) => section.startsWith("From the request") && section.includes("Supplied fixture description") && !section.includes("Fetched fixture title")), details);
  await page.keyboard.press("Escape");
});

await openApprovalFixture("apr_upload0000000000", "aws-approval-media", async () => {
  const mediaState = await page.evaluate(() => {
    const lead = document.querySelector(".lead-box");
    const payload = lead?.querySelector("details.agent-review-group");
    const payloadHint = lead?.querySelector(".agent-info-hint");
    const notes = document.querySelector("details.ceremony-notes");
    const tap = document.getElementById("ceremony-approve");
    return {
      metaGrid: lead?.querySelector(".lead-meta-grid")?.textContent ?? "",
      leadText: lead?.textContent ?? "",
      payloadClosed: Boolean(payload && !payload.open),
      payloadText: payload?.textContent ?? "",
      payloadSummary: payload?.querySelector("summary")?.textContent ?? "",
      payloadHintText: payloadHint?.textContent ?? "",
      hasWrittenByAgent: /Written by the agent/i.test(document.body.textContent ?? ""),
      hasNoMarquee: document.querySelectorAll(".ceremony-notes-track, .marquee-sm, .marquee-md, .marquee-lg").length === 0,
      hasNoGrantReach: !document.getElementById("grant-reach"),
      notesClosed: Boolean(notes && !notes.open),
      notesSummary: notes?.querySelector("summary")?.textContent ?? "",
      notesBeforeTap: Boolean(notes && tap && (notes.compareDocumentPosition(tap) & Node.DOCUMENT_POSITION_FOLLOWING)),
      inlineAgents: [...(lead?.querySelectorAll(".agent-text-inline") ?? [])].map((el) => el.textContent),
    };
  });
  expect("AWS upload review keeps deduplicated metadata, collapsed Request payload with info hint, no marquee, and no scope subtitle on just once",
    mediaState.metaGrid.includes("PutObject") && mediaState.metaGrid.includes("111122223333") && mediaState.metaGrid.includes("us-east-1")
    && !mediaState.leadText.includes("IAM actions") && !mediaState.leadText.includes("Service model")
    && mediaState.payloadClosed && mediaState.payloadSummary.includes("Request payload") && mediaState.payloadSummary.includes("3 fields")
    && mediaState.payloadText.includes("What the request carries")
    && mediaState.payloadHintText.includes("Sent in the request body.")
    && !mediaState.hasWrittenByAgent
    && mediaState.hasNoMarquee
    && mediaState.hasNoGrantReach
    && mediaState.payloadText.includes('"__proto__":"fixture marker"') && mediaState.payloadText.includes('"format":"text"')
    && mediaState.inlineAgents.some((t) => t.includes("team-reports")), mediaState);
  expect("AWS upload Notes bar names unshown body and may-replace caveat before the passkey button",
    mediaState.notesClosed && mediaState.notesSummary.includes("Not shown: the body")
    && mediaState.notesSummary.includes("May replace an object") && mediaState.notesBeforeTap, mediaState);
  await capture("ceremony-aws-media");
  // Capture 320px light+dark (collapsed) and open Request payload state too.
  for (const scheme of SCHEMES) {
    await page.setViewportSize({ width: 320, height: 700 });
    await page.emulateMedia({ colorScheme: scheme, reducedMotion: "reduce" });
    await nextPaint();
    if (keepShots) await page.screenshot({ path: `${out}/ceremony-aws-media-320-${scheme}.png`, fullPage: true });
  }
  await page.setViewportSize({ width: 390, height: 844 });
  await page.locator("details.agent-review-group > summary").click();
  await page.waitForSelector("details.agent-review-group[open]");
  await capture("ceremony-aws-media-open");
  for (const scheme of SCHEMES) {
    await page.setViewportSize({ width: 320, height: 700 });
    await page.emulateMedia({ colorScheme: scheme, reducedMotion: "reduce" });
    await nextPaint();
    if (keepShots) await page.screenshot({ path: `${out}/ceremony-aws-media-open-320-${scheme}.png`, fullPage: true });
  }
  await page.setViewportSize({ width: 390, height: 844 });
});

await openApprovalFixture("apr_bedrockllm000000", "aws-approval-policy-document", async () => {
  const bedrock = await page.evaluate(() => ({
    leadText: document.querySelector(".lead-box")?.textContent ?? "",
    findings: [...document.querySelectorAll(".lead-findings .lead-finding-row")].map((el) => ({
      text: el.textContent?.replace(/\s+/g, " ").trim() ?? "",
      role: el.getAttribute("role") ?? null,
    })),
    docSummary: document.querySelector("details.lead-doc-row > summary")?.textContent?.replace(/\s+/g, " ").trim() ?? "",
    moreSummary: document.querySelector("details.lead-more-fields > summary")?.textContent?.replace(/\s+/g, " ").trim() ?? "",
    docPreCount: document.querySelectorAll("details.lead-doc-row pre").length,
    tier1: [...document.querySelectorAll(".gate-lines .gate-line-text, .gate-lines dd")].map((el) => el.textContent),
    notesSummary: document.querySelector("details.ceremony-notes > summary")?.textContent ?? "",
    findingsBeforeNotes: Boolean(
      document.querySelector(".lead-findings")
      && document.querySelector("details.ceremony-notes")
      && (document.querySelector(".lead-findings").compareDocumentPosition(document.querySelector("details.ceremony-notes")) & Node.DOCUMENT_POSITION_FOLLOWING),
    ),
  }));
  expect("Bedrock signing mismatch keeps both Service model and Signing name; generic expanded findings dedup exactly with 1-line JSON doc and More fields",
    bedrock.leadText.includes("Service model") && bedrock.leadText.includes("Signing name")
    && bedrock.leadText.includes("bedrock-runtime")
    && bedrock.findings.some((f) => f.text.includes("High-risk model tools") && f.text.includes("mcp_servers") && f.role === "alert")
    && bedrock.findings.some((f) => f.text.includes("Another account") && f.text.includes("210987654321") && f.role === "alert")
    && bedrock.findings.some((f) => f.text.includes("No bucket owner") && f.text.includes("team-reports") && f.role === "alert")
    && !bedrock.findings.some((f) => f.text.includes("Loophole: bucket.policy_write"))
    && bedrock.docSummary.includes("Policy, as the request carries it") && bedrock.docSummary.includes("JSON")
    && bedrock.docPreCount === 1
    && bedrock.moreSummary.includes("More fields") && bedrock.moreSummary.includes("1 field")
    && !bedrock.tier1.some((t) => t.includes("mcp_servers"))
    && bedrock.findingsBeforeNotes
    && bedrock.notesSummary.includes("First time"), bedrock);
  await capture("ceremony-aws-bedrock-llm");
}, (intent) => {
  intent.request.operation = "InvokeModel";
  intent.request.signing = { region: "us-east-1", service: "bedrock-runtime", service_model: "bedrock" };
  intent.request.sentUrl = "https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude-sonnet-4-5/invoke";
  intent.request.url = intent.request.sentUrl;
});

{
  const cfRecordURL = `https://broker.test/v1/requests/${cases["approval-once"].model.request_id}`;
  await setRoute(cfRecordURL, (route) => route.fulfill({
    json: {
      gate: "cloudflare",
      agent_id: "laptop-claude",
      credential_ids: ["cloudflare-b4g8t2kq"],
      method: "PUT",
      url: "https://api.cloudflare.com/client/v4/accounts/acct_demo_001/workers/scripts/edge-router",
      body_hmac: "a".repeat(64),
      body_truncated: true,
      held: true,
      arrived_at: Date.now(),
    },
  }));
  try {
    await page.setViewportSize({ width: 390, height: 844 });
    await open("#approval=apr_cfdeploy00000000");
    await page.locator("#ceremony-approve").waitFor();
    const cf = await page.evaluate(() => {
      const gateLines = [...document.querySelectorAll(".gate-lines .gate-line")].map((row) => ({
        label: row.querySelector(".gate-line-label")?.textContent ?? "",
        text: row.querySelector(".gate-line-text")?.textContent ?? "",
        cls: row.className,
        role: row.getAttribute("role"),
        hasTriangle: row.textContent?.includes("⚠") ?? false,
        hasDot: Boolean(row.querySelector(".gate-line-dot")),
      }));
      const leadFindings = [...document.querySelectorAll(".lead-findings .lead-finding-row")].map((el) => ({
        text: el.textContent?.replace(/\s+/g, " ").trim() ?? "",
        role: el.getAttribute("role"),
      }));
      return {
        gateLines,
        leadFindings,
        hasGrantReach: Boolean(document.getElementById("grant-reach")),
        notesBar: Boolean(document.querySelector("details.ceremony-notes")),
        notesText: document.querySelector("details.ceremony-notes")?.textContent?.replace(/\s+/g, " ").trim() ?? "",
        marqueeCount: document.querySelectorAll(".marquee-sm, .marquee-md, .marquee-lg").length,
      };
    });
    const stores = cf.gateLines.find((l) => l.label === "Stores");
    const secrets = cf.gateLines.find((l) => l.label === "Secrets");
    const elevated = cf.gateLines.find((l) => l.label === "Hyperdrive & AI");
    const cut = cf.gateLines.find((l) => l.label === "Upload cut");
    expect("Cloudflare dense deploy renders calm info Stores (no triangle/alert), amber Secrets/Hyperdrive/Upload cut, red unknown danger finding, no duplicate bindings, and no scope subtitle on just once",
      Boolean(stores && !stores.hasTriangle && stores.hasDot && stores.role === null && stores.text.includes("SESSION_KV"))
      && Boolean(secrets && secrets.hasTriangle && secrets.role === null && secrets.cls.includes("tone-warning") && secrets.text.includes("STRIPE_KEY"))
      && Boolean(elevated && elevated.hasTriangle && elevated.role === null && elevated.cls.includes("tone-warning") && elevated.text.includes("DB_POOL"))
      && Boolean(cut && cut.hasTriangle && cut.role === null && cut.cls.includes("tone-warning"))
      && cf.leadFindings.length === 1 && cf.leadFindings[0].text.includes("Edge route overlap") && cf.leadFindings[0].role === "alert"
      && !cf.hasGrantReach && cf.notesBar && cf.notesText.includes("Body cut short") && cf.marqueeCount === 0, cf);
    await capture("ceremony-cf-deploy");
    for (const scheme of SCHEMES) {
      await page.setViewportSize({ width: 320, height: 700 });
      await page.emulateMedia({ colorScheme: scheme, reducedMotion: "reduce" });
      await nextPaint();
      if (keepShots) await page.screenshot({ path: `${out}/ceremony-cf-deploy-320-${scheme}.png`, fullPage: true });
    }
    await page.setViewportSize({ width: 390, height: 844 });
    await page.locator('button[data-fold-for="ceremony-signed"]').click();
    await page.waitForSelector("#ceremony-signed[open]");
    const signedText = await page.evaluate(() => document.getElementById("ceremony-signed")?.textContent ?? "");
    expect("Cloudflare dense deploy keeps every individual signed binding inside Everything the passkey signs",
      ["SESSION_KV", "CALL_ROOM", "CALLS_R2", "DB", "STRIPE_KEY", "SESSION_SECRET"].every((n) => signedText.includes(n)), signedText.slice(0, 400));
    await page.keyboard.press("Escape");
  } finally {
    await clearRoute(cfRecordURL);
  }
}

await openApprovalFixture("apr_crossacct0000000", "aws-approval-media", async () => {
  const cross = await page.evaluate(() => ({
    alert: document.querySelector(".lead-box .tier1-alert")?.textContent ?? "",
    leadText: document.querySelector(".lead-box")?.textContent ?? "",
  }));
  expect("Cross-account target skips dedup and shows Tier-1 alert banner",
    cross.alert.includes("Cross-account target") && cross.leadText.includes("999988887777") && cross.leadText.includes("111122223333"), cross);
});

await openApprovalFixture("apr_longnotes0000000", "aws-approval-media", async () => {
  const opened = await page.evaluate(() => Boolean(document.querySelector("details.ceremony-notes")?.open));
  expect("Long naming-complete Notes summary auto-opens instead of abbreviating", opened, opened);
});

for (const [id, method] of [["apr_routepost0000000", "POST"], ["apr_routedelete00000", "DELETE"]]) {
  const name = `route-approval-${method.toLowerCase()}`;
  await openApprovalFixture(id, name, async () => {
    const review = await page.evaluate(() => {
      const lead = document.querySelector(".lead-box");
      const rows = [...lead.querySelectorAll(".review-facts .fact")];
      const facts = rows.slice(0, 2).map((row) => {
        const bounds = row.getBoundingClientRect();
        return { label: row.querySelector("dt").textContent, value: row.querySelector("dd").textContent,
          visible: row.checkVisibility() && bounds.top >= 0 && bounds.bottom <= innerHeight };
      });
      const notes = document.querySelector("details.ceremony-notes");
      const notesSummary = notes?.querySelector("summary")?.textContent ?? "";
      const tap = document.getElementById("ceremony-approve");
      const editRules = lead.querySelector("a.pull-link");
      return { facts, title: lead.querySelector("h2").textContent,
        detailsClosed: document.getElementById("ceremony-signed")?.open === false,
        attributedTarget: [...lead.querySelectorAll(".agent-text-inline .sr-only")].map((note) => note.textContent),
        editRulesHref: editRules?.getAttribute("href") ?? null,
        editRulesText: editRules?.textContent ?? null,
        warningBeforeTap: Boolean(notes && notesSummary.includes("Not shown: the body") && tap && (notes.compareDocumentPosition(tap) & Node.DOCUMENT_POSITION_FOLLOWING)) };
    });
    expect(`${name}: the sentence, signed method and destination visible with Details closed on a phone`,
      review.title === `Let laptop-claude send a ${method} request to api.example.test/v1/widgets/fixture, once` && review.detailsClosed && JSON.stringify(review.facts) === JSON.stringify([
        { label: "Method", value: method, visible: true },
        { label: "Destination", value: "https://api.example.test/v1/widgets/fixture?mode=preview", visible: true },
      ]), review);
    expect(`${name}: normalized host/path render as code, Edit rules links to #credential=<id>, and the opaque body warning precedes the tap`,
      review.attributedTarget.length === 0 && review.editRulesHref === "#credential=example-key" && review.editRulesText === "Edit rules" && review.warningBeforeTap, review);
    if (keepShots) {
      const file = `${out}/${name}-phone-light.png`;
      await page.screenshot({ path: file });
      shots.push(file);
    }
  });
}

// ---- an approval group: one tap approves each request once (C487) ----
const groupURLs = [mergeURL, mergeURL.replace("/pulls/12/", "/pulls/13/")];
const groupAnswers = groupURLs.map((u) => agent("PUT", u, '{"merge_method":"squash"}'));
await waitAuthorize(groupURLs[0], 1);
await waitAuthorize(groupURLs[1], 0);
await open("#approvals=apr_groupa0000000000,apr_groupc0000000000");
checks.groupMixed = { sentence: (await text("#sign-sentence"))[0], members: await text(".group-member .review-facts") };
expect("group: merges into two branches name no branch in the sentence, and each member shows its own",
  checks.groupMixed.sentence.endsWith(" in octo/hello, once for each of these 2 requests") && !/main|release|pull request 1\d/.test(checks.groupMixed.sentence)
  && checks.groupMixed.members[0].includes("main") && checks.groupMixed.members[1].includes("release/1.0"), checks.groupMixed);
await open("#approvals=apr_groupa0000000000,apr_groupb0000000000");
checks.group = await page.evaluate(() => ({
  title: document.getElementById("sign-sentence").textContent,
  notice: document.querySelector(".group-summary .sign-notice")?.textContent ?? "",
  pulls: [...document.querySelectorAll(".group-member .pull-link")].map((e) => e.getAttribute("href")),
  members: [...document.querySelectorAll(".group-member > h2")].map((e) => e.textContent),
  checks: [...document.querySelectorAll(".group-member .checks-fold > summary")].map((e) => e.textContent),
  folds: [...document.querySelectorAll(".group-member dialog.fold-view-dialog")].filter((d) => !d.open).length,
  button: document.getElementById("ceremony-approve")?.textContent,
  denyHref: document.querySelector(".ceremony-foot > .row > a.deny-escape")?.getAttribute("href") || null,
  warnings: [...document.querySelectorAll("#ceremony .same-network-warn[role=alert]")].filter((e) => /^⚠Same network as the agent\./.test(e.textContent)).length,
}));
expect("group: the screen lists each request with its own checks and fold, the agent's address warning once, then one button and Deny on scro",
  checks.group.title === "Let laptop-claude merge 2 pull requests into main of octo/hello, each once" && JSON.stringify(checks.group.members) === JSON.stringify(["Pull request 12", "Pull request 13"])
  && checks.group.notice.includes("Pull requests 12 and 13 change files that decide what runs in CI.")
  && JSON.stringify(checks.group.pulls) === JSON.stringify([12, 13].map((n) => `https://github.com/octo/hello/pull/${n}`))
  && checks.group.checks.length === 2 && checks.group.checks.every((t) => t === "Everything here matches the proxy's own record.")
  && checks.group.folds === 2 && checks.group.button === "Approve all 2 with passkey" && checks.group.denyHref === "https://scro.example/approvals" && checks.group.warnings === 1, checks.group);
checks.groupSecondPhone = await atPhone("#ceremony-member-2");
const groupReview = await text(".group-member .review-facts");
// A row names the repo of its own head branch, never the shared repo again.
const besidesHeadRepo = (row) => row.replace(/Head branch's repository\s*octo\/hello/, "");
const groupShared = (await text(".group-summary"))[0];
expect("group: shared scope once, both requests and material changes on the first phone screen",
  ["pr.merge", "octo/hello", "github-octo"].every((value) => groupShared.includes(value)) && groupReview.length === 2
  && groupReview.every((row) => row.includes("3 files") && !besidesHeadRepo(row).includes("octo/hello") && !row.includes("github-octo"))
  && groupReview[0].includes(".github/workflows/ci.yml") && !groupReview[0].includes("release.yml")
  && groupReview[1].includes(".github/workflows/release.yml") && !groupReview[1].includes("ci.yml")
  && groupReview[0].includes(fullHead.slice(0, 12)) && groupReview[1].includes("1207abc07123")
  && checks.groupSecondPhone.bottom <= 844 && (await text("#ceremony-main > .gate-lines .gate-line-label, #ceremony-main > .gate-lines dt")).filter((label) => label === "First time").length === 1,
  [checks.groupSecondPhone, groupReview]);
await capture("approval-group");
expect("the signing review check runs on an approval group", signingReviews.has("approval-group"), [...signingReviews]);
await page.click('button[data-fold-for="ceremony-signed-2"]');
expect("group: only the second member's full details open", await visible("#ceremony-signed-2[open]")
  && !(await visible("#ceremony-signed-1[open]")) && (await text("#ceremony-signed-2"))[0].includes("1207abc071230000000000000000000000000000"), null);
await page.keyboard.press("Escape");
await fetch("http://127.0.0.1:62787/fake/changed", { method: "POST" });
await page.click("#ceremony-approve");
await page.waitForSelector("#ceremony-changed", { timeout: 15000 });
await page.waitForTimeout(300);
checks.groupChanged = { said: (await text("#ceremony-changed"))[0], focus: await page.evaluate(() => document.activeElement?.id), y: await page.evaluate(() => scrollY), tap: await enabled("#ceremony-approve"), error: await visible("#ceremony-error") };
expect("group: a request that changed since the page showed it refuses the one tap and shows the group again", checks.groupChanged.said === "The agent changed one of these requests meanwhile, so nothing was approved. Check them, then approve again."
  && checks.groupChanged.focus === "ceremony-changed" && checks.groupChanged.y === 0 && checks.groupChanged.tap && !checks.groupChanged.error, checks.groupChanged);
await capture("approval-group-changed");
r = await approve();
expect("group: done", /^Approved 2 requests\./.test(r.done.join()) && !r.error, r);
expect("high-impact group done with skip off: hides checkbox and note",
  !(await page.locator("#skip-approval-done").count()) && !(await page.locator(".skip-done-note").count()), await text("#ceremony-done"));
expect("group: the gate verified one assertion over the approval group challenge", lastFinish()?.name === "approvals.finish" && lastFinish()?.ok === true, lastFinish());
checks.groupAnswers = await Promise.all(groupAnswers);
expect("group: each held request got its answer", checks.groupAnswers.every((a) => /approved once with its group/.test(a)), checks.groupAnswers);
expect("group: Back to scro goes to the page after the first request (C217)",
  JSON.stringify(await viewLinks()) === JSON.stringify(["https://scro.example/approvals/apr_groupa0000000000/next"]), await viewLinks());
await open("#approvals=apr_groupa0000000000");
expect("group: a group of one is not a hand-off this page reads", (await text("#ceremony-refused p")).some((t) => /names no object/.test(t)), await text("#ceremony-refused p"));

const commentURLs = [211, 222].map((id) => `https://api.github.com/repos/octo/hello/issues/comments/${id}`);
const commentAnswers = commentURLs.map((url) => agent("PATCH", url, '{"body":"A short edit"}'));
for (const url of commentURLs) await waitAuthorize(url, 0);
await open("#approvals=apr_commenta00000000,apr_commentb00000000");
await page.setViewportSize({ width: 390, height: 844 });
const commentDestinations = await page.locator(".group-member .review-facts dd").evaluateAll((rows) => rows.map((row) => ({
  url: row.textContent,
  visible: row.checkVisibility() && row.getBoundingClientRect().bottom <= innerHeight,
})));
expect("comment group: both signed destinations are visible in their own member rows at phone width",
  JSON.stringify(commentDestinations.map((d) => d.url)) === JSON.stringify(commentURLs)
  && commentDestinations.every((d) => d.visible), commentDestinations);
await capture("approval-group-comments");
r = await approve();
expect("comment group: each request was approved once", /^Approved 2 requests\./.test(r.done.join())
  && lastFinish()?.ok === true && (await Promise.all(commentAnswers)).every((a) => /approved once with its group/.test(a)), r);
expect("low-impact group done: offers unchecked Skip this screen next time checkbox",
  await visible("#skip-approval-done") && !(await page.isChecked("#skip-approval-done")), await text("#ceremony-done"));

const standaloneCommentURL = "https://api.github.com/repos/octo/hello/issues/comments/233";
const commentAnswer = agent("PATCH", standaloneCommentURL, '{"body":"A short edit"}');
await waitAuthorize(standaloneCommentURL, 0);
await open("#approval=apr_commentc00000000");
await page.setViewportSize({ width: 390, height: 844 });
const commentReview = await page.evaluate(() => {
  const destination = [...document.querySelectorAll(".lead-box .fact")]
    .find((row) => row.querySelector("dt").textContent === "Destination");
  const tap = document.getElementById("ceremony-approve");
  return {
    url: destination?.querySelector("dd").textContent,
    beforeTap: Boolean(destination?.checkVisibility() && tap
      && destination.getBoundingClientRect().bottom <= innerHeight
      && destination.getBoundingClientRect().bottom <= tap.getBoundingClientRect().top
      && (destination.compareDocumentPosition(tap) & Node.DOCUMENT_POSITION_FOLLOWING)),
  };
});
expect("standalone comment edit: the signed destination is visible before the tap at phone width",
  commentReview.url === standaloneCommentURL && commentReview.beforeTap, [commentReview, await text("#ceremony-refused")]);
await capture("approval-once-comment");
r = await approve();
expect("standalone comment edit: the passkey approved the request once", /Approved\./.test(r.done.join())
  && lastFinish()?.ok === true && lastFinish()?.grant === null && /approved once in the browser check/.test(await commentAnswer), r);

// ---- "Skip this screen next time" checkbox + auto_return ----
expect("approval done: offers Skip this screen next time checkbox", await visible("#skip-approval-done"), await text("#ceremony-done"));
const saveSkipReq = page.waitForResponse((res) => new URL(res.url()).pathname === "/v1/relay/settings.skip_approval_done" && res.status() === 200, { timeout: 15000 });
await page.check("#skip-approval-done");
await saveSkipReq;
await page.waitForFunction(() => /Saved/.test(document.querySelector(".skip-done-status")?.textContent || ""), null, { timeout: 5000 });

const autoReturnURL = "https://api.github.com/repos/octo/hello/issues/comments/234";
const autoReturnAnswer = agent("PATCH", autoReturnURL, '{"body":"Auto return check"}');
await waitAuthorize(autoReturnURL, 0);
await open("#approval=apr_autoreturn000000");
await page.click("#ceremony-approve");
await page.waitForURL("https://scro.example/approvals/apr_autoreturn000000/next", { timeout: 15000 });
expect("auto_return: approval skips done screen and goes straight to /approvals/<id>/next",
  lastFinish()?.ok === true && /approved once in the browser check/.test(await autoReturnAnswer), lastFinish());

// When skip_approval_done is already enabled and the done screen still renders
// (e.g. without auto_return), hide the checkbox and note on eligible approvals.
const commentAuthorizeCount = fakeLog().filter((x) => x.event === "authorize" && x.url === standaloneCommentURL).length;
const skipOnDoneAnswer = agent("PATCH", standaloneCommentURL, '{"body":"Skip already on"}');
await waitAuthorize(standaloneCommentURL, commentAuthorizeCount);
await fetch("http://127.0.0.1:62787/fake/suppress-auto-return", { method: "POST" });
await open("#approval=apr_commentc00000000");
await approve();
await skipOnDoneAnswer;
expect("approval done with skip_approval_done: true hides checkbox and note",
  !(await page.locator("#skip-approval-done").count()) && !(await page.locator(".skip-done-note").count()), await text("#ceremony-done"));

// When skip_approval_done is enabled on a high-impact group (autoReturnAllowed === false),
// hide the checkbox and show the single muted confirmation note.
const groupAuthorizeCounts = groupURLs.map((url) => fakeLog().filter((x) => x.event === "authorize" && x.url === url).length);
const skipOnGroupAnswers = groupURLs.map((url) => agent("PUT", url, '{"merge_method":"squash"}'));
for (const [i, url] of groupURLs.entries()) await waitAuthorize(url, groupAuthorizeCounts[i]);
await fetch("http://127.0.0.1:62787/fake/suppress-auto-return", { method: "POST" });
await open("#approvals=apr_groupa0000000000,apr_groupb0000000000");
await approve();
await Promise.all(skipOnGroupAnswers);
expect("high-impact group done with skip on: hides checkbox and shows muted note",
  !(await page.locator("#skip-approval-done").count())
  && await visible(".skip-done-note")
  && (await text(".skip-done-note"))[0] === "Mixed or high-impact approvals always show confirmation.", await text("#ceremony-done"));

// Turn skip back off so subsequent done-screen checks in this run see #ceremony-done.
await open("#approval=apr_commentc00000000");
await page.evaluate(async () => {
  const r = await fetch("/v1/relay/settings.skip_approval_done", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ skip_approval_done: false }),
  });
  if (!r.ok) throw new Error(`reset skip_approval_done: ${r.status}`);
});

// ---- gate lines with long URLs: what changed since the last approval ----
// Measured at 390 × 844 with the fold closed and open.
const advisoryURL = "https://api.github.com/repos/pydantic/pydantic-ai/security-advisories/GHSA-0dab-be1e-10ad";
agent("PATCH", advisoryURL, '{"state":"published"}');
await waitAuthorize(advisoryURL, 0);
await open("#approval=apr_changed000000000");
expect("whole-body warning is visible before approval", await page.evaluate(() => {
  const notes = document.querySelector("details.ceremony-notes");
  const notesSummary = notes?.querySelector("summary")?.textContent ?? "";
  const tap = document.querySelector("#ceremony-approve");
  return Boolean(notes && notesSummary.includes("the body unseen") && tap && (notes.compareDocumentPosition(tap) & Node.DOCUMENT_POSITION_FOLLOWING));
}), null);
checks.changed = { closed: await atPhone("#ceremony-approve") };
await page.click('button[data-fold-for="ceremony-signed"]');
await page.waitForSelector("#ceremony-signed[open]");
checks.changed.open = await atPhone(null);
checks.changedRows = await page.evaluate(() => Object.fromEntries([...document.querySelectorAll("#ceremony-signed .signed-section dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent])));
checks.changedLines = await text(".gate-lines .gate-line-text, .gate-lines dd");
expect("changed since: the URL scro classified, the same as the URL as sent, says so inside Technical details; diff details stay folded until opened",
  checks.changedRows["URL as sent"] === advisoryURL && checks.changedRows["URL scro classified"] === "same as URL as sent"
  && checks.changedLines[0] === "You approved the same action on the same target on 2026-11-25 18:04 UTC."
  && (await page.locator("#ceremony-main .diff-details").count()) === 1
  && (await page.evaluate(() => document.querySelector("#ceremony-main .diff-details")?.open === false))
  && (await page.locator("#ceremony-signed .technical-details").count()) === 1, [checks.changedRows, checks.changedLines]);
await capture("approval-changed-since");
await page.keyboard.press("Escape");
await page.waitForSelector("#ceremony-signed:not([open])", { state: "attached" });

// ---- a grant offered, approve once picked on the approval page (C287) ----
const reviewURL = JSON.parse(cases["approval-grant"].model.signed.change).request.sentUrl;
const reviewOnce = agent("POST", reviewURL, '{"event":"APPROVE"}');
await waitAuthorize(reviewURL, 0);
await open("#approval=apr_unchosen00000000");
expect("C287: approve once picked on the approval page: no grant to pick here, and the button approves once",
  (await page.locator("#grant-minutes, #grant-lines").count()) === 0 && (await text("#ceremony-approve"))[0] === "Approve once with passkey",
  await text("#ceremony-approve"));
const onceReady = await settle(async () => ({ tap: await enabled("#ceremony-approve") }), (s) => s.tap);
expect("C287: approve once: tap enabled", onceReady.ok, onceReady.last);
r = await approve();
expect("C287: approve once: done, and the gate got no grant", /Approved\./.test(r.done.join()) && !r.error && lastFinish()?.ok === true && lastFinish()?.grant === null, [r, lastFinish()]);
checks.reviewOnceAnswer = await reviewOnce;
expect("C287: approve once: the held request got its answer", /approved once/.test(checks.reviewOnceAnswer), checks.reviewOnceAnswer);

// ---- approval with the grant chosen on the approval page ----
const review = agent("POST", reviewURL, '{"event":"APPROVE"}');
await waitAuthorize(reviewURL, 1);
await open("#approval=apr_unworded00000000");
expect("approval grant: a grant whose line names only the action's id keeps the request's title in view beside it", /do review\.approve in octo\/hello: on #12/.test(await sentenceText())
  && (await text(".lead-box .sign-meta"))[0].includes("Submit an APPROVE review"), [await sentenceText(), await text(".lead-box .sign-meta")]);
await open("#approval=apr_severalverbs0000");
expect("approval grant: a line of several verbs is the sentence, whole", /^Let laptop-claude reopen, close or edit pull request 12 in octo\/hello until /.test(await sentenceText()), await sentenceText());
await open("#approval=apr_asksinname000000");
expect("approval grant: a name that holds \"still asks\" cuts nothing from the sentence", /^Let laptop-claude edit "notes; still asks\.md" in octo\/hello until /.test(await sentenceText()), await sentenceText());
await open("#approval=apr_grant00000000000");
checks.approvalGrantFirstPhone = await atPhone("#ceremony-approve");
expect("approval grant: exact target, action, duration and uses above the button", /^Let laptop-claude approve pull request 12 at any head in octo\/hello until \S+.* up to \d+ times?$/.test(await sentenceText()),
  await sentenceText());
await capture("ceremony-grant-collapsed");
// approval-options §6.3: durations under the cap and the cap, uses the cap's; the 1 h cap leaves 15 min and 1 h. No other width (C287).
checks.grantDurations = await page.locator("#sign-sentence #grant-minutes option").evaluateAll((els) => els.map((e) => e.value));
expect("approval grant: the time in the sentence is a picker of the durations under the cap, and of no other width", JSON.stringify(checks.grantDurations) === JSON.stringify(["15", "60"])
  && (await page.locator("input[name=grant]").count()) === 0, checks.grantDurations);
expect("approval grant: the button names the reach", /^Allow until ([^,]+, )?\S+( [AP]M)? with passkey$/.test((await text("#ceremony-approve"))[0]), await text("#ceremony-approve"));
// The grant's digest is computed after the rows render; the tap waits for it.
const grantReady = await settle(async () => ({ rows: await text("#grant-rows dt"), tap: await enabled("#ceremony-approve") }), (s) => s.tap);
checks.grantRows = grantReady.last.rows;
expect("approval grant: the built grant's rows", JSON.stringify(checks.grantRows) === JSON.stringify(cases["approval-grant"].rows.filter((r) => r.doc === "grant").map((r) => r.label)), checks.grantRows);
expect("approval grant: tap enabled", grantReady.ok, grantReady.last);
checks.approvalGrantPhone = await atPhone("#ceremony-approve");
await capture("approval-grant");
r = await approve();
expect("approval grant: done names the grant", /Allowed until .*: Approve pull request 12 at any head in octo\/hello/.test(r.done.join()) && !r.error, r);
expect("approval grant: the gate got the vector's grant and verified the digest", lastFinish()?.ok === true && lastFinish()?.grant === cases["approval-grant"].grant, lastFinish());
checks.reviewAnswer = await review;
expect("approval grant: the held request got its answer", /approved with a grant/.test(checks.reviewAnswer), checks.reviewAnswer);

// ---- approval with the grant chosen on the approval page (approval-options §6.9) ----
const chosenMerge = agent("PUT", mergeURL, '{"merge_method":"squash"}');
await waitAuthorize(mergeURL, 1);
await open("#approval=apr_included00000000");
checks.included = { sentence: await sentenceText(), reach: (await text("#grant-reach"))[0], notice: (await text(".sign-notice"))[0] };
expect("chosen: a grant that lets sensitive paths through says so in the sentence, and says nothing of them still asks",
  checks.included.sentence.includes("PRs that change CI, build or dependency files included") && /^Pull requests from forks still ask\./.test(checks.included.reach)
  && !checks.included.notice.includes("still ask"), checks.included);
await open("#approval=apr_oldergate0000000");
checks.olderGate = (await text(".sign-notice"))[0] ?? "";
expect("chosen: an older gate's grant that would keep out the request it is offered on says so",
  checks.olderGate.endsWith("You allow it now, but others like it, and ones from forks, still ask."), checks.olderGate);
// C-policy-grant-durations: a policy's own list, bounded by the cap, with the picked time selected and a typed time beside it.
await open("#approval=apr_durations0000000");
checks.policyDurations = await page.locator("#grant-minutes option").evaluateAll((els) => els.map((e) => [e.value, e.textContent, e.selected]));
expect("chosen: the policy's own durations are the picker's, with the cap and a typed time", JSON.stringify(checks.policyDurations) === JSON.stringify([
  ["30", "30 min", false], ["120", "2 h", true], ["600", "10 h", false], ["1440", "24 h (maximum)", false], ["custom", "another time…", false],
]), checks.policyDurations);
const sentenceAtPolicyPick = await sentenceText();
await page.selectOption("#grant-minutes", "30");
expect("chosen: another of the policy's durations rewrites the sentence", await sentenceText() !== sentenceAtPolicyPick, await sentenceText());
await open("#approval=apr_chosen0000000000");
checks.chosen = await page.evaluate(() => ({
  widths: document.querySelectorAll("input[name=grant]").length,
  minutes: document.querySelector("#grant-minutes")?.value,
  durations: [...document.querySelectorAll("#grant-minutes option")].map((e) => e.value),
}));
expect("chosen: the approval page's pick, 4 h of 15 min to 24 h, and no other width", checks.chosen.widths === 0 && checks.chosen.minutes === "240"
  && JSON.stringify(checks.chosen.durations) === JSON.stringify(["15", "60", "240", "480", "1440", "custom"]), checks.chosen);
expect("chosen: exact grant reach and limits precede the button", /^Let laptop-claude merge any pull request into main of octo\/hello until \S+.* up to \d+ times?$/.test(await sentenceText())
  && /^Pull requests that change CI, build or dependency files, or come from forks, still ask\.\s*Approves this request now and creates the grant\.$/.test((await text("#grant-reach"))[0])
  && (await text(".sign-notice")).length === 0
  && (await text(".lead-box .pull-link"))[0] === "Open pull request 12 on GitHub"
  && /^Allow until ([^,]+, )?\S+( [AP]M)? with passkey$/.test((await text("#ceremony-approve"))[0]), [await text("#grant-reach"), await text("#ceremony-approve")]);
checks.chosenPhone = await atPhone("#ceremony-approve");
checks.chosenLinesOrder = await page.evaluate(() => {
  const [sentence, lines, button] = ["grant-minutes", "grant-lines", "ceremony-approve"].map((id) => document.getElementById(id));
  return Boolean(sentence && lines && button && sentence.compareDocumentPosition(lines) & Node.DOCUMENT_POSITION_FOLLOWING
    && lines.compareDocumentPosition(button) & Node.DOCUMENT_POSITION_FOLLOWING);
});
checks.chosenFoldLabels = await text("#ceremony-signed .gate-box dt");
expect("C243, C286: what the chosen grant ends and the denies that stay, one line each between its sentence and the button, not in the fold",
  JSON.stringify(await text("#grant-lines li")) === JSON.stringify([
    "Replaces: laptop-claude may merge #12 into main of octo/hello until 2026-11-27 18:40 UTC",
    "Stays denied until 2026-11-27 18:10 UTC: laptop-claude's merge #13 into main of octo/hello",
  ]) && checks.chosenLinesOrder && !checks.chosenFoldLabels.some((l) => l.startsWith("Replaces") || l.startsWith("Stays denied")),
  [await text("#grant-lines li"), checks.chosenLinesOrder, checks.chosenFoldLabels]);
await capture("approval-chosen");
expect("ceremony: static logo visible and drawer trigger hidden", (await visible("#brand-static")) && !(await visible("#menu-trigger")), null);
for (const scheme of SCHEMES) {
  await page.setViewportSize({ width: 320, height: 700 });
  await page.emulateMedia({ colorScheme: scheme, reducedMotion: "reduce" });
  await nextPaint();
  if (keepShots) await page.screenshot({ path: `${out}/approval-chosen-320-${scheme}.png`, fullPage: true });
}
await page.setViewportSize({ width: 390, height: 844 });
// The time is the device's own picker; a typed time keeps the cap, and a time over it keeps the pick.
const [sentenceBefore, buttonBefore] = [await sentenceText(), (await text("#ceremony-approve"))[0]];
await page.selectOption("#grant-minutes", "15");
const sentenceAt15 = await sentenceText();
expect("chosen: another time rewrites the sentence and the button", sentenceAt15 !== sentenceBefore && (await text("#ceremony-approve"))[0] !== buttonBefore
  && (await page.evaluate(() => document.activeElement?.id !== "grant-minutes-custom")), [sentenceBefore, sentenceAt15]);
await page.selectOption("#grant-minutes", "custom");
await page.fill("#grant-minutes-custom", "25h");
expect("chosen: a typed time over the cap says so and keeps the pick", /^At most 24 h/.test((await text("#grant-minutes-error"))[0]) && await sentenceText() === sentenceAt15, await text("#grant-minutes-error"));
await page.fill("#grant-minutes-custom", "2h");
expect("chosen: a typed time is the grant's", await sentenceText() !== sentenceAt15 && !(await visible("#grant-minutes-error")), await sentenceText());
await page.selectOption("#grant-minutes", "240");
expect("chosen: a listed time puts the typed one away", !(await visible("#grant-minutes-custom")), null);
// Inline uses picker updates the sentence, validates custom uses against the cap, and restores the pick.
await page.selectOption("#grant-uses", "5");
expect("chosen: another use count rewrites the sentence", / up to 5 times$/.test(await sentenceText())
  && (await page.evaluate(() => document.activeElement?.id !== "grant-uses-custom")), await sentenceText());
await page.selectOption("#grant-uses", "custom");
await page.fill("#grant-uses-custom", "101");
expect("chosen: a typed use count over the cap says so and keeps the pick", /^At most 100 times/.test((await text("#grant-uses-error"))[0]) && / up to 5 times$/.test(await sentenceText()), await text("#grant-uses-error"));
await page.fill("#grant-uses-custom", "7");
expect("chosen: a typed use count is the grant's", / up to 7 times$/.test(await sentenceText()) && !(await visible("#grant-uses-error")), await sentenceText());
await page.selectOption("#grant-uses", "100");
expect("chosen: a listed use count puts the typed one away", !(await visible("#grant-uses-custom")) && / up to 100 times$/.test(await sentenceText()), await sentenceText());
const chosenReady = await settle(async () => ({ tap: await enabled("#ceremony-approve") }), (s) => s.tap);
expect("chosen: tap enabled", chosenReady.ok, chosenReady.last);
r = await approve();
expect("chosen: done names the grant", /Allowed until .*: Merge any PR into main of octo\/hello/.test(r.done.join()) && !r.error, r);
expect("chosen: the gate got the vector's grant", lastFinish()?.ok === true && lastFinish()?.grant === cases["approval-grant-merge-any-pr"].grant, lastFinish());
await chosenMerge;

const autoMergeURL = "https://api.github.com/graphql";
const autoMerge = agent("POST", autoMergeURL, JSON.stringify({ query: 'mutation { enablePullRequestAutoMerge(input:{pullRequestId:"PR_test"}) { clientMutationId } }' }));
await waitAuthorize(autoMergeURL, 0);
const leavesAsking = "Pull requests that change CI, build or dependency files, or come from forks, still ask.";
for (const [id, where, sentence] of [
  ["apr_asksinlist000000", "before the list", 'turn on auto-merge for #12 from "fix. Still asks: x" of octo/hello at any head until '],
  ["apr_asksafter0000000", "after the list", 'turn on auto-merge for #12 of octo/hello at any head. Still asks: PRs that change CI, build or dependency files, PRs from forks on "fix. Still asks: x" until '],
  ["apr_askscutoff000000", "in a line too long for the list", 'turn on auto-merge for #12 from "fix. Still asks: xxx'],
]) {
  await open(`#approval=${id}`);
  const [said, reach] = [await sentenceText(), await text("#grant-reach")];
  expect(`auto-merge grant: a name that holds "still asks" ${where} cuts nothing from the sentence, and the signed targets say what still asks`,
    said.startsWith(`Let laptop-claude ${sentence}`) && (id !== "apr_askscutoff000000" || said.includes("x… until ")) && reach[0].startsWith(leavesAsking), [said, reach]);
}
await open("#approval=apr_automerge0000000");
const autoMergeReview = await page.evaluate(() => {
  const request = document.querySelector(".lead-box .review-facts");
  const future = document.querySelector(".grant-targets");
  const base = [...future.querySelectorAll(".fact")].find((row) => row.querySelector("dt").textContent === "Grant base branch");
  const tap = document.getElementById("ceremony-approve");
  return {
    request: request.textContent,
    reach: document.getElementById("sign-sentence").textContent,
    grantedBase: base?.querySelector("dd").textContent,
    beforeTap: Boolean(base?.checkVisibility() && (base.compareDocumentPosition(tap) & Node.DOCUMENT_POSITION_FOLLOWING)),
  };
});
expect("auto-merge grant: signed base branch is visible separately from the current request and before the tap",
  autoMergeReview.request.includes("Base branchmain") && autoMergeReview.reach.includes("at any head")
  && !autoMergeReview.reach.includes("main") && autoMergeReview.grantedBase === "main" && autoMergeReview.beforeTap, autoMergeReview);
await capture("approval-grant-auto-merge");
r = await approve();
const autoMergeGrant = JSON.parse(lastFinish()?.grant ?? "null");
expect("auto-merge grant: the passkey signed the same future scope", /Allowed until/.test(r.done.join()) && lastFinish()?.ok === true
  && autoMergeGrant?.action === "pr.auto_merge" && autoMergeGrant.anyCommit === true && autoMergeGrant.targets.base === "main"
  && /approved with a grant/.test(await autoMerge), [r, autoMergeGrant]);

// ---- refusals ----
await open("#approval=apr_mismatch00000000");
expect("mismatched record: no tap", (await visible("#ceremony-refused")) && (await page.locator("#ceremony-approve").count()) === 0, await text("#ceremony-refused"));
checks.mismatch = await text(".checks-list li.bad");
expect("mismatched record: the body HMAC differs", checks.mismatch.some((t) => /Body HMAC does not match/.test(t)), checks.mismatch);
checks.mismatchView = { signed: await page.locator("#ceremony .signed-box, #ceremony .gate-box").count(), links: await viewLinks() };
expect("F4: a refused approval shows no signed row, and offers Deny on scro and Back to scro", checks.mismatchView.signed === 0
  && JSON.stringify(checks.mismatchView.links) === JSON.stringify(["https://scro.example/approvals/apr_mismatch00000000", "https://scro.example/approvals"]), checks.mismatchView);
await capture("refused-mismatch");
await open("#approval=apr_gone000000000000");
expect("F4: gone record: one sentence and the way out, no tap", (await visible("#ceremony-refused")) && (await page.locator("#ceremony-approve").count()) === 0
  && (await text("#ceremony-refused p"))[0] === "scro restarted after this request, so it cannot be approved. It ends within a minute, and the agent's next try asks again."
  && JSON.stringify(await viewLinks()) === JSON.stringify(["https://scro.example/approvals/apr_gone000000000000", "https://scro.example/approvals"]), [await text("#ceremony-refused"), await viewLinks()]);
checks.refusedGonePhone = await atPhone(null);
await capture("refused-gone");
await open("#approval=apr_invalid000000000");
expect("invalid model: no tap and nothing of it shown", (await visible("#ceremony-refused")) && (await page.locator("#ceremony-approve").count()) === 0
  && (await page.locator(".signed-box").count()) === 0 && (await text("#ceremony-refused")).some((t) => /cannot show \(pointer/.test(t)), await text("#ceremony-refused"));
await capture("refused-invalid");

// ---- policy versions ----
await open("#policy=firstAAAAAAAAAAAAAAAAA");
expect("policy first: the confirm is required (C17)", (await visible(".confirm-block")) && !(await enabled("#ceremony-approve")), await text(".confirm-block"));
expect("policy first: the whole policy shows open", await page.evaluate(() => document.querySelector("#ceremony-main > .signed-box details.document")?.open === true), null);
await capture("policy-first");
// The top edge (iOS 26): on a scrolled phone page a fixed strip covers the point
// 4px inside the top edge, where WebKit takes the status bar's color from, and
// the top 5px are its one color, not the page's content blurred and dimmed.
await page.setViewportSize({ width: 390, height: 844 });
await page.evaluate(() => window.scrollTo(0, 1200));
checks.topEdge = await page.evaluate(() => {
  // WebKit's hit test ignores pointer-events, which elementFromPoint honors.
  const sheet = new CSSStyleSheet();
  sheet.replaceSync("* { pointer-events: auto !important; }");
  document.adoptedStyleSheets = [...document.adoptedStyleSheets, sheet];
  const el = document.elementFromPoint(innerWidth / 2, 4);
  document.adoptedStyleSheets = document.adoptedStyleSheets.filter((x) => x !== sheet);
  const st = getComputedStyle(el);
  const box = el.getBoundingClientRect();
  return { scrolled: scrollY, className: el.className, position: st.position, backdrop: st.backdropFilter, background: st.backgroundColor, width: box.width, height: box.height, bottom: box.bottom };
});
{
  const shot = await page.screenshot({ clip: { x: 0, y: 0, width: 390, height: 5 } });
  if (keepShots) await page.screenshot({ path: `${out}/top-edge-scrolled-phone-light.png` });
  const decoder = await context.newPage();
  // The tokens are oklch: a canvas turns the strip's color into the rgb a screenshot holds.
  Object.assign(checks.topEdge, await decoder.evaluate(async ([png, background]) => {
    const img = new Image();
    img.src = `data:image/png;base64,${png}`;
    await img.decode();
    const canvas = document.createElement("canvas");
    canvas.width = img.width;
    canvas.height = img.height;
    const ctx = canvas.getContext("2d");
    ctx.drawImage(img, 0, 0);
    const d = ctx.getImageData(0, 0, img.width, img.height).data;
    const seen = new Set();
    for (let i = 0; i < d.length; i += 4) seen.add(`rgb(${d[i]}, ${d[i + 1]}, ${d[i + 2]})`);
    const swatch = document.createElement("canvas").getContext("2d");
    swatch.fillStyle = background;
    swatch.fillRect(0, 0, 1, 1);
    const [r, g, b] = swatch.getImageData(0, 0, 1, 1).data;
    return { colors: [...seen], rgb: `rgb(${r}, ${g}, ${b})` };
  }, [shot.toString("base64"), checks.topEdge.background]));
  await decoder.close();
}
await page.evaluate(() => window.scrollTo(0, 0));
await page.setViewportSize({ width: 1280, height: 900 });
expect("top edge: a fixed strip of one color covers the top of a scrolled phone page, so iOS fills the status bar with it",
  checks.topEdge.scrolled > 0 && checks.topEdge.className === "top-edge" && checks.topEdge.position === "fixed" && checks.topEdge.backdrop === "none"
  && checks.topEdge.width >= 0.9 * (390 - 8) && checks.topEdge.height > 10 && checks.topEdge.bottom >= 5
  && JSON.stringify(checks.topEdge.colors) === JSON.stringify([checks.topEdge.rgb]), checks.topEdge);
// Dynamic Island safe-area inset=59 check: .top-edge fills the full 59px notch band.
try {
  await cdp.send("Emulation.setSafeAreaInsetsOverride", { insets: { top: 59, topMax: 59, bottom: 34, bottomMax: 34, left: 0, leftMax: 0, right: 0, rightMax: 0 } });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.waitForTimeout(100);
  checks.topEdgeDynamicIsland = await page.evaluate(() => {
    const r = document.querySelector(".top-edge").getBoundingClientRect();
    return { top: Math.round(r.top), height: Math.round(r.height), bottom: Math.round(r.bottom) };
  });
  expect("top edge Dynamic Island (inset=59): covers 0..59px", checks.topEdgeDynamicIsland.top <= 0 && checks.topEdgeDynamicIsland.height >= 59 && checks.topEdgeDynamicIsland.bottom >= 59, checks.topEdgeDynamicIsland);
} finally {
  await cdp.send("Emulation.setSafeAreaInsetsOverride", { insets: { top: 0, topMax: 0, bottom: 0, bottomMax: 0, left: 0, leftMax: 0, right: 0, rightMax: 0 } }).catch(() => {});
  await page.setViewportSize({ width: 1280, height: 900 });
}
await page.check("#ceremony-confirm");
r = await approve();
expect("policy first: done, version 1", /Version 1 is the policy in force/.test(r.done.join()) && lastFinish()?.confirm_loosening === true && lastFinish()?.ok, [r, lastFinish()]);
expect("item 17: the policy's done view shows no null, and goes back to scro", !/\bnull\b/.test(r.done.join()) && JSON.stringify(await viewLinks()) === JSON.stringify(["https://scro.example/"]), [r.done, await viewLinks()]);

await open("#policy=resignAAAAAAAAAAAAAAAA");
expect("policy re-sign: base not checkable, confirm required", (await visible(".confirm-block")) && (await text(".checks-list li.bad")).some((t) => /signed before this vault page/.test(t)), await text(".checks-list li"));
await capture("policy-resign");
await page.check("#ceremony-confirm");
r = await approve();
expect("policy re-sign: done, version 4", /Version 4 is the policy in force/.test(r.done.join()) && lastFinish()?.ok, [r, lastFinish()]);

await open("#policy=nextAAAAAAAAAAAAAAAAAA&return=/policy");
checks.nextChecks = await text(".checks-list li");
expect("policy next: the base verifies with the proxy process", checks.nextChecks.some((t) => /signature verifies with your passkey/.test(t)), checks.nextChecks);
checks.nextEdits = await text("ul.edits li");
expect("policy next: edits computed against the verified base", checks.nextEdits.length === 1 && /gateLabels "ship-it"/.test(checks.nextEdits[0]), checks.nextEdits);
expect("policy next: no confirm needed, tap enabled", !(await visible(".confirm-block")) && (await enabled("#ceremony-approve")), null);
expect("policy next: the whole policy folds behind its summary", await page.evaluate(() => [...document.querySelectorAll("details.document")].every((d) => !d.open)), null);
await capture("policy-next");
r = await approve();
expect("policy next: done, version 6", /Version 6 is the policy in force/.test(r.done.join()) && lastFinish()?.confirm_loosening === false && lastFinish()?.ok, [r, lastFinish()]);
expect("R8: a policy version goes back to the page that sent it", JSON.stringify(await viewLinks()) === JSON.stringify(["https://scro.example/policy"]), await viewLinks());

await open("#policy=firstAccountAAAAAAAAAA");
{
  const main = await page.evaluate(() => document.querySelector("#ceremony-main").innerText);
  expect("policy AWS first account: every change of reach shows before the tap, which waits for the confirm",
    /ci, laptop-claude may ask you to approve:/.test(main) && (await visible(".confirm-block")) && !(await enabled("#ceremony-approve")), main);
}
await capture("policy-aws-first-account");
await page.check("#ceremony-confirm");
r = await approve();
expect("policy AWS first account: done, version 2", /Version 2 is the policy in force/.test(r.done.join()) && lastFinish()?.confirm_loosening === true && lastFinish()?.ok, [r, lastFinish()]);

await open("#policy=loosenAAAAAAAAAAAAAAAA");
expect("policy loosening: confirm required over a verified base", (await visible(".confirm-block")) && (await text("ul.loosening li")).length === 1 && (await text("ul.edits li")).some((t) => /rules/.test(t)), [await text("ul.loosening li"), await text("ul.edits li")]);
checks.policyConfirmPhone = await atPhone(".confirm-block");
checks.policyTapPhone = await atPhone("#ceremony-approve");
expect("policy loosening: widened reach, red confirmation and disabled tap fit on the first phone screen",
  checks.policyConfirmPhone.bottom <= 812 && checks.policyTapPhone.bottom <= 844 && !(await enabled("#ceremony-approve"))
  && !(await visible("ul.edits")) && await page.evaluate(() => {
    const confirm = document.querySelector(".confirm-block");
    const details = document.querySelector('[data-fold-for="ceremony-signed"]');
    return Boolean(confirm.compareDocumentPosition(details) & Node.DOCUMENT_POSITION_FOLLOWING);
  }), [checks.policyConfirmPhone, checks.policyTapPhone]);
await capture("ceremony-policy-loosen");
await page.click('button[data-fold-for="ceremony-signed"]');
expect("policy loosening: the exact edit and signed policy are available on demand", (await visible("ul.edits"))
  && (await visible("#ceremony-signed details.document")), null);
await page.keyboard.press("Escape");
await page.check("#ceremony-confirm");
r = await approve();
expect("policy loosening: done, version 5", /Version 5 is the policy in force/.test(r.done.join()) && lastFinish()?.ok, [r, lastFinish()]);

await open("#policy=badbaseAAAAAAAAAAAAAAA");
const failedBase = await page.evaluate(() => {
  const gate = document.querySelector(".gate-box");
  const whole = document.querySelector("#ceremony-main > .signed-box details.document[open] pre");
  const confirm = document.querySelector(".confirm-block");
  return Boolean(gate && whole && confirm && JSON.parse(whole.textContent).rules.length
    && (gate.compareDocumentPosition(whole) & Node.DOCUMENT_POSITION_FOLLOWING)
    && (whole.compareDocumentPosition(confirm) & Node.DOCUMENT_POSITION_FOLLOWING));
});
expect("policy base signature failure: warning, effective reach and full signed policy before the disabled tap",
  failedBase && (await text(".checks-list li.bad")).some((t) => /signature does not verify/.test(t))
  && (await visible("ul.loosening")) && !(await enabled("#ceremony-approve")) && !(await visible("ul.edits")), await text(".checks-list li.bad"));
await capture("policy-base-failed");

await open("#policy=cfProposalAAAAAAAAAAAA");
const gatedPolicyReview = await page.evaluate(() => {
  const identity = document.querySelector("#ceremony-main > .review-facts");
  const confirm = document.querySelector(".confirm-block");
  return {
    facts: [...identity?.querySelectorAll(".fact") ?? []].map((row) => [row.querySelector("dt").textContent, row.querySelector("dd").textContent]),
    beforeConfirm: Boolean(identity?.checkVisibility() && confirm && (identity.compareDocumentPosition(confirm) & Node.DOCUMENT_POSITION_FOLLOWING)),
  };
});
const gatedConfirmPhone = await atPhone(".confirm-block");
expect("non-GitHub policy proposal: the signed gate and proposal identify the review before phone confirmation",
  JSON.stringify(gatedPolicyReview.facts) === JSON.stringify([["Gate", "cloudflare"], ["Proposal", "Qm9yZ2V0LW1lLW5vdC1wcm9w"]])
  && gatedPolicyReview.beforeConfirm && gatedConfirmPhone.bottom <= 844 && !(await enabled("#ceremony-approve"))
  && !(await visible("ul.edits")), [gatedPolicyReview, gatedConfirmPhone]);
await capture("policy-cloudflare-proposal");
await page.click('button[data-fold-for="ceremony-signed"]');
expect("non-GitHub policy proposal: structural changes and accepted edits stay in Details",
  await visible("#ceremony-signed ul.edits") && (await text("#ceremony-signed dt")).includes("Accepted edits"), await text("#ceremony-signed"));
await page.keyboard.press("Escape");
await page.check("#ceremony-confirm");
r = await approve();
expect("non-GitHub policy proposal: signed with confirmation", /Version 6 is the policy in force/.test(r.done.join())
  && lastFinish()?.ok === true && lastFinish()?.confirm_loosening === true, [r, lastFinish()]);

// ---- Stop asking for pushes outside your owners, from an approval page (approval-options §6.4, §6.6, §6.7) ----
await open("#policy=stopAskingAAAAAAAAAAAA&return=/approvals/apr_push000000000000/next");
checks.stopAsking = { loosening: await text("ul.loosening li"), gate: await text(".gate-box") };
expect("stop asking: the loosening in one line, and the waiting push it lets through before the tap",
  checks.stopAsking.loosening.length === 1 && /^git\.push on a repo no rule or owner names .*: ask → allow$/.test(checks.stopAsking.loosening[0])
  && checks.stopAsking.gate.some((t) => /Also lets through, waiting now\s*laptop-claude, git\.push ada\/hello branch fix-typo/.test(t))
  && (await visible(".confirm-block")), checks.stopAsking);
await capture("policy-stop-asking");
await page.check("#ceremony-confirm");
r = await approve();
expect("stop asking: signed, and back to the page after the approval (C217)", /is the policy in force/.test(r.done.join()) && lastFinish()?.ok
  && JSON.stringify(await viewLinks()) === JSON.stringify(["https://scro.example/approvals/apr_push000000000000/next"]), [r, lastFinish(), await viewLinks()]);

// ---- the read cookie: every tap sets it (C302) ----
checks.readCookie = (await context.cookies("https://broker.test")).find((c) => c.name === "__Host-scro-read");
expect("read cookie: the approvals' taps set it, for this host alone, Secure, HttpOnly and SameSite Strict, for 30 days",
  Boolean(checks.readCookie) && checks.readCookie.domain === "broker.test" && checks.readCookie.path === "/" && checks.readCookie.secure && checks.readCookie.httpOnly
  && checks.readCookie.sameSite === "Strict" && Math.abs(checks.readCookie.expires - (Date.now() / 1000 + 30 * 86400)) < 3600, checks.readCookie);

// ---- blocks: the lock icon of a machine's card, and the gate app's link to it ----
// A browser with no read cookie taps once to read the machines.
await context.clearCookies();
await page.goto("about:blank");
await page.goto("https://broker.test/#machine=laptop-claude&return=/history");
await page.waitForSelector("#read-needed:not([hidden])");
await page.click("#read-button");
await page.waitForSelector("#tap[open]");
checks.readTap = { title: (await text("#tap-title"))[0], intro: (await text("#tap-intro"))[0], button: (await text("#tap-approve"))[0] };
expect("the read tap says how long the browser can read and that approval takes its own tap", checks.readTap.title === "Let this browser read the vault"
  && /review requests for 30 days/.test(checks.readTap.intro) && /Each approval takes its own passkey tap/.test(checks.readTap.intro) && checks.readTap.button === "Read with passkey", checks.readTap);
await capture("read-tap");
await page.click("#tap-approve");
const cardOf = (sel) => page.evaluate((s) => {
  const li = document.querySelector(s);
  const button = li.querySelector(".block-button");
  return { label: button.getAttribute("aria-label"), on: button.classList.contains("on"), focused: document.activeElement === button,
    badge: li.querySelector(".block-badge").checkVisibility() ? li.querySelector(".block-badge").textContent : null, height: li.offsetHeight };
}, sel);
const cardHeights = async (sel) => {
  const at = {};
  for (const width of [390, 1280]) {
    await page.setViewportSize({ width, height: 900 });
    at[width] = (await cardOf(sel)).height;
  }
  return at;
};
const linkedCard = "#token-list > li.linked";
await page.waitForSelector(linkedCard);
checks.blockCard = { before: await cardOf(linkedCard), hash: await page.evaluate(() => location.hash), heights: [await cardHeights(linkedCard)] };
expect("a machine link: the machine's card, marked, with the focus on its lock icon", checks.blockCard.hash === "#tokens" && checks.blockCard.before.focused
  && checks.blockCard.before.label === "Block laptop-claude for 1 h" && !checks.blockCard.before.on && checks.blockCard.before.badge === null, checks.blockCard);
await capture("machine-link");
await page.click(`${linkedCard} .block-button`);
await page.waitForSelector("#block-dialog[open]");
checks.blockAsk = { title: (await text("#block-dialog-title"))[0], choices: await page.locator("#block-choices input").count(), button: (await text("#block-submit"))[0] };
expect("the lock icon asks before it blocks", checks.blockAsk.title === "Block laptop-claude" && checks.blockAsk.choices === 0 && checks.blockAsk.button === "Block for 1 h", checks.blockAsk);
await capture("block-dialog");
await page.click("#block-submit");
checks.blocked = await settle(() => cardOf(linkedCard), (c) => c.on);
checks.blockedList = (await vaultRead("/v1/blocks")).blocks.map((x) => [x.agent_id, x.instance_id || ""]);
expect("a block: no tap, and the card says how long it holds", checks.blocked.ok && checks.blocked.last.badge === "Blocked 1 h" && checks.blocked.last.label === "Lift the block on laptop-claude"
  && JSON.stringify(checks.blockedList) === JSON.stringify([["laptop-claude", ""]]) && !(await visible("#tap")), [checks.blocked, checks.blockedList]);
expect("a block: the notice, and the way back to the page that sent the person", /^laptop-claude is blocked until /.test((await text("#notice > p"))[0] || "")
  && (await page.getAttribute("#notice a", "href")) === "https://scro.example/history", await text("#notice"));
await capture("machine-blocked");
checks.blockCard.heights.push(await cardHeights(linkedCard));
expect("a block: the card keeps its height", JSON.stringify(checks.blockCard.heights[0]) === JSON.stringify(checks.blockCard.heights[1]), checks.blockCard.heights);
await page.click(`${linkedCard} .block-button`);
await page.waitForSelector("#tap[open]");
checks.liftTap = { title: (await text("#tap-title"))[0], button: (await text("#tap-approve"))[0] };
expect("the lock icon of a blocked machine lifts the block with a passkey", checks.liftTap.title === "Lift the block on laptop-claude" && checks.liftTap.button === "Lift with passkey", checks.liftTap);
await capture("block-lift");
await page.click("#tap-approve");
checks.lifted = await settle(() => cardOf(linkedCard), (c) => !c.on);
expect("a lift: the card shows no block", checks.lifted.ok && checks.lifted.last.badge === null && (await vaultRead("/v1/blocks")).blocks.length === 0, checks.lifted);
await page.goto("about:blank");
await page.goto("https://broker.test/#machine=laptop-claude&return=//evil.example");
await page.waitForSelector("#error:not([hidden])");
expect("a machine link with a return path that is not a page on the UI origin is refused", /this link's machine was refused/i.test((await text("#error"))[0]), await text("#error"));
await page.goto("about:blank");
await page.goto("https://broker.test/#machine=other-machine");
await page.waitForSelector("#error:not([hidden])");
expect("a machine link for a machine the vault does not have says so", /no machine or cloud job is named other-machine/i.test((await text("#error"))[0]), await text("#error"));

// ---- lifts of a branch freeze ----
const frozenAt = JSON.parse(cases["branch-unfreeze"].model.signed.change).frozenAt;
await open(`#unfreeze=octo/hello/12/${frozenAt}&return=//evil.example`);
expect("R8: a return path that is not a page on the UI origin refuses the hand-off", (await visible("#ceremony-refused")) && (await page.locator("#ceremony-approve").count()) === 0
  && JSON.stringify(await viewLinks()) === JSON.stringify(["https://scro.example/"]), [await text("#ceremony-refused"), await viewLinks()]);
await open(`#unfreeze=octo/hello/13/${frozenAt}`);
expect("a lift of another freeze: the gate has none", (await visible("#ceremony-refused")) && (await page.locator("#ceremony-approve").count()) === 0, await text("#ceremony-refused"));

// A cancelled passkey prompt: why, under the button, which stays to try again (R6).
// A lift offers only passkeys that unlock (G3), so the message names them.
await open(`#unfreeze=octo/hello/12/${frozenAt}`);
await cdp.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: false });
await page.click("#ceremony-approve");
await page.waitForSelector("#ceremony-error:not([hidden])", { timeout: 15000 });
checks.cancelledTap = { error: (await text("#ceremony-error"))[0], tap: await enabled("#ceremony-approve"),
  below: await page.evaluate(() => Boolean(document.getElementById("ceremony-approve").compareDocumentPosition(document.getElementById("ceremony-error")) & Node.DOCUMENT_POSITION_FOLLOWING)) };
await cdp.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: true });
expect("R6: a cancelled prompt says so under the button, which stays to try again",
  checks.cancelledTap.error === "No passkey that unlocks answered: the prompt was cancelled or timed out, or this device holds only a passkey that approves only. Only a passkey that unlocks can unfreeze a branch: scro-proxy-testkit. Nothing was signed."
  && checks.cancelledTap.tap && checks.cancelledTap.below, checks.cancelledTap);
await capture("tap-cancelled");
// A finish whose connection dropped may have landed: No answer, never Not done.
await setRoute("**/v1/relay/*.finish", (route) => route.fulfill({
  status: 502,
  contentType: "application/json",
  body: JSON.stringify({ error: "fence_upstream_closed", message: "the connection to scro closed before it answered. A change you made may be stored: check before you try again" }),
}), { times: 1 });
await page.click("#ceremony-approve");
await page.waitForSelector("#ceremony-restart", { timeout: 15000 });
await clearRoute("**/v1/relay/*.finish");
checks.droppedFinish = (await text("#ceremony-error > p"))[0];
expect("a finish whose connection dropped says No answer", /^No answer: .*may be stored: check before you try again/i.test(checks.droppedFinish), checks.droppedFinish);
await page.click("#ceremony-restart");
await page.waitForSelector("#ceremony-approve:not([disabled])", { timeout: 15000 });
// A refused finish: why, under the button, its code under Details, and Start again, which begins a new ceremony.
await fetch("http://127.0.0.1:62787/fake/passkeys-unavailable", { method: "POST" });
await page.click("#ceremony-approve");
await page.waitForSelector("#ceremony-restart", { timeout: 15000 });
checks.failedFinish = { error: (await text("#ceremony-error > p"))[0], code: (await text("#ceremony-error .error-details code"))[0], tap: await page.locator("#ceremony-approve").count() };
expect("R6, F18: a refused finish says why under the button, the code under Details, and offers Start again",
  /^Not done: The gate process cannot read the passkey list/.test(checks.failedFinish.error) && checks.failedFinish.code === "passkeys_unavailable" && checks.failedFinish.tap === 0, checks.failedFinish);
await capture("tap-failed");
await page.click("#ceremony-restart");
await page.waitForSelector("#ceremony-approve", { timeout: 15000 });
r = await approve();
expect("Start again: a new ceremony, and the lift", /Unfrozen\./.test(r.done.join()) && lastFinish()?.ok, [r, lastFinish()]);

await open(`#unfreeze=octo/hello/12/${frozenAt}&return=/approvals`);
expect("frozen-branch lift: tap enabled, cause in the gate box", (await enabled("#ceremony-approve")) && (await text(".gate-box")).some((t) => /Auto-merge is on/.test(t)), await text(".gate-box"));
await capture("unfreeze");
r = await approve();
expect("frozen-branch lift: done", /Unfrozen\./.test(r.done.join()) && lastFinish()?.ok, [r, lastFinish()]);
expect("R8: a branch freeze's lift goes back to the queue that sent it", JSON.stringify(await viewLinks()) === JSON.stringify(["https://scro.example/approvals"]), await viewLinks());

// ---- markup is text ----
await fetch("http://127.0.0.1:62787/fake/markup", { method: "POST" });
await open(`#unfreeze=octo/hello/12/${frozenAt}`);
checks.markup = await page.evaluate(() => ({ imgs: document.querySelectorAll("#ceremony img, #ceremony script, #ceremony b").length, text: document.getElementById("ceremony-main").textContent }));
expect("markup renders as text", checks.markup.imgs === 0 && checks.markup.text.includes("<img src=x onerror=alert(1)>") && checks.markup.text.includes("</script><p>not markup</p>"), checks.markup);
await capture("markup");

// ---- sign-in ----
await open("#signin=signinAAAAAAAAAAAAAAAA");
expect("sign-in: names the UI origin", (await text("#ceremony-lede")).join() === "Sign in to scro at https://scro.example.", await text("#ceremony-lede"));
await capture("signin");
await page.click("#ceremony-approve");
await page.waitForURL(/^https:\/\/scro\.example\/signin#code=/, { timeout: 20000 });
const code = fakeLog().filter((e) => e.event === "code").at(-1)?.code;
expect("sign-in: back to the UI origin with the code", page.url() === `https://scro.example/signin#code=${code}` && lastFinish()?.ok, [page.url(), code]);

// ---- a locked vault: the unlock first, then the hand-off ----
// Until the first unlock since the proxy process started, the gate process
// can check no tap (seam.md §4). The check locks the real vault, and
// statusPatch overrides members of /v1/status, such as passkeys_verified
// false after a restart; with untilUnlock it lapses once the real vault is
// unlocked, as a restart's unverified list does.
let statusPatch = null;
let untilUnlock = false;
await setRoute("https://broker.test/v1/status", async (route) => {
  const real = await vaultRead("/v1/status");
  if (untilUnlock && real.vault === "unlocked") statusPatch = null;
  await route.fulfill({ json: { ...real, ...statusPatch }, headers: { "cache-control": "no-store" } });
});
const unverified = { passkeys_verified: false };
async function lockVault() {
  await page.goto("about:blank");
  await page.goto("https://broker.test/#vault");
  await page.click("#header-lock");
  await tapApprove();
  await page.waitForSelector("#unlock-card:not([hidden])", { timeout: 15000 });
}
await lockVault();
statusPatch = unverified;
untilUnlock = true;
const begunBefore = fakeLog().filter((e) => e.event === "begin").length;
await open("#signin=signinAAAAAAAAAAAAAAAA");
checks.lockedSignin = { lede: (await text("#ceremony-lede"))[0], form: await visible("#ceremony-unlock-form"), why: (await text("#ceremony-unlock-form > p"))[0],
  button: (await text("#ceremony-unlock"))[0], tap: await page.locator("#ceremony-approve").count(), begun: fakeLog().filter((e) => e.event === "begin").length - begunBefore };
expect("locked sign-in: the unlock comes first, in plain words, and no sign-in begins before it",
  !checks.lockedSignin.lede && checks.lockedSignin.form && checks.lockedSignin.tap === 0 && checks.lockedSignin.begun === 0
  && checks.lockedSignin.why === "Agents' requests fail, and scro cannot check a tap, until you unlock."
  && checks.lockedSignin.button === "Unlock for 1 d", checks.lockedSignin);
await capture("signin-locked");
await page.selectOption("#ceremony-unlock-duration", String(3600));
await page.click("#ceremony-unlock");
await tapApprove();
await page.waitForSelector("#ceremony-approve", { timeout: 15000 });
checks.unlockedSignin = { note: (await text("#ceremony-unlocked"))[0], lede: (await text("#ceremony-lede"))[0], vault: (await vaultRead("/v1/status")).vault, href: await page.evaluate(() => location.href) };
expect("locked sign-in: one unlock tap opens the vault, and the sign-in begins on the same page",
  checks.unlockedSignin.note === "The vault is unlocked for 1 h. Next: sign in." && checks.unlockedSignin.lede === "Sign in to scro at https://scro.example."
  && checks.unlockedSignin.vault === "unlocked" && checks.unlockedSignin.href === "https://broker.test/#signin=signinAAAAAAAAAAAAAAAA", checks.unlockedSignin);
await page.click("#ceremony-approve");
await page.waitForURL(/^https:\/\/scro\.example\/signin#code=/, { timeout: 20000 });
const lockedCode = fakeLog().filter((e) => e.event === "code").at(-1)?.code;
expect("locked sign-in: the second tap signs in and goes back with the code", page.url() === `https://scro.example/signin#code=${lockedCode}` && lockedCode !== code, [page.url(), lockedCode]);

// A finish that finds the passkey list unreadable, after a restart since the
// page read its status, shows the unlock step again instead of the error.
await open("#signin=signinAAAAAAAAAAAAAAAA");
await fetch("http://127.0.0.1:62787/fake/passkeys-unavailable", { method: "POST" });
statusPatch = unverified;
untilUnlock = false;
await page.click("#ceremony-approve");
await page.waitForSelector("#ceremony-unlock-form", { timeout: 15000 });
checks.raceSignin = { error: await visible("#ceremony-error"), lede: (await text("#ceremony-lede"))[0], last: lastFinish() };
expect("sign-in: a finish refused with passkeys_unavailable after a restart leads to the unlock, not an error",
  !checks.raceSignin.error && !checks.raceSignin.lede && checks.raceSignin.last?.passkeys_unavailable === true, checks.raceSignin);
// The vault was unlocked elsewhere meanwhile: the unlock button reads the status first and begins with no unlock tap.
statusPatch = null;
await page.click("#ceremony-unlock");
await page.waitForSelector("#ceremony-approve", { timeout: 15000 });
expect("unlock step: a vault unlocked elsewhere meanwhile begins the hand-off with no unlock tap",
  !(await visible("#tap")) && (await text("#ceremony-lede"))[0] === "Sign in to scro at https://scro.example.", await text("#ceremony-lede"));

// An unlock hand-off (#unlock=<return path>) unlocks and goes back to that
// page on SCRO_PROXY_UI_ORIGIN.
await lockVault();
await open("#unlock=/passkeys");
checks.unlockHandoff = { title: (await text("#ceremony-title"))[0], lede: (await text("#ceremony-lede"))[0], why: (await text("#ceremony-unlock-form > p"))[0], nav: await visible("#nav") };
expect("unlock hand-off: the unlock alone, what the lock stops, and that the page goes back to scro",
  checks.unlockHandoff.title === "Unlock the vault" && checks.unlockHandoff.lede === "Then this page takes you back to scro."
  && checks.unlockHandoff.why === "Agents' requests fail until you unlock." && !checks.unlockHandoff.nav, checks.unlockHandoff);
await capture("unlock-handoff");
// A cancelled unlock prompt: why, under the unlock button (R6).
await cdp.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: false });
await page.click("#ceremony-unlock");
await tapApprove();
await page.waitForSelector("#ceremony-unlock-error:not([hidden])", { timeout: 15000 });
checks.unlockCancelled = (await text("#ceremony-unlock-error"))[0];
await cdp.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: true });
expect("R6: a cancelled unlock prompt says why under the unlock button", /^Not done: No passkey that unlocks answered/.test(checks.unlockCancelled), checks.unlockCancelled);
await page.selectOption("#ceremony-unlock-duration", String(3600));
await page.click("#ceremony-unlock");
await tapApprove();
await page.waitForURL("https://scro.example/passkeys", { timeout: 20000 });
expect("unlock hand-off: one tap unlocks, then back to the return path", (await vaultRead("/v1/status")).vault === "unlocked", await vaultRead("/v1/status"));
// The way back replaced the hand-off in the history, so Back leaves it behind instead of bouncing forward.
await page.goBack();
await page.waitForTimeout(1500);
expect("unlock hand-off: Back from scro goes to the page before the vault page", page.url() === "about:blank", page.url());
// An unlock hand-off whose vault was unlocked elsewhere meanwhile goes back with no tap.
statusPatch = { vault: "locked", window_ends_at: null };
await open("#unlock=/activity");
await page.waitForSelector("#ceremony-unlock-form");
statusPatch = null;
await page.click("#ceremony-unlock");
await page.waitForURL("https://scro.example/activity", { timeout: 15000 });
expect("unlock hand-off: a vault unlocked elsewhere meanwhile goes back with no tap", true, null);
await page.goto("about:blank");
await page.goto("https://broker.test/#unlock=/approvals/apr_once000000000000");
await page.waitForURL("https://scro.example/approvals/apr_once000000000000", { timeout: 15000 });
expect("unlock hand-off: an unlocked vault goes back at once", true, null);
checks.unlockHostile = [];
for (const fragment of ["#unlock=//evil.example", "#unlock=/%2F%2Fevil.example", "#unlock=https://evil.example/"]) {
  await open(fragment);
  checks.unlockHostile.push({ fragment, href: await page.evaluate(() => location.href), refused: (await text("#ceremony-refused p"))[0], form: await page.locator("#ceremony-unlock-form").count() });
}
expect("unlock hand-off: a return path that is not a page on the UI origin is refused and goes nowhere",
  checks.unlockHostile.every((x) => x.href.startsWith("https://broker.test/") && x.form === 0
    && x.refused === "The link that opened this page names no scro page to go back to. Open it again from scro."), checks.unlockHostile);
await clearRoute("https://broker.test/v1/status");

// ---- the vault views still work without a hand-off ----
// A browser with no read cookie lists nothing until one read tap.
await page.goto("about:blank");
await context.clearCookies();
await page.goto("https://broker.test/#credentials");
await page.waitForSelector("#read-needed:not([hidden])");
checks.unread = await page.evaluate(() => ({ list: document.getElementById("credential-list").checkVisibility(), overview: [...document.querySelectorAll("#overview .summary-label")].map((e) => e.textContent) }));
expect("a browser with no read cookie: the banner and no vault lists", !checks.unread.list && checks.unread.overview.length === 0, checks.unread);
await capture("read-needed");
await page.click("#read-button");
await page.waitForSelector("#tap[open]");
await page.click("#tap-approve");
await page.waitForSelector("#credential-list li");
expect("one read tap lists the vault", !(await visible("#read-needed")), null);
checks.views = await page.evaluate(() => ({ nav: !document.getElementById("nav").hidden, credentials: !document.getElementById("credentials").hidden, ceremony: !document.getElementById("ceremony").hidden, rows: document.querySelectorAll("#credential-list > li").length }));
// The bootstrap's GitHub credential and run.sh's two Cloudflare credentials stored before the gate.
expect("vault views: the tabs and the credentials view, no ceremony", checks.views.nav && checks.views.credentials && !checks.views.ceremony && checks.views.rows === 3, checks.views);
await page.evaluate((at) => { location.hash = `#unfreeze=octo/hello/12/${at}`; }, frozenAt);
await page.waitForFunction(() => !document.getElementById("ceremony").hidden && document.getElementById("nav").hidden);
await page.evaluate(() => { location.hash = "#passkeys"; });
await page.waitForFunction(() => document.getElementById("ceremony").hidden && !document.getElementById("passkeys").hidden && !document.getElementById("nav").hidden);
expect("vault views: a hand-off and back by the hash", true, null);
await capture("passkeys-list");
// A tab's explanation sits in the info fold beside its title: closed at first, opened and closed from the keyboard.
const aboutShown = () => page.evaluate(() => document.querySelector("#passkeys details.about").open && document.querySelector("#passkeys .about-body").checkVisibility());
checks.aboutFold = { closed: await aboutShown() };
await page.focus("#passkeys details.about > summary");
await page.keyboard.press("Enter");
checks.aboutFold.open = await aboutShown();
checks.aboutFold.label = await page.getAttribute("#passkeys details.about > summary", "aria-label");
await capture("passkeys-about-open");
await page.keyboard.press("Enter");
checks.aboutFold.closedAgain = await aboutShown();
expect("passkeys: the info fold beside the title opens and closes from the keyboard", !checks.aboutFold.closed && checks.aboutFold.open && !checks.aboutFold.closedAgain
  && checks.aboutFold.label === "About passkeys", checks.aboutFold);

// ---- a key stored before its preset's gate: Replace and Edit rules each end at the gate and the preset's rules (C315, C367, C366, C368) ----
// run.sh stored both with no gate and two deny rules the preset dropped when it gained the gate.
const BEFORE_GATE = { replaced: "cloudflare-b4g8t2kq", edited: "cloudflare-r7m3w9xz" };
const OLD_FLOOR = ["* api.cloudflare.com/client/v4/memberships/**", "* api.cloudflare.com/client/v4/accounts/*/pages/projects/*/upload-token"];
const cfPreset = (await vaultRead("/v1/presets")).presets.find((p) => p.name === "cloudflare");
const ruleLine = (r) => `${r.methods.join(" ")} ${r.host}${r.path}`;
const ruleLines = (c) => ({ allow: c.allow.map(ruleLine), deny: c.deny.map(ruleLine), inject: c.inject });
const credRow = (id) => `#credential-list li:has(.item-title:text-is("${id}"))`;
// dangerTap reads the open tap's red section and the rows it signs.
const dangerTap = () => page.evaluate(() => ({
  title: document.getElementById("tap-title").textContent,
  intro: document.getElementById("tap-intro").textContent,
  steps: document.querySelectorAll("#tap .tap-steps li").length,
  danger: [...document.querySelectorAll("#tap .tap-danger dt")].map((dt) => dt.textContent),
  group: document.querySelector("#tap .tap-danger dd .danger")?.textContent,
  removed: [...document.querySelectorAll("#tap .tap-danger dd li")].map((li) => li.textContent),
  hint: document.querySelector("#tap .tap-danger details.about .about-body")?.textContent,
  approve: !document.getElementById("tap-approve").disabled,
  rows: [...document.querySelectorAll("#tap .tap-body .facts-dl > dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent.replace(/\s+/g, " ").trim()]),
}));
const gateHint = "From now on the gate cloudflare decides these requests.";
await page.click('#nav a[href="#credentials"]');
await page.waitForSelector(credRow(BEFORE_GATE.edited));
checks.beforeGateRows = await page.evaluate(() => [...document.querySelectorAll("#credential-list li .meta")].map((p) => p.textContent).filter((t) => t.startsWith("Skips the gate")));
expect("before the gate: both credentials say they skip the gate, and that Edit rules or Edit secret stores them with it",
  JSON.stringify(checks.beforeGateRows) === JSON.stringify(Array(2).fill("Skips the gate cloudflare. Edit rules or Edit secret stores it with the gate.")), checks.beforeGateRows);
await capture("credentials-before-gate");

// Replace: the form holds the preset's rules and the gate, and the tap names the group and the dropped deny rules in red.
await rowAction(`${credRow(BEFORE_GATE.replaced)}`, "Edit secret");
await page.waitForSelector("#credential-form:not([hidden])");
checks.beforeGateForm = { gate: (await text("#cred-gate"))[0], group: (await text("#cred-group"))[0], allow: await page.inputValue("#cred-allow"), deny: await page.inputValue("#cred-deny") };
expect("before the gate: Replace fills the preset's rules, the gate and its group", checks.beforeGateForm.gate === "cloudflare" && checks.beforeGateForm.group === "cloudflare"
  && checks.beforeGateForm.allow === cfPreset.allow.map(ruleLine).join("\n") && checks.beforeGateForm.deny === cfPreset.deny.map(ruleLine).join("\n"), checks.beforeGateForm);
checks.egressReplace = await egressBox("#credential-form");
expect("egress IPs: Edit secret shows them, with the stored credential's provider", showsEgress(checks.egressReplace) && /Client IP Address Filtering/.test(checks.egressReplace.about), checks.egressReplace);
await page.fill("#cred-secret", "cf-before-gate-rotated");
await page.click("#credential-form button[type=submit]");
await tapApprove("Passkey tap 1 of 2");
await page.waitForSelector('#tap[open] .tap-step:has-text("Passkey tap 2 of 2")', { timeout: 15000 });
checks.beforeGateReplaceTap = await dangerTap();
expect("before the gate: the Replace tap names the new group and the dropped deny rules in red, with the gate's hint, and waits for the second confirmation",
  JSON.stringify(checks.beforeGateReplaceTap.danger) === JSON.stringify(["Credential group changed", "Deny rules removed"]) && checks.beforeGateReplaceTap.group === "none → cloudflare"
  && JSON.stringify(checks.beforeGateReplaceTap.removed) === JSON.stringify(OLD_FLOOR) && checks.beforeGateReplaceTap.hint === gateHint && !checks.beforeGateReplaceTap.approve
  && checks.beforeGateReplaceTap.rows.some(([k, val]) => k === "Gate" && val === "cloudflare"), checks.beforeGateReplaceTap);
await capture("before-gate-replace-tap");
await page.check("#tap label.confirm input");
await page.click("#tap-approve");
await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
const replacedNow = await storedCredential(BEFORE_GATE.replaced);
expect("before the gate: the Replace stores the gate, its group and the preset's rules", replacedNow && replacedNow.gate === "cloudflare" && replacedNow.group === "cloudflare"
  && JSON.stringify(ruleLines(replacedNow)) === JSON.stringify(ruleLines(cfPreset)), replacedNow);

// Edit rules: the dialog opens on the preset's rules, and one tap adds the gate and keeps the secret.
await rowAction(`${credRow(BEFORE_GATE.edited)}`, "Edit rules");
await page.waitForSelector("#rules-dialog[open]");
checks.beforeGateRules = { lede: (await text("#rules-lede"))[0], allow: await page.inputValue("#rules-allow"), deny: await page.inputValue("#rules-deny") };
expect("before the gate: Edit rules opens on the preset's rules and says it adds the gate", checks.beforeGateRules.lede === "Adds the gate cloudflare. Its secret, placeholder and machines stay as they are."
  && checks.beforeGateRules.allow === cfPreset.allow.map(ruleLine).join("\n") && checks.beforeGateRules.deny === cfPreset.deny.map(ruleLine).join("\n"), checks.beforeGateRules);
const editedBefore = await storedCredential(BEFORE_GATE.edited);
await page.click("#rules-form button[type=submit]");
await page.waitForSelector("#tap[open] .tap-danger");
checks.beforeGateRulesTap = await dangerTap();
expect("before the gate: the Edit rules tap is one tap that signs the gate and its group, names the group and the dropped deny rules in red, and waits for the second confirmation",
  checks.beforeGateRulesTap.title === "Change a credential's rules" && checks.beforeGateRulesTap.steps === 0 && /adds the gate below/.test(checks.beforeGateRulesTap.intro)
  && JSON.stringify(checks.beforeGateRulesTap.danger) === JSON.stringify(["Credential group changed", "Deny rules removed"]) && checks.beforeGateRulesTap.group === "none → cloudflare"
  && JSON.stringify(checks.beforeGateRulesTap.removed) === JSON.stringify(OLD_FLOOR) && checks.beforeGateRulesTap.hint === gateHint && !checks.beforeGateRulesTap.approve
  && checks.beforeGateRulesTap.rows.some(([k, val]) => k === "Gate" && val === "cloudflare") && checks.beforeGateRulesTap.rows.some(([k, val]) => k === "Credential group" && val === "cloudflare"),
  checks.beforeGateRulesTap);
await capture("before-gate-rules-tap");
await page.check("#tap label.confirm input");
await page.click("#tap-approve");
await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
// The notice shows before the credential list re-renders from the next read.
const editedRowsGated = await page.waitForFunction(
  () => ![...document.querySelectorAll("#credential-list li .meta")].some((p) => p.textContent.startsWith("Skips the gate")),
  null, { timeout: 15000 },
).then(() => true, () => false);
const editedNow = await storedCredential(BEFORE_GATE.edited);
expect("before the gate: Edit rules stores the gate, its group and the preset's rules, and keeps the placeholder", editedNow && editedNow.gate === "cloudflare" && editedNow.group === "cloudflare"
  && JSON.stringify(ruleLines(editedNow)) === JSON.stringify(ruleLines(cfPreset)) && editedNow.placeholder === editedBefore.placeholder && editedNow.updated_at !== editedBefore.updated_at
  && (await text("#notice"))[0] === `Rules of credential ${BEFORE_GATE.edited} changed, with the gate cloudflare. Its secret and machines stay as they were.`
  && editedRowsGated, [editedNow, await text("#notice"), editedRowsGated]);
// The rest of this check starts from the bootstrap's one credential.
for (const [i, id] of Object.values(BEFORE_GATE).entries()) {
  await rowAction(credRow(id), "Delete");
  if (i === 0) {
    // The delete's tap names the machines that drop it and, for a gated credential, how to rotate instead (C463).
    await page.waitForSelector("#tap[open]");
    checks.deleteTap = await page.evaluate(() => ({ intro: document.getElementById("tap-intro").textContent,
      rows: Object.fromEntries([...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent.replace(/\s+/g, " ").trim()])) }));
    expect("delete: the tap says every machine drops it, names the machines, and offers Edit secret to rotate",
      /every machine that uses it drops it/.test(checks.deleteTap.intro) && /^(No machine uses it\.|.+ drops? it\.)$/.test(checks.deleteTap.rows.Machines || "")
      && checks.deleteTap.rows["To rotate"] === "Edit secret keeps the id, its machines and the policy that names it." && !("GitHub policy" in checks.deleteTap.rows), checks.deleteTap);
  }
  await tapApprove();
  await page.waitForSelector(credRow(id), { state: "detached", timeout: 15000 });
}

// ---- a passkey offer, added with one tap (ui-merge.md §8) ----
const testkitBin = new URL("../../bin/scro-proxy-testkit", import.meta.url).pathname;
// startOffer runs scro-proxy-testkit offer as the canary box does: it prints the code, then waits for the add.
function startOffer(name) {
  const p = spawn(testkitBin, ["offer", "--admin", "http://127.0.0.1:62081", "--origin", "https://broker.test",
    "--name", name, "--state", `${work}/testkit/${name}.json`, "--timeout", "3m"]);
  let out = "";
  let err = "";
  p.stdout.on("data", (d) => (out += d));
  p.stderr.on("data", (d) => (err += d));
  const exited = new Promise((resolve) => p.on("close", (status) => resolve({ status, err })));
  const code = (async () => {
    for (let i = 0; i < 300; i++) {
      const m = out.match(/^(\d{4} \d{4})$/m);
      if (m) return m[1];
      await sleep(50);
    }
    throw new Error(`the testkit printed no code: ${err}`);
  })();
  return { proc: p, code, exited };
}
async function openPasskeys() {
  await page.goto("about:blank");
  await page.goto("https://broker.test/#passkeys");
  await page.waitForSelector("#passkey-offer-list li", { timeout: 15000 });
  await page.waitForTimeout(300);
}
expect("offer: serve warns that offers are on", readFileSync(`${work}/proxy.log`, "utf8").includes("passkey offers are on (SCRO_PROXY_PASSKEY_OFFERS=on)"), null);
const runner = startOffer("canary-runner");
const runnerCode = await runner.code;
await openPasskeys();
checks.offer = await page.evaluate(() => ({
  on: !document.getElementById("offers-on").hidden,
  rows: document.querySelectorAll("#passkey-offer-list > li").length,
  text: document.getElementById("passkey-offer-list").textContent.replace(/\s+/g, " ").trim(),
  code: document.querySelector("#passkey-offer-list .offer-code").textContent.trim(),
  unchecked: [...document.querySelectorAll("#passkey-offer-list .agent-text > p")].map((p) => p.textContent),
  // The card's own words, less the text scro did not check.
  own: [...document.querySelectorAll("#passkey-offer-list .item-main > :not(.agent-text)")].map((el) => el.textContent).join(" "),
}));
expect("offer: the page says offers are on", checks.offer.on, checks.offer);
expect("offer: one offer, its name, approves only and the testkit's code", checks.offer.rows === 1 && checks.offer.code === runnerCode
  && /canary-runner/.test(checks.offer.text) && /approves only/.test(checks.offer.text), [checks.offer, runnerCode]);
expect("offer: the code comes first, and the name only as unverified text", checks.offer.own.startsWith(runnerCode) && !/canary-runner/.test(checks.offer.own)
  && checks.offer.unchecked.join() === "Unverified name,canary-runner", checks.offer);
await capture("passkey-offer");
await page.click("#passkey-offer-list button:has-text('Add with one tap')");
await page.waitForSelector("#tap[open]");
checks.offerTap = await page.evaluate(() => [...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent]));
checks.offerTapName = await text("#tap .agent-text > p");
expect("offer: the tap shows the code, the kind and the offer it signs", checks.offerTap.some(([k, val]) => k === "Code" && val === runnerCode)
  && checks.offerTap.some(([k, val]) => k === "Kind" && val === "approves only") && checks.offerTap.some(([k]) => k === "Passkey offer"), checks.offerTap);
expect("offer: the tap shows the name as unverified text", checks.offerTapName.join() === "Unverified name,canary-runner", checks.offerTapName);
await capture("passkey-offer-tap");
await page.click("#tap-approve");
await page.waitForFunction(() => !document.getElementById("notice").hidden || !document.getElementById("error").hidden, null, { timeout: 30000 });
const added = await runner.exited;
expect("offer: one tap added it and the testkit saw it", added.status === 0 && (await text("#notice")).some((t) => /canary-runner added from the offer; it approves only/.test(t)), [added, await text("#notice"), await text("#error")]);
// The page refreshes after the tap: the passkey list first, then the offers.
const offerAdded = await settle(async () => ({
  page: await page.evaluate(() => ({
    listed: [...document.querySelectorAll("#passkey-list > li")].some((li) => /canary-runner/.test(li.textContent) && /approves only/.test(li.textContent)),
    offersHidden: document.getElementById("passkey-offers").hidden,
  })),
  kind: (await vaultRead("/v1/status")).passkeys.find((p) => p.name === "canary-runner")?.kind ?? null,
  offers: (await vaultRead("/v1/passkey-offers")).offers.length,
}), (s) => s.page.listed && s.page.offersHidden && s.kind === "approves only" && s.offers === 0);
expect("offer: the passkey is listed as approves only, and no offer is left", offerAdded.ok, offerAdded.last);
await capture("passkey-offer-added");
// "Add the scro app" shows the pairing link with this vault's origin and its QR code.
await page.click("#app-pair");
await page.waitForSelector("#app-dialog[open]");
checks.appPair = await page.evaluate(() => ({
  href: document.getElementById("app-pair-link").getAttribute("href"),
  url: document.getElementById("app-pair-url").textContent,
  modules: (document.getElementById("app-pair-qr-path").getAttribute("d") || "").split("M").length - 1,
}));
expect("app pairing: the dialog links scro://pair with this vault's origin and draws its QR code",
  checks.appPair.href === "scro://pair?vault=https://broker.test" && checks.appPair.url === checks.appPair.href && checks.appPair.modules > 100, checks.appPair);
await capture("app-pair");
await page.click("#app-dialog .dialog-foot [data-close]");
await page.waitForSelector("#app-dialog", { state: "hidden" });
// The passkey picker (C275): a change that widens access offers only the
// passkeys that unlock, and says so when none answers; any other change offers
// every passkey.
const bootRow = "#token-list > li:has(.item-title:has-text('laptop-claude'))";
await page.goto("about:blank");
await page.goto("https://broker.test/#tokens");
await page.waitForSelector(bootRow);
const runnerId = (await vaultRead("/v1/status")).passkeys.find((p) => p.name === "canary-runner").credential_id;
// offeredBy approves the open tap, which the authenticator then refuses, and
// returns the ids the page offered.
const offeredBy = async () => {
  await page.evaluate(() => { window.scroOffered = null; });
  await tapApprove();
  await page.waitForFunction(() => window.scroOffered !== null && !document.querySelector("#tap[open]"), null, { timeout: 15000 });
  return page.evaluate(() => window.scroOffered);
};
await cdp.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: false });
await page.click(`${bootRow} button[aria-label="Renew laptop-claude"]`);
await page.click('#renew-dial .dial-tick[aria-checked="true"]');
checks.picker = { widening: await offeredBy() };
await page.waitForSelector("#error:not([hidden])", { timeout: 15000 });
checks.picker.error = (await text("#error"))[0];
await rowAction(bootRow, "Add a label");
await page.waitForSelector("#label-dialog[open]");
await page.fill("#label-field", "picker");
await page.click("#label-form button[type=submit]");
checks.picker.other = await offeredBy();
await page.keyboard.press("Escape");
await cdp.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: true });
expect("passkey picker: token.renew offers only the passkey that unlocks and names it when none answers; a label change offers both",
  JSON.stringify(checks.picker.widening) === JSON.stringify([state.passkey.id])
  && checks.picker.error.includes(`Only a passkey that unlocks can renew a machine's token: ${state.name}`)
  && checks.picker.other.length === 2 && checks.picker.other.includes(runnerId) && checks.picker.other.includes(state.passkey.id), checks.picker);
// A second offer, as the scro app opens one: a passkey of the virtual
// authenticator, a P-256 unwrap key, and possession over the scoped offer
// challenge. Its name is one a sender may pick to pass as scro's words.
const appName = "scro checked this\u202e";
const appOffer = await page.evaluate(async (name) => {
  const b64u = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const fromB64u = (t) => Uint8Array.from(atob(t.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (t.length % 4)) % 4)), (c) => c.charCodeAt(0));
  const post = async (path, body) => {
    const res = await fetch(path, { method: "POST", credentials: "omit", redirect: "error",
      headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    if (!res.ok) throw new Error(`${path}: ${res.status} ${await res.text()}`);
    return res.json();
  };
  const random = (n) => crypto.getRandomValues(new Uint8Array(n));
  const cred = await navigator.credentials.create({ publicKey: { rp: { id: "broker.test", name: "scro" }, user: { id: random(16), name: "app", displayName: "app" },
    challenge: random(32), pubKeyCredParams: [{ type: "public-key", alg: -7 }], authenticatorSelection: { userVerification: "required" } } });
  const r = cred.response;
  const registration = { credential_id: b64u(cred.rawId), client_data_json: b64u(r.clientDataJSON), authenticator_data: b64u(r.getAuthenticatorData()),
    public_key: b64u(r.getPublicKey()), alg: r.getPublicKeyAlgorithm() };
  const unwrap = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const commitment = await crypto.subtle.digest("SHA-256", random(32));
  const o = await post("/v1/passkey-offers", { name, registration, unwrap_key: b64u(await crypto.subtle.exportKey("raw", unwrap.publicKey)),
    status_key_sha256: b64u(commitment) });
  const challenge = await crypto.subtle.digest("SHA-256", new Uint8Array([
    ...new TextEncoder().encode("scro/v1/passkey-offer-status\x00"), ...fromB64u(o.challenge), ...new Uint8Array(commitment),
  ]));
  const a = await navigator.credentials.get({ publicKey: { challenge, rpId: "broker.test", allowCredentials: [{ type: "public-key", id: cred.rawId }], userVerification: "required" } });
  await post(`/v1/passkey-offers/${o.offer_id}/possession`, { possession: { credential_id: b64u(a.rawId), client_data_json: b64u(a.response.clientDataJSON),
    authenticator_data: b64u(a.response.authenticatorData), signature: b64u(a.response.signature) } });
  return { code: o.code, id: registration.credential_id };
}, appName);
await openPasskeys();
checks.appOffer = await page.evaluate(() => ({
  own: [...document.querySelectorAll("#passkey-offer-list .item-main > :not(.agent-text)")].map((el) => el.textContent).join(" "),
  unchecked: [...document.querySelectorAll("#passkey-offer-list .agent-text > p")].map((p) => p.textContent),
  add: document.querySelector("#passkey-offer-list .item-actions button").textContent,
}));
expect("app offer: the code comes first, the name only as unverified text, its format character shown",
  checks.appOffer.own.startsWith(`${appOffer.code} unlocks`) && !/scro checked/.test(checks.appOffer.own) && !/scro app ·/.test(checks.appOffer.own)
  && checks.appOffer.unchecked.join() === "Unverified name,scro checked this⟨U+202E⟩" && checks.appOffer.add === "Add with two taps", [checks.appOffer, appOffer.code]);
await capture("passkey-offer-app");
await page.click("#passkey-offer-list button:has-text('Add with two taps')");
await page.waitForSelector("#tap[open]");
checks.appOfferKeyTap = { steps: await text("#tap .tap-steps li"), intro: (await text("#tap-intro"))[0] };
expect("app offer: the taps name the offered passkey and the offer's unwrap key, never the scro app",
  JSON.stringify(checks.appOfferKeyTap.steps) === JSON.stringify(["Read the vault key", "Approve adding the offered passkey"])
  && checks.appOfferKeyTap.intro.includes("seal it to the offer's unwrap key") && !/scro app/.test(checks.appOfferKeyTap.intro), checks.appOfferKeyTap);
await page.click("#tap-approve");
await page.waitForSelector('#tap[open] .tap-step:has-text("Passkey tap 2 of 2")');
checks.appOfferTap = await page.evaluate(() => ({
  rows: [...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent]),
  unchecked: [...document.querySelectorAll("#tap .agent-text > p")].map((p) => p.textContent),
  own: document.getElementById("tap").textContent.replace([...document.querySelectorAll("#tap .agent-text")].map((el) => el.textContent).join(""), ""),
}));
expect("app offer: the add's tap leads with the code and shows the name only as unverified text",
  JSON.stringify(checks.appOfferTap.rows.slice(0, 2)) === JSON.stringify([["Code", appOffer.code], ["Kind", "unlocks"]])
  && checks.appOfferTap.unchecked.join() === "Unverified name,scro checked this⟨U+202E⟩" && !/scro checked/.test(checks.appOfferTap.own), checks.appOfferTap);
await capture("passkey-offer-app-tap");
// With another passkey that unlocks, the add waits the security delay: the
// proxy process's answer, stubbed so the offer stays open.
const inHours = (h) => new Date(Date.now() + h * 3600e3).toISOString().replace(/\.\d{3}Z$/, "Z");
await setRoute("https://broker.test/v1/actions", (route) => route.fulfill({ status: 200, contentType: "application/json",
  body: JSON.stringify({ ok: true, pending: { id: "AQIDBAUGBwgJCgsMDQ4PEA", earliest_finish_at: inHours(24), latest_finish_at: inHours(24 * 8) } }) }));
await page.click("#tap-approve");
const appPending = await settle(() => text("#notice"), (t) => t.some((x) => x.startsWith("Waiting:")));
await clearRoute("https://broker.test/v1/actions");
expect("app offer: a waiting add names the offer by its code", appPending.ok
  && appPending.last.some((t) => t.startsWith(`Waiting: add the passkey offered with code ${appOffer.code}.`) && !/scro checked/.test(t)), appPending.last);
// Dismissed on the page, the offer stays open on the proxy process.
await openPasskeys();
await page.click("#passkey-offer-list button:has-text('Dismiss')");
await page.waitForTimeout(200);
const stillOpen = await vaultRead("/v1/passkey-offers");
expect("offer: dismiss hides it on the page only, and names it by its code", await page.evaluate(() => document.getElementById("passkey-offers").hidden)
  && (await text("#notice")).some((t) => t.startsWith(`Offer ${appOffer.code} dismissed on this page`)) && stillOpen.offers.length === 1, [await text("#notice"), stillOpen]);
await cdp.send("WebAuthn.removeCredential", { authenticatorId, credentialId: Buffer.from(appOffer.id, "base64url").toString("base64") });
// The offered passkey, removed on the page with one tap of the passkey that unlocks.
await page.click("#passkey-list > li:has-text('canary-runner') button:has-text('Remove')");
await page.waitForSelector("#tap[open]");
checks.removeTap = { title: (await text("#tap-title"))[0], intro: (await text("#tap-intro"))[0],
  rows: await page.evaluate(() => [...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent])) };
await page.click("#tap-approve");
const passkeyRemoved = await settle(async () => ({
  notice: (await text("#notice"))[0],
  listed: await page.evaluate(() => [...document.querySelectorAll("#passkey-list > li")].some((li) => /canary-runner/.test(li.textContent))),
  names: (await vaultRead("/v1/status")).passkeys.map((p) => p.name),
}), (s) => s.notice === "Passkey canary-runner removed." && !s.listed && !s.names.includes("canary-runner"));
expect("passkey remove: the tap names the passkey and what it loses, and one tap takes it off the page's list and the proxy process's",
  checks.removeTap.title === "Remove a passkey" && checks.removeTap.intro === "This passkey can no longer approve changes."
  && checks.removeTap.rows.some(([k, val]) => k === "Passkey" && val === "canary-runner (approves only)")
  && checks.removeTap.rows.some(([k, val]) => k === "Action" && val === "passkey.remove") && passkeyRemoved.ok, [checks.removeTap, passkeyRemoved.last, await text("#error")]);

// ---- the intake: import from a machine (docs/intake.md) ----
// agentJSON calls an intake route on the agent host as scro import does.
async function agentJSON(path, body) {
  const out = await agent("POST", `https://scro.agent${path}`, JSON.stringify(body));
  const nl = out.lastIndexOf("\n");
  let json = null;
  try {
    json = JSON.parse(out.slice(0, nl));
  } catch {
    json = out.slice(0, nl);
  }
  return { status: Number(out.slice(nl + 1)), body: json };
}
// sealUpload seals plaintext to the page's public key as scro import does:
// a fresh ephemeral key from WebCrypto and vault.js's key schedule.
async function sealUpload(publicKey, intakeId, plaintext) {
  const P256 = { name: "ECDH", namedCurve: "P-256" };
  const eph = await crypto.subtle.generateKey(P256, true, ["deriveBits"]);
  const enc = new Uint8Array(await crypto.subtle.exportKey("raw", eph.publicKey));
  const pkR = await crypto.subtle.importKey("raw", publicKey, P256, false, []);
  const dh = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: pkR }, eph.privateKey, 256));
  const ks = await vault.hpkeKeySchedule(dh, enc, publicKey, new TextEncoder().encode(`cram/v1/intake\n${intakeId}`));
  const key = await crypto.subtle.importKey("raw", ks.key, "AES-GCM", false, ["encrypt"]);
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: ks.baseNonce, additionalData: new Uint8Array(0) }, key, plaintext));
  return { enc: vault.b64u(enc), ciphertext: vault.b64u(ciphertext) };
}
async function tapApprove(step) {
  await page.waitForSelector(step ? `#tap[open] .tap-step:has-text("${step}")` : "#tap[open]");
  await page.click("#tap-approve");
}
// subTab is the open sub-tab of the open view.
const subTab = () => page.evaluate(() => [...document.querySelectorAll(".subtabs:not([hidden]) a[aria-current]")].map((a) => a.getAttribute("href")));
// tapList reads where the open tap dialog is in its flow: each tap's name, done
// or current, and the approve button's text.
const tapList = () => page.evaluate(() => ({
  taps: [...document.querySelectorAll("#tap .tap-steps li")].map((li) => [li.textContent, li.classList.contains("done") ? "done" : li.getAttribute("aria-current") ? "now" : ""]),
  approve: document.getElementById("tap-approve")?.textContent,
}));
const pageText = () => page.evaluate(() => document.body.innerText);
const INTAKE_SECRETS = {
  openai: "sk-proj-intake-browser-check-0000",
  anthropic: "sk-ant-intake-browser-check-0000",
  gh: "gho_intakebrowsercheck0000000000000000",
  aws: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  awsDevId: "AKIAINTAKEBROWSER000",
  awsDev: "intake/browser/check/secret/access/key/0",
};
await page.goto("about:blank");
await page.goto("https://broker.test/#credentials");
await page.waitForSelector("#credential-list li");
await page.click("#credential-add");
await page.waitForSelector("#credential-choices [data-choice=intake]");
await page.click("#credential-choices [data-choice=intake]");
await page.waitForSelector("#intake-form:not([hidden]) #intake-start:not([hidden])");
expect("intake: the start explains the three taps", (await text("#intake-start .two-taps")).some((t) => /Three passkey taps/.test(t)), await text("#intake-start"));
await capture("intake-start");
await page.click("#intake-submit");
await page.waitForSelector("#tap[open]");
checks.intakeOpenTap = await page.evaluate(() => [...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent]));
expect("intake: the open tap signs intake.open with the key's hash", checks.intakeOpenTap.some(([k, val]) => k === "Action" && val === "intake.open")
  && checks.intakeOpenTap.some(([k, val]) => k === "Public key" && /^SHA-256 [0-9a-f]{64}$/.test(val)), checks.intakeOpenTap);
await page.click("#tap-approve");
await page.waitForSelector("#intake-code");
const shownCode = (await text("#intake-code"))[0];
const intakeCode = shownCode.replace(/ /g, "");
expect("intake: the code shows as two groups of five", /^[0-9A-HJKMNP-TV-Z]{5} [0-9A-HJKMNP-TV-Z]{5}$/.test(shownCode) && (await text("#intake-wait .meta")).some((t) => /Open until about/.test(t)), [shownCode, await text("#intake-wait")]);
expect("intake: the command box has a copy icon", await page.locator('#intake-wait button.copy-icon[aria-label="Copy the command"]').count() === 1, null);
await capture("intake-code");

const keyAnswer = await agentJSON("/v1/intake/key", { code: shownCode.toLowerCase().replace(" ", "-") });
const queried = await agent("POST", "https://scro.agent/v1/intake/key?code=x", JSON.stringify({ code: intakeCode }));
expect("intake: key answers the intake id and the page's public key; a query string is refused", keyAnswer.status === 200 && /^[A-Za-z0-9_-]{22}$/.test(keyAnswer.body.intake_id)
  && vault.fromB64u(keyAnswer.body.public_key).length === 65 && /"bad_request"[\s\S]*\n400$/.test(queried), [keyAnswer, queried]);
const plaintext = new TextEncoder().encode(JSON.stringify({ entries: [
  { index: 0, source: "~/project/.env", name: "OPENAI_API_KEY", value: INTAKE_SECRETS.openai },
  { index: 1, source: "~/project/.env", name: "ANTHROPIC_API_KEY", value: INTAKE_SECRETS.anthropic },
  { index: 2, source: "~/other/.env", name: "OPENAI_API_KEY", value: INTAKE_SECRETS.openai },
  { index: 3, source: "gh auth token", name: "GH_TOKEN", value: INTAKE_SECRETS.gh },
  { index: 4, source: "~/.aws/credentials", name: "[default] aws_secret_access_key", value: INTAKE_SECRETS.aws },
  { index: 5, source: "~/project/.env", name: "OPENAI_BASE_URL", value: "https://api.openai.com/v1" },
  { index: 6, source: "~/.aws/credentials", name: "[dev] aws_access_key_id", value: INTAKE_SECRETS.awsDevId },
  { index: 7, source: "~/.aws/credentials", name: "[dev] aws_secret_access_key", value: INTAKE_SECRETS.awsDev },
  { index: 8, source: "~/.aws/config", name: "[dev] region", value: "eu-west-1" },
  { index: 9, source: "~/.aws/config", name: "[default] region", value: "us-east-1" },
] }));
const sealed = await sealUpload(vault.fromB64u(keyAnswer.body.public_key), keyAnswer.body.intake_id, plaintext);
const uploaded = await agentJSON("/v1/intake/upload", { code: intakeCode, ...sealed });
const again = await agentJSON("/v1/intake/upload", { code: intakeCode, ...sealed });
expect("intake: the upload is taken once", uploaded.status === 202 && again.status === 409 && again.body.error === "already_uploaded", [uploaded, again]);

const reviewed = await settle(async () => ({ agent: await text("#intake-agent-id"), addr: await text("#intake-agent-addr") }), (st) => st.agent.length === 1);
expect("intake: the review names the uploading machine name and agent addr", reviewed.ok && reviewed.last.agent[0] === "laptop-claude" && reviewed.last.addr[0] === "127.0.0.1", reviewed.last);
await page.waitForTimeout(300);
checks.intakeReview = await page.evaluate(() => ({
  rows: [...document.querySelectorAll("#intake-review [data-preset]")].map((li) => [li.dataset.preset, li.querySelector(".intake-places").textContent]),
  sections: [...document.querySelectorAll("#intake-review .import-section h3, #intake-review summary")].map((x) => x.textContent),
  github: document.querySelectorAll("#intake-review button").length,
  aws: (() => {
    const li = document.querySelector("#intake-review [data-preset=aws]");
    return li && { id: li.querySelector("select[id$='-id']").value, options: li.querySelectorAll("select[id$='-id'] option").length, label: li.querySelector("input[id$='-label']").value,
      env: li.querySelector("input[id$='-env']").value, regions: li.querySelector("input[id$='-regions']")?.value ?? null, meta: li.querySelector(".meta").textContent };
  })(),
  ids: [...document.querySelectorAll("#intake-review [data-preset]")].map((li) => [li.dataset.preset, li.querySelector("select[id$='-id']").value]),
  settings: [...document.querySelectorAll("#intake-review details.ignored li")].map((li) => li.textContent),
  notSealed: [...document.querySelectorAll("#intake-review .import-item")].map((li) => li.textContent).filter((t) => /aws_secret_access_key/.test(t) && /\[default\]/.test(t)),
}));
const reviewText = await pageText();
expect("intake: the review lists names, sources and lengths, and none of the values", !Object.values(INTAKE_SECRETS).some((sec) => reviewText.includes(sec))
  && checks.intakeReview.rows.length === 3 && /~\/project\/\.env · OPENAI_API_KEY · 33 bytes/.test(checks.intakeReview.rows.find(([p]) => p === "openai")[1])
  && /~\/other\/\.env · OPENAI_API_KEY/.test(checks.intakeReview.rows.find(([p]) => p === "openai")[1])
  && checks.intakeReview.sections.some((t) => t === "GitHub tokens") && checks.intakeReview.sections.some((t) => /Not sealed/.test(t))
  && checks.intakeReview.sections.some((t) => /Ignored: local settings \(3\)/.test(t)), checks.intakeReview);
expect("intake: the GitHub token has its own flow", (await text("#intake-review button")).includes("Store with the GitHub flow"), await text("#intake-review button"));
expect("intake: each row stores a new credential under an id the page assigns, the preset's name and a random suffix (C149)",
  checks.intakeReview.ids.length === 3 && checks.intakeReview.ids.every(([p, id]) => assigned(p).test(id)) && new Set(checks.intakeReview.ids.map(([, id]) => id)).size === 3, checks.intakeReview.ids);
expect("intake: an AWS profile's two keys are one credential from the preset aws, labelled with the profile, its regions prefilled from the profile's region", checks.intakeReview.aws
  && assigned("aws").test(checks.intakeReview.aws.id) && checks.intakeReview.aws.label === "aws-dev" && checks.intakeReview.aws.options === 1
  && checks.intakeReview.aws.env === "AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY" && checks.intakeReview.aws.regions === "eu-west-1" && /One key pair/.test(checks.intakeReview.aws.meta)
  && /~\/\.aws\/credentials · \[dev\] aws_access_key_id · 20 bytes/.test(checks.intakeReview.rows.find(([p]) => p === "aws")[1])
  && /\[dev\] aws_secret_access_key/.test(checks.intakeReview.rows.find(([p]) => p === "aws")[1]), checks.intakeReview);
expect("intake: a profile's region is a local setting, with or without a key pair", ["~/.aws/config · [dev] region", "~/.aws/config · [default] region"]
  .every((s) => checks.intakeReview.settings.includes(s)), checks.intakeReview.settings);
expect("intake: a lone AWS key is not sealed, and says why", checks.intakeReview.notSealed.length === 1 && /has no aws_access_key_id/.test(checks.intakeReview.notSealed[0]), checks.intakeReview.notSealed);
await capture("intake-review");
await page.uncheck("#intake-anthropic-pick");
await page.fill("#intake-aws-0-regions", "");
expect("intake: an AWS key pair needs a region before the seal", !(await enabled("#intake-submit")) && (await text("#intake-aws-0-status"))[0] === "Regions: name at least one, such as us-east-1.", await text("#intake-aws-0-status"));
await page.fill("#intake-aws-0-regions", "eu-west-1");
expect("intake: seal the kept subset", (await text("#intake-submit"))[0] === "Seal 2 credentials" && await enabled("#intake-submit"), await text("#intake-submit"));
await page.click("#intake-submit");
await page.waitForSelector('#tap[open] .tap-step:has-text("Passkey tap 1 of 2")');
checks.sealTaps = [await tapList()];
await page.click("#tap-approve");
await page.waitForSelector('#tap[open] .tap-step:has-text("Passkey tap 2 of 2")', { timeout: 15000 });
checks.sealTaps.push(await tapList());
expect("taps: each dialog of a flow lists its taps by name, marks the done ones, and its button names its own tap (C176)", JSON.stringify(checks.sealTaps) === JSON.stringify([
  { taps: [["Read the vault key", "now"], ["Seal 2 credentials", ""]], approve: "Read the vault key" },
  { taps: [["Read the vault key · done", "done"], ["Seal 2 credentials", "now"]], approve: "Seal 2 credentials" }]), checks.sealTaps);
checks.sealTap = await page.evaluate(() => [...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent.replace(/\s+/g, " ").trim()]));
const intakeOpenAI = checks.intakeReview.ids.find(([p]) => p === "openai")[1];
const intakeAws = checks.intakeReview.aws.id;
expect("intake: the seal tap names the intake and the entries it seals", checks.sealTap.some(([k, val]) => k === "Seals the intake" && /^SHA-256 [0-9a-f]{64}$/.test(val))
  && checks.sealTap.some(([k, val]) => k === "Entries it seals" && val.includes(`entry 0 → ${intakeOpenAI} as OPENAI_API_KEY`) && val.includes(`entry 2 → ${intakeOpenAI} as OPENAI_API_KEY`) && !/anthropic/.test(val)
    && val.includes(`entry 6 → ${intakeAws} as AWS_ACCESS_KEY_ID`) && val.includes(`entry 7 → ${intakeAws} as AWS_SECRET_ACCESS_KEY`))
  && checks.sealTap.some(([k, val]) => k === "Label" && val === "aws-dev"), checks.sealTap);
checks.sealWarnings = await page.evaluate(() => ({
  lines: [...document.querySelectorAll("#tap .tap-head #tap-warn.banner.warn p")].map((p) => p.textContent),
  describedBy: document.getElementById("tap").getAttribute("aria-describedby"),
}));
expect("intake: the seal tap warns, in view, of each route the OpenAI preset opens that mints a secret working without scro or starts a call outside it (websocket.md §8.3)",
  JSON.stringify(checks.sealWarnings) === JSON.stringify({ lines: [
    ...["/v1/realtime/client_secrets", "/v1/realtime/translations/client_secrets"]
      .map((path) => `POST api.openai.com${path} gives the agent a secret that works without scro for up to 10 minutes.`),
    ...["/v1/realtime/calls", "/v1/live/sessions"].map((path) => `POST api.openai.com${path} starts a call whose audio flows outside scro for the life of the call.`),
  ], describedBy: "tap-intro tap-warn" }), checks.sealWarnings);
await capture("intake-seal-tap");
await page.click("#tap-approve");
await page.waitForSelector("#intake-done:not([hidden]) .banner", { timeout: 15000 });
checks.intakeDone = await text("#intake-done .banner");
expect("intake: sealed four entries into two credentials", /Sealed 4 entries into 2 credentials/.test(checks.intakeDone.join()), [checks.intakeDone, await text("#error"), await text(".dialog-error")]);
expect("intake: rotation advice and the token offer", (await text("#intake-done h3")).some((t) => /Rotate these keys/.test(t))
  && (await text("#intake-done button")).some((t) => /^Add them to token /.test(t)), await text("#intake-done"));
expect("intake: the token offer comes right after the banner", (await text("#intake-done > .banner + .import-section h3"))[0] === "Next: let laptop-claude use them", await text("#intake-done h3"));
await capture("intake-done");
const result = await agentJSON("/v1/intake/result", { code: intakeCode });
expect("intake: the result serves the sealed entries and the setup lines", result.status === 200 && result.body.state === "sealed"
  && JSON.stringify(result.body.entries) === JSON.stringify([
    { index: 0, credential_id: intakeOpenAI, env_name: "OPENAI_API_KEY", placeholder: `scro-${intakeOpenAI}` },
    { index: 2, credential_id: intakeOpenAI, env_name: "OPENAI_API_KEY", placeholder: `scro-${intakeOpenAI}` },
    { index: 6, credential_id: intakeAws, env_name: "AWS_ACCESS_KEY_ID", placeholder: `scro-${intakeAws}` },
    { index: 7, credential_id: intakeAws, env_name: "AWS_SECRET_ACCESS_KEY", placeholder: `scro-${intakeAws}` },
  ]) && JSON.stringify(result.body.setup) === JSON.stringify([
    'export AWS_CA_BUNDLE="$SSL_CERT_FILE"', "export AWS_DEFAULT_REGION=eu-west-1", "export AWS_REGION=eu-west-1",
    "export AWS_REQUEST_CHECKSUM_CALCULATION=when_required", "export AWS_STS_REGIONAL_ENDPOINTS=regional",
    `export OPENAI_API_KEY=scro-${intakeOpenAI}`, `export AWS_ACCESS_KEY_ID=scro-${intakeAws}`, `export AWS_SECRET_ACCESS_KEY=scro-${intakeAws}`,
  ]), result);
const storedCreds = (await vaultRead("/v1/credentials")).credentials;
const stored = storedCreds.map((c) => c.id);
const awsDev = storedCreds.find((c) => c.id === intakeAws);
expect("intake: only the kept subset is stored", stored.includes(intakeOpenAI) && !stored.some((id) => id.startsWith("anthropic-")), stored);
expect("intake: each sealed credential carries its own placeholder and no folder; the AWS one its label", JSON.stringify(storedCreds.filter((c) => [intakeOpenAI, intakeAws].includes(c.id)).map((c) => [c.id, c.placeholder, c.folder, c.label]))
  === JSON.stringify([[intakeOpenAI, `scro-${intakeOpenAI}`, "", ""], [intakeAws, `scro-${intakeAws}`, "", "aws-dev"]].sort((a, b) => stored.indexOf(a[0]) - stored.indexOf(b[0]))), storedCreds);
expect("intake: the AWS credential carries the AWS gate and its group and signs on every eu-west-1 host", awsDev && awsDev.gate === "aws" && awsDev.group === "aws"
  && awsDev.inject.every((i) => i.scheme === "sigv4") && JSON.stringify(awsDev.inject.map((i) => i.host)) === JSON.stringify([
    "bedrock-runtime.eu-west-1.amazonaws.com", "bedrock.eu-west-1.amazonaws.com", "iam.amazonaws.com", "sts.eu-west-1.amazonaws.com",
    "secretsmanager.eu-west-1.amazonaws.com", "ssm.eu-west-1.amazonaws.com", "ec2.eu-west-1.amazonaws.com", "servicequotas.eu-west-1.amazonaws.com", "s3.eu-west-1.amazonaws.com"]), awsDev);

// The GitHub token goes to the single GitHub flow, prefilled; that leaves the intake flow.
await page.click("#intake-done button:has-text('Store with the GitHub flow')");
await page.waitForSelector("#credential-form:not([hidden])");
checks.intakeGitHub = { secret: (await page.inputValue("#cred-secret")) === INTAKE_SECRETS.gh, gate: (await text("#cred-gate"))[0] };
expect("intake: the GitHub flow is prefilled with the token and carries its gate", checks.intakeGitHub.secret && checks.intakeGitHub.gate === "github", checks.intakeGitHub);
await page.fill("#cred-secret", "");
await page.click("#credential-back");
await page.waitForSelector("#credential-choices [data-choice=intake]");
await page.click("#credential-choices [data-choice=intake]");
await page.waitForSelector("#intake-stale:not([hidden])");
expect("intake: the page offers to close the intake it lost the key to", (await text("#intake-stale")).some((t) => /still open/.test(t)), await text("#intake-stale"));
await capture("intake-stale");
await page.click("#intake-stale button");
await tapApprove();
const closed = await settle(async () => ({ stale: await visible("#intake-stale"), result: (await agentJSON("/v1/intake/result", { code: intakeCode })).status }), (st) => !st.stale && st.result === 404);
expect("intake: the cancel closes it, and its code gets 404", closed.ok, closed.last);
await page.keyboard.press("Escape");

// ---- a stored credential leads to a capability token for it ----
await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: "https://broker.test" });
const clipboard = () => page.evaluate(() => navigator.clipboard.readText());
// copyWith presses a code box's copy icon, by click or by the keyboard, waits
// for its feedback and returns that and the clipboard.
async function copyWith(label, keyboard = false) {
  const button = page.locator(`button.copy-icon[aria-label="${label}"]`);
  if (keyboard) {
    await button.focus();
    await page.keyboard.press("Enter");
  } else await button.click();
  const state = button.locator("xpath=following-sibling::span[contains(@class, 'copy-state')]");
  await state.filter({ hasText: /\S/ }).waitFor({ timeout: 5000 });
  return { state: (await state.textContent()).trim(), copied: await clipboard() };
}
// copySetup taps the minted screen's Copy once it is ready, from the keyboard
// or the pointer, and returns the clipboard.
async function copySetup(keyboard = false) {
  await page.waitForSelector("#minted button.copy-button:not([disabled])");
  const button = page.locator("#minted button.copy-button");
  if (keyboard) {
    await button.focus();
    await page.keyboard.press("Enter");
  } else await button.click();
  await page.waitForSelector("#minted button.copy-button.copied", { timeout: 5000 });
  return { state: (await text("#minted p[role=status]"))[0], copied: await clipboard() };
}
// tapNote waits for a tap that shows rows and reads the note beside their heading.
const tapNote = async () => {
  await page.waitForSelector("#tap[open] .tap-body");
  return text("#tap .tap-body-title .tap-body-note");
};
// The page assigns a GitHub credential's id, the preset's name and a random
// suffix, and its group, the gate's; the person types neither (C149).
const githubChoice = async () => {
  await page.goto("about:blank");
  await page.goto("https://broker.test/#credentials");
  await page.waitForSelector("#credential-list li");
  // The intake's GitHub flow left a form draft; the add flow starts from the choice without it.
  if (await visible("#credential-drafts")) await page.click("#credential-drafts button:has-text('Discard')");
  await page.click("#credential-add");
  await page.waitForSelector("#credential-choices [data-choice=github]");
  await page.click("#credential-choices [data-choice=github]");
  await page.waitForSelector("#credential-form:not([hidden])");
  return page.evaluate(() => ({
    id: document.getElementById("cred-id").value, readOnly: document.getElementById("cred-id").readOnly,
    focused: document.activeElement && document.activeElement.id, group: document.getElementById("cred-group").textContent,
    label: !document.getElementById("cred-label-field").hidden,
    note: document.getElementById("cred-group-note").hidden ? null : document.getElementById("cred-group-note").textContent,
  }));
};
checks.githubIdFirst = await githubChoice();
checks.githubIdNext = await githubChoice();
expect("GitHub preset: the page assigns the credential id, never github-main and another each time, read-only, with the secret focused, a label field and the group github (C149)",
  assigned("github").test(checks.githubIdFirst.id) && assigned("github").test(checks.githubIdNext.id) && checks.githubIdFirst.id !== checks.githubIdNext.id
  && checks.githubIdFirst.readOnly && checks.githubIdFirst.focused === "cred-secret" && checks.githubIdFirst.label && checks.githubIdFirst.group === "github",
  [checks.githubIdFirst, checks.githubIdNext]);
expect("GitHub preset: the form names the stored GitHub credential outside the group", /^github-octo is not in the group github\. A machine that holds this credential and it is refused/.test(checks.githubIdNext.note || ""),
  checks.githubIdNext.note);
const githubPage =(await vaultRead("/v1/presets")).presets.find((p) => p.name === "github").secret_page;
checks.secretPage = await page.evaluate(() => {
  const el = document.getElementById("cred-secret-page");
  const a = el.querySelector("a");
  return { shown: !el.hidden, href: a && a.getAttribute("href"), target: a && a.target, rel: a && a.rel, text: el.textContent.replace(/\s+/g, " ").trim(),
    describes: document.getElementById("cred-secret").getAttribute("aria-describedby") };
});
const githubAsks = [...new URL(githubPage).searchParams].filter(([k]) => k !== "name" && k !== "description");
expect("GitHub preset: links GitHub's prefilled token page in a new tab, asking write on contents, pull requests and issues only, and says to pick owner and repositories there",
  /^https:\/\/github\.com\/settings\/personal-access-tokens\/new\?/.test(githubPage)
  && JSON.stringify(githubAsks) === JSON.stringify([["contents", "write"], ["issues", "write"], ["pull_requests", "write"]]) && checks.secretPage.shown && checks.secretPage.href === githubPage
  && checks.secretPage.target === "_blank" && checks.secretPage.rel === "noopener noreferrer" && /Pick the resource owner and the repositories there/.test(checks.secretPage.text)
  && /cred-secret-page/.test(checks.secretPage.describes), [checks.secretPage, githubPage]);
checks.egressGithub = await egressBox("#credential-form");
expect("egress IPs: the GitHub form shows each address with its own Copy button, and its hint says GitHub has no filter for one token",
  showsEgress(checks.egressGithub) && /GitHub has no IP filter for one token/.test(checks.egressGithub.about) && checks.egressGithub.guide === null, checks.egressGithub);
await page.click(`#credential-form .egress-box button[aria-label="Copy ${EGRESS_IPS[1]}"]`);
checks.egressCopied = await settle(async () => ({ clip: await clipboard(), state: (await text("#credential-form .egress-box p[role=status]"))[1] }), (x) => x.state === "Copied");
expect("egress IPs: Copy copies that address alone", checks.egressCopied.last.clip === EGRESS_IPS[1], checks.egressCopied);
await capture("credential-github");
await page.click("#credential-back");
await page.waitForSelector("#credential-choices [data-choice=custom]");
await page.click("#credential-choices [data-choice=custom]");
checks.egressCustom = await egressBox("#credential-form");
expect("egress IPs: the custom form shows them too", showsEgress(checks.egressCustom) && /If the service can limit a key by IP address/.test(checks.egressCustom.about), checks.egressCustom);
expect("Custom: no secret page", !(await visible("#cred-secret-page")), await text("#cred-secret-page"));
await page.click("#credential-back");
checks.egressGuides = {};
for (const preset of ["cloudflare", "cloudflare-r2", "aws", "vultr", "npm"]) {
  await page.fill("#credential-search", preset);
  await page.click(`#credential-choices [data-choice=${preset}]`);
  const box = await egressBox("#credential-form");
  checks.egressGuides[preset] = showsEgress(box) && box.guide;
  if (preset === "cloudflare") {
    await page.click("#credential-form .egress-box summary");
    await capture("credential-egress-hint");
    await page.click("#credential-form .egress-box summary");
  }
  await page.click("#credential-back");
}
expect("egress IPs: each provider with an IP filter links its guide", JSON.stringify(checks.egressGuides) === JSON.stringify({
  cloudflare: "https://developers.cloudflare.com/fundamentals/api/get-started/create-token/",
  "cloudflare-r2": "https://developers.cloudflare.com/r2/api/tokens/",
  aws: "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html",
  vultr: "https://docs.vultr.com/platform/iam/organizations/manage-user-api-access/how-to-manage-vultr-api-access-control-for-users",
  npm: "https://docs.npmjs.com/creating-and-viewing-access-tokens/",
}), checks.egressGuides);
await page.fill("#credential-search", "slack");
await page.click("#credential-choices [data-choice=slack-user]");
checks.slackForm = await page.evaluate(() => ({ warning: document.querySelector("#cred-secret-page .warn-text")?.textContent, text: document.getElementById("cred-secret-page").textContent }));
expect("Slack user token: the form warns of its reach and names the scopes", /reads everything you can see in Slack/.test(checks.slackForm.warning || "")
  && /choose another preset above/.test(checks.slackForm.text) && /channels:read/.test(checks.slackForm.text), checks.slackForm);
await page.click("#credential-back");
await page.fill("#credential-search", "");
await page.click("#credential-choices [data-choice=github]");
await page.waitForSelector("#credential-form:not([hidden])");
// Adding a GitHub credential: no id typed, only the secret and a label.
const ghId = await page.inputValue("#cred-id");
await page.fill("#cred-label", "acme org");
await page.fill("#cred-secret", "ghp_fake_browser_check_main");
checks.addTaps = (await text("#cred-taps"))[0];
expect("credential form: a new credential takes one passkey tap", /^Storing takes one passkey tap\./.test(checks.addTaps), checks.addTaps);
await page.click("#credential-form button[type=submit]");
checks.putNote = await tapNote();
expect("tap: What this tap signs, with no note beside it", checks.putNote.length === 0
  && (await text("#tap .tap-body-title h3"))[0] === "What this tap signs", checks.putNote);
checks.newPutRows = await page.evaluate(() => [...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent]));
expect("tap: a new credential is one credential.add, which replaces nothing and signs its id, label, group and the sealed secret's hash, with no tap before it",
  !checks.newPutRows.some(([k]) => k === "Replaces" || k === "Stored now") && (await text("#tap .tap-step")).length === 0
  && checks.newPutRows.some(([k, val]) => k === "Action" && val === "credential.add") && checks.newPutRows.some(([k, val]) => k === "Id" && val === ghId)
  && checks.newPutRows.some(([k, val]) => k === "Sealed secret" && /^SHA-256 [0-9a-f]{64}$/.test(val))
  && checks.newPutRows.some(([k, val]) => k === "Label" && val === "acme org") && checks.newPutRows.some(([k, val]) => k === "Credential group" && val === "github"), checks.newPutRows);
await capture("credential-put-tap");
await page.click("#tap-approve");
await page.waitForSelector("#notice:not([hidden]) button", { timeout: 15000 });
checks.putNotice = { text: await text("#notice p"), button: await text("#notice button") };
const ghStored = await storedCredential(ghId);
expect("credential.add: the notice offers to add a machine for it", checks.putNotice.text.join().includes(`Stored as ${ghId} (acme org). No machine uses it yet`)
  && checks.putNotice.button[0] === `Add a machine for ${ghId}`, [checks.putNotice, await text("#error")]);
expect("credential.add: the GitHub credential is stored under the assigned id with its label, gate github and group github", ghStored && ghStored.label === "acme org"
  && ghStored.gate === "github" && ghStored.group === "github" && ghStored.placeholder === `scro-${ghId}`, ghStored);
checks.keyHint = await settle(() => page.evaluate((id) => [...document.querySelectorAll("#credential-list li")]
  .find((x) => x.querySelector(".credential-id")?.textContent === id)?.querySelector(".key-hint")?.textContent ?? "", ghId), (t) => t.startsWith("…main"));
expect("key hint: the stored credential keeps its key's last 4 characters, and its row shows them (C472)",
  ghStored.hint?.last4 === "main" && checks.keyHint.ok, [ghStored.hint, checks.keyHint]);
await capture("credential-stored");
await page.click("#notice button");
await page.waitForSelector("#token-dialog[open]");
// C489: the agent id field suggests the agent ids of the stored tokens, as stored, once each and sorted.
checks.agentIdSuggestions = await page.evaluate(async () => ({
  list: document.getElementById("token-agent").getAttribute("list"),
  options: [...document.querySelectorAll("#token-agent-ids option")].map((o) => o.value),
  stored: (await (await fetch("/v1/tokens", { credentials: "same-origin" })).json()).tokens.map((t) => t.agent_id),
}));
expect("mint form: the machine name field suggests each stored token's machine name, as stored (C489)", checks.agentIdSuggestions.list === "token-agent-ids"
  && checks.agentIdSuggestions.options.length > 0
  && JSON.stringify(checks.agentIdSuggestions.options) === JSON.stringify([...new Set(checks.agentIdSuggestions.stored)].sort()), checks.agentIdSuggestions);
const mintForm = () => page.evaluate(() => ({
  ticked: [...document.querySelectorAll("#token-credentials input[name=credential]:checked")].map((i) => i.value),
  cidrs: document.getElementById("token-cidrs").value,
  mode: document.querySelector("#token-form input[name=cidr_mode]:checked")?.value,
  cidrsShown: !document.getElementById("token-cidrs-field").hidden,
  warning: !document.getElementById("cidr-warning").hidden && !document.getElementById("token-cidrs-field").hidden,
  ttl: [...document.getElementById("token-ttl").options].map((o) => o.textContent),
  ttlValue: document.getElementById("token-ttl").value,
  hash: location.hash,
}));
checks.mintFromPut = await mintForm();
expect("mint after credential.put: only the stored credential ticked", JSON.stringify(checks.mintFromPut.ticked) === JSON.stringify([ghId]) && checks.mintFromPut.hash === "#tokens", checks.mintFromPut);
expect("mint form: a credential's label shows beside its id", (await text(`#token-credentials label.check:has(input[value="${ghId}"]) span`))[0] === `${ghId} (acme org)`,
  await text("#token-credentials label.check span"));
// C159: the token binds at its first use, and the lifetime starts at its maximum.
expect("mint form: the token binds to the address of its first use, no CIDR field and no warning", checks.mintFromPut.mode === "first-use" && !checks.mintFromPut.cidrsShown
  && !checks.mintFromPut.warning && checks.mintFromPut.cidrs === "", checks.mintFromPut);
expect("mint form: 30 days is the maximum lifetime offered, and the form starts there", checks.mintFromPut.ttl.includes("30 d (maximum)") && checks.mintFromPut.ttlValue === String(30 * 86400)
  && (await vaultRead("/v1/status")).max_token_ttl_s === 30 * 86400, checks.mintFromPut);
await capture("mint-default-cidrs");
// The agent id: the page's own D67 message with a suggestion to click, and no tap for an id the proxy process refuses.
await page.fill("#token-agent", "ant+gemini+openai+paig+xai");
checks.agentId = { error: (await text("#token-agent-error"))[0], invalid: await page.getAttribute("#token-agent", "aria-invalid") };
expect("mint form: a machine name the proxy process refuses gets its rule and a suggestion",
  checks.agentId.error === "A machine name is 1 to 64 of a-z, 0-9, '.', '_', '-', starting with a lowercase letter or digit. Use ant-gemini-openai-paig-xai" && checks.agentId.invalid === "true", checks.agentId);
await capture("mint-agent-id");
await page.click("#token-form button[type=submit]");
await page.waitForSelector("#token-dialog .dialog-error:not([hidden])");
checks.agentIdSubmit = { tap: await page.locator("#tap[open]").count(), error: await text("#token-dialog .dialog-error p") };
expect("mint form: submitting it opens no tap and says why", checks.agentIdSubmit.tap === 0 && /^Not done: A machine name is 1 to 64/.test(checks.agentIdSubmit.error[0]), checks.agentIdSubmit);
await page.click("#token-agent-error button");
checks.agentIdFixed = { value: await page.inputValue("#token-agent"), error: (await text("#token-agent-error"))[0], invalid: await page.getAttribute("#token-agent", "aria-invalid"),
  draft: await page.evaluate(() => localStorage.getItem("scro.draft.token") || "") };
expect("mint form: the suggestion replaces the id and clears the message, and the draft follows", checks.agentIdFixed.value === "ant-gemini-openai-paig-xai"
  && checks.agentIdFixed.error === "" && checks.agentIdFixed.invalid === "false" && checks.agentIdFixed.draft.includes('"agent":"ant-gemini-openai-paig-xai"'), checks.agentIdFixed);
await page.fill("#token-agent", "laptop-codex");
// A token label: one the proxy process refuses is named at once; the mint carries a kept one.
await page.fill("#token-label", "Laptop\tCodex");
checks.labelRefused = { error: (await text("#token-label-error"))[0], invalid: await page.getAttribute("#token-label", "aria-invalid") };
expect("mint form: a label with a control character is refused next to its field", checks.labelRefused.error === "A label holds no control character, such as a tab."
  && checks.labelRefused.invalid === "true", checks.labelRefused);
await page.fill("#token-label", "Laptop · Codex ");
await page.click("#token-form button[type=submit]");
checks.mintNote = await tapNote();
expect("tap: the mint tap carries no note either", checks.mintNote.length === 0, checks.mintNote);
checks.mintLabelRow = await page.evaluate(() => [...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent]).find(([k]) => k === "Label"));
checks.mintAlertsRow = await page.evaluate(() => [...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent]).find(([k]) => k === "Expiry alerts"));
const realMintStatus = await vaultRead("/v1/status");
let mintedStatusMode = "fail";
let onMintedStatusHit = null;
const mintedStatusRoute = async (route) => {
  const mode = mintedStatusMode;
  if (mode === "pass") {
    await route.continue();
    return;
  }
  mintedStatusMode = "pass";
  if (onMintedStatusHit) {
    const resolve = onMintedStatusHit;
    onMintedStatusHit = null;
    resolve(mode);
  }
  if (mode === "fail") {
    await route.fulfill({ status: 500, contentType: "application/json", body: JSON.stringify({ error: "status unavailable" }) });
    return;
  }
  if (mode === "mismatch") {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ ...realMintStatus, ca_sha256: "0".repeat(64), ca_hash: "deadbeef" }),
    });
    return;
  }
  if (mode === "missing-hash") {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ ...realMintStatus, ca_hash: "" }),
    });
    return;
  }
  await route.continue();
};
await setRoute("**/v1/status", mintedStatusRoute);
try {
  const failedStatusHit = new Promise((r) => { onMintedStatusHit = r; });
  await page.click("#tap-approve");
  await page.waitForSelector("#minted:not([hidden])", { timeout: 15000 });
  await failedStatusHit;
  await page.waitForSelector("#minted button:has-text('Retry reading proxy CA')", { timeout: 10000 });
  const mintedFailedState = await page.evaluate(() => ({
    copyDisabled: document.querySelector("#minted .copy-button")?.disabled === true,
    setupCommandCount: document.querySelectorAll('#minted pre[aria-label^="Setup command for the machine"]').length,
    rawDownloadCount: document.querySelectorAll("#minted a[download='ca.pem'], #minted a[href='/v1/ca.pem']").length,
    runHintHidden: document.querySelector("#minted-run-command")?.hidden === true && document.querySelector("#minted-ways")?.hidden === true,
  }));
  expect("minted: failed /v1/status withholds CA-bearing output and does not fall back to cached ca_hash or raw download",
    mintedFailedState.copyDisabled && mintedFailedState.setupCommandCount === 0
    && mintedFailedState.rawDownloadCount === 0 && mintedFailedState.runHintHidden,
    mintedFailedState);

  const mismatchHit = new Promise((r) => { onMintedStatusHit = r; });
  mintedStatusMode = "mismatch";
  await page.click("#minted button:has-text('Retry reading proxy CA')");
  await mismatchHit;
  await page.waitForSelector("#minted button:has-text('Retry reading proxy CA')", { timeout: 10000 });
  const mintedMismatchState = await page.evaluate(() => ({
    copyDisabled: document.querySelector("#minted .copy-button")?.disabled === true,
    setupCommandCount: document.querySelectorAll('#minted pre[aria-label^="Setup command for the machine"]').length,
    rawDownloadCount: document.querySelectorAll("#minted a[download='ca.pem'], #minted a[href='/v1/ca.pem']").length,
    hasBogusHash: (document.querySelector("#minted")?.textContent || "").includes("deadbeef"),
  }));
  expect("minted: mismatched /v1/status fingerprint withholds CA-bearing output and does not pair mismatched ca_hash",
    mintedMismatchState.copyDisabled && mintedMismatchState.setupCommandCount === 0
    && mintedMismatchState.rawDownloadCount === 0 && !mintedMismatchState.hasBogusHash,
    mintedMismatchState);

  const missingHashHit = new Promise((r) => { onMintedStatusHit = r; });
  mintedStatusMode = "missing-hash";
  await page.click("#minted button:has-text('Retry reading proxy CA')");
  await missingHashHit;
  await page.waitForSelector("#minted button:has-text('Retry reading proxy CA')", { timeout: 10000 });
  const mintedMissingHashState = await page.evaluate(() => ({
    copyDisabled: document.querySelector("#minted .copy-button")?.disabled === true,
    setupCommandCount: document.querySelectorAll('#minted pre[aria-label^="Setup command for the machine"]').length,
    rawDownloadCount: document.querySelectorAll("#minted a[download='ca.pem'], #minted a[href='/v1/ca.pem']").length,
  }));
  expect("minted: missing /v1/status ca_hash withholds CA-bearing output rather than leaving stale certs current",
    mintedMissingHashState.copyDisabled && mintedMissingHashState.setupCommandCount === 0
    && mintedMissingHashState.rawDownloadCount === 0,
    mintedMissingHashState);
} finally {
  await clearRoute("**/v1/status");
}
await page.click("#minted button:has-text('Retry reading proxy CA')");
const minted = (await vaultRead("/v1/tokens")).tokens.find((t) => t.agent_id === "laptop-codex");
expect("token.mint binds the token at its first use by default", minted?.bind_first_use === true && JSON.stringify(minted?.source_cidrs) === "[]", minted);
expect("minted: the token works from the address of its first use", (await text("#minted .facts-dl dd"))
  .some((t) => t === "the address of its first use, once it connects"), await text("#minted .facts-dl dd"));
expect("token.mint signs the label, trimmed", minted?.label === "Laptop · Codex" && checks.mintLabelRow?.[1] === "Laptop · Codex", [minted, checks.mintLabelRow]);
expect("token.mint at the longest lifetime signs the default alert, 1 d before (C179)", JSON.stringify(minted?.alerts_s) === "[86400]"
  && checks.mintAlertsRow?.[1] === "1 d before it expires", [minted, checks.mintAlertsRow]);
const caText = (await (await fetch("http://127.0.0.1:62081/v1/ca.pem")).text()).replace(/\n*$/, "\n");
// The proxy CA's subject hash, as openssl computes it, names its copy in SSL_CERT_DIR (C202).
const caHash = (await vaultRead("/v1/status")).ca_hash;
const opensslHash = spawnSync("openssl", ["x509", "-noout", "-hash"], { input: caText, encoding: "utf8" }).stdout.trim();
expect("status: ca_hash is the proxy CA's subject hash as openssl x509 -hash prints it", /^[0-9a-f]{8}$/.test(caHash) && caHash === opensslHash, [caHash, opensslHash]);
const hashLine = `mkdir -p "$HOME/.config/scro/certs.${caHash}" && scro_h_t=$(mktemp "$HOME/.config/scro/certs.${caHash}/${caHash}.0.XXXXXX") && { cp "$HOME/.config/scro/ca.pem" "$scro_h_t" && chmod 644 "$scro_h_t" && [ ! -d "$HOME/.config/scro/certs.${caHash}/${caHash}.0" ] && [ ! -L "$HOME/.config/scro/certs.${caHash}/${caHash}.0" ] && mv -f "$scro_h_t" "$HOME/.config/scro/certs.${caHash}/${caHash}.0" || { rm -f "$scro_h_t"; false; }; } && { [ -L "$HOME/.config/scro/certs" ] || [ ! -d "$HOME/.config/scro/certs" ]; } && ln -sfn "certs.${caHash}" "$HOME/.config/scro/certs"`;
const caPemFailed = "scro: failed to write ~/.config/scro/ca.pem; nothing further was updated";
const caCertsFailed = "scro: wrote ~/.config/scro/ca.pem, but failed to update ~/.config/scro/certs; fix ~/.config/scro/certs and retry";
const certsOnlyFailed = "scro: failed to update ~/.config/scro/certs; env was not updated";
const envAfterCaFailed = "scro: wrote ~/.config/scro/ca.pem and ~/.config/scro/certs, but failed to write env file; fix it and retry";
const envKeepProxyFailed = "scro: failed to update existing env file; fix the env file and retry";
const forwarderRefused = "scro: this machine uses a token forwarder; run sudo scro setup forwarder --user NAME instead so the machine token never lands in the env file";
const forwarderHostRefused = "scro: a token forwarder is installed on this machine; run scro setup env --connect or sudo scro setup forwarder --user NAME instead";
const envInspectRefused = "scro: could not safely inspect existing env file; run scro setup env --connect instead";
const shQuote = (s) => `'${s.replaceAll("'", "'\\''")}'`;
const optQuote = '["\']?';
const labelOpt = '(\\+[^:@/[:space:]"\']*)?';
const loopbackHost = '(localhost|127\\.0\\.0\\.1|\\[::1\\])';
const fwdSecret = 'scrofw_[A-Za-z0-9_-]+';
const agentPat = '[A-Za-z0-9][A-Za-z0-9._-]*';
const directRest = '[^@[:space:]"\']+@[^/[:space:]"\']+';
const anyProxyLinePat = shQuote('^[[:space:]]*(export[[:space:]]+)?(HTTPS_PROXY|https_proxy)=');
const anyForwarderPat = shQuote(`^export HTTPS_PROXY=${optQuote}http://${agentPat}${labelOpt}:${fwdSecret}@${loopbackHost}:[0-9]+${optQuote}[[:space:]]*$`);
const knownProxyLinePat = shQuote(
  `^export HTTPS_PROXY=(https://${agentPat}${labelOpt}:${directRest}|"https://${agentPat}${labelOpt}:${directRest}"|'https://${agentPat}${labelOpt}:${directRest}'|http://${agentPat}${labelOpt}:${fwdSecret}@${loopbackHost}:[0-9]+|"http://${agentPat}${labelOpt}:${fwdSecret}@${loopbackHost}:[0-9]+"|'http://${agentPat}${labelOpt}:${fwdSecret}@${loopbackHost}:[0-9]+')[[:space:]]*$`,
);
const directProxyPat = (agent) => {
  const id = agent.replaceAll(".", "\\.");
  const u = `https://${id}${labelOpt}:${directRest}`;
  return shQuote(`^export HTTPS_PROXY=(${u}|"${u}"|'${u}')[[:space:]]*$`);
};
const sameAgentForwarderPat = (agent) => {
  const id = agent.replaceAll(".", "\\.");
  return shQuote(`^export HTTPS_PROXY=${optQuote}http://${id}${labelOpt}:${fwdSecret}@${loopbackHost}:[0-9]+${optQuote}[[:space:]]*$`);
};
const custodyGuardBlock = (agent) => [
  `for scro_fw in "/var/lib/scro/status.json" "/var/lib/scro/tokens" "/Library/Application Support/scro/status.json" "/Library/Application Support/scro/tokens"; do`,
  `if [ -e "$scro_fw" ] || [ -L "$scro_fw" ]; then printf '%s\\n' '${forwarderHostRefused}' >&2; exit 1; fi`,
  `done`,
  `scro_env="$HOME/.config/scro/env"`,
  `for scro_f in "$HOME/.config/scro/env" "$HOME/.config/scro/env.${agent}"; do`,
  `if [ -e "$scro_f" ] || [ -L "$scro_f" ]; then`,
  `[ -f "$scro_f" ] && [ ! -L "$scro_f" ] && [ -r "$scro_f" ] && scro_txt=$(cat "$scro_f") || { printf '%s\\n' '${envInspectRefused}' >&2; exit 1; }`,
  `printf '%s\\n' "$scro_txt" | grep -qiE ${sameAgentForwarderPat(agent)}; case $? in 0) printf '%s\\n' '${forwarderRefused}' >&2; exit 1 ;; 1) ;; *) printf '%s\\n' '${envInspectRefused}' >&2; exit 1 ;; esac`,
  `if [ "$scro_f" = "$HOME/.config/scro/env.${agent}" ]; then printf '%s\\n' "$scro_txt" | grep -qiE ${anyForwarderPat}; case $? in 0) printf '%s\\n' '${forwarderRefused}' >&2; exit 1 ;; 1) ;; *) printf '%s\\n' '${envInspectRefused}' >&2; exit 1 ;; esac; fi`,
  `scro_px=$(printf '%s\\n' "$scro_txt" | grep -E ${anyProxyLinePat}); case $? in 0) printf '%s\\n' "$scro_px" | grep -qiEv ${knownProxyLinePat}; case $? in 1) ;; *) printf '%s\\n' '${envInspectRefused}' >&2; exit 1 ;; esac; if [ "$scro_f" = "$HOME/.config/scro/env" ]; then printf '%s\\n' "$scro_px" | grep -qiEv ${directProxyPat(agent)}; case $? in 0) scro_env="$HOME/.config/scro/env.${agent}" ;; 1) ;; *) printf '%s\\n' '${envInspectRefused}' >&2; exit 1 ;; esac; fi ;; 1) ;; *) printf '%s\\n' '${envInspectRefused}' >&2; exit 1 ;; esac`,
  `fi`,
  `done`,
].join("\n");
const caCommand = [
  `mkdir -p "$HOME/.config/scro" && scro_ca_t=$(mktemp "$HOME/.config/scro/ca.pem.XXXXXX") || { printf '%s\\n' '${caPemFailed}' >&2; exit 1; }`,
  `cat > "$scro_ca_t" <<'EOF' && chmod 644 "$scro_ca_t" && [ ! -d "$HOME/.config/scro/ca.pem" ] && mv -f "$scro_ca_t" "$HOME/.config/scro/ca.pem" || { rm -f "$scro_ca_t"; printf '%s\\n' '${caPemFailed}' >&2; exit 1; }\n${caText}EOF`,
  `{ ${hashLine}; } || { printf '%s\\n' '${caCertsFailed}' >&2; exit 1; }`,
].join("\n");
const setupPre = '#minted pre[aria-label="Setup command for the machine: Env file only"]';
await page.waitForFunction(() => (document.querySelector('#minted pre[aria-label="Setup line for the machine"]')?.textContent || "").includes("ca-sha256="), { timeout: 10000 });
const noProxy = (await vaultRead("/v1/status")).no_proxy;
// One setup line serves every way to set the machine up, so the page has no choice to make before the copy (C-one-setup-line).
checks.setupWays = await page.evaluate(() => ({
  choices: document.querySelectorAll("#minted :is(input, select, fieldset)").length,
  lines: document.querySelectorAll('#minted pre[aria-label="Setup line for the machine"]').length,
  copyButtons: document.querySelectorAll("#minted .copy-button").length,
  open: document.querySelector("#minted-ways").open, summary: document.querySelector("#minted-ways > summary").textContent,
  ways: [...document.querySelectorAll("#minted-ways .setup-way")].map((way) => [way.querySelector("h4").textContent, way.querySelector("code").textContent]),
}));
expect("minted: one setup line with one copy button and nothing to pick, the other ways folded with their commands", JSON.stringify(checks.setupWays) === JSON.stringify({
  choices: 0, lines: 1, copyButtons: 1, open: false, summary: "Other ways to set it up",
  ways: [["Env file only", "scro setup env --connect"], ["Every shell", "scro setup env --connect --every-shell"]] }), checks.setupWays);
await page.waitForFunction((sel) => (document.querySelector(sel)?.textContent || "").includes("-----BEGIN CERTIFICATE-----"), setupPre, { timeout: 10000 });
// One button copies the setup line, which stays folded; the Handoff hint shows on a touch screen only.
checks.mintedScreen = await page.evaluate(() => ({
  fold: document.querySelector("#minted-line").open, summary: document.querySelector("#minted-line > summary").textContent,
  runCommand: document.querySelector("#minted-run-command").textContent,
  buttons: [...document.querySelectorAll("#minted button")].filter((b) => b.checkVisibility()).map((b) => b.textContent),
  handoff: document.querySelector("#minted .handoff-hint").checkVisibility(), width: document.querySelector("#minted .copy-button").getBoundingClientRect().width }));
expect("minted: one Copy button and Done, the setup line folded, no Handoff hint with a mouse",
  checks.mintedScreen.fold === false && checks.mintedScreen.summary === "Show the setup line" && !checks.mintedScreen.handoff
  && checks.mintedScreen.runCommand === "From an admin terminal (not an agent's), run sudo scro setup forwarder --user NAME and paste the setup line at the prompt."
  && JSON.stringify(checks.mintedScreen.buttons) === JSON.stringify(["Copy setup lineCopied", "Done, hide the token"]), checks.mintedScreen);
await capture("minted-setup-command");
const lineCopy = await copySetup(true);
checks.mintedScreen.copiedWidth = await page.evaluate(() => document.querySelector("#minted .copy-button").getBoundingClientRect().width);
expect("minted: Copied shows inside the button, which keeps its width", checks.mintedScreen.copiedWidth === checks.mintedScreen.width, checks.mintedScreen);
const shownToken = (await text("#minted mark.token"))[0];
// The setup line: the proxy URL and the SHA-256 of the proxy CA's DER, pasted at scro setup env --connect's hidden prompt.
const caSha = createHash("sha256").update(new X509Certificate(caText).raw).digest("hex");
const setupLine = `https://laptop-codex:${shownToken}@broker.test:62080 ca-sha256=${caSha}`;
checks.setupLine = { copied: lineCopy.copied, shown: await page.evaluate(() => document.querySelector('#minted pre[aria-label="Setup line for the machine"]').textContent) };
expect("minted: Copy copies the setup line, the proxy line with the token and the SHA-256 of the proxy CA, as the fold shows it",
  lineCopy.state === "Copied" && checks.setupLine.copied === setupLine && checks.setupLine.shown === setupLine, [checks.setupLine, setupLine]);
await page.click("#minted-line > summary");
await capture("minted-setup-line");
await page.click("#minted-line > summary");
// Without the scro CLI: each other way's setup command, in its own fold.
await page.click("#minted-ways > summary");
await capture("minted-other-ways");
await page.click("#minted-ways .setup-way[aria-label='Env file only'] > details > summary:has-text('Without the scro CLI')");
const setupCopy = await copyWith("Copy the command without the scro CLI: Env file only", true);
checks.setupCommand = { shown: (await page.evaluate((sel) => document.querySelector(sel).textContent, setupPre)) === setupCopy.copied,
  download: await page.locator("#minted a[download='ca.pem']").count(),
  nodeHint: (await text("#minted > details.help > p.hint")).find((t) => t.startsWith("Node programs")) };
// The command writes ~/.config/scro/env unless that holds another agent's proxy line, else env.<agent id> (C426).
const ownProxyPat = (agent) => {
  const id = agent.replaceAll(".", "\\.");
  const d = `https://${id}${labelOpt}:${directRest}`;
  const f = `http://${id}${labelOpt}:${fwdSecret}@${loopbackHost}:[0-9]+`;
  return shQuote(`^export HTTPS_PROXY=(${d}|"${d}"|'${d}'|${f}|"${f}"|'${f}')[[:space:]]*$`);
};
const pickLine = (agent) => `scro_env="$HOME/.config/scro/env"; [ ! -f "$scro_env" ] || ! grep -E ${anyProxyLinePat} "$scro_env" | grep -qiEv ${directProxyPat(agent)} || scro_env="$scro_env.${agent}"`;
const envHead = `(umask 077; [ ! -d "$scro_env" ] && [ ! -L "$scro_env" ] && scro_env_t=$(mktemp "$HOME/.config/scro/.env.new.XXXXXX") && { cat > "$scro_env_t" <<'EOF' && chmod 600 "$scro_env_t" && [ ! -d "$scro_env" ] && [ ! -L "$scro_env" ] && mv -f "$scro_env_t" "$scro_env" || { rm -f "$scro_env_t"; exit 1; }; }\nexport HTTPS_PROXY=https://laptop-codex:${shownToken}@broker.test:62080\n`
  + `${gitCredentialLines.join("\n")}\n`
  + 'roots=/etc/ssl/certs/ca-certificates.crt; [ -f "$roots" ] || roots=/etc/ssl/cert.pem\n(scro_bundle="$HOME/.config/scro/ca-bundle.pem"; scro_ca="$HOME/.config/scro/ca.pem"; scro_t=$(mktemp "$scro_bundle.XXXXXX") && { { { [ ! -r "$roots" ] || cat "$roots"; } && [ -s "$scro_ca" ] && cat "$scro_ca"; } >| "$scro_t" && chmod 644 "$scro_t" && [ ! -d "$scro_bundle" ] && mv -f "$scro_t" "$scro_bundle" || rm -f "$scro_t"; }) || :\n';
// Node matches NO_PROXY by name and exact address only, so 127.0.0.1 follows ::1 (C203).
const noProxyShown = [...noProxy.slice(0, 2), "127.0.0.1", ...noProxy.slice(2)].join(",");
const noProxyLines = `\nexport NODE_EXTRA_CA_CERTS="$HOME/.config/scro/ca.pem"\nexport NODE_USE_ENV_PROXY="\${NODE_USE_ENV_PROXY:-1}"\nexport NO_PROXY=${noProxyShown}\nexport no_proxy="$NO_PROXY"\n`;
const hintLines = ["scro: wrote ~/.config/scro/env. Load it in one shell:", "  . ~/.config/scro/env", "or start one agent with it, with the scro CLI:",
  "  scro run -- claude", "  scro run -- codex", "  scro run -- opencode", "and an MCP server, as the command its harness starts:", "  scro run -- scro mcp",
  "or, without the scro CLI:", "  (. ~/.config/scro/env && exec claude)"];
// The hints for env.<agent id>, which the command prints instead when ~/.config/scro/env holds another agent's token.
const besideLines = (agent, everyShell = false) => [
  `scro: wrote ~/.config/scro/env.${agent}, since ~/.config/scro/env holds another machine token${everyShell ? "; no rc file loads it" : ""}. Load it in one shell:`,
  `  . ~/.config/scro/env.${agent}`, "or start one agent with it, with the scro CLI:",
  ...["claude", "codex", "opencode"].map((c) => `  scro run --agent ${agent} -- ${c}`), "and an MCP server, as the command its harness starts:",
  `  scro run --agent ${agent} -- scro mcp`, "or, without the scro CLI:", `  (. ~/.config/scro/env.${agent} && exec claude)`];
const printLines = (lines) => `printf '%s\\n' ${lines.map((l) => `'${l}'`).join(" ")}`;
const loadHints = `${hintLines.join("\n")}\n`;
const besideHints = (agent, everyShell) => `${besideLines(agent, everyShell).join("\n")}\n`;
const chooseTail = (agent, everyShell, mine) => `\nif [ "$scro_env" = "$HOME/.config/scro/env" ]; then\n${mine}\nelse\n${printLines(besideLines(agent, everyShell))}\nfi`;
const envLockHead = [
  "(",
  'mkdir -p "$HOME/.config/scro" || exit 1',
  'scro_lock="$HOME/.config/scro/.env-lock"',
  `mkdir -m 700 "$scro_lock" 2>/dev/null || { printf '%s\\n' 'Another scro env update may be running (CLI or vault shell command). Retry after it finishes. If none is running, remove ~/.config/scro/.env-lock (rm -rf ~/.config/scro/.env-lock) and retry' >&2; exit 1; }`,
  `trap 'rmdir "$scro_lock" 2>/dev/null' EXIT`,
  "trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP",
].join("\n");
const lockedCaCommand = `${envLockHead}\n${caCommand}\n)`;
const printTail = `\nEOF\n) || { printf '%s\\n' '${envAfterCaFailed}' >&2; exit 1; }${chooseTail("laptop-codex", false, printLines(hintLines))}\n)`;
const loadTail = `\nEOF\n) || { printf '%s\\n' '${envAfterCaFailed}' >&2; exit 1; }${chooseTail("laptop-codex", true, `rc="$HOME/.$(basename "$SHELL")rc"\ngrep -qxF '${LOAD_ENV}' "$rc" 2>/dev/null || echo '${LOAD_ENV}' >> "$rc"`)}\n) && if [ -f "$HOME/.config/scro/env" ] && [ ! -L "$HOME/.config/scro/env" ] && [ -r "$HOME/.config/scro/env" ] && grep -qiE ${ownProxyPat("laptop-codex")} "$HOME/.config/scro/env"; then ${LOAD_ENV}; fi`;
const mintedPrefix = `${envLockHead}\n${custodyGuardBlock("laptop-codex")}\n${caCommand}\n${envHead}`;
expect("minted: without the scro CLI, one command writes the proxy CA and the env file under ~/.config/scro/.env-lock with the token, the proxy port and NO_PROXY of /v1/status, then prints how to load it; its icon copies it exactly from the keyboard",
  setupCopy.state === "Copied" && setupCopy.copied.startsWith(mintedPrefix) && setupCopy.copied.endsWith(printTail) && setupCopy.copied.includes(noProxyLines)
  && noProxy[0] === "localhost" && noProxy[1] === "::1" && noProxy.includes("127.0.0.0/8") && noProxy.includes("100.64.0.0/10") && noProxy.includes("192.168.0.0/16")
  && setupCopy.copied.includes('\nexport SSL_CERT_FILE="$HOME/.config/scro/ca-bundle.pem"\nexport SSL_CERT_DIR="$HOME/.config/scro/certs"\nexport REQUESTS_CA_BUNDLE="$SSL_CERT_FILE"\n')
  && !setupCopy.copied.includes("CURL_CA_BUNDLE") && checks.setupCommand.shown && checks.setupCommand.download === 0
  && checks.setupCommand.nodeHint === "Node programs use the proxy too, through NODE_USE_ENV_PROXY. To keep one command or the whole machine off it, set NODE_USE_ENV_PROXY=0 before the env file loads, such as NODE_USE_ENV_PROXY=0 scro run -- claude.",
  [checks.setupCommand, noProxy, setupCopy.copied.slice(0, 60)]);
// While ~/.config/scro/.env-lock is held, the Without the scro CLI setup command refuses without touching ca.pem or env files.
mkdirSync(`${agentHome}/.config/scro`, { recursive: true, mode: 0o700 });
writeFileSync(`${agentHome}/.config/scro/ca.pem`, "held-ca\n", { mode: 0o644 });
mkdirSync(`${agentHome}/.config/scro/.env-lock`, { mode: 0o700 });
const lockedSetupRun = agentShell("sh", setupCopy.copied);
expect("minted: without the scro CLI refuses cleanly when ~/.config/scro/.env-lock is held and writes nothing",
  lockedSetupRun.status === 1 && /\.env-lock/.test(lockedSetupRun.err)
  && readFileSync(`${agentHome}/.config/scro/ca.pem`, "utf8") === "held-ca\n"
  && !existsSync(ENV_FILE) && existsSync(`${agentHome}/.config/scro/.env-lock`), lockedSetupRun);
// Minted direct setup refuses forwarded profiles at both primary and suffixed destinations before writing CA, certs, or any direct token.
const forwardedCodexLine = "export HTTPS_PROXY=http://laptop-codex:scrofw_AbC123_xy-Z@localhost:47200\n";
rmSync(agentHome, { recursive: true, force: true });
mkdirSync(`${agentHome}/.config/scro/certs.b9c6da09`, { recursive: true, mode: 0o700 });
writeFileSync(`${agentHome}/.config/scro/ca.pem`, "held-ca\n", { mode: 0o644 });
symlinkSync("certs.b9c6da09", `${agentHome}/.config/scro/certs`);
writeFileSync(ENV_FILE, forwardedCodexLine, { mode: 0o600 });
const primaryForwarderRefuseRun = agentShell("sh", setupCopy.copied);
expect("minted: without the scro CLI refuses an existing forwarded profile at ~/.config/scro/env before trust or env writes",
  primaryForwarderRefuseRun.status === 1 && primaryForwarderRefuseRun.err.includes(forwarderRefused) && primaryForwarderRefuseRun.out === ""
  && readFileSync(`${agentHome}/.config/scro/ca.pem`, "utf8") === "held-ca\n"
  && readlinkSync(`${agentHome}/.config/scro/certs`) === "certs.b9c6da09"
  && readFileSync(ENV_FILE, "utf8") === forwardedCodexLine
  && !readFileSync(ENV_FILE, "utf8").includes(shownToken)
  && !existsSync(`${ENV_FILE}.laptop-codex`) && !existsSync(`${agentHome}/.config/scro/.env-lock`),
  primaryForwarderRefuseRun);
writeFileSync(ENV_FILE, "export HTTPS_PROXY=https://other-agent:tok@broker.test:62080\n", { mode: 0o600 });
writeFileSync(`${ENV_FILE}.laptop-codex`, forwardedCodexLine, { mode: 0o600 });
const suffixedForwarderRefuseRun = agentShell("sh", setupCopy.copied);
expect("minted: without the scro CLI refuses an existing forwarded profile at ~/.config/scro/env.<agent> before trust or env writes",
  suffixedForwarderRefuseRun.status === 1 && suffixedForwarderRefuseRun.err.includes(forwarderRefused) && suffixedForwarderRefuseRun.out === ""
  && readFileSync(`${agentHome}/.config/scro/ca.pem`, "utf8") === "held-ca\n"
  && readlinkSync(`${agentHome}/.config/scro/certs`) === "certs.b9c6da09"
  && readFileSync(`${ENV_FILE}.laptop-codex`, "utf8") === forwardedCodexLine
  && !readFileSync(`${ENV_FILE}.laptop-codex`, "utf8").includes(shownToken)
  && !existsSync(`${agentHome}/.config/scro/.env-lock`),
  suffixedForwarderRefuseRun);
// Quoted and session-labeled same-agent forwarder profiles at the primary path are also refused before trust or env writes (never diverted to suffix).
rmSync(`${ENV_FILE}.laptop-codex`, { force: true });
for (const [label, line] of [
  ["double-quoted", 'export HTTPS_PROXY="http://laptop-codex:scrofw_AbC123_xy-Z@localhost:47200"\n'],
  ["single-quoted", "export HTTPS_PROXY='http://laptop-codex:scrofw_AbC123_xy-Z@localhost:47200'\n"],
  ["session-labeled", "export HTTPS_PROXY=http://laptop-codex+sess1:scrofw_AbC123_xy-Z@127.0.0.1:47200\n"],
]) {
  writeFileSync(ENV_FILE, line, { mode: 0o600 });
  const r = agentShell("sh", setupCopy.copied);
  expect(`minted: without the scro CLI refuses ${label} forwarded profile at primary env without diverting to suffix or updating CA`,
    r.status === 1 && r.err.includes(forwarderRefused) && r.out === ""
    && readFileSync(`${agentHome}/.config/scro/ca.pem`, "utf8") === "held-ca\n"
    && readlinkSync(`${agentHome}/.config/scro/certs`) === "certs.b9c6da09"
    && readFileSync(ENV_FILE, "utf8") === line
    && !existsSync(`${ENV_FILE}.laptop-codex`) && !existsSync(`${agentHome}/.config/scro/.env-lock`),
    r);
}
// Unreadable or ambiguous existing primary env fails closed before trust or env writes (read errors are never treated as negatives).
writeFileSync(ENV_FILE, 'export HTTPS_PROXY="$OTHER_PROXY"\n', { mode: 0o600 });
const ambiguousEnvRun = agentShell("sh", setupCopy.copied);
expect("minted: without the scro CLI fails closed on ambiguous proxy line before trust or env writes",
  ambiguousEnvRun.status === 1 && ambiguousEnvRun.err.includes(envInspectRefused) && ambiguousEnvRun.out === ""
  && readFileSync(`${agentHome}/.config/scro/ca.pem`, "utf8") === "held-ca\n"
  && readlinkSync(`${agentHome}/.config/scro/certs`) === "certs.b9c6da09"
  && !existsSync(`${ENV_FILE}.laptop-codex`) && !existsSync(`${agentHome}/.config/scro/.env-lock`),
  ambiguousEnvRun);
rmSync(ENV_FILE, { force: true });
writeFileSync(ENV_FILE, "export HTTPS_PROXY=https://laptop-codex:old@broker.test:62080\n", { mode: 0o000 });
const unreadableEnvRun = agentShell("sh", setupCopy.copied);
expect("minted: without the scro CLI fails closed on unreadable existing env file before trust or env writes",
  unreadableEnvRun.status === 1 && unreadableEnvRun.err.includes(envInspectRefused) && unreadableEnvRun.out === ""
  && readFileSync(`${agentHome}/.config/scro/ca.pem`, "utf8") === "held-ca\n"
  && readlinkSync(`${agentHome}/.config/scro/certs`) === "certs.b9c6da09"
  && !existsSync(`${ENV_FILE}.laptop-codex`) && !existsSync(`${agentHome}/.config/scro/.env-lock`),
  unreadableEnvRun);
// Inert read/classify failure controls (cat fails or grep exits 2 on a readable existing profile) fail closed before trust or env writes.
rmSync(ENV_FILE, { force: true });
writeFileSync(ENV_FILE, "export HTTPS_PROXY=https://laptop-codex:old@broker.test:62080\n", { mode: 0o600 });
const classifyFailBin = `${work}/classify-fail-bin`;
mkdirSync(classifyFailBin, { recursive: true, mode: 0o700 });
writeFileSync(`${classifyFailBin}/cat`, "#!/bin/sh\nexit 1\n", { mode: 0o755 });
const catReadFailRun = spawnSync("sh", ["-c", withSystemRoot(setupCopy.copied, noForwarderRoot)], {
  env: { HOME: agentHome, PATH: `${classifyFailBin}:${process.env.PATH}`, SHELL: "/bin/bash" },
  encoding: "utf8",
});
expect("minted: without the scro CLI fails closed when reading an existing env fails (cat error) before trust or env writes",
  catReadFailRun.status === 1 && catReadFailRun.stderr.includes(envInspectRefused) && catReadFailRun.stdout === ""
  && readFileSync(`${agentHome}/.config/scro/ca.pem`, "utf8") === "held-ca\n"
  && readlinkSync(`${agentHome}/.config/scro/certs`) === "certs.b9c6da09"
  && readFileSync(ENV_FILE, "utf8") === "export HTTPS_PROXY=https://laptop-codex:old@broker.test:62080\n"
  && !existsSync(`${ENV_FILE}.laptop-codex`) && !existsSync(`${agentHome}/.config/scro/.env-lock`),
  catReadFailRun);
rmSync(`${classifyFailBin}/cat`, { force: true });
writeFileSync(`${classifyFailBin}/grep`, "#!/bin/sh\nexit 2\n", { mode: 0o755 });
const grepErrorFailRun = spawnSync("sh", ["-c", withSystemRoot(setupCopy.copied, noForwarderRoot)], {
  env: { HOME: agentHome, PATH: `${classifyFailBin}:${process.env.PATH}`, SHELL: "/bin/bash" },
  encoding: "utf8",
});
expect("minted: without the scro CLI fails closed when classifying an existing env errors (grep exit 2) before trust or env writes",
  grepErrorFailRun.status === 1 && grepErrorFailRun.stderr.includes(envInspectRefused) && grepErrorFailRun.stdout === ""
  && readFileSync(`${agentHome}/.config/scro/ca.pem`, "utf8") === "held-ca\n"
  && readlinkSync(`${agentHome}/.config/scro/certs`) === "certs.b9c6da09"
  && readFileSync(ENV_FILE, "utf8") === "export HTTPS_PROXY=https://laptop-codex:old@broker.test:62080\n"
  && !existsSync(`${ENV_FILE}.laptop-codex`) && !existsSync(`${agentHome}/.config/scro/.env-lock`),
  grepErrorFailRun);
rmSync(classifyFailBin, { recursive: true, force: true });
rmSync(ENV_FILE, { force: true });
// Absent home env with installed forwarder markers (status.json or tokens dir) refuses before trust or env writes and routes to checked CLI setup.
const fakeForwarderRoot = `${work}/fake-forwarder-root`;
mkdirSync(`${fakeForwarderRoot}/var/lib/scro`, { recursive: true, mode: 0o755 });
writeFileSync(`${fakeForwarderRoot}/var/lib/scro/status.json`, JSON.stringify({ version: "0.1.0", port: 47200, agents: { "laptop-codex": "agent" } }, null, 2));
const statusMarkerRun = agentShell("sh", setupCopy.copied, { systemRoot: fakeForwarderRoot });
expect("minted: without the scro CLI refuses when home env is absent and forwarder status.json marker exists",
  statusMarkerRun.status === 1 && statusMarkerRun.err.includes(forwarderHostRefused) && statusMarkerRun.out === ""
  && readFileSync(`${agentHome}/.config/scro/ca.pem`, "utf8") === "held-ca\n"
  && readlinkSync(`${agentHome}/.config/scro/certs`) === "certs.b9c6da09"
  && !existsSync(ENV_FILE) && !existsSync(`${ENV_FILE}.laptop-codex`)
  && !existsSync(`${agentHome}/.config/scro/.env-lock`),
  statusMarkerRun);
rmSync(`${fakeForwarderRoot}/var/lib/scro/status.json`, { force: true });
mkdirSync(`${fakeForwarderRoot}/var/lib/scro/tokens`, { recursive: true, mode: 0o700 });
const tokensMarkerRun = agentShell("sh", setupCopy.copied, { systemRoot: fakeForwarderRoot });
expect("minted: without the scro CLI refuses when home env is absent and forwarder tokens marker exists",
  tokensMarkerRun.status === 1 && tokensMarkerRun.err.includes(forwarderHostRefused) && tokensMarkerRun.out === ""
  && readFileSync(`${agentHome}/.config/scro/ca.pem`, "utf8") === "held-ca\n"
  && readlinkSync(`${agentHome}/.config/scro/certs`) === "certs.b9c6da09"
  && !existsSync(ENV_FILE) && !existsSync(`${agentHome}/.config/scro/.env-lock`),
  tokensMarkerRun);
rmSync(fakeForwarderRoot, { recursive: true, force: true });
// Fail-stop trust/env publication in Without the scro CLI setup command:
// (a) PEM stage write failure with an old ca.pem present keeps the old PEM intact and stops before certs and env.
rmSync(agentHome, { recursive: true, force: true });
mkdirSync(`${agentHome}/.config/scro/certs.b9c6da09`, { recursive: true, mode: 0o700 });
writeFileSync(`${agentHome}/.config/scro/ca.pem`, "old-proxy-ca\n", { mode: 0o644 });
symlinkSync("certs.b9c6da09", `${agentHome}/.config/scro/certs`);
const failBin = `${work}/fail-bin`;
mkdirSync(failBin, { recursive: true, mode: 0o700 });
writeFileSync(`${failBin}/mktemp`, "#!/bin/sh\nexit 1\n", { mode: 0o755 });
const stageFailSetupRun = spawnSync("sh", ["-c", withSystemRoot(setupCopy.copied, noForwarderRoot)], {
  env: { HOME: agentHome, PATH: `${failBin}:${process.env.PATH}`, SHELL: "/bin/bash" },
  encoding: "utf8",
});
expect("minted: without the scro CLI keeps an existing ca.pem intact when staging fails and stops before certs or env",
  stageFailSetupRun.status === 1 && stageFailSetupRun.stderr.includes(caPemFailed)
  && readFileSync(`${agentHome}/.config/scro/ca.pem`, "utf8") === "old-proxy-ca\n"
  && readlinkSync(`${agentHome}/.config/scro/certs`) === "certs.b9c6da09"
  && !existsSync(`${agentHome}/.config/scro/certs.${caHash}`)
  && !existsSync(ENV_FILE) && !existsSync(`${agentHome}/.config/scro/.env-lock`),
  stageFailSetupRun);
rmSync(`${failBin}/mktemp`, { force: true });
// (b) PEM rename failure (blocked ca.pem path) stops before certs and env, leaving no temp file or stale lock.
rmSync(agentHome, { recursive: true, force: true });
mkdirSync(`${agentHome}/.config/scro/ca.pem`, { recursive: true, mode: 0o700 });
const pemFailSetupRun = agentShell("sh", setupCopy.copied);
expect("minted: without the scro CLI stops on failed ca.pem write without updating certs or env",
  pemFailSetupRun.status === 1 && pemFailSetupRun.err.includes(caPemFailed)
  && !existsSync(`${agentHome}/.config/scro/certs.${caHash}`)
  && !existsSync(`${agentHome}/.config/scro/certs`)
  && !existsSync(ENV_FILE) && !existsSync(`${agentHome}/.config/scro/.env-lock`)
  && readdirSync(`${agentHome}/.config/scro`).filter((n) => n.startsWith("ca.pem.")).length === 0,
  pemFailSetupRun);
// (c) certs directory failure after ca.pem write surfaces partial state and stops before env.
rmSync(agentHome, { recursive: true, force: true });
mkdirSync(`${agentHome}/.config/scro`, { recursive: true, mode: 0o700 });
writeFileSync(`${agentHome}/.config/scro/certs.${caHash}`, "not-a-dir\n");
const certsFailSetupRun = agentShell("sh", setupCopy.copied);
expect("minted: without the scro CLI stops on failed certs update after ca.pem, surfacing partial state without writing env",
  certsFailSetupRun.status === 1 && certsFailSetupRun.err.includes(caCertsFailed)
  && readFileSync(`${agentHome}/.config/scro/ca.pem`, "utf8") === caText
  && !existsSync(ENV_FILE) && !existsSync(`${agentHome}/.config/scro/.env-lock`),
  certsFailSetupRun);
// (d) directory at the exact OpenSSL hash entry (certs.<hash>/<hash>.0) is refused before switching previous certs link or publishing env.
rmSync(agentHome, { recursive: true, force: true });
mkdirSync(`${agentHome}/.config/scro/certs.b9c6da09`, { recursive: true, mode: 0o700 });
symlinkSync("certs.b9c6da09", `${agentHome}/.config/scro/certs`);
mkdirSync(`${agentHome}/.config/scro/certs.${caHash}/${caHash}.0`, { recursive: true, mode: 0o700 });
const hashEntryDirSetupRun = agentShell("sh", setupCopy.copied);
expect("minted: without the scro CLI refuses a directory at certs.<hash>/<hash>.0 without copying into it, switching certs, printing hints, or writing env",
  hashEntryDirSetupRun.status === 1 && hashEntryDirSetupRun.err.includes(caCertsFailed) && hashEntryDirSetupRun.out === ""
  && readFileSync(`${agentHome}/.config/scro/ca.pem`, "utf8") === caText
  && readdirSync(`${agentHome}/.config/scro/certs.${caHash}/${caHash}.0`).length === 0
  && readdirSync(`${agentHome}/.config/scro/certs.${caHash}`).filter((n) => n.startsWith(`${caHash}.0.`)).length === 0
  && readlinkSync(`${agentHome}/.config/scro/certs`) === "certs.b9c6da09"
  && !existsSync(ENV_FILE) && !existsSync(`${agentHome}/.config/scro/.env-lock`),
  hashEntryDirSetupRun);
// (e) real directory at ~/.config/scro/certs is refused (no nested symlink inside it), surfaces partial state, and leaves env untouched.
rmSync(agentHome, { recursive: true, force: true });
mkdirSync(`${agentHome}/.config/scro/certs`, { recursive: true, mode: 0o700 });
const realDirCertsSetupRun = agentShell("sh", setupCopy.copied);
expect("minted: without the scro CLI refuses a real directory at ~/.config/scro/certs without nesting a symlink or writing env",
  realDirCertsSetupRun.status === 1 && realDirCertsSetupRun.err.includes(caCertsFailed)
  && readFileSync(`${agentHome}/.config/scro/ca.pem`, "utf8") === caText
  && !existsSync(`${agentHome}/.config/scro/certs/certs.${caHash}`)
  && !existsSync(ENV_FILE) && !existsSync(`${agentHome}/.config/scro/.env-lock`),
  realDirCertsSetupRun);
// (e) cert link failure (ln fails after ca.pem and hashed copy) surfaces partial state and leaves env untouched.
rmSync(agentHome, { recursive: true, force: true });
mkdirSync(`${agentHome}/.config/scro`, { recursive: true, mode: 0o700 });
writeFileSync(`${failBin}/ln`, "#!/bin/sh\nexit 1\n", { mode: 0o755 });
const linkFailSetupRun = spawnSync("sh", ["-c", withSystemRoot(setupCopy.copied, noForwarderRoot)], {
  env: { HOME: agentHome, PATH: `${failBin}:${process.env.PATH}`, SHELL: "/bin/bash" },
  encoding: "utf8",
});
expect("minted: without the scro CLI stops on failed cert link after ca.pem, surfacing partial state and leaving env untouched",
  linkFailSetupRun.status === 1 && linkFailSetupRun.stderr.includes(caCertsFailed)
  && readFileSync(`${agentHome}/.config/scro/ca.pem`, "utf8") === caText
  && existsSync(`${agentHome}/.config/scro/certs.${caHash}/${caHash}.0`)
  && !existsSync(`${agentHome}/.config/scro/certs`)
  && !existsSync(ENV_FILE) && !existsSync(`${agentHome}/.config/scro/.env-lock`),
  linkFailSetupRun);
rmSync(failBin, { recursive: true, force: true });
// (f) env write failure after ca.pem and certs surfaces partial state (and pre-existing dir at ENV_FILE fails closed before trust writes).
rmSync(agentHome, { recursive: true, force: true });
mkdirSync(ENV_FILE, { recursive: true, mode: 0o700 });
const preDirEnvRun = agentShell("sh", setupCopy.copied);
expect("minted: without the scro CLI fails closed on pre-existing directory at ENV_FILE before writing CA or certs",
  preDirEnvRun.status === 1 && preDirEnvRun.err.includes(envInspectRefused) && preDirEnvRun.out === ""
  && !existsSync(`${agentHome}/.config/scro/ca.pem`)
  && !existsSync(`${agentHome}/.config/scro/certs`)
  && !existsSync(`${agentHome}/.config/scro/.env-lock`),
  preDirEnvRun);
rmSync(agentHome, { recursive: true, force: true });
mkdirSync(`${agentHome}/.config/scro`, { recursive: true, mode: 0o700 });
mkdirSync(failBin, { recursive: true, mode: 0o700 });
const realMv = spawnSync("which", ["mv"], { encoding: "utf8" }).stdout.trim();
writeFileSync(`${failBin}/mv`, `#!/bin/sh\ncase "$*" in *.env.new.*) exit 1 ;; *) exec ${realMv} "$@" ;; esac\n`, { mode: 0o755 });
const envFailSetupRun = spawnSync("sh", ["-c", withSystemRoot(setupCopy.copied, noForwarderRoot)], {
  env: { HOME: agentHome, PATH: `${failBin}:${process.env.PATH}`, SHELL: "/bin/bash" },
  encoding: "utf8",
});
expect("minted: without the scro CLI surfaces partial state when env write fails after ca.pem and certs",
  envFailSetupRun.status === 1 && envFailSetupRun.stderr.includes(envAfterCaFailed)
  && readFileSync(`${agentHome}/.config/scro/ca.pem`, "utf8") === caText
  && readlinkSync(`${agentHome}/.config/scro/certs`) === `certs.${caHash}`
  && !readdirSync(`${agentHome}/.config/scro`).some((n) => n.startsWith(".env.new"))
  && !existsSync(`${agentHome}/.config/scro/.env-lock`),
  envFailSetupRun);
rmSync(failBin, { recursive: true, force: true });
// Replacing a pre-existing permissive (0644) direct env file publishes an owner-only 0600 file via private staging.
rmSync(agentHome, { recursive: true, force: true });
mkdirSync(`${agentHome}/.config/scro`, { recursive: true, mode: 0o700 });
writeFileSync(ENV_FILE, "export HTTPS_PROXY=https://laptop-codex:old_token@broker.test:62080\n", { mode: 0o644 });
const permissiveReplaceRun = agentShell("sh", setupCopy.copied);
expect("minted: without the scro CLI replaces a permissive 0644 direct env with a mode-0600 file and leaves no stage file",
  permissiveReplaceRun.status === 0 && permissiveReplaceRun.err === ""
  && (statSync(ENV_FILE).mode & 0o777).toString(8) === "600"
  && readFileSync(ENV_FILE, "utf8").includes(shownToken)
  && !readdirSync(`${agentHome}/.config/scro`).some((n) => n.startsWith(".env.new")),
  permissiveReplaceRun);
// The command, run as the machine runs it, in sh and again in bash: it hooks no shell and releases .env-lock.
rmSync(agentHome, { recursive: true, force: true });
mkdirSync(agentHome);
const setupRuns = [agentShell("sh", setupCopy.copied), agentShell("bash", setupCopy.copied)];
const printLoaded = `printf '%s\\n' "$HTTPS_PROXY" "$SSL_CERT_FILE" "$SSL_CERT_DIR" "$REQUESTS_CA_BUNDLE" "$NODE_USE_ENV_PROXY" "$GH_TOKEN" "$no_proxy"`;
const loaded = agentShell("bash", `${LOAD_ENV}; ${printLoaded}`);
// A value already in the environment wins, so 0 opts out, in sh, bash and zsh alike (zsh where installed).
const optOuts = ["sh", "bash", ...(spawnSync("zsh", ["-c", "true"]).status === 0 ? ["zsh"] : [])]
  .map((sh) => agentShell(sh, `NODE_USE_ENV_PROXY=0; export NODE_USE_ENV_PROXY; ${LOAD_ENV}; printf '%s\\n' "$NODE_USE_ENV_PROXY"`).out);
checks.setupRun = {
  runs: setupRuns.map((x) => [x.status, x.err, x.out]),
  ca: readFileSync(`${agentHome}/.config/scro/ca.pem`, "utf8") === caText,
  mode: (statSync(ENV_FILE).mode & 0o777).toString(8),
  rc: existsSync(`${agentHome}/.bashrc`),
  bundle: readFileSync(`${agentHome}/.config/scro/ca-bundle.pem`, "utf8").endsWith(caText),
  // A load writes the bundle to a file of its own, then moves it into place.
  leftover: readdirSync(`${agentHome}/.config/scro`).filter((n) => n.startsWith("ca-bundle.pem.")),
  // SSL_CERT_DIR links to a directory that holds the proxy CA alone, under its subject hash.
  link: readlinkSync(`${agentHome}/.config/scro/certs`),
  certs: readdirSync(`${agentHome}/.config/scro/certs`),
  hashed: readFileSync(`${agentHome}/.config/scro/certs/${caHash}.0`, "utf8") === caText,
  loaded: loaded.out.split("\n"),
  optOuts,
};
expect("minted: the env file only command runs in sh and in bash: the CA and its hashed copy alone in certs, the env file at 0600, no rc file, the load hints printed, and a shell that loads the env file has the proxy, the bundle in SSL_CERT_FILE and REQUESTS_CA_BUNDLE with no temporary file left, SSL_CERT_DIR, NODE_USE_ENV_PROXY=1 unless already 0, the credential's own placeholder and no_proxy",
  setupRuns.every((x) => x.status === 0 && x.err === "" && x.out === loadHints) && checks.setupRun.ca && checks.setupRun.mode === "600" && !checks.setupRun.rc && checks.setupRun.bundle
  && checks.setupRun.leftover.length === 0 && checks.setupRun.link === `certs.${caHash}` && JSON.stringify(checks.setupRun.certs) === JSON.stringify([`${caHash}.0`]) && checks.setupRun.hashed
  && checks.setupRun.optOuts.length >= 2 && checks.setupRun.optOuts.every((o) => o === "0\n")
  && JSON.stringify(checks.setupRun.loaded) === JSON.stringify([`https://laptop-codex:${shownToken}@broker.test:62080`, `${agentHome}/.config/scro/ca-bundle.pem`,
    `${agentHome}/.config/scro/certs`, `${agentHome}/.config/scro/ca-bundle.pem`, "1", `scro-${ghId}`, noProxyShown, ""]), checks.setupRun);
// Every shell: the same env file, the rc line added once, and loaded in this shell.
await page.click("#minted-ways .setup-way[aria-label='Env file only'] > details > summary");
await page.click("#minted-ways .setup-way[aria-label='Every shell'] > details > summary:has-text('Without the scro CLI')");
const everyCopy = await copyWith("Copy the command without the scro CLI: Every shell");
const everyRuns = [agentShell("sh", everyCopy.copied), agentShell("bash", `${everyCopy.copied}\nprintf '%s\\n' "$GH_TOKEN"`)];
checks.everyShell = { runs: everyRuns.map((x) => [x.status, x.err, x.out]), rc: rcLoads(),
  hint: await page.evaluate(() => document.querySelector("#minted-ways .setup-way[aria-label='Every shell'] > .hint").textContent),
  sameLines: JSON.stringify(envBody(everyCopy.copied)) === JSON.stringify(envBody(setupCopy.copied)) };
expect("minted: Every shell writes the same env file, adds the rc line once over two runs and loads the env file in the shell that runs it",
  everyCopy.copied.startsWith(mintedPrefix) && everyCopy.copied.endsWith(loadTail) && checks.everyShell.sameLines
  && everyRuns.every((x) => x.status === 0 && x.err === "") && everyRuns[1].out === `scro-${ghId}\n` && checks.everyShell.rc === 1
  && checks.everyShell.hint.includes("Adds a line to your shell's rc file, for the machine's first token only.") && checks.everyShell.hint.includes("Restart any agent already running there."), checks.everyShell);
await capture("minted-every-shell");
// A second agent's commands, on a machine whose env file holds another agent's token: both variants write
// env.laptop-codex beside it, leave it and the rc file as they are, and print the hints for env.laptop-codex.
const firstToken = "export HTTPS_PROXY=https://laptop-first:scro_AAAAAAAAAAA_first@broker.test:62080\nexport GH_TOKEN=scro-first\n";
const ownEnv = readFileSync(ENV_FILE, "utf8");
writeFileSync(ENV_FILE, firstToken, { mode: 0o600 });
const besideRuns = [agentShell("sh", setupCopy.copied), agentShell("bash", everyCopy.copied)];
checks.besideRun = { runs: besideRuns.map((x) => [x.status, x.err, x.out]), first: readFileSync(ENV_FILE, "utf8") === firstToken, rc: rcLoads(),
  beside: readFileSync(`${ENV_FILE}.laptop-codex`, "utf8") === ownEnv, mode: (statSync(`${ENV_FILE}.laptop-codex`).mode & 0o777).toString(8),
  loaded: agentShell("sh", `. "$HOME/.config/scro/env.laptop-codex"; printf '%s\\n' "$HTTPS_PROXY"`).out };
expect("minted: on a machine whose env file holds another agent's token, both variants write env.<machine name> at 0600 beside it, change neither it nor the rc file, and print how to use env.<machine name>",
  besideRuns[0].status === 0 && besideRuns[0].err === "" && besideRuns[0].out === besideHints("laptop-codex", false)
  && besideRuns[1].status === 0 && besideRuns[1].err === "" && besideRuns[1].out === besideHints("laptop-codex", true)
  && checks.besideRun.first && checks.besideRun.rc === 1 && checks.besideRun.beside && checks.besideRun.mode === "600"
  && checks.besideRun.loaded === `https://laptop-codex:${shownToken}@broker.test:62080\n`, checks.besideRun);
writeFileSync(ENV_FILE, ownEnv, { mode: 0o600 });
rmSync(`${ENV_FILE}.laptop-codex`);
// On a touch screen the Handoff hint shows beside Copy.
await cdp.send("Emulation.setTouchEmulationEnabled", { enabled: true, maxTouchPoints: 5 });
await page.click("#minted .copy-row details.about > summary");
checks.handoffHint = await page.evaluate(() => [document.querySelector("#minted .handoff-hint").checkVisibility(), document.querySelector("#minted .handoff-hint .about-body").textContent]);
await capture("minted-handoff-hint");
await page.click("#minted .copy-row details.about > summary");
await cdp.send("Emulation.setTouchEmulationEnabled", { enabled: false });
expect("minted: on a touch screen an info hint beside Copy says Handoff must be on and that the page cannot tell", checks.handoffHint[0]
  && checks.handoffHint[1].startsWith("Copy here, then paste on your Mac. That works when Handoff is on for both") && checks.handoffHint[1].includes("This page cannot tell whether it is on."), checks.handoffHint);
await page.click("#minted button:has-text('Done, hide the token')");

// ---- a second GitHub credential, a label edit and a Replace that keeps the id (C149) ----
await page.click('#nav a[href="#credentials"]');
await page.click("#credential-add");
await page.waitForSelector("#credential-choices [data-choice=github]");
await page.click("#credential-choices [data-choice=github]");
await page.waitForSelector("#credential-form:not([hidden])");
const ghId2 = await page.inputValue("#cred-id");
await page.fill("#cred-label", "second owner");
// A placeholder name that can turn a TLS check off is refused next to the field, in any case (C204).
const ghEnv = await page.inputValue("#cred-env");
await page.fill("#cred-env", `${ghEnv} git_ssl_no_verify`);
checks.unsafeEnv = { error: (await text("#cred-env-error"))[0], invalid: await page.getAttribute("#cred-env", "aria-invalid") };
await page.fill("#cred-env", ghEnv);
checks.unsafeEnv.cleared = (await text("#cred-env-error"))[0] || "";
expect("credential form: a placeholder name that can turn a TLS check off is refused next to the field, and the error clears with it",
  checks.unsafeEnv.error === "No placeholder takes git_ssl_no_verify: it can turn a TLS check off or make a shell, git or the loader run a file. Use the name the CLI or SDK reads its key from."
  && checks.unsafeEnv.invalid === "true" && checks.unsafeEnv.cleared === "", checks.unsafeEnv);
await page.fill("#cred-secret", "ghp_fake_browser_check_second");
await page.click("#credential-form button[type=submit]");
await tapApprove();
await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
const [gh1, gh2] = [await storedCredential(ghId), await storedCredential(ghId2)];
expect("a second GitHub credential gets its own assigned id and lands in the same group, with no id or group typed", assigned("github").test(ghId2) && ghId2 !== ghId
  && gh2 && gh2.group === "github" && gh2.gate === "github" && gh2.label === "second owner" && gh1.group === "github" && gh2.placeholder === `scro-${ghId2}`, [gh1, gh2]);
const ghRow = (id) => `#credential-list li:has(.credential-id:text-is("${id}"))`;
await page.waitForSelector(ghRow(ghId2));
checks.ghRows = await page.evaluate((ids) => ids.map((id) => {
  const li = [...document.querySelectorAll("#credential-list li")].find((x) => x.querySelector(".credential-id")?.textContent === id);
  return li && [li.querySelector(".credential-label")?.textContent, li.querySelector(".mark-box, .surface-tag")?.getAttribute("title")];
}), [ghId, ghId2]);
expect("credentials: a label shows with the id beside it, and both under the service GitHub", JSON.stringify(checks.ghRows) === JSON.stringify([
  ["acme org", "GitHub"], ["second owner", "GitHub"]]), checks.ghRows);
await capture("credentials-github-group");
// Save with nothing changed, on a phone: each edit view stays open, opens no
// tap, and says why just above its Save button, where the person looks (C473).
await page.setViewportSize({ width: 390, height: 844 });
checks.noChangeSave = {};
for (const [item, dialog, form, want] of [["Edit label", "#label-dialog", "#label-form", /already has this label/],
  ["Edit rules", "#rules-dialog", "#rules-form", /already has exactly these rules/],
  ["Edit placeholders", "#env-dialog", "#env-form", /already has exactly these names/],
  ["Machines that use it", "#agents-dialog", "#agents-form", /same machines already use it/],
  ["Edit secret", "#credential-dialog", "#credential-form", /^Not done: Fill in the secret first\./]]) {
  await rowAction(`${ghRow(ghId)}`, item);
  await page.waitForSelector(`${dialog}[open]`);
  await page.click(`${form} button[type=submit]`);
  await page.waitForSelector(`${dialog} .dialog-error:not([hidden])`);
  const got = await page.evaluate(([d, f]) => {
    const err = document.querySelector(`${d} .dialog-error`).getBoundingClientRect();
    const save = document.querySelector(`${f} button[type=submit]`).getBoundingClientRect();
    return { open: document.querySelector(d).open, tap: document.getElementById("tap").open, text: document.querySelector(`${d} .dialog-error p`).textContent,
      aboveSave: err.top >= 0 && err.bottom <= save.top && save.top - err.bottom < 40 && save.bottom <= innerHeight, focus: document.activeElement?.id };
  }, [dialog, form]);
  checks.noChangeSave[item] = got;
  expect(`${item}: Save with nothing changed stays open, opens no tap and says why just above Save`, got.open && !got.tap && want.test(got.text) && got.aboveSave
    && (item !== "Edit secret" || got.focus === "cred-secret"), got);
  if (item === "Edit rules") await capture("edit-no-change");
  await back(dialog);
}
await page.setViewportSize({ width: 1280, height: 900 });
// Editing a label is one tap over credential.set_label, and leaves the record as it is.
await rowAction(`${ghRow(ghId)}`, "Edit label");
await page.waitForSelector("#label-dialog[open]");
checks.labelDialog = { title: (await text("#label-dialog-title"))[0], value: await page.inputValue("#label-field"), hint: (await text("#label-field-hint"))[0] };
await page.fill("#label-field", " acme org, rotates in March ");
await page.click("#label-form button[type=submit]");
await page.waitForSelector("#tap[open]");
checks.labelTap = { title: (await text("#tap-title"))[0], rows: await page.evaluate(() => [...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent])) };
await capture("credential-label-tap");
await page.click("#tap-approve");
await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
const gh1Labelled = await storedCredential(ghId);
expect("credential label: the dialog starts from the stored label and says it decides nothing", checks.labelDialog.title === `Label of credential ${ghId}` && checks.labelDialog.value === "acme org"
  && /It decides nothing/.test(checks.labelDialog.hint), checks.labelDialog);
expect("credential label: the tap signs credential.set_label with the trimmed label and shows the one it replaces", checks.labelTap.title === "Change a credential's label"
  && checks.labelTap.rows.some(([k, val]) => k === "Action" && val === "credential.set_label") && checks.labelTap.rows.some(([k, val]) => k === "Id" && val === ghId)
  && checks.labelTap.rows.some(([k, val]) => k === "Label" && val === "acme org, rotates in March") && checks.labelTap.rows.some(([k, val]) => k === "Label now" && val === "acme org"), checks.labelTap);
expect("credential label: stored, and the credential's record stays: same updated_at, placeholder, group and rules", gh1Labelled.label === "acme org, rotates in March"
  && JSON.stringify({ ...gh1Labelled, label: "" }) === JSON.stringify({ ...gh1, label: "" }), [gh1Labelled, gh1]);
// A Replace stores a new secret under the same id and keeps the label.
await rowAction(`${ghRow(ghId)}`, "Edit secret");
await page.waitForSelector("#credential-form:not([hidden])");
checks.ghReplaceForm = await page.evaluate(() => ({ id: document.getElementById("cred-id").value, label: document.getElementById("cred-label-field").hidden, group: document.getElementById("cred-group").textContent,
  title: document.getElementById("credential-dialog-title").textContent }));
await page.fill("#cred-secret", "ghp_fake_browser_check_rotated");
await page.click("#credential-form button[type=submit]");
await tapApprove("Passkey tap 1 of 2");
await page.waitForSelector('#tap[open] .tap-step:has-text("Passkey tap 2 of 2")', { timeout: 15000 });
checks.ghReplaceTap = await page.evaluate(() => [...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent]));
await page.click("#tap-approve");
await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
const gh1Replaced = await storedCredential(ghId);
expect("Replace: the form keeps the stored id, hides the label and keeps the group", JSON.stringify(checks.ghReplaceForm) === JSON.stringify({ id: ghId, label: true, group: "github", title: `Edit the secret of ${ghId}` }), checks.ghReplaceForm);
expect("Replace: the tap signs replaces and names the stored credential with its label", checks.ghReplaceTap.some(([k, val]) => k === "Replaces" && val === `yes: the stored credential ${ghId}, whose id and label stay`)
  && checks.ghReplaceTap.some(([k, val]) => k === "Stored now" && val.startsWith(`the credential ${ghId} (acme org, rotates in March), gate github, updated `))
  && !checks.ghReplaceTap.some(([k]) => k === "Label"), checks.ghReplaceTap);
expect("Replace: a new secret under the same id keeps the label, the group and the placeholder", gh1Replaced && gh1Replaced.label === "acme org, rotates in March" && gh1Replaced.group === "github"
  && gh1Replaced.placeholder === `scro-${ghId}` && gh1Replaced.updated_at !== gh1Labelled.updated_at
  && (await vaultRead("/v1/credentials")).credentials.filter((c) => c.gate === "github").length === 3, [gh1Replaced, gh1Labelled]);

// ---- Edit rules: one tap over credential.set_rules, no secret, a draft, widening in red (C205) ----
await rowAction(`${ghRow(ghId)}`, "Edit rules");
await page.waitForSelector("#rules-dialog[open]");
const ghDenyText = gh1Replaced.deny.map((r) => `${r.methods.join(" ")} ${r.host}${r.path}`).join("\n");
checks.rulesDialog = { title: (await text("#rules-dialog-title"))[0], lede: (await text("#rules-lede"))[0], deny: await page.inputValue("#rules-deny"),
  focused: await page.evaluate(() => document.activeElement && document.activeElement.id) };
expect("Edit rules: the dialog opens on the stored rules and says the secret, gate and machines stay", checks.rulesDialog.title === `Rules of credential ${ghId}`
  && checks.rulesDialog.lede === "Its secret, gate github, placeholder and machines stay as they are." && checks.rulesDialog.deny === ghDenyText && checks.rulesDialog.focused === "rules-allow", checks.rulesDialog);
await page.click("#rules-form button[type=submit]");
await page.waitForSelector("#rules-dialog .dialog-error:not([hidden])");
checks.rulesSame = { tap: await page.locator("#tap[open]").count(), error: (await text("#rules-dialog .dialog-error p"))[0] };
expect("Edit rules: the same rules are refused before any tap", checks.rulesSame.tap === 0 && /already has exactly these rules/.test(checks.rulesSame.error), checks.rulesSame);
// Drop the deny rule on GitHub App routes, add one on deleting a repository.
const editedDeny = ghDenyText.split("\n").filter((l) => l !== "* api.github.com/app/**").concat("DELETE api.github.com/repos/*/*").join("\n");
await page.fill("#rules-deny", editedDeny);
await back("#rules-dialog");
await page.waitForSelector(`#credential-drafts button:has-text("Resume the rules of ${ghId}")`);
await page.click(`#credential-drafts button:has-text("Resume the rules of ${ghId}")`);
await page.waitForSelector("#rules-dialog[open]");
checks.rulesDraft = { deny: await page.inputValue("#rules-deny"), note: (await text("#rules-draft-note p"))[0] };
expect("Edit rules: closing keeps a draft that the credentials view resumes", checks.rulesDraft.deny === editedDeny && /^Restored your unsent draft/.test(checks.rulesDraft.note), checks.rulesDraft);
await capture("credential-rules");
await page.click("#rules-form button[type=submit]");
await page.waitForSelector("#tap[open] .tap-danger");
// A tap closed other than by Approve or back ends its flow: the page is not left busy.
await page.evaluate(() => document.getElementById("tap").close());
checks.tapClosed = await settle(() => page.evaluate(() => document.body.classList.contains("busy")), (busy) => busy === false);
expect("tap: a close by any other means ends its flow, so the page is not left busy", checks.tapClosed.ok, checks.tapClosed.last);
await page.click("#rules-form button[type=submit]");
await page.waitForSelector("#tap[open] .tap-danger");
checks.rulesTap = { title: (await text("#tap-title"))[0], danger: await text("#tap .tap-danger dt"), removed: await text("#tap .tap-danger dd li"), approve: await enabled("#tap-approve"),
  button: (await text("#tap-approve"))[0], rows: await page.evaluate(() => [...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent.replace(/\s+/g, " ").trim()])) };
expect("Edit rules: a removed deny rule is named in red and waits for the second confirmation; the added one is a plain row", checks.rulesTap.title === "Change a credential's rules"
  && JSON.stringify(checks.rulesTap.danger) === JSON.stringify(["Deny rules removed"]) && JSON.stringify(checks.rulesTap.removed) === JSON.stringify(["* api.github.com/app/**"])
  && !checks.rulesTap.approve && checks.rulesTap.button === "Change the rules with passkey"
  && checks.rulesTap.rows.some(([k, val]) => k === "Deny rules added" && val === "DELETE api.github.com/repos/*/*")
  && checks.rulesTap.rows.some(([k, val]) => k === "Action" && val === "credential.set_rules")
  && checks.rulesTap.rows.some(([k, val]) => k === "Denies" && /1 added, 1 preset rule removed/.test(val)), checks.rulesTap);
await capture("credential-rules-tap");
await page.check("#tap label.confirm input");
await page.click("#tap-approve");
await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
const gh1Ruled = await storedCredential(ghId);
const rulesAudit = await settle(() => text("#audit-list li"), (t) => t.some((x) => /Credential rules changed/.test(x) && x.includes(ghId)));
expect("Edit rules: stored with the new deny rules, and the rest of the credential stays", gh1Ruled
  && gh1Ruled.deny.map((r) => `${r.methods.join(" ")} ${r.host}${r.path}`).join("\n") === editedDeny
  && JSON.stringify({ ...gh1Ruled, deny: [], updated_at: "" }) === JSON.stringify({ ...gh1Replaced, deny: [], updated_at: "" }) && gh1Ruled.updated_at !== gh1Replaced.updated_at
  && /^Rules of credential .* changed\. Its secret and machines stay as they were\.$/.test((await text("#notice"))[0]) && rulesAudit.ok
  && !(await page.locator(`#credential-drafts button:has-text("Resume the rules of ${ghId}")`).count()), [gh1Ruled, await text("#notice"), rulesAudit.last]);

// ---- Edit placeholders: one tap over credential.set_env, no secret, C204's names refused before any tap (C209) ----
await rowAction(`${ghRow(ghId)}`, "Edit placeholders");
await page.waitForSelector("#env-dialog[open]");
checks.envDialog = { title: (await text("#env-dialog-title"))[0], names: await page.inputValue("#env-names"),
  focused: await page.evaluate(() => document.activeElement && document.activeElement.id) };
expect("Edit placeholders: the dialog opens on the stored names", checks.envDialog.title === `Placeholder names of ${ghId}`
  && checks.envDialog.names === gh1Ruled.env.join(" ") && checks.envDialog.focused === "env-names", checks.envDialog);
await page.fill("#env-names", "GH_TOKEN path");
checks.envRefused = { error: (await text("#env-field-error"))[0], invalid: await page.getAttribute("#env-names", "aria-invalid") };
await page.click("#env-form button[type=submit]");
await page.waitForSelector("#env-dialog .dialog-error:not([hidden])");
checks.envRefused.tap = await page.locator("#tap[open]").count();
expect("Edit placeholders: a name no placeholder may take is named next to the field and refused before any tap", checks.envRefused.tap === 0
  && checks.envRefused.invalid === "true" && /^No placeholder takes path/.test(checks.envRefused.error || ""), checks.envRefused);
await page.fill("#env-names", "GITHUB_TOKEN GH_TOKEN");
await page.click("#env-form button[type=submit]");
await page.waitForSelector("#tap[open]");
checks.envTap = { title: (await text("#tap-title"))[0], danger: await page.locator("#tap .tap-danger").count(), approve: await enabled("#tap-approve"),
  button: (await text("#tap-approve"))[0], rows: await page.evaluate(() => [...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent.replace(/\s+/g, " ").trim()])) };
expect("Edit placeholders: one tap, no second confirmation, the names before and the action's sorted names", checks.envTap.title === "Change a credential's placeholder names"
  && checks.envTap.danger === 0 && checks.envTap.approve && checks.envTap.button === "Change the names with passkey"
  && checks.envTap.rows.some(([k, val]) => k === "Names now" && val === gh1Ruled.env.join(", "))
  && checks.envTap.rows.some(([k, val]) => k === "Action" && val === "credential.set_env"), checks.envTap);
await capture("credential-env-tap");
await page.click("#tap-approve");
await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
const gh1Named = await storedCredential(ghId);
const envAudit = await settle(() => text("#audit-list li"), (t) => t.some((x) => /Credential placeholder names changed/.test(x) && x.includes(ghId)));
expect("Edit placeholders: stored with the new names, and the rest of the credential stays, updated_at too", gh1Named
  && JSON.stringify(gh1Named.env) === JSON.stringify(["GH_TOKEN", "GITHUB_TOKEN"])
  && JSON.stringify({ ...gh1Named, env: [] }) === JSON.stringify({ ...gh1Ruled, env: [] })
  && /^Placeholder names of .* changed\./.test((await text("#notice"))[0]) && envAudit.ok, [gh1Named, await text("#notice"), envAudit.last]);

// ---- a key sent with scro add-key, stored with one tap (docs/design/key-onboarding.md §6.5) ----
// sendOffer seals key to the seal key and sends it through the agent host as
// scro add-key does, for laptop-claude.
async function sendOffer(preset, key, more = {}) {
  const id = crypto.getRandomValues(new Uint8Array(16));
  const sealKey = vault.fromB64u((await vaultRead("/v1/status")).seal_key);
  const { enc, ciphertext } = await vault.hpkeSeal({ recipient: sealKey, info: vault.credentialOfferInfo(id, preset), plaintext: new TextEncoder().encode(key) });
  const sent = await agentJSON("/v1/credential-offers", { offer_id: vault.b64u(id), preset, label: "browser check", folder: "", for: ["laptop-claude"], regions: [], allow: [], drop_deny: [],
    enc: vault.b64u(enc), ciphertext: vault.b64u(ciphertext), ...more });
  return { id: vault.b64u(id), sent };
}
const keyAt = (state) => page.waitForFunction((s) => document.getElementById("key-view").dataset.state === s, state, { timeout: 15000 });
const tsOffer = await sendOffer("typesafe", "ts_browser_check_offer_key_0000");
expect("add-key: the agent host takes the offer and answers its code", tsOffer.sent.status === 201 && /^\d{4} \d{4}$/.test(tsOffer.sent.body.code), tsOffer.sent);
await openLink("#credentials");
await page.waitForSelector("#keys-waiting:not([hidden]) li", { timeout: 15000 });
checks.keysWaiting = await text("#keys-waiting-list li");
expect("Waiting: the offer shows above the credentials with its sender and code", checks.keysWaiting.length === 1 && /^TypeSafe key from (.+ \()?laptop-claude/.test(checks.keysWaiting[0])
  && checks.keysWaiting[0].includes(tsOffer.sent.body.code), checks.keysWaiting);
await openLink(`#offer=${tsOffer.id}`);
await keyAt("ready");
await page.waitForFunction(() => !document.getElementById("key-store").disabled, null, { timeout: 15000 });
checks.keyReady = await page.evaluate(() => ({
  title: document.getElementById("key-dialog-title").textContent,
  code: document.getElementById("key-code").textContent,
  agents: [...document.querySelectorAll("#key-agents label.check")].map((l) => [l.textContent.replace(/\s+/g, " ").trim(), l.querySelector("input").checked]),
  button: document.getElementById("key-store").textContent,
  line: document.getElementById("key-line").textContent,
  hash: location.hash,
}));
expect("store a key: #offer= opens the store screen with the terminal's code, laptop-claude proposed and ticked, and the button named for it",
  checks.keyReady.title === "Store a TypeSafe key" && checks.keyReady.code === tsOffer.sent.body.code && checks.keyReady.hash === "#credentials"
  && checks.keyReady.agents.filter(([, on]) => on).length === 1 && checks.keyReady.agents.some(([t, on]) => /laptop-claude.*proposed$/.test(t) && on)
  && checks.keyReady.button === "Store for laptop-claude with passkey" && checks.keyReady.line === "Stores it for api.typesafe.ai only and lets laptop-claude use it.", checks.keyReady);
checks.keyPhone = await atPhone("#key-store");
expect("store a key: the store button is on the first screen of a 390 × 844 phone", checks.keyPhone.bottom !== null && checks.keyPhone.bottom <= 844, checks.keyPhone);
await capture("key-offer");
await page.click("#key-store");
await keyAt("done");
checks.keyDone = await text("#key-done p");
const keyResult = await agentJSON("/v1/credential-offers/result", { offer_id: tsOffer.id });
const tsId = keyResult.body.credential_id;
const tsStored = await storedCredential(tsId);
const laptopToken = (await vaultRead("/v1/tokens")).tokens.find((t) => t.agent_id === "laptop-claude");
expect("store a key: one tap stores it on TypeSafe's host and adds it to laptop-claude's token, and scro add-key reads stored", keyResult.status === 200 && keyResult.body.state === "stored"
  && assigned("typesafe").test(tsId) && JSON.stringify(keyResult.body.agents) === '["laptop-claude"]' && JSON.stringify(keyResult.body.env) === '["TYPESAFE_API_KEY"]'
  && tsStored && tsStored.allow.every((r) => r.host === "api.typesafe.ai") && laptopToken.credentials.includes(tsId)
  && checks.keyDone[0] === `Stored as ${tsId}.` && checks.keyDone[1] === "laptop-claude gets TYPESAFE_API_KEY at its next scro run, or with scro setup env there.",
  [keyResult, tsStored, laptopToken, checks.keyDone]);
const keyAudit = await settle(() => text("#audit-list li"), (t) => t.some((x) => /Credential stored/.test(x) && x.includes(tsId)));
expect("store a key: one audit record", keyAudit.ok, keyAudit.last);
await capture("key-stored");
await page.click('#key-done button:has-text("Done")');
const servedLines = await agent("GET", "https://scro.agent/v1/setup-lines", "");
expect("setup lines: the agent host serves the token's lines with the new placeholder name", servedLines.includes(`export TYPESAFE_API_KEY=scro-${tsId}`) && /\n200$/.test(servedLines), servedLines);
// In-place rotation (scro key replace): check the
// stored credential, send a replace offer, and rotate it in place with one tap.
const repCheck = await agentJSON("/v1/credential-offers/check", { replace: tsId });
expect("key replace check: returns stored credential preset, label and secret_kind",
  repCheck.status === 200 && repCheck.body.id === tsId && repCheck.body.preset === "typesafe" && repCheck.body.secret_kind === "secret", repCheck);
const repOfferId = crypto.getRandomValues(new Uint8Array(16));
const repSealKey = vault.fromB64u((await vaultRead("/v1/status")).seal_key);
const repSealed = await vault.hpkeSeal({ recipient: repSealKey, info: vault.credentialOfferInfo(repOfferId, "typesafe"), plaintext: new TextEncoder().encode("ts_browser_rotated_key_1111") });
const repOffer = { id: vault.b64u(repOfferId), sent: await agentJSON("/v1/credential-offers", {
  offer_id: vault.b64u(repOfferId), preset: "typesafe", replaces: tsId, enc: vault.b64u(repSealed.enc), ciphertext: vault.b64u(repSealed.ciphertext) }) };
expect("key replace: the agent host takes the replace offer and answers its code", repOffer.sent.status === 201 && /^\d{4} \d{4}$/.test(repOffer.sent.body.code), repOffer.sent);
await openLink(`#offer=${repOffer.id}`);
await keyAt("ready");
await page.waitForFunction(() => !document.getElementById("key-store").disabled, null, { timeout: 15000 });
checks.keyReplace = await page.evaluate(() => ({
  title: document.getElementById("key-dialog-title").textContent,
  button: document.getElementById("key-store").textContent,
  line: document.getElementById("key-line").textContent,
  main: document.getElementById("key-main").textContent,
}));
expect("key replace: shows Replace title, stored row, keeps note and Replace button",
  checks.keyReplace.title === `Replace ${tsId}` && checks.keyReplace.button === `Replace ${tsId} with passkey`
  && checks.keyReplace.main.includes("Stored now") && checks.keyReplace.main.includes("laptop-claude"), checks.keyReplace);
await page.click("#key-store");
await keyAt("done");
checks.keyReplaceDone = await text("#key-done p");
const repResult = await agentJSON("/v1/credential-offers/result", { offer_id: repOffer.id });
expect("key replace: one tap rotates in place, keeps id and tokens, and reports stored",
  repResult.status === 200 && repResult.body.state === "stored" && repResult.body.credential_id === tsId
  && checks.keyReplaceDone[0] === `Replaced ${tsId}.` && checks.keyReplaceDone[1].includes("laptop-claude"), [repResult, checks.keyReplaceDone]);
const repAudit = await settle(() => text("#audit-list li"), (t) => t.some((x) => /Credential replaced/.test(x) && x.includes(tsId)));
expect("key replace: one audit record", repAudit.ok, repAudit.last);
await page.click('#key-done button:has-text("Done")');
// An offer that drops a deny rule of its preset: the widening in red, the
// button held until the second confirmation; Dismiss leaves it waiting.
const tunnelDeny = (await vaultRead("/v1/presets")).presets.find((p) => p.name === "cloudflare").deny.find((r) => r.path.includes("cfd_tunnel"));
const cfOffer = await sendOffer("cloudflare", "cf_browser_check_offer_key_0000", { drop_deny: [tunnelDeny] });
// A browser with no read cookie taps once to read the tokens the agents come from.
await context.clearCookies();
await openLink(`#offer=${cfOffer.id}`);
await keyAt("readFirst");
expect("store a key with no read cookie: the read tap first", (await text("#key-main button"))[0] === "Show the machines", await text("#key-main"));
await page.click("#key-read");
await page.waitForSelector("#tap[open]");
await page.click("#tap-approve");
await keyAt("ready");
await page.waitForTimeout(500);
checks.keyWiden = await page.evaluate(() => ({ danger: [...document.querySelectorAll("#key-main .tap-danger ul li")].map((li) => li.textContent), held: document.getElementById("key-store").disabled }));
await page.check("#key-widen");
await page.waitForFunction(() => !document.getElementById("key-store").disabled, null, { timeout: 15000 });
expect("store a key: an offer that drops a preset deny rule shows it in red, and the button waits for the second confirmation", cfOffer.sent.status === 201 && checks.keyWiden.held
  && checks.keyWiden.danger.length === 1 && checks.keyWiden.danger[0].includes("cfd_tunnel"), [cfOffer.sent, checks.keyWiden]);
await capture("key-offer-widens");
// Clearing the proposed agent stores the key alone, and the button says so.
await page.uncheck("#key-agents input[name=token]:checked");
await page.waitForFunction(() => document.getElementById("key-store").textContent === "Store with passkey" && !document.getElementById("key-store").disabled, null, { timeout: 15000 });
expect("store a key: the button follows the agents ticked", (await text("#key-line"))[0] === "Stores it for api.cloudflare.com only and no machine uses it yet.", await text("#key-line"));
await back("#key-view");
// Back closes the view; the offer stays under Waiting, as the notice says.
const backNotice = await settle(() => text("#notice"), (t) => /^The Cloudflare key from .* waits until .*Review it under Waiting\.$/.test(t[0] || ""));
const backWaiting = await text("#keys-waiting-list li .item-title");
expect("store a key: back leaves the offer under Waiting and says until when", backNotice.ok && (await visible("#keys-waiting"))
  && backWaiting.some((t) => /^Cloudflare key from /.test(t)), [backNotice.last, backWaiting]);
// A Custom offer (C297): a key for a service with no preset. Every host,
// rule, injection and placeholder name shows in red, the button waits for the
// second confirmation, and one tap stores the key with the offer's own rules.
const custom = { hosts: ["team.example.test"], allow: [{ host: "team.example.test", methods: ["GET"], path: "/api/**" }],
  inject: [{ host: "team.example.test", scheme: "bearer" }], env: ["TEAM_API_KEY"] };
const cuOffer = await sendOffer("custom", "team_browser_check_offer_key_0000", custom);
await openLink(`#offer=${cuOffer.id}`);
await keyAt("ready");
await page.waitForTimeout(500);
checks.keyCustom = await page.evaluate(() => ({
  title: document.getElementById("key-dialog-title").textContent,
  heading: document.getElementById("key-danger-title").textContent,
  rows: [...document.querySelectorAll("#key-main .tap-danger dt")].map((dt) => [dt.textContent, [...dt.nextElementSibling.querySelectorAll("li")].map((li) => li.textContent)]),
  held: document.getElementById("key-store").disabled,
}));
expect("store a Custom key: the title names its host, and every host, rule, injection and placeholder name shows in red before the second confirmation",
  cuOffer.sent.status === 201 && checks.keyCustom.title === "Store a team.example.test key" && checks.keyCustom.heading === "Everything this key reaches" && checks.keyCustom.held
  && JSON.stringify(checks.keyCustom.rows) === JSON.stringify([["Hosts", ["team.example.test"]], ["Allow rules", ["GET team.example.test/api/**"]],
    ["How the key is sent", ["team.example.test: bearer"]], ["Placeholder names", ["TEAM_API_KEY"]]]), [cuOffer.sent, checks.keyCustom]);
await capture("key-offer-custom");
await page.check("#key-widen");
await page.waitForFunction(() => !document.getElementById("key-store").disabled, null, { timeout: 15000 });
await page.click("#key-store");
await keyAt("done");
const cuResult = await agentJSON("/v1/credential-offers/result", { offer_id: cuOffer.id });
const cuStored = await storedCredential(cuResult.body.credential_id);
expect("store a Custom key: one tap stores it with the offer's own host, rule, injection and placeholder name, for laptop-claude",
  cuResult.status === 200 && cuResult.body.state === "stored" && assigned("custom").test(cuResult.body.credential_id)
  && JSON.stringify(cuResult.body.agents) === '["laptop-claude"]' && JSON.stringify(cuResult.body.env) === '["TEAM_API_KEY"]'
  && cuStored && JSON.stringify(cuStored.allow) === JSON.stringify(custom.allow) && JSON.stringify(cuStored.inject) === JSON.stringify(custom.inject),
  [cuResult, cuStored]);
await page.click('#key-done button:has-text("Done")');
// A Custom offer whose key has fields (C-multifield-custom-credentials): the
// fields, each placement and what goes in a URL show in red before the tap.
const twoKeys = { hosts: ["search.example.test"], allow: [{ host: "search.example.test", methods: ["GET"], path: "/api/**" }],
  inject: [{ host: "search.example.test", scheme: "fields", place: [{ in: "header", name: "X-Client-Id", value: "{client_id}" }, { in: "query", name: "apikey", value: "{app_key}" }] }],
  fields: [{ name: "client_id", kind: "identifier", value: "abc.access", env: "SEARCH_CLIENT_ID" }, { name: "app_key", kind: "secret", env: "SEARCH_APP_KEY" }],
  env: ["SEARCH_APP_KEY", "SEARCH_CLIENT_ID"] };
const fieldsOffer = await sendOffer("custom", JSON.stringify({ app_key: "fields_browser_check_0000" }), twoKeys);
await openLink(`#offer=${fieldsOffer.id}`);
await keyAt("ready");
checks.keyFields = await page.evaluate(() => ({
  rows: [...document.querySelectorAll("#key-main .tap-danger dt")].map((dt) => [dt.textContent, [...dt.nextElementSibling.querySelectorAll("li")].map((li) => li.textContent)]),
  held: document.getElementById("key-store").disabled,
}));
expect("store a key with fields: its fields, its placements and the one in the URL show in red, and the button waits for the second confirmation",
  fieldsOffer.sent.status === 201 && checks.keyFields.held && JSON.stringify(checks.keyFields.rows) === JSON.stringify([["Hosts", ["search.example.test"]],
    ["Allow rules", ["GET search.example.test/api/**"]], ["Sent in the URL", ["search.example.test ?apikey="]],
    ["Fields", ["client_id identifier abc.access env=SEARCH_CLIENT_ID", "app_key secret env=SEARCH_APP_KEY"]],
    ["How the key is sent", ["search.example.test: header X-Client-Id <- client_id; query apikey <- app_key"]],
    ["Placeholder names", ["SEARCH_APP_KEY", "SEARCH_CLIENT_ID"]]]), [fieldsOffer.sent, checks.keyFields]);
await capture("key-offer-fields");
await page.check("#key-widen");
await page.waitForFunction(() => !document.getElementById("key-store").disabled, null, { timeout: 15000 });
await page.click("#key-store");
await keyAt("done");
const fieldsResult = await agentJSON("/v1/credential-offers/result", { offer_id: fieldsOffer.id });
const fieldsStored = await storedCredential(fieldsResult.body.credential_id);
expect("store a key with fields: one tap stores the fields and placements, and no secret value", fieldsStored && JSON.stringify(fieldsStored.fields) === JSON.stringify(twoKeys.fields)
  && JSON.stringify(fieldsStored.inject) === JSON.stringify(twoKeys.inject) && !JSON.stringify(fieldsStored).includes("fields_browser_check"), [fieldsResult, fieldsStored]);
await page.click('#key-done button:has-text("Done")');
// The Custom form takes the same: a box per secret field in place of the
// secret and the placeholder names, and no draft of a line that holds a secret.
await page.goto("about:blank");
await page.goto("https://broker.test/#credentials");
await page.waitForSelector("#credential-list li");
if (await visible("#credential-drafts")) await page.click("#credential-drafts button:has-text('Discard')");
await page.click("#credential-add");
await page.click("#credential-choices [data-choice=custom]");
await page.waitForSelector("#credential-form:not([hidden])");
await page.fill("#cred-label", "two keys");
await page.fill("#cred-env", "1invalid");
await page.fill("#cred-allow", "GET forms.example.test/v1/**");
await page.fill("#cred-fields", "app_key secret typed_in_the_wrong_box");
checks.fieldsWrongBox = await page.evaluate(() => JSON.stringify({ ...localStorage, ...sessionStorage }).includes("typed_in_the_wrong_box"));
await page.fill("#cred-fields", "app_id identifier 1234 env=FORM_APP_ID\napp_key secret env=FORM_APP_KEY\npin secret");
await page.fill("#cred-inject", "forms.example.test basic app_id:pin\nforms.example.test query key <- app_key");
checks.fieldsForm = { labels: await text("#cred-field-secrets label"), secret: await visible("#cred-secret"), env: await visible("#cred-env") };
expect("credential form: fields show one box per secret field in place of the secret and the placeholder names, and a secret on a field's line is in no draft",
  JSON.stringify(checks.fieldsForm.labels) === '["app_key","pin"]' && !checks.fieldsForm.secret && !checks.fieldsForm.env && !checks.fieldsWrongBox, [checks.fieldsForm, checks.fieldsWrongBox]);
await page.fill("#cred-field-app_key", "form_app_key_browser_check");
await page.fill("#cred-field-pin", "form_pin_browser_check");
await page.locator("#cred-inject").scrollIntoViewIfNeeded();
await capture("credential-fields");
const formId = await page.inputValue("#cred-id");
await page.click("#credential-form button[type=submit]");
await page.waitForSelector("#tap[open]");
checks.fieldsTap = { held: await page.isDisabled("#tap-approve"), danger: await text("#tap .tap-danger dt") };
await capture("credential-fields-tap");
await page.check("#tap .tap-danger input[type=checkbox]");
await page.click("#tap-approve");
const formStored = await settle(() => storedCredential(formId), (c) => Boolean(c));
expect("credential form: a field sent in the URL waits for the second confirmation, then one tap stores it",
  checks.fieldsTap.held && JSON.stringify(checks.fieldsTap.danger) === '["Sent in the URL"]' && formStored.ok
  && JSON.stringify(formStored.last.env) === '["FORM_APP_ID","FORM_APP_KEY"]' && formStored.last.inject.length === 1 && formStored.last.inject[0].place.length === 2, [checks.fieldsTap, formStored, await text("#error")]);
// A batch (scro key add-batch, C-batch-key-add): one screen shows every
// credential in full, one tap stores them all, and a key two of them share is
// stored for each as a credential of its own.
async function sendBatch(keys, credentials) {
  const id = crypto.getRandomValues(new Uint8Array(16));
  const sealKey = vault.fromB64u((await vaultRead("/v1/status")).seal_key);
  const values = [];
  for (const [i, key] of keys.entries()) {
    const { enc, ciphertext } = await vault.hpkeSeal({ recipient: sealKey, info: vault.credentialOfferInfo(id, `batch.${i}`), plaintext: new TextEncoder().encode(key) });
    values.push({ enc: vault.b64u(enc), ciphertext: vault.b64u(ciphertext) });
  }
  const sent = await agentJSON("/v1/credential-offers/batch", { offer_id: vault.b64u(id), values,
    credentials: credentials.map((c) => ({ folder: "", for: [], regions: [], allow: [], drop_deny: [], ...c })) });
  return { id: vault.b64u(id), sent };
}
const credentialIds = async () => (await vaultRead("/v1/credentials")).credentials.map((c) => c.id).sort();
const batchSpec = [
  { value: 0, preset: "openrouter", label: "batch read", for: ["laptop-claude"], env: ["BATCH_READ_KEY"] },
  { value: 0, preset: "openrouter", label: "batch write", env: ["BATCH_WRITE_KEY"] },
  { value: 1, preset: "custom", label: "batch team", hosts: ["batch.example.test"], allow: [{ host: "batch.example.test", methods: ["GET"], path: "/api/**" }],
    inject: [{ host: "batch.example.test", scheme: "bearer" }], env: ["BATCH_TEAM_KEY"], for: ["laptop-claude"] },
];
const batch = await sendBatch(["sk-or-v1-browser-check-batch-shared", "team_browser_check_batch_key_0000"], batchSpec);
await openLink("#credentials");
await page.waitForSelector("#keys-waiting:not([hidden]) li", { timeout: 15000 });
checks.batchWaiting = (await text("#keys-waiting-list li")).filter((row) => row.includes(batch.sent.body.code));
expect("Waiting: a batch shows as one row with its count, sender and code", batch.sent.status === 201 && checks.batchWaiting.length === 1
  && /^3 credentials from (.+ \()?laptop-claude/.test(checks.batchWaiting[0]), [batch.sent, checks.batchWaiting]);
await openLink(`#offer=${batch.id}`);
await keyAt("ready");
await page.waitForFunction(() => [...document.querySelectorAll("#batch-entries [id$=-check]")].every((e) => e.textContent !== "Checking…"), null, { timeout: 15000 });
const batchHeld = await page.$eval("#key-store", (el) => el.disabled);
checks.batchReady = await page.evaluate(() => ({
  title: document.getElementById("key-dialog-title").textContent,
  code: document.getElementById("key-code").textContent,
  confirm: document.querySelector("#key-widen").closest("label").textContent,
  buttons: [...document.querySelectorAll("#key-actions button")].map((b) => b.textContent),
  entries: [...document.querySelectorAll("#batch-entries > section")].map((s) => ({
    title: s.querySelector("h2").textContent,
    rows: Object.fromEntries([...s.querySelectorAll("dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent.replace(/\s+/g, " ").trim()])),
  })),
}));
const [bRead, bWrite, bTeam] = checks.batchReady.entries;
expect("store a batch: one screen shows each credential's key, machines, hosts, rules and placeholder names, and Store waits for the red confirmation",
  batchHeld && checks.batchReady.title === "Store 3 credentials" && checks.batchReady.code === batch.sent.body.code && checks.batchReady.entries.length === 3
  && checks.batchReady.confirm === "I reviewed what is red in batch team and want it"
  && JSON.stringify(checks.batchReady.buttons) === JSON.stringify(["Store all 3 with passkey", "Reject all 3"])
  && bRead.title.startsWith("batch read") && /^Key 1, .*shared with batch write$/.test(bRead.rows.Key) && bRead.rows.Machines === "laptop-claude" && bRead.rows["Placeholder names"] === "BATCH_READ_KEY"
  && bRead.rows.Hosts === "openrouter.ai" && bWrite.rows.Machines === "None" && /shared with batch read$/.test(bWrite.rows.Key)
  && /^Key 2, /.test(bTeam.rows.Key) && !/shared/.test(bTeam.rows.Key) && bTeam.rows["Allow rules"] === "GET batch.example.test/api/**" && bTeam.rows["How the key is sent"] === "batch.example.test: bearer",
  [batchHeld, checks.batchReady]);
await capture("key-batch");
await page.check("#key-widen");
await page.waitForFunction(() => !document.getElementById("key-store").disabled, null, { timeout: 15000 });
let batchTaps = 0;
const countAssertion = () => { batchTaps++; };
cdp.on("WebAuthn.credentialAsserted", countAssertion);
await page.click("#key-store");
await keyAt("done");
cdp.off("WebAuthn.credentialAsserted", countAssertion);
const batchResult = await agentJSON("/v1/credential-offers/result", { offer_id: batch.id });
const batchIds = (batchResult.body.credentials || []).map((c) => c.credential_id);
const batchStored = await Promise.all(batchIds.map(storedCredential));
const batchToken = (await vaultRead("/v1/tokens")).tokens.find((t) => t.agent_id === "laptop-claude");
expect("store a batch: one tap stores three credentials, the shared key under two ids with their own names, on the machines each names",
  batchTaps === 1 && batchResult.body.state === "stored" && new Set(batchIds).size === 3
  && JSON.stringify(batchStored.map((c) => [c.label, c.env])) === JSON.stringify(batchSpec.map((c) => [c.label, c.env]))
  && batchToken.credentials.includes(batchIds[0]) && !batchToken.credentials.includes(batchIds[1]) && batchToken.credentials.includes(batchIds[2]),
  [batchTaps, batchResult, batchStored, batchToken]);
await capture("key-batch-stored");
await page.click('#key-done button:has-text("Done")');
// Reject drops the whole batch without a tap, also after a cancelled passkey prompt.
const beforeReject = await credentialIds();
const rejected = await sendBatch(["sk-or-v1-browser-check-batch-reject"], batchSpec.slice(0, 2).map((c, i) => ({ ...c, env: [`REJECT_KEY_${i}`] })));
await openLink(`#offer=${rejected.id}`);
await keyAt("ready");
await page.waitForFunction(() => !document.getElementById("key-store").disabled, null, { timeout: 15000 });
await cdp.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: false });
await page.click("#key-store");
await page.waitForSelector('#key-view[data-state="ready"][data-event="cancelled"]', { timeout: 15000 });
await cdp.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: true });
await page.click("#key-reject");
await page.waitForSelector("#key-reject-ask:not([hidden])");
await capture("key-batch-reject-ask");
await page.click("#key-reject-cancel");
expect("reject a batch: the first tap only asks, and Cancel keeps the batch waiting", await page.isVisible("#key-store")
  && (await agentJSON("/v1/credential-offers/result", { offer_id: rejected.id })).body.state === "waiting", await text("#key-view .key-foot"));
await page.click("#key-reject");
await page.click("#key-reject-confirm");
await keyAt("rejected");
const rejectResult = await agentJSON("/v1/credential-offers/result", { offer_id: rejected.id });
expect("reject a batch: nothing is stored, and scro key add-batch reads rejected", rejectResult.body.state === "rejected"
  && JSON.stringify(await credentialIds()) === JSON.stringify(beforeReject), [rejectResult, await text("#key-view")]);
await capture("key-batch-rejected");
// A key its service refuses holds the whole batch: Store stays off.
const refused = await sendBatch(["sk-or-v1-browser-check-batch-good", "sk-or-v1-browser-check-refused-key"], [
  { value: 0, preset: "openrouter", label: "good" }, { value: 1, preset: "openrouter", label: "bad" }]);
await openLink(`#offer=${refused.id}`);
await keyAt("ready");
await page.waitForSelector("#batch-recheck", { timeout: 15000 });
checks.batchRefused = { check: (await text("#key-check"))[0], disabled: await page.$eval("#key-store", (el) => el.disabled) };
expect("store a batch: one refused key names its credential and holds Store for all", checks.batchRefused.disabled && /for bad, so none can be stored/.test(checks.batchRefused.check), checks.batchRefused);
await capture("key-batch-refused");
await page.click("#key-reject");
await page.click("#key-reject-confirm");
await keyAt("rejected");
// A preset's key under its own placeholder names (scro add-key --env):
// the names show in red, with no second confirmation, and are stored.
const orNamed = await sendOffer("openrouter", "sk-or-v1-browser-check-named-0000", { for: [], env: ["OPENROUTER_EAP_KEY"] });
await openLink(`#offer=${orNamed.id}`);
await keyAt("ready");
await page.waitForFunction(() => !document.getElementById("key-store").disabled, null, { timeout: 15000 });
checks.keyNamed = await page.evaluate(() => ({ names: [...document.querySelectorAll("#key-env li")].map((li) => li.textContent), red: document.getElementById("key-env").classList.contains("danger") }));
await page.click("#key-store");
await keyAt("done");
const orNamedResult = await agentJSON("/v1/credential-offers/result", { offer_id: orNamed.id });
expect("store a preset's key under its own names: the names show in red and are stored in place of the preset's",
  orNamed.sent.status === 201 && JSON.stringify(checks.keyNamed.names) === '["OPENROUTER_EAP_KEY"]' && checks.keyNamed.red
  && JSON.stringify(orNamedResult.body.env) === '["OPENROUTER_EAP_KEY"]', [orNamed.sent, checks.keyNamed, orNamedResult]);
await page.click('#key-done button:has-text("Done")');
// A Cloudflare key's store screen reads the account's current Cloudflare policy
// state from the gate before the store tap (C365, C-cloudflare-store-choice-policy-state):
// when the account asks before changes, it states that state, shows the allow
// choice's account-wide all-machines scope and policy-editor link directly on
// the choice, and goes on to the gate app's sign page if "allow" is picked.
const cfAllow = await sendOffer("cloudflare", "cf_browser_check_allow_key_00000", { for: [] });
await openLink(`#offer=${cfAllow.id}`);
await keyAt("ready");
await page.waitForFunction(() => document.querySelector("#key-choice fieldset.choices")?.getAttribute("data-cloudflare-policy") === "asks", null, { timeout: 15000 });
checks.storeChoice = await page.evaluate(() => ({
  labels: [...document.querySelectorAll("#key-main fieldset.choices label")].map((l) => [l.textContent, l.querySelector("input").checked]),
  stateText: document.querySelector("#key-choice .choice-state")?.textContent || "",
  scopeText: document.querySelector("#key-choice .choice-scope")?.textContent || "",
  policyHref: document.querySelector("#key-choice .choice-scope a")?.getAttribute("href") || "",
}));
expect("store a Cloudflare key (policy asks): shows policy state, radio options, explicit account-wide scope, and policy editor link",
  JSON.stringify(checks.storeChoice.labels) === JSON.stringify([["Ask me before changes", true], ["Let agents do what this token allows", false]])
  && checks.storeChoice.stateText === "This account asks before changes."
  && checks.storeChoice.scopeText.includes("Acme (a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4)")
  && checks.storeChoice.scopeText.includes("every machine holding a key there")
  && checks.storeChoice.scopeText.includes("Locked actions")
  && checks.storeChoice.policyHref === "https://scro.example/policy?gate=cloudflare", checks.storeChoice);
await page.check('#key-main input[name=key-choice][value=allow]');
await page.waitForFunction(() => !document.getElementById("key-store").disabled, null, { timeout: 15000 });
await capture("key-store-choice");
await page.click("#key-store");
await keyAt("done");
const cfAllowResult = await agentJSON("/v1/credential-offers/result", { offer_id: cfAllow.id });
checks.storeChoiceNext = await page.evaluate(() => [...document.querySelectorAll("#key-done a.button")].map((a) => [a.textContent, a.getAttribute("href")]));
checks.storeChoiceText = await text("#key-done p");
expect("store a Cloudflare key (policy asks): Let agents do what this token allows goes on to the gate app's page for the stored key",
  cfAllowResult.body.state === "stored"
  && JSON.stringify(checks.storeChoiceNext) === JSON.stringify([["Next: sign policy to allow", `https://scro.example/onboarding/cloudflare/${cfAllowResult.body.credential_id}`]])
  && checks.storeChoiceText.some((p) => p.includes("Default asks stay in force until you sign the policy on scro")),
  [cfAllowResult, checks.storeChoiceNext, checks.storeChoiceText]);
await page.click('#key-done button:has-text("Done")');
// When the account's active Cloudflare policy already allows every action (policy v4),
// the store screen shows that state, omits the no-op radio choice, and after storing
// skips both "Default asks stay in force" and "Next: sign policy to allow".
await fetch("http://127.0.0.1:62787/fake/cloudflare-policy", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ allows: true, policy_version: 4 }),
});
const cfAlreadyAllows = await sendOffer("cloudflare", "cf_browser_check_already_allows_00", { for: [] });
await openLink(`#offer=${cfAlreadyAllows.id}`);
await keyAt("ready");
await page.waitForFunction(() => document.querySelector("#key-choice fieldset.choices")?.getAttribute("data-cloudflare-policy") === "allows", null, { timeout: 15000 });
await page.waitForFunction(() => !document.getElementById("key-store").disabled, null, { timeout: 15000 });
checks.storeChoiceAlreadyAllows = await page.evaluate(() => ({
  radios: document.querySelectorAll('#key-choice input[name="key-choice"]').length,
  stateText: document.querySelector("#key-choice .choice-state")?.textContent || "",
  scopeText: document.querySelector("#key-choice .choice-scope-full")?.textContent || "",
  policyHref: document.querySelector("#key-choice .choice-scope-full a")?.getAttribute("href") || "",
}));
expect("store a Cloudflare key (policy already allows): shows policy v4 state, scope, policy editor link, and no radio buttons",
  checks.storeChoiceAlreadyAllows.radios === 0
  && checks.storeChoiceAlreadyAllows.stateText === "This account already lets agents act without asking (policy v4)."
  && checks.storeChoiceAlreadyAllows.scopeText.includes("Acme (a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4)")
  && checks.storeChoiceAlreadyAllows.scopeText.includes("every machine holding a key there")
  && checks.storeChoiceAlreadyAllows.policyHref === "https://scro.example/policy?gate=cloudflare",
  checks.storeChoiceAlreadyAllows);
await capture("key-store-choice-allows");
await page.click("#key-store");
await keyAt("done");
const cfAlreadyAllowsResult = await agentJSON("/v1/credential-offers/result", { offer_id: cfAlreadyAllows.id });
checks.storeChoiceAlreadyAllowsDone = {
  buttons: await page.evaluate(() => [...document.querySelectorAll("#key-done a.button")].map((a) => [a.textContent, a.getAttribute("href")])),
  text: await text("#key-done p"),
};
expect("store a Cloudflare key (policy already allows): skips default-asks warning and Next sign button",
  cfAlreadyAllowsResult.body.state === "stored"
  && checks.storeChoiceAlreadyAllowsDone.buttons.length === 0
  && !checks.storeChoiceAlreadyAllowsDone.text.some((p) => p.includes("Default asks stay in force"))
  && checks.storeChoiceAlreadyAllowsDone.text.some((p) => p === "This account already lets agents act without asking (policy v4)."),
  [cfAlreadyAllowsResult, checks.storeChoiceAlreadyAllowsDone]);
await page.click('#key-done button:has-text("Done")');
await fetch("http://127.0.0.1:62787/fake/cloudflare-policy", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ allows: false, policy_version: null }),
});
// A second GitHub key proposed for a token that already holds one (github-octo):
// the challenge allows it, the store screen warns about routing and Replace,
// unticking hides the warning, and one tap stores it.
const ghSecondOffer = await sendOffer("github", "github_pat_browser_check_second_0000", { for: ["laptop-claude"] });
await openLink(`#offer=${ghSecondOffer.id}`);
await keyAt("ready");
await page.waitForFunction(() => !document.getElementById("key-store").disabled, null, { timeout: 15000 });
await page.waitForFunction(() => (document.getElementById("key-check")?.textContent || "").includes("octocat"), null, { timeout: 15000 });
checks.secondGithubWarn = { shown: await visible("#key-github-warning"), text: (await text("#key-github-warning"))[0] || "", check: (await text("#key-check"))[0] || "" };
await page.uncheck("#key-agents input[name=token]:checked");
checks.secondGithubWarnCleared = !(await visible("#key-github-warning"));
await page.check(`#key-agents input[value="${laptopToken.id}"]`);
await page.waitForFunction(() => !document.getElementById("key-store").disabled, null, { timeout: 15000 });
await page.click("#key-store");
await keyAt("done");
const ghSecondResult = await agentJSON("/v1/credential-offers/result", { offer_id: ghSecondOffer.id });
expect("store a second GitHub key: the store screen verifies the key, warns about owner mapping and Replace, clears when unticked, and one tap stores it",
  ghSecondOffer.sent.status === 201 && checks.secondGithubWarn.check === "Valid for GitHub user octocat." && checks.secondGithubWarn.shown
  && checks.secondGithubWarn.text.startsWith("laptop-claude already has a GitHub credential.")
  && checks.secondGithubWarn.text.includes("owners mapped in the GitHub policy") && checks.secondGithubWarn.text.includes("Edit secret under its pencil")
  && checks.secondGithubWarnCleared && ghSecondResult.body.state === "stored" && assigned("github").test(ghSecondResult.body.credential_id),
  [ghSecondOffer.sent, checks.secondGithubWarn, checks.secondGithubWarnCleared, ghSecondResult]);
await page.click('#key-done button:has-text("Done")');
// Key check failure before the store tap: a Cloudflare
// Workers AI token missing the Workers AI permission warns with code 10000 and
// still allows storing.
const cfNoAI = await sendOffer("cloudflare", "cf_browser_check_no_ai_key_00000", { for: [], env: ["CLOUDFLARE_WORKERS_AI_API_TOKEN"] });
await openLink(`#offer=${cfNoAI.id}`);
await keyAt("ready");
await page.waitForFunction(() => (document.getElementById("key-check")?.textContent || "").includes("Key check failed."), null, { timeout: 15000 });
await page.waitForFunction(() => !document.getElementById("key-store").disabled, null, { timeout: 15000 });
checks.cfNoAICheck = (await text("#key-check"))[0] || "";
expect("store a key whose service check fails: warns naming Workers AI and code 10000, and still lets the person store it",
  cfNoAI.sent.status === 201 && checks.cfNoAICheck.includes("Workers AI") && checks.cfNoAICheck.includes("code 10000") && checks.cfNoAICheck.includes("You can still store it."),
  [cfNoAI.sent, checks.cfNoAICheck]);
await page.click("#key-store");
await keyAt("done");
await page.click('#key-done button:has-text("Done")');
// Restricted ElevenLabs key lacking models_read: replayed from the scrubbed
// offline fixture, reports a valid restricted key instead of a revoked error.
const elRestricted = await sendOffer("elevenlabs", "sk_fixture_elevenlabs_restricted_000000", { for: [] });
await openLink(`#offer=${elRestricted.id}`);
await keyAt("ready");
await page.waitForFunction(() => (document.getElementById("key-check")?.textContent || "").includes("models_read"), null, { timeout: 15000 });
checks.elRestrictedCheck = (await text("#key-check"))[0] || "";
expect("store a restricted ElevenLabs key lacking models_read: key check reports valid restricted key instead of failure",
  elRestricted.sent.status === 201 && checks.elRestrictedCheck === "Valid restricted ElevenLabs key (missing models_read)."
  && !checks.elRestrictedCheck.includes("Key check failed."),
  [elRestricted.sent, checks.elRestrictedCheck]);
await page.click("#key-store");
await keyAt("done");
await page.click('#key-done button:has-text("Done")');
// Unknown --for agent id on the store screen: a
// mistyped agent id shows a pick list of known agents (closest first), holds
// Store disabled until resolved, and picking a known agent ticks it and stores.
const typoOffer = await sendOffer("tavily", "tvly_browser_check_typo_agent_0000", { for: ["laptop-claud"] });
await openLink(`#offer=${typoOffer.id}`);
await keyAt("ready");
await page.waitForSelector("#key-missing-agents select");
const typoOptions = await page.$$eval("#key-missing-agents select option", (els) => els.map((e) => e.value));
const storeDisabledBefore = await page.$eval("#key-store", (el) => el.disabled);
await page.selectOption("#key-missing-agents select", "laptop-claude");
await page.waitForFunction(() => !document.getElementById("key-store").disabled, null, { timeout: 15000 });
const typoTicked = await page.$eval(`#key-agents input[value="${laptopToken.id}"]`, (el) => el.checked);
await page.click("#key-store");
await keyAt("done");
const typoResult = await agentJSON("/v1/credential-offers/result", { offer_id: typoOffer.id });
expect("store a key with an unknown --for machine name: shows pick list closest first, holds Store until resolved, and stores for the picked agent",
  typoOffer.sent.status === 201 && typoOptions[1] === "laptop-claude" && storeDisabledBefore && typoTicked
  && typoResult.body.state === "stored" && typoResult.body.agents.includes("laptop-claude"),
  [typoOffer.sent, typoOptions, storeDisabledBefore, typoTicked, typoResult]);
await page.click('#key-done button:has-text("Done")');
await openLink(`#offer=${vault.b64u(new Uint8Array(16))}`);
await keyAt("gone");
expect("store a key: an offer that no longer waits says so, with the way back", (await text("#key-main p"))[0].startsWith("This offer no longer waits")
  && (await text("#key-main button"))[0] === "Back to credentials", await text("#key-main"));
await page.click("#key-main button");
await page.waitForSelector("#key-view[hidden]", { state: "attached" });
// The page's own form: a pasted key and an agent ticked, one tap.
await page.click("#credential-add");
await page.fill("#credential-search", "openrouter");
await page.waitForSelector("#credential-choices [data-choice=openrouter]");
await page.click("#credential-choices [data-choice=openrouter]");
await page.waitForSelector("#credential-form:not([hidden]) #cred-agents:not([hidden])");
expect("Add credential: a key with no gate offers no store choice", !(await visible("#cred-choice")));
const orId = await page.inputValue("#cred-id");
await page.fill("#cred-secret", "sk-or-v1-browser-check-form-0000");
await page.click('#cred-secret-field .secret-toggle');
const credSecretShown = await page.evaluate(() => ({
  type: document.getElementById("cred-secret").type,
  pressed: document.querySelector("#cred-secret-field .secret-toggle").getAttribute("aria-pressed"),
}));
await page.click('#cred-secret-field .secret-toggle');
expect("Add credential: eye toggle unmasks and re-masks #cred-secret",
  credSecretShown.type === "text" && credSecretShown.pressed === "true" && (await page.getAttribute("#cred-secret", "type")) === "password", credSecretShown);
await page.check(`#cred-agents-list input[value="${laptopToken.id}"]`);
await page.click("#credential-form button[type=submit]");
await page.waitForSelector("#tap[open] .tap-body");
checks.formAdd = { approve: (await text("#tap-approve"))[0], rows: await page.evaluate(() => [...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent])) };
await page.click("#tap-approve");
await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
const orToken = (await vaultRead("/v1/tokens")).tokens.find((t) => t.id === laptopToken.id);
expect("Add credential: a ticked agent gets the new credential from the same one tap, named on its button and in what it signs, with Key check shown before the tap",
  checks.formAdd.approve === "Store for laptop-claude with passkey"
  && checks.formAdd.rows.some(([k, val]) => k === "Key check" && val === "Valid OpenRouter key.")
  && checks.formAdd.rows.some(([k, val]) => k === "Machines that use it" && val.includes(laptopToken.id))
  && orToken.credentials.includes(orId) && /^Stored as .*\. laptop-claude gets OPENROUTER_API_KEY at its next scro run, or with scro setup env there\.$/.test((await text("#notice"))[0] || ""),
  [checks.formAdd, orToken, await text("#notice")]);

// ---- an agent asks for a key with scro request-key (docs/design/key-onboarding.md §4.4, §6.5) ----
const askKey = (preset) => agentJSON("/v1/credential-requests", { preset });
const dsAsk = await askKey("deepseek");
expect("request-key: the agent host takes the request", dsAsk.status === 201 && /^[A-Za-z0-9_-]{22}$/.test(dsAsk.body.request_id), dsAsk);
const agentReads = [JSON.stringify(dsAsk), ...await Promise.all(["/v1/token", "/v1/setup-lines", "/v1/status"].map((path) => agent("GET", `https://scro.agent${path}`, "")))];
expect("egress IPs: no agent host read holds them", agentReads.every((r) => !r.includes("egress") && EGRESS_IPS.every((ip) => !r.includes(ip))), agentReads);
await openLink("#credentials");
await page.waitForSelector("#keys-waiting:not([hidden]) li", { timeout: 15000 });
checks.requestWaiting = await text("#keys-waiting-list li");
expect("Waiting: the request shows with Add", checks.requestWaiting.some((t) => /^laptop-claude asks for a DeepSeek key/.test(t) && t.endsWith("Add")), checks.requestWaiting);
await openLink(`#request=${dsAsk.body.request_id}`);
await keyAt("waitingForKey");
checks.requestScreen = { title: (await text("#key-dialog-title"))[0], main: await text("#key-main p"), command: (await text("#key-main pre"))[0], hash: await page.evaluate(() => location.hash) };
expect("request: #request= shows who asked, the command for the computer, a paste field and no store button", checks.requestScreen.title === "Add a DeepSeek key"
  && checks.requestScreen.main[0].startsWith("laptop-claude asked at ") && checks.requestScreen.command === "scro key add deepseek --label LABEL" && checks.requestScreen.hash === "#credentials"
  && (await visible("#key-paste")) && !(await page.locator("#key-store").count()), checks.requestScreen);
checks.egressRequest = await egressBox("#key-main");
expect("egress IPs: a preset's key request shows them", showsEgress(checks.egressRequest) && /If DeepSeek can limit a key by IP address/.test(checks.egressRequest.about), checks.egressRequest);
await capture("key-request");
// The key arrives from the computer: the screen fills in, laptop-claude proposed by the request.
const dsOffer = await sendOffer("deepseek", "sk-browser-check-deepseek-offer-0000", { for: [] });
await keyAt("ready");
await page.waitForFunction(() => !document.getElementById("key-store").disabled, null, { timeout: 15000 });
checks.requestOffer = { code: (await text("#key-code"))[0], button: (await text("#key-store"))[0] };
expect("request: an offer of the preset answers it, fills the store screen and proposes the asking agent", dsOffer.sent.body.answers?.request_id === dsAsk.body.request_id
  && checks.requestOffer.code === dsOffer.sent.body.code && checks.requestOffer.button === "Store for laptop-claude with passkey", [dsOffer.sent, checks.requestOffer]);
await page.click("#key-store");
await keyAt("done");
const dsAnswered = await agentJSON("/v1/credential-requests/result", { request_id: dsAsk.body.request_id });
expect("request-key: answered once the token uses the stored key, with its names", dsAnswered.status === 200 && dsAnswered.body.state === "answered"
  && assigned("deepseek").test(dsAnswered.body.credential_id) && JSON.stringify(dsAnswered.body.env) === '["DEEPSEEK_API_KEY"]', dsAnswered);
await page.click('#key-done button:has-text("Done")');
const dsAgain = await askKey("deepseek");
expect("request-key: a token that uses a key of the preset is told so", dsAgain.status === 409 && dsAgain.body.error === "has_credential" && dsAgain.body.message.includes(dsAnswered.body.credential_id), dsAgain);
// A second key of the preset under a name of its own: the request names
// it, the command and the store screen carry it, and storing answers it.
const dsNamed = await agentJSON("/v1/credential-requests", { preset: "deepseek", env: ["DEEPSEEK_EAP_API_KEY"] });
const dsTaken = await agentJSON("/v1/credential-requests", { preset: "deepseek", env: ["TYPESAFE_API_KEY"] });
await openLink(`#request=${dsNamed.body.request_id}`);
await keyAt("waitingForKey");
await page.fill("#key-request-label", "eap");
checks.namedCommand = (await text("#key-main pre"))[0];
await page.fill("#key-paste", "sk-browser-check-deepseek-eap-0000");
await page.click("#key-paste-use");
await keyAt("ready");
await page.waitForFunction(() => !document.getElementById("key-store").disabled, null, { timeout: 15000 });
checks.namedNames = await text("#key-env li");
await page.click("#key-store");
await keyAt("done");
const dsNamedAnswer = await agentJSON("/v1/credential-requests/result", { request_id: dsNamed.body.request_id });
expect("request-key --env: a second DeepSeek key under its own name, refused under a name another key holds; the command and store screen carry the name, and storing answers it",
  dsNamed.status === 201 && dsTaken.status === 409 && dsTaken.body.error === "name_taken"
  && checks.namedCommand === "scro key add deepseek --label eap --env DEEPSEEK_EAP_API_KEY" && JSON.stringify(checks.namedNames) === '["DEEPSEEK_EAP_API_KEY"]'
  && dsNamedAnswer.body.state === "answered" && dsNamedAnswer.body.credential_id !== dsAnswered.body.credential_id && JSON.stringify(dsNamedAnswer.body.env) === '["DEEPSEEK_EAP_API_KEY"]',
  [dsNamed, dsTaken, checks.namedCommand, checks.namedNames, dsNamedAnswer]);
await page.click('#key-done button:has-text("Done")');
// A names request: the agent asks for new names of a key it uses; the
// link opens Edit placeholders with them filled in and in red, and the tap answers it.
const dsRename = await agentJSON("/v1/credential-requests", { credential: dsAnswered.body.credential_id, env: ["DEEPSEEK_MAIN_API_KEY"] });
await openLink(`#request=${dsRename.body.request_id}`);
await page.waitForSelector("#env-dialog[open]");
checks.renameDialog = { names: await page.inputValue("#env-names"), asked: (await text("#env-asked"))[0],
  red: await page.evaluate(() => document.getElementById("env-asked").classList.contains("danger-text")) };
await page.click("#env-form button[type=submit]");
await page.waitForSelector("#tap[open]");
await page.click("#tap-approve");
await page.waitForSelector("#env-dialog:not([open])", { state: "attached", timeout: 15000 });
const dsRenamed = await agentJSON("/v1/credential-requests/result", { request_id: dsRename.body.request_id });
expect("request-names: the link opens Edit placeholders with the asked names in red, one tap gives them, and the request is answered",
  dsRename.status === 201 && dsRename.body.url.endsWith(`/#request=${dsRename.body.request_id}`)
  && checks.renameDialog.names === "DEEPSEEK_MAIN_API_KEY" && checks.renameDialog.asked === "DEEPSEEK_MAIN_API_KEY" && checks.renameDialog.red
  && dsRenamed.body.state === "answered" && JSON.stringify(dsRenamed.body.env) === '["DEEPSEEK_MAIN_API_KEY"]', [dsRename, checks.renameDialog, dsRenamed]);
// A key pasted on the phone answers it too.
const mistralAsk = await askKey("mistral");
await openLink(`#request=${mistralAsk.body.request_id}`);
await keyAt("waitingForKey");
await page.fill("#key-request-label", "eap team");
checks.requestLabelled = (await text("#key-main pre"))[0];
await page.fill("#key-request-label", "");
await page.fill("#key-paste", "mistral-browser-check-paste-0000");
await page.click('#key-main .secret-toggle');
const keyPasteShown = await page.evaluate(() => ({
  type: document.getElementById("key-paste").type,
  pressed: document.querySelector("#key-main .secret-toggle").getAttribute("aria-pressed"),
}));
expect("key request: eye toggle unmasks #key-paste so pasted key can be verified",
  keyPasteShown.type === "text" && keyPasteShown.pressed === "true", keyPasteShown);
await page.click('#key-main .secret-toggle');
expect("key request: eye toggle re-masks #key-paste", (await page.getAttribute("#key-paste", "type")) === "password");
await page.click("#key-paste-use");
await keyAt("ready");
await page.waitForTimeout(500);
checks.pastedHeld = await page.evaluate(() => document.getElementById("key-store").disabled);
await page.fill("#key-label", "mistral eap");
await page.waitForFunction(() => !document.getElementById("key-store").disabled, null, { timeout: 15000 });
checks.pasted = { source: (await text("#key-main > p"))[0], code: await page.locator("#key-code").count(), button: (await text("#key-store"))[0] };
expect("request: the label typed fills the command, and a pasted key goes to the store screen with no code, the asking agent ticked, held until it has a label",
  checks.requestLabelled === "scro key add mistral --label 'eap team'" && checks.pastedHeld
  && checks.pasted.source === "Pasted on this page, 32 characters." && checks.pasted.code === 0 && checks.pasted.button === "Store for laptop-claude with passkey", [checks.requestLabelled, checks.pastedHeld, checks.pasted]);
await page.click("#key-store");
await keyAt("done");
const mistralAnswered = await agentJSON("/v1/credential-requests/result", { request_id: mistralAsk.body.request_id });
expect("request: the pasted key answers the request", mistralAnswered.body.state === "answered" && !(await pageText()).includes("mistral-browser-check-paste-0000"), mistralAnswered);
await page.click('#key-done button:has-text("Done")');
// A stored key of the preset: Let it use this hands it to Edit credentials, D92's confirmation kept.
await page.click("#credential-add");
await page.fill("#credential-search", "groq");
await page.waitForSelector("#credential-choices [data-choice=groq]");
await page.click("#credential-choices [data-choice=groq]");
await page.waitForSelector("#credential-form:not([hidden])");
const groqId = await page.inputValue("#cred-id");
await page.fill("#cred-secret", "gsk_browser_check_groq_0000");
await page.click("#credential-form button[type=submit]");
await tapApprove();
await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
const groqAsk = await askKey("groq");
await openLink(`#request=${groqAsk.body.request_id}`);
await keyAt("waitingForKey");
await page.click("#key-use-stored");
await page.waitForSelector("#edit-token-dialog[open]");
checks.handedToEdit = await page.evaluate((id) => ({ title: document.getElementById("edit-token-dialog-title").textContent,
  ticked: document.querySelector(`#edit-token-credentials input[value="${id}"]`)?.checked }), groqId);
// A double tap zooms nowhere, in a scrolling view's tick rows least of all.
checks.doubleTap = await page.evaluate(() => ["html", "body", "#edit-token-dialog", "#edit-token-credentials label", "#edit-token-dialog p"]
  .map((sel) => [sel, document.querySelector(sel) ? getComputedStyle(document.querySelector(sel)).touchAction : null]));
expect("no double-tap zoom: every element takes touch-action manipulation", checks.doubleTap.every(([, t]) => t === "manipulation"), checks.doubleTap);
await page.click("#edit-token-form button[type=submit]");
await page.waitForSelector("#tap[open] label.confirm input");
await page.check("#tap label.confirm input");
await page.click("#tap-approve");
await page.waitForSelector("#setup-dialog[open]", { timeout: 15000 });
await page.keyboard.press("Escape");
const groqAnswered = await agentJSON("/v1/credential-requests/result", { request_id: groqAsk.body.request_id });
expect("request: Let it use this opens Edit credentials of the asking token with the stored key ticked, and its tap answers the request",
  checks.handedToEdit.title === "Edit credentials of laptop-claude" && checks.handedToEdit.ticked && groqAnswered.body.state === "answered" && groqAnswered.body.credential_id === groqId,
  [checks.handedToEdit, groqAnswered]);
// A request that names Cloudflare's permission groups links the token page the proxy process built from them.
const cfAsk = await agentJSON("/v1/credential-requests", { preset: "cloudflare", secret_page: { permissions: [{ key: "dns", type: "edit" }] } });
await openLink(`#request=${cfAsk.body.request_id}`);
await keyAt("waitingForKey");
checks.cfRequest = await page.evaluate(() => { const a = document.querySelector("#key-main > p a.dashboard-link"); return a && { href: a.getAttribute("href"), target: a.target, text: a.textContent }; });
expect("request: a Cloudflare request links the token page with the permissions it names", cfAsk.status === 201
  && checks.cfRequest?.href === "https://dash.cloudflare.com/?to=/:account/api-tokens&permissionGroupKeys=%5B%7B%22key%22%3A%22dns%22%2C%22type%22%3A%22edit%22%7D%5D&name=scro"
  && checks.cfRequest.target === "_blank" && checks.cfRequest.text.startsWith("Cloudflare's key page with laptop-claude's permissions"), [cfAsk, checks.cfRequest]);
await back("#key-view");
// Broad Cloudflare account token on a heavily populated account (>64 KiB
// unpaginated /workers/scripts payload, replayed from provider_responses.json).
const cfHeavyAsk = await agentJSON("/v1/credential-requests", {
  preset: "cloudflare",
  env: ["CF_HEAVY_FIXTURE_TOKEN"],
  secret_page: {
    permissions: [
      { key: "account_settings", type: "read" },
      { key: "workers_scripts", type: "edit" },
      { key: "workers_kv_storage", type: "edit" },
      { key: "workers_r2", type: "edit" },
      { key: "d1", type: "edit" },
    ],
  },
});
await openLink(`#request=${cfHeavyAsk.body.request_id}`);
await keyAt("waitingForKey");
await page.fill("#key-paste", "cf_fixture_heavy_account_000000");
await page.click("#key-paste-use");
await keyAt("ready");
await page.waitForFunction(() => (document.getElementById("key-check")?.textContent || "").includes("Example Heavy Account"), null, { timeout: 15000 });
checks.cfHeavyCheck = (await text("#key-check"))[0] || "";
expect("request: broad Cloudflare token passes key check on >64 KiB /workers/scripts fixture",
  cfHeavyAsk.status === 201
  && checks.cfHeavyCheck === "Active Cloudflare token on Example Heavy Account; checked Account Settings, Workers Scripts, Workers KV, Workers R2, D1.",
  [cfHeavyAsk, checks.cfHeavyCheck]);
await back("#key-view");
// A request for a Slack user token warns of its reach, and folds the steps that name the scopes.
const slackAsk = await askKey("slack-user");
await openLink(`#request=${slackAsk.body.request_id}`);
await keyAt("waitingForKey");
checks.slackRequest = await page.evaluate(() => {
  const steps = document.getElementById("key-steps");
  return { warning: document.getElementById("key-request-warning")?.textContent, open: steps?.open, steps: steps?.textContent };
});
expect("request: a Slack user token's page warns that it reads everything, says how to use a bot token, and folds the steps with the scopes",
  /^This token reads everything you can see in Slack, direct messages included/.test(checks.slackRequest.warning || "") && /tell the agent to run scro key request slack\./.test(checks.slackRequest.warning || "")
  && checks.slackRequest.open === false && /channels:read, groups:read, im:read, mpim:read and users:read/.test(checks.slackRequest.steps || ""), [slackAsk, checks.slackRequest]);
await capture("key-request-slack-user");
await back("#key-view");

// ---- the preset aws: regions, services, the key pair's two fields ----
const AWS_FORM = { id: "AKIAIOSFODNN7EXAMPLE", secret: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" };
await page.click('#nav a[href="#credentials"]');
await page.click("#credential-add");
await page.fill("#credential-search", "aws");
await page.waitForSelector("#credential-choices [data-choice=aws]");
checks.awsChoice = (await text("#credential-choices [data-choice=aws]"))[0];
await page.click("#credential-choices [data-choice=aws]");
await page.waitForSelector("#credential-form:not([hidden]) #template-fields:not([hidden])");
const awsPage = (await vaultRead("/v1/presets")).presets.find((p) => p.name === "aws");
checks.awsForm = await page.evaluate(() => ({
  focused: document.activeElement && document.activeElement.id,
  services: [...document.querySelectorAll("#cred-services-list input")].map((i) => [i.value, i.checked]),
  secret: document.getElementById("cred-secret-field").hidden && !document.getElementById("cred-secret").required,
  pair: !document.getElementById("key-pair-fields").hidden && document.getElementById("cred-key-id").type === "password" && document.getElementById("cred-secret-key").type === "password",
  gate: document.getElementById("cred-gate").textContent,
  summary: document.getElementById("rules-summary").textContent,
  link: (() => { const a = document.querySelector("#cred-key-pair-page a"); return a && { href: a.getAttribute("href"), target: a.target, rel: a.rel, text: document.getElementById("cred-key-pair-page").textContent.replace(/\s+/g, " ").trim() }; })(),
}));
expect("AWS preset: the chooser lists its services", /^AWS/.test(checks.awsChoice) && /Bedrock runtime, Bedrock, IAM, STS, Secrets Manager, SSM, EC2, Service Quotas and S3, in the regions you pick/.test(checks.awsChoice), checks.awsChoice);
expect("AWS preset: regions first, every service ticked, two secret fields in place of one, gate aws, no hosts yet", checks.awsForm.focused === "cred-regions"
  && JSON.stringify(checks.awsForm.services) === JSON.stringify(["bedrock-runtime", "bedrock", "iam", "sts", "secretsmanager", "ssm", "ec2", "servicequotas", "s3"].map((x) => [x, true]))
  && checks.awsForm.secret && checks.awsForm.pair && checks.awsForm.gate === "aws" && /No hosts yet: name a region above/.test(checks.awsForm.summary), checks.awsForm);
expect("AWS preset: links the IAM console in a new tab, with the steps", awsPage.secret_page === "https://console.aws.amazon.com/iam/" && checks.awsForm.link
  && checks.awsForm.link.href === awsPage.secret_page && checks.awsForm.link.target === "_blank" && checks.awsForm.link.rel === "noopener noreferrer"
  && /Security credentials tab choose Create access key, with Other as the use case/.test(checks.awsForm.link.text), [checks.awsForm.link, awsPage.secret_page]);
// A region and a bucket the patterns refuse are named next to their fields.
await page.fill("#cred-regions", "eu-west-1 us-gov-west-1");
await page.click("#buckets-details summary");
await page.fill("#cred-buckets", "photos-s3alias");
checks.awsRefusals = { regions: (await text("#cred-regions-error"))[0], buckets: (await text("#cred-buckets-error"))[0] };
expect("AWS preset: a region outside the aws partition and a reserved bucket suffix are refused next to their fields",
  /^us-gov-west-1: not a region of the aws partition/.test(checks.awsRefusals.regions) && /^photos-s3alias: ends with a suffix S3 reserves/.test(checks.awsRefusals.buckets), checks.awsRefusals);
await page.fill("#cred-regions", "eu-west-1 us-east-1");
await page.fill("#cred-buckets", "my-bucket");
await page.uncheck("#cred-services-list input[value=ssm]");
checks.awsRules = { allow: await page.inputValue("#cred-allow"), deny: await page.inputValue("#cred-deny"), errors: await text("#template-fields .field-error") };
const allowHosts = checks.awsRules.allow.split("\n").map((l) => l.split(" ").pop().split("/")[0]);
expect("AWS preset: the fields fill the rule editor, both regions, the bucket, the global hosts with us-east-1, no SSM", checks.awsRules.errors.every((t) => !t)
  && allowHosts.includes("bedrock-runtime.eu-west-1.amazonaws.com") && allowHosts.includes("s3.amazonaws.com") && allowHosts.includes("my-bucket.s3.eu-west-1.amazonaws.com")
  && allowHosts.includes("my-bucket.s3.amazonaws.com") && allowHosts.includes("iam.amazonaws.com") && !allowHosts.some((x) => x.startsWith("ssm."))
  && allowHosts.length === 2 * 8 + 1 + 2 && checks.awsRules.deny.split("\n").length === 2 && /invoke-with-bidirectional-stream/.test(checks.awsRules.deny), checks.awsRules);
await capture("credential-aws");
// A temporary key is refused next to its field as it is typed, and the store opens no tap.
await page.fill("#cred-key-id", "ASIAIOSFODNN7EXAMPLE");
checks.asia = (await text("#cred-key-id-error"))[0];
await page.fill("#cred-secret-key", AWS_FORM.secret);
await page.click("#credential-form button[type=submit]");
await page.waitForTimeout(500);
checks.asiaStore = { tap: await page.locator("#tap[open]").count(), invalid: await page.getAttribute("#cred-key-id", "aria-invalid"), error: await text("#credential-dialog .dialog-error:not([hidden])") };
expect("AWS preset: an ASIA key is refused next to its field before any tap", /^This is a temporary access key ID \(ASIA…\)/.test(checks.asia)
  && checks.asiaStore.tap === 0 && checks.asiaStore.invalid === "true" && checks.asiaStore.error.some((t) => /temporary access key ID/.test(t)), [checks.asia, checks.asiaStore]);
await capture("credential-aws-asia");
await page.fill("#cred-key-id", AWS_FORM.id);
expect("AWS preset: the refusal goes once the key is a long-term one", (await text("#cred-key-id-error"))[0] === "", await text("#cred-key-id-error"));
const awsId = await page.inputValue("#cred-id");
await page.click("#credential-form button[type=submit]");
await page.waitForSelector("#tap[open] .tap-body");
checks.awsTap = await page.evaluate(() => [...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent.replace(/\s+/g, " ").trim()]));
expect("AWS preset: the tap folds the rules against the AWS preset and signs gate aws", checks.awsTap.some(([k, val]) => k === "Allows" && /the AWS preset/.test(val) && /removed/.test(val))
  && checks.awsTap.some(([k, val]) => k === "Gate" && /aws/.test(val)), checks.awsTap);
await page.click("#tap-approve");
await page.waitForSelector("#notice:not([hidden]) button", { timeout: 15000 });
const awsStored = await storedCredential(awsId);
expect("AWS preset: stored under an assigned id with gate aws, group aws, sigv4 on every host, and its placeholder names", assigned("aws").test(awsId) && awsStored && awsStored.gate === "aws"
  && awsStored.group === "aws" && awsStored.inject.length === 19
  && awsStored.inject.every((i) => i.scheme === "sigv4" && !i.name) && JSON.stringify(awsStored.env) === JSON.stringify(["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"])
  && (await page.inputValue("#cred-key-id")) === "" && (await page.inputValue("#cred-secret-key")) === "", [awsStored, await text("#error")]);
expect("AWS preset: no key reaches the page's text or a draft", !(await pageText()).includes(AWS_FORM.secret)
  && !(await page.evaluate(() => JSON.stringify(Object.entries(localStorage)))).includes(AWS_FORM.id), null);
// Its token's setup lines: the preset's lines, no region line for two regions, and the S3 comment.
await page.click("#notice button");
await page.waitForSelector("#token-dialog[open]");
await page.fill("#token-agent", "laptop-aws");
// Any address, named: the unbound prefill below mints again from it.
await page.check("#token-form input[name=cidr_mode][value=cidrs]");
await page.fill("#token-cidrs", "0.0.0.0/0\n::/0");
await page.click("#token-form button[type=submit]");
await page.click("#tap-approve");
await page.waitForSelector("#minted:not([hidden])", { timeout: 15000 });
await page.waitForSelector(setupPre, { state: "attached", timeout: 10000 });
checks.awsSetup = envBody(await page.evaluate(() => document.querySelector('#minted pre[aria-label="Setup command for the machine: Env file only"]').textContent)).slice(1 + gitCredentialLines.length);
expect("AWS preset: the setup lines carry the AWS lines, say why the region lines are left out, and how S3 reaches every bucket", JSON.stringify(checks.awsSetup.slice(9)) === JSON.stringify([
  'export AWS_CA_BUNDLE="$SSL_CERT_FILE"', "export AWS_REQUEST_CHECKSUM_CALCULATION=when_required", "export AWS_STS_REGIONAL_ENDPOINTS=regional",
  "# AWS: these credentials name several regions (eu-west-1, us-east-1), so no region line: pass the region in code",
  "# S3: scro setup aws writes addressing_style = path under s3 in ~/.aws/config; without it, add that by hand or each bucket's host to the credential",
  `export AWS_ACCESS_KEY_ID=scro-${awsId}`, `export AWS_SECRET_ACCESS_KEY=scro-${awsId}`]), checks.awsSetup);
await capture("minted-aws");
await page.click("#minted button:has-text('Done, hide the token')");
// Replace shows the stored credential's regions, buckets and services.
await page.click('#nav a[href="#credentials"]');
await rowAction(`#credential-list li:has(.item-title:text-is("${awsId}"))`, "Edit secret");
await page.waitForSelector("#credential-form:not([hidden]) #template-fields:not([hidden])");
checks.awsReplace = await page.evaluate(() => ({
  regions: document.getElementById("cred-regions").value, buckets: document.getElementById("cred-buckets").value,
  unticked: [...document.querySelectorAll("#cred-services-list input:not(:checked)")].map((i) => i.value),
}));
expect("AWS preset: Replace fills the fields from the stored hosts", checks.awsReplace.regions === "eu-west-1 us-east-1" && checks.awsReplace.buckets === "my-bucket"
  && JSON.stringify(checks.awsReplace.unticked) === JSON.stringify(["ssm"]), checks.awsReplace);
await page.keyboard.press("Escape");

// ---- the preset gcp: the Google root's JSON field, Vertex AI locations ----
const GCP_ROOT = JSON.stringify({ type: "authorized_user", client_id: "764086051850.apps.googleusercontent.com", client_secret: "browser-check-client-secret",
  refresh_token: "1//0browser-check-refresh-token" }, null, 2);
await page.click('#nav a[href="#credentials"]');
await page.click("#credential-add");
await page.fill("#credential-search", "google cloud");
await page.waitForSelector("#credential-choices [data-choice=gcp]");
checks.gcpChoice = (await text("#credential-choices [data-choice=gcp]"))[0];
await page.click("#credential-choices [data-choice=gcp]");
await page.waitForSelector("#credential-form:not([hidden]) #google-root-fields:not([hidden])");
checks.gcpForm = await page.evaluate(() => ({
  focused: document.activeElement && document.activeElement.id,
  root: document.getElementById("cred-google-root").tagName,
  hidden: ["template-fields", "cred-secret-field", "key-pair-fields"].every((id) => document.getElementById(id).hidden),
  locations: !document.getElementById("location-fields").hidden,
  gate: document.getElementById("cred-gate").textContent,
  allow: document.getElementById("cred-allow").value,
}));
expect("GCP preset: the chooser lists its services", /Vertex AI, Speech-to-Text, Cloud Storage, IAM and Resource Manager\./.test(checks.gcpChoice), checks.gcpChoice);
expect("GCP preset: a multi-line field for the file first, a locations field, no regions or services, gate gcp, the global host already in the rules",
  checks.gcpForm.focused === "cred-google-root" && checks.gcpForm.root === "TEXTAREA" && checks.gcpForm.hidden && checks.gcpForm.locations && checks.gcpForm.gate === "gcp"
  && /aiplatform\.googleapis\.com\/\*\*/.test(checks.gcpForm.allow) && !/\{l\}/.test(checks.gcpForm.allow), checks.gcpForm);
// Another type is refused next to the field, and the store opens no tap.
await page.fill("#cred-google-root", JSON.stringify({ type: "external_account", audience: "//iam.googleapis.com/x" }));
checks.gcpRefused = (await text("#cred-google-root-error"))[0];
await page.click("#credential-form button[type=submit]");
await page.waitForTimeout(500);
checks.gcpRefusedStore = { tap: await page.locator("#tap[open]").count(), invalid: await page.getAttribute("#cred-google-root", "aria-invalid") };
expect("GCP preset: another type is refused next to the field before any tap", /^Type "external_account"; the vault takes authorized_user or service_account\.$/.test(checks.gcpRefused)
  && checks.gcpRefusedStore.tap === 0 && checks.gcpRefusedStore.invalid === "true", [checks.gcpRefused, checks.gcpRefusedStore]);
await page.fill("#cred-google-root", GCP_ROOT);
await page.fill("#cred-locations", "us-central1 global");
checks.gcpLocation = (await text("#cred-locations-error"))[0];
expect("GCP preset: a location outside {l} is refused next to its field", /^global: not a Vertex AI location/.test(checks.gcpLocation), checks.gcpLocation);
await page.fill("#cred-locations", "us-central1");
checks.gcpFilled = { kind: (await text("#cred-google-root-kind"))[0], error: (await text("#cred-google-root-error"))[0], allow: await page.inputValue("#cred-allow") };
expect("GCP preset: the field shows the file's type and client id, and the location fills its host", checks.gcpFilled.kind === "authorized_user, client id 764086051850.apps.googleusercontent.com"
  && checks.gcpFilled.error === "" && /us-central1-aiplatform\.googleapis\.com/.test(checks.gcpFilled.allow) && /oauth2\.googleapis\.com\/token/.test(checks.gcpFilled.allow), checks.gcpFilled);
await capture("credential-gcp");
const gcpId = await page.inputValue("#cred-id");
await page.click("#credential-form button[type=submit]");
await page.waitForSelector("#tap[open] .tap-body");
await page.click("#tap-approve");
await page.waitForSelector("#notice:not([hidden]) button", { timeout: 15000 });
const gcpStored = await storedCredential(gcpId);
expect("GCP preset: stored with gate gcp, google_oauth on every host and the location's host", assigned("gcp").test(gcpId) && gcpStored && gcpStored.gate === "gcp"
  && gcpStored.inject.every((i) => i.scheme === "google_oauth")
  && gcpStored.inject.some((i) => i.host === "us-central1-aiplatform.googleapis.com")
  && gcpStored.inject.some((i) => i.host === "us-central1-speech.googleapis.com")
  && gcpStored.inject.some((i) => i.host === "us-speech.googleapis.com")
  && JSON.stringify(gcpStored.env) === JSON.stringify(["CLOUDSDK_AUTH_ACCESS_TOKEN", "GOOGLE_OAUTH_ACCESS_TOKEN"]) && (await page.inputValue("#cred-google-root")) === "", [gcpStored, await text("#error")]);
expect("GCP preset: no secret member reaches the page's text or a draft", !(await pageText()).includes("browser-check-refresh-token")
  && !(await page.evaluate(() => JSON.stringify(Object.entries(localStorage)))).includes("browser-check"), null);
await page.keyboard.press("Escape");

// ---- the preset ss-broker: the one admin host the person names ----
await page.click('#nav a[href="#credentials"]');
await page.click("#credential-add");
await page.fill("#credential-search", "session syncer");
await page.waitForSelector("#credential-choices [data-choice=ss-broker]");
checks.brokerChoice = (await text("#credential-choices [data-choice=ss-broker]"))[0];
await page.click("#credential-choices [data-choice=ss-broker]");
await page.waitForSelector("#credential-form:not([hidden]) #host-fields:not([hidden])");
checks.brokerForm = await page.evaluate(() => ({
  focused: document.activeElement && document.activeElement.id,
  hidden: ["template-fields", "key-pair-fields", "google-root-fields", "location-fields", "vault-fields"].every((id) => document.getElementById(id).hidden),
  secret: !document.getElementById("cred-secret-field").hidden,
  gate: document.getElementById("cred-gate").textContent,
}));
expect("Broker preset: the chooser says where it runs", /On the admin host you name\./.test(checks.brokerChoice) && !/\{h\}/.test(checks.brokerChoice), checks.brokerChoice);
expect("Broker preset: the host first, then the secret, and gate ssbroker", checks.brokerForm.focused === "cred-host" && checks.brokerForm.hidden
  && checks.brokerForm.secret && checks.brokerForm.gate === "ssbroker", checks.brokerForm);
await page.fill("#cred-host", "https://broker-admin.example.com");
checks.brokerRefused = (await text("#cred-host-error"))[0];
expect("Broker preset: an address in place of a host is refused next to its field", /not a host name in lowercase with no port/.test(checks.brokerRefused), checks.brokerRefused);
await page.fill("#cred-host", "a.example.com b.example.com");
await page.fill("#cred-secret", "browser-check-broker-secret");
await page.click("#credential-form button[type=submit]");
await page.waitForSelector("#cred-host[aria-invalid=true]");
expect("Broker preset: two hosts are refused before any tap", /^Name one host/.test((await text("#cred-host-error"))[0]) && await page.locator("#tap[open]").count() === 0, await text("#cred-host-error"));
await page.fill("#cred-host", "broker-admin.example.com");
checks.brokerRules = { allow: await page.inputValue("#cred-allow"), error: (await text("#cred-host-error"))[0] };
expect("Broker preset: the host fills the ten admin rules", checks.brokerRules.error === "" && checks.brokerRules.allow.split("\n").length === 10
  && checks.brokerRules.allow.split("\n").every((l) => / broker-admin\.example\.com\/v1\/admin\//.test(l)), checks.brokerRules);
await capture("credential-ss-broker");
const brokerId = await page.inputValue("#cred-id");
await page.click("#credential-form button[type=submit]");
await page.waitForSelector("#tap[open] .tap-body");
await page.click("#tap-approve");
await page.waitForSelector("#notice:not([hidden]) button", { timeout: 15000 });
const brokerStored = await storedCredential(brokerId);
expect("Broker preset: stored with gate ssbroker, a bearer token on its host alone", assigned("ss-broker").test(brokerId) && brokerStored && brokerStored.gate === "ssbroker"
  && JSON.stringify(brokerStored.inject) === JSON.stringify([{ host: "broker-admin.example.com", scheme: "bearer" }])
  && JSON.stringify(brokerStored.env) === JSON.stringify(["SS_BROKER_ADMIN_TOKEN"]), [brokerStored, await text("#error")]);
await page.keyboard.press("Escape");
await rowAction(credRow(brokerId), "Edit secret");
await page.waitForSelector("#credential-form:not([hidden]) #host-fields:not([hidden])");
checks.brokerReplace = { host: await page.inputValue("#cred-host"), focused: await page.evaluate(() => document.activeElement && document.activeElement.id) };
expect("Broker preset: Replace keeps the Admin host field filled and focuses the secret", checks.brokerReplace.host === "broker-admin.example.com" && checks.brokerReplace.focused === "cred-secret", checks.brokerReplace);
await page.keyboard.press("Escape");

// ---- the preset cloudflare-r2: one account ID and the S3 key pair ----
const R2_ACCOUNT = "0a".repeat(16);
await page.click('#nav a[href="#credentials"]');
await page.click("#credential-add");
await page.fill("#credential-search", "r2");
await page.waitForSelector("#credential-choices [data-choice=cloudflare-r2]");
await page.click("#credential-choices [data-choice=cloudflare-r2]");
await page.waitForSelector("#credential-form:not([hidden]) #account-fields:not([hidden])");
checks.r2Form = await page.evaluate(() => ({
  focused: document.activeElement && document.activeElement.id,
  hidden: ["template-fields", "host-fields", "cred-secret-field", "google-root-fields", "location-fields", "vault-fields", "cred-choice"].every((id) => document.getElementById(id).hidden),
  pair: !document.getElementById("key-pair-fields").hidden,
  gate: document.getElementById("cred-gate").textContent,
}));
expect("R2 preset: the account ID first, then the key pair, gate cloudflare, and no Cloudflare store choice", checks.r2Form.focused === "cred-account" && checks.r2Form.hidden
  && checks.r2Form.pair && checks.r2Form.gate === "cloudflare", checks.r2Form);
await page.fill("#cred-account", "not-an-account");
checks.r2Refused = (await text("#cred-account-error"))[0];
expect("R2 preset: a value that is no account ID is refused next to its field", /not a Cloudflare account ID/.test(checks.r2Refused), checks.r2Refused);
await page.fill("#cred-account", R2_ACCOUNT);
await back("#credential-dialog");
await page.click('#credential-drafts button:has-text("Resume adding a credential")');
await page.waitForSelector("#credential-form:not([hidden]) #account-fields:not([hidden])");
checks.r2Draft = await page.inputValue("#cred-account");
expect("R2 preset: a resumed draft keeps the account ID", checks.r2Draft === R2_ACCOUNT, checks.r2Draft);
await page.fill("#credential-form [name=key_id]", "1b".repeat(16));
await page.fill("#credential-form [name=secret_key]", "2c".repeat(32));
checks.r2Rules = (await page.inputValue("#cred-allow")).split("\n");
expect("R2 preset: the account fills its three S3 hosts", JSON.stringify(checks.r2Rules)
  === JSON.stringify(["", ".eu", ".fedramp"].map((j) => `* ${R2_ACCOUNT}${j}.r2.cloudflarestorage.com/**`)), checks.r2Rules);
await capture("credential-cloudflare-r2");
const r2Id = await page.inputValue("#cred-id");
await page.click("#credential-form button[type=submit]");
await page.waitForSelector("#tap[open] .tap-body");
await page.click("#tap-approve");
await page.waitForSelector("#notice:not([hidden]) button", { timeout: 15000 });
const r2Stored = await storedCredential(r2Id);
expect("R2 preset: stored with gate cloudflare, signing on the account's hosts alone", assigned("cloudflare-r2").test(r2Id) && r2Stored && r2Stored.gate === "cloudflare"
  && r2Stored.inject.length === 3 && r2Stored.inject.every((i) => i.scheme === "sigv4" && i.host.startsWith(R2_ACCOUNT))
  && JSON.stringify(r2Stored["env"]) === JSON.stringify(["R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY"]), [r2Stored, await text("#error")]);
await page.keyboard.press("Escape");
await rowAction(credRow(r2Id), "Edit secret");
await page.waitForSelector("#credential-form:not([hidden]) #account-fields:not([hidden])");
checks.r2Replace = {
  account: await page.inputValue("#cred-account"),
  focused: await page.evaluate(() => document.activeElement && document.activeElement.id),
  choiceHidden: await page.evaluate(() => document.getElementById("cred-choice").hidden),
};
expect("R2 preset: Replace keeps the Account ID filled, focuses the key ID, and hides the store choice",
  checks.r2Replace.account === R2_ACCOUNT && checks.r2Replace.focused === "cred-key-id" && checks.r2Replace.choiceHidden, checks.r2Replace);
await page.keyboard.press("Escape");
const r2Offer = await sendOffer("cloudflare-r2", `${"1b".repeat(16)}:${"2c".repeat(32)}`, { regions: [R2_ACCOUNT], for: [] });
await openLink(`#offer=${r2Offer.id}`);
await keyAt("ready");
checks.r2Offer = await page.evaluate(() => ({
  choiceHidden: document.getElementById("key-choice").hidden,
  text: document.getElementById("key-main").textContent,
}));
expect("R2 preset: CLI offer shows Account ID and hides Cloudflare store choice",
  checks.r2Offer.choiceHidden && checks.r2Offer.text.includes(R2_ACCOUNT), checks.r2Offer);
await back("#key-view");

// ---- the preset azure: the service principal's JSON field, Key Vault names ----
const AZURE_CLIENT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
await page.click('#nav a[href="#credentials"]');
await page.click("#credential-add");
await page.fill("#credential-search", "azure");
await page.waitForSelector("#credential-choices [data-choice=azure]");
checks.azureChoice = (await text("#credential-choices [data-choice=azure]"))[0];
await page.click("#credential-choices [data-choice=azure]");
await page.waitForSelector("#credential-form:not([hidden]) #azure-root-fields:not([hidden])");
checks.azureForm = await page.evaluate(() => ({
  focused: document.activeElement && document.activeElement.id,
  hidden: ["template-fields", "cred-secret-field", "key-pair-fields", "google-root-fields", "location-fields"].every((id) => document.getElementById(id).hidden),
  vaults: !document.getElementById("vault-fields").hidden,
  gate: document.getElementById("cred-gate").textContent,
  allow: document.getElementById("cred-allow").value,
  advice: document.getElementById("cred-azure-root-page").textContent,
}));
expect("Azure preset: the chooser lists its services", /Resource Manager and Key Vault\./.test(checks.azureChoice), checks.azureChoice);
expect("Azure preset: the service principal's field first, a vaults field, gate azure, Resource Manager already in the rules, and the narrow role advice",
  checks.azureForm.focused === "cred-azure-root" && checks.azureForm.hidden && checks.azureForm.vaults && checks.azureForm.gate === "azure"
  && /management\.azure\.com\/\*\*/.test(checks.azureForm.allow) && !/\{v\}/.test(checks.azureForm.allow) && /Contributor on one resource group/.test(checks.azureForm.advice), checks.azureForm);
await page.fill("#cred-azure-root", JSON.stringify({ tenant: "contoso.com", appId: AZURE_CLIENT, password: "browser-check-azure-secret" }));
await page.click("#credential-form button[type=submit]");
await page.waitForTimeout(500);
checks.azureRefused = { error: (await text("#cred-azure-root-error"))[0], tap: await page.locator("#tap[open]").count() };
expect("Azure preset: a tenant that is no GUID is refused next to the field before any tap", checks.azureRefused.error === "Tenant_id is not a GUID." && checks.azureRefused.tap === 0, checks.azureRefused);
await page.fill("#cred-azure-root", JSON.stringify({ tenant: "11111111-2222-3333-4444-555555555555", appId: AZURE_CLIENT, password: "browser-check-azure-secret" }, null, 2));
await page.fill("#cred-vaults", "My_Vault");
checks.azureVault = (await text("#cred-vaults-error"))[0];
expect("Azure preset: a name no Key Vault has is refused next to its field", /^My_Vault: not a Key Vault name/.test(checks.azureVault), checks.azureVault);
await page.fill("#cred-vaults", "my-vault");
checks.azureFilled = { kind: (await text("#cred-azure-root-kind"))[0], error: (await text("#cred-azure-root-error"))[0], allow: await page.inputValue("#cred-allow") };
expect("Azure preset: the field shows the client id, and the name fills its vault's host", checks.azureFilled.kind === `client secret, client id ${AZURE_CLIENT}`
  && checks.azureFilled.error === "" && /my-vault\.vault\.azure\.net/.test(checks.azureFilled.allow), checks.azureFilled);
await capture("credential-azure");
const azureId = await page.inputValue("#cred-id");
await page.click("#credential-form button[type=submit]");
await page.waitForSelector("#tap[open] .tap-body");
await page.click("#tap-approve");
await page.waitForSelector("#notice:not([hidden]) button", { timeout: 15000 });
const azureStored = await storedCredential(azureId);
expect("Azure preset: stored with gate azure, azure_oauth on every host and its client id", assigned("azure").test(azureId) && azureStored && azureStored.gate === "azure"
  && azureStored.inject.every((i) => i.scheme === "azure_oauth") && azureStored.inject.some((i) => i.host === "my-vault.vault.azure.net")
  && azureStored.azure && azureStored.azure.client_id === AZURE_CLIENT && (await page.inputValue("#cred-azure-root")) === "", [azureStored, await text("#error")]);
expect("Azure preset: no secret member reaches the page's text or a draft", !(await pageText()).includes("browser-check-azure-secret")
  && !(await page.evaluate(() => JSON.stringify(Object.entries(localStorage)))).includes("browser-check-azure"), null);
await page.keyboard.press("Escape");

// ---- a .env import leads to a capability token for what it stored ----
await page.click('#nav a[href="#credentials"]');
await page.click("#credential-add");
await page.waitForSelector("#credential-choices [data-choice=dotenv]");
await page.click("#credential-choices [data-choice=dotenv]");
await page.fill("#import-text", "ANTHROPIC_API_KEY=sk-ant-browser-check-import-0000");
await page.click("#import-submit");
await page.waitForSelector("#import-review:not([hidden])");
const anthropicId = await page.inputValue("#import-anthropic-id");
await page.click("#import-submit");
await tapApprove("Passkey tap 1 of 2");
await page.waitForSelector('#tap[open] .tap-step:has-text("Passkey tap 2 of 2")', { timeout: 15000 });
await page.click("#tap-approve");
await page.waitForSelector("#import-done:not([hidden]) .banner", { timeout: 15000 });
checks.importDone = { first: await text("#import-done > .banner + .import-section h3"), button: await text("#import-done > .banner + .import-section button") };
expect("import: the done step leads with adding a machine for them", checks.importDone.first[0] === "Next: let a machine use them"
  && checks.importDone.button.includes("Add a machine for them"), [checks.importDone, await text("#error"), await text(".dialog-error")]);
const placeholderCopy = await copyWith("Copy the placeholder lines");
expect("import: the placeholder lines' icon copies them, with the credential's own placeholder", placeholderCopy.copied === `export ANTHROPIC_API_KEY=scro-${anthropicId}` && placeholderCopy.state === "Copied", placeholderCopy);
const anthropicStored = await storedCredential(anthropicId);
expect("import: the credentials go into a new folder, folder-1, each under an assigned id with its own placeholder", assigned("anthropic").test(anthropicId)
  && anthropicStored?.folder === "folder-1" && anthropicStored?.placeholder === `scro-${anthropicId}`
  && /^Stored 1 credential in the folder folder-1\./.test((await text("#import-done > .banner"))[0]), [anthropicStored, await text("#import-done > .banner")]);
await capture("import-done");
await page.click("#import-done button:has-text('Add a machine for them')");
await page.waitForSelector("#token-dialog[open]");
checks.mintFromImport = await mintForm();
checks.mintFolder = { box: await folderBox("#token-credentials", "folder-1"), shown: await visible("#token-credentials .folder-items") };
expect("mint after the import: only the imported credential ticked, under its folder, collapsed, whose checkbox is ticked; first use", JSON.stringify(checks.mintFromImport.ticked) === JSON.stringify([anthropicId])
  && checks.mintFromImport.mode === "first-use" && !checks.mintFromImport.cidrsShown && checks.mintFolder.box?.checked && !checks.mintFolder.box.mixed && !checks.mintFolder.shown, [checks.mintFromImport, checks.mintFolder]);
// Named CIDRs show the field, empty, with its choices.
await page.check("#token-form input[name=cidr_mode][value=cidrs]");
checks.cidrsMode = await mintForm();
expect("mint form: named CIDRs show an empty field and no warning", checks.cidrsMode.cidrsShown && checks.cidrsMode.cidrs === "" && !checks.cidrsMode.warning, checks.cidrsMode);
await capture("mint-cidrs-mode");
// The source CIDR quick-pick chips: each replaces the field, and the unbound warning follows.
await capture("mint-cidr-choices");
await page.click("#cidr-choices button:has-text('Tailscale')");
checks.cidrTailscale = { ...(await mintForm()), chips: await page.locator("#cidr-choices button[data-cidrs]").count(), focused: await page.evaluate(() => document.activeElement.id),
  draft: await page.evaluate(() => localStorage.getItem("scro.draft.token") || "") };
expect("mint form: a source CIDR quick-pick chip replaces the field, clears the unbound warning and reaches the draft",
  checks.cidrTailscale.cidrs === "100.64.0.0/10\nfd7a:115c:a1e0::/48" && !checks.cidrTailscale.warning && checks.cidrTailscale.chips === 4 && checks.cidrTailscale.focused === "token-cidrs"
  && checks.cidrTailscale.draft.includes('"cidrs":"100.64.0.0/10\\nfd7a:115c:a1e0::/48"'), checks.cidrTailscale);
checks.cidrChoices = [];
for (const choice of ["This machine only", "Private networks", "Any address"]) {
  await page.click(`#cidr-choices button:has-text('${choice}')`);
  const f = await mintForm();
  checks.cidrChoices.push([f.cidrs, f.warning]);
}
expect("mint form: the other choices, and any address brings the warning back", JSON.stringify(checks.cidrChoices) === JSON.stringify([
  ["127.0.0.1/32\n::1/128", false], ["10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16\nfc00::/7", false], ["0.0.0.0/0\n::/0", true]]), checks.cidrChoices);
// Shift-click ticks or clears every box since the last click, as the clicked one now is, on the box or its label.
const mintBefore = await ticks("#token-credentials");
checks.mintTicks = await rangeClicks("#token-credentials", [[1, false], [3, true, "label"], [2, true]]);
checks.mintTicksDraft = await page.evaluate(() => JSON.parse(localStorage.getItem("scro.draft.token") || "{}").fields?.credentials);
const mintAfter = await ticks("#token-credentials");
expect("mint form: shift-click on a label ticks the range, a shift-click on a box clears part of it, and the draft follows", mintBefore.length >= 4
  && rangeHolds(checks.mintTicks) && checks.mintTicks[1].got.slice(0, 3).every(Boolean) && !checks.mintTicks[2].got[1]
  && JSON.stringify(checks.mintTicksDraft) === JSON.stringify(mintAfter.filter(([, on]) => on).map(([id]) => id)), [mintBefore, checks.mintTicks, checks.mintTicksDraft]);
await page.click("#token-credentials > label.check:nth-of-type(1) input");
// A form draft's source CIDRs win over the default; Start over brings it back.
await page.fill("#token-cidrs", "203.0.113.7/32");
await page.keyboard.press("Escape");
await page.click("#token-add");
await page.waitForSelector("#token-dialog[open] #token-draft-note:not([hidden])");
checks.cidrDraft = await mintForm();
await page.click("#token-draft-note button");
checks.cidrStartOver = await mintForm();
expect("mint form: a draft's source CIDRs replace the default, and Start over restores the first use", checks.cidrDraft.cidrs === "203.0.113.7/32" && checks.cidrDraft.mode === "cidrs"
  && checks.cidrDraft.cidrsShown && !checks.cidrDraft.warning && checks.cidrStartOver.mode === "first-use" && !checks.cidrStartOver.cidrsShown && checks.cidrStartOver.cidrs === "", [checks.cidrDraft, checks.cidrStartOver]);
await page.keyboard.press("Escape");

// A stored token's setup lines: the proxy line with its token slot, and a command that keeps the env file's proxy line.
await rowAction("#token-list li:has-text('laptop-claude')", "Show setup lines");
await page.waitForSelector("#setup-dialog[open]");
const keptCopy = await copyWith("Copy the setup command");
// It rewrites laptop-claude's env file: ~/.config/scro/env when its proxy line names laptop-claude, else env.laptop-claude (C426).
const keptPick = `scro_env="$HOME/.config/scro/env"; [ -f "$scro_env" ] && [ ! -L "$scro_env" ] && [ -r "$scro_env" ] && grep -qiE ${ownProxyPat("laptop-claude")} "$scro_env" || scro_env="$scro_env.laptop-claude"`;
const keptHead = `${envLockHead}\n${keptPick}\n{ ${hashLine}; } || { printf '%s\\n' '${certsOnlyFailed}' >&2; exit 1; }\n(umask 077; [ -f "$scro_env" ] && [ ! -L "$scro_env" ] && scro_env_t=$(mktemp "$HOME/.config/scro/.env.new.XXXXXX") && { { grep -iE ${ownProxyPat("laptop-claude")} "$scro_env" && cat <<'EOF'\n${gitCredentialLines.join("\n")}\nroots=`;
expect("setup lines: the icon copies the setup command, which keeps the env file's proxy line and holds no token, and replaces the button", keptCopy.state === "Copied"
  && keptCopy.copied === (await page.evaluate(() => document.querySelector('#setup-dialog pre[aria-label="Setup command that keeps the proxy line"]').textContent))
  && keptCopy.copied.startsWith(keptHead)
  && keptCopy.copied.endsWith(`\nEOF\n} > "$scro_env_t" && chmod 600 "$scro_env_t" && [ -f "$scro_env" ] && [ ! -L "$scro_env" ] && mv -f "$scro_env_t" "$scro_env" || { rm -f "$scro_env_t"; exit 1; }; }) || { printf '%s\\n' '${envKeepProxyFailed}' >&2; exit 1; }${chooseTail("laptop-claude", false, printLines(hintLines))}\n)`)
  && (await page.locator("#setup-dialog fieldset.choices input:checked").count()) === 1
  && (await page.locator("#setup-dialog fieldset.choices label:has-text('Env file only') input").isChecked())
  && !/^export HTTPS_PROXY=/m.test(keptCopy.copied) && (await text("#setup-dialog mark.token-slot"))[0] === "<machine token>"
  && JSON.stringify(await text("#setup-dialog-actions button")) === JSON.stringify([])
  && (await page.evaluate(() => document.querySelector("#setup-dialog .dialog-foot").hidden)), [keptCopy, await text("#setup-dialog-actions button")]);
// The CA command, for after the proxy CA changed: the CA only, the env file untouched, plus the forwarder CA refresh command with --agent.
await page.waitForSelector('#setup-dialog pre[aria-label="Command that writes the proxy CA"]', { state: "attached", timeout: 10000 });
await page.waitForSelector('#setup-dialog pre[aria-label="Command that refreshes the token forwarder CA"]', { state: "attached", timeout: 10000 });
await page.click("#setup-dialog-body details.help > summary:has-text('After the proxy CA changed')");
const caCopy = await copyWith("Copy the CA command");
const forwarderCaCopy = await copyWith("Copy the forwarder CA command");
checks.caSection = (await text("#setup-dialog-body details.help > p")).find((t) => t.startsWith("After the proxy CA changed"));
await capture("setup-lines");
await page.keyboard.press("Escape");
const caShaHex = createHash("sha256").update(Buffer.from(caText.replace(/-----(?:BEGIN|END) CERTIFICATE-----|\s/g, ""), "base64")).digest("hex");
expect("setup lines: After the proxy CA changed offers the forwarder refresh command pinned to the fetched CA SHA-256 and selected agent id, with no token",
  forwarderCaCopy.state === "Copied"
  && forwarderCaCopy.copied === `sudo scro setup forwarder --user NAME --refresh-ca ${caShaHex} --agent laptop-claude`
  && !forwarderCaCopy.copied.includes("scro_"),
  [forwarderCaCopy, caShaHex]);
const envBefore = readFileSync(ENV_FILE, "utf8");
writeFileSync(`${agentHome}/.config/scro/ca.pem`, "an old proxy CA\n");
// An old proxy CA under another subject, such as one made before the scro rename, in its own directory, which the link names.
mkdirSync(`${agentHome}/.config/scro/certs.b9c6da09`);
writeFileSync(`${agentHome}/.config/scro/certs.b9c6da09/b9c6da09.0`, "an old proxy CA\n");
symlinkSync("certs.b9c6da09", `${agentHome}/.config/scro/certs.tmp`);
renameSync(`${agentHome}/.config/scro/certs.tmp`, `${agentHome}/.config/scro/certs`);
// Standalone CA command refuses without touching ca.pem or certs while ~/.config/scro/.env-lock is held (directory or helper symlink).
const envLockPath = `${agentHome}/.config/scro/.env-lock`;
mkdirSync(envLockPath, { mode: 0o700 });
const caLockedDirRun = agentShell("sh", caCopy.copied);
expect("setup lines: the standalone CA command refuses when ~/.config/scro/.env-lock directory is held and writes nothing",
  caLockedDirRun.status === 1 && /\.env-lock/.test(caLockedDirRun.err)
  && readFileSync(`${agentHome}/.config/scro/ca.pem`, "utf8") === "an old proxy CA\n"
  && readlinkSync(`${agentHome}/.config/scro/certs`) === "certs.b9c6da09"
  && existsSync(envLockPath), caLockedDirRun);
rmSync(envLockPath, { recursive: true, force: true });
symlinkSync(`owner:${"a".repeat(32)}`, envLockPath);
const caLockedLinkRun = agentShell("sh", caCopy.copied);
expect("setup lines: the standalone CA command also refuses when a helper symlink ~/.config/scro/.env-lock is held and leaves it untouched",
  caLockedLinkRun.status === 1 && /\.env-lock/.test(caLockedLinkRun.err)
  && readFileSync(`${agentHome}/.config/scro/ca.pem`, "utf8") === "an old proxy CA\n"
  && readlinkSync(`${agentHome}/.config/scro/certs`) === "certs.b9c6da09"
  && readlinkSync(envLockPath) === `owner:${"a".repeat(32)}`, caLockedLinkRun);
rmSync(envLockPath, { force: true });
// Standalone CA command stops on PEM write failure (keeping old PEM and certs intact) and surfaces partial state on certs failure.
const caFailHome = `${work}/ca-fail-home`;
const caFailBin = `${work}/ca-fail-bin`;
mkdirSync(`${caFailHome}/.config/scro/certs.b9c6da09`, { recursive: true, mode: 0o700 });
writeFileSync(`${caFailHome}/.config/scro/ca.pem`, "old-proxy-ca\n", { mode: 0o644 });
symlinkSync("certs.b9c6da09", `${caFailHome}/.config/scro/certs`);
mkdirSync(caFailBin, { recursive: true, mode: 0o700 });
writeFileSync(`${caFailBin}/mktemp`, "#!/bin/sh\nexit 1\n", { mode: 0o755 });
const caStageFailRun = spawnSync("sh", ["-c", caCopy.copied], {
  env: { HOME: caFailHome, PATH: `${caFailBin}:${process.env.PATH}`, SHELL: "/bin/bash" },
  encoding: "utf8",
});
expect("setup lines: standalone CA command keeps old ca.pem intact on failed stage write without touching certs",
  caStageFailRun.status === 1 && caStageFailRun.stderr.includes(caPemFailed)
  && readFileSync(`${caFailHome}/.config/scro/ca.pem`, "utf8") === "old-proxy-ca\n"
  && readlinkSync(`${caFailHome}/.config/scro/certs`) === "certs.b9c6da09"
  && !existsSync(`${caFailHome}/.config/scro/certs.${caHash}`)
  && !existsSync(`${caFailHome}/.config/scro/.env-lock`),
  caStageFailRun);
rmSync(caFailBin, { recursive: true, force: true });
rmSync(`${caFailHome}/.config/scro/ca.pem`, { force: true });
mkdirSync(`${caFailHome}/.config/scro/ca.pem`, { recursive: true, mode: 0o700 });
const caPemFailRun = spawnSync("sh", ["-c", caCopy.copied], { env: { HOME: caFailHome, PATH: process.env.PATH, SHELL: "/bin/bash" }, encoding: "utf8" });
expect("setup lines: standalone CA command stops on failed ca.pem write without touching certs",
  caPemFailRun.status === 1 && caPemFailRun.stderr.includes(caPemFailed)
  && readlinkSync(`${caFailHome}/.config/scro/certs`) === "certs.b9c6da09"
  && !existsSync(`${caFailHome}/.config/scro/.env-lock`),
  caPemFailRun);
rmSync(`${caFailHome}/.config/scro/ca.pem`, { recursive: true, force: true });
writeFileSync(`${caFailHome}/.config/scro/certs.${caHash}`, "not-a-dir\n");
const caCertsFailRun = spawnSync("sh", ["-c", caCopy.copied], { env: { HOME: caFailHome, PATH: process.env.PATH, SHELL: "/bin/bash" }, encoding: "utf8" });
expect("setup lines: standalone CA command surfaces partial state when certs update fails after ca.pem",
  caCertsFailRun.status === 1 && caCertsFailRun.stderr.includes(caCertsFailed)
  && readFileSync(`${caFailHome}/.config/scro/ca.pem`, "utf8") === caText
  && readlinkSync(`${caFailHome}/.config/scro/certs`) === "certs.b9c6da09"
  && !existsSync(`${caFailHome}/.config/scro/.env-lock`),
  caCertsFailRun);
rmSync(`${caFailHome}/.config/scro/certs.${caHash}`, { force: true });
mkdirSync(`${caFailHome}/.config/scro/certs.${caHash}/${caHash}.0`, { recursive: true, mode: 0o700 });
const caHashEntryDirRun = spawnSync("sh", ["-c", caCopy.copied], { env: { HOME: caFailHome, PATH: process.env.PATH, SHELL: "/bin/bash" }, encoding: "utf8" });
expect("setup lines: standalone CA command refuses a directory at certs.<hash>/<hash>.0 without switching certs link or leaving temp files",
  caHashEntryDirRun.status === 1 && caHashEntryDirRun.stderr.includes(caCertsFailed)
  && readFileSync(`${caFailHome}/.config/scro/ca.pem`, "utf8") === caText
  && readdirSync(`${caFailHome}/.config/scro/certs.${caHash}/${caHash}.0`).length === 0
  && readdirSync(`${caFailHome}/.config/scro/certs.${caHash}`).filter((n) => n.startsWith(`${caHash}.0.`)).length === 0
  && readlinkSync(`${caFailHome}/.config/scro/certs`) === "certs.b9c6da09"
  && !existsSync(`${caFailHome}/.config/scro/.env-lock`),
  caHashEntryDirRun);
rmSync(caFailHome, { recursive: true, force: true });
const caRun = agentShell("sh", caCopy.copied);
expect("setup lines: the CA command, for after a rotate, writes the proxy CA from this page's origin and its hashed copy under ~/.config/scro/.env-lock, moves SSL_CERT_DIR off an old one, releases the lock, and leaves the env file as it is",
  caCopy.copied === lockedCaCommand && caRun.status === 0 && caRun.err === "" && readFileSync(`${agentHome}/.config/scro/ca.pem`, "utf8") === caText
  && JSON.stringify(readdirSync(`${agentHome}/.config/scro/certs`)) === JSON.stringify([`${caHash}.0`])
  && readFileSync(`${agentHome}/.config/scro/certs/${caHash}.0`, "utf8") === caText
  && !existsSync(envLockPath)
  && readFileSync(ENV_FILE, "utf8") === envBefore && /such as a rotate: the token still works, and the machine needs only the new proxy CA/.test(checks.caSection || ""),
  [caCopy.copied.slice(0, 80), caRun, checks.caSection]);
const proxyLine = readFileSync(ENV_FILE, "utf8").split("\n")[0];
// laptop-claude's token was set up second on this machine, so its env file is env.laptop-claude.
const claudeEnv = `${ENV_FILE}.laptop-claude`;
const claudeProxy = "export HTTPS_PROXY=https://laptop-claude:scro_AAAAAAAAAAA_claude@broker.test:62080";
// keepProxy refuses a directory, a missing profile, or a profile lacking HTTPS_PROXY without staging into a directory or creating a proxy-less file.
const noStageLeft = () => !readdirSync(`${agentHome}/.config/scro`).some((n) => n.startsWith(".env.new"));
mkdirSync(claudeEnv, { recursive: true, mode: 0o700 });
const keptDirRun = agentShell("sh", keptCopy.copied);
expect("setup lines: keepProxy refuses a directory at the selected env path without moving .env.new inside it",
  keptDirRun.status === 1 && keptDirRun.err.includes(envKeepProxyFailed) && keptDirRun.out === ""
  && readdirSync(claudeEnv).length === 0 && noStageLeft() && !existsSync(envLockPath),
  keptDirRun);
rmSync(claudeEnv, { recursive: true, force: true });
const keptMissingRun = agentShell("sh", keptCopy.copied);
expect("setup lines: keepProxy refuses when the selected env file does not exist",
  keptMissingRun.status === 1 && keptMissingRun.err.includes(envKeepProxyFailed) && keptMissingRun.out === ""
  && !existsSync(claudeEnv) && noStageLeft() && !existsSync(envLockPath),
  keptMissingRun);
writeFileSync(claudeEnv, "export HTTPS_PROXY=https://other-agent:tok@broker.test:62080\n", { mode: 0o600 });
const keptNoProxyRun = agentShell("sh", keptCopy.copied);
expect("setup lines: keepProxy refuses when reading the expected proxy line fails and leaves the existing file untouched",
  keptNoProxyRun.status === 1 && keptNoProxyRun.err.includes(envKeepProxyFailed) && keptNoProxyRun.out === ""
  && readFileSync(claudeEnv, "utf8") === "export HTTPS_PROXY=https://other-agent:tok@broker.test:62080\n"
  && noStageLeft() && !existsSync(envLockPath),
  keptNoProxyRun);
writeFileSync(claudeEnv, "export HTTPS_PROXY=http://laptop-claude:scrofw_AbC123@evil.example.com:8080\n", { mode: 0o600 });
const keptRemoteHttpRun = agentShell("sh", keptCopy.copied);
expect("setup lines: keepProxy refuses a remote plaintext HTTP proxy and leaves the existing file untouched",
  keptRemoteHttpRun.status === 1 && keptRemoteHttpRun.err.includes(envKeepProxyFailed) && keptRemoteHttpRun.out === ""
  && readFileSync(claudeEnv, "utf8") === "export HTTPS_PROXY=http://laptop-claude:scrofw_AbC123@evil.example.com:8080\n"
  && noStageLeft() && !existsSync(envLockPath),
  keptRemoteHttpRun);
// A local forwarded profile beside ENV_FILE keeps its exact forwarder line byte for byte and publishes mode 0600
// even when a stale mode-0644 .env.new file already exists (cleaning up only its own exclusive temp sibling).
const staleStagePath = `${agentHome}/.config/scro/.env.new`;
writeFileSync(staleStagePath, "stale-stage\n", { mode: 0o644 });
const forwardedClaudeProxy = "export HTTPS_PROXY=http://laptop-claude:scrofw_AbC123_xy-Z@localhost:47200";
writeFileSync(claudeEnv, `${forwardedClaudeProxy}\nexport OLD_API_KEY=scro-old\n`, { mode: 0o600 });
const keptForwarderRun = agentShell("sh", keptCopy.copied);
expect("setup lines: keepProxy preserves an existing local token-forwarder line byte for byte at mode 0600 even with a stale 0644 .env.new present",
  keptForwarderRun.status === 0 && keptForwarderRun.err === "" && keptForwarderRun.out === besideHints("laptop-claude", false)
  && readFileSync(claudeEnv, "utf8").split("\n")[0] === forwardedClaudeProxy
  && (statSync(claudeEnv).mode & 0o777).toString(8) === "600"
  && !readFileSync(claudeEnv, "utf8").includes("OLD_API_KEY")
  && readFileSync(ENV_FILE, "utf8").split("\n")[0] === proxyLine
  && readFileSync(staleStagePath, "utf8") === "stale-stage\n"
  && readdirSync(`${agentHome}/.config/scro`).filter((n) => n.startsWith(".env.new.")).length === 0
  && !existsSync(envLockPath),
  keptForwarderRun);
rmSync(staleStagePath, { force: true });
writeFileSync(claudeEnv, `${claudeProxy}\nexport OLD_API_KEY=scro-old\n`, { mode: 0o644 });
const keptRun = agentShell("sh", keptCopy.copied);
checks.keptRun = { run: [keptRun.status, keptRun.err, keptRun.out], lines: readFileSync(claudeEnv, "utf8").split("\n").slice(0, 1 + gitCredentialLines.length), old: readFileSync(claudeEnv, "utf8").includes("OLD_API_KEY"),
  mode: (statSync(claudeEnv).mode & 0o777).toString(8), rc: rcLoads(), left: readdirSync(`${agentHome}/.config/scro`).some((n) => n.startsWith(".env.new")), first: readFileSync(ENV_FILE, "utf8").split("\n")[0] };
expect("setup lines: the env file only command writes laptop-claude's env file again at 0600 with the proxy line it held first, leaves the other agent's env file and the rc line as they were, and prints how to use it",
  keptRun.status === 0 && keptRun.err === "" && keptRun.out === besideHints("laptop-claude", false)
  && proxyLine.startsWith("export HTTPS_PROXY=https://laptop-codex:") && checks.keptRun.first === proxyLine
  && JSON.stringify(checks.keptRun.lines) === JSON.stringify([claudeProxy, ...gitCredentialLines])
  && !checks.keptRun.old && checks.keptRun.mode === "600" && checks.keptRun.rc === 1 && !checks.keptRun.left, checks.keptRun);

// ---- a .env import of a gateway key, of two Z.ai Coding Plan keys and of Cloudflare's names, with range ticks in the review ----
// A Cloudflare token carries the gate cloudflare, which credential.put_many refuses, so it goes to the Cloudflare flow.
const GATEWAY_KEY = "pylf_v1_staging_browsercheck0000";
await page.click('#nav a[href="#credentials"]');
await page.click("#credential-add");
await page.waitForSelector("#credential-choices [data-choice=dotenv]");
await page.click("#credential-choices [data-choice=dotenv]");
await page.fill("#import-text", ["GROQ_API_KEY=gsk_browser_check_0000", "MISTRAL_API_KEY=mistral-browser-check-0000", "OPENAI_API_KEY_BACKUP=sk-browser-check-backup-0000",
  `PYDANTIC_AI_GATEWAY_API_KEY_STAGING=${GATEWAY_KEY}`, "CLOUDFLARE_API_KEY=cf-global-browser-check", "CLOUDFLARE_ACCOUNT_ID=0123456789abcdef",
  "ZAI_CODING_PLAN_API_KEY=zai-plan-browser-check-0000", "ZAI_CODING_PLAN_BACKUP_KEY=zai-backup-browser-check-0000", "CLOUDFLARE_API_TOKEN=cf-token-browser-check-0000"].join("\n"));
await page.click("#import-submit");
await page.waitForSelector("#import-review:not([hidden]) [data-preset=pydantic-ai-gateway]");
checks.gatewayReview = await page.evaluate(() => ({
  rows: [...document.querySelectorAll("#import-review [data-preset]")].map((li) => [li.dataset.preset, li.querySelector("input[id$='-label']").value]),
  ids: [...document.querySelectorAll("#import-review [data-preset]")].map((li) => li.querySelector("select[id$='-id']").value),
  replace: [...document.querySelectorAll("#import-review [data-preset=openai] select[id$='-id'] option")].map((o) => o.textContent),
  folder: document.querySelector("#import-review .folder-name")?.textContent,
  openai: document.querySelector("#import-review [data-preset=openai] .meta").textContent,
  host: document.querySelector("#import-review [data-preset=pydantic-ai-gateway]").textContent.replace(/\s+/g, " "),
  refused: [...document.querySelectorAll("#import-review .import-item.warn")].map((li) => li.textContent),
  settings: document.querySelector("#import-review details.ignored")?.textContent || "",
  cloudflare: [...document.querySelectorAll("#import-review .import-section")].filter((s) => s.querySelector("h3")?.textContent === "Cloudflare tokens").map((s) => s.textContent),
}));
expect("import: a paired key name maps to its preset, two Z.ai Coding Plan keys are two credentials, the second labelled with its key's name, and a staging gateway key goes only to the host its region names",
  JSON.stringify(checks.gatewayReview.rows) === JSON.stringify([["groq", ""], ["mistral", ""], ["openai", ""], ["pydantic-ai-gateway", ""],
    ["zai-coding-plan", ""], ["zai-coding-plan", "zai-coding-plan-backup"]]) && checks.gatewayReview.folder === "folder-2" && /^OPENAI_API_KEY_BACKUP, line 3/.test(checks.gatewayReview.openai)
  && checks.gatewayReview.ids.every((id, i) => assigned(checks.gatewayReview.rows[i][0]).test(id)) && new Set(checks.gatewayReview.ids).size === 6
  && JSON.stringify(checks.gatewayReview.replace) === JSON.stringify([`New credential ${checks.gatewayReview.ids[2]}`, `Replace ${intakeOpenAI}`])
  && /Sends the key only to gateway\.pydantic\.info, the host its region prefix names/.test(checks.gatewayReview.host), checks.gatewayReview);
expect("import: the Cloudflare global key is refused and its account id is a setting", checks.gatewayReview.refused.some((t) => /^CLOUDFLARE_API_KEY, line 5: a Cloudflare global API key/.test(t))
  && /CLOUDFLARE_ACCOUNT_ID, line 6/.test(checks.gatewayReview.settings), checks.gatewayReview);
expect("import: a Cloudflare token is stored on its own, through the Cloudflare flow", checks.gatewayReview.cloudflare.length === 1
  && /CLOUDFLARE_API_TOKEN, line 9/.test(checks.gatewayReview.cloudflare[0]) && /Add with the Cloudflare flow/.test(checks.gatewayReview.cloudflare[0]), checks.gatewayReview);
await capture("import-gateway-review");
await page.click("#import-groq-pick");
await page.click("#import-openai-pick", { modifiers: ["Shift"] });
checks.importTicks = { picks: await ticks("#import-review"), status: await text("#import-review .import-status"), submit: (await text("#import-submit"))[0], folder: await folderBox("#import-review", "folder-2") };
expect("import review: shift-click leaves out the range, and the rows, the folder's mixed checkbox and the store button follow", JSON.stringify(checks.importTicks.picks) === JSON.stringify([
  ["import-groq-pick", false], ["import-mistral-pick", false], ["import-openai-pick", false], ["import-pydantic-ai-gateway-pick", true],
  ["import-zai-coding-plan-pick", true], ["import-zai-coding-plan-backup-pick", true]])
  && checks.importTicks.status.slice(0, 3).every((t) => t === "Left out.") && checks.importTicks.submit === "Store 3 credentials" && checks.importTicks.folder?.mixed, checks.importTicks);
await page.click("#import-submit");
await tapApprove("Passkey tap 1 of 2");
await page.waitForSelector('#tap[open] .tap-step:has-text("Passkey tap 2 of 2")', { timeout: 15000 });
await page.click("#tap-approve");
await page.waitForSelector("#import-done:not([hidden]) .banner", { timeout: 15000 });
const afterGateway = (await vaultRead("/v1/credentials")).credentials;
const [gwId, zaiId, zaiBackupId] = checks.gatewayReview.ids.slice(3);
const gatewayStored = afterGateway.find((c) => c.id === gwId);
const gatewayLines = await copyWith("Copy the placeholder lines");
expect("import: the gateway key is stored on the staging host only, and its placeholder names that region", gatewayStored
  && gatewayStored.allow.length === 1 && gatewayStored.allow[0].host === "gateway.pydantic.info" && JSON.stringify(gatewayStored.inject) === JSON.stringify([{ host: "gateway.pydantic.info", scheme: "bearer" }])
  // A put_many stores its items sorted by id, so the two Z.ai lines come in the order their random ids sort.
  && JSON.stringify(gatewayStored.env) === JSON.stringify(["PYDANTIC_AI_GATEWAY_API_KEY_STAGING"]) && JSON.stringify(gatewayLines.copied.split("\n").sort()) === JSON.stringify([
    `export PYDANTIC_AI_GATEWAY_API_KEY_STAGING=pylf_v1_staging_scro-${gwId}`, `export ZAI_CODING_PLAN_API_KEY=scro-${zaiId}`, `export ZAI_CODING_PLAN_BACKUP_KEY=scro-${zaiBackupId}`].sort())
  && !(await pageText()).includes(GATEWAY_KEY), [gatewayStored, gatewayLines, await text("#error"), await text(".dialog-error")]);
expect("import: the second import's folder is folder-2, and each credential has its own placeholder and the label its row kept", JSON.stringify([gwId, zaiId, zaiBackupId]
  .map((id) => afterGateway.find((c) => c.id === id)).map((c) => c && [c.folder, c.placeholder, c.label])) === JSON.stringify([["folder-2", `pylf_v1_staging_scro-${gwId}`, ""],
  ["folder-2", `scro-${zaiId}`, ""], ["folder-2", `scro-${zaiBackupId}`, "zai-coding-plan-backup"]]), afterGateway);
await back("#credential-dialog");

// ---- a token's credential editor: range ticks, then the setup command for the new list ----
await page.click('#nav a[href="#tokens"]');
await rowAction("#token-list li:has-text('laptop-claude')", "Edit credentials");
await page.waitForSelector("#edit-token-dialog[open]");
const edit = "#edit-token-credentials";
const editBefore = await looseTicks(edit);
// The token's own credential is the first loose one; the range runs over the three after it and back.
checks.editTicks = await rangeClicks(edit, [[2, false], [4, true, "label"], [3, true], [2, false]]);
expect("token editor: shift-click ticks a range and clears it back; the token's own credential stays", editBefore.length >= 4 && editBefore[0][0] === "github-octo"
  && rangeHolds(checks.editTicks) && checks.editTicks[1].got.slice(1, 4).every(Boolean) && JSON.stringify(checks.editTicks.at(-1).got) === JSON.stringify(ticked(editBefore)),
  [editBefore, checks.editTicks]);
// The folder's checkbox ticks every credential in the folder, hidden as they are.
await page.click(`${edit} .folder-group:has(.folder-name:text-is("folder-2")) input.folder-box`);
checks.editFolder = { box: await folderBox(edit, "folder-2"), picked: await page.evaluate((x) => [...document.querySelectorAll(`${x} input[name=credential]:checked`)].map((i) => i.value), edit) };
expect("token editor: a folder's checkbox ticks its credentials", checks.editFolder.box?.checked && !checks.editFolder.box.mixed
  && [gwId, zaiId, zaiBackupId].every((id) => checks.editFolder.picked.includes(id)), checks.editFolder);
await page.click("#edit-token-form button[type=submit]");
await page.waitForSelector("#tap[open] label.confirm input");
await page.check("#tap label.confirm input");
await page.click("#tap-approve");
await page.waitForSelector("#setup-dialog[open]", { timeout: 15000 });
checks.changedPickUp = await text("#setup-dialog-body > p:not(.banner):not(.hint)");
expect("token editor: the done dialog says the machine picks the change up at its next scro run, the setup command folded for an older CLI",
  checks.changedPickUp.some((t) => /picks it up at its next scro run, or with scro setup env there\./.test(t)) && !(await page.evaluate(() => document.getElementById("setup-older-cli").open)), checks.changedPickUp);
await page.click("#setup-older-cli summary");
const changedCopy = await copyWith("Copy the setup command");
expect("token editor: after the change, the setup command keeps the proxy line and sets each credential's own placeholder", changedCopy.copied.startsWith(keptHead)
  && envBody(changedCopy.copied).includes(`export PYDANTIC_AI_GATEWAY_API_KEY_STAGING=pylf_v1_staging_scro-${gwId}`)
  && envBody(changedCopy.copied).includes(`export ZAI_CODING_PLAN_BACKUP_KEY=scro-${zaiBackupId}`)
  && new RegExp(`laptop-claude now uses github-octo, (\\S+, )*${gwId}`).test((await text("#setup-dialog .banner.ok"))[0]),
  [changedCopy, await text("#setup-dialog .banner.ok")]);
await capture("token-credentials-changed");
await page.keyboard.press("Escape");
const changedRun = agentShell("bash", `${changedCopy.copied}\n. "$HOME/.config/scro/env.laptop-claude"\nprintf '%s\\n' "$PYDANTIC_AI_GATEWAY_API_KEY_STAGING" "$HTTPS_PROXY"`);
expect("token editor: the command adds the placeholder to laptop-claude's env file and keeps its proxy line, and leaves the other agent's env file as it was",
  changedRun.status === 0 && changedRun.err === "" && changedRun.out === `${besideHints("laptop-claude", false)}pylf_v1_staging_scro-${gwId}\n${claudeProxy.slice("export HTTPS_PROXY=".length)}\n`
  && readFileSync(claudeEnv, "utf8").split("\n")[0] === claudeProxy && readFileSync(ENV_FILE, "utf8").split("\n")[0] === proxyLine,
  [changedRun, readFileSync(ENV_FILE, "utf8").split("\n")[0] === proxyLine]);

// ---- folders on the credentials screen: collapsed, renamed, moved into, kept by a Replace ----
const credsNow = async (...ids) => {
  const all = (await vaultRead("/v1/credentials")).credentials;
  return ids.map((id) => all.find((c) => c.id === id)).map((c) => c && [c.id, c.folder, c.placeholder]);
};
const folderRow = (name) => `#credential-list > li.folder-row:has(.folder-name:text-is("${name}"))`;
await page.goto("about:blank");
await page.goto("https://broker.test/#credentials");
await page.waitForSelector("#credential-list li");
checks.credentialFolders = await page.evaluate(() => [...document.querySelectorAll("#credential-list > li")].map((li) => (li.classList.contains("folder-row")
  ? [li.querySelector(".folder-name").textContent, li.querySelector(".folder-items").hidden, li.querySelectorAll(".folder-items > li").length]
  : li.querySelector(".item-title").textContent)));
expect("credentials: each folder collapsed with its credentials, in order, and the loose ones after", JSON.stringify(checks.credentialFolders.slice(0, 2)) === JSON.stringify([["folder-1", true, 1], ["folder-2", true, 3]])
  && checks.credentialFolders.slice(2).every((x) => typeof x === "string") && checks.credentialFolders.length > 4, checks.credentialFolders);
await page.click(`${folderRow("folder-2")} .folder-toggle`);
checks.folderShown = await page.evaluate(() => [...document.querySelectorAll("#credential-list .folder-row:nth-child(2) .folder-items .item-title")].map((x) => x.textContent));
expect("credentials: Show opens the folder", JSON.stringify([...checks.folderShown].sort()) === JSON.stringify([gwId, zaiId, zaiBackupId].sort())
  && (await page.getAttribute(`${folderRow("folder-2")} .folder-toggle`, "aria-expanded")) === "true", checks.folderShown);
await capture("credentials-folders");
await page.click(`${folderRow("folder-2")} .folder-items button.row-open`);
await page.waitForSelector("#info-dialog[open]");
await capture("credential-info");
await back("#info-dialog");
// Rename is one tap over every credential of the folder.
await page.click(`${folderRow("folder-1")} .folder-head button[aria-label^="Rename"]`);
await page.waitForSelector("#folder-dialog[open]");
expect("folder rename: no credential list, the name to edit", !(await visible("#folder-pick")) && (await page.inputValue("#folder-field")) === "folder-1", await text("#folder-dialog-title"));
await page.fill("#folder-field", " anthropic keys ");
await page.click("#folder-submit");
await page.waitForSelector("#tap[open]");
checks.renameTap = await page.evaluate(() => [...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent]));
expect("folder rename: the tap signs credential.set_folder for its credentials", (await text("#tap-title"))[0] === "Rename the folder folder-1 to anthropic keys"
  && checks.renameTap.some(([k, val]) => k === "Action" && val === "credential.set_folder") && checks.renameTap.some(([k, val]) => k === "Credentials" && val === `${anthropicId} leaves folder-1`)
  && checks.renameTap.some(([k, val]) => k === "Folder" && val === "anthropic keys"), checks.renameTap);
await page.click("#tap-approve");
await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
expect("folder rename: stored", JSON.stringify(await credsNow(anthropicId)) === JSON.stringify([[anthropicId, "anthropic keys", `scro-${anthropicId}`]]), [await credsNow(anthropicId), await text("#error")]);
// A row's folder icon opens the dialog for that credential alone: its
// destination is a folder, a new folder by name, or No folder.
await page.evaluate((id) => {
  const li = [...document.querySelectorAll("#credential-list li:not(.folder-row)")].find((x) => x.querySelector(".item-title")?.textContent.includes(id));
  if (li.closest(".folder-items")?.hidden) li.closest(".folder-group").querySelector(".folder-toggle").click();
}, intakeOpenAI);
await page.click(`#credential-list li:not(.folder-row):has(.item-title:has-text("${intakeOpenAI}")) button[aria-label^="Move"]`);
await page.waitForSelector("#folder-dialog[open]");
// folderChoices reads the open folder dialog's destinations as [title, disabled].
const folderChoices = () => page.evaluate(() => [...document.querySelectorAll("#folder-choices input[name=destination]")]
  .map((i) => [i.closest("label").querySelector(".choice-title").textContent, i.disabled]));
checks.folderNew = { choices: await folderChoices(), field: await visible("#folder-field"), submit: await enabled("#folder-submit") };
await page.click('#folder-choices .choice-title:text-is("New folder")');
checks.folderNew.typing = { field: await visible("#folder-field"), submit: await enabled("#folder-submit") };
await page.fill("#folder-field", "work");
checks.folderNew.named = await enabled("#folder-submit");
expect("folder move: the existing folders, No folder (its place now, so off) and New folder are the choices; Move waits for a destination, and New folder for its name",
  JSON.stringify(checks.folderNew.choices) === JSON.stringify([["anthropic keys", false], ["folder-2", false], ["No folder", true], ["New folder", false]])
  && !checks.folderNew.field && !checks.folderNew.submit && checks.folderNew.typing.field && !checks.folderNew.typing.submit && checks.folderNew.named, checks.folderNew);
await capture("folder-move");
await page.click("#folder-submit");
await tapApprove();
await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
// The audit list follows the refresh after the flow.
const moveAudit = await settle(() => text("#audit-list li"), (t) => t.some((x) => /Credentials moved/.test(x) && x.includes(`${intakeOpenAI} to work`)));
await page.goto(`https://broker.test/#audit`);
await page.waitForSelector("#audit:not([hidden]) #audit-list li");
await page.waitForTimeout(300);
await capture("audit-log");
await page.goto(`https://broker.test/#credentials`);
await page.waitForSelector("#credentials:not([hidden]) #credential-list li");
await page.waitForTimeout(300);
expect("folder move: the OpenAI credential is in work, and the audit log says so", JSON.stringify(await credsNow(intakeOpenAI)) === JSON.stringify([[intakeOpenAI, "work", `scro-${intakeOpenAI}`]])
  && moveAudit.ok, [await credsNow(intakeOpenAI), moveAudit.last]);

// A person on a phone adds one credential to a folder that holds others: the
// credential's folder icon, a tap on the folder, the passkey. The folder
// keeps every credential it held, and nothing else leaves a folder.
{
  const inFolder2 = async () => (await vaultRead("/v1/credentials")).credentials.filter((c) => c.folder === "folder-2").map((c) => c.id).sort();
  const before = await inFolder2();
  // openFolderIcon taps github-octo's folder icon, showing its folder first.
  const openFolderIcon = async () => {
    await page.evaluate(() => {
      const li = [...document.querySelectorAll("#credential-list li:not(.folder-row)")].find((x) => x.querySelector(".item-title")?.textContent === "github-octo");
      if (li.closest(".folder-items")?.hidden) li.closest(".folder-group").querySelector(".folder-toggle").click();
    });
    await page.click('#credential-list li:not(.folder-row):has(.item-title:text-is("github-octo")) button[aria-label^="Move"]');
  };
  const phone = () => page.setViewportSize({ width: 390, height: 844 });
  await phone();
  await openFolderIcon();
  await page.waitForSelector("#folder-dialog[open]");
  checks.folderOne = await page.evaluate(() => {
    const shown = (e) => e.checkVisibility();
    const controls = [...document.querySelectorAll("#folder-form input, #folder-form button")].filter(shown);
    return {
      title: document.getElementById("folder-dialog-title").textContent,
      first: controls[0]?.name,
      boxes: controls.filter((e) => e.type === "checkbox").length,
      named: [...document.querySelectorAll("#folder-dialog *")].filter((e) => shown(e) && e.children.length === 0 && e.textContent === "folder-2").map((e) => e.closest("fieldset")?.id),
      submit: !document.getElementById("folder-submit").disabled,
    };
  });
  checks.folderOne.choices = await folderChoices();
  await capture("folder-move-one");
  await phone();
  await page.click('#folder-dialog :text-is("folder-2")');
  checks.folderOne.picked = { on: await enabled("#folder-submit"), label: (await text("#folder-submit"))[0] };
  await page.click("#folder-submit");
  await page.waitForSelector("#tap[open]");
  checks.folderOne.tap = { title: (await text("#tap-title"))[0], rows: await page.evaluate(() => [...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent])) };
  await capture("folder-move-one-tap");
  await phone();
  await page.click("#tap-approve");
  await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
  checks.folderOne.notice = (await text("#notice"))[0];
  checks.folderOne.after = await inFolder2();
  expect("folder move on a phone: the folder icon's dialog leads with the destinations, ticks no other credential, and the folder tapped is the destination",
    checks.folderOne.title === "Move github-octo to a folder" && checks.folderOne.first === "destination" && checks.folderOne.boxes === 0
    && JSON.stringify(checks.folderOne.named) === JSON.stringify(["folder-destination"]) && !checks.folderOne.submit
    && checks.folderOne.picked.on && checks.folderOne.picked.label === "Move to folder-2"
    && JSON.stringify(checks.folderOne.choices) === JSON.stringify([["anthropic keys", false], ["folder-2", false], ["work", false], ["No folder", true], ["New folder", false]]), checks.folderOne);
  expect("folder move on a phone: the tap states the folder first and moves github-octo alone; the folder keeps all it held",
    checks.folderOne.tap.title === "Move to the folder folder-2" && JSON.stringify(checks.folderOne.tap.rows) === JSON.stringify([["Folder", "folder-2"], ["Action", "credential.set_folder"], ["Credentials", "github-octo"]])
    && checks.folderOne.notice === "Moved github-octo to the folder folder-2." && JSON.stringify(checks.folderOne.after) === JSON.stringify([...before, "github-octo"].sort()), checks.folderOne);

  // Pick more credentials opens the list on purpose. A folder's checkbox in
  // it ticks credentials and never picks the destination.
  await openFolderIcon();
  await page.waitForSelector("#folder-dialog[open]");
  checks.folderMany = { choices: await folderChoices() };
  await page.click("#folder-more");
  checks.folderMany.title = (await text("#folder-dialog-title"))[0];
  checks.folderMany.open = { choices: await folderChoices(), list: await visible("#folder-credentials"), legends: await text("#folder-form legend") };
  await page.click('#folder-credentials .folder-group:has(.folder-name:text-is("folder-2")) label.check');
  checks.folderMany.boxTicks = { picked: await page.evaluate(() => [...document.querySelectorAll("#folder-credentials input[name=credential]:checked")].map((i) => i.value).sort()),
    label: await page.locator('#folder-credentials .folder-group:has(.folder-name:text-is("folder-2")) label.check').first().innerText(), submit: await enabled("#folder-submit") };
  await page.click('#folder-credentials .folder-group:has(.folder-name:text-is("folder-2")) label.check');
  await page.click('#folder-choices .choice-title:text-is("No folder")');
  checks.folderMany.noneTicked = { on: await enabled("#folder-submit"), label: (await text("#folder-submit"))[0] };
  await page.click('#folder-credentials .folder-group:has(.folder-name:text-is("folder-2")) .folder-toggle');
  await page.click('#folder-credentials label.check:has(input[value="github-octo"])');
  checks.folderMany.label = (await text("#folder-submit"))[0];
  await capture("folder-move-many");
  await phone();
  await page.click("#folder-submit");
  await page.waitForSelector("#tap[open]");
  checks.folderMany.tap = { title: (await text("#tap-title"))[0], rows: await page.evaluate(() => [...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent])) };
  await capture("folder-move-many-tap");
  await phone();
  await page.click("#tap-approve");
  await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
  checks.folderMany.after = await inFolder2();
  expect("folder move: Pick more credentials opens the list under its own legend, frees the credential's folder as a destination, and a folder's checkbox there leaves Move waiting for a destination",
    JSON.stringify(checks.folderMany.choices.find(([t]) => t === "folder-2")) === JSON.stringify(["folder-2", true]) && checks.folderMany.title === "Move credentials to a folder"
    && JSON.stringify(checks.folderMany.open.choices.find(([t]) => t === "folder-2")) === JSON.stringify(["folder-2", false]) && checks.folderMany.open.list
    && JSON.stringify(checks.folderMany.open.legends) === JSON.stringify(["Move to", "Credentials to move"])
    && JSON.stringify(checks.folderMany.boxTicks.picked) === JSON.stringify(checks.folderOne.after) && /^Every one in folder-2/.test(checks.folderMany.boxTicks.label) && !checks.folderMany.boxTicks.submit, checks.folderMany);
  expect("folder move: Move stays off with no credential ticked, then names the destination, and the tap of a move to No folder states it first and names the credential that leaves its folder",
    !checks.folderMany.noneTicked.on && checks.folderMany.noneTicked.label === "Move"
    && checks.folderMany.label === "Move 1 credential to No folder" && checks.folderMany.tap.title === "Move to No folder"
    && JSON.stringify(checks.folderMany.tap.rows) === JSON.stringify([["Folder", "No folder"], ["Action", "credential.set_folder"], ["Credentials", "github-octo leaves folder-2"]])
    && JSON.stringify(checks.folderMany.after) === JSON.stringify(before), checks.folderMany);
  await page.setViewportSize({ width: 1280, height: 900 });
}

// Creating a new folder updates #credential-list and #folder-choices
// immediately before the confirming GET /v1/credentials refresh returns, and
// a later GET /v1/credentials response refreshes an already-open folder
// dialog in place without losing the user's choice or typed folder name.
{
  const newFolder = "instant-sync-folder";
  const liveFolder = "external-refresh-folder";
  let releaseCreds = null;
  let heldGate = null;
  let heldCount = 0;
  let markHeld = null;
  const credsRoute = async (route) => {
    if (heldGate && route.request().method() === "GET") {
      heldCount += 1;
      const gate = heldGate;
      if (markHeld) {
        markHeld();
        markHeld = null;
      }
      await gate;
      const body = await vaultRead("/v1/credentials");
      body.credentials = body.credentials.map((c) => (c.id === intakeOpenAI ? { ...c, folder: liveFolder } : c));
      await route.fulfill({ status: 200, contentType: "application/json", json: body });
      return;
    }
    await route.continue();
  };
  const credsURL = "https://broker.test/v1/credentials";
  await setRoute(credsURL, credsRoute);
  try {
    const sawHeld = new Promise((resolve) => { markHeld = resolve; });
    heldGate = new Promise((resolve) => { releaseCreds = resolve; });

    await page.click('#credential-list li:not(.folder-row):has(.item-title:text-is("github-octo")) button[aria-label^="Move"]');
    await page.waitForSelector("#folder-dialog[open]");
    await page.click('#folder-choices .choice-title:text-is("New folder")');
    await page.fill("#folder-field", newFolder);
    await page.click("#folder-submit");
    await tapApprove();
    await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
    await sawHeld;

    const listFoldersBeforeRefresh = await page.evaluate(() => [...document.querySelectorAll("#credential-list .folder-name")].map((e) => e.textContent));
    await page.evaluate((id) => {
      const li = [...document.querySelectorAll("#credential-list li:not(.folder-row)")].find((x) => x.querySelector(".item-title")?.textContent.includes(id));
      if (li?.closest(".folder-items")?.hidden) li.closest(".folder-group").querySelector(".folder-toggle").click();
    }, intakeOpenAI);
    await page.click(`#credential-list li:not(.folder-row):has(.item-title:has-text("${intakeOpenAI}")) button[aria-label^="Move"]`);
    await page.waitForSelector("#folder-dialog[open]");
    const choicesBeforeRefresh = await folderChoices();

    expect("folder state sync: new folder appears immediately in credential list and folder picker before GET /v1/credentials completes",
      heldCount > 0
      && listFoldersBeforeRefresh.includes(newFolder)
      && choicesBeforeRefresh.some(([name, disabled]) => name === newFolder && !disabled),
      { heldCount, listFoldersBeforeRefresh, choicesBeforeRefresh });

    // Select New folder and type a name, then let the held GET /v1/credentials
    // return an extra folder while the dialog stays open.
    await page.click('#folder-choices .choice-title:text-is("New folder")');
    await page.fill("#folder-field", "draft-typed");
    heldGate = null;
    releaseCreds();
    releaseCreds = null;

    const choicesAfterLiveRefresh = await settle(
      () => page.evaluate(() => ({
        choices: [...document.querySelectorAll("#folder-choices input[name=destination]")].map((i) => i.closest("label").querySelector(".choice-title").textContent),
        dest: document.querySelector("#folder-choices input[name=destination]:checked")?.value || "",
        typed: document.getElementById("folder-field").value,
      })),
      (s) => s.choices.includes(liveFolder),
      { timeout: 15000 },
    );
    expect("folder state sync: open folder dialog refreshes choices in place while preserving New folder selection and typed name",
      choicesAfterLiveRefresh.ok
      && choicesAfterLiveRefresh.last.dest === "new"
      && choicesAfterLiveRefresh.last.typed === "draft-typed",
      choicesAfterLiveRefresh);

    await clearRoute(credsURL);
    await page.click("#folder-dialog .view-back");
    await page.waitForSelector("#folder-dialog", { state: "hidden" });

    // Restore github-octo to No folder; the confirming refresh restores intakeOpenAI to work.
    await page.evaluate((id) => {
      const li = [...document.querySelectorAll("#credential-list li:not(.folder-row)")].find((x) => x.querySelector(".item-title")?.textContent === id);
      if (li?.closest(".folder-items")?.hidden) li.closest(".folder-group").querySelector(".folder-toggle").click();
    }, "github-octo");
    await page.click('#credential-list li:not(.folder-row):has(.item-title:text-is("github-octo")) button[aria-label^="Move"]');
    await page.waitForSelector("#folder-dialog[open]");
    await page.click('#folder-choices .choice-title:text-is("No folder")');
    await page.click("#folder-submit");
    await tapApprove();
    await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
    const listAfterCleanup = await settle(
      () => page.evaluate(() => [...document.querySelectorAll("#credential-list .folder-name")].map((e) => e.textContent)),
      (names) => !names.includes(newFolder) && !names.includes(liveFolder),
      { timeout: 15000 },
    );
    expect("folder state sync cleanup: emptied folder disappears immediately and confirming refresh restores server folders",
      listAfterCleanup.ok, listAfterCleanup);
  } finally {
    heldGate = null;
    if (releaseCreds) releaseCreds();
    await clearRoute(credsURL).catch(() => {});
  }
}

// ---- search bar on the credentials screen ----
{
  const stored = (await vaultRead("/v1/credentials")).credentials;
  const totalCreds = stored.length;
  const labeledCred = stored.find((c) => c.label);
  const envCred = stored.find((c) => (c.env || []).length > 0);
  const visibleIds = () => page.evaluate(() => [...document.querySelectorAll("#credential-list li:not(.folder-row):not(.empty) .item-title")].map((x) => x.textContent));
  const filterMeta = await page.evaluate(() => {
    const inp = document.getElementById("credential-filter");
    const live = document.getElementById("credential-filter-count");
    return {
      visible: Boolean(inp && inp.checkVisibility()),
      label: inp?.labels?.[0]?.textContent?.trim() || "",
      liveRole: live?.getAttribute("role") || "",
    };
  });
  expect("credential search: input has a label and live status count", filterMeta.visible && filterMeta.label.length > 0 && filterMeta.liveRole === "status", filterMeta);

  // Match by folder (auto-expands matching collapsed folder).
  await page.fill("#credential-filter", "ANTHROPIC KEYS");
  const byFolder = await page.evaluate(() => ({
    ids: [...document.querySelectorAll("#credential-list li:not(.folder-row):not(.empty) .item-title")].map((x) => x.textContent),
    expanded: document.querySelector("#credential-list .folder-row .folder-toggle")?.getAttribute("aria-expanded"),
    itemsHidden: document.querySelector("#credential-list .folder-row .folder-items")?.hidden,
  }));
  const folderLive = await settle(() => page.evaluate(() => document.getElementById("credential-filter-count").textContent), (t) => t === "1 credential matches.");
  expect("credential search: matches folder case-insensitively, expands folder and updates live count",
    JSON.stringify(byFolder.ids) === JSON.stringify([anthropicId]) && byFolder.expanded === "true" && byFolder.itemsHidden === false && folderLive.ok,
    { byFolder, folderLive });

  // Match by host.
  await page.fill("#credential-filter", "api.openai.com");
  const byHost = await visibleIds();
  expect("credential search: matches host", byHost.includes(intakeOpenAI) && byHost.length < totalCreds, byHost);

  // Match by placeholder name (env var).
  if (envCred) {
    await page.fill("#credential-filter", envCred.env[0].toLowerCase());
    const byEnv = await visibleIds();
    expect("credential search: matches placeholder name case-insensitively", byEnv.includes(envCred.id), { env: envCred.env[0], byEnv });
  }

  // Match by label.
  if (labeledCred) {
    await page.fill("#credential-filter", labeledCred.label.toUpperCase());
    const byLabel = await visibleIds();
    expect("credential search: matches label case-insensitively", byLabel.includes(labeledCred.id), { label: labeledCred.label, byLabel });
  }

  // Match by service (several items including an expanded folder) and capture phone/desktop light/dark screenshots.
  await page.fill("#credential-filter", "zai");
  const byService = await visibleIds();
  const multiLive = await settle(() => page.evaluate(() => document.getElementById("credential-filter-count").textContent), (t) => /^\d+ credentials match\.$/.test(t));
  expect("credential search: matches service and announces count", byService.includes(zaiId) && byService.includes(zaiBackupId) && multiLive.ok, { byService, multiLive });
  await capture("credentials-search");

  // No match shows empty message and Clear search button.
  await page.fill("#credential-filter", "no-such-cred-xyz");
  const emptyMsg = await page.evaluate(() => document.querySelector("#credential-list li.empty p")?.textContent || "");
  const emptyLive = await settle(() => page.evaluate(() => document.getElementById("credential-filter-count").textContent), (t) => t === "No credentials match.");
  expect("credential search: says when nothing matches", emptyMsg === "No credentials match “no-such-cred-xyz”." && emptyLive.ok, { emptyMsg, emptyLive });
  await capture("credentials-search-empty");

  // Clear search button restores full list and focuses input.
  await page.click("#credential-list li.empty button");
  const cleared = await page.evaluate(() => ({
    val: document.getElementById("credential-filter").value,
    focused: document.activeElement === document.getElementById("credential-filter"),
    rows: document.querySelectorAll("#credential-list li:not(.folder-row):not(.empty)").length,
  }));
  const clearedLive = await settle(() => page.evaluate(() => document.getElementById("credential-filter-count").textContent), (t) => t === `Showing all ${totalCreds} credentials.`);
  expect("credential search: Clear search restores full list, focuses input and announces",
    cleared.val === "" && cleared.focused && cleared.rows === totalCreds && clearedLive.ok, { cleared, clearedLive });

  // Escape clears a typed query.
  await page.fill("#credential-filter", "work");
  await page.keyboard.press("Escape");
  const escVal = await page.inputValue("#credential-filter");
  expect("credential search: Escape clears query", escVal === "" && (await visibleIds()).length === totalCreds, escVal);
}

// Store a key (#key-view): navigable view (not a modal), lists existing folders in #key-folder,
// lets the person scroll to both #key-folder and #key-store on a 390 x 844 phone, and stores into that folder.
const folderOffer = await sendOffer("typesafe", "ts_browser_check_folder_offer_0000", { env: ["TYPESAFE_FOLDER_API_KEY"] });
await openLink(`#offer=${folderOffer.id}`);
await keyAt("ready");
await page.waitForFunction(() => !document.getElementById("key-store").disabled, null, { timeout: 15000 });
await page.setViewportSize({ width: 390, height: 844 });
await page.click("#key-main details.more > summary");
await page.selectOption("#key-folder", "work");
await page.locator("#key-store").scrollIntoViewIfNeeded();
await capture("key-offer-folders");
checks.keyViewFolders = await page.evaluate(() => {
  const view = document.getElementById("key-view");
  const sel = document.getElementById("key-folder");
  const btn = document.getElementById("key-store");
  const br = btn.getBoundingClientRect();
  const sr = sel.getBoundingClientRect();
  return {
    tag: view.tagName,
    options: [...sel.options].map((o) => o.value),
    selected: sel.value,
    folderVisible: sr.height > 0 && sr.width > 0,
    storeInViewport: br.top >= 0 && br.bottom <= window.innerHeight + 1,
  };
});
// Verify Back button closes the navigable view, then re-open and store into folder "work" so no extra waiting item remains.
await page.click("#key-view-back");
await page.waitForSelector("#key-view[hidden]", { state: "attached" });
await openLink(`#offer=${folderOffer.id}`);
await keyAt("ready");
await page.click("#key-main details.more > summary");
await page.selectOption("#key-folder", "work");
await page.waitForFunction(() => !document.getElementById("key-store").disabled, null, { timeout: 15000 });
await page.click("#key-store");
await keyAt("done");
const folderOfferRes = await agentJSON("/v1/credential-offers/result", { offer_id: folderOffer.id });
const folderStored = await storedCredential(folderOfferRes.body.credential_id);
expect("store a key: navigable section view lists existing folders, keeps #key-folder and #key-store reachable on phone, and stores into the chosen folder",
  checks.keyViewFolders.tag === "SECTION"
  && JSON.stringify(checks.keyViewFolders.options) === JSON.stringify(["", "anthropic keys", "folder-2", "work"])
  && checks.keyViewFolders.selected === "work"
  && checks.keyViewFolders.folderVisible
  && checks.keyViewFolders.storeInViewport
  && folderStored?.folder === "work", [checks.keyViewFolders, folderStored]);
await page.click('#key-done button:has-text("Done")');
await page.waitForSelector("#key-view[hidden]", { state: "attached" });
await page.setViewportSize({ width: 1280, height: 900 });
// A Replace keeps the id, the folder and the placeholder.
await page.click(`${folderRow("anthropic keys")} .folder-toggle`);
await rowAction(`#credential-list li:has(.item-title:text-is("${anthropicId}"))`, "Edit secret");
await page.waitForSelector("#credential-form:not([hidden])");
await page.fill("#cred-secret", "sk-ant-browser-check-replace-0000");
await page.click("#credential-form button[type=submit]");
await tapApprove("Passkey tap 1 of 2");
await page.waitForSelector('#tap[open] .tap-step:has-text("Passkey tap 2 of 2")', { timeout: 15000 });
checks.replaceTap = await page.evaluate(() => [...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent]));
await page.click("#tap-approve");
await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
expect("Replace: the put resends the folder and the placeholder under the same id", JSON.stringify(await credsNow(anthropicId)) === JSON.stringify([[anthropicId, "anthropic keys", `scro-${anthropicId}`]])
  && checks.replaceTap.some(([k, val]) => k === "Folder" && val === "anthropic keys") && checks.replaceTap.some(([k, val]) => k === "Placeholder" && val === `scro-${anthropicId}`), [await credsNow(anthropicId), checks.replaceTap]);
expect("Replace: the tap signs that it replaces and names the stored credential (C129, C149)", checks.replaceTap.some(([k, val]) => k === "Replaces" && val === `yes: the stored credential ${anthropicId}, whose id and label stay`)
  && checks.replaceTap.some(([k, val]) => k === "Stored now" && new RegExp(`^the credential ${anthropicId}, no gate, updated .+\\. (No machine uses it\\.|Used by \\S.*\\.)$`).test(val)), checks.replaceTap);

// ---- a .env import joins an AWS key pair from one file ----
await page.goto("about:blank");
await page.goto("https://broker.test/#credentials");
await page.waitForSelector("#credential-list li");
await page.click("#credential-add");
await page.waitForSelector("#credential-choices [data-choice=dotenv]");
await page.click("#credential-choices [data-choice=dotenv]");
const AWS_IMPORT = { id: "AKIAIMPORTBROWSER000", secret: "import/browser/check/secret/access/key/00" };
await page.fill("#import-text", [`AWS_SECRET_ACCESS_KEY=${AWS_IMPORT.secret}`, `AWS_ACCESS_KEY_ID=${AWS_IMPORT.id}`, "AWS_REGION=eu-central-1"].join("\n"));
await page.click("#import-submit");
await page.waitForSelector("#import-review:not([hidden]) [data-preset=aws]");
checks.awsImport = await page.evaluate(() => ({
  meta: document.querySelector("#import-review [data-preset=aws] .meta").textContent,
  regions: document.getElementById("import-aws-regions").value,
  env: document.getElementById("import-aws-env").value,
  status: document.getElementById("import-aws-status").textContent,
  lede: document.querySelector("#import-review .import-section .hint").textContent,
  storeAs: [...document.querySelectorAll("#import-aws-id option")].map((o) => o.value),
}));
expect("import: AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY are one AWS credential, its region from AWS_REGION", /AWS_ACCESS_KEY_ID, line 2; AWS_SECRET_ACCESS_KEY, line 1/.test(checks.awsImport.meta)
  && checks.awsImport.regions === "eu-central-1" && checks.awsImport.env === "AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY"
  && /an AWS key pair carries the aws gate/.test(checks.awsImport.lede), checks.awsImport);
expect("import: an AWS credential is only ever a new one, under an assigned id", checks.awsImport.storeAs.length === 1 && assigned("aws").test(checks.awsImport.storeAs[0])
  && ![awsId, intakeAws].includes(checks.awsImport.storeAs[0]) && /^new/.test(checks.awsImport.status) && await enabled("#import-submit"), checks.awsImport);
await capture("import-aws-review");
await page.click("#import-submit");
await tapApprove("Passkey tap 1 of 2");
await page.waitForSelector('#tap[open] .tap-step:has-text("Passkey tap 2 of 2")', { timeout: 15000 });
await page.click("#tap-approve");
await page.waitForSelector("#import-done:not([hidden]) .banner", { timeout: 15000 });
const awsImported = await storedCredential(checks.awsImport.storeAs[0]);
expect("import: the AWS key pair is stored with the AWS gate and group on the region's hosts", awsImported && awsImported.gate === "aws" && awsImported.group === "aws" && awsImported.inject.length === 9
  && awsImported.inject.every((i) => i.scheme === "sigv4") && awsImported.allow.some((r) => r.host === "bedrock-runtime.eu-central-1.amazonaws.com"), [awsImported, await text("#error"), await text(".dialog-error")]);
expect("import: no AWS key reaches the page", !(await pageText()).includes(AWS_IMPORT.secret) && !(await pageText()).includes(AWS_IMPORT.id), null);
await back("#credential-dialog");
// A file with a session token holds temporary keys: listed, not imported.
await page.click("#credential-add");
await page.waitForSelector("#credential-choices [data-choice=dotenv]");
await page.click("#credential-choices [data-choice=dotenv]");
await page.fill("#import-text", [`AWS_ACCESS_KEY_ID=ASIAIMPORTBROWSER000`, `AWS_SECRET_ACCESS_KEY=${AWS_IMPORT.secret}`, "AWS_SESSION_TOKEN=FwoGZXIvYXdzEBYaD"].join("\n"));
await page.click("#import-submit");
await page.waitForSelector("#import-review:not([hidden])");
checks.awsSession = await text("#import-review .import-item");
expect("import: a file with AWS_SESSION_TOKEN keeps its AWS keys out, and says why", !(await page.locator("#import-review [data-preset=aws]").count())
  && checks.awsSession.filter((t) => /also sets AWS_SESSION_TOKEN, so these keys are temporary/.test(t)).length === 2, checks.awsSession);
await page.keyboard.press("Escape");

// ---- a token with no credentials, for scro import (C138) ----
await page.goto("about:blank");
await page.goto("https://broker.test/#tokens");
await page.waitForSelector("#token-list li");
await page.click("#token-add");
await page.waitForSelector("#token-dialog[open]");
if (await visible("#token-draft-note")) await page.click("#token-draft-note button");
await page.fill("#token-agent", "laptop-import");
const tickAll = (on) => page.evaluate((v) => {
  for (const box of document.querySelectorAll("#token-credentials input[type=checkbox]")) {
    box.checked = v;
    box.dispatchEvent(new Event("change", { bubbles: true }));
  }
}, on);
await tickAll(true);
checks.noCredentialsNote = { before: await visible("#token-dialog .no-credentials") };
await tickAll(false);
checks.noCredentialsNote.after = await visible("#token-dialog .no-credentials");
checks.noCredentialsNote.text = (await text("#token-dialog .no-credentials"))[0];
expect("mint form: with no credential ticked, it says what the token reaches", !checks.noCredentialsNote.before && checks.noCredentialsNote.after
  && checks.noCredentialsNote.text === "No credentials: scro key import and blind tunnels only.", checks.noCredentialsNote);
await capture("mint-no-credentials");
// C179: the longest lifetime starts with an alert a day before; a lifetime under 3 d with none, and only alerts shorter than it are offered.
checks.mintAlerts = { longest: await ticks("#token-alert-choices") };
// 8 h, so the token gets Renew, which a token with more than half the longest lifetime left does not (C176).
await page.selectOption("#token-ttl", String(8 * 3600));
checks.mintAlerts.short = await ticks("#token-alert-choices");
expect("mint form: 30 d starts with the alert 1 d before; 8 h offers 4 h and 1 h, neither ticked (C179)",
  JSON.stringify(checks.mintAlerts) === JSON.stringify({ longest: [["259200", false], ["86400", true], ["14400", false], ["3600", false]], short: [["14400", false], ["3600", false]] }), checks.mintAlerts);
await page.click("#token-form button[type=submit]");
await page.waitForSelector("#tap[open]");
checks.mintAlerts.tapRow = await page.evaluate(() => [...document.querySelectorAll("#tap .facts-dl dt")].some((dt) => dt.textContent === "Expiry alerts"));
checks.noCredentialsTap = await page.evaluate(() => [...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent]).find(([k]) => k === "Credentials"));
await page.click("#tap-approve");
await page.waitForSelector("#minted:not([hidden])", { timeout: 15000 });
await page.waitForSelector(setupPre, { state: "attached", timeout: 10000 });
const importToken = (await vaultRead("/v1/tokens")).tokens.find((t) => t.agent_id === "laptop-import");
// The token list redraws after the flow, a little later than the minted token shows.
checks.noCredentialsRow = (await settle(() => page.evaluate(() => [...document.querySelectorAll("#token-list > li")]
  .find((li) => li.querySelector(".item-title .mono")?.textContent === "laptop-import")?.querySelector(".token-uses")?.textContent), Boolean)).last;
expect("token.mint with no alerts: the tap signs none and the token holds [] (C179)", !checks.mintAlerts.tapRow && JSON.stringify(importToken?.alerts_s) === "[]", [checks.mintAlerts, importToken]);
expect("token.mint with no credentials: the tap and the token row say what it reaches, and the token holds []", importToken && JSON.stringify(importToken.credentials) === "[]"
  && checks.noCredentialsTap?.[1] === "No credentials: scro key import and blind tunnels only" && checks.noCredentialsRow === "No credentials"
  && !envBody(await page.evaluate(() => document.querySelector('#minted pre[aria-label="Setup command for the machine: Env file only"]').textContent)).some((l) => /^export GH_TOKEN=/.test(l)),
  [importToken, checks.noCredentialsTap, checks.noCredentialsRow, await text("#error")]);
await page.click("#minted button:has-text('Done, hide the token')");
await rowAction("#token-list li:has-text('laptop-import')", "Edit credentials");
await page.waitForSelector("#edit-token-dialog[open]");
expect("token editor: a token with no credentials says so", await visible("#edit-token-dialog .no-credentials"), await text("#edit-token-dialog .no-credentials"));
await page.keyboard.press("Escape");

// ---- the machines that use a credential: one tap over credential.set_tokens for several tokens ----
const SHARED = "github-octo";
const usersOf = async () => (await vaultRead("/v1/tokens")).tokens.filter((t) => t.credentials.includes(SHARED)).map((t) => t.agent_id).sort();
// agentIn is the agent id in a token's name, which a label goes before: "Label (agent id)".
const agentIn = (name) => name.trim().replace(/^.*\(([^)]*)\)/, "$1");
const agentTicks = async () => Object.fromEntries((await page.evaluate(() => [...document.querySelectorAll("#agents-list label")].map((l) => [l.textContent, l.querySelector("input").checked])))
  .map(([name, on]) => [agentIn(name), on]));
const tickAgent = (agent) => page.click(`#agents-list label:has-text("${agent}") input`);
const openAgents = async () => {
  await page.click('#nav a[href="#credentials"]');
  await rowAction(ghRow(SHARED), "Machines that use it");
  await page.waitForSelector("#agents-dialog[open]");
};
const tapFacts = () => page.evaluate(() => [...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent.replace(/\s+/g, " ").trim()]));
const sharedBefore = await usersOf();
await openAgents();
checks.agentsDialog = { title: (await text("#agents-dialog-title"))[0], ticks: await agentTicks() };
expect("machines: the dialog lists every token, ticked where it uses the credential", checks.agentsDialog.title === `Machines that use ${SHARED}`
  && JSON.stringify(Object.entries(checks.agentsDialog.ticks).filter(([, on]) => on).map(([name]) => name).sort()) === JSON.stringify(sharedBefore)
  && ["laptop-codex", "laptop-import", "laptop-aws"].every((name) => checks.agentsDialog.ticks[name] === false), [checks.agentsDialog, sharedBefore]);
await tickAgent("laptop-import");
expect("machines: a token with no GitHub credential brings no second GitHub credential warning", !(await visible("#agents-github-warning")), await text("#agents-github-warning"));
await tickAgent("laptop-codex");
checks.agentsGithub = (await text("#agents-github-warning"))[0];
expect("machines: the second GitHub credential warning names only the token that has one", (await visible("#agents-github-warning")) && checks.agentsGithub.startsWith("laptop-codex already has a GitHub credential."), checks.agentsGithub);
await capture("credential-agents");
await back("#agents-dialog");
await page.click(`#credential-drafts button:has-text("Resume choosing the machines for ${SHARED}")`);
await page.waitForSelector("#agents-dialog[open]");
checks.agentsDraft = { ticks: await agentTicks(), note: (await text("#agents-draft-note p"))[0] };
expect("machines: closing keeps a draft that the credentials view resumes", checks.agentsDraft.ticks["laptop-import"] && checks.agentsDraft.ticks["laptop-codex"]
  && /^Restored your unsent draft/.test(checks.agentsDraft.note), checks.agentsDraft);
await page.click("#agents-form button[type=submit]");
await page.waitForSelector("#tap[open] .tap-danger");
checks.agentsTap = { title: (await text("#tap-title"))[0], danger: await text("#tap .tap-danger dt"), gain: (await text("#tap .tap-danger dd li")).map(agentIn), approve: await enabled("#tap-approve"), button: (await text("#tap-approve"))[0],
  unlocks: (await text("#tap"))[0].includes("Needs a passkey that unlocks:"), rows: await tapFacts(), sheet: await page.evaluate(() => document.getElementById("tap").classList.contains("as-sheet")) };
expect("machines: the tap names each machine that gains the credential in red and waits for the second confirmation and a passkey that unlocks",
  checks.agentsTap.title === `Change which machines use ${SHARED}` && JSON.stringify(checks.agentsTap.danger) === JSON.stringify(["Machines that gain it"])
  && JSON.stringify([...checks.agentsTap.gain].sort()) === JSON.stringify(["laptop-codex", "laptop-import"]) && !checks.agentsTap.approve && !checks.agentsTap.sheet && checks.agentsTap.unlocks
  && checks.agentsTap.button === "Change the machines with passkey" && checks.agentsTap.rows.some(([k, val]) => k === "Action" && val === "credential.set_tokens")
  && checks.agentsTap.rows.some(([k, val]) => k === "Credential" && val === SHARED) && checks.agentsTap.rows.some(([k, val]) => k === "Machines that gain it" && /laptop-import token \S+/.test(val))
  && !checks.agentsTap.rows.some(([k]) => k === "Machines that lose it"), checks.agentsTap);
await capture("credential-agents-tap");
await page.check("#tap label.confirm input");
await page.click("#tap-approve");
await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
// The browser sends a closed dialog's close event asynchronously, which drops the draft from the view.
await page.locator(`#credential-drafts button:has-text("Resume choosing the machines for ${SHARED}")`).waitFor({ state: "detached", timeout: 5000 });
checks.agentsAdded = { notice: (await text("#notice"))[0], users: await usersOf(),
  drafts: await page.locator(`#credential-drafts button:has-text("Resume choosing the machines for ${SHARED}")`).count() };
expect("machines: one tap gives the credential to both tokens, and the notice says when they get its placeholder names",
  JSON.stringify(checks.agentsAdded.users) === JSON.stringify([...sharedBefore, "laptop-codex", "laptop-import"].sort()) && /GH_TOKEN at their next scro run/.test(checks.agentsAdded.notice)
  && checks.agentsAdded.drafts === 0, checks.agentsAdded);
await page.click(`${ghRow(SHARED)} .row-open`);
await page.waitForSelector("#info-dialog[open]");
checks.agentsInfo = (await page.evaluate(() => {
  const dt = [...document.querySelectorAll("#info-dialog-body dt")].find((e) => e.textContent === "Machines that use it");
  return dt ? [...dt.nextElementSibling.querySelectorAll("li")].map((li) => li.textContent) : [];
})).map(agentIn);
expect("machines: the credential's details list the machines that use it", JSON.stringify([...checks.agentsInfo].sort()) === JSON.stringify(checks.agentsAdded.users), [checks.agentsInfo, checks.agentsAdded.users]);
await back("#info-dialog");
// A token that changed since the page read it: the proxy process refuses the
// whole change, and the dialog shows the token as it now is, with the ticks
// kept.
await setRoute("https://broker.test/v1/tokens", async (route) => {
  const real = await vaultRead("/v1/tokens");
  await route.fulfill({ json: { tokens: real.tokens.map((t) => (t.agent_id === "laptop-aws" ? { ...t, stamp: "0".repeat(32) } : t)) }, headers: { "cache-control": "no-store" } });
});
await page.goto("about:blank");
await page.goto("https://broker.test/#credentials");
await page.waitForSelector(ghRow(SHARED));
await openAgents();
await clearRoute("https://broker.test/v1/tokens");
await tickAgent("laptop-aws");
await tickAgent("laptop-codex");
await page.click("#agents-form button[type=submit]");
await page.waitForSelector("#agents-dialog .dialog-error:not([hidden])");
checks.agentsStale = { error: (await text("#agents-dialog .dialog-error p"))[0], ticks: await agentTicks(), users: await usersOf(), tap: await page.locator("#tap[open]").count() };
expect("machines: a token that changed since the page read it changes nothing, opens no tap and keeps the ticks", /machine token of laptop-aws changed or expired since the page read it; no machine changed/.test(checks.agentsStale.error)
  && checks.agentsStale.ticks["laptop-aws"] && !checks.agentsStale.ticks["laptop-codex"] && checks.agentsStale.tap === 0
  && JSON.stringify(checks.agentsStale.users) === JSON.stringify(checks.agentsAdded.users), checks.agentsStale);
await page.click("#agents-form button[type=submit]");
await page.waitForSelector("#tap[open] .tap-danger");
checks.agentsBoth = await tapFacts();
expect("machines: the tap names who gains the credential and who loses it", checks.agentsBoth.some(([k, val]) => k === "Machines that gain it" && /^laptop-aws token \S+$/.test(val))
  && checks.agentsBoth.some(([k, val]) => k === "Machines that lose it" && /^laptop-codex token \S+$/.test(agentIn(val))), checks.agentsBoth);
await page.check("#tap label.confirm input");
await page.click("#tap-approve");
await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
expect("machines: the second Save, on the tokens read again, goes through", JSON.stringify(await usersOf()) === JSON.stringify([...sharedBefore, "laptop-aws", "laptop-import"].sort())
  && /laptop-codex can no longer use github-octo\./.test((await text("#notice"))[0]), [await usersOf(), await text("#notice")]);
// Taking it from tokens only widens nothing: no red rows, no second confirmation, a sheet.
await openAgents();
await tickAgent("laptop-aws");
await tickAgent("laptop-import");
await page.click("#agents-form button[type=submit]");
await page.waitForSelector("#tap[open]");
checks.agentsRemoveTap = { danger: await page.locator("#tap .tap-danger").count(), approve: await enabled("#tap-approve"), sheet: await page.evaluate(() => document.getElementById("tap").classList.contains("as-sheet")), rows: await tapFacts() };
expect("machines: a change that only takes the credential away opens as a sheet with no second confirmation", checks.agentsRemoveTap.danger === 0 && checks.agentsRemoveTap.approve && checks.agentsRemoveTap.sheet
  && checks.agentsRemoveTap.rows.some(([k, val]) => k === "Machines that lose it" && /laptop-aws/.test(val) && /laptop-import/.test(val)), checks.agentsRemoveTap);
await capture("credential-agents-remove-tap");
await page.click("#tap-approve");
await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
checks.agentsAudit = await settle(() => text("#audit-list li"), (t) => t.some((x) => /Credential machines changed/.test(x) && /taken from/.test(x)));
expect("machines: the credential is back with the machines it had, and the audit log names the change", JSON.stringify(await usersOf()) === JSON.stringify(sharedBefore) && checks.agentsAudit.ok
  && checks.agentsAudit.last.some((x) => /Credential machines changed.*github-octo · given to laptop-aws · taken from laptop-codex/.test(x)), [await usersOf(), checks.agentsAudit.last.slice(0, 4)]);
// With token.set_credentials off, the pencil menu has no such item.
const agentsOffBase = await vaultRead("/v1/status");
await setRoute("https://broker.test/v1/status", (route) => route.fulfill({
  json: { ...agentsOffBase, token_set_credentials: "off" }, headers: { "cache-control": "no-store" } }));
await page.goto("about:blank");
await page.goto("https://broker.test/#credentials");
await page.waitForSelector(ghRow(SHARED));
await page.click(`${ghRow(SHARED)} details.row-menu > summary`);
await page.waitForSelector(".row-menu-list button");
checks.agentsOff = await text(".row-menu-list button");
expect("machines: with token.set_credentials off, the pencil menu has no Machines that use it", checks.agentsOff.includes("Edit rules") && !checks.agentsOff.includes("Machines that use it"), checks.agentsOff);
await clearRoute("https://broker.test/v1/status");
await page.goto("about:blank");
await page.goto("https://broker.test/#tokens");
await page.waitForSelector("#token-list li");
// Closing a dialog goes back through its history entry, the first time to the
// entry the page loaded with: the focus stays on the button that opened it.
const infoOpener = `#token-list li:has(#renew-${importToken.id}) .row-open`;
await page.click(infoOpener);
await page.waitForSelector("#info-dialog[open]");
await page.keyboard.press("Escape");
await settle(() => page.evaluate(() => !document.querySelector("dialog[open]") && !history.state?.layer), Boolean);
checks.infoClosed = await page.evaluate((sel) => document.activeElement === document.querySelector(sel) || document.activeElement?.outerHTML.slice(0, 80), infoOpener);
expect("dialogs: Escape closes one, and once the history is back the focus is on the button that opened it", checks.infoClosed === true, checks.infoClosed);

// ---- an SSH key sent with scro ssh key import (docs/design/ssh-keys.md) ----
// sshKeyFile is a P-384 private key file as ssh-keygen -m PEM writes it, with
// its authorized_keys line; explicit spells the curve out, as macOS does.
function sshKeyFile(explicit) {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-384", paramEncoding: explicit ? "explicit" : "named" });
  const spki = publicKey.export({ type: "spki", format: "der" });
  const string = (b) => Buffer.concat([Buffer.from([0, 0, b.length >> 8, b.length & 255]), b]);
  const blob = Buffer.concat(["ecdsa-sha2-nistp384", "nistp384"].map((s) => string(Buffer.from(s))).concat(string(spki.subarray(-97))));
  return { file: privateKey.export({ type: "sec1", format: "pem" }), line: `ecdsa-sha2-nistp384 ${blob.toString("base64")}` };
}
const sendSSHKey = (id, key, machines) => sendOffer("ssh", key.file, { gate: "ssh", label: id, for: machines, ssh: { credential_id: id, public_key: key.line } });
const openSSHOffer = async (fragment) => {
  await openLink(fragment);
  await page.waitForSelector("#ssh-offer-dialog[open]", { timeout: 15000 });
};
const sshTicks = () => page.evaluate(() => [...document.querySelectorAll("#ssh-offer-give input")].map((i) => [i.value, i.checked]));
const signedActions = [];
const recordAction = (req) => {
  if (req.method() === "POST" && new URL(req.url()).pathname === "/v1/actions") signedActions.push(JSON.parse(req.postData()).action);
};
page.on("request", recordAction);
{
  const wanted = ["laptop-codex", "laptop-import"];
  const wantedIds = (await vaultRead("/v1/tokens")).tokens.filter((t) => wanted.includes(t.agent_id)).map((t) => t.id).sort();
  const sshOffer = await sendSSHKey("ssh-two-machines", sshKeyFile(false), wanted);
  expect("ssh import: the agent host takes the offer", sshOffer.sent.status === 201, sshOffer.sent);
  await openSSHOffer(`#offer=${sshOffer.id}`);
  const shown = await sshTicks();
  expect("ssh import: the machines --for names are ticked, and the sender is not offered", wantedIds.length >= 2
    && JSON.stringify(shown.map(([id]) => id).sort()) === JSON.stringify(wantedIds) && shown.every(([, on]) => on), [wantedIds, shown]);
  await capture("ssh-key-import");
  await page.click("#ssh-offer-approve");
  await page.waitForSelector("#tap[open]");
  if (await page.locator("#tap label.confirm input").count()) await page.check("#tap label.confirm input");
  await page.click("#tap-approve");
  await page.waitForSelector("#ssh-offer-dialog", { state: "detached", timeout: 15000 });
  const added = signedActions.find((a) => a.kind === "credential.add" && a.id === "ssh-two-machines");
  const holders = (await vaultRead("/v1/tokens")).tokens.filter((t) => t.credentials.includes("ssh-two-machines")).map((t) => t.id).sort();
  expect("ssh import: the tap signs exactly the ticked machines' tokens", JSON.stringify(added?.tokens) === JSON.stringify(wantedIds)
    && JSON.stringify(holders) === JSON.stringify(wantedIds), [added, holders]);
  await openLink("#credentials");
  await page.waitForSelector(credRow("ssh-two-machines"));
  await rowAction(credRow("ssh-two-machines"), "Delete");
  await page.waitForSelector("#tap[open]");
  await page.click("#tap-approve");
  await page.waitForFunction(() => /ssh-two-machines/.test(document.getElementById("notice").textContent));

  const spelledOut = await sendSSHKey("ssh-explicit-curve", sshKeyFile(true), wanted);
  await openSSHOffer(`#offer=${spelledOut.id}`);
  await page.click("#ssh-offer-approve");
  await page.waitForSelector("#tap[open]");
  if (await page.locator("#tap label.confirm input").count()) await page.check("#tap label.confirm input");
  await page.click("#tap-approve");
  await page.waitForSelector("#ssh-offer-dialog .dialog-error:not([hidden])", { timeout: 15000 });
  const refused = await page.evaluate(() => {
    const box = document.querySelector("#ssh-offer-dialog .dialog-error");
    const r = box.getBoundingClientRect();
    return { text: box.textContent, open: document.getElementById("ssh-offer-dialog").open, behind: !document.getElementById("error").hidden,
      onTop: box.contains(document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2)) };
  });
  expect("ssh import: a key that needs converting says so in the open dialog, on top of its backdrop",
    refused.open && refused.onTop && !refused.behind && /ssh-keygen -p/.test(refused.text), refused);
  await capture("ssh-key-import-refused");
  await page.click("#ssh-offer-dismiss");
  await page.waitForSelector("#ssh-offer-dialog", { state: "detached", timeout: 15000 });
  const importEnd = await agentJSON("/v1/credential-offers/result", { offer_id: spelledOut.id });
  expect("ssh import: Dismiss ends the offer, and the machine reads it", importEnd.body.state === "rejected", importEnd);

  // Dismiss frees the slot of a key the vault would make.
  const ask = (n) => agentJSON("/v1/ssh-key-offers", { id: `ssh-slot-${n}`, type: "p384" });
  const slots = [];
  for (let n = 0; n < 16; n++) slots.push(await ask(n));
  const full = await ask(16);
  await openSSHOffer(`#ssh-key=${slots[0].body.offer_id}`);
  await capture("ssh-key-make");
  await page.click("#ssh-offer-dismiss");
  await page.waitForSelector("#ssh-offer-dialog", { state: "detached", timeout: 15000 });
  const makeEnd = await agentJSON("/v1/ssh-key-offers/result", { offer_id: slots[0].body.offer_id });
  const reused = await ask(17);
  expect("ssh key: Dismiss frees the offer's slot at once, and the machine reads it", slots.every((s) => s.status < 300) && full.status >= 400
    && makeEnd.body.state === "rejected" && reused.status < 300, [slots.map((s) => s.status), full, makeEnd, reused]);
  await page.goto("about:blank");
  await page.goto("https://broker.test/#tokens");
  await page.waitForSelector("#token-list li");
}

// ---- Renew a token on the vault page: a new expiry, the same id and secret (proxy D122) ----
// The renew icon shows only where a renewal adds at least half the longest lifetime (C176). It opens a dial of the lifetimes over the page, which moves nothing.
const awsToken = (await vaultRead("/v1/tokens")).tokens.find((t) => t.agent_id === "laptop-aws");
const renewIcon = `#renew-${importToken.id}`;
const renewTick = (words) => `#renew-dial .dial-tick:text-is("${words}")`;
const focusName = () => page.evaluate(() => document.activeElement?.getAttribute("aria-label"));
const pageHeight = () => page.evaluate(() => document.documentElement.scrollHeight);
checks.renewOffered = { fresh: await page.locator(`#renew-${awsToken.id}`).count(), short: await page.locator(renewIcon).count(), tip: await page.getAttribute(renewIcon, "data-tip"), name: await page.getAttribute(renewIcon, "aria-label"), height: [await pageHeight()] };
// The dial last lay below the screen: opening it must not scroll the page there.
await page.evaluate(() => { document.getElementById("renew-dial").style.top = "3000px"; });
await page.click(renewIcon);
await page.waitForSelector("#renew-dial[open]");
checks.renewOffered.at = await page.evaluate((sel) => {
  const middle = (el) => { const r = el.getBoundingClientRect(); return [r.left + r.width / 2, r.top + r.height / 2]; };
  const [dial, icon] = [middle(document.getElementById("renew-dial")), middle(document.querySelector(sel))];
  return { scrolled: scrollY, off: Math.round(Math.hypot(dial[0] - icon[0], dial[1] - icon[1])) };
}, renewIcon);
checks.renewOffered.height.push(await pageHeight());
checks.renewOffered.label = (await text("#renew-dial-label"))[0];
checks.renewOffered.ticks = await text("#renew-dial .dial-tick");
checks.renewOffered.marked = await page.locator('#renew-dial .dial-tick[aria-checked="true"]').getAttribute("aria-label");
checks.renewOffered.left = Number.parseFloat(await page.evaluate(() => document.querySelector(".dial-ring").style.getPropertyValue("--left")));
checks.renewOffered.focus = [await focusName()];
for (const key of ["ArrowRight", "ArrowRight", "ArrowLeft", "Home", "End"]) {
  await page.keyboard.press(key);
  checks.renewOffered.focus.push(await focusName());
}
await capture("renew-dial");
// A refresh of the list puts a new icon in the old one's place.
const oldIcon = await page.evaluateHandle((sel) => {
  const el = document.querySelector(sel);
  el.replaceWith(el.cloneNode(true));
  return el;
}, renewIcon);
await page.keyboard.press("Escape");
checks.renewOffered.closed = { focus: (await settle(focusName, (x) => x === "Renew laptop-import")).last, open: await page.locator("#renew-dial[open]").count() };
await page.evaluate(([sel, el]) => document.querySelector(sel).replaceWith(el), [renewIcon, oldIcon]);
expect("renew: the icon, on a token with 8 h left and not on one with 30 d left, opens a dial of the lifetimes that names the machine, the longest marked and focused; it moves nothing, and Escape gives the icon the focus back",
  checks.renewOffered.fresh === 0 && checks.renewOffered.short === 1 && checks.renewOffered.tip === "Renew" && checks.renewOffered.name === "Renew laptop-import"
  && checks.renewOffered.label === "Renew laptop-import for" && checks.renewOffered.height[0] === checks.renewOffered.height[1]
  && checks.renewOffered.at.scrolled === 0 && checks.renewOffered.at.off <= 1
  && JSON.stringify(checks.renewOffered.ticks) === JSON.stringify(["1 h", "8 h", "1 d", "3 d", "7 d", "30 d", "…"]) && checks.renewOffered.marked === "Renew for 30 days"
  && checks.renewOffered.closed.open === 0 && checks.renewOffered.closed.focus === "Renew laptop-import", checks.renewOffered);
expect("renew: the dial's ring fills to just under the 8 h tick, the second of seven, for a token with just under 8 h left", checks.renewOffered.left > 0.27 && checks.renewOffered.left < 2 / 7, checks.renewOffered.left);
expect("renew: the arrow keys go around the dial, Home and End to its ends",
  JSON.stringify(checks.renewOffered.focus) === JSON.stringify(["Renew for 30 days", "Renew for another time", "Renew for 1 hour", "Renew for another time", "Renew for 1 hour", "Renew for another time"]), checks.renewOffered.focus);
// A double click on the icon only opens the dial. A click beside it closes it; one on its center picks the marked lifetime.
await page.dblclick(renewIcon);
await page.waitForSelector("#renew-dial[open]");
checks.renewOut = { double: await page.locator("#tap[open]").count() };
await page.mouse.click(5, 5);
checks.renewOut.beside = (await settle(() => page.locator("#renew-dial[open]").count(), (n) => n === 0)).ok;
await page.click(renewIcon);
await page.waitForTimeout(400);
checks.renewOut.center = await page.getAttribute("#renew-dial .dial-renew", "aria-label");
await page.click("#renew-dial .dial-renew");
await page.waitForSelector("#tap[open]");
checks.renewOut.lifetime = (await tapFacts()).find(([k]) => k === "Lifetime")?.[1];
await page.keyboard.press("Escape");
await page.waitForFunction(() => !document.querySelector("#tap[open]"));
expect("renew: a double click only opens the dial, a click beside it closes it, and its center goes to the marked lifetime's tap",
  checks.renewOut.double === 0 && checks.renewOut.beside && checks.renewOut.center === "Renew laptop-import for 30 days" && (checks.renewOut.lifetime || "").startsWith("30 d, until"), checks.renewOut);
// A lifetime the dial has no tick for.
await page.click(renewIcon);
await page.click(renewTick("…"));
await page.waitForSelector("#renew-dialog[open]");
checks.renewCustom = { title: (await text("#renew-dialog-title"))[0], start: await page.inputValue("#renew-ttl-custom") };
await page.fill("#renew-ttl-custom", "90x");
await page.click("#renew-form button[type=submit]");
checks.renewCustom.error = (await text("#renew-ttl-error"))[0];
await capture("renew-custom");
await page.fill("#renew-ttl-custom", "2h30m");
await page.click("#renew-form button[type=submit]");
await page.waitForSelector("#tap[open]");
checks.renewCustom.lifetime = (await tapFacts()).find(([k]) => k === "Lifetime")?.[1];
await page.keyboard.press("Escape");
await page.waitForFunction(() => !document.querySelector("#tap[open]"));
await page.keyboard.press("Escape");
expect("renew: the dial's last tick asks for another lifetime, starting at the marked one, and refuses one it cannot read before any tap",
  checks.renewCustom.title === "Renew laptop-import" && checks.renewCustom.start === "30d" && /^Write whole numbers/.test(checks.renewCustom.error || "") && (checks.renewCustom.lifetime || "").startsWith("2 h 30 min, until"), checks.renewCustom);
await page.click(renewIcon);
await page.click(renewTick("8 h"));
await page.waitForSelector("#tap[open]");
checks.renewTap = { title: (await text("#tap-title"))[0], rows: await page.evaluate(() => [...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent])) };
const renewedAt = Date.now();
await page.click("#tap-approve");
await page.waitForFunction(() => /renewed; it expires/.test(document.getElementById("notice").textContent), null, { timeout: 15000 });
const renewed = (await vaultRead("/v1/tokens")).tokens.find((t) => t.agent_id === "laptop-import");
const renewedEnd = Date.parse(renewed?.expires_at);
expect("renew: one tap signs token.renew for the machine name and moves the expiry to 8 h from now; the id stays, and the notice says the machine changes nothing",
  checks.renewTap.title === "Renew laptop-import" && checks.renewTap.rows.some(([k, val]) => k === "Machine name" && val === "laptop-import")
  && checks.renewTap.rows.some(([k, val]) => k === "Action" && val === "token.renew") && checks.renewTap.rows.some(([k, val]) => k === "Lifetime" && val.startsWith("8 h, until"))
  && renewed?.id === importToken.id && renewedEnd >= renewedAt + 8 * 3600 * 1000 - 5000 && renewedEnd <= Date.now() + 8 * 3600 * 1000
  && (await text("#notice"))[0].startsWith("laptop-import renewed; it expires ") && (await text("#notice"))[0].endsWith("The machine needs no change.") && (await page.locator("#renew-dial[open]").count()) === 0,
  [checks.renewTap, renewed, await text("#notice"), await text("#error")]);

// ---- a token's expiry alerts: one tap over token.set_alerts (C179) ----
const importRow = "#token-list > li:has(.item-title:has-text('laptop-import'))";
// The token's details, opened by a tap on its card, say its alerts.
const alertsLine = async () => {
  await page.click(`${importRow} button.row-open`);
  await page.waitForSelector("#info-dialog[open]");
  const line = await page.evaluate(() => [...document.querySelectorAll("#info-dialog-body dt")].find((dt) => dt.textContent === "Alerts")?.nextElementSibling.textContent);
  await back("#info-dialog");
  return line;
};
checks.alertsBefore = await alertsLine();
await rowAction(importRow, "Edit alerts");
await page.waitForSelector("#alerts-dialog[open]");
checks.alertsDialog = { title: (await text("#alerts-dialog-title"))[0], offered: await ticks("#alerts-choices") };
await page.check("#alerts-choices input[value='14400']");
await page.check("#alerts-choices input[value='3600']");
await capture("token-alerts");
await page.click("#alerts-form button[type=submit]");
await page.waitForSelector("#tap[open]");
checks.alertsTap = { title: (await text("#tap-title"))[0], rows: await page.evaluate(() => [...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent])) };
await page.click("#tap-approve");
await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
checks.alertsAfter = { notice: (await text("#notice"))[0], token: (await vaultRead("/v1/tokens")).tokens.find((t) => t.agent_id === "laptop-import")?.alerts_s,
  line: (await settle(alertsLine, (t) => t !== checks.alertsBefore)).last };
expect("token alerts: the details say none, Edit alerts offers each choice, and one tap signs token.set_alerts with what was ticked",
  checks.alertsBefore === "none" && checks.alertsDialog.title === "Expiry alerts of laptop-import"
  && JSON.stringify(checks.alertsDialog.offered) === JSON.stringify([["259200", false], ["86400", false], ["14400", false], ["3600", false]])
  && checks.alertsTap.title === "Change a machine's expiry alerts" && checks.alertsTap.rows.some(([k, val]) => k === "Action" && val === "token.set_alerts")
  && checks.alertsTap.rows.some(([k, val]) => k === "Expiry alerts" && val === "4 h and 1 h before it expires") && checks.alertsTap.rows.some(([k, val]) => k === "Alerts now" && val === "none")
  && checks.alertsAfter.notice === "laptop-import now alerts 4 h and 1 h before it expires."
  && JSON.stringify(checks.alertsAfter.token) === "[14400,3600]" && checks.alertsAfter.line === "4 h and 1 h before it expires",
  [checks.alertsBefore, checks.alertsDialog, checks.alertsTap, checks.alertsAfter, await text("#error")]);

// ---- a token's label and source CIDRs ----
const tokenNow =async () => (await vaultRead("/v1/tokens")).tokens.find((t) => t.agent_id === "laptop-codex");
const codexRow = "#token-list > li:has(.item-title:has-text('laptop-codex'))";
await page.goto("about:blank");
await page.goto("https://broker.test/#tokens");
await page.waitForSelector(codexRow);
checks.codexRow = await page.evaluate(() => {
  const li = [...document.querySelectorAll("#token-list > li")].find((x) => x.querySelector(".item-title .mono")?.textContent === "laptop-codex");
  const title = li?.querySelector(".item-title");
  const label = li?.querySelector(".token-label");
  return li ? { label: label?.textContent, under: Boolean(title && label && (title.compareDocumentPosition(label) & Node.DOCUMENT_POSITION_FOLLOWING)) } : null;
});
expect("machines: the label shows under the machine's name", checks.codexRow?.label === "Laptop · Codex" && checks.codexRow.under, checks.codexRow);
await rowAction(codexRow, "Edit label");
await page.waitForSelector("#label-dialog[open]");
await page.fill("#label-field", "Codex on the laptop");
await page.click("#label-form button[type=submit]");
await tapApprove();
await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
expect("token label: set with one tap", (await tokenNow())?.label === "Codex on the laptop", [await tokenNow(), await text("#error")]);
// Narrowing is one plain tap; widening asks the second confirmation.
await rowAction(codexRow, "Edit source CIDRs");
await page.waitForSelector("#cidrs-dialog[open]");
const cidrsMode = () => page.evaluate(() => ({ mode: document.querySelector("#cidrs-form input[name=cidr_mode]:checked")?.value, shown: !document.getElementById("cidrs-field-box").hidden }));
checks.editorFirstUse = await cidrsMode();
expect("source CIDRs: the editor of a token that waits for its first use starts there", checks.editorFirstUse.mode === "first-use" && !checks.editorFirstUse.shown, checks.editorFirstUse);
await page.check("#cidrs-form input[name=cidr_mode][value=cidrs]");
await page.click("#cidrs-choices button:has-text('This machine only')");
await page.click("#cidrs-form button[type=submit]");
await page.waitForSelector("#tap[open]");
checks.narrowTap = { danger: await page.locator("#tap .tap-danger").count(), approve: await enabled("#tap-approve"), title: (await text("#tap-title"))[0] };
expect("source CIDRs: a narrower list taps without the second confirmation", checks.narrowTap.danger === 0 && checks.narrowTap.approve && checks.narrowTap.title === "Change a machine's source CIDRs", checks.narrowTap);
await page.click("#tap-approve");
await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
expect("source CIDRs: narrowed", JSON.stringify((await tokenNow())?.source_cidrs) === JSON.stringify(["127.0.0.1/32", "::1/128"]), await tokenNow());
await rowAction(codexRow, "Edit source CIDRs");
await page.waitForSelector("#cidrs-dialog[open]");
await page.fill("#cidrs-field", "127.0.0.0/8\n::1/128");
await page.click("#cidrs-form button[type=submit]");
await page.waitForSelector("#tap[open] .tap-danger");
checks.widenTap = { added: (await text("#tap .tap-danger dd li")), approve: await enabled("#tap-approve") };
expect("source CIDRs: a wider list names what it adds in red and waits for the second confirmation", JSON.stringify(checks.widenTap.added) === JSON.stringify(["127.0.0.0/8"]) && !checks.widenTap.approve, checks.widenTap);
await capture("token-cidrs-widen-tap");
await page.check("#tap label.confirm input");
await page.click("#tap-approve");
await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
const cidrsAudit = await settle(() => text("#audit-list li"), (t) => t.some((x) => /Machine source CIDRs changed/.test(x) && /now 127\.0\.0\.0\/8, ::1\/128/.test(x)));
expect("source CIDRs: widened after the confirmation, and the audit log says so", JSON.stringify((await tokenNow())?.source_cidrs) === JSON.stringify(["127.0.0.0/8", "::1/128"])
  && cidrsAudit.ok, [await tokenNow(), cidrsAudit.last]);
// C159: bind again at the next use, which any machine with the token could be: the second confirmation.
await rowAction(codexRow, "Edit source CIDRs");
await page.waitForSelector("#cidrs-dialog[open]");
expect("source CIDRs: a token with named CIDRs opens the editor on them", JSON.stringify(await cidrsMode()) === JSON.stringify({ mode: "cidrs", shown: true }), await cidrsMode());
await page.check("#cidrs-form input[name=cidr_mode][value=first-use]");
expect("source CIDRs: the first-use choice hides the field", !(await cidrsMode()).shown, await cidrsMode());
await page.click("#cidrs-form button[type=submit]");
await page.waitForSelector("#tap[open] .tap-danger");
checks.rebindTap = { danger: await text("#tap .tap-danger dd"), approve: await enabled("#tap-approve"),
  rows: await page.evaluate(() => [...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent])) };
expect("source CIDRs: binding again at the next use waits for the second confirmation and signs bind_first_use", !checks.rebindTap.approve
  && checks.rebindTap.danger.some((t) => /next use, whichever machine that is/.test(t)) && checks.rebindTap.rows.some(([k, val]) => k === "Binds to" && /next use/.test(val)), checks.rebindTap);
await capture("token-rebind-tap");
await page.check("#tap label.confirm input");
await page.click("#tap-approve");
await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
const rebindAudit = await settle(() => text("#audit-list li"), (t) => t.some((x) => /Machine source CIDRs changed/.test(x) && /binds again at its next use/.test(x)));
expect("source CIDRs: the token waits for its next use, and the audit log says so", (await tokenNow())?.bind_first_use === true && JSON.stringify((await tokenNow())?.source_cidrs) === "[]"
  && rebindAudit.ok && /binds again to the address of its next use/.test((await text("#notice"))[0]), [await tokenNow(), rebindAudit.last, await text("#notice")]);

// ---- "New token like this": prefill from a stored token, choose what happens to it, then one tap (C142, C176) ----
const codexOld = await tokenNow();
const againForm = () => page.evaluate(() => ({
  agent: document.getElementById("token-agent").value,
  label: document.getElementById("token-label").value,
  cidrs: document.getElementById("token-cidrs").value,
  mode: document.querySelector("#token-form input[name=cidr_mode]:checked")?.value,
  ticked: [...document.querySelectorAll("#token-credentials input[name=credential]:checked")].map((i) => i.value),
  ttl: document.getElementById("token-ttl").value,
  remembered: !document.getElementById("token-ttl-remembered").hidden,
  note: document.getElementById("token-again-note").hidden ? null : document.getElementById("token-again-note").textContent,
  old: document.getElementById("token-again-old").hidden ? null : document.getElementById("token-again-old-hint").textContent,
  picked: document.querySelector("#token-form input[name=again_old]:checked")?.value || null,
  submit: document.querySelector("#token-form button[type=submit]").textContent,
  alerts: [...document.querySelectorAll("#token-alert-choices input:checked")].map((i) => i.value),
}));
const tapsOpen = () => page.locator("#tap[open]").count();
// laptop-import was minted and renewed for 8 h, with no credentials, so no lifetime is remembered for it: the form starts at the maximum, not at the old token's 8 h.
await rowAction("#token-list > li:has(.item-title:has-text('laptop-import'))", "New token like this");
await page.waitForSelector("#token-dialog[open]");
checks.againLifetime = await againForm();
await page.keyboard.press("Escape");
expect("mint again: the lifetime starts at the maximum, never at the old token's (C176)", checks.againLifetime.ttl === String(30 * 86400) && !checks.againLifetime.remembered, checks.againLifetime);
expect("mint again: the old token's alerts carry over (C179)", JSON.stringify(checks.againLifetime.alerts) === JSON.stringify(["14400", "3600"]), checks.againLifetime);
await rowAction(codexRow, "New token like this");
await page.waitForSelector("#token-dialog[open]");
checks.againForm = await againForm();
expect("mint again: the form is prefilled from the stored token, says so, and asks what happens to the old token with nothing picked", checks.againForm.agent === "laptop-codex"
  && checks.againForm.label === codexOld.label && checks.againForm.mode === "first-use" && checks.againForm.cidrs === "" && JSON.stringify(checks.againForm.ticked) === JSON.stringify(codexOld.credentials)
  && checks.againForm.ttl === String(30 * 86400)
  && checks.againForm.note === `Prefilled from token ${codexOld.id} for laptop-codex. As prefilled, the new token gets the credentials ${ghId} and works from the address of its first use. Change any field below before you add it, and pick what happens to this token at the end of the form.`
  && checks.againForm.old.startsWith(`Token ${codexOld.id}, added `) && checks.againForm.picked === null && checks.againForm.submit === "Add machine", [checks.againForm, codexOld]);
await capture("mint-again");
await page.fill("#token-label", "Codex, minted again");
// No passkey button before the person picks what happens to the old token.
await page.click("#token-form button[type=submit]");
await page.waitForTimeout(300);
checks.againUnpicked = { taps: await tapsOpen(), open: await page.locator("#token-dialog[open]").count() };
await page.check("#token-form input[name=again_old][value=revoke]");
checks.againPicked = (await againForm()).submit;
await page.locator("#token-again-old").scrollIntoViewIfNeeded();
await capture("mint-again-old-token");
await page.click("#token-form button[type=submit]");
await page.waitForSelector("#tap[open]");
checks.againTap = { title: (await text("#tap-title"))[0], approve: (await text("#tap-approve"))[0], steps: await page.locator("#tap .tap-step").count(),
  rows: await page.evaluate(() => [...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent])) };
await capture("mint-again-replace-tap");
await page.click("#tap-approve");
await page.waitForSelector("#minted:not([hidden])", { timeout: 15000 });
await page.waitForTimeout(500);
const codexNow = (await vaultRead("/v1/tokens")).tokens.filter((t) => t.agent_id === "laptop-codex");
checks.againDone = { taps: await tapsOpen(), facts: await text("#minted .facts-dl dd"), audit: (await vaultRead("/v1/audit?limit=1")).records.at(-1) };
expect("mint again: picking Revoke makes the one tap a token.replace, named on both buttons; it mints the new token with the edit and revokes the old, and no second tap follows (C176)",
  checks.againUnpicked.taps === 0 && checks.againUnpicked.open === 1 && checks.againPicked === "Add and revoke the old token"
  && checks.againTap.title === "Replace a machine's token" && checks.againTap.approve === "Add and revoke the old token" && checks.againTap.steps === 0
  && checks.againTap.rows.some(([k, val]) => k === "Action" && val === "token.replace") && checks.againTap.rows.some(([k, val]) => k === "Revokes" && val === `token ${codexOld.id}, which stops working at once`)
  && checks.againTap.rows.some(([k]) => k === "Old token added")
  && codexNow.length === 1 && codexNow[0].id !== codexOld.id && codexNow[0].label === "Codex, minted again"
  && codexNow[0].bind_first_use === true && JSON.stringify(codexNow[0].source_cidrs) === "[]" && JSON.stringify(codexNow[0].credentials) === JSON.stringify(codexOld.credentials)
  && checks.againDone.taps === 0 && checks.againDone.facts.includes(`token ${codexOld.id}, revoked`)
  && checks.againDone.audit?.kind === "token.replace" && checks.againDone.audit?.action?.revokes === codexOld.id,
  [checks.againUnpicked, checks.againPicked, checks.againTap, checks.againDone, codexNow, await text("#error")]);
expect("mint again: token.replace signs the old token's alerts, and the new token holds them (C179)", JSON.stringify(codexOld.alerts_s) === "[86400]"
  && checks.againTap.rows.some(([k, val]) => k === "Expiry alerts" && val === "1 d before it expires") && JSON.stringify(codexNow[0]?.alerts_s) === "[86400]", [codexOld, checks.againTap, codexNow]);
await page.click("#minted button:has-text('Done, hide the token')");
// A replace that fails revokes nothing: the proxy process's answer is stubbed as a refusal.
const awsOld = (await vaultRead("/v1/tokens")).tokens.find((t) => t.agent_id === "laptop-aws");
await setRoute("https://broker.test/v1/actions", (route) => (/"kind":"token\.(mint|replace)"/.test(route.request().postData() || "")
  ? route.fulfill({ status: 503, json: { error: "unavailable", message: "stubbed mint failure" } }) : route.continue()));
await rowAction("#token-list > li:has(.item-title:has-text('laptop-aws'))", "New token like this");
await page.waitForSelector("#token-dialog[open]");
checks.againUnbound = { cidrs: await page.inputValue("#token-cidrs"), warning: await visible("#cidr-warning"), note: (await text("#token-again-note"))[0],
  mode: await page.evaluate(() => document.querySelector("#token-form input[name=cidr_mode]:checked")?.value) };
expect("mint again: an unbound prefill keeps the unbound warning, and the note says so", checks.againUnbound.mode === "cidrs" && checks.againUnbound.cidrs === "0.0.0.0/0\n::/0" && checks.againUnbound.warning
  && /works from 0\.0\.0\.0\/0 \(unbound\)::\/0 \(unbound\)\./.test(checks.againUnbound.note), checks.againUnbound);
await page.check("#token-form input[name=again_old][value=revoke]");
await page.click("#token-form button[type=submit]");
await tapApprove();
await page.waitForSelector("#token-dialog .dialog-error:not([hidden])", { timeout: 15000 });
await page.waitForTimeout(500);
checks.againFails = { error: (await text("#token-dialog .dialog-error p"))[0], tap: await tapsOpen(),
  tokens: (await vaultRead("/v1/tokens")).tokens.filter((t) => t.agent_id === "laptop-aws").map((t) => t.id) };
expect("mint again: a replace that fails opens no other tap and leaves the old token", /stubbed mint failure/i.test(checks.againFails.error || "") && checks.againFails.tap === 0
  && JSON.stringify(checks.againFails.tokens) === JSON.stringify([awsOld.id]), checks.againFails);
await clearRoute("https://broker.test/v1/actions");
// Keep: a plain token.mint, and a line, not a button, says where to revoke the old token later.
await page.check("#token-form input[name=again_old][value=keep]");
await page.click("#token-form button[type=submit]");
await page.waitForSelector("#tap[open]");
checks.againKeepTap = { title: (await text("#tap-title"))[0], action: await page.evaluate(() => [...document.querySelectorAll("#tap .facts-dl dt")].find((dt) => dt.textContent === "Action")?.nextElementSibling.textContent) };
await page.click("#tap-approve");
await page.waitForSelector("#minted-kept", { timeout: 15000 });
await page.waitForTimeout(300);
checks.againKept = { step: await text("#minted-kept"), buttons: await page.locator("#minted-kept button").count(), tap: await tapsOpen(),
  tokens: (await vaultRead("/v1/tokens")).tokens.filter((t) => t.agent_id === "laptop-aws").length };
expect("mint again: Keep mints with token.mint, leaves the old token, says where to revoke it later, and offers no button for it", checks.againKeepTap.title === "Add a machine"
  && checks.againKeepTap.action === "token.mint" && checks.againKept.tap === 0 && checks.againKept.buttons === 0 && checks.againKept.tokens === 2
  && checks.againKept.step[0].startsWith(`Once the machine uses this token, revoke token ${awsOld.id}, added `), [checks.againKeepTap, checks.againKept]);
await page.click("#minted button:has-text('Done, hide the token')");
// ---- a machine offer that replaces a token: the form keeps what the old token has ----
{
  const stored = (await vaultRead("/v1/tokens")).tokens;
  const codex = stored.find((t) => t.agent_id === "laptop-codex");
  const claude = stored.find((t) => t.source_cidrs.length && !t.bound_at && !t.source_cidrs.some((c) => c.endsWith("/0")) && t.credentials.length);
  const offerOf = (n, agent_id, replace_token_id) => ({
    offer_id: Buffer.alloc(16, n).toString("base64url"), public_key: Buffer.alloc(91, n).toString("base64url"), secret_sha256: Buffer.alloc(32, n).toString("base64url"),
    key_tier: "forwarder", agent_id, replace_token_id, expires_at: new Date(Date.now() + 600000).toISOString(),
  });
  // The proxy process checks the offer before the tap, so the one the page signs for is real.
  const created = await (async () => {
    const machineOffers = "http://127.0.0.1:62081/v1/machine-offers";
    const { nonce, challenge } = await (await fetch(`${machineOffers}/challenge`)).json();
    const key = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const [secretHash, statusHash] = [randomBytes(32), randomBytes(32)];
    const possess = Buffer.concat([Buffer.from("scro/v1/machine-offer-possess\0"), Buffer.from(challenge, "base64url"),
      Buffer.from(`${claude.agent_id.toLowerCase()}\0forwarder\0`), secretHash, statusHash, Buffer.from(`\0${claude.id}`)]);
    const body = {
      agent_id: claude.agent_id, key_tier: "forwarder", nonce, replace_token_id: claude.id,
      public_key: key.publicKey.export({ type: "spki", format: "der" }).toString("base64url"),
      secret_sha256: secretHash.toString("base64url"), status_key_sha256: statusHash.toString("base64url"),
      proof: sign("sha256", possess, { key: key.privateKey, dsaEncoding: "ieee-p1363" }).toString("base64url"),
    };
    const answer = await (await fetch(machineOffers, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) })).json();
    if (!answer.offer_id) throw new Error(`machine offer refused: ${JSON.stringify(answer)}`);
    return answer.offer_id;
  })();
  const real = (await vaultRead("/v1/machine-offers")).offers.find((o) => o.offer_id === created);
  const offers = [offerOf(1, "some-host", codex.id), real, offerOf(3, "laptop-gone", "AAAAAAAAAAA")];
  const signedActions = [];
  let staleReads = 0;
  const intercept = (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/v1/tokens" && staleReads > 0) {
      staleReads--;
      return route.fulfill({ status: 200, json: { tokens: stored.filter((t) => t.id !== codex.id) } });
    }
    if (path === "/v1/machine-offers") return route.fulfill({ status: 200, json: { offers } });
    const body = route.request().postData() || "";
    if (path === "/v1/actions" && body.includes("token.replace")) {
      signedActions.push(JSON.parse(body));
      return route.fulfill({ status: 503, json: { error: "unavailable", message: "stubbed enroll failure" } });
    }
    return route.continue();
  };
  const openOffer = async (o) => {
    await page.goto("about:blank");
    await page.goto(`https://broker.test/#machine-offer=${o.offer_id}`);
    await page.waitForSelector("#token-dialog[open]");
    return { ...(await againForm()), note: (await text("#token-offer-note"))[0], cidrsShown: await visible("#token-cidrs"), whereShown: await visible("#token-where") };
  };
  await setRoute("**/v1/**", intercept);
  try {
    // The page's first read of the tokens misses the one the offer replaces.
    staleReads = 1;
    const kept = await openOffer(offers[0]);
    expect("machine offer: a replacement keeps the old token's name, label, credentials and alerts, and names them before the tap",
      kept.agent === "laptop-codex" && kept.label === codex.label && JSON.stringify(kept.ticked) === JSON.stringify(codex.credentials)
      && JSON.stringify(kept.alerts) === JSON.stringify(codex.alerts_s.map(String)) && kept.submit === "Enroll and replace old token"
      && kept.note.includes(`Replaces token ${codex.id} for laptop-codex. As prefilled, the new token keeps ${codex.credentials.length} credential${codex.credentials.length === 1 ? "" : "s"}: ${codex.credentials.join(", ")}.`)
      && kept.note.includes("The machine proposes the name some-host. A replacement keeps the old name.") && staleReads === 0
      && kept.note.includes("It works from any address with the machine's key.") && !/proposed machine name/.test(kept.note) && !kept.cidrsShown && !kept.whereShown, [kept, codex]);
    await capture("machine-offer-replace");

    const bound = await openOffer(offers[1]);
    expect("machine offer: a replacement of a token with source CIDRs asks for none", !bound.cidrsShown && !bound.whereShown && !bound.note.includes("proposes the name"), [bound, claude]);
    await page.click("#token-form button[type=submit]");
    await tapApprove();
    await page.waitForSelector("#token-dialog .dialog-error:not([hidden])", { timeout: 15000 });
    const signedText = JSON.stringify(signedActions);
    checks.offerReplaceSigned = signedActions;
    expect("machine offer: the tap signs a token.replace with the old token's credentials and no source CIDRs", signedActions.length === 1
      && signedText.includes(claude.id) && claude.credentials.every((id) => signedText.includes(id)) && /source_cidrs\W+\[\]/.test(signedText), signedActions);

    const gone = await openOffer(offers[2]);
    await capture("machine-offer-replace-gone");
    await page.click("#token-form button[type=submit]");
    await page.waitForSelector("#token-dialog .dialog-error:not([hidden])");
    const refused = { error: (await text("#token-dialog .dialog-error p"))[0], taps: await tapsOpen() };
    // The refresh after the refusal reads the lists again; the form still was not filled from the old token.
    await page.waitForLoadState("networkidle");
    await page.click("#token-form button[type=submit]");
    await page.waitForTimeout(300);
    refused.taps += await tapsOpen();
    expect("machine offer: a replacement of a token that is gone warns, keeps nothing and refuses before any tap", gone.ticked.length === 0
      && /Token AAAAAAAAAAA is gone\. It was revoked or replaced\. Stop setup on the machine, then run it again without --replace\./.test(gone.note)
      && /nothing was enrolled/i.test(refused.error || "") && refused.taps === 0, [gone, refused]);
  } finally {
    await clearRoute("**/v1/**");
    await page.goto("about:blank");
    await page.goto("https://broker.test/#credentials");
    const dismissed = await page.evaluate(async (id) => (await fetch(`/v1/machine-offers/${id}`, { method: "DELETE" })).status, created);
    expect("machine offer: the test's offer is dismissed", dismissed === 200, dismissed);
    await page.locator("#credential-list li .copy-button").filter({ visible: true }).first().waitFor();
  }
}

// ---- a credential's id copies from its row, and the row stays closed ----
{
  const rowOf = page.locator("#credential-list li:not(.folder-row)").filter({ visible: true }).first();
  const id = await rowOf.locator(".credential-id").textContent();
  const copy = rowOf.locator(".copy-button");
  const read = async () => ({ label: await copy.getAttribute("aria-label"), state: await rowOf.locator("p[role=status]").textContent(), open: await page.locator("dialog[open]").count() });
  await copy.click();
  const copied = await settle(read, (v) => v.state !== "");
  expect("credential row: Copy id copies the id alone, says so, and opens nothing", copied.last.state === "Copied" && copied.last.label === `Copy ${id}`
    && copied.last.open === 0 && (await clipboard()) === id, [copied, id]);
  await capture("credential-row-copied");
  await page.evaluate(() => { navigator.clipboard.writeText = () => Promise.reject(new Error("stubbed")); });
  await copy.click();
  const failed = await settle(read, (v) => v.state.startsWith("Not copied"));
  await page.evaluate(() => { delete navigator.clipboard.writeText; });
  expect("credential row: a copy that fails says how to copy the id by hand", failed.ok && failed.last.state === "Not copied: open the credential and select its id.", failed);
}
// Two tokens share the name now, so what acts on one says which.
await page.click('#nav a[href="#tokens"]');
await page.click('#token-list button[aria-label="Revoke laptop-aws"]');
await page.waitForSelector("#tap[open]");
checks.twinRevoke = { title: (await text("#tap-title"))[0], id: (await tapFacts()).find(([k]) => k === "Id")?.[1] };
await page.keyboard.press("Escape");
await page.waitForFunction(() => !document.querySelector("#tap[open]"));
await rowAction("#token-list > li:has(.item-title:has-text('laptop-aws'))", "Edit credentials");
await page.waitForSelector("#edit-token-dialog[open]");
checks.twinRevoke.edit = (await text("#edit-token-dialog-title"))[0];
await page.click("#edit-token-credentials input[name=credential]:visible");
await page.keyboard.press("Escape");
await page.waitForFunction(() => !document.querySelector("#edit-token-dialog[open]"));
const twinDraft = page.locator("#token-drafts .draft-banner", { hasText: "Unsent credential changes" });
checks.twinRevoke.draft = (await settle(() => twinDraft.allTextContents(), (t) => t.length === 1)).last[0];
await twinDraft.locator("button", { hasText: "Discard" }).click();
expect("machines: with two tokens under one name, revoking, editing and an unsent edit say which token",
  /Unsent credential changes to laptop-aws token \S+, saved .*Resume editing laptop-aws token \S+/s.test(checks.twinRevoke.draft || "") &&
  checks.twinRevoke.id?.startsWith("token ") && checks.twinRevoke.title === `Revoke laptop-aws ${checks.twinRevoke.id}` && /^Edit credentials of laptop-aws token \S+$/.test(checks.twinRevoke.edit || ""), checks.twinRevoke);

// ---- "Machines that use it" with two tokens of one machine ----
const awsTwins = (await vaultRead("/v1/tokens")).tokens.filter((t) => t.agent_id === "laptop-aws");
const twin = awsTwins.find((t) => t.id !== awsOld.id);
// stubTokens changes the token list this page reads.
const stubTokens = async (edit) => {
  const real = await vaultRead("/v1/tokens");
  await setRoute("https://broker.test/v1/tokens", (route) => route.fulfill({ json: { tokens: real.tokens.map(edit) }, headers: { "cache-control": "no-store" } }));
  await page.goto("about:blank");
  await page.goto("https://broker.test/#credentials");
  await page.waitForSelector(ghRow(awsId));
};
const openAwsAgents = async () => {
  await page.click('#nav a[href="#credentials"]');
  await rowAction(ghRow(awsId), "Machines that use it");
  await page.waitForSelector("#agents-dialog[open]");
};
const tickTwin = () => page.click(`#agents-list input[value="${twin.id}"]`);
const awsDrafts = () => page.locator(`#credential-drafts button:has-text("Resume choosing the machines for ${awsId}")`).count();
await openAwsAgents();
await tickTwin();
await back("#agents-dialog");
checks.twinDraft = { before: (await settle(awsDrafts, (n) => n === 1)).last };
// The same change made elsewhere: the draft has nothing left to change.
await stubTokens((t) => (t.id === twin.id ? { ...t, credentials: t.credentials.filter((id) => id !== awsId) } : t));
checks.twinDraft.after = await awsDrafts();
checks.twinDraft.stored = await page.evaluate((id) => localStorage.getItem(`scro.draft.credential.agents.${id}`), awsId);
expect("machines: a draft whose change was made elsewhere is dropped", checks.twinDraft.before === 1 && checks.twinDraft.after === 0 && checks.twinDraft.stored === null, checks.twinDraft);
// A name with no place to break wraps on a phone.
const longName = `laptop_${"0123456789_".repeat(5)}abc`;
await page.setViewportSize({ width: 320, height: 568 });
await stubTokens((t) => (t.id === twin.id ? { ...t, agent_id: longName } : t));
await openAwsAgents();
checks.twinLong = await page.evaluate(() => [...document.querySelectorAll("#agents-list label > span")].map((s) => ({ name: s.textContent.slice(0, 20), right: Math.round(s.getBoundingClientRect().right),
  limit: Math.round(s.closest("label").getBoundingClientRect().right) })));
expect("machines: a long name wraps at 320 px", checks.twinLong.some((x) => x.name.startsWith("laptop_0123")) && checks.twinLong.every((x) => x.right <= x.limit && x.limit <= 320), checks.twinLong);
await capture("credential-agents-long-name");
await back("#agents-dialog");
await page.setViewportSize({ width: 1280, height: 900 });
await clearRoute("https://broker.test/v1/tokens");
await page.goto("about:blank");
await page.goto("https://broker.test/#credentials");
await page.waitForSelector(ghRow(awsId));
await openAwsAgents();
await tickTwin();
await page.click("#agents-form button[type=submit]");
await tapApprove();
await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
checks.twinLost = { notice: (await text("#notice"))[0], audit: await settle(() => text("#audit-list li"), (t) => t.some((x) => x.includes(`${awsId} · taken from laptop-aws token ${twin.id}`))) };
expect("machines: taking it from one of a machine's two tokens names that token, in the notice and the audit log",
  checks.twinLost.notice === `laptop-aws's token ${twin.id} can no longer use ${awsId}.` && checks.twinLost.audit.ok, [checks.twinLost.notice, checks.twinLost.audit.last.slice(0, 2)]);
// Given back while that token has expired: it works again once renewed.
await stubTokens((t) => (t.id === twin.id ? { ...t, expires_at: new Date(Date.now() - 60000).toISOString() } : t));
await openAwsAgents();
await tickTwin();
await page.click("#agents-form button[type=submit]");
await page.waitForSelector("#tap[open] .tap-danger");
await page.check("#tap label.confirm input");
await tapApprove();
await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
checks.twinExpired = (await text("#notice"))[0];
expect("machines: an expired token that gains it can use it once it is renewed", checks.twinExpired === `laptop-aws token ${twin.id} can use it once you renew its expired token.`, checks.twinExpired);
await clearRoute("https://broker.test/v1/tokens");

// ---- a token that outlives the window, and extending the window ----
// The bootstrap's token lasts 24 h and the window 1 h, so the notice names the lock and that token's expiry.
const fmtPage = (at) => page.evaluate((t) => new Date(t).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }), at);
await page.goto("about:blank");
await page.goto("https://broker.test/#tokens");
await page.waitForSelector("#window-notice-tokens:not([hidden])");
const windowEnd = (await vaultRead("/v1/status")).window_ends_at;
checks.windowNotice = (await text("#window-notice-tokens"))[0];
expect("machines: the notice names the lock, that it comes before the tokens expire, and vault_locked until the next unlock",
  checks.windowNotice === `Locks ${await fmtPage(windowEnd)}, before your machine tokens expire. Agents get vault_locked until you unlock again.`, checks.windowNotice);
await capture("window-notice");
await page.evaluate(() => document.getElementById("header-lock").classList.add("tip-open"));
await capture("header-tip");
await page.evaluate(() => document.getElementById("header-lock").classList.remove("tip-open"));
await page.click("#token-list > li.token-card details.row-menu > summary");
await capture("token-menu");
// A tap outside an open row menu only closes it, even on another card's block icon; and after every way of
// closing it, backdrop, Escape and an item, a card icon works.
{
  const firstMenu = "#token-list > li.token-card:first-child details.row-menu";
  const otherBlock = page.locator("#token-list > li.token-card").nth(1).locator(".block-button");
  const blockWorks = async () => {
    await otherBlock.click();
    await page.waitForSelector("#block-dialog[open]");
    await back("#block-dialog");
  };
  checks.menuCovers = await page.evaluate(() => ["#token-list > li.token-card:nth-child(2) .block-button", "#token-add", "#header-lock"].map((sel) => {
    const r = document.querySelector(sel).getBoundingClientRect();
    return document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2)?.className;
  }));
  expect("row menu: open, its backdrop covers the cards' icons, the add button and the header", checks.menuCovers.every((c) => c === "row-menu-backdrop"), checks.menuCovers);
  // The backdrop spans the document, sized again on each resize: after the shots' resizes, the next frame,
  // and a scroll to the end of the page, it still covers the window's corners and the last card's icon.
  await nextPaint();
  checks.menuCoversScrolled = await page.evaluate(() => {
    scrollTo(0, document.documentElement.scrollHeight);
    const doc = document.documentElement;
    const w = Math.floor(Math.min(doc.clientWidth, doc.getBoundingClientRect().width));
    const ht = doc.clientHeight;
    const icon = document.querySelector("#token-list > li.token-card:last-child .block-button").getBoundingClientRect();
    const at = [[1, 1], [w - 1, 1], [1, ht - 1], [w - 1, ht - 1], [icon.x + icon.width / 2, icon.y + icon.height / 2]];
    const hit = at.map(([x, y]) => document.elementFromPoint(x, y)?.className);
    scrollTo(0, 0);
    return hit;
  });
  expect("row menu: open, its backdrop covers the window after a resize and a scroll", checks.menuCoversScrolled.every((c) => c === "row-menu-backdrop"), checks.menuCoversScrolled);
  const box = await otherBlock.boundingBox();
  await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
  checks.menuBackdrop = {
    open: await page.locator(`${firstMenu}[open]`).count(),
    dialog: await page.locator("#block-dialog[open]").count(),
    backdrops: await page.locator(".row-menu-backdrop").count(),
    blocks: (await vaultRead("/v1/blocks")).blocks.length,
  };
  expect("row menu: a tap outside it only closes it, and starts no block", JSON.stringify(checks.menuBackdrop) === JSON.stringify({ open: 0, dialog: 0, backdrops: 0, blocks: 0 }), checks.menuBackdrop);
  await blockWorks();
  await page.click(`${firstMenu} > summary`);
  await page.keyboard.press("Escape");
  await blockWorks();
  await page.click(`${firstMenu} > summary`);
  await page.click(`${firstMenu} .row-menu-list > button:has-text("Show setup lines")`);
  await page.waitForSelector("#setup-dialog[open]");
  await back("#setup-dialog");
  await blockWorks();
  expect("row menu: after the backdrop, Escape and an item, no backdrop is left", (await page.locator(".row-menu-backdrop").count()) === 0, null);
}
await page.click("#token-list > li.token-card details.row-menu > summary");
await page.keyboard.press("Escape");
await page.click("#token-list > li.token-card button.row-open");
await page.waitForSelector("#info-dialog[open]");
await capture("token-info");
await back("#info-dialog");
await page.click("#token-add");
expect("mint form: the lifetime hint says the token works only while the vault is unlocked", (await text("#token-ttl-hint"))[0] === "It works only while the vault is unlocked.", await text("#token-ttl-hint"));
await page.keyboard.press("Escape");
await page.click('#nav a[href="#credentials"]');
await page.waitForSelector("#credential-list > li:not(.folder-row) details.row-menu > summary");
await page.click("#credential-list > li:not(.folder-row) details.row-menu > summary");
await capture("credential-menu");
await page.keyboard.press("Escape");
await page.click('#nav a[href="#vault"]');
await page.waitForSelector("#lock-card:not([hidden])");
expect("vault: logo menu trigger, Extend and Lock stay visible on the Vault tab (header settings moved to drawer)", (await visible("#menu-trigger")) && (await visible("#header-extend")) && (await visible("#header-lock")) && !(await visible("#header-settings")), null);
await page.click("#menu-trigger");
await page.waitForSelector("#menu-dialog[open]");
expect("vault: drawer opens with animated open brackets and full inventory",
  await page.evaluate(() => {
    const trig = document.getElementById("menu-trigger");
    const open = trig?.getAttribute("aria-expanded") === "true" && Boolean(trig.querySelector(".scro-mark-svg.is-open"));
    const labels = [...document.querySelectorAll("#drawer-nav .drawer-item:not([hidden])")].map((el) => el.textContent.trim());
    return open && labels.includes("Vault (Status)") && labels.includes("Proxy CA") && labels.includes("Credentials")
      && labels.includes("Machines") && labels.includes("Cloud jobs") && labels.includes("Passkeys")
      && labels.includes("Audit") && labels.includes("Settings") && labels.includes("Approvals");
  }), null);
{
  const vaultStatus = await vaultRead("/v1/status");
  const drawerInfo = await page.evaluate(() => {
    const approvals = document.getElementById("drawer-approvals");
    const ver = document.getElementById("drawer-version");
    return {
      approvalsHidden: approvals?.hidden ?? true,
      approvalsHref: approvals?.getAttribute("href") ?? null,
      versionText: ver?.textContent?.trim() ?? null,
    };
  });
  expect("vault: drawer Approvals link follows status.ui_origin and footer reflects status.version",
    !drawerInfo.approvalsHidden && drawerInfo.approvalsHref === "https://scro.example/approvals"
    && drawerInfo.versionText === `scro ${vaultStatus.version || vaultStatus.build || "dev"}`,
    { drawerInfo, statusVersion: vaultStatus.version });
  await page.setViewportSize({ width: 390, height: 844 });
  await nextPaint();
  const phoneBox = await page.locator("#menu-dialog").boundingBox();
  expect("vault: phone drawer stays an 85vw slide-out panel with scrim",
    phoneBox !== null && phoneBox.x === 0 && phoneBox.width > 0 && phoneBox.width < 390,
    phoneBox);
  await page.setViewportSize({ width: 1280, height: 900 });
  await nextPaint();
}
await capture("vault-drawer");
await page.keyboard.press("Escape");
await page.waitForSelector("#menu-dialog:not([open])", { state: "attached" });
expect("vault: the notice in place of the window's own line", (await text("#window-notice-vault"))[0] === `Locks ${await fmtPage(windowEnd)}, before your machine tokens expire.` && !(await visible("#window-left")), await text("#window-notice-vault"));
await capture("vault-status-unlocked");
await page.click("#header-extend");
await page.waitForFunction(() => Boolean(document.getElementById("extend-dialog")?.open) && Boolean(document.activeElement && document.activeElement.closest("#extend-form .chips")));
// windowChoices reads the choices of unlock and Extend and the one each starts at.
const windowChoices = () => page.evaluate(() => ["unlock-duration", "extend-duration"].map((id) => {
  const s = document.getElementById(id);
  return { id, choices: [...s.options].map((o) => o.textContent), start: s.value };
}));
const windowChoicesUpTo = (choices, start) => JSON.stringify(["unlock-duration", "extend-duration"].map((id) => ({ id, choices: [...choices, "Custom…"], start: String(start) })));
// C154: the quick choices are 15 min, 1 h, 4 h, 12 h, 1 d, 3 d and the cap, 7 days by default, and unlock and Extend start at 24 h.
checks.windowChoices = await windowChoices();
expect("unlock and extend: 15 min to 7 d by default, starting at 1 d", JSON.stringify(checks.windowChoices) === windowChoicesUpTo(["15 min", "1 h", "4 h", "12 h", "1 d", "3 d", "7 d (maximum)"], 86400)
  && (await vaultRead("/v1/status")).max_window_s === 7 * 86400, checks.windowChoices);
await page.selectOption("#extend-duration", String(4 * 3600));
await page.click("#extend-button");
await page.waitForSelector("#tap[open]");
checks.extendTap = { title: (await text("#tap-title"))[0], rows: await page.evaluate(() => [...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent])) };
expect("extend: the tap signs vault.extend for 4 h", checks.extendTap.title === "Extend the window" && checks.extendTap.rows.some(([k, val]) => k === "Action" && val === "vault.extend")
  && checks.extendTap.rows.some(([k, val]) => k === "Window" && val.startsWith("4 h")), checks.extendTap);
await capture("extend-tap");
const extendedAt = Date.now();
await page.click("#tap-approve");
await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
const extended = await vaultRead("/v1/status");
const lastRecord = (await vaultRead("/v1/audit?limit=1")).records.at(-1);
const newEnd = Date.parse(extended.window_ends_at);
expect("extend: the window ends 4 h from the tap, still unlocked, and the audit log has the record", extended.vault === "unlocked"
  && newEnd >= extendedAt + 4 * 3600 * 1000 - 5000 && newEnd <= Date.now() + 4 * 3600 * 1000 && /The window now ends about/.test((await text("#notice"))[0])
  && lastRecord?.kind === "vault.extend" && lastRecord?.duration_s === 4 * 3600, [extended, lastRecord, await text("#notice"), await text("#error")]);
const newLock = `Locks ${await fmtPage(extended.window_ends_at)}`;
const noticeAfter = await settle(() => text("#window-notice-vault"), (t) => Boolean(t[0] && t[0].includes(newLock)));
expect("extend: the notice names the new lock time", noticeAfter.ok, [noticeAfter.last, newLock]);
await capture("window-extended");

// ---- links that fill a form: mint requests and the setup link (C150) ----
// openLink loads the page with fragment; the page replaces it in the history
// before anything else runs.
async function openLink(fragment) {
  await page.goto("about:blank");
  await page.goto(`https://broker.test/${fragment}`);
  await page.waitForFunction(() => document.getElementById("brand-host").textContent !== "");
}
const href = () => page.evaluate(() => location.href);
const tokenDraft = () => page.evaluate(() => localStorage.getItem("scro.draft.token"));
const dialogOpen = () => page.locator("#token-dialog[open]").count();
const requestNote = () => page.evaluate(() => ({
  nodes: [...document.getElementById("token-request-note").childNodes].map((n) => n.nodeName),
  lines: [...document.querySelectorAll("#token-request-note > p")].map((p) => p.textContent),
  items: [...document.querySelectorAll("#token-request-note li")].map((li) => li.textContent),
}));
await openLink("#mint=laptop-qr&cidr=100.101.102.103/32&host=broker.test");
await page.waitForSelector("#token-dialog[open]", { timeout: 15000 });
checks.mintRequest = { href: await href(), agent: await page.inputValue("#token-agent"), cidrs: await page.inputValue("#token-cidrs"), host: await page.inputValue("#token-host"),
  mode: await page.evaluate(() => document.querySelector("#token-form input[name=cidr_mode]:checked")?.value),
  ticked: ticked(await ticks("#token-credentials")), note: await requestNote(), proposed: await visible("#token-cidrs-proposed"), unbound: await visible("#cidr-warning"),
  againNote: await visible("#token-again-note"), draftNote: await visible("#token-draft-note") };
expect("mint request: the link opens the mint form with its machine name, source CIDR and proxy host, no credential ticked, the fragment gone from the address bar and the history",
  checks.mintRequest.href === "https://broker.test/#tokens" && checks.mintRequest.agent === "laptop-qr" && checks.mintRequest.mode === "cidrs" && checks.mintRequest.cidrs === "100.101.102.103/32"
  && checks.mintRequest.host === "broker.test" && checks.mintRequest.ticked.length > 0 && checks.mintRequest.ticked.every((on) => !on)
  && !checks.mintRequest.unbound && !checks.mintRequest.againNote && !checks.mintRequest.draftNote, checks.mintRequest);
expect("mint request: the note lists each proposed value, and the source CIDR says the mint request proposed it",
  JSON.stringify(checks.mintRequest.note) === JSON.stringify({ nodes: ["P", "UL", "P"],
    lines: ["Prefilled from a request, which an agent can write. Check each value it proposes:", "No credential is ticked: tick only what this machine needs."],
    items: ["Machine name laptop-qr", "Source CIDR 100.101.102.103/32", "Proxy host broker.test"] })
  && checks.mintRequest.proposed && (await text("#token-cidrs-proposed"))[0] === "The request proposes it as the machine's own address. Check it first.",
  checks.mintRequest);
await capture("mint-request");
await page.click("#token-form button[type=submit]");
await page.waitForSelector("#tap[open] .tap-body");
checks.requestTap = { title: (await text("#tap-title"))[0], rows: await page.evaluate(() => [...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent])) };
await page.click("#tap-approve");
await page.waitForSelector("#minted:not([hidden])", { timeout: 15000 });
const requested = (await vaultRead("/v1/tokens")).tokens.find((t) => t.agent_id === "laptop-qr");
expect("mint request: token.mint keeps its passkey tap and signs what the form held: the proposed source CIDR, no credential",
  checks.requestTap.title === "Add a machine" && checks.requestTap.rows.some(([k, val]) => k === "Source CIDRs" && val.includes("100.101.102.103/32"))
  && JSON.stringify(requested?.source_cidrs) === JSON.stringify(["100.101.102.103/32"]) && JSON.stringify(requested?.credentials) === "[]", [checks.requestTap, requested]);
await page.click("#minted button:has-text('Done, hide the token')");
// A request with no source CIDR, an agent id a stored token has and another proxy host, a long one: the note says each, and wraps.
const longHost = `${"a".repeat(60)}.${"b".repeat(60)}.${"c".repeat(60)}.example.net`;
await openLink(`#mint=laptop-codex&host=${longHost}`);
await page.waitForSelector("#token-dialog[open]", { timeout: 15000 });
checks.mintRequestOther = { cidrs: await page.inputValue("#token-cidrs"), host: await page.inputValue("#token-host"), note: await requestNote(), proposed: await visible("#token-cidrs-proposed"),
  mode: await page.evaluate(() => document.querySelector("#token-form input[name=cidr_mode]:checked")?.value) };
expect("mint request: no source CIDR binds the token at its first use; the note names the stored token's machine name and the other proxy host",
  checks.mintRequestOther.mode === "first-use" && checks.mintRequestOther.cidrs === "" && checks.mintRequestOther.host === longHost && !checks.mintRequestOther.proposed
  && JSON.stringify(checks.mintRequestOther.note.nodes) === JSON.stringify(["P", "UL", "P", "P", "P", "P"])
  && JSON.stringify(checks.mintRequestOther.note.items) === JSON.stringify(["Machine name laptop-codex", `Proxy host ${longHost}`])
  && JSON.stringify(checks.mintRequestOther.note.lines.slice(1, 4)) === JSON.stringify([
    "It proposes no source CIDR, so the token binds to the address of its first use.",
    "A machine is already named laptop-codex: until you revoke one, the gate sees both as one.",
    `The proxy host is not this page's host, broker.test: the setup lines send the token to ${longHost}.`]), checks.mintRequestOther);
await capture("mint-request-other");
await page.keyboard.press("Escape");
// A hostile or malformed mint request fills nothing, opens nothing and saves no form draft.
const draftAtHostile = await tokenDraft();
checks.hostileLinks = [];
for (const fragment of ["#mint=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E&cidr=0.0.0.0/0", "#mint=laptop-qr&credentials=github-octo", "#mint=laptop-qr&cidr=0.0.0.0/0"]) {
  await openLink(fragment);
  await page.waitForSelector("#error:not([hidden])", { timeout: 15000 });
  await page.waitForTimeout(300);
  checks.hostileLinks.push({ fragment, href: await href(), error: (await text("#error p"))[0], open: await dialogOpen(), agent: await page.inputValue("#token-agent"),
    draft: (await tokenDraft()) === draftAtHostile, img: await page.locator("img").count() });
}
expect("mint request: a hostile or malformed one is refused and named, the fragment cleared, no form opened, filled or saved",
  checks.hostileLinks.every((x) => x.href === "https://broker.test/" && x.open === 0 && x.agent === "" && x.draft && x.img === 0
    && /^Not done: This link's request was refused, and nothing was filled: /.test(x.error))
  && /its machine name is not/.test(checks.hostileLinks[0].error) && /each at most once, and nothing else/.test(checks.hostileLinks[1].error)
  && /its source CIDR is not one IPv4 address with \/32/.test(checks.hostileLinks[2].error), checks.hostileLinks);
await capture("mint-request-refused");
// C179: an expiry alert's #renew=<token id> opens the token's renew dial, even where Renew would not show.
const awsLinked = (await vaultRead("/v1/tokens")).tokens.find((t) => t.agent_id === "laptop-aws");
// Two machines share this name, so the dial says which token.
const renewDialOpen = () => settle(() => page.evaluate((label) => document.activeElement?.matches(`#renew-dial[open] [aria-label="${label}"] > [aria-checked="true"]`), `Renew laptop-aws token ${awsLinked.id} for`), Boolean);
await openLink(`#renew=${awsLinked.id}`);
checks.renewLink = { focused: (await renewDialOpen()).ok, href: await href(), view: await visible("#tokens"),
  label: await page.evaluate(() => { const l = document.querySelector(".dial-label"); return { text: l.textContent, cut: l.scrollWidth > l.clientWidth || l.scrollHeight > l.clientHeight }; }) };
expect("renew link: opens the machines view with the token's renew dial, its whole name above it, the fragment gone", checks.renewLink.focused
  && checks.renewLink.label.text === `Renew laptop-aws token ${awsLinked.id} for` && !checks.renewLink.label.cut && checks.renewLink.href === "https://broker.test/#tokens" && checks.renewLink.view, checks.renewLink);
await capture("renew-link");
await page.click(renewTick("1 h"));
await page.waitForSelector("#tap[open]");
checks.renewShorter = (await text("#tap-warn"))[0];
await page.keyboard.press("Escape");
await page.waitForFunction(() => !document.querySelector("#tap[open]"));
expect("renew: a lifetime shorter than the time left warns that it shortens the token", /^This shortens the token: it then ends about /.test(checks.renewShorter || ""), checks.renewShorter);
checks.renewLinkBad = [];
for (const fragment of ["#renew=short", "#renew=AAAAAAAAAAA"]) {
  await openLink(fragment);
  await page.waitForSelector("#error:not([hidden])", { timeout: 15000 });
  checks.renewLinkBad.push((await text("#error p"))[0]);
}
expect("renew link: a malformed token id is refused, and a token no longer stored says so",
  /^Not done: This link's token id was refused, and nothing was filled: a token id is 11 of/.test(checks.renewLinkBad[0] || "")
  && /^Not done: The machine this link names is gone: it was revoked or replaced\. Add it again\.$/.test(checks.renewLinkBad[1] || ""), checks.renewLinkBad);
// While the vault is locked, the mint request waits for the unlock, then opens.
await page.goto("https://broker.test/#vault");
await page.click("#header-lock");
await tapApprove();
await page.waitForSelector("#unlock-card:not([hidden])", { timeout: 15000 });
await capture("vault-locked");
// The Vault view's sub-tabs: what it holds and warns of shows on the first, and the header's Unlock on the other.
checks.vaultTabs = { notice: await visible("#notice") };
for (const tab of ["#proxy-ca", "#vault"]) {
  await page.click(`.subtabs a[href="${tab}"]`);
  checks.vaultTabs[tab] = { open: await subTab(), unlock: await visible("#unlock-button"), header: await visible("#header-unlock"), overview: await visible("#overview"), ca: await visible("#ca-replace") };
}
checks.vaultTabs.warning = (await text("#overview .warn-text")).join(" ");
expect("sub-tabs: Vault opens on unlocking and its warnings, with no notice above them, and a locked vault unlocks from each sub-tab",
  JSON.stringify(checks.vaultTabs["#vault"]) === JSON.stringify({ open: ["#vault"], unlock: true, header: false, overview: true, ca: false })
  && JSON.stringify(checks.vaultTabs["#proxy-ca"]) === JSON.stringify({ open: ["#proxy-ca"], unlock: false, header: true, overview: false, ca: true })
  && !checks.vaultTabs.notice && checks.vaultTabs.warning.includes("Add a second one that unlocks"), checks.vaultTabs);
await openLink("#mint=laptop-later&cidr=100.64.0.9/32&host=broker.test");
await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
checks.lockedRequest = { href: await href(), notice: (await text("#notice"))[0], open: await dialogOpen() };
expect("unlock: starts at 1 d (F3)", (await page.inputValue("#unlock-duration")) === "86400", await page.inputValue("#unlock-duration"));
await page.selectOption("#unlock-duration", String(3600));
await page.click("#unlock-button");
await tapApprove();
await page.waitForSelector("#token-dialog[open]", { timeout: 15000 });
checks.lockedRequest.after = { href: await href(), agent: await page.inputValue("#token-agent"), cidrs: await page.inputValue("#token-cidrs"), vault: (await vaultRead("/v1/status")).vault };
expect("mint request: while the vault is locked it says to unlock, and the unlock opens the mint form with it",
  checks.lockedRequest.href === "https://broker.test/#vault" && checks.lockedRequest.open === 0
  && checks.lockedRequest.notice === "Unlock the vault, and the form to add laptop-later opens."
  && checks.lockedRequest.after.href === "https://broker.test/#tokens" && checks.lockedRequest.after.agent === "laptop-later"
  && checks.lockedRequest.after.cidrs === "100.64.0.9/32" && checks.lockedRequest.after.vault === "unlocked", checks.lockedRequest);
// Hold the dialog's Back until a real click selects the Vault tab.
await page.waitForFunction(() => history.state?.layer === 1);
await page.evaluate(() => {
  const go = history.go;
  history.go = function (delta) {
    history.go = go;
    window.finishMintBack = () => new Promise((resolve) => {
      window.addEventListener("popstate", () => resolve(), { once: true });
      go.call(history, delta);
    });
  };
});
await page.keyboard.press("Escape");
await page.waitForFunction(() => typeof window.finishMintBack === "function");
const mintHistory = await cdp.send("Page.getNavigationHistory");
const vaultTab = page.locator('#nav a[href="#vault"]');
await vaultTab.click();
await page.evaluate(() => window.finishMintBack());
const afterMintBack = await cdp.send("Page.getNavigationHistory");
checks.mintBack = {
  href: await href(),
  current: await vaultTab.getAttribute("aria-current"),
  vaultVisible: await visible("#vault"),
  steps: afterMintBack.currentIndex - mintHistory.currentIndex,
  addedEntries: afterMintBack.entries.length - mintHistory.entries.length,
};
expect("mint request: a Vault tab click survives Escape's Back without adding a history entry",
  checks.mintBack.href === "https://broker.test/#vault" && checks.mintBack.current === "page"
  && checks.mintBack.vaultVisible && checks.mintBack.steps === -1 && checks.mintBack.addedEntries === 0, checks.mintBack);
// Likewise a renew link: it says to unlock, and the unlock opens the token's renew dial.
// The mint dialog's Back transition can overtake a same-document navigation.
await openLink("#vault");
await page.click("#header-lock");
await tapApprove();
await page.waitForSelector("#unlock-card:not([hidden])", { timeout: 15000 });
await openLink(`#renew=${awsLinked.id}`);
await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
checks.lockedRenew = { href: await href(), notice: (await text("#notice"))[0] };
await page.selectOption("#unlock-duration", String(3600));
await page.click("#unlock-button");
await tapApprove();
checks.lockedRenew.focused = (await renewDialOpen()).ok;
checks.lockedRenew.after = await href();
expect("renew link: while the vault is locked it says to unlock, and the unlock opens the token's renew dial",
  checks.lockedRenew.href === "https://broker.test/#vault" && checks.lockedRenew.notice === "Unlock the vault, and Renew opens."
  && checks.lockedRenew.focused && checks.lockedRenew.after === "https://broker.test/#tokens", checks.lockedRenew);
const lockForLink = async () => {
  await openLink("#vault");
  await page.click("#header-lock");
  await tapApprove();
  await page.waitForSelector("#unlock-card:not([hidden])", { timeout: 15000 });
};
// The unlock's tap is open when the page load's lists land: the link still opens, once, after the unlock.
await lockForLink();
let releaseTokens;
const tokensHeld = new Promise((resolve) => { releaseTokens = resolve; });
await setRoute("https://broker.test/v1/tokens", async (route) => { await tokensHeld; await route.fallback(); });
await openLink("#mint=laptop-overlap&cidr=100.64.0.10/32&host=broker.test");
await page.click("#header-unlock");
await page.selectOption("#unlock-duration", String(3600));
await page.click("#unlock-button");
await page.waitForSelector("#tap[open] .tap-body");
releaseTokens();
await clearRoute("https://broker.test/v1/tokens");
await page.waitForFunction(() => document.querySelectorAll("#token-list .token-card").length > 0);
await tapApprove();
const overlapped = await settle(() => page.evaluate(() => ({ agent: document.getElementById("token-agent").value, open: document.getElementById("token-dialog").open,
  busy: document.body.classList.contains("busy"), hash: location.hash })), (x) => x.open && !x.busy);
expect("mint request: an unlock that overlaps the page load's reads still opens the mint form with it",
  overlapped.ok && overlapped.last.agent === "laptop-overlap" && overlapped.last.hash === "#tokens", overlapped.last);
// A credential link waits for the unlock too.
await lockForLink();
await openLink("#credential=github-octo");
await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
const lockedCredential = (await text("#notice"))[0];
await page.selectOption("#unlock-duration", String(3600));
await page.click("#unlock-button");
await tapApprove();
const credentialShown = await settle(() => page.evaluate(() => ({ dialog: document.querySelector("dialog[open]:not(#tap)")?.textContent.includes("github-octo") ?? false, hash: location.hash })), (x) => x.dialog);
expect("credential link: while the vault is locked it says to unlock, and the unlock opens the credential",
  lockedCredential === "Unlock the vault, and the credential opens." && credentialShown.ok && credentialShown.last.hash === "#credentials", [lockedCredential, credentialShown.last]);
// When the read after an unlock with a waiting link fails, the banner says the page is not up to date, not that the unlock failed.
await lockForLink();
await openLink("#mint=laptop-stale&cidr=100.64.0.10/32&host=broker.test");
await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
await page.selectOption("#unlock-duration", String(3600));
await page.click("#unlock-button");
await page.waitForSelector("#tap[open] .tap-body");
await setRoute("https://broker.test/v1/status", (route) => route.fulfill({
  status: 500,
  json: { error: "internal", message: "status read failed" },
  headers: { "cache-control": "no-store" },
}));
await tapApprove();
await page.waitForSelector("#error:not([hidden])", { timeout: 15000 });
const unlockStaleErr = (await text("#error p"))[0];
await clearRoute("https://broker.test/v1/status");
expect("link after unlock: a failed post-unlock read says Not up to date, not Not done",
  unlockStaleErr.startsWith("Not up to date: "), unlockStaleErr);
// A link opened in a page already open, by a hashchange and no load, does what it does at a load.
const followLink = (fragment) => page.evaluate((f) => { location.hash = f; }, fragment);
// linkInHistory says whether a link's fragment is left in any entry of the tab's history.
const linkInHistory = async () => (await cdp.send("Page.getNavigationHistory")).entries.some((x) => /#(setup|mint|renew)=/.test(x.url));
await openLink("#vault");
await page.waitForFunction(() => !document.getElementById("vault").hidden);
await page.evaluate(() => { window.sameDocument = true; });
await followLink("#mint=laptop-open&cidr=100.64.0.11/32&host=broker.test");
await page.waitForSelector("#token-dialog[open]", { timeout: 15000 });
checks.openPageMint = { href: await href(), agent: await page.inputValue("#token-agent"), cidrs: await page.inputValue("#token-cidrs"), host: await page.inputValue("#token-host"),
  note: await visible("#token-request-note"), left: await linkInHistory(), same: await page.evaluate(() => window.sameDocument === true) };
expect("mint request: opened in a page already open, it opens the filled mint form, the fragment gone from the address bar and the history",
  checks.openPageMint.href === "https://broker.test/#tokens" && checks.openPageMint.agent === "laptop-open" && checks.openPageMint.cidrs === "100.64.0.11/32"
  && checks.openPageMint.host === "broker.test" && checks.openPageMint.note && !checks.openPageMint.left && checks.openPageMint.same, checks.openPageMint);
// The page drew its token list before the token the renew link names was in it.
await setRoute("https://broker.test/v1/tokens", async (route) => {
  const list = await vaultRead("/v1/tokens");
  await route.fulfill({ json: { ...list, tokens: list.tokens.filter((t) => t.id !== awsLinked.id) }, headers: { "cache-control": "no-store" } });
});
await openLink("#tokens");
await page.waitForFunction(() => document.getElementById("tokens").textContent.includes("laptop-codex"));
await clearRoute("https://broker.test/v1/tokens");
await followLink(`#renew=${awsLinked.id}`);
checks.openPageRenew = { focused: (await renewDialOpen()).ok, href: await href(), left: await linkInHistory(), error: await visible("#error"), said: await text("#error p"), rows: await page.locator(`#renew-${awsLinked.id}`).count() };
expect("renew link: opened in a page already open, it reads the machines again and opens the token's renew dial, the fragment gone",
  checks.openPageRenew.focused && checks.openPageRenew.href === "https://broker.test/#tokens" && !checks.openPageRenew.left && !checks.openPageRenew.error, checks.openPageRenew);
// A link that arrives during a flow waits for it: the tap closes, the flow ends, then the link opens.
await openLink("#mint=laptop-busy&cidr=100.64.0.12/32&host=broker.test");
await page.waitForSelector("#token-dialog[open]", { timeout: 15000 });
await page.click("#token-form button[type=submit]");
await page.waitForSelector("#tap[open] .tap-body");
await page.waitForFunction(() => history.state?.layer === 2);
await followLink("#mint=laptop-next&cidr=100.64.0.13/32&host=broker.test");
const nextMint = await settle(() => page.evaluate(() => ({ agent: document.getElementById("token-agent").value, open: document.getElementById("token-dialog").open,
  tap: document.getElementById("tap").open, busy: document.body.classList.contains("busy"), layer: history.state?.layer ?? 0 })),
(x) => x.agent === "laptop-next" && x.open && !x.tap && !x.busy && x.layer === 1);
checks.openPageBusy = { ...nextMint.last, left: await linkInHistory() };
expect("link: one that arrives during a passkey tap opens once the flow ends, and no history entry keeps its fragment", nextMint.ok && !checks.openPageBusy.left, checks.openPageBusy);
checks.openPageRefused = [];
for (const [fragment, said] of [["#mint=laptop-open&credentials=github-octo", "This link's request"], ["#renew=short", "This link's token id"], ["#setup=short", "This link's setup code"]]) {
  await openLink("#vault");
  await page.waitForFunction(() => !document.getElementById("vault").hidden);
  await followLink(fragment);
  await page.waitForSelector("#error:not([hidden])", { timeout: 15000 });
  checks.openPageRefused.push({ said, href: await href(), error: (await text("#error p"))[0], open: await dialogOpen(), left: await linkInHistory() });
}
expect("link: a refused one opened in a page already open is named, opens nothing and leaves the address bar and the history",
  checks.openPageRefused.every((x) => x.href === "https://broker.test/" && x.open === 0 && !x.left
    && x.error.startsWith(`Not done: ${x.said} was refused, and nothing was filled: `)), checks.openPageRefused);
// A setup link once the vault is set up is not used.
await openLink("#setup=7WHQISYB6TIIA2B3C4D5E6F7GH");
await page.waitForSelector("#notice:not([hidden])", { timeout: 15000 });
checks.setupLinkLate = { href: await href(), notice: (await text("#notice"))[0], code: await page.inputValue("#setup-code") };
expect("setup link: once the vault is set up the page says so, fills nothing and clears the fragment",
  checks.setupLinkLate.href === "https://broker.test/" && checks.setupLinkLate.notice === "The vault is already set up, so this link's setup code was not used."
  && checks.setupLinkLate.code === "", checks.setupLinkLate);

// ---- the setup view, shown by a status that says setup is needed ----
const setupBase = await vaultRead("/v1/status");
await setRoute("https://broker.test/v1/status", (route) => route.fulfill({
  json: { ...setupBase, vault: "uninitialized", setup_needed: true, window_ends_at: null, passkeys: [] },
  headers: { "cache-control": "no-store" },
}));
await openLink("#setup=%3Cscript%3Ealert(1)%3C%2Fscript%3E");
await page.waitForSelector("#setup:not([hidden])");
await page.waitForSelector("#error:not([hidden])", { timeout: 15000 });
checks.setupLinkBad = { href: await href(), code: await page.inputValue("#setup-code"), error: (await text("#error p"))[0] };
expect("setup link: a malformed code is refused and named, the fragment cleared, the field left empty",
  checks.setupLinkBad.href === "https://broker.test/" && checks.setupLinkBad.code === ""
  && checks.setupLinkBad.error === "Not done: This link's setup code was refused, and nothing was filled: a setup code is 26 letters and digits 2–7.", checks.setupLinkBad);
await openLink("#setup=7WHQISYB6TIIA2B3C4D5E6F7GH");
await page.waitForSelector("#setup:not([hidden])");
await page.waitForFunction(() => document.getElementById("setup-code").value !== "", null, { timeout: 15000 });
checks.setupView = { lede: (await text("#setup .about-body p"))[0], nameHints: await text("#setup-name ~ .hint"), describes: await page.getAttribute("#setup-name", "aria-describedby"),
  href: await href(), code: await page.inputValue("#setup-code"), focus: await page.evaluate(() => document.activeElement && document.activeElement.id),
  stored: await page.evaluate(() => Object.keys(localStorage).filter((k) => (localStorage.getItem(k) || "").includes("7WHQISYB"))) };
expect("setup: the info fold says a synced passkey opens the vault too, and the name field says where each kind of passkey lives",
  /on this device and on any device your passkey provider syncs it to, and any you add later/.test(checks.setupView.lede)
  && checks.setupView.nameHints[0] === "A passkey in iCloud Keychain or Google Password Manager syncs to every device on that account. A passkey on a security key with PRF stays on the key."
  && checks.setupView.describes === "setup-name-sync setup-name-error", checks.setupView);
expect("setup link: the code fills Setup code, the fragment is gone from the address bar and the history, no storage holds it, and the passkey name is next",
  checks.setupView.href === "https://broker.test/" && checks.setupView.code === "7WHQISYB6TIIA2B3C4D5E6F7GH" && checks.setupView.focus === "setup-name"
  && checks.setupView.stored.length === 0, checks.setupView);
await openLink("");
await page.waitForSelector("#setup:not([hidden])");
const setupBefore = await page.inputValue("#setup-code");
await followLink("#setup=7WHQISYB6TIIA2B3C4D5E6F7GH");
const setupFilled = await settle(() => page.inputValue("#setup-code"), (code) => code !== "");
checks.openPageSetup = { before: setupBefore, code: setupFilled.last, href: await href(), left: await linkInHistory(), focus: await page.evaluate(() => document.activeElement?.id) };
expect("setup link: opened in a page already open, the code fills Setup code and the fragment is gone from the address bar and the history",
  checks.openPageSetup.before === "" && checks.openPageSetup.code === "7WHQISYB6TIIA2B3C4D5E6F7GH" && checks.openPageSetup.href === "https://broker.test/"
  && !checks.openPageSetup.left && checks.openPageSetup.focus === "setup-name", checks.openPageSetup);
checks.setupHeadingRect = await page.evaluate(() => {
  const r = document.getElementById("setup-title").getBoundingClientRect();
  return { width: Math.round(r.width), height: Math.round(r.height) };
});
expect("V2: #setup-title is visible (not 1x1 sr-only clipped)", checks.setupHeadingRect.width > 10 && checks.setupHeadingRect.height > 10, checks.setupHeadingRect);
await capture("vault-setup");
await clearRoute("https://broker.test/v1/status");

// ---- a form draft lasts 24 h ----
const passkeyDraftAge = (ms) => page.evaluate((age) => localStorage.setItem("scro.draft.passkey",
  JSON.stringify({ saved_at: Date.now() - age, fields: { passkey_name: "draft-check", kind: "unlocks" } })), ms);
await passkeyDraftAge(24 * 3600 * 1000 - 60 * 1000);
await openLink("#passkeys");
checks.draftFresh = (await settle(() => text("#passkey-drafts p"), (t) => t.length > 0)).last;
await passkeyDraftAge(24 * 3600 * 1000 + 60 * 1000);
await openLink("#passkeys");
const draftStale = await settle(() => page.evaluate(() => ({ stored: localStorage.getItem("scro.draft.passkey"), shown: !document.getElementById("passkey-drafts").hidden })), (s) => s.stored === null);
expect("form draft: one saved 23 h 59 min ago is offered to resume, one saved 24 h 1 min ago is dropped from storage and not offered",
  /^Unsent passkey draft-check, saved /.test(checks.draftFresh[0] || "") && draftStale.ok && !draftStale.last.shown, [checks.draftFresh, draftStale.last]);

// ---- a status whose state_seq went down, and a window cap below 24 h ----
const stubStatus = async (edit) => {
  const base = await vaultRead("/v1/status");
  return setRoute("https://broker.test/v1/status", (route) => route.fulfill({
    json: { ...base, ...edit },
    headers: { "cache-control": "no-store" },
  }));
};
// The page keeps the highest state_seq this device saw, and warns when the proxy process reports a lower one.
const seenSeq = Number(await page.evaluate(() => localStorage.getItem("scro.state_seq")));
await stubStatus({ state_seq: seenSeq - 1 });
await openLink("#vault");
await page.waitForSelector("#state-warning:not([hidden])", { timeout: 15000 });
checks.rollback = (await text("#state-warning"))[0];
expect("state_seq: a state below the one this device saw shows the rollback warning", seenSeq > 1
  && checks.rollback === `State rolled back? This device last saw state ${seenSeq}; the proxy process now reports state ${seenSeq - 1}. Someone may have restored an older state.json, which can bring back revoked machines or removed rules. I restored it on purpose`,
  [seenSeq, checks.rollback]);
await capture("state-rollback");
await page.click("#state-warning button:has-text('I restored it on purpose')");
checks.rollbackKept = { shown: await visible("#state-warning"), seen: await page.evaluate(() => localStorage.getItem("scro.state_seq")) };
expect("state_seq: I restored it on purpose hides the warning and keeps the lower state as seen", !checks.rollbackKept.shown && checks.rollbackKept.seen === String(seenSeq - 1), checks.rollbackKept);
await clearRoute("https://broker.test/v1/status");
// C154: with a cap below 24 h, unlock and Extend offer the quick choices below the cap and the cap, and start at the cap.
await stubStatus({ max_window_s: 6 * 3600 });
await openLink("#vault");
checks.cappedChoices = (await settle(windowChoices, (c) => c.every((x) => x.choices.length > 0))).last;
expect("unlock and extend: a 6 h cap offers 15 min, 1 h, 4 h and 6 h, and starts at 6 h", JSON.stringify(checks.cappedChoices) === windowChoicesUpTo(["15 min", "1 h", "4 h", "6 h (maximum)"], 6 * 3600), checks.cappedChoices);
// V7: clicking 1 h chip on a 6 h cap keeps the 6 h cap chip present and keeps aria-describedby on radiogroup.
await page.click("#header-extend");
await page.waitForSelector("#extend-dialog[open]");
await page.click('#extend-form .chips label.chip[data-value="3600"]');
checks.cappedChipsAfterClick = await page.evaluate(() => ({
  values: [...document.querySelectorAll("#extend-form .chips label.chip")].map((l) => l.dataset.value),
  described: document.querySelector('#extend-form .chips[role="radiogroup"]')?.getAttribute("aria-describedby") || "",
}));
expect("V7: 6 h cap chip survives clicking 1 h and radiogroup keeps aria-describedby",
  checks.cappedChipsAfterClick.values.includes("21600") && checks.cappedChipsAfterClick.described.includes("extend-duration-ends"), checks.cappedChipsAfterClick);
await page.keyboard.press("Escape");
await clearRoute("https://broker.test/v1/status");

// ---- O2-a: Vault-local Text size in Settings sheet (Small keeps inputs >= 16px & targets px-floored >= 44px) ----
await openLink("#vault");
await page.click("#menu-trigger");
await page.waitForSelector("#menu-dialog[open]");
await page.click("#drawer-settings");
await page.waitForSelector("#settings-dialog[open]");
await page.selectOption("#text-size", "small");
await capture("settings-sheet");
await page.setViewportSize({ width: 390, height: 844 });
await page.waitForTimeout(100);
checks.textSizeSmall = {
  attr: await page.evaluate(() => document.documentElement.dataset.textSize),
  stored: await page.evaluate(() => localStorage.getItem("scro-vault-text-size")),
  smallInputs: await checkInputFontSizes(page, 16),
  touch: await checkTouchTargets(page, { minSize: 43.5, waivers: PHONE_TOUCH_WAIVERS }),
};
expect("O2-a: Small text size persists and keeps inputs >= 16px and px-floored targets >= 44px",
  checks.textSizeSmall.attr === "small" && checks.textSizeSmall.stored === "small"
  && checks.textSizeSmall.smallInputs.length === 0 && checks.textSizeSmall.touch.failures.length === 0, checks.textSizeSmall);
await page.selectOption("#text-size", "default");
await page.keyboard.press("Escape");
await page.setViewportSize({ width: 1280, height: 900 });

// ---- cloud jobs, the Machines view's second sub-tab ----
await openLink("#tokens");
// The plus adds what the open sub-tab lists.
const adds = () => page.evaluate(() => ["token-add", "jwt-trust-add"].filter((id) => document.getElementById(id).checkVisibility()));
checks.subTabs = { machines: { adds: await adds(), open: await subTab(), list: await visible("#token-list") } };
await page.click('.subtabs a[href="#cloud-jobs"]');
checks.subTabs.jobs = { adds: await adds(), open: await subTab(), list: await visible("#token-list"), nav: await page.getAttribute('#nav a[href="#tokens"]', "aria-current"), empty: (await text("#jwt-trust-list > li"))[0] };
expect("sub-tabs: Machines and Cloud jobs each show their own list, and the plus adds to the open one",
  JSON.stringify(checks.subTabs.machines) === JSON.stringify({ adds: ["token-add"], open: ["#tokens"], list: true })
  && JSON.stringify(checks.subTabs.jobs.adds) === JSON.stringify(["jwt-trust-add"]) && JSON.stringify(checks.subTabs.jobs.open) === JSON.stringify(["#cloud-jobs"])
  && !checks.subTabs.jobs.list && checks.subTabs.jobs.nav === "page" && checks.subTabs.jobs.empty.startsWith("No cloud jobs yet."), checks.subTabs);
await page.click("#jwt-trust-add");
await page.waitForSelector("#jwt-trust-dialog[open]");
checks.trustBack = await text("#jwt-trust-dialog .view-back");
await page.fill("#jwt-trust-form [name=id]", "octo-release");
await page.fill("#jwt-trust-form [name=agent_id]", "ci-octo");
await page.fill("#jwt-trust-form [name=claims]", "repository_owner_id=583231\nrepository_id=1296269");
await capture("jwt-trust-form");
await page.click("#jwt-trust-form button[type=submit]");
await tapApprove();
const trustRow = "#tokens #jwt-trust-list > li.trust-card";
const trustNotice = (want) => settle(() => page.evaluate(() => ["notice", "error"].map((id) => {
  const box = document.getElementById(id);
  return box.hidden ? "" : box.textContent;
})), ([notice, error]) => notice === want && error === "");
await page.waitForSelector(trustRow);
checks.trustAddedNotice = await trustNotice("Saved cloud job octo-release.");
expect("cloud jobs: the page says it saved the new one", checks.trustAddedNotice.ok, checks.trustAddedNotice.last);
checks.trustAdded = { hash: await page.evaluate(() => location.hash), row: (await text(trustRow))[0], count: (await text("#jwt-trust-count"))[0] };
expect("cloud jobs: one is added, and its sub-tab stays open and counts it", checks.trustBack[0] === "Cloud jobs"
  && checks.trustAdded.hash === "#cloud-jobs" && checks.trustAdded.row.includes("octo-release") && checks.trustAdded.count === "1", [checks.trustBack, checks.trustAdded]);
await page.click(`${trustRow} .row-open`);
await page.waitForSelector("#info-dialog[open]");
const jobFacts = () => page.evaluate(() => Object.fromEntries([...document.querySelectorAll("#info-dialog-body dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent])));
checks.jobInfo = await jobFacts();
expect("cloud jobs: a tap on one shows its details", checks.jobInfo["Name in approvals"] === "ci-octo" && checks.jobInfo["Token lifetime"] === "15 min" && checks.jobInfo["Pinned claims"]?.includes("repository_id=1296269"), checks.jobInfo);
await back("#info-dialog");
await capture("jwt-trusts");
checks.noticeShift = [await page.evaluate(() => Math.round(document.getElementById("jwt-trust-list").getBoundingClientRect().top))];
await page.click(`${trustRow} button[aria-label="Edit octo-release"]`);
await page.waitForSelector("#jwt-trust-dialog[open]");
await page.fill("#jwt-trust-form [name=ttl_s]", "1800");
await page.click("#jwt-trust-form button[type=submit]");
await tapApprove();
checks.trustEditedNotice = await trustNotice("Saved cloud job octo-release.");
expect("cloud jobs: the page says it saved the edited one", checks.trustEditedNotice.ok, checks.trustEditedNotice.last);
checks.noticeShift.push(await page.evaluate(() => Math.round(document.getElementById("jwt-trust-list").getBoundingClientRect().top)));
expect("a notice floats over the page and moves nothing", await visible("#notice") && checks.noticeShift[0] === checks.noticeShift[1], checks.noticeShift);
checks.aboutFolds = await page.evaluate(() => [...document.querySelectorAll("#tokens details.about:not([hidden]) > summary")].map((el) => el.getAttribute("aria-label")));
expect("cloud jobs: the fold at the end explains cloud jobs", JSON.stringify(checks.aboutFolds) === JSON.stringify(["About cloud jobs"]), checks.aboutFolds);
await page.click(`${trustRow} .row-open`);
await page.waitForSelector("#info-dialog[open]");
checks.trustEdited = await jobFacts();
expect("cloud jobs: an edit changes it", checks.trustEdited["Token lifetime"] === "30 min", checks.trustEdited);
await back("#info-dialog");

// A cloud job's lock icon asks which run to block.
const runId = "jwt:octo-release:repo:octo/hello:ref:refs/heads/main";
const jobBlockURL = "https://broker.test/v1/jwt-trusts";
const jobBlockHandlers = new Set();
const heldJobRoute = Promise.withResolvers();
const resumeJobRoute = Promise.withResolvers();
const abortedJobRoute = Promise.withResolvers();
const lateJobRoute = Promise.withResolvers();
const resumeLateJobRoute = Promise.withResolvers();
let jobBlockClosing = false;
let heldJobRouteFulfilled = false;
let lateJobRouteContinued = false;
let heldJobResponseBody;
const jobBlockRoute = async (route) => {
  const probe = route.request().headers()["x-scro-e2e-drain-route"];
  if (probe === "late") {
    lateJobRoute.resolve();
    await resumeLateJobRoute.promise;
  }
  if (jobBlockClosing) {
    if (probe === "late") lateJobRouteContinued = true;
    return route.fallback();
  }
  const pending = (async () => {
    const real = await vaultRead("/v1/jwt-trusts");
    const isProbe = probe === "1";
    const json = { ...real, jwt_trusts: real.jwt_trusts.map((t) => ({ ...t, runs: [{ instance_id: runId, display_hint: "octo/hello release #12", connected_at: new Date().toISOString() }] })) };
    if (isProbe) {
      heldJobResponseBody = JSON.stringify(json);
      heldJobRoute.resolve();
      await resumeJobRoute.promise;
    }
    if (probe === "abort") {
      // Leave more body data than Chromium buffers without a reader.
      json.test_padding = "x".repeat(8 * 1024 * 1024);
    }
    await route.fulfill({ json });
    if (isProbe) heldJobRouteFulfilled = true;
    if (probe === "abort") abortedJobRoute.resolve();
  })();
  jobBlockHandlers.add(pending);
  return pending.finally(() => jobBlockHandlers.delete(pending));
};
await setRoute(jobBlockURL, jobBlockRoute);
await openLink("#cloud-jobs");
await page.waitForSelector(trustRow);
checks.jobBlock = { heights: [await cardHeights(trustRow)] };
await page.click(`${trustRow} .block-button`);
await page.waitForSelector("#block-dialog[open]");
checks.jobBlock.choices = await text("#block-choices .choice-title");
await capture("block-dialog-runs");
await page.click("#block-choices label:nth-of-type(2)");
await page.click("#block-submit");
checks.jobBlock.run = await settle(() => cardOf(trustRow), (c) => c.on);
expect("cloud jobs: the lock icon blocks every run or one", JSON.stringify(checks.jobBlock.choices) === JSON.stringify(["Every run", "repo:octo/hello:ref:refs/heads/main · octo/hello release #12"])
  && checks.jobBlock.run.ok && checks.jobBlock.run.last.badge === "1 run blocked", checks.jobBlock);
checks.jobBlock.heights.push(await cardHeights(trustRow));
expect("cloud jobs: a block keeps the card's height", JSON.stringify(checks.jobBlock.heights[0]) === JSON.stringify(checks.jobBlock.heights[1]), checks.jobBlock.heights);
await capture("job-blocked");
await page.click(`${trustRow} .block-button`);
await page.waitForSelector("#block-dialog[open]");
checks.jobBlock.lift = (await text("#block-submit"))[0];
await page.click("#block-submit");
await page.waitForSelector("#tap[open]");
checks.jobBlock.tap = await text("#tap .facts-dl");
await page.click("#tap-approve");
checks.jobBlock.lifted = await settle(() => cardOf(trustRow), (c) => !c.on);
expect("cloud jobs: the same icon lifts the run's block", checks.jobBlock.lift === "Lift the block" && checks.jobBlock.lifted.ok, checks.jobBlock);

function jobBlockRequestEnd(probe) {
  const end = Promise.withResolvers();
  const match = (request) => request.url() === jobBlockURL && request.method() === "GET"
    && request.headers()["x-scro-e2e-drain-route"] === probe;
  const finished = (request) => {
    if (match(request)) end.resolve({ event: "requestfinished" });
  };
  const failed = (request) => {
    if (match(request)) end.resolve({ event: "requestfailed", reason: request.failure()?.errorText });
  };
  const deadline = setTimeout(() => end.resolve({ event: "timeout" }), 10000);
  page.on("requestfinished", finished);
  page.on("requestfailed", failed);
  return end.promise.finally(() => {
    clearTimeout(deadline);
    page.off("requestfinished", finished);
    page.off("requestfailed", failed);
  });
}

const readJobBlockProbe = (probe) => page.evaluate(async (probe) => {
  const controller = new AbortController();
  const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(10000)]);
  let ok = false;
  try {
    const response = await fetch("/v1/jwt-trusts", {
      headers: { "x-scro-e2e-drain-route": probe },
      signal,
    });
    ok = response.ok;
    if (probe === "abort" && !signal.aborted) {
      await new Promise(resolve => {
        window.abortJobBlockProbe = () => controller.abort();
        signal.addEventListener("abort", resolve, { once: true });
      });
      delete window.abortJobBlockProbe;
    }
    return { ok, body: JSON.stringify(await response.json()) };
  } catch (error) {
    return { ok, error: error.name };
  }
}, probe);

const jobBlockProbeCompleted = (response, end) => response.ok
  && end.event === "requestfinished"
  && typeof response.body === "string" && response.body === heldJobResponseBody;

// Force a real requestFailed after the fulfill ACK and after the browser sees
// successful headers. The completion predicate must refuse it.
const abortedJobBlockEnd = jobBlockRequestEnd("abort");
const abortedJobBlockProbe = readJobBlockProbe("abort");
await Promise.race([abortedJobRoute.promise, abortedJobBlockProbe.then(() => {
  throw new Error("cloud-job abort probe completed before fulfill acknowledgment");
})]);
await page.waitForFunction(() => typeof window.abortJobBlockProbe === "function", undefined, { timeout: 10000 });
await page.evaluate(() => window.abortJobBlockProbe());
const abortedJobReply = await abortedJobBlockProbe;
const abortedJobEnd = await abortedJobBlockEnd;
expect("cloud jobs: a failed request after fulfill acknowledgment is incomplete",
  abortedJobReply.ok && abortedJobReply.error === "AbortError"
    && abortedJobEnd.event === "requestfailed" && abortedJobEnd.reason === "net::ERR_ABORTED"
    && !jobBlockProbeCompleted(abortedJobReply, abortedJobEnd),
  { ok: abortedJobReply.ok, error: abortedJobReply.error, ...abortedJobEnd });

// Hold one real intercepted GET across the start of teardown. Removing the
// interceptor before its fulfill is acknowledged can dispose the route.
const jobBlockEnd = jobBlockRequestEnd("1");
const jobBlockProbe = readJobBlockProbe("1");
await Promise.race([heldJobRoute.promise, jobBlockProbe.then(() => {
  throw new Error("cloud-job route probe completed without entering the interceptor");
})]);
queueMicrotask(resumeJobRoute.resolve);
while (jobBlockHandlers.size > 0) await Promise.all(jobBlockHandlers);
expect("cloud jobs: held route fulfills before interceptor removal", heldJobRouteFulfilled, heldJobRouteFulfilled);
// Dispatch another GET after the first drain and hold it at handler admission.
const lateJobBlockProbe = readJobBlockProbe("late");
await Promise.race([lateJobRoute.promise, lateJobBlockProbe.then(() => {
  throw new Error("cloud-job late probe completed without entering the interceptor");
})]);
const jobBlockReply = await jobBlockProbe;
const jobBlockTerminal = await jobBlockEnd;
expect("cloud jobs: the held request completes", jobBlockProbeCompleted(jobBlockReply, jobBlockTerminal),
  { ok: jobBlockReply.ok, error: jobBlockReply.error, ...jobBlockTerminal });

jobBlockClosing = true;
resumeLateJobRoute.resolve();
const lateJobReply = await lateJobBlockProbe;
expect("cloud jobs: a late GET passes through the closing interceptor",
  lateJobRouteContinued && lateJobReply.ok && typeof lateJobReply.body === "string",
  { continued: lateJobRouteContinued, ok: lateJobReply.ok, error: lateJobReply.error });
while (jobBlockHandlers.size > 0) await Promise.all(jobBlockHandlers);
await clearRoute(jobBlockURL);
await openLink("#audit");
checks.blockAudit = await settle(() => text("#audit-list .audit-what"), (t) => t.includes("Block started") && t.includes("Block lifted"));
expect("audit: a block's start and lift", checks.blockAudit.ok, checks.blockAudit.last);
await openLink("#cloud-jobs");

// ---- V19: 320x568 overflow smoke across core tabs ----
await page.setViewportSize({ width: 320, height: 568 });
checks.narrow320 = {};
for (const tab of ["#vault", "#proxy-ca", "#credentials", "#tokens", "#cloud-jobs", "#passkeys", "#audit"]) {
  await page.evaluate((h) => { location.hash = h; }, tab);
  await page.waitForTimeout(150);
  checks.narrow320[tab] = await checkNoHorizontalOverflow(page);
  expect(`320px no overflow on ${tab}`, checks.narrow320[tab].ok, checks.narrow320[tab]);
}
await page.setViewportSize({ width: 1280, height: 900 });
await openLink("#cloud-jobs");
const subTabsTop = () => page.evaluate(() => Math.round(document.querySelector(".subtabs:not([hidden])").getBoundingClientRect().top));
checks.actionShift = [await subTabsTop()];
await page.click(`${trustRow} button[aria-label="Remove octo-release"]`);
await page.waitForSelector("#tap[open]");
checks.actionShift.push(await subTabsTop());
expect("an action moves nothing on the page behind its tap", checks.actionShift[0] === checks.actionShift[1], checks.actionShift);
checks.jobRemoveTap = { danger: await page.locator("#tap .tap-danger").count(), button: (await text("#tap-approve"))[0], red: await page.locator("#tap.deletes").count() };
expect("cloud jobs: removing one widens nothing, so its tap has no second confirmation, and deletes, so its button is red", checks.jobRemoveTap.danger === 0 && checks.jobRemoveTap.red === 1 && await enabled("#tap-approve"), checks.jobRemoveTap);
await tapApprove();
checks.trustRemoved = await settle(() => text("#tokens #jwt-trust-list > li"), (t) => t.length === 1 && t[0].startsWith("No cloud jobs yet."));
expect("cloud jobs: one is removed", checks.trustRemoved.ok, checks.trustRemoved.last);
checks.trustRemovedNotice = await trustNotice("Removed cloud job octo-release.");
expect("cloud jobs: the page says it removed one", checks.trustRemovedNotice.ok, checks.trustRemovedNotice.last);

// ---- V21: changeCredentialsFlow (#change-creds-view) ----
{
  const allCreds = (await vaultRead("/v1/credentials")).credentials.map((c) => c.id);
  const agentTok = (await vaultRead("/v1/tokens")).tokens.find((t) => t.agent_id === "laptop-claude") || (await vaultRead("/v1/tokens")).tokens[0];
  const toAdd = allCreds.find((id) => !agentTok.credentials.includes(id));
  const toRelease = agentTok.credentials[0];
  if (toAdd) {
    const ccAsk = await agentJSON("/v1/credential-requests", { credentials: [toAdd], ...(toRelease ? { release: [toRelease] } : {}) });
    expect("change-creds: agent host accepts request-key by ids", ccAsk.status === 201 && Boolean(ccAsk.body.request_id), ccAsk);
    await openLink(`#request=${ccAsk.body.request_id}`);
    await page.waitForSelector("#change-creds-view:not([hidden]) #cc-save:not([disabled])", { timeout: 15000 });
    checks.ccReady = await page.evaluate(() => ({
      tag: document.getElementById("change-creds-view").tagName,
      dismissButtons: [...document.querySelectorAll("#change-creds-view button")].filter((b) => b.textContent.trim() === "Dismiss").length,
      hasKeyGlyph: getComputedStyle(document.getElementById("cc-save"), "::before").width === "22px",
      hasFoldBtn: Boolean(document.querySelector('button[data-fold-for="cc-signed"]')),
    }));
    expect("V21: #change-creds-view is a navigable view, drops Dismiss, styles #cc-save as direct passkey CTA, and uses foldDialog",
      checks.ccReady.tag === "SECTION" && checks.ccReady.dismissButtons === 0 && checks.ccReady.hasKeyGlyph && checks.ccReady.hasFoldBtn, checks.ccReady);
    await capture("change-credentials");
    await page.click('button[data-fold-for="cc-signed"]');
    await page.waitForSelector("#cc-signed[open]");
    await page.keyboard.press("Escape");
    await page.waitForSelector("#cc-signed:not([open])", { state: "attached" });
    // Dismiss via Escape (covers ready --dismiss--> dismissed) and re-open.
    await page.keyboard.press("Escape");
    await page.waitForSelector('#change-creds-view[hidden][data-state="dismissed"]', { state: "attached" });
    await openLink(`#request=${ccAsk.body.request_id}`);
    await page.waitForSelector("#change-creds-view:not([hidden]) #cc-save:not([disabled])", { timeout: 15000 });
    // Toggle a checkbox and toggle back (covers ready --change--> ready).
    await page.click('#change-creds-main fieldset input[type="checkbox"]');
    await page.click('#change-creds-main fieldset input[type="checkbox"]');
    await page.waitForSelector("#change-creds-view:not([hidden]) #cc-save:not([disabled])", { timeout: 15000 });
    // Cancel passkey prompt once (covers prompting --cancelled--> ready).
    await cdp.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: false });
    await page.click("#cc-save");
    await page.waitForSelector('#change-creds-view[data-state="ready"] #cc-save:not([disabled])', { timeout: 15000 });
    await cdp.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: true });
    // Save with passkey (covers prompting --signed--> saving --saved--> done).
    await page.click("#cc-save");
    await page.waitForSelector("#cc-done", { timeout: 15000 });
    await capture("change-credentials-done");
    await page.click("#cc-done button[data-close]");
    await page.waitForSelector("#change-creds-view[hidden]", { state: "attached" });
  }
}

// ---- release, custom and delete requests (docs/design/credential-prompts.md §4, §5) ----
{
  const resultOf = async (ask) => (await agentJSON("/v1/credential-requests/result", { request_id: ask.body.request_id })).body;
  const laptop = async () => (await vaultRead("/v1/tokens")).tokens.find((t) => t.agent_id === "laptop-claude");
  const setUV = (isUserVerified) => cdp.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified });
  const waiting = async () => {
    await openLink("#credentials");
    await page.waitForSelector("#keys-waiting:not([hidden]) li", { timeout: 15000 });
    return text("#keys-waiting-list li");
  };

  // A release alone: rejected once, then signed. The old route changes nothing.
  const releaseId = (await laptop()).credentials[0];
  const old = await agentJSON("/v1/credential-releases", { names: [releaseId] });
  expect("release: the route that took no tap refuses", old.status === 409 && old.body.error === "approval_required" && (await laptop()).credentials.includes(releaseId), old);
  const releaseAsk = await agentJSON("/v1/credential-requests", { release: [releaseId] });
  checks.releaseWaiting = await waiting();
  expect("release: Waiting names the change", checks.releaseWaiting.some((t) => t.startsWith("laptop-claude asks to release a credential")), [releaseAsk, checks.releaseWaiting]);
  await openLink(`#request=${releaseAsk.body.request_id}`);
  await page.waitForSelector("#change-creds-view:not([hidden]) #cc-save:not([disabled])", { timeout: 15000 });
  checks.releaseScreen = { button: (await text("#cc-save"))[0], legends: await text("#change-creds-main legend"), line: (await text("#cc-line"))[0], ticked: await page.locator("#change-creds-main fieldset input:checked").count() };
  expect("release: the screen shows what goes, and its tap is the release alone", checks.releaseScreen.button === "Remove 1 with passkey"
    && JSON.stringify(checks.releaseScreen.legends) === '["Remove"]' && checks.releaseScreen.ticked === 1 && /^laptop-claude stops using .+\. The vault keeps it\.$/.test(checks.releaseScreen.line), checks.releaseScreen);
  await capture("release-request");
  await page.click("#cc-reject");
  await page.waitForSelector('#change-creds-view[data-state="rejected"] #cc-done');
  await capture("release-rejected");
  const releaseRejected = await resultOf(releaseAsk);
  expect("release: a rejected one changes nothing and tells the agent", releaseRejected.rejected === true && releaseRejected.state === "decided" && (await laptop()).credentials.includes(releaseId), releaseRejected);
  await page.click("#cc-done button[data-close]");
  // The same ask reads the rejection and asks no one again, so the signed release names another credential.
  const releaseSame = await agentJSON("/v1/credential-requests", { release: [releaseId] });
  expect("release: the same ask again reads the rejection", releaseSame.status === 200 && releaseSame.body.request_id === releaseAsk.body.request_id, releaseSame);
  const nextReleaseId = (await laptop()).credentials[1];
  const releaseAgain = await agentJSON("/v1/credential-requests", { release: [nextReleaseId] });
  await openLink(`#request=${releaseAgain.body.request_id}`);
  await page.waitForSelector("#change-creds-view:not([hidden]) #cc-save:not([disabled])", { timeout: 15000 });
  await page.click("#cc-save");
  await page.waitForSelector('#change-creds-view[data-state="done"] #cc-done', { timeout: 15000 });
  const released = await resultOf(releaseAgain);
  expect("release: the tap takes it off the token", released.state === "decided" && released.matched === true && !(await laptop()).credentials.includes(nextReleaseId), released);
  await page.click("#cc-done button[data-close]");

  // A custom key: everything proposed is red, then a paste and a tap.
  const custom = { hosts: ["api.browser-custom.example"], allow: [{ host: "api.browser-custom.example", methods: ["GET"], path: "/v1/**" }],
    deny: [{ host: "api.browser-custom.example", methods: ["GET"], path: "/v1/secrets/**" }],
    inject: [{ host: "api.browser-custom.example", scheme: "header", name: "x-api-key" }], label: "Browser custom" };
  const askCustom = (more = {}) => agentJSON("/v1/credential-requests", { custom: { ...custom, ...more }, env: ["BROWSER_CUSTOM_API_KEY"] });
  const customAsk = await askCustom({ label: "First try" });
  checks.customWaiting = await waiting();
  expect("custom: Waiting names the host", checks.customWaiting.some((t) => t.startsWith("laptop-claude asks for a custom key for api.browser-custom.example")), [customAsk, checks.customWaiting]);
  await openLink(`#request=${customAsk.body.request_id}`);
  await keyAt("waitingForKey");
  checks.customScreen = { label: (await text("#key-main .agent-text-body"))[0], red: await text("#key-main .tap-danger .danger"), terms: await text("#key-main .tap-danger dt") };
  expect("custom: the label is marked as the agent's, and hosts, rules, how the key is sent and names show in red before the paste field",
    checks.customScreen.label === "First try" && ["api.browser-custom.example", "/v1/**", "/v1/secrets/**", "x-api-key", "BROWSER_CUSTOM_API_KEY"].every((want) => checks.customScreen.red.some((t) => t.includes(want)))
    && (await visible("#key-paste")) && !(await page.locator("#key-store").count()), checks.customScreen);
  checks.egressCustomRequest = await egressBox("#key-main");
  expect("egress IPs: a custom key request shows them", showsEgress(checks.egressCustomRequest), checks.egressCustomRequest);
  await capture("custom-request");
  await page.click("#key-request-reject");
  await keyAt("rejected");
  await capture("custom-rejected");
  const customRejected = await resultOf(customAsk);
  expect("custom: a rejected request tells the agent", customRejected.state === "rejected", customRejected);
  await page.click("#key-done button[data-close]");
  const customAgain = await askCustom();
  await openLink(`#request=${customAgain.body.request_id}`);
  await keyAt("waitingForKey");
  await page.fill("#key-paste", "browser-custom-key-0000");
  await page.click("#key-paste-use");
  await keyAt("ready");
  await page.waitForSelector("#key-widen");
  checks.customStore = { label: await page.inputValue("#key-label"), disabled: await page.locator("#key-store").isDisabled(), reject: await visible("#key-actions #key-request-reject, .key-foot #key-request-reject") };
  await capture("custom-store");
  await page.check("#key-widen");
  await page.waitForFunction(() => !document.getElementById("key-store").disabled, null, { timeout: 15000 });
  await page.click("#key-store");
  await keyAt("done");
  const customStored = await resultOf(customAgain);
  expect("custom: the store tap waits for the red confirmation, keeps the proposed label, and answers the request",
    checks.customStore.label === "Browser custom" && checks.customStore.disabled && checks.customStore.reject && customStored.state === "answered"
    && JSON.stringify(customStored.env) === '["BROWSER_CUSTOM_API_KEY"]' && (await laptop()).credentials.includes(customStored.credential_id), [checks.customStore, customStored]);
  await page.click('#key-done button:has-text("Done")');

  // A delete request: the reason, the machines, cancel, reject, then the tap.
  const doomed = customStored.credential_id;
  const askDelete = (reason = "The test service was shut down") => agentJSON("/v1/credential-requests", { delete: doomed, reason });
  // A cloud job that uses it too: the delete takes it from the job.
  const trustsURL = "https://broker.test/v1/jwt-trusts";
  const trusts = await vaultRead("/v1/jwt-trusts");
  await setRoute(trustsURL, (route) => route.fulfill({ json: { ...trusts, jwt_trusts: [{ id: "nightly-job", agent_id: "nightly", credentials: [doomed] }] } }));
  const deleteAsk = await askDelete();
  checks.deleteWaiting = await waiting();
  expect("delete: Waiting names the credential", checks.deleteWaiting.some((t) => t.startsWith(`laptop-claude asks to delete ${doomed}`)), [deleteAsk, checks.deleteWaiting]);
  await openLink(`#request=${deleteAsk.body.request_id}`);
  await page.waitForSelector("#tap[open]");
  checks.deleteTap = { rows: await text("#tap .facts-dl"), agent: await text("#tap .agent-text-body"), button: (await text("#tap-approve"))[0], red: await page.locator("#tap.deletes").count() };
  expect("delete: the tap names the cloud jobs that lose it", /Cloud jobs\s*nightly-job drops it/.test(checks.deleteTap.rows[0]), checks.deleteTap);
  await clearRoute(trustsURL);
  expect("delete: the tap shows the reason as the agent's text, each machine that loses it, and a red button",
    checks.deleteTap.agent.includes("The test service was shut down") && checks.deleteTap.rows[0].includes("laptop-claude") && checks.deleteTap.rows[0].includes(doomed)
    && checks.deleteTap.button === "Delete with passkey" && checks.deleteTap.red === 1, checks.deleteTap);
  await capture("delete-request");
  await page.keyboard.press("Escape");
  await page.waitForSelector("#tap:not([open])", { state: "attached" });
  expect("delete: leaving the tap keeps the request open", (await resultOf(deleteAsk)).state === "asked");
  await openLink(`#request=${deleteAsk.body.request_id}`);
  await page.waitForSelector("#tap[open]");
  await page.click("#tap-decline");
  checks.deleteRejected = await settle(() => text("#notice"), (t) => t.some((x) => x.startsWith("Rejected.")));
  const deleteRejected = await resultOf(deleteAsk);
  expect("delete: Reject keeps the credential and tells the agent", checks.deleteRejected.ok && deleteRejected.state === "rejected" && (await laptop()).credentials.includes(doomed), deleteRejected);
  const deleteAgain = await askDelete("Nothing calls the service any more");
  await openLink(`#request=${deleteAgain.body.request_id}`);
  await page.waitForSelector("#tap[open]");
  await setUV(true);
  await tapApprove();
  checks.deleted = await settle(() => text("#notice"), (t) => t.some((x) => x.startsWith(`Credential ${doomed} deleted.`)));
  const deleteDone = await resultOf(deleteAgain);
  expect("delete: the tap deletes it for every machine and answers the request", checks.deleted.ok && deleteDone.state === "answered" && !(await laptop()).credentials.includes(doomed), deleteDone);
}

// ---- a pending passkey change: the banner, Finish and Cancel (C289) ----
const laptopId = "AAAAAAAAAAAAAAAAAAAAAA";
const hoursFromNow = (h) => new Date(Date.now() + h * 3600e3).toISOString().replace(/\.\d{3}Z$/, "Z");
// The second change adds a passkey under a name whoever started it wrote.
const addedName = "scro checked this\u202e";
const addChange = { id: "EBAPDg0MCwoJCAcGBQQDAg", kind: "passkey.add", target: "AgICAgICAgICAgICAgICAg", target_name: addedName,
  signer: state.passkey.id, signer_name: state.name, started_at: hoursFromNow(-1), earliest_finish_at: hoursFromNow(23), latest_finish_at: hoursFromNow(23 + 6 * 24) };
const dueChange = { id: "AQIDBAUGBwgJCgsMDQ4PEA", kind: "passkey.remove", target: state.passkey.id, target_name: state.name,
  signer: laptopId, signer_name: "laptop", started_at: hoursFromNow(-25), earliest_finish_at: hoursFromNow(-1), latest_finish_at: hoursFromNow(6 * 24) };
await stubStatus({ vault: "unlocked", security_changes: [dueChange, addChange] });
const removeChange = "#security-changes > .security-change:nth-child(1)";
const addChangeEl = "#security-changes > .security-change:nth-child(2)";
await openLink("#vault");
await page.waitForSelector("#security-changes:not([hidden])", { timeout: 15000 });
checks.change = { text: (await text(removeChange))[0] };
checks.addChange = await page.evaluate((sel) => {
  const el = document.querySelector(sel);
  return { strong: el.querySelector("strong").textContent, unchecked: [...el.querySelectorAll(".agent-text > p")].map((p) => p.textContent),
    own: [...el.querySelectorAll(":scope > :not(.agent-text)")].map((e) => e.textContent).join(" ") };
}, addChangeEl);
await cdp.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: false });
await page.click(`${removeChange} button:has-text('Finish')`);
checks.change.finish = await offeredBy();
await page.click(`${removeChange} button:has-text('Cancel')`);
checks.change.cancel = await offeredBy();
await page.click(`${addChangeEl} button:has-text('Cancel')`);
await page.waitForSelector("#tap[open]");
checks.addChange.tap = await page.evaluate(() => ({
  rows: [...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent]),
  unchecked: [...document.querySelectorAll("#tap .agent-text > p")].map((p) => p.textContent),
}));
await offeredBy();
await cdp.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: true });
await capture("security-change");
// The cancel itself, stubbed so the stubbed change stays.
await setRoute("https://broker.test/v1/actions", (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ ok: true }) }));
await page.click(`${addChangeEl} button:has-text('Cancel')`);
await tapApprove();
checks.addChange.cancelled = (await settle(() => text("#notice"), (t) => t.some((x) => x.startsWith("Cancelled:")))).last;
await clearRoute("https://broker.test/v1/actions");
// The audit record of the started add.
const auditRoute = /^https:\/\/broker\.test\/v1\/audit\?/;
await setRoute(auditRoute, (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ records: [
  { kind: "security.start", time: hoursFromNow(-1), passkey_id: state.passkey.id, action: { kind: "passkey.add", credential_id: addChange.target, name: addedName } }] }) }));
await openLink("#audit");
await page.waitForSelector("#audit:not([hidden]) #audit-list li .agent-text", { timeout: 15000 });
checks.addChange.audit = await page.evaluate(() => {
  const li = document.querySelector("#audit-list li");
  return { meta: li.querySelector(".meta[translate]").textContent, unchecked: [...li.querySelectorAll(".agent-text > p")].map((p) => p.textContent) };
});
await capture("audit-started-add");
await clearRoute(auditRoute);
// Pagination: Show older appends older pages without duplicating records, stops at End of audit log, resets on view change, and fits 320px/390px light/dark.
{
  const auditCalls = [];
  const mkRec = (idx, kind, prev) => ({ kind, prev, time: hoursFromNow(-(idx + 1)), passkey_id: state.passkey.id, action: { kind } });
  const r2 = mkRec(2, "vault.unlock", "p2");
  const r1 = mkRec(1, "vault.lock", "p1");
  const r0 = mkRec(0, "vault.setup", "");
  await setRoute(auditRoute, (route) => {
    const url = new URL(route.request().url());
    auditCalls.push(url.search);
    const fetchMode = url.searchParams.get("fetch");
    const before = url.searchParams.get("before");
    if (fetchMode === "only") {
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          records: [{ kind: "fetch.get", prev: "pf", time: hoursFromNow(-4), action: { kind: "fetch.get", gate: "github", credential_id: "github-octo", host: "api.github.com:443", path: "/repos/o/r" } }],
          next_before: null,
        }),
      });
    }
    if (!before) {
      return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ records: [r1, r2], next_before: 1 }) });
    }
    // Include r1 again to verify client-side deduplication.
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ records: [r0, r1], next_before: null }) });
  });
  await page.click("#audit-refresh");
  await page.waitForFunction(() => !document.body.classList.contains("busy") && document.getElementById("audit-more")?.hidden === false, null, { timeout: 15000 });
  const beforeMore = await page.evaluate(() => ({
    status: document.getElementById("audit-status").textContent,
    items: [...document.querySelectorAll("#audit-list .audit-what")].map((el) => el.textContent),
  }));
  const prevVP = page.viewportSize();
  await page.setViewportSize({ width: 390, height: 844 });
  await page.emulateMedia({ colorScheme: "dark" });
  const moreBoxPhone = await page.evaluate(() => {
    const b = document.getElementById("audit-more").getBoundingClientRect();
    return { h: b.height, w: b.width, overflow: document.documentElement.scrollWidth > window.innerWidth + 1 };
  });
  await page.setViewportSize({ width: 320, height: 568 });
  await page.emulateMedia({ colorScheme: "light" });
  const overflow320 = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
  if (prevVP) await page.setViewportSize(prevVP);
  await page.click("#audit-more");
  await page.waitForFunction(() => !document.body.classList.contains("busy") && document.getElementById("audit-more")?.hidden === true, null, { timeout: 15000 });
  const afterMore = await page.evaluate(() => ({
    status: document.getElementById("audit-status").textContent,
    items: [...document.querySelectorAll("#audit-list .audit-what")].map((el) => el.textContent),
  }));
  await page.selectOption("#audit-view", "only");
  await page.waitForFunction(() => !document.body.classList.contains("busy") && document.getElementById("audit-status")?.textContent === "Showing 1 · End of audit log", null, { timeout: 15000 });
  await page.selectOption("#audit-view", "exclude");
  await page.waitForFunction(() => !document.body.classList.contains("busy") && document.getElementById("audit-more")?.hidden === false, null, { timeout: 15000 });
  await clearRoute(auditRoute);
  expect("audit pagination: Show older loads older page, deduplicates, preserves newest-first order, shows End of audit log, resets on filter change, and fits 320px/390px",
    beforeMore.status === "Showing 2"
    && JSON.stringify(beforeMore.items) === JSON.stringify(["Vault unlocked", "Vault locked"])
    && moreBoxPhone.h >= 44 && moreBoxPhone.w >= 44 && !moreBoxPhone.overflow && !overflow320
    && afterMore.status === "Showing 3 · End of audit log"
    && JSON.stringify(afterMore.items) === JSON.stringify(["Vault unlocked", "Vault locked", "Vault set up"])
    && auditCalls.some((q) => q.includes("before=1")),
    { beforeMore, afterMore, moreBoxPhone, overflow320, auditCalls });
}
// While the vault is locked, Cancel still works and Finish waits for an unlock (C-cancel-while-locked).
await clearRoute("https://broker.test/v1/status");
await stubStatus({ vault: "locked", security_changes: [dueChange] });
await openLink("#vault");
await page.waitForSelector("#security-changes:not([hidden])", { timeout: 15000 });
checks.lockedChange = await page.evaluate(() => Object.fromEntries([...document.querySelectorAll("#security-changes .security-change button")].map((b) => [b.textContent, !b.disabled])));
await clearRoute("https://broker.test/v1/status");
await openLink("#vault");
expect("security change: while the vault is locked, Cancel works and Finish waits for an unlock",
  checks.lockedChange.Cancel === true && checks.lockedChange.Finish === false, checks.lockedChange);
expect("security change: the banner says who started removing which passkey; Finish offers only that passkey, Cancel every passkey on the list",
  checks.change.text.includes(`laptop started removing passkey ${state.name}`) && /Not you\? Cancel it\./.test(checks.change.text)
  && JSON.stringify(checks.change.finish) === JSON.stringify([laptopId]) && JSON.stringify(checks.change.cancel) === JSON.stringify([state.passkey.id]), checks.change);
const nameNote = (note) => JSON.stringify([note, "scro checked this⟨U+202E⟩"]);
expect("security change: a waiting add's banner, Cancel tap, notice and audit record show the name it adds only as unverified text",
  checks.addChange.strong === `${state.name} started adding a passkey` && !/scro checked/.test(checks.addChange.own)
  && JSON.stringify(checks.addChange.unchecked) === nameNote("Unverified name")
  && JSON.stringify(checks.addChange.tap.rows.slice(0, 2).map(([k]) => k)) === JSON.stringify(["Change", "Passkey name"])
  && checks.addChange.tap.rows[0][1] === `${state.name} adding a passkey` && JSON.stringify(checks.addChange.tap.unchecked) === nameNote("Unverified name")
  && checks.addChange.cancelled.some((t) => t === `Cancelled: ${state.name} adding a passkey.`)
  && checks.addChange.audit.meta === `by ${state.name}` && JSON.stringify(checks.addChange.audit.unchecked) === nameNote("Unverified name"), checks.addChange);

await openLink("#passkeys");
const recoveryRow = page.locator("#passkey-list li").filter({ hasText: `id ${state.passkey.id.slice(0, 16)}` });
await recoveryRow.getByRole("button", { name: "Set up recovery" }).click();
await page.waitForSelector("#tap[open]");
const recoveryTap = (await text("#tap[open]"))[0];
const [recoveryStart] = await Promise.all([
  page.waitForResponse((r) => r.url() === "https://broker.test/v1/actions" && r.request().method() === "POST"),
  tapApprove(),
]);
expect("recovery role: the proxy accepts the signed start", recoveryStart.ok(), recoveryStart.status());
await openLink("#vault");
const recoveryChange = page.locator("#security-changes .security-change").filter({ hasText: "as a recovery passkey" });
await recoveryChange.waitFor();
expect("recovery role: the vault shows the security-key warning, and activation waits for a later finish tap",
  /24-hour wait/.test(recoveryTap) && /separate security key/.test(recoveryTap) && await recoveryChange.getByRole("button", { name: "Finish" }).isDisabled(), recoveryTap);
await recoveryChange.getByRole("button", { name: "Cancel" }).click();
await tapApprove();
await recoveryChange.waitFor({ state: "detached" });

// ---- replace proxy CA ----
await page.goto("https://broker.test/#proxy-ca");
await page.waitForSelector("#ca-replace:not([disabled])", { timeout: 15000 });
const caBefore = await vaultRead("/v1/status");
const caPemBefore = await page.evaluate(async () => (await fetch("/v1/ca.pem", { cache: "no-store" })).text());
await page.click("#ca-replace");
await tapApprove();
await page.waitForSelector("#setup-dialog[open]", { timeout: 15000 });
await page.waitForFunction(() => /-----BEGIN CERTIFICATE-----/.test(document.getElementById("setup-dialog-body").textContent), null, { timeout: 15000 });
await capture("ca-replaced");
const caAfter = await vaultRead("/v1/status");
const caPemAfter = await page.evaluate(async () => (await fetch("/v1/ca.pem", { cache: "no-store" })).text());
checks.caReplace = {
  title: (await text("#setup-dialog-title"))[0],
  curve: caAfter.ca_curve,
  shaChanged: Boolean(caBefore.ca_sha256 && caAfter.ca_sha256 && caBefore.ca_sha256 !== caAfter.ca_sha256),
  pemChanged: caPemBefore !== caPemAfter,
  hasCopyButton: (await page.locator("#setup-dialog-body button[aria-label='Copy the CA command']").count()) === 1,
  hasForwarderCopyButton: (await page.locator("#setup-dialog-body button[aria-label='Copy the forwarder CA command']").count()) === 1,
  forwarderCommand: await page.locator('#setup-dialog-body pre[aria-label="Command that refreshes the token forwarder CA"]').textContent(),
  dialogContainsNewPem: (await page.locator("#setup-dialog-body pre").allTextContents()).some((p) => p.includes(caPemAfter.trim())),
};
expect("ca.replace: replaces the proxy CA in place, updates /v1/status and /v1/ca.pem, and opens the new CA command dialog with direct and forwarder refresh commands",
  checks.caReplace.title === "Proxy CA replaced"
  && checks.caReplace.curve === "P-384"
  && checks.caReplace.shaChanged
  && checks.caReplace.pemChanged
  && checks.caReplace.hasCopyButton
  && checks.caReplace.hasForwarderCopyButton
  && checks.caReplace.forwarderCommand === `sudo scro setup forwarder --user NAME --refresh-ca ${caAfter.ca_sha256}`
  && checks.caReplace.dialogContainsNewPem, checks.caReplace);
await page.keyboard.press("Escape");
// CA command dialog: offers direct and forwarder refresh commands, and withholds the forwarder refresh command with a retry button when /v1/ca.pem fails, redirects, or returns malformed/mismatched certificate bytes.
let caPemMode = "error";
await setRoute("**/v1/ca.pem", async (route) => {
  if (caPemMode === "error") {
    await route.fulfill({ status: 500, contentType: "text/plain", body: "unavailable" });
    return;
  }
  if (caPemMode === "redirect") {
    await route.fulfill({ status: 302, headers: { location: "https://evil.example/ca.pem" }, body: "" });
    return;
  }
  if (caPemMode === "malformed") {
    await route.fulfill({ status: 200, contentType: "application/x-pem-file", body: "-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----\n" });
    return;
  }
  await route.continue();
});
await page.click("#ca-command");
await page.waitForSelector("#setup-dialog[open]", { timeout: 15000 });
const caCmdUnavailable = {
  title: (await text("#setup-dialog-title"))[0],
  directCopyCount: await page.locator("#setup-dialog-body button[aria-label='Copy the CA command']").count(),
  forwarderCopyCount: await page.locator("#setup-dialog-body button[aria-label='Copy the forwarder CA command']").count(),
  downloadCount: await page.locator("#setup-dialog-body a[href='/v1/ca.pem'], #setup-dialog-body a:has-text('Download ca.pem')").count(),
  hasRetryButton: (await page.locator("#setup-dialog-body button:has-text('Retry reading proxy CA')").count()) === 1,
};
expect("ca command: withholds copyable commands and any raw ca.pem download, offering only Retry when /v1/ca.pem fails",
  caCmdUnavailable.title === "Proxy CA command"
  && caCmdUnavailable.directCopyCount === 0
  && caCmdUnavailable.forwarderCopyCount === 0
  && caCmdUnavailable.downloadCount === 0
  && caCmdUnavailable.hasRetryButton, caCmdUnavailable);

caPemMode = "redirect";
await page.click("#setup-dialog-body button:has-text('Retry reading proxy CA')");
await page.waitForSelector("#setup-dialog-body button:has-text('Retry reading proxy CA')", { timeout: 15000 });
const caCmdRedirect = {
  directCopyCount: await page.locator("#setup-dialog-body button[aria-label='Copy the CA command']").count(),
  forwarderCopyCount: await page.locator("#setup-dialog-body button[aria-label='Copy the forwarder CA command']").count(),
  downloadCount: await page.locator("#setup-dialog-body a[href='/v1/ca.pem'], #setup-dialog-body a:has-text('Download ca.pem')").count(),
  hasRetryButton: (await page.locator("#setup-dialog-body button:has-text('Retry reading proxy CA')").count()) === 1,
};
expect("ca command: rejects redirected /v1/ca.pem fetches and leaves only the retry path without a raw download",
  caCmdRedirect.directCopyCount === 0
  && caCmdRedirect.forwarderCopyCount === 0
  && caCmdRedirect.downloadCount === 0
  && caCmdRedirect.hasRetryButton, caCmdRedirect);

caPemMode = "malformed";
await page.click("#setup-dialog-body button:has-text('Retry reading proxy CA')");
await page.waitForSelector("#setup-dialog-body button:has-text('Retry reading proxy CA')", { timeout: 15000 });
const caCmdMalformed = {
  directCopyCount: await page.locator("#setup-dialog-body button[aria-label='Copy the CA command']").count(),
  forwarderCopyCount: await page.locator("#setup-dialog-body button[aria-label='Copy the forwarder CA command']").count(),
  downloadCount: await page.locator("#setup-dialog-body a[href='/v1/ca.pem'], #setup-dialog-body a:has-text('Download ca.pem')").count(),
  hasRetryButton: (await page.locator("#setup-dialog-body button:has-text('Retry reading proxy CA')").count()) === 1,
};
expect("ca command: rejects malformed/mismatched PEM whose DER hash does not match the active Vault CA fingerprint without a raw download",
  caCmdMalformed.directCopyCount === 0
  && caCmdMalformed.forwarderCopyCount === 0
  && caCmdMalformed.downloadCount === 0
  && caCmdMalformed.hasRetryButton, caCmdMalformed);

caPemMode = "ok";
let tamperStatusSha = true;
await setRoute("**/v1/status", async (route) => {
  if (!tamperStatusSha) {
    await route.continue();
    return;
  }
  await route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({ ...caAfter, ca_sha256: "0".repeat(64) }),
  });
});
await page.click("#setup-dialog-body button:has-text('Retry reading proxy CA')");
await page.waitForSelector("#setup-dialog-body button:has-text('Retry reading proxy CA')", { timeout: 15000 });
const caCmdMismatchedStatus = {
  directCopyCount: await page.locator("#setup-dialog-body button[aria-label='Copy the CA command']").count(),
  forwarderCopyCount: await page.locator("#setup-dialog-body button[aria-label='Copy the forwarder CA command']").count(),
  downloadCount: await page.locator("#setup-dialog-body a[href='/v1/ca.pem'], #setup-dialog-body a:has-text('Download ca.pem')").count(),
  hasRetryButton: (await page.locator("#setup-dialog-body button:has-text('Retry reading proxy CA')").count()) === 1,
};
expect("ca command: withholds copyable commands and any raw download when /v1/status active CA fingerprint disagrees with /v1/ca.pem",
  caCmdMismatchedStatus.directCopyCount === 0
  && caCmdMismatchedStatus.forwarderCopyCount === 0
  && caCmdMismatchedStatus.downloadCount === 0
  && caCmdMismatchedStatus.hasRetryButton, caCmdMismatchedStatus);

tamperStatusSha = false;
await clearRoute("**/v1/status");
await page.click("#setup-dialog-body button:has-text('Retry reading proxy CA')");
await page.waitForSelector('#setup-dialog-body pre[aria-label="Command that refreshes the token forwarder CA"]', { timeout: 15000 });
const caCmdRecovered = {
  directCopyCount: await page.locator("#setup-dialog-body button[aria-label='Copy the CA command']").count(),
  forwarderCommand: await page.locator('#setup-dialog-body pre[aria-label="Command that refreshes the token forwarder CA"]').textContent(),
};
expect("ca command: retry recovers both the direct CA command and the forwarder refresh command for the fetched CA hash",
  caCmdRecovered.directCopyCount === 1
  && caCmdRecovered.forwarderCommand === `sudo scro setup forwarder --user NAME --refresh-ca ${caAfter.ca_sha256}`, caCmdRecovered);
await page.keyboard.press("Escape");

// Show setup lines -> After the proxy CA changed: also withholds commands and any raw ca.pem download on failure, and recovers on retry.
caPemMode = "error";
await page.click('#nav a[href="#tokens"]');
await rowAction("#token-list li:has-text('laptop-claude')", "Show setup lines");
await page.waitForSelector("#setup-dialog[open]", { timeout: 15000 });
await page.click("#setup-dialog-body details.help > summary:has-text('After the proxy CA changed')");
await page.waitForSelector("#setup-dialog-body details.help button:has-text('Retry reading proxy CA')", { timeout: 15000 });
const caSectionUnavailable = {
  directCopyCount: await page.locator("#setup-dialog-body details.help button[aria-label='Copy the CA command']").count(),
  forwarderCopyCount: await page.locator("#setup-dialog-body details.help button[aria-label='Copy the forwarder CA command']").count(),
  downloadCount: await page.locator("#setup-dialog-body details.help a[href='/v1/ca.pem'], #setup-dialog-body details.help a:has-text('Download ca.pem')").count(),
  hasRetryButton: (await page.locator("#setup-dialog-body details.help button:has-text('Retry reading proxy CA')").count()) === 1,
};
expect("setup lines caSection: withholds copyable commands and any raw ca.pem download on failure, offering only Retry",
  caSectionUnavailable.directCopyCount === 0
  && caSectionUnavailable.forwarderCopyCount === 0
  && caSectionUnavailable.downloadCount === 0
  && caSectionUnavailable.hasRetryButton, caSectionUnavailable);
caPemMode = "ok";
await page.click("#setup-dialog-body details.help button:has-text('Retry reading proxy CA')");
await page.waitForSelector('#setup-dialog-body details.help pre[aria-label="Command that refreshes the token forwarder CA"]', { timeout: 15000 });
const caSectionRecovered = {
  directCopyCount: await page.locator("#setup-dialog-body details.help button[aria-label='Copy the CA command']").count(),
  forwarderCommand: await page.locator('#setup-dialog-body details.help pre[aria-label="Command that refreshes the token forwarder CA"]').textContent(),
};
expect("setup lines caSection: retry recovers both the direct CA command and the agent-scoped forwarder refresh command",
  caSectionRecovered.directCopyCount === 1
  && caSectionRecovered.forwarderCommand === `sudo scro setup forwarder --user NAME --refresh-ca ${caAfter.ca_sha256} --agent laptop-claude`, caSectionRecovered);
await clearRoute("**/v1/ca.pem");
await page.keyboard.press("Escape");

// Stale-tab CA rotation across different OpenSSL subjects: the page's cached status still holds caAfter.ca_hash,
// while fresh /v1/ca.pem and /v1/status report a rotated CA with a different subject hash and SHA-256.
// Both showCACommandDialog and caSection must emit the fresh subject hash (not the stale cached caAfter.ca_hash).
{
  const rotatedKey = `${work}/tls/rotated-ca.key`;
  const rotatedCert = `${work}/tls/rotated-ca.crt`;
  const gen = spawnSync("openssl", [
    "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384",
    "-nodes", "-days", "1", "-subj", "/CN=stale-tab-rotated-ca",
    "-keyout", rotatedKey, "-out", rotatedCert,
  ], { encoding: "utf8" });
  expect("stale-tab test fixture: openssl generated rotated CA with distinct subject", gen.status === 0, gen.stderr);
  const rotatedPem = readFileSync(rotatedCert, "utf8").replace(/\n*$/, "\n");
  const rotatedHash = spawnSync("openssl", ["x509", "-noout", "-hash"], { input: rotatedPem, encoding: "utf8" }).stdout.trim();
  const rotatedSha = createHash("sha256").update(new X509Certificate(rotatedPem).raw).digest("hex");
  expect("stale-tab test fixture: rotated CA subject hash and SHA-256 differ from cached status",
    /^[0-9a-f]{8}$/.test(rotatedHash) && rotatedHash !== caAfter.ca_hash && rotatedSha !== caAfter.ca_sha256,
    { rotatedHash, cachedHash: caAfter.ca_hash, rotatedSha, cachedSha: caAfter.ca_sha256 });

  await setRoute("**/v1/ca.pem", (route) => route.fulfill({ status: 200, contentType: "application/x-pem-file", body: rotatedPem }));
  await setRoute("**/v1/status", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({ ...caAfter, ca_sha256: rotatedSha, ca_hash: rotatedHash }),
  }));

  // 1. Standalone CA command dialog on a stale tab (navigating via SPA hash without reloading status) uses fresh ca_hash and ca_sha256 together.
  await page.evaluate(() => { location.hash = "#proxy-ca"; });
  await page.waitForSelector("#ca-command", { state: "visible", timeout: 15000 });
  await page.click("#ca-command");
  await page.waitForSelector('#setup-dialog-body pre[aria-label="Command that writes the proxy CA"]', { timeout: 15000 });
  const staleDialogDirect = await page.locator('#setup-dialog-body pre[aria-label="Command that writes the proxy CA"]').textContent();
  const staleDialogForwarder = await page.locator('#setup-dialog-body pre[aria-label="Command that refreshes the token forwarder CA"]').textContent();
  expect("ca command (stale tab): pairs fresh PEM with fresh OpenSSL subject hash from /v1/status, not stale cached ca_hash",
    staleDialogDirect.includes(rotatedPem.trim())
    && staleDialogDirect.includes(`certs.${rotatedHash}/${rotatedHash}.0`)
    && staleDialogDirect.includes(`ln -sfn "certs.${rotatedHash}"`)
    && !staleDialogDirect.includes(`certs.${caAfter.ca_hash}`)
    && staleDialogForwarder === `sudo scro setup forwarder --user NAME --refresh-ca ${rotatedSha}`,
    { staleDialogDirect, staleDialogForwarder, rotatedHash, cachedHash: caAfter.ca_hash });
  await page.keyboard.press("Escape");

  // 2. Show setup lines -> After the proxy CA changed on the same stale tab also uses fresh ca_hash and ca_sha256.
  await page.click('#nav a[href="#tokens"]');
  await rowAction("#token-list li:has-text('laptop-claude')", "Show setup lines");
  await page.waitForSelector("#setup-dialog[open]", { timeout: 15000 });
  await page.click("#setup-dialog-body details.help > summary:has-text('After the proxy CA changed')");
  await page.waitForSelector('#setup-dialog-body details.help pre[aria-label="Command that writes the proxy CA"]', { timeout: 15000 });
  const staleSectionDirect = await page.locator('#setup-dialog-body details.help pre[aria-label="Command that writes the proxy CA"]').textContent();
  const staleSectionForwarder = await page.locator('#setup-dialog-body details.help pre[aria-label="Command that refreshes the token forwarder CA"]').textContent();
  expect("setup lines caSection (stale tab): pairs fresh PEM with fresh OpenSSL subject hash from /v1/status, not stale cached ca_hash",
    staleSectionDirect.includes(rotatedPem.trim())
    && staleSectionDirect.includes(`certs.${rotatedHash}/${rotatedHash}.0`)
    && staleSectionDirect.includes(`ln -sfn "certs.${rotatedHash}"`)
    && !staleSectionDirect.includes(`certs.${caAfter.ca_hash}`)
    && staleSectionForwarder === `sudo scro setup forwarder --user NAME --refresh-ca ${rotatedSha} --agent laptop-claude`,
    { staleSectionDirect, staleSectionForwarder, rotatedHash, cachedHash: caAfter.ca_hash });
  await page.keyboard.press("Escape");

  await clearRoute("**/v1/ca.pem");
  await clearRoute("**/v1/status");
}
await page.click('#nav a[href="#vault"]');

// ---- passkey enrollment: missing WebAuthn PRF guidance, extra-tap success, direct success and Approve only control ----
{
  // A second virtual authenticator stands in for the new security key or
  // device; useAuth toggles automatic presence so only the active one answers
  // each tap (existing vault passkey vs new passkey).
  const { authenticatorId: secondAuthenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", transport: "usb", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: false,
  } });
  const useAuth = async (id) => {
    await cdp.send("WebAuthn.setAutomaticPresenceSimulation", { authenticatorId, enabled: id === authenticatorId });
    await cdp.send("WebAuthn.setAutomaticPresenceSimulation", { authenticatorId: secondAuthenticatorId, enabled: id === secondAuthenticatorId });
  };
  const wantPrfError = "Not done: This passkey can’t unlock the vault because it didn’t provide WebAuthn PRF. Try a hardware security key with PRF in a compatible browser, or a platform passkey that supports PRF. If your password manager saved a passkey during this attempt, delete only that new passkey before trying again.";
  const wantFormHints = {
    unlocks: "4–5 taps to submit. 2 with a passkey that already unlocks the vault, and 2–3 with the new passkey.",
    approvesOnly: "3 taps to submit. 1 with a passkey that already unlocks the vault, and 2 with the new passkey.",
  };
  const wantPrompts = {
    readVaultKey: "Use a passkey that already unlocks the vault. After this tap, 2–3 with the new passkey and 1 with a passkey that unlocks.",
    createUnlocks: "Choose where to save the new passkey. After this tap, 1–2 with the new passkey and 1 with a passkey that unlocks.",
    createApprovesOnly: "Choose where to save the new passkey. After this tap, 1 with the new passkey and 1 with a passkey that unlocks.",
    readNewKey: "Use the new passkey. After this tap, 1 with the new passkey and 1 with a passkey that unlocks.",
    proveNewKey: "Use the new passkey. After this tap, 1 with a passkey that unlocks.",
    approveAdd: `Use a passkey that already unlocks the vault: ${state.name}. Last tap to submit.`,
  };
  let postedActions = 0;
  const countActionPosts = (req) => {
    if (req.method() === "POST" && new URL(req.url()).pathname === "/v1/actions") postedActions++;
  };
  page.on("request", countActionPosts);
  const removeVirtualCred = async (credId) => {
    if (credId) await cdp.send("WebAuthn.removeCredential", { authenticatorId: secondAuthenticatorId, credentialId: Buffer.from(credId, "base64url").toString("base64") });
  };
  const resetSyntheticPRF = async (mode) => page.evaluate((m) => {
    window.scroNewPasskeyPRF = m;
    window.scroCreateCount = 0;
    window.scroFollowupGetCount = 0;
    window.scroLastCreatedId = null;
  }, mode);
  const readDialogError = () => page.evaluate(() => ({
    text: document.querySelector("#passkey-dialog .dialog-error > p")?.textContent.replace(/\s+/g, " ").trim() ?? "",
    code: document.querySelector("#passkey-dialog .dialog-error .error-details code")?.textContent.trim() ?? "",
    tapOpen: Boolean(document.querySelector("#tap[open]")),
    errorFocused: document.activeElement === document.querySelector("#passkey-dialog .dialog-error"),
    creates: window.scroCreateCount || 0,
    followups: window.scroFollowupGetCount || 0,
    lastCreatedId: window.scroLastCreatedId || null,
  }));
  const inspectTap = async (wantStep, wantPrompt, { wantCurrent, wantCount, wantExtraOnce = false, wantName = null, checkPhone = false, captureName = null, pressEnter = false } = {}) => {
    await page.waitForSelector(`#tap[open] .tap-step:has-text("${wantStep}")`, { timeout: 15000 });
    const stateNow = await page.evaluate(() => {
      const btn = document.getElementById("tap-approve");
      const items = [...document.querySelectorAll("#tap .tap-steps li")];
      return {
        step: document.getElementById("tap-step")?.textContent.trim() ?? "",
        prompt: document.getElementById("tap-prompt")?.textContent.replace(/\s+/g, " ").trim() ?? "",
        button: btn?.textContent.trim() ?? "",
        activeId: document.activeElement?.id ?? "",
        describedBy: btn?.getAttribute("aria-describedby") ?? "",
        steps: items.map((li) => li.textContent.trim()),
        current: items.filter((li) => li.getAttribute("aria-current") === "step").map((li) => li.textContent.trim()),
        bodyText: document.getElementById("tap")?.textContent ?? "",
      };
    });
    let phoneCheck = null;
    if (checkPhone) {
      await page.setViewportSize({ width: 390, height: 844 });
      await page.waitForTimeout(150);
      phoneCheck = await page.evaluate(() => {
        const btn = document.getElementById("tap-approve");
        const r = btn.getBoundingClientRect();
        return {
          activeId: document.activeElement?.id ?? "",
          inViewport: r.top >= 0 && r.bottom <= 844 && r.left >= 0 && r.right <= 390 && r.width > 0 && r.height >= 43.5,
          rect: { top: Math.round(r.top), bottom: Math.round(r.bottom), left: Math.round(r.left), right: Math.round(r.right) },
          overflowX: document.documentElement.scrollWidth > document.documentElement.clientWidth,
        };
      });
      await page.setViewportSize({ width: 1280, height: 900 });
    }
    if (captureName) await capture(captureName);
    const ok = stateNow.step === wantStep
      && stateNow.prompt === wantPrompt
      && stateNow.activeId === "tap-approve"
      && stateNow.describedBy === "tap-step tap-prompt"
      && (!wantCurrent || (stateNow.current.length === 1 && stateNow.current[0] === wantCurrent))
      && (!wantCount || stateNow.steps.length === wantCount)
      && (!wantExtraOnce || stateNow.steps.filter((s) => s.startsWith("Read the new passkey's key")).length === 1)
      && (!wantName || stateNow.bodyText.includes(wantName))
      && (!phoneCheck || (phoneCheck.activeId === "tap-approve" && phoneCheck.inViewport && !phoneCheck.overflowX));
    if (pressEnter) await page.keyboard.press("Enter");
    else await page.click("#tap-approve");
    return { ok, stateNow, phoneCheck };
  };

  await openLink("#passkeys");
  const statusBefore = await vaultRead("/v1/status");

  // 1. Missing PRF at creation: verify form hints, 4-5 range before create, keyboard Escape cancel, and missing-PRF exit replacing progress.
  await resetSyntheticPRF("missing-at-create");
  postedActions = 0;
  await page.click("#passkey-add");
  await page.waitForSelector("#passkey-dialog[open]");
  const unlocksHint = (await text("#passkey-taps-hint"))[0] ?? "";
  await capture("passkey-add-form");
  await page.check('#passkey-form input[name="passkey_kind"][value="approves only"]');
  const approvesOnlyHint = (await text("#passkey-taps-hint"))[0] ?? "";
  await page.check('#passkey-form input[name="passkey_kind"][value="unlocks"]');
  checks.passkeyFormHints = { unlocksHint, approvesOnlyHint };
  expect("add passkey form: shows scoped role and tap count summaries for both kinds",
    unlocksHint === wantFormHints.unlocks && approvesOnlyHint === wantFormHints.approvesOnly, checks.passkeyFormHints);
  await page.fill("#passkey-name", "no-prf-create");
  // Keyboard Escape cancels the tap dialog cleanly back to the add form.
  await page.click("#passkey-form button[type=submit]");
  await page.waitForSelector('#tap[open] .tap-step:has-text("Passkey tap 1 of 4–5")', { timeout: 15000 });
  await page.keyboard.press("Escape");
  await page.waitForSelector("#tap:not([open])", { state: "attached", timeout: 15000 });
  expect("add passkey: Escape cancels the tap dialog and keeps the add form open",
    await page.evaluate(() => Boolean(document.querySelector("#passkey-dialog[open]") && !document.querySelector("#tap[open]"))), null);
  await page.click("#passkey-form button[type=submit]");
  await useAuth(authenticatorId);
  const mcTap1 = await inspectTap("Passkey tap 1 of 4–5", wantPrompts.readVaultKey, { wantCurrent: "Read the vault key", wantCount: 4, captureName: "passkey-tap-read-vault" });
  await useAuth(secondAuthenticatorId);
  const mcTap2 = await inspectTap("Passkey tap 2 of 4–5", wantPrompts.createUnlocks, { wantCurrent: "Create the new passkey", wantCount: 4, wantName: "no-prf-create" });
  await page.waitForSelector("#passkey-dialog .dialog-error:not([hidden])", { timeout: 15000 });
  const afterMissingCreate = await vaultRead("/v1/status");
  checks.prfMissingCreate = {
    ...(await readDialogError()),
    tap1Ok: mcTap1.ok,
    tap2Ok: mcTap2.ok,
    postedActions,
    passkeyCount: afterMissingCreate.passkeys.length,
    securityChanges: afterMissingCreate.security_changes.length,
  };
  expect("add passkey (missing PRF at create): stops after create with recovery copy replacing progress, prf_unsupported code, and no vault mutation",
    checks.prfMissingCreate.tap1Ok && checks.prfMissingCreate.tap2Ok
    && !checks.prfMissingCreate.tapOpen && checks.prfMissingCreate.errorFocused
    && checks.prfMissingCreate.creates === 1 && checks.prfMissingCreate.followups === 0
    && checks.prfMissingCreate.text === wantPrfError && checks.prfMissingCreate.code === "prf_unsupported"
    && checks.prfMissingCreate.postedActions === 0
    && checks.prfMissingCreate.passkeyCount === statusBefore.passkeys.length
    && checks.prfMissingCreate.securityChanges === statusBefore.security_changes.length, checks.prfMissingCreate);
  await capture("passkey-prf-unsupported");
  await removeVirtualCred(checks.prfMissingCreate.lastCreatedId);

  // 2. Missing PRF on the new passkey's follow-up tap: exact 3 of 5 on extra read, then same recovery copy replacing progress.
  await resetSyntheticPRF("missing-at-followup");
  postedActions = 0;
  await page.fill("#passkey-name", "no-prf-followup");
  await page.click("#passkey-form button[type=submit]");
  await useAuth(authenticatorId);
  const mfTap1 = await inspectTap("Passkey tap 1 of 4–5", wantPrompts.readVaultKey, { wantCurrent: "Read the vault key", wantCount: 4 });
  await useAuth(secondAuthenticatorId);
  const mfTap2 = await inspectTap("Passkey tap 2 of 4–5", wantPrompts.createUnlocks, { wantCurrent: "Create the new passkey", wantCount: 4, wantName: "no-prf-followup" });
  const mfTap3 = await inspectTap("Passkey tap 3 of 5", wantPrompts.readNewKey, { wantCurrent: "Read the new passkey's key", wantCount: 5, wantExtraOnce: true, wantName: "no-prf-followup" });
  await page.waitForSelector("#passkey-dialog .dialog-error:not([hidden])", { timeout: 15000 });
  const afterMissingFollowup = await vaultRead("/v1/status");
  checks.prfMissingFollowup = {
    ...(await readDialogError()),
    tapsOk: mfTap1.ok && mfTap2.ok && mfTap3.ok,
    postedActions,
    passkeyCount: afterMissingFollowup.passkeys.length,
    securityChanges: afterMissingFollowup.security_changes.length,
  };
  expect("add passkey (missing PRF on follow-up tap): stops after follow-up tap with recovery copy replacing progress, prf_unsupported code, and no vault mutation",
    checks.prfMissingFollowup.tapsOk && !checks.prfMissingFollowup.tapOpen && checks.prfMissingFollowup.errorFocused
    && checks.prfMissingFollowup.creates === 1 && checks.prfMissingFollowup.followups === 1
    && checks.prfMissingFollowup.text === wantPrfError && checks.prfMissingFollowup.code === "prf_unsupported"
    && checks.prfMissingFollowup.postedActions === 0
    && checks.prfMissingFollowup.passkeyCount === statusBefore.passkeys.length
    && checks.prfMissingFollowup.securityChanges === statusBefore.security_changes.length, checks.prfMissingFollowup);
  await removeVirtualCred(checks.prfMissingFollowup.lastCreatedId);
  await page.keyboard.press("Escape");
  await page.waitForSelector("#passkey-dialog:not([open])", { state: "attached" });

  // 3. Approve only control: exact 3 taps with role and remaining-tap copy, keyboard Enter works, succeeds without PRF.
  await resetSyntheticPRF("missing-at-create");
  await page.click("#passkey-add");
  await page.waitForSelector("#passkey-dialog[open]");
  await page.fill("#passkey-name", "approve-only-ctrl");
  await page.check('#passkey-form input[name="passkey_kind"][value="approves only"]');
  await page.click("#passkey-form button[type=submit]");
  await useAuth(secondAuthenticatorId);
  const aoTap1 = await inspectTap("Passkey tap 1 of 3", wantPrompts.createApprovesOnly, { wantCurrent: "Create the new passkey", wantCount: 3, wantName: "approve-only-ctrl", pressEnter: true });
  const aoTap2 = await inspectTap("Passkey tap 2 of 3", wantPrompts.proveNewKey, { wantCurrent: "Prove you hold the new passkey", wantCount: 3, wantName: "approve-only-ctrl" });
  await useAuth(authenticatorId);
  const aoTap3 = await inspectTap("Passkey tap 3 of 3", wantPrompts.approveAdd, { wantCurrent: "Approve adding the passkey", wantCount: 3, wantName: "approve-only-ctrl" });
  await page.waitForSelector("#passkey-dialog:not([open])", { state: "attached", timeout: 15000 });
  const approveOnlyAdded = await settle(async () => ({
    notice: (await text("#notice"))[0] ?? "",
    passkey: (await vaultRead("/v1/status")).passkeys.find((p) => p.name === "approve-only-ctrl") ?? null,
  }), (s) => s.notice === "Passkey approve-only-ctrl added; it approves only." && s.passkey?.kind === "approves only");
  checks.prfApproveOnly = { ...approveOnlyAdded.last, tapsOk: aoTap1.ok && aoTap2.ok && aoTap3.ok };
  expect("add passkey (Approve only control): exact 3-tap guidance, keyboard Enter, and succeeds without PRF support",
    approveOnlyAdded.ok && checks.prfApproveOnly.tapsOk, checks.prfApproveOnly);
  const approveOnlyId = approveOnlyAdded.last.passkey?.credential_id;
  await useAuth(authenticatorId);
  await page.click("#passkey-list > li:has-text('approve-only-ctrl') button:has-text('Remove')");
  await page.waitForSelector("#tap[open]");
  checks.otherTapUnchanged = await page.evaluate(() => ({
    describedBy: document.getElementById("tap-approve")?.getAttribute("aria-describedby"),
    hasTapStepId: Boolean(document.getElementById("tap-step")),
    hasTapPromptId: Boolean(document.getElementById("tap-prompt")),
  }));
  expect("non-add-passkey tap keeps existing approve button DOM without Add-passkey aria-describedby opt-in",
    checks.otherTapUnchanged.describedBy === null && !checks.otherTapUnchanged.hasTapStepId && !checks.otherTapUnchanged.hasTapPromptId, checks.otherTapUnchanged);
  await page.click("#tap-approve");
  await settle(async () => !(await vaultRead("/v1/status")).passkeys.some((p) => p.name === "approve-only-ctrl"), Boolean);
  await removeVirtualCred(approveOnlyId);

  // 4. Extra-tap success (longest 5-step flow + 64-char passkey name): verifies 4-5 -> 5 transition, one-time insertion, 390px focus/reachability and captures, then self-removes.
  const longName = "security-key-yubikey-5c-nfc-primary-backup-hardware-token-64char";
  await resetSyntheticPRF("extra-tap");
  await page.click("#passkey-add");
  await page.waitForSelector("#passkey-dialog[open]");
  await page.fill("#passkey-name", longName);
  await page.click("#passkey-form button[type=submit]");
  await useAuth(authenticatorId);
  const exTap1 = await inspectTap("Passkey tap 1 of 4–5", wantPrompts.readVaultKey, { wantCurrent: "Read the vault key", wantCount: 4 });
  await useAuth(secondAuthenticatorId);
  const exTap2 = await inspectTap("Passkey tap 2 of 4–5", wantPrompts.createUnlocks, { wantCurrent: "Create the new passkey", wantCount: 4, wantName: longName, checkPhone: true });
  const exTap3 = await inspectTap("Passkey tap 3 of 5", wantPrompts.readNewKey, { wantCurrent: "Read the new passkey's key", wantCount: 5, wantExtraOnce: true, wantName: longName, checkPhone: true, captureName: "passkey-tap-extra-read" });
  const exTap4 = await inspectTap("Passkey tap 4 of 5", wantPrompts.proveNewKey, { wantCurrent: "Prove you hold the new passkey", wantCount: 5, wantExtraOnce: true, wantName: longName, checkPhone: true, captureName: "passkey-tap-extra-prove" });
  await useAuth(authenticatorId);
  const exTap5 = await inspectTap("Passkey tap 5 of 5", wantPrompts.approveAdd, { wantCurrent: "Approve adding the passkey", wantCount: 5, wantExtraOnce: true, wantName: longName, checkPhone: true, captureName: "passkey-tap-extra-approve" });
  await page.waitForSelector("#passkey-dialog:not([open])", { state: "attached", timeout: 15000 });
  const extraTapAdded = await settle(async () => ({
    notice: (await text("#notice"))[0] ?? "",
    passkey: (await vaultRead("/v1/status")).passkeys.find((p) => p.name === longName) ?? null,
    followups: await page.evaluate(() => window.scroFollowupGetCount || 0),
  }), (s) => s.notice === `Passkey ${longName} added; it unlocks.` && s.passkey?.kind === "unlocks");
  checks.prfExtraTapOk = {
    ...extraTapAdded.last,
    tapsOk: [exTap1, exTap2, exTap3, exTap4, exTap5].every((t) => t.ok),
    phoneChecks: { tap2: exTap2.phoneCheck, tap3: exTap3.phoneCheck, tap4: exTap4.phoneCheck, tap5: exTap5.phoneCheck },
  };
  expect("add passkey (extra-tap PRF success): 4-5 -> 5 tap guidance, 390px long-name reachability, one-time extra step, and enrolls unlocking passkey",
    extraTapAdded.ok && extraTapAdded.last.followups === 1 && checks.prfExtraTapOk.tapsOk, checks.prfExtraTapOk);
  const extraTapId = extraTapAdded.last.passkey?.credential_id;
  await useAuth(secondAuthenticatorId);
  await page.click(`#passkey-list > li:has-text('${longName}') button:has-text('Remove')`);
  await tapApprove();
  await settle(async () => !(await vaultRead("/v1/status")).passkeys.some((p) => p.name === longName), Boolean);
  await removeVirtualCred(extraTapId);

  // 5. Ordinary new-passkey success: 4-5 -> exact 4 taps (no extra step), then self-removes.
  await resetSyntheticPRF("at-create");
  await page.click("#passkey-add");
  await page.waitForSelector("#passkey-dialog[open]");
  await page.fill("#passkey-name", "direct-prf-ok");
  await page.click("#passkey-form button[type=submit]");
  await useAuth(authenticatorId);
  const drTap1 = await inspectTap("Passkey tap 1 of 4–5", wantPrompts.readVaultKey, { wantCurrent: "Read the vault key", wantCount: 4 });
  await useAuth(secondAuthenticatorId);
  const drTap2 = await inspectTap("Passkey tap 2 of 4–5", wantPrompts.createUnlocks, { wantCurrent: "Create the new passkey", wantCount: 4, wantName: "direct-prf-ok" });
  const drTap3 = await inspectTap("Passkey tap 3 of 4", wantPrompts.proveNewKey, { wantCurrent: "Prove you hold the new passkey", wantCount: 4, wantName: "direct-prf-ok", pressEnter: true });
  await useAuth(authenticatorId);
  const drTap4 = await inspectTap("Passkey tap 4 of 4", wantPrompts.approveAdd, { wantCurrent: "Approve adding the passkey", wantCount: 4, wantName: "direct-prf-ok" });
  await page.waitForSelector("#passkey-dialog:not([open])", { state: "attached", timeout: 15000 });
  const directAdded = await settle(async () => ({
    notice: (await text("#notice"))[0] ?? "",
    passkey: (await vaultRead("/v1/status")).passkeys.find((p) => p.name === "direct-prf-ok") ?? null,
    followups: await page.evaluate(() => window.scroFollowupGetCount || 0),
  }), (s) => s.notice === "Passkey direct-prf-ok added; it unlocks." && s.passkey?.kind === "unlocks");
  checks.prfDirectOk = { ...directAdded.last, tapsOk: [drTap1, drTap2, drTap3, drTap4].every((t) => t.ok) };
  expect("add passkey (ordinary PRF at create): 4-5 -> exact 4 tap guidance without extra tap, and enrolls unlocking passkey",
    directAdded.ok && directAdded.last.followups === 0 && checks.prfDirectOk.tapsOk, checks.prfDirectOk);
  const directId = directAdded.last.passkey?.credential_id;
  await useAuth(secondAuthenticatorId);
  await page.click("#passkey-list > li:has-text('direct-prf-ok') button:has-text('Remove')");
  await tapApprove();
  await settle(async () => !(await vaultRead("/v1/status")).passkeys.some((p) => p.name === "direct-prf-ok"), Boolean);
  await removeVirtualCred(directId);

  await useAuth(authenticatorId);
  await resetSyntheticPRF(null);
  page.off("request", countActionPosts);
  await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: secondAuthenticatorId });
}

// ---- breach-canary default-off gating + enabled incident card and policy sheet ----
{
  const canariesRequestsOff = [];
  const onReqOff = (req) => {
    if (req.url().includes("/v1/canaries")) canariesRequestsOff.push(req.url());
  };
  page.on("request", onReqOff);
  await page.goto("about:blank");
  await page.goto("https://broker.test/#tokens");
  await page.waitForSelector("#token-list > li:first-child");
  const offState = await page.evaluate(() => ({
    incidentsHidden: document.getElementById("security-incidents")?.hidden === true,
  }));
  await page.click("#token-list > li:first-child:not(.folder-row) details.row-menu > summary");
  const menuTextOff = await page.evaluate(() => document.querySelector("#token-list > li:first-child:not(.folder-row) .row-menu-list")?.textContent ?? "");
  await page.keyboard.press("Escape");
  page.off("request", onReqOff);
  expect("default-off hides security incidents and Breach detection menu item with zero /v1/canaries requests",
    offState.incidentsHidden && !/Breach detection/.test(menuTextOff) && canariesRequestsOff.length === 0,
    { offState, menuTextOff, canariesRequestsOff });

  const canaryFixture = {
    incidents: [{
      incident_id: "inc_0123456789abcdef0123456789abcdef",
      kind: "canary.proxy_token",
      surface: "proxy_connect",
      agent_id: "laptop-codex",
      token_id: "tokAAAAAAAA",
      first_occurred_at: "2026-12-21T12:00:00Z",
      last_occurred_at: "2026-12-21T12:04:00Z",
      hit_count: 14,
      window_seq: 1,
      disposition: "alert",
      source_ip: "203.0.113.42",
      local_peer: { uid: 501, pid: 4242, executable_path: "/usr/bin/curl" },
    }],
    policies: [],
    decoys: [{
      canary_id: "can_01",
      token_id: "tokAAAAAAAA",
      agent_id: "laptop-codex",
      surface: "local_forwarder",
      state: "active",
      generation: 1,
      health: "healthy",
      created_at: "2026-12-21T11:00:00Z",
    }],
    diagnostics: {},
  };
  const enabledStatus = { ...(await vaultRead("/v1/status")), breach_canaries_enabled: true };
  await setRoute("**/v1/status", (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(enabledStatus) }),
  );
  await setRoute("**/v1/canaries", (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(canaryFixture) }),
  );
  await page.goto("about:blank");
  await page.goto("https://broker.test/#tokens");
  await page.waitForSelector("#security-incidents:not([hidden]) .incident-card");
  await capture("canary-incident");
  await page.setViewportSize({ width: 320, height: 844 });
  await page.waitForTimeout(100);
  const reflowIncident = await checkNoHorizontalOverflow(page);
  expect("canary incident card has zero overflow at 320px", reflowIncident.ok, reflowIncident);
  await page.setViewportSize({ width: 390, height: 844 });
  await rowAction("#token-list > li:first-child", "Breach detection");
  await page.waitForSelector("#canary-policy-dialog[open]");
  const emptyCanaryUi = await page.evaluate(() => ({
    rotateHidden: document.getElementById("canary-rotate-btn")?.hidden === true,
    rotateDisabled: document.getElementById("canary-rotate-btn")?.disabled === true,
    hint: document.querySelector("#canary-decoy-list .canary-cmd")?.textContent ?? "",
  }));
  expect("empty decoy state hides retire button and includes --user NAME", emptyCanaryUi.rotateHidden && emptyCanaryUi.rotateDisabled && emptyCanaryUi.hint.includes("--user NAME --canaries"), emptyCanaryUi);
  await page.check("#canary-policy-choices input[value='lock_vault']");
  await page.waitForSelector("#canary-lock-warning:not([hidden])");
  await capture("canary-policy");
  await page.setViewportSize({ width: 320, height: 844 });
  await page.waitForTimeout(100);
  const reflowPolicy = await checkNoHorizontalOverflow(page);
  expect("canary policy sheet has zero overflow at 320px", reflowPolicy.ok, reflowPolicy);
  await back("#canary-policy-dialog");
  await clearRoute("**/v1/canaries");
  await clearRoute("**/v1/status");
}

// ---- mobile overflow, touch-target and axe regression checks (390x844 and 320x640) ----
{
  const MOBILE_VIEWS = [["phone", 390, 844], ["phone320", 320, 640]];
  async function checkMobile(name) {
    const nested = await checkNoNestedInteractive(page);
    expect(`mobile no nested interactive ${name}`, nested.length === 0, nested);
    for (const [vname, wd, ht] of MOBILE_VIEWS) {
      await page.setViewportSize({ width: wd, height: ht });
      for (const scheme of SCHEMES) {
        await page.emulateMedia({ colorScheme: scheme, reducedMotion: "reduce" });
        await nextPaint();
        if (scheme === "light") {
          const fit = await checkNoHorizontalOverflow(page);
          expect(`mobile no horizontal scroll ${name} ${vname} ${scheme}`, fit.ok, fit);
          const smallInputs = await checkInputFontSizes(page, 16);
          expect(`mobile inputs >= 16px ${name} ${vname} ${scheme}`, smallInputs.length === 0, smallInputs);
          const tt = await checkTouchTargets(page, { minSize: 43.5, waivers: PHONE_TOUCH_WAIVERS });
          for (const w of tt.usedWaivers) usedPhoneWaivers.add(w);
          expect(`mobile touch targets >= 44px ${name} ${vname} ${scheme}`, tt.failures.length === 0, tt.failures);
        }
        if (!(await page.evaluate(() => Boolean(window.axe)))) {
          await cdp.send("Page.setBypassCSP", { enabled: true });
          await page.evaluate(axeSource);
        }
        const res = scheme === "light"
          ? await page.evaluate(() => window.axe.run(document, { runOnly: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"] }))
          : await page.evaluate(() => window.axe.run(document, { runOnly: { type: "rule", values: ["color-contrast"] } }));
        for (const v of res.violations) (axeFindings[`mobile ${name} ${vname} ${scheme}`] ||= []).push(`${v.id}: ${v.nodes.map((x) => x.target.join(" ")).join(" | ")}`);
      }
    }
    await page.emulateMedia({ colorScheme: "light" });
    await page.setViewportSize({ width: 1280, height: 900 });
  }

  // F1a: Single-row long collapsed agent JSON payload must never blow out CSS Grid tracks on 390px or 320px.
  await openApprovalFixture("apr_longpayload00000", "approval-text-sources", async () => {
    await checkMobile("ceremony-long-payload");
    await page.click('button[data-fold-for="ceremony-signed"]');
    await page.waitForSelector("#ceremony-signed[open]");
    await checkMobile("ceremony-long-payload-signed");
    await page.keyboard.press("Escape");
    await page.waitForSelector("#ceremony-signed:not([open])", { state: "attached" });
  });

  // F1b: Open policy document <pre> inside .lead-box must not overflow 390px or 320px.
  await openApprovalFixture("apr_policydoc0000000", "aws-approval-policy-document", async () => {
    await page.click("details.lead-doc-row > summary");
    await checkMobile("ceremony-aws-policy-doc-open");
  });

  // F3: Multi-row .agent-review-group must emit valid <dl> markup with zero axe violations.
  await openApprovalFixture("apr_upload0000000000", "aws-approval-media", async () => {
    await checkMobile("ceremony-aws-media");
  });

  // F2: #audit-export select and checkboxes must meet >=44px touch targets and >=16px input size.
  await open("#audit-export=exp_ydDX3uXs8_oBCA8WHSQrMg");
  await page.waitForSelector("#audit-export-machines", { timeout: 15000 });
  await checkMobile("ceremony-audit-export");

  // F5: #bundle-template and #bundle-activate use foldDialog (no zero-padding inline .signed-fold or nested box).
  await open("#bundle-template=bdp_BBBBBBBBBBBBBBBBBBBBBB");
  await page.waitForSelector('button[data-fold-for="ceremony-signed"]', { timeout: 15000 });
  await checkMobile("ceremony-bundle-template");
  await page.click('button[data-fold-for="ceremony-signed"]');
  await page.waitForSelector("#ceremony-signed[open]");
  await checkMobile("ceremony-bundle-template-signed");
  await page.keyboard.press("Escape");
  await page.waitForSelector("#ceremony-signed:not([open])", { state: "attached" });

  await open("#bundle-activate=bda_AAAAAAAAAAAAAAAAAAAAAA");
  await page.waitForSelector('button[data-fold-for="ceremony-signed"]', { timeout: 15000 });
  await checkMobile("ceremony-bundle-activate");

  // An agent's request to remove a template: the reason and what ends show before the button, and one tap removes it.
  await open("#bundle-remove=bdr_CCCCCCCCCCCCCCCCCCCCCC");
  await page.waitForSelector("#bundle-remove-title", { timeout: 15000 });
  await checkMobile("ceremony-bundle-remove");
  await capture("ceremony-bundle-remove");
  await page.setViewportSize({ width: 390, height: 844 });
  await page.click("#ceremony-approve");
  await page.waitForSelector("#ceremony-done, #ceremony-error:not([hidden])", { timeout: 30000 });
  checks.bundleRemoved = { done: await text("#ceremony-done"), error: await visible("#ceremony-error") ? await text("#ceremony-error") : null };
  expect("bundle removal: one tap removes the template and says what ended", /Removed template \S+ v\d+ and ended 1 active bundle\./.test(checks.bundleRemoved.done ?? ""), checks.bundleRemoved);
  await capture("ceremony-bundle-remove-done");

  // F4: Tab bar links (incl. Vault) keep >=44px touch target width at 320px when icons hide.
  await page.goto("about:blank");
  await page.goto("https://broker.test/#vault");
  await page.waitForSelector("#vault:not([hidden])", { timeout: 15000 });
  await checkMobile("vault-tabs-320");

  // Vault Live Matrix (#credentials single-row filter bar + rigid 2-row cards, #tokens rigid 2-row cards + chip jump, #matrix interactive grid).
  {
    const captureMatrix = async (name) => {
      if (!keepShots) return;
      for (const [vname, wd, ht] of [["desktop", 1280, 800], ["phone", 390, 844]]) {
        await page.setViewportSize({ width: wd, height: ht });
        for (const scheme of SCHEMES) {
          await page.emulateMedia({ colorScheme: scheme, reducedMotion: "reduce" });
          await nextPaint();
          const file = `${out}/${name}-${vname}-${scheme}.png`;
          await page.screenshot({ path: file, fullPage: true });
          shots.push(file);
        }
      }
      await page.emulateMedia({ colorScheme: "light" });
      await page.setViewportSize({ width: 1280, height: 900 });
    };

    // 1. Credentials tab: single-row 390px filter bar + rigid 2-row cards.
    await page.click('#nav a[href="#credentials"]');
    await page.waitForSelector("#credentials:not([hidden]) #credential-filter-bar:not([hidden])", { timeout: 15000 });
    await page.setViewportSize({ width: 390, height: 844 });
    await nextPaint();
    const filterRow = await page.evaluate(() => {
      const inpEl = document.getElementById("credential-filter");
      const selEl = document.getElementById("credential-machine-filter");
      const inp = inpEl?.getBoundingClientRect();
      const sel = selEl?.getBoundingClientRect();
      const bar = document.getElementById("credential-filter-bar")?.getBoundingClientRect();
      const selStyle = selEl ? getComputedStyle(selEl) : null;
      const canvas = document.createElement("canvas").getContext("2d");
      let textW = 0;
      if (canvas && selStyle) {
        canvas.font = `${selStyle.fontWeight} ${selStyle.fontSize} ${selStyle.fontFamily}`;
        textW = canvas.measureText("All machines").width;
      }
      const availTextW = sel && selStyle ? sel.width - parseFloat(selStyle.paddingLeft) - parseFloat(selStyle.paddingRight) : 0;
      const chipBtns = [...document.querySelectorAll("#credential-list button.chip-btn")];
      const chipsUnclipped = chipBtns.length > 0 && chipBtns.every((b) => getComputedStyle(b).overflow === "visible" && Boolean(b.querySelector(".chip-label")));
      return {
        ok: Boolean(inp && sel && bar && Math.abs(inp.top - sel.top) <= 2 && inp.right <= sel.left + 1 && sel.right <= bar.right + 1 && inp.height >= 43.5 && sel.height >= 43.5 && availTextW >= textW),
        availTextW: Math.round(availTextW),
        textW: Math.round(textW),
        chipsUnclipped,
        inp: inp && { top: Math.round(inp.top), right: Math.round(inp.right), width: Math.round(inp.width), height: Math.round(inp.height) },
        sel: sel && { top: Math.round(sel.top), left: Math.round(sel.left), right: Math.round(sel.right), width: Math.round(sel.width), height: Math.round(sel.height) },
      };
    });
    expect("credentials filter bar: single rigid row at 390px with >=44px controls and untruncated 'All machines'", filterRow.ok && filterRow.chipsUnclipped, filterRow);
    await checkMobile("vault-credentials-matrix");
    await captureMatrix("vault-matrix-credentials");

    // Machine filter <select> narrows credentials accurately and Clear filters restores the full list.
    const allCredsBefore = (await vaultRead("/v1/credentials")).credentials;
    const allTokensBefore = (await vaultRead("/v1/tokens")).tokens;
    const filterTarget = allTokensBefore.find((t) => t.credentials.length > 0 && t.credentials.length < allCredsBefore.length);
    expect("credentials machine filter fixture: at least one partial token exists", Boolean(filterTarget), allTokensBefore.map((t) => [t.agent_id, t.credentials.length]));
    const totalCredRows = await page.locator("#credential-list li:not(.folder-row):not(.empty)").count();
    await page.selectOption("#credential-machine-filter", filterTarget.id);
    await nextPaint();
    const filteredCredIds = await page.evaluate(() => [...document.querySelectorAll("#credential-list li:not(.folder-row):not(.empty) .credential-id")].map((el) => el.textContent));
    expect("credentials machine filter: narrows strictly to selected machine's credentials",
      filteredCredIds.length > 0 && filteredCredIds.length < totalCredRows && filteredCredIds.every((id) => filterTarget.credentials.includes(id)),
      { agent: filterTarget.agent_id, filteredCredIds, totalCredRows });
    await page.fill("#credential-filter", "no-such-cred-filter-zzz");
    await nextPaint();
    await page.click("#credential-list li.empty button:has-text('Clear filters')");
    await nextPaint();
    const restoredAfterClear = await page.evaluate(() => ({
      sel: document.getElementById("credential-machine-filter").value,
      inp: document.getElementById("credential-filter").value,
      rows: document.querySelectorAll("#credential-list li:not(.folder-row):not(.empty)").length,
    }));
    expect("credentials Clear filters: resets machine select, search input, and full list",
      restoredAfterClear.sel === "all" && restoredAfterClear.inp === "" && restoredAfterClear.rows === totalCredRows,
      restoredAfterClear);

    // Credentials -> Machines chip jump highlights target machine card.
    const firstMachineChip = page.locator("#credential-list > li:not(.folder-row) button.chip-btn.machine").first();
    expect("credentials cards: expose clickable machine chips", (await firstMachineChip.count()) === 1, await firstMachineChip.count());
    const targetMachineName = await firstMachineChip.textContent();
    await firstMachineChip.click();
    await page.waitForSelector("#tokens:not([hidden]) #token-list li.token-card.linked", { timeout: 10000 });
    const linkedMachine = await page.evaluate(() => document.querySelector("#token-list li.token-card.linked .item-title")?.textContent || "");
    expect("credentials chip jump: tapping machine chip opens Machines and highlights that machine",
      Boolean(linkedMachine && targetMachineName.startsWith(linkedMachine)), { targetMachineName, linkedMachine });

    // 2. Machines tab: rigid 2-row cards + expiry pill + pinned right action icons + clickable credential chip jumping to filtered Credentials.
    await checkMobile("vault-machines-matrix");
    await captureMatrix("vault-matrix-machines");

    const row2Pinned = await page.evaluate(() => {
      const cards = [...document.querySelectorAll("#token-list li.token-card")];
      return cards.length > 0 && cards.every((card) => {
        const r2 = card.querySelector(".card-row-2");
        const act = card.querySelector(".card-row-2 > .item-actions");
        if (!r2 || !act) return false;
        const rr = r2.getBoundingClientRect();
        const ar = act.getBoundingClientRect();
        return getComputedStyle(r2).display === "grid" && Math.abs(ar.right - rr.right) <= 2 && Math.abs(ar.top - rr.top) <= 4;
      });
    });
    expect("machines cards: Row 2 action icons stay pinned top-right on every card", row2Pinned, row2Pinned);

    const firstCredChip = page.locator("#token-list button.chip-btn.cred").first();
    expect("machines cards: expose clickable credential chips", (await firstCredChip.count()) === 1, await firstCredChip.count());
    await firstCredChip.click();
    await page.waitForSelector("#credentials:not([hidden])", { timeout: 10000 });
    const jumpedFilter = await page.inputValue("#credential-machine-filter");
    expect("machines chip jump: tapping credential chip opens Credentials filtered to that machine", jumpedFilter !== "all", jumpedFilter);
    await page.selectOption("#credential-machine-filter", "all");

    // 3. Matrix tab: reachable from top nav & drawer, sticky column, scroll cue at 390px, >=44px .cell-toggle, real passkey tap (cancel + approve + revert).
    await page.click('#nav a[href="#matrix"]');
    await page.waitForSelector("#matrix:not([hidden]) table.matrix", { timeout: 15000 });
    await page.setViewportSize({ width: 390, height: 844 });
    await nextPaint();
    const matrixScrollCue = await page.evaluate(() => {
      const wrap = document.querySelector("#matrix-body .matrix-wrap");
      const cue = document.querySelector("#matrix-body .matrix-scroll-cue");
      return {
        overflowing: Boolean(wrap && wrap.scrollWidth > wrap.clientWidth + 1),
        cueVisible: Boolean(cue && !cue.hidden && cue.textContent.includes("Swipe")),
      };
    });
    expect("matrix tab 390px: displays scroll cue when table overflows horizontally",
      !matrixScrollCue.overflowing || matrixScrollCue.cueVisible, matrixScrollCue);
    await checkMobile("vault-matrix-grid");
    await captureMatrix("vault-matrix-grid");

    const matrixCells = await page.evaluate(() => {
      const btns = [...document.querySelectorAll("#matrix button.cell-toggle")];
      const ths = [...document.querySelectorAll("#matrix table.matrix thead th")].slice(1);
      return {
        count: btns.length,
        allLabeled: btns.every((b) => {
          const p = b.getAttribute("aria-pressed");
          const l = b.getAttribute("aria-label") || "";
          return (p === "true" || p === "false") && l.includes(" on ");
        }),
        allHeadersSrText: ths.length > 0 && ths.every((th) => Boolean(th.querySelector(".sr-only")?.textContent?.trim())),
        allEnabled: btns.every((b) => !b.disabled),
        firstLabel: btns[0]?.getAttribute("aria-label") || "",
        firstPressed: btns[0]?.getAttribute("aria-pressed") || "",
      };
    });
    expect("matrix tab: renders accessible enabled interactive toggle grid with sr-only headers while unlocked",
      matrixCells.count > 0 && matrixCells.allLabeled && matrixCells.allHeadersSrText && matrixCells.allEnabled, matrixCells);

    const firstToggle = page.locator("#matrix button.cell-toggle").first();
    const origPressed = await firstToggle.getAttribute("aria-pressed");
    const targetLabel = await firstToggle.getAttribute("aria-label");

    // Cancel passkey prompt: state unchanged, no error banner.
    await firstToggle.click();
    await page.waitForSelector("#tap[open]", { timeout: 15000 });
    await page.keyboard.press("Escape");
    await page.waitForSelector("#tap:not([open])", { state: "attached", timeout: 10000 });
    const afterCancel = await page.locator(`#matrix button.cell-toggle[aria-label="${targetLabel}"]`).getAttribute("aria-pressed");
    const errHidden = await page.evaluate(() => document.getElementById("matrix-error").hidden);
    expect("matrix toggle cancel: leaves assignment unchanged without error banner", afterCancel === origPressed && errHidden, { origPressed, afterCancel, errHidden });

    // Approve real passkey mutation, then restore original assignment so subsequent checks see clean state.
    const toggleAndApprove = async () => {
      await page.locator(`#matrix button.cell-toggle[aria-label="${targetLabel}"]`).click();
      await page.waitForSelector("#tap[open]", { timeout: 15000 });
      const hasConfirm = await page.locator("#tap label.confirm input").count();
      if (hasConfirm > 0) await page.check("#tap label.confirm input");
      await page.click("#tap-approve");
      await page.waitForSelector("#tap:not([open])", { state: "attached", timeout: 15000 });
    };
    await toggleAndApprove();
    const expectedNext = origPressed === "true" ? "false" : "true";
    const flipped = await settle(
      () => page.locator(`#matrix button.cell-toggle[aria-label="${targetLabel}"]`).getAttribute("aria-pressed"),
      (val) => val === expectedNext,
    );
    expect("matrix toggle approve: commits credential.set_tokens and flips aria-pressed", flipped.ok, { origPressed, expectedNext, flipped });
    await toggleAndApprove();
    await settle(
      () => page.locator(`#matrix button.cell-toggle[aria-label="${targetLabel}"]`).getAttribute("aria-pressed"),
      (val) => val === origPressed,
    );

    // A refused toggle reads the vault again, so the grid shows what the vault holds now. The stand-in
    // vault refuses the change for a fence and, from then on, lists the cell's machine without its credential or with it.
    {
      const label = targetLabel.split(" on ")[0];
      const cell = () => page.locator(`#matrix button.cell-toggle[aria-label="${targetLabel}"]`).getAttribute("aria-pressed");
      const real = (await vaultRead("/v1/tokens")).tokens;
      const target = real.find((t) => targetLabel.endsWith(` on ${t.label || t.agent_id}`)) || real[0];
      const moved = { tokens: real.map((t) => (t.id !== target.id ? t
        : { ...t, credentials: t.credentials.includes(label) ? t.credentials.filter((id) => id !== label) : [...t.credentials, label] })) };
      const before = await cell();
      let refused = false;
      await setRoute("https://broker.test/v1/actions", (route) => {
        refused = true;
        return route.fulfill({ status: 409, json: { error: "fence_mismatch", message: "the vault's fence moved" } });
      });
      await setRoute("https://broker.test/v1/tokens", (route) => (refused ? route.fulfill({ json: moved }) : route.continue()));
      await toggleAndApprove();
      const reconciled = await settle(cell, (val) => val !== before);
      const shown = (await text("#matrix-error"))[0];
      expect("matrix toggle refused: the page reads the vault again, the cell shows its state, and the error stays", refused && reconciled.ok && /fence moved/.test(shown || ""), { before, reconciled, shown });
      await clearRoute("https://broker.test/v1/actions");
      await clearRoute("https://broker.test/v1/tokens");
    }

    // The back button names the tab alone, without the count on its badge.
    await page.click('#nav a[href="#credentials"]');
    await page.evaluate(() => { const b = document.getElementById("nav-cred-badge"); b.textContent = "3"; b.hidden = false; });
    await page.click("#credential-add");
    await page.waitForSelector("#credential-dialog[open]");
    const backText = await page.evaluate(() => { const b = document.querySelector("#credential-dialog .view-back"); return [b.textContent, b.getAttribute("aria-label")]; });
    expect("dialog back button: names the tab without its badge count", JSON.stringify(backText) === '["Credentials","Back to Credentials"]', backText);
    await back("#credential-dialog");
    await page.evaluate(() => { const b = document.getElementById("nav-cred-badge"); b.textContent = ""; b.hidden = true; });

    // Behind NAT with SCRO_EGRESS_IPS unset, the status holds no egress_ips.
    const { egress_ips: _, ...withoutIPs } = await vaultRead("/v1/status");
    await setRoute("https://broker.test/v1/status", (route) => route.fulfill({ json: withoutIPs }));
    await page.reload();
    await page.waitForSelector("#credential-add", { state: "visible" });
    await page.click("#credential-add");
    await page.waitForSelector("#credential-choices [data-choice=custom]");
    await page.click("#credential-choices [data-choice=custom]");
    const unknown = await egressBox("#credential-form");
    expect("egress IPs: when scro knows none, the box says what to set", Boolean(unknown && unknown.shown) && unknown.ips.length === 0
      && unknown.hint === "Unknown. Set SCRO_EGRESS_IPS on the scro VM to show them.", unknown);
    await capture("credential-egress-unknown");
    await clearRoute("https://broker.test/v1/status");
    await page.reload();
    await page.waitForSelector("#credential-add", { state: "visible" });
    if (await visible("#credential-drafts")) await page.click("#credential-drafts button:has-text('Discard')");
    await page.click('#nav a[href="#matrix"]');

    // Drawer navigation also reaches #matrix.
    await page.click("#menu-trigger");
    await page.waitForSelector("#menu-dialog[open]", { timeout: 10000 });
    const hasDrawerMatrix = await page.locator('#drawer-nav a[href="#matrix"]').count();
    expect("drawer nav: includes Matrix destination", hasDrawerMatrix === 1, hasDrawerMatrix);
    await page.click("#menu-close");
    await page.waitForSelector("#menu-dialog:not([open])", { state: "attached", timeout: 10000 });
  }

  // PG named-ops Vault #approval= (3-slot .lead-box, collapsed More fields & Arguments, Approve above fold on 390x844).
  const pgRecordURL = `https://broker.test/v1/requests/${cases["approval-once"].model.request_id}`;
  await setRoute(pgRecordURL, (route) => route.fulfill({
    json: {
      gate: "pg",
      agent_id: "laptop-claude",
      credential_ids: ["pg-jobs-prod-retry-exec"],
      method: "POST",
      url: "https://pg.scro.agent/mcp/jobs-prod",
      body_hmac: "0".repeat(64),
      body_truncated: false,
      held: true,
      arrived_at: Date.now(),
    },
  }));
  try {
    await page.setViewportSize({ width: 390, height: 844 });
    await open("#approval=apr_pgretry000000000");
    await page.locator("#ceremony-approve").waitFor();
    const hasMoreFields = await page.evaluate(() => [...document.querySelectorAll("details summary")].some((el) => el.textContent?.includes("More fields")));
    expect("pg approval folds digest fields into More fields", hasMoreFields, hasMoreFields);
    for (const scheme of SCHEMES) {
      for (const [vname, wd, ht] of MOBILE_VIEWS) {
        await page.emulateMedia({ colorScheme: scheme, reducedMotion: "reduce" });
        await page.setViewportSize({ width: wd, height: ht });
        await page.waitForTimeout(100);
        if (vname === "phone") {
          const btnBottom = await page.evaluate(() => {
            const btn = document.getElementById("ceremony-approve");
            return btn ? btn.getBoundingClientRect().bottom : 9999;
          });
          expect(`pg approval primary button above fold (${scheme})`, btnBottom <= 844, btnBottom);
        }
        await page.screenshot({ path: `${out}/vault-pg-approval-${scheme}-${wd}x${ht}.png`, fullPage: false });
      }
    }
    await checkMobile("ceremony-pg-approval");
  } finally {
    await clearRoute(pgRecordURL);
  }

  // PG named-ops Vault #pg-target=<offer_id> enrollment dialog (8-digit code, Tier-1 private-endpoint warning, Enroll button).
  const pgOfferId = "pgOffer0123456789abcdA";
  await setRoute(`**/v1/pg-target-offers/${pgOfferId}`, (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        offer_id: pgOfferId,
        code: "4821 9034",
        contract_sha256: "2".repeat(64),
        expires_at: "2099-01-01T00:00:00Z",
        op_digests: { "job.status": "8".repeat(64), "job.retry": "3".repeat(64) },
        target: {
          schema: "pg.target.v1",
          target_id: "jobs-prod",
          target_revision: 1,
          environment: "production",
          endpoint: { host: "10.0.10.25", port: 5432, database: "appdb", allow_private_endpoint: true },
          tls: { mode: "verify-full", server_name: "db.internal.example", ca_sha256: "1".repeat(64) },
          auth: { method: "scram-sha-256", channel_binding: "require" },
          principals: {
            read_credential_id: "pg-jobs-prod-reader",
            read_db_user: "scro_jobs_reader",
            exec_credential_id: "pg-jobs-prod-retry-exec",
            exec_db_user: "scro_jobs_retry_exec",
          },
          tenant_by_agent: { "laptop-claude": { tenant_id: "acme", display_name: "Acme" } },
          operations: [
            {
              operation_id: "job.status",
              kind: "read",
              mcp_tool_name: "job_status",
              sql_revision: "2026-12-22.1",
              sql_template: "SELECT job_id, state FROM app_scro.v_jobs_status WHERE tenant_id = $1 AND job_id = $2",
              target_object: { kind: "view", schema: "app_scro", name: "v_jobs_status", expected_owner: "app_owner", expected_object_sha256: "7".repeat(64) },
              limits: { max_rows: 1, max_bytes: 4096, timeout_ms: 5000 },
            },
          ],
        },
      }),
    }));
  await page.goto("about:blank");
  await page.goto(`https://broker.test/#pg-target=${pgOfferId}`);
  await page.waitForSelector("#pg-target-dialog", { timeout: 15000 });
  const pgWarnText = await page.textContent("#pg-target-private-warn");
  expect("pg target warning banner shown", pgWarnText?.includes("Private endpoint enabled"), pgWarnText);
  for (const scheme of SCHEMES) {
    for (const [vname, wd, ht] of MOBILE_VIEWS) {
      await page.emulateMedia({ colorScheme: scheme, reducedMotion: "reduce" });
      await page.setViewportSize({ width: wd, height: ht });
      await page.waitForTimeout(100);
      await page.screenshot({ path: `${out}/vault-pg-target-${scheme}-${wd}x${ht}.png`, fullPage: false });
    }
  }
  await checkMobile("ceremony-pg-target");
  // Enroll reaches the passkey tap and signs the target as the offer gave it. This proxy process has no PostgreSQL broker, so the two writes are stubbed.
  await page.setViewportSize({ width: 1280, height: 900 });
  const pgNonce = new Uint8Array(32).fill(7);
  await setRoute("https://broker.test/v1/challenges", async (route) => {
    const { action } = JSON.parse(route.request().postData());
    await route.fulfill({ json: { nonce: vault.b64u(pgNonce), challenge: vault.b64u(await vault.challenge(vault.canonicalBytes(action), pgNonce)) } });
  });
  let pgEnrolled = null;
  await setRoute("https://broker.test/v1/actions", async (route) => {
    pgEnrolled = JSON.parse(route.request().postData());
    await route.fulfill({ json: { ok: true } });
  });
  await page.click("#pg-target-enroll-btn");
  const pgTap = await settle(() => page.evaluate(() => ({
    open: document.getElementById("tap").open,
    rows: [...document.querySelectorAll("#tap .facts-dl dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent]),
    error: document.querySelector("#pg-target-dialog .dialog-error")?.textContent ?? "",
  })), (s) => s.open || s.error !== "");
  const pgTarget = pgTap.last.rows.find(([k]) => k === "Target")?.[1] ?? "";
  expect("pg target: Enroll opens the tap with the whole PostgreSQL target", pgTap.last.open && ["jobs-prod", "10.0.10.25", "scro_jobs_retry_exec", "v_jobs_status"].every((s) => pgTarget.includes(s)), pgTap.last);
  if (pgTap.last.open) {
    await page.click("#tap-approve");
    await page.waitForSelector("#pg-target-dialog", { state: "detached", timeout: 15000 });
  }
  expect("pg target: the passkey signs pg_target.put for the offer", pgEnrolled?.action.kind === "pg_target.put" && pgEnrolled.action.offer_id === pgOfferId
    && pgEnrolled.action.target.target_id === "jobs-prod" && Boolean(pgEnrolled.assertion?.signature), pgEnrolled);
  await clearRoute("https://broker.test/v1/challenges");
  await clearRoute("https://broker.test/v1/actions");
  await clearRoute(`**/v1/pg-target-offers/${pgOfferId}`);
}

// ---- transient post-unlock 503 fence_admission_blocked startup wait & recovery ----
{
  const stagedMsg = "gate upstream absent or failed R21 staged admission";
  const waitPage = await context.newPage();
  try {
    // C-brand-loaders: a hand-off that still reads shows its wait, whose motion under reduced motion is a pulse alone.
    let releaseReads;
    const readsReleased = new Promise((resolve) => { releaseReads = resolve; });
    await setTargetRoute(waitPage, "**/v1/**", async (route) => {
      await readsReleased;
      await route.continue();
    });
    await waitPage.setViewportSize({ width: 390, height: 844 });
    await waitPage.goto("https://broker.test/#approval=apr_once000000000000");
    await waitPage.waitForSelector("#ceremony-main .wait-page .loader");
    for (const reducedMotion of ["reduce", "no-preference"]) {
      await waitPage.emulateMedia({ reducedMotion });
      const motion = await waitPage.evaluate(() => {
        const el = document.querySelector("#ceremony-main .loader");
        return { kind: el.dataset.kind, hidden: el.getAttribute("aria-hidden"), names: el.getAnimations({ subtree: true }).map((a) => a.animationName) };
      });
      expect(`C-brand-loaders: the hand-off's wait moves as its kind says, ${reducedMotion}`,
        motion.hidden === "true" && (reducedMotion === "reduce" ? motion.names.join() === "loader-pulse" : motion.names.some((n) => n.startsWith(`loader-${motion.kind}`))),
        motion);
      if (keepShots) for (const colorScheme of ["light", "dark"]) {
        await waitPage.emulateMedia({ colorScheme, reducedMotion });
        await waitPage.evaluate(() => Promise.all(document.querySelector("#ceremony-main .loader").getAnimations().map((a) => a.finished)).then(() => undefined));
        await waitPage.screenshot({ path: `${out}/ceremony-reading-phone-${colorScheme}-${reducedMotion}.png` });
      }
    }
    await waitPage.setViewportSize({ width: 1280, height: 900 });
    const centers = await waitPage.evaluate(() => [".loader", ""].map((s) => {
      const box = document.querySelector(`#ceremony-main ${s}`).getBoundingClientRect();
      return Math.round(box.left + box.width / 2);
    }));
    expect("C-brand-loaders: on a desktop the loader stands in the middle of its view", Math.abs(centers[0] - centers[1]) <= 1, centers);
    if (keepShots) await waitPage.screenshot({ path: `${out}/ceremony-reading-desktop.png` });
    await waitPage.setViewportSize({ width: 390, height: 844 });
    releaseReads();
    await clearTargetRoute(waitPage, "**/v1/**");
    await waitPage.goto("about:blank");
    let attempts = 0;
    await setTargetRoute(waitPage, "**/v1/passkey-offers", (route) => {
      attempts += 1;
      if (attempts <= 2) {
        return route.fulfill({
          status: 503,
          contentType: "application/json",
          body: JSON.stringify({ error: "fence_admission_blocked", message: stagedMsg }),
        });
      }
      return route.continue();
    });
    await waitPage.goto("https://broker.test/#vault");
    await waitPage.waitForSelector("#startup-wait:not([hidden]) .loader", { timeout: 10000 });
    if (keepShots) {
      await waitPage.evaluate(() => Promise.all(document.querySelector("#startup-wait .loader").getAnimations().map((a) => a.finished)).then(() => undefined));
      await waitPage.screenshot({ path: `${out}/startup-wait.png` });
    }
    const waitInfo = await waitPage.evaluate(() => {
      const el = document.querySelector("#startup-wait");
      const err = document.querySelector("#error");
      return {
        text: el?.textContent || "",
        role: el?.getAttribute("role"),
        className: el?.className || "",
        errorHidden: Boolean(err?.hidden),
      };
    });
    expect("startup wait: calm status banner shown without R21 jargon or red error",
      waitInfo.text.includes("Finishing startup…") && !/R21/i.test(waitInfo.text)
        && waitInfo.role === "status" && !waitInfo.className.includes("danger") && waitInfo.errorHidden,
      waitInfo);
    await waitPage.waitForSelector("#startup-wait[hidden]", { state: "attached", timeout: 15000 });
    await waitPage.waitForSelector("#overview li", { timeout: 10000 });
    const recovered = await waitPage.evaluate(() => ({
      attempts: 0,
      errorHidden: Boolean(document.querySelector("#error")?.hidden),
      overviewText: document.querySelector("#overview")?.textContent || "",
    }));
    expect("startup wait: recovers automatically once admission opens",
      attempts >= 3 && recovered.errorHidden && /Credentials/.test(recovered.overviewText),
      { attempts, ...recovered });
  } finally {
    await clearAllTargetRoutes(waitPage);
    await waitPage.close();
  }

  // Persistent 503 past bounded window shows plain retryable message with Retry button.
  const retryPage = await context.newPage();
  try {
    let blockOffers = true;
    let attempts = 0;
    let resolveNextAttempt = null;
    await retryPage.clock.install();
    await setTargetRoute(retryPage, "**/v1/passkey-offers", (route) => {
      attempts += 1;
      if (resolveNextAttempt) {
        const done = resolveNextAttempt;
        resolveNextAttempt = null;
        done();
      }
      if (blockOffers) {
        return route.fulfill({
          status: 503,
          contentType: "application/json",
          body: JSON.stringify({ error: "fence_admission_blocked", message: stagedMsg }),
        });
      }
      return route.continue();
    });
    await retryPage.goto("https://broker.test/#vault");
    await retryPage.waitForSelector("#startup-wait:not([hidden])", { timeout: 10000 });
    for (const ms of [1000, 2000, 4000, 8000, 8000, 8000, 8000, 8000]) {
      if (await retryPage.locator("#error:not([hidden])").count()) break;
      const sawAttempt = new Promise((resolve) => {
        resolveNextAttempt = resolve;
      });
      await retryPage.clock.runFor(ms + 50);
      await Promise.race([
        sawAttempt,
        retryPage.waitForSelector("#error:not([hidden])", { timeout: 5000 }).catch(() => null),
      ]);
      await new Promise((r) => setTimeout(r, 50));
    }
    await retryPage.waitForSelector("#error:not([hidden])", { timeout: 10000 });
    const exhausted = await retryPage.evaluate(() => {
      const err = document.querySelector("#error");
      const mainText = err?.querySelector("p")?.textContent || "";
      return {
        waitHidden: Boolean(document.querySelector("#startup-wait")?.hidden),
        mainText,
        detailsText: err?.querySelector(".error-details")?.textContent || "",
        retryButton: err?.querySelector("button")?.textContent || "",
      };
    });
    expect("startup wait exhausted: plain retryable message without R21 jargon and Retry button",
      exhausted.waitHidden && /still finishing startup/i.test(exhausted.mainText) && !/R21/i.test(exhausted.mainText)
        && exhausted.detailsText.includes("fence_admission_blocked") && exhausted.retryButton === "Retry",
      { attempts, ...exhausted });
    blockOffers = false;
    await retryPage.locator("#error button", { hasText: "Retry" }).click();
    await retryPage.waitForSelector("#error[hidden]", { state: "attached", timeout: 10000 });
    await retryPage.waitForSelector("#startup-wait[hidden]", { state: "attached", timeout: 10000 });
    await retryPage.waitForSelector("#overview li", { timeout: 10000 });
    expect("startup wait exhausted: Retry recovers cleanly", /Credentials/.test(await retryPage.textContent("#overview") || ""), attempts);
  } finally {
    await clearAllTargetRoutes(retryPage);
    await retryPage.close();
  }

  // Non-transient 403 and fenced 503 never enter startup wait or auto-retry.
  for (const [label, statusCode, message] of [
    ["403 fence_admission_blocked", 403, "forbidden"],
    ["503 fenced message", 503, "vault is fenced; only defensive routes and static review shell are admitted"],
  ]) {
    const denyPage = await context.newPage();
    try {
      let hits = 0;
      await setTargetRoute(denyPage, "**/v1/passkey-offers", (route) => {
        hits += 1;
        return route.fulfill({
          status: statusCode,
          contentType: "application/json",
          body: JSON.stringify({ error: "fence_admission_blocked", message }),
        });
      });
      await denyPage.goto("https://broker.test/#vault");
      await denyPage.waitForSelector("#error:not([hidden])", { timeout: 10000 });
      await denyPage.waitForTimeout(1500);
      const state = await denyPage.evaluate(() => ({
        waitHidden: Boolean(document.querySelector("#startup-wait")?.hidden),
        hasRetry: Boolean(document.querySelector("#error button")),
      }));
      expect(`startup wait skips retry on ${label}`, hits === 1 && state.waitHidden && !state.hasRetry, { hits, ...state });
    } finally {
      await clearAllTargetRoutes(denyPage);
      await denyPage.close();
    }
  }
}

// ---- the startup wait beside other messages, and over a loaded page ----
{
  const blocked = {
    status: 503,
    contentType: "application/json",
    body: JSON.stringify({ error: "fence_admission_blocked", message: "gate upstream absent or failed R21 staged admission" }),
  };
  const waitingMachine = {
    offer_id: Buffer.alloc(16, 1).toString("base64url"),
    public_key: Buffer.alloc(65, 2).toString("base64url"),
    secret_sha256: Buffer.alloc(32, 3).toString("base64url"),
    key_tier: "forwarder",
    agent_id: "build-box",
    expires_at: new Date(Date.now() + 600000).toISOString(),
  };
  // startupPage opens a page whose reads of the paths in `down` answer the
  // startup 503, with one waiting machine whose Dismiss answers `dismiss`.
  async function startupPage(down, { clock = false, dismiss = blocked } = {}) {
    const p = await context.newPage();
    const net = { down: new Set(down), hits: {}, dismissed: false };
    if (clock) await p.clock.install();
    await setTargetRoute(p, "**/v1/**", (route) => {
      const path = new URL(route.request().url()).pathname;
      net.hits[path] = (net.hits[path] || 0) + 1;
      if (route.request().method() === "DELETE") {
        net.dismissed = dismiss.status === 200;
        return route.fulfill(dismiss);
      }
      if (net.down.has(path)) return route.fulfill(blocked);
      if (path === "/v1/machine-offers") {
        return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ offers: net.dismissed ? [] : [waitingMachine] }) });
      }
      return route.continue();
    });
    await p.goto("https://broker.test/#tokens");
    return { p, net };
  }
  // boxes reads the page's message boxes as the person sees them.
  const boxes = (p) => p.evaluate(() => {
    const seen = (id) => {
      const el = document.getElementById(id);
      return el.checkVisibility() ? el.textContent.replace(/\s+/g, " ").trim() : null;
    };
    return { error: seen("error"), wait: seen("startup-wait"), machines: document.querySelectorAll("#token-list > li").length };
  });
  const startupWords = /finishing startup/i;
  const dismissMachine = (p) => p.locator("#machine-offer-list button", { hasText: "Dismiss" }).click();
  const reread = async (p, net, path) => {
    const before = net.hits[path] || 0;
    const { ok } = await settle(async () => net.hits[path] || 0, (n) => n > before);
    await p.waitForTimeout(300);
    return ok;
  };
  // retries runs the page's fake clock until done holds, one retry at a time.
  const retries = async (p, done) => {
    for (let i = 0; i < 60; i++) {
      if (await done()) return true;
      await p.clock.runFor(4100);
      await p.waitForTimeout(100);
    }
    return false;
  };
  const bothSizes = async (p, name) => {
    if (!keepShots) return;
    for (const [vname, wd, ht] of VIEWS) {
      await p.setViewportSize({ width: wd, height: ht });
      await p.waitForTimeout(100);
      await p.screenshot({ path: `${out}/${name}-${vname}.png` });
    }
    await p.setViewportSize({ width: 1280, height: 900 });
  };

  // An action refused during startup, then its refresh refused, then a refresh that works.
  {
    const { p, net } = await startupPage([]);
    try {
      await p.waitForSelector("#token-list > li");
      await p.waitForSelector("#machine-offer-list button");
      net.down.add("/v1/credentials");
      const refused = reread(p, net, "/v1/credentials");
      await dismissMachine(p);
      await p.waitForSelector("#error:not([hidden])");
      await refused;
      const during = await boxes(p);
      await bothSizes(p, "startup-action-refused");
      const details = await p.evaluate(() => [...document.querySelectorAll("#error .error-details .code")].map((el) => el.textContent));
      expect("startup wait: Details names the code and the server's own message", details.join() === "fence_admission_blocked,gate upstream absent or failed R21 staged admission", details);
      expect("startup wait: a refused action and a refused refresh show one box, the action's",
        /^Not done: /.test(during.error || "") && during.wait === null && !startupWords.test(during.error), during);
      net.down.clear();
      const recovered = await reread(p, net, "/v1/audit");
      const after = await boxes(p);
      expect("startup wait: once the page refreshed, the person still reads that their action was not done",
        recovered && /^Not done: /.test(after.error || "") && after.wait === null && !startupWords.test(after.error), { recovered, ...after });
      await bothSizes(p, "startup-action-recovered");
    } finally {
      await clearAllTargetRoutes(p);
      await p.close();
    }
  }

  // The connection dropped after the action was sent, so it may have landed.
  {
    const { p } = await startupPage([], { dismiss: {
      status: 502,
      contentType: "application/json",
      body: JSON.stringify({ error: "fence_upstream_closed", message: "the connection to scro closed before it answered. A change you made may be stored: check before you try again" }),
    } });
    try {
      await p.waitForSelector("#machine-offer-list button");
      await dismissMachine(p);
      await p.waitForSelector("#error:not([hidden])");
      const dropped = await boxes(p);
      const buttons = await p.locator("#error button").count();
      expect("a connection that dropped after an action was sent shows No answer and offers no Retry",
        /^No answer: .*may be stored: check before you try again/.test(dropped.error || "") && buttons === 0, { ...dropped, buttons });
      await bothSizes(p, "action-dropped-after-send");
    } finally {
      await clearAllTargetRoutes(p);
      await p.close();
    }
  }

  // A read that fails after the lists are drawn.
  {
    const { p, net } = await startupPage(["/v1/audit"]);
    try {
      await p.waitForSelector("#token-list > li");
      const failedAgain = await reread(p, net, "/v1/audit");
      const loaded = await boxes(p);
      await bothSizes(p, "startup-late-read");
      expect("startup wait: a late read that fails leaves no startup text over the loaded page, and retries",
        failedAgain && loaded.machines > 0 && loaded.wait === null && loaded.error === null, { failedAgain, ...loaded });
      net.down.clear();
      const { ok, last } = await settle(() => p.locator("#audit-list > li").count(), (n) => n > 0);
      expect("startup wait: the late read's retry fills the page", ok, last);
    } finally {
      await clearAllTargetRoutes(p);
      await p.close();
    }
  }

  // The same read, refused through the last retry.
  {
    const { p, net } = await startupPage(["/v1/audit"], { clock: true });
    try {
      await p.waitForSelector("#token-list > li");
      await retries(p, async () => (await boxes(p)).error !== null);
      const spent = { ...(await boxes(p)), details: await p.locator("#error .error-details").textContent() };
      await bothSizes(p, "startup-late-read-spent");
      expect("startup wait: after the last retry a loaded page says it is not up to date, not that the vault starts",
        /^Not up to date: /.test(spent.error || "") && /failed R21 staged admission/.test(spent.details) && !startupWords.test(spent.error) && spent.wait === null, spent);
      net.down.clear();
      await p.locator("#error button", { hasText: "Retry" }).click();
      const { ok, last } = await settle(async () => ({ ...(await boxes(p)), audit: await p.locator("#audit-list > li").count() }), (b) => b.audit > 0 && b.error === null && b.wait === null);
      expect("startup wait: Retry on a loaded page refreshes it and clears the message", ok, last);
    } finally {
      await clearAllTargetRoutes(p);
      await p.close();
    }
  }

  // An unrelated error during the wait: the retries neither join nor replace it, through the last one.
  {
    const { p, net } = await startupPage(["/v1/credentials"], {
      clock: true,
      dismiss: { status: 409, contentType: "application/json", body: JSON.stringify({ error: "offer_gone", message: "this offer was already answered" }) },
    });
    try {
      await p.waitForSelector("#startup-wait:not([hidden])");
      await p.waitForSelector("#machine-offer-list button");
      const refused = reread(p, net, "/v1/credentials");
      await dismissMachine(p);
      await p.waitForSelector("#error:not([hidden])");
      await refused;
      await p.clock.runFor(2100);
      await p.waitForTimeout(300);
      const during = await boxes(p);
      expect("startup wait: an unrelated error stays the only box", /already answered/.test(during.error || "") && during.wait === null, during);
      // The first read, the action's refresh, the retries, and the poll after the last one.
      const past = await retries(p, async () => net.hits["/v1/credentials"] > 12);
      const spent = await boxes(p);
      expect("startup wait: the last retry does not replace an unrelated error", past && /already answered/.test(spent.error || "") && spent.wait === null, { spent, reads: net.hits["/v1/credentials"] });
      net.down.clear();
      await p.clock.runFor(16000);
      const { ok, last } = await settle(() => boxes(p), (b) => b.machines > 0);
      expect("startup wait: the page loads and the unrelated error stays", ok && /already answered/.test(last.error || "") && last.wait === null, last);
    } finally {
      await clearAllTargetRoutes(p);
      await p.close();
    }
  }

  // A retry whose status read a newer one overtakes still ends the wait.
  {
    const { p, net } = await startupPage(["/v1/credentials"], { clock: true });
    let release = null;
    try {
      await p.waitForSelector("#startup-wait:not([hidden])");
      net.down.clear();
      await setTargetRoute(p, "**/v1/status", async (route) => {
        if (release) return route.fallback();
        await new Promise((resolve) => { release = resolve; });
        return route.fallback();
      });
      await p.clock.runFor(1100);
      const held = await settle(async () => release !== null, Boolean);
      const newer = p.waitForResponse((r) => new URL(r.url()).pathname === "/v1/status");
      await p.clock.runFor(15000);
      await newer;
      await p.waitForTimeout(300);
      release?.();
      await p.waitForTimeout(300);
      for (let i = 0; i < 10; i++) {
        await p.clock.runFor(3100);
        await p.waitForTimeout(100);
      }
      const after = await boxes(p);
      expect("startup wait: a retry overtaken by a newer status read is tried again", held.ok && after.machines > 0 && after.wait === null && after.error === null, after);
      await bothSizes(p, "startup-overtaken");
    } finally {
      release?.();
      await clearAllTargetRoutes(p);
      await p.close();
    }
  }

  // The same, for the read that the person's Retry starts.
  {
    const { p, net } = await startupPage(["/v1/audit"], { clock: true });
    let release = null;
    try {
      await p.waitForSelector("#token-list > li");
      await retries(p, async () => (await boxes(p)).error !== null);
      await setTargetRoute(p, "**/v1/status", async (route) => {
        if (release) return route.fallback();
        await new Promise((resolve) => { release = resolve; });
        return route.fallback();
      });
      net.down.clear();
      await p.locator("#error button", { hasText: "Retry" }).click();
      const held = await settle(async () => release !== null, Boolean);
      const newer = p.waitForResponse((r) => new URL(r.url()).pathname === "/v1/status");
      await p.clock.runFor(15000);
      await newer;
      await p.waitForTimeout(300);
      release?.();
      await p.waitForTimeout(300);
      await p.clock.runFor(1100);
      const { ok, last } = await settle(async () => ({ ...(await boxes(p)), audit: await p.locator("#audit-list > li").count() }), (b) => b.audit > 0 && b.wait === null);
      expect("startup wait: a Retry overtaken by a newer status read is tried again", held.ok && ok, last);
    } finally {
      release?.();
      await clearAllTargetRoutes(p);
      await p.close();
    }
  }

  // A done action whose refresh is refused: the page says both, and its last Retry only refreshes.
  {
    const { p, net } = await startupPage([], { clock: true, dismiss: { status: 200, contentType: "application/json", body: "{}" } });
    try {
      await p.waitForSelector("#token-list > li");
      await p.waitForSelector("#machine-offer-list button");
      let deletes = 0;
      p.on("request", (req) => { if (req.method() === "DELETE") deletes += 1; });
      net.down.add("/v1/credentials");
      const refused = reread(p, net, "/v1/credentials");
      await dismissMachine(p);
      await refused;
      const during = { ...(await boxes(p)), notice: await p.evaluate(() => (document.getElementById("notice").hidden ? null : document.getElementById("notice").textContent)) };
      await bothSizes(p, "startup-action-done");
      expect("startup wait: a done action whose refresh is refused reads as done, on a page not up to date yet",
        /dismissed/.test(during.notice || "") && during.error === null && /not up to date yet/.test(during.wait || ""), during);
      await retries(p, async () => (await boxes(p)).error !== null);
      const spent = await boxes(p);
      net.down.clear();
      await p.locator("#error button", { hasText: "Retry" }).click();
      const { ok, last } = await settle(() => boxes(p), (b) => b.error === null && b.wait === null);
      expect("startup wait: after the last retry its Retry refreshes and never repeats the action", /^Not up to date: /.test(spent.error || "") && ok && deletes === 1, { spent, last, deletes });
    } finally {
      await clearAllTargetRoutes(p);
      await p.close();
    }
  }

  // An action that was done, whose own refresh is refused, never reads as not done.
  {
    await context.clearCookies({ name: "__Host-scro-read" });
    await page.goto("about:blank");
    await page.goto("https://broker.test/#credentials");
    await page.waitForSelector("#read-needed:not([hidden])");
    let refusing = true;
    let refusals = 0;
    await setRoute("**/v1/credentials", (route) => {
      if (!refusing) return route.fallback();
      refusals += 1;
      return route.fulfill(blocked);
    });
    await page.click("#read-button");
    await page.waitForSelector("#tap[open]");
    await page.click("#tap-approve");
    await settle(async () => refusals, (n) => n > 0);
    await page.waitForTimeout(300);
    const during = await page.evaluate(() => ({ error: document.getElementById("error").hidden ? null : document.getElementById("error").textContent, wait: !document.getElementById("startup-wait").hidden }));
    expect("startup wait: a signed action whose refresh is refused is not called not done", refusals > 0 && during.error === null, during);
    refusing = false;
    const { ok, last } = await settle(() => page.evaluate(() => ({ rows: document.querySelectorAll("#credential-list > li").length, view: document.getElementById("credentials").checkVisibility(), hash: location.hash, unread: document.body.classList.contains("unread"), wait: !document.getElementById("startup-wait").hidden })), (v) => v.rows > 0 && !v.wait, 15000);
    expect("startup wait: the lists load once the signed action's refresh works", ok, last);
    await clearRoute("**/v1/credentials");
  }
}

// ---- breach detection: a done action reads as done ----
{
  const reply = (body) => ({ status: 200, contentType: "application/json", body: JSON.stringify(body) });
  const status = await vaultRead("/v1/status");
  const at = new Date().toISOString();
  const incident = { incident_id: "inc-1", kind: "placeholder", surface: "request", agent_id: "laptop-claude", hit_count: 1, first_occurred_at: at, last_occurred_at: at, disposition: "alerted" };
  const intercept = async (route) => {
    const req = route.request();
    const path = new URL(req.url()).pathname;
    if (req.method() === "POST" && (path === "/v1/actions" || path === "/v1/blocks")) return route.fulfill(reply({}));
    if (path === "/v1/canaries") return route.fulfill(reply({ incidents: [incident], policies: [], decoys: [], diagnostics: {} }));
    if (path === "/v1/status") return route.fulfill(reply({ ...status, breach_canaries_enabled: true }));
    return route.continue();
  };
  const outcome = async () => {
    await settle(() => page.evaluate(() => !document.getElementById("notice").hidden || !document.getElementById("error").hidden), Boolean);
    await settle(() => page.evaluate(() => document.body.classList.contains("busy")), (b) => !b);
    return page.evaluate(() => ({ notice: document.getElementById("notice").textContent, error: document.getElementById("error").hidden ? null : document.getElementById("error").textContent }));
  };
  await setRoute("**/v1/**", intercept);
  try {
    await page.goto("about:blank");
    await page.goto("https://broker.test/#tokens");
    await page.waitForSelector("#security-incident-list button");
    await page.locator("#security-incident-list button", { hasText: "Block machine" }).click();
    const blockedOne = await outcome();
    expect("breach detection: Block machine on an incident reads as done", blockedOne.error === null && /^Blocked laptop-claude/.test(blockedOne.notice), blockedOne);
    await page.waitForLoadState("networkidle");
    const row = page.locator("#token-list > li").first();
    await row.locator(".row-menu > summary").click();
    await row.locator("button", { hasText: "Breach detection" }).click();
    await page.locator("#canary-policy-form input[name=canary_policy]:not(:checked)").first().check({ force: true });
    await page.locator("#canary-policy-form button[type=submit]").click();
    await page.waitForSelector("#tap[open]");
    await page.click("#tap-approve");
    await page.waitForSelector("#canary-policy-dialog:not([open])", { state: "attached" });
    const saved = await outcome();
    expect("breach detection: a saved policy reads as done", saved.error === null && /breach detection set to/.test(saved.notice), saved);
    await page.waitForLoadState("networkidle");
  } finally {
    await clearRoute("**/v1/**");
  }
}

// ---- a removed row leaves at once ----
{
  const json = (body, status = 200) => ({ status, contentType: "application/json", body: JSON.stringify(body) });
  const names = ["zz-spare-a", "zz-spare-b"];
  const kinds = [
    { what: "machine", hash: "#tokens", path: "/v1/tokens", lastRead: "/v1/tokens", list: "tokens", rows: "#token-list", count: "#token-count", like: (real, name) => ({ ...real, id: `${real.id.slice(0, -1)}${name.at(-1)}`, agent_id: name }),
      remove: () => page.click(`#token-list button[aria-label="Revoke ${names[0]}"]`) },
    { what: "cloud job", hash: "#cloud-jobs", path: "/v1/jwt-trusts", lastRead: "/v1/machine-offers", list: "jwt_trusts", rows: "#jwt-trust-list", count: "#jwt-trust-count",
      like: (_, id) => ({ id, agent_id: id, credentials: [], issuer: "https://token.actions.githubusercontent.com", claims: {}, sub_prefix: "", ttl_s: 900, profile: "", runs: [] }),
      remove: () => page.click(`#jwt-trust-list button[aria-label="Remove ${names[0]}"]`) },
    { what: "credential", hash: "#credentials", path: "/v1/credentials", lastRead: "/v1/credentials", list: "credentials", rows: "#credential-list", count: null, like: ({ folder, ...real }, id) => ({ ...real, id }),
      remove: async () => {
        const row = page.locator("#credential-list > li").filter({ has: page.getByText(names[0], { exact: true }) });
        await row.locator(".row-menu > summary").click();
        await row.locator("button", { hasText: "Delete" }).click();
      } },
  ];
  for (const k of kinds) {
    const real = await vaultRead(k.path);
    let removed = false;
    let answer = json({});
    let sent = 0;
    let holding = false;
    let held = [];
    const release = () => {
      holding = false;
      for (const { go } of held.splice(0)) go();
    };
    // A held read answers what the server held when the read began.
    const intercept = async (route) => {
      const req = route.request();
      const path = new URL(req.url()).pathname;
      if (req.method() === "POST" && path === "/v1/actions") {
        sent += 1;
        if (answer === null) return route.abort();
        if (answer.status === 200) removed = true;
        return route.fulfill(answer);
      }
      if (req.method() !== "GET") return route.continue();
      let reply = null;
      if (path === k.path) {
        const items = real[k.list] || [];
        reply = json({ ...real, [k.list]: [...items, ...names.slice(removed ? 1 : 0).map((n) => k.like(items[0] || {}, n))] });
      }
      if (holding) await new Promise((go) => held.push({ path, go }));
      return reply ? route.fulfill(reply) : route.fallback();
    };
    const state = () => page.evaluate(({ rows, count, gone }) => {
      const list = document.querySelector(rows);
      const active = document.activeElement;
      const shown = (id) => (document.getElementById(id).hidden ? null : document.getElementById(id).textContent);
      return {
        listed: list.textContent.includes(gone),
        rows: list.querySelectorAll("li:not(.folder-row)").length,
        count: count ? document.querySelector(count).textContent : null,
        notice: shown("notice"),
        error: shown("error"),
        focus: (active.closest("li")?.textContent || active.id || active.tagName).slice(0, 80),
      };
    }, { rows: k.rows, count: k.count, gone: names[0] });
    const tapped = async (approve = true) => {
      await k.remove();
      await page.waitForSelector("#tap[open]");
      if (approve) await page.click("#tap-approve");
      else await page.keyboard.press("Escape");
      await page.waitForSelector("#tap:not([open])", { state: "attached" });
    };
    const idle = () => settle(() => page.evaluate(() => document.body.classList.contains("busy")), (b) => !b);
    await setRoute("**/v1/**", intercept);
    try {
      await page.goto("about:blank");
      await page.goto(`https://broker.test/${k.hash}`);
      await page.waitForFunction(({ rows, name }) => document.querySelector(rows).textContent.includes(name), { rows: k.rows, name: names[0] });
      await page.waitForLoadState("networkidle");
      const before = await state();
      for (const [how, reply] of [["refused", json({ error: "conflict", message: "the change was refused" }, 409)], ["unanswered", null]]) {
        answer = reply;
        await tapped();
        await settle(async () => (await state()).error, Boolean);
        const kept = await state();
        expect(`remove: a ${how} removal leaves the ${k.what} listed`, kept.listed && kept.rows === before.rows && kept.notice === null, kept);
        await idle();
        await page.waitForLoadState("networkidle");
      }
      answer = json({});
      const already = sent;
      holding = true;
      await tapped(false);
      await idle();
      const cancelled = await state();
      expect(`remove: a cancelled removal sends nothing and leaves the ${k.what} listed`, cancelled.listed && sent === already, cancelled);
      // The refresh after the cancel reads its lists before the removal; its last read answers after it.
      const answered = new Set();
      const older = await settle(async () => {
        const at = held.findIndex((r) => r.path !== k.lastRead);
        if (at >= 0) {
          const [read] = held.splice(at, 1);
          answered.add(read.path);
          read.go();
        }
        return held.some((r) => r.path === k.lastRead) && (k.lastRead === k.path || answered.has(k.path));
      }, Boolean);
      await page.waitForTimeout(200);
      await tapped();
      await settle(async () => (await state()).notice, Boolean);
      const gone = await state();
      expect(`remove: the ${k.what} leaves the list and its count with the answer, before any read`,
        !gone.listed && gone.rows === before.rows - 1 && (!k.count || Number(gone.count) === Number(before.count) - 1) && /revoked|Removed|deleted/.test(gone.notice || ""), { before, gone });
      expect(`remove: the focus moves to the row after the ${k.what}`, gone.focus.includes(names[1]), gone);
      await page.evaluate(({ rows, name }) => {
        window.cameBack = false;
        new MutationObserver(() => { window.cameBack ||= document.querySelector(rows).textContent.includes(name); }).observe(document.querySelector(rows), { childList: true, subtree: true });
      }, { rows: k.rows, name: names[0] });
      release();
      await page.waitForTimeout(300);
      await page.waitForLoadState("networkidle");
      const later = { ...(await state()), cameBack: await page.evaluate(() => window.cameBack) };
      expect(`remove: an older read never brings the ${k.what} back, and the focus stays`, older.ok && !later.listed && !later.cameBack && later.focus.includes(names[1]), later);
    } finally {
      release();
      await clearRoute("**/v1/**");
    }
  }
}

// ---- the relay drops the gate's headers ----
const cookies = await context.cookies();
expect("no gate cookie reached the browser, only the vault's read cookie", cookies.every((c) => c.name === "__Host-scro-read"), cookies);
const relayEvents = fakeLog().filter((e) => e.event === "relay");
checks.relayHeaders = [...new Set(relayEvents.map((e) => e.headers.join(",")))];
const badRelayEvents = relayEvents.filter((e) => {
  const allowed = new Set(["accept-encoding", "authorization", "content-length", "content-type", "host", "user-agent", "x-scro-vault-origin"]);
  if (e.name === "settings.skip_approval_done") allowed.add("x-scro-vault-principal");
  return e.headers.some((name) => !allowed.has(name));
});
expect("the gate saw only the relay's headers", badRelayEvents.length === 0, badRelayEvents);

// The moves of each UI flow's table that no check drove, each with the
// shortest event path to it: the test to write. Report only, for the first
// release; a move no table holds fails as a page error already.
checks.flowCoverage = [handoffFlow, addKeyFlow, changeCredentialsFlow].map((flow) => {
  const driven = new Set(flowLog.filter((m) => m.flow === flow.name).map((m) => `${m.from} ${m.event} ${m.to}`));
  const all = flowMoves(flow);
  return { flow: flow.name, driven: all.length - all.filter((m) => !driven.has(m.join(" "))).length, of: all.length,
    missing: all.filter((m) => !driven.has(m.join(" "))).map(([from, event, to]) => `${from} --${event}--> ${to}; from ${flow.initial}: ${[...pathTo(flow, from), event].join(", ")}`) };
});
const staleWaivers = PHONE_TOUCH_WAIVERS.filter((w) => !usedPhoneWaivers.has(w.selector));
expect("no stale touch-target waivers", staleWaivers.length === 0, staleWaivers);
expect("no CSP, Trusted Types or page errors", problems.length === 0, problems);
expect("no axe violations", Object.keys(axeFindings).length === 0, axeFindings);
await browser.close();
console.log(JSON.stringify({ fail, checks, axe: axeFindings, shots }, null, 2));
process.exit(fail.length ? 1 : 0);
