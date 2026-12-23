// Focused unit tests for the vault page's Known devices and pending sign-in
// attempt rendering (proxy/internal/admin/assets/app.js). Zero external deps;
// runs under `make test-js`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const appSrc = readFileSync(new URL("./assets/app.js", import.meta.url), "utf8");
const indexHtml = readFileSync(new URL("./assets/index.html", import.meta.url), "utf8");

function extractFn(name, asyncFn = false) {
  const prefix = asyncFn ? `async function ${name}(` : `function ${name}(`;
  const start = appSrc.indexOf(prefix);
  assert.notEqual(start, -1, `missing ${prefix} in app.js`);
  const bodyStart = appSrc.indexOf("{", start);
  let depth = 0;
  for (let i = bodyStart; i < appSrc.length; i++) {
    if (appSrc[i] === "{") depth++;
    else if (appSrc[i] === "}") {
      depth--;
      if (depth === 0) return appSrc.slice(start, i + 1);
    }
  }
  throw new Error(`unterminated function ${name}`);
}

class FakeEl {
  constructor(tag, attrs = null, children = []) {
    this.tag = tag;
    this.attrs = {};
    this.children = [];
    this.hidden = false;
    this.className = "";
    this.dataset = {};
    for (const [k, val] of Object.entries(attrs || {})) {
      if (val === false || val === null || val === undefined) continue;
      if (k === "class") this.className = String(val);
      else if (k.startsWith("data-")) this.dataset[k.slice(5)] = String(val);
      else if (k.startsWith("on")) continue;
      else this.attrs[k] = val === true ? "" : String(val);
    }
    this.append(...children);
  }
  append(...items) {
    for (const item of items.flat(Infinity)) {
      if (item !== null && item !== undefined && item !== false) this.children.push(item);
    }
  }
  replaceChildren(...items) {
    this.children = items.flat(Infinity).filter((x) => x !== null && x !== undefined && x !== false);
  }
  text() {
    return this.children.map((c) => (typeof c === "string" ? c : c.text())).join("");
  }
  findAll(pred, out = []) {
    if (pred(this)) out.push(this);
    for (const c of this.children) {
      if (c && typeof c === "object" && typeof c.findAll === "function") c.findAll(pred, out);
    }
    return out;
  }
}

function makeHarness({ response, mode = "enforced", vaultBindingId = "bind-1", readReady = true, dedicated = false }) {
  const els = new Map([
    ["devices-section", new FakeEl("section")],
    ["device-list", new FakeEl("ul")],
    ["device-rebind-ui", new FakeEl("button")],
    ["pending-devices", new FakeEl("div")],
  ]);
  els.get("devices-section").hidden = true;
  els.get("device-rebind-ui").hidden = true;
  els.get("pending-devices").hidden = true;

  const h = (tag, attrs, ...children) => new FakeEl(tag, attrs, children);
  const fill = (el, ...nodes) => {
    el.replaceChildren(...nodes.flat(Infinity).filter((n) => n !== null && n !== undefined && n !== false));
    return el;
  };
  const ctx = {
    pendingDevicesList: [],
    knownDevicesReqSeq: 0,
    status: readReady ? { setup_needed: false, vault: "locked" } : null,
    $: (id) => els.get(id) || null,
    h,
    fill,
    fmtTime: (iso) => `T(${iso})`,
    hasReadStatus: (s) => Boolean(s),
    isDedicatedR21OrCeremonyView: () => dedicated,
    r21Ctx: () => (mode ? { mode, enforced: mode === "enforced", vaultBindingId } : null),
    vaultDeviceFetch: async (method, path) => {
      assert.equal(method, "GET");
      assert.equal(path, "/v1/devices");
      return response;
    },
    run: (fn) => fn,
    forgetKnownDevice: async () => undefined,
    startStagedInitialEnroll: async () => undefined,
  };
  vm.createContext(ctx);
  vm.runInContext(
    [
      extractFn("deviceKindLabel"),
      extractFn("pendingDeviceHeading"),
      extractFn("renderPendingDevices"),
      extractFn("loadKnownDevices", true),
    ].join("\n"),
    ctx,
  );
  return { ctx, els };
}

const VALID_ATTEMPT_WAIT = "YXR0ZW1wdC1icm93c2VyMQ";
const VALID_ATTEMPT_CONF = "YXR0ZW1wdC1icm93c2VyMg";
const VALID_ATTEMPT_DONE = "YXR0ZW1wdC1icm93c2VyMw";

test("index.html mounts #pending-devices banner above tabs and #devices-section under passkeys", () => {
  assert.match(indexHtml, /<div id="pending-devices" class="banner warn" role="status" hidden><\/div>/);
  assert.match(indexHtml, /<section id="devices-section" class="offers" aria-labelledby="devices-title" hidden>/);
  assert.match(indexHtml, /<button type="button" id="device-rebind-ui"/);
  assert.match(indexHtml, /<button type="button" id="device-signout-all"/);
});

test("loadKnownDevices renders known_devices, blocked_devices, and actionable pending attempts with Review links", async () => {
  const { ctx, els } = makeHarness({
    response: {
      ok: true,
      status: 200,
      data: {
        known_devices: [
          {
            device_id: "known-device-id-0123456789abcdef",
            device_kind: "browser",
            label: "Primary Laptop",
            status: "known",
            enrolled_at: "2026-12-20T10:00:00Z",
          },
        ],
        blocked_devices: [
          {
            device_id: "blocked-device-id-9876543210fedcba",
            blocked_at: "2026-12-21T12:00:00Z",
            reason: "stopped",
          },
        ],
        pending_attempts: [
          {
            attempt_id: VALID_ATTEMPT_WAIT,
            status: "waiting",
            device_kind: "ios",
            label: "Owner iPhone",
            started_at: "2026-12-22T15:00:00Z",
            match_closed: false,
          },
          {
            attempt_id: VALID_ATTEMPT_CONF,
            status: "confirmed",
            device_kind: "browser",
            label: "Office Browser",
            started_at: "2026-12-22T15:05:00Z",
            match_closed: false,
          },
          {
            attempt_id: VALID_ATTEMPT_DONE,
            status: "enrolled",
            device_kind: "browser",
            label: "Already Enrolled",
            started_at: "2026-12-22T14:00:00Z",
          },
          {
            attempt_id: "not-a-valid-b16",
            status: "waiting",
            device_kind: "browser",
            label: "Bad ID",
          },
        ],
      },
    },
  });

  await ctx.loadKnownDevices();

  assert.equal(els.get("devices-section").hidden, false);
  assert.equal(els.get("device-rebind-ui").hidden, false);

  const deviceItems = els.get("device-list").children;
  assert.equal(deviceItems.length, 2);
  assert.match(deviceItems[0].text(), /Primary Laptop/);
  assert.match(deviceItems[0].text(), /Can sign in/);
  assert.match(deviceItems[0].text(), /Forget device/);
  assert.match(deviceItems[1].text(), /Blocked device/);
  assert.match(deviceItems[1].text(), /Stopped from another device/);
  assert.doesNotMatch(deviceItems[1].text(), /Forget device/);

  const banner = els.get("pending-devices");
  assert.equal(banner.hidden, false);
  const links = banner.findAll((el) => el.tag === "a");
  assert.deepEqual(
    links.map((a) => ({ text: a.text(), href: a.attrs.href })),
    [
      { text: "Review", href: `#device-review=${VALID_ATTEMPT_WAIT}` },
      { text: "Review", href: `#device-review=${VALID_ATTEMPT_CONF}` },
    ],
  );
  assert.match(banner.text(), /New device sign-in waiting/);
  assert.match(banner.text(), /Owner iPhone/);
  assert.match(banner.text(), /New device confirmed \(not yet claimed\)/);
  assert.doesNotMatch(banner.text(), /Already Enrolled/);
  assert.doesNotMatch(banner.text(), /Bad ID/);
});

test("loadKnownDevices hides section and banner on legacy devices-only payload or failed response", async () => {
  const legacy = makeHarness({
    response: { ok: true, status: 200, data: { devices: [{ label: "Old shape", status: "known" }] } },
  });
  await legacy.ctx.loadKnownDevices();
  assert.equal(legacy.els.get("devices-section").hidden, true);
  assert.equal(legacy.els.get("pending-devices").hidden, true);

  const failed = makeHarness({
    response: { ok: false, status: 401, data: { error: "device_proof_required" } },
  });
  await failed.ctx.loadKnownDevices();
  assert.equal(failed.els.get("devices-section").hidden, true);
  assert.equal(failed.els.get("pending-devices").hidden, true);
});

test("renderPendingDevices hides banner on dedicated review/ceremony views", async () => {
  const { ctx, els } = makeHarness({
    dedicated: true,
    response: {
      ok: true,
      status: 200,
      data: {
        known_devices: [],
        blocked_devices: [],
        pending_attempts: [
          { attempt_id: VALID_ATTEMPT_WAIT, status: "waiting", device_kind: "ios", label: "iPhone" },
        ],
      },
    },
  });
  await ctx.loadKnownDevices();
  assert.equal(els.get("pending-devices").hidden, true);
});
