// The demo's shim for the vault page (proxy/internal/admin/assets), loaded
// before app.js by the demo's copy of its index.html (scripts/build-demo.ts).
// The page runs in an iframe of the demo page, the host. The shim sends the
// page's /v1/ requests to the host's fake backend, its passkey prompts to the
// host's simulated Touch ID or Face ID, and its way back to scro to the host.
// Its localStorage lives in the host, so a reload of the demo starts over.
// No real WebAuthn runs: the host's backend checks no assertion. It types the
// store-a-key screen's label and key in by itself, so the viewer only clicks.

const host = window.parent !== window ? window.parent.scroDemo : undefined;
if (!host) throw new Error("the demo's vault page runs only in the demo page");

Object.defineProperty(window, "localStorage", { configurable: true, value: host.vaultStorage });

const pageFetch = window.fetch.bind(window);
window.fetch = async (input, init) => {
  const request = new Request(input, init);
  const url = new URL(request.url);
  if (url.origin !== location.origin || !url.pathname.startsWith("/v1/")) return pageFetch(input, init);
  const body = request.method === "GET" ? null : await request.text();
  const answer = await host.vaultFetch(request.method, `${url.pathname}${url.search}`, body);
  return new Response(answer.body, { status: answer.status, headers: { "content-type": "application/json" } });
};

const bytes = (b) => (b instanceof ArrayBuffer ? new Uint8Array(b) : new Uint8Array(b.buffer, b.byteOffset, b.byteLength));
const b64u = (b) => btoa(String.fromCharCode(...bytes(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const utf8 = new TextEncoder();

// get answers the page's assertion request once the person "taps" on the
// host: an assertion of the first allowed passkey, unsigned.
async function get({ publicKey }) {
  await host.passkey(window, { rpId: publicKey.rpId });
  const id = publicKey.allowCredentials && publicKey.allowCredentials.length ? bytes(publicKey.allowCredentials[0].id) : crypto.getRandomValues(new Uint8Array(16));
  const clientData = utf8.encode(JSON.stringify({ type: "webauthn.get", challenge: b64u(publicKey.challenge), origin: location.origin, crossOrigin: false }));
  const authData = new Uint8Array(37);
  authData[32] = 0x05;
  return {
    id: b64u(id),
    rawId: id.buffer.slice(0),
    type: "public-key",
    authenticatorAttachment: "platform",
    response: { clientDataJSON: clientData.buffer, authenticatorData: authData.buffer, signature: crypto.getRandomValues(new Uint8Array(70)).buffer, userHandle: null },
    getClientExtensionResults: () => ({}),
  };
}

Object.defineProperty(navigator, "credentials", {
  configurable: true,
  value: {
    get,
    create: () => Promise.reject(new DOMException("The demo registers no passkey.", "NotAllowedError")),
  },
});

// A navigation away from the vault page, such as its way back to scro after a
// tap, goes to the host; without the Navigation API the host sees the frame load.
const vaultPath = new URL(".", import.meta.url).pathname;
if (window.navigation) {
  window.navigation.addEventListener("navigate", (event) => {
    const to = new URL(event.destination.url);
    if (to.origin === location.origin && to.pathname === vaultPath) return;
    if (!event.cancelable) return;
    event.preventDefault();
    host.leave(window, to.href);
  });
}

// The store-a-key screen fills itself in, as if the person typed: the label
// and the key the host offered. Typing is fast, and a press anywhere on the
// page finishes it at once, so a press on Use this key uses the whole key.
// The fields never take focus, so a phone's keyboard stays down.
const typed = new WeakSet();
let finish = null;

function typeInto(fields) {
  const steps = fields.map(([el, text]) => ({ el, text, at: 0 }));
  let timer = 0;
  const put = (step, n) => {
    step.at = n;
    step.el.value = step.text.slice(0, n);
    step.el.dispatchEvent(new Event("input", { bubbles: true }));
  };
  finish = () => {
    clearTimeout(timer);
    for (const step of steps) if (step.at < step.text.length && step.el.isConnected) put(step, step.text.length);
    finish = null;
  };
  const tick = () => {
    const step = steps.find((s) => s.at < s.text.length && s.el.isConnected);
    if (!step) return finish && finish();
    put(step, step.at + 1);
    timer = setTimeout(tick, step.el.type === "password" ? 12 : 28);
  };
  timer = setTimeout(tick, 450);
}

document.addEventListener("pointerdown", () => finish && finish(), true);

new MutationObserver(() => {
  const fill = host.typing;
  if (!fill) return;
  const want = [
    [document.getElementById("key-request-label"), fill.label],
    [document.getElementById("key-paste"), fill.key],
    [document.getElementById("key-label"), fill.label],
  ].filter(([el]) => el && !typed.has(el) && el.value === "");
  if (!want.length) return;
  for (const [el] of want) typed.add(el);
  if (finish) finish();
  typeInto(want);
}).observe(document.documentElement, { childList: true, subtree: true });
