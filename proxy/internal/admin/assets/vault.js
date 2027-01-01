// Vault crypto, canonical actions and challenges (docs/formats.md). Shared by
// the vault page and internal/admin/vault.test.mjs, so it uses only Web Crypto
// and no DOM.

const subtle = globalThis.crypto.subtle;
const utf8 = new TextEncoder();

// The egress-broker/v1/ strings are signed domain labels kept across the scro rename.
const KEK_INFO = "egress-broker/v1/kek";
const VAULT_KEY_AAD = "egress-broker/v1/vault-key";
const CHECK = "egress-broker/v1/check";
const CREDENTIAL_AAD = "egress-broker/v1/credential:";
const CHALLENGE_DOMAIN = "egress-broker/v1/challenge";
const RECORD_MAC_INFO = "egress-broker/v1/record-mac";
const PASSKEY_MAC_DOMAIN = "egress-broker/v1/passkey";
const NONCE_SIZE = 12;
const TAG_SIZE = 16;
const MAX_DEPTH = 32;

export const VAULT_KEY_SIZE = 32;
export const PRF_SALT_SIZE = 32;

function bytes(b) {
  return b instanceof Uint8Array ? b : new Uint8Array(b);
}

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

// b64u encodes bytes as base64url without padding.
export function b64u(b) {
  let s = "";
  for (const c of bytes(b)) s += String.fromCharCode(c);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// fromB64u decodes base64url without padding.
export function fromB64u(s) {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) {
    throw new TypeError("not base64url without padding");
  }
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

export function hex(b) {
  return Array.from(bytes(b), (c) => c.toString(16).padStart(2, "0")).join("");
}

export function randomBytes(n) {
  return globalThis.crypto.getRandomValues(new Uint8Array(n));
}

export async function sha256(b) {
  return new Uint8Array(await subtle.digest("SHA-256", bytes(b)));
}

export async function sha256Hex(b) {
  return hex(await sha256(b));
}

// hkdf is HKDF-SHA256 with an empty salt and 32 bytes of output.
async function hkdf(ikm, info) {
  const key = await subtle.importKey("raw", bytes(ikm), "HKDF", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: utf8.encode(info) },
    key,
    256,
  );
  return new Uint8Array(bits);
}

// deriveKEK turns a passkey's PRF output into its KEK.
export function deriveKEK(prfOutput) {
  return hkdf(prfOutput, KEK_INFO);
}

// b64std encodes bytes as standard base64 with padding, the state.json encoding.
function b64std(b) {
  let s = "";
  for (const c of bytes(b)) s += String.fromCharCode(c);
  return btoa(s);
}

// passkeyMACMessage is what a passkey's record MAC covers: the domain, 0x00 and
// the canonical record in its state.json encoding (docs/formats.md, "Record MAC").
// backup_eligible, the BE flag, is part of it only when given.
export function passkeyMACMessage(p) {
  const record = {
    alg: p.alg,
    credential_id: b64std(p.credential_id),
    name: p.name,
    prf_salt: b64std(p.prf_salt),
    public_key: b64std(p.public_key),
    wrapped_vault_key: b64std(p.wrapped_vault_key),
  };
  if (p.backup_eligible !== undefined) record.backup_eligible = p.backup_eligible;
  return concat(utf8.encode(PASSKEY_MAC_DOMAIN), new Uint8Array([0]), utf8.encode(canonicalize(record)));
}

// backupEligible is the BE flag of authenticator data: whether the passkey can sync.
export function backupEligible(authData) {
  return authData.length > 32 && (authData[32] & 0x08) !== 0;
}

// recordMAC is HMAC-SHA256 under the record-MAC key derived from the vault key.
export async function recordMAC(vaultKey, message) {
  const macKey = await hkdf(vaultKey, RECORD_MAC_INFO);
  try {
    const k = await subtle.importKey("raw", macKey, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return new Uint8Array(await subtle.sign("HMAC", k, bytes(message)));
  } finally {
    macKey.fill(0);
  }
}

// seal returns nonce ‖ ciphertext ‖ tag. nonce is random unless a test passes one.
async function seal(key, plaintext, aad, nonce = randomBytes(NONCE_SIZE)) {
  const k = await subtle.importKey("raw", bytes(key), "AES-GCM", false, ["encrypt"]);
  const iv = bytes(nonce);
  const ct = await subtle.encrypt({ name: "AES-GCM", iv, additionalData: utf8.encode(aad) }, k, bytes(plaintext));
  return concat(iv, new Uint8Array(ct));
}

async function open(key, blob, aad) {
  const b = bytes(blob);
  if (b.length < NONCE_SIZE + TAG_SIZE) throw new Error("ciphertext is too short");
  const k = await subtle.importKey("raw", bytes(key), "AES-GCM", false, ["decrypt"]);
  const pt = await subtle.decrypt(
    { name: "AES-GCM", iv: b.subarray(0, NONCE_SIZE), additionalData: utf8.encode(aad) },
    k,
    b.subarray(NONCE_SIZE),
  );
  return new Uint8Array(pt);
}

export function wrapVaultKey(kek, vaultKey, nonce) {
  return seal(kek, vaultKey, VAULT_KEY_AAD, nonce);
}

export async function unwrapVaultKey(kek, wrapped) {
  const key = await open(kek, wrapped, VAULT_KEY_AAD);
  if (key.length !== VAULT_KEY_SIZE) throw new Error("wrapped vault key holds the wrong length");
  return key;
}

export function sealVaultCheck(vaultKey, nonce) {
  return seal(vaultKey, utf8.encode(CHECK), CHECK, nonce);
}

// vaultCheckOpens reports whether vaultKey opens the vault check.
export async function vaultCheckOpens(vaultKey, check) {
  try {
    const pt = await open(vaultKey, check, CHECK);
    return new TextDecoder().decode(pt) === CHECK;
  } catch {
    return false;
  }
}

// sealCredential seals secret, a string or the bytes of one (a Uint8Array the
// caller can zero afterwards), for credentialId.
export function sealCredential(vaultKey, credentialId, secret, nonce) {
  const plaintext = typeof secret === "string" ? utf8.encode(secret) : bytes(secret);
  return seal(vaultKey, plaintext, CREDENTIAL_AAD + credentialId, nonce);
}

export const PUT_MANY_MAX = 32;

export const ENV_MAX = 8;
// ENV_NAME is the D150 name rule.
export const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
// REFUSED_ENV_NAMES and REFUSED_ENV_PREFIXES are the names no placeholder may
// take (C204, docs/testdata/refused_env_names.json): with any value a
// placeholder can hold, each turns a TLS check off or points trust at a file,
// or makes a shell, git, the dynamic loader or an interpreter run a file or a
// command. intake.go holds the same lists.
export const REFUSED_ENV_NAMES = new Set([
  "BASH_ENV", "CURL_CA_BUNDLE", "CURL_HOME", "EDITOR", "ENV", "FPATH", "GCONV_PATH",
  "GH_CONFIG_DIR", "GIT_ASKPASS", "GIT_COMMON_DIR", "GIT_DIR", "GIT_EDITOR", "GIT_EXEC_PATH",
  "GIT_EXTERNAL_DIFF", "GIT_PAGER", "GIT_PROXY_COMMAND", "GIT_SEQUENCE_EDITOR", "GIT_SSH",
  "GIT_SSH_COMMAND", "GIT_SSL_CAPATH", "GIT_SSL_NO_VERIFY", "GIT_TEMPLATE_DIR", "HOME", "LD_AUDIT",
  "LD_LIBRARY_PATH", "LD_PRELOAD", "NODE_OPTIONS", "NODE_REPL_EXTERNAL_MODULE",
  "NODE_TLS_REJECT_UNAUTHORIZED", "NPM_CONFIG_CAFILE", "NPM_CONFIG_STRICT_SSL",
  "NPM_CONFIG_USERCONFIG", "PAGER", "PATH", "PERL5LIB", "PERL5OPT", "PERLLIB", "PIP_CERT",
  "PIP_CONFIG_FILE", "PIP_TRUSTED_HOST", "PROMPT_COMMAND", "PYTHONHOME", "PYTHONHTTPSVERIFY",
  "PYTHONPATH", "PYTHONSTARTUP", "PYTHONUSERBASE", "RUBYLIB", "RUBYOPT", "SHELL", "SSH_ASKPASS",
  "UV_INSECURE_HOST", "VISUAL", "WGETRC", "XDG_CONFIG_HOME", "ZDOTDIR",
]);
export const REFUSED_ENV_PREFIXES = ["DYLD_", "GIT_CONFIG"];
// refusedEnvName reports whether no placeholder may take name, in any case:
// zsh ties path to PATH.
export function refusedEnvName(name) {
  const upper = String(name).toUpperCase();
  return REFUSED_ENV_NAMES.has(upper) || REFUSED_ENV_PREFIXES.some((p) => upper.startsWith(p));
}
// GATE_PATTERN is the gate id rule (internal/store ValidateGate).
export const GATE_PATTERN = /^[a-z][a-z0-9]{0,31}$/;
// AGENT_ID is the agent id rule (internal/admin agentIDPattern).
export const AGENT_ID = /^[a-z0-9][a-z0-9._-]{0,63}$/;
// TOKEN_ID is a capability token's id (internal/admin tokenIDPattern).
export const TOKEN_ID = /^[A-Za-z0-9_-]{11}$/;

// CREDENTIAL_ID is the credential id rule (internal/admin credentialIDPattern).
export const CREDENTIAL_ID = /^[a-z0-9][a-z0-9._-]{0,63}$/;
// A vault-assigned credential id's suffix (C149): 8 of 32 lower-case letters
// and digits, without 0, 1, l and o, which read alike: 40 random bits, so two
// ids of one vault collide with negligible chance, and a collision with a
// stored or retired id is drawn again.
export const ID_SUFFIX_ALPHABET = "abcdefghijkmnpqrstuvwxyz23456789";
export const ID_SUFFIX_LENGTH = 8;
const ID_DRAWS = 16;

// withArticle is word after its indefinite article: "an OpenAI", "an AWS",
// "an xAI", "a GitHub". A word that starts with a vowel letter takes "an",
// and so does one that starts with x, read as "ex"; every preset's title
// follows the rule. The gate's withArticle (gate/packages/core) is the same.
export const withArticle = (word) => `${/^[aeioux]/i.test(String(word)) ? "an" : "a"} ${word}`;

// assignCredentialId returns `{prefix}-{suffix}` with a random suffix that
// taken(id) does not refuse. prefix is a preset's name, or "custom" for a
// credential from no preset; it keeps at most 55 characters, so the id fits
// the 64 of the rule. random(n) returns n random bytes; 256 is a multiple of
// 32, so each character is uniform.
export function assignCredentialId(prefix, taken, random = randomBytes) {
  const head = String(prefix).toLowerCase().replace(/[^a-z0-9._-]+/g, "-").replace(/^[^a-z0-9]+/, "").slice(0, 64 - ID_SUFFIX_LENGTH - 1) || "custom";
  for (let i = 0; i < ID_DRAWS; i++) {
    const suffix = [...random(ID_SUFFIX_LENGTH)].map((b) => ID_SUFFIX_ALPHABET[b & 31]).join("");
    const id = `${head}-${suffix}`;
    if (CREDENTIAL_ID.test(id) && !taken(id)) return id;
  }
  throw new Error(`no free credential id for ${head} after ${ID_DRAWS} draws`);
}

// suggestAgentId turns text into a lowercase agent id, "" when nothing is left:
// each run of characters outside a-z0-9._- becomes -, leading characters that
// are not a lowercase letter or digit are dropped, and the rest is cut to 64.
export const suggestAgentId = (text) => text.toLowerCase().replace(/[^a-z0-9._-]+/g, "-").replace(/^[^a-z0-9]+/, "").slice(0, 64);

// placeholderValid reports whether p is a credential's placeholder by the
// proxy process's rule (internal/store ValidatePlaceholder): 1 to 128 of
// A-Z, a-z, 0-9, '_', '.' and '-', holding "scro", or "cram" for one stored
// before the scro rename.
export const placeholderValid = (p) => typeof p === "string" && /^[A-Za-z0-9_.-]{1,128}$/.test(p) && (p.includes("scro") || p.includes("cram"));

// SETUP_CODE is the setup code's form: 26 of A-Z and 2-7, unpadded base32.
export const SETUP_CODE = /^[A-Z2-7]{26}$/;
export const CLAIM_SECRET = /^[0-9A-F]{26}$/;

export function setupInput(value, hosted) {
  if (hosted) return CLAIM_SECRET.test(value) ? value : "";
  const code = value.replace(/\s+/g, "").toUpperCase();
  return SETUP_CODE.test(code) ? code : "";
}
// HOST_LABEL is one label of a host name in lower case; a host name is at
// most 253 characters of them, joined by dots, with no port.
const HOST_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
export const hostNameValid = (s) => typeof s === "string" && s.length <= 253 && s.split(".").every((l) => HOST_LABEL.test(l));
// ONE_IPV4 is one IPv4 address with /32, in its plain dotted form.
const OCTET = "(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])";
const ONE_IPV4 = new RegExp(`^${OCTET}(?:\\.${OCTET}){3}/32$`);
// A link scro prints stays far under this; the mint request's longest is
// about 360 characters.
const LINK_FRAGMENT_MAX = 512;
// KEY_ID is a credential offer's or request's id: 16 bytes, base64url.
const KEY_ID = /^[A-Za-z0-9_-]{21}[AQgw]$/;
const MINT_REQUEST_KEYS = ["mint", "cidr", "host"];
const MACHINE_LINK_KEYS = ["machine", "instance", "return"];
// JWT_INSTANCE_ID matches store.FormatInstanceID ("jwt:<trust_id>:<key>").
export const JWT_INSTANCE_ID = /^jwt:[a-z0-9][a-z0-9._-]{0,63}:(?:[A-Za-z0-9._:/@-]{1,128}|h\$[0-9a-f]{32})$/;
// FW_INSTANCE_ID matches verified forwarder session/group ids and explicit group block selectors.
export const FW_INSTANCE_ID = /^fw:[A-Za-z0-9_-]{11}:g_[A-Za-z0-9_-]{4,32}(?:\/(?:m_[A-Za-z0-9_-]{1,32}|\*))?$/;
export const isInstanceId = (s) => typeof s === "string" && (JWT_INSTANCE_ID.test(s) || FW_INSTANCE_ID.test(s));
// RETURN_PATH is a return path: the UI origin page a link goes back to, "/"
// or segments of letters, digits, "_" and "-". No dot, query, fragment, "//"
// or escape, so it can name nothing but a page on SCRO_PROXY_UI_ORIGIN.
export const RETURN_PATH = /^\/(?:[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*)?$/;

// machineOfferCode derives the 8-digit verification code ("NNNN NNNN") for a
// machine enrollment offer, matching admin.MachineOfferCode in Go.
export async function machineOfferCode(offerId, publicKey, secretSha256, replaceTokenId = "") {
  const sum = await sha256(concat(
    utf8.encode("scro/v1/machine-offer-code\0"),
    offerId,
    publicKey,
    secretSha256,
    new Uint8Array([0]),
    utf8.encode(replaceTokenId || ""),
  ));
  const n = new DataView(sum.buffer, sum.byteOffset, 4).getUint32(0) % 100000000;
  return `${String(Math.floor(n / 10000)).padStart(4, "0")} ${String(n % 10000).padStart(4, "0")}`;
}

export const KEY_TIER_LABELS = {
  secure_enclave: "Secure Enclave",
  tpm2: "TPM 2.0",
  forwarder: "Forwarder key",
};

export function keyTierLabel(tier) {
  return KEY_TIER_LABELS[tier] || "";
}

// parseLinkFragment reads a URL fragment that carries a value for a form
// (C150), or returns null for any other fragment:
//   #setup=<code>, from scro-host setup-code --qr: { kind: "setup", code };
//   #mint=<agent id>[&cidr=<IPv4>/32][&host=<proxy host>], the mint request
//   scro mint-request prints: { kind: "mint", agentId, cidr, host }, with
//   cidr and host null when left out;
//   #renew=<token id>, from an expiry alert (C179): { kind: "renew", tokenId };
//   #offer=<offer id> and #request=<request id>, from a key notice
//   (docs/design/key-onboarding.md §4.5): { kind: "offer", offerId } and
//   { kind: "request", requestId }, each id the 16-byte id as base64url;
//   #machine=<machine name>[&instance=<instance id>][&return=<return path>],
//   the gate app's link to a machine or a cloud job:
//   { kind: "machine", agentId, instanceId, returnPath }, with instanceId and
//   returnPath null when left out;
//   #ssh-key=<offer id> and #ssh-target=<offer id>, the links scro ssh key
//   create and scro ssh target add print: { kind, offerId };
//   #credential=<credential id>[&return=<return path>], the gate app's link to
//   a credential on the vault page: { kind: "credential", credentialId,
//   returnPath }, with returnPath null when left out.
// Whoever can make the person open a link writes it, an agent among them, so
// each value must keep its rule; one that breaks a rule, or anything else in
// the fragment, makes the whole link { kind, refused: reason }, and the page
// fills nothing from it.
export function parseLinkFragment(hash) {
  const m = /^#(setup|mint|renew|offer|request|machine-offer|machine|credential|pg-target|ssh-key|ssh-target)=/.exec(typeof hash === "string" ? hash : "");
  if (!m) return null;
  const kind = m[1];
  const refused = (reason) => ({ kind, refused: reason });
  if (hash.length > LINK_FRAGMENT_MAX) return refused("the link is longer than any scro prints");
  const params = new URLSearchParams(hash.slice(1));
  const keys = [...params.keys()];
  if (kind === "setup") {
    if (keys.length !== 1) return refused("a setup link carries the setup code and nothing else");
    const code = params.get("setup");
    return SETUP_CODE.test(code) || CLAIM_SECRET.test(code) ? { kind, code } : refused("a setup code is 26 letters and digits 2–7");
  }
  const offered = { offer: "an offer", request: "a request", "machine-offer": "a machine offer", "pg-target": "a PostgreSQL target offer", "ssh-key": "an SSH key offer", "ssh-target": "an SSH target offer" };
  if (Object.hasOwn(offered, kind)) {
    if (keys.length !== 1) return refused(`${offered[kind]} link carries its id and nothing else`);
    const id = params.get(kind);
    if (!KEY_ID.test(id)) return refused("an id is 22 of A-Z, a-z, 0-9, '_' and '-': 16 bytes");
    return kind === "request" ? { kind, requestId: id } : { kind, offerId: id };
  }
  if (kind === "renew") {
    if (keys.length !== 1) return refused("a renew link carries a token id and nothing else");
    const tokenId = params.get("renew");
    return TOKEN_ID.test(tokenId) ? { kind, tokenId } : refused("a token id is 11 of A-Z, a-z, 0-9, '_' and '-'");
  }
  if (kind === "machine") {
    if (new Set(keys).size !== keys.length || keys.some((k) => !MACHINE_LINK_KEYS.includes(k))) {
      return refused("a machine link carries a machine name, an optional instance id and a page to go back to, and nothing else");
    }
    const agentId = params.get("machine");
    if (!AGENT_ID.test(agentId)) return refused("its machine name is not 1 to 64 of a-z, 0-9, '.', '_', '-', starting with a lowercase letter or digit");
    const instanceId = params.get("instance");
    if (instanceId !== null && !isInstanceId(instanceId)) return refused("its instance id is not a cloud-job run or machine session id");
    const returnPath = params.get("return");
    if (returnPath !== null && !RETURN_PATH.test(returnPath)) return refused("the page it goes back to is not one of scro's");
    return { kind, agentId, instanceId, returnPath };
  }
  if (kind === "credential") {
    if (keys.length > 2 || (keys.length === 2 && keys[1] !== "return")) return refused("a credential link carries a credential id and a page to go back to, and nothing else");
    const credentialId = params.get("credential");
    if (!CREDENTIAL_ID.test(credentialId)) return refused("its credential id is not 1 to 64 of a-z, 0-9, '.', '_', '-', starting with a lowercase letter or digit");
    const returnPath = params.get("return");
    if (returnPath !== null && !RETURN_PATH.test(returnPath)) return refused("the page it goes back to is not one of scro's");
    return { kind, credentialId, returnPath };
  }
  if (new Set(keys).size !== keys.length || keys.some((k) => !MINT_REQUEST_KEYS.includes(k))) {
    return refused("a mint request carries a machine name, a source CIDR and a proxy host, each at most once, and nothing else");
  }
  const agentId = params.get("mint");
  if (!AGENT_ID.test(agentId)) return refused("its machine name is not 1 to 64 of a-z, 0-9, '.', '_', '-', starting with a lowercase letter or digit");
  const cidr = params.get("cidr");
  if (cidr !== null && !ONE_IPV4.test(cidr)) return refused("its source CIDR is not one IPv4 address with /32");
  const host = params.get("host");
  if (host !== null && !hostNameValid(host)) return refused("its proxy host is not a host name in lower case without a port");
  return { kind, agentId, cidr, host };
}

// parseV4 reads a dotted IPv4 address into a BigInt, or null.
function parseV4(s) {
  const parts = s.split(".");
  if (parts.length !== 4 || !parts.every((x) => /^[0-9]{1,3}$/.test(x) && Number(x) < 256)) return null;
  return parts.reduce((n, x) => (n << 8n) | BigInt(x), 0n);
}

// parseV6 reads an IPv6 address, with "::" and a final dotted IPv4 part,
// into a BigInt, or null.
function parseV6(s) {
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const groups = (part, last) => {
    if (part === "") return [];
    const items = part.split(":");
    const out = [];
    for (const [i, g] of items.entries()) {
      const v4 = last && i === items.length - 1 && g.includes(".") ? parseV4(g) : null;
      if (v4 !== null) out.push(Number(v4 >> 16n), Number(v4 & 0xffffn));
      else if (/^[0-9a-fA-F]{1,4}$/.test(g)) out.push(parseInt(g, 16));
      else return null;
    }
    return out;
  };
  const head = groups(halves[0], halves.length === 1);
  const tail = halves.length === 2 ? groups(halves[1], true) : [];
  if (!head || !tail) return null;
  const fill = 8 - head.length - tail.length;
  if (halves.length === 2 ? fill < 1 : fill !== 0) return null;
  return [...head, ...Array(fill).fill(0), ...tail].reduce((n, g) => (n << 16n) | BigInt(g), 0n);
}

// parsePrefix reads a source CIDR into {width, bits, net}, net being its
// masked address, or null.
function parsePrefix(s) {
  const m = /^([^/]+)\/([0-9]{1,3})$/.exec(s);
  if (!m) return null;
  const width = m[1].includes(":") ? 128 : 32;
  const addr = width === 128 ? parseV6(m[1]) : parseV4(m[1]);
  const bits = Number(m[2]);
  if (addr === null || bits > width) return null;
  return { width, bits, net: (addr >> BigInt(width - bits)) << BigInt(width - bits) };
}

// covered reports whether every address of prefix p lies in a prefix of
// list: one that holds p, or prefixes inside p that cover each half of it.
function covered(p, list) {
  const same = (o, bits) => o.width === p.width && o.net >> BigInt(p.width - bits) === p.net >> BigInt(p.width - bits);
  if (list.some((o) => o.bits <= p.bits && same(o, o.bits))) return true;
  if (p.bits === p.width || !list.some((o) => o.bits > p.bits && same(o, p.bits))) return false;
  const bits = p.bits + 1;
  return covered({ ...p, bits }, list) && covered({ ...p, bits, net: p.net | (1n << BigInt(p.width - bits)) }, list);
}

// widenedCidrs returns the source CIDRs of after that hold an address
// before does not, so a token.set_cidrs from before to after widens access
// when it returns any (import-and-mint.md §4). The proxy process unmaps an
// IPv4-mapped client address, so the families never cover each other. A
// prefix this cannot read counts as new.
export function widenedCidrs(before, after) {
  const old = before.map(parsePrefix).filter(Boolean);
  return after.filter((s) => {
    const p = parsePrefix(s);
    return !p || !covered(p, old);
  });
}

// RELEASE_ASSETS_HOST is GitHub's public release-asset CDN host, placed in
// NO_PROXY for direct downloads unless a credential overlaps it.
export const RELEASE_ASSETS_HOST = "release-assets.githubusercontent.com";

// overlapsReleaseAssetsHost reports whether host (with or without a port or
// trailing dot) matches RELEASE_ASSETS_HOST under curl's NO_PROXY suffix
// rules: exact host or any subdomain on any port.
export function overlapsReleaseAssetsHost(host) {
  let name = String(host).trim().toLowerCase();
  const colon = name.lastIndexOf(":");
  if (colon >= 0 && name.indexOf(":") === colon) name = name.slice(0, colon);
  if (name.endsWith(".")) name = name.slice(0, -1);
  return name === RELEASE_ASSETS_HOST || name.endsWith(`.${RELEASE_ASSETS_HOST}`);
}

// noProxyEntries returns the entries of served, GET /v1/status's no_proxy,
// that the setup lines put in NO_PROXY: localhost, ::1, IPv4 prefixes and
// RELEASE_ASSETS_HOST, so the line stays one assignment. It leaves out a
// prefix that holds one of hosts, a credential's allow/ask/deny/inject hosts with
// an optional port, when that is an IPv4 address, and leaves out
// RELEASE_ASSETS_HOST when any host overlaps it under curl's NO_PROXY suffix
// rules: the proxy process attaches the credential there, so a request to it
// must not go direct. With 127.0.0.0/8 kept, 127.0.0.1 follows ::1:
// Node matches NO_PROXY by name and exact address, never by prefix (C203).
export function noProxyEntries(served, hosts) {
  const hostList = Array.isArray(hosts) ? hosts : [];
  const held = hostList.map((x) => parseV4(String(x).replace(/:[0-9]{1,5}$/, ""))).filter((n) => n !== null);
  const overlapsReleaseAssets = hostList.some(overlapsReleaseAssetsHost);
  const out = (Array.isArray(served) ? served : []).filter((e) => {
    if (e === "localhost" || e === "::1") return true;
    if (e === RELEASE_ASSETS_HOST) return !overlapsReleaseAssets;
    const p = typeof e === "string" && /^[0-9.]+\/[0-9]{1,2}$/.test(e) ? parsePrefix(e) : null;
    return p !== null && !held.some((net) => covered({ width: 32, bits: 32, net }, [p]));
  });
  if (!out.includes("127.0.0.0/8")) return out;
  const named = (e) => e === "localhost" || e === "::1";
  return [...out.filter(named), "127.0.0.1", ...out.filter((e) => !named(e))];
}

// envMember returns a credential's placeholder names as an action carries
// them: sorted, each a D150 name, none twice, at most ENV_MAX (D160).
export function envMember(names) {
  if (!Array.isArray(names) || names.some((n) => typeof n !== "string" || !ENV_NAME.test(n))) {
    throw new TypeError("placeholder names are 1 to 64 of A-Z, a-z, 0-9 and _, not starting with a digit");
  }
  const sorted = [...names].sort();
  if (sorted.some((n, i) => i > 0 && sorted[i - 1] === n)) throw new TypeError("a placeholder name is given twice");
  if (sorted.length > ENV_MAX) throw new TypeError(`a credential has at most ${ENV_MAX} placeholder names`);
  return sorted;
}

// putManyAction builds credential.put_many from sealed items, each {id,
// ciphertext, allow, deny, inject, gate, group, env, replaces} and
// optionally ask, placeholder, folder and, for a new credential, label, absent
// when empty, in any order. It returns the action, its credentials sorted by id with
// ciphertext_sha256 in place of the ciphertext and env sorted, and the
// request's ciphertexts (base64url) in the same order (docs/formats.md,
// "Actions and challenges").
export async function putManyAction(items, intake) {
  if (!Array.isArray(items) || items.length < 1 || items.length > PUT_MANY_MAX) {
    throw new TypeError(`credential.put_many holds 1 to ${PUT_MANY_MAX} credentials`);
  }
  const sorted = [...items].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const credentials = [];
  const ciphertexts = [];
  for (const [i, it] of sorted.entries()) {
    if (i > 0 && sorted[i - 1].id === it.id) throw new TypeError("credential ids must be unique");
    if (typeof it.gate !== "string" || typeof it.group !== "string" || typeof it.replaces !== "boolean") {
      throw new TypeError("each credential needs gate and group strings and a replaces boolean");
    }
    if (it.gate !== "" && !GATE_PATTERN.test(it.gate)) throw new TypeError("a gate is 1 to 32 of a-z and 0-9, starting with a letter");
    if (![it.placeholder, it.folder, it.label].every((x) => x === undefined || typeof x === "string")) throw new TypeError("a placeholder, a folder and a label are strings");
    if (it.label && it.replaces) throw new TypeError("a credential that replaces a stored one keeps its label");
    if (it.placeholder && !placeholderValid(it.placeholder)) throw new TypeError("a placeholder is 1 to 128 of A-Z, a-z, 0-9, '_', '.' and '-', holding scro");
    if (it.placeholder && credentials.some((c) => c.placeholder === it.placeholder)) throw new TypeError("two credentials hold one placeholder");
    const c = {
      id: it.id,
      ciphertext_sha256: await sha256Hex(it.ciphertext),
      allow: it.allow,
      deny: it.deny,
      inject: it.inject,
      gate: it.gate,
      group: it.group,
      env: envMember(it.env),
      replaces: it.replaces,
    };
    if (it.ask && it.ask.length) c.ask = it.ask;
    if (it.placeholder) c.placeholder = it.placeholder;
    if (it.folder) c.folder = it.folder;
    if (it.label) c.label = it.label;
    credentials.push(c);
    ciphertexts.push(b64u(it.ciphertext));
  }
  const action = { kind: "credential.put_many", credentials };
  if (intake) action.intake = intakeMember(intake, credentials);
  return { action, ciphertexts };
}

// intakeMember is credential.put_many's intake member (docs/intake.md §4):
// the intake id and, sorted by index, each sealed entry's credential and the
// placeholder name, one of that credential's env, its value answers to.
function intakeMember(intake, credentials) {
  const entries = [...intake.entries].sort((a, b) => a.index - b.index);
  for (const [i, e] of entries.entries()) {
    if (!Number.isSafeInteger(e.index) || e.index < 0 || e.index >= INTAKE_BOUNDS.entries || (i > 0 && entries[i - 1].index === e.index)) {
      throw new TypeError("each intake entry index is 0 to 63, once");
    }
    const c = credentials.find((x) => x.id === e.credential_id);
    if (!c || !c.env.includes(e.env_name)) throw new TypeError(`intake entry ${e.index} names no credential of the action, or a name not in its env`);
  }
  if (!entries.length) throw new TypeError("an intake seal names at least one entry");
  return { id: intake.id, entries: entries.map((e) => ({ credential_id: e.credential_id, index: e.index, env_name: e.env_name })) };
}

export async function openCredential(vaultKey, credentialId, ciphertext) {
  return new TextDecoder().decode(await open(vaultKey, ciphertext, CREDENTIAL_AAD + credentialId));
}

// canonicalize returns the canonical action JSON: keys sorted by UTF-16 code
// units, no whitespace, integers within ±(2^53−1) only, well-formed strings only.
export function canonicalize(value, depth = 0) {
  if (depth > MAX_DEPTH) throw new TypeError("action nests too deep");
  if (value === null || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "string") {
    if (typeof value.isWellFormed === "function" && !value.isWellFormed()) {
      throw new TypeError("action holds a lone surrogate");
    }
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || Object.is(value, -0)) {
      throw new TypeError("action numbers must be integers within ±(2^53−1)");
    }
    return String(value);
  }
  if (Array.isArray(value)) return "[" + value.map((v) => canonicalize(v, depth + 1)).join(",") + "]";
  if (typeof value === "object") {
    const keys = Object.keys(value).sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalize(value[k], depth + 1)).join(",") + "}";
  }
  throw new TypeError("action holds a value JSON cannot carry");
}

export function canonicalBytes(action) {
  return utf8.encode(canonicalize(action));
}

// challenge = SHA-256(domain ‖ 0x00 ‖ canonical action ‖ 0x00 ‖ nonce).
export function challenge(canonical, nonce) {
  const zero = new Uint8Array([0]);
  return sha256(concat(utf8.encode(CHALLENGE_DOMAIN), zero, bytes(canonical), zero, bytes(nonce)));
}

// OFFER_DOMAIN is the passkey offer's challenge label, new with scro
// (docs/formats.md, "Passkey offers").
const OFFER_DOMAIN = "cram/v1/passkey-offer";

// offerChallenge = SHA-256("cram/v1/passkey-offer" ‖ 0x00 ‖ offer id ‖ public
// key ‖ unwrap key): what the offered passkey's possession signed. Only the
// scro app's offer has an unwrap key; the testkit's has none.
export function offerChallenge(offerId, publicKey, unwrapKey = EMPTY) {
  return sha256(concat(utf8.encode(OFFER_DOMAIN), new Uint8Array([0]), bytes(offerId), bytes(publicKey), bytes(unwrapKey)));
}

// offerCode is the code the person compares with the one the offering
// machine printed: the first 4 bytes of the offer's challenge as a
// big-endian integer, modulo 10^8, as two groups of 4 digits.
export function offerCode(challenge) {
  const c = bytes(challenge);
  const n = new DataView(c.buffer, c.byteOffset, c.byteLength).getUint32(0) % 100000000;
  const digits = String(n).padStart(8, "0");
  return `${digits.slice(0, 4)} ${digits.slice(4)}`;
}

// ---- the intake (docs/intake.md §2) ----

// The intake's HPKE: RFC 9180 base mode, DHKEM(P-256, HKDF-SHA256),
// HKDF-SHA256, AES-256-GCM, one message, from WebCrypto alone (D71).
const HPKE_V1 = utf8.encode("HPKE-v1");
const KEM_SUITE = Uint8Array.of(0x4b, 0x45, 0x4d, 0x00, 0x10);
const HPKE_SUITE = Uint8Array.of(0x48, 0x50, 0x4b, 0x45, 0x00, 0x10, 0x00, 0x01, 0x00, 0x02);
// INTAKE_INFO is the info label, new with scro; the intake id follows it.
const INTAKE_INFO = "cram/v1/intake\n";
const EMPTY = new Uint8Array(0);
const P256 = { name: "ECDH", namedCurve: "P-256" };
export const INTAKE_POINT_SIZE = 65;

// hmac is HMAC-SHA256. WebCrypto refuses an empty HMAC key, so an empty salt
// goes in as 32 zero bytes, RFC 5869's default and the same HMAC.
async function hmac(key, data) {
  const k = await subtle.importKey("raw", key.length ? key : new Uint8Array(32), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await subtle.sign("HMAC", k, data));
}

function labeledExtract(suite, salt, label, ikm) {
  return hmac(salt, concat(HPKE_V1, suite, utf8.encode(label), ikm));
}

// labeledExpand is HKDF-Expand for at most 32 bytes: one block.
async function labeledExpand(suite, prk, label, info, n) {
  const block = await hmac(prk, concat(Uint8Array.of(n >> 8, n & 0xff), HPKE_V1, suite, utf8.encode(label), info, Uint8Array.of(1)));
  const out = block.slice(0, n);
  block.fill(0);
  return out;
}

// hpkeKeySchedule runs DHKEM's ExtractAndExpand over the DH output and the
// base-mode key schedule for info (RFC 9180 §4.1, §5.1). It returns every
// intermediate intake.json lists; the caller zeroes them.
export async function hpkeKeySchedule(dh, enc, pkR, info) {
  const eaePrk = await labeledExtract(KEM_SUITE, EMPTY, "eae_prk", dh);
  const sharedSecret = await labeledExpand(KEM_SUITE, eaePrk, "shared_secret", concat(enc, pkR), 32);
  eaePrk.fill(0);
  const pskIdHash = await labeledExtract(HPKE_SUITE, EMPTY, "psk_id_hash", EMPTY);
  const infoHash = await labeledExtract(HPKE_SUITE, EMPTY, "info_hash", info);
  const keyScheduleContext = concat(Uint8Array.of(0), pskIdHash, infoHash);
  const secret = await labeledExtract(HPKE_SUITE, sharedSecret, "secret", EMPTY);
  const key = await labeledExpand(HPKE_SUITE, secret, "key", keyScheduleContext, 32);
  const baseNonce = await labeledExpand(HPKE_SUITE, secret, "base_nonce", keyScheduleContext, 12);
  return { sharedSecret, keyScheduleContext, secret, key, baseNonce };
}

function isPoint(b) {
  return b.length === INTAKE_POINT_SIZE && b[0] === 0x04;
}

// intakeKeyPair makes the page's one-time HPKE key pair: the private key is
// not extractable and never leaves the page; publicKey is the raw
// uncompressed point intake.open names.
export async function intakeKeyPair() {
  const pair = await subtle.generateKey(P256, false, ["deriveBits"]);
  return { privateKey: pair.privateKey, publicKey: new Uint8Array(await subtle.exportKey("raw", pair.publicKey)) };
}

// hpkeOpen opens one base-mode message, sequence number 0, for the recipient
// key pair {privateKey, publicKey}. It throws when the message does not open.
export async function hpkeOpen({ privateKey, publicKey, info, aad = EMPTY, enc, ciphertext }) {
  const e = bytes(enc);
  if (!isPoint(e) || !isPoint(bytes(publicKey))) throw new Error("enc and the public key must be uncompressed P-256 points");
  const pkE = await subtle.importKey("raw", e, P256, false, []);
  const dh = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: pkE }, privateKey, 256));
  const ks = await hpkeKeySchedule(dh, e, bytes(publicKey), bytes(info));
  dh.fill(0);
  try {
    const k = await subtle.importKey("raw", ks.key, "AES-GCM", false, ["decrypt"]);
    return new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: ks.baseNonce, additionalData: bytes(aad) }, k, bytes(ciphertext)));
  } finally {
    for (const v of Object.values(ks)) v.fill(0);
  }
}

// hpkeSeal seals plaintext to recipient, an uncompressed P-256 point, in base
// mode, sequence number 0, for info, with an empty aad. ephemeral is a fresh
// key pair unless a test passes a derived one. It returns {enc, ciphertext}.
export async function hpkeSeal({ recipient, info, plaintext, ephemeral = null }) {
  const pkR = bytes(recipient);
  if (!isPoint(pkR)) throw new Error("the recipient must be an uncompressed P-256 point");
  const pair = ephemeral || (await subtle.generateKey(P256, false, ["deriveBits"]));
  const enc = new Uint8Array(await subtle.exportKey("raw", pair.publicKey));
  const pub = await subtle.importKey("raw", pkR, P256, false, []);
  const dh = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: pub }, pair.privateKey, 256));
  const ks = await hpkeKeySchedule(dh, enc, pkR, bytes(info));
  dh.fill(0);
  try {
    const k = await subtle.importKey("raw", ks.key, "AES-GCM", false, ["encrypt"]);
    const ciphertext = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: ks.baseNonce, additionalData: EMPTY }, k, bytes(plaintext)));
    return { enc, ciphertext };
  } finally {
    for (const x of Object.values(ks)) x.fill(0);
  }
}

// appVaultKeyInfo is the HPKE info of a scro app passkey's sealed vault key
// (docs/formats.md, "Vault crypto"), from its credential id, base64url.
export const appVaultKeyInfo = (credentialId) => utf8.encode(`scro/v1/app-vault-key\n${credentialId}`);

// sealAppVaultKey seals the vault key to a scro app passkey's unwrap key for
// its passkey.add: enc ‖ ciphertext, 113 bytes.
export async function sealAppVaultKey(unwrapKey, credentialId, vaultKey, ephemeral = null) {
  const { enc, ciphertext } = await hpkeSeal({ recipient: unwrapKey, info: appVaultKeyInfo(credentialId), plaintext: vaultKey, ephemeral });
  return concat(enc, ciphertext);
}

// ---- the seal key (docs/formats.md, "Seal key") ----

// The seal's info names its use, so a sealed key opens only for it: the
// page's own credential.add, or a credential offer of one preset.
export const addInfo = (credentialId) => utf8.encode(`scro/v1/credential-add\n${credentialId}`);
export const credentialOfferInfo = (offerId, preset) => utf8.encode(`scro/v1/credential-offer\n${b64u(bytes(offerId))}\n${preset}`);

// sealedSha256 is what credential.add names for a sealed secret:
// SHA-256(enc ‖ ciphertext), hex.
export const sealedSha256 = (enc, ciphertext) => sha256Hex(concat(bytes(enc), bytes(ciphertext)));

// sealForAdd seals secret to the seal key, GET /v1/status's seal_key, for a
// credential.add of credentialId from this page.
export function sealForAdd(sealKey, credentialId, secret, ephemeral = null) {
  const plaintext = typeof secret === "string" ? utf8.encode(secret) : bytes(secret);
  return hpkeSeal({ recipient: sealKey, info: addInfo(credentialId), plaintext, ephemeral });
}

// credentialOfferCode is a credential offer's code, which the person checks
// against the terminal: the first 4 bytes of SHA-256("scro/v1/credential-offer-code"
// ‖ 0x00 ‖ offer id ‖ sealed SHA-256) as a big-endian integer, modulo 10^8,
// as two groups of 4 digits, from the offer id and the sealed_sha256 the tap
// signs.
export async function credentialOfferCode(offerId, sealedHex) {
  const sealed = new Uint8Array(sealedHex.match(/../g).map((x) => parseInt(x, 16)));
  return offerCode(await sha256(concat(utf8.encode("scro/v1/credential-offer-code"), new Uint8Array([0]), bytes(offerId), sealed)));
}

// batchSealedSha256 is a batch offer's sealed SHA-256, which its code covers:
// SHA-256 over its values' sealed SHA-256s in the values' order, hex.
export function batchSealedSha256(sealedHexes) {
  return sha256Hex(concat(...sealedHexes.map((hex) => new Uint8Array(hex.match(/../g).map((x) => parseInt(x, 16))))));
}

// openIntake opens an upload for the intake intakeId names: info is
// "cram/v1/intake" ‖ 0x0A ‖ intake id, aad empty (docs/intake.md §2).
export function openIntake({ privateKey, publicKey, intakeId, enc, ciphertext }) {
  return hpkeOpen({ privateKey, publicKey, info: utf8.encode(INTAKE_INFO + intakeId), enc, ciphertext });
}

// INTAKE_BOUNDS are the plaintext's bounds, in UTF-8 bytes (docs/intake.md §2).
export const INTAKE_BOUNDS = { plaintext: 65520, entries: 64, source: 512, name: 128, value: 8192 };

// IntakeRefusal is a plaintext the checks refuse. Its message never holds
// what the plaintext holds.
export class IntakeRefusal extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

const notStrict = () => new IntakeRefusal("not_strict_json", "the plaintext is not strict JSON with exactly its members");

// strictJSON parses UTF-8 bytes under the canonical-action parser's rules
// (internal/webauthn canonical.go): no duplicate key, integers within
// ±(2^53−1) without fraction, exponent or -0, valid UTF-8, no lone surrogate,
// at most 32 levels. Strings come back as their UTF-8 bytes, so a value can be
// zeroed; objects as Maps.
function strictJSON(b) {
  let pos = 0;
  const fail = () => {
    throw notStrict();
  };
  const space = () => {
    while (pos < b.length && (b[pos] === 0x20 || b[pos] === 0x09 || b[pos] === 0x0a || b[pos] === 0x0d)) pos++;
  };
  const hex4 = () => {
    if (pos + 4 > b.length) fail();
    let n = 0;
    for (let i = 0; i < 4; i++) {
      const c = b[pos + i];
      const d = c >= 0x30 && c <= 0x39 ? c - 0x30 : c >= 0x41 && c <= 0x46 ? c - 0x37 : c >= 0x61 && c <= 0x66 ? c - 0x57 : -1;
      if (d < 0) fail();
      n = n * 16 + d;
    }
    pos += 4;
    return n;
  };
  const putRune = (out, r) => {
    if (r < 0x80) out.push(r);
    else if (r < 0x800) out.push(0xc0 | (r >> 6), 0x80 | (r & 0x3f));
    else if (r < 0x10000) out.push(0xe0 | (r >> 12), 0x80 | ((r >> 6) & 0x3f), 0x80 | (r & 0x3f));
    else out.push(0xf0 | (r >> 18), 0x80 | ((r >> 12) & 0x3f), 0x80 | ((r >> 6) & 0x3f), 0x80 | (r & 0x3f));
  };
  // utf8Length is the length of the valid UTF-8 sequence at b[i], or 0: the
  // sequences Go's utf8.DecodeRune accepts, so no overlong form, surrogate or
  // code point past U+10FFFF.
  const utf8Length = (i) => {
    const c = b[i];
    const cont = (j, lo = 0x80, hi = 0xbf) => j < b.length && b[j] >= lo && b[j] <= hi;
    if (c >= 0xc2 && c <= 0xdf) return cont(i + 1) ? 2 : 0;
    if (c >= 0xe0 && c <= 0xef) {
      const lo = c === 0xe0 ? 0xa0 : 0x80;
      const hi = c === 0xed ? 0x9f : 0xbf;
      return cont(i + 1, lo, hi) && cont(i + 2) ? 3 : 0;
    }
    if (c >= 0xf0 && c <= 0xf4) {
      const lo = c === 0xf0 ? 0x90 : 0x80;
      const hi = c === 0xf4 ? 0x8f : 0xbf;
      return cont(i + 1, lo, hi) && cont(i + 2) && cont(i + 3) ? 4 : 0;
    }
    return 0;
  };
  const string = () => {
    pos++;
    const out = [];
    try {
      for (;;) {
        if (pos >= b.length) fail();
        const c = b[pos];
        if (c === 0x22) {
          pos++;
          return Uint8Array.from(out);
        }
        if (c < 0x20) fail();
        if (c === 0x5c) {
          pos++;
          if (pos >= b.length) fail();
          const e = b[pos++];
          const simple = { 0x22: 0x22, 0x5c: 0x5c, 0x2f: 0x2f, 0x62: 0x08, 0x66: 0x0c, 0x6e: 0x0a, 0x72: 0x0d, 0x74: 0x09 }[e];
          if (simple !== undefined) {
            out.push(simple);
            continue;
          }
          if (e !== 0x75) fail();
          let r = hex4();
          if (r >= 0xd800 && r <= 0xdfff) {
            if (r >= 0xdc00 || b[pos] !== 0x5c || b[pos + 1] !== 0x75) fail();
            pos += 2;
            const lo = hex4();
            if (lo < 0xdc00 || lo > 0xdfff) fail();
            r = 0x10000 + ((r - 0xd800) << 10) + (lo - 0xdc00);
          }
          putRune(out, r);
          continue;
        }
        if (c < 0x80) {
          out.push(c);
          pos++;
          continue;
        }
        const n = utf8Length(pos);
        if (!n) fail();
        for (let i = 0; i < n; i++) out.push(b[pos + i]);
        pos += n;
      }
    } finally {
      out.fill(0);
    }
  };
  const number = () => {
    const start = pos;
    if (b[pos] === 0x2d) pos++;
    const digits = pos;
    while (pos < b.length && b[pos] >= 0x30 && b[pos] <= 0x39) pos++;
    if (pos < b.length && (b[pos] === 0x2e || b[pos] === 0x65 || b[pos] === 0x45)) fail();
    // 2^53 − 1 has 16 digits, so a longer integer is out of range.
    if (pos === digits || (b[digits] === 0x30 && pos - digits > 1) || pos - digits > 16) fail();
    const lit = String.fromCharCode(...b.subarray(start, pos));
    if (lit === "-0") fail();
    const n = Number(lit);
    if (!Number.isSafeInteger(n)) fail();
    return n;
  };
  const keyText = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  const value = (depth) => {
    if (depth > MAX_DEPTH || pos >= b.length) fail();
    const c = b[pos];
    if (c === 0x7b) {
      pos++;
      const obj = new Map();
      space();
      if (b[pos] === 0x7d) {
        pos++;
        return obj;
      }
      for (;;) {
        space();
        if (b[pos] !== 0x22) fail();
        const key = keyText.decode(string());
        if (obj.has(key)) fail();
        space();
        if (b[pos] !== 0x3a) fail();
        pos++;
        space();
        obj.set(key, value(depth + 1));
        space();
        if (b[pos] === 0x2c) pos++;
        else if (b[pos] === 0x7d) {
          pos++;
          return obj;
        } else fail();
      }
    }
    if (c === 0x5b) {
      pos++;
      const arr = [];
      space();
      if (b[pos] === 0x5d) {
        pos++;
        return arr;
      }
      for (;;) {
        space();
        arr.push(value(depth + 1));
        space();
        if (b[pos] === 0x2c) pos++;
        else if (b[pos] === 0x5d) {
          pos++;
          return arr;
        } else fail();
      }
    }
    if (c === 0x22) return string();
    if (c === 0x2d || (c >= 0x30 && c <= 0x39)) return number();
    for (const [lit, v] of [["true", true], ["false", false], ["null", null]]) {
      if ([...lit].every((ch, i) => b[pos + i] === ch.charCodeAt(0))) {
        pos += lit.length;
        return v;
      }
    }
    return fail();
  };
  space();
  const root = value(0);
  space();
  if (pos !== b.length || !(root instanceof Map)) fail();
  return root;
}

const ENTRY_KEYS = ["index", "name", "source", "value"];

function wipeTree(v) {
  if (v instanceof Uint8Array) v.fill(0);
  else if (v instanceof Map) for (const x of v.values()) wipeTree(x);
  else if (Array.isArray(v)) v.forEach(wipeTree);
}

// hasControl reports a C0 control character or DEL in UTF-8 bytes: no
// multibyte sequence holds a byte below 0x80.
const hasControl = (s) => s.some((c) => c < 0x20 || c === 0x7f);

// parseIntakePlaintext checks an opened intake plaintext as
// internal/intake ParsePlaintext does (docs/intake.md §2, C23) and returns
// its entries [{index, source, name, value}], value as UTF-8 bytes for the
// caller to zero. It refuses a plaintext over 65 520 bytes, anything the
// canonical-action parser refuses, members other than exactly `entries` and,
// per entry, `index`, `source`, `name` and `value`, 0 or more than 64
// entries, an index other than its position, an empty field or one over its
// bound in UTF-8 bytes, a C0 control character or DEL in `source` or `name`,
// and NUL in `value`. Two entries may share a name.
export function parseIntakePlaintext(plaintext) {
  const b = bytes(plaintext);
  if (b.length > INTAKE_BOUNDS.plaintext) throw new IntakeRefusal("too_large", "the plaintext is over 65 520 bytes");
  const root = strictJSON(b);
  try {
    if (root.size !== 1 || !root.has("entries")) throw notStrict();
    const list = root.get("entries");
    if (list !== null && !Array.isArray(list)) throw notStrict();
    for (const e of list || []) {
      if (!(e instanceof Map) || e.size !== 4 || !ENTRY_KEYS.every((k) => e.has(k)) || typeof e.get("index") !== "number"
        || !["source", "name", "value"].every((k) => e.get(k) instanceof Uint8Array)) throw notStrict();
    }
    if (!list || list.length < 1 || list.length > INTAKE_BOUNDS.entries) throw new IntakeRefusal("entry_count", "the plaintext carries 0 or more than 64 entries");
    list.forEach((e, i) => {
      const [source, name, value] = ["source", "name", "value"].map((k) => e.get(k));
      if (e.get("index") !== i) throw new IntakeRefusal("index", "an entry's index is not its position");
      if (!source.length || !name.length || !value.length) throw new IntakeRefusal("empty_field", "an entry's source, name or value is empty");
      if (source.length > INTAKE_BOUNDS.source) throw new IntakeRefusal("source_too_long", "an entry's source is over 512 bytes");
      if (name.length > INTAKE_BOUNDS.name) throw new IntakeRefusal("name_too_long", "an entry's name is over 128 bytes");
      if (value.length > INTAKE_BOUNDS.value) throw new IntakeRefusal("value_too_long", "an entry's value is over 8 KiB");
      if (hasControl(source) || hasControl(name) || value.includes(0)) {
        throw new IntakeRefusal("control_character", "an entry's source or name holds a control character, or its value NUL");
      }
    });
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
    return list.map((e, i) => ({ index: i, source: text.decode(e.get("source")), name: text.decode(e.get("name")), value: e.get("value").slice() }));
  } finally {
    wipeTree(root);
  }
}

// ---- credential fields (docs/formats.md, "Credential fields") ----

const FIELD_NAME = /^[a-z][a-z0-9_]{0,31}$/;
const FIELD_SECRET_MAX = 4096;

// FieldError is a line of the fields or of how they are sent that does not
// parse, or a secret field's value no store takes. No message holds a secret.
export class FieldError extends Error {}

// parseFieldLines reads a credential's fields, one per line: "app_key secret"
// or "client_id identifier abc.access", each with "env=NAME" after it for the
// variable a machine sets.
export function parseFieldLines(text) {
  const fields = [];
  for (const [i, raw] of text.split("\n").entries()) {
    const words = raw.trim().split(/\s+/).filter(Boolean);
    if (!words.length) continue;
    const at = `fields, line ${i + 1}: `;
    const env = words.at(-1).startsWith("env=") ? words.pop().slice(4) : "";
    const [name, kind, value, ...rest] = words;
    if (!FIELD_NAME.test(name || "")) throw new FieldError(`${at}a field name is 1 to 32 of a-z, 0-9 and _, starting with a letter`);
    if (fields.some((f) => f.name === name)) throw new FieldError(`${at}${name} is given twice`);
    if (env && !ENV_NAME.test(env)) throw new FieldError(`${at}write env=NAME with the variable's name`);
    if (kind === "secret" && value === undefined) fields.push({ name, kind, ...(env ? { env } : {}) });
    else if (kind === "secret") throw new FieldError(`${at}paste a secret field's value in its own box, not here`);
    else if (kind === "identifier" && value && !rest.length) fields.push({ name, kind, value, ...(env ? { env } : {}) });
    else throw new FieldError(`${at}write app_key secret, or client_id identifier VALUE`);
  }
  return fields;
}

// fieldText is a field as its line.
export const fieldText = (f) => [f.name, f.kind, f.value, f.env ? `env=${f.env}` : ""].filter(Boolean).join(" ");
export const fieldLines = (fields) => (fields || []).map(fieldText).join("\n");

// fieldsEnv are the names the fields set, sorted, a credential's env member.
export const fieldsEnv = (fields) => fields.map((f) => f.env).filter(Boolean).sort();

const refsOf = (value) => [...value.matchAll(/\{([a-z][a-z0-9_]{0,31})\}/g)].map((m) => m[1]);
// A placement's value reads as the bare field name when it is one field.
const shortValue = (value) => (/^\{[a-z][a-z0-9_]{0,31}\}$/.test(value) ? value.slice(1, -1) : value);

// placeText is a placement as the line of the rule editor after its host.
export function placeText(p) {
  if (p.in === "basic") return `basic ${p.value.replace(/[{}]/g, "")}`;
  return `${p.in} ${p.name} <- ${shortValue(p.value)}`;
}

// parsePlace reads "host header X-App-Key <- app_key", a value with other
// text as "Key {app_key}", "host query key <- app_key" and "host basic
// user:password", each naming fields; null for a line of another shape.
export function parsePlace(line) {
  const named = /^(\S+)\s+(header|query)\s+(\S+)\s*<-\s*(\S.*)$/i.exec(line);
  if (named) {
    const value = named[4].trim();
    return { host: named[1], place: { in: named[2].toLowerCase(), name: named[3], value: FIELD_NAME.test(value) ? `{${value}}` : value } };
  }
  const basic = /^(\S+)\s+basic\s+([a-z][a-z0-9_]{0,31}):([a-z][a-z0-9_]{0,31})$/i.exec(line);
  return basic ? { host: basic[1], place: { in: "basic", value: `{${basic[2]}}:{${basic[3]}}` } } : null;
}

// queryPlacements are the placements of inject that put a field in a URL, as
// {host, name, field}.
export const queryPlacements = (inject) =>
  (inject || []).flatMap((i) => (i.place || []).filter((p) => p.in === "query").map((p) => ({ host: i.host, name: p.name, field: shortValue(p.value) })));

// queryAdded are the query placements of inject that put more in a URL than
// stored's do: a new parameter, or a secret field a parameter did not carry
// as a secret. fields are inject's. A field nothing describes counts as
// secret. hostOf gives a host's one spelling.
export function queryAdded(stored, inject, fields, hostOf) {
  const secret = (list, name) => (list || []).find((f) => f.name === name)?.kind !== "identifier";
  const had = queryPlacements(stored ? stored.inject : []);
  return queryPlacements(inject).filter((q) => {
    const same = had.filter((p) => hostOf(p.host) === hostOf(q.host) && p.name === q.name);
    return !same.length || (secret(fields, q.field) && !same.some((p) => p.field === q.field && secret(stored.fields, p.field)));
  });
}

// checkFields says why fields and inject do not go together, "" when they do.
// The proxy process checks the rest at the challenge.
export function checkFields(fields, inject) {
  const placed = inject.filter((i) => i.scheme === "fields");
  if (!fields.length) return placed.length ? "name the fields first, under Fields" : "";
  if (placed.length !== inject.length) return "with fields, say what sends each one, e.g. api.example.com header X-App-Key <- app_key";
  if (!fields.some((f) => f.kind === "secret")) return "a credential needs at least one secret field";
  const used = new Set(placed.flatMap((i) => i.place).flatMap((p) => refsOf(p.value)));
  const unknown = [...used].find((n) => !fields.some((f) => f.name === n));
  if (unknown) return `no field is named ${unknown}`;
  const unused = fields.find((f) => f.kind === "secret" && !used.has(f.name));
  return unused ? `nothing sends the field ${unused.name}` : "";
}

// fieldsSecret is the one secret a credential with fields seals: a JSON object
// of its secret fields' names to values, a Map of name to value.
export function fieldsSecret(fields, values) {
  const out = {};
  for (const f of fields.filter((x) => x.kind === "secret")) {
    const value = values.get(f.name) || "";
    if (!value) throw new FieldError(`paste ${f.name}`);
    if (value.length > FIELD_SECRET_MAX || !/^[ -~]+$/.test(value) || value.trim() !== value) {
      throw new FieldError(`${f.name} must be 1 to ${FIELD_SECRET_MAX} printable ASCII characters with no space at either end`);
    }
    out[f.name] = value;
  }
  return JSON.stringify(out);
}
