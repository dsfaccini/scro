// The .env import's pure logic: a parser for the text people paste or pick,
// a classifier of environment variable names into presets, secrets with no
// preset, management keys and local settings, the join of an AWS key pair,
// the check of a Google root and the fill of a preset's host templates. No
// DOM, no I/O, no logging.
// Values stay bytes (Uint8Array) so the page can zero them after sealing; no
// diagnostic ever carries a value, nor a name the parser refused. It also
// builds the setup lines an agent machine's env file holds (setupLinesFor).

import { ENV_NAME, noProxyEntries, refusedEnvName } from "./vault.js";

const LF = 0x0a;
const CR = 0x0d;
const TAB = 0x09;
const SPACE = 0x20;
const HASH = 0x23;
const EQUALS = 0x3d;
const SLASH = 0x2f;
const BACKSLASH = 0x5c;
const DOUBLE = 0x22;
const SINGLE = 0x27;
const EXPORT = [0x65, 0x78, 0x70, 0x6f, 0x72, 0x74];

const NAME = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;

// Escapes inside double quotes; any other backslash stays as written.
const ESCAPES = new Map([
  [0x6e, LF], // \n
  [0x72, CR], // \r
  [0x74, TAB], // \t
  [BACKSLASH, BACKSLASH],
  [DOUBLE, DOUBLE],
  [0x24, 0x24], // \$
]);

const isSpace = (c) => c === SPACE || c === TAB;

function skipSpace(b, i) {
  while (i < b.length && isSpace(b[i])) i++;
  return i;
}

// lines splits on LF and drops one CR before it, so CRLF files read like LF ones.
function lines(src) {
  const out = [];
  let start = src[0] === 0xef && src[1] === 0xbb && src[2] === 0xbf ? 3 : 0;
  while (start <= src.length) {
    let end = src.indexOf(LF, start);
    if (end < 0) end = src.length;
    const stop = end > start && src[end - 1] === CR ? end - 1 : end;
    out.push(src.subarray(start, stop));
    start = end + 1;
  }
  return out;
}

// readQuoted reads a quoted value starting at the quote b[i]. It returns the
// value's bytes and the index after the closing quote, or null when the line
// does not close the quote.
function readQuoted(b, i) {
  const quote = b[i];
  const out = [];
  for (let p = i + 1; p < b.length; p++) {
    const c = b[p];
    if (c === quote) {
      const value = Uint8Array.from(out);
      out.fill(0);
      return { value, end: p + 1 };
    }
    if (quote === DOUBLE && c === BACKSLASH && p + 1 < b.length) {
      const e = b[++p];
      if (ESCAPES.has(e)) out.push(ESCAPES.get(e));
      else out.push(BACKSLASH, e);
      continue;
    }
    out.push(c);
  }
  out.fill(0);
  return null;
}

// closesQuote reports whether line b holds a closing quote, unescaped for ".
function closesQuote(b, quote) {
  for (let p = 0; p < b.length; p++) {
    if (quote === DOUBLE && b[p] === BACKSLASH) p++;
    else if (b[p] === quote) return true;
  }
  return false;
}

function hasControl(value) {
  return value.some((c) => c < SPACE || c === 0x7f);
}

// parseDotenv parses the text of a .env file, a string or its UTF-8 bytes:
// `NAME=value` lines, optionally `export NAME=value`, spaces around `=`,
// single quotes (literal) and double quotes (with \n \r \t \\ \" \$ escapes),
// comments after an unquoted value from a `#` that follows a space or tab,
// full-line comments starting with `#` or `//`, blank lines, CRLF and a UTF-8
// BOM. A name is letters, digits and `_`, not starting with a digit, at most
// 64 characters. It refuses, with a diagnostic and no entry: a line with no
// `=`, an invalid name, an empty value, a value holding a control character or
// line break, text after a closing quote, and a quote that the line does not
// close (a value spanning lines). When a name is set twice the last one wins
// and the earlier line gets a diagnostic.
//
// It returns {entries: [{name, value, line}], diagnostics: [{line, reason,
// name?, end_line?}]}, entries in file order of their winning line,
// diagnostics by line. Lines count from 1.
export function parseDotenv(input) {
  const src = typeof input === "string" ? new TextEncoder().encode(input) : input;
  const all = lines(src);
  const entries = new Map();
  const diagnostics = [];
  const report = (line, reason, extra = {}) => diagnostics.push({ line, reason, ...extra });

  for (let n = 0; n < all.length; n++) {
    const b = all[n];
    const line = n + 1;
    let i = skipSpace(b, 0);
    if (i === b.length || b[i] === HASH || (b[i] === SLASH && b[i + 1] === SLASH)) continue;
    if (EXPORT.every((c, k) => b[i + k] === c) && isSpace(b[i + EXPORT.length])) {
      i = skipSpace(b, i + EXPORT.length);
    }
    let j = i;
    while (j < b.length && b[j] !== EQUALS && !isSpace(b[j])) j++;
    const name = j - i <= 64 ? String.fromCharCode(...b.subarray(i, j)) : "";
    const eq = skipSpace(b, j);
    if (eq === b.length || b[eq] !== EQUALS) {
      report(line, "not a NAME=value line");
      continue;
    }
    if (!NAME.test(name)) {
      report(line, "the name must be letters, digits and _, not start with a digit, and be at most 64 characters");
      continue;
    }
    const v = skipSpace(b, eq + 1);
    let value;
    if (b[v] === DOUBLE || b[v] === SINGLE) {
      const q = readQuoted(b, v);
      if (!q) {
        let m = n + 1;
        while (m < all.length && !closesQuote(all[m], b[v])) m++;
        if (m < all.length) {
          report(line, "a quoted value that spans lines is not supported", { name, end_line: m + 1 });
          n = m;
        } else {
          report(line, "the quote is never closed", { name });
        }
        continue;
      }
      const after = skipSpace(b, q.end);
      if (after < b.length && b[after] !== HASH) {
        q.value.fill(0);
        report(line, "text after the closing quote", { name });
        continue;
      }
      value = q.value;
    } else {
      // A # starts a comment only after a space or tab, so `KEY=a#b` keeps its #.
      let end = v;
      while (end < b.length && !(b[end] === HASH && end > eq + 1 && isSpace(b[end - 1]))) end++;
      while (end > v && isSpace(b[end - 1])) end--;
      value = b.slice(v, end);
    }
    if (value.length === 0) {
      report(line, "empty value", { name });
      continue;
    }
    if (hasControl(value)) {
      value.fill(0);
      report(line, "the value holds a control character or a line break", { name });
      continue;
    }
    const earlier = entries.get(name);
    if (earlier) {
      earlier.value.fill(0);
      entries.delete(name);
      report(earlier.line, `${name} is set again on line ${line}; the last one wins`, { name });
    }
    entries.set(name, { name, value, line });
  }
  // Bytes the parser encoded itself are zeroed; the caller zeroes its own.
  if (typeof input === "string") src.fill(0);
  diagnostics.sort((a, b) => a.line - b.line);
  return { entries: [...entries.values()], diagnostics };
}

// wipe zeroes every entry's value.
export function wipe(entries) {
  for (const e of entries) e.value.fill(0);
}

// The preset each known environment variable name holds a key for: the names
// pydantic-ai's providers and each provider's SDK read. The cohere SDK also
// accepts COHERE_API_KEY (cohere/client.py), and huggingface_hub
// HUGGING_FACE_HUB_TOKEN (utils/_auth.py), beside the names pydantic-ai reads.
const PRESET_BY_ENV = new Map([
  ["OPENAI_API_KEY", "openai"],
  ["ANTHROPIC_API_KEY", "anthropic"],
  // Claude Code reads the token `claude setup-token` makes from
  // CLAUDE_CODE_OAUTH_TOKEN (code.claude.com/docs/en/authentication).
  ["CLAUDE_CODE_OAUTH_TOKEN", "claude-code"],
  ["GEMINI_API_KEY", "gemini"],
  ["GOOGLE_API_KEY", "gemini"],
  ["GROQ_API_KEY", "groq"],
  ["MISTRAL_API_KEY", "mistral"],
  ["CO_API_KEY", "cohere"],
  ["COHERE_API_KEY", "cohere"],
  ["OPENROUTER_API_KEY", "openrouter"],
  ["HF_TOKEN", "huggingface"],
  ["HUGGING_FACE_HUB_TOKEN", "huggingface"],
  ["DEEPSEEK_API_KEY", "deepseek"],
  ["CEREBRAS_API_KEY", "cerebras"],
  ["FIREWORKS_API_KEY", "fireworks"],
  ["TOGETHER_API_KEY", "together"],
  // DeepInfra's docs, its SDKs and LiteLLM read DEEPINFRA_API_KEY;
  // langchain-deepinfra reads DEEPINFRA_API_TOKEN.
  ["DEEPINFRA_API_KEY", "deepinfra"],
  ["DEEPINFRA_API_TOKEN", "deepinfra"],
  ["MOONSHOTAI_API_KEY", "moonshotai"],
  // Moonshot's docs name MOONSHOT_API_KEY (platform.kimi.ai/docs/get-your-api-key).
  ["MOONSHOT_API_KEY", "moonshotai"],
  ["XAI_API_KEY", "xai"],
  ["ZAI_API_KEY", "zai"],
  // Goose reads ZAI_CODING_PLAN_API_KEY, Z.ai's Vision MCP Z_AI_API_KEY
  // (@z_ai/mcp-server 0.1.6 loadEnvironmentConfig); other ZAI_CODING_PLAN_
  // names map by PRESET_BY_PREFIX.
  ["ZAI_CODING_PLAN_API_KEY", "zai-coding-plan"],
  ["Z_AI_API_KEY", "zai-coding-plan"],
  ["MINIMAX_API_KEY", "minimax"],
  // typesafe-sdk and pydantic-ai's TypeSafeProvider read TYPESAFE_API_KEY.
  ["TYPESAFE_API_KEY", "typesafe"],
  // pydantic-ai's gateway provider reads PYDANTIC_AI_GATEWAY_API_KEY, then
  // PAIG_API_KEY (providers/gateway.py). A second key people keep beside it,
  // such as PYDANTIC_AI_GATEWAY_API_KEY_PROD_US, pairs by its suffix.
  ["PYDANTIC_AI_GATEWAY_API_KEY", "pydantic-ai-gateway"],
  ["PAIG_API_KEY", "pydantic-ai-gateway"],
  // Refuseless's docs, LiteLLM, models.dev and oh-my-pi read REFUSELESS_API_KEY.
  ["REFUSELESS_API_KEY", "refuseless"],
  // orcarouter-ai-sdk-provider, @orcarouter/mcp and models.dev read ORCAROUTER_API_KEY.
  ["ORCAROUTER_API_KEY", "orcarouter"],
  // The logfire SDK reads LOGFIRE_TOKEN, a write token; logfire-mcp reads
  // LOGFIRE_READ_TOKEN.
  ["LOGFIRE_TOKEN", "logfire"],
  ["LOGFIRE_READ_TOKEN", "logfire-read"],
  ["TAVILY_API_KEY", "tavily"],
  // The tinify SDK reads no variable; its README uses TINIFY_KEY.
  ["TINIFY_KEY", "tinify"],
  ["PINECONE_API_KEY", "pinecone"],
  // elevenlabs-python reads ELEVENLABS_API_KEY (core/client_wrapper.py).
  ["ELEVENLABS_API_KEY", "elevenlabs"],
  // wrangler reads CLOUDFLARE_API_TOKEN, then CF_API_TOKEN (env-vars.ts).
  ["CLOUDFLARE_API_TOKEN", "cloudflare"],
  ["CF_API_TOKEN", "cloudflare"],
  // The Railway CLI sends RAILWAY_TOKEN as a project token and
  // RAILWAY_API_TOKEN as a workspace or account token (src/config.rs).
  ["RAILWAY_API_TOKEN", "railway"],
  ["RAILWAY_TOKEN", "railway-project"],
  // flyctl reads FLY_ACCESS_TOKEN, then FLY_API_TOKEN (internal/config/config.go).
  ["FLY_ACCESS_TOKEN", "fly"],
  ["FLY_API_TOKEN", "fly"],
  // hcloud reads HCLOUD_TOKEN (internal/state/config/options.go).
  ["HCLOUD_TOKEN", "hetzner-cloud"],
  // Bolt reads SLACK_BOT_TOKEN.
  ["SLACK_BOT_TOKEN", "slack"],
  ["SLACK_USER_TOKEN", "slack-user"],
  // session-syncer's admin client reads SS_BROKER_ADMIN_TOKEN.
  ["SS_BROKER_ADMIN_TOKEN", "ss-broker"],
  ["TS_API_KEY", "tailscale"],
  // @polar-sh/cli reads POLAR_ACCESS_TOKEN in production and the sandbox; an
  // import takes the gated-by-ask production preset.
  ["POLAR_ACCESS_TOKEN", "polar"],
  // vultr-cli (cmd/root.go) and terraform-provider-vultr (vultr/provider.go) read VULTR_API_KEY.
  ["VULTR_API_KEY", "vultr"],
  // e2b-dev/E2B connectionConfig.ts, connection_config.py and cli/src/api.ts read E2B_API_KEY.
  ["E2B_API_KEY", "e2b"],
  // fal-client and @fal-ai/client read FAL_KEY.
  ["FAL_KEY", "fal"],
  // Vercel CLI and REST API clients read VERCEL_TOKEN.
  ["VERCEL_TOKEN", "vercel"],
  // PlanetScale service tokens: paired from PLANETSCALE_SERVICE_TOKEN_ID and
  // PLANETSCALE_SERVICE_TOKEN into <id>:<token> (pairPlanetScale).
  ["PLANETSCALE_SERVICE_TOKEN", "planetscale"],
  ["PLANETSCALE_SERVICE_TOKEN_ID", "planetscale"],
  // ScrapeCreators clients read SCRAPECREATORS_API_KEY.
  ["SCRAPECREATORS_API_KEY", "scrapecreators"],
  // Agent37 workspace API keys read AGENT37_API_KEY across control and exec hosts.
  ["AGENT37_API_KEY", "agent37"],
  // Fish Audio SDKs and API docs read FISH_API_KEY.
  ["FISH_API_KEY", "fishaudio"],
  // Scaleway CLI and SDKs read SCW_SECRET_KEY (X-Auth-Token); SCW_ACCESS_KEY is public for Object Storage.
  ["SCW_SECRET_KEY", "scaleway"],
  // Pydantic AI MetaProvider and Meta Model API clients read META_API_KEY.
  ["META_API_KEY", "meta"],
  // npm's docs name NPM_TOKEN; actions/setup-node's .npmrc reads
  // NODE_AUTH_TOKEN and bun publish NPM_CONFIG_TOKEN.
  ["NPM_TOKEN", "npm"],
  ["NODE_AUTH_TOKEN", "npm"],
  ["NPM_CONFIG_TOKEN", "npm"],
  // uv publish and twine. A token for TestPyPI goes by the same names; only
  // the host tells them apart, so a name alone maps to PyPI.
  ["UV_PUBLISH_TOKEN", "pypi"],
  ["TWINE_PASSWORD", "pypi"],
  ["CARGO_REGISTRY_TOKEN", "crates-io"],
  ["GH_TOKEN", "github"],
  ["GITHUB_TOKEN", "github"],
  // The name GitHub's MCP server reads (github-mcp-server
  // cmd/github-mcp-server/main.go).
  ["GITHUB_PERSONAL_ACCESS_TOKEN", "github"],
  // An AWS key pair, joined from one source (pairAws). The AWS SDKs read
  // these two names (docs.aws.amazon.com/sdkref/latest/guide/feature-static-credentials.html).
  ["AWS_ACCESS_KEY_ID", "aws"],
  ["AWS_SECRET_ACCESS_KEY", "aws"],
]);

// Presets whose hosts credential.put_many refuses (D134, C58): each key is
// stored on its own with credential.put, which gives it the preset's gate.
const SINGLE_ONLY = new Set(["github", "cloudflare", "railway", "railway-project", "fly", "hetzner-cloud", "slack", "slack-user", "polar", "google-workspace", "ss-broker"]);

// Keys no agent should reach even through the proxy process, and why: no preset
// takes them and the import refuses to store them.
const REFUSED_BY_ENV = new Map([
  // xAI's Management API creates, rotates and deletes API keys and reads
  // and changes billing (docs.x.ai/developers/rest-api-reference/management).
  ["XAI_MANAGEMENT_KEY", "an xAI management key: it creates, rotates and deletes API keys and manages billing"],
  // Cloudflare's global API key carries every permission of its user, and
  // Cloudflare advises against it (developers.cloudflare.com/fundamentals/api/get-started/keys/).
  // Wrangler and cf read CF_API_KEY as its legacy name (workers-auth credentials.ts).
  ["CLOUDFLARE_API_KEY", "a Cloudflare global API key: it holds every permission of its user, so give an agent an API token instead"],
  ["CF_API_KEY", "a Cloudflare global API key: it holds every permission of its user, so give an agent an API token instead"],
]);

// Names that hold a base URL whose host takes the place of a preset's hosts
// (the preset's host_env). pydantic-ai's gateway provider reads
// PYDANTIC_AI_GATEWAY_BASE_URL, then PAIG_BASE_URL (providers/gateway.py);
// typesafe-sdk reads TYPESAFE_BASE_URL (constants.py); @orcarouter/mcp reads
// ORCAROUTER_BASE_URL.
const HOST_BY_ENV = new Map([
  ["PYDANTIC_AI_GATEWAY_BASE_URL", "pydantic-ai-gateway"],
  ["PAIG_BASE_URL", "pydantic-ai-gateway"],
  ["TYPESAFE_BASE_URL", "typesafe"],
  ["ORCAROUTER_BASE_URL", "orcarouter"],
]);

// A name {name}{suffix}, where {name} is a key or base URL name above and the
// suffix is one or more _-parts of letters and digits, pairs with {name}: it
// maps to the same preset, and a key name reads the base URL name with the
// same suffix (hostFor in app.js), as PYDANTIC_AI_GATEWAY_API_KEY_STAGING
// reads PYDANTIC_AI_GATEWAY_BASE_URL_STAGING. The longest name wins. AWS key
// names never pair, since pairAws joins only the exact names, and neither does
// a key name that ends as a setting or a path does: HF_TOKEN_PATH
// (huggingface_hub) names a file, not a second token.
const SUFFIX = /^(?:_[A-Za-z0-9]+)+$/;
const PATH_SUFFIXES = ["_PATH", "_FILE"];

function pairedName(map, name) {
  let base = "";
  for (const [k, preset] of map) {
    if (preset !== AWS_PRESET && preset !== PLANETSCALE_PRESET && k.length > base.length && name.startsWith(k) && SUFFIX.test(name.slice(k.length))) base = k;
  }
  return base;
}

// A key name {prefix}{rest}, rest being _-parts of letters and digits, maps
// to the prefix's preset unless it ends as a setting or a path does: Z.ai
// Coding Plan keys go by names such as ZAI_CODING_PLAN_BACKUP_KEY
// (import-and-mint.md §2).
const PRESET_BY_PREFIX = new Map([["ZAI_CODING_PLAN_", "zai-coding-plan"]]);

const keyKind = (preset) => ({ kind: SINGLE_ONLY.has(preset) ? "single" : "bulk", preset });

// REGISTRY_ENTRIES maps the entries scro key import names in a package
// registry's config file (docs/intake.md §2) to the preset of the registry
// and the placeholder name the credential takes.
const REGISTRY_ENTRIES = new Map([
  ["[registry.npmjs.org] _authToken", { preset: "npm", env: "NPM_TOKEN" }],
  ["[pypi] password", { preset: "pypi", env: "TWINE_PASSWORD" }],
  ["[testpypi] password", { preset: "testpypi", env: "TWINE_PASSWORD" }],
  ["[registry] token", { preset: "crates-io", env: "CARGO_REGISTRY_TOKEN" }],
]);

// entryEnv is the placeholder name the value of an intake entry answers to: a
// registry entry's (REGISTRY_ENTRIES), else the entry's own name.
export const entryEnv = (name) => (REGISTRY_ENTRIES.get(name) || { env: name }).env;

// presetForEnv maps an environment variable name, case-sensitive, or a
// registry entry's name (REGISTRY_ENTRIES), to
// {kind: "bulk", preset}, {kind: "single", preset} for a preset only
// credential.put may store, {kind: "host", preset} for a base URL that sets a
// preset's host, {kind: "refuse", reason} for a key that must not be stored,
// or {kind: "unmapped"}. A paired name's result also carries its suffix,
// e.g. {kind: "bulk", preset: "openai", suffix: "_BACKUP"}.
export function presetForEnv(name) {
  if (REFUSED_BY_ENV.has(name)) return { kind: "refuse", reason: REFUSED_BY_ENV.get(name) };
  if (HOST_BY_ENV.has(name)) return { kind: "host", preset: HOST_BY_ENV.get(name) };
  if (PRESET_BY_ENV.has(name)) return keyKind(PRESET_BY_ENV.get(name));
  if (REGISTRY_ENTRIES.has(name)) return keyKind(REGISTRY_ENTRIES.get(name).preset);
  const host = pairedName(HOST_BY_ENV, name);
  if (host) return { kind: "host", preset: HOST_BY_ENV.get(host), suffix: name.slice(host.length) };
  const upper = name.toUpperCase();
  if ([...SETTING_SUFFIXES, ...PATH_SUFFIXES].some((s) => upper.endsWith(s))) return { kind: "unmapped" };
  const key = pairedName(PRESET_BY_ENV, name);
  if (key) return { ...keyKind(PRESET_BY_ENV.get(key)), suffix: name.slice(key.length) };
  for (const [prefix, preset] of PRESET_BY_PREFIX) {
    if (name.startsWith(prefix) && SUFFIX.test(`_${name.slice(prefix.length)}`)) return keyKind(preset);
  }
  return { kind: "unmapped" };
}

// Names that hold a secret end in one of these, whatever else they hold.
const SECRET_SUFFIXES = ["_KEY", "_TOKEN", "_SECRET", "_PASSWORD", "_PASS", "_PAT", "_CREDENTIAL", "_CREDENTIALS"];

// Names that hold a local setting: where a tool on the agent machine runs or
// what it calls, never what proves who calls.
const SETTING_SUFFIXES = [
  "_REGION", "_REGION_NAME", "_LOCATION", "_ZONE", "_PROJECT", "_PROJECT_ID", "_PROFILE",
  "_BUCKET", "_BUCKET_NAME", "_ENDPOINT", "_BASE_URL", "_URL", "_HOST", "_PORT",
  "_MODEL", "_ENV", "_ENVIRONMENT", "_DEBUG", "_LOG_LEVEL", "_TIMEOUT", "_VERSION", "_DIR",
  // An account id names whose account a tool calls, e.g. CLOUDFLARE_ACCOUNT_ID.
  "_ACCOUNT_ID",
];
const SETTING_NAMES = new Set([
  "AWS_DEFAULT_REGION", "AWS_REGION", "AWS_PROFILE", "GOOGLE_CLOUD_PROJECT", "GOOGLE_CLOUD_LOCATION",
  "NODE_ENV", "ENV", "ENVIRONMENT", "DEBUG", "LOG_LEVEL", "HOST", "PORT", "TZ", "LANG", "CI",
  "PYTHONPATH", "PYTHONUNBUFFERED", "PYTHONDONTWRITEBYTECODE",
]);

// holdsUserinfo reports whether value is a URL with a user name or password,
// `scheme://user:pass@host`, as a database URL often is.
function holdsUserinfo(value) {
  for (let i = 0; i + 2 < value.length; i++) {
    if (value[i] !== 0x3a || value[i + 1] !== SLASH || value[i + 2] !== SLASH) continue;
    for (let p = i + 3; p < value.length && value[p] !== SLASH && value[p] !== 0x3f && value[p] !== HASH; p++) {
      if (value[p] === 0x40) return true;
    }
    return false;
  }
  return false;
}

// classifyEnv sorts one .env entry by its name and, for a setting, its value
// (bytes):
// - {kind: "setting"} for an intake's AWS profile setting entry, [name]
//   region (docs/intake.md §2), whatever its value: profileRegions reads it;
// - presetForEnv's {kind: "refuse", reason} for a key it names as not for
//   agents, with the provider's own reason;
// - {kind: "refuse", reason}: a management key, a name holding ADMIN or
//   MANAGEMENT with a secret suffix or a preset's key name, paired ones among
//   them; it can create or manage other keys, so it is never imported,
//   whatever preset its name maps to;
// - presetForEnv's {kind: "bulk" | "single" | "host", preset};
// - {kind: "unmapped"}: a name with a secret suffix, or any other name not
//   known as a setting, since an unknown name may hold a secret;
// - {kind: "setting"}: a local setting, by suffix or well-known name, unless
//   its value is a URL with a user name or password.
// Names compare upper-cased. A name that is both a secret and a setting by its
// suffixes is a secret: a wrong guess then lists a setting as a secret, never
// a secret as a setting.
const MANAGEMENT = "a management key: it can create or manage other keys";

export function classifyEnv(name, value) {
  if (PROFILE_REGION.test(name)) return { kind: "setting" };
  const upper = name.toUpperCase();
  const secret = SECRET_SUFFIXES.some((s) => upper.endsWith(s));
  const m = presetForEnv(name);
  if (m.kind === "refuse") return m;
  const key = secret || m.kind === "bulk" || m.kind === "single";
  if (key && (upper.includes("ADMIN") || upper.includes("MANAGEMENT"))) return { kind: "refuse", reason: MANAGEMENT };
  if (m.kind !== "unmapped" || secret) return m;
  const setting = SETTING_NAMES.has(upper) || SETTING_SUFFIXES.some((s) => upper.endsWith(s));
  if (setting && !holdsUserinfo(value)) return { kind: "setting" };
  return { kind: "unmapped" };
}

const BASE_URL = /^https:\/\/([A-Za-z0-9.-]{1,253})(?::443)?(?:\/[!-~]*)?$/;
const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

// baseUrlHost reads the host of a base URL, the bytes of a .env value:
// {host} for an https URL whose host is a DNS name of two or more labels, on
// the default port and with no user info; else {reason}.
export function baseUrlHost(value) {
  const m = BASE_URL.exec(new TextDecoder().decode(value));
  if (!m) return { reason: "not an https URL with a host name and no port" };
  const host = m[1].toLowerCase();
  const labels = host.split(".");
  if (labels.length < 2 || !labels.every((l) => LABEL.test(l)) || /^[0-9]+$/.test(labels[labels.length - 1])) {
    return { reason: "the URL's host is not a DNS name" };
  }
  return { host };
}

// askMember is the member ask of a credential's rules, absent when it has none.
export const askMember = (ask) => (ask && ask.length ? { ask } : {});

// rehost returns preset p's allow, ask and deny rules and injection with every
// host replaced by host, each rule once. It throws when p's injections differ
// between its hosts, since one host then has no single injection.
export function rehost(p, host) {
  const once = (rules) => [...new Map(rules.map((r) => [JSON.stringify([r.methods, r.path]), { ...r, host }])).values()];
  if (new Set(p.inject.map((i) => `${i.scheme} ${i.name || ""}`)).size !== 1) throw new Error(`${p.name} injects differently per host`);
  const { scheme, name } = p.inject[0];
  return { allow: once(p.allow), ...askMember(once(p.ask || [])), deny: once(p.deny), inject: [name ? { host, scheme, name } : { host, scheme }] };
}

function sameBytes(a, b) {
  return a.length === b.length && a.every((c, i) => c === b[i]);
}

// ---- the preset pydantic-ai-gateway: the region in a key ----

// A Pydantic AI Gateway key names its region, pylf_v{n}_{region}_…, and with
// no base URL set pydantic-ai sends it to that region's host
// (providers/gateway.py, _infer_base_url): a region starting with staging to
// gateway.pydantic.info, any other to gateway-{region}.pydantic.dev.
export const GATEWAY_PRESET = "pydantic-ai-gateway";
const STAGING_HOST = "gateway.pydantic.info";
const REGION_HOST = /^gateway-([a-z]+)\.pydantic\.dev$/;
const PYLF_V = [0x70, 0x79, 0x6c, 0x66, 0x5f, 0x76];
const UNDERSCORE = 0x5f;
const isDigit = (c) => c >= 0x30 && c <= 0x39;
const isLower = (c) => c >= 0x61 && c <= 0x7a;
const isKeyByte = (c) => isDigit(c) || isLower(c) || (c >= 0x41 && c <= 0x5a) || c === UNDERSCORE || c === 0x2d;

const regionHost = (region) => (region.startsWith("staging") ? STAGING_HOST : `gateway-${region}.pydantic.dev`);

// gatewayKeyHost returns the host a Pydantic AI Gateway key, as bytes, names
// by its region, as _infer_base_url reads it, or null for a key that names
// none. Only the region, which every key of that region starts with, leaves
// the bytes.
export function gatewayKeyHost(value) {
  if (!PYLF_V.every((c, i) => value[i] === c)) return null;
  let i = PYLF_V.length;
  while (isDigit(value[i])) i++;
  if (i === PYLF_V.length || value[i] !== UNDERSCORE) return null;
  const start = ++i;
  while (isLower(value[i])) i++;
  if (i === start || value[i] !== UNDERSCORE || i + 1 === value.length) return null;
  for (let p = i + 1; p < value.length; p++) if (!isKeyByte(value[p])) return null;
  const host = regionHost(String.fromCharCode(...value.subarray(start, i)));
  return LABEL.test(host.split(".")[0]) ? host : null;
}

// gatewayRegion is the region whose key pydantic-ai sends to host, or null
// for a host no region names.
export function gatewayRegion(host) {
  if (typeof host !== "string") return null;
  let h = host.trim().toLowerCase();
  const colon = h.lastIndexOf(":");
  if (colon >= 0 && h.indexOf(":") === colon) h = h.slice(0, colon);
  h = h.replace(/\.+$/, "");
  if (h === STAGING_HOST) return "staging";
  const m = REGION_HOST.exec(h);
  return m && !m[1].startsWith("staging") ? m[1] : null;
}

// gatewayPlaceholder is the placeholder value of a credential whose hosts are
// one region's gateway host: pylf_v1_{region}_scro, from which pydantic-ai
// infers that host as it does from a real key. Else null.
export function gatewayPlaceholder(hosts) {
  const regions = new Set(hosts.map(gatewayRegion));
  return regions.size === 1 && !regions.has(null) ? `pylf_v1_${[...regions][0]}_scro` : null;
}

// KEY_SUFFIXES are the endings a credential id from a key name drops.
const KEY_SUFFIXES = ["_API_KEY", "_KEY", "_TOKEN"];

// keyNameId is the credential id of a second key for a preset
// (import-and-mint.md §2): its name lowercased, without its key suffix, each
// _ a -, as the D67 credential id rule takes it: ZAI_CODING_PLAN_BACKUP_KEY
// is zai-coding-plan-backup. "" when nothing is left.
export function keyNameId(name) {
  const suffix = KEY_SUFFIXES.find((x) => name.toUpperCase().endsWith(x)) || "";
  return name.slice(0, name.length - suffix.length).toLowerCase().replace(/_/g, "-").replace(/^[^a-z0-9]+/, "").slice(0, 64);
}

// uniqueId returns id, or, when ids holds it or it is empty, the first of
// {id or base}-2, -3, … that ids lacks, cut to the credential id's 64.
function uniqueId(id, base, ids) {
  if (id && !ids.has(id)) return id;
  for (let n = 2; ; n++) {
    const tail = `-${n}`;
    const next = `${(id || base).slice(0, 64 - tail.length)}${tail}`;
    if (!ids.has(next)) return next;
  }
}

// importFolder is the folder a .env import stores its credentials in
// (import-and-mint.md §3): folder-{n}, one more than the highest folder-{n}
// of folders, from 1.
export function importFolder(folders) {
  const n = folders.map((f) => /^folder-([0-9]{1,9})$/.exec(f)).filter(Boolean).map((m) => Number(m[1]));
  return `folder-${Math.max(0, ...n) + 1}`;
}

// JWT_PLACEHOLDER_* matches proxy/internal/store/placeholder.go verbatim:
// base64url of {"alg":"none","typ":"JWT"} and {"sub":"0","iat":0,"exp":4102444800}.
export const JWT_PLACEHOLDER_HEADER = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0";
export const JWT_PLACEHOLDER_PAYLOAD = "eyJzdWIiOiIwIiwiaWF0IjowLCJleHAiOjQxMDI0NDQ4MDB9";
export const JWT_PLACEHOLDER_PREFIX = `${JWT_PLACEHOLDER_HEADER}.${JWT_PLACEHOLDER_PAYLOAD}.`;

// Presets whose client parser or protocol disambiguation forbids JWT-shaped
// placeholders (matches proxy/internal/presets/presets.go).
export const JWT_INCOMPATIBLE_PRESETS = new Set([
  "aws",
  "cloudflare-r2",
  "slack",
  "slack-user",
  "mcp",
  "mcp-oauth",
  "pydantic-ai-gateway",
]);

export const supportsJwtPlaceholder = (presetName) => Boolean(presetName) && !JWT_INCOMPATIBLE_PRESETS.has(presetName);

// isJwtPlaceholder reports whether p is a valid three-segment JWT-shaped
// placeholder using the canonical header and payload prefix.
export function isJwtPlaceholder(p) {
  if (typeof p !== "string" || !p.startsWith(JWT_PLACEHOLDER_PREFIX)) return false;
  const tail = p.slice(JWT_PLACEHOLDER_PREFIX.length);
  return tail.length > 0 && !tail.includes(".") && /^[A-Za-z0-9_.-]{1,256}$/.test(p) && (p.includes("scro") || p.includes("cram"));
}

// credentialPlaceholder is the placeholder the vault page gives a
// credential (import-and-mint.md §1): {part}-{id}, part being its preset's
// placeholder or gatewayPlaceholder's, e.g. scro-openai or
// pylf_v1_eu_scro-pydantic-ai-gateway. After a gateway region pydantic-ai
// reads only A-Z, a-z, 0-9, _ and - (gatewayKeyHost), so there the id's dots
// become dashes. When format is "jwt", wraps the base placeholder as the third
// dot-separated segment of an unsigned JWT shell, replacing dots with dashes so
// the result always has exactly three segments and padding the third segment to
// a multiple of four characters with "-AA" (len%4==1), "-A" (len%4==2), or "-"
// (len%4==3) so all three segments are canonical RFC 4648 §3.5 base64url with
// zero unused trailing pad bits while preserving marker word boundaries.
export function credentialPlaceholder(part, id, format = "") {
  const base = `${part}-${part.startsWith("pylf_v") ? id.replace(/\./g, "-") : id}`;
  if (format !== "jwt") return base;
  if (base.startsWith(JWT_PLACEHOLDER_PREFIX)) {
    throw new Error("placeholder base is already JWT-formatted");
  }
  let tail = base.replace(/\./g, "-");
  switch (tail.length % 4) {
    case 1: tail += "-AA"; break;
    case 2: tail += "-A"; break;
    case 3: tail += "-"; break;
  }
  return `${JWT_PLACEHOLDER_PREFIX}${tail}`;
}

// planImport sorts parsed entries by classifyEnv into what credential.put_many
// can store and what it leaves. Names that map to one bulk preset with the
// same value become one credential. A preset with one value gets the id of
// the preset's name. A preset whose names hold different values gets one
// credential per value (import-and-mint.md §2): the value under the
// preset's own key name, the first in the name list that maps to it exactly,
// keeps the preset's name as id, and every other gets keyNameId of its first
// name, made unique among the plan's ids. An AWS key pair becomes one
// credential with id aws, its value joined by pairAws, and the regions
// AWS_REGION and AWS_DEFAULT_REGION name; a pair pairAws refuses is unmapped
// with its reason. A Pydantic AI Gateway credential whose key names its
// region carries keyHost, that region's host (gatewayKeyHost). A base URL
// that sets a preset's host is a local setting too. It returns {credentials:
// [{id, preset, names, lines, value, regions?, keyHost?}], single: [{name,
// preset, line}], refused: [{name, line, reason}], unmapped: [{name, line,
// reason?}], settings: [{name, line}], hosts: [{name, preset, line, host} or
// {name, preset, line, reason}]}, credentials by preset, the one with the
// preset's id first, names sorted, the rest in entry order.
export function planImport(entries) {
  const byPreset = new Map();
  const single = [];
  const refused = [];
  const unmapped = [];
  const settings = [];
  const hosts = [];
  const aws = pairAws(entries);
  const pscale = pairPlanetScale(aws.rest);
  for (const l of aws.listed) unmapped.push({ name: l.entry.name, line: l.entry.line, reason: l.reason });
  for (const l of pscale.listed) unmapped.push({ name: l.entry.name, line: l.entry.line, reason: l.reason });
  for (const e of pscale.rest) {
    const m = classifyEnv(e.name, e.value);
    if (m.kind === "refuse") refused.push({ name: e.name, line: e.line, reason: m.reason });
    else if (m.kind === "unmapped") unmapped.push({ name: e.name, line: e.line });
    else if (m.kind === "setting") settings.push({ name: e.name, line: e.line });
    else if (m.kind === "single") single.push({ name: e.name, preset: m.preset, line: e.line });
    else if (m.kind === "host") {
      hosts.push({ name: e.name, preset: m.preset, line: e.line, ...baseUrlHost(e.value) });
      settings.push({ name: e.name, line: e.line });
    } else byPreset.set(m.preset, [...(byPreset.get(m.preset) ?? []), e]);
  }
  const credentials = [];
  for (const pair of aws.pairs) {
    const regions = [...new Set(["AWS_REGION", "AWS_DEFAULT_REGION"].map((n) => entries.find((e) => e.name === n)).filter(Boolean).map((e) => new TextDecoder().decode(e.value)))];
    credentials.push({ id: AWS_PRESET, preset: AWS_PRESET, names: pair.entries.map((e) => e.name), lines: pair.entries.map((e) => e.line), value: pair.value, regions });
  }
  for (const pair of pscale.pairs) {
    credentials.push({ id: PLANETSCALE_PRESET, preset: PLANETSCALE_PRESET, names: pair.entries.map((e) => e.name), lines: pair.entries.map((e) => e.line), value: pair.value });
  }
  const ids = new Set(credentials.map((c) => c.id));
  const own = [...PRESET_BY_ENV.keys()];
  const rank = (g) => Math.min(...g.map((e) => (own.includes(e.name) ? own.indexOf(e.name) : own.length)));
  for (const preset of [...byPreset.keys()].sort()) {
    const groups = [];
    for (const e of byPreset.get(preset).sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const g = groups.find((x) => sameBytes(x[0].value, e.value));
      if (g) g.push(e);
      else groups.push([e]);
    }
    // The group under the preset's own key name first; the rest by name.
    if (groups.length > 1) groups.sort((a, b) => rank(a) - rank(b) || (a[0].name < b[0].name ? -1 : 1));
    groups.forEach((group, i) => {
      const id = uniqueId(i === 0 && (groups.length === 1 || rank(group) < own.length) ? preset : keyNameId(group[0].name), preset, ids);
      ids.add(id);
      const keyHost = preset === GATEWAY_PRESET ? gatewayKeyHost(group[0].value) : null;
      credentials.push({ id, preset, names: group.map((e) => e.name), lines: group.map((e) => e.line), value: group[0].value, ...(keyHost ? { keyHost } : {}) });
    });
  }
  return { credentials, single, refused, unmapped, settings, hosts };
}

// ---- the preset aws: its key pair ----

const AWS_PRESET = "aws";
// The placeholder name each part of an AWS key pair answers to, the preset
// aws's env, and the names a .env file holds them under.
export const AWS_ENV = { id: "AWS_ACCESS_KEY_ID", secret: "AWS_SECRET_ACCESS_KEY" };
const DOTENV_PARTS = new Map([["AWS_ACCESS_KEY_ID", "id"], ["AWS_SECRET_ACCESS_KEY", "secret"], ["AWS_SESSION_TOKEN", "token"]]);
// An intake's ~/.aws profile entries (docs/intake.md §2).
const PROFILE_KEY = /^\[([^\]]+)\] aws_(access_key_id|secret_access_key|session_token)$/;
const PROFILE_PARTS = { access_key_id: "id", secret_access_key: "secret", session_token: "token" };
// An intake's AWS profile setting entry: the profile's region, never sealed.
const PROFILE_REGION = /^\[([^\]]+)\] region$/;
const COLON = 0x3a;
const ASIA = [0x41, 0x53, 0x49, 0x41];

// awsPart says which part of an AWS key pair an entry name holds, with the
// profile it belongs to ("" in a .env file), or null.
function awsPart(name) {
  if (DOTENV_PARTS.has(name)) return { profile: "", part: DOTENV_PARTS.get(name) };
  const m = PROFILE_KEY.exec(name);
  return m ? { profile: m[1], part: PROFILE_PARTS[m[2]] } : null;
}

// pairAws joins each AWS key pair in entries, the .env import's or an
// intake's: the access key id and the secret access key that one source, a
// .env file or one ~/.aws profile of it, holds. A source's key is
// e.source (none for a pasted .env) and the profile. The joined value is the
// preset aws's secret, {access key id}:{secret access key} (proxy
// docs/design/aws-proxy.md §6), new bytes the caller zeroes. A source that
// also holds a session token, lacks one of the two keys, or holds a
// temporary ASIA key id is listed with its reason, never joined: only
// long-term AKIA keys are stored (C31). It returns {pairs: [{source, profile,
// entries: [id entry, secret entry], value}], listed: [{entry, reason}],
// rest}, rest being the entries that hold no AWS key, session tokens among
// them, in entry order.
export function pairAws(entries) {
  const groups = new Map();
  const rest = [];
  for (const e of entries) {
    const k = awsPart(e.name);
    if (!k) {
      rest.push(e);
      continue;
    }
    if (k.part === "token") rest.push(e);
    const key = `${e.source ?? ""}\n${k.profile}`;
    if (!groups.has(key)) groups.set(key, { source: e.source ?? "", profile: k.profile, parts: {} });
    groups.get(key).parts[k.part] = e;
  }
  const pairs = [];
  const listed = [];
  for (const g of groups.values()) {
    const { id, secret, token } = g.parts;
    const keys = [id, secret].filter(Boolean);
    if (!keys.length) continue;
    const tokenName = g.profile ? `aws_session_token in [${g.profile}]` : "AWS_SESSION_TOKEN";
    const missing = !id ? (g.profile ? "aws_access_key_id" : AWS_ENV.id) : !secret ? (g.profile ? "aws_secret_access_key" : AWS_ENV.secret) : null;
    let reason = null;
    if (token) reason = `the source also sets ${tokenName}, so these keys are temporary; only long-term AKIA keys are stored`;
    else if (missing) reason = `the source has no ${missing}, so there is no key pair to store`;
    else if (ASIA.every((c, i) => id.value[i] === c)) reason = "a temporary access key id (ASIA…); only long-term AKIA keys are stored";
    if (reason) {
      for (const e of keys) listed.push({ entry: e, reason });
      continue;
    }
    const value = new Uint8Array(id.value.length + 1 + secret.value.length);
    value.set(id.value);
    value[id.value.length] = COLON;
    value.set(secret.value, id.value.length + 1);
    pairs.push({ source: g.source, profile: g.profile, entries: [id, secret], value });
  }
  return { pairs, listed, rest };
}

// profileRegions reads an intake's [name] region entries into the regions
// that prefill the key pair of profile name, from whichever file each came:
// per profile, the distinct values that pass the region check of p, the
// preset aws, in entry order. A value that fails it prefills nothing.
export function profileRegions(p, entries) {
  const out = new Map();
  for (const e of entries) {
    const m = PROFILE_REGION.exec(e.name);
    if (!m) continue;
    const region = new TextDecoder().decode(e.value);
    if (paramError(p, REGION, region)) continue;
    const regions = out.get(m[1]) || [];
    if (!regions.includes(region)) out.set(m[1], [...regions, region]);
  }
  return out;
}

// ---- the preset planetscale: its service token pair ----

const PLANETSCALE_PRESET = "planetscale";
export const PLANETSCALE_ENV = { id: "PLANETSCALE_SERVICE_TOKEN_ID", secret: "PLANETSCALE_SERVICE_TOKEN" };

// hasColonPair reports whether bytes holds a single ':' with non-empty halves,
// as a combined PlanetScale <SERVICE_TOKEN_ID>:<SERVICE_TOKEN> header value.
function hasColonPair(bytes) {
  const first = bytes.indexOf(COLON);
  return first > 0 && first < bytes.length - 1 && first === bytes.lastIndexOf(COLON);
}

// pairPlanetScale joins PLANETSCALE_SERVICE_TOKEN_ID and
// PLANETSCALE_SERVICE_TOKEN from each source into <id>:<token> (new bytes the
// caller zeroes), or accepts a lone PLANETSCALE_SERVICE_TOKEN that already
// holds <id>:<token>. A bare PLANETSCALE_SERVICE_TOKEN without ':' and no ID,
// a lone PLANETSCALE_SERVICE_TOKEN_ID, or a pair whose halves contain ':' are
// listed with a reason instead of sealing an unusable credential.
export function pairPlanetScale(entries) {
  const groups = new Map();
  const rest = [];
  for (const e of entries) {
    const part = e.name === PLANETSCALE_ENV.id ? "id" : e.name === PLANETSCALE_ENV.secret ? "secret" : null;
    if (!part) {
      rest.push(e);
      continue;
    }
    const key = e.source ?? "";
    if (!groups.has(key)) groups.set(key, { source: key, parts: {} });
    groups.get(key).parts[part] = e;
  }
  const pairs = [];
  const listed = [];
  for (const g of groups.values()) {
    const { id, secret } = g.parts;
    if (id && secret) {
      if (id.value.length === 0 || secret.value.length === 0 || id.value.includes(COLON) || secret.value.includes(COLON)) {
        const reason = "PLANETSCALE_SERVICE_TOKEN_ID and PLANETSCALE_SERVICE_TOKEN must be non-empty without ':' when paired";
        listed.push({ entry: secret, reason }, { entry: id, reason });
        continue;
      }
      const value = new Uint8Array(id.value.length + 1 + secret.value.length);
      value.set(id.value);
      value[id.value.length] = COLON;
      value.set(secret.value, id.value.length + 1);
      pairs.push({ source: g.source, entries: [secret, id], value });
      continue;
    }
    if (secret) {
      if (hasColonPair(secret.value)) {
        pairs.push({ source: g.source, entries: [secret], value: Uint8Array.from(secret.value) });
      } else {
        listed.push({ entry: secret, reason: "the source has no PLANETSCALE_SERVICE_TOKEN_ID, and PLANETSCALE_SERVICE_TOKEN is not in <id>:<token> form" });
      }
      continue;
    }
    if (id) {
      listed.push({ entry: id, reason: "the source has no PLANETSCALE_SERVICE_TOKEN, so there is no service token pair to store" });
    }
  }
  return { pairs, listed, rest };
}

// ---- host templates: a preset's host_params ----

// A host template is a host of a preset that holds host params, each a whole
// label such as {r} in bedrock-runtime.{r}.amazonaws.com, or the start of a
// label before a literal "-" suffix, such as {l} in
// {l}-aiplatform.googleapis.com; the preset's host_params give the pattern
// each value matches. The page fills each
// template in from what the person picks, as the proxy process's
// presets.Preset.Fill does (proxy/docs/testdata/host_templates.json), and
// credential.put sees only real hosts.

// REGION is the host param of a region. A host with no {r} that is another
// template with its {r} label dropped is a global host, which the sigv4 host
// table signs for GLOBAL_REGION only (proxy/internal/sigv4 GlobalRegion).
export const REGION = "r";
export const BUCKET = "b";
export const LOCATION = "l";
export const VAULT = "v";
// HOST is the whole host a person names, dots and all, of the preset
// ss-broker, which runs on a host of its own.
export const HOST = "h";
// ACCOUNT is the Cloudflare account id of the preset cloudflare-r2.
export const ACCOUNT = "a";
const GLOBAL_REGION = "us-east-1";

// The bucket name suffixes S3 reserves for another kind of resource, which
// the proxy process refuses (proxy/internal/sigv4 ReservedBucketSuffixes).
export const RESERVED_BUCKET_SUFFIXES = ["-s3alias", "--ol-s3", ".mrap", "--x-s3", "--table-s3"];

// offerParam is the host param a credential offer's regions fill, as the
// proxy process's presets.Preset.OfferParam: the preset gcp's location {l},
// the preset azure's vault name {v}, the preset ss-broker's host {h}, the
// preset cloudflare-r2's account id {a}, else the preset aws's region {r}.
export const offerParam = (p) => [LOCATION, VAULT, HOST, ACCOUNT].find((param) => p && p.host_params && p.host_params[param]) || REGION;

// paramOf returns the host param a template label names and the literal
// suffix after it, "" or one that starts with "-"; ["", ""] for a literal label.
function paramOf(label) {
  const end = label.indexOf("}");
  if (label.length < 3 || label[0] !== "{" || end < 2) return ["", ""];
  const suffix = label.slice(end + 1);
  if (suffix && (suffix[0] !== "-" || suffix.length < 2 || /[{}]/.test(suffix))) return ["", ""];
  return [label.slice(1, end), suffix];
}

// hasTemplates reports whether preset p's hosts hold host params.
export const hasTemplates = (p) => Boolean(p && p.host_params && Object.keys(p.host_params).length);

// anyHost reports whether preset p's hosts are whatever host a person names:
// its credentials are told by their gate, never by their hosts
// (presets.Preset.AnyHost in Go).
export const anyHost = (p) => Boolean(p && p.host_params && p.host_params[HOST]);

// templateService is a host template's first label that is not a whole host
// param, with a param before its suffix dropped: for the preset aws, its
// service model; for the preset gcp, aiplatform in {l}-aiplatform.googleapis.com.
export function templateService(host) {
  const labels = host.split(".");
  for (const l of labels) {
    const [param, suffix] = paramOf(l);
    if (!param) {
      if (labels.length === 3 && labels[1] === "googleapis" && labels[2] === "com" && (l.startsWith("us-") || l.startsWith("eu-"))) {
        return l.slice(3);
      }
      return l;
    }
    if (suffix) return suffix.slice(1);
  }
  return "";
}

const templates = (p) => [...new Set([...p.allow, ...(p.ask || []), ...p.deny, ...p.inject].map((r) => r.host))];

// presetServices lists the services of p's host templates, in allow order.
export const presetServices = (p) => [...new Set(p.allow.map((r) => templateService(r.host)))];

// paramError says why value is no value of p's host param, or returns null.
export function paramError(p, param, value) {
  const pattern = p.host_params && p.host_params[param];
  if (!pattern || !new RegExp(pattern).test(value)) return "not a value this field takes";
  if (param === HOST && value.length > 253) return "not a value this field takes";
  if (param === BUCKET && RESERVED_BUCKET_SUFFIXES.some((x) => value.toLowerCase().endsWith(x))) return "a suffix S3 reserves for another kind of resource";
  return null;
}

// bind returns the values host, a host name or host:443 in any case, fills
// template with, or null; a host that is the template itself binds {}.
function bind(p, template, host) {
  if (template === `{${HOST}}`) {
    const name = String(host).toLowerCase().replace(/:443$/, "");
    return anyHost(p) && name.length <= 253 && new RegExp(p.host_params[HOST]).test(name) ? { [HOST]: name } : null;
  }
  const tl = template.split(".");
  const hl = String(host).toLowerCase().replace(/:443$/, "").split(".");
  if (tl.length !== hl.length) return null;
  const values = {};
  for (let i = 0; i < tl.length; i++) {
    const [param, suffix] = paramOf(tl[i]);
    if (!param) {
      if (tl[i] !== hl[i]) return null;
      continue;
    }
    const pattern = p.host_params && p.host_params[param];
    if (!hl[i].endsWith(suffix)) return null;
    const v = hl[i].slice(0, hl[i].length - suffix.length);
    if (!pattern || !new RegExp(pattern).test(v)) return null;
    values[param] = v;
  }
  return values;
}

// namesHost reports whether host is one of p's hosts or fills one of its
// templates; never for a preset that takes any host.
export const namesHost = (p, host) => !anyHost(p) && templates(p).some((t) => bind(p, t, host));

// paramValues returns, per host param, the distinct values the hosts of
// rules fill p's templates with, in rule order: the regions and bucket
// names a credential from the preset aws names.
export function paramValues(p, rules) {
  const out = {};
  const all = templates(p);
  for (const r of rules) {
    if (all.some((t) => !t.includes("{") && bind(p, t, r.host))) continue;
    for (const t of all) {
      const values = bind(p, t, r.host);
      if (!values) continue;
      for (const [param, v] of Object.entries(values)) {
        out[param] = out[param] || [];
        if (!out[param].includes(v)) out[param].push(v);
      }
    }
  }
  return out;
}

// namedServices lists the services of p's templates the hosts of rules fill,
// in p's allow order.
export function namedServices(p, rules) {
  const named = new Set(rules.flatMap((r) => templates(p).filter((t) => bind(p, t, r.host)).map(templateService)));
  return presetServices(p).filter((svc) => named.has(svc));
}

function globalForm(p, host) {
  return templates(p).some((t) => {
    const labels = t.split(".");
    const i = labels.indexOf(`{${REGION}}`);
    return i >= 0 && [...labels.slice(0, i), ...labels.slice(i + 1)].join(".") === host;
  });
}

// fillHost returns the hosts template becomes: one per combination of the
// values of the params it holds, none when one has no value. A global host
// becomes itself only when the regions hold GLOBAL_REGION.
function fillHost(p, template, values) {
  if (!template.includes(`{${REGION}}`) && globalForm(p, template) && !(values[REGION] || []).includes(GLOBAL_REGION)) return [];
  let hosts = [""];
  for (const l of template.split(".")) {
    const [param, suffix] = paramOf(l);
    const choices = param ? (values[param] || []).map((v) => v + suffix) : [l];
    hosts = hosts.flatMap((h) => choices.map((c) => (h ? `${h}.${c}` : c)));
  }
  return hosts;
}

// fillPreset returns p's allow, ask and deny rules and injections with every
// host template filled in for values, {param: [value, …]}, on the services
// named, every service when services is null: the rules a credential from p
// holds.
export function fillPreset(p, values, services = null) {
  const keep = (host) => services === null || services.includes(templateService(host));
  const fillRules = (rules) => {
    const out = [];
    const seen = new Set();
    for (const r of rules) {
      if (!keep(r.host)) continue;
      for (const host of fillHost(p, r.host, values)) {
        const key = `${host}\0${(r.methods || []).join(",")}\0${r.path}`;
        if (seen.has(key)) continue;
        seen.add(key);
        out.push({ ...r, host });
      }
    }
    return out;
  };
  const fillInject = (inject) => {
    const out = [];
    const seen = new Set();
    for (const r of inject) {
      if (!keep(r.host)) continue;
      for (const host of fillHost(p, r.host, values)) {
        const key = `${host}\0${r.scheme}\0${r.name || ""}`;
        if (seen.has(key)) continue;
        seen.add(key);
        out.push({ ...r, host });
      }
    }
    return out;
  };
  return { allow: fillRules(p.allow), ...askMember(fillRules(p.ask || [])), deny: fillRules(p.deny), inject: fillInject(p.inject) };
}

// fillSetup returns p's setup lines for credentials whose host params take
// values: a line that holds a param, such as AWS_REGION={r}, is filled when
// the param takes exactly one value. Otherwise it is left out, and left
// names the param with every value it took.
export function fillSetup(p, values) {
  const lines = [];
  const left = new Map();
  for (const line of p.setup || []) {
    let ok = true;
    const filled = line.replace(/\{([a-z]+)\}/g, (m, param) => {
      const v = values[param] || [];
      if (v.length === 1) return v[0];
      ok = false;
      left.set(param, v);
      return m;
    });
    if (ok) lines.push(filled);
  }
  return { lines, left };
}

// ---- the setup lines (D161, D163, C220) ----

// The setup lines are the lines an agent machine's env file holds after its
// HTTPS_PROXY line, for the credentials its token may use. The page prints
// them and proxy/docs/testdata/setup_lines.json pins them with presets.SetupLines.
// GET /v1/setup-lines serves the legacy bundle line for CLI compatibility.

export const DEFAULT_PLACEHOLDER = "scro";
// A placeholder value and a preset's setup line are printed into lines a
// person pastes into a shell; only these shapes are printed, so each line
// stays one assignment whatever the proxy process serves (C106, C-jwt-shaped-placeholders).
export const PLACEHOLDER_VALUE = /^[A-Za-z0-9_.-]{1,256}$/;
export const SETUP_LINE = /^export ([A-Z_][A-Z0-9_]*)=("\$[A-Z_]+"|[A-Za-z0-9_.-]+)$/;
const CREDENTIAL_ID = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const CA_HASH = /^[0-9a-f]{8}$/;

// presetTitle is a served preset's display name.
export const presetTitle = (p) => (p && p.title) || (p && p.name) || "";

// CA lines: the CA bundle, the system roots when available plus the proxy CA,
// written to an exclusive temporary file and renamed into place
// (C-atomic-ca-bundle). Then SSL_CERT_FILE, which gh and httpx read;
// SSL_CERT_DIR with a CA hash, which
// curl checks the proxy listener against (C202); REQUESTS_CA_BUNDLE for
// Python requests; NODE_EXTRA_CA_CERTS; NODE_USE_ENV_PROXY, so Node's fetch
// and https use HTTPS_PROXY, unless the environment already holds a value,
// such as 0 to opt out (C203).
export function caLines(caHash) {
  return [
    'roots=/etc/ssl/certs/ca-certificates.crt; [ -f "$roots" ] || roots=/etc/ssl/cert.pem',
    '(scro_bundle="$HOME/.config/scro/ca-bundle.pem"; scro_ca="$HOME/.config/scro/ca.pem"; scro_t=$(mktemp "$scro_bundle.XXXXXX") && { { { [ ! -r "$roots" ] || cat "$roots"; } && [ -s "$scro_ca" ] && cat "$scro_ca"; } >| "$scro_t" && chmod 644 "$scro_t" && [ ! -d "$scro_bundle" ] && mv -f "$scro_t" "$scro_bundle" || rm -f "$scro_t"; }) || :',
    'export SSL_CERT_FILE="$HOME/.config/scro/ca-bundle.pem"',
    ...(CA_HASH.test(caHash || "") ? ['export SSL_CERT_DIR="$HOME/.config/scro/certs"'] : []),
    'export REQUESTS_CA_BUNDLE="$SSL_CERT_FILE"',
    'export NODE_EXTRA_CA_CERTS="$HOME/.config/scro/ca.pem"',
    'export NODE_USE_ENV_PROXY="${NODE_USE_ENV_PROXY:-1}"',
  ];
}

// serviceRules returns rules without those on Google's token host, which the
// presets gcp, google-workspace and google-search-console share, unless they
// are the only ones (presets.Naming in Go).
export const serviceRules = (allow) => {
  const other = (allow || []).filter((r) => r && bareHost(r.host) !== "oauth2.googleapis.com");
  return other.length ? other : allow || [];
};

// presetsNaming returns the presets that name one of credential c's allow or
// ask hosts, or whose host templates one fills: their setup lines and
// placeholder value apply to it (D163, presets.Of in Go). Railway's two
// presets differ in their injection, as presets without a gate do, and Slack's
// two, which share rules and injection, by c's placeholder (ofSlackKind);
// another gate's presets stay named by host. A credential with the gate of a
// preset that takes any host is of that preset alone.
export const presetsNaming = (presets, c) => {
  const own = c.gate ? (presets || []).filter((p) => anyHost(p) && p.gate === c.gate) : [];
  return own.length ? own : presetsOnHosts(presets, c);
};
const presetsOnHosts = (presets, c) => (presets || []).filter((p) => serviceRules([...(c.allow || []), ...(c.ask || [])]).some((r) => namesHost(p, r.host)) && ((p.gate && p.gate !== "railway") || injectsAs(p, c.inject)) && ofSlackKind(p, c.placeholder));

// SLACK_KIND is what a Slack credential's placeholder starts with: a bot
// token's or a user token's.
const SLACK_KIND = /^xox[bp]-scro/;

// ofSlackKind reports whether a credential with placeholder may be of preset
// p: false only for the Slack preset of the other kind of token than the one
// placeholder starts as (presets.Of in Go).
const ofSlackKind = (p, placeholder) => {
  const kind = SLACK_KIND.exec(placeholder || "");
  return !kind || !SLACK_KIND.test(p.placeholder || "") || p.placeholder.startsWith(kind[0]);
};

// slackTokenProblem says why secret is not the token a Slack credential with
// placeholder holds, or "" (slack.CheckToken in Go).
export function slackTokenProblem(placeholder, secret) {
  if (secret.startsWith("xoxe")) return "This token expires after 12 hours. Leave token rotation off: use an app without it.";
  if (SLACK_KIND.test(secret)) return "This is a placeholder of scro. Paste the token from Slack.";
  const kind = SLACK_KIND.exec(placeholder || "");
  if (/\s/.test(secret)) return "A Slack token holds no space.";
  if (kind ? secret.startsWith(kind[0].slice(0, 5)) : /^xox[bp]-/.test(secret)) return "";
  if (!kind) return "A bot token starts with xoxb-, a user token with xoxp-.";
  return kind[0].startsWith("xoxb") ? "A bot token starts with xoxb-." : "A user token starts with xoxp-.";
}

// injectsAs reports whether preset p injects as inject does on each host
// both name, by scheme and header name: two presets without a gate on one
// host, such as anthropic and claude-code, differ there, and so do
// Railway's two (presets.Naming in Go).
const injectsAs = (p, inject) => (inject || []).every((i) => p.inject.every((q) => bareHost(q.host) !== bareHost(i.host)
  || q.scheme === i.scheme && (q.name || "").toLowerCase() === (i.name || "").toLowerCase()));
const bareHost = (host) => String(host).toLowerCase().replace(/:443$/, "");

// credentialMatches returns the stored credentials in creds matching query in
// any case: by id, service (matching preset title or name, or gate), host
// (skipping a host's last label on a dotless query so "co" does not match
// every ".com" host, as presetMatches does), placeholder name (env names and
// stored placeholder value), folder, or label. An empty query returns creds.
export function credentialMatches(presets, creds, query) {
  const q = String(query || "").trim().toLowerCase();
  if (!q) return creds;
  const hostText = (raw) => {
    const h = String(raw || "").toLowerCase().replace(/:\d+$/, "");
    if (q.includes(".")) return h;
    const dot = h.lastIndexOf(".");
    return dot > 0 ? h.slice(0, dot) : h;
  };
  return creds.filter((c) => {
    const matched = presetsNaming(presets, c);
    const hosts = [...(c.allow || []), ...(c.ask || []), ...(c.deny || []), ...(c.inject || [])].map((r) => hostText(r.host));
    const fields = [
      c.id,
      c.gate,
      c.folder,
      c.label,
      c.placeholder,
      ...(c.env || []),
      ...matched.flatMap((p) => [presetTitle(p), p.name]),
      ...hosts,
    ];
    return fields.some((s) => s && String(s).toLowerCase().includes(q));
  });
}

// skippedGate returns the preset whose gate stored credential c skips, or
// null: c carries no gate, and an allow rule names a host of that preset,
// which gained its gate after c was stored. c keeps working without the gate
// until a Replace or an Edit rules stores it with the gate (C315, C366). A
// key pair, a Google root or an Azure root on such a host never attaches, so
// it skips nothing.
export const skippedGate = (presets, c) => (c.gate ? null
  : (presets || []).find((p) => p.gate && ![AWS_PRESET, "gcp", "google-workspace", "azure"].includes(p.name) && (c.allow || []).some((r) => namesHost(p, r.host))) || null);

// upgradeRules returns the rules a new credential from preset p holds, with
// p's host templates filled from stored credential c's hosts: what a Replace
// or an Edit rules of a credential that skips p's gate stores with the gate,
// in place of the rules stored before it.
export const upgradeRules = (p, c) => (hasTemplates(p) ? fillPreset(p, paramValues(p, c.allow), namedServices(p, c.allow))
  : { allow: p.allow, ...((p.ask || []).length ? { ask: p.ask } : {}), deny: p.deny, inject: p.inject });

const ruleKey = (r) => `${(r.methods || []).map((m) => String(m).toUpperCase()).sort().join(",")} ${ruleHost(r.host)} ${r.path}`;

// presetAskUpdate returns a non-gated preset whose ask rules stored credential
// c does not yet carry (credential-prompts.md §6.2),
// or null. The proxy process never reads a signed deny rule as an ask rule;
// the person applies the preset's updated rules with credential.set_rules.
export const presetAskUpdate = (presets, c) => {
  if (c.gate) return null;
  const have = new Set((c.ask || []).map(ruleKey));
  return (presets || []).find((p) => !p.gate && (p.ask || []).length > 0
    && [...(c.allow || []), ...(c.ask || [])].some((r) => namesHost(p, r.host))
    && p.ask.some((r) => !have.has(ruleKey(r)))) || null;
};

// askRuleShadowsAllow reports whether ask rule a completely shadows allow rule r
// under allowlist.MatchWithAsk precedence (deny > ask > allow): same host,
// every method of r matched by a, and every path of r matched by a.
export function askRuleShadowsAllow(a, r) {
  if (ruleHost(a.host) !== ruleHost(r.host)) return false;
  const askMethods = new Set((a.methods || []).map((m) => String(m).toUpperCase()));
  const allowMethods = (r.methods || []).map((m) => String(m).toUpperCase());
  if (!askMethods.size || !allowMethods.length) return false;
  const methodsCovered = allowMethods.every((m) => {
    if (m === SOCKET_METHOD) return true;
    if (m === "*") return askMethods.has("*");
    return askMethods.has("*") || askMethods.has(m) || (m === "HEAD" && askMethods.has("GET"));
  });
  return methodsCovered && pathCovers(a.path, r.path);
}

// pathCovers reports whether a deny or ask rule's path a matches every path
// that rule path b matches. A "*" in b stands for any text, so only a "*" in a
// takes it.
function pathCovers(a, b) {
  const aSegs = segments(a);
  const aRest = aSegs[aSegs.length - 1] === "**";
  if (aRest) aSegs.pop();
  const bSegs = segments(b);
  const bRest = bSegs[bSegs.length - 1] === "**";
  if (bRest) bSegs.pop();
  if (!aRest && bRest) return false;
  if (aRest ? bSegs.length < aSegs.length : bSegs.length !== aSegs.length) return false;
  return aSegs.every((p, i) => segmentMatches(p, bSegs[i], true));
}

// presetAskUpdateRules builds the credential.set_rules payload for applying
// preset's ask rules to stored credential c: adds missing preset ask rules,
// removes matching deny rules, and removes allow rules completely shadowed by
// the preset's ask rules so stale "not in preset" allow lines disappear.
export function presetAskUpdateRules(c, preset) {
  const presetAsk = preset.ask || [];
  const askKeys = new Set(presetAsk.map(ruleKey));
  const existingAsk = c.ask || [];
  const existingAskKeys = new Set(existingAsk.map(ruleKey));
  const ask = [...existingAsk, ...presetAsk.filter((r) => !existingAskKeys.has(ruleKey(r)))];
  const deny = (c.deny || []).filter((r) => !askKeys.has(ruleKey(r)));
  const storedAllow = c.allow || [];
  const removedAllow = storedAllow.filter((r) => presetAsk.some((a) => askRuleShadowsAllow(a, r)));
  const keptAllow = storedAllow.filter((r) => !presetAsk.some((a) => askRuleShadowsAllow(a, r)));
  // Keep storedAllow if every allow rule would be dropped: credential.set_rules
  // audit validation requires at least one allow rule.
  const allow = keptAllow.length > 0 || storedAllow.length === 0 ? keptAllow : storedAllow;
  return {
    rules: { allow, ...(ask.length ? { ask } : {}), deny, inject: c.inject },
    removedAllow: allow === keptAllow ? removedAllow : [],
  };
}

// ---- the routes rules open (docs/design/websocket.md §3, §8.3) ----

// SOCKET_METHOD is the rule method that names a WebSocket upgrade.
export const SOCKET_METHOD = "WEBSOCKET";

// RULE_METHODS are the methods a rule names: the HTTP methods the proxy
// process forwards, SOCKET_METHOD, and "*" for any HTTP method.
export const RULE_METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", SOCKET_METHOD, "*"];

// unknownMethod returns the first of words, a rule's methods as typed, that
// is none of RULE_METHODS in any case, or null.
export const unknownMethod = (words) => words.find((m) => !RULE_METHODS.includes(m.toUpperCase())) || null;

const FORBIDDEN_PATH_CHARS = new Set(["%", "\\", "?", "#", ";"]);

// rulePathError says why path is not a valid path glob (allowlist.Validate),
// or returns null: "*" may stand anywhere in a segment, "**" only as the
// whole final segment.
export function rulePathError(path) {
  if (typeof path !== "string" || !path.startsWith("/")) return 'path must start with "/"';
  if (path === "/") return null;
  const segs = path.slice(1).split("/");
  for (let i = 0; i < segs.length; i++) {
    const s = segs[i];
    if (s === "") return "path must not contain empty segments or a trailing slash";
    if (s === "." || s === "..") return "path must not contain dot segments";
    if (s === "**") {
      if (i !== segs.length - 1) return '"**" is allowed only as the final segment';
    } else if (s.includes("**")) {
      return '"**" must be a whole segment';
    }
    for (let j = 0; j < s.length; j++) {
      const code = s.charCodeAt(j);
      const ch = s[j];
      if (code <= 0x20 || code >= 0x7f || FORBIDDEN_PATH_CHARS.has(ch)) {
        return `path contains a forbidden character ${JSON.stringify(ch)}`;
      }
    }
  }
  return null;
}

const ruleHost = (host) => String(host).toLowerCase().replace(/:443$/, "");
const segments = (path) => path.split("/").filter(Boolean);

// globMatches reports whether pattern, each "*" of which takes zero or more
// characters, takes all of s, as allowlist.globMatches does: without
// backtracking.
export function globMatches(pattern, s) {
  const parts = pattern.split("*");
  if (parts.length === 1) return pattern === s;
  const first = parts.shift();
  const last = parts.pop();
  if (s.length < first.length + last.length || !s.startsWith(first) || !s.endsWith(last)) return false;
  const end = s.length - last.length;
  let at = first.length;
  for (const part of parts) {
    const i = s.indexOf(part, at);
    if (i < 0 || i + part.length > end) return false;
    at = i + part.length;
  }
  return true;
}

// segmentMatches compares one path segment as allowlist.segmentMatches does:
// "*" takes any segment and any other pattern what its glob takes, in any
// case; a strict (deny or ask) pattern also takes that followed by ".suffix"
// or ":suffix" (D31, D146).
function segmentMatches(pattern, seg, strict) {
  const p = pattern.toLowerCase();
  const s = seg.toLowerCase();
  return pattern === "*" || globMatches(p, s) || (strict && (globMatches(`${p}.*`, s) || globMatches(`${p}:*`, s)));
}

// methodMatches compares as allowlist.methodMatches does: SOCKET_METHOD takes
// only an upgrade, an upgrade takes an allow rule only by it, "*" takes any
// method and GET takes HEAD.
// methodMatches reports whether a rule of methods matches req's method. strict
// marks a deny or ask rule, which covers an upgrade whatever its methods; an
// allow rule covers one only by naming WEBSOCKET.
function methodMatches(methods, req, strict) {
  if (req.socket && strict) return true;
  const method = req.method.toUpperCase();
  return methods.some((m) => {
    if (m === SOCKET_METHOD) return Boolean(req.socket);
    if (req.socket && !strict) return false;
    return m === "*" || m === method || (m === "GET" && method === "HEAD");
  });
}

function ruleMatches(r, req, strict) {
  if (ruleHost(r.host) !== ruleHost(req.host) || !methodMatches(r.methods, req, strict)) return false;
  const pattern = segments(r.path);
  const segs = segments(req.path);
  const rest = pattern[pattern.length - 1] === "**";
  if (rest) pattern.pop();
  if (rest ? segs.length < pattern.length : segs.length !== pattern.length) return false;
  return pattern.every((p, i) => segmentMatches(p, segs[i], strict));
}

// rulesAllow reports whether rules, {allow, ask, deny}, let req, {method,
// host, path, socket}, through as allowlist.MatchWithAsk decides it for a
// path that needs no decoding: a deny rule refuses, and an ask rule or else
// an allow rule lets it through. socket marks an upgrade, whose method is GET,
// and which a deny or ask rule of any methods covers.
export function rulesAllow(rules, req) {
  if ((rules.deny || []).some((r) => ruleMatches(r, req, true))) return false;
  return (rules.ask || []).some((r) => ruleMatches(r, req, true)) || (rules.allow || []).some((r) => ruleMatches(r, req, false));
}

// routeRequests are requests that stand for every request on route, a
// method, host and path pattern whose "*" segments take any segment, before
// rules: each "*" takes in turn every segment a rule holds at its place, and
// "*" itself, which no literal takes. A held glob such as "app-*" stands for
// every segment it takes: only a rule that takes all of them takes it.
function routeRequests(rules, route) {
  const held = [...(rules.allow || []), ...(rules.ask || []), ...(rules.deny || [])].map((r) => segments(r.path));
  let paths = [[]];
  segments(route.path).forEach((seg, i) => {
    const choices = seg === "*" ? [...new Set([...held.map((p) => p[i]).filter((s) => s && s !== "**"), "*"])] : [seg];
    paths = paths.flatMap((p) => choices.map((c) => [...p, c]));
  });
  return paths.map((p) => ({ ...route, path: `/${p.join("/")}` }));
}

const noteKey = (n) => `${n.method} ${ruleHost(n.host)}${n.path}`;

// allowedMintNotes are the mint notes of presets, once each, whose route
// rules let some request through.
function allowedMintNotes(presets, rules) {
  const notes = new Map((presets || []).flatMap((p) => p.mint_notes || []).map((n) => [noteKey(n), n]));
  return [...notes.values()].filter((n) => routeRequests(rules, n).some((req) => rulesAllow(rules, req)));
}

const LIFETIME_UNITS = [[31536000, "year"], [86400, "day"], [3600, "hour"], [60, "minute"], [1, "second"]];

// lifetimeText words s seconds in the largest unit that divides them, such
// as "10 minutes" or "1 year".
function lifetimeText(s) {
  const [unit, word] = LIFETIME_UNITS.find(([u]) => s % u === 0);
  return `${s / unit} ${word}${s === unit ? "" : "s"}`;
}

// mintNoteText is the warning of mint note n.
export function mintNoteText(n) {
  if (n.kind === "call") return `${n.method} ${n.host}${n.path} starts a call whose audio flows outside scro for the life of the call.`;
  const head = `${n.method} ${n.host}${n.path} gives the agent a secret that works without scro`;
  if (n.kind !== "unbounded") return `${head} for up to ${lifetimeText(n.seconds)}.`;
  return n.seconds ? `${head} for up to ${lifetimeText(n.seconds)}, longer than scro caps.` : `${head}, with no limit scro can set.`;
}

// mintNoteWarnings are the warnings a change that stores rules shows before
// its tap: one per mint note whose route rules allow and stored did not.
// stored is the rules they replace, null for a new credential.
export function mintNoteWarnings(presets, rules, stored = null) {
  const had = new Set(stored ? allowedMintNotes(presets, stored).map(noteKey) : []);
  return allowedMintNotes(presets, rules).filter((n) => !had.has(noteKey(n))).map(mintNoteText);
}

// hasSegmentGlob reports whether rule path has a "*" beside other characters.
const hasSegmentGlob = (path) => segments(path).some((s) => s.includes("*") && s !== "*" && s !== "**");

// presetSocketUpdate returns {preset, rules, sockets} for stored credential c,
// which keeps the rules it was stored with (C317), when an ungated preset
// carries WebSockets on its hosts: c's rules plus the preset's socket routes
// on c's hosts, and in place of each deny rule of c that the preset lacks and
// that refuses one of those routes or the route of a mint note other than an
// unbounded one, the preset's deny rules under its path. A deny rule with
// a glob such as "app-*" stays: the person wrote it, and no preset rule
// replaces the rest of what it refuses. sockets is whether
// it adds a socket route. null when that changes nothing. The person applies
// the rules with credential.set_rules.
export function presetSocketUpdate(presets, c) {
  if (c.gate) return null;
  const hosts = new Set((c.allow || []).map((r) => ruleHost(r.host)));
  for (const p of presets || []) {
    const sockets = p.gate ? [] : p.allow.filter((r) => r.methods.includes(SOCKET_METHOD) && hosts.has(ruleHost(r.host)));
    if (!sockets.length) continue;
    const opened = [...sockets.map((r) => ({ method: "GET", host: r.host, path: r.path, socket: true })), ...(p.mint_notes || []).filter((n) => n.kind !== "unbounded")];
    const inPreset = new Set(p.deny.map(ruleKey));
    const refusesOpened = (d) => !inPreset.has(ruleKey(d)) && !hasSegmentGlob(d.path) && opened.some((route) => routeRequests({ deny: [d] }, route).some((req) => ruleMatches(d, req, true)));
    const under = (d, r) => ruleHost(d.host) === ruleHost(r.host) && d.path.endsWith("/**") && r.path.startsWith(d.path.slice(0, -2));
    const have = new Set([...c.allow, ...c.deny].map(ruleKey));
    const added = sockets.filter((r) => !have.has(ruleKey(r)));
    const stale = c.deny.filter(refusesOpened);
    if (!added.length && !stale.length) continue;
    const narrower = p.deny.filter((r) => !have.has(ruleKey(r)) && stale.some((d) => under(d, r)));
    const deny = c.deny.flatMap((d) => (stale.includes(d) ? narrower.filter((r) => stale.find((x) => under(x, r)) === d) : [d]));
    return { preset: p, rules: { allow: [...c.allow, ...added], ...((c.ask || []).length ? { ask: c.ask } : {}), deny, inject: c.inject }, sockets: added.length > 0 };
  }
  return null;
}

// STORE_CHOICE_GATES are the gates whose key's store screen offers a
// store-time policy choice beside the default ask mode (C365).
export const STORE_CHOICE_GATES = new Set(["cloudflare", "mcp"]);

// offersStoreChoice reports whether a credential of gate (and preset name)
// offers a store-time policy choice on the vault page. cloudflare-r2 carries
// gate cloudflare for R2 S3 uploads but holds an S3 key pair rather than an
// api.cloudflare.com token, so the Cloudflare store-choice flow cannot read its
// accounts and does not apply to it.
export const offersStoreChoice = (gate, preset = "") =>
  STORE_CHOICE_GATES.has(gate) && !(gate === "cloudflare" && preset === "cloudflare-r2");

export const LLM_GATE = "llm";

export const LLM_TIER1_PRESETS = new Set(["openai", "anthropic", "gemini", "openrouter"]);

export const LLM_TIER1_HOSTS = Object.freeze({
  "api.openai.com": { provider: "openai", wsWarning: "OpenAI Realtime and Responses WebSockets" },
  "api.anthropic.com": { provider: "anthropic", wsWarning: null },
  "generativelanguage.googleapis.com": { provider: "gemini", wsWarning: "Gemini Live API WebSockets" },
  "openrouter.ai": { provider: "openrouter", wsWarning: null },
});

function llmCanonicalHost(raw) {
  const s = String(raw || "").trim().toLowerCase();
  if (!s) return "";
  return s.endsWith(":443") ? s.slice(0, -4) : s;
}

// llmProviderOfAllow returns the single Tier-1 provider when every rule in
// allow/ask targets one pinned Tier-1 host on port 443, else null.
export function llmProviderOfAllow(allow, ask = []) {
  const rules = [...(allow || []), ...(ask || [])];
  if (!rules.length) return null;
  let provider = null;
  for (const r of rules) {
    if (!r || !r.host) return null;
    const host = llmCanonicalHost(r.host);
    const info = Object.hasOwn(LLM_TIER1_HOSTS, host) ? LLM_TIER1_HOSTS[host] : null;
    if (!info) return null;
    if (provider === null) provider = info.provider;
    else if (provider !== info.provider) return null;
  }
  return provider;
}

// llmWsWarning returns the WebSocket warning copy for Tier-1 providers with
// WebSocket APIs (openai, gemini), or null for anthropic/openrouter.
export function llmWsWarning(provider) {
  for (const info of Object.values(LLM_TIER1_HOSTS)) {
    if (info.provider === provider) return info.wsWarning;
  }
  return null;
}

// canToggleLlmGate reports whether the Vault credential form shows the opt-in
// llm gate checkbox for this add choice or replacement credential.
export function canToggleLlmGate({ choice, replacing }) {
  if (replacing) {
    return replacing.gate === LLM_GATE || llmProviderOfAllow(replacing.allow, replacing.ask || []) !== null;
  }
  return LLM_TIER1_PRESETS.has(choice);
}

// storeChoicePath is the gate app's page where the person signs "Let agents do
// what this token allows" for the credential id just stored with gate, as a
// return path for returnHref; null for a gate that offers no such choice.
export const storeChoicePath = (gate, id) =>
  (STORE_CHOICE_GATES.has(gate) && /^[A-Za-z0-9_-]{1,64}$/.test(String(id)) ? `/onboarding/${gate}/${id}` : null);

// cloudflarePolicyAllows reports whether the gate confirmed that the active
// Cloudflare policy already allows every store-choice action on the account.
export const cloudflarePolicyAllows = (cfPolicy) => Boolean(cfPolicy && typeof cfPolicy === "object" && cfPolicy.allows === true);

// cloudflarePolicyStatusText returns the concise policy state line for a
// Cloudflare account policy read from the gate, or null when unavailable.
export function cloudflarePolicyStatusText(cfPolicy) {
  if (!cfPolicy || typeof cfPolicy !== "object" || typeof cfPolicy.allows !== "boolean") return null;
  if (cfPolicy.allows) {
    return typeof cfPolicy.policy_version === "number" && Number.isInteger(cfPolicy.policy_version) && cfPolicy.policy_version >= 1
      ? `This account already lets agents act without asking (policy v${cfPolicy.policy_version}).`
      : "This account already lets agents act without asking.";
  }
  return "This account asks before changes.";
}

// cloudflareAccountLabel formats the account name/id from a Cloudflare policy
// read for scope copy on the store screen, falling back to "that account".
export function cloudflareAccountLabel(cfPolicy) {
  if (!cfPolicy || typeof cfPolicy !== "object") return "that account";
  const name = typeof cfPolicy.account_name === "string" ? cfPolicy.account_name.trim() : "";
  const id = typeof cfPolicy.account_id === "string" ? cfPolicy.account_id.trim() : "";
  if (name && id) return `${name} (${id})`;
  return name || id || "that account";
}

// cloudflarePolicyHref returns the gate app's Cloudflare policy editor URL on
// uiOrigin, or null when uiOrigin is unset or not an http(s) origin.
export function cloudflarePolicyHref(uiOrigin) {
  if (typeof uiOrigin !== "string" || !/^https?:\/\/[^/?#\\@\s]+$/.test(uiOrigin)) return null;
  return `${uiOrigin}/policy?gate=cloudflare`;
}

// setupNames are the names the setup lines set themselves, a line that holds
// a host param such as AWS_REGION={r} among them; a placeholder name must not
// take one, or its export line would undo that setting.
export function setupNames(presets) {
  const named = (presets || []).flatMap((p) => p.setup || []).map((l) => /^export ([A-Z_][A-Z0-9_]*)=/.exec(l)).filter(Boolean);
  return new Set(["HTTPS_PROXY", "NO_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "NODE_USE_ENV_PROXY", ...named.map((m) => m[1])]);
}

// presetPart is the preset's placeholder for a credential with rules, its
// allow and ask rules, and injections inject: a Pydantic AI Gateway region's
// (gatewayPlaceholder), else that of the first preset naming it that sets its
// own, else scro (D163). chosen is the preset the person picked, whose own
// placeholder comes first when it names the credential too.
export function presetPart(presets, rules, inject, chosen) {
  const g = gatewayPlaceholder((rules || []).map((r) => r.host));
  if (g && PLACEHOLDER_VALUE.test(g)) return g;
  const own = presetsNaming(presets, { allow: rules, inject }).filter((q) => q.placeholder && q.placeholder !== DEFAULT_PLACEHOLDER);
  const p = own.find((q) => q.name === chosen) || own[0];
  return p && PLACEHOLDER_VALUE.test(p.placeholder) ? p.placeholder : DEFAULT_PLACEHOLDER;
}

// placeholderOf is the value the setup lines give credential c's placeholder
// names: its own placeholder, or for one stored before placeholders, its
// preset's.
export const placeholderOf = (presets, c) => (c.placeholder && PLACEHOLDER_VALUE.test(c.placeholder) ? c.placeholder : presetPart(presets, [...(c.allow || []), ...(c.ask || [])], c.inject));

// presetLines are the setup lines of preset p for creds, the credentials it
// applies to, in the shapes the page prints: a line that holds a host param
// takes the one value their hosts fill it with, and one that holds a service
// principal's tenant or client id the one value the credentials hold. Comments
// say what the lines cannot: that several regions leave the region lines out,
// that several service principals leave theirs out, and that S3 needs path
// style or each bucket's host.
export function presetLines(p, creds) {
  const values = {};
  for (const c of creds) {
    const own = c.azure ? { tenant: [c.azure.tenant_id], client: [c.azure.client_id] } : {};
    for (const [param, vs] of Object.entries({ ...paramValues(p, c.allow || []), ...own })) values[param] = [...new Set([...(values[param] || []), ...vs])];
  }
  const { lines, left } = fillSetup(p, values);
  const comments = [];
  const regions = (left.get(REGION) || []).filter((r) => !paramError(p, REGION, r));
  if (regions.length > 1) {
    comments.push(`# ${presetTitle(p)}: these credentials name several regions (${regions.join(", ")}), so no region line: pass the region in code`);
  }
  const clients = (values.client || []).filter((id) => GUID.test(id));
  if (clients.length > 1) {
    comments.push(`# ${presetTitle(p)}: these credentials name several service principals (${clients.join(", ")}), so no AZURE_CLIENT_ID line: set it beside the placeholder you use`);
  }
  if (p.name === "aws" && creds.some((c) => namedServices(p, c.allow || []).includes("s3"))) {
    comments.push("# S3: scro setup aws writes addressing_style = path under s3 in ~/.aws/config; without it, add that by hand or each bucket's host to the credential");
  }
  return [...lines.filter((l) => SETUP_LINE.test(l)), ...comments];
}

// placeholderLines sets each name once to its placeholder value, from
// [name, value] pairs. Each name is checked again here, so a pasted line can
// only ever be one assignment, and a name no placeholder may take, which a
// credential stored before the refusal may hold, is left out (C204).
export function placeholderLines(presets, pairs) {
  const seen = new Set();
  const out = [];
  const reserved = setupNames(presets);
  for (const [name, value] of pairs) {
    if (seen.has(name) || !ENV_NAME.test(name) || reserved.has(name.toUpperCase()) || refusedEnvName(name) || !PLACEHOLDER_VALUE.test(value)) continue;
    seen.add(name);
    out.push(`export ${name}=${value}`);
  }
  return out;
}

// GIT_CREDENTIAL_LINES follow HTTPS_PROXY in every env file and clear earlier
// credential helpers that match the proxy URL. The CLI writes the same lines
// (proxy/docs/testdata/git_credential_lines.json).
export const GIT_CREDENTIAL_LINES = Object.freeze([
  "# Clears earlier Git credential helpers that match this proxy URL",
  `case "$HTTPS_PROXY" in *://*@*) _scro_git="'credential.\${HTTPS_PROXY%%://*}://\${HTTPS_PROXY##*@}.helper='"; case " \${GIT_CONFIG_PARAMETERS-}" in *" $_scro_git") ;; *) export GIT_CONFIG_PARAMETERS="\${GIT_CONFIG_PARAMETERS:+$GIT_CONFIG_PARAMETERS }$_scro_git" ;; esac; unset _scro_git ;; esac`,
]);

// setupLinesFor are the setup lines after HTTPS_PROXY for a token over
// credentials, its credentials as stored in its list's order, with presets
// as GET /v1/presets serves them, caHash and noProxy as GET /v1/status
// serves ca_hash and no_proxy: caLines; NO_PROXY, less a prefix that holds
// one of the credentials' IPv4 hosts (noProxyEntries); the lines of each
// preset a credential is on, once; a comment for each credential with no
// placeholder names; then one placeholder line per name.
export function setupLinesFor({ credentials, presets, caHash, noProxy }) {
  const entries = noProxyEntries(
    noProxy,
    credentials.flatMap((c) => [...(c.allow || []), ...(c.ask || []), ...(c.deny || []), ...(c.inject || [])].map((r) => r.host)),
  );
  const lines = [...caLines(caHash), ...(entries.length ? [`export NO_PROXY=${entries.join(",")}`, 'export no_proxy="$NO_PROXY"'] : [])];
  for (const p of [...new Set(credentials.flatMap((c) => presetsNaming(presets, c)))]) {
    for (const line of presetLines(p, credentials.filter((c) => presetsNaming(presets, c).includes(p)))) if (!lines.includes(line)) lines.push(line);
  }
  for (const c of credentials) {
    if (!(c.env || []).length && CREDENTIAL_ID.test(c.id)) {
      const add = (c.fields || []).length ? "store it again with env=NAME after a field" : "add them with Edit placeholders under Credentials";
      lines.push(`# ${c.id} has no placeholder names: ${add}`);
    }
  }
  return [...lines, ...placeholderLines(presets, credentials.flatMap((c) => (c.env || []).map((n) => [n, envValue(c, n) || placeholderOf(presets, c)])))];
}

// envValue is the value a machine sets the variable name to when an
// identifier field of c names it, "" when the placeholder goes there.
const envValue = (c, name) => (c.fields || []).find((f) => f.env === name && f.kind === "identifier")?.value || "";

// ---- the Google root (docs/design/google-cloud.md §2.1) ----

export const GOOGLE_ROOT_MAX = 8 << 10;
const GOOGLE_ROOT_MEMBERS = {
  authorized_user: ["client_id", "client_secret", "refresh_token"],
  service_account: ["client_email", "private_key_id", "private_key"],
};
const PKCS8_PEM = /^\s*-----BEGIN PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\s]+-----END PRIVATE KEY-----\s*$/;

// checkGoogleRoot checks text, a Google root, by the proxy process's rules
// (proxy/internal/gcp ParseRoot) but two, which the proxy process checks at
// the tap: the private key's size, and token_uri's value, a URL this page
// may not hold. It returns {type, client_id} or {type, client_email},
// neither a secret, or {error} naming the member at fault.
export function checkGoogleRoot(text, preset = "gcp") {
  const size = new TextEncoder().encode(text).length;
  if (size === 0 || size > GOOGLE_ROOT_MAX) return { error: `a root is 1 to ${GOOGLE_ROOT_MAX} bytes` };
  let m;
  try {
    m = JSON.parse(text);
  } catch {
    m = null;
  }
  if (!m || typeof m !== "object" || Array.isArray(m)) return { error: "not one JSON object" };
  // As Go's json.Unmarshal into a string: a missing member and null read "".
  const read = (name, required) => {
    const v = Object.hasOwn(m, name) ? m[name] : undefined;
    if (v !== undefined && v !== null && typeof v !== "string") return { error: `${name} is not a string` };
    if (required && v === undefined) return { error: `no ${name}` };
    if (required && !v) return { error: `${name} is empty` };
    return { value: v || "" };
  };
  const type = read("type", true);
  if (type.error) return type;
  const uri = read("token_uri", false);
  if (uri.error) return uri;
  const universe = read("universe_domain", false);
  if (universe.error) return universe;
  if (universe.value && universe.value !== "googleapis.com") return { error: "universe_domain is not googleapis.com" };
  const members = Object.hasOwn(GOOGLE_ROOT_MEMBERS, type.value) ? GOOGLE_ROOT_MEMBERS[type.value] : null;
  if (!members) return { error: `type ${JSON.stringify(type.value)}; the vault takes authorized_user or service_account` };
  if (preset === "google-workspace" && type.value !== "authorized_user") return { error: "Google Workspace takes an authorized_user file, from a person's own sign-in" };
  for (const name of members) {
    const r = read(name, true);
    if (r.error) return r;
  }
  if (type.value === "authorized_user") return { type: type.value, client_id: m.client_id };
  if (!PKCS8_PEM.test(m.private_key)) return { error: "private_key is not one PKCS #8 PEM block" };
  return { type: type.value, client_email: m.client_email };
}

// ---- the Azure root ----

export const AZURE_ROOT_MAX = 8 << 10;
const PEM_KEY = /^\s*-----BEGIN (RSA )?PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\s]+-----END \1PRIVATE KEY-----\s*$/;
const PEM_CERTIFICATE = /^\s*-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----\s*$/;

// checkAzureRoot checks text, an Azure root, by the proxy process's rules
// (proxy/internal/azure ParseRoot) but one, which the proxy process checks at
// the tap: that the private key is an RSA key of 2048 bits or more and the
// certificate is its own. It returns {type, tenant_id, client_id}, none a
// secret, or {error} naming the member at fault.
export function checkAzureRoot(text) {
  const size = new TextEncoder().encode(text).length;
  if (size === 0 || size > AZURE_ROOT_MAX) return { error: `a root is 1 to ${AZURE_ROOT_MAX} bytes` };
  let m;
  try {
    m = JSON.parse(text);
  } catch {
    m = null;
  }
  if (!m || typeof m !== "object" || Array.isArray(m)) return { error: "not one JSON object" };
  const found = {};
  // The second name is what az ad sp create-for-rbac prints.
  for (const names of [["tenant_id", "tenant"], ["client_id", "appId"], ["client_secret", "password"], ["private_key"], ["certificate"]]) {
    const held = names.filter((n) => Object.hasOwn(m, n));
    for (const n of held) {
      if (m[n] !== null && typeof m[n] !== "string") return { error: `${n} is not a string` };
      if (!m[n]) return { error: `${n} is empty` };
    }
    if (held.length > 1) return { error: `it holds both ${names.join(" and ")}` };
    found[names[0]] = held.length ? m[held[0]] : "";
  }
  const ids = { tenant_id: found.tenant_id.toLowerCase(), client_id: found.client_id.toLowerCase() };
  for (const [name, id] of Object.entries(ids)) if (!GUID.test(id)) return { error: `${name} is not a GUID` };
  if (found.client_secret) {
    if (found.private_key || found.certificate) return { error: "it holds both a client secret and a certificate" };
    if (!/^[!-~]{1,1024}$/.test(found.client_secret)) return { error: "client_secret is not 1 to 1024 printable characters" };
    return { type: "client_secret", ...ids };
  }
  if (!found.private_key && !found.certificate) return { error: "no client_secret, and no private_key with its certificate" };
  if (!found.private_key) return { error: "no private_key for the certificate" };
  if (!found.certificate) return { error: "no certificate for the private_key" };
  if (!PEM_KEY.test(found.private_key)) return { error: "private_key is not an unencrypted PEM private key" };
  if (!PEM_CERTIFICATE.test(found.certificate)) return { error: "certificate is not one PEM certificate" };
  return { type: "certificate", ...ids };
}
