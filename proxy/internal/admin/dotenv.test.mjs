// The .env parser and the env-name mapper of assets/dotenv.js. Run with `make test-js`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  anyHost, baseUrlHost, checkAzureRoot, checkGoogleRoot, GIT_CREDENTIAL_LINES, classifyEnv, credentialMatches, credentialPlaceholder, entryEnv, fillPreset, fillSetup, gatewayKeyHost, gatewayPlaceholder, gatewayRegion, importFolder, isJwtPlaceholder, JWT_PLACEHOLDER_HEADER, JWT_PLACEHOLDER_PAYLOAD, JWT_PLACEHOLDER_PREFIX, keyNameId, namedServices,
  mintNoteText, mintNoteWarnings, namesHost, offerParam, pairAws, pairPlanetScale, paramError, paramValues, parseDotenv, planImport, presetAskUpdate, presetAskUpdateRules, presetForEnv, presetServices, askRuleShadowsAllow, globMatches,
  presetPart, presetsNaming, presetSocketUpdate, profileRegions, rehost, RESERVED_BUCKET_SUFFIXES, RULE_METHODS, rulePathError, rulesAllow, serviceRules, setupLinesFor, skippedGate, slackTokenProblem, offersStoreChoice, storeChoicePath, cloudflareAccountLabel, cloudflarePolicyAllows, cloudflarePolicyHref, cloudflarePolicyStatusText, supportsJwtPlaceholder, templateService,
  unknownMethod, upgradeRules, wipe,
} from "./assets/dotenv.js";

const text = (b) => new TextDecoder().decode(b);

// parsed returns {name: value} and the diagnostics without their names.
function parsed(input) {
  const { entries, diagnostics } = parseDotenv(input);
  return {
    values: Object.fromEntries(entries.map((e) => [e.name, text(e.value)])),
    lines: Object.fromEntries(entries.map((e) => [e.name, e.line])),
    diagnostics: diagnostics.map(({ line, reason, end_line }) => (end_line ? { line, end_line, reason } : { line, reason })),
  };
}

test("what people paste", () => {
  const input = [
    "# provider keys",
    "// another comment style",
    "",
    "OPENAI_API_KEY=sk-proj-abc",
    "export ANTHROPIC_API_KEY=sk-ant-123",
    "GEMINI_API_KEY = AIza-xyz   ",
    "  GOOGLE_API_KEY=\tAIza-xyz # same key",
    "HASH_IN_VALUE=a#b",
    "SINGLE='it''s'",
    "SQ='lit\\n $X'",
    'DQ="a\\"b\\\\c\\$d\\q"',
    'QUOTED_COMMENT="v" # after',
    "lower_case=ok",
    "export=plain",
  ].join("\n");
  const r = parsed(input);
  assert.deepEqual(r.values, {
    OPENAI_API_KEY: "sk-proj-abc",
    ANTHROPIC_API_KEY: "sk-ant-123",
    GEMINI_API_KEY: "AIza-xyz",
    GOOGLE_API_KEY: "AIza-xyz",
    HASH_IN_VALUE: "a#b",
    SQ: "lit\\n $X",
    DQ: 'a"b\\c$d\\q',
    QUOTED_COMMENT: "v",
    lower_case: "ok",
    export: "plain",
  });
  assert.equal(r.lines.OPENAI_API_KEY, 4);
  assert.deepEqual(r.diagnostics, [{ line: 9, reason: "text after the closing quote" }]);
});

test("CRLF and a BOM, as string and as bytes", () => {
  const input = "﻿OPENAI_API_KEY=sk-1\r\nexport ANTHROPIC_API_KEY=\"sk-2\"\r\n\r\n# c\r\n";
  for (const form of [input, new TextEncoder().encode(input)]) {
    const r = parsed(form);
    assert.deepEqual(r.values, { OPENAI_API_KEY: "sk-1", ANTHROPIC_API_KEY: "sk-2" });
    assert.deepEqual(r.diagnostics, []);
  }
});

test("values are bytes; the parser zeroes the bytes it encoded and wipe zeroes values", () => {
  const src = new TextEncoder().encode('A="x y"\nB=z');
  const { entries } = parseDotenv(src);
  assert.ok(entries.every((e) => e.value instanceof Uint8Array));
  src.fill(0);
  assert.equal(text(entries[1].value), "z", "a value is a copy, not a view of the input");
  wipe(entries);
  assert.ok(entries.every((e) => e.value.every((c) => c === 0)));
});

test("refused lines", () => {
  const input = [
    "NO_EQUALS",
    "sk-proj-pasted-alone",
    "1BAD=x",
    "BAD-NAME=x",
    "=x",
    "EMPTY=",
    'EMPTY_QUOTED=""',
    "COMMENT_ONLY= # nothing",
    'TAB_IN_VALUE="a\\tb"',
    'NEWLINE_ESCAPE="a\\nb"',
    "OK=1",
  ].join("\n");
  const r = parsed(input);
  assert.deepEqual(r.values, { OK: "1" });
  assert.deepEqual(
    r.diagnostics.map((d) => [d.line, d.reason]),
    [
      [1, "not a NAME=value line"],
      [2, "not a NAME=value line"],
      [3, "the name must be letters, digits and _, not start with a digit, and be at most 64 characters"],
      [4, "the name must be letters, digits and _, not start with a digit, and be at most 64 characters"],
      [5, "the name must be letters, digits and _, not start with a digit, and be at most 64 characters"],
      [6, "empty value"],
      [7, "empty value"],
      [8, "empty value"],
      [9, "the value holds a control character or a line break"],
      [10, "the value holds a control character or a line break"],
    ],
  );
  assert.equal(parsed("X".repeat(65) + "=v").diagnostics.length, 1);
  assert.deepEqual(parsed("X".repeat(64) + "=v").diagnostics, []);
});

test("a value that spans lines is skipped whole and reported", () => {
  const input = ['BEFORE=1', 'PEM="-----BEGIN KEY-----', "MIIB=abc", '-----END KEY-----"', "AFTER=2", "OPEN='never closed", "LAST=3"].join(
    "\n",
  );
  const r = parsed(input);
  assert.deepEqual(r.values, { BEFORE: "1", AFTER: "2", LAST: "3" });
  assert.deepEqual(r.diagnostics, [
    { line: 2, end_line: 4, reason: "a quoted value that spans lines is not supported" },
    { line: 6, reason: "the quote is never closed" },
  ]);
});

test("duplicate names: the last wins and the earlier line is reported", () => {
  const r = parseDotenv("OPENAI_API_KEY=old\nOTHER=x\nOPENAI_API_KEY=new\n");
  assert.deepEqual(
    r.entries.map((e) => [e.name, text(e.value), e.line]),
    [
      ["OTHER", "x", 2],
      ["OPENAI_API_KEY", "new", 3],
    ],
  );
  assert.deepEqual(r.diagnostics, [
    { line: 1, name: "OPENAI_API_KEY", reason: "OPENAI_API_KEY is set again on line 3; the last one wins" },
  ]);
});

test("no diagnostic carries a value", () => {
  const secret = "sk-secret-value-123";
  const input = [
    `${secret}`,
    `BAD-${secret}=x`,
    `A="${secret}" ${secret}`,
    `B="${secret}`,
    `C=${secret}\u0001`,
    `D=${secret}`,
    `D=${secret}2`,
  ].join("\n");
  const { diagnostics } = parseDotenv(input);
  assert.equal(diagnostics.length, 6);
  assert.ok(!JSON.stringify(diagnostics).includes(secret));
});

test("presetForEnv", () => {
  assert.deepEqual(presetForEnv("OPENAI_API_KEY"), { kind: "bulk", preset: "openai" });
  assert.deepEqual(presetForEnv("ANTHROPIC_API_KEY"), { kind: "bulk", preset: "anthropic" });
  assert.deepEqual(presetForEnv("GEMINI_API_KEY"), { kind: "bulk", preset: "gemini" });
  assert.deepEqual(presetForEnv("GOOGLE_API_KEY"), { kind: "bulk", preset: "gemini" });
  assert.deepEqual(presetForEnv("GROQ_API_KEY"), { kind: "bulk", preset: "groq" });
  assert.deepEqual(presetForEnv("MISTRAL_API_KEY"), { kind: "bulk", preset: "mistral" });
  assert.deepEqual(presetForEnv("CO_API_KEY"), { kind: "bulk", preset: "cohere" });
  assert.deepEqual(presetForEnv("COHERE_API_KEY"), { kind: "bulk", preset: "cohere" });
  assert.deepEqual(presetForEnv("OPENROUTER_API_KEY"), { kind: "bulk", preset: "openrouter" });
  assert.deepEqual(presetForEnv("HF_TOKEN"), { kind: "bulk", preset: "huggingface" });
  assert.deepEqual(presetForEnv("HUGGING_FACE_HUB_TOKEN"), { kind: "bulk", preset: "huggingface" });
  assert.deepEqual(presetForEnv("DEEPSEEK_API_KEY"), { kind: "bulk", preset: "deepseek" });
  assert.deepEqual(presetForEnv("GH_TOKEN"), { kind: "single", preset: "github" });
  assert.deepEqual(presetForEnv("NPM_TOKEN"), { kind: "bulk", preset: "npm" });
  assert.deepEqual(presetForEnv("NODE_AUTH_TOKEN"), { kind: "bulk", preset: "npm" });
  assert.deepEqual(presetForEnv("UV_PUBLISH_TOKEN"), { kind: "bulk", preset: "pypi" });
  assert.deepEqual(presetForEnv("CARGO_REGISTRY_TOKEN"), { kind: "bulk", preset: "crates-io" });
  assert.deepEqual(presetForEnv("GITHUB_TOKEN"), { kind: "single", preset: "github" });
  assert.deepEqual(presetForEnv("openai_api_key"), { kind: "unmapped" });
  assert.deepEqual(presetForEnv("AWS_SECRET_ACCESS_KEY"), { kind: "bulk", preset: "aws" });
  assert.deepEqual(presetForEnv("AWS_ACCESS_KEY_ID"), { kind: "bulk", preset: "aws" });
  assert.deepEqual(presetForEnv("AWS_SESSION_TOKEN"), { kind: "unmapped" });
  // Names no SDK reads stay unmapped.
  assert.deepEqual(presetForEnv("HUGGINGFACE_TOKEN"), { kind: "unmapped" });
  assert.deepEqual(presetForEnv("GROQ_BASE_URL"), { kind: "unmapped" });
});

test("classifyEnv", () => {
  const bytes = (s) => new TextEncoder().encode(s);
  const kind = (name, value = "x") => classifyEnv(name, bytes(value)).kind;
  // The settings of a pydantic-ai .env.
  for (const name of [
    "GOOGLE_PROJECT", "GOOGLE_CLOUD_PROJECT", "GOOGLE_CLOUD_LOCATION", "AWS_DEFAULT_REGION", "AWS_PROFILE",
    "S3_REGION", "S3_BUCKET_NAME", "S3_ENDPOINT", "VIBEGUARD_MODEL",
  ]) assert.equal(kind(name, "https://gateway.example/v1"), "setting", name);
  for (const name of [
    "AWS_REGION", "S3_BUCKET", "GROQ_BASE_URL", "DATABASE_URL", "REDIS_HOST", "REDIS_PORT", "NODE_ENV",
    "APP_ENV", "APP_DEBUG", "APP_LOG_LEVEL", "VERTEX_PROJECT_ID", "OPENAI_API_VERSION", "DEBUG", "PORT", "aws_profile",
  ]) assert.equal(kind(name), "setting", name);
  // Secret suffixes, and every name no rule knows.
  for (const name of [
    "SENTRY_AUTH_TOKEN", "AWS_SESSION_TOKEN", "DB_PASSWORD", "SMTP_PASS", "GITLAB_PAT",
    "GOOGLE_APPLICATION_CREDENTIALS", "CLIENT_SECRET", "SENTRY_DSN", "SOMETHING", "my_api_key",
  ]) assert.equal(kind(name), "unmapped", name);
  // A name that is a secret and a setting by its suffixes is a secret.
  assert.equal(kind("REGION_KEY"), "unmapped");
  assert.equal(kind("BASE_URL_TOKEN"), "unmapped");
  assert.equal(kind("MODEL_SECRET"), "unmapped");
  // A setting whose value is a URL with a user name or password is a secret.
  assert.equal(kind("DATABASE_URL", "postgres://app:hunter2@db:5432/x"), "unmapped");
  assert.equal(kind("S3_ENDPOINT", "https://user@s3.example"), "unmapped");
  assert.equal(kind("DATABASE_URL", "postgres://db:5432/x?user=a@b"), "setting");
  assert.equal(kind("DATABASE_URL", "postgres://db/x#a@b"), "setting");
  assert.equal(kind("SERVICE_URL", "mailto:a@b"), "setting");
  // Management keys, whatever preset the name maps to.
  for (const name of ["XAI_MANAGEMENT_KEY", "OPENAI_ADMIN_KEY", "ANTHROPIC_ADMIN_API_KEY", "GITHUB_ADMIN_TOKEN", "SUPERADMIN_SECRET"]) {
    assert.equal(kind(name), "refuse", name);
  }
  assert.equal(kind("ADMIN_EMAIL"), "unmapped");
  assert.equal(kind("ADMIN_URL"), "setting");
  // Presets and the GitHub flow as presetForEnv maps them.
  assert.deepEqual(classifyEnv("OPENAI_API_KEY", bytes("x")), { kind: "bulk", preset: "openai" });
  assert.deepEqual(classifyEnv("GH_TOKEN", bytes("x")), { kind: "single", preset: "github" });
  // An AWS key pair's two names map to the preset aws, which pairAws joins.
  assert.deepEqual(classifyEnv("AWS_ACCESS_KEY_ID", bytes("x")), { kind: "bulk", preset: "aws" });
  assert.deepEqual(classifyEnv("AWS_SECRET_ACCESS_KEY", bytes("x")), { kind: "bulk", preset: "aws" });
  // An intake's AWS profile setting entry is a setting whatever its value.
  for (const value of ["eu-west-1", "not a region", "https://user:pw@example.com"]) assert.equal(kind("[default] region", value), "setting", value);
  assert.equal(kind("[ci team] region"), "setting");
  assert.equal(kind("[] region"), "unmapped");
});

test("planImport groups each provider's names, one credential per value", () => {
  const { entries } = parseDotenv(
    [
      "CO_API_KEY=co-1",
      "HF_TOKEN=hf_1",
      "COHERE_API_KEY=co-1",
      "HUGGING_FACE_HUB_TOKEN=hf_2",
      "DEEPSEEK_API_KEY=sk-ds",
      "GROQ_API_KEY=gsk_1",
      "MISTRAL_API_KEY=m-1",
      "OPENROUTER_API_KEY=sk-or-1",
    ].join("\n"),
  );
  const plan = planImport(entries);
  assert.deepEqual(
    plan.credentials.map((c) => [c.id, c.names, c.lines, text(c.value)]),
    [
      ["cohere", ["COHERE_API_KEY", "CO_API_KEY"], [3, 1], "co-1"],
      ["deepseek", ["DEEPSEEK_API_KEY"], [5], "sk-ds"],
      ["groq", ["GROQ_API_KEY"], [6], "gsk_1"],
      ["huggingface", ["HF_TOKEN"], [2], "hf_1"],
      ["hugging-face-hub", ["HUGGING_FACE_HUB_TOKEN"], [4], "hf_2"],
      ["mistral", ["MISTRAL_API_KEY"], [7], "m-1"],
      ["openrouter", ["OPENROUTER_API_KEY"], [8], "sk-or-1"],
    ],
  );
});

test("planImport", () => {
  const { entries } = parseDotenv(
    [
      "OPENAI_API_KEY=sk-1",
      "GOOGLE_API_KEY=AIza-1",
      "GEMINI_API_KEY=AIza-1",
      "GH_TOKEN=ghp_1",
      "DATABASE_URL=postgres-x",
      "ANTHROPIC_API_KEY=sk-ant-1",
      "OPENAI_ADMIN_KEY=sk-admin-1",
      "REDIS_URL=redis://:pw@cache:6379/0",
      "SENTRY_AUTH_TOKEN=sntrys_1",
    ].join("\n"),
  );
  const plan = planImport(entries);
  assert.deepEqual(
    plan.credentials.map((c) => [c.id, c.preset, c.names, c.lines, text(c.value)]),
    [
      ["anthropic", "anthropic", ["ANTHROPIC_API_KEY"], [6], "sk-ant-1"],
      ["gemini", "gemini", ["GEMINI_API_KEY", "GOOGLE_API_KEY"], [3, 2], "AIza-1"],
      ["openai", "openai", ["OPENAI_API_KEY"], [1], "sk-1"],
    ],
  );
  assert.deepEqual(plan.single, [{ name: "GH_TOKEN", preset: "github", line: 4 }]);
  assert.deepEqual(plan.refused, [{ name: "OPENAI_ADMIN_KEY", line: 7, reason: "a management key: it can create or manage other keys" }]);
  assert.deepEqual(plan.unmapped, [{ name: "REDIS_URL", line: 8 }, { name: "SENTRY_AUTH_TOKEN", line: 9 }]);
  assert.deepEqual(plan.settings, [{ name: "DATABASE_URL", line: 5 }]);

  const two = planImport(parseDotenv("GOOGLE_API_KEY=AIza-2\nGEMINI_API_KEY=AIza-1").entries);
  assert.deepEqual(two.credentials.map((c) => [c.id, c.preset, c.names, text(c.value)]), [
    ["gemini", "gemini", ["GEMINI_API_KEY"], "AIza-1"],
    ["google", "gemini", ["GOOGLE_API_KEY"], "AIza-2"],
  ]);
});

test("two keys for one preset are two credentials, the preset's own key name keeping its id", () => {
  const plan = planImport(parseDotenv([
    "Z_AI_API_KEY=z-plan",
    "ZAI_CODING_PLAN_BACKUP_KEY=z-backup",
    "ZAI_CODING_PLAN_API_KEY=z-plan",
    "ZAI_API_KEY=z-standard",
    "COHERE_API_KEY=co-2",
    "CO_API_KEY=co-1",
    "OPENAI_API_KEY_B=sk-b",
    "OPENAI_API_KEY_A=sk-a",
    "ANTHROPIC_API_KEY_OLD=sk-ant-0",
    "ANTHROPIC_API_KEY=sk-ant-1",
  ].join("\n")).entries);
  assert.deepEqual(plan.credentials.map((c) => [c.id, c.preset, c.names, text(c.value)]), [
    ["anthropic", "anthropic", ["ANTHROPIC_API_KEY"], "sk-ant-1"],
    ["anthropic-api-key-old", "anthropic", ["ANTHROPIC_API_KEY_OLD"], "sk-ant-0"],
    // COHERE_API_KEY's own id is cohere, taken by CO_API_KEY, the first name.
    ["cohere", "cohere", ["CO_API_KEY"], "co-1"],
    ["cohere-2", "cohere", ["COHERE_API_KEY"], "co-2"],
    // No own key name: every key gets the id of its name.
    ["openai-api-key-a", "openai", ["OPENAI_API_KEY_A"], "sk-a"],
    ["openai-api-key-b", "openai", ["OPENAI_API_KEY_B"], "sk-b"],
    ["zai", "zai", ["ZAI_API_KEY"], "z-standard"],
    ["zai-coding-plan", "zai-coding-plan", ["ZAI_CODING_PLAN_API_KEY", "Z_AI_API_KEY"], "z-plan"],
    ["zai-coding-plan-backup", "zai-coding-plan", ["ZAI_CODING_PLAN_BACKUP_KEY"], "z-backup"],
  ]);
  for (const c of plan.credentials) assert.match(c.id, /^[a-z0-9][a-z0-9._-]{0,63}$/, c.id);
  // One key keeps the preset's id, whatever its name.
  assert.deepEqual(planImport(parseDotenv("OPENAI_API_KEY_BACKUP=sk-1").entries).credentials.map((c) => c.id), ["openai"]);

  for (const [name, id] of [
    ["ZAI_CODING_PLAN_BACKUP_KEY", "zai-coding-plan-backup"],
    ["OPENAI_API_KEY_OLD", "openai-api-key-old"],
    ["GOOGLE_API_KEY", "google"],
    ["HUGGING_FACE_HUB_TOKEN", "hugging-face-hub"],
    ["CF_API_TOKEN", "cf-api"],
    ["LOGFIRE_TOKEN", "logfire"],
    ["_X_KEY", "x"],
    ["_API_KEY", ""],
    [`A${"_B".repeat(40)}_KEY`, `a${"-b".repeat(40)}`.slice(0, 64)],
  ]) assert.equal(keyNameId(name), id, name);
});

test("a .env import's folder is one more than the highest folder-{n}", () => {
  assert.equal(importFolder([]), "folder-1");
  assert.equal(importFolder(["work", "folder-x", "folder-"]), "folder-1");
  assert.equal(importFolder(["folder-1", "folder-10", "folder-2", "work"]), "folder-11");
  assert.equal(importFolder(["folder-03"]), "folder-4");
});

test("a credential's placeholder is its preset's part and its id", () => {
  assert.equal(credentialPlaceholder("scro", "openai"), "scro-openai");
  assert.equal(credentialPlaceholder("hf_scro", "huggingface"), "hf_scro-huggingface");
  assert.equal(credentialPlaceholder("scro", "aws.dev"), "scro-aws.dev");
  // After a gateway region pydantic-ai still reads the region from it.
  for (const [part, id, want, host] of [
    ["pylf_v1_eu_scro", "pydantic-ai-gateway", "pylf_v1_eu_scro-pydantic-ai-gateway", "gateway-eu.pydantic.dev"],
    ["pylf_v1_staging_scro", "paig.staging", "pylf_v1_staging_scro-paig-staging", "gateway.pydantic.info"],
  ]) {
    assert.equal(credentialPlaceholder(part, id), want);
    assert.equal(gatewayKeyHost(new TextEncoder().encode(want)), host, want);
  }
});

test("JWT-shaped placeholders keep 3 segments, valid JSON claims, and reject incompatible presets", () => {
  const header = JSON.parse(Buffer.from(JWT_PLACEHOLDER_HEADER, "base64url").toString("utf8"));
  const payload = JSON.parse(Buffer.from(JWT_PLACEHOLDER_PAYLOAD, "base64url").toString("utf8"));
  assert.deepEqual(header, { alg: "none", typ: "JWT" });
  assert.deepEqual(payload, { sub: "0", iat: 0, exp: 4102444800 });

  const decodeB64Url = (seg) => {
    const b64 = seg.replace(/-/g, "+").replace(/_/g, "/");
    return atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
  };
  const jwt = credentialPlaceholder("scro", "api.prod", "jwt");
  assert.equal(jwt, `${JWT_PLACEHOLDER_PREFIX}scro-api-prod-AA`);
  assert.equal(jwt.split(".").length, 3);
  assert.equal(jwt.includes("scro"), true);
  assert.equal(isJwtPlaceholder(jwt), true);
  assert.equal(isJwtPlaceholder(JWT_PLACEHOLDER_PREFIX), false);
  assert.equal(isJwtPlaceholder(`${JWT_PLACEHOLDER_PREFIX}scro-a.b`), false);
  assert.equal(isJwtPlaceholder(`${JWT_PLACEHOLDER_PREFIX}no-marker`), false);
  assert.equal(isJwtPlaceholder(`${JWT_PLACEHOLDER_PREFIX}scro-deepseek`), true);
  assert.equal(isJwtPlaceholder(`${JWT_PLACEHOLDER_PREFIX}scro-api-prod-A`), true);
  assert.throws(() => credentialPlaceholder(jwt, "other", "jwt"));

  for (const [part, id] of [
    ["scro", "api"],
    ["scro", "ab"],
    ["scro", "abc"],
    ["scro", "abcd"],
    ["scro", "abcde"],
    ["scro", "deepseek"],
    ["scro", "custom-abcde"],
    ["scro", "openai"],
    ["scro", "anthropic"],
    ["scro", "gemini"],
    ["scro", "github"],
    ["scro", "cloudflare"],
    ["scro", "railway-project"],
    ["scro", "planetscale"],
    ["scro", "hetzner-cloud"],
    ["scro", "crates-io"],
    ["scro", "logfire-read"],
    ["scro", "zai-coding-plan"],
    ["hf_scro", "huggingface"],
    ["e2b_scro", "e2b"],
    ["sk-ant-oat01-scro", "claude-code"],
    ["ab", "scro"],
  ]) {
    const token = credentialPlaceholder(part, id, "jwt");
    const segs = token.split(".");
    assert.equal(segs.length, 3);
    assert.equal(segs[2].length % 4, 0, `${token} seg3 length must be multiple of 4`);
    for (const [i, seg] of segs.entries()) {
      assert.equal(Buffer.from(seg, "base64url").toString("base64url"), seg, `${token} seg${i} canonical base64url`);
      const std = seg.replace(/-/g, "+").replace(/_/g, "/");
      const padded = std + "=".repeat((4 - (std.length % 4)) % 4);
      assert.equal(btoa(atob(padded)).replace(/=+$/, ""), std, `${token} seg${i} atob/btoa round-trip`);
      if (i === 2) {
        assert.equal(btoa(atob(std)), std, `${token} seg2 unpadded atob/btoa round-trip`);
      }
    }
    assert.deepEqual(JSON.parse(decodeB64Url(segs[0])), { alg: "none", typ: "JWT" });
    assert.deepEqual(JSON.parse(decodeB64Url(segs[1])), { sub: "0", iat: 0, exp: 4102444800 });
  }

  for (const gwHost of ["gateway-us.pydantic.dev", "gateway-eu.pydantic.dev", "gateway.pydantic.info", "gateway-us.pydantic.dev:443", "GATEWAY-EU.PYDANTIC.DEV.", "GATEWAY.PYDANTIC.INFO:443."]) {
    assert.notEqual(gatewayRegion(gwHost), null, gwHost);
  }
  assert.equal(["gateway-us.pydantic.dev", "gateway-eu.pydantic.dev"].some((h) => gatewayRegion(h) !== null), true);

  for (const bad of ["aws", "cloudflare-r2", "slack", "slack-user", "mcp", "mcp-oauth", "pydantic-ai-gateway"]) {
    assert.equal(supportsJwtPlaceholder(bad), false, bad);
  }
  for (const ok of ["openai", "anthropic", "github", "cloudflare", "custom"]) {
    assert.equal(supportsJwtPlaceholder(ok), true, ok);
  }
});

test("presetForEnv maps the phase-3 names", () => {
  const bulk = {
    CEREBRAS_API_KEY: "cerebras",
    FIREWORKS_API_KEY: "fireworks",
    TOGETHER_API_KEY: "together",
    DEEPINFRA_API_KEY: "deepinfra",
    DEEPINFRA_API_TOKEN: "deepinfra",
    MOONSHOTAI_API_KEY: "moonshotai",
    MOONSHOT_API_KEY: "moonshotai",
    XAI_API_KEY: "xai",
    ZAI_API_KEY: "zai",
    CLAUDE_CODE_OAUTH_TOKEN: "claude-code",
    ZAI_CODING_PLAN_API_KEY: "zai-coding-plan",
    Z_AI_API_KEY: "zai-coding-plan",
    ZAI_CODING_PLAN_BACKUP_KEY: "zai-coding-plan",
    ZAI_CODING_PLAN_KEY_2: "zai-coding-plan",
    ELEVENLABS_API_KEY: "elevenlabs",
    MINIMAX_API_KEY: "minimax",
    TYPESAFE_API_KEY: "typesafe",
    PYDANTIC_AI_GATEWAY_API_KEY: "pydantic-ai-gateway",
    PAIG_API_KEY: "pydantic-ai-gateway",
    REFUSELESS_API_KEY: "refuseless",
    ORCAROUTER_API_KEY: "orcarouter",
    LOGFIRE_TOKEN: "logfire",
    LOGFIRE_READ_TOKEN: "logfire-read",
    TAVILY_API_KEY: "tavily",
    TINIFY_KEY: "tinify",
    PINECONE_API_KEY: "pinecone",
    TS_API_KEY: "tailscale",
    VULTR_API_KEY: "vultr",
    E2B_API_KEY: "e2b",
    FAL_KEY: "fal",
    VERCEL_TOKEN: "vercel",
    PLANETSCALE_SERVICE_TOKEN: "planetscale",
    PLANETSCALE_SERVICE_TOKEN_ID: "planetscale",
    SCRAPECREATORS_API_KEY: "scrapecreators",
    AGENT37_API_KEY: "agent37",
    FISH_API_KEY: "fishaudio",
    SCW_SECRET_KEY: "scaleway",
    META_API_KEY: "meta",
  };
  for (const [name, preset] of Object.entries(bulk)) assert.deepEqual(presetForEnv(name), { kind: "bulk", preset }, name);
  assert.deepEqual(presetForEnv("GITHUB_PERSONAL_ACCESS_TOKEN"), { kind: "single", preset: "github" });
  // A Cloudflare token carries the gate cloudflare, which credential.put_many refuses.
  assert.deepEqual(presetForEnv("CLOUDFLARE_API_TOKEN"), { kind: "single", preset: "cloudflare" });
  assert.deepEqual(presetForEnv("CF_API_TOKEN"), { kind: "single", preset: "cloudflare" });
  // A Railway token carries the gate railway, which credential.put_many refuses.
  assert.deepEqual(presetForEnv("RAILWAY_API_TOKEN"), { kind: "single", preset: "railway" });
  assert.deepEqual(presetForEnv("RAILWAY_TOKEN"), { kind: "single", preset: "railway-project" });
  // A Fly.io token carries the gate fly, which credential.put_many refuses.
  assert.deepEqual(presetForEnv("FLY_API_TOKEN"), { kind: "single", preset: "fly" });
  assert.deepEqual(presetForEnv("FLY_ACCESS_TOKEN"), { kind: "single", preset: "fly" });
  assert.deepEqual(presetForEnv("SLACK_BOT_TOKEN"), { kind: "single", preset: "slack" });
  assert.deepEqual(presetForEnv("SLACK_USER_TOKEN"), { kind: "single", preset: "slack-user" });
  // A Hetzner Cloud token carries the gate hetzner, which credential.put_many refuses.
  assert.deepEqual(presetForEnv("HCLOUD_TOKEN"), { kind: "single", preset: "hetzner-cloud" });
  // A Polar token carries the gate polar, which credential.put_many refuses.
  assert.deepEqual(presetForEnv("POLAR_ACCESS_TOKEN"), { kind: "single", preset: "polar" });
  assert.deepEqual(presetForEnv("PYDANTIC_AI_GATEWAY_BASE_URL"), { kind: "host", preset: "pydantic-ai-gateway" });
  assert.deepEqual(presetForEnv("PAIG_BASE_URL"), { kind: "host", preset: "pydantic-ai-gateway" });
  assert.deepEqual(presetForEnv("TYPESAFE_BASE_URL"), { kind: "host", preset: "typesafe" });
  assert.deepEqual(presetForEnv("ORCAROUTER_BASE_URL"), { kind: "host", preset: "orcarouter" });
  // The xAI management key is refused with its own reason, before the
  // generic management rule.
  const xai = classifyEnv("XAI_MANAGEMENT_KEY", new TextEncoder().encode("xai-m"));
  assert.equal(xai.kind, "refuse");
  assert.match(xai.reason, /^an xAI management key: /);
  assert.equal(presetForEnv("MOONSHOTAI_BASE_URL").kind, "unmapped");
  // A ZAI_CODING_PLAN_ name maps unless it ends as a setting or a path.
  for (const name of ["ZAI_CODING_PLAN_", "ZAI_CODING_PLAN_BASE_URL", "ZAI_CODING_PLAN_KEY_FILE", "ZAI_CODING_PLAN__X", "ZAI_CODING_PLANX_KEY"]) {
    assert.deepEqual(presetForEnv(name), { kind: "unmapped" }, name);
  }
  assert.equal(classifyEnv("ZAI_CODING_PLAN_BASE_URL", new TextEncoder().encode("https://api.z.ai/api/coding/paas/v4")).kind, "setting");
  assert.equal(classifyEnv("ZAI_CODING_PLAN_ADMIN_KEY", new TextEncoder().encode("z")).kind, "refuse");
  // PlanetScale names never pair with a suffix, like AWS key pairs.
  assert.deepEqual(presetForEnv("PLANETSCALE_SERVICE_TOKEN_STAGING"), { kind: "unmapped" });
});

test("planImport pairs PLANETSCALE_SERVICE_TOKEN_ID and PLANETSCALE_SERVICE_TOKEN, accepts combined <id>:<token>, and refuses bare tokens", () => {
  const dec = (b) => new TextDecoder().decode(b);
  // 1. Standard two-variable PlanetScale .env pair joins into <id>:<token> and maps both env names.
  const paired = planImport(parseDotenv("PLANETSCALE_SERVICE_TOKEN_ID=tokid123\nPLANETSCALE_SERVICE_TOKEN=pscale_tkn_secretvalue\n").entries);
  assert.equal(paired.credentials.length, 1);
  assert.equal(paired.credentials[0].preset, "planetscale");
  assert.equal(paired.credentials[0].id, "planetscale");
  assert.deepEqual(paired.credentials[0].names, ["PLANETSCALE_SERVICE_TOKEN", "PLANETSCALE_SERVICE_TOKEN_ID"]);
  assert.equal(dec(paired.credentials[0].value), "tokid123:pscale_tkn_secretvalue");
  assert.deepEqual(paired.unmapped, []);
  assert.deepEqual(paired.settings, []);
  wipe(paired.credentials);

  // 2. Single combined <id>:<token> value in PLANETSCALE_SERVICE_TOKEN imports directly.
  const combined = planImport(parseDotenv("PLANETSCALE_SERVICE_TOKEN=tokid123:pscale_tkn_secretvalue\n").entries);
  assert.equal(combined.credentials.length, 1);
  assert.equal(combined.credentials[0].preset, "planetscale");
  assert.deepEqual(combined.credentials[0].names, ["PLANETSCALE_SERVICE_TOKEN"]);
  assert.equal(dec(combined.credentials[0].value), "tokid123:pscale_tkn_secretvalue");
  assert.deepEqual(combined.unmapped, []);
  wipe(combined.credentials);

  // 3. Bare PLANETSCALE_SERVICE_TOKEN without ':' and without ID is never sealed; listed as unmapped with reason.
  const bare = planImport(parseDotenv("PLANETSCALE_SERVICE_TOKEN=pscale_tkn_onlysecret\n").entries);
  assert.deepEqual(bare.credentials, []);
  assert.equal(bare.unmapped.length, 1);
  assert.equal(bare.unmapped[0].name, "PLANETSCALE_SERVICE_TOKEN");
  assert.match(bare.unmapped[0].reason, /PLANETSCALE_SERVICE_TOKEN_ID/);

  // 4. Lone PLANETSCALE_SERVICE_TOKEN_ID without token is listed as unmapped with reason.
  const loneId = planImport(parseDotenv("PLANETSCALE_SERVICE_TOKEN_ID=tokid123\n").entries);
  assert.deepEqual(loneId.credentials, []);
  assert.equal(loneId.unmapped.length, 1);
  assert.equal(loneId.unmapped[0].name, "PLANETSCALE_SERVICE_TOKEN_ID");
  assert.match(loneId.unmapped[0].reason, /PLANETSCALE_SERVICE_TOKEN/);

  // 5. Paired entries where token already contains ':' are refused rather than double-prefixed.
  const doubleColon = planImport(parseDotenv("PLANETSCALE_SERVICE_TOKEN_ID=tokid123\nPLANETSCALE_SERVICE_TOKEN=tokid123:pscale_tkn_x\n").entries);
  assert.deepEqual(doubleColon.credentials, []);
  assert.equal(doubleColon.unmapped.length, 2);
  assert.match(doubleColon.unmapped[0].reason, /without ':'/);

  // 6. pairPlanetScale groups strictly per source file.
  const enc = (s) => new TextEncoder().encode(s);
  const crossSource = pairPlanetScale([
    { source: "a.env", name: "PLANETSCALE_SERVICE_TOKEN_ID", value: enc("idA") },
    { source: "b.env", name: "PLANETSCALE_SERVICE_TOKEN", value: enc("pscale_tkn_B") },
  ]);
  assert.deepEqual(crossSource.pairs, []);
  assert.equal(crossSource.listed.length, 2);
});

test("baseUrlHost", () => {
  const host = (s) => baseUrlHost(new TextEncoder().encode(s));
  assert.deepEqual(host("https://gateway-eu.pydantic.dev/proxy"), { host: "gateway-eu.pydantic.dev" });
  assert.deepEqual(host("https://Gateway.Example.COM"), { host: "gateway.example.com" });
  assert.deepEqual(host("https://gateway.pydantic.info:443/proxy/"), { host: "gateway.pydantic.info" });
  for (const bad of [
    "http://gateway-us.pydantic.dev/proxy",
    "https://gateway-us.pydantic.dev:8443/proxy",
    "https://user:pw@gateway-us.pydantic.dev/proxy",
    "https://gateway-us.pydantic.dev@evil.example/proxy",
    "https://localhost/proxy",
    "https://10.0.0.1/proxy",
    "https://[::1]/proxy",
    "https://-bad.example/proxy",
    "https://a..example/proxy",
    "https://gateway.example/a b",
    "gateway-us.pydantic.dev",
  ]) assert.ok(host(bad).reason, bad);
});

test("registry entries name a preset and the placeholder their value answers to", () => {
  for (const [name, preset, env] of [
    ["[registry.npmjs.org] _authToken", "npm", "NPM_TOKEN"],
    ["[pypi] password", "pypi", "TWINE_PASSWORD"],
    ["[testpypi] password", "testpypi", "TWINE_PASSWORD"],
    ["[registry] token", "crates-io", "CARGO_REGISTRY_TOKEN"],
  ]) {
    assert.deepEqual(classifyEnv(name, new TextEncoder().encode("x")), { kind: "bulk", preset });
    assert.equal(entryEnv(name), env);
  }
  assert.equal(entryEnv("OPENAI_API_KEY"), "OPENAI_API_KEY");
  assert.deepEqual(presetForEnv("[npm.pkg.github.com] _authToken"), { kind: "unmapped" });
});

test("a preset's ask rules travel with its other rules", () => {
  const ask = [{ host: "a.example", methods: ["DELETE"], path: "/x" }];
  const p = { name: "p", allow: [{ host: "a.example", methods: ["GET"], path: "/**" }], ask, deny: [], inject: [{ host: "a.example", scheme: "bearer" }] };
  assert.deepEqual(rehost(p, "b.example").ask, [{ ...ask[0], host: "b.example" }]);
  const t = { ...p, host_params: { r: "^[a-z]+$" }, ask: [{ ...ask[0], host: "{r}.example" }], allow: [{ ...p.allow[0], host: "{r}.example" }], inject: [{ host: "{r}.example", scheme: "bearer" }] };
  assert.deepEqual(fillPreset(t, { r: ["eu"] }).ask, [{ ...ask[0], host: "eu.example" }]);
  assert.equal("ask" in fillPreset({ ...t, ask: undefined }, { r: ["eu"] }), false);
});

test("a credential with ask rules alone is of its preset", () => {
  const ask = [{ host: "upload.example", methods: ["POST"], path: "/legacy" }];
  const p = { name: "up", allow: [], ask, deny: [], inject: [{ host: "upload.example", scheme: "bearer" }], placeholder: "up_scro" };
  assert.equal(presetPart([p], ask, p.inject), "up_scro");
  assert.equal(presetAskUpdate([p], { allow: [], ask, inject: p.inject }), null);
});

test("rehost", () => {
  const p = {
    name: "pydantic-ai-gateway",
    allow: [{ host: "gateway-us.pydantic.dev", methods: ["*"], path: "/proxy/**" }, { host: "gateway-eu.pydantic.dev", methods: ["*"], path: "/proxy/**" }],
    deny: [],
    inject: [{ host: "gateway-us.pydantic.dev", scheme: "bearer" }, { host: "gateway-eu.pydantic.dev", scheme: "bearer" }],
  };
  assert.deepEqual(rehost(p, "gw.example.com"), {
    allow: [{ host: "gw.example.com", methods: ["*"], path: "/proxy/**" }],
    deny: [],
    inject: [{ host: "gw.example.com", scheme: "bearer" }],
  });
  const header = { ...p, inject: [{ host: "a.example", scheme: "header", name: "Authorization" }, { host: "b.example", scheme: "header", name: "Authorization" }] };
  assert.deepEqual(rehost(header, "c.example").inject, [{ host: "c.example", scheme: "header", name: "Authorization" }]);
  const mixed = { ...p, inject: [{ host: "a.example", scheme: "bearer" }, { host: "b.example", scheme: "token" }] };
  assert.throws(() => rehost(mixed, "c.example"));
});

test("planImport reads a base URL as a host and a setting", () => {
  const plan = planImport(parseDotenv(
    [
      "PYDANTIC_AI_GATEWAY_API_KEY=pylf_v1_eu_1",
      "PYDANTIC_AI_GATEWAY_BASE_URL=https://gateway-eu.pydantic.dev/proxy",
      "PAIG_BASE_URL=ftp://nope",
      "XAI_MANAGEMENT_KEY=xai-m",
    ].join("\n"),
  ).entries);
  assert.deepEqual(plan.credentials.map((c) => [c.id, c.names]), [["pydantic-ai-gateway", ["PYDANTIC_AI_GATEWAY_API_KEY"]]]);
  assert.deepEqual(plan.hosts, [
    { name: "PYDANTIC_AI_GATEWAY_BASE_URL", preset: "pydantic-ai-gateway", line: 2, host: "gateway-eu.pydantic.dev" },
    { name: "PAIG_BASE_URL", preset: "pydantic-ai-gateway", line: 3, reason: "not an https URL with a host name and no port" },
  ]);
  assert.deepEqual(plan.settings, [{ name: "PYDANTIC_AI_GATEWAY_BASE_URL", line: 2 }, { name: "PAIG_BASE_URL", line: 3 }]);
  assert.deepEqual(plan.refused.map((r) => r.name), ["XAI_MANAGEMENT_KEY"]);
});

test("a key name pairs with a suffix, and its base URL with the same suffix", () => {
  const enc = new TextEncoder();
  assert.deepEqual(presetForEnv("PYDANTIC_AI_GATEWAY_API_KEY_PROD_US"), { kind: "bulk", preset: "pydantic-ai-gateway", suffix: "_PROD_US" });
  assert.deepEqual(presetForEnv("PYDANTIC_AI_GATEWAY_API_KEY_STAGING"), { kind: "bulk", preset: "pydantic-ai-gateway", suffix: "_STAGING" });
  assert.deepEqual(presetForEnv("PYDANTIC_AI_GATEWAY_BASE_URL_STAGING"), { kind: "host", preset: "pydantic-ai-gateway", suffix: "_STAGING" });
  assert.deepEqual(presetForEnv("OPENAI_API_KEY_backup2"), { kind: "bulk", preset: "openai", suffix: "_backup2" });
  assert.deepEqual(presetForEnv("LOGFIRE_READ_TOKEN_X"), { kind: "bulk", preset: "logfire-read", suffix: "_X" });
  assert.deepEqual(presetForEnv("GH_TOKEN_WORK"), { kind: "single", preset: "github", suffix: "_WORK" });
  // No pair: a name that only starts like one, an empty or odd suffix, AWS
  // names, a setting or a path.
  for (const name of ["OPENAI_API_KEYS", "OPENAI_API_KEY_", "OPENAI_API_KEY__X", "OPENAI_API_KEY_X_", "OPENAI_API_KEY-X",
    "AWS_ACCESS_KEY_ID_PROD", "AWS_SECRET_ACCESS_KEY_PROD", "OPENAI_API_KEY_BASE_URL", "OPENAI_API_KEY_REGION", "HF_TOKEN_PATH", "GITHUB_TOKEN_FILE"]) {
    assert.deepEqual(presetForEnv(name), { kind: "unmapped" }, name);
  }
  assert.equal(classifyEnv("AWS_ACCESS_KEY_ID_PROD", enc.encode("AKIA")).kind, "unmapped");
  // A paired name holding ADMIN or MANAGEMENT is a management key, suffix or not.
  for (const name of ["OPENAI_API_KEY_ADMIN", "ANTHROPIC_API_KEY_MANAGEMENT_1"]) {
    assert.deepEqual(classifyEnv(name, enc.encode("k")), { kind: "refuse", reason: "a management key: it can create or manage other keys" }, name);
  }

  const plan = planImport(parseDotenv([
    "PYDANTIC_AI_GATEWAY_API_KEY_STAGING=pylf_v1_staging_1",
    "PYDANTIC_AI_GATEWAY_BASE_URL_STAGING=https://gw-staging.example.com/proxy",
    "OPENAI_API_KEY=sk-1",
    "OPENAI_API_KEY_BACKUP=sk-1",
    "ANTHROPIC_API_KEY=sk-ant-1",
    "ANTHROPIC_API_KEY_OLD=sk-ant-0",
  ].join("\n")).entries);
  // Two keys for one preset are two credentials.
  assert.deepEqual(plan.credentials.map((c) => [c.id, c.names, c.keyHost]), [
    ["anthropic", ["ANTHROPIC_API_KEY"], undefined],
    ["anthropic-api-key-old", ["ANTHROPIC_API_KEY_OLD"], undefined],
    ["openai", ["OPENAI_API_KEY", "OPENAI_API_KEY_BACKUP"], undefined],
    ["pydantic-ai-gateway", ["PYDANTIC_AI_GATEWAY_API_KEY_STAGING"], "gateway.pydantic.info"],
  ]);
  assert.deepEqual(plan.hosts, [{ name: "PYDANTIC_AI_GATEWAY_BASE_URL_STAGING", preset: "pydantic-ai-gateway", line: 2, host: "gw-staging.example.com" }]);
  assert.deepEqual(plan.settings, [{ name: "PYDANTIC_AI_GATEWAY_BASE_URL_STAGING", line: 2 }]);
});

test("account ids are settings, and the Cloudflare global key is refused under both its names", () => {
  const enc = new TextEncoder();
  for (const name of ["CLOUDFLARE_ACCOUNT_ID", "R2_ACCOUNT_ID", "cloudflare_account_id"]) assert.deepEqual(classifyEnv(name, enc.encode("0123abcd")), { kind: "setting" }, name);
  for (const name of ["CLOUDFLARE_API_KEY", "CF_API_KEY"]) {
    const cf = classifyEnv(name, enc.encode("cf-global"));
    assert.equal(cf.kind, "refuse", name);
    assert.match(cf.reason, /^a Cloudflare global API key: /);
  }
  const plan = planImport(parseDotenv("CLOUDFLARE_API_KEY=cf-global\nCLOUDFLARE_ACCOUNT_ID=0123abcd\nCLOUDFLARE_API_TOKEN=cf-token\nCF_API_KEY=cf-global").entries);
  assert.deepEqual(plan.refused.map((r) => r.name), ["CLOUDFLARE_API_KEY", "CF_API_KEY"]);
  assert.deepEqual(plan.settings, [{ name: "CLOUDFLARE_ACCOUNT_ID", line: 2 }]);
  assert.deepEqual(plan.credentials, []);
  assert.deepEqual(plan.single, [{ name: "CLOUDFLARE_API_TOKEN", preset: "cloudflare", line: 3 }]);
});

test("skippedGate names the gate a credential stored before its preset gained one skips (C315)", () => {
  const rule = (host) => ({ host, methods: ["*"], path: "/**" });
  const presets = [
    { name: "cloudflare", gate: "cloudflare", allow: [rule("api.cloudflare.com")], deny: [], inject: [] },
    { name: "github", gate: "github", allow: [rule("api.github.com")], deny: [], inject: [] },
    { name: "aws", gate: "aws", allow: [rule("iam.amazonaws.com")], deny: [], inject: [] },
    { name: "openai", gate: "", allow: [rule("api.openai.com")], deny: [], inject: [] },
  ];
  assert.equal(skippedGate(presets, { gate: "", allow: [rule("api.cloudflare.com")] }).name, "cloudflare");
  assert.equal(skippedGate(presets, { gate: "cloudflare", allow: [rule("api.cloudflare.com")] }), null);
  assert.equal(skippedGate(presets, { gate: "", allow: [rule("api.openai.com")] }), null);
  // A credential with no gate on an AWS host never attaches there, so it skips nothing.
  assert.equal(skippedGate(presets, { gate: "", allow: [rule("iam.amazonaws.com")] }), null);
  assert.equal(skippedGate(null, { gate: "", allow: [rule("api.cloudflare.com")] }), null);
});

test("a Pydantic AI Gateway key names its host, as pydantic-ai's _infer_base_url reads it", () => {
  const host = (s) => gatewayKeyHost(new TextEncoder().encode(s));
  // Each pair also checked against _PYDANTIC_TOKEN_PATTERN in providers/gateway.py.
  for (const [key, want] of [
    ["pylf_v1_us_abc", "gateway-us.pydantic.dev"],
    ["pylf_v2_eu_x-y_z", "gateway-eu.pydantic.dev"],
    ["pylf_v10_ap_A-9_", "gateway-ap.pydantic.dev"],
    ["pylf_v1_staging_abc", "gateway.pydantic.info"],
    ["pylf_v1_stagingeu_x", "gateway.pydantic.info"],
    ["pylf_v_us_x", null],
    ["pylf_v1__x", null],
    ["pylf_v1_us_", null],
    ["pylf_v1_us", null],
    ["pylf_v1_US_x", null],
    ["pylf_v1_us1_x", null],
    ["pylf_v1_us_a b", null],
    ["pylf_v1_us_a.b", null],
    ["pylf_v1_us_é", null],
    ["Pylf_v1_us_x", null],
    ["sk-proj-1", null],
    ["", null],
    [`pylf_v1_${"a".repeat(56)}_x`, null],
  ]) assert.equal(host(key), want, key);
  assert.equal(host(`pylf_v1_${"a".repeat(55)}_x`), `gateway-${"a".repeat(55)}.pydantic.dev`);

  assert.equal(gatewayPlaceholder(["gateway-us.pydantic.dev"]), "pylf_v1_us_scro");
  assert.equal(gatewayPlaceholder(["gateway-eu.pydantic.dev", "gateway-eu.pydantic.dev"]), "pylf_v1_eu_scro");
  assert.equal(gatewayPlaceholder(["gateway.pydantic.info"]), "pylf_v1_staging_scro");
  // Each placeholder names its host again.
  for (const p of ["pylf_v1_us_scro", "pylf_v1_staging_scro"]) assert.equal(gatewayPlaceholder([host(p)]), p);
  for (const hosts of [[], ["gateway-us.pydantic.dev", "gateway-eu.pydantic.dev"], ["gw.example.com"], ["gateway-staging.pydantic.dev"],
    ["gateway-us.pydantic.dev", "api.openai.com"], ["gateway-u1.pydantic.dev"]]) {
    assert.equal(gatewayPlaceholder(hosts), null, hosts.join());
  }
});

// The example key pair of AWS's IAM documentation, never a real key.
const AWS_ID = "AKIAIOSFODNN7EXAMPLE";
const AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

test("planImport joins an AWS key pair into one credential, with the file's regions", () => {
  const plan = planImport(parseDotenv([
    `AWS_SECRET_ACCESS_KEY=${AWS_SECRET}`,
    "AWS_REGION=eu-west-1",
    "OPENAI_API_KEY=sk-1",
    `export AWS_ACCESS_KEY_ID=${AWS_ID}`,
    "AWS_DEFAULT_REGION=eu-west-1",
  ].join("\n")).entries);
  assert.deepEqual(plan.credentials.map((c) => [c.id, c.preset, c.names, c.lines, text(c.value), c.regions]), [
    ["aws", "aws", ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"], [4, 1], `${AWS_ID}:${AWS_SECRET}`, ["eu-west-1"]],
    ["openai", "openai", ["OPENAI_API_KEY"], [3], "sk-1", undefined],
  ]);
  assert.deepEqual(plan.settings.map((x) => x.name), ["AWS_REGION", "AWS_DEFAULT_REGION"]);
  assert.deepEqual(plan.unmapped, []);
  // Two regions are both kept, AWS_REGION first.
  const two = planImport(parseDotenv(`AWS_ACCESS_KEY_ID=${AWS_ID}\nAWS_SECRET_ACCESS_KEY=${AWS_SECRET}\nAWS_DEFAULT_REGION=us-east-1\nAWS_REGION=eu-west-1`).entries);
  assert.deepEqual(two.credentials[0].regions, ["eu-west-1", "us-east-1"]);
});

test("planImport lists an AWS pair it cannot store, with its reason", () => {
  for (const [lines, reason, names] of [
    [[`AWS_ACCESS_KEY_ID=${AWS_ID}`, `AWS_SECRET_ACCESS_KEY=${AWS_SECRET}`, "AWS_SESSION_TOKEN=FwoGZX"], /also sets AWS_SESSION_TOKEN, so these keys are temporary/, ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"]],
    [["AWS_ACCESS_KEY_ID=ASIAIOSFODNN7EXAMPLE", `AWS_SECRET_ACCESS_KEY=${AWS_SECRET}`], /temporary access key id \(ASIA…\)/, ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"]],
    [[`AWS_ACCESS_KEY_ID=${AWS_ID}`], /has no AWS_SECRET_ACCESS_KEY/, ["AWS_ACCESS_KEY_ID"]],
    [[`AWS_SECRET_ACCESS_KEY=${AWS_SECRET}`], /has no AWS_ACCESS_KEY_ID/, ["AWS_SECRET_ACCESS_KEY"]],
  ]) {
    const plan = planImport(parseDotenv(lines.join("\n")).entries);
    assert.deepEqual(plan.credentials, [], lines.join());
    assert.deepEqual(plan.unmapped.map((u) => u.name).sort(), [...names].sort(), lines.join());
    for (const u of plan.unmapped) if (u.name !== "AWS_SESSION_TOKEN") assert.match(u.reason, reason);
    assert.ok(!JSON.stringify(plan.unmapped).includes(AWS_SECRET));
  }
});

test("pairAws joins one pair per source and profile, as an intake uploads them", () => {
  const enc = new TextEncoder();
  const e = (index, source, name, value) => ({ index, source, name, value: enc.encode(value) });
  const entries = [
    e(0, "~/.aws/credentials", "[default] aws_access_key_id", AWS_ID),
    e(1, "~/.aws/credentials", "[default] aws_secret_access_key", AWS_SECRET),
    e(2, "~/.aws/config", "[ci] aws_secret_access_key", "ci-secret"),
    e(3, "~/.aws/config", "[ci] aws_access_key_id", "AKIACIEXAMPLE0000000"),
    e(4, "~/project/.env", "AWS_ACCESS_KEY_ID", "AKIAENVEXAMPLE000000"),
    e(5, "~/other/.env", "AWS_SECRET_ACCESS_KEY", "lonely"),
    e(6, "~/.aws/credentials", "[tmp] aws_access_key_id", "AKIATMPEXAMPLE000000"),
    e(7, "~/.aws/credentials", "[tmp] aws_secret_access_key", "tmp"),
    e(8, "~/.aws/credentials", "[tmp] aws_session_token", "tok"),
    e(9, "~/project/.env", "OPENAI_API_KEY", "sk-1"),
  ];
  const r = pairAws(entries);
  assert.deepEqual(r.pairs.map((p) => [p.source, p.profile, p.entries.map((x) => x.index), text(p.value)]), [
    ["~/.aws/credentials", "default", [0, 1], `${AWS_ID}:${AWS_SECRET}`],
    ["~/.aws/config", "ci", [3, 2], "AKIACIEXAMPLE0000000:ci-secret"],
  ]);
  assert.deepEqual(r.listed.map((l) => [l.entry.index, l.reason.split(",")[0]]), [
    [4, "the source has no AWS_SECRET_ACCESS_KEY"],
    [5, "the source has no AWS_ACCESS_KEY_ID"],
    [6, "the source also sets aws_session_token in [tmp]"],
    [7, "the source also sets aws_session_token in [tmp]"],
  ]);
  assert.deepEqual(r.rest.map((x) => x.index), [8, 9]);
  // The joined value is new bytes: zeroing the entries leaves it to the caller.
  wipe(entries);
  assert.equal(text(r.pairs[0].value), `${AWS_ID}:${AWS_SECRET}`);
});

// proxy/docs/testdata/host_templates.json: the preset aws as GET
// /v1/presets serves it, and what the proxy process's presets.Preset.Fill,
// ParamValues and SetupFor give, which the page's functions must give alike.
const templateVectors = JSON.parse(readFileSync(new URL("../../docs/testdata/host_templates.json", import.meta.url), "utf8"));

test("fillPreset fills the preset aws as the proxy process does", () => {
  const p = templateVectors.preset;
  for (const c of templateVectors.fills) {
    assert.deepEqual(fillPreset(p, c.values, c.services), { allow: c.allow, deny: c.deny, inject: c.inject }, JSON.stringify([c.values, c.services]));
  }
  assert.deepEqual(presetServices(p), ["bedrock-runtime", "bedrock", "iam", "sts", "secretsmanager", "ssm", "ec2", "servicequotas", "s3"]);
  assert.equal(templateService("{b}.s3.{r}.amazonaws.com"), "s3");
});

test("upgradeRules gives a credential that skips its preset's gate the rules a new one gets, templates filled from its hosts", () => {
  const rule = (host, path = "/**") => ({ host, methods: ["*"], path });
  const cloudflare = { name: "cloudflare", gate: "cloudflare", allow: [rule("api.cloudflare.com")], deny: [rule("api.cloudflare.com", "/client/v4/user/tokens")],
    inject: [{ host: "api.cloudflare.com", scheme: "bearer" }] };
  const stored = { gate: "", allow: [rule("api.cloudflare.com")], deny: [rule("api.cloudflare.com", "/client/v4/memberships/**")], inject: cloudflare.inject };
  assert.deepEqual(upgradeRules(cloudflare, stored), { allow: cloudflare.allow, deny: cloudflare.deny, inject: cloudflare.inject });
  // A preset with host templates gets back each fill from the hosts it filled.
  for (const c of templateVectors.fills.filter((f) => f.services)) {
    assert.deepEqual(upgradeRules(templateVectors.preset, { gate: "", allow: c.allow }), { allow: c.allow, deny: c.deny, inject: c.inject }, JSON.stringify(c.values));
  }
});

test("paramValues and fillSetup read hosts and lines as the proxy process does", () => {
  const p = templateVectors.preset;
  for (const c of templateVectors.param_values) {
    assert.deepEqual(paramValues(p, c.hosts.map((host) => ({ host }))), c.values, c.hosts.join());
  }
  for (const c of templateVectors.setup) {
    const { lines, left } = fillSetup(p, c.values);
    assert.deepEqual(lines, c.lines);
    assert.deepEqual([...left.keys()], c.values.r.length === 1 ? [] : ["r"]);
  }
  assert.ok(namesHost(p, "bedrock-runtime.eu-west-1.amazonaws.com:443") && namesHost(p, "IAM.amazonaws.com") && !namesHost(p, "sts.amazonaws.com"));
  assert.deepEqual(namedServices(p, ["iam.amazonaws.com", "my-bucket.s3.amazonaws.com", "bedrock.eu-west-1.amazonaws.com"].map((host) => ({ host }))), ["bedrock", "iam", "s3"]);
  // A preset without templates keeps its lines.
  assert.deepEqual(fillSetup({ setup: ["export HF_HUB_DISABLE_XET=1"] }, {}).lines, ["export HF_HUB_DISABLE_XET=1"]);
});

test("fillPreset and paramValues fill the preset gcp's {l}-aiplatform hosts as the proxy process does", () => {
  const g = templateVectors.gcp;
  for (const c of g.fills) {
    assert.deepEqual(fillPreset(g.preset, c.values, c.services), { allow: c.allow, deny: c.deny, inject: c.inject }, JSON.stringify([c.values, c.services]));
  }
  for (const c of g.param_values) {
    assert.deepEqual(paramValues(g.preset, c.hosts.map((host) => ({ host }))), c.values, c.hosts.join());
  }
  assert.equal(templateService("{l}-aiplatform.googleapis.com"), "aiplatform");
  assert.equal(templateService("{l}-speech.googleapis.com"), "speech");
  assert.equal(templateService("us-speech.googleapis.com"), "speech");
  assert.equal(templateService("eu-speech.googleapis.com"), "speech");
  assert.ok(namesHost(g.preset, "us-east5-aiplatform.googleapis.com") && namesHost(g.preset, "us-speech.googleapis.com") && namesHost(g.preset, "us-central1-speech.googleapis.com") && namesHost(g.preset, "oauth2.googleapis.com") && !namesHost(g.preset, "x-aiplatform.googleapis.com") && !namesHost(g.preset, "x-speech.googleapis.com"));
});

test("paramError checks a region and a bucket against the preset's patterns and S3's reserved suffixes", () => {
  const p = templateVectors.preset;
  assert.deepEqual(RESERVED_BUCKET_SUFFIXES, templateVectors.reserved_bucket_suffixes);
  for (const r of ["us-east-1", "eu-west-1", "ap-southeast-2", "il-central-1"]) assert.equal(paramError(p, "r", r), null, r);
  for (const r of ["us-gov-west-1", "aws-global", "US-EAST-1", "us-east-1 ", "cn-north-1", "eu-west"]) assert.ok(paramError(p, "r", r), r);
  for (const b of ["my-bucket", "logs-2026", "abc"]) assert.equal(paramError(p, "b", b), null, b);
  for (const b of ["ab", "my.bucket", "-bucket", "Bucket", "photos-s3alias", "photos--ol-s3", "photos--x-s3", "photos--table-s3"]) assert.ok(paramError(p, "b", b), b);
  assert.match(paramError(p, "b", "photos-s3alias"), /reserves/);
});

test("profileRegions prefills a profile's key pair from its [name] region, from either file", () => {
  const p = templateVectors.preset;
  const enc = new TextEncoder();
  const e = (index, source, name, value) => ({ index, source, name, value: enc.encode(value) });
  const entries = [
    e(0, "~/.aws/credentials", "[dev] aws_access_key_id", AWS_ID),
    e(1, "~/.aws/credentials", "[dev] aws_secret_access_key", AWS_SECRET),
    e(2, "~/.aws/config", "[dev] region", "eu-west-1"),
    e(3, "~/.aws/config", "[ci] aws_access_key_id", "AKIACIEXAMPLE0000000"),
    e(4, "~/.aws/config", "[ci] aws_secret_access_key", "ci-secret"),
    e(5, "~/.aws/config", "[ci] region", "us-gov-west-1"),
    e(6, "~/.aws/credentials", "[two] aws_access_key_id", "AKIATWOEXAMPLE000000"),
    e(7, "~/.aws/credentials", "[two] aws_secret_access_key", "two-secret"),
    e(8, "~/.aws/credentials", "[two] region", "us-east-1"),
    e(9, "~/.aws/config", "[two] region", "us-east-1"),
    e(10, "~/.aws/config", "[two] region", "ap-southeast-2"),
    e(11, "~/.aws/config", "[lone] region", "eu-central-1"),
    e(12, "~/project/.env", "AWS_ACCESS_KEY_ID", "AKIAENVEXAMPLE000000"),
    e(13, "~/project/.env", "AWS_SECRET_ACCESS_KEY", "env-secret"),
    e(14, "~/project/.env", "AWS_REGION", "eu-north-1"),
  ];
  const { pairs, rest } = pairAws(entries);
  const regions = profileRegions(p, entries);
  // The page's pairing (app.js planIntake): each pair takes its profile's
  // regions. A region the check refuses prefills nothing, and a .env pair
  // takes none from an intake.
  assert.deepEqual(pairs.map((x) => [x.profile, regions.get(x.profile) || []]), [
    ["dev", ["eu-west-1"]], ["ci", []], ["two", ["us-east-1", "ap-southeast-2"]], ["", []],
  ]);
  // A region whose profile has no key pair prefills nothing.
  assert.ok(!pairs.some((x) => x.profile === "lone"));
  // Every region entry stays with the rest, as a local setting.
  const settings = rest.filter((x) => classifyEnv(x.name, x.value).kind === "setting").map((x) => x.index);
  assert.deepEqual(settings, [2, 5, 8, 9, 10, 11, 14]);
});

test("git credential lines: GIT_CREDENTIAL_LINES are proxy/docs/testdata/git_credential_lines.json, as the CLI writes them", () => {
  const file = JSON.parse(readFileSync(new URL("../../docs/testdata/git_credential_lines.json", import.meta.url), "utf8"));
  assert.deepEqual([...GIT_CREDENTIAL_LINES], file.lines);
});

test("setup lines: setupLinesFor prints proxy/docs/testdata/setup_lines.json, as presets.SetupLines does", () => {
  const file = JSON.parse(readFileSync(new URL("../../docs/testdata/setup_lines.json", import.meta.url), "utf8"));
  assert.ok(file.cases.length >= 5);
  for (const c of file.cases) {
    const credentials = c.credentials.map((x) => ({ ...x, env: x.env || [] }));
    assert.deepEqual(setupLinesFor({ credentials, presets: file.presets, caHash: c.ca_hash, noProxy: c.no_proxy }), c.lines, c.name);
  }
});

test("a gcp offer's regions fill {l}, and the hosts that are no template stay whatever the locations", () => {
  const g = templateVectors.gcp.preset;
  assert.equal(offerParam(g), "l");
  assert.equal(offerParam(templateVectors.preset), "r");
  const hosts = (values) => [...new Set(fillPreset(g, values).allow.map((r) => r.host))];
  const always = g.allow.map((r) => r.host).filter((host) => !host.includes("{"));
  assert.deepEqual(hosts({ [offerParam(g)]: [] }), always);
  const filled = hosts({ [offerParam(g)]: ["us-central1", "europe-west4"] });
  for (const host of [...always, "us-central1-aiplatform.googleapis.com", "europe-west4-aiplatform.googleapis.com", "us-central1-speech.googleapis.com", "europe-west4-speech.googleapis.com"]) assert.ok(filled.includes(host), host);
  assert.equal(filled.length, always.length + 4);
  for (const l of ["us-central1", "northamerica-northeast1", "us", "eu"]) assert.equal(paramError(g, "l", l), null, l);
  for (const l of ["global", "US-CENTRAL1", "us-central", "asia"]) assert.ok(paramError(g, "l", l), l);
});

test("checkGoogleRoot takes the two kinds and refuses another type and a bad member before any tap, naming it", () => {
  const user = { type: "authorized_user", client_id: "764.apps.googleusercontent.com", client_secret: "s", refresh_token: "1//0r", universe_domain: "googleapis.com" };
  const pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n";
  const sa = { type: "service_account", client_email: "rec@p.iam.gserviceaccount.com", private_key_id: "k1", private_key: pem, token_uri: "https://oauth2.googleapis.com/token" };
  assert.deepEqual(checkGoogleRoot(JSON.stringify(user, null, 2)), { type: "authorized_user", client_id: user.client_id });
  assert.deepEqual(checkGoogleRoot(JSON.stringify(sa)), { type: "service_account", client_email: sa.client_email });
  for (const [root, error] of [
    [{ type: "external_account", audience: "x" }, 'type "external_account"; the vault takes authorized_user or service_account'],
    [{ type: "impersonated_service_account" }, 'type "impersonated_service_account"; the vault takes authorized_user or service_account'],
    [{ ...user, type: undefined }, "no type"],
    [{ ...user, client_secret: undefined }, "no client_secret"],
    [{ ...user, refresh_token: "" }, "refresh_token is empty"],
    [{ ...user, client_id: 7 }, "client_id is not a string"],
    [{ ...user, token_uri: 7 }, "token_uri is not a string"],
    [{ ...user, universe_domain: "example.com" }, "universe_domain is not googleapis.com"],
    [{ ...sa, private_key: "AAAA" }, "private_key is not one PKCS #8 PEM block"],
  ]) {
    assert.deepEqual(checkGoogleRoot(JSON.stringify(root)), { error }, error);
  }
  assert.deepEqual(checkGoogleRoot("[]"), { error: "not one JSON object" });
  assert.deepEqual(checkGoogleRoot('{"type": "authorized_user"'), { error: "not one JSON object" });
  assert.deepEqual(checkGoogleRoot(JSON.stringify({ ...user, pad: "x".repeat(9000) })), { error: "a root is 1 to 8192 bytes" });
});

test("an azure offer's regions fill {v}, and the hosts that are no template stay without one", () => {
  const a = templateVectors.azure;
  for (const c of a.fills) {
    const got = fillPreset(a.preset, c.values, c.services);
    assert.deepEqual([got.allow, got.deny, got.inject], [c.allow, c.deny, c.inject]);
  }
  for (const c of a.param_values) assert.deepEqual(paramValues(a.preset, c.hosts.map((host) => ({ host }))), c.values);
  assert.equal(offerParam(a.preset), "v");
  for (const name of ["my-vault", "abc", "a23456789012345678901234"]) assert.equal(paramError(a.preset, "v", name), null, name);
  for (const name of ["ab", "My-Vault", "1vault", "vault-", "my-vault.vault.azure.net", "a234567890123456789012345"]) assert.ok(paramError(a.preset, "v", name), name);
});

test("checkAzureRoot takes a client secret or a certificate, under either name, and names a bad member before any tap", () => {
  const tenant_id = "11111111-2222-3333-4444-555555555555";
  const client_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
  const root = { tenant_id, client_id, client_secret: "abc8Q~x" };
  const cert = { tenant_id, client_id, private_key: "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n", certificate: "-----BEGIN CERTIFICATE-----\nMIID\n-----END CERTIFICATE-----\n" };
  assert.deepEqual(checkAzureRoot(JSON.stringify(root)), { type: "client_secret", tenant_id, client_id });
  assert.deepEqual(checkAzureRoot(JSON.stringify({ appId: client_id.toUpperCase(), displayName: "agent", password: "abc8Q~x", tenant: tenant_id })), { type: "client_secret", tenant_id, client_id });
  assert.deepEqual(checkAzureRoot(JSON.stringify(cert)), { type: "certificate", tenant_id, client_id });
  assert.deepEqual(checkAzureRoot(JSON.stringify({ ...cert, private_key: cert.private_key.replaceAll("PRIVATE", "RSA PRIVATE") })).type, "certificate");
  for (const [bad, error] of [
    [{ ...root, tenant_id: "contoso.com" }, "tenant_id is not a GUID"],
    [{ ...root, client_id: undefined }, "client_id is not a GUID"],
    [{ ...root, client_id: 7 }, "client_id is not a string"],
    [{ ...root, client_secret: "" }, "client_secret is empty"],
    [{ ...root, client_secret: "a b" }, "client_secret is not 1 to 1024 printable characters"],
    [{ ...root, tenant: tenant_id }, "it holds both tenant_id and tenant"],
    [{ ...cert, client_secret: "x" }, "it holds both a client secret and a certificate"],
    [{ ...cert, certificate: undefined }, "no certificate for the private_key"],
    [{ ...cert, private_key: undefined }, "no private_key for the certificate"],
    [{ ...cert, private_key: "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIE\n-----END ENCRYPTED PRIVATE KEY-----" }, "private_key is not an unencrypted PEM private key"],
    [{ ...cert, certificate: cert.certificate + cert.certificate }, "certificate is not one PEM certificate"],
    [{ tenant_id, client_id }, "no client_secret, and no private_key with its certificate"],
  ]) assert.deepEqual(checkAzureRoot(JSON.stringify(bad)), { error }, error);
  assert.deepEqual(checkAzureRoot("[]"), { error: "not one JSON object" });
  assert.deepEqual(checkAzureRoot(JSON.stringify({ ...root, pad: "x".repeat(9000) })), { error: "a root is 1 to 8192 bytes" });
});

test("storeChoicePath names the gate app's page for a Cloudflare key only (C365)", () => {
  assert.equal(storeChoicePath("cloudflare", "cloudflare-k3n9x2ab"), "/onboarding/cloudflare/cloudflare-k3n9x2ab");
  for (const [gate, id] of [["github", "github-k3n9x2ab"], ["aws", "aws-k3n9x2ab"], ["", "custom-k3n9x2ab"], ["cloudflare", "../policy"], ["cloudflare", ""]]) {
    assert.equal(storeChoicePath(gate, id), null, `${gate} ${id}`);
  }
  assert.equal(offersStoreChoice("cloudflare", "cloudflare"), true);
  assert.equal(offersStoreChoice("cloudflare", "cloudflare-r2"), false);
  assert.equal(offersStoreChoice("mcp", "mcp"), true);
  assert.equal(offersStoreChoice("aws", "aws"), false);
});

test("Cloudflare store choice policy helpers format allows, asks, account labels, and policy editor links", () => {
  assert.equal(cloudflarePolicyAllows({ allows: true, policy_version: 4 }), true);
  assert.equal(cloudflarePolicyAllows({ allows: false, policy_version: 4 }), false);
  assert.equal(cloudflarePolicyAllows(null), false);

  assert.equal(
    cloudflarePolicyStatusText({ allows: true, policy_version: 4 }),
    "This account already lets agents act without asking (policy v4).",
  );
  assert.equal(
    cloudflarePolicyStatusText({ allows: true, policy_version: null }),
    "This account already lets agents act without asking.",
  );
  assert.equal(
    cloudflarePolicyStatusText({ allows: false, policy_version: null }),
    "This account asks before changes.",
  );
  assert.equal(
    cloudflarePolicyStatusText({ allows: false, policy_version: 2 }),
    "This account asks before changes.",
  );
  assert.equal(cloudflarePolicyStatusText(null), null);

  assert.equal(
    cloudflareAccountLabel({ account_id: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4", account_name: "Acme" }),
    "Acme (a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4)",
  );
  assert.equal(
    cloudflareAccountLabel({ account_id: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4", account_name: "" }),
    "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
  );
  assert.equal(cloudflareAccountLabel(null), "that account");

  assert.equal(cloudflarePolicyHref("https://scro.example"), "https://scro.example/policy?gate=cloudflare");
  assert.equal(cloudflarePolicyHref("https://scro.example/extra"), null);
  assert.equal(cloudflarePolicyHref(""), null);
});

test("presetAskUpdate detects pre-upgrade Tailscale and Hetzner credentials and clears once ask rules apply", () => {
  const tsPreset = {
    name: "tailscale",
    title: "Tailscale",
    gate: "",
    allow: [{ methods: ["*"], host: "api.tailscale.com", path: "/api/v2/*" }],
    ask: [
      { methods: ["DELETE"], host: "api.tailscale.com", path: "/api/v2/device/*" },
      { methods: ["*"], host: "api.tailscale.com", path: "/api/v2/device/*/expire" },
    ],
    deny: [
      { methods: ["POST"], host: "api.tailscale.com", path: "/api/v2/tailnet/*/keys" },
    ],
    inject: [],
  };
  const hzPreset = {
    name: "hetzner-cloud",
    title: "Hetzner Cloud",
    gate: "",
    allow: [{ methods: ["*"], host: "api.hetzner.cloud", path: "/v1/*" }],
    ask: [{ methods: ["DELETE"], host: "api.hetzner.cloud", path: "/v1/servers/*" }],
    deny: [],
    inject: [],
  };
  const presets = [tsPreset, hzPreset];
  const oldTs = {
    id: "tailscale-old",
    gate: "",
    allow: tsPreset.allow,
    ask: [],
    deny: [...tsPreset.deny, ...tsPreset.ask],
  };
  assert.equal(presetAskUpdate(presets, oldTs)?.name, "tailscale");
  assert.equal(presetAskUpdate(presets, { ...oldTs, ask: tsPreset.ask, deny: tsPreset.deny }), null);

  const oldHz = { id: "hetzner-old", gate: "", allow: hzPreset.allow, ask: [], deny: [] };
  assert.equal(presetAskUpdate(presets, oldHz)?.name, "hetzner-cloud");
  assert.equal(presetAskUpdate(presets, { ...oldHz, ask: hzPreset.ask }), null);

  // Gated credentials never get ask-rule prompts.
  assert.equal(presetAskUpdate(presets, { ...oldHz, gate: "github" }), null);
});

test("presetAskUpdateRules removes allow rules shadowed by preset ask rules and keeps broader ones", () => {
  const vultrPreset = {
    name: "vultr",
    title: "Vultr",
    gate: "",
    allow: [{ methods: ["*"], host: "api.vultr.com", path: "/v2/**" }],
    ask: [
      { methods: ["DELETE"], host: "api.vultr.com", path: "/v2/instances/*" },
      { methods: ["POST", "DELETE"], host: "api.vultr.com", path: "/v2/instances/*/halt" },
    ],
    deny: [],
    inject: [{ host: "api.vultr.com", scheme: "bearer" }],
  };
  const cred = {
    id: "vultr-1",
    allow: [
      { methods: ["*"], host: "api.vultr.com", path: "/v2/**" },
      { methods: ["DELETE"], host: "api.vultr.com", path: "/v2/instances/*" },
      { methods: ["DELETE", "POST"], host: "API.VULTR.COM:443", path: "/v2/instances/*/halt" },
      { methods: ["DELETE"], host: "api.vultr.com", path: "/v2/instances/vm-1" },
      { methods: ["GET", "DELETE"], host: "api.vultr.com", path: "/v2/instances/*" },
    ],
    ask: [],
    deny: [
      { methods: ["DELETE"], host: "api.vultr.com", path: "/v2/instances/*" },
      { methods: ["POST"], host: "api.vultr.com", path: "/v2/instances/*/reinstall" },
    ],
    inject: [{ host: "api.vultr.com", scheme: "bearer" }],
  };
  const { rules, removedAllow } = presetAskUpdateRules(cred, vultrPreset);
  assert.deepEqual(removedAllow, [
    { methods: ["DELETE"], host: "api.vultr.com", path: "/v2/instances/*" },
    { methods: ["DELETE", "POST"], host: "API.VULTR.COM:443", path: "/v2/instances/*/halt" },
    { methods: ["DELETE"], host: "api.vultr.com", path: "/v2/instances/vm-1" },
  ]);
  assert.deepEqual(rules.allow, [
    { methods: ["*"], host: "api.vultr.com", path: "/v2/**" },
    { methods: ["GET", "DELETE"], host: "api.vultr.com", path: "/v2/instances/*" },
  ]);
  assert.deepEqual(rules.ask, vultrPreset.ask);
  assert.deepEqual(rules.deny, [{ methods: ["POST"], host: "api.vultr.com", path: "/v2/instances/*/reinstall" }]);

  // Never drop the final allow rule if all allow rules would be shadowed.
  const onlyShadowed = {
    id: "vultr-2",
    allow: [{ methods: ["DELETE"], host: "api.vultr.com", path: "/v2/instances/*" }],
    ask: [],
    deny: [],
    inject: [{ host: "api.vultr.com", scheme: "bearer" }],
  };
  const guarded = presetAskUpdateRules(onlyShadowed, vultrPreset);
  assert.deepEqual(guarded.rules.allow, onlyShadowed.allow);
  assert.deepEqual(guarded.removedAllow, []);

  // Direct askRuleShadowsAllow edge checks.
  assert.equal(askRuleShadowsAllow({ methods: ["*"], host: "api.tailscale.com", path: "/api/v2/device/*/expire" }, { methods: ["POST"], host: "api.tailscale.com", path: "/api/v2/device/*/expire" }), true);
  assert.equal(askRuleShadowsAllow({ methods: ["DELETE"], host: "api.vultr.com", path: "/v2/instances/*" }, { methods: ["*"], host: "api.vultr.com", path: "/v2/**" }), false);
  assert.equal(askRuleShadowsAllow({ methods: ["DELETE"], host: "api.vultr.com", path: "/v2/instances/vm-1" }, { methods: ["DELETE"], host: "api.vultr.com", path: "/v2/instances/*" }), false);
  assert.equal(askRuleShadowsAllow({ methods: [], host: "api.vultr.com", path: "/v2/instances/*" }, { methods: ["WEBSOCKET"], host: "api.vultr.com", path: "/v2/instances/*" }), false);
  assert.equal(askRuleShadowsAllow({ methods: ["DELETE"], host: "api.vultr.com", path: "/v2/instances/*" }, { methods: [], host: "api.vultr.com", path: "/v2/instances/*" }), false);
  const covers = (a, b) => askRuleShadowsAllow({ methods: ["*"], host: "a.example", path: a }, { methods: ["GET"], host: "a.example", path: b });
  for (const [a, b] of [["/app-*", "/app-*"], ["/app-*", "/app-b*"], ["/a*", "/a*b"], ["/*", "/app-*"], ["/app-*", "/app-x"], ["/app-*/**", "/app-b*/x/**"]]) assert.equal(covers(a, b), true, `${a} ${b}`);
  for (const [a, b] of [["/app-b*", "/app-*"], ["/app-*", "/*"], ["/a*b", "/a*"], ["/app-x", "/app-*"], ["/app-*", "/app-*/**"]]) assert.equal(covers(a, b), false, `${a} ${b}`);
});

// ---- the routes rules open (docs/design/websocket.md §3, §8.3) ----

test("rulesAllow decides testdata/rule_match.json as allowlist.MatchWithAsk does", () => {
  const file = JSON.parse(readFileSync(new URL("./testdata/rule_match.json", import.meta.url), "utf8"));
  assert.ok(file.cases.length >= 20);
  for (const c of file.cases) assert.equal(rulesAllow(c.rules, c.request), c.allowed, c.name);
});

test("unknownMethod names the first word no rule method is, in any case", () => {
  assert.deepEqual(RULE_METHODS, ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "WEBSOCKET", "*"]);
  assert.equal(unknownMethod(RULE_METHODS), null);
  assert.equal(unknownMethod(["get", "WebSocket"]), null);
  assert.equal(unknownMethod(["GET", "WEBSOCKETS"]), "WEBSOCKETS");
  assert.equal(unknownMethod(["GET,POST"]), "GET,POST");
  assert.equal(unknownMethod(["CONNECT", "TRACE"]), "CONNECT");
});

const served = JSON.parse(readFileSync(new URL("../../docs/testdata/setup_lines.json", import.meta.url), "utf8")).presets;
const servedPreset = (name) => served.find((p) => p.name === name);
const anyRule = (host, path) => ({ host, methods: ["*"], path });
const sameRules = (a, b) => assert.deepEqual(new Set(a.map((r) => JSON.stringify(r))), new Set(b.map((r) => JSON.stringify(r))));

// storedBefore is a credential of preset name as stored before its preset
// carried WebSockets: no socket routes, each narrower deny rule of gone in
// place of wider, and the deny rules of more.
function storedBefore(name, { gone = [], wider = [], more = [] } = {}) {
  const p = servedPreset(name);
  const goneKeys = new Set(gone);
  return {
    id: `${name}-old`,
    gate: "",
    allow: p.allow.filter((r) => !r.methods.includes("WEBSOCKET")),
    ask: [],
    deny: [...p.deny.filter((r) => !goneKeys.has(r.host + r.path)), ...wider, ...more],
    inject: p.inject,
  };
}

const BEFORE = {
  openai: storedBefore("openai", {
    gone: ["/v1/realtime/sessions/**", "/v1/realtime/transcription_sessions/**", "/v1/realtime/calls/*/accept/**", "/v1/realtime/calls/*/reject/**",
      "/v1/realtime/calls/*/refer/**", "/v1/realtime/calls/*", "/v1/realtime/calls/*/*/*/**", "/v1/realtime/calls/*/*"].map((path) => `api.openai.com${path}`),
    wider: [anyRule("api.openai.com", "/v1/realtime/**")],
  }),
  xai: storedBefore("xai", {
    gone: ["api.x.ai/v1/realtime/calls/**", "us.api.x.ai/v1/realtime/calls/**"],
    wider: [anyRule("api.x.ai", "/v1/realtime/**"), anyRule("us.api.x.ai", "/v1/realtime/**")],
  }),
  deepinfra: storedBefore("deepinfra", { gone: ["api.deepinfra.com/v1/realtime/token/**"], wider: [anyRule("api.deepinfra.com", "/v1/realtime/**")] }),
  elevenlabs: storedBefore("elevenlabs", {
    more: ["/v1/single-use-token/*", "/v1/convai/conversation/get-signed-url", "/v1/convai/conversation/get_signed_url", "/v1/convai/realtime/client_secrets"]
      .map((path) => anyRule("api.elevenlabs.io", path)),
  }),
  gemini: storedBefore("gemini"),
};

test("mintNoteText words each kind of mint note", () => {
  const note = (method, host, path, kind, seconds) => mintNoteText({ method, host, path, kind, seconds });
  assert.equal(note("POST", "api.openai.com", "/v1/realtime/client_secrets", "capped", 600),
    "POST api.openai.com/v1/realtime/client_secrets gives the agent a secret that works without scro for up to 10 minutes.");
  assert.equal(note("GET", "api.elevenlabs.io", "/v1/convai/conversation/get-signed-url", "fixed", 900),
    "GET api.elevenlabs.io/v1/convai/conversation/get-signed-url gives the agent a secret that works without scro for up to 15 minutes.");
  assert.equal(note("POST", "api.openai.com", "/v1/realtime/sessions", "unbounded", 0),
    "POST api.openai.com/v1/realtime/sessions gives the agent a secret that works without scro, with no limit scro can set.");
  assert.equal(note("POST", "api.deepinfra.com", "/v1/scoped-jwt", "unbounded", 31536000),
    "POST api.deepinfra.com/v1/scoped-jwt gives the agent a secret that works without scro for up to 1 year, longer than scro caps.");
  assert.equal(note("POST", "x.example", "/t", "fixed", 60), "POST x.example/t gives the agent a secret that works without scro for up to 1 minute.");
  assert.equal(note("POST", "x.example", "/t", "fixed", 7200), "POST x.example/t gives the agent a secret that works without scro for up to 2 hours.");
  assert.equal(note("POST", "api.openai.com", "/v1/realtime/calls", "call", 0),
    "POST api.openai.com/v1/realtime/calls starts a call whose audio flows outside scro for the life of the call.");
});

test("mintNoteWarnings: a new credential warns of each capped, fixed and call mint note its preset's rules open", () => {
  const routes = (name) => mintNoteWarnings(served, servedPreset(name)).map((w) => w.split(/ gives | starts /)[0]);
  assert.deepEqual(routes("openai"), ["POST api.openai.com/v1/realtime/client_secrets", "POST api.openai.com/v1/realtime/translations/client_secrets",
    "POST api.openai.com/v1/realtime/calls", "POST api.openai.com/v1/live/sessions"]);
  assert.deepEqual(routes("xai"), ["POST api.x.ai/v1/realtime/client_secrets", "POST us.api.x.ai/v1/realtime/client_secrets"]);
  assert.deepEqual(routes("elevenlabs"), ["POST api.elevenlabs.io/v1/convai/realtime/client_secrets", "GET api.elevenlabs.io/v1/convai/conversation/get-signed-url",
    "GET api.elevenlabs.io/v1/convai/conversation/get_signed_url", "POST api.elevenlabs.io/v1/single-use-token/*"]);
  assert.deepEqual(routes("deepinfra"), []);
  assert.deepEqual(routes("gemini"), []);
  for (const p of served) {
    for (const w of mintNoteWarnings(served, p)) assert.ok(!w.endsWith("with no limit scro can set.") && !w.endsWith("longer than scro caps."), `${p.name}: ${w}`);
  }
  assert.deepEqual(mintNoteWarnings(served, { allow: [anyRule("api.example.com", "/**")], deny: [] }), []);
  assert.deepEqual(mintNoteWarnings(null, servedPreset("openai")), []);
});

test("mintNoteWarnings: a rules change warns of each mint note its rules open that the stored rules did not", () => {
  const openai = servedPreset("openai");
  assert.deepEqual(mintNoteWarnings(served, openai, openai), []);
  assert.equal(mintNoteWarnings(served, openai, BEFORE.openai).length, 3);
  const gemini = servedPreset("gemini");
  const noTokens = { ...gemini, deny: gemini.deny.filter((r) => r.path !== "/*/auth_tokens/**") };
  assert.deepEqual(mintNoteWarnings(served, noTokens, gemini),
    ["POST generativelanguage.googleapis.com/*/auth_tokens gives the agent a secret that works without scro, with no limit scro can set."]);
  const deepinfra = servedPreset("deepinfra");
  assert.deepEqual(mintNoteWarnings(served, { ...deepinfra, deny: deepinfra.deny.filter((r) => r.path !== "/v1/scoped-jwt/**") }, deepinfra),
    ["POST api.deepinfra.com/v1/scoped-jwt gives the agent a secret that works without scro for up to 1 year, longer than scro caps."]);
  // A narrower deny rule leaves the route open; a deny rule of the route's own path closes it.
  const eleven = servedPreset("elevenlabs");
  const narrowed = (path) => ({ ...eleven, deny: [...eleven.deny.filter((r) => r.path !== "/v1/convai/conversation/token"), anyRule("api.elevenlabs.io", path)] });
  assert.equal(mintNoteWarnings(served, narrowed("/v1/convai/conversation/token/x"), eleven).length, 1);
  assert.deepEqual(mintNoteWarnings(served, narrowed("/v1/convai/conversation/token"), eleven), []);
  // An ask rule lets the route through once approved, so it warns too.
  assert.equal(mintNoteWarnings(served, { ...noTokens, ask: [anyRule("generativelanguage.googleapis.com", "/v1beta/auth_tokens")] }, gemini).length, 1);
});

test("mintNoteWarnings reads a glob within a segment as the routes it takes", () => {
  const note = (path) => [{ mint_notes: [{ kind: "unbounded", method: "POST", host: "a.example", path }] }];
  const rules = (allow, deny = []) => ({ allow: [{ host: "a.example", methods: ["*"], path: allow }], deny: deny.map((path) => ({ host: "a.example", methods: ["*"], path })) });
  const warns = (path, ...r) => mintNoteWarnings(note(path), rules(...r)).length === 1;
  assert.equal(warns("/v1/tokens", "/v1/tok*"), true);
  assert.equal(warns("/v1/tokens", "/v1/app*"), false);
  assert.equal(warns("/v1/tokens", "/v1/**", ["/v1/tok*"]), false);
  assert.equal(warns("/v1/tokens/*", "/v1/tokens/app-*"), true);
  assert.equal(warns("/v1/tokens/*", "/v1/tokens/app-*", ["/v1/tokens/app-b*"]), true);
  assert.equal(warns("/v1/tokens/*", "/v1/tokens/app-*", ["/v1/tokens/a*"]), false);
});

test("globMatches never backtracks", () => {
  const long = "a".repeat(1 << 14);
  assert.equal(globMatches(`${"a*".repeat(1000)}b`, long), false);
  assert.equal(globMatches(`${"*a".repeat(1000)}*b`, `${long}b`), true);
});

test("rulePathError matches allowlist.Validate path glob rules", () => {
  for (const ok of ["/", "/**", "/v1/**", "/v1/*", "/wait-for-git*", "/*.tgz", "/pre*post", "/a*b*c/**"]) {
    assert.equal(rulePathError(ok), null, ok);
  }
  for (const [bad, pattern] of [
    ["", /start with "\/"/],
    ["v1/items", /start with "\/"/],
    ["/v1/", /empty segments or a trailing slash/],
    ["/v1//items", /empty segments or a trailing slash/],
    ["/v1/./items", /dot segments/],
    ["/a*/../b", /dot segments/],
    ["/v1/**/items", /only as the final segment/],
    ["/a**", /"\*\*" must be a whole segment/],
    ["/**b", /"\*\*" must be a whole segment/],
    ["/a**b", /"\*\*" must be a whole segment/],
    ["/***", /"\*\*" must be a whole segment/],
    ["/a*b**", /"\*\*" must be a whole segment/],
    ["/a*%2fb", /forbidden character/],
    ["/a*%2Fb", /forbidden character/],
    ["/a*\\b", /forbidden character/],
    ["/a*\x00b", /forbidden character/],
    ["/a*?q=1", /forbidden character/],
    ["/a*#frag", /forbidden character/],
    ["/a*;p", /forbidden character/],
    ["/a* b", /forbidden character/],
    ["/a*\u00e9", /forbidden character/],
  ]) {
    assert.match(rulePathError(bad) ?? "", pattern, bad);
  }
});

test("presetSocketUpdate gives a credential stored before its preset carried WebSockets the preset's rules, and clears once applied", () => {
  const lines = { openai: 3, xai: 2, deepinfra: 0, elevenlabs: 4, gemini: 0 };
  for (const [name, c] of Object.entries(BEFORE)) {
    const p = servedPreset(name);
    const update = presetSocketUpdate(served, c);
    assert.equal(update && update.preset.name, name);
    sameRules(update.rules.allow, p.allow);
    sameRules(update.rules.deny, p.deny);
    assert.deepEqual(update.rules.inject, c.inject);
    assert.equal(update.rules.ask, undefined);
    assert.equal(mintNoteWarnings(served, update.rules, c).length, lines[name], name);
    assert.equal(presetSocketUpdate(served, { ...c, ...update.rules }), null, name);
    assert.equal(presetSocketUpdate(served, { ...c, gate: "route" }), null, name);
  }
  // The narrower deny rules take the place of the one they replace.
  assert.deepEqual(presetSocketUpdate(served, BEFORE.openai).rules.deny.slice(-8).map((r) => r.path),
    ["/v1/realtime/sessions/**", "/v1/realtime/transcription_sessions/**", "/v1/realtime/calls/*/accept/**", "/v1/realtime/calls/*/reject/**",
      "/v1/realtime/calls/*/refer/**", "/v1/realtime/calls/*", "/v1/realtime/calls/*/*/*/**", "/v1/realtime/calls/*/*"]);
  assert.equal(presetSocketUpdate(served, BEFORE.openai).sockets, true);
  for (const p of served) assert.equal(presetSocketUpdate(served, { id: p.name, gate: "", allow: p.allow, ask: [], deny: p.deny, inject: p.inject }), null, p.name);
});

test("presetSocketUpdate gives an openai credential that carries WebSockets and denies every realtime call the SIP call deny rules", () => {
  const p = servedPreset("openai");
  const calls = (r) => r.host === "api.openai.com" && r.path.startsWith("/v1/realtime/calls/");
  const c = { id: "openai-calls", gate: "", allow: p.allow, ask: [], deny: [...p.deny.filter((r) => !calls(r)), anyRule("api.openai.com", "/v1/realtime/calls/**")], inject: p.inject };
  const update = presetSocketUpdate(served, c);
  assert.equal(update.preset.name, "openai");
  assert.equal(update.sockets, false);
  sameRules(update.rules.allow, p.allow);
  sameRules(update.rules.deny, p.deny);
  assert.deepEqual(mintNoteWarnings(served, update.rules, c),
    ["POST api.openai.com/v1/realtime/calls starts a call whose audio flows outside scro for the life of the call."]);
  assert.equal(presetSocketUpdate(served, { ...c, ...update.rules }), null);
});

test("presetSocketUpdate keeps what the person changed, and leaves a credential on other hosts", () => {
  const own = anyRule("api.openai.com", "/v1/files/**");
  const update = presetSocketUpdate(served, { ...BEFORE.openai, deny: [...BEFORE.openai.deny, own] });
  assert.ok(update.rules.deny.some((r) => r.path === own.path));
  // A deny glob within a segment stays, though it refuses a socket route.
  const glob = anyRule("api.openai.com", "/v1/re*");
  assert.ok(presetSocketUpdate(served, { ...BEFORE.openai, deny: [...BEFORE.openai.deny, glob] }).rules.deny.some((r) => r.path === glob.path));
  assert.equal(presetSocketUpdate(served, { ...servedPreset("openai"), gate: "", deny: [...servedPreset("openai").deny, glob] }), null);
  // Socket routes added by hand behind the deny rule that refuses them: the update swaps that rule.
  const handmade = { ...BEFORE.openai, allow: servedPreset("openai").allow };
  sameRules(presetSocketUpdate(served, handmade).rules.deny, servedPreset("openai").deny);
  // Only xAI's own host: no rule for the host it lacks.
  const one = { ...BEFORE.xai, allow: BEFORE.xai.allow.filter((r) => r.host === "api.x.ai"), deny: BEFORE.xai.deny.filter((r) => r.host === "api.x.ai") };
  const xai = presetSocketUpdate(served, one);
  assert.ok([...xai.rules.allow, ...xai.rules.deny].every((r) => r.host === "api.x.ai"));
  assert.equal(presetSocketUpdate(served, { id: "custom-x", gate: "", allow: [anyRule("api.example.com", "/**")], ask: [], deny: [], inject: [] }), null);
  assert.equal(presetSocketUpdate(null, BEFORE.openai), null);
});

test("two presets on one host are told apart by their injection", () => {
  const key = { allow: servedPreset("anthropic").allow, inject: servedPreset("anthropic").inject };
  const setupToken = { allow: servedPreset("claude-code").allow, inject: servedPreset("claude-code").inject };
  assert.deepEqual(presetsNaming(served, key).map((p) => p.name), ["anthropic"]);
  assert.deepEqual(presetsNaming(served, setupToken).map((p) => p.name), ["claude-code"]);
  assert.equal(presetPart(served, key.allow, key.inject), "scro");
  assert.equal(presetPart(served, setupToken.allow, setupToken.inject), "sk-ant-oat01-scro");
  // Railway's two presets share a host and the gate railway: each credential is its own preset's.
  const gated = served.map((p) => (p.name.startsWith("railway") ? { ...p, gate: "railway" } : p));
  for (const name of ["railway", "railway-project"]) {
    const c = { allow: servedPreset(name).allow, inject: servedPreset(name).inject, gate: "railway" };
    assert.deepEqual(presetsNaming(gated, c).map((p) => p.name), [name]);
  }
});

test("Slack's two presets are told apart by the placeholder, which also names the token the form takes", () => {
  const { allow, inject } = servedPreset("slack-user");
  const names = (placeholder) => presetsNaming(served, { allow, inject, gate: "slack", placeholder }).map((p) => p.name);
  assert.deepEqual(names("xoxb-scro-slack-k3n9x2ab"), ["slack"]);
  assert.deepEqual(names("xoxp-scro-slack-user-k3n9x2ab"), ["slack-user"]);
  assert.deepEqual(names(""), ["slack", "slack-user"]);
  // The page names the picked preset, so its placeholder says the kind.
  assert.equal(presetPart(served, allow, inject, "slack"), "xoxb-scro");
  assert.equal(presetPart(served, allow, inject, "slack-user"), "xoxp-scro");
  assert.equal(presetPart(served, allow, inject), "xoxb-scro");
  const bot = "xoxb-scro-slack-k3n9x2ab";
  const user = "xoxp-scro-slack-user-k3n9x2ab";
  for (const [placeholder, secret] of [[bot, "xoxb-1-2-abc"], [user, "xoxp-1-2-abc"], ["", "xoxb-1-2-abc"], ["", "xoxp-1-2-abc"]]) assert.equal(slackTokenProblem(placeholder, secret), "");
  for (const [placeholder, secret, want] of [
    [bot, "xoxp-1-2-abc", /starts with xoxb-/], [user, "xoxb-1-2-abc", /starts with xoxp-/], [bot, "xapp-1-A1-abc", /starts with xoxb-/],
    [bot, "xoxe.xoxb-1-abc", /rotation off/], [user, "xoxe-1-abc", /rotation off/], [bot, bot, /placeholder/], ["", "xoxc-1", /xoxb-.*xoxp-/], [bot, "xoxb-1 2", /space/],
  ]) assert.match(slackTokenProblem(placeholder, secret), want);
});

test("credentialMatches filters stored credentials by service, host, placeholder name, folder, label and id, case-insensitively", () => {
  const creds = [
    {
      id: "anthropic-prod",
      gate: "",
      allow: [anyRule("api.anthropic.com", "/v1/**")],
      ask: [],
      deny: [],
      // Its injection tells it from claude-code, the other preset on its host.
      inject: [{ host: "api.anthropic.com", scheme: "header", name: "x-api-key" }],
      env: ["ANTHROPIC_API_KEY"],
      placeholder: "sk-ant-scro-anthropic-prod",
      folder: "LLM keys",
      label: "Primary team key",
    },
    {
      id: "cohere-1",
      gate: "",
      allow: [anyRule("api.cohere.com:443", "/v2/**")],
      ask: [],
      deny: [],
      inject: [],
      env: ["COHERE_API_KEY"],
      placeholder: "scro-cohere-1",
      folder: "work",
      label: "Embeddings",
    },
    {
      id: "custom-stripe",
      gate: "",
      allow: [anyRule("api.stripe.com", "/v1/**")],
      ask: [],
      deny: [],
      inject: [],
      env: ["STRIPE_SECRET_KEY"],
      placeholder: "scro-custom-stripe",
      folder: "",
      label: "Billing sandbox",
    },
  ];
  const ids = (q) => credentialMatches(served, creds, q).map((c) => c.id);
  // Empty and whitespace queries return every credential.
  assert.deepEqual(ids(""), ["anthropic-prod", "cohere-1", "custom-stripe"]);
  assert.deepEqual(ids("   "), ["anthropic-prod", "cohere-1", "custom-stripe"]);
  // Service (preset title and name).
  assert.deepEqual(ids("Anthropic"), ["anthropic-prod"]);
  assert.deepEqual(ids("COHERE"), ["cohere-1"]);
  // Host (with and without dots; dotless "co" skips ".com" TLD so it finds Cohere alone).
  assert.deepEqual(ids("api.stripe.com"), ["custom-stripe"]);
  assert.deepEqual(ids("cohere.com"), ["cohere-1"]);
  assert.deepEqual(ids("co"), ["cohere-1"]);
  // Placeholder name (env var) and placeholder value.
  assert.deepEqual(ids("stripe_secret_key"), ["custom-stripe"]);
  assert.deepEqual(ids("sk-ant-scro-anthropic-prod"), ["anthropic-prod"]);
  // Folder and label.
  assert.deepEqual(ids("llm KEYS"), ["anthropic-prod"]);
  assert.deepEqual(ids("work"), ["cohere-1"]);
  assert.deepEqual(ids("primary TEAM"), ["anthropic-prod"]);
  assert.deepEqual(ids("billing"), ["custom-stripe"]);
  // No match.
  assert.deepEqual(ids("does-not-exist"), []);
});

test("the presets gcp, google-workspace and google-search-console share Google's token host, which names none beside another host", () => {
  const [gcp, ws, gsc] = [servedPreset("gcp"), servedPreset("google-workspace"), servedPreset("google-search-console")];
  const names = (allow, inject, ask = []) => presetsNaming(served, { allow, ask, inject }).map((p) => p.name);
  assert.deepEqual(names(ws.allow, ws.inject), ["google-workspace"]);
  assert.deepEqual(names(gsc.allow, gsc.inject), ["google-search-console"]);
  assert.deepEqual(names([{ host: "oauth2.googleapis.com" }], gsc.inject, [{ host: "searchconsole.googleapis.com" }]), ["google-search-console"]);
  assert.deepEqual(names([...gcp.allow.filter((r) => r.host === "storage.googleapis.com"), { host: "oauth2.googleapis.com" }], []), ["gcp"]);
  assert.deepEqual(serviceRules([{ host: "oauth2.googleapis.com:443" }]), [{ host: "oauth2.googleapis.com:443" }]);
  assert.equal(skippedGate(served, { gate: "", allow: ws.allow }), null);
  assert.equal(skippedGate(served, { gate: "", allow: gsc.allow }), null);
});

test("checkGoogleRoot takes only a person's sign-in for google-workspace and either root for google-search-console", () => {
  const user = { type: "authorized_user", client_id: "ws.apps.googleusercontent.com", client_secret: "s", refresh_token: "1//0r" };
  assert.deepEqual(checkGoogleRoot(JSON.stringify(user), "google-workspace"), { type: "authorized_user", client_id: user.client_id });
  assert.match(checkGoogleRoot('{"type": "service_account"}', "google-workspace").error, /authorized_user/);
  assert.deepEqual(checkGoogleRoot(JSON.stringify(user), "google-search-console"), { type: "authorized_user", client_id: user.client_id });
});

test("ss-broker takes the one host the person names, and only its gate tells a credential is of it", () => {
  const p = served.find((x) => x.name === "ss-broker");
  const withGate = served.map((x) => ({ ...x, gate: { "ss-broker": "ssbroker", github: "github" }[x.name] || "" }));
  const host = "broker-admin.example.com";
  assert.equal(anyHost(p), true);
  assert.deepEqual(served.filter(anyHost).map((x) => x.name), ["ss-broker"]);
  assert.equal(offerParam(p), "h");
  const filled = fillPreset(p, { h: [host] });
  assert.deepEqual([...new Set(filled.allow.map((r) => r.host))], [host]);
  assert.deepEqual(filled.inject, [{ host, scheme: "bearer" }]);
  assert.equal(paramError(p, "h", host), null);
  const tooLong = `${"a".repeat(60)}.`.repeat(4) + "example.com";
  for (const bad of ["localhost", "Broker.example.com", "a.example.com:8443", "192.0.2.1", "*.example.com", "https://a.example.com", tooLong]) assert.ok(paramError(p, "h", bad), bad);
  // Every host fits its template, so a host alone names no ss-broker preset.
  assert.equal(namesHost(p, host), false);
  const stored = { allow: filled.allow, inject: filled.inject };
  assert.deepEqual(presetsNaming(withGate, { ...stored, gate: "ssbroker" }).map((x) => x.name), ["ss-broker"]);
  assert.deepEqual(presetsNaming(withGate, stored), []);
  assert.deepEqual(presetForEnv("SS_BROKER_ADMIN_TOKEN"), { kind: "single", preset: "ss-broker" });
});
