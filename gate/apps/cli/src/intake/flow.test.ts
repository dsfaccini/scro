import { readFileSync } from "node:fs"
import { join } from "node:path"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Schema } from "effect"
import { driven } from "../driven-clock"
import { type Run, runCli, scriptedAsk } from "../run-cli"
import { type FakeIntakeOptions, serveFakeIntake } from "./fake-agent-host"
import { fixture } from "./fixtures"
import { isPlaceholder, type PlainEntry, SealedEntry } from "./wire"

const code = "ABCDE12345"

const secrets = ["sk-live-openai", "gsk-groq-key", "AKIAREALKEY0000", "awsSecretValue/123", "gho_realtoken"]

const machine = () => {
  const f = fixture()
  const dotenv = f.write(
    "home/project/.env",
    "# keys\nOPENAI_API_KEY=sk-live-openai\nAWS_DEFAULT_REGION=us-east-1\nGROQ_API_KEY=gsk-groq-key # old\n",
    0o644,
  )
  const credentials = f.write(
    "home/.aws/credentials",
    "[default]\naws_access_key_id = AKIAREALKEY0000\naws_secret_access_key = awsSecretValue/123\n",
  )
  f.gh("gho_realtoken")
  return { f, dotenv, credentials }
}


const sealBy =
  (pick: Record<string, Omit<SealedEntry, "index">>, setup: ReadonlyArray<string> = []): FakeIntakeOptions["seal"] =>
  (entries) => ({
    entries: entries.flatMap((entry) => {
      const sealed = pick[entry.name]
      return sealed === undefined ? [] : [{ index: entry.index, ...sealed }]
    }),
    setup,
  })

const sealNothing: FakeIntakeOptions["seal"] = () => ({ entries: [], setup: [] })

/** The vault page's comments on an AWS credential's setup lines (`proxy/internal/admin/assets/app.js` `presetLines`). */
const severalRegions = "# AWS: these credentials name several regions, so no region line: pass the region in code"
const s3PathStyle =
  "# S3: scro setup aws writes addressing_style = path under s3 in ~/.aws/config; without it, add that by hand or each bucket's host to the credential"

const printed = (result: Run) => [...result.out, ...result.err].join("\n")

/** The proxy listener's refusals on the tunnel, as `proxy/internal/proxy/refusal.go` words them. */
const lockedMessage = "scro: vault locked; ask the person to open an unlock window on the vault page"
const tokenMessage = "scro: machine token expired or revoked; ask the person to renew it or mint a new one"
const notReadyHint = "The gate process or the proxy process is not ready. Ask the person to check the scro setup."

describe("scro import", () => {
  it.effect("uploads what it found, waits for the seal, and replaces exactly the sealed entries", () =>
    Effect.gen(function* () {
      const { f, dotenv, credentials } = machine()
      const host = yield* serveFakeIntake({
        code,
        readsBeforeSeal: 1,
        lostSealedReads: 2,
        seal: sealBy(
          {
            OPENAI_API_KEY: { credential_id: "openai", env_name: "OPENAI_API_KEY", placeholder: "scro" },
            "[default] aws_access_key_id": { credential_id: "aws-default", env_name: "AWS_ACCESS_KEY_ID", placeholder: "AKIAIOSFODNN7EXAMPLE" },
            "[default] aws_secret_access_key": { credential_id: "aws-default", env_name: "AWS_SECRET_ACCESS_KEY", placeholder: "scro" },
          },
          [
            "export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
            "export AWS_SECRET_ACCESS_KEY=scro",
            "export OPENAI_API_KEY=scro",
          ],
        ),
      })
      const ask = scriptedAsk({ confirm: [true], code })
      const result = yield* driven(runCli({ url: host.url, machine: f.layer(), ask: ask.layer }, "import"))

      assert.strictEqual(result.code, 0, printed(result))
      assert.deepStrictEqual(ask.asked.length, 2)
      const plain: ReadonlyArray<PlainEntry> = host.world.plaintext ?? []
      assert.deepStrictEqual(
        plain.map((p) => [p.index, p.source, p.name, p.value]),
        [
          [0, "~/project/.env", "OPENAI_API_KEY", "sk-live-openai"],
          [1, "~/project/.env", "AWS_DEFAULT_REGION", "us-east-1"],
          [2, "~/project/.env", "GROQ_API_KEY", "gsk-groq-key"],
          [3, "~/.aws/credentials", "[default] aws_access_key_id", "AKIAREALKEY0000"],
          [4, "~/.aws/credentials", "[default] aws_secret_access_key", "awsSecretValue/123"],
        ],
      )
      assert.strictEqual(
        readFileSync(dotenv, "utf8"),
        "# keys\nOPENAI_API_KEY=scro\nAWS_DEFAULT_REGION=us-east-1\nGROQ_API_KEY=gsk-groq-key # old\n",
      )
      assert.strictEqual(
        readFileSync(credentials, "utf8"),
        "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = scro\n",
      )

      const text = printed(result)
      for (const secret of secrets) assert.notInclude(text, secret)
      for (const url of host.world.urls) assert.notInclude(url, code)
      assert.deepStrictEqual(
        host.world.urls.map((u) => u.split("?")[0]),
        ["/v1/intake/key", "/v1/intake/upload", "/v1/intake/result", "/v1/intake/result", "/v1/intake/result", "/v1/intake/result"],
      )
      assert.isTrue(host.world.urls.every((u) => !u.includes("?")))
      assert.include(result.out, "  ~/project/.env:2  OPENAI_API_KEY  14 bytes")
      assert.include(result.out, "intake uploaded: review the entries on the vault page and seal the ones to keep.")
      assert.include(result.out, "intake sealed.")
      assert.include(result.out, "  ~/project/.env:2  OPENAI_API_KEY → openai as OPENAI_API_KEY: replaced with its placeholder")
      assert.include(result.out, "Sealed 3 of 5:")
      assert.include(result.out, "Not sealed, so left on disk as they are:")
      assert.include(result.out, "  ~/project/.env:4  GROQ_API_KEY")
      assert.isTrue(result.out.some((l) => l.startsWith(`  gh auth token  ${join(f.bin, "gh")}: gh's own login for github.com, which scro never stores`)))
      const setup = result.out.indexOf(
        "Setup lines for the sealed credentials. Add them to the shell profile or the agent's environment on this machine:",
      )
      assert.deepStrictEqual(result.out.slice(setup + 1, setup + 7), [
        "  export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
        "  export AWS_SECRET_ACCESS_KEY=scro",
        "  export OPENAI_API_KEY=scro",
        `  ${severalRegions}`,
        `  ${s3PathStyle}`,
        "",
      ])
      assert.strictEqual(host.world.lost, 2, "two lost sealed reads, read again")
      assert.isTrue(result.out.some((l) => l.startsWith("Rotate every key you sealed.")))
      assert.strictEqual(host.world.state, "sealed", "reading the result changes nothing")
    }).pipe(Effect.scoped),
  )

  it.effect("prints only the S3 note when the sealed AWS credential names one region, and no AWS note for others", () =>
    Effect.gen(function* () {
      const { f } = machine()
      const aws = {
        "[default] aws_access_key_id": { credential_id: "aws-default", env_name: "AWS_ACCESS_KEY_ID", placeholder: "scro" },
        "[default] aws_secret_access_key": { credential_id: "aws-default", env_name: "AWS_SECRET_ACCESS_KEY", placeholder: "scro" },
      }
      const oneRegion = ["export AWS_DEFAULT_REGION=eu-west-1", "export AWS_REGION=eu-west-1", "export AWS_ACCESS_KEY_ID=scro", "export AWS_SECRET_ACCESS_KEY=scro"]
      const host = yield* serveFakeIntake({ code, seal: sealBy(aws, oneRegion) })
      const result = yield* driven(runCli({ url: host.url, machine: f.layer(), ask: scriptedAsk({}).layer }, "import", "--source", "aws", "--code", code, "--yes"))
      assert.strictEqual(result.code, 0, printed(result))
      const at = result.out.indexOf("  export AWS_SECRET_ACCESS_KEY=scro")
      assert.deepStrictEqual(result.out.slice(at + 1, at + 3), [`  ${s3PathStyle}`, ""])
      assert.notInclude(result.out, `  ${severalRegions}`)

      const other = machine()
      const openai = yield* serveFakeIntake({
        code,
        seal: sealBy({ OPENAI_API_KEY: { credential_id: "openai", env_name: "OPENAI_API_KEY", placeholder: "scro" } }, ["export OPENAI_API_KEY=scro"]),
      })
      const plain = yield* driven(runCli({ url: openai.url, machine: other.f.layer(), ask: scriptedAsk({}).layer }, "import", "--source", "env", "--code", code, "--yes"))
      assert.strictEqual(plain.code, 0, printed(plain))
      assert.isFalse(plain.out.some((l) => l.includes("# S3:") || l.includes("# AWS:")))
    }).pipe(Effect.scoped),
  )

  it.effect("takes --code as the person typed it and --yes, and asks nothing", () =>
    Effect.gen(function* () {
      const { f } = machine()
      const host = yield* serveFakeIntake({ code, seal: sealNothing })
      const ask = scriptedAsk({})
      const result = yield* driven(
        runCli({ url: host.url, machine: f.layer(), ask: ask.layer }, "import", "--source", "env", "--code", "abcde-l2345", "--yes"),
      )
      assert.strictEqual(result.code, 0, printed(result))
      assert.deepStrictEqual(ask.asked, [])
      assert.deepStrictEqual(
        (host.world.plaintext ?? []).map((p) => p.name),
        ["OPENAI_API_KEY", "AWS_DEFAULT_REGION", "GROQ_API_KEY"],
      )
      assert.include(result.out, "Sealed 0 of 3:")
    }).pipe(Effect.scoped),
  )

  it.effect("prints the proxy process's message for a wrong code and does not try again", () =>
    Effect.gen(function* () {
      const { f, dotenv } = machine()
      const host = yield* serveFakeIntake({ code, seal: sealNothing })
      const result = yield* driven(
        runCli({ url: host.url, machine: f.layer() }, "import", "--code", "ZZZZZ99999", "--yes"),
      )
      assert.strictEqual(result.code, 1)
      assert.include(result.err, "scro: no intake with that code")
      assert.isTrue(result.err.some((l) => l.includes("Each wrong code counts toward five")))
      assert.strictEqual(host.world.wrongCodes, 1)
      assert.deepStrictEqual(host.world.urls, ["/v1/intake/key"])
      assert.include(readFileSync(dotenv, "utf8"), "sk-live-openai")
    }).pipe(Effect.scoped),
  )

  it.effect("on a second upload, tells the person to cancel the intake on the vault page", () =>
    Effect.gen(function* () {
      const { f, dotenv } = machine()
      const host = yield* serveFakeIntake({ code, uploaded: true, seal: sealNothing })
      const result = yield* driven(runCli({ url: host.url, machine: f.layer() }, "import", "--code", code, "--yes"))
      assert.strictEqual(result.code, 1)
      assert.include(result.err, "scro: the intake has its upload")
      assert.isTrue(result.err.some((l) => l.startsWith("Something already uploaded to this intake. Cancel the intake")))
      assert.include(readFileSync(dotenv, "utf8"), "sk-live-openai")
    }).pipe(Effect.scoped),
  )

  it.effect("uploads no gh token: it lists gh's login as left behind, with a logout that revokes nothing", () =>
    Effect.gen(function* () {
      const { f } = machine()
      const host = yield* serveFakeIntake({ code, seal: sealNothing })
      const result = yield* driven(runCli({ url: host.url, machine: f.layer() }, "import", "--source", "gh", "--code", code, "--yes"))
      assert.strictEqual(result.code, 0, printed(result))
      assert.deepStrictEqual(host.world.urls, [])
      assert.deepStrictEqual(result.out, [
        "Left behind: these still give credentials to any process that reads them, without the proxy process. scro key import deletes nothing; remove each file, profile, cache and login, and unset each variable:",
        `  gh auth token  ${join(f.bin, "gh")}: gh's own login for github.com, which scro never stores: store a new fine-grained token in the vault, then run env -u GH_TOKEN -u GITHUB_TOKEN -u GH_ENTERPRISE_TOKEN -u GITHUB_ENTERPRISE_TOKEN ${join(f.bin, "gh")} auth logout --no-revoke --hostname github.com, with --user NAME when gh holds several accounts. Without --no-revoke, gh also revokes the token at GitHub, a copy in the vault included; gh before 2.106.0 revokes nothing and has no --no-revoke, so drop the flag there`,
        "Nothing to import.",
      ])
      assert.notInclude(printed(result), "gho_realtoken")
    }).pipe(Effect.scoped),
  )

  it.effect("changes nothing when the intake closes before the seal", () =>
    Effect.gen(function* () {
      const { f, dotenv, credentials } = machine()
      const before = [readFileSync(dotenv, "utf8"), readFileSync(credentials, "utf8")]
      const host = yield* serveFakeIntake({ code, readsBeforeSeal: 2, seal: () => undefined })
      const result = yield* driven(runCli({ url: host.url, machine: f.layer() }, "import", "--code", code, "--yes"))
      assert.strictEqual(result.code, 1)
      assert.include(result.err, "scro: no intake with that code")
      assert.isTrue(result.err.some((l) => l.endsWith("Nothing rewritten.")))
      assert.strictEqual(host.world.wrongCodes, 1, "one final read after the close, no retry")
      assert.deepStrictEqual([readFileSync(dotenv, "utf8"), readFileSync(credentials, "utf8")], before)
    }).pipe(Effect.scoped),
  )

  it.effect("stops after one locked read, since the vault lock closed the intake, and says to unlock and start again", () =>
    Effect.gen(function* () {
      const { f, dotenv, credentials } = machine()
      const before = [readFileSync(dotenv, "utf8"), readFileSync(credentials, "utf8")]
      const host = yield* serveFakeIntake({
        code,
        readsBeforeSeal: 5,
        seal: sealNothing,
        refuse: { from: 3, status: 503, error: "vault_locked", message: lockedMessage },
      })
      const result = yield* driven(runCli({ url: host.url, machine: f.layer() }, "import", "--code", code, "--yes"))
      assert.strictEqual(result.code, 1)
      assert.include(result.err, lockedMessage)
      assert.include(result.err, "The vault locked, which closed the intake and dropped its upload. Nothing rewritten.")
      assert.notInclude(result.err, notReadyHint)
      assert.isFalse(result.err.some((l) => l.startsWith("The intake is closed")))
      assert.deepStrictEqual(
        host.world.urls.map((u) => u.split("?")[0]),
        ["/v1/intake/key", "/v1/intake/upload", "/v1/intake/result", "/v1/intake/result"],
        "one locked read, no retry",
      )
      assert.deepStrictEqual([readFileSync(dotenv, "utf8"), readFileSync(credentials, "utf8")], before)
    }).pipe(Effect.scoped),
  )

  it.effect("on a locked vault before the upload, prints the lock's refusal and its own step, not the generic 503 hint", () =>
    Effect.gen(function* () {
      const { f } = machine()
      const host = yield* serveFakeIntake({
        code,
        seal: sealNothing,
        refuse: { from: 0, status: 503, error: "vault_locked", message: lockedMessage },
      })
      const result = yield* driven(runCli({ url: host.url, machine: f.layer() }, "import", "--code", code, "--yes"))
      assert.strictEqual(result.code, 1)
      assert.deepStrictEqual(result.err, [
        lockedMessage,
        "The vault is locked, and a vault lock closes the intake. Unlock the vault on the vault page, open a new intake there and run scro key import again.",
        "Nothing changed on disk.",
      ])
      assert.deepStrictEqual(host.world.urls, ["/v1/intake/key"])
    }).pipe(Effect.scoped),
  )

  it.effect("on a machine token revoked during the wait, says the intake is still open instead of closed", () =>
    Effect.gen(function* () {
      const { f, dotenv } = machine()
      const host = yield* serveFakeIntake({
        code,
        readsBeforeSeal: 5,
        seal: sealNothing,
        refuse: { from: 3, status: 403, error: "token_invalid", message: tokenMessage },
      })
      const result = yield* driven(runCli({ url: host.url, machine: f.layer() }, "import", "--code", code, "--yes"))
      assert.strictEqual(result.code, 1)
      assert.include(result.err, tokenMessage)
      assert.isTrue(result.err.some((l) => l.startsWith("The machine token in HTTPS_PROXY stopped working")))
      assert.include(
        result.err,
        "The intake is still open. Cancel it on the vault page, renew the machine token or mint a new one, then open a new intake and run scro key import again.",
      )
      assert.isFalse(result.err.some((l) => l.startsWith("The intake is closed")))
      assert.isFalse(result.err.some((l) => l.startsWith("The proxy process refused the call.")))
      assert.strictEqual(host.world.urls.length, 4, "one refused read, no retry")
      assert.include(readFileSync(dotenv, "utf8"), "sk-live-openai")
    }).pipe(Effect.scoped),
  )

  it.effect("stops waiting at --timeout and rewrites nothing", () =>
    Effect.gen(function* () {
      const { f, dotenv, credentials } = machine()
      const before = [readFileSync(dotenv, "utf8"), readFileSync(credentials, "utf8")]
      const host = yield* serveFakeIntake({ code, readsBeforeSeal: 1000, seal: sealNothing })
      const result = yield* driven(
        runCli({ url: host.url, machine: f.layer() }, "import", "--code", code, "--yes", "--timeout", "10s"),
      )
      assert.strictEqual(result.code, 1)
      assert.include(result.out, "Uploaded 5 entries, encrypted to the vault page's key. Waiting up to 0 min for you to seal them there.")
      assert.include(result.err, "Stopped waiting after 10 s. Nothing rewritten.")
      assert.include(
        result.err,
        "If you seal the entries now, scro key import cannot replace them: replace each value with its placeholder by hand.",
      )
      assert.strictEqual(host.world.reads, 6, "a read every 2 s from 0 s to 10 s")
      assert.strictEqual(host.world.state, "uploaded")
      assert.deepStrictEqual([readFileSync(dotenv, "utf8"), readFileSync(credentials, "utf8")], before)
    }).pipe(Effect.scoped),
  )

  it.effect("uploads nothing when the person says no, or when --code is not a code", () =>
    Effect.gen(function* () {
      const { f } = machine()
      const host = yield* serveFakeIntake({ code, seal: sealNothing })
      const declined = yield* runCli(
        { url: host.url, machine: f.layer(), ask: scriptedAsk({ confirm: [false] }).layer },
        "import",
      )
      assert.strictEqual(declined.code, 1)
      assert.include(declined.out, "Nothing uploaded. Nothing changed on disk.")
      const malformed = yield* runCli({ url: host.url, machine: f.layer() }, "import", "--code", "ABCDE", "--yes")
      assert.strictEqual(malformed.code, 1)
      assert.include(malformed.err, "--code takes the 10 letters and digits the vault page shows.")
      assert.deepStrictEqual(host.world.urls, [])
    }).pipe(Effect.scoped),
  )

  it.effect("uploads nothing past the plaintext cap and says how many entries to leave", () =>
    Effect.gen(function* () {
      const f = fixture()
      const big = "k".repeat(8000)
      f.write("home/project/.env", Array.from({ length: 9 }, (_, i) => `KEY_${i}=${big}${i}`).join("\n"))
      const host = yield* serveFakeIntake({ code, seal: sealNothing })
      const result = yield* runCli(
        { url: host.url, machine: f.layer({ PATH: join(f.root, "none") }) },
        "import",
        "--source",
        "env",
        "--code",
        code,
        "--yes",
      )
      assert.strictEqual(result.code, 1)
      assert.include(
        result.err,
        "The entries come to more than one intake's 65520 bytes. Leave out at least 1 of them for a second intake: pass fewer files, or pick sources with --source.",
      )
      assert.deepStrictEqual(host.world.urls, [])
    }).pipe(Effect.scoped),
  )

  it.effect("lists each placeholder shape an earlier import wrote as skipped and offers only the real key", () =>
    Effect.gen(function* () {
      const f = fixture()
      f.write(
        "home/project/.env",
        "OPENAI_API_KEY=scro\nANTHROPIC_API_KEY=scro-anthropic\nHF_TOKEN=hf_scro-huggingface\nPYDANTIC_AI_GATEWAY_API_KEY=pylf_v1_eu_scro\nGROQ_API_KEY=gsk-live-0123456789abcdef\n",
      )
      const result = yield* runCli(
        { url: "http://127.0.0.1:1", machine: f.layer({ PATH: join(f.root, "none") }), ask: scriptedAsk({ confirm: [false] }).layer },
        "import",
      )
      assert.strictEqual(result.code, 1)
      const skipped = (line: number, name: string) =>
        `  ~/project/.env:${line}  ${name}: already a placeholder: it contains "scro" or "cram". If it is a real key, store it on the vault page by hand`
      assert.deepStrictEqual(result.out, [
        "Found 1 entry (source, name, value length):",
        "  ~/project/.env:5  GROQ_API_KEY  25 bytes",
        "Not uploaded:",
        skipped(1, "OPENAI_API_KEY"),
        skipped(2, "ANTHROPIC_API_KEY"),
        skipped(3, "HF_TOKEN"),
        skipped(4, "PYDANTIC_AI_GATEWAY_API_KEY"),
        "Nothing uploaded. Nothing changed on disk.",
      ])
    }),
  )

  it("takes a value as a placeholder by the proxy process's rule and nothing else", () => {
    // cram: a placeholder written before the scro rename (C147).
    for (const value of ["scro", "scro-openai", "hf_scro-huggingface", "pylf_v1_us_scro", `${"x".repeat(124)}scro`, "cram", "cram-github-main"]) {
      assert.isTrue(isPlaceholder(value), value)
    }
    for (const value of ["", "sk-live-0123456789abcdef", "SCRO", "CRAM", "cra m", "cram openai", "scro\u00e9", "scro\n", `${"x".repeat(125)}scro`, "scro!", "scro$HOME", "scro/x"]) {
      assert.isFalse(isPlaceholder(value), value)
    }
  })

  it("decodes a sealed entry whose placeholder has 100 characters", () => {
    const placeholder = `hf_scro-${"h".repeat(92)}`
    const entry = Schema.decodeUnknownSync(SealedEntry)({ index: 0, credential_id: "huggingface", env_name: "HF_TOKEN", placeholder })
    assert.strictEqual(entry.placeholder, placeholder)
  })

  it.effect("lists every AWS credential source it leaves behind, by path, profile or variable, and never a value", () =>
    Effect.gen(function* () {
      const f = fixture()
      const leftSecrets = {
        AWS_ACCESS_KEY_ID: "AKIAENVLEFT00000",
        AWS_SECRET_ACCESS_KEY: "envLeftSecret",
        AWS_SESSION_TOKEN: "envLeftSession",
        AWS_SECURITY_TOKEN: "envLeftSecurity",
        AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: "/v2/credentials/relLeft",
        AWS_CONTAINER_CREDENTIALS_FULL_URI: "http://169.254.170.23/fullLeft",
        AWS_WEB_IDENTITY_TOKEN_FILE: "/var/run/webLeftToken",
        AWS_LOGIN_CACHE_DIRECTORY: "/var/loginLeftCache",
        AWS_CREDENTIAL_FILE: "/var/ec2LeftFile",
        BOTO_CONFIG: "/var/botoLeftConfig",
      }
      const fileSecrets = [
        "AKIAREALKEY0000",
        "awsSecretValue/123",
        "ASIATEMPLEFT0000",
        "tempLeftSecret",
        "tempLeftSession",
        "Ec2InstanceMetadata",
        "/var/profileLeftToken",
        "https://left.awsapps.com/start",
        "arn:aws:iam::123456789012:user/loginLeft",
        "/usr/bin/printLeftCredentials",
        "ssoLeftAccessToken",
        "loginLeftAccessToken",
        "botoCacheLeftSecret",
        "cliCacheLeftSecret",
        "AKIABOTOLEFT0000",
        "botoLeftSecret",
        "AKIAETCLEFT00000",
        "etcLeftSecret",
      ]
      const credentials = f.write(
        "home/.aws/credentials",
        [
          "[default]",
          "aws_access_key_id = AKIAREALKEY0000",
          "aws_secret_access_key = awsSecretValue/123",
          "[temp]",
          "aws_access_key_id = ASIATEMPLEFT0000",
          "aws_secret_access_key = tempLeftSecret",
          "aws_session_token = tempLeftSession",
          "",
        ].join("\n"),
      )
      f.write(
        "home/.aws/config",
        [
          "[profile chained]",
          "role_arn = arn:aws:iam::123456789012:role/chained",
          "source_profile = default",
          "[profile orphan]",
          "role_arn = arn:aws:iam::123456789012:role/orphan",
          "source_profile = sso",
          "[profile ec2role]",
          "role_arn = arn:aws:iam::123456789012:role/ec2",
          "credential_source = Ec2InstanceMetadata",
          "[profile webid]",
          "role_arn = arn:aws:iam::123456789012:role/web",
          "web_identity_token_file = /var/profileLeftToken",
          "[profile sso]",
          "sso_session = corp",
          "sso_account_id = 123456789012",
          "sso_role_name = Admin",
          "[sso-session corp]",
          "sso_start_url = https://left.awsapps.com/start",
          "sso_region = us-east-1",
          "[profile login]",
          "login_session = arn:aws:iam::123456789012:user/loginLeft",
          "[profile proc]",
          "credential_process = /usr/bin/printLeftCredentials",
          "",
        ].join("\n"),
      )
      f.write("home/.aws/sso/cache/token.json", '{"accessToken":"ssoLeftAccessToken"}')
      f.write("home/.aws/login/cache/token.json", '{"accessToken":"loginLeftAccessToken"}')
      f.write("home/.aws/boto/cache/role.json", '{"Credentials":{"SecretAccessKey":"botoCacheLeftSecret"}}')
      f.write("home/.aws/cli/cache/role.json", '{"Credentials":{"SecretAccessKey":"cliCacheLeftSecret"}}')
      f.write("home/.aws/cli/cache/session.db", "SQLite format 3")
      f.write("home/.boto", "[Credentials]\naws_access_key_id = AKIABOTOLEFT0000\naws_secret_access_key = botoLeftSecret\n")
      f.write("etc/boto.cfg", "[Credentials]\naws_access_key_id = AKIAETCLEFT00000\naws_secret_access_key = etcLeftSecret\n")
      const host = yield* serveFakeIntake({
        code,
        seal: sealBy({
          "[default] aws_access_key_id": { credential_id: "aws-default", env_name: "AWS_ACCESS_KEY_ID", placeholder: "scro" },
          "[default] aws_secret_access_key": { credential_id: "aws-default", env_name: "AWS_SECRET_ACCESS_KEY", placeholder: "scro" },
        }),
      })
      const result = yield* driven(
        runCli({ url: host.url, machine: f.layer(leftSecrets) }, "import", "--source", "aws", "--code", code, "--yes"),
      )

      assert.strictEqual(result.code, 0, printed(result))
      assert.strictEqual(readFileSync(credentials, "utf8").split("\n").slice(0, 3).join("\n"), "[default]\naws_access_key_id = scro\naws_secret_access_key = scro")
      const inEnvironment = "set in the environment scro key import runs in, which botocore reads before any file"
      const sso = "botocore trades the token in ~/.aws/sso/cache for role credentials"
      const login = "the login token cache, which botocore reads for a login_session profile"
      const boto = "a boto config file; botocore reads the keys in its [Credentials] section"
      const heading = result.out.findIndex((l) => l.startsWith("Left behind: "))
      assert.strictEqual(
        result.out[heading],
        "Left behind: these still give credentials to any process that reads them, without the proxy process. scro key import deletes nothing; remove each file, profile, cache and login, and unset each variable:",
      )
      assert.deepStrictEqual(result.out.slice(heading + 1, heading + 26), [
        `  AWS_ACCESS_KEY_ID: ${inEnvironment}`,
        `  AWS_SECRET_ACCESS_KEY: ${inEnvironment}`,
        `  AWS_SESSION_TOKEN: ${inEnvironment}`,
        `  AWS_SECURITY_TOKEN: ${inEnvironment}`,
        "  AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: points botocore at a container credentials endpoint",
        "  AWS_CONTAINER_CREDENTIALS_FULL_URI: points botocore at a container credentials endpoint",
        "  AWS_WEB_IDENTITY_TOKEN_FILE: names a token file botocore trades for role credentials",
        `  AWS_LOGIN_CACHE_DIRECTORY: names ${login}`,
        "  AWS_CREDENTIAL_FILE: names a legacy EC2 credentials file botocore reads",
        "  BOTO_CONFIG: names a boto config file botocore reads in place of ~/.boto and /etc/boto.cfg",
        "  ~/.aws/credentials  [temp]: has aws_session_token: temporary keys, which the vault does not take",
        "  ~/.aws/config  [orphan]: has role_arn, source_profile: it assumes the role with [sso], whose credentials scro key import does not seal",
        "  ~/.aws/config  [ec2role]: has role_arn, credential_source: it assumes the role with credentials from the environment, the instance or the container",
        "  ~/.aws/config  [webid]: has web_identity_token_file: botocore trades the token in that file for role credentials",
        `  ~/.aws/config  [sso]: has sso_account_id, sso_role_name, sso_session: an SSO profile: ${sso}`,
        "  ~/.aws/config  [login]: has login_session: botocore reads its credentials from the login token cache",
        "  ~/.aws/config  [proc]: has credential_process: a command that prints credentials",
        `  ~/.aws/config  [sso-session corp]: an SSO session: ${sso}`,
        "  ~/.aws/sso/cache: the SSO token cache, which botocore trades for role credentials",
        `  ~/.aws/login/cache: ${login}`,
        "  ~/.aws/boto/cache: botocore's cache of role credentials",
        "  ~/.aws/cli/cache: the AWS CLI's cache of role credentials",
        `  ${f.root}/etc/boto.cfg: ${boto}`,
        `  ~/.boto: ${boto}`,
        "Uploaded 2 entries, encrypted to the vault page's key. Waiting up to 10 min for you to seal them there.",
      ])
      assert.notInclude(result.out.join("\n"), "[chained]", "a role chained to a sealed pair signs with the placeholder")
      const text = printed(result)
      for (const secret of [...Object.values(leftSecrets), ...fileSecrets]) assert.notInclude(text, secret)
    }).pipe(Effect.scoped),
  )

  it.effect("seals and rewrites the files AWS_SHARED_CREDENTIALS_FILE and AWS_CONFIG_FILE name, and leaves ~/.aws as it is", () =>
    Effect.gen(function* () {
      const f = fixture()
      const homeCredentials = "[default]\naws_access_key_id = AKIAHOMEKEY00000\naws_secret_access_key = homeSecret\n"
      const homeConfig = "[profile old]\naws_access_key_id = AKIAHOMECONFIG00\naws_secret_access_key = homeConfigSecret\n"
      const atHome = [f.write("home/.aws/credentials", homeCredentials), f.write("home/.aws/config", homeConfig)]
      const credentials = f.write("home/work/aws-credentials", "[default]\naws_access_key_id = AKIAWORKKEY00000\naws_secret_access_key = workSecret\n")
      const config = f.write("etc/aws/config", "[profile ci]\nregion = eu-west-1\naws_access_key_id = AKIACIKEY0000000\naws_secret_access_key = ciSecret\n")
      const host = yield* serveFakeIntake({
        code,
        seal: sealBy({
          "[default] aws_access_key_id": { credential_id: "aws-default", env_name: "AWS_ACCESS_KEY_ID", placeholder: "AKIAIOSFODNN7EXAMPLE" },
          "[default] aws_secret_access_key": { credential_id: "aws-default", env_name: "AWS_SECRET_ACCESS_KEY", placeholder: "scro" },
          "[ci] aws_access_key_id": { credential_id: "aws-ci", env_name: "AWS_ACCESS_KEY_ID", placeholder: "AKIAIOSFODNN7EXAMPLE" },
          "[ci] aws_secret_access_key": { credential_id: "aws-ci", env_name: "AWS_SECRET_ACCESS_KEY", placeholder: "scro" },
        }),
      })
      const env = { AWS_SHARED_CREDENTIALS_FILE: "~/work/aws-credentials", AWS_CONFIG_FILE: config }
      const result = yield* driven(runCli({ url: host.url, machine: f.layer(env) }, "import", "--source", "aws", "--code", code, "--yes"))

      assert.strictEqual(result.code, 0, printed(result))
      assert.deepStrictEqual(
        (host.world.plaintext ?? []).map((p) => [p.source, p.name, p.value]),
        [
          ["~/work/aws-credentials", "[default] aws_access_key_id", "AKIAWORKKEY00000"],
          ["~/work/aws-credentials", "[default] aws_secret_access_key", "workSecret"],
          [config, "[ci] aws_access_key_id", "AKIACIKEY0000000"],
          [config, "[ci] aws_secret_access_key", "ciSecret"],
          [config, "[ci] region", "eu-west-1"],
        ],
      )
      assert.strictEqual(readFileSync(credentials, "utf8"), "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = scro\n")
      assert.strictEqual(readFileSync(config, "utf8"), "[profile ci]\nregion = eu-west-1\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = scro\n")
      assert.deepStrictEqual(atHome.map((p) => readFileSync(p, "utf8")), [homeCredentials, homeConfig])
      const heading = result.out.findIndex((l) => l.startsWith("Left behind: "))
      assert.deepStrictEqual(result.out.slice(heading + 1, heading + 3), [
        "  ~/.aws/credentials: botocore reads it in a process where AWS_SHARED_CREDENTIALS_FILE is unset; scro key import read ~/work/aws-credentials in its place",
        `  ~/.aws/config: botocore reads it in a process where AWS_CONFIG_FILE is unset; scro key import read ${config} in its place`,
      ])
      assert.include(result.out, `  ${config}:3  [ci] aws_access_key_id → aws-ci as AWS_ACCESS_KEY_ID: replaced with its placeholder`)
      assert.notInclude(printed(result), "AKIAHOMEKEY00000")
      assert.include(result.out, "Sealed 4 of 5:")
      assert.notInclude(result.out.slice(result.out.indexOf("Sealed 4 of 5:")).join("\n"), "[ci] region")
    }).pipe(Effect.scoped),
  )

  it.effect("uploads a profile's region as a setting entry, never rewrites it, and refuses a result that seals it", () =>
    Effect.gen(function* () {
      const f = fixture()
      const config = f.write("home/.aws/config", "[profile ci]\nregion = eu-west-1\naws_access_key_id = AKIACIKEY0000000\naws_secret_access_key = ciSecret\n")
      const host = yield* serveFakeIntake({
        code,
        seal: sealBy({
          "[ci] aws_access_key_id": { credential_id: "aws-ci", env_name: "AWS_ACCESS_KEY_ID", placeholder: "scro" },
          "[ci] region": { credential_id: "aws-ci", env_name: "AWS_REGION", placeholder: "scro" },
        }),
      })
      const result = yield* driven(runCli({ url: host.url, machine: f.layer() }, "import", "--source", "aws", "--code", code, "--yes"))
      assert.strictEqual(result.code, 1, printed(result))
      assert.include(result.err, "The result names entries this upload does not have, one entry twice, or an entry the intake never seals. Nothing rewritten.")
      assert.strictEqual(readFileSync(config, "utf8"), "[profile ci]\nregion = eu-west-1\naws_access_key_id = AKIACIKEY0000000\naws_secret_access_key = ciSecret\n")

      const regionOnly = fixture()
      regionOnly.write("home/.aws/config", "[default]\nregion = us-east-1\n")
      const none = yield* driven(runCli({ url: host.url, machine: regionOnly.layer() }, "import", "--source", "aws", "--code", code, "--yes"))
      assert.strictEqual(none.code, 0, printed(none))
      assert.include(none.out, "Nothing to import.")
    }).pipe(Effect.scoped),
  )
})
