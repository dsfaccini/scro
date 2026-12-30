import { existsSync, readFileSync, symlinkSync } from "node:fs"
import { join } from "node:path"
import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { fixture } from "./fixtures"
import type { Discovery } from "./source"
import { awsSource } from "./sources/aws"
import { dotenvSource, parseDotenv } from "./sources/dotenv"
import { ghSource } from "./sources/gh"
import { cargoSource, npmSource, pypiSource } from "./sources/registries"
import { rewriteFile } from "./rewrite"

const text = (bytes: Uint8Array) => new TextDecoder().decode(bytes)

const sso = "botocore trades the token in ~/.aws/sso/cache for role credentials"

/** What a discovery shows the person, plus the values a test checks. */
const view = (d: Discovery) => ({
  found: d.candidates.map((c) => [c.source, c.name, text(c.value)]),
  skipped: d.skipped.map((s) => [s.source, s.name ?? "", s.line ?? 0, s.reason]),
  ...(d.leftBehind === undefined ? {} : { leftBehind: d.leftBehind.map((l) => [l.source, l.name ?? "", l.reason]) }),
})

describe("the .env source", () => {
  it("parses by dotenv.js's rules and knows where each value sits", () => {
    const src = new TextEncoder().encode(
      [
        "﻿# keys",
        "export OPENAI_API_KEY=sk-one # the old one",
        "ANTHROPIC_API_KEY = 'sk-ant'",
        'QUOTED="a\\$b"\r',
        'BROKEN="a\\nb"',
        "HASHED=a#b",
        "NOVALUE=",
        "// a comment",
        'SPANS="start',
        'end"',
        "not a line",
        "OPENAI_API_KEY=sk-two",
        "",
      ].join("\n"),
    )
    const { entries, diagnostics } = parseDotenv(src)
    assert.deepStrictEqual(
      entries.map((x) => [x.name, text(x.value), x.line.number, text(src.subarray(x.valueStart, x.valueEnd))]),
      [
        ["ANTHROPIC_API_KEY", "sk-ant", 3, "'sk-ant'"],
        ["QUOTED", "a$b", 4, '"a\\$b"'],
        ["HASHED", "a#b", 6, "a#b"],
        ["OPENAI_API_KEY", "sk-two", 12, "sk-two"],
      ],
    )
    assert.deepStrictEqual(
      diagnostics.map((d) => [d.line, d.reason]),
      [
        [2, "set again on line 12; the last one wins, and this line stays on disk"],
        [5, "the value holds a control character or a line break"],
        [7, "empty value"],
        [9, "a quoted value that spans lines is not supported"],
        [11, "not a NAME=value line"],
      ],
    )
  })

  it.effect("reads .env and .env.* here, skips examples and symlinks, and adds the files given", () =>
    Effect.gen(function* () {
      const f = fixture()
      f.write("home/project/.env", "OPENAI_API_KEY=sk-a\n")
      f.write("home/project/.env.local", "GROQ_API_KEY=gsk-b\n")
      f.write("home/project/.env.example", "OPENAI_API_KEY=changeme\n")
      f.write("home/project/README", "X=1\n")
      f.write("home/other/keys.env", "MISTRAL_API_KEY=m-c\n")
      symlinkSync(join(f.project, ".env"), join(f.project, ".env.linked"))
      const d = yield* dotenvSource.discover({ paths: ["../other/keys.env", ".env", "missing.env"] }).pipe(Effect.provide(f.layer()))
      assert.deepStrictEqual(view(d), {
        found: [
          ["~/project/.env", "OPENAI_API_KEY", "sk-a"],
          ["~/project/.env.local", "GROQ_API_KEY", "gsk-b"],
          ["~/other/keys.env", "MISTRAL_API_KEY", "m-c"],
        ],
        skipped: [
          ["~/project/.env.example", "", 0, "an example file; pass it as an argument to read it"],
          ["~/project/.env.linked", "", 0, "a symlink; pass the file it points to"],
          ["~/project/missing.env", "", 0, "no such file"],
        ],
      })
    }),
  )
})

describe("the AWS source", () => {
  it.effect("normalizes profile names, lets the credentials file win and skips temporary or external credentials", () =>
    Effect.gen(function* () {
      const f = fixture()
      f.write(
        "home/.aws/credentials",
        [
          "# work keys",
          "[default]",
          "aws_access_key_id = AKIADEFAULT",
          "AWS_Secret_Access_Key=secretdefault",
          "",
          "[dev]",
          "aws_access_key_id=AKIADEV",
          "aws_secret_access_key = secretdev",
          "region = eu-west-1",
          "[temp]",
          "aws_access_key_id = ASIATEMP",
          "aws_secret_access_key = secrettemp",
          "aws_session_token = tok",
          "",
        ].join("\n"),
      )
      f.write(
        "home/.aws/config",
        [
          "[default]",
          "region = us-east-1",
          "[profile dev]",
          "aws_access_key_id = AKIADEVCONFIG",
          "region = ap-south-1",
          "[profile  ci ]",
          "aws_access_key_id = AKIACI",
          "aws_secret_access_key = secretci",
          "s3 =",
          "  addressing_style = path",
          "[profile sso]",
          "sso_start_url = https://example.awsapps.com/start",
          "[profile proc]",
          "credential_process = /usr/bin/creds",
          "[sso-session corp]",
          "sso_region = us-east-1",
          "[services local]",
          "aws_access_key_id = AKIASTRAY",
          "[profile regiononly]",
          "region = ca-central-1",
          "",
        ].join("\n"),
      )
      const d = yield* awsSource.discover({ paths: [] }).pipe(Effect.provide(f.layer()))
      assert.deepStrictEqual(view(d), {
        found: [
          ["~/.aws/credentials", "[default] aws_access_key_id", "AKIADEFAULT"],
          ["~/.aws/credentials", "[default] aws_secret_access_key", "secretdefault"],
          ["~/.aws/credentials", "[dev] aws_access_key_id", "AKIADEV"],
          ["~/.aws/credentials", "[dev] aws_secret_access_key", "secretdev"],
          ["~/.aws/config", "[ci] aws_access_key_id", "AKIACI"],
          ["~/.aws/config", "[ci] aws_secret_access_key", "secretci"],
          ["~/.aws/config", "[default] region", "us-east-1"],
          ["~/.aws/credentials", "[dev] region", "eu-west-1"],
          ["~/.aws/config", "[regiononly] region", "ca-central-1"],
        ],
        skipped: [
          ["~/.aws/config", "", 17, "[services local] is not a profile section; its keys stay on disk"],
          ["~/.aws/config", "[dev]", 0, "shadowed by ~/.aws/credentials, as the AWS SDKs read it; its keys stay on disk"],
        ],
        leftBehind: [
          ["~/.aws/credentials", "[temp]", "has aws_session_token: temporary keys, which the vault does not take"],
          ["~/.aws/config", "[sso]", `has sso_start_url: an SSO profile: ${sso}`],
          ["~/.aws/config", "[proc]", "has credential_process: a command that prints credentials"],
          ["~/.aws/config", "[sso-session corp]", `an SSO session: ${sso}`],
        ],
      })
    }),
  )

  it.effect("finds nothing and says nothing when there is no ~/.aws", () =>
    Effect.gen(function* () {
      const d = yield* awsSource.discover({ paths: [] }).pipe(Effect.provide(fixture().layer()))
      assert.deepStrictEqual(view(d), { found: [], skipped: [], leftBehind: [] })
    }),
  )

  it.effect("lists nothing left behind for a home with only sealed pairs, a role chained to one, and placeholder variables", () =>
    Effect.gen(function* () {
      const f = fixture()
      f.write("home/.aws/credentials", "[default]\naws_access_key_id = AKIAONE\naws_secret_access_key = one\n[done]\naws_access_key_id = scro\naws_secret_access_key = scro\n")
      f.write(
        "home/.aws/config",
        "[default]\nregion = us-east-1\n[profile admin]\nrole_arn = arn:aws:iam::123456789012:role/admin\nsource_profile = default\n[profile deeper]\nrole_arn = arn:aws:iam::123456789012:role/deeper\nsource_profile = admin\n",
      )
      const env = { AWS_ACCESS_KEY_ID: "scro-aws-default", AWS_SECRET_ACCESS_KEY: "scro-aws-default", AWS_SESSION_TOKEN: "", AWS_CONFIG_FILE: `${f.home}/.aws/config` }
      const d = yield* awsSource.discover({ paths: [] }).pipe(Effect.provide(f.layer(env)))
      assert.deepStrictEqual(d.candidates.map((c) => [c.name, c.place._tag]), [
        ["[default] aws_access_key_id", "FileValue"],
        ["[default] aws_secret_access_key", "FileValue"],
        ["[done] aws_access_key_id", "FileValue"],
        ["[done] aws_secret_access_key", "FileValue"],
        ["[default] region", "Setting"],
      ])
      assert.deepStrictEqual(d.leftBehind, [])
    }),
  )
})

describe("the shared files the AWS variables name, resolved as botocore resolves them", () => {
  const keys = (id: string) => `[default]\naws_access_key_id = ${id}\naws_secret_access_key = secret\n`
  const found = (d: Discovery) => d.candidates.filter((c) => c.name.endsWith("id")).map((c) => [c.source, text(c.value)])

  it.effect("expands $VAR, ${VAR} and ~, keeps an unknown $VAR, and reads a relative path from the current directory", () =>
    Effect.gen(function* () {
      const f = fixture()
      f.write("home/a/credentials", keys("AKIAVAR"))
      f.write("home/project/rel/config", "[profile rel]\naws_access_key_id = AKIAREL\naws_secret_access_key = s\n")
      const run = (env: Record<string, string>) => awsSource.discover({ paths: [] }).pipe(Effect.provide(f.layer(env)))
      for (const value of ["$HOME/a/credentials", "${HOME}/a/credentials", "~/a/credentials", "$D/credentials"]) {
        const d = yield* run({ AWS_SHARED_CREDENTIALS_FILE: value, D: `${f.home}/a` })
        assert.deepStrictEqual(found(d), [["~/a/credentials", "AKIAVAR"]], value)
      }
      const unknown = yield* run({ AWS_SHARED_CREDENTIALS_FILE: "$NOPE/credentials" })
      assert.deepStrictEqual(view(unknown).skipped, [["~/project/$NOPE/credentials", "", 0, "no such file"]])
      const relative = yield* run({ AWS_CONFIG_FILE: "rel/config" })
      assert.deepStrictEqual(found(relative), [["~/project/rel/config", "AKIAREL"]])
      assert.deepStrictEqual(view(relative).leftBehind, [
        ["AWS_CONFIG_FILE", "", "a relative path: botocore reads it from each process's current directory, and scro key import read only ~/project/rel/config"],
      ])
    }),
  )

  it.effect("reads no file for an empty value or ~user, and lists the ~/.aws file it then leaves", () =>
    Effect.gen(function* () {
      const f = fixture()
      f.write("home/.aws/credentials", keys("AKIAHOME"))
      f.write("home/.aws/config", "[default]\nregion = us-east-1\n")
      const empty = yield* awsSource.discover({ paths: [] }).pipe(Effect.provide(f.layer({ AWS_SHARED_CREDENTIALS_FILE: "", AWS_CONFIG_FILE: "" })))
      assert.deepStrictEqual(view(empty), {
        found: [],
        skipped: [],
        leftBehind: [["~/.aws/credentials", "", "botocore reads it in a process where AWS_SHARED_CREDENTIALS_FILE is unset; scro key import read no credentials file, since AWS_SHARED_CREDENTIALS_FILE is empty"]],
      })
      const user = yield* awsSource.discover({ paths: [] }).pipe(Effect.provide(f.layer({ AWS_SHARED_CREDENTIALS_FILE: "~root/.aws/credentials" })))
      assert.deepStrictEqual(view(user).leftBehind, [
        ["AWS_SHARED_CREDENTIALS_FILE", "", "starts with ~root, another user's home, which scro key import does not look up; it read no credentials file for it"],
        ["~/.aws/credentials", "", "botocore reads it in a process where AWS_SHARED_CREDENTIALS_FILE is unset; scro key import did not read it"],
      ])
    }),
  )

  it.effect("refuses a symlink, lists a missing file a variable names, and reads one file named by both variables as neither", () =>
    Effect.gen(function* () {
      const f = fixture()
      const real = f.write("home/real/credentials", keys("AKIALINKED"))
      f.write("home/.aws/.keep", "")
      symlinkSync(real, join(f.home, ".aws", "credentials"))
      symlinkSync(real, join(f.home, "linked"))
      const linked = yield* awsSource.discover({ paths: [] }).pipe(Effect.provide(f.layer()))
      assert.deepStrictEqual(view(linked).skipped, [["~/.aws/credentials", "", 0, "a symlink; set AWS_SHARED_CREDENTIALS_FILE to the file it points to"]])
      const named = yield* awsSource.discover({ paths: [] }).pipe(Effect.provide(f.layer({ AWS_SHARED_CREDENTIALS_FILE: "~/linked", AWS_CONFIG_FILE: "~/gone" })))
      assert.deepStrictEqual(view(named).skipped, [
        ["~/linked", "", 0, "a symlink; set AWS_SHARED_CREDENTIALS_FILE to the file it points to"],
        ["~/gone", "", 0, "no such file"],
      ])
      const target = yield* awsSource.discover({ paths: [] }).pipe(Effect.provide(f.layer({ AWS_SHARED_CREDENTIALS_FILE: real })))
      assert.deepStrictEqual(found(target), [["~/real/credentials", "AKIALINKED"]])
      assert.deepStrictEqual(target.leftBehind, [], "~/.aws/credentials links to the file read")
      const both = yield* awsSource.discover({ paths: [] }).pipe(Effect.provide(f.layer({ AWS_SHARED_CREDENTIALS_FILE: real, AWS_CONFIG_FILE: "~/real/credentials" })))
      assert.deepStrictEqual(view(both).found, [])
      assert.deepStrictEqual(view(both).skipped, [
        ["~/real/credentials", "", 0, "both the credentials file and the config file; botocore reads it as both, which scro key import does not, so it reads it as neither. Point AWS_CONFIG_FILE at a file of its own, then import again"],
      ])
    }),
  )

  it.effect("reads every profile whatever AWS_PROFILE names", () =>
    Effect.gen(function* () {
      const f = fixture()
      f.write("home/.aws/credentials", `${keys("AKIAONE")}[two]\naws_access_key_id = AKIATWO\naws_secret_access_key = s\n`)
      const d = yield* awsSource.discover({ paths: [] }).pipe(Effect.provide(f.layer({ AWS_PROFILE: "two", AWS_DEFAULT_PROFILE: "two" })))
      assert.deepStrictEqual(found(d), [["~/.aws/credentials", "AKIAONE"], ["~/.aws/credentials", "AKIATWO"]])
    }),
  )
})

describe("the gh source", () => {
  const login = (ghPath: string) =>
    `gh's own login for github.com, which scro never stores: store a new fine-grained token in the vault, then run env -u GH_TOKEN -u GITHUB_TOKEN -u GH_ENTERPRISE_TOKEN -u GITHUB_ENTERPRISE_TOKEN ${ghPath} auth logout --no-revoke --hostname github.com, with --user NAME when gh holds several accounts. Without --no-revoke, gh also revokes the token at GitHub, a copy in the vault included; gh before 2.106.0 revokes nothing and has no --no-revoke, so drop the flag there`

  it.effect("lists gh's login as left behind, named by the gh it ran, and uploads no value", () =>
    Effect.gen(function* () {
      const f = fixture()
      f.gh("gho_stored")
      const d = yield* ghSource.discover({ paths: [] }).pipe(Effect.provide(f.layer()))
      assert.deepStrictEqual(view(d), { found: [], skipped: [], leftBehind: [["gh auth token", join(f.bin, "gh"), login(join(f.bin, "gh"))]] })
    }),
  )

  it.effect("runs the first gh on PATH and skips relative entries", () =>
    Effect.gen(function* () {
      const f = fixture()
      f.gh("gho_stored")
      const first = f.write("first/gh", "#!/bin/sh\necho gho_first\n", 0o755)
      const d = yield* ghSource.discover({ paths: [] }).pipe(Effect.provide(f.layer({ PATH: `.:first:${join(f.root, "first")}:${f.bin}:/usr/bin:/bin` })))
      assert.deepStrictEqual(view(d).leftBehind, [["gh auth token", first, login(first)]])
    }),
  )

  it.effect("lists a gh with no token and ignores a missing gh", () =>
    Effect.gen(function* () {
      const f = fixture()
      f.gh(undefined)
      const loggedOut = yield* ghSource.discover({ paths: [] }).pipe(Effect.provide(f.layer()))
      assert.deepStrictEqual(view(loggedOut), { found: [], skipped: [["gh auth token", join(f.bin, "gh"), 0, "gh holds no token for github.com"]] })
      const missing = yield* ghSource.discover({ paths: [] }).pipe(Effect.provide(fixture().layer({ PATH: "/nonexistent" })))
      assert.deepStrictEqual(view(missing), { found: [], skipped: [] })
    }),
  )

  it.effect("reads gh's login with --no-refresh so discovery never rotates the refresh token", () =>
    Effect.gen(function* () {
      const f = fixture()
      const rotated = join(f.root, "rotated")
      f.write(
        "bin/gh",
        `#!/bin/sh\ncase " $* " in *" --no-refresh "*) echo gho_stored ;; *) echo rotated > ${rotated}; echo gho_stored ;; esac\n`,
        0o755,
      )
      const d = yield* ghSource.discover({ paths: [] }).pipe(Effect.provide(f.layer()))
      assert.deepStrictEqual(view(d).leftBehind, [["gh auth token", join(f.bin, "gh"), login(join(f.bin, "gh"))]])
      assert.strictEqual(existsSync(rotated), false)
    }),
  )

  it.effect("falls back without --no-refresh on a gh too old to know it", () =>
    Effect.gen(function* () {
      const f = fixture()
      f.write(
        "bin/gh",
        '#!/bin/sh\ncase " $* " in *" --no-refresh "*) echo "Error: unknown flag: --no-refresh" >&2; exit 1 ;; *) echo gho_stored ;; esac\n',
        0o755,
      )
      const d = yield* ghSource.discover({ paths: [] }).pipe(Effect.provide(f.layer()))
      assert.deepStrictEqual(view(d).leftBehind, [["gh auth token", join(f.bin, "gh"), login(join(f.bin, "gh"))]])
    }),
  )

  it.effect("skips the scro placeholder a gh shim answers with, running gh with the token variables unset", () =>
    Effect.gen(function* () {
      const f = fixture()
      f.gh("scro-placeholder-gh")
      // The fixture's gh prints LEAKED, a real token, when GH_TOKEN or GITHUB_TOKEN reaches it.
      const d = yield* ghSource.discover({ paths: [] }).pipe(Effect.provide(f.layer({ GH_TOKEN: "scro", GITHUB_TOKEN: "x" })))
      assert.deepStrictEqual(view(d), {
        found: [],
        skipped: [["gh auth token", join(f.bin, "gh"), 0, "gh answers with a scro placeholder for github.com; scro holds the token"]],
      })
    }),
  )
})

/** The file once every value `d` found in it is its placeholder. */
const rewritten = (path: string, d: Discovery) =>
  rewriteFile(
    path,
    d.candidates.flatMap((c) => (c.place._tag === "FileValue" ? [{ ...c.place, placeholder: "scro-x" }] : [])),
  ).pipe(Effect.map(() => readFileSync(path, "utf8")))

describe("the package registry sources", () => {
  it.effect("read npm's token for the public registry, and leave variables and other registries", () =>
    Effect.gen(function* () {
      const f = fixture()
      const path = f.write(
        "home/.npmrc",
        [
          "; a comment",
          "registry=https://registry.npmjs.org/",
          "//registry.npmjs.org/:_authToken=npm_old",
          '//registry.npmjs.org/:_authToken = "npm_new" ; mine',
          "//npm.pkg.github.com/:_authToken=${NPM_TOKEN}",
          "//npm.example.com/:_authToken=other",
          "//registry.npmjs.org/:_password=cGFzcw==",
          "",
        ].join("\n"),
      )
      const d = yield* npmSource.discover({ paths: [] }).pipe(Effect.provide(f.layer()))
      assert.deepStrictEqual(view(d), {
        found: [["~/.npmrc", "[registry.npmjs.org] _authToken", "npm_new"]],
        skipped: [
          ["~/.npmrc", "//npm.example.com/:_authToken", 6, "a login for a registry scro key import does not know"],
          ["~/.npmrc", "//registry.npmjs.org/:_password", 7, "a password login; make a granular access token on npmjs.com"],
          ["~/.npmrc", "[registry.npmjs.org] _authToken", 3, "set again on line 4; the last one wins, and this line stays on disk"],
        ],
      })
      assert.include(yield* rewritten(path, d), '//registry.npmjs.org/:_authToken = "scro-x" ; mine\n')
    }),
  )

  it.effect("read the PyPI and TestPyPI tokens, and leave passwords, other hosts and other sections", () =>
    Effect.gen(function* () {
      const f = fixture()
      const path = f.write(
        "home/.pypirc",
        [
          "[distutils]",
          "index-servers = pypi",
          "[pypi]",
          "username = __token__",
          "password = pypi-one",
          "[testpypi]",
          "repository: https://test.pypi.org/legacy/",
          "password: pypi-two",
          "[work]",
          "password = secret",
          "",
        ].join("\n"),
      )
      const d = yield* pypiSource.discover({ paths: [] }).pipe(Effect.provide(f.layer()))
      assert.deepStrictEqual(view(d), {
        found: [
          ["~/.pypirc", "[pypi] password", "pypi-one"],
          ["~/.pypirc", "[testpypi] password", "pypi-two"],
        ],
        skipped: [["~/.pypirc", "[work] password", 10, "a section scro key import does not know; it reads [pypi] and [testpypi]"]],
      })
      assert.include(yield* rewritten(path, d), "password = scro-x\n[testpypi]\nrepository: https://test.pypi.org/legacy/\npassword: scro-x\n")

      f.write("home/.pypirc", "[pypi]\nusername = octo\npassword = hunter2\n[testpypi]\nrepository = https://pypi.example.com/legacy/\npassword = pypi-x\n")
      assert.deepStrictEqual(view(yield* pypiSource.discover({ paths: [] }).pipe(Effect.provide(f.layer()))), {
        found: [],
        skipped: [
          ["~/.pypirc", "[pypi] password", 3, "a password login; make an API token, whose username is __token__"],
          ["~/.pypirc", "[testpypi] password", 6, "its repository is not on test.pypi.org"],
        ],
      })
    }),
  )

  it.effect("read Cargo's crates.io token, keep its quotes, and leave other registries and symlinks", () =>
    Effect.gen(function* () {
      const f = fixture()
      const path = f.write("home/.cargo/credentials.toml", '[registry]\ntoken = "cio_one" # mine\n\n[registries.work]\ntoken = "w"\n')
      symlinkSync(path, join(f.home, ".cargo", "credentials"))
      const d = yield* cargoSource.discover({ paths: [] }).pipe(Effect.provide(f.layer()))
      assert.deepStrictEqual(view(d), {
        found: [["~/.cargo/credentials.toml", "[registry] token", "cio_one"]],
        skipped: [
          ["~/.cargo/credentials.toml", "[registries.work] token", 5, "scro key import reads only the token of [registry], for crates.io"],
          ["~/.cargo/credentials", "", 0, "a symlink, which scro key import does not rewrite"],
        ],
        leftBehind: [],
      })
      assert.strictEqual(yield* rewritten(path, d), '[registry]\ntoken = "scro-x" # mine\n\n[registries.work]\ntoken = "w"\n')
    }),
  )

  it.effect("find nothing on a machine without the files", () =>
    Effect.gen(function* () {
      const f = fixture()
      for (const source of [npmSource, pypiSource, cargoSource]) {
        const d = yield* source.discover({ paths: [] }).pipe(Effect.provide(f.layer()))
        assert.strictEqual(d.candidates.length + d.skipped.length, 0, source.id)
      }
    }),
  )
})
