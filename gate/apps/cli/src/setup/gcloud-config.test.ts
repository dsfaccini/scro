import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { keyMachine } from "../keys/test-machine"
import { runCli } from "../run-cli"
import { setSettings } from "./ini"

const placeholder = "scro-gcp-k3n9x2ab"
const bundle = "/home/agent/.config/scro/ca-bundle.pem"

/** An agent machine whose env file is loaded, with a gcp credential unless `env` says otherwise. */
const machine = (env: Readonly<Record<string, string>> = {}) =>
  keyMachine({ env: { GOOGLE_OAUTH_ACCESS_TOKEN: placeholder, SSL_CERT_FILE: bundle, ...env } })

const setup = (m: ReturnType<typeof keyMachine>, ...args: Array<string>) => runCli({ url: "http://127.0.0.1:9", machine: m.layer }, "setup", "gcloud", ...args)

const write = (path: string, text: string) => {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, text, { mode: 0o600 })
}

const read = (path: string) => readFileSync(path, "utf8")

describe("scro setup gcloud", () => {
  it.effect("on a fresh machine writes the placeholder ADC file, the token file and the default configuration", () =>
    Effect.gen(function* () {
      const m = machine()
      const r = yield* setup(m)
      assert.strictEqual(r.code, 0, r.err.join("\n"))
      const gcloud = join(m.home, ".config", "gcloud")
      const token = join(m.home, ".config", "scro", "gcloud-access-token")
      assert.deepStrictEqual(JSON.parse(read(join(gcloud, "application_default_credentials.json"))), {
        type: "authorized_user",
        client_id: "scro",
        client_secret: "scro",
        refresh_token: placeholder,
      })
      assert.strictEqual(read(token), `${placeholder}\n`)
      assert.strictEqual(statSync(token).mode & 0o777, 0o600)
      assert.strictEqual(
        read(join(gcloud, "configurations", "config_default")),
        `[auth]\naccess_token_file = ${token}\n\n[core]\ncustom_ca_certs_file = ${bundle}\n\n[storage]\nupload_chunk_size = 32Mi\nresumable_threshold = 0\n`,
      )
      assert.strictEqual(read(join(gcloud, "active_config")), "default")
      assert.deepStrictEqual(r.out, [
        "Wrote gcloud's access token file, ~/.config/scro/gcloud-access-token.",
        "Wrote the placeholder ADC file, ~/.config/gcloud/application_default_credentials.json.",
        "Set auth/access_token_file, core/custom_ca_certs_file, storage/upload_chunk_size, storage/resumable_threshold in ~/.config/gcloud/configurations/config_default.",
        "Made default gcloud's active configuration.",
        "Skipped installing the managed gcloud shim (noninteractive). Pass --shim to install it at ~/.local/bin/gcloud, or --no-shim to show the manual scro run command.",
      ])
      const second = yield* setup(m)
      assert.deepStrictEqual([second.code, second.out], [
        0,
        [
          "gcloud and the placeholder ADC file already use this machine's gcp placeholder. Nothing changed.",
          "Skipped installing the managed gcloud shim (noninteractive). Pass --shim to install it at ~/.local/bin/gcloud, or --no-shim to show the manual scro run command.",
        ],
      ])
    }),
  )

  it.effect("edits the active configuration's properties file in place, keeping its other lines, with --project", () =>
    Effect.gen(function* () {
      const m = machine()
      const gcloud = join(m.home, ".config", "gcloud")
      const token = join(m.home, ".config", "scro", "gcloud-access-token")
      write(join(gcloud, "active_config"), "work")
      write(join(gcloud, "configurations", "config_work"), "# mine\n[core]\naccount = me@example.com\nproject = old-project\n\n[compute]\nregion = europe-west4\n")
      write(join(gcloud, "configurations", "config_default"), "[core]\nproject = untouched\n")
      const r = yield* setup(m, "--project", "cassettes-123")
      assert.strictEqual(r.code, 0, r.err.join("\n"))
      assert.strictEqual(
        read(join(gcloud, "configurations", "config_work")),
        `# mine\n[core]\naccount = me@example.com\nproject = cassettes-123\ncustom_ca_certs_file = ${bundle}\n\n[compute]\nregion = europe-west4\n\n[auth]\naccess_token_file = ${token}\n\n[storage]\nupload_chunk_size = 32Mi\nresumable_threshold = 0\n`,
      )
      assert.strictEqual(read(join(gcloud, "configurations", "config_default")), "[core]\nproject = untouched\n")
      assert.strictEqual(JSON.parse(read(join(gcloud, "application_default_credentials.json")))["quota_project_id"], "cassettes-123")
      assert.notInclude(r.out.join("\n"), "active configuration")
      // A later run without --project keeps the quota project.
      yield* setup(m)
      assert.strictEqual(JSON.parse(read(join(gcloud, "application_default_credentials.json")))["quota_project_id"], "cassettes-123")
      const bad = yield* setup(m, "--project", "Bad Project")
      assert.deepStrictEqual([bad.code, bad.err], [1, ['scro: --project takes a project id, such as my-project-123; got "Bad Project"']])
    }),
  )

  it.effect("writes to CLOUDSDK_CONFIG and CLOUDSDK_ACTIVE_CONFIG_NAME's configuration", () =>
    Effect.gen(function* () {
      const probe = keyMachine()
      const dir = join(probe.home, "gc")
      const m = machine({ CLOUDSDK_CONFIG: dir, CLOUDSDK_ACTIVE_CONFIG_NAME: "rec" })
      const r = yield* setup(m)
      assert.strictEqual(r.code, 0, r.err.join("\n"))
      assert.isTrue(existsSync(join(dir, "application_default_credentials.json")))
      assert.include(read(join(dir, "configurations", "config_rec")), "access_token_file = ")
      assert.isFalse(existsSync(join(dir, "active_config")))
      assert.isFalse(existsSync(join(m.home, ".config", "gcloud")))
    }),
  )

  it.effect("refuses to replace an ADC file that holds a real Google credential, and writes nothing", () =>
    Effect.gen(function* () {
      for (const [adc, says] of [
        [{ type: "authorized_user", client_id: "x.apps.googleusercontent.com", client_secret: "d-FL95Q19q7MQmFpd7hHD0Ty", refresh_token: "1//0real" }, "holds a real Google login"],
        [{ type: "authorized_user", client_id: "scro", client_secret: "scro", refresh_token: "1//0real" }, "holds a real Google login"],
        [{ type: "service_account", client_email: "a@b.iam.gserviceaccount.com", private_key: "scro" }, "holds a service account key"],
      ] as const) {
        const m = machine()
        const path = join(m.home, ".config", "gcloud", "application_default_credentials.json")
        write(path, JSON.stringify(adc))
        const r = yield* setup(m)
        assert.deepStrictEqual([r.code, r.err], [
          1,
          [`scro: ~/.config/gcloud/application_default_credentials.json ${says}. Store it with scro key add gcp ~/.config/gcloud/application_default_credentials.json if not already in the vault, remove it here (rm ~/.config/gcloud/application_default_credentials.json), then run scro setup gcloud again. Nothing written.`],
        ])
        assert.strictEqual(read(path), JSON.stringify(adc))
        assert.isFalse(existsSync(join(m.home, ".config", "gcloud", "configurations")))
        assert.isFalse(existsSync(join(m.home, ".config", "scro", "gcloud-access-token")))
      }
      // A placeholder ADC file of an earlier gcp credential is replaced.
      const m = machine()
      write(join(m.home, ".config", "gcloud", "application_default_credentials.json"), JSON.stringify({ type: "authorized_user", client_id: "scro", client_secret: "scro", refresh_token: "scro-gcp-old" }))
      assert.strictEqual((yield* setup(m)).code, 0)
      assert.include(read(join(m.home, ".config", "gcloud", "application_default_credentials.json")), placeholder)
    }),
  )

  it.effect("needs a gcp credential on this machine", () =>
    Effect.gen(function* () {
      for (const env of [{ GOOGLE_OAUTH_ACCESS_TOKEN: "" }, { GOOGLE_OAUTH_ACCESS_TOKEN: "ya29.a0realAccessToken" }]) {
        const m = machine(env)
        const r = yield* setup(m)
        assert.deepStrictEqual([r.code, r.err], [
          1,
          ["scro: this machine has no gcp credential: its env file sets no GOOGLE_OAUTH_ACCESS_TOKEN placeholder. Run scro key request gcp, then run scro setup gcloud again"],
        ])
        assert.isFalse(existsSync(join(m.home, ".config", "gcloud")))
      }
    }),
  )

  it.effect("refuses a properties file that sets a key twice", () =>
    Effect.gen(function* () {
      const m = machine()
      write(join(m.home, ".config", "gcloud", "configurations", "config_default"), "[core]\nproject = a\nproject = b\n")
      const r = yield* setup(m, "--project", "cassettes-123")
      assert.strictEqual(r.code, 1)
      assert.match(r.err.join("\n"), /config_default: core\/project is set more than once; fix the file/)
      assert.isFalse(existsSync(join(m.home, ".config", "gcloud", "application_default_credentials.json")))
    }),
  )
})

describe("setSettings", () => {
  it("replaces a value, adds a key after the section's last one and a section at the end, and keeps CRLF", () => {
    const edit = setSettings("[core]\r\naccount = me\r\n  continued\r\n[auth]\r\naccess_token_file = /old\r\n", [
      { section: "auth", key: "access_token_file", value: "/new" },
      { section: "core", key: "project", value: "p" },
      { section: "storage", key: "upload_chunk_size", value: "32Mi" },
    ])
    assert.strictEqual(edit._tag, "Edited")
    if (edit._tag !== "Edited") return
    assert.strictEqual(edit.text, "[core]\r\naccount = me\r\n  continued\r\nproject = p\r\n[auth]\r\naccess_token_file = /new\r\n\r\n[storage]\r\nupload_chunk_size = 32Mi\r\n")
  })

  it("refuses a section set twice and a value over several lines", () => {
    assert.deepStrictEqual(setSettings("[core]\n[core]\n", [{ section: "core", key: "project", value: "p" }]), { _tag: "Refused", reason: "[core] appears more than once" })
    assert.deepStrictEqual(setSettings("[core]\nproject =\n  p\n", [{ section: "core", key: "project", value: "p" }]), { _tag: "Refused", reason: "core/project has a value over several lines" })
  })
})
