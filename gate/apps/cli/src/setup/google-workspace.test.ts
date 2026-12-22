import { existsSync, readFileSync, statSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { keyMachine } from "../keys/test-machine"
import { runCli } from "../run-cli"

const placeholder = "scro-google-workspace-k3n9x2ab"

const setup = (m: ReturnType<typeof keyMachine>) => runCli({ url: "http://127.0.0.1:9", machine: m.layer }, "setup", "google-workspace")

const fileOf = (m: ReturnType<typeof keyMachine>) => join(m.home, ".config", "scro", "google-workspace.json")

describe("scro setup google-workspace", () => {
  it.effect("writes the placeholder file from either name, once, and leaves gcloud's ADC file alone", () =>
    Effect.gen(function* () {
      for (const name of ["GOOGLE_WORKSPACE_CLI_TOKEN", "GOG_ACCESS_TOKEN"]) {
        const m = keyMachine({ env: { [name]: placeholder } })
        const r = yield* setup(m)
        assert.strictEqual(r.code, 0, r.err.join("\n"))
        assert.deepStrictEqual(JSON.parse(readFileSync(fileOf(m), "utf8")), {
          type: "authorized_user",
          client_id: "scro",
          client_secret: "scro",
          refresh_token: placeholder,
        })
        assert.strictEqual(statSync(fileOf(m)).mode & 0o777, 0o600)
        assert.isFalse(existsSync(join(m.home, ".config", "gcloud")))
        const second = yield* setup(m)
        assert.deepStrictEqual([second.code, second.out], [0, ["~/.config/scro/google-workspace.json already holds this machine's google-workspace placeholder. Nothing changed."]])
      }
    }),
  )

  it.effect("refuses without a google-workspace placeholder, and never replaces a real login", () =>
    Effect.gen(function* () {
      const none = yield* setup(keyMachine({ env: { GOOGLE_OAUTH_ACCESS_TOKEN: "scro-gcp-k3n9x2ab" } }))
      assert.strictEqual(none.code, 1)
      assert.include(none.err.join("\n"), "Run scro key request google-workspace")
      const m = keyMachine({ env: { GOG_ACCESS_TOKEN: placeholder } })
      const real = JSON.stringify({ type: "authorized_user", client_id: "x", client_secret: "y", refresh_token: "1//0real" })
      writeFileSync(fileOf(m), real)
      const r = yield* setup(m)
      assert.strictEqual(r.code, 1)
      assert.include(r.err.join("\n"), "holds a real Google login")
      assert.strictEqual(readFileSync(fileOf(m), "utf8"), real)
    }),
  )
})
