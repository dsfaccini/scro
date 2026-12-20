import { existsSync, lstatSync, readFileSync, statSync, symlinkSync } from "node:fs"
import { join } from "node:path"
import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { fixture } from "../intake/fixtures"
import { runCli } from "../run-cli"
import { setPathStyle } from "./aws-config"

const block = "s3 =\n    addressing_style = path\n"

const edited = (text: string, profiles: ReadonlyArray<string> = ["default"]) => {
  const edit = setPathStyle(text, profiles)
  assert.strictEqual(edit._tag, "Edited", edit._tag === "Refused" ? edit.reason : "")
  return edit._tag === "Edited" ? edit : { text: "", written: [], already: [] }
}

const refused = (text: string, profiles: ReadonlyArray<string> = ["default"]) => {
  const edit = setPathStyle(text, profiles)
  assert.strictEqual(edit._tag, "Refused")
  return edit._tag === "Refused" ? edit.reason : ""
}

describe("setPathStyle", () => {
  it("writes a new file's [default]", () => {
    assert.strictEqual(edited("").text, `[default]\n${block}`)
  })

  it("adds s3 to an existing [default] after its last key and keeps every other byte", () => {
    const text = "# mine\r\n[default]\r\nregion = eu-west-1\r\noutput=json  \r\n\r\n# next\r\n[profile work]\r\nregion = us-east-1"
    const out = edited(text).text
    assert.strictEqual(
      out,
      "# mine\r\n[default]\r\nregion = eu-west-1\r\noutput=json  \r\ns3 =\r\n    addressing_style = path\r\n\r\n# next\r\n[profile work]\r\nregion = us-east-1",
    )
  })

  it("adds addressing_style to an existing s3 block and keeps its other settings", () => {
    const text = "[default]\nS3 =\n  max_concurrent_requests = 4\n  # note\n  use_accelerate_endpoint = false\nregion = eu-west-1\n"
    assert.strictEqual(
      edited(text).text,
      "[default]\nS3 =\n  max_concurrent_requests = 4\n  # note\n  use_accelerate_endpoint = false\n  addressing_style = path\nregion = eu-west-1\n",
    )
  })

  it("replaces only addressing_style in an existing s3 block", () => {
    const text = "[default]\ns3 =\n\taddressing_style = virtual\n\tsignature_version = s3v4\n"
    assert.strictEqual(edited(text).text, "[default]\ns3 =\n\taddressing_style = path\n\tsignature_version = s3v4\n")
  })

  it("changes nothing where path style is set already", () => {
    const text = `[default]\nregion = eu-west-1\n${block}`
    const edit = edited(text)
    assert.strictEqual(edit.text, text)
    assert.deepStrictEqual(edit.written, [])
    assert.deepStrictEqual(edit.already, ["[default]"])
  })

  it("writes the profile's own section, which does not read [default]", () => {
    const text = "[default]\nregion = eu-west-1\n\n[profile  work]\noutput = json\n"
    const out = edited(text, ["default", "work"]).text
    assert.strictEqual(out, `[default]\nregion = eu-west-1\n${block}\n[profile  work]\noutput = json\n${block}`)
    assert.strictEqual(edited(out, ["default", "work"]).text, out)
    assert.strictEqual(edited('[profile "work"]\n', ["work"]).text, `[profile "work"]\n${block}`)
  })

  it("appends a missing profile section after a file with no newline at its end", () => {
    assert.strictEqual(
      edited("[default]\nregion = eu-west-1", ["default", "ci"]).text,
      `[default]\nregion = eu-west-1\n${block}\n[profile ci]\n${block}`,
    )
    assert.strictEqual(edited("", ["default", "ci"]).text, `[default]\n${block}\n[profile ci]\n${block}`)
  })

  it("refuses what botocore would read otherwise", () => {
    assert.include(refused("[default]\ns3 = path\n"), "has a value on its own line")
    assert.include(refused("[default]\ns3 =\n  a = b\ns3 =\n  c = d\n"), "s3 is set more than once")
    assert.include(refused("[default]\ns3 =\n  addressing_style = virtual\n  addressing_style = auto\n"), "more than once under s3")
    assert.include(refused("[profile work]\n[profile 'work']\n", ["work"]), "more than one section")
    assert.include(refused('[profile "a\\"b"]\n', ["default", "work"]), "cannot tell which profile")
  })
})

const configAt = (home: string) => join(home, ".aws", "config")

describe("scro setup", () => {
  it.effect("alone lists aws and writes nothing", () =>
    Effect.gen(function* () {
      const f = fixture()
      const result = yield* runCli({ url: "http://127.0.0.1:1", machine: f.layer() }, "setup")
      assert.strictEqual(result.code, 0, result.err.join("\n"))
      assert.match(result.out.join("\n"), /^\s+aws\s+For a credential with the preset aws/m)
      assert.isFalse(existsSync(join(f.home, ".aws")))
    }),
  )

  it.effect("creates ~/.aws/config with path style in [default]", () =>
    Effect.gen(function* () {
      const f = fixture()
      const result = yield* runCli({ url: "http://127.0.0.1:1", machine: f.layer() }, "setup", "aws")
      assert.strictEqual(result.code, 0, result.err.join("\n"))
      assert.strictEqual(readFileSync(configAt(f.home), "utf8"), `[default]\n${block}`)
      assert.strictEqual(statSync(configAt(f.home)).mode & 0o777, 0o600)
      assert.include(result.out, "Wrote S3 path-style addressing (addressing_style = path under s3) to ~/.aws/config in [default].")
    }),
  )

  it.effect("edits an existing file in place, keeps its mode, and changes nothing on a second run", () =>
    Effect.gen(function* () {
      const f = fixture()
      const path = f.write("home/.aws/config", "[default]\nregion = eu-west-1\n\n[profile work]\noutput = json\n", 0o644)
      const machine = f.layer({ AWS_PROFILE: "work" })
      const first = yield* runCli({ url: "http://127.0.0.1:1", machine }, "setup", "aws")
      assert.strictEqual(first.code, 0, first.err.join("\n"))
      const after = `[default]\nregion = eu-west-1\n${block}\n[profile work]\noutput = json\n${block}`
      assert.strictEqual(readFileSync(path, "utf8"), after)
      assert.strictEqual(statSync(path).mode & 0o777, 0o644)
      assert.include(first.out[0] ?? "", "in [default] and [profile work].")
      const inode = statSync(path).ino
      const second = yield* runCli({ url: "http://127.0.0.1:1", machine }, "setup", "aws")
      assert.strictEqual(second.code, 0)
      assert.strictEqual(readFileSync(path, "utf8"), after)
      assert.strictEqual(statSync(path).ino, inode, "not rewritten")
      assert.include(second.out[0] ?? "", "already sets S3 path-style addressing")
      assert.include(second.out[0] ?? "", "Nothing changed.")
    }),
  )

  it.effect("writes the file AWS_CONFIG_FILE names, expanded as botocore expands it", () =>
    Effect.gen(function* () {
      const f = fixture()
      const path = f.write("home/conf/aws", "[profile ci]\nregion = us-east-1\n")
      const result = yield* runCli(
        { url: "http://127.0.0.1:1", machine: f.layer({ AWS_CONFIG_FILE: "${HOME}/conf/aws", AWS_DEFAULT_PROFILE: "ci" }) },
        "setup",
        "aws",
      )
      assert.strictEqual(result.code, 0, result.err.join("\n"))
      assert.strictEqual(readFileSync(path, "utf8"), `[profile ci]\nregion = us-east-1\n${block}\n[default]\n${block}`)
      assert.isFalse(existsSync(configAt(f.home)))
      assert.include(result.out[0] ?? "", "to ~/conf/aws in")
    }),
  )

  it.effect("refuses a symlink and an empty AWS_CONFIG_FILE, and writes nothing", () =>
    Effect.gen(function* () {
      const f = fixture()
      const target = f.write("home/real-config", "[default]\nregion = eu-west-1\n")
      f.write("home/.aws/.keep", "")
      symlinkSync(target, configAt(f.home))
      const linked = yield* runCli({ url: "http://127.0.0.1:1", machine: f.layer() }, "setup", "aws")
      assert.strictEqual(linked.code, 1)
      assert.include(linked.err.join("\n"), "~/.aws/config: a symlink")
      assert.isTrue(lstatSync(configAt(f.home)).isSymbolicLink())
      assert.strictEqual(readFileSync(target, "utf8"), "[default]\nregion = eu-west-1\n")
      const empty = yield* runCli({ url: "http://127.0.0.1:1", machine: f.layer({ AWS_CONFIG_FILE: "" }) }, "setup", "aws")
      assert.strictEqual(empty.code, 1)
      assert.include(empty.err.join("\n"), "AWS_CONFIG_FILE is empty")
    }),
  )
})
