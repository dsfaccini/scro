/** The directory `SSL_CERT_DIR` names, which `scro setup env` makes from the proxy CA (C248). */
import { lstatSync, mkdirSync, readFileSync, readlinkSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { runCli } from "../run-cli"
import { certDirLine, subjectHash } from "./cert-dir"
import { serveFakeKeyHost } from "./fake-key-host"
import { testCAs } from "./test-ca"
import { githubLines, keyMachine } from "./test-machine"

const [scroCA, cramCA] = testCAs
const servedLines = [...githubLines.slice(0, 3), certDirLine, ...githubLines.slice(3)]

/** A machine whose env file a setup command before C202 wrote: no SSL_CERT_DIR line, no certs directory. */
const preC202 = (pem: string | undefined = scroCA?.pem) => {
  const m = keyMachine()
  const dir = join(m.home, ".config", "scro")
  if (pem !== undefined) writeFileSync(join(dir, "ca.pem"), pem)
  return { ...m, dir }
}

describe("the proxy CA's subject hash", () => {
  it("is the name openssl x509 -hash gives each subject a proxy CA has had", () => {
    assert.strictEqual(testCAs.length, 4)
    for (const ca of testCAs) assert.strictEqual(subjectHash(ca.pem), ca.hash, ca.subject)
  })

  it("is undefined for a file that holds no certificate", () => {
    assert.isUndefined(subjectHash("-----BEGIN CERTIFICATE-----\nproxy CA\n-----END CERTIFICATE-----\n"))
    assert.isUndefined(subjectHash(""))
  })
})

describe("scro setup env and SSL_CERT_DIR", () => {
  it.effect("makes certs.<hash>/<hash>.0 from ca.pem and links certs to it when the env file sets SSL_CERT_DIR, once", () =>
    Effect.gen(function* () {
      const m = preC202()
      const host = yield* serveFakeKeyHost({ setupLines: servedLines })
      const r = yield* runCli({ url: host.url, machine: m.layer }, "setup", "env")
      assert.deepStrictEqual([r.code, r.err], [0, []])
      assert.deepStrictEqual(r.out, [
        "~/.config/scro/env: added SSL_CERT_DIR.",
        "Wrote ~/.config/scro/certs.a34fd6f2/a34fd6f2.0, a copy of the proxy CA, and pointed ~/.config/scro/certs, which SSL_CERT_DIR names, at it.",
      ])
      assert.strictEqual(readlinkSync(join(m.dir, "certs")), "certs.a34fd6f2")
      assert.strictEqual(readFileSync(join(m.dir, "certs", "a34fd6f2.0"), "utf8"), scroCA?.pem)

      const again = yield* runCli({ url: host.url, machine: m.layer }, "setup", "env")
      assert.deepStrictEqual([again.code, again.out], [0, ["~/.config/scro/env is up to date."]])
    }).pipe(Effect.scoped),
  )

  it.effect("makes the directory for an env file that sets SSL_CERT_DIR already, and follows a new proxy CA", () =>
    Effect.gen(function* () {
      const m = preC202()
      const host = yield* serveFakeKeyHost({ setupLines: servedLines })
      assert.strictEqual((yield* runCli({ url: host.url, machine: m.layer }, "setup", "env")).code, 0)
      writeFileSync(join(m.dir, "ca.pem"), cramCA?.pem ?? "")
      const r = yield* runCli({ url: host.url, machine: m.layer }, "setup", "env")
      assert.deepStrictEqual(r.out, [
        "~/.config/scro/env is up to date.",
        "Wrote ~/.config/scro/certs.b9c6da09/b9c6da09.0, a copy of the proxy CA, and pointed ~/.config/scro/certs, which SSL_CERT_DIR names, at it.",
      ])
      assert.strictEqual(readlinkSync(join(m.dir, "certs")), "certs.b9c6da09")
      // The old CA's copy stays where nothing names it.
      assert.strictEqual(readFileSync(join(m.dir, "certs.a34fd6f2", "a34fd6f2.0"), "utf8"), scroCA?.pem)
    }).pipe(Effect.scoped),
  )

  it.effect("says so and exits 1 when it cannot make the directory, and leaves a certs that is not a link", () =>
    Effect.gen(function* () {
      const host = yield* serveFakeKeyHost({ setupLines: servedLines })
      const noCA = preC202(undefined)
      writeFileSync(join(noCA.dir, "ca.pem"), "-----BEGIN CERTIFICATE-----\nproxy CA\n-----END CERTIFICATE-----\n")
      const r = yield* runCli({ url: host.url, machine: noCA.layer }, "setup", "env")
      assert.strictEqual(r.code, 1)
      assert.deepStrictEqual(r.err, [
        "scro: ~/.config/scro/certs, which SSL_CERT_DIR names, is not set up: ~/.config/scro/ca.pem holds no certificate it can read. Run the CA-only command from Show setup lines on the vault page.",
      ])
      const own = preC202()
      mkdirSync(join(own.dir, "certs"))
      const mine = yield* runCli({ url: host.url, machine: own.layer }, "setup", "env")
      assert.strictEqual(mine.code, 1)
      assert.match(mine.err.join("\n"), /~\/\.config\/scro\/certs must be a link owned by the current user/)
      assert.isTrue(lstatSync(join(own.dir, "certs")).isDirectory())
    }).pipe(Effect.scoped),
  )

  it.effect("does the same before scro run, saying so on stderr only", () =>
    Effect.gen(function* () {
      const m = preC202()
      const host = yield* serveFakeKeyHost({ setupLines: servedLines })
      const r = yield* runCli({ url: host.url, machine: m.layer }, "setup", "env", "--from-run")
      assert.deepStrictEqual([r.code, r.out], [0, []])
      assert.deepStrictEqual(r.err, [
        "scro run: ~/.config/scro/env now sets SSL_CERT_DIR.",
        "scro run: Wrote ~/.config/scro/certs.a34fd6f2/a34fd6f2.0, a copy of the proxy CA, and pointed ~/.config/scro/certs, which SSL_CERT_DIR names, at it.",
      ])
      assert.strictEqual(readlinkSync(join(m.dir, "certs")), "certs.a34fd6f2")
    }).pipe(Effect.scoped),
  )

  it.effect("leaves ~/.config/scro/certs alone when the env file does not set SSL_CERT_DIR", () =>
    Effect.gen(function* () {
      const m = preC202()
      const host = yield* serveFakeKeyHost({ setupLines: githubLines })
      const r = yield* runCli({ url: host.url, machine: m.layer }, "setup", "env")
      assert.deepStrictEqual([r.code, r.out], [0, ["~/.config/scro/env is up to date."]])
      assert.throws(() => lstatSync(join(m.dir, "certs")))
    }).pipe(Effect.scoped),
  )
})
