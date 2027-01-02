/** The `scro ssh` commands that propose to the vault or read from the SSH broker. */
import { generateKeyPairSync } from "node:crypto"
import { writeFileSync } from "node:fs"
import { join } from "node:path"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Schema } from "effect"
import { driven } from "../driven-clock"
import { type Answer, expiresAt, type FakeKeyHostOptions, serveFakeKeyHost } from "../keys/fake-key-host"
import { keyMachine } from "../keys/test-machine"
import { type Run, runCli, scriptedKeys } from "../run-cli"
import { IdentitiesReply } from "./broker-client"
import { publicKeyLine, publicKeyOf, sshFingerprint } from "./public-key"
import { identityRow, startTestBroker } from "./test-broker"

const pem = generateKeyPairSync("ec", {
  namedCurve: "P-384",
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
}).privateKey
const parsed = publicKeyOf(Buffer.from(pem))
if ("problem" in parsed) throw new Error(parsed.problem)
const key = parsed

const printed = (r: Run) => [...r.out, ...r.err].join("\n")
const offered = (state: "waiting" | "stored" | "rejected", stored?: string): Answer => ({
  status: 200,
  body: {
    offer_id: "offer-1",
    state,
    code: "1234 5678",
    expires_at: expiresAt,
    review_url: "https://vault.example.com/#offers",
    ...(stored === undefined ? {} : { stored, public_key: publicKeyLine(key) }),
  },
})
const gone: Answer = { status: 404, body: { error: "not_found", message: "scro: no such offer" } }

const ssh = (host: FakeKeyHostOptions, args: ReadonlyArray<string>, stdin?: string) =>
  Effect.gen(function* () {
    const fake = yield* serveFakeKeyHost(host)
    const machine = keyMachine()
    const r = yield* driven(
      runCli({ url: fake.url, machine: machine.layer, ...(stdin === undefined ? {} : { keys: scriptedKeys({ stdin }).layer }) }, "ssh", ...args),
    )
    return { r, world: fake.world }
  })

describe("scro ssh key create", () => {
  it.effect("asks the person, waits, and prints the public key the vault made", () =>
    Effect.gen(function* () {
      const { r, world } = yield* ssh(
        {
          routes: {
            "/v1/ssh-key-offers": () => offered("waiting"),
            "/v1/ssh-key-offers/result": (n) => (n === 0 ? offered("waiting") : offered("stored", "deploy-key")),
          },
        },
        ["key", "create", "deploy-key"],
      )
      assert.strictEqual(r.code, 0, printed(r))
      assert.deepStrictEqual(world.routed, [{ id: "deploy-key", type: "p384" }, { offer_id: "offer-1" }, { offer_id: "offer-1" }])
      assert.include(printed(r), "1234 5678")
      assert.include(r.out, `${publicKeyLine(key)} deploy-key`)
    }),
  )

  it.effect("exits 1 once the person dismissed the offer", () =>
    Effect.gen(function* () {
      const { r } = yield* ssh({ routes: { "/v1/ssh-key-offers": () => offered("waiting"), "/v1/ssh-key-offers/result": () => offered("rejected") } }, ["key", "create", "deploy-key"])
      assert.strictEqual(r.code, 1)
      assert.include(printed(r), "Nothing was stored: the person dismissed it")
    }),
  )

  it.effect("exits 1 once the offer expired", () =>
    Effect.gen(function* () {
      const { r } = yield* ssh({ routes: { "/v1/ssh-key-offers": () => offered("waiting"), "/v1/ssh-key-offers/result": () => gone } }, ["key", "create", "deploy-key"])
      assert.strictEqual(r.code, 1)
      assert.include(printed(r), "Not stored: the offer no longer waits.")
    }),
  )
})

describe("scro ssh key import", () => {
  const stored = (): Answer => ({ status: 200, body: { state: "stored", credential_id: "old-key", agents: ["laptop"], env: [] } })

  it.effect("sends the key only sealed, with its public half beside it", () =>
    Effect.gen(function* () {
      const { r, world } = yield* ssh({ offerResult: stored }, ["key", "import", "old-key", "--legacy-target", "old-box"], pem)
      assert.strictEqual(r.code, 0, printed(r))
      assert.strictEqual(world.opened, pem)
      assert.deepStrictEqual(world.offer?.["ssh"], { credential_id: "old-key", public_key: publicKeyLine(key), allow_legacy_unbound: true, pinned_target_id: "old-box" })
      assert.deepStrictEqual(world.offer?.["for"], ["laptop"])
      const body = pem.split("\n")[1] ?? ""
      assert.notInclude(JSON.stringify(world.offer), body)
      assert.notInclude(printed(r), body)
    }),
  )

  it.effect("exits 1 once the person dismissed the key", () =>
    Effect.gen(function* () {
      const rejected: Answer = { status: 200, body: { state: "rejected", credential_id: "", agents: [], env: [] } }
      const { r } = yield* ssh({ offerResult: () => rejected }, ["key", "import", "old-key"], pem)
      assert.strictEqual(r.code, 1)
      assert.include(printed(r), "Nothing was stored: the person dismissed it")
    }),
  )

  it.effect("sends nothing when the input is no private key", () =>
    Effect.gen(function* () {
      const { r, world } = yield* ssh({}, ["key", "import", "old-key"], `${publicKeyLine(key)}\n`)
      assert.notStrictEqual(r.code, 0)
      assert.deepStrictEqual(world.calls, [])
    }),
  )

  it.effect("says not to store a key whose code is not the one it sealed", () =>
    Effect.gen(function* () {
      const { r } = yield* ssh({ code: "0000 0000" }, ["key", "import", "old-key"], pem)
      assert.strictEqual(r.code, 1)
      assert.include(printed(r), "Do not store it")
    }),
  )
})

describe("scro ssh target add", () => {
  it.effect("proposes the target with the host key of that host alone", () =>
    Effect.gen(function* () {
      const fake = yield* serveFakeKeyHost({
        routes: { "/v1/ssh-target-offers": () => offered("waiting"), "/v1/ssh-target-offers/result": () => offered("stored", "build-box") },
      })
      const machine = keyMachine()
      const known = join(machine.home, "known_hosts")
      writeFileSync(known, `other.example.com ssh-ed25519 AAAA\nbuild.example.com ${publicKeyLine(key)}\n`)
      const r = yield* driven(
        runCli({ url: fake.url, machine: machine.layer }, "ssh", "target", "add", "build-box", "--host", "build.example.com", "--user", "deploy", "--hostkey-file", known),
      )
      assert.strictEqual(r.code, 0, printed(r))
      // The route refuses a body that lacks a member or has another.
      assert.deepStrictEqual(fake.world.routed[0], {
        schema: "ssh.target.v1",
        id: "build-box",
        label: "",
        env: "production",
        dial_host: "build.example.com",
        port: 22,
        host_keys: [{ algorithm: "", public_key_b64: key.blob.toString("base64"), fingerprint_sha256: "" }],
        allowed_users: ["deploy"],
        approver_requirement: "",
        revision: 0,
      })
    }),
  )
})

describe("the SSH lists", () => {
  it.effect("come from the SSH broker through the proxy this command's environment names", () =>
    Effect.gen(function* () {
      const broker = yield* Effect.acquireRelease(Effect.promise(() => startTestBroker()), (b) => Effect.promise(() => b.close()))
      broker.answers.set("/v1/identities", () => ({ status: 200, body: { identities: [identityRow("deploy-key", key)] } }))
      broker.answers.set("/v1/targets", () => ({ status: 403, body: { error: "forbidden", message: "scro: not this machine" } }))
      const machine = keyMachine({ env: { HTTPS_PROXY: broker.endpoint.proxyUrl } })
      writeFileSync(join(machine.home, ".config", "scro", "ca.pem"), broker.endpoint.caPem)
      const run = (...args: Array<string>) => runCli({ url: "http://127.0.0.1:9", machine: machine.layer }, "ssh", ...args)

      assert.deepStrictEqual((yield* run("key", "list")).out, [`deploy-key  ${key.algorithm}  ${sshFingerprint(key.blob)}`])
      assert.deepStrictEqual((yield* run("key", "pubkey", "deploy-key")).out, [`${publicKeyLine(key)} deploy-key`])
      const json = yield* run("key", "list", "--json")
      const reply = Schema.decodeUnknownSync(Schema.fromJsonString(IdentitiesReply))(json.out.join("\n"))
      assert.strictEqual(reply.identities[0]?.credential_id, "deploy-key")
      const unknown = yield* run("key", "pubkey", "nope")
      assert.notStrictEqual(unknown.code, 0)
      assert.include(printed(unknown), "no SSH key nope")
      const targets = yield* run("target", "list")
      assert.notStrictEqual(targets.code, 0)
      assert.include(printed(targets), "not this machine")

      broker.answers.set("/v1/targets", () => ({
        status: 200,
        body: {
          targets: [
            {
              id: "ipv6-box",
              label: "IPv6 box",
              env: "production",
              dial_host: "2001:db8::1",
              port: 22,
              host_keys: [{ algorithm: key.algorithm, public_key_b64: key.blob.toString("base64"), fingerprint_sha256: sshFingerprint(key.blob) }],
              allowed_users: ["deploy"],
              allowed_credential_ids: ["deploy-key"],
              approver_requirement: "ios_if_paired",
              revision: 1,
              contract_sha256: "a".repeat(64),
              updated_at: "2026-12-30T09:30:00Z",
            },
          ],
        },
      }))
      const listed = yield* run("target", "list")
      assert.strictEqual(listed.code, 0, printed(listed))
      assert.deepStrictEqual(listed.out, [`ipv6-box  production  deploy@[2001:db8::1]:22  ios_if_paired  keys deploy-key  ${sshFingerprint(key.blob)}`])
    }),
  )
})

describe("scro ssh status", () => {
  const Status = Schema.fromJsonString(Schema.Struct({ installed: Schema.Boolean, set_up: Schema.Boolean, lifeline: Schema.Boolean, gaps: Schema.Array(Schema.String) }))

  it.effect("says SSH is not set up once ~/.ssh/config was replaced", () =>
    Effect.gen(function* () {
      const machine = keyMachine()
      const cli = (...args: ReadonlyArray<string>) => runCli({ url: "https://gate.example.com", machine: machine.layer }, ...args)
      const status = Effect.map(cli("ssh", "status", "--json"), (r) => Schema.decodeUnknownSync(Status)(r.out.join("\n")))
      assert.deepInclude(yield* status, { installed: false, set_up: false })
      assert.strictEqual((yield* cli("setup", "ssh", "--lifeline")).code, 0)
      assert.deepInclude(yield* status, { installed: true, set_up: true, lifeline: true, gaps: [] })
      writeFileSync(join(machine.home, ".ssh", "config"), "Host build\n    HostName build.example.com\n")
      const replaced = yield* status
      assert.deepInclude(replaced, { installed: true, set_up: false, lifeline: true })
      assert.lengthOf(replaced.gaps, 2)
      assert.include(printed(yield* cli("ssh", "status")), "Run scro setup ssh --lifeline again.")
    }),
  )
})
