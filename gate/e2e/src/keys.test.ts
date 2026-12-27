/**
 * Key onboarding end to end (`docs/design/key-onboarding.md`): `scro add-key`,
 * the compiled CLI, reads a key on stdin, seals it to the seal key and sends
 * it through the proxy listener as a credential offer; the vault page, played
 * with the testkit's passkey and its own `vault.js`, checks the offer's code
 * against the CLI's, and one `credential.add` stores it and adds it to the
 * agent's token; `scro setup env` and `scro run` pick the placeholder up, and
 * the proxy process injects the key on the fake API. An offer that drops a
 * preset's deny rule, as `--drop-deny` sends it, opens that route only; and
 * `scro request-key` waits until an offer answers it. Its own stack.
 */
import { spawn } from "node:child_process"
import { createHash, randomBytes, X509Certificate } from "node:crypto"
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { Schema } from "effect"
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest"
import * as page from "../../../proxy/internal/admin/assets/vault.js"
import { scroBinary } from "./paths"
import { type RunResult, waitFor } from "./processes"
import { agentId, Stack } from "./stack"
import { VaultActions } from "./vault-actions"

const Rule = Schema.Struct({ host: Schema.String, methods: Schema.Array(Schema.String), path: Schema.String })
type Rule = typeof Rule.Type
const Injection = Schema.Struct({ host: Schema.String, scheme: Schema.String, name: Schema.optionalKey(Schema.String) })
const Presets = Schema.Struct({
  presets: Schema.Array(
    Schema.Struct({ name: Schema.String, gate: Schema.String, allow: Schema.Array(Rule), deny: Schema.Array(Rule), inject: Schema.Array(Injection), env: Schema.Array(Schema.String) }),
  ),
})
const Offers = Schema.Struct({
  offers: Schema.Array(
    Schema.Struct({
      offer_id: Schema.String,
      preset: Schema.String,
      agent_id: Schema.String,
      for: Schema.Array(Schema.String),
      allow: Schema.Array(Rule),
      drop_deny: Schema.Array(Rule),
      sealed_sha256: Schema.String,
      answers: Schema.NullOr(Schema.String),
    }),
  ),
})
type Offer = (typeof Offers.Type)["offers"][number]
const Requests = Schema.Struct({ requests: Schema.Array(Schema.Struct({ request_id: Schema.String, preset: Schema.String, agent_id: Schema.String })) })
const Tokens = Schema.Struct({ tokens: Schema.Array(Schema.Struct({ id: Schema.String, agent_id: Schema.String, credentials: Schema.Array(Schema.String) })) })
const Stored = Schema.Struct({ id: Schema.String, tokens: Schema.Array(Schema.Struct({ id: Schema.String, agent_id: Schema.String })) })
const StoredCredentials = Schema.Struct({ credentials: Schema.Array(Schema.Struct({ id: Schema.String, deny: Schema.Array(Rule) })) })

const sameRule = (a: Rule, b: Rule) => a.host === b.host && a.path === b.path && [...a.methods].sort().join() === [...b.methods].sort().join()

/** A command that runs while the test plays the phone: what it printed so far, and its end. */
interface Running {
  readonly printed: () => string
  readonly done: Promise<RunResult>
}

describe("scro add-key: a key sealed on the computer, stored with one tap, used by the machine", () => {
  let stack: Stack
  let vault: VaultActions
  let failed = false
  const envFile = () => join(stack.agent.home, ".config", "scro", "env")

  beforeAll(async () => {
    stack = await Stack.start({ keyApis: true })
    vault = new VaultActions(stack)
    // The agent machine as the mint's setup command leaves it: the proxy CA,
    // and the env file with the token's proxy line.
    const dir = join(stack.agent.home, ".config", "scro")
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    copyFileSync(stack.agent.boot.ca_pem_path, join(dir, "ca.pem"))
    writeFileSync(envFile(), `export HTTPS_PROXY=${stack.agent.boot.https_proxy}\nexport SSL_CERT_FILE="$HOME/.config/scro/ca.pem"\n`, { mode: 0o600 })
  })

  afterEach((context) => {
    if (context.task.result?.state !== "fail") return
    failed = true
    console.error(`scratch directory: ${stack.dir}\n${stack.logTail()}`)
  })

  afterAll(async () => {
    await stack?.stop(failed || process.env["E2E_KEEP"] === "1")
  })

  /** The compiled `scro` with the agent's environment, `stdin` written to it. */
  const scro = (args: ReadonlyArray<string>, stdin = ""): Running => {
    const out: Array<Buffer> = []
    const err: Array<Buffer> = []
    const child = spawn(scroBinary, args, { env: stack.agent.env, stdio: ["pipe", "pipe", "pipe"], timeout: 150_000, killSignal: "SIGKILL" })
    child.stdout.on("data", (chunk: Buffer) => out.push(chunk))
    child.stderr.on("data", (chunk: Buffer) => err.push(chunk))
    child.stdin.end(stdin)
    const done = new Promise<RunResult>((resolve, reject) => {
      child.on("error", reject)
      child.on("close", (code) => resolve({ code, stdout: Buffer.concat(out).toString(), stderr: Buffer.concat(err).toString() }))
    })
    return { printed: () => Buffer.concat(out).toString(), done }
  }

  const preset = async (name: string) => {
    const found = (await vault.call("GET", "/v1/presets", Presets)).presets.find((p) => p.name === name)
    if (found === undefined) throw new Error(`no preset ${name}`)
    return found
  }
  const agentToken = async () => {
    const found = (await vault.call("GET", "/v1/tokens", Tokens)).tokens.find((t) => t.agent_id === agentId)
    if (found === undefined) throw new Error(`no token for ${agentId}`)
    return found
  }
  /** The one offer of `presetName` the vault page lists, once it waits. */
  const waitingOffer = (presetName: string) =>
    waitFor(`a ${presetName} offer`, 30_000, async () => (await vault.call("GET", "/v1/credential-offers", Offers)).offers.find((o) => o.preset === presetName))
  /** The code `scro add-key` printed. */
  const printedCode = (running: Running) => waitFor("the CLI's code", 30_000, () => /^Code (\d{4} \d{4})\. /m.exec(running.printed())?.[1])

  /**
   * The phone's store screen: the code it derives from the offer must be the
   * terminal's; the tap signs a credential.add of the preset's rules, with
   * the offer's allow rules added and its dropped deny rules left out, for
   * the tokens of the agents the offer proposes.
   */
  const store = async (offer: Offer, code: string) => {
    expect(await page.credentialOfferCode(page.fromB64u(offer.offer_id), offer.sealed_sha256)).toBe(code)
    const p = await preset(offer.preset)
    const id = page.assignCredentialId(p.name, () => false)
    const tokens = (await vault.call("GET", "/v1/tokens", Tokens)).tokens.filter((t) => offer.for.includes(t.agent_id)).map((t) => t.id).sort()
    const action = {
      kind: "credential.add",
      id,
      sealed_sha256: offer.sealed_sha256,
      allow: [...p.allow, ...offer.allow],
      deny: p.deny.filter((d) => !offer.drop_deny.some((r) => sameRule(r, d))),
      inject: p.inject,
      gate: "",
      group: "",
      env: p.env,
      placeholder: `scro-${id}`,
      ...(tokens.length === 0 ? {} : { tokens }),
      offer: offer.offer_id,
    }
    return vault.act(action, Stored)
  }

  it("the vault page's setup line connects the machine: the proxy CA kept only when it hashes to the line's, then the token's setup lines (C265)", async () => {
    const { https_proxy: proxy, ca_pem_path: caPath } = stack.agent.boot
    const sha = createHash("sha256").update(new X509Certificate(readFileSync(caPath)).raw).digest("hex")
    const before = readFileSync(envFile(), "utf8")
    const wrong = await scro(["setup", "env", "--connect", "--stdin"], `${proxy} ca-sha256=${"0".repeat(64)}\n`).done
    expect(wrong.code).toBe(1)
    expect(wrong.stderr).toContain(`sent a CA whose SHA-256 is ${sha}, not the ${"0".repeat(64)} in the setup line. Nothing was written.`)
    expect(readFileSync(envFile(), "utf8")).toBe(before)

    const right = await scro(["setup", "env", "--connect", "--stdin"], `${proxy} ca-sha256=${sha}\n`).done
    expect(right.stderr).toBe("")
    expect(right.code).toBe(0)
    expect(right.stdout).toContain("scro: wrote ~/.config/scro/env. Load it in one shell:")
    const written = readFileSync(envFile(), "utf8").split("\n")
    expect(written[0]).toBe(`export HTTPS_PROXY=${proxy}`)
    expect(written).toContain('export SSL_CERT_DIR="$HOME/.config/scro/certs"')
    expect(new X509Certificate(readFileSync(join(stack.agent.home, ".config", "scro", "ca.pem"))).raw.equals(new X509Certificate(readFileSync(caPath)).raw)).toBe(true)
    const me = await scro(["run", "--", scroBinary, "whoami", "--json"]).done
    expect([me.code, me.stderr]).toEqual([0, ""])
    expect(me.stdout).toContain(`"${agentId}"`)
  })

  it("stores a key sent with scro add-key for this agent, and scro run uses it", async () => {
    const key = `ts_e2e_${randomBytes(16).toString("hex")}`
    const adding = scro(["add-key", "typesafe", "--label", "e2e", "--for", agentId, "--stdin"], `${key}\n`)
    const code = await printedCode(adding)
    const offer = await waitingOffer("typesafe")
    expect(offer.agent_id).toBe(agentId)
    const stored = await store(offer, code)
    expect(stored.tokens.map((t) => t.agent_id)).toEqual([agentId])
    expect((await agentToken()).credentials).toContain(stored.id)
    const added = await adding.done
    expect([added.code, added.stderr]).toEqual([0, ""])
    expect(added.stdout).toContain("Sealed for the vault and sent.\n")
    expect(added.stdout).toContain(`Stored as ${stored.id}. ${agentId} gets TYPESAFE_API_KEY at its next scro run. This machine's env file now sets TYPESAFE_API_KEY.`)
    expect(readFileSync(envFile(), "utf8")).toContain(`\nexport TYPESAFE_API_KEY=scro-${stored.id}\n`)
    expect(readFileSync(envFile(), "utf8").split("\n")[0]).toBe(`export HTTPS_PROXY=${stack.agent.boot.https_proxy}`)

    const again = await scro(["setup", "env"]).done
    expect([again.code, again.stdout.trim()]).toEqual([0, "~/.config/scro/env is up to date."])

    // The buildbox check: a plain curl through scro run, no placeholder sent.
    const ca = join(stack.agent.home, ".config", "scro", "ca.pem")
    const fetched = await scro(["run", "--", "curl", "-sS", "--proxy-cacert", ca, "--cacert", ca, "-w", "\n%{http_code}", "https://api.typesafe.ai/v1/models"]).done
    expect([fetched.code, fetched.stdout.split("\n").at(-1)]).toEqual([0, "200"])
    const seen = stack.keyApis?.requests.filter((r) => r.host === "api.typesafe.ai") ?? []
    expect(seen.map((r) => [r.method, r.path, r.authorization])).toEqual([["GET", "/v1/models", `Bearer ${key}`]])
  })

  it("stores a Tailscale key whose offer drops one deny rule of the preset, shown as a widening, and opens that route only", async () => {
    const p = await preset("tailscale")
    const keys = p.deny.find((r) => r.path.endsWith("/tailnet/*/keys") && r.methods.includes("POST"))
    if (keys === undefined) throw new Error("the tailscale preset denies no POST to auth keys")
    const key = `tskey-api-e2e${randomBytes(12).toString("hex")}`
    const adding = scro(["add-key", "tailscale", "--label", "e2e", "--for", agentId, "--stdin", "--drop-deny", `POST ${keys.host}${keys.path}`], `${key}\n`)
    const code = await printedCode(adding)
    const offer = await waitingOffer("tailscale")
    expect(offer.drop_deny).toEqual([keys])
    const stored = await store(offer, code)
    const kept = (await vault.call("GET", "/v1/credentials", StoredCredentials)).credentials.find((c) => c.id === stored.id)
    expect(kept?.deny.some((r) => sameRule(r, keys))).toBe(false)
    expect(kept?.deny.length).toBe(p.deny.length - 1)
    expect((await adding.done).code).toBe(0)

    const ca = join(stack.agent.home, ".config", "scro", "ca.pem")
    const post = (path: string) =>
      scro(["run", "--", "curl", "-sS", "-X", "POST", "--proxy-cacert", ca, "--cacert", ca, "-w", "\n%{http_code}", `https://api.tailscale.com${path}`]).done
    const minted = await post("/api/v2/tailnet/-/keys")
    expect(minted.stdout.split("\n").at(-1)).toBe("200")
    const acl = await post("/api/v2/tailnet/-/acl")
    expect(acl.stdout.split("\n").at(-1)).not.toBe("200")
    const seen = stack.keyApis?.requests.filter((r) => r.host === "api.tailscale.com") ?? []
    expect(seen.map((r) => [r.method, r.path, r.authorization])).toEqual([["POST", "/api/v2/tailnet/-/keys", `Bearer ${key}`]])
  })

  it("scro request-key waits until an offer from the computer answers it", async () => {
    const asking = scro(["request-key", "deepseek", "--timeout", "100"])
    const request = await waitFor("the request", 30_000, async () => (await vault.call("GET", "/v1/credential-requests", Requests)).requests.find((r) => r.preset === "deepseek"))
    expect(request.agent_id).toBe(agentId)
    // The person answers from the computer, naming no agent: the request's agent is proposed.
    const adding = scro(["add-key", "deepseek", "--label", "e2e", "--stdin"], `sk-e2e${randomBytes(16).toString("hex")}\n`)
    const code = await printedCode(adding)
    expect(adding.printed()).toMatch(/^Sealed for the vault and sent\. It answers e2e-agent's request from \d\d:\d\d\.$/m)
    const offer = await waitingOffer("deepseek")
    expect([offer.answers, offer.for]).toEqual([request.request_id, [agentId]])
    const stored = await store(offer, code)
    expect((await adding.done).code).toBe(0)
    const answered = await asking.done
    expect(answered.code).toBe(0)
    expect(answered.stdout).toContain(`Stored as ${stored.id}. The env file now sets DEEPSEEK_API_KEY.`)
    expect(readFileSync(envFile(), "utf8")).toContain(`\nexport DEEPSEEK_API_KEY=scro-${stored.id}\n`)
    expect((await vault.call("GET", "/v1/credential-requests", Requests)).requests).toEqual([])
  })

  it("stores a batch from scro key add-batch with one credential.add_many, a shared key once per credential, and a rejected batch not at all (C-batch-key-add)", async () => {
    const Batches = Schema.Struct({
      offers: Schema.Array(Schema.Struct({ offer_id: Schema.String, preset: Schema.String, sealed_sha256: Schema.String, batch: Schema.optionalKey(Schema.Array(Schema.Struct({ preset: Schema.String, label: Schema.String, value: Schema.Number, for: Schema.Array(Schema.String), env: Schema.optionalKey(Schema.Array(Schema.String)), sealed_sha256: Schema.String }))) })),
    })
    const waitingBatch = () =>
      waitFor("a batch", 30_000, async () => {
        const offer = (await vault.call("GET", "/v1/credential-offers", Batches)).offers.find((o) => o.preset === "batch")
        return offer?.batch === undefined ? undefined : { ...offer, batch: offer.batch }
      })
    const shared = `ts_e2e_${randomBytes(16).toString("hex")}`
    const own = `ts_e2e_${randomBytes(16).toString("hex")}`
    const file = join(stack.agent.home, "keys.json")
    writeFileSync(
      file,
      JSON.stringify({
        credentials: [
          { preset: "typesafe", label: "batch read", key_name: "team", for: [agentId], env: ["BATCH_READ_KEY"] },
          { preset: "typesafe", label: "batch write", key_name: "team", for: [agentId], env: ["BATCH_WRITE_KEY"] },
          { preset: "typesafe", label: "batch own", env: ["BATCH_OWN_KEY"] },
        ],
      }),
    )
    const sending = () => scro(["key", "add-batch", file, "--stdin"], `${shared}\n${own}\n`)

    const before = (await vault.call("GET", "/v1/credentials", StoredCredentials)).credentials.length
    const refusing = sending()
    const refused = await waitingBatch()
    await vault.call("DELETE", `/v1/credential-offers/${refused.offer_id}`, Schema.Unknown)
    const rejected = await refusing.done
    expect([rejected.code, rejected.stdout.trim().split("\n").at(-1)]).toEqual([1, "Nothing was stored: the person rejected the batch."])
    expect((await vault.call("GET", "/v1/credentials", StoredCredentials)).credentials.length).toBe(before)

    const adding = sending()
    const code = await printedCode(adding)
    const offer = await waitingBatch()
    expect(offer.batch.map((e) => [e.label, e.value])).toEqual([["batch read", 0], ["batch write", 0], ["batch own", 1]])
    expect(await page.batchSealedSha256([offer.batch[0]?.sealed_sha256 ?? "", offer.batch[2]?.sealed_sha256 ?? ""])).toBe(offer.sealed_sha256)
    expect(await page.credentialOfferCode(page.fromB64u(offer.offer_id), offer.sealed_sha256)).toBe(code)
    await vault.call("POST", "/v1/check-key", Schema.Unknown, { offer: offer.offer_id })
    const p = await preset("typesafe")
    const token = await agentToken()
    const credentials = offer.batch.map((e) => {
      const id = page.assignCredentialId(p.name, () => false)
      return {
        id,
        sealed_sha256: e.sealed_sha256,
        allow: p.allow,
        deny: p.deny,
        inject: p.inject,
        gate: "",
        group: "",
        env: e.env ?? p.env,
        placeholder: `scro-${id}`,
        label: e.label,
        ...(e.for.length === 0 ? {} : { tokens: [token.id] }),
      }
    })
    await vault.act({ kind: "credential.add_many", offer: offer.offer_id, credentials }, Schema.Unknown)
    const added = await adding.done
    expect([added.code, added.stderr]).toEqual([0, ""])
    for (const c of credentials) expect(added.stdout).toContain(`  ${c.id} (${c.label}). `)
    const [read, write, alone] = credentials.map((c) => c.id)
    const held = (await agentToken()).credentials
    expect([read, write, alone].map((id) => id !== undefined && held.includes(id))).toEqual([true, true, false])
    expect(readFileSync(envFile(), "utf8")).toContain(`\nexport BATCH_WRITE_KEY=scro-${write}\n`)

    const ca = join(stack.agent.home, ".config", "scro", "ca.pem")
    const count = () => stack.keyApis?.requests.filter((r) => r.host === "api.typesafe.ai").length ?? 0
    const start = count()
    const fetched = await scro(["run", "--", "sh", "-c", `for k in "$BATCH_READ_KEY" "$BATCH_WRITE_KEY"; do curl -sS --proxy-cacert '${ca}' --cacert '${ca}' -o /dev/null -w '%{http_code} ' -H "Authorization: Bearer $k" https://api.typesafe.ai/v1/models; done`]).done
    expect([fetched.code, fetched.stdout.trim()]).toEqual([0, "200 200"])
    const seen = (stack.keyApis?.requests.filter((r) => r.host === "api.typesafe.ai") ?? []).slice(start)
    expect(seen.map((r) => r.authorization)).toEqual([`Bearer ${shared}`, `Bearer ${shared}`])
  })
})
