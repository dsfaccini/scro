/**
 * A passkey offer end to end (`proxy/docs/design/ui-merge.md` §8), as the
 * canary box gets its runner's passkey: the proxy process with
 * `SCRO_PROXY_PASSKEY_OFFERS=on`, `scro-proxy-testkit offer`, and the vault
 * page adding the offered passkey with one tap of the testkit's passkey that
 * unlocks. The offered passkey, which approves only, then approves a held
 * write and cannot sign a policy version (G3, `docs/design/jwt-trust.md` §5);
 * the passkey that unlocks signs them, and the vault page checks a base it
 * signed through the proxy process's `POST /v1/verify-assertion`. Its own
 * stack.
 */
import { spawn } from "node:child_process"
import { createHash } from "node:crypto"
import { join } from "node:path"
import { defaultPolicy } from "@scro/core/github"
import { Schema } from "effect"
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest"
import type { AuthenticationResponseJSON } from "../../apps/web/src/lib/webauthn-json"
import { type Authenticator, approveOnce, signPolicy, testkitApprover, waitForNewApproval } from "./approver"
import { owner, pullRequests, repo } from "./fake-github/world"
import { Stack, vaultOrigin } from "./stack"

const runnerName = "e2e-runner"

const OfferList = Schema.Struct({
  offers: Schema.Array(
    Schema.Struct({
      offer_id: Schema.String,
      credential_id: Schema.String,
      name: Schema.String,
      public_key: Schema.String,
      alg: Schema.Int,
    }),
  ),
})
const Issued = Schema.Struct({ nonce: Schema.String, challenge: Schema.String })
const Status = Schema.Struct({
  passkey_offers: Schema.Boolean,
  passkeys: Schema.Array(Schema.Struct({ credential_id: Schema.String, name: Schema.String, kind: Schema.String })),
})
const PolicyBegun = Schema.Struct({
  ceremony_id: Schema.String,
  model: Schema.Struct({
    signed: Schema.Struct({ change: Schema.String }),
    base: Schema.NullOr(Schema.Struct({ version: Schema.Int, change: Schema.String, assertion: Schema.Unknown })),
  }),
})
const AssertionCheck = Schema.Struct({
  verified: Schema.Boolean,
  credential_id: Schema.NullOr(Schema.String),
  kind: Schema.NullOr(Schema.String),
})
const DraftCreated = Schema.Struct({ draftId: Schema.String })
const PolicyVersion = Schema.Struct({ ok: Schema.Literal(true), version: Schema.Int })

const sha256 = (...parts: ReadonlyArray<string | Uint8Array>) => {
  const hash = createHash("sha256")
  for (const part of parts) hash.update(part)
  return hash.digest()
}

/** The offer's code as the vault page derives it (`proxy/docs/formats.md`, "Passkey offers"). */
const offerCode = (offerId: string, publicKey: string) => {
  const challenge = sha256("cram/v1/passkey-offer", Uint8Array.of(0), Buffer.from(offerId, "base64url"), Buffer.from(publicKey, "base64url"))
  const digits = String(challenge.readUInt32BE(0) % 100_000_000).padStart(8, "0")
  return `${digits.slice(0, 4)} ${digits.slice(4)}`
}

/** The assertion in the shape the proxy process's `POST /v1/actions` takes (`proxy/docs/formats.md`, "Passkey responses"). */
const proxyAssertion = (a: AuthenticationResponseJSON) => ({
  credential_id: a.rawId,
  client_data_json: a.response.clientDataJSON,
  authenticator_data: a.response.authenticatorData,
  signature: a.response.signature,
})

describe("a passkey offer adds the canary runner's passkey, which approves and cannot sign policy", () => {
  let stack: Stack
  let failed = false
  /** The offered passkey, from the state file the testkit wrote. */
  let runner: Authenticator

  beforeAll(async () => {
    stack = await Stack.start({ passkeyOffers: true })
  })

  afterEach((context) => {
    if (context.task.result?.state !== "fail") return
    failed = true
    console.error(`scratch directory: ${stack.dir}\n${stack.logTail()}`)
  })

  afterAll(async () => {
    await stack?.stop(failed || process.env["E2E_KEEP"] === "1")
  })

  /** One vault listener call, as the vault page makes it. */
  const vault = async <T>(method: string, path: string, schema: Schema.Decoder<T>, body?: unknown): Promise<T> => {
    const response = await stack.browser.vault.call(method, path, body)
    const text = await response.text()
    if (!response.ok) throw new Error(`${method} ${path} answered ${response.status}: ${text}`)
    return Schema.decodeUnknownSync(Schema.fromJsonString(schema))(text)
  }

  it("1. the testkit offers a passkey and one tap of the passkey that unlocks adds it as approves only", async () => {
    expect((await vault("GET", "/v1/status", Status)).passkey_offers).toBe(true)
    const statePath = join(stack.dir, "testkit", "runner.json")
    const testkit = spawn(
      join(stack.dir, "bin", "scro-proxy-testkit"),
      ["offer", "--admin", stack.browser.vault.baseUrl, "--origin", vaultOrigin, "--name", runnerName, "--state", statePath, "--timeout", "2m"],
      { env: { PATH: "/usr/bin:/bin", HOME: stack.dir }, stdio: ["ignore", "pipe", "pipe"] },
    )
    let stdout = ""
    let stderr = ""
    testkit.stdout.on("data", (chunk: Buffer) => (stdout += chunk.toString()))
    testkit.stderr.on("data", (chunk: Buffer) => (stderr += chunk.toString()))
    const exited = new Promise<number | null>((resolve) => testkit.on("close", resolve))
    const printed = await new Promise<string>((resolve, reject) => {
      const poll = setInterval(() => {
        const code = /^(\d{4} \d{4})$/m.exec(stdout)?.[1]
        if (code !== undefined) {
          clearInterval(poll)
          resolve(code)
        }
      }, 50)
      void exited.then((status) => {
        clearInterval(poll)
        reject(new Error(`scro-proxy-testkit offer exited ${status} before printing a code: ${stderr}`))
      })
    })

    // The vault page lists the offer and derives its code from the id and the public key it signs.
    const { offers } = await vault("GET", "/v1/passkey-offers", OfferList)
    expect(offers).toHaveLength(1)
    const [offer] = offers
    if (offer === undefined) throw new Error("no offer is listed")
    expect(offer.name).toBe(runnerName)
    expect(offerCode(offer.offer_id, offer.public_key)).toBe(printed)

    // One tap: a passkey.add that names the offer, keys in canonical order, signed by the passkey that unlocks.
    const action = {
      alg: offer.alg,
      credential_id: offer.credential_id,
      kind: "passkey.add",
      name: offer.name,
      offer: offer.offer_id,
      public_key: offer.public_key,
    }
    const issued = await vault("POST", "/v1/challenges", Issued, { action })
    const challenge = sha256(
      "egress-broker/v1/challenge",
      Uint8Array.of(0),
      JSON.stringify(action),
      Uint8Array.of(0),
      Buffer.from(issued.nonce, "base64url"),
    ).toString("base64url")
    expect(issued.challenge).toBe(challenge)
    const assertion = await stack.browser.vault.tap(stack.phone, challenge)
    await vault("POST", "/v1/actions", Schema.Struct({ ok: Schema.Literal(true) }), {
      action,
      nonce: issued.nonce,
      assertion: proxyAssertion(assertion),
    })

    expect(await exited, stderr).toBe(0)
    const listed = (await vault("GET", "/v1/status", Status)).passkeys.find((p) => p.credential_id === offer.credential_id)
    expect(listed).toMatchObject({ name: runnerName, kind: "approves only" })
    expect((await vault("GET", "/v1/passkey-offers", OfferList)).offers).toHaveLength(0)
    runner = testkitApprover(statePath).phone
  })

  it("2. the offered passkey approves a held merge", async () => {
    const pr = pullRequests.heldMerge
    const mark = stack.github.requests.length
    const merging = stack.agent.gh(["pr", "merge", String(pr.number), "-R", repo, "--merge", "--match-head-commit", pr.headRefOid])
    const approval = await waitForNewApproval(stack.browser, new Set())
    expect(approval.intent).toContain("pr.merge")
    await approveOnce(stack.browser, runner, approval.id)
    const result = await merging
    expect(result.code, result.stderr).toBe(0)
    expect(stack.github.mutations("mergePullRequest", mark)).toHaveLength(1)
  })

  it("3. the offered passkey cannot sign a policy version; the passkey that unlocks signs, and the vault page checks its base through POST /v1/verify-assertion", async () => {
    const defaults = defaultPolicy([owner])
    const rule = { action: "workflow.dispatch", repo, when: { ref: "e2e-offer" }, mode: "ask" } as const
    const withRule = { ...defaults, rules: [...defaults.rules, rule] }
    await expect(signPolicy(stack.browser, runner, 1, withRule)).rejects.toMatchObject({ status: 403, body: expect.stringContaining("unlocks_required") })
    expect(await signPolicy(stack.browser, stack.phone, 1, withRule)).toBe(2)

    // Version 3, over the base the passkey that unlocks signed.
    const draft = await stack.browser.post("/api/policy/drafts", { base: 2, policy: defaults }, DraftCreated)
    const begun = await stack.browser.vault.relay("policy.begin", { draft_id: draft.draftId }, PolicyBegun)
    const base = begun.model.base
    expect(base?.version).toBe(2)
    expect(base?.assertion).not.toBeNull()
    const check = await vault("POST", "/v1/verify-assertion", AssertionCheck, {
      challenge: sha256(base?.change ?? "").toString("base64url"),
      assertion: base?.assertion,
    })
    const phoneId = (await vault("GET", "/v1/status", Status)).passkeys.find((p) => p.kind === "unlocks")?.credential_id
    expect(check).toEqual({ verified: true, credential_id: phoneId, kind: "unlocks" })

    const assertion = await stack.browser.vault.tap(stack.phone, sha256(begun.model.signed.change).toString("base64url"))
    const signed = await stack.browser.vault.relay(
      "policy.finish",
      { ceremony_id: begun.ceremony_id, confirm_loosening: true, assertion },
      PolicyVersion,
    )
    expect(signed.version).toBe(3)
  })
})
