/**
 * Cross-process end-to-end test for hardware-bound machine identity, 1-tap
 * enrollment over the proxy listener (`:8080`), forwarder session attenuation,
 * group-scoped grants, and rapid block-and-lift grant revocation:
 *
 *   real `gh` -> real `scro forwarder` (`Scro-Key-Proof` TLS 1.3 EKM)
 *             -> real `scro-proxy` -> real `gate` -> `FakeGitHub`
 */
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir, userInfo } from "node:os"
import { join } from "node:path"
import { Effect, Schema } from "effect"
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest"
import * as vaultPage from "../../../proxy/internal/admin/assets/vault.js"
import { makeProxyEnrollFetch, openMachineOffer, waitForMachineOffer } from "../../apps/cli/src/forwarder/enroll"
import { createMachineKey, writeMachineKeyFile } from "../../apps/cli/src/forwarder/keys"
import { type RunningForwarder, startForwarderServer } from "../../apps/cli/src/forwarder/server"
import { mintForwarderSession, parseForwarderProxyUrl } from "../../apps/cli/src/forwarder/session-client"
import { hashForwarderSecret, newForwarderSecret } from "../../apps/cli/src/forwarder/store"
import { approveOnce, denyApproval, waitForNewApproval } from "./approver"
import { pullRequests, type PullRequestFixture, repo } from "./fake-github/world"
import { run } from "./processes"
import { githubCredentialId, Stack } from "./stack"
import { Ok, VaultActions } from "./vault-actions"

const MachineOffersReply = Schema.Struct({
  offers: Schema.Array(
    Schema.Struct({
      offer_id: Schema.String,
      agent_id: Schema.String,
      public_key: Schema.String,
      key_tier: Schema.String,
      secret_sha256: Schema.String,
      replace_token_id: Schema.optionalKey(Schema.String),
    }),
  ),
})

const MintReply = Schema.Struct({
  id: Schema.String,
  agent_id: Schema.String,
  key_tier: Schema.optionalKey(Schema.String),
})

const BlockReply = Schema.Struct({
  agent_id: Schema.String,
  instance_id: Schema.optionalKey(Schema.String),
})

let stack: Stack
let forwarder: RunningForwarder | undefined
let fwStoreDir: string | undefined
let failed = false
const handled = new Set<string>()

const mergePinned = (pr: PullRequestFixture) => [
  "pr",
  "merge",
  String(pr.number),
  "-R",
  repo,
  "--merge",
  "--match-head-commit",
  pr.headRefOid,
]

const nextApproval = async () => {
  const approval = await waitForNewApproval(stack.browser, handled)
  handled.add(approval.id)
  return approval
}

const ghViaProxy = (proxyUrl: string, args: ReadonlyArray<string>) =>
  run("gh", args, {
    env: {
      ...stack.agent.env,
      HTTPS_PROXY: proxyUrl,
      https_proxy: proxyUrl,
    },
    allowFailure: true,
    timeoutMs: 60_000,
  })

beforeAll(async () => {
  stack = await Stack.start()
})

afterEach((context) => {
  if (context.task.result?.state !== "fail") return
  failed = true
  console.error(`scratch directory: ${stack.dir}\n${stack.logTail()}`)
})

afterAll(async () => {
  await forwarder?.close()
  if (fwStoreDir !== undefined) rmSync(fwStoreDir, { recursive: true, force: true })
  await stack?.stop(failed || process.env["E2E_KEEP"] === "1")
})

describe("hardware machine identity, forwarder sessions, group grants, and rapid block+lift", () => {
  it("enrolls over :8080, shares group grants across forked members, enforces --only/--no-credentials, and revokes on rapid block+lift", async () => {
    const proxyPort = Number(new URL(stack.agent.boot.https_proxy).port)
    expect(proxyPort).toBeGreaterThan(0)
    const caPem = readFileSync(stack.agent.boot.ca_pem_path, "utf8")

    // 1. 1-tap machine enrollment over the proxy listener (:8080) with `Basic enroll:offer`
    // (the Tailnet `tag:agent` path that never needs `:443` vault origin access).
    const created = await createMachineKey({ forceSoftware: true })
    const proxyEnrollFetch = makeProxyEnrollFetch({ proxyHost: "127.0.0.1", proxyPort, caPem })
    const offer = await openMachineOffer({
      agentId: "hw-box",
      signer: created.signer,
      fetchFn: proxyEnrollFetch,
    })

    const vault = new VaultActions(stack)
    const waiting = await vault.call("GET", "/v1/machine-offers", MachineOffersReply)
    const listed = waiting.offers.find((o) => o.offer_id === offer.offerId)
    expect(listed).toBeDefined()
    if (listed === undefined) return
    const pageCode = await vaultPage.machineOfferCode(
      vaultPage.fromB64u(listed.offer_id),
      vaultPage.fromB64u(listed.public_key),
      vaultPage.fromB64u(listed.secret_sha256),
      listed.replace_token_id ?? "",
    )
    expect(pageCode).toBe(offer.code)

    const mintedToken = await vault.act(
      {
        kind: "token.mint",
        agent_id: "hw-box",
        credentials: [githubCredentialId],
        ttl_s: 3600,
        source_cidrs: [],
        offer: listed.offer_id,
        public_key: listed.public_key,
        key_tier: listed.key_tier,
        secret_sha256: listed.secret_sha256,
      },
      MintReply,
    )
    expect(mintedToken.agent_id).toBe("hw-box")
    expect(mintedToken.key_tier).toBe("forwarder")

    const admitted = await waitForMachineOffer({
      offer,
      pollIntervalMs: 10,
      timeoutMs: 10_000,
      fetchFn: proxyEnrollFetch,
      sleepFn: async () => undefined,
    })
    expect(admitted.tokenId).toBe(mintedToken.id)
    expect(admitted.token).toBe(`scro_${mintedToken.id}_${offer.secretRaw.toString("base64url")}`)

    // 2. Start a real local token forwarder backed by the enrolled P-256 key.
    fwStoreDir = mkdtempSync(join(tmpdir(), "scro-e2e-fw-"))
    const fwSecret = newForwarderSecret()
    await Effect.runPromise(writeMachineKeyFile(fwStoreDir, "hw-box", created.file))
    writeFileSync(
      join(fwStoreDir, "hw-box.json"),
      JSON.stringify({
        agent_id: "hw-box",
        proxy_host: "127.0.0.1",
        proxy_port: proxyPort,
        token: admitted.token,
        ca_pem: caPem,
        secret_sha256: hashForwarderSecret(fwSecret),
        user: userInfo().username,
        key_tier: "forwarder",
        key_file: "hw-box.key",
        public_key: created.signer.publicKeyB64Url,
        token_id: admitted.tokenId,
      }),
      { mode: 0o600 },
    )
    forwarder = await startForwarderServer({
      port: 0,
      storeDir: fwStoreDir,
      ipv4Only: true,
      lookupPeerUid: async () => undefined,
    })

    const rootEndpoint = parseForwarderProxyUrl(`http://hw-box:${fwSecret}@localhost:${forwarder.port}`)
    expect(rootEndpoint).toBeDefined()
    if (rootEndpoint === undefined) return

    // Mint: group g1 root, forked sibling g1/m2, isolated group g2, --no-credentials, and --only wrong-cred.
    const g1 = await mintForwarderSession(rootEndpoint, { mode: "init", label: "swarm-lead", ttlSeconds: 600 })
    const g1Endpoint = parseForwarderProxyUrl(g1.proxy_url)
    expect(g1Endpoint).toBeDefined()
    if (g1Endpoint === undefined) return
    const g1Member = await mintForwarderSession(g1Endpoint, { mode: "fork", label: "swarm-worker" })
    const g2 = await mintForwarderSession(g1Endpoint, { mode: "spawn", label: "isolated-child" })
    const noCreds = await mintForwarderSession(rootEndpoint, {
      mode: "init",
      label: "no-creds",
      allowedCredentialIds: [],
    })
    const wrongCred = await mintForwarderSession(rootEndpoint, {
      mode: "init",
      label: "wrong-cred",
      allowedCredentialIds: ["other-credential"],
    })
    expect(g1Member.session.group_id).toBe(g1.session.group_id)
    expect(g2.session.group_id).not.toBe(g1.session.group_id)
    expect(g2.session.ancestor_suffixes).toEqual([g1.session.instance_suffix])

    // 3. Enforce --no-credentials and --only before reaching GitHub.
    const markDenied = stack.github.requests.length
    const noCredRes = await ghViaProxy(noCreds.proxy_url, ["api", `repos/${repo}`])
    expect(noCredRes.code).not.toBe(0)
    const wrongCredRes = await ghViaProxy(wrongCred.proxy_url, ["api", `repos/${repo}`])
    expect(wrongCredRes.code).not.toBe(0)
    expect(stack.github.since(markDenied)).toHaveLength(0)

    // 4. g1 merges PR #4 and the approver approves with a group-scoped grant (audience: "group").
    const markMerge1 = stack.github.requests.length
    const merging1 = ghViaProxy(g1.proxy_url, mergePinned(pullRequests.heldMerge))
    const approval1 = await nextApproval()
    await approveOnce(stack.browser, stack.phone, approval1.id, {
      width: "anyPr",
      limit: { minutes: 15, uses: 5 },
      audience: "group",
    })
    const res1 = await merging1
    expect(res1.code, res1.stderr).toBe(0)
    expect(stack.github.mutations("mergePullRequest", markMerge1)).toHaveLength(1)

    // 5. Forked sibling g1/m2 reuses g1's group grant immediately (zero passkey tap!).
    const markMerge2 = stack.github.requests.length
    const res2 = await ghViaProxy(g1Member.proxy_url, mergePinned(pullRequests.lateMerge))
    expect(res2.code, res2.stderr).toBe(0)
    expect(stack.github.mutations("mergePullRequest", markMerge2)).toHaveLength(1)

    // 6. Isolated child g2 does NOT receive g1's group grant -> holds for a fresh approval!
    const markMerge3 = stack.github.requests.length
    const merging3 = ghViaProxy(g2.proxy_url, mergePinned(pullRequests.listedMerge))
    const approval3 = await nextApproval()
    await denyApproval(stack.browser, approval3.id)
    const res3 = await merging3
    expect(res3.code).not.toBe(0)
    expect(stack.github.mutations("mergePullRequest", markMerge3)).toHaveLength(0)

    // 7. Block g1/*: immediately blocks g1/m2 AND isolated child g2 (via signed ancestor_suffixes!).
    const groupSelector = `fw:${admitted.tokenId}:${g1.session.group_id}/*`
    await vault.call("POST", "/v1/blocks", BlockReply, {
      agent_id: "hw-box",
      instance_id: groupSelector,
    })
    const blockedMember = await ghViaProxy(g1Member.proxy_url, ["api", `repos/${repo}`])
    expect(blockedMember.code).not.toBe(0)
    const blockedChild = await ghViaProxy(g2.proxy_url, ["api", `repos/${repo}`])
    expect(blockedChild.code).not.toBe(0)

    // 8. Rapid block+lift (<60s before gate polls): lift g1/* immediately, confirm recent_blocks carries
    // the episode on /v1/vault-state, trigger gate's sync via GET /api/now, and verify g1's pre-block
    // grant was revoked so g1/m2 must hold for a fresh approval instead of reusing the grant!
    await vault.act({ kind: "block.lift", agent_id: "hw-box", instance_id: groupSelector }, Ok)
    const state = await stack.vaultState()
    expect(state.recent_blocks?.some((b) => b.agent_id === "hw-box" && b.instance_id === groupSelector)).toBe(true)

    // Trigger gate's syncVaultBlocks via GET /api/now.
    const nowRes = await fetch(`${stack.browser.baseUrl}/api/now`, {
      headers: { cookie: stack.browser.sessionCookies() },
    })
    expect(nowRes.status).toBe(200)

    // After lift + sync, read works again, while merge must hold for approval (pre-block grant revoked!).
    const readAfterLift = await ghViaProxy(g1Member.proxy_url, ["api", `repos/${repo}`])
    expect(readAfterLift.code, readAfterLift.stderr).toBe(0)

    const markMerge4 = stack.github.requests.length
    const merging4 = ghViaProxy(g1Member.proxy_url, mergePinned(pullRequests.restartMerge))
    const approval4 = await nextApproval()
    await denyApproval(stack.browser, approval4.id)
    const res4 = await merging4
    expect(res4.code).not.toBe(0)
    expect(stack.github.mutations("mergePullRequest", markMerge4)).toHaveLength(0)
  }, 180_000)
})
