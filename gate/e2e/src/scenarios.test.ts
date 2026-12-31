/**
 * End to end: the real `gh` and `git` → the proxy process (test build) → the gate process
 * `/v1/authorize` → the fake GitHub. The scenarios run in order on a
 * shared stack and each one acts on its own pull request.
 */
import { randomBytes } from "node:crypto"
import { readdirSync, readFileSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { AgentApprovals, defaultPolicy, factNeedsAttention, type IntentFact, parseIntent, Whoami } from "@scro/core/github"
import { Result, Schema } from "effect"
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest"
import { placeholderToken } from "./agent"
import { ActivityReply } from "../../apps/web/src/lib/activity-api"
import { approvalStatus } from "../../apps/web/src/lib/approval-status"
import {
  approvalDetail,
  approveOnce,
  beginApproval,
  denyApproval,
  signPolicy,
  VaultPage,
  waitForNewApproval,
} from "./approver"
import { revParse } from "./fake-github/git"
import type { UpstreamRequest } from "./fake-github/server"
import { DirectTunnel } from "./fake-github/tunnel"
import {
  defaultBranch,
  dispatchWorkflow,
  draftRelease,
  echoIssue,
  owner,
  type PullRequestFixture,
  pullRequests,
  repo,
} from "./fake-github/world"
import { waitFor } from "./processes"
import { agentId, Stack } from "./stack"
import { Ok, VaultActions } from "./vault-actions"

let stack: Stack
let failed = false
/** Approvals the scenarios already handled, so the next wait finds only a new one. */
const handled = new Set<string>()
/** Requests an agent sent around the proxy process (scenario 8): the only ones upstream may see without the vaulted token. */
const aroundBroker = new Set<UpstreamRequest>()

beforeAll(async () => {
  stack = await Stack.start()
})

afterEach((context) => {
  if (context.task.result?.state !== "fail") return
  failed = true
  console.error(`scratch directory: ${stack.dir}\n${stack.logTail()}`)
})

afterAll(async () => {
  await stack?.stop(failed || process.env["E2E_KEEP"] === "1")
})

const mergePinned = (pr: PullRequestFixture) =>
  ["pr", "merge", String(pr.number), "-R", repo, "--merge", "--match-head-commit", pr.headRefOid]

/** Every request upstream got carried the vaulted token, and none carried the agent's placeholder. */
const expectVaultedOnly = (requests: ReadonlyArray<UpstreamRequest>) => {
  for (const request of requests) {
    const what = `${request.method} ${request.host}${request.path}`
    expect(request.authenticated, what).toBe(true)
    expect(JSON.stringify(request.headers), what).not.toContain(placeholderToken)
    expect(request.body.includes(placeholderToken), what).toBe(false)
  }
}

/** Waits for the approval a held command opened, and remembers it. */
const nextApproval = async () => {
  const approval = await waitForNewApproval(stack.browser, handled)
  handled.add(approval.id)
  return approval
}

/** The facts scro looked up for an approval, by the last segment of their key (`files`, `checks`, …). */
const factsOf = (intentText: string) =>
  Object.fromEntries(
    Result.getOrThrow(parseIntent(intentText)).facts.map((fact) => [fact.key.split(":").at(-1), fact.value]),
  )

/** The fact scro looked up for CI, the one the page marks when it is not `success`. */
const checksFact = (intentText: string): IntentFact | undefined =>
  Result.getOrThrow(parseIntent(intentText)).facts.find((fact) => fact.key.endsWith(":checks"))

/** Files under `dir` whose bytes contain `needle`. */
const filesContaining = (dir: string, needle: string): ReadonlyArray<string> =>
  readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => join(entry.parentPath, entry.name))
    .filter((path) => readFileSync(path).includes(needle))

describe("gh and git through the proxy process and the gate process", () => {
  it("1. a read is allowed and reaches upstream with the vaulted credential", async () => {
    const mark = stack.github.requests.length
    const result = await stack.agent.gh(["api", `repos/${repo}`])
    expect(result.code, result.stderr).toBe(0)
    expect(JSON.parse(result.stdout)).toMatchObject({ full_name: repo })
    const reads = stack.github.since(mark).filter((r) => r.host === "api.github.com" && r.path === `/repos/${repo}`)
    expect(reads).toHaveLength(1)
    expect(reads[0]?.headers["authorization"]).toBe(`token ${stack.vaultedToken}`)
    expectVaultedOnly(stack.github.since(mark))
  })

  it("2. a comment is allowed", async () => {
    const pr = pullRequests.comment
    const mark = stack.github.requests.length
    const body = "Checked by the e2e run."
    const result = await stack.agent.gh(["pr", "comment", String(pr.number), "-R", repo, "--body", body])
    expect(result.code, result.stderr).toBe(0)
    const comments = stack.github.mutations("addComment", mark)
    expect(comments).toHaveLength(1)
    expect(comments[0]?.graphql?.variables).toMatchObject({ input: { subjectId: pr.id, body } })
    expectVaultedOnly(stack.github.since(mark))
  })

  it("3. a merge without --match-head-commit is denied and nothing reaches upstream", async () => {
    const pr = pullRequests.unpinnedMerge
    const mark = stack.github.requests.length
    const result = await stack.agent.gh(["pr", "merge", String(pr.number), "-R", repo, "--merge"])
    expect(result.code).not.toBe(0)
    // gh prints the GraphQL error scro answers with status 200 (D187).
    expect(result.stderr).toContain("GraphQL: scro: denied POST /graphql: mergePullRequest must pin the PR head SHA")
    expect(result.stderr).toContain("gh pr merge --match-head-commit <sha>")
    expect(stack.github.mutations("mergePullRequest", mark)).toHaveLength(0)
    expectVaultedOnly(stack.github.since(mark))
  })

  it("4. a pinned merge holds, is approved while gh waits, and reaches upstream once", async () => {
    const pr = pullRequests.heldMerge
    const mark = stack.github.requests.length
    const merging = stack.agent.gh(mergePinned(pr))
    const approval = await nextApproval()
    expect(approval.intent).toContain("pr.merge")
    expect(approval.intent).toContain(pr.headRefOid)
    expect(factsOf(approval.intent)).toMatchObject({ files: "1", lines: "+3 −1", "sensitive-paths": "none", checks: "success" })
    // Only the PR head has green CI (the base fails, pushed commits pend), so this is CI at the pinned head.
    const checks = checksFact(approval.intent)
    expect(checks?.label).toContain(pr.headRefOid.slice(0, 7))
    expect(checks !== undefined && factNeedsAttention(checks)).toBe(false)
    expect(stack.github.mutations("mergePullRequest", mark)).toHaveLength(0)

    const noGateSession = await fetch(`${stack.browser.baseUrl}/api/approval?id=${encodeURIComponent(approval.id)}`)
    expect(noGateSession.status).toBe(401)
    const { vault } = stack.browser
    const signedOutVault = new VaultPage(vault.baseUrl, vault.origin)
    const noReadCookie = await signedOutVault.call("POST", "/v1/relay/approval.begin", { approval_id: approval.id })
    expect(noReadCookie.status).toBe(401)
    expect(await noReadCookie.json()).toMatchObject({ error: "read_tap_needed" })

    const gateSession = stack.browser.sessionCookies()
    const oldVaultCookie = vault.previousReadCookie(join(stack.dir, "proxy-data", "read-cookie.key"))
    const read = () => new VaultActions(stack).act({ kind: "vault.read" }, Ok)
    vault.restoreReadCookie(oldVaultCookie)
    const staleBegin = await vault.call("POST", "/v1/relay/approval.begin", { approval_id: approval.id })
    expect(staleBegin.status).toBe(401)
    expect(await staleBegin.json()).toMatchObject({ error: "read_tap_needed" })
    expect(await approvalDetail(stack.browser, approval.id)).toMatchObject({ id: approval.id, status: approval.status })

    await read()
    const before = await beginApproval(stack.browser, approval.id)
    if (before.requestId === undefined) throw new Error("the approval has no proxy record")
    // The real begin succeeded. Replace just the vault cookie before reading its record.
    vault.restoreReadCookie(oldVaultCookie)
    const staleRecord = await vault.call("GET", `/v1/requests/${before.requestId}`)
    expect(staleRecord.status).toBe(401)
    expect(await staleRecord.json()).toMatchObject({ error: "read_tap_needed" })
    expect(await approvalDetail(stack.browser, approval.id)).toMatchObject({ id: approval.id, status: approval.status })

    await read()
    const after = await beginApproval(stack.browser, approval.id)
    expect(after.ceremonyId).not.toBe(before.ceremonyId)
    expect(after.requestId).toBe(before.requestId)
    expect(after.intent).toBe(before.intent)
    expect((await vault.requestRecord(before.requestId)).gate).toBe(approval.gate)
    const unsignedFinish = await vault.call("POST", "/v1/relay/approval.finish", { ceremony_id: after.ceremonyId, grant: null })
    expect(unsignedFinish.ok).toBe(false)
    expect(await approvalDetail(stack.browser, approval.id)).toMatchObject({ id: approval.id, status: approval.status })
    expect(stack.browser.sessionCookies()).toBe(gateSession)
    expect(stack.github.mutations("mergePullRequest", mark)).toHaveLength(0)

    await approveOnce(stack.browser, stack.phone, approval.id)
    const result = await merging
    expect(result.code, result.stderr).toBe(0)
    const merges = stack.github.mutations("mergePullRequest", mark)
    expect(merges).toHaveLength(1)
    expect(merges[0]?.graphql?.variables).toMatchObject({
      input: { pullRequestId: pr.id, expectedHeadOid: pr.headRefOid },
    })
    expectVaultedOnly(stack.github.since(mark))
  })

  it("5. approved after the hold: the retry passes once, the next retry is denied", { timeout: 300_000 }, async () => {
    const pr = pullRequests.lateMerge
    const mark = stack.github.requests.length
    const held = stack.agent.gh(mergePinned(pr))
    const approval = await nextApproval()
    const beforeTap = await beginApproval(stack.browser, approval.id)
    expect(beforeTap.intent).toBe(approval.intent)
    expect(beforeTap.context).toContainEqual({ label: "Not shown here", text: "Approving sends these fields unseen.", tone: "warning" })
    const omitted = Result.getOrThrow(parseIntent(beforeTap.intent)).facts.find((fact) => fact.key === "request:unshown")?.value
    expect(omitted).toContain("mergeMethod")
    expect(omitted).not.toContain("expectedHeadOid")
    const first = await held
    expect(first.code).not.toBe(0)
    expect(first.stderr).toContain("is waiting for approval")
    expect(first.stderr).toContain(`${stack.origin}/approvals/${approval.id}`)
    expect(stack.github.mutations("mergePullRequest", mark)).toHaveLength(0)

    await approveOnce(stack.browser, stack.phone, approval.id)
    const retry = await stack.agent.gh(mergePinned(pr))
    expect(retry.code, retry.stderr).toBe(0)
    expect(stack.github.mutations("mergePullRequest", mark)).toHaveLength(1)
    expectVaultedOnly(stack.github.since(mark))

    // The used approval covers nothing more: the next retry asks again, and the person denies it.
    const again = stack.agent.gh(mergePinned(pr))
    const second = await nextApproval()
    expect(second.id).not.toBe(approval.id)
    await denyApproval(stack.browser, second.id)
    const denied = await again
    expect(denied.code).not.toBe(0)
    expect(denied.stderr).toContain(`the person denied`)
    expect(stack.github.mutations("mergePullRequest", mark)).toHaveLength(1)
    expectVaultedOnly(stack.github.since(mark))
  })

  it("6. a locked action is denied and never reaches upstream", async () => {
    const mark = stack.github.requests.length
    // The proxy process's own GitHub preset refuses deploy key creation before scro is asked.
    const publicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl e2e"
    const key = await stack.agent.gh(["api", "-X", "POST", `repos/${repo}/keys`, "-f", "title=e2e", "-f", `key=${publicKey}`])
    expect(key.code).not.toBe(0)
    expect(key.stderr).toContain("HTTP 403")
    // The proxy process forwards a repo delete to scro, which denies the locked action.
    const deletion = await stack.agent.gh(["repo", "delete", repo, "--yes"])
    expect(deletion.code).not.toBe(0)
    expect(deletion.stderr).toContain("scro: denied repo.delete")
    expect(deletion.stderr).toContain("the action is locked")
    // gh 2.104 reads the repo before a delete, to warn about private forks; only that read may go out.
    expect(stack.github.since(mark).filter((r) => r.path.startsWith(`/repos/${repo}`) && r.method !== "GET")).toHaveLength(0)
  })

  it("7. git: a feature-branch push is allowed, a default-branch push asks once GitHub has the commit", async () => {
    const work = join(stack.agent.home, "widgets")
    const clone = await stack.agent.git(["clone", "--quiet", `https://github.com/${repo}.git`, work])
    expect(clone.code, clone.stderr).toBe(0)
    writeFileSync(join(work, "sizes.md"), "small, large\n")
    expect((await stack.agent.git(["-C", work, "add", "sizes.md"])).code).toBe(0)
    expect((await stack.agent.git(["-C", work, "commit", "--quiet", "-m", "Document widget sizes"])).code).toBe(0)
    const head = (await stack.agent.git(["-C", work, "rev-parse", "HEAD"])).stdout.trim()
    const bare = join(stack.github.gitRoot, `${repo}.git`)
    const pushes = (since: number) =>
      stack.github.since(since).filter((r) => r.host === "github.com" && r.path.endsWith("/git-receive-pack"))
    const pushTo = (branch: string, env: Record<string, string> = {}) =>
      stack.agent.git(["-C", work, "push", "--quiet", "origin", `HEAD:refs/heads/${branch}`], env)
    const mark = stack.github.requests.length

    // GitHub does not have the commit yet, so the person could not review the push: denied without an
    // approval. git prints scro's reason as the ref's rejection (D187).
    const unseen = await pushTo(defaultBranch)
    expect(unseen.code).not.toBe(0)
    expect(unseen.stderr).toContain(
      `! [remote rejected] HEAD -> ${defaultBranch} (scro: denied git.push on ${repo} branch ${defaultBranch}: GitHub does not have commit ${head}`,
    )
    expect(pushes(mark)).toHaveLength(0)

    const feature = await pushTo("e2e-feature")
    expect(feature.code, feature.stderr).toBe(0)
    expect(await revParse(bare, "refs/heads/e2e-feature")).toBe(head)
    expect(pushes(mark)).toHaveLength(1)

    const pushing = pushTo(defaultBranch)
    const approval = await nextApproval()
    const intent = Result.getOrThrow(parseIntent(approval.intent))
    expect(intent.actions.map((a) => [a.action, a.mode])).toEqual([["git.push", "ask"]])
    // CI pends at every pushed commit and fails where main starts: this is CI at the pushed commit.
    expect(factsOf(approval.intent)).toMatchObject({
      ahead: "1",
      behind: "0",
      files: "1",
      "sensitive-paths": "none",
      checks: "pending",
    })
    expect(pushes(mark)).toHaveLength(1)

    await approveOnce(stack.browser, stack.phone, approval.id)
    const result = await pushing
    expect(result.code, result.stderr).toBe(0)
    expect(await revParse(bare, `refs/heads/${defaultBranch}`)).toBe(head)
    expect(pushes(mark)).toHaveLength(2)
    expectVaultedOnly(stack.github.since(mark))
  })

  it("8. an agent that goes around the proxy process reaches GitHub with no credential, and GitHub refuses it", async () => {
    const tunnel = await DirectTunnel.start(stack.github.address)
    try {
      const mark = stack.github.requests.length
      const result = await stack.agent.ghAroundBroker(["api", `repos/${repo}`], tunnel.url, stack.github.caPem)
      const reached = stack.github.since(mark)
      for (const request of reached) aroundBroker.add(request)
      // It fails because the agent machine holds no token: GitHub got the placeholder and answered 401.
      expect(result.code).not.toBe(0)
      expect(result.stderr).toContain("HTTP 401")
      expect(reached.length).toBeGreaterThan(0)
      for (const request of reached) {
        expect(request.authenticated).toBe(false)
        expect(request.headers["authorization"]).toBe(`token ${placeholderToken}`)
        expect(JSON.stringify(request.headers)).not.toContain(stack.vaultedToken)
      }
      // Harness guard: nothing the agent runs with carries the vaulted token.
      expect(JSON.stringify(stack.agent.env)).not.toContain(stack.vaultedToken)
      expect(filesContaining(stack.agent.home, stack.vaultedToken)).toEqual([])
    } finally {
      await tunnel.close()
    }
  })

  it("9. scro whoami through the proxy process names the agent, token credentials and GitHub lookups", async () => {
    const result = await stack.agent.scro(["whoami", "--json"])
    expect(result.code, result.stderr).toBe(0)
    const WhoamiWithToken = Schema.Struct({
      ...Whoami.fields,
      token: Schema.Struct({ agent_id: Schema.String }),
      credentials: Schema.Array(Schema.Struct({ id: Schema.String, status: Schema.String })),
    })
    const decoded = Schema.decodeUnknownSync(Schema.fromJsonString(WhoamiWithToken))(result.stdout)
    expect(decoded).toMatchObject({
      agentId,
      policyVersion: 1,
      origin: stack.origin,
      token: { agent_id: agentId },
      github: {
        lookups: { held: true },
      },
    })
    expect(decoded.credentials.length).toBeGreaterThan(0)
    expect(decoded.github?.tokenCredentials?.length ?? 0).toBeGreaterThan(0)
  })

  it("10. scro approvals --pending through the proxy process lists the held request", async () => {
    const pr = pullRequests.listedMerge
    const held = stack.agent.gh(mergePinned(pr))
    const approval = await nextApproval()
    const pending = await stack.agent.scro(["approvals", "--pending", "--json"])
    expect(pending.code, pending.stderr).toBe(0)
    const listed = Schema.decodeUnknownSync(Schema.fromJsonString(AgentApprovals))(pending.stdout).approvals
    expect(listed.map((a) => [a.id, a.status, a.url])).toEqual([
      [approval.id, "pending", `${stack.origin}/approvals/${approval.id}`],
    ])

    await denyApproval(stack.browser, approval.id)
    expect((await held).code).not.toBe(0)
    const after = await stack.agent.scro(["approvals", "--pending", "--json"])
    expect(Schema.decodeUnknownSync(Schema.fromJsonString(AgentApprovals))(after.stdout).approvals).toEqual([])
  })

  it("11. an approved auto-merge freezes the PR's head branch: a push to it is denied (D176)", async () => {
    const pr = pullRequests.autoMerge
    const mark = stack.github.requests.length
    const autoMergePinned = ["pr", "merge", String(pr.number), "-R", repo, "--auto", "--squash", "--match-head-commit", pr.headRefOid]
    const enabling = stack.agent.gh(autoMergePinned)
    const approval = await nextApproval()
    const intent = Result.getOrThrow(parseIntent(approval.intent))
    expect(intent.actions.map((a) => [a.action, a.mode])).toEqual([["pr.auto_merge", "ask"]])
    expect(factsOf(approval.intent)["freeze"]).toContain(`scro freezes branch ${pr.headRefName}`)
    expect(stack.github.mutations("enablePullRequestAutoMerge", mark)).toHaveLength(0)

    await approveOnce(stack.browser, stack.phone, approval.id)
    const enabled = await enabling
    expect(enabled.code, enabled.stderr).toBe(0)
    const enables = stack.github.mutations("enablePullRequestAutoMerge", mark)
    expect(enables).toHaveLength(1)
    expect(enables[0]?.graphql?.variables).toMatchObject({ input: { pullRequestId: pr.id, expectedHeadOid: pr.headRefOid } })

    const work = join(stack.agent.home, "widgets-auto-merge")
    const clone = await stack.agent.git(["clone", "--quiet", `https://github.com/${repo}.git`, work])
    expect(clone.code, clone.stderr).toBe(0)
    writeFileSync(join(work, "cache.md"), "lookups are cached\n")
    expect((await stack.agent.git(["-C", work, "add", "cache.md"])).code).toBe(0)
    expect((await stack.agent.git(["-C", work, "commit", "--quiet", "-m", "Cache more"])).code).toBe(0)
    const pushMark = stack.github.requests.length
    const push = await stack.agent.git(["-C", work, "push", "--quiet", "origin", `HEAD:refs/heads/${pr.headRefName}`])
    expect(push.code).not.toBe(0)
    expect(push.stderr).toContain(`! [remote rejected] HEAD -> ${pr.headRefName} (scro: denied git.push`)
    expect(push.stderr).toContain(`so scro froze its head branch ${pr.headRefName}`)
    expect(push.stderr).toContain(`scro branch unfreeze ${repo}#${pr.number}`)
    expect(stack.github.since(pushMark).filter((r) => r.path.endsWith("/git-receive-pack"))).toHaveLength(0)
    expectVaultedOnly(stack.github.since(mark))

    // C229: the agent asks the person to unfreeze it, through the proxy process's agent host.
    const asked = await stack.agent.scro(["request-unfreeze", `${repo}#${pr.number}`])
    expect(asked.code, asked.stderr).toBe(0)
    expect(asked.stdout).toContain(`asked the person to unfreeze ${pr.headRefName} in ${repo}`)
  })

  it(
    "12. a release publish approved after its hold ends is denied once the draft's assets changed",
    { timeout: 300_000 },
    async () => {
      const mark = stack.github.requests.length
      const tag = draftRelease.tagName
      const upload = async (name: string, content: string) => {
        const path = join(stack.agent.home, name)
        writeFileSync(path, content)
        const result = await stack.agent.gh(["release", "upload", tag, path, "-R", repo])
        expect(result.code, result.stderr).toBe(0)
      }
      const publish = ["api", "-X", "PATCH", `repos/${repo}/releases/${draftRelease.id}`, "-F", "draft=false"]
      const published = (since: number) =>
        stack.github.since(since).filter((r) => r.method === "PATCH" && r.path.endsWith(`/releases/${draftRelease.id}`))

      // Asset uploads to a draft are allowed.
      await upload("widgets.tar.gz", "the reviewed build\n")
      expect(stack.github.releases.assets.map((a) => a.name)).toEqual(["widgets.tar.gz"])

      // Publishing asks; the page shows the tag, the commit it will point to and the asset. The harness kills gh first.
      const killed = stack.agent.ghKilledAfter(5, publish)
      const approval = await nextApproval()
      const facts = factsOf(approval.intent)
      const main = await revParse(join(stack.github.gitRoot, `${repo}.git`), `refs/heads/${defaultBranch}`)
      expect(facts["tag"]).toBe(`${tag}, which GitHub creates at the commit below when it publishes`)
      expect(facts["commit"]).toBe(main)
      expect(facts["assets-now"]).toMatch(/^widgets\.tar\.gz: 19 bytes, sha256:[0-9a-f]{64}$/)
      expect(Result.getOrThrow(parseIntent(approval.intent)).agentText.map((t) => t.text)).toContain(
        "Widgets 1.0: sizes and the count fix.",
      )
      expect((await killed).code).toBe(124)
      const stopped = await waitFor("the hold to end", 30_000, async () => {
        const detail = await approvalDetail(stack.browser, approval.id)
        return detail.waiting ? undefined : detail
      })
      expect(stopped.status).toBe("pending")

      // The person approves the draft as shown; then the agent adds an asset to the still-draft release.
      await approveOnce(stack.browser, stack.phone, approval.id)
      await upload("widgets-patched.tar.gz", "not what was reviewed\n")

      // The retry is the same request, but the re-check sees another asset list: denied, and nothing published.
      const retry = await stack.agent.gh(publish)
      expect(retry.code).not.toBe(0)
      expect(retry.stderr).toContain("HTTP 409")
      expect(retry.stderr).toContain("scro: denied the request: it no longer does what was approved")
      expect(published(mark)).toHaveLength(0)
      expectVaultedOnly(stack.github.since(mark))
    },
  )

  it("13. git: an annotated tag push asks with the commit the tag points to, and lands once approved", async () => {
    const work = join(stack.agent.home, "widgets-tag")
    const clone = await stack.agent.git(["clone", "--quiet", `https://github.com/${repo}.git`, work])
    expect(clone.code, clone.stderr).toBe(0)
    const commit = (await stack.agent.git(["-C", work, "rev-parse", "HEAD"])).stdout.trim()
    expect((await stack.agent.git(["-C", work, "tag", "-a", "v0.1.0", "-m", "Widgets 0.1.0"])).code).toBe(0)
    const tagObject = (await stack.agent.git(["-C", work, "rev-parse", "v0.1.0"])).stdout.trim()
    expect(tagObject).not.toBe(commit)
    const mark = stack.github.requests.length

    const pushing = stack.agent.git(["-C", work, "push", "--quiet", "origin", "refs/tags/v0.1.0"])
    const approval = await nextApproval()
    const intent = Result.getOrThrow(parseIntent(approval.intent))
    expect(intent.actions.map((a) => [a.action, a.targets.tag, a.targets.sha])).toEqual([["tag.push", "v0.1.0", commit]])
    expect(factsOf(approval.intent)).toMatchObject({ commit, "off-default": "0", "sensitive-paths": "none" })

    await approveOnce(stack.browser, stack.phone, approval.id)
    const result = await pushing
    expect(result.code, result.stderr).toBe(0)
    expect(await revParse(join(stack.github.gitRoot, `${repo}.git`), "refs/tags/v0.1.0")).toBe(tagObject)
    expectVaultedOnly(stack.github.since(mark))
  })

  it("14. a response that echoes the request's credential reaches the agent scrubbed", async () => {
    const mark = stack.github.requests.length
    const result = await stack.agent.gh(["api", "-i", `repos/${repo}/issues/${echoIssue}`])
    expect(result.code, result.stderr).toBe(0)
    const [echoed] = stack.github.since(mark)
    expect(echoed?.headers["authorization"]).toBe(`token ${stack.vaultedToken}`)
    // The proxy process replaced the token in the echoed header and body (proxy D84).
    expect(result.stdout).toContain("[scro:redacted]")
    expect(result.stdout).not.toContain(stack.vaultedToken)
    expect(result.stdout).not.toContain(Buffer.from(`x-access-token:${stack.vaultedToken}`).toString("base64"))
    expectVaultedOnly(stack.github.since(mark))
  })

  it("15. a merge whose head fails CI asks with the failing checks marked, and the person denies it", async () => {
    const pr = pullRequests.failingChecks
    const mark = stack.github.requests.length
    const merging = stack.agent.gh(mergePinned(pr))
    const approval = await nextApproval()
    const checks = checksFact(approval.intent)
    expect(checks?.value).toBe("failure")
    expect(checks?.label).toContain(pr.headRefOid.slice(0, 7))
    expect(checks !== undefined && factNeedsAttention(checks)).toBe(true)

    await denyApproval(stack.browser, approval.id)
    const result = await merging
    expect(result.code).not.toBe(0)
    expect(stack.github.mutations("mergePullRequest", mark)).toHaveLength(0)
    expectVaultedOnly(stack.github.since(mark))
  })

  it("16. a dispatch shows its workflow file and every input, goes out once approved, and other inputs ask again", async () => {
    const path = `/repos/${repo}/actions/workflows/${dispatchWorkflow}/dispatches`
    const dispatch = (dryRun: string) =>
      stack.agent.gh(["api", "-X", "POST", path.slice(1), "-f", `ref=${defaultBranch}`, "-f", `inputs[dry_run]=${dryRun}`, "-f", "inputs[version]=1.2"])
    const mark = stack.github.requests.length
    const dispatches = () => stack.github.since(mark).filter((r) => r.method === "POST" && r.path === path)
    const dispatching = dispatch("true")
    const approval = await nextApproval()
    const facts = Result.getOrThrow(parseIntent(approval.intent)).facts.map((fact) => [fact.label, fact.value])
    expect(facts).toEqual(
      expect.arrayContaining([
        [`Run on ${defaultBranch}: workflow file`, `.github/workflows/${dispatchWorkflow}`],
        [`Run on ${defaultBranch}: input dry_run`, "true"],
        [`Run on ${defaultBranch}: input version`, "1.2"],
      ]),
    )
    expect(dispatches()).toHaveLength(0)

    await approveOnce(stack.browser, stack.phone, approval.id)
    const result = await dispatching
    expect(result.code, result.stderr).toBe(0)
    expect(dispatches()).toHaveLength(1)
    expect(JSON.parse(dispatches()[0]?.body.toString() ?? "")).toEqual({
      ref: defaultBranch,
      inputs: { dry_run: "true", version: "1.2" },
    })

    // Other inputs are another request: they ask again, and the person denies them.
    const other = dispatch("false")
    const second = await nextApproval()
    expect(second.id).not.toBe(approval.id)
    expect(Result.getOrThrow(parseIntent(second.intent)).facts.map((fact) => [fact.label, fact.value])).toContainEqual([
      `Run on ${defaultBranch}: input dry_run`,
      "false",
    ])
    await denyApproval(stack.browser, second.id)
    expect((await other).code).not.toBe(0)
    expect(dispatches()).toHaveLength(1)
    expectVaultedOnly(stack.github.since(mark))
  })

  it("17. a held command the harness kills never runs: approving it lets the one retry through", { timeout: 300_000 }, async () => {
    const pr = pullRequests.killedMention
    const body = "@claude the flaky widget test fails again, please look"
    const comment = ["pr", "comment", String(pr.number), "-R", repo, "--body", body]
    const mark = stack.github.requests.length
    const killed = stack.agent.ghKilledAfter(5, comment)
    const approval = await nextApproval()
    // The page shows the text the bot reads (persona-02 §1).
    expect(Result.getOrThrow(parseIntent(approval.intent)).agentText).toContainEqual({
      key: "chatops:comment:bot-text",
      label: "Comment a bot reads",
      text: body,
    })
    expect(approval.waiting).toBe(true)
    expect((await killed).code).toBe(124)

    // gh's connection closed, so the proxy process aborts the authorize call (proxy D120) and scro stops holding.
    const stopped = await waitFor("the hold to end", 30_000, async () => {
      const detail = await approvalDetail(stack.browser, approval.id)
      return detail.waiting ? undefined : detail
    })
    expect(stopped.status).toBe("pending")
    await approveOnce(stack.browser, stack.phone, approval.id)
    const approved = await approvalDetail(stack.browser, approval.id)
    expect(approved.status).toBe("approved")
    expect(approvalStatus(approved).text).toBe("Approved. The agent has 15 minutes to send it; Now lists it until then, with End.")
    expect(stack.github.mutations("addComment", mark)).toHaveLength(0)

    const retry = await stack.agent.gh(comment)
    expect(retry.code, retry.stderr).toBe(0)
    expect(stack.github.mutations("addComment", mark)).toHaveLength(1)
    expect((await approvalDetail(stack.browser, approval.id)).status).toBe("consumed")
    expectVaultedOnly(stack.github.since(mark))
  })

  it(
    "18. a dispatch is pinned to the commit its ref had: a push after the approval denies the retry (spar-10 §1a)",
    { timeout: 300_000 },
    async () => {
      // Version 2 lets a dispatch on e2e-staging ask, as a rule naming the ref does (D195).
      const staging = "e2e-staging"
      const defaults = defaultPolicy([owner])
      const rule = { action: "workflow.dispatch", repo, when: { ref: staging }, mode: "ask" } as const
      expect(await signPolicy(stack.browser, stack.phone, 1, { ...defaults, rules: [...defaults.rules, rule] })).toBe(2)

      const work = join(stack.agent.home, "widgets-staging")
      expect((await stack.agent.git(["clone", "--quiet", `https://github.com/${repo}.git`, work])).code).toBe(0)
      // Pushing to a branch other than the default one asks nothing: the agent moves the ref at will.
      const pushCommit = async (file: string) => {
        writeFileSync(join(work, file), `${file}\n`)
        expect((await stack.agent.git(["-C", work, "add", file])).code).toBe(0)
        expect((await stack.agent.git(["-C", work, "commit", "--quiet", "-m", `Add ${file}`])).code).toBe(0)
        const pushed = await stack.agent.git(["-C", work, "push", "--quiet", "origin", `HEAD:refs/heads/${staging}`])
        expect(pushed.code, pushed.stderr).toBe(0)
        return (await stack.agent.git(["-C", work, "rev-parse", "HEAD"])).stdout.trim()
      }
      const shown = await pushCommit("staging.md")

      const path = `/repos/${repo}/actions/workflows/${dispatchWorkflow}/dispatches`
      const dispatch = ["api", "-X", "POST", path.slice(1), "-f", `ref=${staging}`]
      const mark = stack.github.requests.length
      const dispatches = () => stack.github.since(mark).filter((r) => r.method === "POST" && r.path === path)
      const killed = stack.agent.ghKilledAfter(5, dispatch)
      const approval = await nextApproval()
      expect(factsOf(approval.intent)).toMatchObject({ head: shown })
      expect(approval.grantCap).toBeNull()
      expect((await killed).code).toBe(124)
      await waitFor("the hold to end", 30_000, async () =>
        (await approvalDetail(stack.browser, approval.id)).waiting ? undefined : true,
      )
      await approveOnce(stack.browser, stack.phone, approval.id)

      const moved = await pushCommit("staging-2.md")
      expect(moved).not.toBe(shown)
      const retry = await stack.agent.gh(dispatch)
      expect(retry.code).not.toBe(0)
      expect(retry.stderr).toContain("HTTP 409")
      expect(retry.stderr).toContain("scro: denied the request: it no longer does what was approved")
      expect(dispatches()).toHaveLength(0)
      expect((await approvalDetail(stack.browser, approval.id)).status).toBe("expired")
      expectVaultedOnly(stack.github.since(mark))
    },
  )

  it("19. an approved git push rides the retry from another shell, whose body differs (C199)", { timeout: 300_000 }, async () => {
    const work = join(stack.agent.home, "widgets-retry")
    expect((await stack.agent.git(["clone", "--quiet", `https://github.com/${repo}.git`, work])).code).toBe(0)
    writeFileSync(join(work, "colors.md"), "red, blue\n")
    expect((await stack.agent.git(["-C", work, "add", "colors.md"])).code).toBe(0)
    expect((await stack.agent.git(["-C", work, "commit", "--quiet", "-m", "Document widget colors"])).code).toBe(0)
    const head = (await stack.agent.git(["-C", work, "rev-parse", "HEAD"])).stdout.trim()
    const bare = join(stack.github.gitRoot, `${repo}.git`)
    // GitHub gets the commit on a feature branch first, so the default-branch push asks with its changes.
    const feature = await stack.agent.git(["-C", work, "push", "--quiet", "origin", "HEAD:refs/heads/e2e-retry"])
    expect(feature.code, feature.stderr).toBe(0)
    const mark = stack.github.requests.length
    const pushes = () => stack.github.since(mark).filter((r) => r.host === "github.com" && r.path.endsWith("/git-receive-pack"))
    const toDefault = `HEAD:refs/heads/${defaultBranch}`
    // The ref update git writes, with its capabilities after the NUL that GIT_TRACE_PACKET prints as \0.
    const traced = { GIT_TRACE_PACKET: "1" }
    const updateLine = (stderr: string) =>
      stderr.split("\n").find((line) => line.includes("> ") && line.includes(` ${head} refs/heads/${defaultBranch}\\0`))

    const killed = stack.agent.gitKilledAfter(5, ["-C", work, "push", "--quiet", "origin", toDefault], traced)
    const approval = await nextApproval()
    const first = await killed
    expect(first.code).toBe(124)
    await waitFor("the hold to end", 30_000, async () => ((await approvalDetail(stack.browser, approval.id)).waiting ? undefined : true))
    await approveOnce(stack.browser, stack.phone, approval.id)
    expect(pushes()).toHaveLength(0)

    // Another shell shows progress, so git leaves `quiet` out and the body differs.
    const retry = await stack.agent.git(["-C", work, "push", "--progress", "origin", toDefault], traced)
    expect(retry.code, retry.stderr).toBe(0)
    expect(updateLine(first.stderr)).toContain("quiet")
    expect(updateLine(retry.stderr)).toBeDefined()
    expect(updateLine(retry.stderr)).not.toContain("quiet")
    expect(await revParse(bare, `refs/heads/${defaultBranch}`)).toBe(head)
    expect(pushes()).toHaveLength(1)
    expect((await approvalDetail(stack.browser, approval.id)).status).toBe("consumed")
    expectVaultedOnly(stack.github.since(mark))
  })

  it("20. git: a new release/* branch's first push offers no grant, its next push only an exact branch grant that lets a follow-up commit through (C-github-grant-scoping, C-grants-cover-their-request)", async () => {
    const work = join(stack.agent.home, "widgets-release")
    expect((await stack.agent.git(["clone", "--quiet", `https://github.com/${repo}.git`, work])).code).toBe(0)
    const bare = join(stack.github.gitRoot, `${repo}.git`)
    writeFileSync(join(work, "notes.md"), "Release notes\n")
    expect((await stack.agent.git(["-C", work, "add", "notes.md"])).code).toBe(0)
    expect((await stack.agent.git(["-C", work, "commit", "--quiet", "-m", "Add release notes"])).code).toBe(0)
    const head = (await stack.agent.git(["-C", work, "rev-parse", "HEAD"])).stdout.trim()
    const mark = stack.github.requests.length
    const pushes = () => stack.github.since(mark).filter((r) => r.host === "github.com" && r.path.endsWith("/git-receive-pack"))
    const pushTo = (branch: string) => stack.agent.git(["-C", work, "push", "--quiet", "origin", `HEAD:refs/heads/${branch}`])

    // GitHub has no release/e2e to compare with yet, so scro cannot tell whether this push changes a sensitive path.
    const creating = pushTo("release/e2e")
    const creation = await nextApproval()
    expect((await approvalDetail(stack.browser, creation.id)).grantWidths).toEqual([])
    await approveOnce(stack.browser, stack.phone, creation.id)
    const created = await creating
    expect(created.code, created.stderr).toBe(0)
    expect(await revParse(bare, "refs/heads/release/e2e")).toBe(head)

    /** Commits `file` and pushes it to a feature branch first, so GitHub can compare release/e2e with it for sensitive paths. */
    const stage = async (file: string) => {
      writeFileSync(join(work, file), "More release notes\n")
      expect((await stack.agent.git(["-C", work, "add", file])).code).toBe(0)
      expect((await stack.agent.git(["-C", work, "commit", "--quiet", "-m", `Add ${file}`])).code).toBe(0)
      const staged = await pushTo("e2e-release-stage")
      expect(staged.code, staged.stderr).toBe(0)
      return (await stack.agent.git(["-C", work, "rev-parse", "HEAD"])).stdout.trim()
    }

    const head2 = await stage("notes-2.md")
    const before = pushes().length
    const pushing = pushTo("release/e2e")
    const approval = await nextApproval()
    const intent = Result.getOrThrow(parseIntent(approval.intent))
    expect(intent.actions.map((a) => [a.action, a.mode, a.targets.branch])).toEqual([["git.push", "ask", "release/e2e"]])
    expect((await approvalDetail(stack.browser, approval.id)).grantWidths).toEqual(["exact"])
    expect(pushes()).toHaveLength(before)
    await approveOnce(stack.browser, stack.phone, approval.id, { width: "exact", limit: { minutes: 60, uses: 10 } })
    const first = await pushing
    expect(first.code, first.stderr).toBe(0)
    expect(await revParse(bare, "refs/heads/release/e2e")).toBe(head2)
    expect((await approvalDetail(stack.browser, approval.id)).grant?.text).toBe(
      `git.push in ${repo}: branch release/e2e; still asks: force pushes, pushes that change CI, build or dependency files`,
    )

    const head3 = await stage("notes-3.md")
    const next = await pushTo("release/e2e")
    expect(next.code, next.stderr).toBe(0)
    expect(await revParse(bare, "refs/heads/release/e2e")).toBe(head3)
    expect(pushes()).toHaveLength(5)
    expectVaultedOnly(stack.github.since(mark))
  })

  it("21. git: a push whose pack is over http.postBuffer (1 MiB) sends git's probe first, then the pack, and lands (C298)", async () => {
    const work = join(stack.agent.home, "widgets-large")
    expect((await stack.agent.git(["clone", "--quiet", `https://github.com/${repo}.git`, work])).code).toBe(0)
    // Random bytes do not compress, so the pack is larger than git's default http.postBuffer of 1 MiB.
    writeFileSync(join(work, "large.bin"), randomBytes(3 * 1024 * 1024))
    expect((await stack.agent.git(["-C", work, "add", "large.bin"])).code).toBe(0)
    expect((await stack.agent.git(["-C", work, "commit", "--quiet", "-m", "Add a large file"])).code).toBe(0)
    const head = (await stack.agent.git(["-C", work, "rev-parse", "HEAD"])).stdout.trim()
    const bare = join(stack.github.gitRoot, `${repo}.git`)
    const mark = stack.github.requests.length

    const pushed = await stack.agent.git(["-C", work, "push", "--quiet", "origin", "HEAD:refs/heads/e2e-large"])
    expect(pushed.code, pushed.stderr).toBe(0)
    expect(await revParse(bare, "refs/heads/e2e-large")).toBe(head)
    const pushes = stack.github.since(mark).filter((r) => r.host === "github.com" && r.path.endsWith("/git-receive-pack"))
    // git's probe is the flush packet alone; the pack follows in a request of its own.
    expect(pushes.map((r) => (r.body.length === 4 ? r.body.toString() : "pack"))).toEqual(["0000", "pack"])
    expect(pushes[1]?.body.length ?? 0).toBeGreaterThan(3 * 1024 * 1024)
    expectVaultedOnly(stack.github.since(mark))
  })

  it("22. a proxy restart with a pending approval loses nothing", { timeout: 900_000 }, async () => {
    const pr = pullRequests.restartMerge
    const approvalIn = (stderr: string) => /is waiting for approval[\s\S]*?\(approval (apr_[A-Za-z0-9_-]+)\)/.exec(stderr)?.[1]
    const pendingOfAgent = async (target: Stack) => {
      const listed = await target.agent.scro(["approvals", "--pending", "--json"])
      expect(listed.code, listed.stderr).toBe(0)
      return Schema.decodeUnknownSync(Schema.fromJsonString(AgentApprovals))(listed.stdout).approvals.map((a) => a.id)
    }
    const waitOutHold = async (target: Stack) => {
      const held = await target.agent.gh(mergePinned(pr))
      expect(held.code).not.toBe(0)
      const id = approvalIn(held.stderr)
      expect(id, held.stderr).toBeDefined()
      return id ?? ""
    }
    const interruptHold = async (target: Stack, seen: Set<string>) => {
      const killed = target.agent.ghKilledAfter(5, mergePinned(pr))
      const { id } = await waitForNewApproval(target.browser, seen)
      seen.add(id)
      expect((await killed).code).toBe(124)
      expect(await pendingOfAgent(target)).toContain(id)
      return id
    }
    const restartExpiration = (target: Stack, id: string) => waitFor("the restart check", 30_000, async () => {
      const detail = await approvalDetail(target.browser, id)
      return detail.status === "expired" ? detail : undefined
    })
    const verifyApprovalOutput = async () => {
      // Use an isolated stack for the full hold so it can run during the restart lifecycle.
      const target = await Stack.start()
      let passed = false
      try {
        const pending = await interruptHold(target, new Set())
        await target.restartProxy()
        await new VaultActions(target).unlockVault()
        expect((await restartExpiration(target, pending)).expiredBy).toBe("restart")

        const mark = target.github.requests.length
        const next = await waitOutHold(target)
        expect(next).not.toBe(pending)
        expect(await pendingOfAgent(target)).toEqual([next])
        expect(target.github.mutations("mergePullRequest", mark)).toHaveLength(0)
        await approveOnce(target.browser, target.phone, next)
        const go = await target.agent.scro(["wait", next])
        expect(go.code, go.stderr).toBe(0)

        const merged = await target.agent.gh(mergePinned(pr))
        expect(merged.code, merged.stderr).toBe(0)
        expect(target.github.mutations("mergePullRequest", mark)).toHaveLength(1)
        expectVaultedOnly(target.github.since(mark))
        expect((await approvalDetail(target.browser, next)).status).toBe("consumed")
        passed = true
      } finally {
        if (!passed) console.error(`scratch directory: ${target.dir}\n${target.logTail()}`)
        await target.stop(!passed || process.env["E2E_KEEP"] === "1")
      }
    }
    const verifyRestartLifecycle = async () => {
      const vault = new VaultActions(stack)
      const scroWait = (id: string) => {
        const state = { done: false }
        const result = stack.agent.scro(["wait", id, "--timeout", "5m"], 330_000).finally(() => {
          state.done = true
        })
        return { result, state }
      }
      const history = async () => (await stack.browser.get("/api/activity", ActivityReply)).history

      // 1. The pinned merge asks, and its hold runs out.
      let mark = stack.github.requests.length
      let pending = await waitOutHold(stack)
      handled.add(pending)
      expect(stack.github.mutations("mergePullRequest", mark)).toHaveLength(0)

      for (const restart of ["proxy", "proxy twice", "gate"] as const) {
        // 2. The agent waits on the approval.
        const waiting = scroWait(pending)
        await new Promise((resolve) => setTimeout(resolve, 3_000))
        expect(waiting.state.done).toBe(false)

        // 3. scro restarts.
        if (restart === "gate") {
          await stack.restartGate()
          expect((await stack.vaultState()).vault).toBe("unlocked")
        } else {
          await stack.restartProxy()
          if (restart === "proxy twice") await stack.restartProxy()
          const state = await stack.vaultState()
          expect([state.vault, state.locked_by]).toEqual(["locked", "start"])
          const before = stack.github.requests.length
          const refused = await stack.agent.gh(mergePinned(pr))
          expect(refused.code).not.toBe(0)
          expect(refused.stderr).toContain("scro: vault locked: scro restarted")
          expect(stack.github.since(before)).toHaveLength(0)
        }

        // 4. scro wait waits through it.
        await new Promise((resolve) => setTimeout(resolve, 2_000))
        expect(waiting.state.done).toBe(false)

        mark = stack.github.requests.length
        if (restart === "gate") {
          // The proxy process kept the request record, so the restart check, at the start and a poll later, keeps the
          // approval, and the person approves it.
          await new Promise((resolve) => setTimeout(resolve, 16_000))
          expect((await approvalDetail(stack.browser, pending)).status).toBe("pending")
          await approveOnce(stack.browser, stack.phone, pending)
          const approved = await waiting.result
          expect(approved.code, approved.stderr).toBe(0)
        } else {
          // 5. The person unlocks.
          await vault.unlockVault()

          // 6. Within one poll the restart check ends the approval, and both sides read why.
          const ended = await restartExpiration(stack, pending)
          expect(ended.expiredBy).toBe("restart")
          expect(approvalStatus(ended).text).toBe(
            "Ended: scro restarted before you decided, so it no longer has the request. The agent's next try asks again.",
          )
          expect((await history()).find((item) => item.id === pending)?.outcome).toBe("expired-by-restart")
          const exited = await waiting.result
          expect(exited.code, exited.stderr).toBe(4)
          expect(exited.stdout).toContain("expired: scro restarted before the person decided")
          expect(exited.stderr).toContain("scro vault wait waits for it")

          // The agent sends it again, the person approves the new approval, and scro wait says go.
          const next = await interruptHold(stack, handled)
          expect(next).not.toBe(pending)
          await approveOnce(stack.browser, stack.phone, next)
          const go = await stack.agent.scro(["wait", next])
          expect(go.code, go.stderr).toBe(0)
        }

        // 7. The agent sends it again: one merge, with the vaulted credential; the next resend asks again.
        const merged = await stack.agent.gh(mergePinned(pr))
        expect(merged.code, merged.stderr).toBe(0)
        expect(stack.github.mutations("mergePullRequest", mark)).toHaveLength(1)
        expectVaultedOnly(stack.github.since(mark))
        if (restart === "gate") {
          const again = stack.agent.gh(mergePinned(pr))
          const asked = await nextApproval()
          await denyApproval(stack.browser, asked.id)
          expect((await again).stderr).toContain("the person denied")
        } else {
          pending = await interruptHold(stack, handled)
        }
        expect(stack.github.mutations("mergePullRequest", mark)).toHaveLength(1)
      }
    }

    const results = await Promise.allSettled([verifyRestartLifecycle(), verifyApprovalOutput()])
    const errors = results.flatMap((result) => result.status === "rejected" ? [result.reason] : [])
    if (errors.length > 0) throw new AggregateError(errors, "scenario 22 failed")
  })

  it("23. a vault lock while the gate holds a request leaves its approval to the next send", async () => {
    const pr = pullRequests.lockedMerge
    const vault = new VaultActions(stack)
    const mark = stack.github.requests.length
    const held = stack.agent.gh(mergePinned(pr))
    const approval = await nextApproval()

    // The lock ends the held request at once.
    await vault.lockVault()
    try {
      const refused = await held
      expect(refused.code).not.toBe(0)
      expect(refused.stderr).toContain("scro: vault locked: the person locked the vault")
    } finally {
      await vault.unlockVault()
    }
    expect((await approvalDetail(stack.browser, approval.id)).status).toBe("pending")

    // One tap lets the next send through.
    await approveOnce(stack.browser, stack.phone, approval.id)
    expect(stack.github.mutations("mergePullRequest", mark)).toHaveLength(0)
    const merged = await stack.agent.gh(mergePinned(pr))
    expect(merged.code, merged.stderr).toBe(0)
    expect(stack.github.mutations("mergePullRequest", mark)).toHaveLength(1)
    expectVaultedOnly(stack.github.since(mark))
  })

  it("upstream never saw the agent's placeholder through the proxy process", () => {
    expectVaultedOnly(stack.github.requests.filter((request) => !aroundBroker.has(request)))
  })
})
