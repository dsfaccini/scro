/**
 * Two owners through one credential group (proxy D106–D107): one
 * fine-grained token per owner, and scro picks which one each request goes
 * out with. Its own stack, on the same broker checkout as `scenarios.test.ts`.
 */
import { writeFileSync } from "node:fs"
import { join } from "node:path"
import { parseIntent } from "@scro/core/github"
import { Result } from "effect"
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest"
import { approveOnce, waitForNewApproval } from "./approver"
import type { UpstreamRequest } from "./fake-github/server"
import { defaultBranch, otherOwner, otherRepo, owner, pullRequests, repo } from "./fake-github/world"
import { Stack } from "./stack"

const ownerCredential = "github-e2e-owner"
const otherCredential = "github-e2e-org"

describe("two owners through one credential group", () => {
  let stack: Stack
  let failed = false

  beforeAll(async () => {
    stack = await Stack.start({
      credentialOwners: [
        { credential: ownerCredential, owner },
        { credential: otherCredential, owner: otherOwner },
      ],
      // gh asks for the signed-in user (`viewer`) before several commands: a read that names no owner.
      readCredential: ownerCredential,
    })
  })

  afterEach((context) => {
    if (context.task.result?.state !== "fail") return
    failed = true
    console.error(`scratch directory: ${stack.dir}\n${stack.logTail()}`)
  })

  afterAll(async () => {
    await stack?.stop(failed || process.env["E2E_KEEP"] === "1")
  })

  const tokenOf = (credential: string) => stack.vaultedTokens.get(credential)

  /** Every request upstream got since `mark` carried `credential`'s token. */
  const expectOnly = (requests: ReadonlyArray<UpstreamRequest>, credential: string) => {
    expect(requests.length).toBeGreaterThan(0)
    for (const request of requests) {
      expect(request.token, `${request.method} ${request.host}${request.path}`).toBe(tokenOf(credential))
    }
  }

  it("1. a read goes out with the token of the repo's owner", async () => {
    let mark = stack.github.requests.length
    const own = await stack.agent.gh(["api", `repos/${repo}`])
    expect(own.code, own.stderr).toBe(0)
    expectOnly(stack.github.since(mark), ownerCredential)

    mark = stack.github.requests.length
    const other = await stack.agent.gh(["api", `repos/${otherRepo}`])
    expect(other.code, other.stderr).toBe(0)
    expect(JSON.parse(other.stdout)).toMatchObject({ full_name: otherRepo })
    expectOnly(stack.github.since(mark), otherCredential)
  })

  it("2. on an owner no token covers, a write is denied naming the owner, and a read goes out with the read credential", async () => {
    let mark = stack.github.requests.length
    const write = await stack.agent.gh(["api", "-X", "POST", "repos/someone-else/tools/issues", "-f", "title=Hi"])
    expect(write.code).not.toBe(0)
    expect(write.stderr).toContain("scro: no GitHub token is mapped to owner someone-else")
    expect(write.stderr).toContain("this action is not available through scro for someone-else")
    expect(stack.github.since(mark)).toHaveLength(0)

    mark = stack.github.requests.length
    const read = await stack.agent.gh(["api", "repos/someone-else/tools"])
    expect(read.stderr).toContain("Not Found (HTTP 404)")
    expectOnly(stack.github.since(mark), ownerCredential)
  })

  it("3. gh pr comment, its GraphQL lookups included, goes out with the owner's token", async () => {
    const pr = pullRequests.comment
    const mark = stack.github.requests.length
    const result = await stack.agent.gh(["pr", "comment", String(pr.number), "-R", repo, "--body", "Two owners."])
    expect(result.code, result.stderr).toBe(0)
    expect(stack.github.mutations("addComment", mark)).toHaveLength(1)
    expectOnly(stack.github.since(mark), ownerCredential)
  })

  it("4. a held merge shows its token on the approval page, and goes out with it once approved", async () => {
    const pr = pullRequests.heldMerge
    const mark = stack.github.requests.length
    const merging = stack.agent.gh(["pr", "merge", String(pr.number), "-R", repo, "--merge", "--match-head-commit", pr.headRefOid])
    const approval = await waitForNewApproval(stack.browser, new Set())
    const intent = Result.getOrThrow(parseIntent(approval.intent))
    expect(intent.version === 1 ? undefined : intent.credential).toEqual({ id: ownerCredential, owner })
    // The approver and the agent both run on this machine's loopback, an address one machine has (spar-07 H6, persona-02 §3).
    expect(approval.sameAddressAsAgent).toBe("host")
    await approveOnce(stack.browser, stack.phone, approval.id)
    const result = await merging
    expect(result.code, result.stderr).toBe(0)
    expect(stack.github.mutations("mergePullRequest", mark)).toHaveLength(1)
    expectOnly(stack.github.since(mark), ownerCredential)
  })

  it("5. gh prints a GraphQL deny's reason", async () => {
    const pr = pullRequests.unpinnedMerge
    const mark = stack.github.requests.length
    const result = await stack.agent.gh(["pr", "merge", String(pr.number), "-R", repo, "--merge"])
    expect(result.code).not.toBe(0)
    expect(result.stderr).toContain("GraphQL: scro: denied POST /graphql: mergePullRequest must pin the PR head SHA")
    expect(result.stderr).not.toContain("403")
    expect(stack.github.mutations("mergePullRequest", mark)).toHaveLength(0)
  })

  it("6. git prints a denied push as a remote rejection with scro's reason", async () => {
    const work = join(stack.agent.home, "widgets")
    const clone = await stack.agent.git(["clone", "--quiet", `https://github.com/${repo}.git`, work])
    expect(clone.code, clone.stderr).toBe(0)
    writeFileSync(join(work, "owners.md"), "two\n")
    expect((await stack.agent.git(["-C", work, "add", "owners.md"])).code).toBe(0)
    expect((await stack.agent.git(["-C", work, "commit", "--quiet", "-m", "Two owners"])).code).toBe(0)
    const head = (await stack.agent.git(["-C", work, "rev-parse", "HEAD"])).stdout.trim()
    const mark = stack.github.requests.length
    const result = await stack.agent.git(["-C", work, "push", "origin", `HEAD:refs/heads/${defaultBranch}`])
    expect(result.code).not.toBe(0)
    expect(result.stderr).toContain(
      `! [remote rejected] HEAD -> ${defaultBranch} (scro: denied git.push on ${repo} branch ${defaultBranch}: GitHub does not have commit ${head}`,
    )
    expect(stack.github.since(mark).filter((r) => r.path.endsWith("/git-receive-pack"))).toHaveLength(0)
    expectOnly(stack.github.since(mark), ownerCredential)
  })

  it("7. scro whoami passes the proxy process's agent signature, which carries the agent's address", async () => {
    const result = await stack.agent.scro(["whoami", "--json"])
    expect(result.code, result.stderr).toBe(0)
    expect(JSON.parse(result.stdout)).toMatchObject({ agentId: "e2e-agent", policyVersion: 1 })
  })
})
