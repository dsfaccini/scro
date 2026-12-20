import { AgentApprovals } from "@scro/core/github"
import { Schema } from "effect"
import { afterAll, afterEach, beforeAll, expect, it } from "vitest"
import { approveOnce, denyApproval, waitForNewApproval } from "./approver"
import { repo } from "./fake-github/world"
import { Stack } from "./stack"

let stack: Stack
const seen = new Set<string>()
const color = "336699"
const path = `/repos/${repo}/labels`

beforeAll(async () => {
  stack = await Stack.start()
})

afterEach((context) => {
  if (context.task.result?.state === "fail" && stack !== undefined) console.error(stack.logTail())
})

afterAll(async () => {
  await stack?.stop(false)
})

const createLabel = (name: string) => stack.agent.gh(["label", "create", name, "-R", repo, "--color", color])
const writes = (since: number) => stack.github.since(since).filter((r) =>
  r.host === "api.github.com" && r.method === "POST" && r.path === path)

const nextApproval = async (name: string) => {
  const approval = await waitForNewApproval(stack.browser, seen)
  expect(approval.intent).toContain("label.manage")
  expect(approval.intent).toContain(name)
  seen.add(approval.id)
  const listed = await stack.agent.scro(["approval", "list", "--pending", "--json"])
  expect(listed.code, listed.stderr).toBe(0)
  const pending = Schema.decodeUnknownSync(Schema.fromJsonString(AgentApprovals))(listed.stdout)
  expect(pending.approvals.map((item) => item.id)).toContain(approval.id)
  return approval
}

const expectWrite = (since: number, name: string) => {
  const requests = writes(since)
  expect(requests).toHaveLength(1)
  expect(requests[0]?.headers["authorization"]).toBe(`token ${stack.vaultedToken}`)
  expect(JSON.parse(requests[0]?.body.toString() ?? "null")).toEqual({ name, color, description: "" })
}

it("gh label create forwards one exact write after the held approval", async () => {
  const name = "scro-first-approval"
  const mark = stack.github.requests.length
  const creating = createLabel(name)
  const approval = await nextApproval(name)
  expect(writes(mark)).toHaveLength(0)
  await approveOnce(stack.browser, stack.phone, approval.id)
  const created = await creating
  expect(created.code, created.stderr).toBe(0)
  expectWrite(mark, name)
})

it("gh label create retries once after late approval and asks again after consumption", async () => {
  const name = "scro-first-approval-late"
  const mark = stack.github.requests.length
  const held = createLabel(name)
  const approval = await nextApproval(name)
  expect(writes(mark)).toHaveLength(0)
  const expired = await held
  expect(expired.code).not.toBe(0)
  expect(expired.stderr).toContain("is waiting for approval")
  expect(expired.stderr).toContain(`${stack.origin}/approvals/${approval.id}`)
  expect(writes(mark)).toHaveLength(0)

  await approveOnce(stack.browser, stack.phone, approval.id)
  const waited = await stack.agent.scro(["approval", "wait", approval.id])
  expect(waited.code, waited.stderr).toBe(0)
  expect(writes(mark)).toHaveLength(0)
  const retried = await createLabel(name)
  expect(retried.code, retried.stderr).toBe(0)
  expectWrite(mark, name)

  const again = createLabel(name)
  const second = await nextApproval(name)
  expect(second.id).not.toBe(approval.id)
  expect(writes(mark)).toHaveLength(1)
  await denyApproval(stack.browser, second.id)
  const refused = await again
  expect(refused.code).not.toBe(0)
  expect(refused.stderr).toContain("the person denied")
  expectWrite(mark, name)
})
