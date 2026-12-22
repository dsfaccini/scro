/**
 * The upkeep gate of the Google Workspace model data (`upkeep.ts`). A pin
 * bump that regenerates `models.gen.ts` fails here until every new method is
 * decided, every response that hands out a credential lands in a locked row,
 * and every new pair of templates that can match one request is reviewed.
 */
import { assert, describe, it } from "@effect/vitest"
import { workspaceActionNames, workspaceActions } from "./actions"
import { workspaceMethodAction } from "./method-actions"
import type { WorkspaceDocument, WorkspaceMethod } from "./model"
import { workspaceDocuments } from "./models.gen"
import { workspaceTemplateProblems } from "./read"
import {
  undecidedWorkspaceMethods,
  workspaceMarkersOutsideLockedRows,
  workspaceReviewedMarkers,
  workspaceReviewedOverlaps,
  workspaceTemplateOverlaps,
} from "./upkeep"

const withPlanted = (method: WorkspaceMethod): ReadonlyArray<WorkspaceDocument> =>
  workspaceDocuments.map((d) => (d.name === "drive.v3" ? { ...d, methods: [...d.methods, method] } : d))

const planted: WorkspaceMethod = { id: "drive.files.plant", httpMethod: "GET", template: "/drive/v3/files/plant" }

describe("Google Workspace model data", () => {
  it("covers the three documents at their pins", () => {
    assert.deepStrictEqual(
      workspaceDocuments.map((d) => `${d.name}@${d.revision} ${d.methods.length}`),
      ["gmail.v1@20261214 79", "drive.v3@20261215 64", "calendar.v3@20261216 38"],
    )
  })

  it("maps every method to exactly one action, in templates the matcher reads", () => {
    assert.deepStrictEqual(undecidedWorkspaceMethods(workspaceDocuments), [])
    assert.deepStrictEqual(workspaceTemplateProblems(), [])
    assert.deepStrictEqual(undecidedWorkspaceMethods(withPlanted(planted)), ["drive.files.plant"])
  })

  it("locks every method whose response hands out a credential, but the reviewed markers", () => {
    assert.deepStrictEqual(workspaceMarkersOutsideLockedRows(workspaceDocuments), [])
    const minting = { ...planted, id: "drive.files.get", responseMarkers: ["Minted.accessToken"] }
    assert.deepStrictEqual(workspaceMarkersOutsideLockedRows(withPlanted(minting)), ["drive.files.get Minted.accessToken"])
    const held = new Set(workspaceDocuments.flatMap((d) => d.methods.flatMap((m) => m.responseMarkers ?? [])))
    assert.deepStrictEqual(
      Object.keys(workspaceReviewedMarkers).filter((m) => !held.has(m)),
      [],
    )
  })

  it("reviews every pair of templates that can match one request", () => {
    assert.deepStrictEqual([...workspaceTemplateOverlaps(workspaceDocuments)].sort(), [...workspaceReviewedOverlaps].sort())
    assert.include(workspaceTemplateOverlaps(withPlanted(planted)), "drive.files.plant drive.files.get")
  })

  it("never lets a GET land in an action that writes, but the token mint", () => {
    const reads = new Set(["mail.read", "file.read", "event.read", "file.token_mint"])
    for (const { httpMethod, id } of workspaceDocuments.flatMap((d) => d.methods)) if (httpMethod === "GET") assert.isTrue(reads.has(workspaceMethodAction(id) ?? ""), id)
  })
})

describe("the action table", () => {
  it("locks what no rule may allow, and warns beside each action that reaches outside scro", () => {
    assert.deepStrictEqual(
      workspaceActionNames.filter((n) => workspaceActions[n].locked),
      ["mail.delegate_write", "file.token_mint", "calendar.clear"],
    )
    for (const name of workspaceActionNames) {
      const { locked, loophole, grantCap, capReason } = workspaceActions[name]
      if (locked) assert.isUndefined(loophole, name)
      assert.strictEqual(grantCap !== "none", capReason !== undefined, name)
    }
    assert.deepStrictEqual(workspaceActions["mail.send"].grantCap, { minutes: 60, uses: 20 })
  })
})
