/**
 * The PassRole member table's two tests (`gate/docs/design/aws-gate.md` §3,
 * "Passed roles"; 5b step 1).
 */
import { assert, describe, it } from "@effect/vitest"
import type { AwsServiceModel } from "./model"
import { awsModels } from "./models.gen"
import { passRoleWithoutEntry, staleRolePaths, unreviewedRoleMembers } from "./upkeep"

const changeOperation = (
  service: string,
  name: string,
  change: (model: AwsServiceModel) => AwsServiceModel,
): ReadonlyArray<AwsServiceModel> =>
  awsModels.map((m) => (m.serviceModel === service && m.operations.some((o) => o.name === name) ? change(m) : m))

describe("PassRole member table", () => {
  it("has an entry for every operation the service reference marks PassRole", () => {
    assert.deepStrictEqual(passRoleWithoutEntry(awsModels), [])
    const gained = changeOperation("s3", "PutBucketLogging", (m) => ({
      ...m,
      operations: m.operations.map((o) =>
        o.name === "PutBucketLogging" ? { ...o, iamActions: [...o.iamActions, "iam:PassRole"], passRole: true } : o,
      ),
    }))
    assert.deepStrictEqual(passRoleWithoutEntry(gained), ["s3.PutBucketLogging"])
  })

  it("places or reviews every string input member whose name contains role", () => {
    assert.deepStrictEqual(unreviewedRoleMembers(awsModels), [])
    assert.deepStrictEqual(staleRolePaths(awsModels), [])
    const planted = changeOperation("bedrock", "CreateGuardrail", (m) => {
      const op = m.operations.find((o) => o.name === "CreateGuardrail")
      const input = op?.input?.shape ?? ""
      const shape = m.shapes[input]
      return shape === undefined
        ? m
        : {
            ...m,
            shapes: {
              ...m.shapes,
              [input]: { ...shape, members: { ...shape.members, executionRoleArn: { shape: "String" } } },
              String: { type: "string" },
            },
          }
    })
    assert.deepStrictEqual(unreviewedRoleMembers(planted), ["bedrock.CreateGuardrail executionRoleArn"])
  })
})
