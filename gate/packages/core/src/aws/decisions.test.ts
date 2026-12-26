/**
 * The upkeep gate of the AWS model data (`gate/docs/design/aws-gate.md` §3,
 * "Upkeep"; 5b step 1). A pin bump that regenerates `models.gen.ts` fails here
 * until every operation it adds or changes is decided, permission management
 * lands in a policy row, and every `sensitive` member is reviewed. The planted
 * cases show each rule fails when it should.
 */
import { assert, describe, it } from "@effect/vitest"
import headersFile from "../../../../../proxy/docs/testdata/aws_headers.json"
import floorFile from "../../../../../proxy/docs/testdata/aws_floor.json"
import { awsActions } from "./actions"
import type { AwsOperation, AwsServiceModel, ServiceModelName } from "./model"
import { serviceModelNames } from "./model"
import { awsModels, botocoreVersion } from "./models.gen"
import { operationActions } from "./operation-actions"
import { declaredHeaders, floor } from "./shared-files"
import {
  levelChanges,
  lists,
  permissionManagementOutsidePolicyRows,
  protocolChanges,
  readOutsideListOrRead,
  removedOperations,
  secretHeadersOffList,
  secretOutputsOutsideRows,
  staleNotSecret,
  staleSecretInputs,
  undecidedOperations,
  unreviewedSensitiveMembers,
} from "./upkeep"

const withService = (
  service: ServiceModelName,
  change: (model: AwsServiceModel) => AwsServiceModel,
): ReadonlyArray<AwsServiceModel> => awsModels.map((m) => (m.serviceModel === service ? change(m) : m))

const planted: AwsOperation = {
  name: "PutPlantedPolicy",
  http: { method: "POST", requestUri: "/" },
  iamActions: ["ssm:PutPlantedPolicy"],
  passRole: false,
  sensitive: { input: {}, output: {} },
}

const withPlanted = withService("ssm", (m) => ({
  ...m,
  accessLevels: { ...m.accessLevels, "ssm:PutPlantedPolicy": "Permissions management" },
  operations: [...m.operations, planted],
}))

describe("AWS model data", () => {
  it("covers the nine service models at the pin", () => {
    assert.strictEqual(botocoreVersion, "1.45.8")
    assert.deepStrictEqual(
      awsModels.map((m) => m.serviceModel),
      serviceModelNames,
    )
    assert.strictEqual(
      awsModels.reduce((n, m) => n + m.operations.length, 0),
      1563,
    )
  })

  it("decides every operation, and no entry names an operation the models lack", () => {
    assert.deepStrictEqual(undecidedOperations(awsModels), [])
    assert.deepStrictEqual(removedOperations(awsModels), [])
  })

  it("fails on a planted new operation", () => {
    assert.deepStrictEqual(undecidedOperations(withPlanted), ["ssm.PutPlantedPolicy"])
  })

  it("decided each operation at its current access levels", () => {
    assert.deepStrictEqual(levelChanges(awsModels), [])
    const changed = withService("sts", (m) => ({
      ...m,
      accessLevels: { ...m.accessLevels, "sts:GetCallerIdentity": "Write" },
    }))
    assert.deepStrictEqual(levelChanges(changed), ["sts.GetCallerIdentity: decided at R, now W"])
  })

  it("keeps read to List and Read operations", () => {
    assert.deepStrictEqual(readOutsideListOrRead(awsModels), [])
  })

  it("decided each service at its current protocols", () => {
    assert.deepStrictEqual(protocolChanges(awsModels), [])
    const changed = withService("ssm", (m) => ({ ...m, protocols: ["json", "smithy-rpc-v2-cbor"] }))
    assert.deepStrictEqual(protocolChanges(changed).length, 1)
  })

  describe("permission management lands in a policy row", () => {
    it("holds at the pin", () => {
      assert.deepStrictEqual(permissionManagementOutsidePolicyRows(awsModels), [])
    })

    it("fails on a planted permission-management operation outside a policy row", () => {
      const decided = {
        ...lists,
        operationActions: {
          ...lists.operationActions,
          ssm: { ...lists.operationActions.ssm, PutPlantedPolicy: ["write.other", "P"] as const },
        },
      }
      assert.deepStrictEqual(undecidedOperations(withPlanted, decided), [])
      assert.deepStrictEqual(permissionManagementOutsidePolicyRows(withPlanted, decided), [
        "ssm.PutPlantedPolicy in write.other",
      ])
      const policy = {
        ...decided,
        operationActions: {
          ...decided.operationActions,
          ssm: { ...decided.operationActions.ssm, PutPlantedPolicy: ["ssm.policy_write", "P"] as const },
        },
      }
      assert.deepStrictEqual(permissionManagementOutsidePolicyRows(withPlanted, policy), [])
    })
  })

  describe("secret members", () => {
    it("reviews every sensitive member", () => {
      assert.deepStrictEqual(unreviewedSensitiveMembers(awsModels), [])
      assert.deepStrictEqual(staleNotSecret(awsModels), [])
      assert.deepStrictEqual(staleSecretInputs(awsModels), [])
    })

    it("fails on a planted sensitive member", () => {
      const changed = withService("iam", (m) => ({
        ...m,
        operations: m.operations.map((o) =>
          o.name === "GetUser" ? { ...o, sensitive: { ...o.sensitive, output: { PlantedSecret: ["User.Planted"] } } } : o,
        ),
      }))
      assert.deepStrictEqual(unreviewedSensitiveMembers(changed), ["iam.GetUser output User.Planted (PlantedSecret)"])
    })

    it("lists a secret header on every operation that carries it", () => {
      assert.deepStrictEqual(secretHeadersOffList(awsModels), [])
    })

    it("puts every operation with a secret output in a row of §2", () => {
      assert.deepStrictEqual(secretOutputsOutsideRows(awsModels), [])
      const asRead = {
        ...lists,
        operationActions: {
          ...lists.operationActions,
          sts: { ...lists.operationActions.sts, GetSessionToken: ["read", "R"] as const },
        },
      }
      assert.deepStrictEqual(secretOutputsOutsideRows(awsModels, asRead), ["sts.GetSessionToken"])
    })
  })

  describe("shared files", () => {
    it("aws_headers.json is what the models and the secret-member list give", () => {
      assert.deepStrictEqual(headersFile, declaredHeaders(botocoreVersion, awsModels))
      assert.strictEqual(headersFile.names.length, 84)
      assert.deepStrictEqual(headersFile.prefixes, ["x-amz-meta-"])
      for (const secret of ["x-amz-mfa", "x-amz-bucket-object-lock-token", "x-amz-server-side-encryption-customer-key"]) {
        assert.isFalse(headersFile.names.includes(secret), secret)
      }
      assert.isTrue(headersFile.names.includes("x-amz-server-side-encryption-aws-kms-key-id"))
    })

    it("aws_floor.json is what the action table and the secret-member list give", () => {
      assert.deepStrictEqual(floorFile, floor(botocoreVersion, awsModels))
      // proxy/docs/design/aws-proxy.md §8.
      assert.deepStrictEqual(floorFile.mint_guard.markers, [
        "ActivationCode",
        "Base32StringSeed",
        "Certificate",
        "ContextAssertion",
        "QRCodePNG",
        "SecretAccessKey",
        "ServiceCredentialSecret",
        "ServicePassword",
        "SessionToken",
        "WebIdentityToken",
      ])
      assert.isFalse(floorFile.mint_guard.markers.includes("TokenValue"))
      // proxy/docs/design/aws-proxy.md §9.
      for (const op of [
        "secretsmanager:GetSecretValue",
        "secretsmanager:BatchGetSecretValue",
        "secretsmanager:GetRandomPassword",
        "ssm:GetParameter",
        "ssm:GetParameters",
        "ssm:GetParametersByPath",
        "ssm:GetParameterHistory",
        "ssm:GetCommandInvocation",
        "ssm:ListCommandInvocations",
        "ssm:GetDocument",
        "ssm:GetAccessToken",
        "ssm:GetDeployablePatchSnapshotForInstance",
        "sts:GetSessionToken",
        "sts:GetFederationToken",
        "sts:GetDelegatedAccessToken",
        "sts:GetWebIdentityToken",
        "sts:GetCertificate",
        "sts:IssueWorkloadIdentityContext",
      ]) {
        assert.isTrue(floorFile.never_fetch.includes(op), op)
      }
    })
  })

  it("locks the rows §2 locks", () => {
    const lockedRows = Object.entries(awsActions)
      .filter(([, meta]) => meta.locked)
      .map(([name]) => name)
      .sort()
    assert.deepStrictEqual(lockedRows, [
      "iam.credential_write",
      "iam.federation_write",
      "iam.policy_grant",
      "s3.session",
      "ssm.credential_mint",
      "sts.credential_mint",
    ])
    assert.strictEqual(operationActions.iam["CreateAccessKey"]?.[0], "iam.credential_write")
    assert.strictEqual(operationActions.iam["DeleteAccessKey"]?.[0], "iam.credential_remove")
  })
})
