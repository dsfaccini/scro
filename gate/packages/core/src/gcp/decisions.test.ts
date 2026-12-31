/**
 * The upkeep gate of the Google Cloud model data (`upkeep.ts`). A pin bump
 * that regenerates `models.gen.ts` fails here until every new method is
 * decided, every `setIamPolicy` lands in a policy row, every response that
 * hands out a credential lands in a locked row, and every new pair of
 * templates that can match one request is reviewed. The planted cases show
 * each rule fails when it should.
 */
import { assert, describe, it } from "@effect/vitest"
import { gcpActions } from "./actions"
import { methodAction } from "./method-actions"
import { type GcpDocument, type GcpMethod, gcpDocumentNames } from "./model"
import { gcpDocuments } from "./models.gen"
import { templateProblems } from "./read"
import {
  iamPolicyOutsidePolicyRows,
  markersOutsideLockedRows,
  reviewedOverlaps,
  staleReviews,
  templateOverlaps,
  undecidedMethods,
} from "./upkeep"

const withPlanted = (method: GcpMethod): ReadonlyArray<GcpDocument> =>
  gcpDocuments.map((d) => (d.name === "aiplatform.v1" ? { ...d, methods: [...d.methods, method] } : d))

const planted: GcpMethod = {
  id: "aiplatform.projects.locations.plants.plant",
  httpMethod: "POST",
  template: "/v1/projects/{projectsId}/locations/{locationsId}/plants/{plantsId}:plant",
}

describe("Google Cloud model data", () => {
  it("covers the seven documents at their pins", () => {
    assert.deepStrictEqual(
      gcpDocuments.map((d) => `${d.name}@${d.revision} ${d.methods.length}`),
      [
        "aiplatform.v1@20261124 1159",
        "aiplatform.v1beta1@20261124 1610",
        "speech.v2@20261217 26",
        "storage.v1@20261114 86",
        "iam.v1@20261125 137",
        "cloudresourcemanager.v1@20261115 38",
        "cloudresourcemanager.v3@20261115 92",
      ],
    )
    assert.deepStrictEqual(
      gcpDocuments.map((d) => d.name),
      [...gcpDocumentNames],
    )
  })

  it("names each method once per document, in templates the matcher reads", () => {
    for (const d of gcpDocuments) assert.strictEqual(new Set(d.methods.map((m) => m.id)).size, d.methods.length, d.name)
    assert.deepStrictEqual(templateProblems(), [])
  })

  it("decides every method by exactly one row or the verb rule", () => {
    assert.deepStrictEqual(undecidedMethods(gcpDocuments), [])
  })

  it("fails on a planted method nobody decided", () => {
    assert.deepStrictEqual(undecidedMethods(withPlanted(planted)), ["aiplatform.v1 aiplatform.projects.locations.plants.plant"])
  })

  describe("every setIamPolicy lands in a policy row", () => {
    it("holds at the pin", () => {
      assert.deepStrictEqual(iamPolicyOutsidePolicyRows(gcpDocuments), [])
    })

    it("fails on a planted setIamPolicy outside a policy row", () => {
      const docs = gcpDocuments.map((d) =>
        d.name === "iam.v1" ? { ...d, methods: [...d.methods, { ...planted, id: "iam.projects.plants.setIamPolicy" }] } : d,
      )
      const decide = (id: string) => (id === "iam.projects.plants.setIamPolicy" ? "write.other" : methodAction(id))
      assert.deepStrictEqual(iamPolicyOutsidePolicyRows(docs, decide), ["iam.v1 iam.projects.plants.setIamPolicy in write.other"])
      assert.deepStrictEqual(iamPolicyOutsidePolicyRows(docs, (id) => (id === "iam.projects.plants.setIamPolicy" ? "iam.policy_grant" : methodAction(id))), [])
    })
  })

  describe("every response that hands out a credential lands in a locked row", () => {
    it("holds at the pin, and every reviewed marker is still in the documents", () => {
      assert.deepStrictEqual(markersOutsideLockedRows(gcpDocuments), [])
      assert.deepStrictEqual(staleReviews(gcpDocuments), [])
    })

    for (const marker of ["privateKeyData", "secret", "accessToken", "signedJwt"]) {
      it(`fails on a planted method whose response holds ${marker} outside a locked row`, () => {
        const method: GcpMethod = { ...planted, id: "aiplatform.projects.locations.plants.create", responseMarkers: [`PlantedKey.${marker}`] }
        assert.strictEqual(methodAction(method.id), "write.other")
        assert.deepStrictEqual(markersOutsideLockedRows(withPlanted(method)), [
          `aiplatform.v1 aiplatform.projects.locations.plants.create PlantedKey.${marker} in write.other`,
        ])
        assert.deepStrictEqual(markersOutsideLockedRows(withPlanted(method), (id) => (id === method.id ? "iam.credential_write" : methodAction(id))), [])
      })
    }

    it("locks the methods that mint or return a credential", () => {
      for (const id of [
        "iam.projects.serviceAccounts.keys.create",
        "iam.projects.serviceAccounts.keys.upload",
        "iam.projects.serviceAccounts.signJwt",
        "iam.projects.serviceAccounts.signBlob",
        "iam.projects.locations.oauthClients.credentials.create",
        "iam.projects.locations.oauthClients.credentials.patch",
        "iam.locations.workforcePools.providers.scimTenants.tokens.create",
        "storage.projects.hmacKeys.create",
        "aiplatform.projects.locations.featureOnlineStores.featureViews.generateFetchAccessToken",
        "aiplatform.projects.locations.notebookRuntimes.generateAccessToken",
        "aiplatform.projects.locations.notebookExecutionJobs.generateAccessToken",
      ]) {
        const action = methodAction(id)
        assert.isTrue(action !== undefined && gcpActions[action].locked, `${id} in ${action ?? "no row"}`)
      }
    })
  })

  describe("templates that can match one request", () => {
    it("are only the reviewed pairs, where the literal wins", () => {
      assert.deepStrictEqual(templateOverlaps(gcpDocuments), reviewedOverlaps)
    })

    it("fails on a planted template that overlaps another", () => {
      const overlapping: GcpMethod = { id: "aiplatform.projects.locations.endpoints.special", httpMethod: "GET", template: "/v1/projects/{projectsId}/locations/{locationsId}/endpoints/special" }
      assert.deepStrictEqual(
        templateOverlaps(withPlanted(overlapping)).filter((o) => !reviewedOverlaps.includes(o)),
        ["aiplatform.v1 aiplatform.projects.locations.endpoints.special aiplatform.projects.locations.endpoints.get"],
      )
    })
  })
})
