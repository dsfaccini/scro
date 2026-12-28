import { assert, describe, it } from "@effect/vitest"
import { Result, Schema } from "effect"
import { awsEditGuide, AwsPolicyEdit } from "./aws"
import { cloudflareEditGuide, CloudflarePolicyEdit } from "./cloudflare"
import { flyEditGuide, FlyPolicyEdit } from "./fly"
import type { GateEditGuideOf } from "./gate-agent-api"
import { azureEditGuide, AzurePolicyEdit } from "./azure"
import { gcpEditGuide, GcpPolicyEdit } from "./gcp"
import { workspaceEditGuide, WorkspacePolicyEdit } from "./googleworkspace"
import { hetznerEditGuide, HetznerPolicyEdit } from "./hetzner"
import { polarEditGuide, PolarPolicyEdit } from "./polar"
import { railwayEditGuide, RailwayPolicyEdit } from "./railway"
import { slackEditGuide, SlackPolicyEdit } from "./slack"
import { ssbrokerEditGuide, SsbrokerPolicyEdit } from "./ssbroker"

const guides: ReadonlyArray<readonly [string, ReadonlyArray<GateEditGuideOf<object>>, Schema.Decoder<unknown>]> = [
  ["aws", awsEditGuide, AwsPolicyEdit],
  ["gcp", gcpEditGuide, GcpPolicyEdit],
  ["googleworkspace", workspaceEditGuide, WorkspacePolicyEdit],
  ["azure", azureEditGuide, AzurePolicyEdit],
  ["cloudflare", cloudflareEditGuide, CloudflarePolicyEdit],
  ["railway", railwayEditGuide, RailwayPolicyEdit],
  ["fly", flyEditGuide, FlyPolicyEdit],
  ["hetzner", hetznerEditGuide, HetznerPolicyEdit],
  ["slack", slackEditGuide, SlackPolicyEdit],
  ["ssbroker", ssbrokerEditGuide, SsbrokerPolicyEdit],
  ["polar", polarEditGuide, PolarPolicyEdit],
]

describe("each gate's edit guide", () => {
  for (const [gate, guide, schema] of guides) {
    it(`${gate}: shows one valid example of every edit kind`, () => {
      assert.deepStrictEqual(
        guide.map((g) => g.kind),
        ["AddRule", "RemoveRule", "SetGrantCap", "RemoveGrantCap", ...(gate === "aws" ? ["MapCredential"] : [])],
      )
      for (const { kind, example } of guide) {
        const decoded = Schema.decodeUnknownResult(schema, { onExcessProperty: "error" })(JSON.parse(JSON.stringify(example)))
        assert.isTrue(Result.isSuccess(decoded), `${gate} ${kind}`)
        assert.include(JSON.stringify(example), `"_tag":"${kind}"`)
      }
    })
  }
})
