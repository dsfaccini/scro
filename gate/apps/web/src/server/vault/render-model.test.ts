/**
 * The render-model vectors (`proxy/docs/testdata/render-model.json`), read in
 * place: the gate's validator gives every case its verdict, and for each
 * valid case the gate's presenter and the core's views
 * produce exactly the model's labels and order, the grant the page builds
 * and its challenge, and the gate's check at approval.finish takes that grant.
 */
import { readFileSync } from "node:fs"
import {
  canonicalJson,
  challengeDigest,
  decodeRenderModel,
  defaultPolicy,
  parseCanonicalJson,
  parseIntent,
  Policy,
  policyVersionView,
  resolvePointer,
  type Json,
  asJson,
  signInView,
} from "@scro/core/github"
import { awsDefaultPolicy, awsGrantOffer, AwsMappingEvidence, AwsPolicy, awsPresenter, awsReachLines, parseAwsIntent } from "@scro/core/aws"
import { parseRouteIntent, routeApprovalContext, routeDefaultPolicy, routeGrantOffer, routePresenter } from "@scro/core/route"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import { awsGate } from "../aws/gate"
import { sha256Base64Url } from "../crypto"
import { githubGate } from "../github/gate"
import { routeGate } from "../route/gate"
import { awsApprovalPages } from "../aws/pages"
import { checkedGrant, grantOffer } from "../github/grant-offer"
import { githubPresenter } from "../github/present"
import { renderModelVectors } from "../../../scripts/render-model-vectors"
import { policySummary } from "../policy/sign"
import { resolveClientCapabilities, withGrantDurations } from "./approval"
import { withChosen } from "./grant-offer"

const vectors = new URL("../../../../../../proxy/docs/testdata/render-model.json", import.meta.url)

const Pad = Schema.Struct({ at: Schema.String, copies: Schema.Int, element: Schema.Unknown })
const Case = Schema.Struct({
  name: Schema.String,
  verdict: Schema.Literals(["valid", "invalid"]),
  model: Schema.Unknown,
  grant_choice: Schema.optionalKey(
    Schema.NullOr(
      Schema.Struct({
        width: Schema.String,
        limit: Schema.Struct({ minutes: Schema.Int, uses: Schema.Int }),
        audience: Schema.optionalKey(Schema.Literals(["group", "machine"])),
      }),
    ),
  ),
  grant: Schema.optionalKey(Schema.NullOr(Schema.String)),
  challenge: Schema.optionalKey(Schema.String),
  pad: Schema.optionalKey(Schema.Array(Pad)),
})
const File = Schema.fromJsonString(Schema.Struct({ cases: Schema.Array(Case) }))
const { cases } = Schema.decodeUnknownSync(File)(readFileSync(vectors, "utf8"))

/** The model as stored, expanded by its `pad` entries (vault-relay.md §6). */
const expanded = (c: (typeof cases)[number]): unknown => {
  const model = asJson(structuredClone(c.model))
  if (model === undefined) throw new Error(`${c.name}: the model is not JSON`)
  for (const pad of c.pad ?? []) {
    const list = resolvePointer(model, pad.at)
    const element = asJson(pad.element)
    if (!Array.isArray(list) || element === undefined) throw new Error(`${c.name}: pad ${pad.at} names no array`)
    const target: Array<Json> = list
    for (let i = 0; i < pad.copies; i++) target.push(structuredClone(element))
  }
  return model
}

/** Hand-made views: the cases that test what the page does with a view the presenter would not build. */
const handMade = new Set(["approval-sparse-view", "markup-is-text"])

/** The generator's policy: the default policy listing `octo`. */
const policy0 = defaultPolicy(["octo"])

/** The generator's AWS policy: the default policy, its credential map naming the credential's account. */
const awsPolicy: AwsPolicy = { ...awsDefaultPolicy, credentials: [{ credential: "aws-main", account: "111122223333" }] }

const policyOf = (change: string): Policy =>
  Schema.decodeUnknownSync(Schema.Struct({ policy: Policy }))(Result.getOrThrow(parseCanonicalJson(change))).policy

describe("render-model vectors", () => {
  it("has cases", () => {
    assert.isAbove(cases.length, 30)
  })

  it("are what the script writes", () => {
    assert.strictEqual(readFileSync(vectors, "utf8"), renderModelVectors, "stale: run bun apps/web/scripts/render-model-vectors.ts in gate/")
  })

  for (const c of cases) {
    it(`${c.name}: ${c.verdict}`, () => {
      const verdict = Result.isSuccess(decodeRenderModel(expanded(c))) ? "valid" : "invalid"
      assert.strictEqual(verdict, c.verdict)
    })
  }

  for (const c of cases.filter((x) => x.verdict === "valid" && !handMade.has(x.name))) {
    it(`${c.name}: the gate presents exactly this model`, () => {
        const model = Result.getOrThrow(decodeRenderModel(c.model))
        switch (model.ceremony) {
          case "approval": {
            if (model.gate === "aws") {
              const awsIntent = Result.getOrThrow(parseAwsIntent(model.signed.change))
              assert.deepStrictEqual(model.view, awsPresenter.approval(awsIntent))
              assert.deepStrictEqual(model.grant, awsGrantOffer(awsPolicy, awsIntent))
              break
            }
            if (model.gate === "route") {
              const routeIntent = Result.getOrThrow(parseRouteIntent(model.signed.change))
              assert.deepStrictEqual(model.view, routePresenter.approval(routeIntent))
              assert.deepStrictEqual(model.context, routeApprovalContext(routeIntent))
              assert.deepStrictEqual(model.grant, routeGrantOffer(routeDefaultPolicy, routeIntent))
              break
            }
            const intent = Result.getOrThrow(parseIntent(model.signed.change))
            assert.deepStrictEqual(model.view, githubPresenter.approval(intent))
            // The person's choice on the approval page, which only the gate's store holds, preselected.
            // The policy's own durations go out only to a page that sent grant_durations_v1.
            const chosenOffer = withChosen(grantOffer(policy0, intent), model.grant?.chosen ?? null)
            assert.deepStrictEqual(
              model.grant,
              withGrantDurations(chosenOffer, model.grant?.durations, resolveClientCapabilities({ client_capabilities: ["grant_durations_v1"] })),
            )
            break
          }
          case "policy.version": {
            const proposal = Result.getOrThrow(parseCanonicalJson(model.signed.change))
            if (model.gate === "aws") {
              const awsOf = (change: string) =>
                Schema.decodeUnknownSync(Schema.Struct({ policy: AwsPolicy, evidence: Schema.optionalKey(AwsMappingEvidence) }))(
                  Result.getOrThrow(parseCanonicalJson(change)),
                )
              const { policy, evidence } = awsOf(model.signed.change)
              if (evidence === undefined || model.base === null) return assert.fail("no evidence or base")
              assert.deepStrictEqual(model.view, policyVersionView(true, true, true))
              assert.deepStrictEqual(
                model.context.map((line) => [line.tone, line.text]),
                awsReachLines(evidence.reach).map((line) => ["danger", line]),
              )
              const inForce = { version: model.base.version, policy: awsOf(model.base.change).policy }
              assert.deepStrictEqual(model.summary, policySummary(awsGate, inForce, policy, true))
              break
            }
            const applies = Schema.decodeUnknownSync(Schema.Struct({ proposal: Schema.NullOr(Schema.String) }))(proposal).proposal !== null
            assert.deepStrictEqual(model.view, policyVersionView(applies))
            const inForce = model.base === null ? { version: null, policy: policy0 } : { version: model.base.version, policy: policyOf(model.base.change) }
            assert.deepStrictEqual(model.summary, policySummary(githubGate, inForce, policyOf(model.signed.change), applies))
            break
          }
          case "branch.unfreeze":
            assert.deepStrictEqual(model.view, githubPresenter.changes["branch.unfreeze"])
            break
          case "ui.session":
            assert.deepStrictEqual(model.view, signInView)
            break
        }
    })
  }

  for (const c of cases.filter((x) => x.verdict === "valid")) {
    it.effect(`${c.name}: the grant and the challenge`, () =>
      Effect.gen(function* () {
        const model = Result.getOrThrow(decodeRenderModel(c.model))
        let grant: string | null = null
        if (model.ceremony === "approval" && c.grant_choice !== undefined && c.grant_choice !== null) {
          const choice = c.grant_choice
          const offered = model.grant?.choices.find((x) => x.width === choice.width)
          if (offered === undefined) return yield* Effect.die(`${c.name}: no choice ${choice.width}`)
          const scope = Schema.decodeUnknownSync(Schema.Record(Schema.String, Schema.Unknown))(Result.getOrThrow(parseCanonicalJson(offered.scope)))
          const groupId = choice.audience === "group" && model.grant?.group !== undefined ? model.grant.group.id : undefined
          grant = Result.getOrThrow(canonicalJson({ ...scope, ...(groupId === undefined ? {} : { groupId }), limit: choice.limit }))
        }
        assert.strictEqual(grant, c.grant ?? null)
        const challenge =
          model.ceremony === "approval"
            ? Base64Url.encode(
                yield* challengeDigest({
                  intent: Result.getOrThrow(parseCanonicalJson(model.signed.change)),
                  grantScope: grant === null ? null : Result.getOrThrow(parseCanonicalJson(grant)),
                  nonce: Result.getOrThrow(Base64Url.decode(model.signed.nonce)),
                }),
              )
            : sha256Base64Url(model.signed.change)
        assert.strictEqual(challenge, c.challenge)
      }),
    )
  }
})

// The proxy process's render-model.test.mjs builds each case's grant with the vault page's own grantText.
describe("the grant the vault page builds passes the gate's check (C214)", () => {
  for (const c of cases.filter((x) => x.verdict === "valid" && typeof x.grant === "string")) {
    it(`${c.name}: checked against the generator's policy`, () => {
      const model = Result.getOrThrow(decodeRenderModel(c.model))
      if (model.ceremony !== "approval" || typeof c.grant !== "string") return assert.fail("a grant outside an approval")
      const refusal = (checked: Result.Result<unknown, string>) => (Result.isFailure(checked) ? checked.failure : undefined)
      const refused =
        model.gate === "aws"
          ? refusal(awsApprovalPages.checkedGrant(awsPolicy, Result.getOrThrow(parseAwsIntent(model.signed.change)), c.grant))
          : model.gate === "route"
            ? refusal(routeGate.pages.checkedGrant(routeDefaultPolicy, Result.getOrThrow(parseRouteIntent(model.signed.change)), c.grant))
            : refusal(checkedGrant(policy0, Result.getOrThrow(parseIntent(model.signed.change)), c.grant))
      assert.isUndefined(refused)
    })
  }
})

describe("a policy change and its base bind the model's gate (spar-13 §2)", () => {
  const Obj = Schema.Record(Schema.String, Schema.Unknown)
  const obj = Schema.decodeUnknownSync(Obj)
  const text = Schema.decodeUnknownSync(Schema.String)
  /** `policy-normal` with its gate, and its change's and its base change's `gate` members set; `undefined` leaves one out. */
  const model = (gate: string, changeGate: string | undefined, baseGate: string | undefined): unknown => {
    const m = obj(cases.find((c) => c.name === "policy-normal")?.model)
    const named = (change: unknown, g: string | undefined): string => {
      const { gate: _, ...rest } = obj(Result.getOrThrow(parseCanonicalJson(text(change))))
      return Result.getOrThrow(canonicalJson(g === undefined ? rest : { ...rest, gate: g }))
    }
    const signed = obj(m["signed"])
    const base = obj(m["base"])
    return { ...m, gate, signed: { ...signed, change: named(signed["change"], changeGate) }, base: { ...base, change: named(base["change"], baseGate) } }
  }
  const valid = (u: unknown) => Result.isSuccess(decodeRenderModel(u))

  it("takes a change and a base that name the model's gate, or GitHub's that name none", () => {
    assert.isTrue(valid(model("github", undefined, undefined)))
    assert.isTrue(valid(model("aws", "aws", "aws")))
  })

  it("refuses GitHub's version as AWS's base, and any change or base of another gate", () => {
    assert.isFalse(valid(model("aws", "aws", undefined)))
    assert.isFalse(valid(model("aws", undefined, undefined)))
    assert.isFalse(valid(model("aws", "aws", "github")))
    assert.isFalse(valid(model("github", undefined, "aws")))
    assert.isFalse(valid(model("github", "aws", "aws")))
    assert.isFalse(valid(model("github", "github", "github")))
  })
})
