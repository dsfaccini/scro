import { readFileSync } from "node:fs"
import { fileURLToPath } from "node:url"
import { awsDefaultPolicy, type AwsPolicy } from "@scro/core/aws"
import { defaultPolicy } from "@scro/core/github"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Option, Schema } from "effect"
import { renderToStaticMarkup } from "react-dom/server"
import { decode, setUpPhone, TestWorld, worldLayer } from "../../test/harness"
import { policyInForceOf } from "../lib/api"
import { getPolicy } from "../server/policy/handlers"
import { effectiveCheckRegions, initialCheckRegions } from "./AwsPolicyPanel"
import { CopyPolicyButton, policySnapshotJson } from "./CopyPolicyButton"

const readLocal = (relative: string) => readFileSync(fileURLToPath(new URL(relative, import.meta.url)), "utf8")

describe("Copy policy JSON (#173)", () => {
  it("formats the in-force policy snapshot matching GET /api/policy?gate=<gate>", () => {
    const policy = defaultPolicy(["acme"])
    const json = policySnapshotJson({
      gate: "github",
      version: 3,
      signedAt: 1_760_000_000_000,
      policy,
    })
    assert.deepStrictEqual(JSON.parse(json), {
      gate: "github",
      version: 3,
      signedAt: 1_760_000_000_000,
      policy,
    })

    const unsignedAws = policySnapshotJson({
      gate: "aws",
      version: null,
      signedAt: null,
      policy: awsDefaultPolicy,
    })
    const AwsSnapshot = Schema.fromJsonString(
      Schema.Struct({
        gate: Schema.String,
        version: Schema.NullOr(Schema.Int),
        signedAt: Schema.NullOr(Schema.Number),
        policy: Schema.Struct({ rules: Schema.Array(Schema.Unknown), grantCaps: Schema.Array(Schema.Unknown) }),
      }),
    )
    const parsedAws = Schema.decodeUnknownSync(AwsSnapshot)(unsignedAws)
    assert.strictEqual(parsedAws.gate, "aws")
    assert.strictEqual(parsedAws.version, null)
    assert.strictEqual(parsedAws.signedAt, null)
    assert.deepStrictEqual(parsedAws.policy.rules, awsDefaultPolicy.rules)
    assert.deepStrictEqual(parsedAws.policy.grantCaps, awsDefaultPolicy.grantCaps)
  })

  it("renders Copy policy button with accessible label and status region on every gate policy surface", () => {
    const html = renderToStaticMarkup(
      <CopyPolicyButton inForce={{ gate: "github", version: 1, signedAt: 1_760_000_000_000, policy: defaultPolicy(["acme"]) }} />,
    )
    assert.include(html, 'aria-label="Copy policy"')
    assert.include(html, 'class="policy-copy"')
    assert.include(html, ">Copy policy</span>")
    assert.include(html, 'role="status"')

    for (const file of [
      "../routes/policy.tsx",
      "./AwsPolicyPanel.tsx",
      "./JsonPolicyPanel.tsx",
      "./PgPolicyPanel.tsx",
    ]) {
      assert.include(readLocal(file), "<CopyPolicyButton", `${file} must render CopyPolicyButton`)
    }
    for (const file of ["./HetznerPolicyPanel.tsx", "./McpPolicyPanel.tsx"]) {
      assert.include(readLocal(file), "<JsonPolicyPanel", `${file} must delegate to JsonPolicyPanel (which renders CopyPolicyButton)`)
    }
  })
})

describe("AWS STS check region prefill (#188)", () => {
  it("prefills each new credential map entry with its first allowed STS region and never hardcodes us-east-1", () => {
    const current: AwsPolicy = {
      ...awsDefaultPolicy,
      credentials: [{ credential: "aws-existing", account: "111111111111" }],
    }
    const next: AwsPolicy = {
      ...awsDefaultPolicy,
      credentials: [
        { credential: "aws-existing", account: "111111111111" },
        { credential: "aws-eu", account: "222222222222" },
        { credential: "aws-ap", account: "333333333333" },
        { credential: "aws-unknown", account: "444444444444" },
      ],
    }
    const regions = initialCheckRegions(current, next, {
      "aws-existing": ["us-west-2"],
      "aws-eu": ["us-east-2", "eu-west-1"],
      "aws-ap": ["ap-northeast-1"],
      "aws-unknown": [],
    })
    assert.deepStrictEqual(regions, {
      "aws-eu": "us-east-2",
      "aws-ap": "ap-northeast-1",
    })
    assert.deepStrictEqual(initialCheckRegions(current, next, undefined), {})
    assert.notInclude(readLocal("./AwsPolicyPanel.tsx"), 'placeholder="us-east-1"')

    // Unlocked-after-review drift: empty or out-of-allowlist multi-region selections inherit allowed[0] to match the <select>.
    assert.deepStrictEqual(
      effectiveCheckRegions(
        current,
        next,
        { "aws-ap": "eu-central-1", "aws-eu": "us-east-1" },
        { "aws-eu": ["us-east-2", "eu-west-1"], "aws-ap": ["ap-northeast-1"] },
      ),
      { "aws-eu": "us-east-2", "aws-ap": "eu-central-1" },
    )
  })

  it.effect("GET /api/policy?gate=aws exposes allowed STS regions from ProxyCredentials and degrades to {} when locked", () =>
    Effect.gen(function* () {
      const AwsPolicyReply = policyInForceOf(Schema.Unknown)
      const unlockedWorld = new TestWorld("signed")
      unlockedWorld.proxyCredentials = Option.some([
        { id: "github-main", gate: "github", group: "github", label: "" },
        { id: "aws-eu", gate: "aws", group: "", label: "eu", sts_regions: ["us-east-2", "eu-west-1"] },
        { id: "aws-no-sts", gate: "aws", group: "", label: "" },
      ])
      const unlocked = yield* Effect.gen(function* () {
        const { browser } = yield* setUpPhone
        return yield* browser.get(getPolicy, "/api/policy?gate=aws").pipe(Effect.flatMap(decode(AwsPolicyReply)))
      }).pipe(Effect.provide(worldLayer(unlockedWorld)))
      assert.deepStrictEqual(unlocked.credentialRegions, { "aws-eu": ["us-east-2", "eu-west-1"] })

      const lockedWorld = new TestWorld("signed")
      lockedWorld.proxyCredentials = Option.none()
      const locked = yield* Effect.gen(function* () {
        const { browser } = yield* setUpPhone
        return yield* browser.get(getPolicy, "/api/policy?gate=aws").pipe(Effect.flatMap(decode(AwsPolicyReply)))
      }).pipe(Effect.provide(worldLayer(lockedWorld)))
      assert.deepStrictEqual(locked.credentialRegions, {})
    }),
  )
})
