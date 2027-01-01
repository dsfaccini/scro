/**
 * Adversarial classifier fuzz harness: exercises all 16 gates against
 * deeply nested JSON (< 64 KiB), oversized bodies (> 64 KiB), duplicate JSON
 * keys (top-level and nested), invalid UTF-8, NUL bytes, trailing JSON tokens,
 * and non-object JSON roots.
 *
 * Every classifier must return a typed fail-closed refusal or non-allow
 * classification and never throw RangeError, SyntaxError, or TypeError.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result } from "effect"
import { Base64Url, Hex } from "effect/encoding"
import { hasDuplicateJsonKeys } from "./action-v1"
import type { AuthorizeRequest } from "./authorize-request"
import { classifyAwsCall } from "./aws/classify"
import { awsCallActions, awsDefaultPolicy, evaluateAws } from "./aws/policy"
import { classifyAzureCall } from "./azure/classify"
import { azureDefaultPolicy, evaluateAzure } from "./azure/policy"
import { classifyCloudflareCall } from "./cloudflare/classify"
import { cloudflareDefaultPolicy, evaluateCloudflare } from "./cloudflare/policy"
import { sha256, utf8 } from "./digest"
import { classifyFlyCall } from "./fly/classify"
import { classifyGcpCall } from "./gcp/classify"
import { evaluateGcp, gcpDefaultPolicy } from "./gcp/policy"
import { classifyRequest } from "./github/classify"
import { decodeUtf8 } from "./github/classify/json"
import { Resolver } from "./github/resolver"
import { readWorkspaceCall } from "./googleworkspace/classify"
import { classifyHetznerWithLookups, HetznerResolver, unavailableHetznerResolver } from "./hetzner/classify"
import { classifyLlmCall } from "./llm/classify"
import { evaluateLlm, llmDefaultPolicy } from "./llm/policy"
import { classifyMcp } from "./mcp/classify"
import { classifyPgHttp } from "./pg/classify"
import { classifySshHttp } from "./ssh/classify"
import { classifyPolar } from "./polar/classify"
import { PolarResolver, unavailablePolarResolver } from "./polar/items"
import { classifyRailwayCall } from "./railway/classify"
import { classifyRoute, routeDefaultPolicy, routePolicyRules } from "./route"
import { evaluateWith } from "./policy"
import { classifySlack } from "./slack/classify"
import { SlackResolver, unavailableSlackResolver } from "./slack/lookups"
import { classifySsbroker } from "./ssbroker/classify"

interface Payload {
  readonly label: string
  readonly bytes: Uint8Array
  readonly contentType: string
  readonly truncated?: boolean
  readonly expectRefusal?: boolean
}

const b64 = (bytes: Uint8Array): string => Base64Url.encode(bytes).replaceAll("=", "")

const repeatWrap = (open: string, inner: string, close: string, depth: number): string =>
  `${open.repeat(depth)}${inner}${close.repeat(depth)}`

const makePayloads = (): ReadonlyArray<Payload> => [
  {
    label: "deep-array-2000",
    bytes: utf8(repeatWrap("[", "0", "]", 2000)),
    contentType: "application/json",
    expectRefusal: true,
  },
  {
    label: "deep-array-5000",
    bytes: utf8(repeatWrap("[", "0", "]", 5000)),
    contentType: "application/json",
    expectRefusal: true,
  },
  {
    label: "deep-object-2000",
    bytes: utf8(repeatWrap('{"a":', "0", "}", 2000)),
    contentType: "application/json",
    expectRefusal: true,
  },
  {
    label: "deep-object-5000",
    bytes: utf8(repeatWrap('{"a":', "0", "}", 5000)),
    contentType: "application/json",
    expectRefusal: true,
  },
  {
    label: "oversized-json-70k",
    bytes: utf8(JSON.stringify({ x: "a".repeat(70 * 1024) })),
    contentType: "application/json",
    truncated: true,
    expectRefusal: true,
  },
  {
    label: "oversized-form-70k",
    bytes: utf8(`channel=C0RELEASE1&text=${"a".repeat(70 * 1024)}`),
    contentType: "application/x-www-form-urlencoded",
    truncated: true,
    expectRefusal: true,
  },
  {
    label: "dup-top-level",
    bytes: utf8('{"name":"a","name":"b","order_id":"00000000-0000-4000-8000-000000000001","amount":1,"amount":2}'),
    contentType: "application/json",
    expectRefusal: true,
  },
  {
    label: "dup-nested",
    bytes: utf8('{"outer":{"k":"v1","k":"v2"},"params":{"name":"tool","arguments":{"a":1,"a":2}}}'),
    contentType: "application/json",
    expectRefusal: true,
  },
  {
    label: "truncated-utf8",
    bytes: new Uint8Array([0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, 0xc3, 0x28, 0x22, 0x7d]),
    contentType: "application/json",
    expectRefusal: true,
  },
  {
    label: "invalid-utf8-continuation",
    bytes: new Uint8Array([0xff, 0xfe, 0x80, 0x81]),
    contentType: "application/json",
    expectRefusal: true,
  },
  {
    label: "nul-byte-json",
    bytes: new Uint8Array([0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, 0x00, 0x22, 0x7d]),
    contentType: "application/json",
    expectRefusal: true,
  },
  {
    label: "trailing-json-tokens",
    bytes: utf8('{"a":1}{"b":2}'),
    contentType: "application/json",
    expectRefusal: true,
  },
  {
    label: "root-null",
    bytes: utf8("null"),
    contentType: "application/json",
    expectRefusal: true,
  },
  {
    label: "root-array",
    bytes: utf8("[]"),
    contentType: "application/json",
    expectRefusal: true,
  },
  {
    label: "root-number",
    bytes: utf8("42"),
    contentType: "application/json",
    expectRefusal: true,
  },
  {
    label: "root-string",
    bytes: utf8('"str"'),
    contentType: "application/json",
    expectRefusal: true,
  },
]

const makeCall = (
  gate: string,
  method: string,
  url: string,
  credential: string,
  payload: Payload,
  bodySha256: string,
): AuthorizeRequest => ({
  request_id: "req_fuzz",
  gate,
  agent_id: "fuzz-agent",
  agent_addr: "198.51.100.1",
  credential_ids: [credential],
  credential_stamps: { [credential]: "a".repeat(32) },
  method,
  url,
  headers: { "content-type": payload.contentType },
  body_b64: b64(payload.bytes),
  body_truncated: payload.truncated === true,
  body_sha256: bodySha256,
  signing: null,
})

interface GateHarness {
  readonly gate: string
  readonly run: (payload: Payload, bodySha256: string) => Promise<"refused" | "non-allow" | "allow">
}

const ghResolver = Resolver.layerInMemory({})

const modeOf = (decision: { readonly mode: string }): "non-allow" | "allow" =>
  decision.mode === "allow" ? "allow" : "non-allow"

const gateHarnesses: ReadonlyArray<GateHarness> = [
  {
    gate: "github",
    run: async (p, digest) => {
      const res = await Effect.runPromise(
        Effect.result(
          classifyRequest(makeCall("github", "POST", "https://api.github.com/graphql", "gh-fuzz", p, digest)),
        ).pipe(Effect.provide(ghResolver)),
      )
      return Result.isFailure(res) ? "refused" : "allow"
    },
  },
  {
    gate: "aws",
    run: async (p, digest) => {
      const res = classifyAwsCall({
        ...makeCall("aws", "POST", "https://ec2.us-east-1.amazonaws.com/", "aws-fuzz", p, digest),
        signing: { service: "ec2", region: "us-east-1", service_model: "ec2" },
      })
      if (Result.isFailure(res)) return "refused"
      const actions = awsCallActions(res.success, "111122223333")
      return modeOf(evaluateAws(awsDefaultPolicy, { agentId: "fuzz-agent", actions }))
    },
  },
  {
    gate: "gcp",
    run: async (p, digest) => {
      const res = classifyGcpCall(
        makeCall("gcp", "POST", "https://storage.googleapis.com/storage/v1/b/test-bucket/o", "gcp-fuzz", p, digest),
      )
      if (Result.isFailure(res)) return "refused"
      return modeOf(evaluateGcp(gcpDefaultPolicy, { agentId: "fuzz-agent", actions: res.success.actions }))
    },
  },
  {
    gate: "googleworkspace",
    run: async (p, digest) => {
      const res = readWorkspaceCall(
        makeCall("googleworkspace", "POST", "https://gmail.googleapis.com/gmail/v1/users/me/messages/send", "gw-fuzz", p, digest),
      )
      return Result.isFailure(res) ? "refused" : "non-allow"
    },
  },
  {
    gate: "azure",
    run: async (p, digest) => {
      const res = classifyAzureCall(
        makeCall(
          "azure",
          "PUT",
          "https://management.azure.com/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg?api-version=2021-04-01",
          "az-fuzz",
          p,
          digest,
        ),
      )
      if (Result.isFailure(res)) return "refused"
      return modeOf(evaluateAzure(azureDefaultPolicy, { agentId: "fuzz-agent", actions: res.success.actions }))
    },
  },
  {
    gate: "cloudflare",
    run: async (p, digest) => {
      const res = classifyCloudflareCall(
        makeCall("cloudflare", "POST", "https://api.cloudflare.com/client/v4/zones", "cf-fuzz", p, digest),
      )
      if (Result.isFailure(res)) return "refused"
      return modeOf(evaluateCloudflare(cloudflareDefaultPolicy, { agentId: "fuzz-agent", actions: res.success.actions }))
    },
  },
  {
    gate: "railway",
    run: async (p, digest) => {
      const res = classifyRailwayCall(
        makeCall("railway", "POST", "https://backboard.railway.com/graphql/v2", "rw-fuzz", p, digest),
      )
      return Result.isFailure(res) ? "refused" : "allow"
    },
  },
  {
    gate: "fly",
    run: async (p, digest) => {
      const res = classifyFlyCall(
        makeCall("fly", "POST", "https://api.fly.io/graphql", "fly-fuzz", p, digest),
      )
      return Result.isFailure(res) ? "refused" : "allow"
    },
  },
  {
    gate: "hetzner",
    run: async (p, digest) => {
      const res = Effect.runSync(
        Effect.result(
          classifyHetznerWithLookups(makeCall("hetzner", "POST", "https://api.hetzner.cloud/v1/servers", "hz-fuzz", p, digest)),
        ).pipe(Effect.provideService(HetznerResolver, unavailableHetznerResolver)),
      )
      return Result.isFailure(res) ? "refused" : "allow"
    },
  },
  {
    gate: "slack",
    run: async (p, digest) => {
      const res = Effect.runSync(
        Effect.result(
          classifySlack(makeCall("slack", "POST", "https://slack.com/api/chat.postMessage", "sl-fuzz", p, digest)),
        ).pipe(Effect.provideService(SlackResolver, unavailableSlackResolver)),
      )
      return Result.isFailure(res) ? "refused" : "allow"
    },
  },
  {
    gate: "ssbroker",
    run: async (p, digest) => {
      const res = Effect.runSync(
        Effect.result(
          classifySsbroker(makeCall("ssbroker", "POST", "https://broker.example/v1/admin/enroll", "ssb-fuzz", p, digest)),
        ),
      )
      return Result.isFailure(res) ? "refused" : "allow"
    },
  },
  {
    gate: "polar",
    run: async (p, digest) => {
      const res = Effect.runSync(
        Effect.result(
          classifyPolar(makeCall("polar", "POST", "https://api.polar.sh/v1/refunds", "polar-fuzz", p, digest)),
        ).pipe(Effect.provideService(PolarResolver, unavailablePolarResolver)),
      )
      return Result.isFailure(res) ? "refused" : "allow"
    },
  },
  {
    gate: "llm",
    run: async (p, digest) => {
      const res = classifyLlmCall(
        makeCall("llm", "POST", "https://api.openai.com/v1/responses", "llm-fuzz", p, digest),
      )
      if (Result.isFailure(res)) return "refused"
      return modeOf(evaluateLlm(llmDefaultPolicy, { agentId: "fuzz-agent", actions: res.success.actions }))
    },
  },
  {
    gate: "mcp",
    run: async (p, digest) => {
      const res = Effect.runSync(
        Effect.result(
          classifyMcp(makeCall("mcp", "POST", "https://mcp.example/v1/rpc", "mcp-fuzz", p, digest)),
        ),
      )
      return Result.isFailure(res) ? "refused" : "allow"
    },
  },
  {
    gate: "pg",
    run: async (p, digest) => {
      const res = Effect.runSync(
        Effect.result(
          classifyPgHttp(makeCall("pg", "POST", "https://pg.example/query", "pg-fuzz", p, digest)),
        ),
      )
      return Result.isFailure(res) ? "refused" : "allow"
    },
  },
  {
    gate: "ssh",
    run: async (p, digest) => {
      const res = Effect.runSync(Effect.result(classifySshHttp(makeCall("ssh", "POST", "https://ssh.scro.agent/v1/sign", "ssh-fuzz", p, digest))))
      return Result.isFailure(res) ? "refused" : "allow"
    },
  },
  {
    gate: "route",
    run: async (p, digest) => {
      const res = Effect.runSync(
        Effect.result(
          classifyRoute(makeCall("route", "POST", "https://api.example/v1/items", "rt-fuzz", p, digest)),
        ),
      )
      if (Result.isFailure(res)) return "refused"
      return modeOf(evaluateWith(routePolicyRules, routeDefaultPolicy, { agentId: "fuzz-agent", actions: res.success.actions }))
    },
  },
]

const strictRefusalGates = new Set([
  "github",
  "railway",
  "fly",
  "hetzner",
  "slack",
  "ssbroker",
  "polar",
  "mcp",
  "pg",
  "ssh",
])

const invalidUtf8Labels = new Set(["truncated-utf8", "invalid-utf8-continuation"])

describe("adversarial classifier fuzz harness (17 gates)", () => {
  const payloads = makePayloads()

  it("covers all 17 served gates", () => {
    const names = gateHarnesses.map((g) => g.gate).toSorted()
    assert.deepStrictEqual(names, [
      "aws",
      "azure",
      "cloudflare",
      "fly",
      "gcp",
      "github",
      "googleworkspace",
      "hetzner",
      "llm",
      "mcp",
      "pg",
      "polar",
      "railway",
      "route",
      "slack",
      "ssbroker",
      "ssh",
    ])
  })

  it("decodeUtf8 rejects invalid UTF-8 and hasDuplicateJsonKeys fails closed without throwing", () => {
    for (const payload of payloads) {
      if (payload.label === "oversized-form-70k") continue
      const text = decodeUtf8(payload.bytes)
      if (invalidUtf8Labels.has(payload.label)) {
        assert.isUndefined(text, `expected decodeUtf8 to reject ${payload.label}`)
        continue
      }
      assert.isDefined(text, `expected decodeUtf8 to accept ${payload.label}`)
      if (text === undefined) continue
      assert.doesNotThrow(() => {
        const res = hasDuplicateJsonKeys(text)
        if (payload.expectRefusal === true && !payload.label.startsWith("root-") && payload.label !== "oversized-json-70k") {
          assert.isTrue(res, `expected hasDuplicateJsonKeys to reject ${payload.label}`)
        }
      }, payload.label)
    }
  })

  for (const harness of gateHarnesses) {
    it(`${harness.gate}: fails closed on all adversarial payloads without throwing`, async () => {
      for (const payload of payloads) {
        const digest = Hex.encode(await Effect.runPromise(sha256(payload.bytes)))
        const outcome = await harness.run(payload, digest)
        if (strictRefusalGates.has(harness.gate)) {
          assert.strictEqual(outcome, "refused", `${harness.gate} must refuse adversarial payload ${payload.label}`)
        } else {
          assert.notStrictEqual(outcome, "allow", `${harness.gate} must not yield allow on ${payload.label}`)
        }
      }
    })
  }
})
