import { assert, describe, it } from "@effect/vitest"
import { Effect, Result } from "effect"
import type { AuthorizeRequest } from "../authorize-request"
import { titleWords } from "../sentence"
import { unshownKey } from "../unshown"
import {
  applySsbrokerEdits,
  buildSsbrokerIntent,
  classifySsbroker,
  coveringSsbrokerGrants,
  evaluateSsbroker,
  gatherSsbrokerIntent,
  parseSsbrokerIntent,
  ssbrokerActionNames,
  ssbrokerAgentProposalIssue,
  ssbrokerApprovalContext,
  type SsbrokerCallAction,
  ssbrokerChangeLines,
  ssbrokerDefaultPolicy,
  ssbrokerDiffLoosens,
  type SsbrokerGrant,
  ssbrokerGrantOffer,
  ssbrokerGrantScopeFor,
  ssbrokerMaxDirectoryHosts,
  ssbrokerNoGrantReason,
  type SsbrokerPolicy,
  ssbrokerPolicyChangePresentation,
  ssbrokerPolicyDiff,
  ssbrokerPresenter,
  ssbrokerRecheckDifference,
  type SsbrokerRule,
  ssbrokerShadowedAddedRules,
  ssbrokerStopAskingDrafts,
} from "./index"
import { adminCall, broker, directoryBody, enrollBody, publicKeys, ssbrokerCredentialId } from "./requests.fixture"
import { canonicalJson } from "../intent"

const classified = (call: AuthorizeRequest) =>
  Effect.gen(function* () {
    const { actions } = yield* classifySsbroker(call)
    const [action] = actions
    if (action === undefined || actions.length !== 1) return assert.fail("expected one action")
    return action
  })

const refused = (call: AuthorizeRequest) => Effect.flip(classifySsbroker(call))

const decide = (policy: SsbrokerPolicy, action: SsbrokerCallAction, agentId = "laptop-claude") =>
  evaluateSsbroker(policy, { agentId, actions: [action] })

const withRules = (...rules: ReadonlyArray<SsbrokerRule>): SsbrokerPolicy => ({ ...ssbrokerDefaultPolicy, rules: [...ssbrokerDefaultPolicy.rules, ...rules] })

const intentOf = (call: AuthorizeRequest, policy = ssbrokerDefaultPolicy) =>
  Effect.gen(function* () {
    const { actions, url } = yield* classifySsbroker(call)
    const decision = evaluateSsbroker(policy, { agentId: call.agent_id, actions })
    const intent = buildSsbrokerIntent({
      call,
      url,
      decision,
      gathered: gatherSsbrokerIntent(decision),
      credential: { id: ssbrokerCredentialId },
      bodyHmac: "b".repeat(64),
    })
    // The person signs the canonical text, so every intent must survive it.
    return Result.getOrThrow(parseSsbrokerIntent(Result.getOrThrow(canonicalJson(intent))))
  })

const factsOf = (intent: Effect.Success<ReturnType<typeof intentOf>>) => Object.fromEntries(intent.facts.map((f) => [f.label, f.value]))

describe("the broker classifier", () => {
  it.effect("classifies a real request for every action", () =>
    Effect.gen(function* () {
      const calls = [
        adminCall("POST", "enroll", enrollBody()),
        adminCall("POST", "revoke", { host_id: "buildbox" }),
        adminCall("POST", "directory", directoryBody()),
        adminCall("DELETE", "pending-devices/dev-0a1b2c3d"),
        adminCall("GET", "machines"),
        adminCall("GET", "machines/buildbox"),
        adminCall("GET", "audit?limit=50"),
        adminCall("GET", "directory"),
        adminCall("GET", "pending-devices"),
        adminCall("GET", "pending-devices/dev-0a1b2c3d"),
      ]
      const actions = yield* Effect.forEach(calls, classified)
      assert.deepStrictEqual(
        actions.map((a) => a.action),
        [...ssbrokerActionNames, "broker.read", "broker.read", "broker.read", "broker.read", "broker.read"],
      )
      assert.deepStrictEqual(actions.map((a) => decide(ssbrokerDefaultPolicy, a).mode), ["ask", "ask", "ask", "ask", ...calls.slice(4).map(() => "allow")])
    }),
  )

  it.effect("reads an enrollment, with the key fingerprint session-syncer prints", () =>
    Effect.gen(function* () {
      const action = yield* classified(adminCall("POST", "enroll", enrollBody({ note: "x" })))
      assert.deepStrictEqual(action, {
        action: "broker.machine.enroll",
        targets: { broker, host: "ci-runner-01", tier: "ephemeral" },
        unresolved: [],
        unnamed: [],
        broker,
        host: "ci-runner-01",
        enrollment: {
          tier: "ephemeral",
          expiresAtMs: Date.UTC(2027, 0, 5, 12),
          projects: ["acme/api", "acme/web"],
          tokenHash: "0123456789abcdef",
          // sha384 of Python's json.dumps(keys, sort_keys=True, separators=(",", ":")), first 16 hex characters.
          keyId: "e213e60038ea9150",
        },
        unshown: ["note"],
      })
    }),
  )

  it.effect("refuses a body the broker could read another way", () =>
    Effect.gen(function* () {
      const enroll = (overrides: Readonly<Record<string, unknown>>) => adminCall("POST", "enroll", enrollBody(overrides))
      const text = JSON.stringify(enrollBody())
      const directory = directoryBody()
      const bad: ReadonlyArray<readonly [string, AuthorizeRequest, RegExp]> = [
        ["no body", adminCall("POST", "enroll"), /must be a JSON object/],
        ["not JSON", adminCall("POST", "enroll", "{host_id"), /must be a JSON object/],
        ["an array", adminCall("POST", "revoke", "[]"), /must be a JSON object/],
        ["cut short", adminCall("POST", "enroll", text.slice(0, -1)), /must be a JSON object/],
        ["a truncated preview", { ...adminCall("POST", "enroll", text), body_truncated: true }, /too large to show/],
        ["not UTF-8", { ...adminCall("POST", "revoke"), body_b64: "eyJhIjoi_yJ9" }, /not UTF-8/],
        ["a key twice", adminCall("POST", "enroll", text.replace('"tier":"ephemeral"', '"tier":"ephemeral","tier":"controller"')), /holds a key twice/],
        ["an escaped key twice", adminCall("POST", "revoke", '{"host_id":"a","host\\u005fid":"b"}'), /holds a key twice/],
        ["an unknown tier", enroll({ tier: "admin" }), /tier must be one of/],
        ["no tier", enroll({ tier: undefined }), /tier must be one of/],
        ["a number as host", enroll({ host_id: 7 }), /host_id must be/],
        ["a host with a bidi mark", enroll({ host_id: "a\u202eb" }), /host_id must be/],
        ["an ephemeral machine with no expiry", enroll({ expires_at_ms: null }), /needs expires_at_ms/],
        ["an expiry as text", enroll({ expires_at_ms: "2027" }), /whole milliseconds/],
        ["a fractional expiry", enroll({ expires_at_ms: 1.5 }), /whole milliseconds/],
        ["a project as a number", enroll({ allowed_projects: [1] }), /allowed_projects must be/],
        ["projects as text", enroll({ allowed_projects: "acme/web" }), /allowed_projects must be/],
        ["a missing key", enroll({ mldsa65_pub_b64u: undefined }), /mldsa65_pub_b64u must be/],
        ["a raw token in place of its hash", enroll({ token_sha384: "ss_host_x" }), /token_sha384 must be/],
        ["a revoke with an unknown tier", adminCall("POST", "revoke", { host_id: "a", tier: "root" }), /tier must be one of/],
        ["a directory of another format", adminCall("POST", "directory", directoryBody({ format: "v2" })), /directory\.format/],
        ["a directory version as text", adminCall("POST", "directory", directoryBody({ version: "7" })), /directory\.version/],
        ["a host under another name", adminCall("POST", "directory", directoryBody({ hosts: { a: directory.directory.hosts.laptop } })), /hosts\.a\.host_id must be a/],
        ["a directory with no signature", adminCall("POST", "directory", { ...directory, signature: null }), /signature must hold/],
        ["a directory with non-base64url signature", adminCall("POST", "directory", { ...directory, signature: { mldsa65_b64u: "", p384_b64u: "bad!" } }), /signature must hold/],
        [
          "a directory over the machine cap",
          adminCall(
            "POST",
            "directory",
            directoryBody({
              hosts: Object.fromEntries(
                Array.from({ length: ssbrokerMaxDirectoryHosts + 1 }, (_, i) => [
                  `box-${i}`,
                  { ...directory.directory.hosts.buildbox, host_id: `box-${i}`, public_keys: { host_id: `box-${i}`, mldsa65_pub_b64u: "A".repeat(16), p384_sign_pub_b64u: "B".repeat(16), mlkem1024_pub_b64u: "C".repeat(16), p384_kem_pub_b64u: "D".repeat(16) } },
                ]),
              ),
            }),
          ),
          /too many machines/,
        ],
      ]
      for (const [name, call, message] of bad) {
        const failure = yield* refused(call)
        assert.strictEqual(failure.code, "bad_body", name)
        assert.match(failure.message, message, name)
      }
      const sixtyHosts = Object.fromEntries(
        Array.from({ length: 60 }, (_, i) => [
          `box-${i}`,
          { ...directory.directory.hosts.buildbox, host_id: `box-${i}`, public_keys: { host_id: `box-${i}`, mldsa65_pub_b64u: "A".repeat(16), p384_sign_pub_b64u: "B".repeat(16), mlkem1024_pub_b64u: "C".repeat(16), p384_kem_pub_b64u: "D".repeat(16) } },
        ]),
      )
      assert.strictEqual((yield* classified(adminCall("POST", "directory", directoryBody({ hosts: sixtyHosts })))).directory?.hosts.length, 60)
    }),
  )

  it.effect("refuses every other host, path and method", () =>
    Effect.gen(function* () {
      const at = (url: string) => ({ ...adminCall("GET", "machines"), url })
      const tooLongHost = `${"a".repeat(60)}.`.repeat(4) + "example.com"
      const bad: ReadonlyArray<readonly [AuthorizeRequest, string]> = [
        [at(`http://${broker}/v1/admin/machines`), "bad_url"],
        [at(`https://${broker}/v1/admin/machines#frag`), "bad_url"],
        [{ ...adminCall("POST", "enroll", enrollBody()), url: `https://${broker}/v1/admin/enroll#frag` }, "bad_url"],
        [{ ...adminCall("POST", "enroll", enrollBody()), url: `https://${broker}/v1/admin/enroll?x=1` }, "bad_url"],
        [{ ...adminCall("POST", "revoke", { host_id: "buildbox" }), url: `https://${broker}/v1/admin/revoke?x=1` }, "bad_url"],
        [{ ...adminCall("DELETE", "pending-devices/dev-0a1b2c3d"), url: `https://${broker}/v1/admin/pending-devices/dev-0a1b2c3d?x=1` }, "bad_url"],
        [at("https://192.0.2.1/v1/admin/machines"), "wrong_host"],
        [at(`https://${broker}:8443/v1/admin/machines`), "wrong_host"],
        [at(`https://user@${broker}/v1/admin/machines`), "wrong_host"],
        [at(`https://${tooLongHost}/v1/admin/machines`), "wrong_host"],
        [at(`https://${broker}/v1/directory`), "bad_path"],
        [at(`https://${broker}/v1/admin/../machines`), "bad_path"],
        [adminCall("GET", "enroll"), "bad_path"],
        [adminCall("GET", "audit/1"), "bad_path"],
        [adminCall("PUT", "machines/buildbox"), "bad_path"],
        [adminCall("DELETE", "pending-devices"), "bad_path"],
        [adminCall("DELETE", "pending-devices/laptop"), "bad_path"],
        [adminCall("POST", "revoke/buildbox", { host_id: "buildbox" }), "bad_path"],
      ]
      for (const [call, code] of bad) assert.strictEqual((yield* refused(call)).code, code, `${call.method} ${call.url}`)
    }),
  )
})

describe("the broker policy", () => {
  it.effect("lets a controller through only by a rule that names the tier", () =>
    Effect.gen(function* () {
      const controller = yield* classified(adminCall("POST", "enroll", enrollBody({ tier: "controller" })))
      const ephemeral = yield* classified(adminCall("POST", "enroll", enrollBody()))
      const broad = withRules({ action: "broker.machine.enroll", host: "ci-*", mode: "allow" })
      assert.strictEqual(decide(broad, ephemeral).mode, "allow")
      assert.strictEqual(decide(broad, controller).mode, "ask")
      assert.strictEqual(decide(withRules({ action: "broker.machine.enroll", host: "ci-*", tier: "controller", mode: "allow" }), controller).mode, "allow")
      assert.strictEqual(decide({ rules: [{ action: "*", mode: "allow" }], grantCaps: [] }, controller).mode, "ask")
    }),
  )

  it.effect("asks for every write by default, and lets every read through", () =>
    Effect.gen(function* () {
      const writes = [
        adminCall("POST", "enroll", enrollBody()),
        adminCall("POST", "enroll", enrollBody({ tier: "controller" })),
        adminCall("POST", "revoke", { host_id: "buildbox" }),
        adminCall("POST", "directory", directoryBody()),
        adminCall("DELETE", "pending-devices/dev-0a1b2c3d"),
      ]
      for (const call of writes) assert.strictEqual(decide(ssbrokerDefaultPolicy, yield* classified(call)).mode, "ask", call.url)
      for (const path of ["machines", "machines/buildbox", "audit", "directory", "pending-devices"]) {
        assert.strictEqual(decide(ssbrokerDefaultPolicy, yield* classified(adminCall("GET", path))).mode, "allow", path)
      }
    }),
  )

  it.effect("fails closed on a target the request reaches but does not name", () =>
    Effect.gen(function* () {
      const revoke = yield* classified(adminCall("POST", "revoke", { host_id: "buildbox", tier: "ephemeral" }))
      const publish = yield* classified(adminCall("POST", "directory", directoryBody()))
      const rule = (mode: "allow" | "deny"): SsbrokerRule => ({ action: "*", tier: "ephemeral", mode })
      assert.strictEqual(decide({ rules: [rule("allow")], grantCaps: [] }, revoke).mode, "ask")
      assert.strictEqual(decide({ rules: [{ action: "*", host: "buildbox", mode: "allow" }], grantCaps: [] }, publish).mode, "ask")
      assert.strictEqual(decide(withRules(rule("deny")), publish).mode, "deny")
      assert.strictEqual(decide(withRules({ action: "broker.directory.publish", host: "buildbox", mode: "deny" }), publish).mode, "deny")
      assert.strictEqual(decide(withRules({ action: "broker.machine.revoke", broker: "other.example.com", mode: "allow" }), revoke).mode, "ask")
    }),
  )

  it("shows what a rule loosens, tier by tier, and leaves the controller out", () => {
    const next = withRules({ action: "broker.machine.enroll", host: "ci-*", broker, mode: "allow" })
    assert.deepStrictEqual(
      ssbrokerChangeLines(ssbrokerPolicyDiff(ssbrokerDefaultPolicy, next)).map((l) => l.text),
      ["worker_box", "vault", "ephemeral"].map((tier) => `broker.machine.enroll on machine ci-*, tier ${tier}, broker ${broker}: ask → allow`),
    )
    const { loopholes, summary } = ssbrokerPolicyChangePresentation(ssbrokerDefaultPolicy, next)
    assert.isTrue(summary.loosens)
    assert.lengthOf(loopholes, 3)
    assert.deepStrictEqual(ssbrokerShadowedAddedRules(ssbrokerDefaultPolicy, next), [])
  })

  it("counts a change too large to compare as loosening, and refuses it from an agent", () => {
    const rules = Array.from({ length: 60 }, (_, i): SsbrokerRule => ({ action: "broker.machine.revoke", host: `h${i}`, broker: `b${i}.example.com`, mode: "deny" }))
    const next = withRules(...rules)
    assert.isTrue(ssbrokerPolicyChangePresentation(ssbrokerDefaultPolicy, next).summary.too_large)
    assert.deepStrictEqual(ssbrokerAgentProposalIssue(ssbrokerDefaultPolicy, next), { _tag: "TooLarge" })
  })

  it("marks an allow of an enroll, a revoke or a publish as high impact", () => {
    const issue = (action: string) =>
      Result.map(applySsbrokerEdits(ssbrokerDefaultPolicy, [{ _tag: "AddRule", rule: { action, host: "*", mode: "allow" } }]), (next) => ssbrokerAgentProposalIssue(ssbrokerDefaultPolicy, next)?._tag)
    assert.deepStrictEqual(
      ["broker.machine.enroll", "broker.machine.revoke", "broker.directory.publish", "broker.pending_device.delete"].map((a) => Result.getOrThrow(issue(a))),
      ["HighImpact", "HighImpact", "HighImpact", undefined],
    )
  })

  it("catches decoy prefix and case-folded rules in policy diff and high-impact checks", () => {
    const decoyController = withRules(
      { action: "broker.machine.enroll", tier: "controller", when: { agent: "_*" }, mode: "ask" },
      { action: "broker.machine.enroll", tier: "controller", mode: "allow" },
    )
    const decoyDiff = ssbrokerPolicyDiff(ssbrokerDefaultPolicy, decoyController)
    assert.isTrue(ssbrokerDiffLoosens(decoyDiff))
    assert.strictEqual(ssbrokerAgentProposalIssue(ssbrokerDefaultPolicy, decoyController)?._tag, "HighImpact")

    const decoyDirectory = Result.getOrThrow(
      applySsbrokerEdits(ssbrokerDefaultPolicy, [
        { _tag: "RemoveRule", rule: { action: "broker.directory.publish", mode: "ask" } },
        { _tag: "AddRule", rule: { action: "broker.directory.publish", when: { agent: "_*" }, mode: "ask" } },
        { _tag: "AddRule", rule: { action: "broker.directory.publish", mode: "allow" } },
      ]),
    )
    assert.isTrue(ssbrokerDiffLoosens(ssbrokerPolicyDiff(ssbrokerDefaultPolicy, decoyDirectory)))
    assert.strictEqual(ssbrokerAgentProposalIssue(ssbrokerDefaultPolicy, decoyDirectory)?._tag, "HighImpact")

    const nestedHost = withRules(
      { action: "broker.machine.enroll", host: "ci-a*", mode: "ask" },
      { action: "broker.machine.enroll", host: "ci-*", mode: "allow" },
    )
    assert.isTrue(ssbrokerDiffLoosens(ssbrokerPolicyDiff(ssbrokerDefaultPolicy, nestedHost)))
    assert.strictEqual(ssbrokerAgentProposalIssue(ssbrokerDefaultPolicy, nestedHost)?._tag, "HighImpact")

    const foldedAgent = withRules(
      { action: "broker.machine.enroll", when: { agent: "CI-A*" }, mode: "ask" },
      { action: "broker.machine.enroll", when: { agent: "ci-*" }, mode: "allow" },
    )
    assert.isTrue(ssbrokerDiffLoosens(ssbrokerPolicyDiff(ssbrokerDefaultPolicy, foldedAgent)))
    assert.strictEqual(ssbrokerAgentProposalIssue(ssbrokerDefaultPolicy, foldedAgent)?._tag, "HighImpact")

    // Exhausting distinguishing characters under one prefix fails closed as TooLarge / loosens.
    const alphabet = [..."~!#%&+,-.:;=@^_0123456789abcdefghijklmnopqrstuvwxyz/"]
    const exhausted = withRules(
      { action: "broker.machine.revoke", host: "p-*", mode: "allow" },
      ...alphabet.map((ch): SsbrokerRule => ({ action: "broker.machine.revoke", host: `p-${ch}*`, mode: "ask" })),
    )
    assert.isTrue(ssbrokerPolicyDiff(ssbrokerDefaultPolicy, exhausted).tooLargeToCompare)
    assert.isTrue(ssbrokerDiffLoosens(ssbrokerPolicyDiff(ssbrokerDefaultPolicy, exhausted)))
    assert.deepStrictEqual(ssbrokerAgentProposalIssue(ssbrokerDefaultPolicy, exhausted), { _tag: "TooLarge" })
  })
})

describe("the broker approval", () => {
  it.effect("shows what an enrollment hands out, and warns of a controller", () =>
    Effect.gen(function* () {
      const intent = yield* intentOf(adminCall("POST", "enroll", enrollBody({ tier: "controller", expires_at_ms: null, allowed_projects: null, note: "x" })))
      assert.deepStrictEqual(factsOf(intent), {
        Action: "Enroll ci-runner-01 as controller",
        Summary: `enroll ci-runner-01 as controller on ${broker}`,
        "Broker machine": "ci-runner-01",
        Tier: "controller",
        Expires: "never",
        Projects: "all",
        "Public key fingerprint": "e213e60038ea9150",
        "Token hash starts with": "0123456789abcdef",
        Broker: broker,
        "Not shown here": "note",
        "Finding: Controller": "A controller can send instructions to all your other machines, as you.",
        "Finding: If already enrolled": "If this machine is already enrolled, approving replaces its keys, token and tier, and undoes a revoke.",
      })
      const found = ssbrokerPresenter.approval(intent).find((section) => section.title === "What scro found in the request")
      assert.deepStrictEqual(found?.items.map((item) => item.label), ["Finding: Controller", "Finding: If already enrolled"])
      assert.strictEqual(ssbrokerPresenter.approval(intent)[0]?.title, "Enroll ci-runner-01 as controller")
      const context = ssbrokerApprovalContext(ssbrokerDefaultPolicy, intent, null)
      assert.deepStrictEqual(context.map((c) => [c.label, c.tone]), [["Finding: Controller", "danger"], ["Not shown here", "warning"], ["No grant", "info"]])
      assert.isNull(ssbrokerGrantOffer(ssbrokerDefaultPolicy, intent))
      assert.deepStrictEqual(ssbrokerStopAskingDrafts(ssbrokerDefaultPolicy, intent), [])
    }),
  )

  it.effect("shows a revoke, a directory and a pending device", () =>
    Effect.gen(function* () {
      const revoke = factsOf(yield* intentOf(adminCall("POST", "revoke", { host_id: "buildbox", tier: "worker_box" })))
      assert.deepInclude(revoke, { "Broker machine": "buildbox", "Tier the request states, which the broker ignores": "worker_box" })
      const extra = { ...directoryBody({ note: 1 }), extra: true }
      const directory = factsOf(yield* intentOf(adminCall("POST", "directory", extra)))
      assert.deepInclude(directory, {
        Version: "7",
        Controllers: "laptop",
        "Revoked machines": "old-box",
        "Machine laptop": "controller; key feeef59530e4f964; expires never; projects all",
        "Machine old-box": "revoked from 2026-12-20 00:00 UTC; worker_box; key deeb3596bbfd86af; expires never; projects all",
        "Issued by": "laptop",
        "Root key fingerprint": "0011223344556677",
        "Directory expires": "2027-03-27 00:00 UTC",
        "Not shown here": "extra, directory.note",
      })
      const device = yield* intentOf(adminCall("DELETE", "pending-devices/dev-0a1b2c3d", { why: "x" }))
      assert.deepInclude(factsOf(device), { "Pending device": "dev-0a1b2c3d", "Not shown here": "why" })
      assert.strictEqual(ssbrokerNoGrantReason(ssbrokerDefaultPolicy, device), "broker.pending_device.delete gets no grant: each request needs its own approval")
    }),
  )

  it.effect("titles every request that asks with a verb, so its sentence reads whole", () =>
    Effect.gen(function* () {
      const asking = [
        adminCall("POST", "enroll", enrollBody()),
        adminCall("POST", "revoke", { host_id: "buildbox" }),
        adminCall("POST", "directory", directoryBody()),
        adminCall("DELETE", "pending-devices/dev-0a1b2c3d"),
      ]
      for (const call of asking) {
        const title = ssbrokerPresenter.approval(yield* intentOf(call))[0]?.title ?? ""
        assert.notMatch(titleWords(title), /^run /)
      }
    }),
  )

  it.effect("shows a directory's swapped keys, wider projects and members the page does not know", () =>
    Effect.gen(function* () {
      const { hosts } = directoryBody().directory
      const machine = (laptop: Readonly<Record<string, unknown>>) =>
        Effect.map(intentOf(adminCall("POST", "directory", directoryBody({ hosts: { ...hosts, laptop: { ...hosts.laptop, ...laptop } } }))), factsOf)
      const before = yield* machine({ allowed_projects: ["acme/web"] })
      const keys = yield* machine({ allowed_projects: ["acme/web"], public_keys: { ...hosts.laptop.public_keys, p384_kem_pub_b64u: "E".repeat(130) } })
      const projects = yield* machine({ allowed_projects: null })
      const extra = yield* machine({ allowed_projects: ["acme/web"], public_keys: { ...hosts.laptop.public_keys, more: 1 } })
      const shown = [before, keys, projects].map((facts) => facts["Machine laptop"])
      assert.strictEqual(new Set(shown).size, 3)
      assert.strictEqual(before["Machine buildbox"], keys["Machine buildbox"])
      assert.strictEqual(extra["Not shown here"], "directory.hosts.laptop.public_keys.more")
    }),
  )

  it.effect("keeps a future-revoked controller in Controllers and timestamps its future revoke", () =>
    Effect.gen(function* () {
      const { hosts } = directoryBody().directory
      const future = Date.UTC(2099, 0, 1)
      const call = adminCall(
        "POST",
        "directory",
        directoryBody({
          hosts: {
            ...hosts,
            "evil-box": { ...hosts.laptop, host_id: "evil-box", public_keys: { ...hosts.laptop.public_keys, host_id: "evil-box" }, revoked_at_ms: future },
          },
        }),
      )
      const { actions, url } = yield* classifySsbroker(call)
      const decision = evaluateSsbroker(ssbrokerDefaultPolicy, { agentId: call.agent_id, actions })
      const intent = buildSsbrokerIntent({
        call,
        url,
        decision,
        gathered: gatherSsbrokerIntent(decision, Date.UTC(2026, 11, 27, 12)),
        credential: { id: ssbrokerCredentialId },
        bodyHmac: "b".repeat(64),
      })
      const facts = factsOf(intent)
      assert.strictEqual(facts["Controllers"], "evil-box (revoked from 2099-01-01 00:00 UTC), laptop")
      assert.strictEqual(facts["Revoked machines"], "old-box, evil-box (from 2099-01-01 00:00 UTC)")
      const labels = intent.facts.map((f) => f.label)
      assert.isBelow(labels.indexOf("Machine evil-box"), labels.indexOf("Machine buildbox"))
      assert.isBelow(labels.indexOf("Machine buildbox"), labels.indexOf("Machine old-box"))
    }),
  )

  it.effect("names a changed request at the re-check", () =>
    Effect.gen(function* () {
      const intent = yield* intentOf(adminCall("POST", "enroll", enrollBody()))
      const same = yield* classified(adminCall("POST", "enroll", enrollBody()))
      const other = yield* classified(adminCall("POST", "enroll", enrollBody({ ...publicKeys, p384_kem_pub_b64u: "E".repeat(130) })))
      const revoke = yield* classified(adminCall("POST", "revoke", { host_id: "ci-runner-01" }))
      assert.isUndefined(ssbrokerRecheckDifference(intent.actions, [same]))
      assert.strictEqual(ssbrokerRecheckDifference(intent.actions, [other]), "what broker.machine.enroll sends changed")
      assert.strictEqual(ssbrokerRecheckDifference(intent.actions, [revoke]), "the action changed from broker.machine.enroll to broker.machine.revoke")
      assert.strictEqual(ssbrokerRecheckDifference(intent.actions, []), "the broker request changed")
    }),
  )
})

describe("the broker grants", () => {
  const limit = { minutes: 60, uses: 10 }
  const now = Date.UTC(2026, 11, 27)

  it.effect("covers one ephemeral machine with the same projects, no later expiry and no unseen field", () =>
    Effect.gen(function* () {
      const action = yield* classified(adminCall("POST", "enroll", enrollBody()))
      const scope = Result.getOrThrow(ssbrokerGrantScopeFor(ssbrokerDefaultPolicy, { agentId: "laptop-claude", action, limit }))
      const grant: SsbrokerGrant = { id: "grt_1", scope, createdAt: now, used: 0 }
      const covered = (overrides: Readonly<Record<string, unknown>>, agentId = "laptop-claude", at = now) =>
        Effect.map(classified(adminCall("POST", "enroll", enrollBody(overrides))), (a) =>
          coveringSsbrokerGrants(ssbrokerDefaultPolicy, decide(ssbrokerDefaultPolicy, a, agentId), [grant], { agentId, now: at }) !== undefined,
        )
      assert.isTrue(yield* covered({}))
      assert.isTrue(yield* covered({ expires_at_ms: Date.UTC(2027, 0, 1), p384_kem_pub_b64u: "E".repeat(130), allowed_projects: ["acme/api", "acme/web"] }))
      assert.isFalse(yield* covered({ expires_at_ms: Date.UTC(2027, 0, 6) }))
      assert.isFalse(yield* covered({ host_id: "ci-runner-02" }))
      assert.isFalse(yield* covered({ tier: "worker_box" }))
      assert.isFalse(yield* covered({ tier: "controller" }))
      assert.isFalse(yield* covered({ allowed_projects: null }))
      assert.isFalse(yield* covered({ note: "x" }))
      assert.isFalse(yield* covered({}, "other-machine"))
      assert.isFalse(yield* covered({}, "laptop-claude", now + 60 * 60_000))
    }),
  )

  it.effect("offers a grant and a rule for one machine on an ephemeral enroll and on a revoke, and none past the cap", () =>
    Effect.gen(function* () {
      for (const call of [adminCall("POST", "enroll", enrollBody()), adminCall("POST", "revoke", { host_id: "ci-runner-01" })]) {
        const intent = yield* intentOf(call)
        assert.deepStrictEqual(ssbrokerGrantOffer(ssbrokerDefaultPolicy, intent)?.choices.map((c) => c.width), ["host"])
        const [draft, ...others] = ssbrokerStopAskingDrafts(ssbrokerDefaultPolicy, intent)
        assert.lengthOf(others, 0)
        assert.deepInclude(draft?.rule, { host: "ci-runner-01", broker, mode: "allow" })
      }
      const worker = yield* classified(adminCall("POST", "enroll", enrollBody({ tier: "worker_box" })))
      const revoke = yield* classified(adminCall("POST", "revoke", { host_id: "ci-runner-01" }))
      const refusal = (action: SsbrokerCallAction, minutes: number) =>
        Result.match(ssbrokerGrantScopeFor(ssbrokerDefaultPolicy, { agentId: "laptop-claude", action, limit: { minutes, uses: 1 } }), { onSuccess: () => "granted", onFailure: (e) => e.reason })
      assert.deepStrictEqual([refusal(worker, 15), refusal(revoke, 61), refusal(revoke, 60)], ["not-grantable", "cap-exceeded", "granted"])
    }),
  )

  it.effect("keeps an unseen field out of a grant made from the stored approval", () =>
    Effect.gen(function* () {
      const intent = yield* intentOf(adminCall("POST", "revoke", { host_id: "ci-runner-01", reason: "x" }))
      assert.isTrue(intent.facts.some((f) => f.key === unshownKey))
      assert.isNull(ssbrokerGrantOffer(ssbrokerDefaultPolicy, intent))
    }),
  )

  it.effect("distinguishes absent, empty and named projects and formats expiry as time in the grant view", () =>
    Effect.gen(function* () {
      const offerFor = (allowed_projects: unknown) =>
        Effect.map(intentOf(adminCall("POST", "enroll", enrollBody({ allowed_projects }))), (intent) => ssbrokerGrantOffer(ssbrokerDefaultPolicy, intent))
      const all = yield* offerFor(null)
      const none = yield* offerFor([])
      const named = yield* offerFor(["acme/api", "acme/web"])
      const scopes = [all?.choices[0]?.scope, none?.choices[0]?.scope, named?.choices[0]?.scope]
      assert.strictEqual(new Set(scopes).size, 3)
      assert.include(scopes[0] ?? "", '"projects":"all projects"')
      assert.include(scopes[1] ?? "", '"projects":"no project"')
      assert.include(scopes[2] ?? "", '"projects":["acme/api","acme/web"]')
      assert.deepInclude(all?.choices[0]?.view ?? [], { label: "Projects", ref: "/projects", style: "plain" })
      assert.deepInclude(none?.choices[0]?.view ?? [], { label: "Projects", ref: "/projects", style: "plain" })
      assert.deepInclude(named?.choices[0]?.view ?? [], { label: "Project", ref: "/projects/0", style: "code" })
      assert.deepInclude(all?.choices[0]?.view ?? [], { label: "Latest expiry", ref: "/expiresAtMs", style: "time" })
      assert.include(all?.choices[0]?.label ?? "", "2027-01-05 12:00 UTC")
    }),
  )

  it.effect("omits the grant offer when an ephemeral enroll's projects exceed render bounds", () =>
    Effect.gen(function* () {
      const manyProjects = Array.from({ length: 60 }, (_, i) => `acme/project-${String(i).padStart(2, "0")}`)
      const manyIntent = yield* intentOf(adminCall("POST", "enroll", enrollBody({ allowed_projects: manyProjects })))
      assert.isNull(ssbrokerGrantOffer(ssbrokerDefaultPolicy, manyIntent))
      assert.match(ssbrokerNoGrantReason(ssbrokerDefaultPolicy, manyIntent) ?? "", /too many projects/)

      const hugeProjects = Array.from({ length: 25 }, (_, i) => `acme/${String(i).padStart(2, "0")}-${"p".repeat(180)}`)
      const hugeIntent = yield* intentOf(adminCall("POST", "enroll", enrollBody({ allowed_projects: hugeProjects })))
      assert.isNull(ssbrokerGrantOffer(ssbrokerDefaultPolicy, hugeIntent))
      assert.match(ssbrokerNoGrantReason(ssbrokerDefaultPolicy, hugeIntent) ?? "", /too many projects/)
    }),
  )
})
