import { assert, describe, it } from "@effect/vitest"
import { Option, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import type { AuthorizeRequest } from "../authorize-request"
import type { ClassifiedAction } from "./classified-action"
import {
  type CredentialMap,
  chooseCallCredential,
  chooseCredential,
  lookupCredentials,
  missingCredentialDetail,
  missingPolicyCredentials,
  requestOwners,
} from "./credentials"
import { utf8 } from "../digest"
import { graphqlReadOwners } from "./graphql-read-owners"
import { defaultPolicy, Policy } from "./policy"

const map: CredentialMap = {
  credentials: [
    { credential: "github-acme", owner: "acme" },
    { credential: "github-alice", owner: "alice" },
  ],
}
const candidates = ["github-acme", "github-alice"]

const choose = (owners: ReadonlyArray<string | undefined>, options: { read?: boolean; map?: CredentialMap; candidates?: ReadonlyArray<string> } = {}) =>
  chooseCredential({ candidates: options.candidates ?? candidates, map: options.map ?? map, owners, read: options.read ?? false })

const refusal = (choice: ReturnType<typeof chooseCredential>) => (choice._tag === "Refused" ? choice.message : "")

describe("chooseCredential", () => {
  it("picks the candidate mapped to the one owner every action acts under", () => {
    assert.deepStrictEqual(choose(["acme"]), { _tag: "Chosen", credential: "github-acme", owner: "acme" })
    assert.deepStrictEqual(choose(["alice", "alice"]), { _tag: "Chosen", credential: "github-alice", owner: "alice" })
  })

  it("denies actions on several owners, naming them", () => {
    const choice = choose(["acme", "alice"])
    assert.strictEqual(choice._tag, "Refused")
    assert.match(refusal(choice), /^scro: denied a request on repos of several owners \(acme, alice\)/)
  })

  it("denies an owner no credential is mapped to, naming the owner and what the person can do", () => {
    const choice = choose(["bob"])
    assert.match(refusal(choice), /^scro: no GitHub token is mapped to owner bob\n/)
    assert.include(refusal(choice), "the person lists bob on the scro policy page and vaults a fine-grained token for bob")
    assert.include(refusal(choice), "Without such a token, this action is not available through scro for bob.")
  })

  it("denies a write whose owner scro cannot tell", () => {
    assert.match(refusal(choose([undefined])), /^scro cannot tell which GitHub owner/)
    assert.match(refusal(choose(["acme", undefined])), /^scro cannot tell which GitHub owner/)
  })

  it("sends a read it cannot route only with the read credential, and only when one is named", () => {
    const withRead: CredentialMap = { ...map, readCredential: "github-alice" }
    for (const owners of [[undefined], ["acme", "alice"], ["bob"]]) {
      assert.deepStrictEqual(choose(owners, { read: true, map: withRead }), {
        _tag: "Chosen",
        credential: "github-alice",
        owner: "alice",
      })
      assert.strictEqual(choose(owners, { read: false, map: withRead })._tag, "Refused")
      assert.match(refusal(choose(owners, { read: true })), /Name a read credential on the scro policy page/)
    }
    assert.deepStrictEqual(choose(["acme"], { read: true, map: withRead }), {
      _tag: "Chosen",
      credential: "github-acme",
      owner: "acme",
    })
  })

  it("never picks a credential the proxy process did not offer", () => {
    const withRead: CredentialMap = { ...map, readCredential: "github-ro" }
    const choice = choose(["acme"], { candidates: ["github-alice"], map: withRead, read: true })
    assert.strictEqual(choice._tag, "Refused")
    assert.match(refusal(choice), /^scro: the token for owner acme, credential github-acme, is not one the proxy process offered \(github-alice\)/)
    assert.match(refusal(choice), /The read credential github-ro is not one the proxy process offered/)
    // Every combination: a chosen credential is always a candidate.
    const ids = ["github-acme", "github-alice", "github-main", "github-ro"]
    const ownerSets = [[], ["acme"], ["alice"], ["bob"], [undefined], ["acme", "alice"]]
    for (const offered of [["github-acme"], ["github-alice"], ["github-main"], ["github-acme", "github-ro"]]) {
      for (const owners of ownerSets) {
        for (const read of [true, false]) {
          for (const readCredential of [undefined, ...ids]) {
            const choice = choose(owners, {
              candidates: offered,
              read,
              map: readCredential === undefined ? map : { ...map, readCredential },
            })
            if (choice._tag === "Chosen") assert.include(offered, choice.credential)
          }
        }
      }
    }
  })

  it("passes a one-credential broker's credential the map does not name, as v1 did", () => {
    assert.deepStrictEqual(choose([undefined], { candidates: ["github-main"] }), { _tag: "Chosen", credential: "github-main" })
    assert.deepStrictEqual(choose(["bob"], { candidates: ["github-main"], map: {} }), { _tag: "Chosen", credential: "github-main" })
    // A mapped single credential still covers only its owner.
    assert.match(refusal(choose(["bob"], { candidates: ["github-acme"] })), /owner bob/)
  })
})

describe("graphqlReadOwners", () => {
  const body = (query: string, variables?: object) => JSON.stringify({ query, ...(variables === undefined ? {} : { variables }) })

  it("reads the owner of each top-level repository, owner, organization or user field", () => {
    assert.deepStrictEqual(
      graphqlReadOwners(
        body(
          `query PullRequestByNumber($owner: String!, $repo: String!) { repository(owner: $owner, name: $repo) { pullRequest(number: 1) { id } } viewer { login } }`,
          { owner: "Acme", repo: "web" },
        ),
      ),
      ["acme"],
    )
    assert.deepStrictEqual(
      graphqlReadOwners(body(`{ a: repository(owner: "acme", name: "x") { id } ...F } fragment F on Query { organization(login: "Alice") { id } }`)),
      ["acme", "alice"],
    )
    assert.deepStrictEqual(
      graphqlReadOwners(body(`query Q($o: String = "acme") { repositoryOwner(login: $o) { id } }`)),
      ["acme"],
    )
  })

  it("cannot tell for a node lookup, a search, a missing or non-string owner, or a body that does not parse", () => {
    for (const unknown of [
      body(`{ node(id: "PR_1") { id } }`),
      body(`{ repository(owner: "acme", name: "x") { id } search(query: "x", type: REPOSITORY) { repositoryCount } }`),
      body(`query Q($o: String) { repository(owner: $o, name: "x") { id } }`),
      body(`query Q($o: String) { repository(owner: $o, name: "x") { id } }`, { o: 1 }),
      body(`{ repository(owner: "a/b", name: "x") { id } }`),
      body(`{ ...Missing }`),
      "{",
      body("query {"),
    ]) {
      assert.isUndefined(graphqlReadOwners(unknown), unknown)
    }
  })

  it("names no owner for a query of the viewer only, and ignores mutations", () => {
    assert.deepStrictEqual(graphqlReadOwners(body(`{ viewer { login } __typename }`)), [])
    assert.deepStrictEqual(graphqlReadOwners(body(`mutation { addComment(input: {}) { clientMutationId } }`)), [])
  })
})

describe("requestOwners", () => {
  const read: ClassifiedAction = { action: "read", targets: {}, unresolved: [] }
  const graphql = { method: "POST", url: "https://api.github.com/graphql" }
  const query = utf8(JSON.stringify({ query: `{ repository(owner: "acme", name: "x") { id } }` }))

  it("takes each action's owner, and a GraphQL query's owners for its read", () => {
    const push: ClassifiedAction = { action: "git.push", targets: { repo: "alice/x", branch: "b" }, unresolved: [] }
    assert.deepStrictEqual(requestOwners({ ...graphql, body: query }, [read]), ["acme"])
    assert.deepStrictEqual(requestOwners({ ...graphql, body: query }, [read, push]), ["acme", "alice"])
    assert.deepStrictEqual(requestOwners({ method: "GET", url: "https://api.github.com/user", body: new Uint8Array() }, [read]), [
      undefined,
    ])
    const viewerOnly = utf8(JSON.stringify({ query: "{ viewer { login } }" }))
    assert.deepStrictEqual(requestOwners({ ...graphql, body: viewerOnly }, [read]), [undefined])
  })

  it("chooses among a broker call's candidates", () => {
    const call: AuthorizeRequest = {
      request_id: "req_1",
      gate: "github",
      agent_id: "laptop",
      agent_addr: "192.0.2.10",
      credential_ids: ["github-acme", "github-alice"],
      credential_stamps: { "github-acme": "1".repeat(32), "github-alice": "2".repeat(32) },
      method: "POST",
      url: "https://api.github.com/graphql",
      headers: {},
      body_b64: Base64Url.encode(query),
      body_truncated: false,
      body_sha256: "0".repeat(64),
      signing: null,
    }
    assert.deepStrictEqual(chooseCallCredential(call, { url: graphql.url, actions: [read] }, map), {
      _tag: "Chosen",
      credential: "github-acme",
      owner: "acme",
    })
  })
})

describe("lookupCredentials", () => {
  it("reads a repo with its owner's credential, else the read credential", () => {
    const lookups = lookupCredentials({ ...map, readCredential: "github-ro" }, "github-main")
    assert.deepStrictEqual(lookups.forOwner("acme"), ["github-acme"])
    assert.deepStrictEqual(lookups.forOwner("bob"), ["github-ro"])
    assert.deepStrictEqual(lookups.unrouted, ["github-ro", "github-acme", "github-alice"])
    const noRead = lookupCredentials(map, "github-main")
    assert.deepStrictEqual(noRead.forOwner("bob"), [])
    assert.deepStrictEqual(noRead.unrouted, ["github-acme", "github-alice"])
  })

  it("reads with the configured credential while the policy maps none", () => {
    const lookups = lookupCredentials({}, "github-main")
    assert.deepStrictEqual(lookups.forOwner("acme"), ["github-main"])
    assert.deepStrictEqual(lookups.unrouted, ["github-main"])
    assert.deepStrictEqual(lookupCredentials({}, undefined).unrouted, [])
  })
})

describe("the policy's credential map", () => {
  it("decodes without one, and refuses a credential or an owner mapped twice", () => {
    const decode = Schema.decodeUnknownOption(Policy)
    const policy = defaultPolicy(["acme"])
    assert.isTrue(Option.isSome(decode(policy)))
    assert.isTrue(Option.isSome(decode({ ...policy, ...map, readCredential: "github-ro" })))
    for (const bad of [
      { credentials: [{ credential: "github-acme", owner: "acme" }, { credential: "github-acme", owner: "bob" }] },
      { credentials: [{ credential: "github-acme", owner: "acme" }, { credential: "github-two", owner: "acme" }] },
      { credentials: [{ credential: "GitHub", owner: "acme" }] },
      { credentials: [{ credential: "github-acme", owner: "Acme" }] },
      { readCredential: "" },
    ]) {
      assert.isTrue(Option.isNone(decode({ ...policy, ...bad })), JSON.stringify(bad))
    }
  })

  it("lists policy credentials missing from the vault and names each by role", () => {
    const withRead: CredentialMap = { ...map, readCredential: "github-ro" }
    assert.deepStrictEqual(missingPolicyCredentials(withRead, ["github-alice"]), [
      { credential: "github-ro", role: "read" },
      { credential: "github-acme", role: "owner", owner: "acme" },
    ])
    // Deduplicates when the read credential is also mapped to an owner.
    assert.deepStrictEqual(missingPolicyCredentials({ ...map, readCredential: "github-acme" }, ["github-alice"]), [
      { credential: "github-acme", role: "read" },
    ])
    assert.deepStrictEqual(missingPolicyCredentials(withRead, ["github-ro", "github-acme", "github-alice"]), [])
    assert.strictEqual(
      missingCredentialDetail(withRead, "github-ro"),
      "the policy's read credential github-ro is not in the vault; the person changes it on the policy page (GitHub tokens)",
    )
    assert.strictEqual(
      missingCredentialDetail(withRead, "github-acme"),
      "the policy's credential github-acme for acme is not in the vault; the person changes it on the policy page (GitHub tokens)",
    )
    assert.strictEqual(missingCredentialDetail({}, "github-main"), "the configured credential github-main is not in the vault")
  })
})
