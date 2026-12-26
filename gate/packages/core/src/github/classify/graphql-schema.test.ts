/**
 * Completeness gate against GitHub's public GraphQL schema
 * (`github-schema.fixture.ts` records its source and version).
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Schema } from "effect"
import {
  type GraphQLInputField,
  type GraphQLInputType,
  isEnumType,
  isInputObjectType,
  isInterfaceType,
  isListType,
  isNonNullType,
  Kind,
  parse,
  type SelectionSetNode,
} from "graphql"
import { ClassifiedAction } from "../classified-action"
import { readThroughHash, readThroughQueries } from "../read-through"
import { type NodeInfo, Resolver, ResolverError } from "../resolver"
import { classifyGraphql, mutationRules, writeOtherMutations } from "./graphql"
import {
  githubSchema,
  mutationType,
  schemaErrors,
  schemaSdl,
  vendoredSchemaSha256,
} from "./github-schema.fixture"
import type { Json, JsonObject } from "./graphql-mutations"

const mutationFields = Object.values(mutationType.getFields())
const mutationNames = mutationFields.map((f) => f.name)

/** Field names that point at the locked category (D24): credentials and access grants. */
const lockedVocabulary = /key|invit|collaborator|hook|runner|token|transfer|visibility|codespace/i

/**
 * `write.other` fields whose name matches `lockedVocabulary`, each checked by
 * hand: none creates a credential or grants access.
 */
const lockedVocabularyReviewed = new Set(["transferIssue"])

/** Mapped fields whose node has no repo in the node lookup (`Environment`), so `repo` stays unresolved. */
const repoNotResolvable = new Set([
  "updateEnvironment",
  "deleteEnvironment",
  "pinEnvironment",
  "reorderEnvironment",
  // A check suite names no workflow run scro can look up, so `event` stays unresolved (D123).
  "rerequestCheckSuite",
])

describe("vendored GitHub schema", () => {
  it.effect("is the recorded file", () =>
    Effect.gen(function* () {
      assert.strictEqual(yield* readThroughHash(schemaSdl), vendoredSchemaSha256)
    }),
  )

  it("has a Mutation type whose fields each take only `input`", () => {
    assert.isAbove(mutationFields.length, 200)
    for (const field of mutationFields) {
      assert.deepStrictEqual(
        field.args.map((a) => a.name),
        ["input"],
        field.name,
      )
    }
  })
})

describe("mutation coverage", () => {
  it("maps every Mutation field or keeps it write.other on purpose", () => {
    const missing = mutationNames.filter(
      (name) => !Object.hasOwn(mutationRules, name) && !Object.hasOwn(writeOtherMutations, name),
    )
    assert.deepStrictEqual(missing, [], "new GitHub mutations need a rule or a write.other reason")
  })

  it("names no field twice and no field GitHub does not have", () => {
    const known = new Set(mutationNames)
    for (const name of Object.keys(mutationRules)) {
      assert.isTrue(known.has(name), `mutationRules.${name} is not in the schema`)
      assert.isFalse(Object.hasOwn(writeOtherMutations, name), `${name} is in both tables`)
    }
    for (const name of Object.keys(writeOtherMutations)) {
      assert.isTrue(known.has(name), `writeOtherMutations.${name} is not in the schema`)
    }
  })

  it("leaves no locked-vocabulary field to write.other without review", () => {
    const onlyWriteOther = (name: string) =>
      Object.hasOwn(writeOtherMutations, name) || mutationRules[name]?.actions.every((a) => a === "write.other") === true
    const unreviewed = [...Object.keys(writeOtherMutations), ...Object.keys(mutationRules)].filter(
      (name) => onlyWriteOther(name) && lockedVocabulary.test(name) && !lockedVocabularyReviewed.has(name),
    )
    assert.deepStrictEqual(unreviewed, [])
    for (const name of lockedVocabularyReviewed) {
      assert.isTrue(onlyWriteOther(name), `${name} is reviewed but not write.other`)
    }
  })
})

// --- Generated requests ------------------------------------------------------

/** `@possibleTypes(concreteTypes: [...])` on an input field: the node types an `ID` takes. */
const possibleTypes = (field: GraphQLInputField): ReadonlyArray<string> => {
  const directive = field.astNode?.directives?.find((d) => d.name.value === "possibleTypes")
  const concrete = directive?.arguments?.find((a) => a.name.value === "concreteTypes")?.value
  if (concrete?.kind !== Kind.LIST) return []
  return concrete.values.flatMap((v) => (v.kind === Kind.STRING ? [v.value] : []))
}

const scalarSamples: Readonly<Record<string, Json>> = {
  String: "x",
  Int: 1,
  Float: 1,
  Boolean: true,
  GitObjectID: "0123456789abcdef0123456789abcdef01234567",
  GitRefname: "refs/heads/feature",
  GitSSHRemote: "git@github.com:acme/web.git",
  URI: "https://example.com",
  HTML: "<p>x</p>",
  DateTime: "2026-01-01T00:00:00Z",
  Date: "2026-01-01",
  Base64String: "eA==",
  X509Certificate: "x",
  PreciseDateTime: "2026-01-01T00:00:00.000Z",
  BigInt: "1",
}

/** A value of `type`, filling required input fields only. `ID`s name their type: `PullRequest:1`. */
const sample = (type: GraphQLInputType, field: GraphQLInputField | undefined): Json => {
  if (isNonNullType(type)) return sample(type.ofType, field)
  if (isListType(type)) return [sample(type.ofType, field)]
  if (isEnumType(type)) return type.getValues()[0]?.name ?? "x"
  if (isInputObjectType(type)) {
    const object: Record<string, Json> = {}
    for (const f of Object.values(type.getFields())) {
      if (isNonNullType(f.type) && f.defaultValue === undefined) object[f.name] = sample(f.type, f)
    }
    return object
  }
  if (type.name === "ID") return `${(field === undefined ? [] : possibleTypes(field))[0] ?? "Node"}:1`
  return scalarSamples[type.name] ?? "x"
}

/** Optional input fields a rule needs to say anything useful. */
const sampleOverrides: Readonly<Record<string, JsonObject>> = {
  mergePullRequest: { expectedHeadOid: "0123456789abcdef0123456789abcdef01234567" },
  enablePullRequestAutoMerge: { expectedHeadOid: "0123456789abcdef0123456789abcdef01234567" },
  enqueuePullRequest: { expectedHeadOid: "0123456789abcdef0123456789abcdef01234567" },
  createRef: { name: "refs/heads/feature" },
  createCommitOnBranch: { branch: { repositoryNameWithOwner: "acme/web", branchName: "feature" } },
  addLabelsToLabelable: { labelIds: ["Label:1"] },
  createLinkedBranch: { name: "feature" },
  approveDeployments: { environmentIds: ["Environment:1"] },
  rejectDeployments: { environmentIds: ["Environment:1"] },
  acceptTopicSuggestion: { repositoryId: "Repository:1" },
  declineTopicSuggestion: { repositoryId: "Repository:1" },
  addPullRequestReviewComment: { pullRequestId: "PullRequest:1" },
  addPullRequestReviewThread: { pullRequestReviewId: "PullRequestReview:1" },
  submitPullRequestReview: { pullRequestReviewId: "PullRequestReview:1" },
  // A discussion's labels cannot be listed, so clearing them stays unresolved.
  clearLabelsFromLabelable: { labelableId: "Issue:1" },
}

const inputTypeOf = (name: string) => {
  const arg = mutationType.getFields()[name]?.args[0]
  return arg === undefined ? undefined : { arg, typeName: String(arg.type) }
}

const generated = (name: string): { query: string; variables: JsonObject } => {
  const input = inputTypeOf(name)
  if (input === undefined) throw new Error(`${name} has no input`)
  const base = sample(input.arg.type, undefined)
  const value = typeof base === "object" && base !== null && !Array.isArray(base) ? base : {}
  return {
    query: `mutation Generated($input: ${input.typeName}) { ${name}(input: $input) { __typename } }`,
    variables: { input: { ...value, ...sampleOverrides[name] } },
  }
}

/**
 * What the live node lookup can return for each type, read from the
 * `readThroughQueries.node` document itself: an inline fragment on a type that
 * selects `nameWithOwner` gives `repo`, and so on.
 */
const nodeFacts = (() => {
  const facts = new Map<string, Set<string>>()
  const fieldsBelow = (set: SelectionSetNode | undefined, out: Set<string>) => {
    for (const s of set?.selections ?? []) {
      if (s.kind === Kind.FIELD) {
        out.add(s.name.value)
        fieldsBelow(s.selectionSet, out)
      } else if (s.kind === Kind.INLINE_FRAGMENT) fieldsBelow(s.selectionSet, out)
    }
  }
  const document = parse(readThroughQueries.node)
  const operation = document.definitions[0]
  if (operation?.kind !== Kind.OPERATION_DEFINITION) throw new Error("node query")
  const node = operation.selectionSet.selections[0]
  if (node?.kind !== Kind.FIELD) throw new Error("node query")
  for (const s of node.selectionSet?.selections ?? []) {
    if (s.kind !== Kind.INLINE_FRAGMENT || s.typeCondition === undefined) continue
    const type = githubSchema.getType(s.typeCondition.name.value)
    if (type === undefined) throw new Error(s.typeCondition.name.value)
    const below = new Set<string>()
    fieldsBelow(s.selectionSet, below)
    const concrete = isInterfaceType(type)
      ? githubSchema.getImplementations(type).objects.map((o) => o.name)
      : [type.name]
    for (const name of concrete) {
      const set = facts.get(name) ?? new Set<string>()
      for (const f of below) set.add(f)
      facts.set(name, set)
    }
  }
  return facts
})()

const fakeNode = (id: string): NodeInfo | undefined => {
  const type = id.slice(0, id.indexOf(":"))
  const has = nodeFacts.get(type)
  if (has === undefined) return type.length > 0 ? { type } : undefined
  const name =
    type === "Ref" ? "refs/heads/feature" : type === "Label" ? "bug" : type === "Environment" ? "production" : undefined
  return {
    type,
    ...(has.has("nameWithOwner") ? { repo: "acme/web" } : {}),
    ...(has.has("login") && !has.has("nameWithOwner") ? { login: "acme" } : {}),
    ...(has.has("number") ? { number: 7 } : {}),
    ...(name !== undefined && (has.has("name") || has.has("prefix")) ? { name } : {}),
  }
}

/** Answers every lookup the way the live resolver would for `Type:n` ids. */
const fakeResolver = Resolver.of({
  node: (id) => {
    const node = fakeNode(id)
    return node === undefined
      ? Effect.fail(new ResolverError({ lookup: "node", key: id, reason: "not-found" }))
      : Effect.succeed(node)
  },
  pullRequest: () =>
    Effect.succeed({ base: "main", headSha: "0123456789abcdef0123456789abcdef01234567", title: "Fix", labels: ["bug"] }),
  issueLabels: () => Effect.succeed(["bug"]),
  issueText: () => Effect.die("the classifier never reads an issue's text"),
  defaultBranch: () => Effect.succeed("main"),
  labelNames: (ids) => Effect.succeed(ids.map(() => "lgtm")),
  release: () => Effect.succeed({ draft: false, tag: "v1.0.0", targetCommitish: "main", assets: [] }),
  refCommit: () => Effect.succeed("a".repeat(40)),
  commitExists: () => Effect.succeed(true),
  viewer: () => Effect.succeed("acme"),
  pullRequestFiles: () => Effect.die("the classifier never reads PR files"),
  commitChecks: () => Effect.die("the classifier never reads CI"),
  compareBranch: () => Effect.die("the classifier never compares branches"),
  workflowRun: () => Effect.die("no GraphQL mutation names a workflow run by id"),
  workflowFile: () => Effect.die("no GraphQL mutation dispatches a workflow"),
  reviewAuthor: () => Effect.die("a GraphQL dismissal reads its author from the node"),
  commentAuthor: () => Effect.die("a GraphQL comment delete reads its author from the node"),
  workflowFiles: () => Effect.die("the classifier never reads workflow files"),
  ownerRepos: () => Effect.die("the classifier never lists repos"),
  diff: () => Effect.die("the classifier never reads a diff"),
  variable: () => Effect.die("the classifier never reads a variable"),
  pullRequestAutoMerge: () => Effect.die("the classifier never reads auto-merge state"),
  pullRequestInMergeQueue: () => Effect.die("the classifier never reads the merge queue"),
})

const decode = Schema.decodeUnknownSync(ClassifiedAction)

const classifyGenerated = (name: string) => {
  const { query, variables } = generated(name)
  assert.deepStrictEqual(schemaErrors(query), [], `${name}: generated document is not valid against GitHub's schema`)
  return classifyGraphql({ query, variables }).pipe(Effect.provideService(Resolver, fakeResolver))
}

describe("every mapped mutation", () => {
  for (const [name, rule] of Object.entries(mutationRules)) {
    it.effect(`${name} → ${rule.actions.join(" | ")}`, () =>
      Effect.gen(function* () {
        const actions = yield* classifyGenerated(name)
        assert.isAbove(actions.length, 0)
        for (const a of actions) {
          decode(a)
          assert.include(rule.actions, a.action, `${name} emitted ${a.action}`)
          if (!repoNotResolvable.has(name)) assert.deepStrictEqual(a.unresolved, [], name)
        }
      }),
    )
  }
})

describe("every deliberate write.other mutation", () => {
  for (const name of Object.keys(writeOtherMutations)) {
    it.effect(`${name} → write.other:${name}`, () =>
      Effect.gen(function* () {
        assert.deepStrictEqual(yield* classifyGenerated(name), [
          { action: "write.other", operation: name, targets: {}, unresolved: [] },
        ])
      }),
    )
  }
})
