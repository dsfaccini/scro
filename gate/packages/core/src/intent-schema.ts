/**
 * The intent (D6, D29), generic over a gate module's actions and targets:
 * what one request will do, as the approval page shows it and the passkey
 * signs it. The page renders only from the intent's canonical JSON and
 * computes the challenge from the same bytes (`intent.ts`), so the signature
 * commits to exactly what the person saw.
 *
 * Version 3 (version 2 lacks `request.sentUrl`, version 1 also `credential`;
 * stored approvals may still carry them, and only the UI origin shows them):
 *
 * - `request`: the request summary. Method, the classifier's canonical URL,
 *   the URL exactly as the proxy process sent it (`sentUrl`), which the vault
 *   page compares with the proxy process's request record byte for byte, the
 *   body HMAC of the full body (`bodyHmac`; before C86 its plain SHA-256,
 *   `bodySha256`), and whether scro saw only part of the body.
 * - `actions`: the classified actions with their mode under the policy and the
 *   targets the classifier and resolver filled in.
 * - `facts`: what scro looked up or computed. Shown first.
 * - `agentText`: text the agent wrote. Shown below the facts in a box
 *   labelled as written by the agent, with bidi and zero-width characters
 *   already stripped, so the signed bytes are the shown text.
 * - `credential`: the credential the request goes out with, plus what the
 *   gate module records about it (D186). An approval is for that credential only.
 *
 * A new field or a changed meaning is a new version; the page refuses a version
 * it does not know. The one exception is the body member of version 3 (C86):
 * the vault page reads `request.bodyHmac` when the intent has it, else
 * `request.bodySha256`. A gate module builds its intent schemas with
 * `intentSchemas` from its action and credential schemas.
 */
import { Result, Schema } from "effect"
import { Sha256Hex } from "./authorize-request"
import { CanonicalJsonError, canonicalJson, parseCanonicalJson } from "./intent"
import { Mode } from "./mode"
import type { DecisionOf } from "./policy"

export const intentVersion = 3

const requestFields = {
  /** Upper-case. */
  method: Schema.NonEmptyString,
  /** The classifier's canonical URL (D22). */
  url: Schema.NonEmptyString,
  /** scro saw only the body's first 64 KiB. */
  bodyTruncated: Schema.Boolean,
}

/** The request summary of a version 1 or 2 intent, which only stored approvals carry: the body by its plain SHA-256. */
export const IntentRequest = Schema.Struct({
  ...requestFields,
  /** SHA-256 of the full body, from the proxy process. */
  bodySha256: Sha256Hex,
})
export type IntentRequest = typeof IntentRequest.Type

/**
 * The request summary of a version 3 intent: also the authorize call's
 * `url`, exactly as the proxy process sent it, and the body by its body
 * HMAC, which the vault page compares with the request record's
 * `body_hmac`.
 */
export const IntentRequestV3 = Schema.Struct({
  ...requestFields,
  sentUrl: Schema.NonEmptyString,
  /** The body HMAC of the full body's SHA-256 (`bodyHmac` in `authorize-request.ts`). */
  bodyHmac: Sha256Hex,
})
export type IntentRequestV3 = typeof IntentRequestV3.Type

/**
 * The request summary of a version 3 intent from before the body HMAC
 * (C86): the body by its plain SHA-256. Only stored approvals carry it; the
 * vault page refuses to begin one, and a retry never joins one.
 */
export const IntentRequestV3BodySha256 = Schema.Struct({ ...IntentRequest.fields, sentUrl: Schema.NonEmptyString })
export type IntentRequestV3BodySha256 = typeof IntentRequestV3BodySha256.Type

/** One fact scro looked up or computed. */
export const IntentFact = Schema.Struct({
  /** Stable across requests, so two intents can be compared. */
  key: Schema.NonEmptyString,
  label: Schema.NonEmptyString,
  value: Schema.String,
  /** Render in monospace: hashes, identifiers. */
  code: Schema.Boolean,
})
export type IntentFact = typeof IntentFact.Type

/** Text the agent wrote, with bidi and zero-width characters stripped. */
export const AgentText = Schema.Struct({
  key: Schema.NonEmptyString,
  label: Schema.NonEmptyString,
  text: Schema.String,
})
export type AgentText = typeof AgentText.Type

/**
 * A document the request carries or a lookup returned, such as a policy
 * document, as parsed JSON: the vault page shows it with the `document`
 * style. A module that keeps one puts it in its intent's `documents`.
 */
export const IntentDocument = Schema.Struct({
  /** Stable across requests, as a fact's key. */
  key: Schema.NonEmptyString,
  label: Schema.NonEmptyString,
  document: Schema.Json,
})
export type IntentDocument = typeof IntentDocument.Type

/** An intent action's schema for a gate module's action name and targets schemas. */
export const intentActionSchema = <A extends Schema.Top, T extends Schema.Top>(action: A, targets: T) =>
  Schema.Struct({
    action,
    /** The operation id of the module's catch-all action (D23). */
    operation: Schema.optionalKey(Schema.NonEmptyString),
    /** The action's mode under the policy: `ask` for what needs this approval. */
    mode: Mode,
    targets,
  })

/** The intent schemas for a gate module's intent action and credential schemas. */
export const intentSchemas = <IA extends Schema.Top, Cred extends Schema.Top>(action: IA, credential: Cred) => {
  const fields = {
    agentId: Schema.NonEmptyString,
    request: IntentRequest,
    actions: Schema.Array(action),
    facts: Schema.Array(IntentFact),
    agentText: Schema.Array(AgentText),
  }
  /** Version 1, before credential choice. Only stored approvals carry it. */
  const IntentV1 = Schema.Struct({ version: Schema.Literal(1), ...fields })
  /** Version 2, before `request.sentUrl`. Only stored approvals carry it. */
  const IntentV2 = Schema.Struct({ version: Schema.Literal(2), ...fields, credential })
  const IntentV3 = Schema.Struct({
    version: Schema.Literal(intentVersion),
    ...fields,
    instanceId: Schema.optionalKey(Schema.NonEmptyString),
    request: Schema.Union([IntentRequestV3, IntentRequestV3BodySha256]),
    credential,
  })
  return { IntentV1, IntentV2, IntentV3, Intent: Schema.Union([IntentV3, IntentV2, IntentV1]) }
}

// Format characters (bidi controls, zero-width characters, BOM) and control
// characters other than tab and newline.
const invisible = /\p{Cf}|(?![\t\n])\p{Cc}/gu

/** Removes bidi, zero-width and control characters from text the agent wrote. */
export const stripInvisible = (text: string): string => text.replace(invisible, "")

/** How many characters `stripInvisible` removes from `text`. */
export const invisibleCount = (text: string): number => text.match(invisible)?.length ?? 0

/**
 * Makes invisible characters in an identifier visible, e.g. a name `main‮`
 * shows as `main⟨U+202E⟩`. Identifiers keep their bytes in the intent; only
 * free text the agent wrote is stripped.
 */
export const revealInvisible = (text: string): string =>
  text.replace(
    invisible,
    (c) => `⟨U+${(c.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, "0")}⟩`,
  )

/** Delimits supplied text in a system sentence and keeps it on one line. */
export const quoteSuppliedText = (text: string): string =>
  JSON.stringify(revealInvisible(text).replaceAll("\u2028", "⟨U+2028⟩").replaceAll("\u2029", "⟨U+2029⟩"))

/** What `buildIntentWith` reads of a classified action. */
export interface IntentActionInput<A extends string, T> {
  readonly action: A
  readonly operation?: string
  readonly targets: T
}

/** A version 3 intent of a gate module's actions and credential, as `buildIntentWith` builds it. */
export interface IntentV3Of<A extends string, T, Cred> {
  readonly version: typeof intentVersion
  readonly agentId: string
  readonly instanceId?: string
  readonly credential: Cred
  readonly request: IntentRequestV3
  readonly actions: ReadonlyArray<{
    readonly action: A
    readonly operation?: string
    readonly mode: Mode
    readonly targets: T
  }>
  readonly facts: ReadonlyArray<IntentFact>
  readonly agentText: ReadonlyArray<AgentText>
}

export const buildIntentWith = <A extends string, T, C extends IntentActionInput<A, T>, K, Cred>(input: {
  readonly agentId: string
  readonly instanceId?: string | undefined
  readonly request: IntentRequestV3
  readonly decision: DecisionOf<C, K>
  readonly facts: ReadonlyArray<IntentFact>
  readonly agentText: ReadonlyArray<AgentText>
  readonly credential: Cred
}): IntentV3Of<A, T, Cred> => ({
  version: intentVersion,
  agentId: input.agentId,
  ...(input.instanceId === undefined ? {} : { instanceId: input.instanceId }),
  credential: input.credential,
  request: { ...input.request, method: input.request.method.toUpperCase() },
  actions: input.decision.actions.map(({ action, mode }) => ({
    action: action.action,
    ...(action.operation === undefined ? {} : { operation: action.operation }),
    mode,
    targets: action.targets,
  })),
  facts: input.facts,
  agentText: input.agentText.map((t) => ({ ...t, text: stripInvisible(t.text) })),
})

/** Parses canonical intent JSON with a module's intent schema. Fails on non-canonical text or an unknown version. */
export const parseIntentWith =
  <I extends Schema.ConstraintDecoder<unknown>>(intent: I) =>
  (text: string): Result.Result<I["Type"], CanonicalJsonError> =>
    Result.flatMap(parseCanonicalJson(text), (value) =>
      Result.mapError(
        Schema.decodeUnknownResult(intent)(value),
        () => new CanonicalJsonError({ path: "$", message: "not a version 1, 2 or 3 intent" }),
      ),
    )

/** An action's name as the person reads it: the catch-all action carries its operation. */
export const actionLabel = (action: { readonly action: string; readonly operation?: string }): string =>
  action.operation === undefined ? action.action : `${action.action}:${action.operation}`

const JsonObject = Schema.Record(Schema.String, Schema.Unknown)
const notAnIntent = () => new CanonicalJsonError({ path: "$.request", message: "not an intent with a request" })

/**
 * The canonical intent `text` with `request.bodyHmac` set to `bodyHmac` and
 * every other byte kept: what a retry that joins an approval writes, so the
 * intent names the latest call's body (C21, C34). Fails on an intent that
 * names its body by its plain SHA-256, so a join never crosses the two
 * shapes.
 */
export const withRequestBodyHmac = (text: string, bodyHmac: string): Result.Result<string, CanonicalJsonError> =>
  Result.flatMap(parseCanonicalJson(text), (value) => {
    const intent = Schema.decodeUnknownOption(JsonObject)(value)
    if (intent._tag === "None") return Result.fail(notAnIntent())
    const request = Schema.decodeUnknownOption(JsonObject)(intent.value.request)
    if (request._tag === "None" || !Schema.is(Sha256Hex)(request.value.bodyHmac)) return Result.fail(notAnIntent())
    return canonicalJson({ ...intent.value, request: { ...request.value, bodyHmac } })
  })

/** The `request.bodyHmac` of an intent; `undefined` when it names its body by its plain SHA-256 or not at all. */
export const intentRequestBodyHmac = (intent: { readonly request: IntentRequest | IntentRequestV3 | IntentRequestV3BodySha256 }): string | undefined =>
  "bodyHmac" in intent.request ? intent.request.bodyHmac : undefined

/** The `request.bodyHmac` of a canonical intent text; `undefined` when it has none. */
export const intentBodyHmac = (text: string): string | undefined =>
  Result.match(parseCanonicalJson(text), {
    onFailure: () => undefined,
    onSuccess: (value) => {
      const intent = Schema.decodeUnknownOption(Schema.Struct({ request: Schema.Struct({ bodyHmac: Sha256Hex }) }))(value)
      return intent._tag === "Some" ? intent.value.request.bodyHmac : undefined
    },
  })

/**
 * Whether two canonical intent texts are equal, or equal but for
 * `request.bodyHmac`, the only member a join moves (C34): so the two read
 * the same to the person. Whether they are one request is the fingerprint's
 * to say. False when either names its body by its plain SHA-256.
 */
export const sameButBodyHmac = (signed: string, current: string): boolean => {
  const hmac = intentBodyHmac(current)
  return hmac !== undefined && Result.getOrUndefined(withRequestBodyHmac(signed, hmac)) === current
}
