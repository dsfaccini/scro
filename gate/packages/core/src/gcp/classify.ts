/**
 * The Google Cloud gate's classifier (`docs/design/google-cloud.md` §4.2,
 * with the design review of 2026-11-28): one authorize call to its method
 * (`read.ts`), its row (`method-actions.ts`), and the actions beside it.
 *
 * Targets come from the path: `projects/{p}`, `locations/{l}`,
 * `publishers/{p}/models/{m}`, `models/{m}`, `endpoints/{e}`,
 * `serviceAccounts/{sa}`, and Storage's `{bucket}` and `{object}` variables.
 * A regional host's location must equal the path's. Each action carries its
 * resource: the decoded path after the version, or `gs://{bucket}/{object}`
 * on Storage objects and `gs://{bucket}` on buckets.
 *
 * Beside the row:
 *
 * - Storage: `objects.get` of the object's data (`alt=media`, or a
 *   `/download/` path) is `object.read`; a copy or rewrite reads its source,
 *   a compose each source, a move deletes its source. Every write that
 *   carries an ACL (`predefinedAcl`, `destinationPredefinedAcl`,
 *   `predefinedDefaultObjectAcl`, or a body member `acl`, `defaultObjectAcl`
 *   or `iamConfiguration.publicAccessPrevention`) adds `bucket.policy_write`,
 *   and a bucket write that sets `logging` adds `bucket.export_write`. An
 *   HMAC key update that only sets `state` to `INACTIVE` is `write.other`.
 * - Vertex AI: every string of the body, at any depth, that folds to
 *   `gs://` after trimming adds `object.read`, or `object.write` under an
 *   output member; every string member `serviceAccount`,
 *   `serviceAccountEmail` or `customServiceAccount` adds `iam.act_as`; each
 *   RAG corpus or Vertex AI Search data store or engine a model call's
 *   `tools[].retrieval`, or a RAG read's `vertexRagStore`, names adds
 *   `vertex.data_read` with that name as its resource.
 * - Body members: Google reads a proto field name, `service_account`, as its
 *   JSON name, `serviceAccount`, so the classifier reads every member name at
 *   every depth in that form. One object that holds two names alike in that
 *   form, or in case, is a duplicate key: the body is not strict JSON.
 * - A body the gate walks but cannot read, cut at 64 KiB or not strict JSON,
 *   adds the actions it may hide with their targets unknown, which a rule
 *   allows only with `*`, and the finding that says why (aws-gate.md §3).
 * - Any `allUsers` or `allAuthenticatedUsers` in a policy or ACL write, or a
 *   `public*` or `authenticatedRead` predefined ACL, is the `public` finding.
 */
import { Result } from "effect"
import { type AuthorizeRequest, authorizeRequestBody } from "../authorize-request"
import { utf8 } from "../digest"
import { fold } from "../fold"
import type { ClassifiedCall, Unclassified } from "../gate-module"
import { decodeUtf8, isJsonObject, type JsonValue, parseStrictJson } from "../github/classify/json"
import type { GcpActionName } from "./actions"
import { methodAction } from "./method-actions"
import type { GcpApi, GcpDocumentName, GcpMethod } from "./model"
import { type GcpMatch, type GcpRequestLine, queryValue, readRequestLine, unclassified, variables } from "./read"

export const gcpTargetKinds = ["project", "location", "model", "endpoint", "bucket", "object", "serviceAccount"] as const
export type GcpTargetKind = (typeof gcpTargetKinds)[number]

export type GcpTargets = Readonly<Partial<Record<GcpTargetKind, string>>>

/** One action of one call, as the policy and grants read it. */
export interface GcpAction {
  readonly action: GcpActionName
  /** Set exactly on `write.other`: the method id it names. */
  readonly operation?: string
  /** The discovery method id. */
  readonly method: string
  readonly api: GcpApi
  /** The discovery document the method is in. */
  readonly document: GcpDocumentName
  readonly targets: GcpTargets
  /** The resource the action acts on; `undefined` when the request leaves it unknown; `""` when the method names none. */
  readonly resource: string | undefined
  /** The resource names every name under it, such as an output prefix or a wildcard URI. */
  readonly resourceSet?: true
  /** Kinds the request may name but the gate cannot read, such as the object a cut body hides. */
  readonly unknown: ReadonlyArray<GcpTargetKind>
  /** The evaluator's unresolved targets; the classifier leaves none. */
  readonly unresolved: ReadonlyArray<GcpTargetKind>
}

export type GcpFinding =
  /** A body the gate walks is longer than the 64 KiB it reads. */
  | { readonly kind: "body-not-read" }
  /** A body the gate walks is not strict JSON. */
  | { readonly kind: "body-not-json" }
  /** An upload names no object the gate can read. */
  | { readonly kind: "no-object-name" }
  /** A policy or ACL that names anyone. */
  | { readonly kind: "public"; readonly where: string }
  /** High-risk built-in or remote tool declared in a Vertex AI inference request. Categories are gate-computed constants only. */
  | { readonly kind: "llm-high-risk-tool"; readonly categories: ReadonlyArray<string>; readonly where: string }

export interface GcpClassification extends ClassifiedCall<GcpAction> {
  readonly document: GcpDocumentName
  readonly method: string
  readonly findings: ReadonlyArray<GcpFinding>
  /** The top-level members of a JSON body; absent when the body is not one. */
  readonly bodyMembers?: ReadonlyArray<string>
  readonly shownBodyMembers?: ReadonlyArray<string>
}

/** What the classifier reads of an authorize call. */
export type GcpCall = Pick<AuthorizeRequest, "method" | "url" | "headers" | "body_b64" | "body_truncated">

const publicMembers: ReadonlySet<string> = new Set(["allUsers", "allAuthenticatedUsers"])
const publicAcl = /^(?:public|authenticatedRead)/

const fail = (code: string, message: string): Result.Result<never, Unclassified> => Result.fail(unclassified(code, message))

// ---------------------------------------------------------------- the body

type Body =
  | { readonly _tag: "None" }
  | { readonly _tag: "Json"; readonly value: JsonValue }
  | { readonly _tag: "Unread"; readonly finding: GcpFinding }

/**
 * A member name as Google's JSON parser reads it. It takes a proto field
 * name, `service_account`, for its JSON name, `serviceAccount`, so the
 * classifier reads every name in this form.
 */
const jsonName = (name: string): string => name.replace(/_+([a-z]?)/g, (_, next: string) => next.toUpperCase())

/**
 * The body with every member name at every depth in its JSON name;
 * `undefined` when one object holds two names that read alike, such as
 * `service_account` and `serviceAccount`, a duplicate key to Google.
 */
const jsonNames = (value: JsonValue): JsonValue | undefined => {
  if (Array.isArray(value)) {
    const items: Array<JsonValue> = []
    for (const v of value) {
      const item = jsonNames(v)
      if (item === undefined) return undefined
      items.push(item)
    }
    return items
  }
  if (!isJsonObject(value)) return value
  const entries: Array<[string, JsonValue]> = []
  const seen = new Set<string>()
  for (const [k, v] of Object.entries(value)) {
    const name = jsonName(k)
    const item = jsonNames(v)
    if (item === undefined || seen.has(fold(name))) return undefined
    seen.add(fold(name))
    entries.push([name, item])
  }
  return Object.fromEntries(entries)
}

const readJson = (bytes: Uint8Array, truncated: boolean): Body => {
  if (truncated) return { _tag: "Unread", finding: { kind: "body-not-read" } }
  if (bytes.length === 0) return { _tag: "None" }
  const parsed = parseStrictJson(bytes)
  const value = Result.isSuccess(parsed) ? jsonNames(parsed.success) : undefined
  return value === undefined ? { _tag: "Unread", finding: { kind: "body-not-json" } } : { _tag: "Json", value }
}

const indexOf = (haystack: Uint8Array, needle: Uint8Array, from: number): number => {
  outer: for (let i = from; i + needle.length <= haystack.length; i++) {
    for (let j = 0; j < needle.length; j++) if (haystack[i + j] !== needle[j]) continue outer
    return i
  }
  return -1
}

/** The call's Content-Type values, under any case of the name. */
const contentTypes = (call: GcpCall): ReadonlyArray<string> =>
  Object.entries(call.headers).flatMap(([name, value]) => (name.toLowerCase() === "content-type" ? [value] : []))

const multipartType = /^\s*multipart\//i

/**
 * The JSON metadata part of a `multipart/related` upload: its first part,
 * which a cut body still holds whole. The boundary comes from the one
 * Content-Type, one value with no comma, so no reader finds another. The
 * metadata part carries one Content-Type, `application/json`, and ends at a
 * delimiter a data part follows. A whole body must end there too: the data
 * part, then the close delimiter, with no third part. Any other body is not
 * read.
 */
const multipartMetadata = (call: GcpCall, bytes: Uint8Array): Body => {
  const unread: Body = { _tag: "Unread", finding: { kind: "body-not-json" } }
  const types = contentTypes(call)
  const [contentType] = types
  if (types.length !== 1 || contentType === undefined || contentType.includes(",")) return unread
  const boundary = /^multipart\/related;\s*boundary=(?:"([^"]+)"|([^;\s]+))\s*$/i.exec(contentType)
  const b = boundary?.[1] ?? boundary?.[2]
  if (b === undefined) return unread
  const open = utf8(`--${b}\r\n`)
  const delimiter = utf8(`\r\n--${b}`)
  const next = utf8(`\r\n--${b}\r\n`)
  if (indexOf(bytes, open, 0) !== 0) return unread
  const headersEnd = indexOf(bytes, utf8("\r\n\r\n"), open.length)
  const end = headersEnd < 0 ? -1 : indexOf(bytes, delimiter, headersEnd + 4)
  if (end < 0 || indexOf(bytes, next, end) !== end) return unread
  const partTypes = (decodeUtf8(bytes.slice(open.length, headersEnd)) ?? "").split("\r\n").filter((line) => /^content-type\s*:/i.test(line))
  const [partType] = partTypes
  if (partTypes.length !== 1 || partType === undefined || !/^content-type:\s*application\/json\s*(?:;|$)/i.test(partType)) return unread
  if (!call.body_truncated) {
    const close = utf8(`\r\n--${b}--`)
    const closeAt = bytes.length - close.length - (indexOf(bytes, utf8("\r\n"), bytes.length - 2) === bytes.length - 2 ? 2 : 0)
    if (closeAt < end + next.length || indexOf(bytes, close, closeAt) !== closeAt || indexOf(bytes, delimiter, end + next.length) !== closeAt) return unread
  }
  return readJson(bytes.slice(headersEnd + 4, end), false)
}

const member = (value: JsonValue | undefined, name: string): JsonValue | undefined =>
  isJsonObject(value) && Object.hasOwn(value, name) ? value[name] : undefined

const stringMember = (value: JsonValue | undefined, name: string): string | undefined => {
  const v = member(value, name)
  return typeof v === "string" ? v : undefined
}

/** Every string at any depth, with the member names on its way from the root. */
const strings = (value: JsonValue, path: ReadonlyArray<string> = []): ReadonlyArray<{ readonly path: ReadonlyArray<string>; readonly value: string }> => {
  if (typeof value === "string") return [{ path, value }]
  if (Array.isArray(value)) return value.flatMap((v) => strings(v, path))
  if (isJsonObject(value)) return Object.entries(value).flatMap(([k, v]) => strings(v, [...path, k]))
  return []
}

const hasPublicMember = (value: JsonValue): boolean => strings(value).some((s) => publicMembers.has(s.value.trim()))

// ---------------------------------------------------------------- targets

/** The publisher of `publishers/{p}/models/{m}`, the model at `i`. */
const publisherOf = (segs: GcpMatch["segments"], i: number): string | undefined => {
  const p = segs[i - 2]
  const literal = segs[i - 3]
  return p !== undefined && "variable" in p && literal !== undefined && "literal" in literal && literal.literal === "publishers" ? p.value : undefined
}

const pathTargets = (match: GcpMatch): { targets: Partial<Record<GcpTargetKind, string>>; unknown: Array<GcpTargetKind> } => {
  const targets: Partial<Record<GcpTargetKind, string>> = {}
  const unknown: Array<GcpTargetKind> = []
  const segs = match.segments
  for (const [i, s] of segs.entries()) {
    if (!("variable" in s)) continue
    const before = segs[i - 1]
    const collection = before !== undefined && "literal" in before ? before.literal : undefined
    if (match.document.api === "storage") {
      if (s.variable === "bucket" || s.variable === "destinationBucket") targets.bucket = s.value
      if (s.variable === "object" || s.variable === "destinationObject") targets.object = s.value
      if (s.variable === "projectId") targets.project = s.value
      continue
    }
    switch (collection) {
      case "projects":
        // `projects/-` lets Google infer the project from what follows.
        if (s.value === "-") unknown.push("project")
        else targets.project = s.value
        break
      case "locations":
        targets.location = s.value
        break
      case "endpoints":
        targets.endpoint = s.value
        break
      case "serviceAccounts":
        targets.serviceAccount = s.value
        break
      case "models":
        targets.model = publisherOf(segs, i) === undefined ? s.value : `${publisherOf(segs, i) ?? ""}/${s.value}`
        break
    }
  }
  return { targets, unknown }
}

// ---------------------------------------------------------------- building actions

interface Builder {
  readonly line: GcpRequestLine
  readonly api: GcpApi
  readonly document: GcpDocumentName
  readonly method: string
  readonly actions: Array<GcpAction>
  readonly findings: Array<GcpFinding>
  bodyMembers?: ReadonlyArray<string>
  shownBodyMembers?: ReadonlyArray<string>
}

const add = (
  b: Builder,
  action: GcpActionName,
  targets: GcpTargets,
  resource: string | undefined,
  extra: { readonly unknown?: ReadonlyArray<GcpTargetKind>; readonly resourceSet?: true } = {},
): void => {
  const a: GcpAction = {
    action,
    ...(action === "write.other" ? { operation: b.method } : {}),
    method: b.method,
    api: b.api,
    document: b.document,
    targets,
    resource,
    ...(extra.resourceSet === undefined ? {} : { resourceSet: true }),
    unknown: extra.unknown ?? [],
    unresolved: [],
  }
  const key = JSON.stringify(a)
  if (!b.actions.some((x) => JSON.stringify(x) === key)) b.actions.push(a)
}

const gsResource = (bucket: string, object?: string): string => (object === undefined ? `gs://${bucket}` : `gs://${bucket}/${object}`)

/** Wildcards Cloud Storage expands in a URI a Vertex AI job reads. */
const wildcard = /[*?[]/

/** Member names under which a `gs://` URI is written, not read. */
const outputMember = /output|destination|^storageUri$/i
/** Member names whose `gs://` URI names a prefix: every object under it. */
const prefixMember = /prefix|directory|^storageUri$/i

/** The `object.read` or `object.write` of each `gs://` URI of a Vertex AI body. */
const gsUris = (b: Builder, body: JsonValue): void => {
  for (const s of strings(body)) {
    const text = s.value.trim()
    if (text.slice(0, 5).toLowerCase() !== "gs://") continue
    const rest = text.slice(5)
    const slash = rest.indexOf("/")
    const bucket = slash < 0 ? rest : rest.slice(0, slash)
    const object = slash < 0 ? "" : rest.slice(slash + 1)
    const action = s.path.some((name) => outputMember.test(name)) ? "object.write" : "object.read"
    if (bucket === "" || wildcard.test(bucket)) {
      add(b, action, {}, undefined, { unknown: ["bucket", "object"] })
      continue
    }
    const at = object.search(wildcard)
    const named = s.path.at(-1) ?? ""
    const set = at >= 0 || object === "" || object.endsWith("/") || prefixMember.test(named)
    const literal = at >= 0 ? object.slice(0, at) : object
    const resource = gsResource(bucket, literal === "" ? undefined : literal)
    add(b, action, literal === "" ? { bucket } : { bucket, object: literal }, resource, set ? { resourceSet: true } : {})
    if (s.path.length === 1 && s.value === resource) b.shownBodyMembers = [...(b.shownBodyMembers ?? []), named]
  }
}

const serviceAccountNames: ReadonlySet<string> = new Set(["serviceAccount", "serviceAccountEmail", "customServiceAccount"])

/** The `iam.act_as` of each service account a Vertex AI body names. */
const serviceAccounts = (b: Builder, body: JsonValue): void => {
  for (const s of strings(body)) {
    const name = s.path.at(-1)
    if (name !== undefined && serviceAccountNames.has(name) && s.value !== "") {
      add(b, "iam.act_as", { serviceAccount: s.value }, `serviceAccounts/${s.value}`)
      if (s.path.length === 1) b.shownBodyMembers = [...(b.shownBodyMembers ?? []), name]
    }
  }
}

// ---------------------------------------------------------------- retrieval

/** The Vertex AI methods whose `tools[].retrieval` names the stores a model call or RAG read retrieves from. */
const toolsWalked =
  /^aiplatform\.(projects\.locations\.)?(publishers\.models|endpoints)\.(generateContent|streamGenerateContent)$|^aiplatform\.projects\.locations\.(askContexts|asyncRetrieveContexts|cachedContents\.(create|patch)|agents\.(create|patch))$/
/** The Vertex AI methods whose body's `vertexRagStore` names the RAG corpora they read. */
const ragStoreWalked = /^aiplatform\.projects\.locations\.(retrieveContexts|augmentPrompt)$/

const retrievalMembers: ReadonlySet<string> = new Set(["vertexRagStore", "vertexAiSearch", "disableAttribution"])
const ragStoreMembers: ReadonlySet<string> = new Set(["ragResources", "ragCorpora", "similarityTopK", "vectorDistanceThreshold", "ragRetrievalConfig", "storeContext"])
const ragResourceMembers: ReadonlySet<string> = new Set(["ragCorpus", "ragFileIds"])
const searchMembers: ReadonlySet<string> = new Set(["datastore", "engine", "dataStoreSpecs", "maxResults", "filter"])
const dataStoreSpecMembers: ReadonlySet<string> = new Set(["dataStore", "filter"])

/** A store's full resource name, `projects/{p}/locations/{l}/…`. */
const storeName = /^projects\/([^/]+)\/locations\/([^/]+)(?:\/[^/]+)+$/

/** A repeated member's items; one value Google might read as a list of one is that list. */
const listOf = (value: JsonValue | undefined): ReadonlyArray<JsonValue> => (value === undefined ? [] : Array.isArray(value) ? value : [value])

/** An object whose every member the classifier knows, or `undefined`. */
const known = (value: JsonValue | undefined, members: ReadonlySet<string>): JsonValue | undefined =>
  isJsonObject(value) && Object.keys(value).every((k) => members.has(k)) ? value : undefined

/** `vertex.data_read` of each store named; one the gate cannot read, or none at all, has no resource and asks. */
const dataRead = (b: Builder, names: ReadonlyArray<JsonValue | undefined>): void => {
  if (names.length === 0) add(b, "vertex.data_read", {}, undefined)
  for (const name of names) {
    const m = typeof name === "string" && !name.split("/").some((s) => s === "." || s === "..") ? storeName.exec(name) : null
    const [, project, location] = m ?? []
    if (typeof name !== "string" || project === undefined || location === undefined) add(b, "vertex.data_read", {}, undefined)
    else add(b, "vertex.data_read", { project, location }, name)
  }
}

/** The RAG corpora of a `vertexRagStore`: each `ragResources[].ragCorpus` and `ragCorpora`. */
const ragStore = (b: Builder, value: JsonValue | undefined): void => {
  const store = known(value, ragStoreMembers)
  if (store === undefined) return dataRead(b, [undefined])
  const resources = listOf(member(store, "ragResources")).map((r) => member(known(r, ragResourceMembers), "ragCorpus"))
  dataRead(b, [...resources, ...listOf(member(store, "ragCorpora"))])
}

/** The Vertex AI Search data stores and engine of a `vertexAiSearch`. */
const searchStore = (b: Builder, value: JsonValue | undefined): void => {
  const search = known(value, searchMembers)
  if (search === undefined) return dataRead(b, [undefined])
  const specs = listOf(member(search, "dataStoreSpecs")).map((s) => member(known(s, dataStoreSpecMembers), "dataStore"))
  dataRead(b, [...["datastore", "engine"].flatMap((m) => (member(search, m) === undefined ? [] : [member(search, m)])), ...specs])
}

/**
 * The `vertex.data_read` of each store a Vertex AI body retrieves from: a
 * `tools[].retrieval`, or the body's `vertexRagStore`. A retrieval member
 * the gate does not know adds one with no resource. Google Search, URL
 * context and Maps grounding read public data, and add none.
 */
const retrieval = (b: Builder, method: string, body: JsonValue): void => {
  if (ragStoreWalked.test(method) && member(body, "vertexRagStore") !== undefined) ragStore(b, member(body, "vertexRagStore"))
  if (!toolsWalked.test(method)) return
  for (const tool of listOf(member(body, "tools"))) {
    const found = member(tool, "retrieval")
    if (found === undefined) continue
    if (!isJsonObject(found)) dataRead(b, [undefined])
    else {
      for (const name of Object.keys(found)) if (!retrievalMembers.has(name)) dataRead(b, [undefined])
      if (member(found, "vertexRagStore") !== undefined) ragStore(b, member(found, "vertexRagStore"))
      if (member(found, "vertexAiSearch") !== undefined) searchStore(b, member(found, "vertexAiSearch"))
    }
  }
}

/** The actions a Vertex AI body the gate could not read may hide. */
const unreadVertexBody = (b: Builder, finding: GcpFinding, method: GcpMethod): void => {
  b.findings.push(finding)
  add(b, "object.read", {}, undefined, { unknown: ["bucket", "object"] })
  if (method.serviceAccountMembers === true) add(b, "iam.act_as", {}, undefined, { unknown: ["serviceAccount"] })
  if (toolsWalked.test(method.id) || ragStoreWalked.test(method.id)) add(b, "vertex.data_read", {}, undefined)
}

// ---------------------------------------------------------------- Storage

/** The Storage methods whose JSON body the classifier reads. */
const storageWalked = /^storage\.(objects\.(insert|patch|update|copy|rewrite|compose)|buckets\.(insert|patch|update|setIamPolicy)|objects\.setIamPolicy|managedFolders\.setIamPolicy|(bucket|defaultObject|object)AccessControls\.(insert|patch|update)|projects\.hmacKeys\.update)$/

/** An object action's targets and resource; an object the request does not name is unknown. */
const addObject = (b: Builder, action: GcpActionName, bucket: string, object: string | undefined): void =>
  object === undefined
    ? add(b, action, { bucket }, undefined, { unknown: ["object"] })
    : add(b, action, { bucket, object }, gsResource(bucket, object))

/** `bucket.policy_write` beside a Storage write that carries an ACL, with the public finding. */
const aclBeside = (b: Builder, bucket: string | undefined, acls: ReadonlyArray<string | undefined>, body: Body): void => {
  const json = body._tag === "Json" ? body.value : undefined
  const named = acls.filter((a): a is string => a !== undefined)
  const iam = member(json, "iamConfiguration")
  const members = ["acl", "defaultObjectAcl"].filter((m) => member(json, m) !== undefined)
  const prevention = stringMember(iam, "publicAccessPrevention")
  if (named.length === 0 && members.length === 0 && member(iam, "publicAccessPrevention") === undefined && body._tag !== "Unread") return
  if (named.some((a) => publicAcl.test(a))) b.findings.push({ kind: "public", where: "predefined ACL" })
  if (members.some((m) => hasPublicMember(member(json, m) ?? null))) b.findings.push({ kind: "public", where: "ACL" })
  if (prevention !== undefined && prevention !== "enforced") b.findings.push({ kind: "public", where: "iamConfiguration.publicAccessPrevention" })
  if (bucket === undefined) add(b, "bucket.policy_write", {}, undefined, { unknown: ["bucket"] })
  else add(b, "bucket.policy_write", { bucket }, gsResource(bucket))
}

const storage = (b: Builder, call: GcpCall, primary: GcpActionName, match: GcpMatch): Result.Result<void, Unclassified> => {
  const query: Record<string, string | undefined> = {}
  for (const name of ["alt", "uploadType", "name", "project", "predefinedAcl", "predefinedDefaultObjectAcl", "destinationPredefinedAcl"]) {
    const v = queryValue(b.line, name)
    if (Result.isFailure(v)) return Result.fail(v.failure)
    query[name] = v.success
  }
  const vars = variables(match)
  const id = b.method
  const bucket = vars.get("bucket") ?? vars.get("destinationBucket")
  const object = vars.get("object") ?? vars.get("destinationObject")
  const bytes = authorizeRequestBody(call)
  // An upload's JSON metadata: the resumable start's body, or a multipart upload's first part.
  const body: Body = !storageWalked.test(id)
    ? { _tag: "None" }
    : id !== "storage.objects.insert" || match.kind === "api" || match.kind === "resumable" || query["uploadType"] === "resumable"
      ? readJson(bytes, call.body_truncated)
      : query["uploadType"] === "multipart" || (query["uploadType"] === undefined && contentTypes(call).some((t) => multipartType.test(t)))
        ? multipartMetadata(call, bytes)
        : { _tag: "None" }
  const json = body._tag === "Json" ? body.value : undefined
  if (body._tag === "Unread") b.findings.push(body.finding)
  if (isJsonObject(json)) b.bodyMembers = Object.keys(json).sort()
  switch (id) {
    case "storage.objects.get":
      if (bucket === undefined || object === undefined) break
      add(b, match.kind === "download" || (query["alt"] ?? "json") !== "json" ? "object.read" : "read", { bucket, object }, gsResource(bucket, object))
      return Result.succeed(undefined)
    case "storage.objects.insert": {
      if (bucket === undefined) break
      const metadataName = stringMember(json, "name")
      if (metadataName !== undefined) b.shownBodyMembers = ["name"]
      const names = [query["name"], metadataName].filter((n): n is string => n !== undefined)
      if (names.length === 0 && body._tag !== "Unread") b.findings.push({ kind: "no-object-name" })
      // A body the gate cannot read may name the object too; a query and a metadata name that differ each write.
      if (body._tag === "Unread" || names.length === 0) addObject(b, "object.write", bucket, undefined)
      else for (const name of names) addObject(b, "object.write", bucket, name)
      aclBeside(b, bucket, [query["predefinedAcl"]], body)
      return Result.succeed(undefined)
    }
    case "storage.objects.move": {
      if (bucket === undefined) break
      addObject(b, "object.write", bucket, vars.get("destinationObject"))
      addObject(b, "object.delete", bucket, vars.get("sourceObject"))
      return Result.succeed(undefined)
    }
    case "storage.objects.copy":
    case "storage.objects.rewrite":
    case "storage.objects.compose": {
      if (bucket === undefined) break
      addObject(b, "object.write", bucket, object)
      const sourceBucket = vars.get("sourceBucket")
      if (sourceBucket !== undefined) addObject(b, "object.read", sourceBucket, vars.get("sourceObject"))
      const sources = member(json, "sourceObjects")
      if (id === "storage.objects.compose") {
        if (!Array.isArray(sources)) addObject(b, "object.read", bucket, undefined)
        else for (const source of sources) addObject(b, "object.read", bucket, stringMember(source, "name"))
      }
      const destination: Body =
        id === "storage.objects.compose" && body._tag === "Json" ? { _tag: "Json", value: member(json, "destination") ?? null } : body
      aclBeside(b, bucket, [query["destinationPredefinedAcl"]], destination)
      return Result.succeed(undefined)
    }
    case "storage.objects.patch":
    case "storage.objects.update":
      if (bucket === undefined) break
      addObject(b, "object.write", bucket, object)
      aclBeside(b, bucket, [query["predefinedAcl"]], body)
      return Result.succeed(undefined)
    case "storage.buckets.insert":
    case "storage.buckets.patch":
    case "storage.buckets.update": {
      const metadataName = stringMember(json, "name")
      const name = bucket ?? metadataName
      if (metadataName !== undefined && metadataName === name) b.shownBodyMembers = ["name"]
      const project = query["project"]
      const targets: Partial<Record<GcpTargetKind, string>> = project === undefined ? {} : { project }
      if (name === undefined) add(b, "bucket.write", targets, undefined, { unknown: ["bucket"] })
      else add(b, "bucket.write", { ...targets, bucket: name }, gsResource(name))
      aclBeside(b, name, [query["predefinedAcl"], query["predefinedDefaultObjectAcl"]], body)
      if (member(json, "logging") !== undefined || body._tag === "Unread") {
        if (name === undefined) add(b, "bucket.export_write", {}, undefined, { unknown: ["bucket"] })
        else add(b, "bucket.export_write", { bucket: name }, gsResource(name))
      }
      return Result.succeed(undefined)
    }
    case "storage.projects.hmacKeys.update": {
      const project = vars.get("projectId")
      const members = isJsonObject(json) ? Object.keys(json).filter((k) => k !== "etag") : undefined
      const deactivates = members?.length === 1 && stringMember(json, "state") === "INACTIVE"
      add(b, deactivates ? "write.other" : primary, project === undefined ? {} : { project }, match.resourcePath)
      return Result.succeed(undefined)
    }
  }
  const targets: Partial<Record<GcpTargetKind, string>> = {}
  if (bucket !== undefined) targets.bucket = bucket
  if (object !== undefined) targets.object = object
  const project = vars.get("projectId") ?? query["project"]
  if (project !== undefined) targets.project = project
  const folder = vars.get("folder")
  if (id === "storage.folders.deleteRecursive" && bucket !== undefined && folder !== undefined) {
    add(b, primary, targets, gsResource(bucket, folder), { resourceSet: true })
  } else if (id === "storage.objects.bulkRestore" && bucket !== undefined) {
    add(b, primary, targets, gsResource(bucket, ""), { resourceSet: true })
  } else add(b, primary, targets, bucket === undefined ? match.resourcePath : gsResource(bucket, object))
  const entity = vars.get("entity") ?? stringMember(json, "entity")
  if (/AccessControls\.(insert|patch|update)$/.test(id) && entity !== undefined && publicMembers.has(entity)) {
    b.findings.push({ kind: "public", where: "ACL entity" })
  }
  if (id.endsWith(".setIamPolicy") && json !== undefined && hasPublicMember(json)) b.findings.push({ kind: "public", where: "IAM policy" })
  return Result.succeed(undefined)
}

// ---------------------------------------------------------------- the classifier

const dedupeFindings = (findings: ReadonlyArray<GcpFinding>): ReadonlyArray<GcpFinding> =>
  findings.filter((f, i) => findings.findIndex((g) => JSON.stringify(g) === JSON.stringify(f)) === i)

/** Classifies one call: its method, its row and the actions beside it, or why the gate cannot. */
export const classifyGcpCall = (call: GcpCall): Result.Result<GcpClassification, Unclassified> =>
  Result.flatMap(readRequestLine(call), (line): Result.Result<GcpClassification, Unclassified> => {
    const { match, row } = line
    const { method } = match
    const primary = methodAction(method.id)
    if (primary === undefined) return fail("undecided", `scro has not decided ${method.id}`)
    const b: Builder = { line, api: row.api, document: match.document.name, method: method.id, actions: [], findings: [] }
    if (row.api === "storage") {
      const done = storage(b, call, primary, match)
      if (Result.isFailure(done)) return Result.fail(done.failure)
    } else {
      const { targets, unknown } = pathTargets(match)
      if (row.location !== undefined && targets.location !== undefined && targets.location !== row.location) {
        return fail("location", `the host serves ${row.location} but the path names location ${targets.location}`)
      }
      if (targets.location === undefined && row.location !== undefined) targets.location = row.location
      add(b, primary, targets, match.resourcePath, unknown.length === 0 ? {} : { unknown })
      // A media upload's body is its data; only a multipart upload's first part is JSON the gate reads.
      const bytes = authorizeRequestBody(call)
      const multipart = contentTypes(call).some((t) => multipartType.test(t))
      const body: Body =
        method.requestMembers === undefined
          ? { _tag: "None" }
          : match.kind !== "upload"
            ? readJson(bytes, call.body_truncated)
            : multipart
              ? multipartMetadata(call, bytes)
              : { _tag: "None" }
      if (body._tag === "Json" && isJsonObject(body.value)) b.bodyMembers = Object.keys(body.value).sort()
      if (row.api === "aiplatform" && body._tag === "Unread") unreadVertexBody(b, body.finding, method)
      if (row.api === "aiplatform" && body._tag === "Json") {
        gsUris(b, body.value)
        serviceAccounts(b, body.value)
        retrieval(b, method.id, body.value)
      }
      if (method.id.endsWith(".setIamPolicy")) {
        if (body._tag === "Json" && hasPublicMember(body.value)) b.findings.push({ kind: "public", where: "IAM policy" })
        if (body._tag === "Unread" && row.api !== "aiplatform") b.findings.push(body.finding)
      }
    }
    return Result.succeed({
      url: call.url,
      actions: b.actions,
      document: match.document.name,
      method: method.id,
      findings: dedupeFindings(b.findings),
      ...(b.bodyMembers === undefined ? {} : { bodyMembers: b.bodyMembers }),
      ...(b.shownBodyMembers === undefined ? {} : { shownBodyMembers: b.shownBodyMembers }),
    })
  })
