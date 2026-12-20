/**
 * Upkeep of the Google Cloud model data (`docs/design/google-cloud.md`
 * §4.1, §4.3): how a new pin of the discovery documents is kept decided.
 * `decisions.test.ts` runs each check at the pin and on planted methods.
 *
 * - Every method lands in exactly one row, or no row and a verb on one of
 *   the verb lists (`method-actions.ts`).
 * - Every `setIamPolicy` lands in a policy row.
 * - Every method whose response schema holds a credential marker
 *   (`responseMarkers` of `model.ts`) lands in a locked row, unless each
 *   marker it holds is reviewed below.
 * - No two templates of one API can match one request but the reviewed
 *   pairs, where the literal wins (`read.ts`).
 */
import { type GcpActionName, gcpActions } from "./actions"
import { methodAction, rowsOf } from "./method-actions"
import type { GcpDocument } from "./model"

type Decide = (id: string) => GcpActionName | undefined

/** The rows that change who can reach a resource. */
export const policyRows: ReadonlyArray<GcpActionName> = ["resource.policy_write", "bucket.policy_write", "iam.policy_grant"]

/**
 * Response markers, by `{schema}.{member}`, that hand out no credential:
 * a value the caller sent, echoed back, or the name of a secret.
 */
export const reviewedMarkers: Readonly<Record<string, string>> = {
  "GoogleCloudAiplatformV1AuthConfigOauthConfig.accessToken": "a token the caller sent for a tool's endpoint, echoed back",
  "GoogleCloudAiplatformV1beta1AuthConfigOauthConfig.accessToken": "a token the caller sent for a tool's endpoint, echoed back",
  "GoogleCloudAiplatformV1SecretRef.secret": "the name of a Secret Manager secret, not its value",
  "GoogleCloudAiplatformV1beta1SecretRef.secret": "the name of a Secret Manager secret, not its value",
  "GoogleCloudAiplatformV1SharePointSourcesSharePointSource.clientSecret": "the Secret Manager version the caller named for the app's secret",
  "GoogleCloudAiplatformV1beta1SharePointSourcesSharePointSource.clientSecret": "the Secret Manager version the caller named for the app's secret",
  "GoogleIamAdminV1WorkforcePoolProviderOidc.clientSecret": "the identity provider's secret, which Google returns only as a thumbprint",
  "GoogleIamAdminV1WorkforcePoolProviderExtraAttributesOAuth2Client.clientSecret": "the identity provider's secret, which Google returns only as a thumbprint",
}

/** Methods whose response schema holds a marker Google leaves empty there, or that ask by decision. */
export const reviewedMarkerMethods: Readonly<Record<string, string>> = {
  "iam.projects.serviceAccounts.keys.get": "Google fills privateKeyData only in the create response",
  "iam.projects.serviceAccounts.keys.list": "Google fills privateKeyData only in the create response",
  "iam.locations.workforcePools.providers.scimTenants.tokens.get": "Google sets securityToken only at creation",
  "iam.locations.workforcePools.providers.scimTenants.tokens.list": "Google sets securityToken only at creation",
  "iam.locations.workforcePools.providers.scimTenants.tokens.delete": "Google sets securityToken only at creation",
  "iam.projects.locations.oauthClients.credentials.get": "iam.credential_read asks, by the design review, with its loophole warning",
  "iam.projects.locations.oauthClients.credentials.list": "iam.credential_read asks, by the design review, with its loophole warning",
}

/** The pairs of methods that can match one request, each `{a} {b}` with the literal's first: the literal wins. */
export const reviewedOverlaps: ReadonlyArray<string> = [
  "cloudresourcemanager.v3 cloudresourcemanager.tagKeys.getNamespaced cloudresourcemanager.tagKeys.get",
  "cloudresourcemanager.v3 cloudresourcemanager.tagValues.getNamespaced cloudresourcemanager.tagValues.get",
]

const each = (docs: ReadonlyArray<GcpDocument>) => docs.flatMap((d) => d.methods.map((m) => ({ doc: d, method: m })))

/** Each method no row or verb rule decides, or that two rows name. */
export const undecidedMethods = (docs: ReadonlyArray<GcpDocument>, decide: Decide = methodAction): ReadonlyArray<string> =>
  each(docs).flatMap(({ doc, method }) => (decide(method.id) === undefined || rowsOf(method.id).length > 1 ? [`${doc.name} ${method.id}`] : []))

/** Each `setIamPolicy` outside a policy row. */
export const iamPolicyOutsidePolicyRows = (docs: ReadonlyArray<GcpDocument>, decide: Decide = methodAction): ReadonlyArray<string> =>
  each(docs).flatMap(({ doc, method }) => {
    const action = decide(method.id)
    return method.id.endsWith(".setIamPolicy") && (action === undefined || !policyRows.includes(action)) ? [`${doc.name} ${method.id} in ${action ?? "no row"}`] : []
  })

/** Each method whose response holds an unreviewed credential marker outside a locked row. */
export const markersOutsideLockedRows = (docs: ReadonlyArray<GcpDocument>, decide: Decide = methodAction): ReadonlyArray<string> =>
  each(docs).flatMap(({ doc, method }) => {
    const action = decide(method.id)
    if (action !== undefined && gcpActions[action].locked) return []
    if (Object.hasOwn(reviewedMarkerMethods, method.id)) return []
    return (method.responseMarkers ?? []).filter((m) => !Object.hasOwn(reviewedMarkers, m)).map((m) => `${doc.name} ${method.id} ${m} in ${action ?? "no row"}`)
  })

/** Each reviewed marker or method the documents no longer hold: a stale entry. */
export const staleReviews = (docs: ReadonlyArray<GcpDocument>): ReadonlyArray<string> => {
  const methods = each(docs)
  const markers = new Set(methods.flatMap(({ method }) => method.responseMarkers ?? []))
  return [
    ...Object.keys(reviewedMarkers).filter((m) => !markers.has(m)),
    ...Object.keys(reviewedMarkerMethods).filter((id) => !methods.some(({ method }) => method.id === id && (method.responseMarkers ?? []).length > 0)),
  ]
}

interface Shape {
  readonly segments: ReadonlyArray<string | undefined>
  readonly verb: string | undefined
}

/** A template's segments, `undefined` for a variable, and its verb. */
const shape = (template: string): Shape => {
  const parts = template.slice(1).split("/")
  const last = parts.at(-1) ?? ""
  const colon = last.indexOf(":")
  const segments = colon < 0 ? parts : [...parts.slice(0, -1), last.slice(0, colon)]
  return { segments: segments.map((s) => (/^\{[^}]+\}$/.test(s) ? undefined : s)), verb: colon < 0 ? undefined : last.slice(colon + 1) }
}

/**
 * Each pair of methods of one API whose templates can match one request:
 * the same HTTP method, verb and segment count, and equal literals where
 * both have one. Written `{document} {a} {b}` with `a` the one holding a
 * literal at the first segment where they differ.
 */
export const templateOverlaps = (docs: ReadonlyArray<GcpDocument>): ReadonlyArray<string> => {
  const templates = docs.flatMap((doc) =>
    doc.methods.flatMap((m) => [m.template, ...(m.media ?? []).map((p) => p.template)].map((t) => ({ doc, method: m, ...shape(t) }))),
  )
  const out: Array<string> = []
  for (const [i, a] of templates.entries()) {
    for (const b of templates.slice(i + 1)) {
      if (a.doc.api !== b.doc.api || a.method.httpMethod !== b.method.httpMethod || a.verb !== b.verb || a.segments.length !== b.segments.length) continue
      if (a.method.id === b.method.id && a.doc === b.doc) continue
      if (!a.segments.every((s, k) => s === undefined || b.segments[k] === undefined || s === b.segments[k])) continue
      const first = a.segments.findIndex((s, k) => (s === undefined) !== (b.segments[k] === undefined))
      const [literal, variable] = first >= 0 && a.segments[first] === undefined ? [b, a] : [a, b]
      out.push(`${a.doc.name} ${literal.method.id} ${variable.method.id}`)
    }
  }
  return out
}
