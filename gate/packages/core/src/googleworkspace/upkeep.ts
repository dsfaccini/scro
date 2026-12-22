/**
 * Upkeep of the Google Workspace model data: how a new pin of the discovery
 * documents is kept decided. `decisions.test.ts` runs each check at the pin
 * and on planted methods.
 *
 * - Every method lands in exactly one row (`method-actions.ts`).
 * - Every method whose response schema holds a credential marker
 *   (`responseMarkers` of `model.ts`) lands in a locked row, unless each
 *   marker it holds is reviewed below.
 * - No two templates can match one request but the reviewed pairs, where the
 *   literal wins (`read.ts`).
 */
import { type WorkspaceActionName, workspaceActions } from "./actions"
import { workspaceMethodAction, workspaceRowsOf } from "./method-actions"
import type { WorkspaceDocument } from "./model"

type Decide = (id: string) => WorkspaceActionName | undefined

/** Response markers, by `{schema}.{member}`, that hand out no credential that works without scro. */
export const workspaceReviewedMarkers: Readonly<Record<string, string>> = {
  "SmtpMsa.password": "write-only: Google never fills it in a response",
  "SmimeInfo.encryptedKeyPassword": "the password of a key Google never returns",
  "SmimeInfo.pkcs12": "accepted from the client only: Google never returns it",
  "DecryptionMetadata.jwt": "names one encrypted file to the organization's key service, which also asks for the person's own sign-in",
  "EntryPoint.password": "a meeting's password, part of the event its guests read",
}

/** The pairs of methods that can match one request, each `{literal's} {variable's}`: the literal wins. */
export const workspaceReviewedOverlaps: ReadonlyArray<string> = [
  "drive.files.emptyTrash drive.files.delete",
  "drive.files.generateCseToken drive.files.get",
  "drive.files.generateIds drive.files.get",
]

const methodsOf = (docs: ReadonlyArray<WorkspaceDocument>) => docs.flatMap((d) => d.methods)

/** Each method no row decides, or that two rows name. */
export const undecidedWorkspaceMethods = (docs: ReadonlyArray<WorkspaceDocument>): ReadonlyArray<string> =>
  methodsOf(docs).flatMap((m) => (workspaceRowsOf(m.id).length === 1 ? [] : [m.id]))

/** Each method whose response holds an unreviewed credential marker outside a locked row. */
export const workspaceMarkersOutsideLockedRows = (docs: ReadonlyArray<WorkspaceDocument>, decide: Decide = workspaceMethodAction): ReadonlyArray<string> =>
  methodsOf(docs).flatMap((m) => {
    const action = decide(m.id)
    if (action !== undefined && workspaceActions[action].locked) return []
    return (m.responseMarkers ?? []).filter((marker) => !Object.hasOwn(workspaceReviewedMarkers, marker)).map((marker) => `${m.id} ${marker}`)
  })

const shape = (template: string) => {
  const [path = "", verb] = template.split(/:(?=[^/]*$)/)
  return { verb, segments: path.split("/").map((s) => (s.startsWith("{") ? undefined : s)) }
}

/** Each pair of templates of one host that can match one request, the literal's first. */
export const workspaceTemplateOverlaps = (docs: ReadonlyArray<WorkspaceDocument>): ReadonlyArray<string> => {
  const templates = docs.flatMap((d) =>
    d.methods.flatMap((m) => [m.template, ...(m.uploads ?? []).map((u) => u.template)].map((t) => ({ host: d.host, method: m, ...shape(t) }))),
  )
  return templates.flatMap((a, i) =>
    templates.slice(i + 1).flatMap((b) => {
      if (a.host !== b.host || a.method.httpMethod !== b.method.httpMethod || a.verb !== b.verb || a.segments.length !== b.segments.length) return []
      if (!a.segments.every((s, k) => s === undefined || b.segments[k] === undefined || s === b.segments[k])) return []
      const first = a.segments.findIndex((s, k) => (s === undefined) !== (b.segments[k] === undefined))
      return first >= 0 && a.segments[first] === undefined ? [`${b.method.id} ${a.method.id}`] : [`${a.method.id} ${b.method.id}`]
    }),
  )
}
