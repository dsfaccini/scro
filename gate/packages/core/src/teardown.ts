/**
 * A `teardown` grant: with the approval of a create, the person also allows
 * the delete of the one resource that create makes
 * (C-tracked-create-teardown).
 *
 * The grant itself covers no request: every gate's `covers` answers `false`
 * for it. The gate process stores what the approved create made
 * (`apps/web/src/server/teardown/store.ts`), and only that record lets one
 * delete through. Here stands what a gate module says about its requests:
 * which creates can be tracked, and which one resource a delete names.
 */
import { fitsCap, type GrantCap, type GrantLimit } from "./grant"
import type { Mode } from "./mode"
import { fact, type Sentence } from "./sentence"

/** The grant width of a teardown grant, the same in every gate that offers one. */
export const teardownWidth = "teardown"

/** What tells two resources of one gate apart, besides the credential. */
interface TeardownScope {
  /** What the resource is, such as `machine` or `d1`. */
  readonly kind: string
  /** Where the resource is: the app, account or project. The delete must name the same one. */
  readonly partition: string
}

/** A create whose one new resource the gate process can track. */
export interface TeardownCreate<A extends string = string> extends TeardownScope {
  /** The action that deletes the resource. */
  readonly deletes: A
  /** The resource in the approval sentence, such as `server`. */
  readonly noun: string
  /** Where the service's answer holds the id it gave the resource. */
  readonly idPath: ReadonlyArray<string>
  /** The name the create gives, where the delete can read the live one. */
  readonly name?: string
}

/** The one resource a delete names. */
export interface TeardownTarget extends TeardownScope {
  readonly id: string
  /** The live name, where the gate reads one. */
  readonly name?: string
  /** When the service says it was created, in epoch milliseconds, where the gate reads it. */
  readonly createdAt?: number
}

/** How far a teardown grant reaches: the time a grant of the delete may last, and one use. */
export const teardownCap = (deleteCap: GrantCap): GrantCap => (deleteCap === "none" ? "none" : { minutes: deleteCap.minutes, uses: 1 })

/** The scope check every gate runs: `deletes` stands on a teardown grant, and on no other. */
export const teardownScopeIssue = (scope: { readonly width: string; readonly deletes?: string | undefined }): string | undefined =>
  (scope.width === teardownWidth) === (scope.deletes !== undefined)
    ? undefined
    : scope.deletes === undefined
      ? "a teardown grant must name the action that deletes"
      : `a ${scope.width} grant must omit deletes`

/** How a rule names the resource a create will make, before it has an id: only a rule for any resource matches it. */
export const teardownUnmadeId = "(new)"

/** What a policy version does to a teardown grant: a deny of the create or of the delete, or a cap on the delete the grant is over, ends it. */
export const teardownEnds = (createMode: Mode, deleteMode: Mode, limit: GrantLimit, deleteCap: GrantCap): "forbidden" | null =>
  createMode === "deny" || deleteMode === "deny" || !fitsCap(limit, teardownCap(deleteCap)) ? "forbidden" : null

/** The end of the approval sentence of a teardown grant. */
export const teardownSentence = (request: Sentence, noun: string): Sentence => [...request, { kind: "word", text: ", then " }, fact(`delete only that ${noun}`)]

/** What still asks beside a teardown grant. */
export const teardownStillAsks: ReadonlyArray<string> = ["any other create or delete"]
