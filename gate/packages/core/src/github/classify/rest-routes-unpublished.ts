/**
 * REST routes GitHub serves but leaves out of its published OpenAPI
 * description, so `rest-routes.gen.ts` lacks them (C184). Kept by hand, in
 * the generated table's shape, with an operation id in GitHub's style, which
 * `rest-actions.ts` or a `write.other` rule names. A test fails once the
 * generated table holds the same method and path, and then the entry here goes.
 */
import type { RestOperation } from "./rest-routes.gen"

export const unpublishedOperations: ReadonlyArray<RestOperation> = []
