/**
 * Git ref names. A branch or tag an action targets must be a name
 * `git check-ref-format --branch` accepts, so scro and GitHub agree on which
 * ref a request moves. On top of git's rules scro refuses `HEAD`, `@`, and a
 * name that starts with `refs/`, `heads/`, `tags/` or `remotes/` once its
 * `refs/heads/` or `refs/tags/` prefix is gone: git's rules for a short name try
 * `refs/{name}` first, so GitHub may resolve any of them to another ref, the
 * default branch included. Any other namespace (`refs/pull/`, `refs/notes/`) is
 * not one scro classifies, so the request is denied.
 */
import { Result } from "effect"
import { ClassifyError, denied } from "./error"

export type RefTarget =
  | { readonly kind: "branch"; readonly name: string }
  | { readonly kind: "tag"; readonly name: string }

/** Control characters, space, DEL and the characters git reserves in ref names. */
const hasForbiddenChar = (name: string): boolean => {
  for (let i = 0; i < name.length; i++) {
    const c = name.charCodeAt(i)
    if (c <= 0x20 || c === 0x7f || "~^:?*[\\".includes(name.charAt(i))) return true
  }
  return false
}

const badComponent = (component: string): boolean =>
  component === "" ||
  component.startsWith(".") ||
  component.endsWith(".lock") ||
  component.endsWith(".")

/**
 * Whether `name`, a bare branch or tag name or the part after `refs/heads/` or
 * `refs/tags/`, is one scro accepts: `git check-ref-format --branch` accepts
 * it (no leading `-`, not `HEAD`), and it is not `@` or a `refs/…`, `heads/…`,
 * `tags/…` or `remotes/…` name, in any case.
 */
export const isValidRefName = (name: string): boolean =>
  name !== "" &&
  name !== "@" &&
  name !== "HEAD" &&
  !name.startsWith("-") &&
  !/^(?:refs|heads|tags|remotes)\//i.test(name) &&
  !name.includes("..") &&
  !name.includes("@{") &&
  !hasForbiddenChar(name) &&
  !name.split("/").some(badComponent)

const invalid = (): ClassifyError => denied("bad-ref", "the ref is not a valid branch or tag name")

/** A fully qualified `refs/heads/…` or `refs/tags/…` ref. */
export const parseQualifiedRef = (ref: string): Result.Result<RefTarget, ClassifyError> => {
  for (const [prefix, kind] of [
    ["refs/heads/", "branch"],
    ["refs/tags/", "tag"],
  ] as const) {
    if (ref.startsWith(prefix)) {
      const name = ref.slice(prefix.length)
      return isValidRefName(name) ? Result.succeed({ kind, name }) : Result.fail(invalid())
    }
  }
  return Result.fail(denied("ref-namespace", "only refs/heads/ and refs/tags/ refs are allowed"))
}

/** The git refs API path form: `heads/…` or `tags/…`. */
export const parseRefsApiRef = (ref: string): Result.Result<RefTarget, ClassifyError> =>
  parseQualifiedRef(`refs/${ref}`)

/**
 * A branch named in a body field (`base`, `branch`): a bare name, or a
 * `refs/heads/` ref. Any other `refs/` ref is denied.
 */
export const parseBranchName = (value: string): Result.Result<string, ClassifyError> => {
  if (value.startsWith("refs/")) {
    return Result.flatMap(parseQualifiedRef(value), (ref) =>
      ref.kind === "branch"
        ? Result.succeed(ref.name)
        : Result.fail(denied("ref-namespace", "expected a branch, got a tag")),
    )
  }
  return isValidRefName(value) ? Result.succeed(value) : Result.fail(invalid())
}
