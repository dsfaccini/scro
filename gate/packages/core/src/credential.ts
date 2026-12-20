/** What every gate module shares about the proxy process's credentials. */
import { Schema } from "effect"

/** A credential id, in the proxy process's syntax. */
export const CredentialId = Schema.String.check(
  Schema.isPattern(/^[a-z0-9][a-z0-9._-]{0,63}$/, {
    message: "expected a credential id: lower-case letters, digits, `.`, `_` and `-`, at most 64",
  }),
)
export type CredentialId = typeof CredentialId.Type
