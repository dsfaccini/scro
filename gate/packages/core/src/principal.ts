/**
 * Principal, role, capability, workspace, and verified actor seams.
 *
 * Solo-mode defaults (`principal_id = "owner"`, `roles = ["owner"]`,
 * `workspace_id = "default"`) preserve existing single-user semantics while
 * letting multi-user deployments route all authority checks through one
 * central fail-closed predicate.
 */
import { Schema } from "effect"

export const defaultPrincipalId = "owner"
export const defaultPrincipalRole = "owner" as const
export const defaultWorkspaceId = "default"

export const PrincipalId = Schema.String.check(
  Schema.isPattern(/^[A-Za-z0-9._:@+-]{1,128}$/, {
    message: "expected a principal_id of 1 to 128 ASCII identifier characters",
  }),
)
export type PrincipalId = typeof PrincipalId.Type

export const WorkspaceId = Schema.String.check(
  Schema.isPattern(/^[A-Za-z0-9._-]{1,64}$/, {
    message: "expected a workspace_id of 1 to 64 ASCII identifier characters",
  }),
)
export type WorkspaceId = typeof WorkspaceId.Type

export const PrincipalRole = Schema.Literals([
  "owner",
  "org_admin",
  "security_owner",
  "approver",
  "developer",
  "auditor",
])
export type PrincipalRole = typeof PrincipalRole.Type

export const Capability = Schema.Literals([
  "approval.decide",
  "policy.sign",
  "bundle.template",
  "bundle.activate",
  "grant.revoke",
  "agent.block",
  "audit.export",
  "vault.admin",
])
export type Capability = typeof Capability.Type

export type PasskeyKind = "unlocks" | "approves only"

const hasControlChar = (value: string): boolean => {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i)
    if (code < 0x20 || code === 0x7f) return true
  }
  return false
}

const BoundedText = (maxLen: number, label: string) =>
  Schema.String.check(
    Schema.makeFilter((value: string) =>
      value.length <= maxLen && !hasControlChar(value)
        ? undefined
        : `expected ${label} of at most ${maxLen} characters without control characters`,
    ),
  )

/** Optional proxy-verified caller actor identity metadata. Never populated from untrusted client headers. */
export const Actor = Schema.Struct({
  principal_id: Schema.optionalKey(PrincipalId),
  subject: Schema.optionalKey(BoundedText(256, "actor.subject")),
  issuer: Schema.optionalKey(BoundedText(256, "actor.issuer")),
  groups: Schema.optionalKey(
    Schema.Array(
      Schema.NonEmptyString.check(
        Schema.makeFilter((value: string) =>
          value.length <= 128 && !hasControlChar(value)
            ? undefined
            : "expected actor.groups entry of 1 to 128 characters without control characters",
        ),
      ),
    ).check(Schema.isMaxLength(64)),
  ),
  auth_method: Schema.optionalKey(BoundedText(256, "actor.auth_method")),
})
export type Actor = typeof Actor.Type

export interface AuthorityScope {
  readonly workspaceId?: string | undefined
  readonly gate?: string | undefined
  readonly actorPrincipalId?: string | undefined
}

export interface AuthorityPrincipal {
  readonly principalId?: string | undefined
  readonly kind?: PasskeyKind | undefined
  readonly roles?: ReadonlyArray<PrincipalRole> | null | undefined
}

export const effectivePrincipalId = (principalId?: string | null): string =>
  principalId !== undefined && principalId !== null && principalId !== "" ? principalId : defaultPrincipalId

export const effectiveRoles = (roles?: ReadonlyArray<PrincipalRole> | null): ReadonlyArray<PrincipalRole> =>
  roles !== undefined && roles !== null && roles.length > 0 ? roles : [defaultPrincipalRole]

export const effectiveWorkspaceId = (workspaceId?: string | null): string =>
  workspaceId !== undefined && workspaceId !== null && workspaceId !== "" ? workspaceId : defaultWorkspaceId

const legacyApprovesOnlyCapabilities: ReadonlySet<Capability> = new Set([
  "approval.decide",
  "bundle.activate",
  "grant.revoke",
  "agent.block",
])

const roleCapabilities: Readonly<Record<PrincipalRole, ReadonlySet<Capability>>> = {
  owner: new Set([
    "approval.decide",
    "policy.sign",
    "bundle.template",
    "bundle.activate",
    "grant.revoke",
    "agent.block",
    "audit.export",
    "vault.admin",
  ]),
  org_admin: new Set(["vault.admin", "agent.block", "grant.revoke"]),
  security_owner: new Set(["policy.sign", "bundle.template", "audit.export", "grant.revoke", "agent.block"]),
  approver: new Set(["approval.decide", "bundle.activate", "grant.revoke", "agent.block"]),
  developer: new Set(["approval.decide"]),
  auditor: new Set(["audit.export"]),
}

/**
 * Central fail-closed authority predicate.
 *
 * - Explicit non-empty `roles` govern least-privilege access (with `"owner"`
 *   granting every capability).
 * - When `roles` is omitted or empty (solo/legacy passkeys), `kind === "unlocks"`
 *   satisfies every capability and `kind === "approves only"` satisfies
 *   `approval.decide`, `bundle.activate`, `grant.revoke`, and `agent.block`.
 * - Any missing/unknown role or kind fails closed (`false`).
 */
export const hasAuthority = (
  principal: AuthorityPrincipal,
  capability: Capability,
  _scope?: AuthorityScope,
): boolean => {
  const roles = principal.roles
  if (roles !== undefined && roles !== null && roles.length > 0) {
    return roles.some((role) => roleCapabilities[role]?.has(capability) === true)
  }
  if (principal.kind === "unlocks") return true
  if (principal.kind === "approves only") return legacyApprovesOnlyCapabilities.has(capability)
  return false
}
