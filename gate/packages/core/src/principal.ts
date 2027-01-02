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

const hasDisallowedActorChar = (value: string): boolean => {
  // Rejects C0/DEL/C1 controls, format/BiDi invisibles, line/paragraph separators, and surrogates.
  return /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]/u.test(value)
}

const BoundedText = (maxLen: number, label: string) =>
  Schema.NonEmptyString.check(
    Schema.makeFilter((value: string) =>
      value.length <= maxLen && !hasDisallowedActorChar(value)
        ? undefined
        : `expected ${label} of 1 to ${maxLen} characters without control or invisible characters`,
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
          value.length <= 128 && !hasDisallowedActorChar(value)
            ? undefined
            : "expected actor.groups entry of 1 to 128 characters without control or invisible characters",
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

export const effectiveRoles = (
  roles?: ReadonlyArray<PrincipalRole> | null,
  kind?: PasskeyKind,
): ReadonlyArray<PrincipalRole> => {
  if (roles !== undefined && roles !== null) return roles
  return kind === "unlocks" ? [defaultPrincipalRole] : ["approver"]
}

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
 * - `principal.kind` acts as a hard cryptographic ceiling even when explicit
 *   `roles` are present: `"unlocks"` is required for `policy.sign`,
 *   `bundle.template`, `audit.export`, and `vault.admin`; `"approves only"` is
 *   strictly capped to `approval.decide`, `bundle.activate`, `grant.revoke`,
 *   and `agent.block`; missing/unknown `kind` fails closed (`false`).
 * - When explicit `roles` are present, they further narrow access within the
 *   `kind` ceiling (least privilege). An empty list grants nothing; only
 *   omitted roles fall back to what `kind` allows.
 */
export const hasAuthority = (
  principal: AuthorityPrincipal,
  capability: Capability,
  _scope?: AuthorityScope,
): boolean => {
  if (principal.kind === "approves only") {
    if (!legacyApprovesOnlyCapabilities.has(capability)) return false
  } else if (principal.kind !== "unlocks") {
    return false
  }
  const roles = principal.roles
  if (roles !== undefined && roles !== null) {
    return roles.some((role) => roleCapabilities[role]?.has(capability) === true)
  }
  return true
}
