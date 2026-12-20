/**
 * The fine-grained token the canary needs: resource owner the scratch owner,
 * all repositories, and every repository permission a plan item or the setup
 * needs to take effect, at Read and write. Nothing else: the locked and
 * `deny` actions get no permission, so GitHub refuses them too if scro
 * ever let one through, and the token holds no account permission, so no
 * request reaches the token user's own account.
 */
import type { Item, RepoPermission } from "./item"
import { setupPermissions } from "./setup"

/** GitHub's token page order. */
const pageOrder: ReadonlyArray<RepoPermission> = [
  "Actions",
  "Administration",
  "Commit statuses",
  "Contents",
  "Deployments",
  "Environments",
  "Issues",
  "Merge queues",
  "Pull requests",
  "Repository security advisories",
  "Secrets",
  "Variables",
  "Workflows",
]

export interface TokenPermission {
  readonly permission: RepoPermission
  /** The plan items and setup steps that need it. */
  readonly neededBy: ReadonlyArray<string>
}

export const tokenPermissions = (items: ReadonlyArray<Item>): ReadonlyArray<TokenPermission> =>
  pageOrder.flatMap((permission) => {
    const neededBy = [
      ...items.filter((item) => item.skip === undefined && item.permissions.includes(permission)).map((item) => item.id),
      ...setupPermissions.filter((s) => s.permission === permission).map((s) => `setup: ${s.why}`),
    ]
    return neededBy.length === 0 ? [] : [{ permission, neededBy }]
  })

/**
 * The URL parameter GitHub's token page reads for each permission
 * (docs.github.com, "Managing your personal access tokens", "Pre-filling
 * fine-grained personal access token details using URL parameters").
 * Metadata needs none: GitHub adds it read-only to every token.
 */
const urlParameter: Record<RepoPermission, string> = {
  Actions: "actions",
  Administration: "administration",
  "Commit statuses": "statuses",
  Contents: "contents",
  Deployments: "deployments",
  Environments: "environments",
  Issues: "issues",
  "Merge queues": "merge_queues",
  "Pull requests": "pull_requests",
  "Repository security advisories": "repository_advisories",
  Secrets: "secrets",
  Variables: "actions_variables",
  Workflows: "workflows",
}

/**
 * The token page with owner and permissions filled in. GitHub cannot prefill
 * repository access; the person still picks all repositories.
 */
export const tokenPrefillUrl = (items: ReadonlyArray<Item>, owner: string): string => {
  const parameters = new URLSearchParams({
    name: "scro canary",
    description: `scro canary runner, ${owner} scratch repos`,
    target_name: owner,
    expires_in: "30",
  })
  for (const p of tokenPermissions(items)) parameters.set(urlParameter[p.permission], "write")
  return `https://github.com/settings/personal-access-tokens/new?${parameters.toString()}`
}

/** The list a person clicks through on github.com/settings/personal-access-tokens/new. */
export const tokenPermissionsMarkdown = (items: ReadonlyArray<Item>, owner: string): string =>
  [
    `- Prefilled token page: ${tokenPrefillUrl(items, owner)}`,
    `- Resource owner: \`${owner}\``,
    "- Repository access: All repositories",
    "- Repository permissions:",
    "  - Metadata: Read-only (GitHub adds it)",
    ...tokenPermissions(items).map(
      (p) => `  - ${p.permission}: Read and write (${p.neededBy.length > 4 ? `${p.neededBy.slice(0, 4).join(", ")} and ${p.neededBy.length - 4} more` : p.neededBy.join(", ")})`,
    ),
    "- Organization permissions: none",
    "- Account permissions: none",
  ].join("\n")
