/**
 * GitHub's new fine-grained token page, prefilled as the vault page's GitHub
 * preset links it (`githubSecretPage` in `proxy/internal/presets`), for the
 * machine where the person makes tokens. Both sides are pinned to
 * `proxy/docs/testdata/github_token.json`. Parameters: "Pre-filling
 * fine-grained personal access token details using URL parameters" in
 * https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens
 */
export const githubTokenPage: {
  readonly page: string
  readonly name: string
  readonly description: string
  readonly write: ReadonlyArray<string>
} = {
  page: "https://github.com/settings/personal-access-tokens/new",
  name: "scro",
  description: "Held in the scro vault. Agents use it only through the scro proxy process and its GitHub gate.",
  write: ["contents", "pull_requests", "issues"],
}

/** A GitHub user or org slug: letters, digits and single inner hyphens, at most 39 characters. */
const ownerPattern = /^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$/

export type TokenUrl = { readonly _tag: "Url"; readonly url: string } | { readonly _tag: "Refused"; readonly reason: string }

/** The prefilled URL, with `target_name` for an owner and `expires_in` in days (GitHub takes 1 to 366). */
export const githubTokenUrl = (options: { readonly owner?: string | undefined; readonly expiresDays?: number | undefined }): TokenUrl => {
  const { owner, expiresDays } = options
  if (owner !== undefined && !ownerPattern.test(owner)) {
    return { _tag: "Refused", reason: `--owner ${JSON.stringify(owner)} is not a GitHub user or org name` }
  }
  if (expiresDays !== undefined && !(Number.isInteger(expiresDays) && expiresDays >= 1 && expiresDays <= 366)) {
    return { _tag: "Refused", reason: "--expires is a whole number of days from 1 to 366" }
  }
  const query = new URLSearchParams({ name: githubTokenPage.name, description: githubTokenPage.description })
  if (owner !== undefined) query.set("target_name", owner)
  if (expiresDays !== undefined) query.set("expires_in", String(expiresDays))
  for (const permission of githubTokenPage.write) query.set(permission, "write")
  return { _tag: "Url", url: `${githubTokenPage.page}?${query.toString()}` }
}
