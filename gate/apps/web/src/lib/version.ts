/**
 * The scro version a build runs, which the header shows. A release's image
 * build writes its tag into `described` (`VERSION` in `apps/web/Dockerfile`).
 * `git archive` fills in both strings (`export-subst` in the root
 * `.gitattributes`): the nearest tag and the commits after it, such as
 * `v0.3.1` or `v0.3.1-4-g92077e7`, else the commit alone. A build from a
 * checkout keeps them as written and shows `dev`.
 */
const described: string = "$Format:%(describe:tags)$"
const commit: string = "$Format:%h$"

/** filled is s once `git archive` filled it in, else "". */
const filled = (s: string) => (/^[\w.+-]{1,64}$/.test(s) ? s : "")

/** versionOf is the version the two strings (or server-side SCRO_VERSION) name. */
export const versionOf = (describedAs: string, commitAs: string, envAs: string = "") =>
  filled(describedAs) || filled(envAs) || filled(commitAs) || "dev"

/** Build-stamped version shared identically across SSR and browser hydration. */
export const scroVersion = versionOf(described, commit)

/**
 * Server-only version helper: prefers the build-stamped `described` tag,
 * falling back to `SCRO_VERSION` from the service environment when running an
 * unstamped bundle, then `commit`, then `"dev"`.
 */
export const serverScroVersion = () =>
  versionOf(
    described,
    commit,
    typeof process !== "undefined" && typeof process.env?.SCRO_VERSION === "string"
      ? process.env.SCRO_VERSION.trim()
      : "",
  )
