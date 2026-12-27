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

/** versionOf is the version the two strings name. */
export const versionOf = (describedAs: string, commitAs: string) => filled(describedAs) || filled(commitAs) || "dev"

export const scroVersion = versionOf(described, commit)
