/**
 * `?after=<approval id>` on the page the person lands on after a decision
 * (C217): the approval they decided, whose outcome `DecidedLine` reads and
 * says in one line. Anything else is left out, so the page shows no line.
 */
export const afterSearch = (search: Record<string, unknown>): { readonly after?: string } => {
  const after = search["after"]
  return typeof after === "string" && /^apr_[A-Za-z0-9_-]{16}$/.test(after) ? { after } : {}
}
