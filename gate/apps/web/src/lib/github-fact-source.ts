export const factSourceLabels = { lookup: "GitHub lookups", request: "From the request", other: "Other facts" }
export type FactSource = keyof typeof factSourceLabels

const comparisonFactNames = ["base", "ahead", "behind", "checks", "check-counts", "files", "sensitive-paths"]
const defaultBranchFactNames = ["default-head", "off-default", "default-ahead"]
const runLookupFactNames = ["lookup", "workflow", "event", "ref"]
const lookupFactNames = new Map(Object.entries({
  pr: ["base", "head", "labels", "fork", "lookup", "files", "lines", "sensitive-paths", "checks", "check-counts", "diff"],
  issue: ["lookup"],
  push: comparisonFactNames,
  tag: [...comparisonFactNames, ...defaultBranchFactNames],
  release: [...comparisonFactNames, ...defaultBranchFactNames, "assets-now"],
  dispatch: [...comparisonFactNames, "head"],
  "release-delete": ["lookup", "tag", "state", "assets"],
  "workflow-approve": runLookupFactNames,
  "environment-approve": runLookupFactNames,
  variable: ["value-now"],
  "comment-delete": ["author"],
}))
const requestFactGroups = new Set([
  "repo-fork", "gist", "access-remove", "credential-remove", "deployment", "advisory", "comment-delete", "pr-create",
])

/** Attribute a fact only when its signed key identifies the source. */
export function factSource(key: string): FactSource {
  const group = key.slice(0, key.indexOf(":"))
  if (lookupFactNames.get(group)?.includes(key.slice(key.lastIndexOf(":") + 1))) return "lookup"
  if (requestFactGroups.has(group) || /^repo-create:(repo|visibility)$/.test(key)) return "request"
  if (/^(github:operation|release-delete:(id|asset)|workflow-approve:run|environment-approve:(run|state|environment|environments)|variable:.*:(new-value|hosts)|dispatch:.*:(inputs|input:.*:value))$/.test(key)) return "request"
  return "other"
}

const sourceWords: Record<FactSource, string | undefined> = { lookup: "from GitHub", request: "from the request", other: undefined }

/** Each fact's and agent text's source in the words the vault page puts after a label, for the changes since the last approval. */
export const changeSources = {
  fact: (key: string) => sourceWords[factSource(key)],
  text: (key: string) => sourceWords[agentTextSource(key)],
}

export function agentTextSource(key: string): FactSource {
  if (/^(?:pr:.+:(?:title|patch)|issue:.+:(?:title|issue-text)|(?:push|dispatch|tag|release):.+:commits|release:.+:lookup-notes(?:-\d+)?)$/.test(key)) return "lookup"
  if (/^(?:repo-create:description|gist:(?:description|comment)|deployment:(?:\d+:)?description|environment-approve:comment|review-dismiss:message|advisory:summary|(?:pr|issue)-create:title|chatops:.+:bot-text|release:.+:request-notes(?:-\d+)?)$/.test(key)) return "request"
  return "other"
}
