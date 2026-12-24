import { Icon } from "./icons"
import { Hint } from "./ui"

/** Who wrote the text, as far as scro knows. */
export type TextSource = "agent" | "github" | "request-or-github"

const sources: Record<TextSource, { readonly from: string; readonly note: string }> = {
  agent: { from: "written by the agent", note: "scro did not check what it says." },
  github: {
    from: "from GitHub",
    note: "A contributor or the agent may have written it. scro did not check what it says.",
  },
  "request-or-github": {
    from: "from the request or GitHub",
    note: "The agent or a contributor may have written it. scro did not check what it says.",
  },
}

/**
 * Text scro did not check, below the facts scro computed, in a dashed
 * box that says where it comes from (D29): the agent wrote it (a proposal's
 * reason), GitHub holds it and anyone who can open a PR or push may have
 * written it (a PR title, commit messages), or it is one of the two (release
 * notes: the request's, else GitHub's). The server strips invisible
 * characters before it stores the text.
 */
export function AgentText({
  label,
  text,
  source = "agent",
  code = false,
  compact = false,
}: {
  readonly label: string
  readonly text: string
  readonly source?: TextSource
  /** Code, such as a patch: monospace, each line as written. */
  readonly code?: boolean
  /** One short text near the top of a page, such as a PR title: the note is in a hint beside the label. */
  readonly compact?: boolean
}) {
  const { from, note } = sources[source]
  return (
    <section className={compact ? "agent-text agent-text-compact" : "agent-text"} aria-label={`${label}, ${from}`}>
      <p className="agent-text-label">
        <Icon name="agent" />
        {label} — {from}
        {compact && <Hint label="About this text">{note}</Hint>}
      </p>
      {!compact && <p className="agent-text-note">{note}</p>}
      {code ? <pre className="agent-text-body agent-text-code">{text}</pre> : <p className="agent-text-body">{text}</p>}
    </section>
  )
}
