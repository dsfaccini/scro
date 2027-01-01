import {
  type CanonicalPayloadVisibility,
  normalizePayloadVisibility,
  type PayloadVisibility,
  type PayloadVisibilityGate,
} from "@scro/core"
import { Link } from "@tanstack/react-router"
import { Badge, Card, Hint } from "./ui"

export interface PayloadVisibilityOption {
  readonly value: PayloadVisibility
  readonly label: string
  readonly caption: string
  readonly description: string
  readonly warning?: boolean
}

export const canonicalPayloadVisibilityOptions: ReadonlyArray<PayloadVisibilityOption> = [
  {
    value: "counts_only",
    label: "0 · Counts only",
    caption: "Tokens, sizes & model only",
    description: "Shows model, turn counts, and sizes only — zero prompt text, tool names, function names, or file URIs on approvals or in History.",
  },
  {
    value: "tool_names",
    label: "1 · Tool names",
    caption: "Adds declared tool/fn names",
    description: "Adds declared tool and function names (plus high-risk capability tags) while keeping prompt and argument text withheld.",
  },
  {
    value: "redacted_text",
    label: "2 · Redacted text",
    caption: "Scrubbed prompt/arg preview",
    description: "Shows inference settings, tool names, latest prompt, and system prompt with credentials scrubbed (up to 1,024 chars).",
  },
  {
    value: "full",
    label: "3 · Full payload",
    caption: "Complete unredacted body",
    description: "Shows all conversation turns and scrubbed tool schemas (up to 4,096 chars per field). Review carefully before signing.",
    warning: true,
  },
]

/**
 * Unified 4-level monotonic `payloadVisibility` lattice control shared by the
 * AWS Bedrock, GCP Vertex, and Direct LLM policy editors. Legacy policy values
 * (`summary`, `redacted`) normalize onto the canonical lattice via `gate`.
 */
export function PayloadVisibilityCard({
  active,
  gate = "llm",
  options = canonicalPayloadVisibilityOptions,
  busy,
  onSelect,
}: {
  readonly active: PayloadVisibility
  readonly gate?: PayloadVisibilityGate
  readonly options?: ReadonlyArray<PayloadVisibilityOption>
  readonly busy: boolean
  readonly onSelect: (value: PayloadVisibility) => void
}) {
  const canonicalActive: CanonicalPayloadVisibility = normalizePayloadVisibility(active, gate)
  const activeMeta = options.find((o) => normalizePayloadVisibility(o.value, gate) === canonicalActive) ?? options[0]
  return (
    <Card className="visibility-card">
      <div className="card-head-row">
        <div className="card-title">
          <h2>Approval payload visibility</h2>
          <Hint label="About approval payload visibility">
            One monotonic 4-level scale across AWS Bedrock, GCP Vertex, and Direct LLM. Changing this level requires a passkey-signed policy update; reducing visibility warns because approvers inspect less.
          </Hint>
        </div>
        <Badge tone="ask">Passkey-signed policy</Badge>
      </div>
      <div className="lattice-track" role="group" aria-label="Approval payload visibility">
        {options.map((option) => {
          const isSelected = normalizePayloadVisibility(option.value, gate) === canonicalActive
          const stopClass = option.warning === true ? "lattice-stop lattice-stop-warn" : "lattice-stop"
          return (
            <button
              key={option.value}
              type="button"
              className={stopClass}
              aria-pressed={isSelected}
              disabled={busy}
              onClick={() => {
                if (isSelected) return
                onSelect(option.value)
              }}
            >
              <strong>{option.label}</strong>
              <span>{option.caption}</span>
            </button>
          )
        })}
      </div>
      {activeMeta !== undefined && <p className="muted small">{activeMeta.description}</p>}
    </Card>
  )
}

/** Read-only overview card on `/settings` distinguishing signed payload visibility from unsigned duration shortcuts. */
export function PayloadVisibilityOverviewCard() {
  return (
    <Card className="visibility-card">
      <div className="card-head-row">
        <div className="card-title">
          <h2>AI payload visibility</h2>
          <Hint label="About AI payload visibility">
            Unlike unsigned duration shortcuts above, payload visibility is enforced by passkey-signed policy for AWS Bedrock, GCP Vertex, and Direct LLM.
          </Hint>
        </div>
        <Badge tone="ask">Passkey-signed policy</Badge>
      </div>
      <div className="lattice-track lattice-track-static" aria-label="Payload visibility levels">
        {canonicalPayloadVisibilityOptions.map((option) => (
          <div key={option.value} className={option.warning === true ? "lattice-legend lattice-legend-warn" : "lattice-legend"}>
            <strong>{option.label}</strong>
            <span>{option.caption}</span>
          </div>
        ))}
      </div>
      <div className="row">
        <Link className="btn btn-secondary btn-sm" to="/policy" search={{ gate: "aws" }}>
          AWS Bedrock policy
        </Link>
        <Link className="btn btn-secondary btn-sm" to="/policy" search={{ gate: "gcp" }}>
          GCP Vertex policy
        </Link>
        <Link className="btn btn-secondary btn-sm" to="/policy" search={{ gate: "llm" }}>
          Direct LLM policy
        </Link>
      </div>
    </Card>
  )
}
