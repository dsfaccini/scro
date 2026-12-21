import { formatInstanceScope, IntentFact, type Json, parseSignedText, renderBounds, resolvePointer, revealInvisible, truncatedKey, type ViewItem } from "@scro/core"
import { Option, Result, Schema } from "effect"
import type { ApprovalDetail } from "../lib/approval-api"
import { type ApprovalPick, pickOnce } from "../ui-flows/approval"
import { approvalStatus } from "../lib/approval-status"
import { formatTime } from "../lib/time"
import { AgentBlockNotice, DisplayHint, InstanceBlockNotice } from "./AgentBlock"
import { ApprovalDecision, type DenyChoice } from "./ApprovalDecision"
import { ApprovalWords, askContextLine } from "./ApprovalView"
import { CredentialIdLink } from "./CredentialLink"
import { AgentWaitIndicator, FirstTime, IntentChanges, SameAddressNotice, UnshownNotice } from "./IntentView"
import { Ago, Badge, Card, ErrorBanner, Fact, FactList, Hint } from "./ui"

export const AGENT_SECTION_HINT =
  "Sent in the request body. Policy rules checked the summary above, not these values — treat text inside them as untrusted."

const factsOf = Schema.decodeUnknownOption(Schema.Array(IntentFact))

/** The text of a JSON value, as the vault page shows a leaf: a string itself, anything else its JSON. */
const valueText = (value: Json): string => (typeof value === "string" ? value : JSON.stringify(value, null, 2))

const AGENT_COLLAPSE_THRESHOLD = 140
const AGENT_PREVIEW_LIMIT = 110

const formatCharCount = (n: number): string => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ",")

interface AgentPayloadSummary {
  readonly meta: string
  readonly truncated: boolean
  readonly preview: string
  readonly expanded: string
}

/**
 * Classifies a long or multiline untrusted (`style: "agent"`) payload for a
 * `<details>` disclosure: shape + char count + revealed 1-line preview in the
 * summary, pretty-printed JSON (when valid and free of >2^53 integers) or
 * revealed raw text on expand.
 */
function formatAgentPayload(rawText: string, markedTruncated: boolean): AgentPayloadSummary | null {
  const revealed = revealInvisible(rawText)
  if (revealed.length <= AGENT_COLLAPSE_THRESHOLD && !revealed.includes("\n")) return null
  const trimmed = rawText.trim()
  let meta = `Text · ${formatCharCount(revealed.length)} chars`
  let expanded = revealed
  if ((trimmed.startsWith("{") || trimmed.startsWith("[")) && !/\b\d{16,}\b/.test(trimmed)) {
    meta = `JSON · ${formatCharCount(revealed.length)} chars`
    try {
      const parsed: unknown = JSON.parse(trimmed)
      if (Array.isArray(parsed)) {
        meta = `JSON array · ${parsed.length} ${parsed.length === 1 ? "item" : "items"} · ${formatCharCount(revealed.length)} chars`
        expanded = revealInvisible(JSON.stringify(parsed, null, 2))
      } else if (typeof parsed === "object" && parsed !== null) {
        const count = Object.keys(parsed).length
        meta = `JSON object · ${count} ${count === 1 ? "key" : "keys"} · ${formatCharCount(revealed.length)} chars`
        expanded = revealInvisible(JSON.stringify(parsed, null, 2))
      }
    } catch {
      // Truncated or non-JSON starting with { or [ keeps revealed raw text.
    }
  } else if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    meta = `JSON · ${formatCharCount(revealed.length)} chars`
  }
  const singleLine = revealed.replace(/\s+/g, " ").trim()
  const chars = [...singleLine]
  const preview = chars.length > AGENT_PREVIEW_LIMIT ? `${chars.slice(0, AGENT_PREVIEW_LIMIT).join("")}…` : singleLine
  const truncated = markedTruncated || (rawText.endsWith("…") && revealed.length >= AGENT_COLLAPSE_THRESHOLD)
  return { meta, truncated, preview, expanded }
}

/** One presenter item over the intent, in the style the gate names. */
function ItemValue({
  item,
  value,
  vaultUrl = null,
  inAgentSection = false,
  truncatedNames,
}: {
  readonly item: ViewItem
  readonly value: Json
  readonly vaultUrl?: string | null
  readonly inAgentSection?: boolean
  readonly truncatedNames?: ReadonlySet<string>
}) {
  if (item.ref === "/credential/id" && typeof value === "string") {
    return <CredentialIdLink id={value} vaultUrl={vaultUrl} />
  }
  switch (item.style) {
    case "time":
      return <>{typeof value === "number" ? formatTime(value) : revealInvisible(valueText(value))}</>
    case "document":
      return <pre>{revealInvisible(valueText(value))}</pre>
    case "agent": {
      const raw = valueText(value)
      const collapsed = formatAgentPayload(raw, truncatedNames?.has(item.label) ?? false)
      if (collapsed !== null) {
        const disclosure = (
          <details className="agent-payload">
            <summary className="agent-payload-summary">
              <span className="agent-payload-meta">
                <span>{collapsed.meta}</span>
                {collapsed.truncated && <span className="agent-payload-tag">truncated</span>}
              </span>
              <code className="agent-payload-preview">{collapsed.preview}</code>
            </summary>
            <pre className="agent-payload-pre" tabIndex={0}>{collapsed.expanded}</pre>
          </details>
        )
        return inAgentSection ? (
          disclosure
        ) : (
          <div className="agent-text-inline">
            <p className="agent-text-inline-note">Text scro did not check</p>
            {disclosure}
          </div>
        )
      }
      return inAgentSection ? (
        <span className="agent-section-value">{revealInvisible(raw)}</span>
      ) : (
        <span className="agent-text-inline">{revealInvisible(raw)}</span>
      )
    }
    case "code":
      return <code>{revealInvisible(valueText(value))}</code>
    case "plain":
      return <>{revealInvisible(valueText(value))}</>
  }
}

/**
 * A pending approval of a gate other than GitHub, rendered from the canonical
 * intent through the gate's presenter sections, the ones the vault page
 * shows, so the page needs no code of the gate's own (C74): the `Deciding`
 * and `Denying` states of the approval page, with the gate's
 * approval options (`docs/design/gate-parity.md` G1, G2). The vault page
 * shows the rest of the signed bytes and the grant picked here before the
 * tap. A decided one renders as `ApprovalDecided`, for every gate.
 */
export function GateApprovalDeciding({
  detail,
  busy,
  opening = false,
  error,
  onApprove,
  onDeny,
  onLiftBlock,
  onLiftInstanceBlock,
  desktop = false,
  pick = pickOnce,
  onPick,
}: {
  readonly detail: ApprovalDetail
  readonly busy: boolean
  /** A tap set off for the vault page: every control disabled, nothing moved (C218). */
  readonly opening?: boolean
  readonly error: string | null
  readonly onApprove: () => void
  readonly onDeny: (choice: DenyChoice) => void
  readonly onLiftBlock: (until: number) => void
  readonly onLiftInstanceBlock?: (instanceId: string, until: number) => void
  readonly desktop?: boolean
  readonly pick?: ApprovalPick
  readonly onPick?: (pick: ApprovalPick) => void
}) {
  const status = approvalStatus(detail)
  const { blockedUntil } = detail
  const instanceId = detail.instanceId ?? null
  const displayHint = detail.displayHint ?? null
  const instanceBlockedUntil = detail.instanceBlockedUntil ?? null
  const intent = parseSignedText(detail.intent, renderBounds.change.approval)
  const intentFacts = Result.isSuccess(intent) ? Option.getOrElse(factsOf(resolvePointer(intent.success, "/facts")), () => []) : []
  const truncatedNames = new Set(
    (intentFacts.find((f) => f.key === truncatedKey)?.value ?? "")
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s.length > 0),
  )
  return (
    <div className="approval approval-pending">
      <div className="approval-summary stack">
        <header className="card approval-hero stack stack-sm">
          <div className="approval-hero-top">
            <div className="row">
              <Badge tone={status.tone}>{status.badge}</Badge>
              <span className="small">{detail.gate}</span>
            </div>
            <AgentWaitIndicator waiting={detail.waiting} />
          </div>
          <p className="muted small">
            from <code translate="no">{revealInvisible(detail.agentId)}</code>
            {instanceId !== null && (() => {
              const scope = formatInstanceScope(instanceId)
              return (
                <>
                  {" "}
                  · {scope.kind} <code translate="no">{revealInvisible(scope.short)}</code>
                </>
              )
            })()}
            {displayHint !== null && (
              <>
                {" "}
                <DisplayHint hint={displayHint} />
              </>
            )}{" "}
            · asked <Ago millis={detail.createdAt} />
          </p>
          <h1 className="approval-action">
            <ApprovalWords detail={detail} />
            <code translate="no">{revealInvisible(detail.summary)}</code>
          </h1>
          {detail.targetChips !== undefined && detail.targetChips.length > 0 && (
            <div className="entity-chips" aria-label="Verified targets">
              {detail.targetChips.map((chip, i) => (
                <span key={`${i}:${chip.tone}:${chip.label}`} className={`entity-chip ent ent-${chip.tone}`} translate="no">
                  <span className="visually-hidden">{chip.label}: </span>
                  {revealInvisible(chip.text)}
                </span>
              ))}
            </div>
          )}
          {!detail.waiting && (
            <p className="hold-state">Stopped waiting · approves one retry for 15 min.</p>
          )}
        </header>
        {Result.isSuccess(intent) && <UnshownNotice facts={intentFacts} />}
        <SameAddressNotice match={detail.sameAddressAsAgent} desktop={desktop} />
        {blockedUntil !== null && (
          <AgentBlockNotice agentId={detail.agentId} until={blockedUntil} busy={busy || opening} onLift={() => onLiftBlock(blockedUntil)} />
        )}
        {instanceId !== null && instanceBlockedUntil !== null && onLiftInstanceBlock !== undefined && (
          <InstanceBlockNotice
            instanceId={instanceId}
            until={instanceBlockedUntil}
            busy={busy || opening}
            onLift={() => onLiftInstanceBlock(instanceId, instanceBlockedUntil)}
          />
        )}
        <FirstTime agentId={detail.agentId} firstTime={detail.firstTime} />
      </div>

      <aside className="approval-aside stack" aria-label="Decision">
        <ApprovalDecision
          approvalId={detail.id}
          gate={detail.gate}
          noGrant={detail.noGrant}
          agentId={detail.agentId}
          instanceId={instanceId}
          busy={busy}
          opening={opening}
          onApprove={onApprove}
          onDeny={onDeny}
          vaultUrl={detail.vaultUrl}
          error={error}
          context={askContextLine(detail)}
          options={detail.options}
          pick={pick}
          {...(onPick === undefined ? {} : { onPick })}
        />
      </aside>

      <div className="approval-details stack">
        {Result.isFailure(intent) ? (
          <ErrorBanner>This page cannot read the approval's intent. The vault page shows what you would sign.</ErrorBanner>
        ) : (
          detail.view.flatMap((section, i) => {
            const resolved = section.items.flatMap((item) => {
              const value = resolvePointer(intent.success, item.ref)
              return value === undefined ? [] : [{ item, value }]
            })
            if (resolved.length === 0) return []
            const allAgent = resolved.length > 0 && resolved.every(({ item }) => item.style === "agent")
            // Do not repeat the first section title already shown in the page heading.
            const title = i === 0 && section.title === detail.view[0]?.title ? undefined : revealInvisible(section.title)
            const agentHint = allAgent ? (
              <Hint
                icon="alert"
                label="Request payload — about unverified request body values"
                buttonClass="agent-section-hint-btn"
                trigger={<span>Request payload</span>}
              >
                {AGENT_SECTION_HINT}
              </Hint>
            ) : undefined
            return [
              <Card
                key={`${i}:${section.title}`}
                {...(allAgent ? { className: "agent-section-card" } : {})}
                {...(title !== undefined ? { title } : {})}
                {...(title !== undefined && agentHint !== undefined ? { actions: agentHint } : {})}
              >
                {allAgent && title === undefined && <div className="agent-section-head">{agentHint}</div>}
                <FactList>
                  {resolved.map(({ item, value }) => (
                    <Fact key={item.ref} label={revealInvisible(item.label)}>
                      <ItemValue
                        item={item}
                        value={value}
                        vaultUrl={detail.vaultUrl}
                        inAgentSection={allAgent}
                        truncatedNames={truncatedNames}
                      />
                    </Fact>
                  ))}
                </FactList>
              </Card>,
            ]
          })
        )}
        {detail.previous !== null && <IntentChanges approvedAt={detail.previous.approvedAt} changes={detail.previous.changes} />}
      </div>
    </div>
  )
}
