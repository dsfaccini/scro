import {
  IntentFact,
  type Json,
  parseSignedText,
  policyRedactedContext,
  policyRedactedKey,
  renderBounds,
  resolvePointer,
  revealInvisible,
  truncatedContext,
  truncatedKey,
  unshownKey,
  unshownLimit,
  unshownNameLength,
  unshownProblem,
  wholeBody,
  type ViewItem,
  type ViewSection,
} from "@scro/core"
import { Option, Result, Schema } from "effect"
import type { ApprovalDetail } from "../lib/approval-api"
import type { ApprovalPick } from "../ui-flows/approval"
import { formatTime } from "../lib/time"
import { AgentBlockNotice, InstanceBlockNotice } from "./AgentBlock"
import { ApprovalDecision, AskNote, type DenyChoice } from "./ApprovalDecision"
import { askContextLine } from "./ApprovalView"
import { CredentialIdLink } from "./CredentialLink"
import { FirstTime, IntentChanges, PayloadCaveatNotices, SameAddressNotice, UnshownNotice } from "./IntentView"
import { ErrorBanner, Fact, FactList, Hint } from "./ui"

export const AGENT_SECTION_HINT =
  "Sent in the request body. Policy rules checked the summary above, not these values — treat text inside them as untrusted."

const AGENT_TEXT_EXPLANATION = "Written by the agent. scro verified the action and targets, not this content — it can say anything."

/** Whether a section holds only text the agent wrote for others to read, such as a mail's message. */
export const isWrittenSection = (section: ViewSection): boolean => section.items.length > 0 && section.items.every((item) => item.ref.startsWith("/agentText/"))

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

const llmFactAliases: Readonly<Record<string, string>> = {
  "llm:system": "system",
  "llm:latest-user": "messages",
  "llm:tools": "tools",
  "llm:turns": "turns",
  "llm:attachments": "attachments",
}

/** A message of up to this many characters shows whole, without a fold: the person reads what would be sent. */
const openMessageLimit = 2_000

const isLlmFact = (key: string | undefined): boolean => key !== undefined && key.startsWith("llm:")

/** Splits comma-separated caveat entries without splitting inside parenthesized notes like `(1 earlier, 1 after)`. */
const splitCsv = (value: string): ReadonlyArray<string> => {
  const parts: Array<string> = []
  let current = ""
  let depth = 0
  for (const ch of value) {
    if (ch === "(") depth++
    else if (ch === ")" && depth > 0) depth--
    if (ch === "," && depth === 0) {
      const trimmed = current.trim()
      if (trimmed.length > 0) parts.push(trimmed)
      current = ""
    } else {
      current += ch
    }
  }
  const trimmed = current.trim()
  if (trimmed.length > 0) parts.push(trimmed)
  return parts
}

interface SummaryCaveat {
  readonly text: string
  readonly warn: boolean
  readonly fitsInSummary: boolean
}

/**
 * Builds the collapsible `"What the request carries"` `<summary>` caveat
 * from signed `request:policy-redacted` and `request:truncated` facts.
 * Never reduces an unbounded caveat to a bare count: returns
 * `fitsInSummary: false` when names exceed shared bounds so Gate keeps the
 * caveats outside the collapse.
 */
function buildSummaryCaveat(facts: ReadonlyArray<IntentFact>): SummaryCaveat | null {
  if (unshownProblem(facts) !== undefined) {
    return { text: "⚠ Request payload caveats exceed summary bounds", warn: true, fitsInSummary: false }
  }
  const policyFact = facts.find((f) => f.key === policyRedactedKey)
  const truncatedFact = facts.find((f) => f.key === truncatedKey)
  const [policyLine] = policyRedactedContext(facts)
  const [truncatedLine] = truncatedContext(facts)
  if (policyFact === undefined && truncatedFact === undefined) return null

  const parts: Array<string> = []
  let warn = false
  const allNames: Array<string> = []

  if (policyFact !== undefined && policyLine !== undefined) {
    const names = splitCsv(policyFact.value)
    allNames.push(...names)
    if (policyLine.tone === "info") {
      parts.push("redacted by policy")
    } else {
      warn = true
      const earlierMatch = /^messages \((\d+) earlier turns?\)$/.exec(policyFact.value)
      const otherMatch = /^messages \((\d+) other turns?: ([^)]+)\)$/.exec(policyFact.value)
      if (earlierMatch !== null) {
        parts.push(`Earlier turns withheld (${earlierMatch[1]})`)
      } else if (otherMatch !== null) {
        parts.push(`Other turns withheld (${otherMatch[1]}: ${otherMatch[2]})`)
      } else {
        parts.push(`Withheld: ${revealInvisible(policyFact.value)}`)
      }
    }
  }
  if (truncatedFact !== undefined && truncatedLine !== undefined) {
    warn = true
    const names = splitCsv(truncatedFact.value)
    allNames.push(...names)
    parts.push(`truncated: ${revealInvisible(truncatedFact.value)}`)
  }
  const text = parts.join(" · ")
  const fitsInSummary =
    allNames.length <= unshownLimit &&
    allNames.every((n) => [...n].length <= unshownNameLength) &&
    text.length <= 240
  return { text, warn, fitsInSummary }
}

/** One presenter item over the intent, in the style the gate names. */
function ItemValue({
  item,
  value,
  vaultUrl = null,
  inAgentSection = false,
  truncatedNames,
  factKey,
}: {
  readonly item: ViewItem
  readonly value: Json
  readonly vaultUrl?: string | null
  readonly inAgentSection?: boolean
  readonly truncatedNames?: ReadonlySet<string>
  readonly factKey?: string | undefined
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
      const alias = factKey === undefined ? undefined : llmFactAliases[factKey]
      const isTruncated = (truncatedNames?.has(item.label) ?? false) || (alias !== undefined && (truncatedNames?.has(alias) ?? false))
      const isMessage = item.ref.startsWith("/agentText/")
      const proseLlm = (isMessage || isLlmFact(factKey)) && !raw.trim().startsWith("{") && !raw.trim().startsWith("[")
      const collapsed = formatAgentPayload(raw, isTruncated)
      if (collapsed !== null) {
        const text = (
          <pre className={proseLlm ? "agent-payload-pre llm-prose-pre" : "agent-payload-pre"} tabIndex={0}>
            {collapsed.expanded}
          </pre>
        )
        const disclosure = isMessage && !collapsed.truncated && raw.length <= openMessageLimit ? (
          <div className="agent-payload">{text}</div>
        ) : (
          <details className="agent-payload">
            <summary className="agent-payload-summary">
              <span className="agent-payload-meta">
                <span>{collapsed.meta}</span>
                {collapsed.truncated && <span className="agent-payload-tag">truncated</span>}
              </span>
              <span className={proseLlm ? "agent-payload-preview llm-prose-preview" : "agent-payload-preview"}>
                {collapsed.preview}
              </span>
            </summary>
            {text}
          </details>
        )
        return inAgentSection ? (
          disclosure
        ) : (
          <div className="agent-text-inline">
            <p className="agent-text-inline-note">{isMessage ? "From the agent" : "Request payload"}</p>
            <p className="agent-text-note">
              {isMessage ? AGENT_TEXT_EXPLANATION : AGENT_SECTION_HINT}
            </p>
            {disclosure}
          </div>
        )
      }
      if (proseLlm) {
        return inAgentSection ? (
          <span className="llm-prose-inline">{revealInvisible(raw)}</span>
        ) : (
          <span className="agent-text-inline">
            <span className="agent-text-inline-note">{isMessage ? "From the agent" : "Request payload"}</span>{" "}
            <span className="llm-prose-inline">{revealInvisible(raw)}</span>
          </span>
        )
      }
      return inAgentSection ? (
        <span className="agent-section-value">{revealInvisible(raw)}</span>
      ) : (
        <span className="agent-text-inline">
          <span className="agent-text-inline-note">{isMessage ? "From the agent" : "Request payload"}</span>{" "}
          <span>{revealInvisible(raw)}</span>
        </span>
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
  pick,
  onPick,
  onApproveGroup,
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
  readonly pick: ApprovalPick
  readonly onPick: (pick: ApprovalPick) => void
  /** Approve the same-agent approval group or heterogeneous burst batch in one tap. */
  readonly onApproveGroup?: () => void
}) {
  const { blockedUntil } = detail
  const instanceId = detail.instanceId ?? null
  const instanceBlockedUntil = detail.instanceBlockedUntil ?? null
  const intent = parseSignedText(detail.intent, renderBounds.change.approval)
  const intentFacts = Result.isSuccess(intent) ? Option.getOrElse(factsOf(resolvePointer(intent.success, "/facts")), () => []) : []
  const truncatedNames = new Set(splitCsv(intentFacts.find((f) => f.key === truncatedKey)?.value ?? ""))
  const factKeyByRef = new Map<string, string>(intentFacts.map((f, idx) => [`/facts/${idx}/value`, f.key]))
  const hasPayloadSection = detail.view.some((s) => s.title === "What the request carries")
  const summaryCaveat = Result.isSuccess(intent) ? buildSummaryCaveat(intentFacts) : null
  const caveatsInsidePayload = hasPayloadSection && (summaryCaveat === null || summaryCaveat.fitsInSummary)
  const sections = Result.isFailure(intent)
    ? []
    : detail.view.map((section, i) => ({
        key: `${i}:${section.title}`,
        title: i === 0 ? undefined : revealInvisible(section.title),
        payload: section.title === "What the request carries" || section.title === "More fields",
        written: isWrittenSection(section),
        findings: section.title === findingsTitle,
        request: section.title === "Request",
        items: section.items.flatMap((item): ReadonlyArray<ResolvedItem> => {
          const factKey = factKeyByRef.get(item.ref)
          if (i === 0 && (factKey === truncatedKey || factKey === policyRedactedKey)) return []
          const value = resolvePointer(intent.success, item.ref)
          return value === undefined ? [] : [{ item, value, factKey }]
        }),
      }))
  const values = { vaultUrl: detail.vaultUrl, truncatedNames }
  const [operation, ...rest] = sections
  const open = (operation?.items ?? []).filter(({ item }) => !plumbing.test(item.label))
  const folded = (operation?.items ?? []).filter(({ item }) => plumbing.test(item.label))
  const shown = rest.filter((section) => !section.request && !section.findings && section.items.length > 0)
  const chips = (detail.targetChips ?? []).filter((chip) => chip.tone === "warning")
  const contextLines = detail.context
  const isGroupedCloudflare = detail.gate === "cloudflare" && contextLines !== undefined && contextLines.length > 0
  const truncatedUploadMessage = "Part of this upload was too large for scro to read. The code may reach more than is listed."
  const isWarnOrDangerLine = (line: { readonly tone: "info" | "warning" | "danger" }): boolean =>
    line.tone === "warning" || line.tone === "danger"
  const hasUploadCut =
    isGroupedCloudflare &&
    contextLines.some(
      (line) =>
        line.label === "Upload cut" &&
        isWarnOrDangerLine(line) &&
        line.text === truncatedUploadMessage,
    )
  const filteredIntentFacts = hasUploadCut
    ? intentFacts.filter((f) => !(f.key === unshownKey && f.value === wholeBody))
    : intentFacts
  const contextToneByKey = new Map<string, "info" | "warning" | "danger">(
    (contextLines ?? []).map((line) => [`${line.label}\0${line.text}`, line.tone]),
  )
  const toneRank: Readonly<Record<"info" | "warning" | "danger", number>> = { info: 0, warning: 1, danger: 2 }
  const toneForFinding = (label: string, rawVal: string): "info" | "warning" | "danger" => {
    const exact =
      contextToneByKey.get(`${label}\0${rawVal}`) ??
      contextToneByKey.get(`${revealInvisible(label)}\0${revealInvisible(rawVal)}`)
    if (exact !== undefined) return exact
    const revealedLabel = revealInvisible(label)
    const revealedVal = revealInvisible(rawVal)
    let best: "info" | "warning" | "danger" | undefined
    for (const line of contextLines ?? []) {
      if (line.label !== label && line.label !== revealedLabel) continue
      if (!line.text.endsWith("…")) continue
      const prefix = line.text.slice(0, -1)
      if (prefix !== "" && (rawVal.startsWith(prefix) || revealedVal.startsWith(prefix))) {
        if (best === undefined || toneRank[line.tone] > toneRank[best]) best = line.tone
      }
    }
    return best ?? "warning"
  }
  const skipContextLabels = new Set(["No grant", "Not shown here"])
  const skippedContextLine = (label: string): boolean =>
    skipContextLabels.has(label) ||
    label.startsWith("Truncated") ||
    label.startsWith("Earlier turns withheld") ||
    label.startsWith("Other turns withheld") ||
    label.startsWith("Withheld by policy")
  const findingItems = rest.filter((section) => section.findings).flatMap((section) => section.items)
  const legacyLoopholes = findingItems.filter((resolved) => resolved.factKey?.startsWith("loophole:") === true)
  const renderedContextLines = isGroupedCloudflare ? contextLines.filter((line) => !skippedContextLine(line.label)) : []
  const elevatedStoreBindingRe =
    /^(?:The code can reach the|The code keeps the live Worker's) (?:"(?:hyperdrive|ai_search_namespace|ai_search|agent_memory|ai)"|Hyperdrive|AI Search namespace|AI Search|AI|Agent Memory)(?:\s|$)/i
  const isStoreBindingLabel = (label: string): boolean =>
    label === "Finding: Store binding" || label === "Finding: Kept store binding"
  const isElevatedStoreBinding = (label: string, val: string): boolean =>
    isStoreBindingLabel(label) && (elevatedStoreBindingRe.test(val) || elevatedStoreBindingRe.test(revealInvisible(val)))
  const isSecretBindingLabel = (label: string): boolean =>
    label === "Finding: Secret binding" || label === "Finding: Kept secret binding"
  const matchesRenderedContext = (label: string, rawVal: string): boolean => {
    const revLabel = revealInvisible(label)
    const revVal = revealInvisible(rawVal)
    return renderedContextLines.some(
      (line) => (line.label === label || line.label === revLabel) && (line.text === rawVal || line.text === revVal),
    )
  }
  const nonFallbackFindings = isGroupedCloudflare
    ? findingItems.filter(
        (found) => found.factKey?.startsWith("loophole:") !== true && !matchesRenderedContext(found.item.label, valueText(found.value)),
      )
    : []
  const routineStoreCount = nonFallbackFindings.filter(
    (found) => isStoreBindingLabel(found.item.label) && !isElevatedStoreBinding(found.item.label, valueText(found.value)),
  ).length
  const elevatedStoreCount = nonFallbackFindings.filter((found) =>
    isElevatedStoreBinding(found.item.label, valueText(found.value)),
  ).length
  const secretBindingCount = nonFallbackFindings.filter((found) => isSecretBindingLabel(found.item.label)).length
  const hasCountMatch = (label: string, pattern: RegExp, requireWarn: boolean, expected: number, allowGreater: boolean): boolean =>
    isGroupedCloudflare &&
    expected > 0 &&
    contextLines.some((line) => {
      if (line.label !== label) return false
      if (requireWarn && !isWarnOrDangerLine(line)) return false
      const match = pattern.exec(line.text)
      if (match?.[1] === undefined) return false
      const count = Number(match[1])
      return allowGreater ? count >= expected : count === expected
    })
  const hasGroupedStores = hasCountMatch("Stores", /^The code can reach ([1-9]\d*) stores?: /, false, routineStoreCount, false)
  const hasGroupedElevated = hasCountMatch(
    "Hyperdrive & AI",
    /^The code can use ([1-9]\d*) elevated bindings?: /,
    true,
    elevatedStoreCount,
    true,
  )
  const hasGroupedSecrets = hasCountMatch("Secrets", /^The code can read ([1-9]\d*) secrets?: /, true, secretBindingCount, false)
  const unshownCloudflareFindings = isGroupedCloudflare
    ? nonFallbackFindings.filter((found) => {
        const rawVal = valueText(found.value)
        if (isElevatedStoreBinding(found.item.label, rawVal)) return !hasGroupedElevated
        if (isStoreBindingLabel(found.item.label)) return !hasGroupedStores
        if (isSecretBindingLabel(found.item.label)) return !hasGroupedSecrets
        if (found.item.label === "Finding: Bindings not read") return !hasUploadCut
        return true
      })
    : []
  const primaryPreviewOf = (items: ReadonlyArray<ResolvedItem>): string | undefined => {
    const promptItem = items.find((resolved) => resolved.factKey === "llm:latest-user" || resolved.item.ref.startsWith("/agentText/"))
    if (promptItem === undefined) return undefined
    const raw = revealInvisible(valueText(promptItem.value))
    if (raw.trim() === "") return undefined
    const oneLine = raw.replace(/\s+/g, " ").trim()
    const chars = [...oneLine]
    return chars.length > AGENT_PREVIEW_LIMIT ? `${chars.slice(0, AGENT_PREVIEW_LIMIT).join("")}…` : oneLine
  }
  return (
    <ApprovalDecision
      detail={detail}
      pick={pick}
      busy={busy}
      opening={opening}
      error={error}
      onPick={onPick}
      onApprove={onApprove}
      {...(onApproveGroup === undefined ? {} : { onApproveGroup })}
      onDeny={onDeny}
      context={askContextLine(detail)}
      warnings={
        <>
          {Result.isFailure(intent) && <ErrorBanner>This page cannot read the approval's intent. The vault page shows what you would sign.</ErrorBanner>}
          {chips.map((chip, i) => (
            <AskNote key={i}>{revealInvisible(chip.text)}.</AskNote>
          ))}
          {Result.isSuccess(intent) && <UnshownNotice facts={filteredIntentFacts} includePayloadCaveats={!caveatsInsidePayload} />}
          {isGroupedCloudflare
            ? [
                ...renderedContextLines.map((line, i) => (
                  <AskNote key={`ctx:${i}:${line.label}`} tone={line.tone}>
                    <span className="visually-hidden">{revealInvisible(line.label)}: </span>
                    {revealInvisible(line.text)}
                  </AskNote>
                )),
                ...unshownCloudflareFindings.map((found) => {
                  const tone = toneForFinding(found.item.label, valueText(found.value))
                  return (
                    <AskNote key={found.item.ref} tone={tone}>
                      <span className="visually-hidden">{revealInvisible(found.item.label)}: </span>
                      <ItemValue {...values} {...found} />
                    </AskNote>
                  )
                }),
                ...legacyLoopholes.map((found) => (
                  <AskNote key={found.item.ref} tone="warning">
                    <span className="visually-hidden">{revealInvisible(found.item.label)}: </span>
                    <ItemValue {...values} {...found} />
                  </AskNote>
                )),
              ]
            : [
                ...(detail.gate === "ssh" ? (contextLines ?? []).filter((line) => !skippedContextLine(line.label)) : []).map((line, i) => (
                  <AskNote key={`ctx:${i}:${line.label}`} tone={line.tone}>
                    <strong>{revealInvisible(line.label)}:</strong> {revealInvisible(line.text)}
                  </AskNote>
                )),
                ...findingItems.map((found) => {
                  const tone = toneForFinding(found.item.label, valueText(found.value))
                  return (
                    <AskNote key={found.item.ref} tone={tone}>
                      <span className="visually-hidden">{revealInvisible(found.item.label)}: </span>
                      <ItemValue {...values} {...found} />
                    </AskNote>
                  )
                }),
              ]}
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
        </>
      }
      facts={
        open.length === 0 && shown.length === 0 ? null : (
          <>
            {open.length > 0 && <Items items={open} {...values} inAgentSection={false} />}
            {shown.map((section) => {
              const allAgent = section.items.every(({ item }) => item.style === "agent")
              const agentHintWords = section.written ? "Written by the agent" : "Request payload"
              const agentHint = allAgent && (
                <Hint
                  icon={section.written ? "alert" : "info"}
                  label={`${agentHintWords} — about unverified request body values`}
                  buttonClass="agent-section-hint-btn"
                  trigger={<span>{agentHintWords}</span>}
                >
                  {AGENT_SECTION_HINT}
                </Hint>
              )
              const payloadPreview = section.payload && allAgent ? primaryPreviewOf(section.items) : undefined
              const payloadCountLabel = `${section.items.length} ${section.items.length === 1 ? "field" : "fields"}`
              const payloadSummaryTitle = section.payload && allAgent && !section.written ? `Request payload (${payloadCountLabel})` : section.title
              return section.payload ? (
                <details key={section.key} className="payload-section-details">
                  <summary className="payload-section-summary">
                    <span className="payload-section-summary-top">
                      <span className="payload-section-title">{payloadSummaryTitle}</span>
                      {!(allAgent && !section.written) && (
                        <span className="payload-section-count">
                          {section.items.length} {section.items.length === 1 ? "item" : "items"}
                        </span>
                      )}
                    </span>
                    {payloadPreview !== undefined && (
                      <span className="payload-summary-preview">{payloadPreview}</span>
                    )}
                    {summaryCaveat !== null && summaryCaveat.fitsInSummary && (
                      <span className={summaryCaveat.warn ? "payload-summary-caveat is-warn" : "payload-summary-caveat is-calm"}>
                        {summaryCaveat.warn ? "⚠ " : ""}
                        {summaryCaveat.text}
                      </span>
                    )}
                  </summary>
                  <div className={allAgent ? "payload-section-body is-agent" : "payload-section-body"}>
                    {agentHint}
                    {caveatsInsidePayload && <PayloadCaveatNotices facts={intentFacts} />}
                    <Items items={section.items} {...values} inAgentSection={allAgent} />
                  </div>
                </details>
              ) : (
                <section key={section.key} className="ask-section">
                  <div className="ask-section-head">
                    <h2>{section.title}</h2>
                    {agentHint}
                  </div>
                  <Items items={section.items} {...values} inAgentSection={allAgent} {...(section.written ? { hideLabel: section.title } : {})} />
                </section>
              )
            })}
          </>
        )
      }
      details={
        <>
          {folded.length > 0 && <Items items={folded} {...values} />}
          {rest
            .filter((section) => section.request && section.items.length > 0)
            .map((section) => (
              <Items key={section.key} items={section.items} {...values} />
            ))}
          {detail.previous !== null && <IntentChanges approvedAt={detail.previous.approvedAt} changes={detail.previous.changes} />}
        </>
      }
    />
  )
}

/** The section of the scan's findings and loophole warnings: warnings, so they stand with the others. */
const findingsTitle = "What scro found in the request"

/**
 * How scro sorted and signs the request, by label: no part of what the person
 * decides, so it is in the request details.
 */
const plumbing = /^(?:Action|Mode|Account|Operation|Credential|Not shown here|IAM actions|Service model|Signing name|Railway field|Ask rule)$|(?: credential|'s account| operation| id| ARN)(?: \(supplied text\))?$/

interface ResolvedItem {
  readonly item: ViewItem
  readonly value: Json
  readonly factKey: string | undefined
}

interface ItemsProps {
  readonly items: ReadonlyArray<ResolvedItem>
  /** A label its heading already says. */
  readonly hideLabel?: string | undefined
  readonly vaultUrl: string | null
  readonly truncatedNames: ReadonlySet<string>
  readonly inAgentSection?: boolean
}

/** What ends the label of a value the request supplied, which scro did not check. */
export const suppliedText = " (supplied text)"

/** Items of the gate's presenter as rows of a label and a value. */
function Items({
  items,
  hideLabel,
  ...values
}: ItemsProps) {
  // Two or more rows of supplied text say so once, above them; a row on its own says it in its label.
  const supplied = items.filter(({ item }) => item.label.endsWith(suppliedText))
  if (supplied.length > 1) {
    const others = items.filter((resolved) => !supplied.includes(resolved))
    return (
      <>
        {others.length > 0 && <Items items={others} hideLabel={hideLabel} {...values} />}
        <div className="approval-fact-group" role="group" aria-label="Supplied text">
          <p className="muted small">Supplied text</p>
          <FactRows items={supplied.map((resolved) => ({ ...resolved, item: { ...resolved.item, label: resolved.item.label.slice(0, -suppliedText.length) } }))} hideLabel={hideLabel} {...values} />
        </div>
      </>
    )
  }
  return <FactRows items={items} hideLabel={hideLabel} {...values} />
}

function FactRows({ items, hideLabel, ...values }: ItemsProps) {
  return (
    <FactList>
      {items.map((resolved) => {
        const label = revealInvisible(resolved.item.label)
        return (
          <Fact key={resolved.item.ref} label={hideLabel === label ? <span className="visually-hidden">{label}</span> : label}>
            <ItemValue {...values} {...resolved} />
          </Fact>
        )
      })}
    </FactList>
  )
}
