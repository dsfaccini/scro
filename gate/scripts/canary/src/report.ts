/**
 * The private dated record of one canary run: a summary table,
 * then each disagreement with its evidence, then the evidence of every item.
 */
import { mkdirSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import type { Item } from "./item"
import type { CommandRecord, ItemResult, SetupRecord } from "./runner"
import type { SweepRecord } from "./sweep"

export interface RunMeta {
  readonly startedAt: Date
  readonly owner: string
  /** The scro commit the run used. */
  readonly commit: string
  /** Where the run went: the real GitHub through a broker, or the e2e fake. */
  readonly target: string
  readonly setup: ReadonlyArray<SetupRecord>
  readonly setupFailed?: string
  /** What the sweep after the items did; absent while it has not ended. */
  readonly sweep?: SweepRecord
}

const cell = (text: string) => text.replace(/\|/g, "\\|").replace(/\n/g, " ")

const fence = (text: string) => {
  const ticks = text.includes("```") ? "````" : "```"
  return `${ticks}\n${text === "" ? "(no output)" : text}\n${ticks}`
}

const commandBlock = (label: string, c: CommandRecord) => `${label} (exit ${c.code ?? "killed"}):\n\n${fence(`$ ${c.command}\n${c.output}`)}`

const sweepSection = (meta: RunMeta): ReadonlyArray<string> => {
  if (meta.setupFailed !== undefined) return []
  const sweep = meta.sweep
  if (sweep === undefined) return ["## Sweep", "", "The sweep had not ended when this was written.", ""]
  const list = (items: ReadonlyArray<string>) => (items.length === 0 ? "none" : items.map((i) => `\`${i}\``).join(", "))
  return [
    "## Sweep",
    "",
    `Closed: ${list(sweep.closed)}.`,
    "",
    `Deleted branches: ${list(sweep.deleted)}.`,
    "",
    ...(sweep.failures.length === 0 ? ["Failed: none."] : ["Failed:", "", ...sweep.failures.flatMap((c, i) => [commandBlock(`Sweep failure ${i + 1}`, c), ""])]),
    "",
  ]
}

const expectedEffect = (item: Item) => `${item.effect.kind}: ${item.effect.describe}`

const evidence = (r: ItemResult): string =>
  [
    `### ${r.item.id}: ${r.status}`,
    "",
    `${r.item.what}. Expected \`${r.item.mode}\`${r.item.mode === "ask" ? `, the approver answers ${r.item.approver ?? "approve"}` : ""}; observed \`${r.observed ?? "—"}\`.`,
    ...(r.note === undefined ? [] : ["", `Note: ${r.note}`]),
    ...(r.item.verify === undefined ? [] : ["", `Answers: ${r.item.verify.join(", ")}`]),
    "",
    "scro decisions:",
    "",
    ...(r.decisions.length === 0 ? ["- none recorded"] : r.decisions.map((d) => `- ${d.request}${d.approvalId === null ? "" : ` (approval ${d.approvalId})`}`)),
    ...(r.approvals.length === 0
      ? []
      : ["", "Approvals:", "", ...r.approvals.map((a) => `- ${a.id} ${a.summary}: ${a.response}${a.error === undefined ? "" : ` (failed: ${a.error})`}`)]),
    ...(r.command === undefined ? [] : ["", commandBlock("Agent command, as the proxy process answered it", r.command)]),
    ...(r.effect === undefined ? [] : ["", `GitHub's report (${expectedEffect(r.item)}; ${r.effect.ok ? "as expected" : "not as expected"}):`, "", fence(r.effect.reported)]),
    ...r.prepare.flatMap((c, i) => ["", commandBlock(`Prepare step ${i + 1}`, c)]),
    ...r.cleanup.flatMap((c, i) => ["", commandBlock(`Cleanup step ${i + 1}`, c)]),
  ].join("\n")

export const reportMarkdown = (meta: RunMeta, results: ReadonlyArray<ItemResult>): string => {
  const count = (status: ItemResult["status"]) => results.filter((r) => r.status === status).length
  const disagreements = results.filter((r) => r.status === "disagree")
  return [
    `# Canary run ${meta.startedAt.toISOString()}`,
    "",
    `Target: ${meta.target}. Owner \`${meta.owner}\`. scro at \`${meta.commit}\`. Plan: \`scripts/canary/src/plan.ts\`.`,
    "",
    `${count("agree")} agree, ${count("disagree")} disagree, ${count("blocked")} blocked, ${count("not run")} not run.`,
    ...(meta.setupFailed === undefined ? [] : ["", `Setup failed at ${meta.setupFailed}; no item ran.`]),
    "",
    "| Item | Expected | Observed | Effect | Status |",
    "|---|---|---|---|---|",
    ...results.map(
      (r) =>
        `| \`${r.item.id}\` | ${r.item.mode} | ${r.observed ?? "—"} | ${r.effect === undefined ? "—" : r.effect.ok ? "as expected" : "differs"} | ${r.status}${r.note === undefined ? "" : `: ${cell(r.note)}`} |`,
    ),
    "",
    "## Disagreements",
    "",
    ...(disagreements.length === 0 ? ["None."] : disagreements.map(evidence).flatMap((e) => [e, ""])),
    "",
    "## Setup",
    "",
    ...(meta.setup.length === 0 ? ["None this run."] : meta.setup.flatMap((s) => [commandBlock(s.name, s.command), ""])),
    "",
    ...sweepSection(meta),
    "## Every item",
    "",
    ...results.map(evidence).flatMap((e) => [e, ""]),
  ].join("\n")
}

/** Writes the record as `{dir}/{date}-{time}Z.md` and returns its path. */
export const writeReport = (dir: string, meta: RunMeta, results: ReadonlyArray<ItemResult>): string => {
  mkdirSync(dir, { recursive: true })
  const stamp = meta.startedAt.toISOString().slice(0, 16).replace("T", "-").replace(":", "")
  const path = join(dir, `${stamp}Z.md`)
  writeFileSync(path, reportMarkdown(meta, results), { mode: 0o600 })
  return path
}
