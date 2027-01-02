import { readdirSync, readFileSync } from "node:fs"
import { fileURLToPath } from "node:url"
import { servedGates } from "@scro/web/src/server/gates"
import { assert, describe, it } from "@effect/vitest"
import { Option } from "effect"
import { CommandSpec } from "effect/cli"
import { scro } from "./cli"
import { ScroToolkit } from "./mcp"

const repoRoot = fileURLToPath(new URL("../../../../", import.meta.url))
const readRepo = (rel: string): string => readFileSync(`${repoRoot}/${rel}`, "utf8")

const skillDir = `${repoRoot}/gate/skills/scro`
const referenceFiles = readdirSync(`${skillDir}/references`).filter((f) => f.endsWith(".md")).sort()

/** Extracts gate ids from prose like `github, the default, aws, gcp, ... or ssh`. */
const parseGateList = (text: string): ReadonlyArray<string> =>
  text
    .replaceAll("`", "")
    .replace(/\bthe\s+default,/g, "")
    .replace(/\band\b|\bor\b/g, ",")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s !== "")
    .sort()

/** Parses `gateFlag` / `gateParameter` description string `"The gate: ..."`. */
const extractSourceGateList = (rel: string, marker: string): ReadonlyArray<string> => {
  const src = readRepo(rel)
  const start = src.indexOf(marker)
  assert.isAbove(start, -1, `could not find ${marker} in ${rel}`)
  const m = /"The gate: ([^"]+)"/.exec(src.slice(start))
  assert.isNotNull(m, `could not find gate description in ${rel}`)
  return parseGateList(m[1] ?? "")
}

interface CommandEntry {
  readonly path: string
  readonly flags: ReadonlySet<string>
  readonly requiredFlags: ReadonlySet<string>
  readonly hasSubcommands: boolean
  readonly unlisted: boolean
}

const collectCommands = (
  path: ReadonlyArray<string> = [],
  out: Map<string, CommandEntry> = new Map(),
): Map<string, CommandEntry> => {
  const resolved = CommandSpec.resolve(scro, ["scro", ...path])
  if (Option.isNone(resolved)) return out
  const spec = resolved.value
  if (path.length > 0) {
    const flags = new Set<string>()
    const requiredFlags = new Set<string>()
    for (const f of spec.flags) {
      flags.add(`--${f.name}`)
      if (f.negation !== undefined) flags.add(`--${f.negation}`)
      for (const alias of f.aliases) {
        flags.add(alias.startsWith("-") ? alias : alias.length === 1 ? `-${alias}` : `--${alias}`)
      }
      if (f.required) requiredFlags.add(`--${f.name}`)
    }
    for (const g of ["--json", "--table", "--help", "-h", "--version", "-v"]) {
      flags.add(g)
    }
    out.set(path.join(" "), {
      path: path.join(" "),
      flags,
      requiredFlags,
      hasSubcommands: spec.subcommands.length > 0,
      unlisted: spec.unlisted,
    })
  }
  for (const child of spec.subcommands) {
    collectCommands([...path, child.name], out)
  }
  return out
}

const commands = collectCommands()

/** Shell-like tokenizer that respects single/double quotes and stops at shell operators or `--`. */
const tokenizeInvocation = (raw: string): Array<string> => {
  const tokens: Array<string> = []
  let i = 0
  const s = raw.trim()
  while (i < s.length) {
    while (i < s.length && /\s/.test(s[i] ?? "")) i++
    if (i >= s.length) break
    const ch = s[i] ?? ""
    if (ch === "#" || ch === ";" || ch === "|" || ch === "&" || ch === ">") break
    if (ch === "<") {
      const placeholder = /^<[a-zA-Z0-9_.-]+>/.exec(s.slice(i))
      if (placeholder === null) break
      tokens.push(placeholder[0])
      i += placeholder[0].length
      continue
    }
    if (ch === "(" || ch === ")") break
    if (ch === "'" || ch === '"') {
      const quote = ch
      i++
      let tok = ""
      while (i < s.length && s[i] !== quote) {
        if (quote === '"' && s[i] === "\\" && i + 1 < s.length) {
          i++
        }
        tok += s[i]
        i++
      }
      if (i < s.length && s[i] === quote) i++
      tokens.push(tok)
    } else {
      let tok = ""
      while (i < s.length && !/\s/.test(s[i] ?? "")) {
        const c = s[i] ?? ""
        if (c === ";" || c === "|" || c === "&" || c === ">" || c === ")" || c === "#") break
        if (c === "," && tok.endsWith(")")) break
        tok += c
        i++
      }
      // Trim trailing punctuation from prose spans.
      tok = tok.replace(/[.,:]+$/, "")
      if (tok === "") break
      if (tok === "--") break
      tokens.push(tok)
    }
  }
  return tokens
}

interface ExtractedInvocation {
  readonly file: string
  readonly raw: string
  readonly runnable: boolean
  readonly tokens: ReadonlyArray<string>
}

/** Strips leading env assignments and `sudo`, returning tokens starting after `scro`. */
const stripPrefix = (line: string): string | undefined => {
  const trimmed = line.trim().replace(/^\$\s+/, "")
  // Ignore lines where scro is only inside a comment.
  if (trimmed.startsWith("#")) return undefined
  const m = /^(?:sudo\s+)?(?:[A-Za-z_][A-Za-z0-9_]*=\S+\s+)*scro\s+(.+)$/.exec(trimmed)
  return m?.[1]
}

const extractFromMarkdown = (file: string, text: string): ReadonlyArray<ExtractedInvocation> => {
  const out: Array<ExtractedInvocation> = []
  const lines = text.split("\n")
  let inFence = false
  let fenceLang = ""
  const fenceLines: Array<string> = []

  const flushFence = () => {
    if (!/^(?:sh|bash|shell|console|)$/.test(fenceLang)) {
      fenceLines.length = 0
      return
    }
    // Join backslash line continuations.
    const joined: Array<string> = []
    let acc = ""
    for (const rawLine of fenceLines) {
      const line = rawLine.trimEnd()
      if (acc !== "") {
        acc += ` ${line.trimStart()}`
      } else {
        acc = line
      }
      if (acc.endsWith("\\")) {
        acc = acc.slice(0, -1).trimEnd()
      } else {
        joined.push(acc)
        acc = ""
      }
    }
    if (acc !== "") joined.push(acc)

    for (const line of joined) {
      // Split simple `&&` / `;` / `|` pipelines into individual segments only when checking commands starting with scro.
      for (const seg of line.split(/&&|\|\||;/)) {
        const after = stripPrefix(seg)
        if (after === undefined) continue
        const tokens = tokenizeInvocation(after)
        if (tokens.length === 0) continue
        out.push({ file, raw: `scro ${after}`, runnable: true, tokens })
      }
    }
    fenceLines.length = 0
  }

  for (const line of lines) {
    const fence = /^```([a-zA-Z0-9_-]*)/.exec(line.trim())
    if (fence !== null) {
      if (inFence) {
        flushFence()
        inFence = false
        fenceLang = ""
      } else {
        inFence = true
        fenceLang = fence[1] ?? ""
      }
      continue
    }
    if (inFence) {
      fenceLines.push(line)
      continue
    }
    // Outside fences: scan inline code spans `` `...` ``.
    for (const m of line.matchAll(/`([^`]+)`/g)) {
      const span = (m[1] ?? "").replaceAll("\\|", "|")
      // Skip syntax summary alternations like `scro <a|b|c>` or `scro key add ... [--gate ...]`.
      if (/<[^>]*\|[^>]*>/.test(span)) continue
      if (span.includes("…") && span.includes("<")) continue
      const after = stripPrefix(span)
      if (after === undefined) continue
      // Strip optional bracketed syntax groups for flag-name checks while remembering it's a template, not a runnable example.
      const isTemplate = /\[[^\]]*--/.test(after) || /\{[^}]*\|/.test(after) || /\b[A-Z_]{3,}\b/.test(after)
      const cleaned = after.replace(/\[|\]|\{|\}/g, " ").replace(/\|/g, " ")
      const tokens = tokenizeInvocation(cleaned)
      if (tokens.length === 0) continue
      // Skip prose spans like `scro key` or `scro bundle` when followed by non-command words.
      const hasFlag = tokens.some((t) => t.startsWith("--"))
      const runnable = !isTemplate && hasFlag && !after.includes("...")
      out.push({ file, raw: `scro ${after}`, runnable, tokens })
    }
  }
  return out
}

const resolveCommand = (tokens: ReadonlyArray<string>): { spec: CommandEntry; rest: ReadonlyArray<string> } | undefined => {
  const path: Array<string> = []
  let idx = 0
  let best: { spec: CommandEntry; idx: number } | undefined
  while (idx < tokens.length) {
    const t = tokens[idx] ?? ""
    if (!/^[a-z][a-z0-9-]*$/.test(t)) break
    const candidate = [...path, t].join(" ")
    const spec = commands.get(candidate)
    if (spec === undefined) break
    path.push(t)
    best = { spec, idx: idx + 1 }
    idx++
  }
  if (best === undefined) return undefined
  return { spec: best.spec, rest: tokens.slice(best.idx) }
}

/** Extracts `--flag` names from `tokens`, ignoring option values and placeholders. */
const extractFlags = (tokens: ReadonlyArray<string>): ReadonlyArray<string> => {
  const found: Array<string> = []
  for (const t of tokens) {
    if (t === "--") break
    if (t === "--scro-help" || t.startsWith("--scro-")) continue
    const eq = t.indexOf("=")
    const flag = eq >= 0 ? t.slice(0, eq) : t
    if (/^--[a-z][a-z0-9-]*$/.test(flag)) {
      found.push(flag)
    }
  }
  return found
}

/** Maps skill reference filenames to the gate id whose `holdMillis` they document. */
const referenceHoldGates: Readonly<Record<string, string>> = {
  "aws.md": "aws",
  "azure.md": "azure",
  "cloudflare.md": "cloudflare",
  "fly.md": "fly",
  "google-cloud.md": "gcp",
  "google-workspace.md": "googleworkspace",
  "hetzner.md": "hetzner",
  "mcp.md": "mcp",
  "polar.md": "polar",
  "postgres.md": "pg",
  "railway.md": "railway",
  "slack.md": "slack",
  "ss-broker.md": "ssbroker",
  "ssh.md": "ssh",
}

describe("docs parity guards", () => {
  const policyGates = servedGates
    .filter((g) => g.hasPolicy)
    .map((g) => g.id)
    .sort()

  const holdSecondsByGate = new Map<string, number>(
    servedGates.map((g) => [g.id, Math.round(g.use((gate) => gate.module.holdMillis) / 1000)]),
  )

  it("vm.md lists the exact MCP tools served by scro mcp", () => {
    const vmDoc = readRepo("gate/docs/deploy/vm.md")
    const section = vmDoc.split("\n### ").find((s) => s.startsWith("Install the agent skill\n")) ?? ""
    assert.notStrictEqual(section, "", "missing ### Install the agent skill in gate/docs/deploy/vm.md")
    const start = section.indexOf("speaks MCP on stdin and stdout and lists")
    const end = section.indexOf("It also serves the skill as the resource", start)
    assert.isAbove(start, -1)
    assert.isAbove(end, start)
    const listed = [...section.slice(start, end).matchAll(/`([a-z_]+)`/g)].map((m) => m[1] ?? "").sort()
    const tools = Object.keys(ScroToolkit.tools).sort()
    assert.deepStrictEqual(listed, tools)
  })

  it("cli.ts, mcp.ts, and SKILL.md list the exact policy-bearing gates from gates.ts", () => {
    const cliGates = extractSourceGateList("gate/apps/cli/src/cli.ts", "const gateFlag = Flag.String")
    const mcpGates = extractSourceGateList("gate/apps/cli/src/mcp.ts", "const gateParameter = optionalText")
    const skill = readRepo("gate/skills/scro/SKILL.md")
    const skillMatch = /`--gate <gate>` names it: ([^.]+)\./.exec(skill)
    assert.isNotNull(skillMatch, "could not find --gate list in gate/skills/scro/SKILL.md")
    const skillGates = parseGateList(skillMatch[1] ?? "")

    assert.deepStrictEqual(cliGates, policyGates, "cli.ts gateFlag must match policy-bearing servedGates")
    assert.deepStrictEqual(mcpGates, policyGates, "mcp.ts gateParameter must match policy-bearing servedGates")
    assert.deepStrictEqual(skillGates, policyGates, "SKILL.md --gate list must match policy-bearing servedGates")
  })

  it("SKILL.md and references/*.md hold timeouts match gate.ts holdMillis", () => {
    const skill = readRepo("gate/skills/scro/SKILL.md")
    const holdSentence = /It holds for up\s+to ([\s\S]+?)\.\s+On AWS, scro never holds/.exec(skill)
    assert.isNotNull(holdSentence, "could not find hold-timeout sentence in SKILL.md")
    const sentence = (holdSentence[1] ?? "").replace(/\s+/g, " ")

    const expectedBuckets: ReadonlyArray<readonly [number, ReadonlyArray<string>]> = [
      [90, ["GitHub", "Azure", "Google Cloud", "Google Workspace", "Fly.io", "Hetzner Cloud", "Polar", "Session Syncer broker", "LLM", "generic gate"]],
      [88, ["SSH"]],
      [50, ["Cloudflare", "Railway", "MCP", "pg"]],
      [25, ["Slack"]],
    ]
    const labelToGate: Readonly<Record<string, string>> = {
      GitHub: "github",
      Azure: "azure",
      "Google Cloud": "gcp",
      "Google Workspace": "googleworkspace",
      "Fly.io": "fly",
      "Hetzner Cloud": "hetzner",
      Polar: "polar",
      "Session Syncer broker": "ssbroker",
      LLM: "llm",
      "generic gate": "route",
      SSH: "ssh",
      Cloudflare: "cloudflare",
      Railway: "railway",
      MCP: "mcp",
      pg: "pg",
      Slack: "slack",
    }

    assert.deepStrictEqual(
      [...Object.values(labelToGate), "aws"].sort(),
      servedGates.map((g) => g.id).sort(),
      "SKILL.md hold-timeout map must cover every served gate",
    )
    assert.strictEqual(holdSecondsByGate.get("aws"), 0)

    const clauseBySecs = new Map<number, string>()
    for (const m of sentence.matchAll(/(\d+)\s+seconds\s+on\s+([\s\S]*?)(?=,\s*(?:and\s+)?\d+\s+seconds\s+on\b|$)/gi)) {
      const secs = Number(m[1])
      assert.isFalse(clauseBySecs.has(secs), `duplicate hold clause for ${secs}s in SKILL.md`)
      clauseBySecs.set(secs, m[2] ?? "")
    }
    assert.deepStrictEqual(
      [...clauseBySecs.keys()].sort((a, b) => a - b),
      expectedBuckets.map(([secs]) => secs).sort((a, b) => a - b),
      "SKILL.md hold duration buckets must match expected set",
    )

    for (const [secs, labels] of expectedBuckets) {
      const clause = clauseBySecs.get(secs)
      assert.isDefined(clause, `SKILL.md hold summary must have a ${secs}s clause`)
      for (const label of labels) {
        const gateId = labelToGate[label]
        assert.isDefined(gateId)
        assert.strictEqual(holdSecondsByGate.get(gateId), secs, `${label} (${gateId}) holdMillis mismatch`)
        assert.include(clause, label, `SKILL.md ${secs}s clause must name ${label}`)
      }
      for (const [otherSecs, otherLabels] of expectedBuckets) {
        if (otherSecs === secs) continue
        for (const otherLabel of otherLabels) {
          assert.notInclude(clause, otherLabel, `SKILL.md ${secs}s clause must not name ${otherLabel} (expected ${otherSecs}s)`)
        }
      }
    }

    const referencesWithHoldDuration = new Set([
      "cloudflare.md",
      "fly.md",
      "google-cloud.md",
      "hetzner.md",
      "mcp.md",
      "postgres.md",
      "railway.md",
      "slack.md",
      "ssh.md",
    ])
    const holdPattern =
      /(?:\bholds? (?:a |the |an )?(?:request|login|call|command)s? for (?:up to )?(\d+)\s+seconds?\b|\b(\d+)-second\s+hold\b|\bapprove within\s+(\d+)\s+seconds?\b|\btimed out[^.]{0,40}?\b(\d+)\s+seconds?\b)/gi

    for (const [file, gateId] of Object.entries(referenceHoldGates)) {
      const expectedSecs = holdSecondsByGate.get(gateId)
      assert.isDefined(expectedSecs, `missing holdMillis for ${gateId}`)
      const collapsed = readRepo(`gate/skills/scro/references/${file}`).replace(/\s+/g, " ")
      const mentions = [...collapsed.matchAll(holdPattern)]
      if (referencesWithHoldDuration.has(file)) {
        assert.isAbove(mentions.length, 0, `expected at least one hold-duration mention in references/${file}`)
      }
      for (const m of mentions) {
        const found = Number(m[1] ?? m[2] ?? m[3] ?? m[4])
        assert.strictEqual(found, expectedSecs, `references/${file} says "${m[0]}" (${found}s), but ${gateId} holdMillis is ${expectedSecs}s`)
      }
    }
  })

  it("scro invocations in README, why-scro, SKILL.md, and references/*.md match the real CLI", () => {
    const files = [
      "README.md",
      "docs/why-scro.md",
      "gate/skills/scro/SKILL.md",
      ...referenceFiles.map((f) => `gate/skills/scro/references/${f}`),
    ]
    const errors: Array<string> = []
    let checked = 0

    for (const file of files) {
      const text = readRepo(file)
      const invocations = extractFromMarkdown(file, text)
      for (const inv of invocations) {
        const resolved = resolveCommand(inv.tokens)
        if (resolved === undefined) {
          // Ignore prose spans like `scro runs ...` or `scro policy` where the word is not a command.
          const first = inv.tokens[0] ?? ""
          if (!inv.runnable && !commands.has(first)) continue
          errors.push(`${file}: unknown command in \`${inv.raw}\``)
          continue
        }
        checked++
        const { spec, rest } = resolved
        const flags = extractFlags(rest)
        for (const flag of flags) {
          if (!spec.flags.has(flag)) {
            errors.push(`${file}: unknown flag ${flag} on \`${spec.path}\` in \`${inv.raw}\``)
          }
        }
        if (inv.runnable && !spec.hasSubcommands) {
          for (const req of spec.requiredFlags) {
            if (!flags.includes(req)) {
              errors.push(`${file}: missing required flag ${req} on \`${spec.path}\` in \`${inv.raw}\``)
            }
          }
          if (spec.path === "setup forwarder" && flags.includes("--enroll")) {
            if (!flags.includes("--vault") && !flags.includes("--proxy")) {
              errors.push(`${file}: \`setup forwarder --enroll\` requires --vault or --proxy in \`${inv.raw}\``)
            }
          }
        }
      }
    }

    assert.isAbove(checked, 40, "expected to validate at least 40 scro command invocations")
    assert.deepStrictEqual(errors, [])
  })
})
