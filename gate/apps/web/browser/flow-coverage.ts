/**
 * The coverage of the UI flows' tables by the browser runs
 * (docs/design/ui-states.md §5.3, 4): each run logs every move its pages
 * make (`recordFlowMoves` in `app.ts`) to one file, and after the last file
 * this lists every move of a table that no check drove, with the shortest
 * event path to it from the flow's initial state, which is the test to
 * write. Report only, for the first release; a move no table holds fails its
 * run already, as the page logs it as an illegal move.
 */
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Schema } from "effect"
import type { TestProject } from "vitest/node"
import { approvalFlow } from "../src/ui-flows/approval"
import { endFlow } from "../src/ui-flows/end"
import { liftFlow } from "../src/ui-flows/lift"
import { resolveFlow } from "../src/ui-flows/resolve"
import { policySignFlow } from "../src/ui-flows/policy-sign"
import { pathTo, type Tagged, type UiFlow } from "../src/ui-flows/flow"
import { FlowMove } from "./app"

declare module "vitest" {
  export interface ProvidedContext {
    /** The file each browser run logs its flows' moves to. */
    readonly flowMoves: string
  }
}

type AnyFlow = Pick<UiFlow<Tagged, Tagged>, "name" | "initial" | "transitions">

/** Every flow whose table the browser runs cover. */
export const flows: ReadonlyArray<AnyFlow> = [approvalFlow, endFlow, liftFlow, resolveFlow, policySignFlow("policy-sign")]

/** The lines of the report: each flow's moves driven, and each move not driven with its path. */
export const coverageReport = (covered: ReadonlyArray<AnyFlow>, moves: ReadonlyArray<FlowMove>): ReadonlyArray<string> =>
  covered.flatMap((flow) => {
    const driven = new Set(moves.filter((m) => m.flow === flow.name).map((m) => `${m.from} ${m.event} ${m.to}`))
    const missing = flow.transitions.filter((t) => !driven.has(t.join(" ")))
    return [
      `ui flow ${flow.name}: ${flow.transitions.length - missing.length} of ${flow.transitions.length} moves driven`,
      ...missing.map(([from, event, to]) => {
        const path = pathTo(flow, from)
        return `  not driven: ${from} --${event}--> ${to}; from ${flow.initial}: ${path === undefined ? "unreachable" : [...path, event].join(", ")}`
      }),
    ]
  })

export default function setup(project: TestProject) {
  const dir = mkdtempSync(join(tmpdir(), "scro-flow-moves-"))
  const file = join(dir, "moves.jsonl")
  project.provide("flowMoves", file)
  return () => {
    const lines = existsSync(file) ? readFileSync(file, "utf8").split("\n").filter((l) => l !== "") : []
    const moves = lines.map((l) => Schema.decodeUnknownSync(Schema.fromJsonString(FlowMove))(l))
    console.log(coverageReport(flows, moves).join("\n"))
    rmSync(dir, { recursive: true, force: true })
  }
}
