import { Schema } from "effect"

export const Mode = Schema.Literals(["allow", "ask", "deny"])
export type Mode = typeof Mode.Type

const strictness: Record<Mode, number> = { allow: 0, ask: 1, deny: 2 }

export const strictestMode = (a: Mode, b: Mode): Mode => (strictness[a] >= strictness[b] ? a : b)

export const loosestMode = (a: Mode, b: Mode): Mode => (strictness[a] <= strictness[b] ? a : b)
