/**
 * Server creates and deletes ask, with grants for exact create bodies or
 * deletes by name and stop-asking rules by name. Server renames ask with no
 * grant so nobody can move a test name onto a server the person keeps.
 * Other proxy-allowed Cloud API routes stay allowed.
 */
import type { GrantCap, GrantLimit } from "../grant"
import type { Mode } from "../mode"
import type { ActionMeta } from "../policy"

export type HetznerActionName = "server.create" | "server.delete" | "server.rename" | "api.call"

/** The Hetzner gate's rules take no extra condition keys beyond `server` and `when.agent`. */
export const hetznerConditionKeys = [] as const
export type HetznerConditionKey = (typeof hetznerConditionKeys)[number]

export type HetznerActionMeta = ActionMeta<HetznerConditionKey>

const limit = (minutes: number, uses: number): GrantLimit => ({ minutes, uses })

/** Built-in grant cap for the Hetzner `namePrefix` create + tracked-ID paired delete width. */
export const hetznerNamePrefixCap: GrantLimit = limit(24 * 60, 100)

const meta = (description: string, defaultMode: Mode, grantCap: GrantCap = "none"): HetznerActionMeta => ({
  description,
  defaultMode,
  grantCap,
  locked: false,
  conditions: [],
})

const loophole = (m: HetznerActionMeta, risk: string, narrower?: string): HetznerActionMeta => ({
  ...m,
  loophole: narrower === undefined ? { risk } : { risk, narrower },
})

const capReason = (m: HetznerActionMeta, reason: string): HetznerActionMeta => ({ ...m, capReason: reason })

export const hetznerActions: Readonly<Record<HetznerActionName, HetznerActionMeta>> = {
  "server.create": capReason(
    loophole(
      meta("Create a Hetzner Cloud server", "ask", limit(60, 20)),
      "Creating a server spends money and can boot from an existing snapshot or backup or return a root password when no SSH key is named.",
      "Scope the rule to one server by name, or to a test prefix such as bltest-*.",
    ),
    "Creating servers incurs ongoing spend and may return a root password, so exact-create grants cap at 1 h and 20 uses, and name-prefix grants cap at 24 h and 100 uses.",
  ),
  "server.delete": capReason(
    loophole(
      meta("Delete a Hetzner Cloud server", "ask", limit(60, 20)),
      "Deleting a server permanently destroys it and its local disks.",
      "Scope the rule to one server by name, or to a test prefix such as bltest-*.",
    ),
    "Deleting servers permanently destroys local disks, so timed grants stay capped at 1 h and 20 uses.",
  ),
  "server.rename": loophole(
    meta("Rename a Hetzner Cloud server", "ask", "none"),
    "Renaming a server lets an agent move a name covered by a server.delete rule or grant onto a server you keep.",
    "Leave server.rename asking so every rename needs a passkey tap.",
  ),
  "api.call": meta("Any other allowed Hetzner Cloud API call", "allow", "none"),
}

/** Every action the Hetzner classifier can emit, in table order. */
export const hetznerActionNames: ReadonlyArray<HetznerActionName> = ["server.create", "server.delete", "server.rename", "api.call"]

/** Actions an agent's proposal cannot silently make `allow` without high-impact confirmation. */
export const hetznerHighImpactActions: ReadonlyArray<HetznerActionName> = ["server.create", "server.delete", "server.rename"]

export const isHetznerHighImpact = (action: HetznerActionName): boolean => hetznerHighImpactActions.includes(action)
