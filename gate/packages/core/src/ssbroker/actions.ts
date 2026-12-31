/**
 * The admin actions of session-syncer's message broker. Each write asks. A
 * timed grant exists only where a repeat reaches no further than what the
 * person read: an ephemeral machine enrolled again, or one machine revoked
 * again.
 */
import type { GrantCap, GrantLimit } from "../grant"
import type { Mode } from "../mode"
import type { ActionMeta } from "../policy"

export type SsbrokerActionName =
  | "broker.machine.enroll"
  | "broker.machine.revoke"
  | "broker.directory.publish"
  | "broker.pending_device.delete"
  | "broker.read"

/** The rules take no condition besides `when.agent`. */
export const ssbrokerConditionKeys = [] as const
export type SsbrokerConditionKey = (typeof ssbrokerConditionKeys)[number]
export type SsbrokerActionMeta = ActionMeta<SsbrokerConditionKey>

const repeatCap: GrantLimit = { minutes: 60, uses: 10 }

const meta = (description: string, defaultMode: Mode, grantCap: GrantCap = "none"): SsbrokerActionMeta => ({
  description,
  defaultMode,
  grantCap,
  locked: false,
  conditions: [],
})

export const ssbrokerActions: Readonly<Record<SsbrokerActionName, SsbrokerActionMeta>> = {
  "broker.machine.enroll": {
    ...meta("Enroll a machine in the message broker, or replace an enrolled machine's keys and tier", "ask", repeatCap),
    capReason: "Only an ephemeral machine gets a grant, for the same machine, projects and latest expiry.",
    loophole: {
      risk: "An enrolled machine can message your other machines. The rule covers any keys, projects and expiry, and enrolling a name again replaces its keys.",
      narrower: "Scope the rule to tier ephemeral and to a test name such as ci-*. An allow covers a controller only when it names that tier.",
    },
  },
  "broker.machine.revoke": {
    ...meta("Revoke a machine's access to the message broker", "ask", repeatCap),
    capReason: "A revoke cuts a machine off until it is enrolled again, so a grant covers one machine.",
    loophole: {
      risk: "An agent can cut any of your machines off from the broker.",
      narrower: "Scope the rule to one machine by its host id, or to a test name such as ci-*.",
    },
  },
  "broker.directory.publish": {
    ...meta("Replace the broker's machine directory", "ask"),
    loophole: {
      risk: "The directory says which machines and keys the others trust. A wrong one can cut every machine off.",
      narrower: "Leave broker.directory.publish asking, so you read each new directory.",
    },
  },
  "broker.pending_device.delete": meta("Delete a device's pending request to join the broker", "ask"),
  "broker.read": meta("Read the broker's machines, directory, audit log or pending devices", "allow"),
}

/** Every action the classifier can emit, in table order. */
export const ssbrokerActionNames: ReadonlyArray<SsbrokerActionName> = [
  "broker.machine.enroll",
  "broker.machine.revoke",
  "broker.directory.publish",
  "broker.pending_device.delete",
  "broker.read",
]

/** Actions whose `allow` an agent proposes alone, for the person's red confirmation. */
export const isSsbrokerHighImpact = (action: SsbrokerActionName): boolean =>
  action === "broker.machine.enroll" || action === "broker.machine.revoke" || action === "broker.directory.publish"
