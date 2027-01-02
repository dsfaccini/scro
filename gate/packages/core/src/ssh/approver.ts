/** Who may approve an SSH login, and how much of the client's command the person sees. */
import { Schema } from "effect"
import { stripInvisible } from "../intent-schema"

/** From the loosest to the strictest. */
export const sshApproverRequirements = ["any_passkey", "ios_if_paired", "ios_required"] as const
export const SshApproverRequirement = Schema.Literals(sshApproverRequirements)
export type SshApproverRequirement = typeof SshApproverRequirement.Type

/** The stricter of what the policy and the SSH target ask for. */
export const stricterApprover = (a: SshApproverRequirement, b: SshApproverRequirement): SshApproverRequirement =>
  sshApproverRequirements.indexOf(a) >= sshApproverRequirements.indexOf(b) ? a : b

export const sshApproverText: Readonly<Record<SshApproverRequirement, string>> = {
  any_passkey: "any passkey",
  ios_if_paired: "a phone passkey once an iPhone is paired",
  ios_required: "only a phone passkey",
}

/** Why the passkey that signed may not approve, or `undefined` when it may. */
export const sshApproverIssue = (
  requirement: SshApproverRequirement,
  signer: { readonly phone: boolean; readonly phonePaired: boolean },
): string | undefined => {
  if (signer.phone || requirement === "any_passkey") return undefined
  if (requirement === "ios_if_paired" && !signer.phonePaired) return undefined
  return "This login needs a phone passkey: approve it in the scro app, or with the passkey that paired or set up your iPhone."
}

/** From the least shown to the most. */
export const sshPeerHintVisibilities = ["hidden", "command_only", "redacted_argv"] as const
export const SshPeerHintVisibility = Schema.Literals(sshPeerHintVisibilities)
export type SshPeerHintVisibility = typeof SshPeerHintVisibility.Type

const secretFlag = /^--?(?:[a-z0-9]+-)*(?:token|password|passwd|secret|key|auth|bearer|credential)s?$/i
const assignment = /^((?:--?)?[A-Za-z_][\w.-]*)=.+$/s

/** `hint` without the values of assignments, secret-looking flags and long opaque words. */
const redactArguments = (words: ReadonlyArray<string>): string =>
  words
    .map((word, i) => {
      const previous = words[i - 1]
      if (previous !== undefined && secretFlag.test(previous)) return "•••"
      const assigned = assignment.exec(word)
      if (assigned !== null) return `${assigned[1] ?? ""}=•••`
      return /^[A-Za-z0-9+/_=-]{32,}$/.test(word) ? "•••" : word
    })
    .join(" ")

/**
 * What the person sees of the command the client's machine reports, which
 * scro cannot verify: nothing, the program's name, or its redacted arguments.
 */
export const shownPeerHint = (visibility: SshPeerHintVisibility, hint: string | undefined): string | undefined => {
  if (visibility === "hidden" || hint === undefined) return undefined
  const words = stripInvisible(hint).split(/\s+/).filter((word) => word !== "")
  const program = words[0]?.split("/").at(-1)
  if (program === undefined || program === "" || assignment.test(program)) return undefined
  return visibility === "command_only" ? program : redactArguments([program, ...words.slice(1)])
}
