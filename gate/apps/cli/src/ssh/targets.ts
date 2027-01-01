/** Reads what `scro ssh target add` and `put` name: a server's host keys, and a target file. */
import { createHmac } from "node:crypto"
import { hasDuplicateJsonKeys } from "@scro/core"
import { Result, Schema } from "effect"
import { blobAlgorithm } from "./public-key"

export const sshEnvironments = ["production", "staging", "development"] as const
export const sshApprovers = ["ios_if_paired", "ios_required", "any_passkey"] as const

/** `ssh.target.v1` as a person writes it: what is absent, the proxy process fills in. */
export const SshTargetFile = Schema.Struct({
  schema: Schema.optionalKey(Schema.Literal("ssh.target.v1")),
  id: Schema.NonEmptyString,
  label: Schema.optionalKey(Schema.NonEmptyString),
  env: Schema.Literals(sshEnvironments),
  dial_host: Schema.optionalKey(Schema.NonEmptyString),
  port: Schema.optionalKey(Schema.Int),
  host_keys: Schema.NonEmptyArray(
    Schema.Struct({
      algorithm: Schema.optionalKey(Schema.String),
      public_key_b64: Schema.NonEmptyString,
      fingerprint_sha256: Schema.optionalKey(Schema.String),
    }),
  ),
  allowed_users: Schema.NonEmptyArray(Schema.NonEmptyString),
  allowed_credential_ids: Schema.optionalKey(Schema.Array(Schema.NonEmptyString)),
  approver_requirement: Schema.optionalKey(Schema.Literals(sshApprovers)),
  revision: Schema.optionalKey(Schema.Int),
})
export type SshTargetFile = typeof SshTargetFile.Type

/** The target a JSON file describes, or why it describes none. */
export const parseSshTargetFile = (text: string): SshTargetFile | string => {
  if (hasDuplicateJsonKeys(text)) return "the file names a member twice"
  const decoded = Schema.decodeUnknownResult(Schema.fromJsonString(SshTargetFile), { onExcessProperty: "error" })(text)
  return Result.isSuccess(decoded) ? decoded.success : `the file is no ssh.target.v1 target: ${String(decoded.failure).replace(/\s+/g, " ").slice(0, 300)}`
}

/** Whether a `known_hosts` host list names `host` at `port`, in the clear or hashed (`|1|salt|hash`). */
const namesHost = (patterns: string, host: string, port: number): boolean => {
  const name = port === 22 ? host : `[${host}]:${port}`
  return patterns.split(",").some((pattern) => {
    const [, kind, salt, hash] = pattern.split("|")
    if (kind === "1" && salt !== undefined && hash !== undefined) {
      return createHmac("sha1", Buffer.from(salt, "base64")).update(name).digest("base64") === hash
    }
    return pattern.toLowerCase() === name
  })
}

/**
 * The host keys in `text`, in base64: a server's `.pub` file, or the lines of
 * a `known_hosts` file that name `host` at `port`. A certificate authority or
 * a revoked key is no host key.
 */
export const hostKeysOf = (text: string, host: string, port: number): ReadonlyArray<string> | string => {
  const keys = new Set<string>()
  let others = 0
  for (const raw of text.split("\n")) {
    const line = raw.trim()
    if (line === "" || line.startsWith("#") || line.startsWith("@")) continue
    const words = line.split(/\s+/)
    const at = words.findIndex((word, i) => blobAlgorithm(Buffer.from(words[i + 1] ?? "", "base64")) === word)
    const key = words[at + 1]
    if (at < 0 || at > 1 || key === undefined) continue
    if (at === 1 && !namesHost(words[0] ?? "", host.toLowerCase(), port)) {
      others++
      continue
    }
    keys.add(key)
  }
  if (keys.size > 0) return [...keys]
  return others > 0
    ? `the file holds no host key for ${port === 22 ? host : `[${host}]:${port}`}`
    : "the file holds no SSH host key; copy /etc/ssh/ssh_host_*_key.pub from the server, or name a known_hosts file"
}

/** The target `scro ssh target add` proposes. */
export const sshTargetOf = (input: {
  readonly id: string
  readonly label: string | undefined
  readonly env: (typeof sshEnvironments)[number]
  readonly host: string
  readonly port: number
  readonly users: ReadonlyArray<string>
  readonly keys: ReadonlyArray<string>
  readonly approver: (typeof sshApprovers)[number] | undefined
  readonly hostKeys: ReadonlyArray<string>
}) => ({
  id: input.id,
  ...(input.label === undefined ? {} : { label: input.label }),
  env: input.env,
  dial_host: input.host.toLowerCase(),
  port: input.port,
  host_keys: input.hostKeys.map((public_key_b64) => ({ public_key_b64 })),
  allowed_users: input.users,
  ...(input.keys.length === 0 ? {} : { allowed_credential_ids: input.keys }),
  ...(input.approver === undefined ? {} : { approver_requirement: input.approver }),
})
