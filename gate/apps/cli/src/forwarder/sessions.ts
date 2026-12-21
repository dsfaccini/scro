/**
 * In-memory forwarder session and group identity manager (`scrofw_s_...`),
 * monotonic attenuation enforcement, and Linux `/proc/net/tcp*` loopback peer
 * UID verification.
 *
 * Sessions live strictly in forwarder memory (preserving systemd
 * `ProtectSystem=strict`) and bind to a token record's `recordGeneration`, so
 * daemon restart or token replacement automatically invalidates stale sessions.
 */
import { createHash, randomBytes } from "node:crypto"
import { readFile } from "node:fs/promises"
import { isIP } from "node:net"
import { sanitizeDisplayHint, type KeyProofClaims } from "./keys"
import type { AgentTokenRecord } from "./store"

export const sessionSecretPrefix = "scrofw_s_"
const maxSessionsPerAgent = 256
const maxTotalSessions = 1024
const maxAllowedCredentials = 128
const maxAncestorDepth = 4
const credIdShape = /^[a-z0-9][a-z0-9._-]{0,63}$/i

export interface ForwarderSession {
  readonly secretHash: string
  readonly agentId: string
  readonly recordGeneration: string
  readonly groupId: string
  readonly memberId?: string
  readonly instanceSuffix: string
  readonly ancestorSuffixes?: ReadonlyArray<string>
  /** `undefined` = unrestricted token credentials; `[]` = explicit zero-credential subset. */
  readonly allowedCredentialIds?: ReadonlyArray<string>
  /** Unix seconds; `0` means no extra expiry beyond the machine token's own lifetime. */
  readonly expiresAt: number
  readonly displayHint?: string
  readonly createdAtMs: number
}

export interface SessionPublicView {
  readonly agent_id: string
  readonly group_id: string
  readonly member_id?: string
  readonly instance_suffix: string
  readonly ancestor_suffixes?: ReadonlyArray<string>
  readonly allowed_credential_ids?: ReadonlyArray<string>
  readonly expires_at: number
  readonly display_hint?: string
  readonly created_at: number
}

export interface MintSessionRequest {
  readonly mode: "init" | "fork" | "spawn"
  readonly label?: string
  /** Omit to inherit (or unrestricted from root); pass `[]` for `--no-credentials`. */
  readonly allowed_credential_ids?: ReadonlyArray<string>
  /** Duration in seconds from now; `0` or omitted inherits parent expiry (or none from root). */
  readonly ttl_seconds?: number
}

export type MintSessionResult =
  | { readonly ok: true; readonly secret: string; readonly session: SessionPublicView }
  | { readonly ok: false; readonly status: number; readonly error: string }

export const isSessionSecret = (secret: string): boolean => secret.startsWith(sessionSecretPrefix)

export const hashSessionSecret = (secret: string): string => createHash("sha256").update(secret, "utf8").digest("hex")

/** Deterministic generation fingerprint for a machine token record. */
export const recordGenerationOf = (record: AgentTokenRecord): string =>
  createHash("sha256")
    .update(record.agent_id.toLowerCase())
    .update("\0")
    .update(record.token)
    .update("\0")
    .update(record.secret_sha256)
    .update("\0")
    .update(record.public_key ?? "")
    .digest("hex")

export const newSessionSecret = (): string => `${sessionSecretPrefix}${randomBytes(32).toString("base64url")}`
const newGroupId = (): string => `g_${randomBytes(9).toString("base64url")}`
const newMemberId = (): string => `m_${randomBytes(9).toString("base64url")}`

const toPublicView = (s: ForwarderSession): SessionPublicView => ({
  agent_id: s.agentId,
  group_id: s.groupId,
  ...(s.memberId === undefined ? {} : { member_id: s.memberId }),
  instance_suffix: s.instanceSuffix,
  ...(s.ancestorSuffixes === undefined || s.ancestorSuffixes.length === 0 ? {} : { ancestor_suffixes: s.ancestorSuffixes }),
  ...(s.allowedCredentialIds === undefined ? {} : { allowed_credential_ids: s.allowedCredentialIds }),
  expires_at: s.expiresAt,
  ...(s.displayHint === undefined ? {} : { display_hint: s.displayHint }),
  created_at: s.createdAtMs,
})

/** Converts an active session into signed `KeyProofClaims` for upstream `CONNECT`. */
export const sessionKeyProofClaims = (session: ForwarderSession, overrideLabel?: string): KeyProofClaims => {
  const rawHint =
    overrideLabel !== undefined && overrideLabel !== ""
      ? overrideLabel.startsWith("+")
        ? overrideLabel.slice(1)
        : overrideLabel
      : session.displayHint
  const hint = sanitizeDisplayHint(rawHint)
  return {
    instance_suffix: session.instanceSuffix,
    ...(session.ancestorSuffixes === undefined || session.ancestorSuffixes.length === 0
      ? {}
      : { ancestor_suffixes: session.ancestorSuffixes }),
    ...(session.allowedCredentialIds === undefined ? {} : { allowed_credential_ids: session.allowedCredentialIds }),
    ...(session.expiresAt > 0 ? { expires_at: session.expiresAt } : {}),
    ...(hint === "" ? {} : { display_hint: hint }),
  }
}

export class SessionRegistry {
  private readonly byHash = new Map<string, ForwarderSession>()
  private readonly nowFn: () => number

  constructor(nowFn: () => number = () => Date.now()) {
    this.nowFn = nowFn
  }

  /** Resolves an active session by its SHA-256 secret hash for `agentId` under `recordGeneration`. */
  lookupByHash(secretHash: string, agentId: string, recordGeneration: string): ForwarderSession | undefined {
    const s = this.byHash.get(secretHash)
    if (s === undefined) return undefined
    if (s.agentId !== agentId.toLowerCase() || s.recordGeneration !== recordGeneration) return undefined
    const nowSec = Math.floor(this.nowFn() / 1000)
    if (s.expiresAt > 0 && nowSec >= s.expiresAt) {
      this.byHash.delete(secretHash)
      return undefined
    }
    return s
  }

  /** Returns active session secret hashes currently registered in memory. */
  activeSecretHashes(): ReadonlySet<string> {
    return new Set(this.byHash.keys())
  }

  /** Drops expired sessions and any sessions whose token record changed or was removed. */
  sweep(activeGenerations: ReadonlyMap<string, string>): void {
    const nowSec = Math.floor(this.nowFn() / 1000)
    for (const [hash, s] of this.byHash) {
      const gen = activeGenerations.get(s.agentId)
      if (gen === undefined || gen !== s.recordGeneration) {
        this.byHash.delete(hash)
        continue
      }
      if (s.expiresAt > 0 && nowSec >= s.expiresAt) {
        this.byHash.delete(hash)
      }
    }
  }

  /** Resolves an active session secret for `agentId` under the current `recordGeneration`. */
  lookup(agentId: string, secret: string, recordGeneration: string): ForwarderSession | undefined {
    if (!isSessionSecret(secret)) return undefined
    const hash = hashSessionSecret(secret)
    const s = this.byHash.get(hash)
    if (s === undefined) return undefined
    if (s.agentId !== agentId.toLowerCase() || s.recordGeneration !== recordGeneration) return undefined
    const nowSec = Math.floor(this.nowFn() / 1000)
    if (s.expiresAt > 0 && nowSec >= s.expiresAt) {
      this.byHash.delete(hash)
      return undefined
    }
    return s
  }

  /**
   * Mints a new session or subsession, enforcing strict monotonic attenuation:
   * - A child session can NEVER widen `allowed_credential_ids` beyond its parent.
   * - A child session can NEVER extend `expires_at` past its parent.
   * - `fork` stays in the parent's group (`g_<parent>/m_<child>`); `spawn` and `init` start a fresh group (`g_<new>`).
   */
  mint(
    agentId: string,
    recordGeneration: string,
    parent: ForwarderSession | undefined,
    req: MintSessionRequest,
  ): MintSessionResult {
    const lowerAgent = agentId.toLowerCase()
    const nowMs = this.nowFn()
    const nowSec = Math.floor(nowMs / 1000)

    if (parent !== undefined && parent.expiresAt > 0 && nowSec >= parent.expiresAt) {
      return { ok: false, status: 403, error: "parent session has expired" }
    }

    // Validate requested credential ids.
    let nextCreds: ReadonlyArray<string> | undefined = parent?.allowedCredentialIds
    if (req.allowed_credential_ids !== undefined) {
      if (req.allowed_credential_ids.length > maxAllowedCredentials) {
        return { ok: false, status: 400, error: "too many credential ids" }
      }
      const normalized: Array<string> = []
      for (const raw of req.allowed_credential_ids) {
        const id = raw.trim()
        if (!credIdShape.test(id)) {
          return { ok: false, status: 400, error: `invalid credential id: ${JSON.stringify(raw)}` }
        }
        normalized.push(id)
      }
      const uniqueSorted = [...new Set(normalized)].sort()
      if (parent?.allowedCredentialIds !== undefined) {
        const parentSet = new Set(parent.allowedCredentialIds)
        for (const id of uniqueSorted) {
          if (!parentSet.has(id)) {
            return {
              ok: false,
              status: 403,
              error: `cannot widen session credentials: ${id} is not allowed by the parent session`,
            }
          }
        }
      }
      nextCreds = uniqueSorted
    }

    // Validate TTL / monotonic expiry.
    let nextExpiresAt = parent?.expiresAt ?? 0
    if (req.ttl_seconds !== undefined && req.ttl_seconds !== 0) {
      if (!Number.isInteger(req.ttl_seconds) || req.ttl_seconds < 1 || req.ttl_seconds > 365 * 86_400) {
        return { ok: false, status: 400, error: "ttl_seconds must be a positive integer" }
      }
      const requestedExp = nowSec + req.ttl_seconds
      if (parent !== undefined && parent.expiresAt > 0 && requestedExp > parent.expiresAt) {
        return {
          ok: false,
          status: 403,
          error: "cannot extend session expiry past parent session expiry",
        }
      }
      nextExpiresAt = requestedExp
    }

    // Check caps before inserting.
    let agentCount = 0
    for (const s of this.byHash.values()) {
      if (s.agentId === lowerAgent) agentCount++
    }
    if (agentCount >= maxSessionsPerAgent || this.byHash.size >= maxTotalSessions) {
      return { ok: false, status: 429, error: "too many active local sessions; end unused sessions first" }
    }

    let groupId: string
    let memberId: string | undefined
    let ancestorSuffixes: ReadonlyArray<string> | undefined
    if (req.mode === "fork") {
      if (parent !== undefined && parent.memberId !== undefined) {
        // Keep the parent's member identity so a blocked member cannot escape its block by minting a sibling m_new.
        groupId = parent.groupId
        memberId = parent.memberId
        ancestorSuffixes = parent.ancestorSuffixes
      } else {
        groupId = parent !== undefined ? parent.groupId : newGroupId()
        memberId = newMemberId()
        ancestorSuffixes = parent?.ancestorSuffixes
      }
    } else {
      groupId = newGroupId()
      memberId = undefined
      if (parent !== undefined) {
        const nextAncestors = [...new Set([...(parent.ancestorSuffixes ?? []), parent.instanceSuffix])]
        if (nextAncestors.length > maxAncestorDepth) {
          return {
            ok: false,
            status: 403,
            error: `cannot nest more than ${maxAncestorDepth} isolated child sessions`,
          }
        }
        ancestorSuffixes = nextAncestors
      }
    }
    const instanceSuffix = memberId === undefined ? groupId : `${groupId}/${memberId}`
    const hint = sanitizeDisplayHint(req.label)

    const secret = newSessionSecret()
    const secretHash = hashSessionSecret(secret)
    const session: ForwarderSession = {
      secretHash,
      agentId: lowerAgent,
      recordGeneration,
      groupId,
      ...(memberId === undefined ? {} : { memberId }),
      instanceSuffix,
      ...(ancestorSuffixes === undefined || ancestorSuffixes.length === 0 ? {} : { ancestorSuffixes }),
      ...(nextCreds === undefined ? {} : { allowedCredentialIds: nextCreds }),
      expiresAt: nextExpiresAt,
      ...(hint === "" ? {} : { displayHint: hint }),
      createdAtMs: nowMs,
    }
    this.byHash.set(secretHash, session)
    return { ok: true, secret, session: toPublicView(session) }
  }

  /** Ends the single session identified by `secretHash`, returning true when removed. */
  endBySecretHash(secretHash: string): boolean {
    return this.byHash.delete(secretHash)
  }

  /** Ends the caller's session, a named target suffix/group (root only), or the caller's group. */
  end(
    agentId: string,
    caller: ForwarderSession | undefined,
    options: { readonly group?: boolean; readonly instance_suffix?: string; readonly all?: boolean },
  ): number {
    const lowerAgent = agentId.toLowerCase()
    let removed = 0
    if (caller !== undefined) {
      for (const [hash, s] of this.byHash) {
        if (s.agentId !== lowerAgent) continue
        if (options.group === true ? s.groupId === caller.groupId : hash === caller.secretHash) {
          this.byHash.delete(hash)
          removed++
        }
      }
      return removed
    }
    // Root forwarder caller may end a specific suffix, a group (`g_.../*` or group id), or all sessions for the agent.
    for (const [hash, s] of this.byHash) {
      if (s.agentId !== lowerAgent) continue
      if (
        options.all === true ||
        (options.instance_suffix !== undefined &&
          (s.instanceSuffix === options.instance_suffix ||
            s.groupId === options.instance_suffix ||
            (options.instance_suffix.endsWith("/*") && s.groupId === options.instance_suffix.slice(0, -2))))
      ) {
        this.byHash.delete(hash)
        removed++
      }
    }
    return removed
  }

  /** Lists active sessions for `agentId` (scoped to `caller.groupId` when called from a session). */
  list(agentId: string, recordGeneration: string, caller?: ForwarderSession): ReadonlyArray<SessionPublicView> {
    const lowerAgent = agentId.toLowerCase()
    const nowSec = Math.floor(this.nowFn() / 1000)
    const out: Array<SessionPublicView> = []
    for (const [hash, s] of this.byHash) {
      if (s.agentId !== lowerAgent || s.recordGeneration !== recordGeneration) continue
      if (s.expiresAt > 0 && nowSec >= s.expiresAt) {
        this.byHash.delete(hash)
        continue
      }
      if (caller !== undefined && s.groupId !== caller.groupId) continue
      out.push(toPublicView(s))
    }
    out.sort((a, b) => a.created_at - b.created_at)
    return out
  }
}

// ---- Linux /proc/net/tcp peer UID verification ----

const ipv4ToProcHex = (ip: string): string | undefined => {
  const clean = ip.startsWith("::ffff:") ? ip.slice(7) : ip
  if (isIP(clean) !== 4) return undefined
  const parts = clean.split(".").map((p) => Number(p))
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return undefined
  // Linux /proc/net/tcp stores IPv4 addresses in host byte order (little-endian on x86_64/arm64).
  const b = Buffer.from([parts[3] ?? 0, parts[2] ?? 0, parts[1] ?? 0, parts[0] ?? 0])
  return b.toString("hex").toUpperCase()
}

const ipv6LoopbackProcHex = "00000000000000000000000001000000"
const ipv4MappedPrefixProcHex = "0000000000000000FFFF0000"

/** Socket states with an active client owner UID (excludes `06` TIME_WAIT and `0A` LISTEN). */
const activeProcTcpStates = new Set(["01", "02", "03", "04", "05", "07", "08", "09"])

const ipv6ToProcHex = (ip: string): string | undefined => {
  if (ip === "::1") return ipv6LoopbackProcHex
  const v4 = ipv4ToProcHex(ip)
  return v4 === undefined ? undefined : `${ipv4MappedPrefixProcHex}${v4}`
}

/**
 * Pure parser for Linux `/proc/net/tcp` and `/proc/net/tcp6` to identify the
 * owning UID of a loopback TCP client socket connected to the forwarder.
 * Handles IPv4, IPv6 `::1`, and IPv4-mapped IPv6 (`::ffff:127.0.0.1`), and
 * accepts active client states (`01`..`09` excluding `06` TIME_WAIT).
 */
export const parseProcNetTcpUid = (
  content: string,
  ipv6: boolean,
  clientIp: string,
  clientPort: number,
  serverIp: string,
  serverPort: number,
): number | undefined => {
  const wantLocalAddr = ipv6 ? ipv6ToProcHex(clientIp) : ipv4ToProcHex(clientIp)
  const wantRemoteAddr = ipv6 ? ipv6ToProcHex(serverIp) : ipv4ToProcHex(serverIp)
  if (wantLocalAddr === undefined || wantRemoteAddr === undefined) return undefined
  const wantLocal = `${wantLocalAddr}:${clientPort.toString(16).toUpperCase().padStart(4, "0")}`
  const wantRemote = `${wantRemoteAddr}:${serverPort.toString(16).toUpperCase().padStart(4, "0")}`

  const lines = content.split("\n")
  for (let i = 1; i < lines.length; i++) {
    const fields = (lines[i] ?? "").trim().split(/\s+/)
    if (fields.length < 8) continue
    // fields[1] = local_address (client side), fields[2] = rem_address (forwarder listener), fields[3] = st, fields[7] = uid
    const state = fields[3] ?? ""
    if (fields[1] === wantLocal && fields[2] === wantRemote && activeProcTcpStates.has(state)) {
      const uid = Number(fields[7])
      return Number.isInteger(uid) && uid >= 0 ? uid : undefined
    }
  }
  return undefined
}

export interface LoopbackPeerUidLookup {
  /** True on Linux when at least one `/proc/net/tcp*` table was readable (so an absent match should fail closed). */
  readonly checked: boolean
  readonly uid?: number
}

/**
 * Reads `/proc/net/tcp` and `/proc/net/tcp6` on Linux to find the connecting
 * loopback peer's UID. Checks both tables for IPv4/IPv4-mapped dual-stack
 * sockets and reports whether `/proc/net/tcp*` was readable so callers can fail
 * closed on Linux when no matching socket is found.
 */
export const lookupLoopbackPeerUid = async (
  clientIp: string | undefined,
  clientPort: number | undefined,
  serverIp: string | undefined,
  serverPort: number | undefined,
): Promise<LoopbackPeerUidLookup> => {
  if (process.platform !== "linux") return { checked: false }
  if (clientIp === undefined || clientPort === undefined || serverIp === undefined || serverPort === undefined) {
    return { checked: false }
  }
  const tables: ReadonlyArray<{ readonly path: string; readonly ipv6: boolean }> =
    clientIp === "::1" || serverIp === "::1"
      ? [{ path: "/proc/net/tcp6", ipv6: true }]
      : [
          { path: "/proc/net/tcp", ipv6: false },
          { path: "/proc/net/tcp6", ipv6: true },
        ]
  let anyReadable = false
  for (const table of tables) {
    try {
      const raw = await readFile(table.path, "utf8")
      anyReadable = true
      const uid = parseProcNetTcpUid(raw, table.ipv6, clientIp, clientPort, serverIp, serverPort)
      if (uid !== undefined) return { checked: true, uid }
    } catch {
      // Try next table; if none is readable, checked stays false.
    }
  }
  return { checked: anyReadable }
}
