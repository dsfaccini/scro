import { formatInstanceScope, revealInvisible } from "@scro/core"
import { httpVaultUrl, machineFragment, vaultHref } from "../lib/client"
import { formatTime } from "../lib/time"
import { Banner, Button } from "./ui"

/**
 * The plain link under a decision to the machine or cloud job on the vault
 * page, where its lock icon blocks it for an hour. It is no answer to the
 * request, so it stands outside the ways to say no.
 */
export function BlockMachineLink({
  agentId,
  vaultUrl,
  returnPath,
}: {
  readonly agentId: string
  readonly vaultUrl: string | null
  /** This page, for the vault page's way back. */
  readonly returnPath: string
}) {
  if (vaultUrl === null) return null
  return (
    <p className="muted small">
      <a href={vaultHref(vaultUrl, machineFragment(agentId, returnPath))}>
        Block <code>{revealInvisible(agentId)}</code> on the vault page
      </a>
    </p>
  )
}

/** An agent block in force: until when, and Unblock, early, with a passkey. */
export function AgentBlockNotice({
  agentId,
  until,
  busy,
  onLift,
}: {
  readonly agentId: string
  readonly until: number
  readonly busy: boolean
  readonly onLift: () => void
}) {
  return (
    <Banner
      tone="warning"
      icon="lock"
      title={
        <>
          <code>{revealInvisible(agentId)}</code> is blocked until {formatTime(until)}.
        </>
      }
    >
      <Button size="sm" disabled={busy} onClick={onLift}>
        Unblock
      </Button>
    </Banner>
  )
}

/** Untrusted display hint (WAG nickname, sandbox_name, or local session label), boxed so it is never confused with verified identity. */
export function DisplayHint({ hint }: { readonly hint: string | null | undefined }) {
  if (hint == null || hint === "") return null
  return (
    <span className="display-hint-box" title="Unverified label from the agent or caller; never matched by policy">
      <span className="visually-hidden">unverified label: </span>
      {revealInvisible(hint)}
    </span>
  )
}

/** An instance block in force: until when, and Unblock, early, with a passkey. */
export function InstanceBlockNotice({
  instanceId,
  until,
  busy,
  onLift,
}: {
  readonly instanceId: string
  readonly until: number
  readonly busy: boolean
  readonly onLift: () => void
}) {
  const scope = formatInstanceScope(instanceId)
  const label = scope.kind.charAt(0).toUpperCase() + scope.kind.slice(1)
  return (
    <Banner
      tone="warning"
      icon="lock"
      title={
        <>
          {label} <code>{revealInvisible(scope.short)}</code> is blocked until {formatTime(until)}.
        </>
      }
    >
      <Button size="sm" disabled={busy} onClick={onLift}>
        Unblock
      </Button>
    </Banner>
  )
}

/**
 * The vault lock, under the agent block: the block stops one agent, and while
 * the proxy process vault is locked the proxy process attaches no token for any agent.
 * The link only opens the vault page, where Lock asks for a passkey, and says
 * so (C186). Without the vault page's URL, it says where the lock is.
 */
export function StopEveryAgent({ vaultUrl }: { readonly vaultUrl: string | null }) {
  const vaultLink = httpVaultUrl(vaultUrl) === null ? null : vaultUrl
  return (
    <p className="muted small">
      Stop every agent:{" "}
      {vaultLink === null ? (
        "lock the vault, with Lock on the vault page."
      ) : (
        <>
          <a href={vaultLink} target="_blank" rel="noopener noreferrer">
            open the vault page to lock the vault
          </a>
          .
        </>
      )}
    </p>
  )
}
