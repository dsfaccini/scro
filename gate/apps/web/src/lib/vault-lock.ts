import type { SessionStatus } from "./api"

/**
 * What the vault's state stops, from `GET /api/session`: `open` nothing;
 * `locked` agents' requests; `lockedSinceStart` every passkey tap too, since
 * the gate process cannot read the passkey list until the first unlock after
 * the proxy process started. A state the gate process cannot read says
 * nothing: the vault page may still be reachable, and its own view says more.
 */
export type VaultLock = "open" | "locked" | "lockedSinceStart"

export const vaultLock = (status: SessionStatus): VaultLock =>
  status.vault !== "locked" ? "open" : status.passkeysAvailable ? "locked" : "lockedSinceStart"
