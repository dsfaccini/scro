import { vaultHref } from "../lib/client"
import { Hint } from "./ui"

type Listed = { readonly available: boolean; readonly passkeys: ReadonlyArray<{ readonly kind: string; readonly canSync?: boolean }> }

/**
 * Whether every passkey that unlocks can sync (C280): a thief who
 * learns the phone's passcode then gets each of them through the sync
 * account. False while any one's flag is unknown.
 */
export const unlocksAllSync = (list: Listed): boolean => {
  const unlocks = list.passkeys.filter((p) => p.kind === "unlocks")
  return unlocks.length > 0 && unlocks.every((p) => p.canSync === true)
}

/**
 * Whether to ask for a backup passkey: once an approval worked, while the
 * proxy process's list holds fewer than two passkeys that unlock (F2), or
 * only ones that can sync. Only a passkey that unlocks opens the vault, so the
 * backup must be one.
 */
export const backupPasskeyDue = (approvedOnce: boolean, list: Listed): boolean =>
  approvedOnce && list.available && (list.passkeys.filter((p) => p.kind === "unlocks").length < 2 || unlocksAllSync(list))

/**
 * Asks for a second passkey that unlocks and says why (persona-03 §2): the
 * vault has no recovery path (proxy D124), so losing every passkey means a
 * fresh setup with new GitHub tokens. Passkeys are added on the vault page.
 */
export function BackupPasskey({ vaultUrl, allSync = false }: { readonly vaultUrl: string | null; readonly allSync?: boolean }) {
  return (
    <>
      {allSync ? (
        <p>
          Your passkeys that unlock all sync together: a thief who learns your phone's passcode gets every one. Add one
          on a security key.
          <Hint label="Why a security key">
            A passkey that syncs goes to every device its sync account reaches, and a new device restores it with the
            phone's passcode. A passkey on a security key stays on the key.
          </Hint>
        </p>
      ) : (
        <p>
          Add a second passkey that unlocks, on another device or a security key: lose every passkey and you set scro
          up again.
          <Hint label="Why a second passkey">
            Only your passkeys open the vault, approve requests and change the policy, and there is no recovery code:
            setting scro up again means new GitHub tokens. Keep the second passkey apart from the first.
          </Hint>
        </p>
      )}
      {vaultUrl === null ? (
        <p className="muted">Add it on the vault page. Set SCRO_GATE_VAULT_URL so scro can link to it.</p>
      ) : (
        <p>
          <a className="btn btn-primary" href={vaultHref(vaultUrl, "passkeys")}>
            Add a passkey on the vault page
          </a>
        </p>
      )}
    </>
  )
}
