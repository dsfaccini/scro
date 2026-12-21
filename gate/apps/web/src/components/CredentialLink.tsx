import { revealInvisible } from "@scro/core"
import { credentialHref } from "../lib/client"

/**
 * Renders a stored credential id as a safe link to the vault page when
 * `SCRO_GATE_VAULT_URL` is configured and the id matches the vault id format.
 */
export function CredentialIdLink({
  id,
  vaultUrl = null,
  returnPath,
}: {
  readonly id: string
  readonly vaultUrl?: string | null
  readonly returnPath?: string
}) {
  const href = credentialHref(vaultUrl, id, returnPath)
  const label = <code>{revealInvisible(id)}</code>
  if (href === null) return label
  return (
    <a className="credential-link" href={href} target="_blank" rel="noopener noreferrer">
      {label}
    </a>
  )
}
