import { defaultPrincipalId, effectivePrincipalId } from "@scro/core"
import { useQuery } from "@tanstack/react-query"
import { reads } from "./reads"

/**
 * Whether this session signs in as the vault owner, or `undefined` until the
 * passkey list arrives. When that read fails it answers `true`, so the owner
 * keeps the controls: the server refuses a change from anyone else.
 */
export function useIsVaultOwner(): boolean | undefined {
  const { data: list, error } = useQuery(reads.passkeys)
  if (list === undefined) return error === null ? undefined : true
  return effectivePrincipalId(list.principalId) === defaultPrincipalId
}
