import { useBlocker } from "@tanstack/react-router"

/**
 * Guards an unsaved draft against accidental navigation (in-app links, gate
 * switches, or closing the tab). Same-path search changes (such as switching
 * Policy sub-tabs) pass unless `samePathBlocks` says they leave the draft.
 * Disabled whenever `dirty` is false, including clean drafts and vault hand-offs.
 */
export function useUnsavedGuard(
  dirty: boolean,
  options?: {
    readonly message?: string
    readonly samePathBlocks?: (currentSearch: Record<string, unknown>, nextSearch: Record<string, unknown>) => boolean
  },
) {
  const message = options?.message ?? "You have unsaved draft changes. Leave without reviewing?"
  useBlocker({
    disabled: !dirty,
    enableBeforeUnload: dirty,
    shouldBlockFn: ({ current, next }) => {
      if (!dirty) return false
      if (current.pathname === next.pathname) {
        if (options?.samePathBlocks === undefined) return false
        if (!options.samePathBlocks(current.search, next.search)) return false
      }
      return !window.confirm(message)
    },
  })
}
