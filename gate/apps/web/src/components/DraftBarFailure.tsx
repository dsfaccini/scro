import { errorMessage, RequestFailed } from "../lib/client"
import { Banner, Button } from "./ui"

/** A failed review of a policy draft, which the draft bar shows above its buttons, by the button the person tapped. */
export interface DraftFailure {
  readonly message: string
  /** The policy in force changed since the page read it (`stalePolicy`): the page reads it again before the next review. */
  readonly stale: boolean
}

export const draftFailure = (cause: unknown): DraftFailure =>
  cause instanceof RequestFailed && cause.status === 409
    ? { message: "The policy changed since you opened it.", stale: true }
    : { message: errorMessage(cause), stale: false }

/** The draft bar's failure. On a stale policy, Reload reads the policy in force again and keeps the draft. */
export function DraftBarFailure({ failure, busy, onReload }: { readonly failure: DraftFailure; readonly busy: boolean; readonly onReload: () => void }) {
  return (
    <Banner tone="danger" alert>
      <p>{failure.message}</p>
      {failure.stale && (
        <div className="actions">
          <Button disabled={busy} onClick={onReload}>
            Reload
          </Button>
        </div>
      )}
    </Banner>
  )
}
