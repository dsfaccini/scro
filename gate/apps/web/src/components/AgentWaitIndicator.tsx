import { Hint } from "./ui"

/**
 * Compact wait-status indicator in the approval screen's top header row.
 * Uses distinct icon shapes (clock vs clock-with-slash) so color is never the
 * only difference, a 44 px tap target via `Hint`, and hover/focus/tap access
 * to the full status message.
 */
export function AgentWaitIndicator({
  waiting,
  once,
}: {
  readonly waiting: boolean
  readonly once: boolean
}) {
  const status = waiting
    ? "The agent is waiting now."
    : once
      ? "Stopped waiting · approves one retry for 15 min."
      : "Stopped waiting · the agent has to try again."
  return (
    <Hint
      icon={waiting ? "clock" : "clock-off"}
      label={status}
      className={waiting ? "wait-indicator is-waiting" : "wait-indicator is-stopped"}
      buttonClass={waiting ? "wait-indicator-btn is-waiting" : "wait-indicator-btn is-stopped"}
    >
      {status}
    </Hint>
  )
}
