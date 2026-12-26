import { Component, type ReactNode } from "react"
import { Button, ErrorBanner } from "./ui"

export interface GatePanelErrorBoundaryProps {
  /** Resets the boundary automatically whenever the rendered gate changes. */
  readonly resetKey: string
  readonly gatePick?: ReactNode
  readonly onRetry: () => void
  /** Called with the failed `resetKey` when the user switches away so returning later retries fresh. */
  readonly onReset?: (failedKey: string) => void
  readonly children: ReactNode
}

interface GatePanelErrorBoundaryState {
  readonly failed: boolean
  readonly prevResetKey: string
}

/**
 * Catches lazy gate policy chunk load failures inside `<Page>` so navigation
 * and the gate switcher stay usable and the person can retry without reloading.
 */
export class GatePanelErrorBoundary extends Component<GatePanelErrorBoundaryProps, GatePanelErrorBoundaryState> {
  override state: GatePanelErrorBoundaryState = { failed: false, prevResetKey: this.props.resetKey }

  static getDerivedStateFromError(): Partial<GatePanelErrorBoundaryState> {
    return { failed: true }
  }

  static getDerivedStateFromProps(
    props: GatePanelErrorBoundaryProps,
    state: GatePanelErrorBoundaryState,
  ): Partial<GatePanelErrorBoundaryState> | null {
    if (props.resetKey !== state.prevResetKey) {
      return { failed: false, prevResetKey: props.resetKey }
    }
    return null
  }

  override componentDidUpdate(
    prevProps: GatePanelErrorBoundaryProps,
    prevState: GatePanelErrorBoundaryState,
  ): void {
    if (prevState.failed && prevProps.resetKey !== this.props.resetKey) {
      this.props.onReset?.(prevProps.resetKey)
    }
  }

  private readonly handleRetry = () => {
    this.props.onRetry()
    this.setState({ failed: false })
  }

  override render(): ReactNode {
    if (!this.state.failed) return this.props.children
    return (
      <div className="stack">
        {this.props.gatePick && <div className="policy-bar">{this.props.gatePick}</div>}
        <ErrorBanner>
          <p>Could not load this policy panel. Check your connection or try again.</p>
          <Button variant="primary" onClick={this.handleRetry}>
            Retry
          </Button>
        </ErrorBanner>
      </div>
    )
  }
}
