import { Component, type ReactNode } from "react"
import { Button, ErrorBanner } from "./ui"

export interface GatePanelErrorBoundaryProps {
  /** Resets the boundary automatically whenever the active gate changes. */
  readonly resetKey: string
  readonly gatePick?: ReactNode
  readonly onRetry: () => void
  /** Called with the failed `resetKey` when the user switches away so returning later retries fresh. */
  readonly onReset?: (failedKey: string) => void
  readonly children: ReactNode
}

interface GatePanelErrorBoundaryState {
  readonly failed: boolean
}

/**
 * Catches lazy gate policy chunk load failures inside `<Page>` so navigation
 * and the gate switcher stay usable and the person can retry without reloading.
 */
export class GatePanelErrorBoundary extends Component<GatePanelErrorBoundaryProps, GatePanelErrorBoundaryState> {
  override state: GatePanelErrorBoundaryState = { failed: false }

  static getDerivedStateFromError(): GatePanelErrorBoundaryState {
    return { failed: true }
  }

  override componentDidUpdate(prevProps: GatePanelErrorBoundaryProps): void {
    if (this.state.failed && prevProps.resetKey !== this.props.resetKey) {
      this.props.onReset?.(prevProps.resetKey)
      this.setState({ failed: false })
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
