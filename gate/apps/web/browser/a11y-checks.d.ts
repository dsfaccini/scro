declare module "*scripts/browser-a11y-checks.mjs" {
  import type { Page } from "playwright-core"

  export interface OverflowResult {
    readonly scrollWidth: number
    readonly innerWidth: number
    readonly ok: boolean
  }

  export interface SmallInput {
    readonly tag: string
    readonly id: string | null
    readonly name: string | null
    readonly cls: string | null
    readonly fontSize: number
  }

  export interface TouchTargetWaiver {
    readonly selector: string
    readonly reason?: string
  }

  export interface TouchTargetFailure {
    readonly reason: "display-contents" | "small-target"
    readonly tag: string
    readonly id: string | null
    readonly cls: string | null
    readonly text: string
    readonly width?: number
    readonly height?: number
  }

  export interface TouchTargetResult {
    readonly failures: ReadonlyArray<TouchTargetFailure>
    readonly usedWaivers: ReadonlyArray<string>
  }

  export interface NestedInteractive {
    readonly parent: string
    readonly nested: string
    readonly text: string
  }

  export interface ThemeColorResult {
    readonly ok: boolean
    readonly skipped?: string
    readonly reason?: string
    readonly meta?: string
    readonly metaRgb?: string
    readonly edgeRgb?: string
  }

  export interface FocusObscuredResult {
    readonly ok: boolean
    readonly skipped?: string
    readonly obscuredBy?: string
    readonly active?: string
  }

  export function checkHints(page: Page): Promise<ReadonlyArray<string>>
  export function checkNoHorizontalOverflow(page: Page): Promise<OverflowResult>
  export function checkInputFontSizes(page: Page, minPx?: number): Promise<ReadonlyArray<SmallInput>>
  export function checkTouchTargets(
    page: Page,
    options?: { readonly minSize?: number; readonly waivers?: ReadonlyArray<TouchTargetWaiver> },
  ): Promise<TouchTargetResult>
  export function checkNoNestedInteractive(page: Page): Promise<ReadonlyArray<NestedInteractive>>
  export function checkThemeColorMatchesTopEdge(page: Page, scheme: "light" | "dark"): Promise<ThemeColorResult>
  export function checkActiveFocusNotObscured(page: Page, stickySelectors?: ReadonlyArray<string>): Promise<FocusObscuredResult>
  export function checkDecisionScreen(page: Page): Promise<ReadonlyArray<string>>
}
