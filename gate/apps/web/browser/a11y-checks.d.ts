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

  export interface PrimaryActionFailure {
    readonly reason: "missing-primary-action" | "clipped-horizontally" | "unreachable-offscreen" | "clipped-by-ancestor" | "obscured-by-overlay"
    readonly element?: string
    readonly ancestor?: string
    readonly coveredBy?: string
    readonly expected?: ReadonlyArray<string>
    readonly rect?: { readonly left: number; readonly right: number; readonly top: number; readonly bottom: number }
    readonly viewport?: { readonly width: number; readonly height: number }
    readonly point?: { readonly x: number; readonly y: number }
  }

  export interface PrimaryActionsResult {
    readonly ok: boolean
    readonly checked: number
    readonly failures: ReadonlyArray<PrimaryActionFailure>
  }

  export interface TextOverlapFailure {
    readonly first: string
    readonly second: string
    readonly overlapPx: { readonly width: number; readonly height: number }
  }

  export interface TextOverlapResult {
    readonly ok: boolean
    readonly failures: ReadonlyArray<TextOverlapFailure>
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
  export function checkSigningReview(page: Page): Promise<ReadonlyArray<string> | null>
  export function checkPrimaryActionsReachable(
    page: Page,
    options?: {
      readonly selectors?: ReadonlyArray<string>
      readonly requireAnyOf?: ReadonlyArray<string>
    },
  ): Promise<PrimaryActionsResult>
  export function checkNoTextOverlap(page: Page): Promise<TextOverlapResult>
}
