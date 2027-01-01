import { afterEach, beforeEach, describe, expect, it } from "vitest"
import {
  availableSheetTabs,
  clearAskDraft,
  draftValidationError,
  loadAskDraft,
  resolveHorizontalTabSwipe,
  resolveVerticalDetentSwipe,
  saveAskDraft,
} from "./ApprovalCommsSheet"

describe("ApprovalCommsSheet invariants", () => {
  const originalLocalStorage = globalThis.localStorage
  beforeEach(() => {
    const store = new Map<string, string>()
    Object.defineProperty(globalThis, "localStorage", {
      configurable: true,
      value: {
        getItem: (key: string) => store.get(key) ?? null,
        setItem: (key: string, val: string) => {
          store.set(key, String(val))
        },
        removeItem: (key: string) => {
          store.delete(key)
        },
        clear: () => {
          store.clear()
        },
      },
    })
  })
  afterEach(() => {
    Object.defineProperty(globalThis, "localStorage", {
      configurable: true,
      value: originalLocalStorage,
    })
  })

  it("dynamically omits Ask when non-interactive, Note when absent/disabled, and Payload when empty", () => {
    expect(availableSheetTabs({ interactive: true, hasNote: true })).toEqual(["ask", "note", "payload"])
    expect(availableSheetTabs({ interactive: false, hasNote: true })).toEqual(["note", "payload"])
    expect(availableSheetTabs({ interactive: true, hasNote: false })).toEqual(["ask", "payload"])
    expect(availableSheetTabs({ interactive: false, hasNote: false })).toEqual(["payload"])
    expect(availableSheetTabs({ interactive: true, hasNote: false, hasPayload: false })).toEqual(["ask"])
  })

  it("enforces axis-locked horizontal swipe tab switching with inner-scroller guard", () => {
    const tabs = ["ask", "note", "payload"] as const
    expect(
      resolveHorizontalTabSwipe({ dx: -60, dy: 10, tabs, activeTab: "ask", insideHorizScroller: false, insideTextInput: false }),
    ).toBe("note")
    expect(
      resolveHorizontalTabSwipe({ dx: 60, dy: 10, tabs, activeTab: "note", insideHorizScroller: false, insideTextInput: false }),
    ).toBe("ask")
    // Too short or too vertical must not switch tabs.
    expect(
      resolveHorizontalTabSwipe({ dx: -30, dy: 5, tabs, activeTab: "ask", insideHorizScroller: false, insideTextInput: false }),
    ).toBeNull()
    expect(
      resolveHorizontalTabSwipe({ dx: -60, dy: 55, tabs, activeTab: "ask", insideHorizScroller: false, insideTextInput: false }),
    ).toBeNull()
    // Inner horizontal scroller (quick-strip or pre/code) and text inputs MUST NOT hijack.
    expect(
      resolveHorizontalTabSwipe({ dx: -80, dy: 2, tabs, activeTab: "ask", insideHorizScroller: true, insideTextInput: false }),
    ).toBeNull()
    expect(
      resolveHorizontalTabSwipe({ dx: -80, dy: 2, tabs, activeTab: "ask", insideHorizScroller: false, insideTextInput: true }),
    ).toBeNull()
  })

  it("enforces 2-detent vertical sheet transitions (full -> medium NEVER closes straight)", () => {
    expect(resolveVerticalDetentSwipe({ detent: "medium", dy: -50, canDrag: true })).toBe("full")
    expect(resolveVerticalDetentSwipe({ detent: "full", dy: 120, canDrag: true })).toBe("medium")
    expect(resolveVerticalDetentSwipe({ detent: "medium", dy: 60, canDrag: true })).toBe("close")
    expect(resolveVerticalDetentSwipe({ detent: "medium", dy: 60, canDrag: false })).toBeNull()
    expect(resolveVerticalDetentSwipe({ detent: "full", dy: -50, canDrag: true })).toBeNull()
  })

  it("validates secrets and links client-side", () => {
    expect(draftValidationError("Check ghp_1234567890abcdef123456", "laptop")).toContain("never paste secrets")
    expect(draftValidationError("See https://evil.com", "laptop")).toContain("Plain text only")
    expect(draftValidationError("Is staging-preview-old empty?", "laptop")).toBeNull()
  })

  it("saves and clears per-request drafts in localStorage", () => {
    saveAskDraft("apr_1", "Why delete this?")
    saveAskDraft("apr_2", "Other draft")
    expect(loadAskDraft("apr_1")).toBe("Why delete this?")
    expect(loadAskDraft("apr_2")).toBe("Other draft")
    clearAskDraft("apr_1")
    expect(loadAskDraft("apr_1")).toBe("")
    expect(loadAskDraft("apr_2")).toBe("Other draft")
  })
})
