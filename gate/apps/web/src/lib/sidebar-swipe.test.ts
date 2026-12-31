import { assert, describe, it } from "@effect/vitest"
import { createOpenSwipe, shouldCloseSwipe, shouldGuardLeftEdge, updateOpenSwipe } from "./sidebar-swipe"

describe("sidebar swipe gesture helpers", () => {
  it("aborts immediately on vertical scroll intent after direction-lock threshold", () => {
    let state = createOpenSwipe(16, 200, 0)
    // Inside 8px jitter zone stays tracking.
    let step = updateOpenSwipe(state, 18, 205, 20)
    assert.strictEqual(step.state.phase, "tracking")
    assert.isFalse(step.shouldOpen)
    // Moving more vertically than horizontally locks out opening.
    step = updateOpenSwipe(step.state, 20, 212, 40)
    assert.strictEqual(step.state.phase, "aborted")
    assert.isFalse(step.shouldOpen)
    // Subsequent horizontal drift stays aborted.
    step = updateOpenSwipe(step.state, 100, 212, 120)
    assert.strictEqual(step.state.phase, "aborted")
    assert.isFalse(step.shouldOpen)
  })

  it("opens on deliberate horizontal drag or fast right flick", () => {
    let state = createOpenSwipe(10, 200, 0)
    // Horizontal lock without meeting open threshold yet.
    let step = updateOpenSwipe(state, 22, 202, 200)
    assert.strictEqual(step.state.phase, "locked-horizontal")
    assert.isFalse(step.shouldOpen)
    // Drag past 36px with clean horizontal ratio opens.
    step = updateOpenSwipe(step.state, 48, 208, 400)
    assert.isTrue(step.shouldOpen)
    // Fast right flick >= 0.35 px/ms with dx >= 18px opens.
    state = createOpenSwipe(10, 200, 100)
    step = updateOpenSwipe(state, 30, 202, 140)
    assert.isTrue(step.shouldOpen)
  })

  it("closes symmetrically on leftward drag or fast left flick", () => {
    assert.isFalse(shouldCloseSwipe(-30, 2, 250))
    assert.isTrue(shouldCloseSwipe(-50, 4, 300))
    assert.isTrue(shouldCloseSwipe(-28, 2, 60))
    assert.isFalse(shouldCloseSwipe(50, 0, 50))
    assert.isFalse(shouldCloseSwipe(-50, 60, 100))
  })

  it("guards left-edge touchstart only for single touches on non-interactive non-scrolling targets", () => {
    assert.isTrue(shouldGuardLeftEdge(0, null, 1))
    assert.isTrue(shouldGuardLeftEdge(28, null, 1))
    assert.isFalse(shouldGuardLeftEdge(29, null, 1))
    assert.isFalse(shouldGuardLeftEdge(12, null, 2))
  })
})
