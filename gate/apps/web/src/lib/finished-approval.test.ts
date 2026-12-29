import { assert, describe, it } from "@effect/vitest"
import { cameBackToFinished, ensurePopTracking, isFinished, markFinished, onReturnToFinished, resetPopTracking } from "./finished-approval"

describe("finished-approval SPA back navigation", () => {
  const makeStorage = () => {
    const store = new Map<string, string>()
    return {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => {
        store.set(k, v)
      },
      removeItem: (k: string) => {
        store.delete(k)
      },
      clear: () => store.clear(),
      key: (i: number) => [...store.keys()][i] ?? null,
      get length() {
        return store.size
      },
    }
  }

  const withBrowserStub = (run: (dispatch: (type: string, event?: Event) => void, setPath: (path: string) => void) => void) => {
    const prevStorage = Object.getOwnPropertyDescriptor(globalThis, "sessionStorage")
    const prevWindow = Object.getOwnPropertyDescriptor(globalThis, "window")
    const listeners = new Map<string, Set<(event: Event) => void>>()
    const location = { pathname: "/approvals" }
    const win = {
      location,
      addEventListener: (type: string, fn: (event: Event) => void) => {
        const set = listeners.get(type) ?? new Set()
        set.add(fn)
        listeners.set(type, set)
      },
      removeEventListener: (type: string, fn: (event: Event) => void) => {
        listeners.get(type)?.delete(fn)
      },
    }
    Object.defineProperty(globalThis, "sessionStorage", { value: makeStorage(), configurable: true })
    Object.defineProperty(globalThis, "window", { value: win, configurable: true })
    try {
      run(
        (type, event = new Event(type)) => {
          for (const fn of listeners.get(type) ?? []) fn(event)
        },
        (path) => {
          location.pathname = path
        },
      )
    } finally {
      resetPopTracking()
      if (prevStorage) Object.defineProperty(globalThis, "sessionStorage", prevStorage)
      else Reflect.deleteProperty(globalThis, "sessionStorage")
      if (prevWindow) Object.defineProperty(globalThis, "window", prevWindow)
      else Reflect.deleteProperty(globalThis, "window")
    }
  }

  it("marks approvals finished and detects SPA popstate back navigation", () => {
    withBrowserStub((dispatch, setPath) => {
      ensurePopTracking()
      assert.isFalse(isFinished("apr_done"))
      markFinished("apr_done")
      assert.isTrue(isFinished("apr_done"))
      // Normal forward/link visit does not trigger skip.
      assert.isFalse(cameBackToFinished("apr_done"))
      // SPA popstate onto the finished approval triggers skip once.
      setPath("/approvals/apr_done")
      dispatch("popstate")
      assert.isTrue(cameBackToFinished("apr_done"))
      // Consumed so a later deliberate History link visit opens normally.
      assert.isFalse(cameBackToFinished("apr_done"))
      // Explicit popped option always skips finished approvals.
      assert.isTrue(cameBackToFinished("apr_done", { popped: true }))
    })
  })

  it("fires onReturnToFinished for both BFCache pageshow and SPA popstate", () => {
    withBrowserStub((dispatch, setPath) => {
      markFinished("apr_bf")
      setPath("/approvals/apr_bf")
      let leaves = 0
      const stop = onReturnToFinished("apr_bf", () => {
        leaves += 1
      })
      const persistedShow = new Event("pageshow")
      Object.defineProperty(persistedShow, "persisted", { value: true })
      dispatch("pageshow", persistedShow)
      assert.strictEqual(leaves, 1)
      dispatch("popstate")
      assert.strictEqual(leaves, 2)
      stop()
      dispatch("popstate")
      assert.strictEqual(leaves, 2)
    })
  })
})
