import type { Request } from "playwright-core"
import { assert, describe, it } from "vitest"
import { clearAllRoutes, clearRoute, type GuardedRoute, type RouteTarget, type RouteUrl, setRoute, withRoute } from "../browser/route"

type TestRoute = GuardedRoute<string>
type RawHandler = (route: TestRoute) => Promise<void> | void

interface RecordedCall {
  readonly kind: "fulfill" | "continue" | "fallback" | "abort"
}

const fakeTarget = () => {
  const registered: Array<{ readonly url: RouteUrl; readonly handler: RawHandler }> = []
  const target: RouteTarget<TestRoute> = {
    route: async (url, handler) => {
      registered.push({ url, handler })
    },
    unroute: async (url, handler) => {
      for (let i = registered.length - 1; i >= 0; i--) {
        const entry = registered[i]
        if (entry !== undefined && entry.url === url && (handler === undefined || entry.handler === handler)) {
          registered.splice(i, 1)
        }
      }
    },
  }
  const dispatch = async (route: TestRoute) => {
    const top = registered.at(-1)
    if (top === undefined) throw new Error("no registered route")
    await top.handler(route)
  }
  return { target, registered, dispatch }
}

const fakeRoute = (options: {
  readonly onFulfill?: () => Promise<void>
  readonly onFetch?: () => Promise<string>
} = {}) => {
  const calls: Array<RecordedCall> = []
  let handled = false
  const ensureUnhandled = () => {
    if (handled) throw new Error("route.fulfill: Route is already handled!")
    handled = true
  }
  const route: TestRoute = {
    request: (): Request => {
      throw new Error("unused in unit test")
    },
    fetch: async () => {
      if (options.onFetch === undefined) throw new Error("unexpected fetch")
      return options.onFetch()
    },
    fulfill: async () => {
      calls.push({ kind: "fulfill" })
      if (options.onFulfill !== undefined) {
        await options.onFulfill()
        return
      }
      ensureUnhandled()
    },
    continue: async () => {
      calls.push({ kind: "continue" })
      ensureUnhandled()
    },
    fallback: async () => {
      calls.push({ kind: "fallback" })
      ensureUnhandled()
    },
    abort: async () => {
      calls.push({ kind: "abort" })
      ensureUnhandled()
    },
  }
  return { route, calls }
}

describe("browser draining route helper", () => {
  it("drains in-flight route.fetch() handlers on clearRoute and degrades post-clear fulfill to fallback", async () => {
    const { target, registered, dispatch } = fakeTarget()
    const fetchStarted = Promise.withResolvers<void>()
    const resumeFetch = Promise.withResolvers<string>()

    await setRoute(target, "**/api/approval*", async (route) => {
      fetchStarted.resolve()
      await route.fetch()
      await route.fulfill({ json: { stale: true } })
    })
    assert.strictEqual(registered.length, 1)

    const { route, calls } = fakeRoute({ onFetch: () => resumeFetch.promise })
    const inFlight = dispatch(route)
    await fetchStarted.promise

    let cleared = false
    const clearing = clearRoute(target, "**/api/approval*").then(() => {
      cleared = true
    })
    await Promise.resolve()
    assert.isFalse(cleared, "clearRoute must wait until in-flight handler drains")
    assert.strictEqual(registered.length, 0, "unroute runs before draining")

    resumeFetch.resolve("ok")
    await clearing
    await inFlight
    assert.isTrue(cleared)
    assert.deepStrictEqual(calls, [{ kind: "fallback" }])
  })

  it("suppresses duplicate settlement and swallows Route is already handled errors", async () => {
    const { target, dispatch } = fakeTarget()
    await setRoute(target, "/api/test", async (route) => {
      await route.fulfill({ json: { first: true } })
      await route.fulfill({ json: { second: true } })
    })
    const first = fakeRoute()
    await dispatch(first.route)
    assert.deepStrictEqual(first.calls, [{ kind: "fulfill" }])

    const already = fakeRoute({
      onFulfill: async () => {
        throw new Error("route.fulfill: Route is already handled!")
      },
    })
    await dispatch(already.route)
    assert.deepStrictEqual(already.calls, [{ kind: "fulfill" }])
    await clearAllRoutes(target)
  })

  it("cleans up withRoute even when the scoped callback throws", async () => {
    const { target, registered } = fakeTarget()
    let threw = false
    try {
      await withRoute(
        target,
        "/api/policy/review",
        (route) => route.abort("failed"),
        async () => {
          assert.strictEqual(registered.length, 1)
          throw new Error("boom")
        },
      )
    } catch (error) {
      threw = error instanceof Error && error.message === "boom"
    }
    assert.isTrue(threw)
    assert.strictEqual(registered.length, 0)
  })
})
