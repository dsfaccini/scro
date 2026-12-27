/**
 * Draining Playwright route helpers for gate browser tests.
 *
 * Replaces any active handler for `(target, url)`, tracks in-flight async
 * invocations (including `route.fetch()`) so `clearRoute` drains them before
 * moving on, and guards every route against duplicate settlement or
 * post-unroute `Route is already handled!` errors.
 */
import type { Page, Route } from "playwright-core"

export type RouteUrl = Parameters<Page["route"]>[0]
export type RouteOptions = Parameters<Page["route"]>[2]

export interface GuardedRoute<Res = Awaited<ReturnType<Route["fetch"]>>> {
  readonly request: Route["request"]
  readonly fetch: (options?: Parameters<Route["fetch"]>[0]) => Promise<Res>
  readonly fulfill: Route["fulfill"]
  readonly continue: Route["continue"]
  readonly fallback: Route["fallback"]
  readonly abort: Route["abort"]
}

export interface RouteTarget<R extends GuardedRoute<unknown> = Route> {
  route(url: RouteUrl, handler: (route: R) => Promise<void> | void, options?: RouteOptions): Promise<unknown>
  unroute(url: RouteUrl, handler?: (route: R) => Promise<void> | void): Promise<unknown>
}

export type GuardedRouteHandler<R extends GuardedRoute<unknown> = GuardedRoute> = (route: R) => unknown | Promise<unknown>

type RouteKey = string | ((url: URL) => boolean)

interface ActiveEntry<R extends GuardedRoute<unknown> = GuardedRoute<unknown>> {
  readonly url: RouteUrl
  cleared: boolean
  remaining: number | undefined
  readonly inFlight: Set<Promise<void>>
  wrapped: (route: R) => Promise<void>
}

const targetRoutes = new WeakMap<object, Map<RouteKey, ActiveEntry>>()

const entriesOf = (target: object): Map<RouteKey, ActiveEntry> => {
  const existing = targetRoutes.get(target)
  if (existing !== undefined) return existing
  const created = new Map<RouteKey, ActiveEntry>()
  targetRoutes.set(target, created)
  return created
}

const routeKey = (url: RouteUrl): RouteKey => {
  if (typeof url === "function") return url
  return url instanceof RegExp ? `re:${url.source}/${url.flags}` : `str:${url}`
}

const errorMessage = (err: unknown): string => (err instanceof Error ? err.message : String(err))

const isAlreadyHandled = (err: unknown): boolean => /Route is already handled|Request is already handled/i.test(errorMessage(err))

const isTargetClosed = (err: unknown): boolean =>
  /Target page, context or browser has been closed|Target closed|Browser has been closed/i.test(errorMessage(err))

const swallowSettled = (promise: Promise<void>): Promise<void> =>
  promise.catch((err: unknown) => {
    if (!isAlreadyHandled(err) && !isTargetClosed(err)) throw err
  })

const safeFulfill = (route: GuardedRoute<unknown>, options?: Parameters<Route["fulfill"]>[0]): Promise<void> =>
  swallowSettled(route.fulfill(options))

const safeContinue = (route: GuardedRoute<unknown>, overrides?: Parameters<Route["continue"]>[0]): Promise<void> =>
  swallowSettled(route.continue(overrides))

const safeFallback = (route: GuardedRoute<unknown>, overrides?: Parameters<Route["fallback"]>[0]): Promise<void> =>
  swallowSettled(route.fallback(overrides))

const safeAbort = (route: GuardedRoute<unknown>, errorCode?: Parameters<Route["abort"]>[0]): Promise<void> =>
  swallowSettled(route.abort(errorCode))

/**
 * Registers `handler` for `url` on `target` (a `Page` or `BrowserContext`),
 * replacing and draining any existing active handler for the same `url`.
 */
export const setRoute = async <Res = Awaited<ReturnType<Route["fetch"]>>>(
  target: RouteTarget<GuardedRoute<Res>>,
  url: RouteUrl,
  handler: GuardedRouteHandler<GuardedRoute<Res>>,
  options?: RouteOptions,
): Promise<void> => {
  await clearRoute(target, url)
  const entries = entriesOf(target)
  const key = routeKey(url)
  const entry: ActiveEntry<GuardedRoute<Res>> = {
    url,
    cleared: false,
    remaining: options?.times,
    inFlight: new Set(),
    wrapped: async () => undefined,
  }
  entry.wrapped = (route: GuardedRoute<Res>) => {
    if (entry.cleared || (entry.remaining !== undefined && entry.remaining <= 0)) return safeFallback(route)
    if (entry.remaining !== undefined) entry.remaining -= 1
    let settled = false
    let settlePromise: Promise<void> = Promise.resolve()
    const guarded: GuardedRoute<Res> = {
      request: () => route.request(),
      fetch: (fetchOptions) => route.fetch(fetchOptions),
      fulfill: (res) => {
        if (settled) return Promise.resolve()
        settled = true
        settlePromise = entry.cleared ? safeFallback(route) : safeFulfill(route, res)
        return settlePromise
      },
      continue: (overrides) => {
        if (settled) return Promise.resolve()
        settled = true
        settlePromise = safeContinue(route, overrides)
        return settlePromise
      },
      fallback: (overrides) => {
        if (settled) return Promise.resolve()
        settled = true
        settlePromise = safeFallback(route, overrides)
        return settlePromise
      },
      abort: (code) => {
        if (settled) return Promise.resolve()
        settled = true
        settlePromise = entry.cleared ? safeFallback(route) : safeAbort(route, code)
        return settlePromise
      },
    }
    const pending = Promise.resolve()
      .then(() => handler(guarded))
      .then(
        () => (settled ? settlePromise : safeFallback(route)),
        async (err: unknown) => {
          if (entry.cleared && (isAlreadyHandled(err) || isTargetClosed(err))) return
          if (!settled) await safeFallback(route)
          throw err
        },
      )
      .finally(() => {
        entry.inFlight.delete(pending)
      })
    entry.inFlight.add(pending)
    return pending
  }
  const stored: ActiveEntry = {
    url: entry.url,
    get cleared() {
      return entry.cleared
    },
    set cleared(value: boolean) {
      entry.cleared = value
    },
    get remaining() {
      return entry.remaining
    },
    set remaining(value: number | undefined) {
      entry.remaining = value
    },
    inFlight: entry.inFlight,
    wrapped: async () => undefined,
  }
  entries.set(key, stored)
  const unrouteSelf = () => target.unroute(url, entry.wrapped)
  unrouteFns.set(stored, unrouteSelf)
  await target.route(url, entry.wrapped, options)
}

const unrouteFns = new WeakMap<ActiveEntry, () => Promise<unknown>>()

/**
 * Unroutes `url` on `target` and waits for all in-flight invocations of its
 * handler to drain before resolving.
 */
export const clearRoute = async <Res = Awaited<ReturnType<Route["fetch"]>>>(
  target: RouteTarget<GuardedRoute<Res>>,
  url: RouteUrl,
): Promise<void> => {
  const entries = entriesOf(target)
  const key = routeKey(url)
  const entry = entries.get(key)
  if (entry === undefined) {
    await target.unroute(url)
    return
  }
  entry.cleared = true
  entries.delete(key)
  const unroute = unrouteFns.get(entry)
  if (unroute !== undefined) await unroute()
  else await target.unroute(url)
  while (entry.inFlight.size > 0) {
    await Promise.allSettled(entry.inFlight)
  }
}

/**
 * Unroutes and drains every active route registered through `setRoute` on `target`.
 */
export const clearAllRoutes = async <Res = Awaited<ReturnType<Route["fetch"]>>>(
  target: RouteTarget<GuardedRoute<Res>>,
): Promise<void> => {
  const entries = entriesOf(target)
  const active = [...entries.values()]
  entries.clear()
  for (const entry of active) {
    entry.cleared = true
    const unroute = unrouteFns.get(entry)
    if (unroute !== undefined) await unroute()
    else await target.unroute(entry.url)
  }
  for (const entry of active) {
    while (entry.inFlight.size > 0) {
      await Promise.allSettled(entry.inFlight)
    }
  }
}

/**
 * Runs `run` with `handler` installed for `url` on `target`, then clears and
 * drains the route in `finally`.
 */
export const withRoute = async <T, Res = Awaited<ReturnType<Route["fetch"]>>>(
  target: RouteTarget<GuardedRoute<Res>>,
  url: RouteUrl,
  handler: GuardedRouteHandler<GuardedRoute<Res>>,
  run: () => Promise<T>,
  options?: RouteOptions,
): Promise<T> => {
  await setRoute(target, url, handler, options)
  try {
    return await run()
  } finally {
    await clearRoute(target, url)
  }
}
