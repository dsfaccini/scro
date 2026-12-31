// Draining Playwright route helpers for proxy browser tests.
//
// Replaces any active handler for (target, url), tracks in-flight async
// invocations so clearRoute drains them, and guards each route against double
// settlement or fulfillment after unroute.

const targetRoutes = new WeakMap();

const entriesOf = (target) => {
  let entries = targetRoutes.get(target);
  if (!entries) {
    entries = new Map();
    targetRoutes.set(target, entries);
  }
  return entries;
};

const routeKey = (url) => {
  if (typeof url === "function") return url;
  return url instanceof RegExp ? `re:${url.source}/${url.flags}` : `str:${String(url)}`;
};

const errorMessage = (err) => (err instanceof Error ? err.message : String(err));
const isAlreadyHandled = (err) => /Route is already handled|Request is already handled/i.test(errorMessage(err));
const isTargetClosed = (err) => /Target page, context or browser has been closed|Target closed|Browser has been closed/i.test(errorMessage(err));

const swallowSettled = (promise) =>
  promise.catch((err) => {
    if (!isAlreadyHandled(err) && !isTargetClosed(err)) throw err;
  });

export const safeFulfill = (route, res) => swallowSettled(route.fulfill(res));
export const safeContinue = (route, overrides) => swallowSettled(overrides ? route.continue(overrides) : route.continue());
export const safeFallback = (route, overrides) => swallowSettled(overrides ? route.fallback(overrides) : route.fallback());
export const safeAbort = (route, code) => swallowSettled(route.abort(code));

export async function setTargetRoute(target, url, handler, options) {
  await clearTargetRoute(target, url);
  const entries = entriesOf(target);
  const key = routeKey(url);
  const entry = {
    url,
    cleared: false,
    remaining: options?.times,
    inFlight: new Set(),
    wrapped: null,
  };
  entry.wrapped = (route) => {
    if (entry.cleared || (entry.remaining !== undefined && entry.remaining <= 0)) return safeFallback(route);
    if (entry.remaining !== undefined) entry.remaining -= 1;
    let settled = false;
    let settlePromise = null;
    const guarded = {
      request: () => route.request(),
      fetch: (fetchOptions) => route.fetch(fetchOptions),
      fulfill: (res) => {
        if (settled) return Promise.resolve();
        settled = true;
        settlePromise = entry.cleared ? safeFallback(route) : safeFulfill(route, res);
        return settlePromise;
      },
      continue: (overrides) => {
        if (settled) return Promise.resolve();
        settled = true;
        settlePromise = safeContinue(route, overrides);
        return settlePromise;
      },
      fallback: (overrides) => {
        if (settled) return Promise.resolve();
        settled = true;
        settlePromise = safeFallback(route, overrides);
        return settlePromise;
      },
      abort: (code) => {
        if (settled) return Promise.resolve();
        settled = true;
        settlePromise = entry.cleared ? safeFallback(route) : safeAbort(route, code);
        return settlePromise;
      },
    };
    const p = Promise.resolve()
      .then(() => handler(guarded))
      .then(
        () => (settled ? settlePromise : safeFallback(route)),
        async (err) => {
          if (entry.cleared && (isAlreadyHandled(err) || isTargetClosed(err))) return;
          if (!settled) await safeFallback(route);
          throw err;
        },
      )
      .finally(() => entry.inFlight.delete(p));
    entry.inFlight.add(p);
    return p;
  };
  entries.set(key, entry);
  await target.route(url, entry.wrapped, options);
}

export async function clearTargetRoute(target, url) {
  const entries = entriesOf(target);
  const key = routeKey(url);
  const entry = entries.get(key);
  if (!entry) {
    await target.unroute(url);
    return;
  }
  entry.cleared = true;
  entries.delete(key);
  await target.unroute(url, entry.wrapped);
  while (entry.inFlight.size > 0) {
    await Promise.allSettled(entry.inFlight);
  }
}

export async function clearAllTargetRoutes(target) {
  const entries = entriesOf(target);
  const active = [...entries.values()];
  entries.clear();
  for (const entry of active) {
    entry.cleared = true;
    await target.unroute(entry.url, entry.wrapped);
  }
  for (const entry of active) {
    while (entry.inFlight.size > 0) {
      await Promise.allSettled(entry.inFlight);
    }
  }
}
