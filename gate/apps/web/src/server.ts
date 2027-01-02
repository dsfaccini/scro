import { realpathSync } from "node:fs"
import { resolve } from "node:path"
import { fileURLToPath } from "node:url"
import handler, { createServerEntry } from "@tanstack/react-start/server-entry"
import { Redacted } from "effect"
import { staticMiddleware } from "srvx/static"
import { textSizeOf } from "./lib/text-size-cookie"
import { WebConfig } from "./server/config"
import {
  createUiHandler,
  resolveSystemdActivatedFds,
  startSeamActivatedListener,
  startSeamUnixListener,
  startUiActivatedListeners,
  startUiListener,
} from "./server/listeners"
import { runtime } from "./server/runtime"
import { createNonce, robotsResponse, withSecurityHeaders } from "./server/security-headers"
import { createStopOnSignal, registerShutdownSignals } from "./server/shutdown"

export { createSeamHandler, createUiHandler, isSeamPath, isSeamPathCaseInsensitive } from "./server/listeners"

const resolveUiBind = (origin: string): { readonly hostname: string; readonly port: number } => {
  const rawPort = process.env.PORT
  let port: number
  if (rawPort !== undefined && rawPort !== "") {
    if (!/^[0-9]+$/.test(rawPort)) {
      throw new Error(`Invalid PORT: ${rawPort}`)
    }
    port = Number(rawPort)
    if (!Number.isInteger(port) || port < 1 || port > 65_535) {
      throw new Error(`PORT must be an integer between 1 and 65535: ${rawPort}`)
    }
  } else {
    const originPort = new URL(origin).port
    if (originPort !== "") {
      if (!/^[0-9]+$/.test(originPort)) {
        throw new Error(`Invalid SCRO_GATE_ORIGIN port: ${originPort}`)
      }
      port = Number(originPort)
      if (!Number.isInteger(port) || port < 1 || port > 65_535) {
        throw new Error(`SCRO_GATE_ORIGIN port must be between 1 and 65535: ${originPort}`)
      }
    } else {
      port = 3000
    }
  }
  const hostname = process.env.HOST !== undefined && process.env.HOST !== "" ? process.env.HOST : "127.0.0.1"
  return { hostname, port }
}

const isDirectNodeEntry = (() => {
  if (process.argv[1] === undefined) return false
  try {
    return realpathSync(fileURLToPath(import.meta.url)) === realpathSync(resolve(process.argv[1]))
  } catch {
    return false
  }
})()

// Load configuration and open and migrate the database before serving.
await runtime.context()
const webConfig = await runtime.runPromise(WebConfig)

if (webConfig.tls !== undefined && !isDirectNodeEntry) {
  throw new Error("SCRO_GATE_TLS_CERT/SCRO_GATE_TLS_KEY require running node dist/server/server.js directly instead of srvx")
}

const activatedFds = resolveSystemdActivatedFds(process.env, process.pid, {
  requireSeam: webConfig.seamSocket !== undefined || webConfig.uiOnly,
})

if (activatedFds !== undefined && !isDirectNodeEntry) {
  throw new Error("SCRO_SOCKET_ACTIVATED=1 requires running node dist/server/server.js directly instead of srvx")
}

const effectiveUiOnly = activatedFds?.seamFd !== undefined ? true : webConfig.uiOnly

// The production build serves its client assets from here, so they get the
// security headers too. In dev, Vite serves them before this handler runs.
const clientDir = fileURLToPath(new URL("../client", import.meta.url))
const serveStatic = staticMiddleware({ dir: clientDir })
// Vite names every file under /assets/ by a hash of its content, so a browser
// may keep one for good and never ask again. Files such as sw.js keep their
// names across builds and get no such header. The build writes a brotli copy
// of each script and stylesheet there (vite.config.ts), sent to a browser that
// takes br.
const serveHashed = staticMiddleware({ dir: clientDir, maxAge: 31_536_000, immutable: true, encodings: { br: ".br" } })

const appFetch = async (request: Request): Promise<Response> => {
  const nonce = createNonce()
  const robots = robotsResponse(request)
  if (robots !== null) return withSecurityHeaders(robots, nonce)
  const serve = new URL(request.url).pathname.startsWith("/assets/") ? serveHashed : serveStatic
  const textSize = textSizeOf(request.headers.get("cookie"))
  const response = await serve(request, () => handler.fetch(request, { context: { nonce, textSize } }))
  return withSecurityHeaders(response, nonce)
}

const uiFetch = createUiHandler(appFetch, {
  uiOnly: effectiveUiOnly,
  nativeTls: webConfig.tls !== undefined,
})

const entry = createServerEntry({ fetch: uiFetch })

const extraClosers: Array<() => Promise<void>> = []

if (activatedFds !== undefined) {
  const tlsOption =
    webConfig.tls === undefined
      ? {}
      : { tls: { cert: webConfig.tls.cert, key: Redacted.value(webConfig.tls.key) } }
  if (activatedFds.seamFd !== undefined) {
    const seamListener = await startSeamActivatedListener(
      activatedFds.seamFd,
      appFetch,
      webConfig.seamSocket === undefined ? undefined : { expectedUnixPath: webConfig.seamSocket },
    )
    try {
      const uiListeners = await startUiActivatedListeners(
        activatedFds.uiFds,
        { uiOnly: effectiveUiOnly, ...tlsOption },
        appFetch,
      )
      registerShutdownSignals([seamListener.close, uiListeners.close])
    } catch (cause) {
      await seamListener.close()
      throw cause
    }
  } else {
    const uiListeners = await startUiActivatedListeners(
      activatedFds.uiFds,
      { uiOnly: effectiveUiOnly, ...tlsOption },
      appFetch,
    )
    registerShutdownSignals([uiListeners.close])
  }
} else if (webConfig.seamSocket !== undefined) {
  if (isDirectNodeEntry) {
    const { hostname, port } = resolveUiBind(webConfig.origin)
    const seamListener = await startSeamUnixListener(webConfig.seamSocket, appFetch)
    try {
      const uiListener = await startUiListener(
        {
          hostname,
          port,
          uiOnly: webConfig.uiOnly,
          ...(webConfig.tls === undefined
            ? {}
            : { tls: { cert: webConfig.tls.cert, key: Redacted.value(webConfig.tls.key) } }),
        },
        appFetch,
      )
      registerShutdownSignals([seamListener.close, uiListener.close])
    } catch (cause) {
      await seamListener.close()
      throw cause
    }
  } else {
    const seamListener = await startSeamUnixListener(webConfig.seamSocket, appFetch)
    extraClosers.push(seamListener.close)
  }
} else if (webConfig.tls !== undefined && isDirectNodeEntry) {
  const { hostname, port } = resolveUiBind(webConfig.origin)
  const uiListener = await startUiListener(
    {
      hostname,
      port,
      uiOnly: webConfig.uiOnly,
      tls: { cert: webConfig.tls.cert, key: Redacted.value(webConfig.tls.key) },
    },
    appFetch,
  )
  registerShutdownSignals([uiListener.close])
}

// srvx reads its server options from the default export. The keep-alive
// timeout stays above the proxy process's idle timeout for its connections
// here (GateIdleTimeout, proxy/internal/gate), so the gate never closes
// a connection the proxy process is about to send a call on.
export default {
  fetch: entry.fetch,
  plugins: [createStopOnSignal(extraClosers)],
  node: { keepAliveTimeout: 5_000 },
}
