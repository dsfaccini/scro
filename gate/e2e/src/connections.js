/**
 * A Node preload for the Cloudflare end to end (`cloudflare.test.ts`). It
 * appends `host:port` to the file `E2E_CONNECTIONS_LOG` names for each TCP
 * connection the process opens, so the test sees a client that connects
 * around HTTPS_PROXY. Both undici and Node's own fetch connect through
 * `node:net`; a TLS tunnel through the proxy process opens no TCP connection
 * of its own, so only the proxy process's address appears for it.
 */
import { appendFileSync } from "node:fs"
import net from "node:net"

const log = process.env["E2E_CONNECTIONS_LOG"]
if (log !== undefined) {
  const connect = net.Socket.prototype.connect
  net.Socket.prototype.connect = function (...args) {
    // net.connect passes its arguments normalized into one array.
    const first = Array.isArray(args[0]) ? args[0][0] : args[0]
    const options = typeof first === "object" && first !== null ? first : { port: first, host: typeof args[1] === "string" ? args[1] : undefined }
    if (options.path === undefined && options.port !== undefined) appendFileSync(log, `${options.host ?? "localhost"}:${options.port}\n`)
    return connect.apply(this, args)
  }
}
