/**
 * A plain HTTP CONNECT proxy that sends every GitHub host straight to the fake
 * GitHub, with no broker on the way: what an agent reaches when it goes around
 * the proxy process. It refuses any other host, so nothing leaves the machine.
 */
import { createServer, type Server } from "node:http"
import { connect } from "node:net"
import { githubHosts } from "./server"

export class DirectTunnel {
  private constructor(
    private readonly server: Server,
    /** `http://127.0.0.1:port`, for `HTTPS_PROXY`. */
    readonly url: string,
  ) {}

  /** Tunnels to `upstream`, the fake GitHub's `127.0.0.1:port`. */
  static async start(upstream: string): Promise<DirectTunnel> {
    const [host = "", port = ""] = upstream.split(":")
    const server = createServer((_, response) => {
      response.writeHead(405)
      response.end()
    })
    server.on("connect", (request, client, head) => {
      const target = (request.url ?? "").replace(/:443$/, "")
      if (!githubHosts.some((h) => h === target)) {
        client.end("HTTP/1.1 403 Forbidden\r\n\r\n")
        return
      }
      const socket = connect(Number(port), host, () => {
        client.write("HTTP/1.1 200 Connection Established\r\n\r\n")
        socket.write(head)
        socket.pipe(client)
        client.pipe(socket)
      })
      socket.on("error", () => client.destroy())
      client.on("error", () => socket.destroy())
    })
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve))
    const address = server.address()
    if (typeof address !== "object" || address === null) throw new Error("the tunnel has no address")
    return new DirectTunnel(server, `http://127.0.0.1:${address.port}`)
  }

  close(): Promise<void> {
    return new Promise((resolve) => {
      this.server.closeAllConnections()
      this.server.close(() => resolve())
    })
  }
}
