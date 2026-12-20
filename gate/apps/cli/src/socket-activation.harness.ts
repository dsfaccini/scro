/**
 * Starts a gateway or a forwarder on the sockets a systemd-style launcher
 * handed over (`LISTEN_FDS`), for `socket-activation.test.ts`. Runs under Bun:
 * `bun src/socket-activation.harness.ts <gateway|forwarder> <port> <store dir> [proxy URL] [proxy CA file]`.
 * The gateway sends to the proxy at the proxy URL, by default one where nothing
 * listens; without a proxy CA it answers 502 before it connects. Prints
 * `ready` once serving, or the refusal and exits 1.
 */
import { readFileSync } from "node:fs"
import { startForwarderServer } from "./forwarder/server"
import { startGatewayServer } from "./gateway/server"
import { systemdActivatedFds } from "./socket-activation"

const [service, rawPort, storeDir = "", proxyUrl = "https://fd-test:token@127.0.0.1:9", proxyCaFile] = process.argv.slice(2)
const port = Number(rawPort)
const listenFds = systemdActivatedFds() ?? []

try {
  if (service === "gateway") {
    await startGatewayServer({
      agent: "fd-test",
      port,
      secret: "scrogw_fdtestfdtestfdtest",
      displayGatewayFile: "~/.config/scro/gateway.json",
      proxyUrl: new URL(proxyUrl),
      proxyCaPem: proxyCaFile === undefined ? "" : readFileSync(proxyCaFile, "utf8"),
      fetchTokenHosts: async () => ({ _tag: "Ok", hosts: new Set<string>(["example.com:443"]) }),
      listenFds,
      adoptedHeadTimeoutMillis: 300,
    })
  } else {
    await startForwarderServer({ port, storeDir, listenFds })
  }
  console.log("ready")
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error))
  process.exit(1)
}
