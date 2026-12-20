/**
 * The fake upstream of the key onboarding e2e (`docs/design/key-onboarding.md`):
 * one HTTPS listener for `api.typesafe.ai` and `api.tailscale.com`, which
 * records each request's host, method, path and `Authorization` and answers
 * `200 {"ok": true}`. It checks no key: the e2e reads what the proxy process
 * injected.
 */
import { mkdirSync, readFileSync } from "node:fs"
import { createServer, type Server } from "node:https"
import { makeUpstreamCertificates } from "./fake-github/certs"

export const keyApiHosts = ["api.typesafe.ai", "api.tailscale.com"] as const

export interface KeyApiRequest {
  readonly host: string
  readonly method: string
  readonly path: string
  readonly authorization: string | undefined
}

export class FakeKeyApis {
  private constructor(
    readonly requests: Array<KeyApiRequest>,
    private readonly server: Server,
    /** `host=127.0.0.1:port` for each host, for `SCRO_PROXY_TEST_UPSTREAM`. */
    readonly testUpstream: string,
    readonly caPem: string,
  ) {}

  static async start(input: { readonly dir: string }): Promise<FakeKeyApis> {
    mkdirSync(input.dir, { recursive: true, mode: 0o700 })
    const certs = await makeUpstreamCertificates(input.dir, keyApiHosts)
    const requests: Array<KeyApiRequest> = []
    const server = createServer({ cert: readFileSync(certs.certPem), key: readFileSync(certs.keyPem) }, (request, response) => {
      request.resume()
      request.on("end", () => {
        requests.push({
          host: (request.headers.host ?? "").replace(/:443$/, ""),
          method: request.method ?? "",
          path: new URL(request.url ?? "/", "https://placeholder").pathname,
          authorization: request.headers.authorization,
        })
        response.writeHead(200, { "content-type": "application/json" })
        response.end('{"ok":true}')
      })
    })
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve))
    const address = server.address()
    if (typeof address !== "object" || address === null) throw new Error("the fake key APIs have no address")
    const testUpstream = keyApiHosts.map((host) => `${host}=127.0.0.1:${address.port}`).join(",")
    return new FakeKeyApis(requests, server, testUpstream, certs.caPem)
  }

  close(): Promise<void> {
    return new Promise((resolve) => this.server.close(() => resolve()))
  }
}
