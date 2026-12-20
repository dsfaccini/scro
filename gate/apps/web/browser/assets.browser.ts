/**
 * How the built server lets a browser cache what it serves: every file under
 * /assets/, which Vite names by a hash of its content, for good; the pages
 * and the files that keep their names across builds, such as sw.js, never so.
 * A browser that takes br gets the build's brotli copy of each script.
 * `bun run browser` builds the app and runs this file.
 */
import { mkdtempSync, rmSync, statSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { afterAll, assert, beforeAll, describe, it } from "vitest"
import { freePort, startServer, stopServer, webDir } from "./app"

describe("caching of the served files", () => {
  const scratch = mkdtempSync(join(tmpdir(), "scro-assets-"))
  let origin = ""
  let stop: () => Promise<unknown> = async () => undefined

  beforeAll(async () => {
    const port = await freePort()
    origin = `http://localhost:${port}`
    const { server } = await startServer(port, join(scratch, "assets.db"))
    stop = () => stopServer(server)
  })

  afterAll(async () => {
    await stop()
    rmSync(scratch, { recursive: true, force: true })
  })

  it("every script and stylesheet a page names is cached for good; the page and sw.js are not", async () => {
    const page = await fetch(`${origin}/login`)
    assert.strictEqual(page.status, 200)
    assert.notInclude(page.headers.get("cache-control") ?? "", "immutable")
    const html = await page.text()
    const assets = [...new Set([...html.matchAll(/(?:src|href)="(\/assets\/[^"]+)"/g)].map((m) => m[1] ?? ""))]
    assert.isAbove(assets.length, 2, "the page names its scripts and stylesheet")
    for (const path of assets) {
      const asset = await fetch(`${origin}${path}`)
      assert.strictEqual(asset.status, 200, path)
      assert.strictEqual(asset.headers.get("cache-control"), "max-age=31536000, immutable", path)
      assert.isNotNull(asset.headers.get("content-security-policy"), path)
      await asset.arrayBuffer()
    }
    for (const path of ["/sw.js", "/manifest.json"]) {
      const file = await fetch(`${origin}${path}`)
      assert.strictEqual(file.status, 200, path)
      assert.isNull(file.headers.get("cache-control"), path)
      await file.arrayBuffer()
    }
  })

  it("a script goes out as the build's brotli copy to a browser that takes br, else gzipped on the fly", async () => {
    const html = await (await fetch(`${origin}/login`)).text()
    const path = html.match(/src="(\/assets\/[^"]+\.js)"/)?.[1] ?? ""
    assert.notStrictEqual(path, "", "the page names a script")
    const br = await fetch(`${origin}${path}`, { headers: { "accept-encoding": "gzip, deflate, br" } })
    assert.strictEqual(br.headers.get("content-encoding"), "br")
    assert.strictEqual(Number(br.headers.get("content-length")), statSync(join(webDir, "dist/client", `${path}.br`)).size)
    await br.arrayBuffer()
    const gzip = await fetch(`${origin}${path}`, { headers: { "accept-encoding": "gzip" } })
    assert.strictEqual(gzip.headers.get("content-encoding"), "gzip")
    await gzip.arrayBuffer()
  })

  it("answers GET /robots.txt with disallow-all and sends X-Robots-Tag on every response", async () => {
    const robots = await fetch(`${origin}/robots.txt`)
    assert.strictEqual(robots.status, 200)
    assert.strictEqual(robots.headers.get("content-type"), "text/plain; charset=utf-8")
    assert.strictEqual(robots.headers.get("x-robots-tag"), "noindex, nofollow")
    assert.strictEqual(await robots.text(), "User-agent: *\nDisallow: /\n")
    const login = await fetch(`${origin}/login`)
    assert.strictEqual(login.headers.get("x-robots-tag"), "noindex, nofollow")
    await login.text()
  })
})
