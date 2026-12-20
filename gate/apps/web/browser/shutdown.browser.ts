/**
 * The built server stops on SIGTERM, as `docker stop` and Fly send it, and on
 * SIGINT, Fly's default: a held call answers deny, SQLite closes (its WAL file
 * goes away), and the process exits 0 on its own within the bound.
 * `bun run browser` builds the app and runs this file.
 */
import { existsSync, mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Schema } from "effect"
import { chromium } from "playwright-core"
import { afterAll, assert, describe, it } from "vitest"
import { authorizeCall, freePort, secret, signIn, startServer, stopServer } from "./app"

/** The server's own bound: srvx's 5 s graceful close, then the runtime's release (`stopOnSignal`). */
const stopWithinMillis = 8_000

const Answer = Schema.Struct({ decision: Schema.String, body: Schema.String })

describe("the server stops on a signal", () => {
  const scratch = mkdtempSync(join(tmpdir(), "scro-shutdown-"))

  afterAll(() => rmSync(scratch, { recursive: true, force: true }))

  it("SIGTERM: the held call answers deny, SQLite closes, and the process exits 0", async () => {
    const port = await freePort()
    const origin = `http://localhost:${port}`
    const database = join(scratch, "term.db")
    const { server, vault } = await startServer(port, database)
    const browser = await chromium.launch()
    try {
      const context = await browser.newContext()
      const page = await context.newPage()
      await signIn(page, origin, vault)
      await page.goto(`${origin}/onboarding`)
      await page.getByLabel("GitHub users or orgs").fill("acme")
      await page.getByLabel("Credential id of acme's token").fill("github-main")
      await page.getByText("I read what scro cannot see").click()
      await page.getByRole("button", { name: "Review the first version" }).click()
      await page.getByRole("button", { name: "Sign on the vault page" }).click()
      await vault.complete(page, "/policy")
      await page.waitForURL(/\/policy/)

      const call = authorizeCall(
        "laptop-claude",
        "POST",
        "https://api.github.com/repos/acme/widgets/issues/9/comments",
        JSON.stringify({ body: "@claude please review the retry loop" }),
      )
      const held = fetch(`${origin}/v1/authorize`, {
        method: "POST",
        headers: { authorization: `Bearer ${secret}`, "content-type": "application/json" },
        body: JSON.stringify(call),
      })
      await page.goto(`${origin}/approvals`)
      await page.locator("a[href^='/approvals/apr_']").first().waitFor()
      await browser.close()

      const started = Date.now()
      const exited = stopServer(server, "SIGTERM", stopWithinMillis)
      const answer = Schema.decodeUnknownSync(Answer)(await (await held).json())
      assert.strictEqual(answer.decision, "deny")
      assert.match(answer.body, /is waiting for approval/)
      assert.strictEqual(await exited, 0, "the server did not exit 0 on SIGTERM within the bound")
      assert.isBelow(Date.now() - started, stopWithinMillis)
      assert.isTrue(existsSync(database))
      assert.isFalse(existsSync(`${database}-wal`), "SQLite was not closed")
    } finally {
      await browser.close()
      await stopServer(server, "SIGKILL")
    }
  })

  it("SIGINT: the process exits 0", async () => {
    const database = join(scratch, "int.db")
    const { server } = await startServer(await freePort(), database)
    try {
      assert.strictEqual(await stopServer(server, "SIGINT", stopWithinMillis), 0, "the server did not exit 0 on SIGINT within the bound")
      assert.isFalse(existsSync(`${database}-wal`), "SQLite was not closed")
    } finally {
      await stopServer(server, "SIGKILL")
    }
  })
})
