/**
 * What the CLI prints in the website's interactive demo, from the real
 * command: `scro key request openai` against the fake key routes, answered
 * with the credential the demo's vault page stores. With `SCRO_DEMO_CLI_LINES`
 * set to a path, it writes the lines there for the website demo build;
 * the demo puts the credential id the vault
 * page drew in place of `demoCredentialId`.
 */
import { writeFileSync } from "node:fs"
import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { driven } from "./driven-clock"
import { runCli } from "./run-cli"
import { type Answer, expiresAt, serveFakeKeyHost } from "./keys/fake-key-host"
import { ipFilterStep } from "./keys/request-key"
import { githubLines, keyMachine } from "./keys/test-machine"

const demoCredentialId = "openai-demo0000"
const asked: Answer = { status: 200, body: { state: "asked", credential_id: "", env: [], expires_at: expiresAt } }
const answered: Answer = { status: 200, body: { state: "answered", credential_id: demoCredentialId, env: ["OPENAI_API_KEY"], expires_at: expiresAt } }
// The ask's answer names the preset's title, as the proxy process's openai preset titles it (proxy/internal/presets/llm.go).
const request: Answer = { status: 201, body: { request_id: "AAECAwQFBgcICQoLDA0ODw", expires_at: expiresAt, title: "OpenAI" } }

describe("the demo's CLI lines", () => {
  it.effect("scro key request openai asks, waits, and names the stored credential", () =>
    Effect.gen(function* () {
      const fake = yield* serveFakeKeyHost({
        request,
        requestResult: (n) => (n < 1 ? asked : answered),
        setupLines: [...githubLines, `export OPENAI_API_KEY=scro-${demoCredentialId}`],
      })
      const machine = keyMachine()
      const run = yield* driven(runCli({ url: fake.url, machine: machine.layer }, "key", "request", "openai"))
      assert.strictEqual(run.code, 0, [...run.out, ...run.err].join("\n"))
      const [askedLine, ipLine, ...storedLines] = run.out
      assert.match(askedLine ?? "", /^Asked the person for an OpenAI key\. /)
      assert.strictEqual(ipLine, ipFilterStep)
      const path = process.env.SCRO_DEMO_CLI_LINES
      if (path !== undefined) writeFileSync(path, `${JSON.stringify({ demoCredentialId, requestKey: { asked: [askedLine, ipLine], stored: storedLines } })}\n`)
    }).pipe(Effect.scoped),
  )
})
