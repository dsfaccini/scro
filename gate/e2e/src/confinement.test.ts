/**
 * Cross-process end-to-end test for opt-in local confinement (`--confinement=sandbox`):
 *
 *   scro run --confinement=sandbox (real bwrap on Linux / sandbox-exec on macOS)
 *     -> real `gh` + nested managed-shim `scro run -- gh`
 *     -> real `startForwarderServer` -> real `scro-proxy` -> real `gate` -> `FakeGitHub`
 *
 * Verifies gated request completion, zero `~/.config/scro/env` visibility inside
 * the sandbox, and clean session/lease teardown on exit.
 */
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir, userInfo } from "node:os"
import { join } from "node:path"
import { Effect, Layer, Schema } from "effect"
import { TestConsole } from "effect/testing"
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest"
import * as vaultPage from "../../../proxy/internal/admin/assets/vault.js"
import { makeProxyEnrollFetch, openMachineOffer, waitForMachineOffer } from "../../apps/cli/src/forwarder/enroll"
import { createMachineKey, writeMachineKeyFile } from "../../apps/cli/src/forwarder/keys"
import { type RunningForwarder, startForwarderServer } from "../../apps/cli/src/forwarder/server"
import { listForwarderSessions, type ForwarderEndpoint } from "../../apps/cli/src/forwarder/session-client"
import { hashForwarderSecret, newForwarderSecret } from "../../apps/cli/src/forwarder/store"
import { AgentMachine } from "../../apps/cli/src/intake/source"
import { runWithEnvFile, SelfCommand } from "../../apps/cli/src/run"
import { pullRequests, repo } from "./fake-github/world"
import { githubCredentialId, Stack } from "./stack"
import { VaultActions } from "./vault-actions"

const MachineOffersReply = Schema.Struct({
  offers: Schema.Array(
    Schema.Struct({
      offer_id: Schema.String,
      agent_id: Schema.String,
      public_key: Schema.String,
      key_tier: Schema.String,
      secret_sha256: Schema.String,
      replace_token_id: Schema.optionalKey(Schema.String),
    }),
  ),
})

const MintReply = Schema.Struct({
  id: Schema.String,
  agent_id: Schema.String,
  key_tier: Schema.optionalKey(Schema.String),
})

let stack: Stack
let forwarder: RunningForwarder | undefined
let fwStoreDir: string | undefined
let sandboxHome: string | undefined
let sandboxWork: string | undefined
let failed = false

beforeAll(async () => {
  stack = await Stack.start()
})

afterEach((context) => {
  if (context.task.result?.state !== "fail") return
  failed = true
  console.error(`scratch directory: ${stack.dir}\n${stack.logTail()}`)
})

afterAll(async () => {
  await forwarder?.close()
  if (fwStoreDir !== undefined) rmSync(fwStoreDir, { recursive: true, force: true })
  if (sandboxHome !== undefined) rmSync(sandboxHome, { recursive: true, force: true })
  if (sandboxWork !== undefined) rmSync(sandboxWork, { recursive: true, force: true })
  await stack?.stop(failed || process.env["E2E_KEEP"] === "1")
})

describe("local confinement end-to-end", () => {
  it("runs real gh and nested scro run -- gh inside sandbox with hidden env and clean teardown", async () => {
    const proxyPort = Number(new URL(stack.agent.boot.https_proxy).port)
    expect(proxyPort).toBeGreaterThan(0)
    const caPem = readFileSync(stack.agent.boot.ca_pem_path, "utf8")

    // Enroll a key-bound machine token through :8080.
    const created = await createMachineKey({ forceSoftware: true })
    const proxyEnrollFetch = makeProxyEnrollFetch({ proxyHost: "127.0.0.1", proxyPort, caPem })
    const offer = await openMachineOffer({
      agentId: "conf-e2e",
      signer: created.signer,
      fetchFn: proxyEnrollFetch,
    })
    const vault = new VaultActions(stack)
    const waiting = await vault.call("GET", "/v1/machine-offers", MachineOffersReply)
    const listed = waiting.offers.find((o) => o.offer_id === offer.offerId)
    expect(listed).toBeDefined()
    if (listed === undefined) return
    await vaultPage.machineOfferCode(
      vaultPage.fromB64u(listed.offer_id),
      vaultPage.fromB64u(listed.public_key),
      vaultPage.fromB64u(listed.secret_sha256),
      listed.replace_token_id ?? "",
    )
    const mintedToken = await vault.act(
      {
        kind: "token.mint",
        agent_id: "conf-e2e",
        credentials: [githubCredentialId],
        ttl_s: 3600,
        source_cidrs: [],
        offer: listed.offer_id,
        public_key: listed.public_key,
        key_tier: listed.key_tier,
        secret_sha256: listed.secret_sha256,
      },
      MintReply,
    )
    const admitted = await waitForMachineOffer({
      offer,
      pollIntervalMs: 10,
      timeoutMs: 10_000,
      fetchFn: proxyEnrollFetch,
      sleepFn: async () => undefined,
    })

    // Start local forwarder backed by the enrolled key.
    fwStoreDir = mkdtempSync(join(tmpdir(), "scro-conf-e2e-fw-"))
    const fwSecret = newForwarderSecret()
    await Effect.runPromise(writeMachineKeyFile(fwStoreDir, "conf-e2e", created.file))
    writeFileSync(
      join(fwStoreDir, "conf-e2e.json"),
      JSON.stringify({
        agent_id: "conf-e2e",
        proxy_host: "127.0.0.1",
        proxy_port: proxyPort,
        token: admitted.token,
        ca_pem: caPem,
        secret_sha256: hashForwarderSecret(fwSecret),
        user: userInfo().username,
        key_tier: "forwarder",
        key_file: "conf-e2e.key",
        public_key: created.signer.publicKeyB64Url,
        token_id: mintedToken.id,
      }),
      { mode: 0o600 },
    )
    forwarder = await startForwarderServer({
      port: 0,
      storeDir: fwStoreDir,
      ipv4Only: true,
      lookupPeerUid: async () => undefined,
    })

    const rootEndpoint: ForwarderEndpoint = {
      host: "127.0.0.1",
      port: forwarder.port,
      agentId: "conf-e2e",
      secret: fwSecret,
      isSession: false,
    }

    // Prepare isolated temp HOME and workspace.
    sandboxHome = mkdtempSync(join(tmpdir(), "scro-conf-e2e-home-"))
    sandboxWork = mkdtempSync(join(tmpdir(), "scro-conf-e2e-work-"))
    const scroDir = join(sandboxHome, ".config", "scro")
    mkdirSync(scroDir, { recursive: true, mode: 0o700 })
    writeFileSync(join(scroDir, "ca.pem"), caPem, { mode: 0o644 })
    const ghPlaceholder = stack.agent.env["GH_TOKEN"] ?? "scro-github-test"
    writeFileSync(
      join(scroDir, "env"),
      [
        `export HTTPS_PROXY=http://conf-e2e:${fwSecret}@localhost:${forwarder.port}`,
        'export SSL_CERT_FILE="$HOME/.config/scro/ca-bundle.pem"',
        'export REQUESTS_CA_BUNDLE="$SSL_CERT_FILE"',
        'export NODE_EXTRA_CA_CERTS="$HOME/.config/scro/ca.pem"',
        `export GH_TOKEN=${ghPlaceholder}`,
        `export GITHUB_TOKEN=${ghPlaceholder}`,
        "",
      ].join("\n"),
      { mode: 0o600 },
    )

    const outJson = join(sandboxWork, "result.json")
    const cliBin = join(process.cwd(), "apps", "cli", "src", "bin.ts")
    const targetPr = pullRequests.comment
    const innerScript = [
      'const fs = require("node:fs")',
      'const cp = require("node:child_process")',
      `const envPath = ${JSON.stringify(join(scroDir, "env"))}`,
      `const outJson = ${JSON.stringify(outJson)}`,
      `const cliBin = ${JSON.stringify(cliBin)}`,
      `const prNum = ${JSON.stringify(String(targetPr.number))}`,
      `const repo = ${JSON.stringify(repo)}`,
      'const envVisible = fs.existsSync(envPath)',
      'const ghOut = cp.execFileSync("gh", ["pr", "view", prNum, "-R", repo, "--json", "number"], { encoding: "utf8" })',
      'const nestedOut = cp.execFileSync("bun", [cliBin, "run", "--", "gh", "pr", "view", prNum, "-R", repo, "--json", "number"], { encoding: "utf8" })',
      'const escapeRes = cp.spawnSync("bun", [cliBin, "run", "--confinement=none", "--", "/usr/bin/true"], { encoding: "utf8" })',
      'fs.writeFileSync(outJson, JSON.stringify({ envVisible, ghOut, nestedOut, escapeStatus: escapeRes.status, escapeErr: escapeRes.stderr }))',
    ].join("\n")

    const { runOutcome, errorLines } = await Effect.runPromise(
      Effect.gen(function* () {
        const outcome = yield* runWithEnvFile([process.execPath, "-e", innerScript], undefined, "conf-e2e-run", {
          confinement: "sandbox",
        })
        const errors = (yield* TestConsole.errorLines).map(String)
        return { runOutcome: outcome, errorLines: errors }
      }).pipe(
        Effect.provide(
          Layer.succeed(AgentMachine, {
            home: sandboxHome,
            cwd: sandboxWork,
            etc: "/etc",
            env: {
              ...stack.agent.env,
              HOME: sandboxHome,
              PATH: `${process.env["PATH"] ?? "/usr/bin:/bin"}`,
            },
          }),
        ),
        Effect.provideService(SelfCommand, SelfCommand.of({ argv: ["bun", "--config=/dev/null", "--no-env-file", cliBin] })),
        Effect.provide(TestConsole.layer),
      ),
    )
    expect(runOutcome).toEqual({ _tag: "Exited", code: 0 })
    expect(errorLines.join("\n")).not.toMatch(/init-forks|Expected worker/)
    expect(existsSync(outJson)).toBe(true)

    const result = JSON.parse(readFileSync(outJson, "utf8"))
    expect(result.envVisible).toBe(false)
    expect(JSON.parse(result.ghOut).number).toBe(targetPr.number)
    expect(JSON.parse(result.nestedOut).number).toBe(targetPr.number)
    expect(result.escapeStatus).not.toBe(0)
    expect(result.escapeErr).toContain("cannot disable confinement")

    // Session must be ended cleanly on exit.
    const activeSessions = await listForwarderSessions(rootEndpoint)
    expect(activeSessions.sessions.length).toBe(0)
  }, 90_000)
})
