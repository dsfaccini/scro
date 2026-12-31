/**
 * Real PostgreSQL 17 container E2E verification for named PostgreSQL operations.
 *
 * Boots a disposable TLS + scram-sha-256-only `postgres:17-alpine` container
 * on tmpfs, seeds `fixtures/pg-jobs-prod.sql`, checks role-separation negative
 * SQL probes, exercises `pgbroker` directly against the live Postgres server via
 * Go test harness (covering verified TLS, SCRAM-SHA-256, catalog digest drift,
 * preflight conflict, passkey-approved single-use retry, post-send drop
 * reconciliation & SCRO_OUTCOME_UNKNOWN, rogue plaintext downgrade rejection,
 * and SCRO_PROXY_PG_BROKER=off fail-closed behavior), and cleans up every
 * container and temp directory in `afterAll`.
 */
import { execFileSync, spawn, spawnSync } from "node:child_process"
import { createHash } from "node:crypto"
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { createServer } from "node:net"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { DatabaseSync } from "node:sqlite"
import { Schema } from "effect"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import * as vaultJs from "../../../proxy/internal/admin/assets/vault.js"
import { approveOnce, signPolicy, waitForNewApproval } from "./approver"
import { scroBinary } from "./paths"
import { Stack } from "./stack"
import { VaultActions } from "./vault-actions"

const fixtureDir = resolve(import.meta.dirname, "fixtures")
const repoRoot = resolve(import.meta.dirname, "../../..")

const hasDocker = () => {
  const res = spawnSync("docker", ["info"], { stdio: "ignore" })
  return res.status === 0
}

const getFreePort = () =>
  new Promise<number>((resolvePort, reject) => {
    const srv = createServer()
    srv.once("error", reject)
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address()
      srv.close(() => {
        if (addr !== null && typeof addr === "object") resolvePort(addr.port)
        else reject(new Error("failed to allocate free port"))
      })
    })
  })

describe.skipIf(!hasDocker())("named PostgreSQL 17 operations (real container E2E)", () => {
  let workDir = ""
  let containerName = ""
  let pgPort = 0
  let caPem = ""
  let caSha256 = ""
  let viewStatusSha = ""
  let viewReceiptsSha = ""
  let fnRetrySha = ""

  beforeAll(async () => {
    workDir = mkdtempSync(join(tmpdir(), "scro-pg17-e2e-"))
    containerName = `scro-pg17-e2e-${process.pid}-${Date.now()}`
    pgPort = await getFreePort()

    // Generate ephemeral Root CA + server cert with SAN=DNS:pg.test.local,IP:127.0.0.1.
    const caKey = join(workDir, "ca.key")
    const caCrt = join(workDir, "ca.crt")
    const srvKey = join(workDir, "server.key")
    const srvCsr = join(workDir, "server.csr")
    const srvCrt = join(workDir, "server.crt")
    const srvExt = join(workDir, "server.ext")

    execFileSync("openssl", [
      "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
      "-nodes", "-keyout", caKey, "-out", caCrt, "-days", "1", "-subj", "/CN=scro-pg-e2e-ca",
    ], { stdio: "ignore" })
    execFileSync("openssl", [
      "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
      "-nodes", "-keyout", srvKey, "-out", srvCsr, "-subj", "/CN=pg.test.local",
    ], { stdio: "ignore" })
    writeFileSync(srvExt, "subjectAltName=DNS:pg.test.local,IP:127.0.0.1\n")
    execFileSync("openssl", [
      "x509", "-req", "-in", srvCsr, "-CA", caCrt, "-CAkey", caKey, "-CAcreateserial",
      "-out", srvCrt, "-days", "1", "-extfile", srvExt,
    ], { stdio: "ignore" })
    // Postgres requires server.key owned by postgres (uid 70 in alpine) or 0644 in container mount copied inside.
    caPem = readFileSync(caCrt, "utf8")
    caSha256 = createHash("sha256").update(caPem).digest("hex")

    const pgHba = join(workDir, "pg_hba.conf")
    writeFileSync(
      pgHba,
      [
        "local all all trust",
        "hostssl all all 0.0.0.0/0 scram-sha-256",
        "hostssl all all ::/0 scram-sha-256",
        "hostnossl all all 0.0.0.0/0 reject",
        "hostnossl all all ::/0 reject",
        "",
      ].join("\n"),
      { mode: 0o644 },
    )
    const initSql = readFileSync(join(fixtureDir, "pg-jobs-prod.sql"), "utf8")
    writeFileSync(join(workDir, "init.sql"), initSql, { mode: 0o644 })

    execFileSync("docker", [
      "run", "-d", "--rm",
      "--name", containerName,
      "-p", `127.0.0.1:${pgPort}:5432`,
      "--tmpfs", "/var/lib/postgresql/data:rw,size=64m",
      "-e", "POSTGRES_DB=appdb",
      "-e", "POSTGRES_USER=postgres",
      "-e", "POSTGRES_PASSWORD=pg_admin_test_pw_only",
      "-e", "POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256",
      "-v", `${srvCrt}:/tmp/ssl/server.crt:ro`,
      "-v", `${srvKey}:/tmp/ssl/server.key:ro`,
      "-v", `${pgHba}:/tmp/ssl/pg_hba.conf:ro`,
      "-v", `${join(workDir, "init.sql")}:/docker-entrypoint-initdb.d/01-jobs.sql:ro`,
      "postgres:17-alpine",
      "sh", "-c",
      "cp /tmp/ssl/server.crt /tmp/server.crt && cp /tmp/ssl/server.key /tmp/server.key && cp /tmp/ssl/pg_hba.conf /tmp/pg_hba.conf && chown postgres:postgres /tmp/server.crt /tmp/server.key /tmp/pg_hba.conf && chmod 600 /tmp/server.key && exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/server.crt -c ssl_key_file=/tmp/server.key -c password_encryption=scram-sha-256 -c hba_file=/tmp/pg_hba.conf",
    ], { stdio: "ignore" })

    // Wait for Postgres readiness.
    const deadline = Date.now() + 30_000
    let ready = false
    while (Date.now() < deadline) {
      const check = spawnSync("docker", ["exec", containerName, "pg_isready", "-U", "postgres", "-d", "appdb"], { stdio: "ignore" })
      if (check.status === 0) {
        // Also ensure init SQL has completed and app_scro.retry_failed_job exists.
        const initCheck = spawnSync("docker", [
          "exec", containerName, "psql", "-U", "postgres", "-d", "appdb", "-tAc",
          "SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='app_scro' AND p.proname='retry_failed_job'",
        ], { encoding: "utf8" })
        if (initCheck.status === 0 && initCheck.stdout.trim() === "1") {
          ready = true
          break
        }
      }
      await new Promise((r) => setTimeout(r, 250))
    }
    expect(ready).toBe(true)

    const hashQuery = (sqlText: string) => {
      const out = execFileSync("docker", [
        "exec", containerName, "psql", "-U", "postgres", "-d", "appdb", "-tA", "-c", sqlText,
      ], { encoding: "utf8" }).replace(/\n$/, "")
      return createHash("sha256").update(out).digest("hex")
    }
    viewStatusSha = hashQuery(
      "SELECT pg_catalog.pg_get_viewdef(c.oid, true) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='app_scro' AND c.relname='v_jobs_status'",
    )
    viewReceiptsSha = hashQuery(
      "SELECT pg_catalog.pg_get_viewdef(c.oid, true) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='app_scro' AND c.relname='v_operation_receipts'",
    )
    fnRetrySha = hashQuery(
      "SELECT pg_catalog.pg_get_functiondef(pg_catalog.to_regprocedure('app_scro.retry_failed_job(text, bigint, bigint, text)'))",
    )
  }, 60_000)

  afterAll(() => {
    if (containerName !== "") {
      spawnSync("docker", ["rm", "-f", "-v", containerName], { stdio: "ignore" })
    }
    if (workDir !== "") {
      rmSync(workDir, { recursive: true, force: true })
    }
  })

  it("enforces role separation and blocks canary columns in PostgreSQL 17", () => {
    const readerDeniedJobs = spawnSync("docker", [
      "exec", "-e", "PGPASSWORD=reader_test_pw_only", containerName,
      "psql", "host=127.0.0.1 port=5432 dbname=appdb user=scro_jobs_reader sslmode=require",
      "-c", "SELECT payload_secret FROM app_core.jobs",
    ], { encoding: "utf8" })
    expect(readerDeniedJobs.status).not.toBe(0)

    const readerDeniedExec = spawnSync("docker", [
      "exec", "-e", "PGPASSWORD=reader_test_pw_only", containerName,
      "psql", "host=127.0.0.1 port=5432 dbname=appdb user=scro_jobs_reader sslmode=require",
      "-c", "SELECT * FROM app_scro.retry_failed_job('acme', 742, 2, 'idem_test_12345678')",
    ], { encoding: "utf8" })
    expect(readerDeniedExec.status).not.toBe(0)

    const readerDeniedSetRole = spawnSync("docker", [
      "exec", "-e", "PGPASSWORD=reader_test_pw_only", containerName,
      "psql", "host=127.0.0.1 port=5432 dbname=appdb user=scro_jobs_reader sslmode=require",
      "-c", "SET ROLE scro_jobs_retry_exec",
    ], { encoding: "utf8" })
    expect(readerDeniedSetRole.status).not.toBe(0)

    const execDeniedDirectTable = spawnSync("docker", [
      "exec", "-e", "PGPASSWORD=exec_test_pw_only", containerName,
      "psql", "host=127.0.0.1 port=5432 dbname=appdb user=scro_jobs_retry_exec sslmode=require",
      "-c", "UPDATE app_core.jobs SET state='queued'",
    ], { encoding: "utf8" })
    expect(execDeniedDirectTable.status).not.toBe(0)

    // Non-TLS connection is refused by pg_hba.conf hostnossl reject.
    const plaintextDenied = spawnSync("docker", [
      "exec", "-e", "PGPASSWORD=reader_test_pw_only", containerName,
      "psql", "host=127.0.0.1 port=5432 dbname=appdb user=scro_jobs_reader sslmode=disable",
      "-c", "SELECT 1",
    ], { encoding: "utf8" })
    expect(plaintextDenied.status).not.toBe(0)
  })

  it("runs pgbroker end-to-end against live TLS SCRAM-SHA-256 PostgreSQL 17", () => {
    const template = readFileSync(join(fixtureDir, "pg-jobs-prod.json"), "utf8")
    const targetJson = template
      .replaceAll('"port": 5432', `"port": ${pgPort}`)
      .replaceAll("__CA_PEM__", caPem.replaceAll("\n", "\\n"))
      .replaceAll("__CA_SHA256__", caSha256)
      .replaceAll("__VIEW_STATUS_SHA256__", viewStatusSha)
      .replaceAll("__VIEW_RECEIPTS_SHA256__", viewReceiptsSha)
      .replaceAll("__FN_RETRY_SHA256__", fnRetrySha)

    const targetFile = join(workDir, "jobs-prod.json")
    writeFileSync(targetFile, targetJson, { mode: 0o600 })

    // Run the Go live-container pgbroker verification harness against this disposable Postgres 17 instance.
    const res = spawnSync("go", [
      "-C", join(repoRoot, "proxy"),
      "test", "-v", "-tags=e2e",
      "./internal/pgbroker",
      "-run", "TestLivePostgres17EndToEnd",
    ], {
      env: {
        ...process.env,
        PATH: `${process.env["HOME"]}/.local/go/bin:${process.env["PATH"]}`,
        SCRO_E2E_PG_TARGET_FILE: targetFile,
        SCRO_E2E_PG_CONTAINER: containerName,
      },
      encoding: "utf8",
      timeout: 60_000,
    })
    expect(res.status, `${res.stdout}\n${res.stderr}`).toBe(0)
    expect(res.stdout).toContain("PASS: TestLivePostgres17EndToEnd")
  }, 60_000)

  it("drives full Stack.start multi-process E2E with real CLI, Vault passkey ceremonies, MCP stdio bridge, and default-off 503 check", async () => {
    // Reset seeded database state after prior tests so job 742 is fresh.
    execFileSync("docker", [
      "exec", containerName, "psql", "-U", "postgres", "-d", "appdb", "-c",
      "TRUNCATE app_core.job_outbox, app_core.operation_receipts; UPDATE app_core.jobs SET state = 'failed', attempt = 2, revision = 2 WHERE job_id = 742;",
    ], { stdio: "ignore" })
    // Restore original v_jobs_status view definition and recompute digest.
    execFileSync("docker", [
      "exec", containerName, "psql", "-U", "postgres", "-d", "appdb", "-c",
      "CREATE OR REPLACE VIEW app_scro.v_jobs_status AS SELECT tenant_id, job_id, state, attempt, max_attempts, revision FROM app_core.jobs;",
    ], { stdio: "ignore" })
    const restoredViewSha = createHash("sha256").update(
      execFileSync("docker", [
        "exec", containerName, "psql", "-U", "postgres", "-d", "appdb", "-tA", "-c",
        "SELECT pg_catalog.pg_get_viewdef(c.oid, true) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='app_scro' AND c.relname='v_jobs_status'",
      ], { encoding: "utf8" }).replace(/\n$/, ""),
    ).digest("hex")

    const stack = await Stack.start({ pgBroker: true })
    const offStack = await Stack.start({ pgBroker: false })
    try {
      const page = new VaultActions(stack)
      const vaultKey = await page.readVaultKey()
      const readPw = new TextEncoder().encode("reader_test_pw_only")
      const execPw = new TextEncoder().encode("exec_test_pw_only")
      const readCt = await vaultJs.sealCredential(vaultKey, "pg-jobs-prod-reader", readPw)
      const execCt = await vaultJs.sealCredential(vaultKey, "pg-jobs-prod-retry-exec", execPw)
      vaultKey.fill(0)
      readPw.fill(0)
      execPw.fill(0)

      await page.act(
        {
          kind: "credential.put",
          id: "pg-jobs-prod-reader",
          ciphertext_sha256: await vaultJs.sha256Hex(readCt),
          allow: [],
          deny: [],
          inject: [],
          gate: "pg",
          group: "",
          env: [],
          pg_principal: { db_user: "scro_jobs_reader", role_kind: "read" },
        },
        Schema.Unknown,
        { ciphertext: vaultJs.b64u(readCt) },
      )
      await page.act(
        {
          kind: "credential.put",
          id: "pg-jobs-prod-retry-exec",
          ciphertext_sha256: await vaultJs.sha256Hex(execCt),
          allow: [],
          deny: [],
          inject: [],
          gate: "pg",
          group: "",
          env: [],
          pg_principal: { db_user: "scro_jobs_retry_exec", role_kind: "exec" },
        },
        Schema.Unknown,
        { ciphertext: vaultJs.b64u(execCt) },
      )

      const tokenId = stack.agent.boot.token.slice("scro_".length, "scro_".length + 11)
      await page.act(
        {
          kind: "token.set_credentials",
          id: tokenId,
          credentials: [...stack.agent.boot.credential_ids, "pg-jobs-prod-reader", "pg-jobs-prod-retry-exec"],
        },
        Schema.Unknown,
      )

      const template = readFileSync(join(fixtureDir, "pg-jobs-prod.json"), "utf8")
      const manifestText = template
        .replaceAll('"port": 5432', `"port": ${pgPort}`)
        .replaceAll('"laptop-claude"', '"e2e-agent"')
        .replaceAll("__CA_PEM__", caPem.replaceAll("\n", "\\n"))
        .replaceAll("__CA_SHA256__", caSha256)
        .replaceAll("__VIEW_STATUS_SHA256__", restoredViewSha)
        .replaceAll("__VIEW_RECEIPTS_SHA256__", viewReceiptsSha)
        .replaceAll("__FN_RETRY_SHA256__", fnRetrySha)
      const manifestPath = join(workDir, "jobs-prod-stack.json")
      writeFileSync(manifestPath, manifestText, { mode: 0o600 })

      // Upload offer using real CLI `scro pg target put --file ... --json`.
      const cliOffer = await stack.agent.scro(["pg", "target", "put", "--file", manifestPath, "--json"])
      expect(cliOffer.code, `${cliOffer.stdout}\n${cliOffer.stderr}`).toBe(0)
      const OfferReceipt = Schema.fromJsonString(Schema.Struct({ offer_id: Schema.String, code: Schema.String, contract_sha256: Schema.String }))
      const receipt = Schema.decodeUnknownSync(OfferReceipt)(cliOffer.stdout)

      // Review offer on Vault and commit pg_target.put with real passkey assertion.
      const offerRes = await stack.browser.vault.call("GET", `/v1/pg-target-offers/${receipt.offer_id}`)
      expect(offerRes.status).toBe(200)
      const offerBody = await offerRes.text()
      const OfferView = Schema.fromJsonString(Schema.Struct({
        offer_id: Schema.String,
        contract_sha256: Schema.String,
        op_digests: Schema.Record(Schema.String, Schema.String),
        target: Schema.Unknown,
      }))
      const offerView = Schema.decodeUnknownSync(OfferView)(offerBody)
      await page.act(
        { kind: "pg_target.put", offer_id: offerView.offer_id, target: offerView.target },
        Schema.Unknown,
      )

      // Sign whole-version gate: "pg" policy version 1 from the enrolled target summary.
      const targetsRes = await stack.browser.vault.call("GET", "/v1/pg-targets")
      expect(targetsRes.status).toBe(200)
      const targetsBody = await targetsRes.text()
      const TargetsList = Schema.fromJsonString(Schema.Struct({
        pg_targets: Schema.Array(Schema.Struct({
          target_id: Schema.String,
          target_revision: Schema.Int,
          environment: Schema.String,
          endpoint: Schema.Struct({ host: Schema.String, port: Schema.Int, database: Schema.String }),
          tls_ca_sha256: Schema.String,
          contract_sha256: Schema.String,
          principals: Schema.Struct({
            read_credential_id: Schema.String,
            read_db_user: Schema.String,
            exec_credential_id: Schema.String,
            exec_db_user: Schema.String,
          }),
          operations: Schema.Array(Schema.Struct({
            operation_id: Schema.String,
            kind: Schema.Literals(["read", "mutation"]),
            op_sha256: Schema.String,
            sql_revision: Schema.String,
            expected_object_sha256: Schema.String,
          })),
        })),
      }))
      const summary = Schema.decodeUnknownSync(TargetsList)(targetsBody).pg_targets[0]
      expect(summary).toBeDefined()
      if (summary === undefined) throw new Error("missing enrolled pg target summary")
      await signPolicy(
        stack.browser,
        stack.phone,
        null,
        {
          targets: [
            {
              targetId: summary.target_id,
              targetRevision: summary.target_revision,
              environment: summary.environment,
              endpointHostPortDb: `${summary.endpoint.host}:${summary.endpoint.port}/${summary.endpoint.database}`,
              tlsCaSha256: summary.tls_ca_sha256,
              readCredentialId: summary.principals.read_credential_id,
              readDbUser: summary.principals.read_db_user,
              execCredentialId: summary.principals.exec_credential_id,
              execDbUser: summary.principals.exec_db_user,
              contractSha256: summary.contract_sha256,
              operations: summary.operations.map((op) => ({
                operationId: op.operation_id,
                kind: op.kind,
                opSha256: op.op_sha256,
                sqlRevision: op.sql_revision,
                expectedObjectSha256: op.expected_object_sha256,
                mode: op.kind === "read" ? "allow" : "ask",
              })),
            },
          ],
          rules: [],
          grantCaps: [],
        },
        { gate: "pg" },
      )

      // Spawn real credential-free stdio client `scro mcp wrap --name jobs-prod --url https://pg.scro.agent/mcp/jobs-prod`.
      const child = spawn(scroBinary, ["mcp", "wrap", "--name", "jobs-prod", "--url", "https://pg.scro.agent/mcp/jobs-prod"], {
        env: stack.agent.env,
        stdio: ["pipe", "pipe", "pipe"],
      })
      const responses: Array<string> = []
      const waiters: Array<() => void> = []
      let stdoutBuf = ""
      child.stdout.setEncoding("utf8")
      child.stdout.on("data", (chunk: string) => {
        stdoutBuf += chunk
        let idx = stdoutBuf.indexOf("\n")
        while (idx !== -1) {
          const line = stdoutBuf.slice(0, idx).trim()
          stdoutBuf = stdoutBuf.slice(idx + 1)
          if (line !== "") {
            responses.push(line)
            while (waiters.length > 0) waiters.shift()?.()
          }
          idx = stdoutBuf.indexOf("\n")
        }
      })
      const nextLine = async (count: number) => {
        while (responses.length < count) {
          await new Promise<void>((r) => waiters.push(r))
        }
        const item = responses[count - 1]
        if (item === undefined) throw new Error(`missing response line ${count}`)
        return item
      }
      const send = (obj: unknown) => {
        child.stdin.write(`${JSON.stringify(obj)}\n`)
      }

      send({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-11-25",
          capabilities: {
            "io.modelcontextprotocol/tasks": {},
            "io.modelcontextprotocol/actionable-denials": {},
          },
          clientInfo: { name: "pg-e2e", version: "1.0" },
        },
      })
      await nextLine(1)
      send({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} })
      const listLine = await nextLine(2)
      expect(listLine).toContain("job_status")
      expect(listLine).toContain("job_retry")

      send({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "job_status", arguments: { job_id: 742 } } })
      const statusLine = await nextLine(3)
      expect(statusLine).toContain('"state":"failed"')
      expect(statusLine).not.toContain("CANARY_")

      const seenApprovals = new Set<string>()
      send({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "job_retry", arguments: { job_id: 742, expected_revision: 2 } } })
      const pending = await waitForNewApproval(stack.browser, seenApprovals)
      // Approve via real VaultPage approval.begin / approval.finish (exercises GET /v1/requests/{request_id}).
      await approveOnce(stack.browser, stack.phone, pending.id)
      const retryLine = await nextLine(4)
      let finalLine = retryLine
      if (!retryLine.includes('"new_attempt":3')) {
        // If broker returned a SEP-2848 deferred task instead of holding to completion, poll tasks/get.
        expect(retryLine).toContain(pending.id)
        send({ jsonrpc: "2.0", id: 5, method: "tasks/get", params: { taskId: pending.id } })
        finalLine = await nextLine(5)
      }
      expect(finalLine).toContain('"new_attempt":3')
      expect(finalLine).toContain('"new_revision":3')
      child.stdin.end()
      await new Promise<void>((r) => child.once("close", () => r()))

      // Assert exactly 1 outbox row in postgres:17-alpine.
      const outboxCount = execFileSync("docker", [
        "exec", containerName, "psql", "-U", "postgres", "-d", "appdb", "-tAc", "SELECT count(*) FROM app_core.job_outbox",
      ], { encoding: "utf8" }).trim()
      expect(outboxCount).toBe("1")

      // Assert History -> Executions and Audit log record decision & outcome separately.
      const execs = await stack.browser.get("/api/history/executions", Schema.Struct({
        items: Schema.Array(Schema.Struct({ operationId: Schema.String, state: Schema.String })),
      }))
      expect(execs.items.some((x) => x.operationId === "job.status" && x.state === "succeeded")).toBe(true)
      expect(execs.items.some((x) => x.operationId === "job.retry" && x.state === "succeeded")).toBe(true)
      const audit = await stack.browser.get("/api/audit", Schema.Struct({
        entries: Schema.Array(Schema.Struct({ kind: Schema.String })),
      }))
      expect(audit.entries.some((x) => x.kind === "action.outcome")).toBe(true)

      // Assert zero DB password or canary leaks in temp HOME, logs, or SQLite.
      const proxyLog = readFileSync(join(stack.dir, "proxy.log"), "utf8")
      const gateLog = readFileSync(join(stack.dir, "gate.log"), "utf8")
      for (const secret of ["reader_test_pw_only", "exec_test_pw_only", "CANARY_"]) {
        expect(proxyLog).not.toContain(secret)
        expect(gateLog).not.toContain(secret)
      }
      const db = new DatabaseSync(join(stack.dir, "scro.db"), { readOnly: true })
      const execDump = JSON.stringify(db.prepare("SELECT * FROM action_executions").all())
      const auditDump = JSON.stringify(db.prepare("SELECT * FROM audit").all())
      db.close()
      for (const secret of ["reader_test_pw_only", "exec_test_pw_only", "CANARY_"]) {
        expect(execDump).not.toContain(secret)
        expect(auditDump).not.toContain(secret)
      }

      // Measure scro-proxy-test VmRSS on Linux.
      const pidPath = join(stack.dir, "proxy.pid")
      if (existsSync(pidPath)) {
        const proxyPid = readFileSync(pidPath, "utf8").trim()
        const statusPath = `/proc/${proxyPid}/status`
        if (existsSync(statusPath)) {
          const vmRssLine = readFileSync(statusPath, "utf8").split("\n").find((l) => l.startsWith("VmRSS:"))
          if (vmRssLine !== undefined) {
            console.log(`Measured scro-proxy-test ${vmRssLine}`)
          }
        }
      }

      // Default-off stack (SCRO_PROXY_PG_BROKER=off) must refuse pg.scro.agent fail-closed (503 SCRO_PG_UNAVAILABLE).
      const offChild = spawn(scroBinary, ["mcp", "wrap", "--name", "jobs-prod", "--url", "https://pg.scro.agent/mcp/jobs-prod"], {
        env: offStack.agent.env,
        stdio: ["pipe", "pipe", "pipe"],
      })
      let offOut = ""
      offChild.stdout.setEncoding("utf8")
      offChild.stdout.on("data", (chunk: string) => {
        offOut += chunk
      })
      offChild.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} })}\n`)
      offChild.stdin.end()
      await new Promise<void>((r) => offChild.once("close", () => r()))
      expect(offOut).toContain("SCRO_PG_UNAVAILABLE")
      expect(offOut).toContain("SCRO_PROXY_PG_BROKER=off")
    } finally {
      await stack.stop(false)
      await offStack.stop(false)
    }
  }, 180_000)
})
