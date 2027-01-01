/**
 * Packaged Node 24 host-admin operator CLI for authorizing a one-time staged
 * start-over transition (`from_vault_id -> to_vault_id`) in `gate.db`, outside
 * the wiped Proxy volume (`proxy/docs/deploy.md` §5, `proxy/docs/seam.md` §7).
 *
 * Uses only Node 24 built-ins (`node:sqlite`) so it runs directly inside the
 * packaged `scro-gate` Docker image (`node:24-slim`) via:
 *   sudo scro-host compose exec gate node scripts/authorize-staged-start-over.mjs --show-current
 *   sudo scro-host compose exec gate node scripts/authorize-staged-start-over.mjs --from <vaultA> --to <vaultB>
 */
import { createHash } from "node:crypto"
import { DatabaseSync } from "node:sqlite"

const VAULT_ID_HEX = /^[0-9a-f]{64}$/
const AUDIT_CHAIN_GENESIS = "genesis"

const canonicalJson = (value) => {
  if (value === null || typeof value !== "object") return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJson(item)).join(",")}]`
  const keys = Object.keys(value).sort()
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`
}

const parseArgs = (argv) => {
  let showCurrent = false
  let fromVaultId
  let toVaultId
  let dbPath
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    const next = argv[i + 1]
    if (arg === "--show-current") {
      showCurrent = true
    } else if (arg === "--from" && next !== undefined) {
      fromVaultId = next
      i += 1
    } else if (arg === "--to" && next !== undefined) {
      toVaultId = next
      i += 1
    } else if (arg === "--db" && next !== undefined) {
      dbPath = next
      i += 1
    } else {
      return undefined
    }
  }
  if (showCurrent) return { mode: "show-current", dbPath }
  if (fromVaultId === undefined || toVaultId === undefined) return undefined
  return { mode: "authorize", fromVaultId, toVaultId, dbPath }
}

const main = () => {
  const parsed = parseArgs(process.argv.slice(2))
  if (parsed === undefined) {
    console.error(
      "usage:\n" +
        "  authorize-staged-start-over.mjs --show-current [--db <path>]\n" +
        "  authorize-staged-start-over.mjs --from <vaultA> --to <vaultB> [--db <path>]",
    )
    process.exitCode = 1
    return
  }
  const dbPath = parsed.dbPath ?? process.env.SCRO_GATE_DATABASE ?? process.env.SCRO_GATE_DB ?? process.env.SCRO_DB_PATH
  if (dbPath === undefined || dbPath.length === 0) {
    console.error("error: --db or SCRO_GATE_DATABASE must be set to the gate.db path")
    process.exitCode = 1
    return
  }

  const db = new DatabaseSync(dbPath)
  try {
    db.exec("PRAGMA busy_timeout = 5000")
    if (parsed.mode === "show-current") {
      const meta = db
        .prepare(
          "SELECT vault_id, enforcement_mode, enforcement_generation, pending_reconcile_vault_id, pending_reconcile_generation FROM gate_meta WHERE id = 1",
        )
        .get()
      const wm = db
        .prepare(
          "SELECT vault_id, enforcement_generation, legacy_authority_observed, blocks_applied_rev, blocks_observed_rev FROM poll_watermark WHERE id = 1",
        )
        .get()
      const pending = db
        .prepare(
          "SELECT from_vault_id, to_vault_id, authorized_at FROM staged_start_over_authorizations WHERE consumed_at IS NULL ORDER BY id DESC LIMIT 1",
        )
        .get()
      console.log(
        JSON.stringify({
          ok: true,
          gate_meta: meta ?? null,
          poll_watermark: wm ?? null,
          pending_authorization: pending ?? null,
        }),
      )
      return
    }

    const fromVaultId = parsed.fromVaultId.trim().toLowerCase()
    const toVaultId = parsed.toVaultId.trim().toLowerCase()
    if (!VAULT_ID_HEX.test(fromVaultId) || !VAULT_ID_HEX.test(toVaultId)) {
      console.error("error (invalid_vault_id): Both --from and --to must be 64-character lowercase hex SHA-256 vault IDs.")
      process.exitCode = 1
      return
    }
    if (fromVaultId === toVaultId) {
      console.error("error (same_vault_id): --from and --to must be distinct.")
      process.exitCode = 1
      return
    }

    const now = Date.now()
    db.exec("BEGIN IMMEDIATE")
    try {
      const meta = db
        .prepare(
          "SELECT vault_id, enforcement_mode, enforcement_generation, pending_reconcile_vault_id, pending_reconcile_generation, pending_initial_setup_genesis, initial_genesis_fence_witness FROM gate_meta WHERE id = 1",
        )
        .get()
      if (meta === undefined) {
        db.exec("ROLLBACK")
        console.error("error (not_staged_versioned_vault): Gate gate_meta singleton row is missing.")
        process.exitCode = 1
        return
      }
      const mode = meta.enforcement_mode
      const metaVaultId = meta.vault_id ?? null
      const metaGen = Number(meta.enforcement_generation)
      const pendingVault = meta.pending_reconcile_vault_id ?? null
      const pendingGen = Number(meta.pending_reconcile_generation)
      const pendingInitialGenesis = Number(meta.pending_initial_setup_genesis ?? 0)
      const initialGenesisWitness = meta.initial_genesis_fence_witness ?? null
      if (
        (mode !== "staged" && mode !== "uninitialized") ||
        metaGen !== 0 ||
        pendingVault !== null ||
        pendingGen !== 0 ||
        pendingInitialGenesis !== 0 ||
        initialGenesisWitness !== null
      ) {
        db.exec("ROLLBACK")
        console.error(
          `error (not_staged_versioned_vault): Gate is not in pre-enforcement staged mode (mode=${mode}, gen=${metaGen}).`,
        )
        process.exitCode = 1
        return
      }
      if (metaVaultId !== null && metaVaultId !== fromVaultId) {
        db.exec("ROLLBACK")
        console.error(`error (vault_id_mismatch): Bound staged Vault ID (${metaVaultId}) does not match --from (${fromVaultId}).`)
        process.exitCode = 1
        return
      }

      const wm = db
        .prepare(
          "SELECT vault_id, enforcement_generation, legacy_authority_observed, blocks_applied_rev, blocks_observed_rev FROM poll_watermark WHERE id = 1",
        )
        .get()
      if (
        wm === undefined ||
        Number(wm.enforcement_generation) !== 0 ||
        Number(wm.legacy_authority_observed) !== 1 ||
        typeof wm.vault_id !== "string" ||
        (wm.blocks_applied_rev === null && wm.blocks_observed_rev === null)
      ) {
        db.exec("ROLLBACK")
        console.error("error (not_staged_versioned_vault): Gate does not currently hold a blocks_rev-versioned staged Vault.")
        process.exitCode = 1
        return
      }
      if (wm.vault_id !== fromVaultId) {
        db.exec("ROLLBACK")
        console.error(`error (vault_id_mismatch): Accepted staged Vault ID (${wm.vault_id}) does not match --from (${fromVaultId}).`)
        process.exitCode = 1
        return
      }

      const existing = db
        .prepare("SELECT id, consumed_at FROM staged_start_over_authorizations WHERE from_vault_id = ? AND to_vault_id = ?")
        .get(fromVaultId, toVaultId)
      if (existing !== undefined) {
        if (existing.consumed_at !== null) {
          db.exec("ROLLBACK")
          console.error(`error (already_consumed): Staged start-over authorization ${fromVaultId} -> ${toVaultId} was already consumed.`)
          process.exitCode = 1
          return
        }
        db.prepare("UPDATE staged_start_over_authorizations SET authorized_at = ? WHERE id = ? AND consumed_at IS NULL").run(
          now,
          existing.id,
        )
      } else {
        db.prepare("DELETE FROM staged_start_over_authorizations WHERE from_vault_id = ? AND consumed_at IS NULL").run(
          fromVaultId,
        )
        db.prepare(
          "INSERT INTO staged_start_over_authorizations (from_vault_id, to_vault_id, authorized_at, consumed_at) VALUES (?, ?, ?, NULL)",
        ).run(fromVaultId, toVaultId, now)
      }

      const detail = canonicalJson({ fromVaultId, toVaultId })
      const auditCols = new Set(db.prepare("PRAGMA table_info(audit)").all().map((c) => c.name))
      if (auditCols.has("seq") && auditCols.has("prev_hash") && auditCols.has("entry_hash")) {
        const tip = db
          .prepare("SELECT seq, entry_hash FROM audit WHERE seq IS NOT NULL ORDER BY seq DESC LIMIT 1")
          .get()
        const seq = tip === undefined ? 1 : Number(tip.seq) + 1
        const prevHash = tip === undefined ? AUDIT_CHAIN_GENESIS : String(tip.entry_hash)
        const entryHash = createHash("sha256")
          .update(
            canonicalJson({
              seq,
              prev_hash: prevHash,
              at: now,
              kind: "vault.start_over_authorize",
              gate: null,
              agent_id: null,
              approval_id: null,
              grant_id: null,
              passkey_id: null,
              detail,
              signature: null,
              signer_key: null,
              principal_id: null,
              workspace_id: null,
              actor_json: null,
            }),
          )
          .digest("hex")
        db.prepare(
          "INSERT INTO audit (at, kind, data, seq, prev_hash, entry_hash, principal_id, workspace_id, actor_json) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, NULL)",
        ).run(now, "vault.start_over_authorize", detail, seq, prevHash, entryHash)
      } else {
        db.prepare("INSERT INTO audit (at, kind, data) VALUES (?, ?, ?)").run(
          now,
          "vault.start_over_authorize",
          detail,
        )
      }
      db.exec("COMMIT")
      console.log(
        JSON.stringify({
          ok: true,
          from_vault_id: fromVaultId,
          to_vault_id: toVaultId,
          authorized_at: now,
        }),
      )
    } catch (err) {
      try {
        db.exec("ROLLBACK")
      } catch {
        // ignore rollback error
      }
      throw err
    }
  } finally {
    db.close()
  }
}

main()
