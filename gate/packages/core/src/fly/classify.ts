/**
 * The Fly gate's classifier (`docs/design/fly.md` §6.2 to §6.4): one
 * authorize call to its route (`read.ts`), its row (`operation-actions.ts`),
 * the split its row names, and the targets, findings and lookups the request
 * shows. Pure: what a lookup would tell is a lookup the call still needs.
 *
 * - **Targets** come from the path, the query and, where a row reads it, the
 *   body: `app_name` and `org_slug`, a Machine, volume, secret, certificate
 *   or Postgres cluster as the resource; a build's or release's `app_name`.
 * - **Splits:** `show_secrets` other than `false` reads the values,
 *   `secret.read`; a volume destroy waits for the `volume` lookup, which
 *   makes it `store.destroy` when the volume's snapshots are off; an app
 *   delete waits for the `app-volumes` lookup, which makes it
 *   `store.destroy` when the app holds a volume.
 * - **Bodies** are read only where a row reads a member, as strict JSON. A
 *   body cut at 64 KiB leaves what it would name unknown on a row that asks,
 *   with the finding `body-not-read`; a GraphQL document cut there is
 *   `Unclassified`.
 * - **Stream routes** (§7): a call whose body the proxy process streams is
 *   classified only on a row that is one; on any other it is refused.
 */
import { Result } from "effect"
import { authorizeRequestBody, bodyPreviewLimitOf, formatBodyPreviewLimit } from "../authorize-request"
import type { ClassifiedCall, Unclassified } from "../gate-module"
import { isJsonObject, type JsonValue, parseStrictJson } from "../github/classify/json"
import type { FlyActionName } from "./actions"
import { appDeleteTargets, checkedName, type FlyAction, flyAction, type FlyFinding, type FlyLookup, targetsFor, type Targets } from "./classified"
import { readFlyGraphql } from "./graphql"
import { machinesRows } from "./operation-actions"
import { caught, type FlyCall, type FlyMatch, readFlyRequest, refuse } from "./read"

export { type FlyAction, type FlyFinding, type FlyLookup, type FlyTargetKind, flyTargetKinds } from "./classified"
export type { FlyCall } from "./read"

export interface FlyClassification extends ClassifiedCall<FlyAction> {
  readonly findings: ReadonlyArray<FlyFinding>
  /** Every action's lookups, each once. */
  readonly lookups: ReadonlyArray<FlyLookup>
  readonly unshown?: ReadonlyArray<string>
}

/** The body as strict JSON, or `undefined` when there is none or the cut hides its end. */
const jsonBody = (call: FlyCall): JsonValue | undefined => {
  const bytes = authorizeRequestBody(call)
  if (bytes.length === 0 || call.body_truncated) return undefined
  const parsed = parseStrictJson(bytes)
  return Result.isSuccess(parsed) ? parsed.success : refuse("bad-json", "a body that is not strict JSON")
}

const member = (body: JsonValue | undefined, name: string): JsonValue | undefined => (isJsonObject(body) && Object.hasOwn(body, name) ? body[name] : undefined)

const stringMember = (body: JsonValue | undefined, name: string): string | undefined => {
  const v = member(body, name)
  return typeof v === "string" && v !== "" ? v : undefined
}

/** The resource a Machines API path names, its most specific collection first. */
const machinesResource = (params: Readonly<Record<string, string>>): string | undefined => {
  const kinds: ReadonlyArray<readonly [string, string]> = [
    ["machine_id", "machine"],
    ["volume_id", "volume"],
    ["secret_name", "secret"],
    ["hostname", "certificate"],
    ["postgres_cluster_id", "cluster"],
  ]
  for (const [param, kind] of kinds) {
    const v = params[param]
    if (v !== undefined) return `${kind}/${checkedName(v, param)}`
  }
  return undefined
}

const commandText = (body: JsonValue | undefined): string | undefined => {
  const command = member(body, "command")
  if (Array.isArray(command)) return command.map((c) => (typeof c === "string" ? c : JSON.stringify(c))).join(" ")
  return stringMember(body, "cmd")
}

const classifyMachines = (call: FlyCall, request: ReturnType<typeof readFlyRequest>, m: Extract<FlyMatch, { readonly kind: "machines" }>): FlyClassification => {
  const op = m.operation
  const row = machinesRows[op.id]
  const findings: Array<FlyFinding> = []
  const fallback: FlyActionName = op.method === "GET" ? ((op.secretMembers ?? []).length > 0 ? "secret.read" : "read") : "write.other"
  let action: FlyActionName = row?.action ?? fallback
  if (row?.split === "show-secrets") {
    const show = request.query.get("show_secrets")
    if (show !== undefined && show !== "false") action = "secret.read"
  }
  const readsBody = op.id === "Apps_create" || op.id === "Machines_exec" || op.id === "Machines_create" || op.id === "Machines_update"
  const body = readsBody ? jsonBody(call) : undefined
  if (readsBody && call.body_truncated) findings.push({ kind: "body-not-read" })
  const appParam = m.params["app_name"]
  const app = appParam !== undefined ? checkedName(appParam, "app_name") : op.id === "Apps_create" ? stringMember(body, "name") : undefined
  const orgParam = m.params["org_slug"] ?? request.query.get("org_slug") ?? (op.id === "Apps_create" ? stringMember(body, "org_slug") : undefined)
  const org = orgParam === undefined ? undefined : checkedName(orgParam, "org_slug")
  if (op.id === "Machines_exec") {
    const command = commandText(body)
    if (command !== undefined) findings.push({ kind: "exec-command", command })
  }
  if (op.id === "Machines_create" || op.id === "Machines_update") {
    const image = stringMember(member(body, "config"), "image")
    if (image !== undefined) findings.push({ kind: "image", image })
  }
  if (action === "app.delete") findings.push({ kind: "app-snapshots" })
  const resource = machinesResource(m.params)
  const base: Targets = targetsFor(action, {
    ...(org === undefined ? {} : { org }),
    ...(app === undefined ? {} : { app }),
    ...(resource === undefined ? {} : { resource }),
  })
  const volumeId = m.params["volume_id"]
  const targets: Targets =
    row?.split === "volume-snapshots" && app !== undefined && volumeId !== undefined
      ? {
          ...base,
          unresolved: [...base.unresolved, "snapshots"],
          lookups: [...base.lookups, { kind: "volume", app, volumeId: checkedName(volumeId, "volume_id") }],
        }
      : action === "app.delete"
        ? appDeleteTargets(base)
        : base
  return done(request.url, [flyAction(action, op.id, targets)], findings)
}

const classifyRest = (call: FlyCall, request: ReturnType<typeof readFlyRequest>, m: Extract<FlyMatch, { readonly kind: "rest" }>): FlyClassification => {
  const row = m.row
  const findings: Array<FlyFinding> = []
  const readsBody = row.id === "scro:build-create" || row.id === "scro:build-finish" || row.id === "scro:release-create"
  const body = readsBody ? jsonBody(call) : undefined
  if (readsBody && call.body_truncated) findings.push({ kind: "body-not-read" })
  const appValue = m.params["app"] ?? stringMember(body, "app_name")
  const app = appValue === undefined ? undefined : checkedName(appValue, "app")
  const org = m.params["org"] === undefined ? undefined : checkedName(m.params["org"], "org")
  const cluster = m.params["cluster"]
  const release = m.params["release"]
  const resource = cluster !== undefined ? `cluster/${checkedName(cluster, "cluster")}` : release !== undefined ? `release/${checkedName(release, "release")}` : undefined
  const image = row.id === "scro:release-create" ? stringMember(body, "image") : undefined
  if (image !== undefined) findings.push({ kind: "image", image })
  const action = row.id === "scro:release-update" && recordsReleaseStatus(call) ? "machine.lease" : row.action
  const targets = targetsFor(action, {
    ...(org === undefined ? {} : { org }),
    ...(app === undefined ? {} : { app }),
    ...(resource === undefined ? {} : { resource }),
    // A build or release whose body the cut hides names an app no one can read.
    ...(readsBody && app === undefined ? { orgUnknown: true } : {}),
  })
  const withApp: Targets = readsBody && app === undefined ? { ...targets, app: undefined, unknown: [...targets.unknown, "app"] } : targets
  return done(request.url, [flyAction(action, row.id, withApp)], findings)
}

/**
 * Whether a release update only records a deploy's progress: a whole body of
 * `status` and `metadata` alone, as `uiex` `UpdateRelease` sends it. It names
 * the release, not its app, so as `machine.write` no grant could cover it and
 * every deploy would ask once per update; any other body stays
 * `machine.write`.
 */
const recordsReleaseStatus = (call: FlyCall): boolean => {
  const body = jsonBody(call)
  return isJsonObject(body) && typeof body["status"] === "string" && Object.keys(body).every((k) => k === "status" || k === "metadata")
}

const classifyRegistry = (call: FlyCall, request: ReturnType<typeof readFlyRequest>, m: Extract<FlyMatch, { readonly kind: "registry" }>): FlyClassification => {
  const row = m.row
  const appParam = m.params["app"]
  const app = appParam === undefined ? undefined : checkedName(appParam, "app")
  const reference = m.params["reference"] ?? m.params["digest"]
  const resource = reference === undefined ? undefined : `image/${checkedName(reference, "reference")}`
  const targets = targetsFor(row.action, { ...(app === undefined ? {} : { app }), ...(resource === undefined ? {} : { resource }) })
  return done(request.url, [flyAction(row.action, row.id, targets, row.streamed === true && call.body_streamed === true ? { streamed: true } : {})], [])
}

const done = (url: string, actions: ReadonlyArray<FlyAction>, findings: ReadonlyArray<FlyFinding>): FlyClassification => {
  const lookups: Array<FlyLookup> = []
  const seen = new Set<string>()
  for (const a of actions)
    for (const l of a.lookups) {
      const key = JSON.stringify(l)
      if (!seen.has(key)) {
        seen.add(key)
        lookups.push(l)
      }
    }
  return { url, actions, findings, lookups }
}

/** The call's actions (§6.2), or why it cannot be classified. */
export const classifyFlyCall = (call: FlyCall): Result.Result<FlyClassification, Unclassified> =>
  caught(() => {
    const request = readFlyRequest(call)
    const m = request.match
    const streamedRow = m.kind === "registry" && m.row.streamed === true
    if (call.body_streamed === true && !streamedRow) return refuse("streamed", "a streamed body on a route that is not a stream route")
    switch (m.kind) {
      case "graphql": {
        if (call.body_truncated) {
          return refuse(
            "graphql",
            `a GraphQL document past the ${formatBodyPreviewLimit(call.body_preview_limit ?? bodyPreviewLimitOf("fly"))} the call carries`,
          )
        }
        const body = jsonBody(call)
        if (body === undefined) return refuse("graphql", "a GraphQL request with no body")
        const reading = readFlyGraphql(body)
        return { ...done(request.url, reading.actions, reading.findings), unshown: reading.unshown }
      }
      case "machines":
        return classifyMachines(call, request, m)
      case "rest":
        return classifyRest(call, request, m)
      case "registry":
        return classifyRegistry(call, request, m)
    }
  })
