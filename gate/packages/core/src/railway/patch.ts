/**
 * The patch reader (`docs/design/railway.md` §8.4, R§3): one action per
 * member of an `EnvironmentConfig` patch, of a template's `serializedConfig`,
 * or of an infrastructure-as-code change set.
 *
 * - **Members** come from the vendored JSON Schema
 *   (`railwayModel.patchMembers`). A member it lacks is refused, at every
 *   level, though Railway's schema lets some objects take more. `patchRows`
 *   says what each member does; `decisions.test.ts` checks that every member
 *   of the schema sits under a row.
 * - **`null`** entries read as deletes: a service is `service.delete` (or
 *   `store.destroy` once a lookup finds a volume mounted, `stores`), a
 *   volume or bucket `store.destroy`, a domain or TCP proxy `domain.write`.
 * - **A template's config** (`templateDeployV2`) holds services the template
 *   creates: keyed by the template's own ids, shown as new. It may also name
 *   a service's `name` and `icon`, and `adoptionImageEligibility`; it never
 *   deletes, so a `null` entry or an `isDeleted` is refused.
 * - **References:** a written value holding `${{Service.VAR}}` or
 *   `${{shared.VAR}}` adds `secret.read` on what it names (R§2). A reference
 *   to the service's own variable, `${{VAR}}`, and the generators
 *   `${{secret(…)}}` and `${{randomInt(…)}}` add nothing.
 */
import { isJsonObject, type JsonObject, type JsonValue } from "../github/classify/json"
import type { RailwayActionName } from "./actions"
import { checkedId, type RailwayFinding, type RailwayReference, refuse } from "./classified"
import type { PatchShape } from "./model"
import { railwayModel } from "./models.gen"

/** What a patch member does. */
export type PatchRow =
  /** The member and every member under it: this action. */
  | { readonly kind: "action"; readonly action: RailwayActionName }
  /** Each of its members has a row of its own. */
  | { readonly kind: "members" }
  /** Each entry of the map takes the row of `{path}.*`. */
  | { readonly kind: "entries" }
  /** A service entry: `null` deletes the service; else its members' rows. */
  | { readonly kind: "service" }
  /** A volume entry: `null`, `isDeleted: true` destroy; `forkFromBaseEnvironment: true` copies the base's data; else `volume.write`. */
  | { readonly kind: "volume" }
  /** A bucket entry: `null` destroys; else its members' rows. */
  | { readonly kind: "bucket" }
  /** `buckets.*.isDeleted: true`: destroys the bucket; refused in a template. */
  | { readonly kind: "bucket-deleted" }
  /** `buckets.*.expiryRules`: empty prefix destroys the bucket; scoped prefixes ask with a finding; refused in a template. */
  | { readonly kind: "bucket-expiry" }
  /** A domain or TCP proxy entry: `null` is `domain.write`; else `network.expose`. */
  | { readonly kind: "domain" }
  /** `healthcheckType`: `EXEC` runs a command in the container, `service.source_write`; else `service.settings_write`. */
  | { readonly kind: "healthcheck" }
  /** `isCreated: true`: `service.create`. */
  | { readonly kind: "created" }
  /** `isDeleted: true` on a service: as a `null` entry. */
  | { readonly kind: "deleted" }
  /** `stopServices`: `deployment.control` on each service it names. */
  | { readonly kind: "stop" }
  /** Refused, with why. */
  | { readonly kind: "denied"; readonly reason: string }

const act = (action: RailwayActionName): PatchRow => ({ kind: "action", action })
const members: PatchRow = { kind: "members" }
const entries: PatchRow = { kind: "entries" }
const source = act("service.source_write")
const settings = act("service.settings_write")
const database = act("database.write")

/** What each member of the `EnvironmentConfig` JSON Schema does (§8.4). */
export const patchRows: Readonly<Record<string, PatchRow>> = {
  "": members,
  services: entries,
  "services.*": { kind: "service" },
  "services.*.variables": act("variable.write"),
  "services.*.exposure": act("variable.write"),
  "services.*.source": source,
  "services.*.build": members,
  "services.*.build.builder": source,
  "services.*.build.buildCommand": source,
  "services.*.build.buildEnvironment": source,
  "services.*.build.dockerfilePath": source,
  "services.*.build.nixpacksConfigPath": source,
  "services.*.build.nixpacksPlan": source,
  "services.*.build.nixpacksVersion": source,
  "services.*.build.railpackVersion": source,
  "services.*.build.watchPatterns": settings,
  "services.*.deploy": members,
  "services.*.deploy.startCommand": source,
  "services.*.deploy.preDeployCommand": source,
  "services.*.deploy.healthcheckCommand": source,
  "services.*.deploy.registryCredentials": source,
  "services.*.deploy.healthcheckType": { kind: "healthcheck" },
  "services.*.deploy.preDeployTimeoutSeconds": settings,
  "services.*.deploy.healthcheckPath": settings,
  "services.*.deploy.healthcheckPort": settings,
  "services.*.deploy.healthcheckTimeout": settings,
  "services.*.deploy.sleepApplication": settings,
  "services.*.deploy.restartOnLivenessFailure": settings,
  "services.*.deploy.restartPolicyType": settings,
  "services.*.deploy.restartPolicyMaxRetries": settings,
  "services.*.deploy.cronSchedule": settings,
  "services.*.deploy.multiRegionConfig": settings,
  "services.*.deploy.limitOverride": settings,
  "services.*.deploy.requiredMountPath": settings,
  "services.*.deploy.overlapSeconds": settings,
  "services.*.deploy.drainingSeconds": settings,
  "services.*.deploy.ipv6EgressEnabled": settings,
  "services.*.deploy.hideUnhealthyReplicas": settings,
  "services.*.configFile": source,
  "services.*.tracing": settings,
  "services.*.cdn": settings,
  "services.*.website": settings,
  "services.*.networking": members,
  "services.*.networking.serviceDomains": entries,
  "services.*.networking.serviceDomains.*": { kind: "domain" },
  "services.*.networking.customDomains": entries,
  "services.*.networking.customDomains.*": { kind: "domain" },
  "services.*.networking.tcpProxies": entries,
  "services.*.networking.tcpProxies.*": { kind: "domain" },
  // Renames the service's private DNS name, as privateNetworkEndpointRename.
  "services.*.networking.privateNetworkEndpoint": act("network.write"),
  "services.*.volumeMounts": act("volume.write"),
  "services.*.isCreated": { kind: "created" },
  "services.*.isDeleted": { kind: "deleted" },
  "services.*.parentServiceId": database,
  "services.*.groupId": database,
  "services.*.clusterRole": database,
  "services.*.haTemplateCode": database,
  "services.*.revertsToTemplateCode": database,
  "services.*.haConversionConfig": database,
  "services.*.haActiveVariable": database,
  "services.*.clusterWiring": database,
  "services.*.replicaConfig": database,
  "services.*.clusterDisplay": database,
  "services.*.databaseSpec": database,
  sharedVariables: entries,
  "sharedVariables.*": members,
  "sharedVariables.*.description": act("variable.write"),
  "sharedVariables.*.defaultValue": act("variable.write"),
  "sharedVariables.*.isOptional": act("variable.write"),
  "sharedVariables.*.isSealed": act("variable.write"),
  "sharedVariables.*.value": act("variable.write"),
  "sharedVariables.*.generator": act("variable.write"),
  "sharedVariables.*.preserveExisting": act("variable.write"),
  "sharedVariables.*.revertRemapTo": act("variable.write"),
  "sharedVariables.*.encryptedValue": { kind: "denied", reason: "is for Railway's backend alone" },
  volumes: entries,
  "volumes.*": { kind: "volume" },
  buckets: entries,
  "buckets.*": { kind: "bucket" },
  "buckets.*.region": act("bucket.write"),
  "buckets.*.isCreated": act("bucket.write"),
  "buckets.*.isDeleted": { kind: "bucket-deleted" },
  "buckets.*.corsRules": act("bucket.write"),
  "buckets.*.expiryRules": { kind: "bucket-expiry" },
  groups: database,
  privateNetworkDisabled: act("network.write"),
  stopServices: { kind: "stop" },
  degraded: { kind: "denied", reason: "is not a member scro knows the effect of" },
}

/** Members a template's service may hold beside the `EnvironmentConfig` ones, none an action of its own: the template creates the service. */
export const templateServiceMembers: ReadonlySet<string> = new Set(["name", "icon", "adoptionImageEligibility"])

/** One action a patch member asks for, before the request's targets. */
export interface PatchAction {
  readonly action: RailwayActionName
  /** The member, keys as sent. */
  readonly member: string
  /** The service it acts on: an id, `""` for none, with `newService` one the patch creates. */
  readonly service: string
  readonly newService?: true
  /** `volume/{id}`, `bucket/{id}`, or `""`. */
  readonly resource: string
  /** A service delete, which a lookup of the service's mounted volumes may make `store.destroy`. */
  readonly stores?: true
  /** A volume copied from the base environment: a second target. */
  readonly base?: true
  readonly reference?: RailwayReference
}

export interface PatchReading {
  readonly actions: ReadonlyArray<PatchAction>
  readonly findings: ReadonlyArray<RailwayFinding>
}

const shapes: ReadonlyMap<string, PatchShape> = new Map(railwayModel.patchMembers)

// ---------------------------------------------------------------- references

const ownVariable = /^[A-Za-z_][A-Za-z0-9_]*$/
const generator = /^(secret|randomInt)\s*\(/
const named = /^([^.]+)\.([A-Za-z_][A-Za-z0-9_]*)$/

/**
 * The references a written value holds that name another service's or the
 * shared variables (R§2). Anything inside `${{…}}` the gate cannot parse, or
 * a `${{` left open, names an unknown service.
 */
export const referencesIn = (value: string): ReadonlyArray<RailwayReference> => {
  const out: Array<RailwayReference> = []
  const rest = value.replaceAll(/\$\{\{([^}]*)\}\}/g, (text, inner: string) => {
    const body = inner.trim()
    if (ownVariable.test(body) || generator.test(body)) return ""
    const m = named.exec(body)
    const service = m?.[1]?.trim()
    out.push({ service: service === undefined || service === "" ? undefined : service, text })
    return ""
  })
  if (rest.includes("${{")) out.push({ service: undefined, text: "${{" })
  return out
}

// ---------------------------------------------------------------- the walk

const memberOf = (path: string, key: string): string => (path === "" ? key : `${path}.${key}`)

/** Refuses a value the vendored schema does not allow at `path`: a member it lacks, an object where it takes none. */
const checkMembers = (value: JsonValue, path: string, sent: string): void => {
  const shape = shapes.get(path)
  if (shape === undefined) return refuse("unknown-member", `the patch member ${sent} is not in Railway's environment schema`)
  if (value === null || shape === "any") return
  switch (shape) {
    case "value":
      if (isJsonObject(value)) refuse("bad-value", `the patch member ${sent} is not a value`)
      return
    case "array":
      if (!Array.isArray(value)) return refuse("bad-value", `the patch member ${sent} is not an array`)
      for (const item of value) checkMembers(item, `${path}[]`, `${sent}[]`)
      return
    case "object":
    case "map":
      if (!isJsonObject(value)) return refuse("bad-value", `the patch member ${sent} is not an object`)
      for (const [k, v] of Object.entries(value)) checkMembers(v, memberOf(path, shape === "map" ? "*" : k), memberOf(sent, k))
  }
}

/** The string leaves named `value` or `defaultValue` in a variables member, itself named `key`: the values it writes. */
const writtenValues = (value: JsonValue, key = ""): ReadonlyArray<string> => {
  const out: Array<string> = []
  const walk = (v: JsonValue, k: string): void => {
    if (typeof v === "string" && (k === "value" || k === "defaultValue")) out.push(v)
    else if (Array.isArray(v)) for (const x of v) walk(x, k)
    else if (isJsonObject(v)) for (const [name, x] of Object.entries(v)) walk(x, name)
  }
  walk(value, key)
  return out
}

interface Walk {
  readonly template: boolean
  readonly actions: Array<PatchAction>
  readonly findings: Array<RailwayFinding>
}

interface At {
  readonly service: string
  readonly newService?: true
  readonly resource: string
}

const none: At = { service: "", resource: "" }

const add = (w: Walk, action: RailwayActionName, member: string, at: At, extra: Partial<Pick<PatchAction, "stores" | "base" | "reference">> = {}): void => {
  w.actions.push({ action, member, service: at.service, ...(at.newService === undefined ? {} : { newService: true }), resource: at.resource, ...extra })
}

const addReferences = (w: Walk, value: JsonValue, member: string, at: At): void => {
  for (const v of writtenValues(value, member.slice(member.lastIndexOf(".") + 1))) {
    for (const reference of referencesIn(v)) {
      add(w, "secret.read", member, at, { reference })
      w.findings.push({ kind: "variable-reference", reference: reference.text })
    }
  }
}

const flagOf = (value: JsonValue, sent: string): boolean | undefined => {
  if (value === null) return undefined
  return typeof value === "boolean" ? value : refuse("bad-value", `the patch member ${sent} is not a boolean`)
}

const keyId = (key: string, sent: string): string => checkedId(key, `the patch key ${sent}`)

const walk = (w: Walk, value: JsonValue, path: string, sent: string, at: At): void => {
  const row = patchRows[path]
  if (row === undefined) return refuse("unknown-member", `the patch member ${sent} has no row`)
  switch (row.kind) {
    case "action":
      checkMembers(value, path, sent)
      add(w, row.action, sent, at)
      if (row.action === "variable.write") addReferences(w, value, sent, at)
      return
    case "denied":
      return refuse("unknown-member", `the patch member ${sent} ${row.reason}`)
    case "members":
    case "entries":
    case "service":
    case "volume":
    case "bucket":
    case "domain":
      break
    case "healthcheck":
      checkMembers(value, path, sent)
      if (value !== null && typeof value !== "string") return refuse("bad-value", `the patch member ${sent} is not a string`)
      return add(w, value === "EXEC" ? "service.source_write" : "service.settings_write", sent, at)
    case "created":
      if (flagOf(value, sent) === true) add(w, "service.create", sent, at)
      return
    case "deleted":
      if (flagOf(value, sent) !== true) return
      if (w.template) return refuse("unknown-member", `a template deletes nothing: ${sent}`)
      return add(w, "service.delete", sent, at, { stores: true })
    case "bucket-deleted":
      checkMembers(value, path, sent)
      if (flagOf(value, sent) !== true) return
      if (w.template) return refuse("unknown-member", `a template deletes nothing: ${sent}`)
      return add(w, "store.destroy", sent, at)
    case "bucket-expiry": {
      checkMembers(value, path, sent)
      if (value === null) return add(w, "bucket.write", sent, at)
      if (!Array.isArray(value)) return refuse("bad-value", `the patch member ${sent} is not an array`)
      if (value.length === 0) return add(w, "bucket.write", sent, at)
      if (w.template) return refuse("unknown-member", `a template deletes nothing: ${sent}`)
      const rules: Array<{ readonly prefix: string; readonly days: number }> = []
      let destroysWholeBucket = false
      for (const item of value) {
        if (!isJsonObject(item)) return refuse("bad-value", `the patch member ${sent} holds a rule that is not an object`)
        const rawPrefix = item["prefix"]
        let prefix: string
        if (rawPrefix === undefined || rawPrefix === null) {
          prefix = ""
          destroysWholeBucket = true
        } else if (typeof rawPrefix === "string") {
          prefix = rawPrefix
          if (prefix === "") destroysWholeBucket = true
        } else {
          return refuse("bad-value", `the patch member ${sent}[].prefix is not a string`)
        }
        const days = item["days"]
        if (typeof days !== "number" || !Number.isInteger(days) || days < 1) {
          return refuse("bad-value", `the patch member ${sent}[].days is not a positive integer`)
        }
        rules.push({ prefix, days })
      }
      w.findings.push({ kind: "bucket-expiry", bucket: at.resource, rules })
      return add(w, destroysWholeBucket ? "store.destroy" : "bucket.write", sent, at)
    }
    case "stop": {
      checkMembers(value, path, sent)
      if (value === null) return
      if (!Array.isArray(value)) return refuse("bad-value", `the patch member ${sent} is not an array`)
      for (const id of value) {
        if (typeof id !== "string") return refuse("bad-value", `the patch member ${sent} holds a value that is not a service id`)
        add(w, "deployment.control", sent, { service: keyId(id, sent), resource: "" })
      }
      return
    }
  }
  if (value === null) {
    // What a `null` does is unverified (§15): an entry reads as its delete; a shared variable's as a variable write; a whole map or object is refused.
    if (w.template && row.kind !== "domain") return refuse("unknown-member", `a template deletes nothing: ${sent}`)
    switch (row.kind) {
      case "service":
        return add(w, "service.delete", sent, at, { stores: true })
      case "volume":
      case "bucket":
        return add(w, "store.destroy", sent, at)
      case "domain":
        return add(w, "domain.write", sent, at)
      case "members":
        return path === "sharedVariables.*" ? add(w, "variable.write", sent, at) : refuse("bad-value", `the patch member ${sent} is null`)
      case "entries":
        return refuse("bad-value", `the patch member ${sent} is null`)
    }
  }
  if (!isJsonObject(value)) return refuse("bad-value", `the patch member ${sent} is not an object`)
  switch (row.kind) {
    case "entries":
      for (const [k, v] of Object.entries(value)) {
        const entry = memberOf(sent, k)
        const created: At = { service: "", newService: true, resource: "" }
        const next =
          path === "services"
            ? w.template
              ? created
              : { service: keyId(k, entry), resource: "" }
            : path === "volumes"
              ? { ...at, resource: w.template ? "" : `volume/${keyId(k, entry)}` }
              : path === "buckets"
                ? { ...at, resource: w.template ? "" : `bucket/${keyId(k, entry)}` }
                : at
        walk(w, v, memberOf(path, "*"), entry, next)
      }
      return
    case "members":
    case "service":
      for (const [k, v] of Object.entries(value)) {
        if (row.kind === "service" && w.template && templateServiceMembers.has(k)) continue
        walk(w, v, memberOf(path, k), memberOf(sent, k), at)
      }
      return
    case "domain":
      checkMembers(value, path, sent)
      add(w, "network.expose", sent, at)
      if (path.endsWith(".tcpProxies.*")) w.findings.push({ kind: "tcp-proxy", service: at.service === "" ? undefined : at.service })
      return
    case "volume": {
      checkMembers(value, path, sent)
      const deleted = flagOf(value["isDeleted"] ?? null, `${sent}.isDeleted`)
      if (deleted === true) {
        if (w.template) return refuse("unknown-member", `a template deletes nothing: ${sent}`)
        return add(w, "store.destroy", sent, at)
      }
      add(w, "volume.write", sent, at)
      if (flagOf(value["forkFromBaseEnvironment"] ?? null, `${sent}.forkFromBaseEnvironment`) === true) add(w, "volume.write", `${sent}.forkFromBaseEnvironment`, at, { base: true })
      return
    }
    case "bucket": {
      const entriesOfBucket = Object.entries(value)
      if (entriesOfBucket.length === 0) return add(w, "bucket.write", sent, at)
      for (const [k, v] of entriesOfBucket) walk(w, v, memberOf(path, k), memberOf(sent, k), at)
      return
    }
  }
}

/** The actions of a patch or a template's config, refused when it is not a JSON object (R§3). */
const read = (value: JsonValue | undefined, template: boolean, what: string): PatchReading => {
  if (!isJsonObject(value)) return refuse("bad-value", `${what} is not a JSON object`)
  const w: Walk = { template, actions: [], findings: [] }
  walk(w, value, "", "", none)
  return { actions: w.actions, findings: w.findings }
}

/** The actions of an `EnvironmentConfig` patch (§8.4). */
export const railwayPatchActions = (patch: JsonValue | undefined): PatchReading => read(patch, false, "the patch")

/** The actions of a template's `serializedConfig`, whose services the template creates. */
export const railwayTemplateActions = (config: JsonValue | undefined): PatchReading => read(config, true, "the template's serializedConfig")

/** The services a patch names by key, for the deploy a commit makes. */
export const patchServices = (patch: JsonObject): ReadonlyArray<string> => {
  const services = patch["services"]
  return isJsonObject(services) ? Object.keys(services).map((k) => keyId(k, `services.${k}`)) : []
}

// ---------------------------------------------------------------- change sets

/** A change set's members (`src/iac/change_set.rs` `ChangeSet` of the CLI). */
const changeSetMembers: ReadonlySet<string> = new Set(["version", "changes", "diagnostics", "partial", "declared", "telemetry"])

/** The resource types a change set's address names, `{type}.{name}`, and the row a create or an update takes. */
const changeSetTypes: Readonly<Record<string, { readonly write: RailwayActionName; readonly create: RailwayActionName; readonly destroys: boolean }>> = {
  service: { write: "service.source_write", create: "service.create", destroys: false },
  function: { write: "service.source_write", create: "service.create", destroys: false },
  database: { write: "service.source_write", create: "service.create", destroys: true },
  volume: { write: "volume.write", create: "volume.write", destroys: true },
  bucket: { write: "bucket.write", create: "bucket.write", destroys: true },
}

/** One action of a change set: the row of its kind's noun, on a resource it names by address, which no lookup turns into an id. */
export interface ChangeSetAction {
  readonly action: RailwayActionName
  /** The change's address, `service.web`. */
  readonly address: string
  readonly reference?: RailwayReference
}

/**
 * The actions of an infrastructure-as-code change set (§8.4): each change's
 * kind maps to the row of its noun; a delete of a volume, a bucket or a
 * database is `store.destroy`, and of a service too, since it names the
 * service by name and no lookup can tell whether a volume is mounted on it.
 * A service update is `service.source_write`, the strictest row a service
 * change can take. A kind, an address type or a top-level member the reader
 * does not know is refused.
 */
export const railwayChangeSetActions = (input: JsonValue | undefined): { readonly actions: ReadonlyArray<ChangeSetAction>; readonly findings: ReadonlyArray<RailwayFinding> } => {
  if (!isJsonObject(input)) return refuse("bad-value", "the change set is not a JSON object")
  for (const k of Object.keys(input)) if (!changeSetMembers.has(k)) refuse("unknown-member", `the change set takes no member ${k}`)
  if (input["version"] !== 1) refuse("unknown-member", "the change set's version is not 1")
  const changes = input["changes"]
  if (!Array.isArray(changes)) return refuse("bad-value", "the change set's changes are not an array")
  const actions: Array<ChangeSetAction> = []
  const findings: Array<RailwayFinding> = []
  for (const change of changes) {
    if (!isJsonObject(change)) return refuse("bad-value", "a change is not an object")
    const kind = change["kind"]
    const address = change["address"]
    if (typeof kind !== "string" || typeof address !== "string") return refuse("bad-value", "a change without a kind or an address")
    const type = changeSetTypes[address.split(".", 1)[0] ?? ""]
    if (type === undefined) return refuse("unknown-member", `a change of an address type scro does not know: ${address.split(".", 1)[0] ?? ""}`)
    const one = (action: RailwayActionName) => actions.push({ action, address })
    switch (kind) {
      case "resource.create":
      case "service.create":
      case "volume.create":
        one(kind === "volume.create" ? "volume.write" : type.create)
        for (const v of writtenValues(change["resource"] ?? null)) for (const reference of referencesIn(v)) actions.push({ action: "secret.read", address, reference })
        break
      case "resource.update":
        one(type.write)
        break
      case "resource.delete":
        one(type.destroys || address.startsWith("service.") || address.startsWith("function.") ? "store.destroy" : type.write)
        break
      case "variable.set": {
        one("variable.write")
        const after = change["after"] ?? null
        const values = typeof after === "string" ? [after] : writtenValues(after)
        for (const v of values) for (const reference of referencesIn(v)) actions.push({ action: "secret.read", address, reference })
        break
      }
      case "variable.delete":
        one("variable.write")
        break
      default:
        return refuse("unknown-member", `a change of a kind scro does not know: ${kind}`)
    }
  }
  for (const a of actions) if (a.reference !== undefined) findings.push({ kind: "variable-reference", reference: a.reference.text })
  return { actions, findings }
}
