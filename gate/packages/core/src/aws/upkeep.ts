/**
 * The upkeep checks of the AWS model data (`gate/docs/design/aws-gate.md` §3,
 * "Upkeep"), pure over the models and the hand-kept lists, so that
 * `decisions.test.ts` runs them on the committed models and on planted ones,
 * and the weekly model job (C34) runs them on the latest botocore release.
 * Each check returns its findings; an empty list passes.
 */
import { policyRows, type AwsActionName } from "./actions"
import type { AwsOperation, AwsServiceModel, ServiceModelName } from "./model"
import { inputMembers } from "./model"
import {
  decidedProtocols,
  operationActions,
  permissionManagementOutsidePolicyRows as reviewedPermissionManagement,
  type Decision,
} from "./operation-actions"
import { notRoles, passedRoles, type PassedRoles } from "./passed-roles"
import { notSecret, secretMembers, secretOutputReads, type NotSecret, type SecretMembers } from "./secret-members"
import { secretHeaders } from "./shared-files"

type PerService<A> = Readonly<Record<ServiceModelName, Readonly<Record<string, A>>>>

export interface Lists {
  readonly operationActions: PerService<Decision>
  readonly decidedProtocols: Readonly<Record<ServiceModelName, ReadonlyArray<string>>>
  readonly permissionManagementOutsidePolicyRows: Readonly<Partial<Record<ServiceModelName, ReadonlyArray<string>>>>
  readonly secretMembers: PerService<SecretMembers>
  readonly notSecret: Readonly<Record<ServiceModelName, ReadonlyArray<NotSecret>>>
  readonly secretOutputReads: Readonly<Partial<Record<ServiceModelName, ReadonlyArray<string>>>>
  readonly passedRoles: PerService<PassedRoles>
  readonly notRoles: PerService<ReadonlyArray<string>>
}

export const lists: Lists = {
  operationActions,
  decidedProtocols,
  permissionManagementOutsidePolicyRows: reviewedPermissionManagement,
  secretMembers,
  notSecret,
  secretOutputReads,
  passedRoles,
  notRoles,
}

const levelLetters: ReadonlyArray<readonly [string, string]> = [
  ["List", "L"],
  ["Read", "R"],
  ["Write", "W"],
  ["Permissions management", "P"],
  ["Tagging", "T"],
]

/** The access levels of an operation's IAM actions, `iam:PassRole` aside, as `operation-actions.ts` writes them. */
export const levelCode = (model: AwsServiceModel, op: AwsOperation): string => {
  const levels = new Set<string>(
    op.iamActions.filter((a) => a !== "iam:PassRole").map((a) => model.accessLevels[a] ?? "unknown"),
  )
  const code = levelLetters
    .filter(([level]) => levels.has(level))
    .map(([, letter]) => letter)
    .join("")
  if (levels.has("unknown")) return `${code}?`
  return code === "" ? "-" : code
}

const id = (model: AwsServiceModel, op: string): string => `${model.serviceModel}.${op}`

const rowsOf = (decision: Decision): ReadonlyArray<AwsActionName> => [decision[0], ...(decision[2] ?? [])]

const decisionOf = (l: Lists, model: AwsServiceModel, op: string): Decision | undefined =>
  l.operationActions[model.serviceModel][op]

/** Operations of the models that no entry decides. */
export const undecidedOperations = (models: ReadonlyArray<AwsServiceModel>, l: Lists = lists) =>
  models.flatMap((m) => m.operations.filter((o) => decisionOf(l, m, o.name) === undefined).map((o) => id(m, o.name)))

/** Entries for operations the models no longer have. */
export const removedOperations = (models: ReadonlyArray<AwsServiceModel>, l: Lists = lists) =>
  models.flatMap((m) =>
    Object.keys(l.operationActions[m.serviceModel])
      .filter((name) => !m.operations.some((o) => o.name === name))
      .map((name) => id(m, name)),
  )

/** Operations whose access levels differ from the ones they were decided at. */
export const levelChanges = (models: ReadonlyArray<AwsServiceModel>, l: Lists = lists) =>
  models.flatMap((m) =>
    m.operations.flatMap((o) => {
      const decision = decisionOf(l, m, o.name)
      const now = levelCode(m, o)
      return decision === undefined || decision[1] === now ? [] : [`${id(m, o.name)}: decided at ${decision[1]}, now ${now}`]
    }),
  )

/** `read` holds only operations whose IAM actions are all List or Read (§2). */
export const readOutsideListOrRead = (models: ReadonlyArray<AwsServiceModel>, l: Lists = lists) =>
  models.flatMap((m) =>
    m.operations
      .filter((o) => decisionOf(l, m, o.name)?.[0] === "read" && /[WPT?]/.test(levelCode(m, o)))
      .map((o) => `${id(m, o.name)}: ${levelCode(m, o)}`),
  )

/** Permission management lands in a policy row, in every service (§2; spar-11 §1 item 7). */
export const permissionManagementOutsidePolicyRows = (models: ReadonlyArray<AwsServiceModel>, l: Lists = lists) =>
  models.flatMap((m) =>
    m.operations
      .filter((o) => o.iamActions.some((a) => m.accessLevels[a] === "Permissions management"))
      .filter((o) => {
        const decision = decisionOf(l, m, o.name)
        if (decision === undefined) return false
        if (rowsOf(decision).some((row) => policyRows.includes(row))) return false
        return !(l.permissionManagementOutsidePolicyRows[m.serviceModel] ?? []).includes(o.name)
      })
      .map((o) => `${id(m, o.name)} in ${decisionOf(l, m, o.name)?.[0] ?? "?"}`),
  )

/** A path on the list covers itself and every member under it. */
const covers = (paths: ReadonlyArray<string> | undefined, path: string): boolean =>
  (paths ?? []).some(
    (p) => path === p || path.startsWith(`${p}.`) || path.startsWith(`${p}[]`) || path.startsWith(`${p}{`),
  )

const sides = ["input", "output"] as const

const notSecretCovers = (entries: ReadonlyArray<NotSecret>, shape: string, side: string, op: string): boolean =>
  entries.some(
    (n) =>
      n.shape === shape &&
      (n.side === undefined || n.side === side) &&
      (n.operation === undefined || n.operation === op),
  )

/** `sensitive` members on neither the secret-member list nor the not-secret list (§3). */
export const unreviewedSensitiveMembers = (models: ReadonlyArray<AwsServiceModel>, l: Lists = lists) =>
  models.flatMap((m) =>
    m.operations.flatMap((o) =>
      sides.flatMap((side) =>
        Object.entries(o.sensitive[side]).flatMap(([shape, paths]) =>
          paths
            .filter((path) => !covers(l.secretMembers[m.serviceModel][o.name]?.[side], path))
            .filter((path) => path === "" || !notSecretCovers(l.notSecret[m.serviceModel], shape, side, o.name))
            .map((path) => `${id(m, o.name)} ${side} ${path === "" ? "(root)" : path} (${shape})`),
        ),
      ),
    ),
  )

/** Not-secret entries that match no `sensitive` member: stale reviews. */
export const staleNotSecret = (models: ReadonlyArray<AwsServiceModel>, l: Lists = lists) =>
  models.flatMap((m) =>
    l.notSecret[m.serviceModel]
      .filter(
        (n) =>
          !m.operations.some(
            (o) =>
              (n.operation === undefined || n.operation === o.name) &&
              sides.some((side) => (n.side === undefined || n.side === side) && o.sensitive[side][n.shape] !== undefined),
          ),
      )
      .map((n) => `${m.serviceModel} ${JSON.stringify(n)}`),
  )

/** Secret-member inputs the models do not have. The model script checks outputs, which it reads. */
export const staleSecretInputs = (models: ReadonlyArray<AwsServiceModel>, l: Lists = lists) =>
  models.flatMap((m) =>
    Object.entries(l.secretMembers[m.serviceModel]).flatMap(([name, members]) => {
      const op = m.operations.find((o) => o.name === name)
      if (op === undefined) return [`${id(m, name)}: not an operation`]
      const known = new Set(op.input === undefined ? [] : inputMembers(m, op.input.shape).map((x) => x.path))
      return (members.input ?? []).filter((p) => !known.has(p)).map((p) => `${id(m, name)} input ${p}`)
    }),
  )

/** An input header that is a secret member anywhere is on the list for every operation that carries it. */
export const secretHeadersOffList = (models: ReadonlyArray<AwsServiceModel>, l: Lists = lists) => {
  const secret = secretHeaders(models)
  return models.flatMap((m) =>
    m.operations.flatMap((o) => {
      const members = o.input === undefined ? {} : (m.shapes[o.input.shape]?.members ?? {})
      return Object.entries(members)
        .filter(([, ref]) => ref.location === "header" && secret.has((ref.locationName ?? "").toLowerCase()))
        .filter(([name]) => !(l.secretMembers[m.serviceModel][o.name]?.input ?? []).includes(name))
        .map(([name]) => `${id(m, o.name)} input ${name}`)
    }),
  )
}

/** An operation whose output holds a secret member sits in a row of §2, not in `read` or `write.other`. */
export const secretOutputsOutsideRows = (models: ReadonlyArray<AwsServiceModel>, l: Lists = lists) =>
  models.flatMap((m) =>
    Object.entries(l.secretMembers[m.serviceModel])
      .filter(([, members]) => (members.output ?? []).length > 0)
      .filter(([name]) => {
        const action = decisionOf(l, m, name)?.[0]
        return action === undefined || action === "read" || action === "write.other"
      })
      .filter(([name]) => !(l.secretOutputReads[m.serviceModel] ?? []).includes(name))
      .map(([name]) => id(m, name)),
  )

/** A service's protocols as they were decided. */
export const protocolChanges = (models: ReadonlyArray<AwsServiceModel>, l: Lists = lists) =>
  models
    .filter((m) => JSON.stringify(m.protocols) !== JSON.stringify(l.decidedProtocols[m.serviceModel]))
    .map(
      (m) =>
        `${m.serviceModel}: decided ${JSON.stringify(l.decidedProtocols[m.serviceModel])}, now ${JSON.stringify(m.protocols)}`,
    )

/** Every operation the service reference marks PassRole has an entry in the PassRole member table. */
export const passRoleWithoutEntry = (models: ReadonlyArray<AwsServiceModel>, l: Lists = lists) =>
  models.flatMap((m) =>
    m.operations
      .filter((o) => o.passRole && l.passedRoles[m.serviceModel][o.name] === undefined)
      .map((o) => id(m, o.name)),
  )

/** Every string input member whose name contains `role` is a passed role or reviewed as none. */
export const unreviewedRoleMembers = (models: ReadonlyArray<AwsServiceModel>, l: Lists = lists) =>
  models.flatMap((m) =>
    m.operations.flatMap((o) => {
      if (o.input === undefined) return []
      const reviewed = [
        ...(l.passedRoles[m.serviceModel][o.name]?.roles ?? []),
        ...(l.notRoles[m.serviceModel][o.name] ?? []),
      ]
      return inputMembers(m, o.input.shape)
        .filter((x) => x.name.toLowerCase().includes("role") && m.shapes[x.ref.shape]?.type === "string")
        .filter((x) => !reviewed.includes(x.path))
        .map((x) => `${id(m, o.name)} ${x.path}`)
    }),
  )

/** Role paths in either table that the models do not have. */
export const staleRolePaths = (models: ReadonlyArray<AwsServiceModel>, l: Lists = lists) =>
  models.flatMap((m) => {
    const entries: ReadonlyArray<readonly [string, ReadonlyArray<string>]> = [
      ...Object.entries(l.passedRoles[m.serviceModel]).map(
        ([k, v]): readonly [string, ReadonlyArray<string>] => [k, v.roles],
      ),
      ...Object.entries(l.notRoles[m.serviceModel]),
    ]
    return entries.flatMap(([name, paths]) => {
      const op = m.operations.find((o) => o.name === name)
      if (op === undefined) return [`${id(m, name)}: not an operation`]
      const known = new Set(op.input === undefined ? [] : inputMembers(m, op.input.shape).map((x) => x.path))
      return paths.filter((p) => !known.has(p)).map((p) => `${id(m, name)} ${p}`)
    })
  })

export const checks = {
  undecidedOperations,
  removedOperations,
  levelChanges,
  readOutsideListOrRead,
  permissionManagementOutsidePolicyRows,
  unreviewedSensitiveMembers,
  staleNotSecret,
  staleSecretInputs,
  secretHeadersOffList,
  secretOutputsOutsideRows,
  protocolChanges,
  passRoleWithoutEntry,
  unreviewedRoleMembers,
  staleRolePaths,
} satisfies Record<string, (models: ReadonlyArray<AwsServiceModel>, l?: Lists) => ReadonlyArray<string>>

/** An operation's input as lines of text: every member path with its type, location and flags. */
const inputText = (model: AwsServiceModel, op: AwsOperation): ReadonlyArray<string> =>
  op.input === undefined
    ? []
    : inputMembers(model, op.input.shape).map((x) => {
        const shape = model.shapes[x.ref.shape]
        const location =
          x.ref.location === undefined
            ? ""
            : ` ${x.ref.location}${x.ref.locationName === undefined ? "" : `:${x.ref.locationName}`}`
        const token = x.ref.idempotencyToken === true ? " idempotencyToken" : ""
        const sensitive = shape?.sensitive === true ? " sensitive" : ""
        return `${x.path}: ${shape?.type ?? "?"}${location}${token}${sensitive}`
      })

const actionText = (model: AwsServiceModel, op: AwsOperation): ReadonlyArray<string> =>
  op.iamActions.map((a) => `${a} (${model.accessLevels[a] ?? "?"})`)

const sensitiveText = (op: AwsOperation): ReadonlyArray<string> =>
  sides.flatMap((side) =>
    Object.entries(op.sensitive[side]).flatMap(([shape, paths]) =>
      paths.map((p) => `${side} ${p === "" ? "(root)" : p} (${shape})`),
    ),
  )

const operationText = (model: AwsServiceModel, op: AwsOperation): string =>
  JSON.stringify([op.http, op.input, op.authtype, op.hostPrefix, op.deprecated, actionText(model, op), sensitiveText(op), inputText(model, op)])

const describe = (model: AwsServiceModel, op: AwsOperation): ReadonlyArray<string> => {
  const sensitive = sensitiveText(op)
  const actions = actionText(model, op)
  return [
    `- \`${op.http.method} ${op.http.requestUri}\``,
    `- IAM actions: ${actions.length === 0 ? "none listed" : actions.map((a) => `\`${a}\``).join(", ")}`,
    `- Levels: \`${levelCode(model, op)}\`${op.passRole ? "; the service reference marks iam:PassRole" : ""}`,
    ...(sensitive.length === 0 ? [] : ["- `sensitive` members:", ...sensitive.map((m) => `  - \`${m}\``)]),
    ...(op.input === undefined
      ? []
      : ["- Input members:", "", "  ```", ...inputText(model, op).map((line) => `  ${line}`), "  ```"]),
  ]
}

const serviceHead = (m: AwsServiceModel | undefined): string =>
  m === undefined
    ? "absent"
    : JSON.stringify([m.apiVersion, m.protocols, m.jsonVersion, m.targetPrefix, m.signingName])

/**
 * The weekly model job's report (C34): the operations a newer botocore adds,
 * removes or changes in the vendored services, then every upkeep check that
 * fails on the newer models. `undefined` when nothing in scope changed.
 */
export const upkeepReport = (input: {
  readonly pinned: string
  readonly latest: string
  readonly before: ReadonlyArray<AwsServiceModel>
  readonly after: ReadonlyArray<AwsServiceModel>
}): string | undefined => {
  const sections: Array<string> = []
  for (const next of input.after) {
    const prev = input.before.find((m) => m.serviceModel === next.serviceModel)
    const lines: Array<string> = []
    if (serviceHead(prev) !== serviceHead(next)) {
      lines.push(`Service metadata changed: \`${serviceHead(prev)}\` to \`${serviceHead(next)}\`.`, "")
    }
    for (const op of next.operations) {
      const old = prev?.operations.find((o) => o.name === op.name)
      if (prev === undefined || old === undefined) {
        lines.push(`#### New: \`${op.name}\``, "", ...describe(next, op), "")
      } else if (operationText(prev, old) !== operationText(next, op)) {
        const now = describe(next, op)
        const before = describe(prev, old)
        lines.push(`#### Changed: \`${op.name}\``, "", "```diff")
        lines.push(...before.filter((l) => !now.includes(l)).map((l) => `- ${l.trim()}`))
        lines.push(...now.filter((l) => !before.includes(l)).map((l) => `+ ${l.trim()}`), "```", "")
      }
    }
    for (const op of prev?.operations ?? []) {
      if (!next.operations.some((o) => o.name === op.name)) lines.push(`#### Removed: \`${op.name}\``, "")
    }
    if (lines.length > 0) sections.push(`### \`${next.serviceModel}\``, "", ...lines)
  }
  if (sections.length === 0) return undefined
  const failing = Object.entries(checks).flatMap(([name, check]) => {
    const found = check(input.after)
    return found.length === 0 ? [] : [`- \`${name}\`:`, ...found.map((f) => `  - ${f}`)]
  })
  return [
    `## AWS service models: botocore ${input.pinned} to ${input.latest}`,
    "",
    "Written by `gate/packages/core/scripts/generate-aws-models.ts --diff` from botocore's service models and the live AWS service reference.",
    "",
    ...sections,
    "### Upkeep checks on the newer models",
    "",
    ...(failing.length === 0
      ? ["All pass."]
      : ["These `decisions.test.ts` checks fail until the pin bump decides them:", "", ...failing]),
    "",
  ].join("\n")
}
