/**
 * Which roles the gate treats as an administrator's: the three built-in
 * ones by id, and any role whose definition can assign roles or raise its
 * own access.
 */
import type { JsonValue } from "../github/classify/json"
import { guidPattern } from "./read"
import { lower, member } from "./values"

export const administratorRoles: ReadonlyMap<string, string> = new Map([
  ["8e3af657-a8ff-443c-a75c-2fe8c4bcb635", "Owner"],
  ["18d7d88d-d35e-4fb5-a5c3-7773c20a72d9", "User Access Administrator"],
  ["f58310d9-a9f6-439a-9e8d-f62e7b41a168", "Role Based Access Control Administrator"],
])

const definitionId = /^(?:\/subscriptions\/[^/]+(?:\/resourcegroups\/[^/]+)?|\/providers\/microsoft\.management\/managementgroups\/[^/]+)?\/providers\/microsoft\.authorization\/roledefinitions\/([^/]+)$/

/** The GUID a role definition's id names; `undefined` for text that is no such id. */
export const roleGuid = (id: JsonValue | undefined): string | undefined => {
  const guid = definitionId.exec(lower(id) ?? "")?.[1]
  return guid !== undefined && guidPattern.test(guid) ? guid : undefined
}

/** The operations that hand out access. */
const grantingOperations = [
  "microsoft.authorization/roleassignments/write",
  "microsoft.authorization/roledefinitions/write",
  "microsoft.authorization/elevateaccess/action",
  "microsoft.authorization/roleassignmentschedulerequests/write",
  "microsoft.authorization/roleeligibilityschedulerequests/write",
]

/** Whether an RBAC pattern, whose `*` stands for any text, covers an operation. */
const covers = (pattern: string, operation: string): boolean => {
  const [head = "", ...rest] = pattern.split("*")
  if (rest.length === 0) return pattern === operation
  if (!operation.startsWith(head)) return false
  const last = rest.pop() ?? ""
  let from = head.length
  for (const part of rest) {
    const found = operation.indexOf(part, from)
    if (found < 0) return false
    from = found + part.length
  }
  return operation.length - last.length >= from && operation.endsWith(last)
}

const patterns = (value: JsonValue | undefined): ReadonlyArray<string> => (Array.isArray(value) ? value.flatMap((v) => lower(v) ?? []) : [])

/** A role definition as its lookup answers it. */
export interface AzureRole {
  readonly name: string
  readonly custom: boolean
  readonly canAssign: boolean
}

/** Reads a role definition; `undefined` when the answer is not one. */
export const readRole = (answer: JsonValue): AzureRole | undefined => {
  const properties = member(answer, "properties")
  const name = member(properties, "roleName")
  const permissions = member(properties, "permissions")
  if (typeof name !== "string" || name === "" || !Array.isArray(permissions) || !permissions.every((p) => Array.isArray(member(p, "actions")))) return undefined
  return {
    name,
    custom: lower(member(properties, "type")) === "customrole",
    canAssign: permissions.some((permission) => {
      const allowed = patterns(member(permission, "actions"))
      const taken = patterns(member(permission, "notActions"))
      return grantingOperations.some((op) => allowed.some((p) => covers(p, op)) && !taken.some((p) => covers(p, op)))
    }),
  }
}
