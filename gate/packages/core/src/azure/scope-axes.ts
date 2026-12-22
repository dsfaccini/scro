/**
 * Gate-owned `ScopeAxis` descriptors for Azure: Resource Manager calls name
 * a resource group and its subscription, Key Vault calls a vault instead,
 * and both an operation.
 */
import type { ScopeAxis } from "../scope-axis"

export const azureSubscriptionAxis: ScopeAxis = {
  id: "subscription",
  label: "Subscription",
  targetSlot: "subscription",
  tone: "b",
  placement: "primary",
  appliesToGrant: true,
  appliesToStopAsking: true,
  options: [],
  observable: { dimension: "subscription", partitionKey: "tenant", valuePattern: "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$" },
}

export const azureResourceGroupAxis: ScopeAxis = {
  id: "resourceGroup",
  label: "Resource group",
  targetSlot: "resourceGroup",
  tone: "a",
  placement: "primary",
  appliesToGrant: true,
  appliesToStopAsking: true,
  options: [],
  observable: { dimension: "resourceGroup", partitionKey: "subscription", valuePattern: "^[-\\w._()]{1,90}$" },
}

export const azureVaultAxis: ScopeAxis = {
  id: "vault",
  label: "Vault",
  targetSlot: "vault",
  tone: "a",
  placement: "primary",
  appliesToGrant: true,
  appliesToStopAsking: true,
  options: [],
  observable: { dimension: "vault", partitionKey: "credential", valuePattern: "^[a-z][a-z0-9-]{1,22}[a-z0-9]$" },
}

export const azureOperationAxis: ScopeAxis = {
  id: "operation",
  label: "Operation",
  targetSlot: "operation",
  tone: "c",
  placement: "secondary",
  appliesToGrant: true,
  appliesToStopAsking: false,
  options: [],
}

/** The axes of a call: a vault's, or Resource Manager's with the resource group first. */
export const azureScopeAxesFor = (targets: { readonly vault?: string }): ReadonlyArray<ScopeAxis> =>
  targets.vault === undefined ? [azureResourceGroupAxis, azureSubscriptionAxis, azureOperationAxis] : [azureVaultAxis, azureOperationAxis]

export const azureScopeAxes: ReadonlyArray<ScopeAxis> = [azureSubscriptionAxis, azureResourceGroupAxis, azureVaultAxis, azureOperationAxis]
