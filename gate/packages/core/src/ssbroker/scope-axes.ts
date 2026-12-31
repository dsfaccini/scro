/** The broker gate's scope axes: machine (`a`), tier (`b`) and broker (`c`). */
import type { ScopeAxis } from "../scope-axis"

export const ssbrokerHostAxis: ScopeAxis = {
  id: "host",
  label: "Broker machine",
  targetSlot: "host",
  tone: "a",
  placement: "primary",
  appliesToGrant: true,
  appliesToStopAsking: true,
  options: [],
  observable: { dimension: "host", partitionKey: "credential", valuePattern: "^[A-Za-z0-9][A-Za-z0-9._-]*$" },
}

export const ssbrokerTierAxis: ScopeAxis = {
  id: "tier",
  label: "Tier",
  targetSlot: "tier",
  tone: "b",
  placement: "primary",
  appliesToGrant: false,
  appliesToStopAsking: false,
  options: [],
}

export const ssbrokerBrokerAxis: ScopeAxis = {
  id: "broker",
  label: "Broker",
  targetSlot: "broker",
  tone: "c",
  placement: "secondary",
  appliesToGrant: false,
  appliesToStopAsking: false,
  options: [],
}

export const ssbrokerScopeAxes: ReadonlyArray<ScopeAxis> = [ssbrokerHostAxis, ssbrokerTierAxis, ssbrokerBrokerAxis]
