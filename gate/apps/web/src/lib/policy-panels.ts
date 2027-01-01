import { type ComponentType, type LazyExoticComponent, lazy, type ReactNode } from "react"
import type { PolicyPromotePrefill } from "./rule-builder-schema"

export interface LazyGatePanelProps {
  readonly gatePick?: ReactNode
  readonly vaultUrl?: string | null
  readonly gates?: ReadonlyArray<string>
  readonly onSelectGate?: (id: string) => void
  readonly promotePrefill?: PolicyPromotePrefill | null
  readonly onPromoteConsumed?: () => void
}

export type LazyGateModule = { readonly default: ComponentType<LazyGatePanelProps> }
export type GateLoader = () => Promise<LazyGateModule>

export type LazyGateId =
  | "aws"
  | "gcp"
  | "googleworkspace"
  | "azure"
  | "cloudflare"
  | "railway"
  | "fly"
  | "hetzner"
  | "slack"
  | "ssbroker"
  | "polar"
  | "llm"
  | "mcp"
  | "pg"
  | "ssh"

export const lazyGateIds: ReadonlyArray<LazyGateId> = [
  "aws",
  "gcp",
  "googleworkspace",
  "azure",
  "cloudflare",
  "railway",
  "fly",
  "hetzner",
  "slack",
  "ssbroker",
  "polar",
  "llm",
  "mcp",
  "pg",
  "ssh",
]

const lazyGateIdSet: ReadonlySet<string> = new Set(lazyGateIds)

export const isLazyGateId = (id: string): id is LazyGateId => lazyGateIdSet.has(id)

export interface GatePanelRegistry {
  readonly load: (id: LazyGateId) => Promise<LazyGateModule>
  readonly preload: (id: string) => void
  readonly getComponent: (id: LazyGateId) => LazyExoticComponent<ComponentType<LazyGatePanelProps>>
  readonly reset: (id: LazyGateId) => void
}

/**
 * Builds a lazy-panel registry with deterministic failure surfacing and
 * non-poisoned retry: a failed promise stays cached so React's synchronous
 * transition retry reproduces the rejection cleanly into `GatePanelErrorBoundary`,
 * and `reset(id)` (called on Retry or when leaving a failed gate) evicts both
 * the promise and the `React.lazy` wrapper so the next attempt runs fresh.
 */
export const createGatePanelRegistry = (loaders: Record<LazyGateId, GateLoader>): GatePanelRegistry => {
  const inflightLoads = new Map<LazyGateId, Promise<LazyGateModule>>()
  const lazyComponents = new Map<LazyGateId, LazyExoticComponent<ComponentType<LazyGatePanelProps>>>()

  const reset = (id: LazyGateId): void => {
    inflightLoads.delete(id)
    lazyComponents.delete(id)
  }

  const load = (id: LazyGateId): Promise<LazyGateModule> => {
    const existing = inflightLoads.get(id)
    if (existing !== undefined) return existing
    const promise = loaders[id]()
    inflightLoads.set(id, promise)
    return promise
  }

  const preload = (id: string): void => {
    if (isLazyGateId(id)) {
      void load(id).catch(() => undefined)
    }
  }

  const getComponent = (id: LazyGateId): LazyExoticComponent<ComponentType<LazyGatePanelProps>> => {
    const existing = lazyComponents.get(id)
    if (existing !== undefined) return existing
    const component = lazy(() => load(id))
    lazyComponents.set(id, component)
    return component
  }

  return { load, preload, getComponent, reset }
}

const defaultRegistry = createGatePanelRegistry({
  aws: () => import("../components/AwsPolicyPanel").then((m) => ({ default: m.AwsPolicyPanel })),
  gcp: () => import("../components/GcpPolicyPanel").then((m) => ({ default: m.GcpPolicyPanel })),
  googleworkspace: () => import("../components/GoogleWorkspacePolicyPanel").then((m) => ({ default: m.GoogleWorkspacePolicyPanel })),
  azure: () => import("../components/AzurePolicyPanel").then((m) => ({ default: m.AzurePolicyPanel })),
  cloudflare: () => import("../components/CloudflarePolicyPanel").then((m) => ({ default: m.CloudflarePolicyPanel })),
  railway: () => import("../components/RailwayPolicyPanel").then((m) => ({ default: m.RailwayPolicyPanel })),
  fly: () => import("../components/FlyPolicyPanel").then((m) => ({ default: m.FlyPolicyPanel })),
  hetzner: () => import("../components/HetznerPolicyPanel").then((m) => ({ default: m.HetznerPolicyPanel })),
  slack: () => import("../components/SlackPolicyPanel").then((m) => ({ default: m.SlackPolicyPanel })),
  ssbroker: () => import("../components/SsbrokerPolicyPanel").then((m) => ({ default: m.SsbrokerPolicyPanel })),
  polar: () => import("../components/PolarPolicyPanel").then((m) => ({ default: m.PolarPolicyPanel })),
  llm: () => import("../components/LlmPolicyPanel").then((m) => ({ default: m.LlmPolicyPanel })),
  mcp: () => import("../components/McpPolicyPanel").then((m) => ({ default: m.McpPolicyPanel })),
  ssh: () => import("../components/SshPolicyPanel").then((m) => ({ default: m.SshPolicyPanel })),
  pg: () => import("../components/PgPolicyPanel").then((m) => ({ default: m.PgPolicyPanel })),
})

/** Starts (or returns the cached) dynamic import for a single non-default gate policy panel. */
export const loadGatePanel = defaultRegistry.load

/** Preloads a single gate's policy panel chunk if it is a lazy gate. */
export const preloadGatePanel = defaultRegistry.preload

/** Returns the cached (or freshly created after reset) `React.lazy` panel component for `id`. */
export const getLazyGatePanel = defaultRegistry.getComponent

/** Evicts any cached promise and `React.lazy` wrapper for `id` so the next render retries cleanly. */
export const resetGatePanel = defaultRegistry.reset
