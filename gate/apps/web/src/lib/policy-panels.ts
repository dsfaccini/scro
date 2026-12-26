import { type ComponentType, type LazyExoticComponent, lazy, type ReactNode } from "react"

export interface LazyGatePanelProps {
  readonly gatePick?: ReactNode
  readonly vaultUrl?: string | null
}

type LazyGateModule = { readonly default: ComponentType<LazyGatePanelProps> }
type GateLoader = () => Promise<LazyGateModule>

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
  | "llm"
  | "mcp"
  | "pg"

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
  "llm",
  "mcp",
  "pg",
]

const lazyGateIdSet: ReadonlySet<string> = new Set(lazyGateIds)

export const isLazyGateId = (id: string): id is LazyGateId => lazyGateIdSet.has(id)

const gatePanelLoaders: Record<LazyGateId, GateLoader> = {
  aws: () => import("../components/AwsPolicyPanel").then((m) => ({ default: m.AwsPolicyPanel })),
  gcp: () => import("../components/GcpPolicyPanel").then((m) => ({ default: m.GcpPolicyPanel })),
  googleworkspace: () => import("../components/GoogleWorkspacePolicyPanel").then((m) => ({ default: m.GoogleWorkspacePolicyPanel })),
  azure: () => import("../components/AzurePolicyPanel").then((m) => ({ default: m.AzurePolicyPanel })),
  cloudflare: () => import("../components/CloudflarePolicyPanel").then((m) => ({ default: m.CloudflarePolicyPanel })),
  railway: () => import("../components/RailwayPolicyPanel").then((m) => ({ default: m.RailwayPolicyPanel })),
  fly: () => import("../components/FlyPolicyPanel").then((m) => ({ default: m.FlyPolicyPanel })),
  hetzner: () => import("../components/HetznerPolicyPanel").then((m) => ({ default: m.HetznerPolicyPanel })),
  slack: () => import("../components/SlackPolicyPanel").then((m) => ({ default: m.SlackPolicyPanel })),
  llm: () => import("../components/LlmPolicyPanel").then((m) => ({ default: m.LlmPolicyPanel })),
  mcp: () => import("../components/McpPolicyPanel").then((m) => ({ default: m.McpPolicyPanel })),
  pg: () => import("../components/PgPolicyPanel").then((m) => ({ default: m.PgPolicyPanel })),
}

const inflightLoads = new Map<LazyGateId, Promise<LazyGateModule>>()

/** Starts (or returns the cached) dynamic import for a non-default gate policy panel. */
export const loadGatePanel = (id: LazyGateId): Promise<LazyGateModule> => {
  const existing = inflightLoads.get(id)
  if (existing !== undefined) return existing
  const promise = gatePanelLoaders[id]().catch((error: unknown) => {
    inflightLoads.delete(id)
    throw error
  })
  inflightLoads.set(id, promise)
  return promise
}

/** Preloads a single gate's policy panel chunk if it is a lazy gate. */
export const preloadGatePanel = (id: string): void => {
  if (isLazyGateId(id)) {
    void loadGatePanel(id).catch(() => undefined)
  }
}

/** Preloads inactive served gate policy panel chunks when the person interacts with the gate selector. */
export const preloadServedGatePanels = (gates: ReadonlyArray<string>, activeGate: string): void => {
  for (const id of gates) {
    if (id !== activeGate && isLazyGateId(id)) {
      void loadGatePanel(id).catch(() => undefined)
    }
  }
}

export const lazyGatePanels: Record<LazyGateId, LazyExoticComponent<ComponentType<LazyGatePanelProps>>> = {
  aws: lazy(() => loadGatePanel("aws")),
  gcp: lazy(() => loadGatePanel("gcp")),
  googleworkspace: lazy(() => loadGatePanel("googleworkspace")),
  azure: lazy(() => loadGatePanel("azure")),
  cloudflare: lazy(() => loadGatePanel("cloudflare")),
  railway: lazy(() => loadGatePanel("railway")),
  fly: lazy(() => loadGatePanel("fly")),
  hetzner: lazy(() => loadGatePanel("hetzner")),
  slack: lazy(() => loadGatePanel("slack")),
  llm: lazy(() => loadGatePanel("llm")),
  mcp: lazy(() => loadGatePanel("mcp")),
  pg: lazy(() => loadGatePanel("pg")),
}
