import type { BrowserContext, Request } from "playwright-core"

export function observeBrowserFailure(
  context: BrowserContext,
  approvalRead: (request: Request) => string | undefined,
): {
  record(fields: Readonly<Record<string, unknown>>): void
  capture(directory?: string): Promise<void>
  stop(): void
}
