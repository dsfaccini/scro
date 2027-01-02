import { assert, describe, it } from "@effect/vitest"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { createMemoryHistory, createRootRoute, createRouter, RouterProvider } from "@tanstack/react-router"
import { renderToStaticMarkup } from "react-dom/server"
import type { PasskeyList } from "../lib/api"
import { reads } from "../lib/reads"
import type { UpdateStatusResponse } from "../lib/update-check-api"
import { UpdateSettingsCard } from "./UpdateSettings"

const renderCard = async (status: UpdateStatusResponse, passkeys?: typeof PasskeyList.Type) => {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  client.setQueryData(reads.update.queryKey, status)
  if (passkeys !== undefined) client.setQueryData(reads.passkeys.queryKey, passkeys)
  const rootRoute = createRootRoute({
    component: () => (
      <QueryClientProvider client={client}>
        <UpdateSettingsCard />
      </QueryClientProvider>
    ),
  })
  const router = createRouter({ routeTree: rootRoute, history: createMemoryHistory({ initialEntries: ["/"] }) })
  await router.load()
  return renderToStaticMarkup(<RouterProvider router={router} />)
}

describe("UpdateSettingsCard", () => {
  it("hides the Updates for this vault card when SCRO_UPDATE_CHECK=off", async () => {
    const html = await renderCard({
      runningVersion: "v0.14.0",
      deployment: "other",
      autoCheck: false,
      lockedByEnv: true,
      checkedAt: null,
      lastError: null,
      dismissedVersion: null,
      latest: null,
      updateAvailable: false,
      noticeVisible: false,
    })
    assert.strictEqual(html, "")
    assert.notInclude(html, "Updates for this vault")
  })

  it("renders the Updates for this vault card when update checks are enabled", async () => {
    const html = await renderCard({
      runningVersion: "v0.14.0",
      deployment: "other",
      autoCheck: true,
      lockedByEnv: false,
      checkedAt: null,
      lastError: null,
      dismissedVersion: null,
      latest: null,
      updateAvailable: false,
      noticeVisible: false,
    })
    assert.include(html, "Updates for this vault")
    assert.include(html, "Check for updates automatically")
    assert.include(html, "Check now")
  })

  it("keeps the controls locked until the session is known to be the owner's, and read-only for anyone else", async () => {
    const status: UpdateStatusResponse = {
      runningVersion: "v0.14.0",
      deployment: "other",
      autoCheck: true,
      lockedByEnv: false,
      checkedAt: null,
      lastError: null,
      dismissedVersion: null,
      latest: null,
      updateAvailable: false,
      noticeVisible: false,
    }
    const switchTag = (html: string) => /<input[^>]*role="switch"[^>]*>/.exec(html)?.[0] ?? ""
    assert.include(switchTag(await renderCard(status)), "disabled")

    const owner = await renderCard(status, { available: true, passkeys: [] })
    assert.notInclude(switchTag(owner), "disabled")
    assert.include(owner, "Check now")

    const alice = await renderCard(status, { available: true, principalId: "alice", passkeys: [] })
    assert.include(switchTag(alice), "disabled")
    assert.notInclude(alice, "Check now")
    assert.include(alice, "Only the vault owner can change this.")
  })
})
