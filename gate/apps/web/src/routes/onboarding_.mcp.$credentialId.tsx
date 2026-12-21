import { createFileRoute } from "@tanstack/react-router"
import { McpStoreChoice, mcpStoreChoiceAbout } from "../components/McpStoreChoice"
import { Page } from "../components/Page"

/**
 * Where the vault page sends the person who stored an MCP server key with
 * "Allow all tools on this MCP server": signs the wildcard allow policy
 * version with a loophole warning and no schemaSha256 pin.
 */
export const Route = createFileRoute("/onboarding_/mcp/$credentialId")({
  head: () => ({ meta: [{ title: "Allow all tools on this MCP server · scro" }] }),
  component: McpStoreChoicePage,
})

function McpStoreChoicePage() {
  const { credentialId } = Route.useParams()
  return (
    <Page title="Allow all tools on this MCP server" about={mcpStoreChoiceAbout}>
      <McpStoreChoice key={credentialId} credentialId={credentialId} />
    </Page>
  )
}
