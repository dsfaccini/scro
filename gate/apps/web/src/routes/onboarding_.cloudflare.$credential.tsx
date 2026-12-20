import { createFileRoute } from "@tanstack/react-router"
import { CloudflareStoreChoice, storeChoiceAbout } from "../components/CloudflareStoreChoice"
import { Page } from "../components/Page"

/**
 * Where the vault page sends the person who stored a Cloudflare key with
 * "Let agents do what this token allows" (C365): the version that allows each
 * action on the token's account, signed on the vault page.
 */
export const Route = createFileRoute("/onboarding_/cloudflare/$credential")({
  head: () => ({ meta: [{ title: "Let agents do what this token allows · scro" }] }),
  component: StoreChoice,
})

function StoreChoice() {
  const { credential } = Route.useParams()
  return (
    <Page title="Let agents do what this token allows" about={storeChoiceAbout}>
      <CloudflareStoreChoice key={credential} credential={credential} />
    </Page>
  )
}
