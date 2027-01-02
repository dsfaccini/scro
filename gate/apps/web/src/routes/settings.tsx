import { useQuery, useQueryClient } from "@tanstack/react-query"
import { createFileRoute } from "@tanstack/react-router"
import { AfterDecisionSetting } from "../components/AfterDecisionSetting"
import { ApprovalCommsSettings } from "../components/ApprovalCommsSettings"
import { GrantDurationShortcutsCard } from "../components/GrantDurationShortcutsCard"
import { Page } from "../components/Page"
import { PayloadVisibilityOverviewCard } from "../components/PayloadVisibilityCard"
import { Loading } from "../components/Loader"
import { SessionSignOutControls } from "../components/SessionSignOutCard"
import { Card, ErrorBanner, Field } from "../components/ui"
import { UpdateSettingsCard } from "../components/UpdateSettings"
import { useIsVaultOwner } from "../lib/vault-owner"
import type { AfterDecision } from "../lib/approval-api"
import { errorMessage } from "../lib/client"
import { reads } from "../lib/reads"
import { setTextSize, useTextSize } from "../lib/text-size"
import { type TextSize, textSizes } from "../lib/text-size-cookie"
import { onReturn, useReads } from "../ui-flows/flow"

export const Route = createFileRoute("/settings")({
  head: () => ({ meta: [{ title: "Settings · scro" }] }),
  component: Settings,
})

const textSizeNames: Record<TextSize, string> = { small: "Small", default: "Default", large: "Large", larger: "Larger" }

/** The person's settings (C506), which the menu opens: the text size on this device, then the Now page's. */
function Settings() {
  return (
    <Page tabs={false}>
      <h1 className="visually-hidden">Settings</h1>
      <div className="stack settings">
        <Card title="Display">
          <TextSizeSetting />
        </Card>
        <PersonSettingsCards />
        <PayloadVisibilityOverviewCard />
        <SessionsSettingsCard />
        <UpdateSettingsCard />
      </div>
    </Page>
  )
}

/** The text size, kept on this device; the page takes a pick at once. */
function TextSizeSetting() {
  const size = useTextSize()
  return (
    <Field label="Text size" hint="On this device">
      {(control) => (
        <select
          {...control}
          value={size}
          onChange={(event) => {
            const picked = textSizes.find((s) => s === event.currentTarget.value)
            if (picked !== undefined) setTextSize(picked)
          }}
        >
          {textSizes.map((s) => (
            <option key={s} value={s}>
              {textSizeNames[s]}
            </option>
          ))}
        </select>
      )}
    </Field>
  )
}

/**
 * Server-backed person settings sharing one `reads.settings` query and one
 * `onReturn` refetch subscription so returning to Settings reads once.
 */
function PersonSettingsCards() {
  const queries = useQueryClient()
  const settings = useQuery(reads.settings)
  const isOwner = useIsVaultOwner()
  useReads(onReturn, () => settings.refetch())
  const data = settings.data
  const loading = data === undefined ? (settings.error === null ? <Loading /> : <ErrorBanner>{errorMessage(settings.error)}</ErrorBanner>) : null
  return (
    <>
      <Card title="Now">
        {data === undefined ? (
          loading
        ) : (
          <AfterDecisionSetting
            value={data.afterDecision}
            skipApprovalDone={data.skipApprovalDone}
            onChange={(afterDecision: AfterDecision) =>
              queries.setQueryData(reads.settings.queryKey, { ...data, afterDecision })
            }
            onSkipChange={(skipApprovalDone: boolean) =>
              queries.setQueryData(reads.settings.queryKey, { ...data, skipApprovalDone })
            }
          />
        )}
      </Card>
      <Card>
        {data === undefined ? (
          loading
        ) : (
          <GrantDurationShortcutsCard
            value={data.grantDurations ?? [5, 15, 60, 240]}
            onChange={(grantDurations) =>
              queries.setQueryData(reads.settings.queryKey, { ...data, grantDurations: [...grantDurations] })
            }
          />
        )}
      </Card>
      <Card title="Approval communication">
        {data === undefined ? (
          loading
        ) : isOwner === undefined ? (
          <Loading />
        ) : (
          <ApprovalCommsSettings
            isOwner={isOwner}
            agentNoteMaxChars={data.agentNoteMaxChars ?? 500}
            defaultReplyTimeoutSeconds={data.defaultReplyTimeoutSeconds ?? 45}
            orgMaxReplyTimeoutSeconds={data.orgMaxReplyTimeoutSeconds ?? 300}
            onSaved={(next) =>
              queries.setQueryData(reads.settings.queryKey, { ...data, ...next })
            }
          />
        )}
      </Card>
    </>
  )
}

function SessionsSettingsCard() {
  const passkeys = useQuery(reads.passkeys)
  const principalId = passkeys.data?.principalId
  const current = passkeys.data?.passkeys.find((p) => p.current)
  const canVaultSignOut =
    passkeys.data !== undefined &&
    passkeys.data.available &&
    (principalId === undefined || principalId === "owner") &&
    current?.kind === "unlocks" &&
    (current.roles === undefined || current.roles.includes("owner") || current.roles.includes("org_admin"))
  return (
    <Card
      title="Sessions"
      about="A session is a browser signed in with a passkey. Signing out your devices keeps teammates signed in; emergency vault-wide sign-out ends every session on the vault."
    >
      <SessionSignOutControls principalId={principalId} canVaultSignOut={canVaultSignOut} />
    </Card>
  )
}
