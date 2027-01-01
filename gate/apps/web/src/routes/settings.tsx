import { useQuery, useQueryClient } from "@tanstack/react-query"
import { createFileRoute } from "@tanstack/react-router"
import { AfterDecisionSetting } from "../components/AfterDecisionSetting"
import { ApprovalCommsSettings } from "../components/ApprovalCommsSettings"
import { Page } from "../components/Page"
import { Loading } from "../components/Loader"
import { Card, ErrorBanner, Field } from "../components/ui"
import { UpdateSettings } from "../components/UpdateSettings"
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
        <Card title="Now">
          <NowSettings />
        </Card>
        <Card title="Approval communication">
          <CommsSettingsSection />
        </Card>
        <Card title="Updates for this vault">
          <UpdateSettings />
        </Card>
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

/** The Now page's settings: "After a decision", which saves for every device. */
function NowSettings() {
  const queries = useQueryClient()
  const settings = useQuery(reads.settings)
  useReads(onReturn, () => settings.refetch())
  if (settings.data === undefined) return settings.error === null ? <Loading /> : <ErrorBanner>{errorMessage(settings.error)}</ErrorBanner>
  return (
    <AfterDecisionSetting
      value={settings.data.afterDecision}
      skipApprovalDone={settings.data.skipApprovalDone}
      onChange={(afterDecision: AfterDecision) =>
        queries.setQueryData(reads.settings.queryKey, { ...settings.data, afterDecision })
      }
      onSkipChange={(skipApprovalDone: boolean) =>
        queries.setQueryData(reads.settings.queryKey, { ...settings.data, skipApprovalDone })
      }
    />
  )
}

function CommsSettingsSection() {
  const queries = useQueryClient()
  const settings = useQuery(reads.settings)
  useReads(onReturn, () => settings.refetch())
  if (settings.data === undefined) return settings.error === null ? <Loading /> : <ErrorBanner>{errorMessage(settings.error)}</ErrorBanner>
  return (
    <ApprovalCommsSettings
      agentNoteMaxChars={settings.data.agentNoteMaxChars ?? 500}
      defaultReplyTimeoutSeconds={settings.data.defaultReplyTimeoutSeconds ?? 45}
      orgMaxReplyTimeoutSeconds={settings.data.orgMaxReplyTimeoutSeconds ?? 300}
      onSaved={(next) =>
        queries.setQueryData(reads.settings.queryKey, { ...settings.data, ...next })
      }
    />
  )
}
