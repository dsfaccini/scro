import { useEffect, useRef, useState } from "react"
import { Icon } from "./icons"

/** The fields of `GET /api/policy?gate=<gate>` copied as an inspectable policy snapshot. */
export interface PolicySnapshotSource<P> {
  readonly gate: string
  readonly version: number | null
  readonly signedAt: number | null
  readonly policy: P
}

/** Formats the in-force policy snapshot JSON matching `GET /api/policy?gate=<gate>`. */
export const policySnapshotJson = <P,>(inForce: PolicySnapshotSource<P>): string =>
  JSON.stringify(
    {
      gate: inForce.gate,
      version: inForce.version,
      signedAt: inForce.signedAt,
      policy: inForce.policy,
    },
    null,
    2,
  )

type CopyStatus = "idle" | "copied" | "failed"

/** Copies the in-force policy JSON to the clipboard with immediate visual and screen-reader feedback. */
export function CopyPolicyButton<P>({ inForce }: { readonly inForce: PolicySnapshotSource<P> }) {
  const [status, setStatus] = useState<CopyStatus>("idle")
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null)

  useEffect(
    () => () => {
      if (timerRef.current !== null) clearTimeout(timerRef.current)
    },
    [],
  )

  const copy = () => {
    const json = policySnapshotJson(inForce)
    if (timerRef.current !== null) clearTimeout(timerRef.current)
    const finish = (next: CopyStatus) => {
      setStatus(next)
      timerRef.current = setTimeout(() => setStatus("idle"), 2000)
    }
    if (typeof navigator === "undefined" || navigator.clipboard === undefined) {
      finish("failed")
      return
    }
    navigator.clipboard.writeText(json).then(
      () => finish("copied"),
      () => finish("failed"),
    )
  }

  const copied = status === "copied"
  const label = copied ? "Copied" : status === "failed" ? "Copy failed" : "Copy policy"

  return (
    <>
      <button
        type="button"
        className={`policy-copy${copied ? " copied" : ""}`}
        aria-label={copied ? "Copied policy" : "Copy policy"}
        title={label}
        onClick={copy}
      >
        <Icon name={copied ? "check" : "copy"} />
        <span className="policy-copy-label">{label}</span>
      </button>
      <span className="visually-hidden" role="status" aria-live="polite">
        {copied ? "Copied policy JSON." : status === "failed" ? "Could not copy policy JSON." : ""}
      </span>
    </>
  )
}
