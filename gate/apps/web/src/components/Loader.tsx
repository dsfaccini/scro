import { type ReactNode, useEffect, useState } from "react"

/** The brand's three waiting animations; a wait shows one of them, picked at random (C-brand-loaders). */
const loaderKinds = ["turn", "trace", "relay"] as const
type LoaderKind = (typeof loaderKinds)[number]

export const pickLoader = (random: number): LoaderKind => loaderKinds[Math.floor(random * loaderKinds.length)] ?? "relay"

/** The brackets mark, drawn. The words beside it carry the meaning, so a screen reader skips it. */
export function LoaderMark({ kind }: { readonly kind: LoaderKind }) {
  return (
    <span className="loader" data-kind={kind} data-state="working" aria-hidden="true">
      <svg viewBox="0 0 380 380" focusable="false">
        <g transform="translate(190 190)">
          <g className="loader-mark">
            <g transform="rotate(45)">
              <g className="loader-b1">
                <polygon className="loader-bracket" pathLength="100" points="-112,-60 -82,-60 -82,60 38,60 38,90 -112,90" />
              </g>
              <g className="loader-b2">
                <polygon className="loader-bracket" pathLength="100" points="112,60 82,60 82,-60 -38,-60 -38,-90 112,-90" />
              </g>
            </g>
            <circle className="loader-dot" r="24" />
          </g>
        </g>
      </svg>
    </span>
  )
}

/**
 * A wait: its words with a loader beside them, or above them in the middle
 * when `page`, for a view with nothing else to show yet. The pick is state of
 * the wait, so a redraw keeps it. The browser picks after the first paint: the
 * server's HTML holds an empty box of the same size.
 */
export function Loading({ page = false, children = "Loading…" }: { readonly page?: boolean; readonly children?: ReactNode }) {
  const [kind, setKind] = useState<LoaderKind | null>(null)
  useEffect(() => setKind(pickLoader(Math.random())), [])
  return (
    <p className={page ? "muted wait-page" : "muted"} role="status">
      {page ? (
        <>
          {kind === null ? <span className="loader" aria-hidden="true" /> : <LoaderMark kind={kind} />}
          <span>{children}</span>
        </>
      ) : (
        <span className="wait">
          {kind === null ? <span className="loader" aria-hidden="true" /> : <LoaderMark kind={kind} />}
          <span>{children}</span>
        </span>
      )}
    </p>
  )
}
