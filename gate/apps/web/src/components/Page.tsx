import { Link } from "@tanstack/react-router"
import type { ReactNode } from "react"
import { Menu, Nav, ScroLogoMark } from "./Nav"
import { NotificationBell } from "./Notifications"
import { PlaceReport } from "./Telemetry"
import { Hint } from "./ui"

/**
 * Every page's frame: a skip link, the header, then the page's main landmark.
 * Signed in, the scro logo button opens the navigation drawer, the
 * notifications bell sits at the right, and primary views sit as tabs below
 * when `tabs` is true. Signed out, a static closed logo links home.
 * `lede` is a line the person needs to act; `about` explains the page behind
 * an info hint beside the title. `narrow` fits a phone flow; `wide` fits the
 * policy matrix on a laptop.
 */
export function Page({
  title,
  lede,
  about,
  eyebrow,
  nav = true,
  tabs = true,
  width = "narrow",
  children,
}: {
  readonly title?: ReactNode
  readonly lede?: ReactNode
  readonly about?: ReactNode
  readonly eyebrow?: ReactNode
  readonly nav?: boolean
  /** Whether the header shows the primary tab row (Now | Policy | Proposals); approval and secondary menu views omit it. */
  readonly tabs?: boolean
  readonly width?: "narrow" | "wide"
  readonly children?: ReactNode
}) {
  return (
    <>
      <a className="skip-link" href="#main">
        Skip to content
      </a>
      <header className="app-header">
        <div className={`app-header-inner page-${width}`}>
          {nav ? (
            <Menu />
          ) : (
            <Link to="/" replace className="logo-menu-btn static-mark" aria-label="scro.dev">
              <ScroLogoMark />
              <span className="brand-domain" translate="no">
                scro.dev
              </span>
            </Link>
          )}
          {nav && <NotificationBell />}
          {nav && <PlaceReport />}
          {nav && tabs && <Nav />}
        </div>
      </header>
      <main id="main" tabIndex={-1} className={`page page-${width}`}>
        {title !== undefined && (
          <div className="page-header">
            {eyebrow !== undefined && <p className="eyebrow">{eyebrow}</p>}
            {about === undefined ? (
              <h1>{title}</h1>
            ) : (
              <div className="page-title">
                <h1>{title}</h1>
                {about !== undefined && <Hint label={typeof title === "string" ? `About ${title}` : "About this page"}>{about}</Hint>}
              </div>
            )}
            {lede !== undefined && <p className="lede">{lede}</p>}
          </div>
        )}
        {children}
      </main>
    </>
  )
}
