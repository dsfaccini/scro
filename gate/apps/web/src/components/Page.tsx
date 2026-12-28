import { Link } from "@tanstack/react-router"
import type { ReactNode } from "react"
import { scroVersion } from "../lib/version"
import { Menu, Nav } from "./Nav"
import { NotificationBell } from "./Notifications"
import { PlaceReport } from "./Telemetry"
import { Hint } from "./ui"

/**
 * Every page's frame: a skip link, the header, then the page's main landmark.
 * The header (C228): signed in, the burger that opens the menu; the brand;
 * the scro version and the copyright in small type at its top right; signed
 * in, the notifications bell and the primary views as tabs, each its icon
 * and its name (C506).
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
  /** Whether the header shows the primary tab row (Now | Policy | Proposals); secondary menu views like Settings omit it. */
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
          {nav && <Menu />}
          <Link to="/" replace className="brand" translate="no">
            scro
          </Link>
          <p className="app-version">
            <span translate="no">{scroVersion}</span>
            <span>© 2026 David Sanchez</span>
          </p>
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
