import { Link } from "@tanstack/react-router"
import { useId } from "react"
import type { UpdateNotice } from "../lib/update-check-api"
import { Icon } from "./icons"

/**
 * Calm update row rendered under `Now` → `For you to sort out` (strictly
 * below waiting agents, never inside an individual approval sheet).
 */
export function UpdateNoticeSection({ notice }: { readonly notice: UpdateNotice }) {
  const headingId = useId()
  const title = notice.security
    ? `Security update v${notice.version} available`
    : `scro v${notice.version} is available`
  const detail = notice.security
    ? `Upgrade promptly · ${notice.estimatedDuration} + 1 tap`
    : `${notice.estimatedDuration} · 1 passkey tap to unlock`
  return (
    <section className="now-section update-notice-section" aria-labelledby={headingId}>
      <h2 id={headingId} className="update-section-heading">
        For you to sort out
      </h2>
      <ul className="list">
        <li>
          <Link to="/update" className="list-row update-notice-link">
            <span className={notice.security ? "update-notice-icon is-security" : "update-notice-icon"}>
              <Icon name={notice.security ? "alert" : "upload"} />
            </span>
            <span className="list-main">
              <span className="list-title">{title}</span>
              <span className={notice.security ? "list-meta update-notice-security" : "list-meta"}>
                {detail}
              </span>
            </span>
            <span className="chevron" aria-hidden="true">
              <Icon name="chevron" />
            </span>
          </Link>
        </li>
      </ul>
    </section>
  )
}
