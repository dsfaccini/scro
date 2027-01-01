import type { Mode } from "@scro/core"
import { type ComponentProps, type ReactNode, useEffect, useId, useLayoutEffect, useRef, useState } from "react"
import { formatTime, timeAgo } from "../lib/time"
import { Icon, type IconName } from "./icons"

// The design system's components. Each one is a thin wrapper over the classes
// in styles.css, so a page reads as structure, not styling.

const cx = (...parts: ReadonlyArray<string | false | undefined>) => parts.filter(Boolean).join(" ")

type ButtonVariant = "primary" | "secondary" | "ghost" | "approve" | "deny" | "danger"

/**
 * `danger` is for a control that gives access away or cannot be undone; it
 * always shows the warning icon. `approve` and `deny` are the two decisions
 * on an approval and are always the same size.
 */
export function Button({
  variant = "secondary",
  size,
  block = false,
  icon,
  className,
  children,
  type = "button",
  ...rest
}: ComponentProps<"button"> & {
  readonly variant?: ButtonVariant
  readonly size?: "sm" | "lg"
  readonly block?: boolean
  readonly icon?: IconName
}) {
  const shown = icon ?? (variant === "danger" ? "alert" : undefined)
  return (
    <button
      type={type}
      className={cx("btn", `btn-${variant}`, size && `btn-${size}`, block && "btn-block", className)}
      {...rest}
    >
      {shown && <Icon name={shown} />}
      {children}
    </button>
  )
}

/**
 * A surface for one topic, with an optional heading that names the section.
 * `description` is a line the person needs to act; `about` explains the
 * section behind an info hint beside the heading, whose button `aboutLabel`
 * names when the title is not plain text.
 */
export function Card({
  title,
  description,
  about,
  aboutLabel,
  actions,
  children,
  className,
  id,
}: {
  readonly title?: ReactNode
  readonly description?: ReactNode
  readonly about?: ReactNode
  readonly aboutLabel?: string
  readonly actions?: ReactNode
  readonly children?: ReactNode
  readonly className?: string
  readonly id?: string
}) {
  const headingId = useId()
  return (
    <section className={cx("card", className)} id={id} aria-labelledby={title === undefined ? undefined : headingId}>
      {title !== undefined && (
        <div className="card-header">
          {about === undefined ? (
            <h2 id={headingId}>{title}</h2>
          ) : (
            <div className="card-title">
              <h2 id={headingId}>{title}</h2>
              <Hint label={aboutLabel ?? (typeof title === "string" ? `About ${title}` : "About this section")}>{about}</Hint>
            </div>
          )}
          {actions}
          {description !== undefined && <p>{description}</p>}
        </div>
      )}
      {children}
    </section>
  )
}

type Tone = "neutral" | "accent" | "allow" | "ask" | "deny"

export function Badge({
  tone = "neutral",
  icon,
  children,
}: {
  readonly tone?: Tone
  readonly icon?: IconName
  readonly children: ReactNode
}) {
  return (
    <span className={cx("badge", tone !== "neutral" && `badge-${tone}`)}>
      {icon && <Icon name={icon} />}
      {children}
    </span>
  )
}

const modeIcons: Record<Mode | "locked", IconName> = { allow: "check", ask: "ask", deny: "x", locked: "lock" }

/** A mode as a badge: the word, its color and its icon. A locked action shows `locked deny`. */
export function ModeBadge({ mode }: { readonly mode: Mode | "locked" }) {
  return (
    <span className={`badge badge-mode badge-${mode === "locked" ? "deny" : mode}`}>
      <Icon name={modeIcons[mode]} />
      {mode === "locked" ? "locked deny" : mode}
    </span>
  )
}

const bannerIcons = { info: "info", success: "check", warning: "alert", danger: "alert" } as const

export function Banner({
  tone,
  title,
  icon,
  alert = false,
  children,
}: {
  readonly tone: keyof typeof bannerIcons
  readonly title?: ReactNode
  readonly icon?: IconName
  /** Announce it to a screen reader as soon as it appears. */
  readonly alert?: boolean
  readonly children?: ReactNode
}) {
  return (
    <div className={`banner banner-${tone}`} role={alert ? "alert" : undefined}>
      <Icon name={icon ?? bannerIcons[tone]} />
      <div className="banner-body">
        {title !== undefined && <p className="banner-title">{title}</p>}
        {children}
      </div>
    </div>
  )
}

/** A failed step: what happened and what to do, announced when it appears. */
export function ErrorBanner({ children }: { readonly children: ReactNode }) {
  return (
    <Banner tone="danger" alert>
      <p>{children}</p>
    </Banner>
  )
}

/** Scrolls to the top and moves focus to an outcome container when `active` becomes true (R5). */
export function useOutcomeFocus<T extends HTMLElement = HTMLDivElement>(active: boolean) {
  const ref = useRef<T>(null)
  useEffect(() => {
    if (!active) return
    window.scrollTo({ top: 0 })
    ref.current?.focus({ preventScroll: true })
  }, [active])
  return ref
}

/** An outcome banner that scrolls to the top and receives focus when mounted (R5). */
export function OutcomeBanner({
  tone = "success",
  title,
  children,
}: {
  readonly tone?: keyof typeof bannerIcons
  readonly title?: ReactNode
  readonly children: ReactNode
}) {
  const ref = useOutcomeFocus<HTMLDivElement>(true)
  return (
    <div ref={ref} tabIndex={-1} className="outcome">
      <Banner tone={tone} title={title}>
        {children}
      </Banner>
    </div>
  )
}

/** Label and value pairs: stacked on a phone, two columns on a laptop. */
export function FactList({ children }: { readonly children: ReactNode }) {
  return <dl className="facts">{children}</dl>
}

export function Fact({ label, children }: { readonly label: ReactNode; readonly children: ReactNode }) {
  return (
    <div className="fact">
      <dt>{label}</dt>
      <dd>{children}</dd>
    </div>
  )
}

export function EmptyState({
  icon,
  title,
  children,
}: {
  readonly icon: IconName
  readonly title: ReactNode
  readonly children?: ReactNode
}) {
  return (
    <div className="empty">
      <span className="empty-icon">
        <Icon name={icon} />
      </span>
      <p className="empty-title">{title}</p>
      {children}
    </div>
  )
}

/** How long ago, with the full date and time in the element's metadata. */
export function Ago({ millis }: { readonly millis: number }) {
  return (
    <time dateTime={new Date(millis).toISOString()} title={formatTime(millis)}>
      {timeAgo(millis)}
    </time>
  )
}

/** Where a hint stands: closed, shown while hovered or focused, or pinned open by a tap or click. */
export type HintState = "closed" | "shown" | "pinned"

/**
 * What happens to a hint: a mouse enters or leaves it, focus enters it or
 * leaves it for no other control, a tap or click on its button, or Escape, a
 * tap outside it, or focus moving to another control.
 */
export type HintEvent = "hover" | "leave" | "focus" | "blur" | "tap" | "dismiss"

/** A hint's next state. Leaving closes only a shown hint, so a pinned one stays until a tap, Escape or a tap outside. */
export const nextHint = (state: HintState, event: HintEvent): HintState => {
  switch (event) {
    case "hover":
    case "focus":
      return state === "closed" ? "shown" : state
    case "leave":
    case "blur":
      return state === "shown" ? "closed" : state
    case "tap":
      return state === "pinned" ? "closed" : "pinned"
    case "dismiss":
      return "closed"
  }
}

/**
 * Puts a hint's explanation under its button, or over it where only that side
 * has the room, within the screen's edges that `.hint-body`'s `scroll-margin`
 * keeps clear. One too tall for its side scrolls, and takes focus so that the
 * keyboard scrolls it. Set through the CSSOM: the CSP blocks a `style`
 * attribute in the page's HTML.
 */
const placeHint = (button: HTMLElement, body: HTMLElement) => {
  const gap = 4
  const at = button.getBoundingClientRect()
  const { clientWidth, clientHeight } = document.documentElement
  const style = getComputedStyle(body)
  const above = at.top - gap - parseFloat(style.scrollMarginTop)
  const below = clientHeight - at.bottom - gap - parseFloat(style.scrollMarginBottom)
  const height = body.scrollHeight + body.offsetHeight - body.clientHeight
  const over = height > below && above > below
  const room = over ? above : below
  body.style.maxHeight = `${room}px`
  body.style.top = `${over ? at.top - gap - Math.min(height, above) : at.bottom + gap}px`
  body.style.left = `${Math.max(parseFloat(style.scrollMarginLeft), Math.min(at.left, clientWidth - parseFloat(style.scrollMarginRight) - body.offsetWidth))}px`
  const names = { tabindex: "0", role: "group", "aria-label": button.getAttribute("aria-label") ?? "" }
  for (const [name, value] of Object.entries(names)) {
    if (height > room) body.setAttribute(name, value)
    else body.removeAttribute(name)
  }
}

/**
 * An explanation behind an info button, for text a person reads only when
 * they want it (C130). Hover or focus shows it; a tap or click pins it open
 * until the next tap, Escape or a tap outside, so it opens on a touch screen,
 * which has no hover. It opens over the page beside the button, as wide as
 * its text needs, whatever holds the hint. Put the hint directly in the
 * paragraph it explains, never in a `<label>`, and give it only text, code
 * and links.
 * Never put a warning the person must read before signing in a hint. Not a
 * `Field`'s `hint`, the line always shown under its control.
 */
export function Hint({
  label,
  icon = "info",
  trigger,
  className,
  buttonClass,
  children,
}: {
  readonly label: string
  readonly icon?: IconName
  readonly trigger?: ReactNode
  readonly className?: string
  readonly buttonClass?: string
  readonly children: ReactNode
}) {
  const id = useId()
  const root = useRef<HTMLSpanElement>(null)
  const button = useRef<HTMLButtonElement>(null)
  const body = useRef<HTMLSpanElement>(null)
  const leaving = useRef<ReturnType<typeof setTimeout>>(undefined)
  const [state, setState] = useState<HintState>("closed")
  const send = (event: HintEvent) => setState((current) => nextHint(current, event))
  /** Closes the hint. The keyboard's focus goes from the text that hides to its button, which first shows it. */
  const close = () => {
    if (document.activeElement === body.current) button.current?.focus({ preventScroll: true })
    setState("closed")
  }

  useEffect(() => {
    if (state === "closed") return
    const outside = (event: PointerEvent) => {
      if (!(event.target instanceof Node && root.current?.contains(event.target))) setState("closed")
    }
    const escape = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault()
        event.stopPropagation()
        close()
      }
    }
    document.addEventListener("pointerdown", outside)
    document.addEventListener("keydown", escape, true)
    return () => {
      document.removeEventListener("pointerdown", outside)
      document.removeEventListener("keydown", escape, true)
    }
  }, [state])

  const open = state !== "closed"
  useLayoutEffect(() => {
    const [from, text] = [button.current, body.current]
    if (!open || from === null || text === null) return
    // A browser without popovers, such as Safari 16, shows it as a fixed box, on its z-index.
    const popovers = "showPopover" in HTMLElement.prototype
    if (popovers) text.showPopover()
    let seen = false
    let placed = ""
    const follow = () => {
      const { top, bottom, left, width } = from.getBoundingClientRect()
      const { clientWidth, clientHeight } = document.documentElement
      const onScreen = width > 0 && bottom >= 0 && top <= clientHeight
      if (seen && !onScreen) return close()
      seen = onScreen
      const place = [top, bottom, left, clientWidth, clientHeight, text.scrollHeight].join()
      if (place !== placed) placeHint(from, text)
      placed = place
    }
    follow()
    window.addEventListener("scroll", follow, true)
    window.addEventListener("resize", follow)
    // A refresh can move the button with no scroll or resize. Safari stops a scroll by arrow key while animation
    // frames run and when a write lands during it, so this is a timer, and it writes only a new place.
    const moved = setInterval(follow, 100)
    return () => {
      window.removeEventListener("scroll", follow, true)
      window.removeEventListener("resize", follow)
      clearInterval(moved)
      if (popovers) text.hidePopover()
    }
  }, [open])

  useEffect(() => () => clearTimeout(leaving.current), [])

  return (
    <span
      ref={root}
      className={cx("hint", className)}
      onPointerEnter={(event) => {
        if (event.pointerType !== "mouse") return
        clearTimeout(leaving.current)
        send("hover")
      }}
      onPointerLeave={(event) => {
        if (event.pointerType !== "mouse") return
        // Time for the pointer to cross from the button to the explanation.
        leaving.current = setTimeout(() => send("leave"), 150)
      }}
      onBlur={(event) => {
        const next = event.relatedTarget
        if (next instanceof Node && root.current?.contains(next)) return
        // A click on plain text moves focus to no control and keeps a pinned hint.
        send(next === null ? "blur" : "dismiss")
      }}
    >
      <button
        ref={button}
        type="button"
        className={cx("hint-button", trigger !== undefined && "hint-button-labeled", buttonClass)}
        aria-label={label}
        aria-expanded={open}
        aria-controls={id}
        onFocus={() => send("focus")}
        onClick={() => send("tap")}
      >
        <Icon name={icon} />
        {trigger}
      </button>
      <span ref={body} id={id} className="hint-body" popover="manual" hidden={!open}>
        {children}
      </span>
    </span>
  )
}

/**
 * A modal dialog: the browser's own `<dialog>` with `showModal`, so focus
 * moves into it and stays there, Escape closes it, the page behind is inert,
 * and on close focus goes back to the control that opened it. A tap on the
 * backdrop closes it too. `open` says whether it shows; `onClose` runs
 * however it closed.
 */
const SIDE_CLOSE_MS = 220

const prefersReducedMotion = (): boolean =>
  typeof window !== "undefined" && typeof window.matchMedia === "function" && window.matchMedia("(prefers-reduced-motion: reduce)").matches

export function Modal({
  open,
  title,
  ariaLabel,
  header,
  footer,
  side = false,
  onClose,
  children,
}: {
  readonly open: boolean
  readonly title: ReactNode
  readonly ariaLabel?: string
  readonly header?: ReactNode
  readonly footer?: ReactNode
  /** A panel at the left edge, full height, as the menu is; else centered. */
  readonly side?: boolean
  readonly onClose: () => void
  readonly children: ReactNode
}) {
  const ref = useRef<HTMLDialogElement>(null)
  const headingRef = useRef<HTMLHeadingElement>(null)
  const backdropDown = useRef(false)
  const closeTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined)
  const [closing, setClosing] = useState(false)
  const headingId = useId()

  useEffect(() => {
    const dialog = ref.current
    if (dialog === null) return
    clearTimeout(closeTimer.current)
    closeTimer.current = undefined
    if (open) {
      setClosing(false)
      if (!dialog.open) {
        dialog.showModal()
        // Focus the heading rather than Close so Enter/Space never dismisses the dialog at once.
        headingRef.current?.focus({ preventScroll: true })
      }
      return
    }
    if (!dialog.open) {
      setClosing(false)
      return
    }
    if (!side || prefersReducedMotion()) {
      setClosing(false)
      dialog.close()
      return
    }
    setClosing(true)
    const finish = () => {
      clearTimeout(closeTimer.current)
      closeTimer.current = undefined
      setClosing(false)
      if (dialog.open) dialog.close()
    }
    const onEnd = (event: TransitionEvent) => {
      if (event.target === dialog && event.propertyName === "transform") finish()
    }
    dialog.addEventListener("transitionend", onEnd)
    closeTimer.current = setTimeout(finish, SIDE_CLOSE_MS + 40)
    return () => {
      dialog.removeEventListener("transitionend", onEnd)
      clearTimeout(closeTimer.current)
      closeTimer.current = undefined
    }
  }, [open, side])

  const requestClose = () => {
    if (side && !prefersReducedMotion()) onClose()
    else ref.current?.close()
  }

  return (
    <dialog
      ref={ref}
      className={cx("modal", side && "modal-side", closing && "is-closing")}
      aria-label={ariaLabel}
      aria-labelledby={ariaLabel === undefined ? headingId : undefined}
      onCancel={(event) => {
        if (side && !prefersReducedMotion()) {
          event.preventDefault()
          onClose()
        }
      }}
      onClose={onClose}
      onPointerDown={(event) => {
        backdropDown.current = event.target === event.currentTarget
      }}
      onClick={(event) => {
        // The dialog has no padding, so a click on the dialog itself is a click on the backdrop.
        if (backdropDown.current && event.target === event.currentTarget) requestClose()
        backdropDown.current = false
      }}
    >
      <div className={cx("modal-body", side && "drawer-panel-body")}>
        <div className={cx("modal-head", side && "drawer-head")}>
          {header !== undefined ? (
            <h2 ref={headingRef} id={headingId} tabIndex={-1} className="drawer-title">
              {header}
            </h2>
          ) : (
            <h2 ref={headingRef} id={headingId} tabIndex={-1}>
              {title}
            </h2>
          )}
          <button type="button" className="modal-close" aria-label={side ? "Close menu" : "Close"} onClick={requestClose}>
            <Icon name="x" />
          </button>
        </div>
        <div className={cx(side && "drawer-scroll")}>{children}</div>
        {footer !== undefined && <div className="drawer-foot">{footer}</div>}
      </div>
    </dialog>
  )
}

/**
 * A labeled form control with optional hint and error lines under it. `children` gets the id,
 * `aria-describedby` and `aria-invalid` to put on the control, so the label names it and a
 * screen reader reads the error and hint after the name.
 */
export function Field({
  label,
  hint,
  error,
  children,
}: {
  readonly label: ReactNode
  readonly hint?: ReactNode
  readonly error?: ReactNode
  readonly children: (control: {
    readonly id: string
    readonly "aria-describedby"?: string
    readonly "aria-invalid"?: true
  }) => ReactNode
}) {
  const id = useId()
  const hintId = `${id}-hint`
  const errorId = `${id}-error`
  const describedBy = [error !== undefined ? errorId : undefined, hint !== undefined ? hintId : undefined].filter(Boolean).join(" ")
  return (
    <div className="field">
      <label htmlFor={id} className="field-label">
        {label}
      </label>
      {children({
        id,
        ...(describedBy === "" ? {} : { "aria-describedby": describedBy }),
        ...(error === undefined ? {} : { "aria-invalid": true }),
      })}
      {error !== undefined && (
        <p className="field-error" id={errorId} role="alert">
          <Icon name="alert" />
          <span>{error}</span>
        </p>
      )}
      {hint !== undefined && (
        <p className="field-hint" id={hintId}>
          {hint}
        </p>
      )}
    </div>
  )
}

/** One numbered step of a flow, as a card. A done step shows a check instead of its number. */
export function Step({
  number,
  title,
  done = false,
  children,
}: {
  readonly number: number
  readonly title: ReactNode
  readonly done?: boolean
  readonly children: ReactNode
}) {
  const headingId = useId()
  return (
    <section className={cx("card", "step", done && "step-done")} aria-labelledby={headingId}>
      <div className="step-header">
        <span className="step-number" aria-hidden="true">
          {done ? <Icon name="check" /> : number}
        </span>
        <h2 id={headingId}>
          <span className="visually-hidden">Step {number}: </span>
          {title}
        </h2>
      </div>
      <div className="step-body">{children}</div>
    </section>
  )
}
