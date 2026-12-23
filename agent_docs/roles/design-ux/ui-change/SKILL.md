---
name: ui-change
description: Workflow for adding a screen, changing a layout or interaction pattern, or updating visual tokens across scro's gate app, vault page, or docs site. Load before editing UI files for non-trivial changes; skip for one-line copy fixes or backend-only work.
---

# UI change workflow

Follow these standing rules for every non-trivial change to `gate/apps/web/src/`, `proxy/internal/admin/assets/`, or `site/src/styles/`.

## Before editing

1. Read `docs/design/design-system.md` and `docs/design/tokens.json`.
2. Read the equivalent view on the sibling surface (`gate/apps/web/` vs `proxy/internal/admin/assets/`) so the edited screen inherits converged patterns instead of inventing local ones.
3. For a multi-step interactive flow, update or verify the explicit state machine in `gate/apps/web/src/ui-flows/` or `proxy/internal/admin/assets/ui-flows.js` (`docs/design/ui-states.md`).

## While building

- Reuse tokens from `docs/design/tokens.json`. Promote a repeated visual value to a shared token at 3 reuses with the same intent and migrate every caller in the same pass.
- Extract a shared component or CSS primitive at 3 reuses with the same semantic intent and migrate all call sites in the same pass.
- Size every interactive touch target with a `px` floor (`max(44px, …)` or `px` variables) so device text-size scaling (`Small`) never shrinks targets below WCAG 2.2 AA 2.5.8 (`24px`) or scro's phone usability floor (`44px`).
- Keep every mobile `<input>`, `<select>` and `<textarea>` at `font-size: max(16px, 1rem)` so iOS Safari never auto-zooms on focus.
- Keep `docs/design/design-system.md` true to the built code in the same commit.
- Build a gate app screen that asks for a decision as `gate/apps/web/src/components/ApprovalDecision.tsx` does: the sentence, then warnings, facts and one fold, then two buttons at the screen's end.
- When a UI check fails, change the page. Change the check only in the commit that changes the design rule it holds.
- When you redesign a page, extend the checks in the same commit:
  - add the class names you removed to `retired` in `scripts/check-ui-static.mjs`, with the decision and what replaced them;
  - delete the page's "until the redesign of" waivers there;
  - add a check of the page's pattern beside `checkDecisionScreen` or `checkSigningReview` in `scripts/browser-a11y-checks.mjs`, and call it where the browser suites call those.

## Verification

1. Run the surface checks: `bun run check` and `bun run browser` in `gate/`, `make check` and `make browser` in `proxy/`, `bun run build:docs` in `site/`.
2. For a new screen, layout change or token edit, capture phone (`390x844`) and desktop (`1280x800`) screenshots in light and dark, including interactive, error, empty and overlong states.
3. Spawn a fresh-context reviewer subagent with only those screenshots, `docs/design/design-system.md`, and the diff (no build transcript and no linter output) to check visual hierarchy, spacing, contrast, alignment and flow clarity, and to name each line the person does not need to act, each thing that looks tappable and is not, and each gap or row that differs from the same part of the approval screen. Fix material findings in one batch and re-verify once.

## Lessons

Keep only lessons not yet enforced by `scripts/check-ui-static.mjs` or `scripts/browser-a11y-checks.mjs`. Delete a lesson in the same commit that adds an automated check for it.

- 2026-12-08: Never use `display: none` to hide sibling controls when an input has focus (breaks forward keyboard Tab order); use visually collapsed, tabbable styling guarded by `:not(:focus-within)`.
- 2026-12-08: Any 1-tap delete without a confirmation step must show a 5 s inline "Removed — Undo" row and collapse smoothly (`grid-template-rows` + `opacity`, honoring `prefers-reduced-motion`) with zero layout jump for sibling rows; otherwise require confirmation.
- 2026-12-08: Preserve every form field value on validation failure (`Result.fail` / manual JS errors) and focus the first invalid field instead of stealing focus to a generic banner.
- 2026-12-08: Do not put manual `window.history.pushState` layer stacks on Gate `Modal` dialogs; TanStack Router owns `window.history` and `useBlocker`.
- 2026-12-08: On non-tabbed or first-run views (`#setup`, `#minted`, non-approval ceremonies, Gate Onboarding, History, Passkeys), keep visible orientation cues; never apply tab-view `.sr-only` heading hiding to first-run or setup screens. (Settings intentionally drops its visible title and primary tab bar per C513.)
- 2026-12-08: Never prompt coding agents with misleading UX heuristics (Miller's law, Hick's law, Above the fold, F-pattern, Zeigarnik effect) or cosmetic trends (squircles, glassmorphism blur, grain, spring physics, bento grids); name concrete invariants instead.
