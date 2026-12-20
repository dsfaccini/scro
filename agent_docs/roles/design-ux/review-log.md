# Design and UX review log

One row per review pass (`ROLE.md`, "Keep UI and UX consistent"). The next pass starts after the commit in the last row's "Through" column.

| Date | Through | Commits that changed UI or UX | What the pass changed or logged |
|---|---|---|---|
| 2026-12-08 | `327c78a7` | — | Starting point, not a pass. Design system and standing role created at commit `327c78a7` (`C512`–`C514`). |
| 2026-12-09 | `f4df1b4e` | `5fec96b7`, `5c732575`, `d64298e7`, `fe1e2f1a`, `f4df1b4e` | Real-screenshot audit & final pre-launch style pass (`C530`–`C531`): global Gate 13px C503 scale, folded hairline Policy category cards + `"N ask"` badges (dropping `.mode-strip`), unified 6-gate Policy bar/search/rules, Menu primary links, Settings cards, History/Passkeys separate cards, un-truncated `.glance-row`, amber same-network warning, Vault topbar Extend/Lock + Settings sheet, anchored `rowMenu` popover, inline validation + CIDR quick-pick chips, post-store policy-signing copy, `#key-dialog` scroll & folder ellipsis fixes, and `>= 3:1` control/semantic borders. Checked `f4df1b4e` (M4 app pairing) styles for parity. Future follow-up logged per product owner: customize how policy controls display per provider so each provider's unique concepts feel more visual. |
