# SEO and AEO review log

One row per review pass (`ROLE.md`, "Keep public surfaces current"). The next pass starts after the commit in the last row's "Through" column.

| Date | Through | Commits that changed public surfaces | What the pass changed or logged |
|---|---|---|---|
| 2026-12-08 | `327c78a7` | — | Starting point, not a pass. Standing role created at commit `327c78a7` (`C512`, `C515`: allow all search and training bots, pre-launch static discovery, trimmed `llms*.txt`, self-hosted anti-indexing). |
| 2026-12-20 | `2ee750e9` | `9f5748c6`, `a9846bdf`, `2ee750e9` (scoped pass: Two-Wall machine identity only) | Audited `site/src/pages/home.astro`, `README.md`, `docs/why-scro.md`, and `site/pages.ts` against `decisions/hardware-machine-identity.md`; landed via PR #44 (`2ee750e9`: meta description, hero lead, `#how-it-works` node, Wall 1/2 cards, `README.md` `##` heading & `scro session`, `docs/why-scro.md` live-`allow` caveat, 4 `site/pages.ts` descriptions; `Organization.description` left unchanged). Remaining commits between `327c78a7` and `2ee750e9` were not part of this scoped pass and should be checked on the next full pass. |
