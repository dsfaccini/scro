- C-choosable-grant-count [grants] The person can lower a grant's `uses` (`1..cap.uses`) on the approval page and carry it to the Vault page via `#approval=<id>&uses=<n>` — Lets the person bound spend or deletions by count (partly superseded by C-vault-choice-caps-and-uses).

- `POST /api/approvals/choose` accepts and validates optional `chosen.uses` (`1..widthCap.uses`) and stores it in `approvals.chosen`.
- `approveOnVault` passes `&uses=<n>` in the URL fragment when lowered; `parseHandoff` accepts optional `&uses=<positive safe integer>` on `#approval=` only. `C-vault-choice-caps-and-uses` carries optional `uses` directly in `RenderModel` `/grant/chosen`, prefers it over the URL fragment, bounds both by `choice.cap ?? offer.cap`, and adds an inline `uses` picker on the Vault page.
- `approval.finish` enforces `1 <= uses <= cap.uses` via `fitsCap`, and `GrantStore.use` stops covering once `uses` are spent.
