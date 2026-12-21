- C-choosable-grant-count [grants] The person can lower a grant's `uses` (`1..cap.uses`) on the approval page and carry it to the Vault page via `#approval=<id>&uses=<n>`, keeping `v: 1` `RenderModel` and `approval.begin` strictly closed. — Lets the person bound spend or deletions by count without breaking v1.0 Vault clients.

- `POST /api/approvals/choose` accepts and validates optional `chosen.uses` (`1..widthCap.uses`) and stores it in `approvals.chosen`.
- `withChosen` strips `uses` so `/grant/chosen` inside `v: 1` `RenderModel` contains only `{width, minutes, audience?}`, and `approval.begin` returns only `{ceremony_id, model}`.
- `approveOnVault` passes `&uses=<n>` in the URL fragment when lowered; `parseHandoff` accepts optional `&uses=<positive safe integer>` on `#approval=` only, and the Vault web page clamps it to `1..offer.cap.uses` when building the signed grant text.
- `approval.finish` enforces `1 <= uses <= cap.uses` via `fitsCap`, and `GrantStore.use` stops covering once `uses` are spent.
