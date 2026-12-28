- C-explicit-client-capabilities [gate] Negotiate `approval.begin` features through `client_capabilities[]` (ignoring unknown names) and `/api/health` `capabilities`, keep `supports_choice_cap: true` mapped strictly to `choice_cap_v1` (never `teardown_v1`), and lower legacy `offer.cap` to the elementwise minimum of kept choices' effective caps — prevents older clients from receiving unsupported widths or building widened grants that `approval.finish` refuses.

`approval.begin` accepts optional `client_capabilities` (at most 32 strings
matching `^[a-z0-9_]{1,64}$`; malformed or oversized arrays return `400
bad_request`, and unknown names are ignored for forward compatibility) alongside
legacy `supports_choice_cap?: boolean`.

- `choice_cap_v1` gates `anyResource`, per-choice `cap` members, and
  `chosen.uses`. When absent, `shapeOfferForLegacyClient` lowers `offer.cap` to
  the elementwise minimum of kept choices' effective caps (`choice.cap ??
  offer.cap`), drops `chosen` to `null` if its width was dropped or if its
  `minutes` or `uses` exceeds the lowered cap, and strips `uses` from any
  surviving `chosen`.
- `teardown_v1` gates the `teardown` grant width independently of
  `choice_cap_v1`, so legacy clients that send only `supports_choice_cap: true`
  never receive `teardown` offers. When a stored `teardown` pick is omitted,
  `chosen` drops to `null` with an unsigned `info` context line explaining the
  approve-once fallback.
- `GET /api/health` advertises `capabilities: ["choice_cap_v1", "teardown_v1"]`
  while keeping `choice_cap_v1: true`. The vault page sends both
  `supports_choice_cap: true` and `client_capabilities: ["choice_cap_v1",
  "teardown_v1"]`, falling back on `400 bad_request` to `supports_choice_cap:
  true` alone and then to the bare body.
- `gate/apps/web/src/server/vault/legacy-compat.test.ts` checks every gate in
  `servedGates` across capability subsets to ensure every kept choice's grant
  at its shaped cap passes `checkedGrant`.
