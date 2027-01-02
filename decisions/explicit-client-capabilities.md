- C-explicit-client-capabilities [gate] Negotiate `approval.begin` features via `client_capabilities[]` and `/api/health` `capabilities`, keep `supports_choice_cap` mapped only to `choice_cap_v1`, and lower legacy `offer.cap` to the kept choices' elementwise min — keeps older clients from building grants `approval.finish` refuses.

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
- `grant_durations_v1` gates `grant.durations`, the policy's own grant
  durations. When absent, the member is left out and the page offers the
  default durations (C-policy-grant-durations).
- `grant_group_v1` gates an offer with `grant.group`, the session group or run
  a grant may be limited to. When absent, the whole offer is `null` with an
  unsigned `info` context line, and the client approves once: an older client
  refuses the unknown member, and a grant without the group would reach the
  whole machine.
- `GET /api/health` advertises `capabilities: ["choice_cap_v1", "teardown_v1",
  "grant_durations_v1", "grant_group_v1"]` while keeping `choice_cap_v1: true`. The vault page
  sends both `supports_choice_cap: true` and `client_capabilities:
  ["choice_cap_v1", "teardown_v1", "grant_durations_v1", "grant_group_v1"]`, falling back on
  `400 bad_request` to `supports_choice_cap: true` alone and then to the bare
  body.
- `gate/apps/web/src/server/vault/legacy-compat.test.ts` checks every gate in
  `servedGates` across capability subsets to ensure every kept choice's grant
  at its shaped cap passes `checkedGrant`.
