- C-polar-preset [presets] Polar is two presets, `polar` and `polar-sandbox`, one per environment, with no service gate. Production allows additive writes by name, asks before changes and deletes, and denies a write whose body alone says how much money moves until a gate shows it. The sandbox is wholly open — an agent builds freely where no money moves, and no one approves money blind.

- A route that no allow, ask or deny rule names is refused, so a route Polar adds is classified before it runs.
- Denied: `POST /v1/refunds`, `PATCH /v1/subscriptions/*`, tokens and OAuth, webhook endpoints (they answer the signing secret up to API version `2026-10`), customer sessions, payout writes.
- The generic gate looks up the asked item (`gate/packages/core/src/route/polar.ts`); its paths are in `route.DefaultFetchPaths`. A deployment that sets `SCRO_PROXY_GATE_ROUTE_FETCH_PATHS` adds them itself.
- Both use the placeholder name `POLAR_ACCESS_TOKEN`, which Polar's CLI and docs read in both environments.
- Facts from Polar's OpenAPI document (`2026-10` and `2027-01`) and server source `7a4e7a38`, read 2026-12-22.
- Creating and updating a checkout run alone, amount and discount included: neither charges anyone, and the buyer pays on the checkout page. A checkout link asks on change or delete, since it stays published.
- Validating, activating and deactivating a license key run alone: each needs the key, and none changes what the key grants.
