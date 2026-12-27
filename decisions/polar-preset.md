- C-polar-preset [presets] Polar is two presets, `polar` and `polar-sandbox`, one per environment. The sandbox is wholly open, and production forwards only the routes it names — an agent builds freely where no money moves, and a route Polar adds is classified before it runs in production. (partly superseded by C-polar-gate)

- Denied: tokens and OAuth, webhook endpoint writes, customer sessions, payout writes.
- For a credential stored before the preset carried a gate, the generic gate looks up the asked item (`gate/packages/core/src/route/polar.ts`); its paths are in `route.DefaultFetchPaths`. A deployment that sets `SCRO_PROXY_GATE_ROUTE_FETCH_PATHS` adds them itself.
- Both use the placeholder name `POLAR_ACCESS_TOKEN`, which Polar's CLI and docs read in both environments.
- Facts from Polar's OpenAPI document (`2026-10` and `2027-01`) and server source `7a4e7a38`, read 2026-12-22.
- Creating and updating a checkout run alone, amount and discount included: neither charges anyone, and the buyer pays on the checkout page. A checkout link asks on change or delete, since it stays published.
- Validating, activating and deactivating a license key run alone: each needs the key, and none changes what the key grants.
