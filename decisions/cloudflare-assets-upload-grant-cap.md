- C-cloudflare-assets-upload-grant-cap [cloudflare,grants] Give Cloudflare `assets.upload` a timed grant cap of 15 min and 5 uses (matching `worker.deploy`, `worker.settings_write`, and `worker.route_write`) — lets a Worker deploy grant bundle cover a full Wrangler deploy with static assets in one approval while keeping upload-token grants short-lived and scoped to one resource.

Partly supersedes `C-allow-default-grant-caps`. Also updates the illustrative `grantCap = "none"` example in `decisions/grant-bundles.md`.

- `defaultMode` remains `"allow"`; when a policy tightens `assets.upload` to `ask`, grants are bounded by `15 min / 5 uses` and scoped to `account` and `resource` (`worker/<name>`, `worker/<namespace>/<name>`, or `project/<name>`) at `anyOperation` (or `exact` with `operationId`).
- `assets.upload` remains in `guarding` in `gate/packages/core/src/cloudflare/upkeep.ts` so the secret sweep keeps treating its `.result.jwt` response as a guarded upload token.
