- C-placeholder-selection-default [proxy] Every gate except GitHub defaults to proxy-side placeholder selection (and PG selects by target contract and operation kind), with `presets.GatePicks` and vault UI group warnings allowlisting only their exceptions — holding multiple credentials on one machine token works cleanly on Hetzner Cloud, LLM, MCP, PG and future gates without per-gate opt-in.

`presets.GatePicks` (`proxy/internal/presets/setuplines.go`) changed from a
per-gate denylist to an explicit allowlist of `github` and `aws`, so Hetzner
Cloud, LLM, MCP, PG and any future gate require distinct placeholder env names
per machine token (`409 name_taken`). The vault page's `showGroup`
(`proxy/internal/admin/assets/app.js`) replaced its `placeholderGates` set with
`groupPickedGates = new Set(["github"])`.

In `proxy/internal/proxy/terminated.go`, `oneGroup` applies only to `github`
and `byPlaceholder` runs by default for every other gate and ungated
credential, removing the redundant `pickPlaceholder` case. `byPlaceholder`
matches `mcpoauth.PlaceholderFor(c.ID)` (`scro-mcp-<id>`) in addition to
`c.Placeholder` for `SchemeMCPOAuth` credentials so multiple MCP OAuth 2.1
credentials on the same host select deterministically by bearer token.

In `gate/`:
- `awsCredentialChoice` (`gate/packages/core/src/aws/policy.ts`) now tells the
  caller that the proxy process selects by access key ID placeholder rather
  than giving each AWS credential its own hosts.
- `mcpCredentialChoice` (`gate/packages/core/src/mcp/policy.ts`) names
  placeholder selection in its refusal.
- `classifyHetznerWithLookups` (`gate/packages/core/src/hetzner/classify.ts`)
  refuses multiple candidates before running a read-through server lookup, and
  `consumeTrackedHetznerDelete`
  (`gate/apps/web/src/server/hetzner/tracked-servers.ts`) scopes paired-delete
  consumption by `credential_id`.

The authoritative per-gate matrix lives in
`docs/design/credential-selection.md` (covering all 14 served gates, ungated
credentials, GitHub's owner-based credential-group exception, and PG's
target-contract routing on `pg.scro.agent`).

No new telemetry counter: `credentials_by_preset` and `credential_requests`
(`named`) in `docs/design/telemetry.md` §2 already count additional credentials
held under distinct placeholder names.
