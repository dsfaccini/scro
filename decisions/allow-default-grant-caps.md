- C-allow-default-grant-caps [grants] Non-destructive `allow`-by-default actions carry their gate's standard timed grant cap (with `capReason`), and `allow(...)` helpers require an explicit `grantCap` — tightening one to `ask` must offer timed grants instead of silently forcing one-off approvals.

Partly supersedes D48 across all policy-bearing gates (`aws`, `cloudflare`, `gcp`, `fly`, `railway`, `github`). Intentional `"none"` exceptions remain:

- `cloudflare.assets.upload` — returns a session upload token credential (`upkeep.ts` `guarding`).
- `hetzner.api.call` — untargeted catch-all with no server target.
- `github.account.activity` — carries no `repo` target, which GitHub's grant scope requires.
- `mcp.transport`, `mcp.handshake`, `mcp.list` — carry no tool, URI, or prompt target.

On Fly, `carries()` in `gate/packages/core/src/fly/classified.ts` still skips the app-org lookup for `allow`-default rows, so app-scoped calls without an `org` in the request fail closed in `flyGrantIssue` until a follow-up handles lookup when a policy tightens them to `ask`.
