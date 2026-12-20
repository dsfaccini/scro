- C-several-railway-tokens [railway] A machine token may hold several Railway credentials under placeholder names of their own: the placeholder a request carries picks the one the gate sees, and a request with none gets the one under the CLI's own name — the person picks the setup; scro recommends one token and refuses only what it cannot route.

The owner asked for it on 2026-12-11: scro recommends one setup over another,
and the person decides. It replaces C391's one Railway credential per token
(`409 railway_credential_taken`, `refRailwayCredentials` for any token that
held two) and the vault page's and the CLI's one-Railway clashes
(`railway_exists`, `findKeyClash`, `railwayTaken`).

The proxy process picks with `byPlaceholder` among several hits on
`backboard.railway.com` (`pickRailway` in `proxy/internal/proxy/terminated.go`);
one hit is still the candidate whatever the request carries (C93). A
request with neither `Authorization` nor `project-access-token`, such as the
CLI's `post_graphql_public` reads (template details and search, the
changelog), gets the credential under `RAILWAY_TOKEN`, else the one under
`RAILWAY_API_TOKEN`, the CLI's own order (`railwayDefault`), and the gate
decides it; with neither name held once, it is refused. Sent with no
credential, a mutation would reach Railway with no gate call, such as
`loginSessionCreate`, which the gate locks. A request that carries the
placeholder of none, or of two, gets `refRailwayCredentials`, whose text now
says which variable the CLI sends.

Two Railway credentials may not share a placeholder name: `presets.GatePicks`
is false for the gate `railway`, so `checkNamesOnce` and the key offer check
answer `409 name_taken`, and a key request names `--env`. The same fix covers
Fly.io, whose credentials the proxy process also picks by placeholder:
`GatePicks` was true for the gate `fly`, so two Fly tokens could share
`FLY_API_TOKEN`, and the setup lines gave the name only the first one's
placeholder, so the second was never used. `presets.Naming`
tells `railway` from `railway-project` by injection, in Go and in the vault
page's `presetsNaming`, so a key request, `scro key release` and
`scro key replace` each act on the credentials of the preset they name. Before,
a project token's preset read as `railway`.

The skill runs a command with another Railway token by putting its placeholder
in `RAILWAY_API_TOKEN`, with `RAILWAY_TOKEN` unset, inside `scro run`. Where
a task needs an account token, it recommends that the account token replace
the workspace token, and asks for it under a name of its own,
`scro key request railway --env RAILWAY_ACCOUNT_API_TOKEN`, when the person
keeps both. The vault page's group note leaves out the gates that pick by
placeholder. The gate's
several-candidates deny stays as a guard the proxy process never reaches.

Against an older proxy process, which gives a machine token one Railway
credential and answers `has_credential` to a request for either Railway
preset, `scro key request` still refuses a Railway key while the token holds
the other kind, and says to upgrade scro on the scro VM (C502).

Tests: `TestRailwaySeveralCredentials` (proxy), `TestSeveralRailwayCredentials`
(admin),
`TestOfferOverlapPlaceholderGates` (Railway and Fly.io),
`TestRequestRailwaySecond`, `TestNaming`, and the Railway e2e's scenario n, an
agent with a workspace and an account token.

No new counter: `credentials_by_preset` counts Railway credentials by preset,
and `credential_requests` `named` counts the requests under names of their own
that a second Railway token takes (`docs/design/telemetry.md` §2).
