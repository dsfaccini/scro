# Use Polar through scro

[Polar](https://polar.sh) is a billing platform and merchant of record. One
organization access token can refund orders, charge saved cards and read every
customer's details. scro holds the token, and your agent gets a placeholder.

scro has two presets, since a Polar token belongs to one environment:

| Preset | Host | What the agent can do |
|---|---|---|
| `polar-sandbox` | `sandbox-api.polar.sh` | every `/v1` route; no real money moves |
| `polar` | `api.polar.sh` | reads and additive writes run; other writes ask or are denied |

## Store the token

1. Create an **organization access token** (`polar_oat_…`) in the
   [dashboard](https://polar.sh/to/dashboard/settings/access-tokens), or in
   the [sandbox's](https://sandbox.polar.sh/to/dashboard/settings/access-tokens).
   An OAuth or personal access token acts as you across organizations.
2. Leave out the scopes the agent does not need, such as `refunds:write`,
   `disputes:write`, `customer_sessions:write` and `webhooks:write`. Polar
   enforces scopes, so they are the first limit.
3. Run `scro key request polar-sandbox` or `scro key request polar`, and paste
   the token on your phone.

Both presets use the placeholder name `POLAR_ACCESS_TOKEN`. On a machine that
needs both, give one another name, such as
`scro key request polar --env POLAR_PRODUCTION_TOKEN`, and point the command
at that name. `polar-sandbox` also sets `POLAR_ENVIRONMENT=sandbox`, so the
`polar` CLI defaults to the sandbox there. Both set
`POLAR_CLI_TELEMETRY_OPTOUT=1`: the CLI would otherwise report each refused
command's message, with its approval link.

When you import an env file, its `POLAR_ACCESS_TOKEN` gets the preset `polar`.
For a sandbox token, pick `polar-sandbox` yourself.

## What production does

| | Runs alone | Asks you | Denied |
|---|---|---|---|
| Reads | every `GET`, less the denied routes | | |
| Catalog | create products, benefits, meters, custom fields, checkouts and checkout links; update a custom field or checkout | change or delete the others; set a product's benefits; discounts; publish a catalog | |
| Orders | create a draft, edit invoice details, generate an invoice | finalize, which charges the saved card | |
| Money back and disputes | | accept a dispute | refunds; payout writes |
| Subscriptions | | create; revoke (`DELETE`) | change (`PATCH`) |
| Customers | create; assign and resend seats | update or delete; members; remove a seat; grant or revoke a benefit; credits | customer sessions |
| Usage and files | ingest events; validate, activate and deactivate license keys; upload files | change or rotate a license key; delete a file | |
| Organization and access | redeliver a webhook | organization settings, domains and merchant migrations | tokens, OAuth, webhook endpoints |

A route the preset does not name is refused. You can change the rules with
**Edit rules** on the vault page.

Events add to usage-based bills, so a token with `events:write` can raise what
your customers owe. Reads return names, emails, billing addresses and full
license keys; leave out `customers:read` or `license_keys:read` if the agent
does not need them.

Some approvals show the item, read from Polar with the same token: finalizing
an order, revoking a subscription, accepting a dispute, changing or deleting a
customer, product, benefit, discount, meter or checkout link, and setting a
product's benefits. When scro cannot read it, the request is denied. Other
approvals show only the method and path. scro does not show a request's body,
so the approval warns that approving sends it unseen.

Refunds and subscription changes are denied because their bodies alone say how
much money moves. Refund from the order's page in the dashboard, or test in the
sandbox.

## While you build an integration

The sandbox leaves webhook endpoints, their signing secrets and customer
sessions open. On production, a call to the Customer Portal API with a
customer session token (`polar_cst_…`) fails on every machine that uses this
scro once a `polar` key is stored: scro forwards a client's own login only to
hosts with no ask rules. Use the sandbox, where it goes through.

<details>
<summary>What was checked</summary>

On 2026-12-22, through a test proxy that intercepts TLS: the TypeScript SDK
1.9.0 (Node and Bun), the Python SDK 1.9.0 and the CLI 3.8.1 sent their
requests through `HTTPS_PROXY` and trusted the CA in the variables scro sets,
and `polar webhook listen` connected. Nothing was run with a real Polar token.

</details>
