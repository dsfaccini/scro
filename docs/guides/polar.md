# Use Polar through scro

[Polar](https://polar.sh) is a billing platform and merchant of record. One
organization access token can refund orders, charge saved cards and read every
customer's details. scro holds the token, and your agent gets a placeholder.

scro has two presets, since a Polar token belongs to one environment:

| Preset | Host | What the agent can do |
|---|---|---|
| `polar-sandbox` | `sandbox-api.polar.sh` | every `/v1` route; no real money moves |
| `polar` | `api.polar.sh` | reads and additive writes run; writes that move money, or change what a customer has or what you sell, ask you |

## Store the token

1. Create an **organization access token** (`polar_oat_…`) in the
   [dashboard](https://polar.sh/to/dashboard/settings/access-tokens), or in
   the [sandbox's](https://sandbox.polar.sh/to/dashboard/settings/access-tokens).
   An OAuth or personal access token acts as you across organizations.
2. Leave out the scopes the agent does not need, such as `refunds:write`,
   `disputes:write`, `customer_sessions:write` and `webhooks:write`. Polar
   enforces scopes, so they are the first limit.
3. For `polar`, keep the read scope of each thing the agent may change, such
   as `orders:read` for refunds, `subscriptions:read`, `products:read` and
   `discounts:read` for subscription changes, and `customers:read` for
   customers, benefits and credits.
   scro reads the item with this token to show it to you, and refuses the
   request when it cannot.
4. Run `scro key request polar-sandbox` or `scro key request polar`, and paste
   the token on your phone.

Both presets use the placeholder name `POLAR_ACCESS_TOKEN`. On a machine that
needs both, give one another name, such as
`scro key request polar --env POLAR_PRODUCTION_TOKEN`, and point the command
at that name. `polar-sandbox` also sets `POLAR_ENVIRONMENT=sandbox`, so the
`polar` CLI defaults to the sandbox there. Both set
`POLAR_CLI_TELEMETRY_OPTOUT=1`: the CLI would otherwise report each refused
command's message, with its approval link.

When you import an env file, `POLAR_ACCESS_TOKEN` is set aside to be stored on
its own with the preset `polar` and its gate, rather than in the batch. For a
sandbox token, store it with `polar-sandbox` instead.

## What production does

| | Runs alone | Asks you | Locked |
|---|---|---|---|
| Reads | every `GET`, less the locked routes; webhook endpoints with the header `Polar-Version: 2027-01`, since earlier versions answer the signing secret | | |
| Catalog | create products, benefits, meters, custom fields, checkouts and checkout links; update a custom field, a checkout or an event type; check or draft Pricing as Code | change or delete the others; delete a custom field; set a product's benefits; discounts; publish a catalog | |
| Orders | create a draft, edit invoice details, generate an invoice | finalize, which charges the saved card | |
| Money back and disputes | | refund; accept a dispute | payout writes |
| Subscriptions | change the metadata alone | create; cancel; pause; resume, which charges; change the plan, seats, discount or trial; end now | |
| Customers | create; assign and resend seats | update or delete; members; remove a seat; grant or revoke a benefit; credits | customer sessions |
| Usage and files | ingest events; validate, activate and deactivate license keys; upload or rename files | change or rotate a license key; delete a file | |
| Organization and access | redeliver a webhook | organization settings, domains and merchant migrations | tokens, OAuth, webhook endpoint writes |

A route scro does not know is refused, and so is a refund, a charge or a
subscription change with a key it does not know. Change what asks on the policy
page (`/policy?gate=polar`). No policy opens a locked action.

Events add to usage-based bills, so a token with `events:write` can raise what
your customers owe. Reads return names, emails, billing addresses and full
license keys; leave out `customers:read` or `license_keys:read` if the agent
does not need them.

## What you approve

- **A refund** shows the amount plus tax, what is left to refund, the customer,
  the product and the reason. Polar keeps its payment fees. A refund does not
  end a subscription.
- **A charge** shows the order, the amount, the customer and the payment method.
- **A subscription change** shows the old and the new plan or seats, and when it
  charges. scro cannot read how much Polar will charge.
- **A benefit grant, a seat or credits taken away** show an id alone: Polar has
  no way to read whose they are.

scro reads the order again before an approved refund goes out. If it was
refunded in the meantime, scro refuses the request, and your agent asks again.

Each approval opens with this request only. For refunds and charges you can
allow more for up to 60 minutes and 10 uses, for one customer or any, up to the
approved amount each; the page states the total. Other changes, such as a cancel, can
get up to 60 minutes and 20 uses, or "from now on" for one customer, product or
benefit. Refunds, charges, subscription changes and resumes never offer "from
now on"; a standing rule for them needs a policy change of its own. Resuming a
paused subscription charges the customer, so it gets no timed grant and is left
out of `subscription.pause` allow rules.

## A key stored before the `polar` gate

It keeps the rules it was stored with: refunds and subscription changes stay
denied. On the vault page, open **Edit rules** on the key to move it to the
gate.

## While you build an integration

The sandbox leaves webhook endpoints, their signing secrets and customer
sessions open. On production, a call to the Customer Portal API with a
customer session token (`polar_cst_…`) fails on every machine that uses this
scro once a `polar` key is stored: scro forwards no client's own login to a
host it gates. Use the sandbox, where it goes through.

<details>
<summary>What was checked</summary>

Before the `polar` gate, on 2026-12-22, through a test proxy that intercepts TLS: the TypeScript SDK
1.9.0 (Node and Bun), the Python SDK 1.9.0 and the CLI 3.8.1 sent their
requests through `HTTPS_PROXY` and trusted the CA in the variables scro sets,
and `polar webhook listen` connected. Nothing was run with a real Polar token.

</details>
