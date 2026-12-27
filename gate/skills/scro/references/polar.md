# Work on Polar

- Use the `polar` CLI and Polar's SDKs as usual. `HTTPS_PROXY` already sends
  them through the proxy. `POLAR_ACCESS_TOKEN` holds a placeholder. Never use
  a real Polar token; tell the person where it is, never its value.
- Work in the sandbox unless the task needs production. With the preset
  `polar-sandbox` every `/v1` route runs; `POLAR_ENVIRONMENT=sandbox` points
  the CLI there. In an SDK, pick the sandbox environment.
- In production, reads, usage events and most writes that only add go through.
  Other writes ask the person: refunds, charges, discounts, subscriptions,
  customers, benefits, the organization, and changes to what is on sale. Run
  every write with a timeout of at least 100 seconds.
- A refused request fails with `error` `ScroDenied` or `ScroApprovalPending`
  and the reason in `detail`. On `ScroApprovalPending`, follow "When the
  person must approve".
- Name customers, products and benefits by their Polar id in a body, not by an
  external id: scro looks each one up before it asks.
- Send `amount` of a refund in the currency's smallest unit, without tax. scro
  refuses one over the order's `refundable_amount` and says the maximum.
- Leave `revoke_benefits` out of a refund on a subscription's order. The refund
  does not end the subscription: cancel it with its own request.
- One approval covers one refund. When you will send several refunds or
  charges, tell the person: the approval page can allow more for up to 60
  minutes and 10 uses, for that customer or any, each up to the approved
  amount. "From now on" is never offered for a refund, a charge, a subscription
  change or a resume; a standing rule needs a policy change of its own. When a
  refund's answer is lost, read `GET /v1/refunds/?order_id=…` before you send
  the refund again.
- On `PATCH /v1/subscriptions/{id}`, send only the keys of one change:
  scro asks about each kind of change in the body. `metadata` alone runs
  without asking. Resuming a paused subscription charges the customer, so it
  always asks on its own.
- Read webhook endpoints with the header `Polar-Version: 2027-01`: earlier
  versions answer the signing secret, so scro refuses them.
- Tokens, customer sessions, payout writes and webhook endpoint writes are
  locked in production. Each refusal says what to do instead.
- A route the preset does not name, such as `polar webhook trigger`, is
  refused in production.
