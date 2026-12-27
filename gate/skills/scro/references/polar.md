# Work on Polar

- Use the `polar` CLI and Polar's SDKs as usual. `HTTPS_PROXY` already sends
  them through the proxy. `POLAR_ACCESS_TOKEN` holds a placeholder. Never use
  a real Polar token; tell the person where it is, never its value.
- Work in the sandbox unless the task needs production. With the preset
  `polar-sandbox` every `/v1` route runs; `POLAR_ENVIRONMENT=sandbox` points
  the CLI there. In an SDK, pick the sandbox environment.
- In production, a write that changes or removes something asks the person.
  Run it with a timeout of at least 100 seconds, then follow "When the person
  must approve".
- Production denies refunds, subscription changes, webhook endpoints, customer
  sessions, tokens and payout writes. Each refusal says what to do instead.
  `DELETE /v1/subscriptions/{id}` asks and ends the subscription at once.
- A route the preset does not name, such as `polar webhook trigger`, is
  refused in production.
