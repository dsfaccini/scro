# Deploy and Host scro with Railway

scro is a self-hosted credential broker for AI coding agents: they use your
keys without holding them, with hardware-bound tokens and passkey approvals.
The proxy keeps each credential as ciphertext and attaches one only to a
request the gate allows. Safe actions just work, risky ones wait for a passkey
tap on your phone, and every change that widens access needs your passkey.

## About Hosting scro

This template deploys three services, each with its state on a volume at
`/data`:

- **proxy**: the proxy process, with the vault. Machines reach it
  through Railway's TCP proxy.
- **gate**: the gate process, which decides each request and asks you.
- **caddy**: TLS for the gate app and the vault page, through Railway's TCP
  proxy. Caddy gets its certificates by DNS-01, with your Cloudflare token.

After the deploy, point both names at the caddy service's TCP proxy domain
with a CNAME each, and keep both records DNS only at Cloudflare. Railway picks
a five-digit public port for each TCP proxy, so the pages and proxy URLs always
include `:PORT` (for example `https://vault.example.com:PORT`). Then set up
the vault with the setup code from the proxy service's deploy logs. The guide
covers each step:
https://github.com/dsfaccini/scro/blob/main/gate/docs/deploy/railway.md

## Common Use Cases

- Let coding agents push to GitHub, deploy and call cloud APIs, while risky
  actions wait for your passkey.
- Keep API keys for model providers and other services out of machines.

## Dependencies for scro Hosting

- Two names in a zone on Cloudflare, such as `scro.example.com` and
  `vault.example.com`.
- A Cloudflare API token with Zone · DNS · Edit and Zone · Zone · Read on that
  zone only.

### Deployment Dependencies

- A Hobby or Pro plan, with no hard usage limit: a stopped proxy process locks
  the vault.
- A workspace where you are the only member: its members can read the
  services' variables and volumes.

## Why Deploy scro on Railway?

Railway's TCP proxy forwards raw TCP, so TLS for the proxy and both pages ends
inside your project, not at Railway's edge.
