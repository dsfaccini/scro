- C-cloudflare-worker-deploy-uses [cloudflare,grants] Give Cloudflare `worker.deploy` a timed grant cap of 15 min and 20 uses (up from 5 uses, keeping the 15-minute duration cap) — lets multi-step `wrangler deploy` runs with versions, deployments, triggers, and Workflows complete without exhausting the deploy grant mid-run.

A single `wrangler deploy` that publishes a Worker along with versions, deployments, triggers, container steps, or Workflows sends multiple `worker.deploy` requests, so 5 uses can be exhausted in one or two runs. Raising the use headroom to 20 while keeping the 15-minute duration cap avoids mid-deploy stalls without widening the time window in which deployed code can change.

Covered by unit tests in `gate/packages/core/src/cloudflare/policy.test.ts` and `gate/apps/web/src/server/cloudflare/options.test.tsx`.
