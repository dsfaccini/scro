- C-fly-app-delete [fly] Deleting a Fly.io app asks as `app.delete` only when a live lookup shows the app holds no volume; an app that holds one, or whose lookup fails, stays locked as `store.destroy` — an agent can clean up an empty app with a tap, while no tap destroys stored data, since Fly.io deletes an app's volumes and their snapshots with it.

Replaces the part of C430 that locks every app delete. Both routes split alike: `DELETE /v1/apps/{app}` (`Apps_delete`) and GraphQL `deleteApp`. Postgres cluster and database deletes, `deleteAddOn` and `deleteOrganization` stay `store.destroy`.

What Fly.io does, read on 2026-12-28:

- "When you destroy an app, you delete its volumes and volume snapshots" (https://docs.fly.io/apps/delete/). So snapshots cannot make an app delete recoverable, as they do a volume delete, and only "no volume" unlocks it.
- A deleted volume stays in `pending_destroy` for 24 hours, or for a week when Fly.io moved it to another host, and Fly.io can still recover it (https://docs.fly.io/volumes/volume-states/). It counts as a volume, as does any state but `destroyed`.
- `GET /v1/apps/{app}/volumes` paginates only when the request sends `limit` (the Machines OpenAPI), so one read lists every volume.

How it holds:

- The volume list is read on every call and never cached. The re-check before an approval applies reads it again, so a volume created meanwhile ends the approval.
- A failed app lookup locks the delete too, so an `allow` rule on any org cannot let through an app scro could not read.
- The approval says that Fly.io deletes the app's snapshots too: a volume deleted earlier can be restored from them until then.
- Grants are `exact` only, at most 1 h and 5 uses, as `worker.delete` and Railway's `service.delete` are capped. An agent's proposal cannot make the action `allow` without the high-impact confirmation.
- A signed rule whose pattern matches `app.delete`, such as an `allow` on `*` or `*.delete`, covers it from the upgrade on, as it covers any action a release adds. With no matching rule the action asks.
- The read needs `/v1/apps/*/volumes` in `SCRO_PROXY_GATE_FLY_FETCH_PATHS`. A proxy process without it refuses the read, and every app delete stays locked.

Tests: `gate/packages/core/src/fly/classify.test.ts` and `gate.test.ts`, `gate/apps/web/src/server/fly/gate.test.ts` and `options.test.ts`, `proxy/internal/fetch/fly_test.go`.
