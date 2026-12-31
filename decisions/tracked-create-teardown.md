- C-tracked-create-teardown [gate] The approval of one create can also allow, once and for a bounded time, the delete of the one resource that create makes, known by the id the service gave it — a person can let an agent clean up after itself without letting it delete anything that existed before.

The grant width `teardown` holds this on Hetzner Cloud, Fly.io, Cloudflare and
Railway. It is off until the person picks it, as "just once, and delete it
within 1 h" in the approval sentence's time picker; the time named is the
most the policy allows, which is 15 min on Fly.io by default. Hetzner's `namePrefix`
width (C-hetzner-tracked-paired-delete) stays as it is, for a loop of creates.

What the grant can delete:

| gate | create | delete | id in the answer |
|---|---|---|---|
| Hetzner Cloud | `server.create` | `server.delete` | `server.id` |
| Fly.io | `machine.write`, `Machines_create` | `machine.write`, `Machines_delete` | `id` |
| Cloudflare | `d1.write`, `d1-create-database` | `d1.delete`, `d1-delete-database` | `result.uuid` |
| Railway | `service.create`, `serviceCreate` | `service.delete`, `serviceDelete` | `data.serviceCreate.id` |
| Railway | `environment.write`, `environmentCreate` | `environment.delete`, `environmentDelete` | `data.environmentCreate.id` |

The rules a later change must keep:

1. **The id decides.** `covers` answers `false` for a `teardown` grant in every
   gate. Only a row of `teardown_resources` in `status = 'tracked'` lets a
   delete through, by its exact id. A name or a creation time only narrows it:
   on Hetzner the live name must equal the create's, and the server must not
   be older than the create (60 s of clock skew allowed).
2. **A report the gate can trust, or nothing.** The proxy process reads the id
   at the path the allow answer names, and reports it before the agent reads
   the service's answer (`proxy/docs/seam.md` §1). A status other than 200 or
   201, no answer, an answer over 64 KiB, malformed JSON, errors beside the
   data, or a missing id makes the row `untracked` for good. A lost report
   leaves it `pending`. Neither lets a delete through: it asks.
3. **The agent cannot choose the id.** Railway's answer has the shape the agent
   asked for, so a GraphQL alias could put an older resource's id at the path.
   The width is offered only for a document that is one mutation of one field,
   picking a plain `id` with no alias, fragment or directive.
4. **Same machine, session, credential and place.** The delete must come from
   the create's agent and instance, with the same credential and credential
   stamp, in the same app, account or project.
5. **Once.** The row and the grant's one use are spent in the transaction that
   allows the delete. A resource id is tracked at most once, also after its
   delete.
6. **The delete's cap and policy win.** The time is at most what the policy
   allows a grant of the delete. The width is offered only when the policy
   allows a grant of both actions and asks before the delete. A policy version
   that denies the create or the delete, or caps the delete lower, ends the
   grant. A version that allows the create leaves the grant in force, unlike other
   grants (C246), because the delete still asks without it. End on Now, a block
   of the machine or of its session group, and the expiry end it too. A block of
   one run or one session outside a group stops the delete while it lasts.
7. **An older vault page does not offer it.** A page that cannot read a width's
   own cap would sign a grant the gate refuses, so `approval.begin` leaves the
   width out and the page approves the create once.
8. **No bundle holds one.** A bundle's grants have no create of their own to
   track.

What it leaves out, and why:

- Cloudflare KV namespaces: their delete is locked.
- Cloudflare Workers and R2 buckets, and Fly apps: they are named, not given an id. An upload
  can replace a Worker that was there, and a bucket's name can come to mean
  another bucket, so a name would not prove what the create made.
- Railway projects: their delete takes no grant.
- Fly volumes, and what else hangs on a resource: only the one resource is
  tracked.

A create that fails leaves the grant listed on Now until it ends; it covers
nothing. `verification/tla/TrackedTeardown.tla` checks rules 1 and 2, the
credential and place of rule 4, one delete per create and the end of the grant,
under every order of the create, its report, the grant's end and the deletes.
Tests cover the machine, the session and an id reported twice.
