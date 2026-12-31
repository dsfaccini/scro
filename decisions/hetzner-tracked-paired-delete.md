- C-hetzner-tracked-paired-delete [hetzner] The `namePrefix` create grant pairs with `server.delete` only for server IDs the gate observed created under that grant — a person can approve a test loop in one tap without making console-created, foreign, or renamed servers deletable.

This pairing applies to Hetzner Cloud's `namePrefix` width only (`24 h`,
`100` create uses; exact `server` stays `1 h`, `20` uses). The approval of one
create can offer the delete of what it makes, on this gate and others, by a
`teardown` grant (C-tracked-create-teardown).

Guardrails enforced by the gate and proxy:

1. **Tracked-ID identity.** `hetzner_grant_servers` (`STRICT`, foreign keys
   to `grants` and `approvals`, partial unique index on `server_id` where
   `status = 'tracked'`) holds only server IDs reported by the proxy's
   seam-secret-authenticated `POST /v1/hetzner/create-outcome` call and
   independently confirmed by `GET /v1/servers/{id}` under the create's
   credential. Prefix match and `created_at` are extra filters, never the
   authorization rule.
2. **Delete-time recheck.** A paired delete re-reads `GET /v1/servers/{id}`
   and verifies the live name still matches the prefix, `created_at` does
   not predate grant start (60 s clock-skew allowance), and pinned
   `server_type` and `location`/`datacenter` still match. Renaming out of
   the prefix voids cover; renaming another server into it gains nothing.
   `server.rename` keeps asking with no grant.
3. **Machine and instance binding.** Creates and deletes bind strictly to
   `agent_id` (case-insensitive) and exact `instance_id` (including null
   matching null).
4. **Count coupling.** The deletable set is the tracked rows themselves,
   counted separately from create `grants.used`. Exhausting create uses
   stops new creates while tracked deletes stay usable until deleted,
   revoked, or expired.
5. **Body pin excluding only the server name.** `canonicalBodyWithoutName`
   serializes the RFC 8785 create body without top-level `name` and its
   whole-word copies in `user_data` (C-hetzner-grant-pins-body; nested
   `name` fields stay pinned) and binds it by keyed HMAC-SHA256.
   Duplicate JSON keys are rejected at classification. Prefixes require
   `[a-z0-9-]`, length `3..59`, ending in `-`; suffixes keep total names
   at or under `63` characters. The approval page proposes the server name
   cut at its last `-` and lets the person confirm or edit it.
6. **Policy always wins.** Deny and lock rules override; machine and
   instance blocks, policy version changes affecting create, delete, or
   caps, and End on Now end both authorities together, including after
   create uses reach their cap.
7. **Zero-grace expiry.** Both create and paired delete require
   `expires_at > now` strictly, with the clock running during vault lock.
8. **Screen honesty.** The signed label names the prefix, paired delete,
   pinned type and location, and "only servers this grant created" in
   warning tone on both Gate (`--ask-*`) and Vault (`--warn-*`). The `v: 1`
   render model stays strictly closed (`chosen` holds `width` and `minutes`
   only).
9. **Audit join.** Activation (`hetzner.server_tracked`), pending creates
   (`hetzner.create_pending`), untracked outcomes
   (`hetzner.create_untracked`), and paired deletes (`hetzner.paired_delete`)
   record `grant_id`, `approval_id`, request IDs, and `server_id`; paired
   delete `decision` rows record both `approval_id` and `grants`. Tracking
   rows persist as `deleted` after server removal.
10. **No dependents or cascades.** Only `server.delete` of tracked server
    IDs is covered; volumes, floating IPs, and snapshots are never covered.
11. **Fail closed and atomic spend.** Ambiguous, non-200/201, failed-lookup,
    mismatched, or post-expiry/revoke creates record `status = 'ambiguous'`
    (never deletable). Paired delete consumes atomically with a single
    `UPDATE ... WHERE status = 'tracked' AND EXISTS (active grant) RETURNING`
    inside the authorize write transaction.

Follow-up note: a create whose outcome report is lost before reaching the
gate stays `pending` (fail closed, not deletable); a timeout sweep to
`ambiguous` keeps the table bounded.
