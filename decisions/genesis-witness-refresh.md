- C-genesis-witness-refresh [seam] Until the gate process records its first commit, the proxy process has it refresh its fence witness after each fence change and once before it refuses a relayed call, instead of accepting an older witness — so a person can sign in right after they pair a device while admission stays as strict.

Pairing a device changes the fence up to three times within seconds. The
gate process otherwise learns a new witness from its 5 s poll, and the relay
accepts a witness at most one fence change old, so a sign-in in between got
`502 gate_incompatible`.

- The refresh carries no witness. The gate process reads it through the same
  verified `commit-reconcile` as its poll, and the proxy process checks
  `/api/health` again afterwards.
- Both processes run one refresh at a time and coalesce waiting calls into at
  most one follow-up refresh. Otherwise a poll that read an older witness
  could finish last and make the newer refresh lose its write, or a burst of
  concurrent calls could queue unbounded refreshes.
- The call after a fence change does not wait, because the gate process's read
  needs the lock the change holds.
- The ingress fence has the same limit and refuses a relayed call before the
  proxy process sees it. Behind it, only the call after a fence change helps;
  when that call is lost, the next poll does.

Wire format: `proxy/docs/seam.md`, `POST /v1/internal/fence-witness/refresh`.
Tests: `TestR21SignInRightAfterPairingOnFreshVault`, `fence-witness.test.ts`
and the pairing case in `r21-gate-integration.test.ts`.
