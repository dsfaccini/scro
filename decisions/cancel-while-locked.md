- C-cancel-while-locked [passkey] A locked vault takes a cancel of a pending passkey change from any passkey, and, from a passkey that unlocks, the removal of one that approves only; the next unlock applies them before any other change. — On its own, a stolen passkey can't remove one of yours that unlocks: any passkey on the list can cancel the removal, even while the vault is locked.

The product owner decided to keep the promise, worded so it holds for either kind of passkey: "On its own, a stolen passkey can't remove one of yours that unlocks: the removal waits 24 hours, and any passkey on the list can cancel it, even while the vault is locked." The vault page's passkeys info and `CHANGELOG.md` say it. The removal while locked serves the same goal for a passkey that approves only: the person takes a lost one off the list at once, even while the vault is locked, and it approves nothing from then on. Security agreed the design below. It builds the first step `docs/design/recovery.md` orders after fix 5, and answers its spike 4.

- **Taking it.** While locked, `verifyAssertion` accepts `security.cancel` and `passkey.remove`, besides `vault.unlock`, `vault.lock` and `vault.read`. The signer is checked against its record in `state.json`, which no record MAC can verify while locked (proxy D76). A cancel needs a change that waits. A removal needs a signer that unlocks and a target that approves only. Every other removal, and every start and finish of a passkey change, still needs an unlocked vault.
- **Where it waits.** The proxy process appends the action's audit record first, as for every action. It then adds the action to `signed_while_locked` in `state.json`: kind, the change id or the target, the signer, the time, the signed action in canonical JSON, the nonce its challenge redeemed, and the assertion. The member lies outside the state MAC's canonical state, since computing a state MAC needs the vault key. The write seals nothing and leaves `state_seq` as it was.
- **Verified again at the unlock.** The unlock checks every record MAC first. It then rebuilds each entry's challenge from its action and nonce, checks that the action is the one the entry names, and verifies the assertion against the signer's verified record, sign count included. So an entry no passkey on the list signed applies nothing, and neither does one signed under a record changed outside the admin API while locked.
- **Checked at start.** The proxy process reads `state.json` only at start. It then drops each entry whose assertion does not verify against its signer's record as the file holds it, and logs it. It verifies each entry it takes while running. So an entry written without a passkey hides no change, keeps no passkey from signing, and refuses no real cancel or removal.
- **Applying it.** Every commit first applies `signed_while_locked`, before it prunes passkey changes and before its own change. The first admin commit after a lock is the unlock's own, after `checkState` verified every record under the key the unlock brings. So the unlock applies each entry before the vault takes any other admin change, and a finish can't run ahead of a cancel. Entries apply in the order they were signed:
  - A cancel needs its change, still uncancelled. It sets the change's `cancelled_at` to its own time, so the cooldown counts from the cancel's signing, as it does for a cancel on an unlocked vault.
  - A removal removes its target, after checking again that the signer unlocks and the target approves only, as verified now.
  - Each sets its signer's sign count to its assertion's.
  - An entry whose assertion does not verify, or whose change or target no longer matches, is dropped and logged. Only a change to `state.json` outside the admin API leaves one, since the state MAC covers the passkey list and the pending changes, or a change of the vault page's origin or RP ID between the signing and the unlock. A dropped cancel leaves its change pending, on the vault page's banner and in the gate's notices, to cancel again.
- **Until then.**
  - A change cancelled while locked no longer waits: status and the vault state read leave it out, and a second cancel gets `not_found`.
  - A passkey removed while locked signs nothing, `vault.lock` and `security.cancel` included (`passkey_removed`). The passkey read and the assertion check leave it out, so it approves nothing; status leaves it out of the list, and its read cookie reads nothing. A passkey that unlocks is never kept from signing this way, so an entry written without the vault key never keeps the vault from its next unlock.
- **Left open.**
  - Whoever writes `state.json`, root on the VM, can delete an entry before the unlock, as they can roll back the whole file (G8). The audit log keeps the action's record.
  - Comparing the audit log with `signed_while_locked` at the unlock, to report a deleted entry, is not built.
  - A writer who also replaces the signer's record with one for a key of their own can add an entry that start-up keeps: it hides a change, or keeps a passkey that approves only from signing, and a real cancel of that change gets `not_found`. The unlock then fails on the replaced record's MAC, so no one finishes the change either.
  - The same writer can put back an entry its signer once signed. When that passkey keeps no sign count, the unlock cannot tell it from a new one. It applies only to a passkey that approves only, removed and added again under the same credential id, and it only removes that passkey again, which narrows.
- **Vault page.** Cancel works while the vault is locked, and so does Remove on a passkey that approves only. Finish and every other Remove wait for an unlock.
- **Tests.** `proxy/internal/admin/signed_while_locked_test.go`:
  - a cancel while locked survives a restart, and the next unlock applies it;
  - the cooldown counts from the cancel;
  - a change past due when the unlock comes does not finish;
  - a cancel under a key other than the record's is dropped, and the change waits to be cancelled again;
  - an entry written without the signer's passkey applies nothing, and a passkey that unlocks still unlocks;
  - at start such an entry is dropped, the change shows again, and the person's own cancel while locked is taken;
  - a removal while locked stops the removed passkey's lock and its read cookie, and the unlock removes it;
  - `audit verify` passes.

  The browser check in `proxy/e2e/browser/browser.mjs` covers Cancel on a locked vault.
- **Partly supersedes** proxy D76 and D88, since a locked vault takes these two actions too; proxy D82 and D89, since the append to `signed_while_locked` neither counts in `state_seq` nor is checked before the unlock; and C289, whose cancel needed an unlocked vault.
