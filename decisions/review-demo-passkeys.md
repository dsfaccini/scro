- C-review-demo-passkeys [proxy] Only the `scrodemo` build can accept app passkey offers on the demo vault without the publisher's tap. A passkey added this way can sign `vault.unlock`, `vault.read`, `signin.finish`, `approval.finish` and `approvals.finish` — App Review can exercise pairing and approvals while release builds keep the ordinary passkey rules.

The switches, offer limits and audit rules are in `docs/design/native-app.md` §8.3. The demo vault holds only inert credentials (`docs/design/review-demo-vm.md`). Release builds exclude the demo implementation. `make check-release` compares the release and demo binaries and checks that the release binary rejects both switches.

The first automatic pairing marks the saved vault as a demo vault. The marked vault serves only with both demo switches on, and startup checks its unlocking passkeys against the verified audit log.
