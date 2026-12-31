- C-key-release-approval [keys] Taking a credential off a machine token waits for the person's passkey, `scro key release` included — every agent on the machine shares the token, so one session must not decide what the others lose; `scro run --only` narrows one command with no tap.

- `scro key release` opens a change request that only removes. The person signs
  `token.set_credentials` on the vault page, with either passkey kind, or
  rejects it with no passkey. A rejection only ends what waits.
- The proxy process enforces it: `POST /v1/credential-releases`, which older
  CLIs call, answers `409 approval_required`. No proxy process writes a
  `token.release_credentials` record any more; `audit verify` still takes one.
- No policy rule lets a release through without a tap: it would bring the
  shared loss back for the machines it names.
- `docs/design/credential-prompts.md` §4.
