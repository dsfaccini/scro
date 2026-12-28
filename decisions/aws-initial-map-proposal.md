- C-aws-initial-map-proposal [aws] An agent may propose the first account of one unmapped AWS credential its machine holds, as the proposal's only edit, on evidence scro read from AWS STS and the person signs in red; only the person changes or removes a mapping, and an AWS grant covers only the key pair it was given for — setup needs no hand-edited JSON, and no access moves to another key unseen.

Partly supersedes C68: an agent's proposal could not change the credential map
at all. C68's evaluator rules, the S3 owner rule and the refusal of unmapped
calls stand.

- **The edit.** `MapCredential` (`gate/packages/core/src/aws/proposal.ts`) names
  one credential and one account. It applies only alone in its proposal and
  only when the policy maps the credential to nothing. No edit changes or
  removes an entry, and desired policy JSON still refuses a change to
  `credentials`.
- **The evidence** (`gate/apps/web/src/server/aws/credential-mapping.ts`): the
  credential's stamp, the machines that hold it, the account
  `GetCallerIdentity` names at a regional STS endpoint the credential's rules
  allow, and what the mapping changes for each of those machines. The gate
  process gathers it when the proposal is created, again for each draft, and
  again at the finish call after the passkey signature is verified. The signed
  change carries it as `evidence`, so any difference at the finish call stores
  nothing (`409 stale_proposal`). The base version is checked again in the
  transaction that stores the version. A finish call that passed these checks
  and was cut off by a restart is completed without gathering the evidence
  again: a key stored again since then still has its account checked at its
  next request.
- **What refuses the proposal**: a credential the proposing machine does not
  hold, a failed or unavailable check, another account, a stamp that changed
  during the check, an effect scro cannot work out or show whole, and a
  `deny` on the unknown account that the mapping would lift.
- **What the person sees**: each change in red, before the tap, with the
  high-impact confirmation. An `ask` on an unmapped credential counts as
  refused, since no approval lets an unmapped call through.
- **Grants keep the key pair.** An AWS grant's scope names the credential id and
  the credential stamp (`credential`), and covers a request only when both are
  the ones it goes out with (`awsGrantCovers`). Without this, mapping a second
  key of the same account would give it every grant its machine has there. It
  holds for every width, the Bedrock ones included. Storing a key again ends
  what its grants cover. A grant signed before scopes named a key pair covers
  nothing; the request asks again.
- **Bundles.** A bundle template names no key pair. Activation binds each AWS
  member to the one mapped credential the machine holds in the scope's account,
  and refuses with `unbound_scope` when there is none or more than one.
- **The seam.** For an `aws` credential the credential read
  (`proxy/docs/seam.md` §8) also names the credential stamp and the machines
  that hold the credential.

Tests: `aws/credential-map.test.ts`, `aws/grant.test.ts` and
`aws/bedrock.test.ts` in `gate/packages/core/src/`;
`aws/credential-mapping.test.ts` and `bundles/bundles.test.ts` in
`gate/apps/web/src/server/`.
