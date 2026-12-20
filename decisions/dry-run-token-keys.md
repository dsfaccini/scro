- C-dry-run-token-keys [agent] The GitHub dry run looks GitHub up only with a credential the calling token holds, and refuses a token that holds none before it looks anything up — a token learns through scro only what its own credentials may read.

A lookup uses the owner's mapped credential or, for an owner without one, the read credential. The fallback serves lookups when the policy names no credential (C149). The dry run skips a lookup unless the calling token holds the credential it would use. It reports a refused credential before checking branch freezes and when the policy denies solely for missing facts.

A branch freeze still denies the dry run when GitHub cannot confirm it. The dry run describes the freeze only when its GitHub checks succeed with a credential the calling token holds.
