# Work on a Session Syncer broker

- Use Session Syncer's broker admin commands as usual.
  `SS_BROKER_ADMIN_TOKEN` holds the placeholder. Never use a real `ss_admin_`
  token; tell the person where it is, never its value.
- When the broker's admin token is not in the vault, ask the person to run
  `scro key add ss-broker --host HOST --label LABEL --for AGENT`. HOST is the
  broker's admin host, a DNS name with no scheme, port or path.
- Reads go through. Enrolling or revoking a broker machine, publishing the
  machine directory and deleting a pending device ask the person. Run each with
  a timeout of at least 100 seconds.
- For a test loop, enroll with tier `ephemeral`. Only an `ephemeral` enrollment
  and a revoke of one broker machine get a grant or a rule from now on.
- Under a grant for an enrollment, send the same host id and projects, and an
  `expires_at_ms` no later than the approved one: a later one asks again.
- On the error `scro_approval_pending`, run `scro approval wait` with the
  approval id in the message, then follow "When the person must approve".
