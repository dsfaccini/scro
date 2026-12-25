- C-fence-waits-for-witness [deploy] While a vault mutation changes the fence witness, the ingress fence reads and probes again, and holds a staged Vault read up to 8 s for Gate, instead of accepting an older witness — so pages load through a mutation while admission still needs an exact match.

The proxy publishes a mutation to `fence.json` before it answers with the new
witness. A request that read the file just before the mutation then saw a
mismatch, which a second read resolves. Gate learns a new witness from its
5 s poll, so staged reads were refused for up to 5 s after each mutation.

Only `GET` and `HEAD` wait for Gate. A request that can change something is
refused at once, so it never runs seconds after the person sent it.

Tests: `TestVaultReadSurvivesAWitnessChange` and step 5 of
`TestScroIngressFenceResetPendingV5ChallengeAndStepB`, which reads through the
fence while real `session.end_all` actions advance the witness.
