- C-formal-verification [repo] Check the candidate with verification code from the pull request base or the preceding main revision — a change to an implementation and its verifier needs independent evidence.

Use the exact pull request head or pushed main commit as the candidate.
Trust the baseline revision and review changes to the workflow and verifier.
Run proposed verifier changes separately. Keep the model, the comparison
with the implementation, and the implementation tests distinct so each
check's scope stays visible.

Run the advisory critic by manual dispatch from the default branch. Give it
the candidate diff and check evidence. Keep its advice out of the
deterministic verification result.
