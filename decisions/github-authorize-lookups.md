- C-github-authorize-lookups [authorize] Each GitHub authorize lookup uses a credential routed by the policy and offered on the call — the gate reads only facts available to the caller's assigned credentials.

Classification, approval facts and the re-check use the same policy snapshot and candidate scope. A branch freeze stays in force when its GitHub check fails. A successful check is required before an authorize reply describes the freeze.

A caller-facing reply about a stored approval describes the current request. A changed approval re-check gives a fixed refusal. The stored intent supplies the person's review context and the values for comparison.
