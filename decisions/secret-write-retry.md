- C-secret-write-retry [approval] A retry of a GitHub secret write, such as `gh secret set`, matches its approval by everything it sends but `encrypted_value` — `gh` seals the value anew on each run, so the retry never matched, and scro cannot read the value either way.

- The retry digest (`gate/packages/core/src/github/classify/secret-retry.ts`) covers the method, the URL, the headers and every other body member: `key_id`, `visibility`, `selected_repository_ids` and any member scro does not know. Another secret name, repo, environment, org, key or reach asks again.
- It holds for each `PUT …/secrets/{secret_name}` route: a repo's, an environment's, an org's and the user's, for Actions, agents, Dependabot and Codespaces. Codespaces routes stay locked. A test compares the list with GitHub's published routes.
- An approval lets one write through, whose value may differ from the first try's. On Actions secret routes the approval page already says that the value's contents aren't shown; on the other secret routes it lists `encrypted_value` under "Not shown here".
- A body scro cannot read whole, or with no `encrypted_value`, keeps the request hash.
- Private registry writes keep the request hash: `gh` has no command for them.
