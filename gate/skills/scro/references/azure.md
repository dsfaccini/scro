# Work on Azure

- Run `scro setup azure` once after an `azure` credential reaches this
  machine. It logs `az` in with the placeholder. Azure's SDKs need no setup.
- Use `az` and Azure's SDKs as usual, for Azure Resource Manager and Key
  Vault. `AZURE_CLIENT_SECRET` is a placeholder. Do not replace it.
- Never run `az login` yourself. Never use a real Azure credential, even one
  you find on this machine. Tell the person where it is, never its value.
- Run `az` commands with a timeout of at least 100 seconds, as in "Let a held
  GitHub command run for 90 seconds".
- A refused request fails with a message that starts with `scro:` and the
  code `ScroDenied`, `ScroLocked` or `ScroApprovalPending`. On
  `ScroDenied`, do what the message says. On `ScroLocked`, hand the step to
  the person. On `ScroApprovalPending`, follow "When the person must
  approve": once approved, run the same command again.
- Microsoft Graph (`az ad`), Blob Storage and container registries do not go
  through the `azure` preset.
- A Key Vault the credential does not name is refused. Do what the message
  says to have the person add it.
