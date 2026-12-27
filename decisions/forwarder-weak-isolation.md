- C-forwarder-weak-isolation [setup] `scro setup forwarder` warns, and does not refuse, when `--user` is the person's own login or an administrator, and prints the commands for an OS user of the agents' own — the person must know when the forwarder protects little, but making a new OS user takes several steps and must not stop onboarding.

- The refusals stay: root, sudo without a password, and root-equivalent groups.
- Touch ID for sudo changes the warning only for a user who has sudo: without sudo rights it opens nothing.
- An install shows the warning before the hidden prompt or the machine offer, so the person can stop before the tap. With `--json` the result's `warnings` hold it.
- Setup asks for the old direct token's revocation only while that token is still active, by the proxy listener's answer to one `CONNECT`. A token refused for its address, its first use or its machine key is still on the vault's list, so it counts as active. The old token goes only to the endpoint whose proxy CA setup has pinned.
- Tests: `gate/apps/cli/src/forwarder/forwarder.test.ts` and `gate/apps/cli/src/proxy-refusal.test.ts`.
