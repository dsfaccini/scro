- C-ssh-keys [ssh] SSH private keys live in the vault; the proxy process signs one login at a time, for a server that proved its host key, only under a passkey assertion it verified itself — a stolen agent machine or a corrupt gate process can then open no SSH connection.

Design: `docs/design/ssh-keys.md`. Amends the "Out of scope" list of `proxy/PRODUCT.md`.

- **The proxy process checks the approval.** For SSH the gate process's `allow` is not enough: the answer carries the signed intent, the grant and the assertion, and the proxy process verifies them over a nonce it made for that login. A verified grant lives in its memory, and a lock, a restart, or a block of its machine or session group ends it.
- **No standing `allow`.** A policy rule can ask or deny a login. Repeated logins use a grant of one user on one server with one key.
- **Host-bound logins only.** The login must name the host key that signed the session (`publickey-hostbound-v00@openssh.com` with `session-bind@openssh.com`, OpenSSH 8.9 or later). A key imported with `--legacy-target` opts in to older logins, recorded against one SSH target, where the server may go unproven.
- **Git over SSH to GitHub stays discouraged**: the `github` gate never sees it.
- **A forwarded agent is denied by default**, and never gets a grant.
- **The SSH agent runs as the agents' own OS user**, not in the token forwarder: it holds no key and no approval, and only that user's `ssh` can reach its socket.
- **Ending an open connection is opt-in outside a whole-agent sandbox** (`scro setup ssh --lifeline`): it puts scro in the data path of every SSH connection.
- **A whole-agent sandbox gets SSH from scro.** The session's SSH agent runs outside the sandbox, `ssh` goes out through `scro ssh dial`, and the person's `~/.ssh` stays hidden, so a lock, a block or the session's end closes those connections. SSH through a blind tunnel stays under the same rule as elsewhere (`SCRO_PROXY_BLOCK_BLIND_SSH`).
- **No new Go dependency.** `proxy/internal/sshkey` uses the standard library, which has ML-DSA-44 and Ed25519 for the composite key type.
- **On by default** (`SCRO_PROXY_SSH_BROKER=off` turns it off): it does nothing until the person stores an SSH key.
- **Verification:** `verification/tla/SshHostboundSign.tla`, `proxy/internal/sshbroker/sign_replay_test.go` and `gate/e2e/src/ssh.test.ts`.
