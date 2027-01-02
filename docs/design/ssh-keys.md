# SSH keys in the vault

Status: built, on by default. It does nothing until the person stores an SSH
key. `SCRO_PROXY_SSH_BROKER=off` turns it off.

An agent logs in to a server with plain `ssh`, and the private key never leaves
the vault. The proxy process signs the login once the person approved it, or
under a grant they made for logins like it. The decision is C-ssh-keys.

## One login

1. `ssh` connects to the server itself. The traffic does not pass through scro,
   except through `scro ssh dial` (the lifeline, or a whole-agent sandbox).
2. `ssh` asks scro's SSH agent for a signature. OpenSSH 8.9 or later first
   tells the agent which host key signed this session
   (`session-bind@openssh.com`).
3. scro's SSH agent passes the login to the SSH broker, `ssh.scro.agent` on the
   proxy listener, as `POST /v1/sign`.
4. The SSH broker checks that the login names the host key that signed the
   session. It finds the SSH target with that host key, and checks the remote
   user and the key against the target.
5. It makes a 32-byte nonce for this login and asks the gate process
   (`action.v1`, `proxy/docs/seam.md`).
6. The gate process applies the SSH policy. The person sees the target, its
   environment, the remote user, the key and the host key, and approves with a
   passkey.
7. The gate process answers with the signed intent, the grant if the person
   picked one, and the passkey assertion. The SSH broker verifies the assertion
   over its own nonce, and compares each signed value with the login it holds.
8. It checks again that the vault is unlocked, the machine is not blocked, and
   the key and the target did not change. Then it opens the key, signs and
   wipes the key from memory.

A login waits up to 90 seconds of wall-clock time, so a sleep of the host counts.
The gate process checks that time and the approval's own end again in the
transaction that uses the approval up.

## What is signed for, and what is not

- **One approval gives a full SSH connection.** scro sees the login, not the
  commands. The approval page can show the command the client's machine
  reports, marked as unverified.
- **The gate process cannot grant a login.** An edited gate database, or a gate
  process that answers `allow` to everything, gets no signature: the proxy
  process needs an assertion over its own nonce.
- **A grant covers one user on one server with one key**, for one machine or one
  session group, for at most 8 hours and 200 logins. Only a host-bound login to
  an enrolled SSH target can make or use a grant. The SSH broker keeps the
  grants it verified in memory. A lock, the end of the unlock window or a
  restart of the proxy process ends them all. A block of a machine ends that
  machine's, a block of a session group or cloud-job run that group's or run's, and a
  new token, removing the key from a token, an edited SSH target or a changed key stops the grants they had.
  The gate process may still list such a grant; the next login asks again.
- **A server nobody enrolled** asks each time, without a grant, and the page
  says so. A confined session (`--confinement=whole-agent`, or a confinement lease
  under `--lifeline`) cannot dial an unenrolled server at all.
- **A login through a forwarded agent** (`ssh -A`, the action
  `ssh.forward_auth`) is denied by the default policy. A rule can make it ask,
  and then each login asks on its own: it gets no grant. `ssh -J` needs no
  forwarding.
- **The scro VM itself** is refused, since an agent there could reach scro. The
  SSH broker knows it by the host keys it can read in `/etc/ssh` and by the
  address the client or the SSH target names. In a container it reads no host
  keys, so a login under an alias can still reach the approval page, as a server
  nobody enrolled.
- **A key created in the vault has no copy.** scro shows its private half to no
  one, so a server that lets in only that key needs a second way in.

## Keys and targets

`scro ssh key create` has the vault make the key. `scro ssh key import` seals an
existing one for the vault. Each waits for a tap on the vault page.

| Type | Use |
|---|---|
| `p384` | The default: ECDSA P-384, which every current server takes |
| `mldsa44-ed25519` | A post-quantum composite key. Both the client and the server need OpenSSH 10.6 or later |
| `p521`, `rsa3072` | For a server that needs them |

Imported Ed25519 and P-256 keys work and carry the date 2027-12-31, by which to
replace them. scro signs with RSA only under SHA-2.

An SSH target (`ssh.target.v1`) names a server by its host keys: its
environment, address, allowed remote users, allowed keys and approver. Host
keys come from the person's file, never from a scan scro makes.

**Older servers.** A server that does not offer `publickey-hostbound-v00` (OpenSSH
before 8.9, and other SSH servers) gets a login that names no host key, whatever
the client's version. A login that names no host key can be replayed to another
server. scro signs one only with a key imported with `--legacy-target`, which ties
the key to one SSH target. Such a login asks every time (it can neither make a
grant nor reuse a host-bound grant for that target), and its signature works on
every server that takes that key. When the client proves the server's host key, it
must be that target's; when it proves none, the approval page says so. Put such a
key on that one server.

**Two SSH services on one host.** An SSH target names one address and port.
When the server proves a host key no target has, scro compares the address the
client says it dials. An address a target names refuses the login as
`hostkey_changed`. The port counts when the command names it (`ssh -p 2222`,
`ssh://host:2222`) or the connection goes through `scro ssh dial`. scro cannot
see a `Port` line in `~/.ssh/config`, so then any target on that host refuses
the login. Enroll the second service as a target of its own, with its host key
and port.

## Who may approve

The policy and the target each name an approver. The stricter one holds.

| Value | Who |
|---|---|
| `ios_if_paired` | The default. Once an iPhone is paired, only a phone passkey |
| `ios_required` | Only a phone passkey. Without a paired iPhone every login is refused |
| `any_passkey` | Any passkey whose roles let it approve |

A phone passkey is the scro app's passkey, or the passkey that paired or set up
a known iPhone. The proxy process checks the target's value itself, and
`ios_if_paired` for a server nobody enrolled. Set
`SCRO_PROXY_SSH_APPROVER_FLOOR` (for example `ios_required`) to enforce a
proxy-wide floor independently of the gate process; otherwise set a requirement
you rely on in the target. The approval page names the strictest of the three
before the person taps.

## The machine

`scro setup ssh` writes `~/.config/scro/ssh_config` and includes it first in
`~/.ssh/config`. It names scro's SSH agent for every host, and turns off agent
forwarding and shared connections, since either would carry a login nobody
approved. `ssh` starts the SSH agent on demand. Key files that `~/.ssh/config`
names still work. `scro ssh status` and `scro doctor` say when an edit of
`~/.ssh/config` or of scro's file undid this. `scro doctor` also notes the `~/.ssh/id_*` files and the keys in
another SSH agent, and reads no `IdentityFile`.

- The SSH agent holds no key and no approval. What it says about the client is
  unverified, and scro uses it only to refuse or to display.
- After `scro setup ssh`, `scro run` with `--session`, `--confinement sandbox`,
  `--only` or `--agent` starts an SSH agent of that session, with the session's credentials. Confinement hides the
  machine's own. Whole-agent confinement works differently: see "In a whole-agent
  sandbox".
- `scro setup ssh --lifeline` carries connections through `scro ssh dial`, except to a host with a route of its own.
  Behind the local token forwarder, `scro ssh dial` opens the TCP connection
  through the forwarder (`X-Scro-SSH-Dial: 1`), which runs `/v1/dial-check`
  upstream with `Scro-Key-Proof` (requiring at least one vaulted SSH key, and
  an enrolled SSH target when dialing from a confinement lease), resolves the
  host once and refuses loopback, unspecified, multicast, link-local and cloud
  metadata addresses, dials the pinned IP from outside the agent's sandbox,
  verifies the RFC 4253 `SSH-2.0-` banner on both sides before forwarding client
  bytes, and destroys the socket after a lock, a block or the end of its session,
  or within 15 seconds without an answer. Without a forwarder, `scro ssh dial`
  polls `/v1/dial-check` every 5 seconds directly.
- The lifeline's `ProxyCommand` is in `~/.config/scro/ssh_lifeline_config`, which
  `~/.ssh/config` includes last, for every host. OpenSSH takes the first value it
  reads, so a host's own `ProxyJump` or `ProxyCommand` stays, and the lifeline
  does not carry that connection:

  | Route | What the lifeline carries |
  |---|---|
  | None of its own | The connection |
  | `ProxyJump` or `ssh -J` | The connection to the first jump host, which every later hop runs inside. Ending it ends them |
  | `ProxyCommand` | Nothing, unless the command runs an `ssh` that reads this config |
- **SSH around the SSH agent.** The proxy listener refuses SSH through a blind
  tunnel for a machine that may use an SSH key, on any port.
  `SCRO_PROXY_BLOCK_BLIND_SSH=on` refuses it for every machine. Neither stops a
  machine that can reach the server directly with a key of its own.

### In a whole-agent sandbox

After `scro setup ssh`, `scro run --confinement=whole-agent` sets up SSH for the
sandbox it starts when the session holds at least one credential. Without that
setup (or under `--no-credentials`), `ssh` in the sandbox has neither scro's
keys nor a route.

- **The SSH agent runs outside the sandbox**, with the session's credentials.
  Only its socket is inside: in the sandbox's temp folder on macOS, and in
  `/run/scro-bridge/` on Linux. `scro run` stops the agent and removes the socket
  when the command ends or is interrupted.
- **`ssh` goes out through `scro ssh dial` to enrolled SSH targets only.** The
  sandbox blocks a direct connection to port 22. The session's own SSH config
  sends every connection through the token forwarder, which requires the session
  to hold a vaulted SSH key, permits only enrolled SSH targets matching `(host,
  port)`, verifies the `SSH-2.0-` handshake, and closes the socket on a lock, a
  block or the end of the session.
- **A `ProxyCommand` of the agent's own can still try a blind tunnel** through
  `HTTPS_PROXY`. The proxy listener refuses SSH there when the session may use an
  SSH key. For a session without one, such as `--no-credentials`, only
  `SCRO_PROXY_BLOCK_BLIND_SSH=on` refuses it. Such a login needs a key the agent
  already holds.
- **The person's `~/.ssh` stays hidden**: no key file, `known_hosts` or host
  alias from it works inside. Name the enrolled target's address, user and port
  in the command.
- **The config names a file with the SSH targets' host keys** as they were when
  the session started, so `ssh` knows an enrolled server at its first login. When
  the proxy process does not answer within 3 seconds, the file is empty and `ssh`
  asks to confirm the enrolled target's host key for that sandbox session alone.
- **Keys and targets are made outside.** The session's token cannot offer an SSH
  key or an SSH target, so `scro ssh key create`, `scro ssh key import` and
  `scro ssh target add` fail inside.
- **OpenSSH finds its config through the user database, not `HOME`.** On Linux
  the sandbox's home has the same path, and the config is mounted read-only at
  `~/.ssh/config`. On macOS the sandbox's home is elsewhere, so `ssh`, `scp` and
  `sftp` on `PATH` are wrappers that pass `-F`. `/usr/bin/ssh` by its full path
  skips them, and cannot connect.

## Verification

- `verification/tla/SshHostboundSign.tla` models the gate process as the
  adversary, with locks, blocks, target mutation and re-enrollment, phone-only
  approver checks, and wall-clock grant expiry across sleep.
- `proxy/internal/sshbroker/sign_replay_test.go` drives the same schedules
  against the SSH broker.
- `proxy/e2e/ssh_e2e_test.go` runs real unprivileged `/usr/sbin/sshd` and
  `/usr/bin/ssh` against the SSH broker, covering `ecdsa-sha2-nistp384`,
  `ssh-mldsa44-ed25519`, MITM `hostkey_changed`, 2-hop `ssh -A` forwarding
  refusal, forged gate allows, phone-only enforcement, bounded grants, and
  lifeline teardown on block and vault lock.
- `gate/e2e/src/ssh.test.ts` runs the CLI, the gate process and the proxy
  process together over the SSH agent protocol, and logs in with the system's
  `ssh` to a real `sshd` under the lifeline, behind the token forwarder, until
  a block ends the connection. It also logs in from a whole-agent sandbox, where
  a direct connection fails and a login through `scro ssh dial` waits for the
  person. CI runs the file on Linux (`bwrap`); on macOS (Seatbelt), run it by hand.
