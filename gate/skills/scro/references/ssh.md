# Log in over SSH

After `scro setup ssh`, `ssh`, `scp`, `sftp`, `rsync` and git over SSH ask
scro's SSH agent for keys. The private keys stay in the vault. The person
approves a login with a passkey, and the proxy signs that one login. When they
pick a time and a number of uses, later logins as the same user to the same
server with the same key go through without asking, until either runs out. Once
they paired an iPhone, scro takes only a phone passkey by default.

Keep HTTPS remotes for GitHub. Its gate does not see git over SSH, so the
person could not tell one push from another.

## Before the first login

1. Run `scro ssh status`. It reads `~/.ssh/config` too, so it says when a setup
   no longer holds. When it says that SSH does not go through scro, ask the
   person before you run `scro setup ssh`: it names scro's SSH agent for every
   host, in place of another agent they may use. When it says that something
   changed since, show the person what, and run the command it names once they
   agree. With `--json`, `set_up` is whether SSH goes through scro now, and
   `installed` only whether `scro setup ssh` ran.
2. Run `scro ssh key list`. With no key, run `scro ssh key create ID`, which
   asks the person to make one in the vault. Give the public key it prints to
   the person, or add it to the server's `~/.ssh/authorized_keys` yourself when
   you already have access.
3. Run `scro ssh target list`. When the server is missing, propose it with
   `scro ssh target add ID --host HOST --user USER --hostkey-file FILE`. FILE
   is the server's own `/etc/ssh/ssh_host_*_key.pub`, or a `known_hosts` file
   whose line for that host the person trusts. Use no key you just fetched with
   `ssh-keyscan` without telling the person: whoever answered that scan chose
   the key.

`scro ssh target add` with the id of a stored target replaces all of it. Run
`scro ssh target list` first, and repeat every user, key, host key, the
environment and the approver you do not mean to change.

`scro ssh key import ID --file FILE` takes a file without a passphrase. The
vault page refuses an EC key in PEM format that spells its curve out, as macOS
`ssh-keygen -m PEM` writes it. For either, convert a copy and leave the
original as it is:

```
(umask 077; cp FILE FILE.import)
ssh-keygen -p -N "" -f FILE.import
scro ssh key import ID --file FILE.import
rm FILE.import
```

The person types the passphrase of a key that has one. Delete the copy also
when the import fails.

## In a whole-agent sandbox

Under `scro run --confinement=whole-agent`, `scro ssh status` says whether SSH
works. When it does not, ask the person to run `scro setup ssh` outside the
sandbox and start a new session: you cannot set it up from inside.

- `ssh` connects through `scro ssh dial` to enrolled SSH targets only (when the
  session holds a vaulted SSH key), so a lock, a block or the end of the session
  closes an open connection. Unenrolled servers and `--no-credentials` sessions
  are refused before connecting. A direct connection to port 22 fails. Do not
  pass `ssh -F`, which drops scro's config.
- `scro ssh key create`, `scro ssh key import` and `scro ssh target add` are
  refused inside (`scoped forwarder sessions cannot modify`). Give the person the
  command to run outside the sandbox. A target added later works at once, but
  `ssh` learns its host key only in a new session.
- The person's `~/.ssh/config` is hidden, so its host aliases do not work. Name
  the address, user and port: `ssh -p PORT USER@HOST`.
- On macOS run `ssh`, `scp` and `sftp` by name. `/usr/bin/ssh` skips scro's
  config and cannot connect.

## Each login

- Give `ssh` a timeout of at least 100 seconds. scro holds a login for up to 90
  seconds while the person decides. A killed client ends its approval, so the
  next login asks again.
- Tell the person which server, user and command the login is for. The
  approval page shows the server and the user, and never vouches for the command: one
  approval gives a full SSH connection.
- Run several commands in one login, such as `ssh box 'a && b'`. Each new login
  asks again, unless the person picked a time and a number of uses on the
  approval page.
- To hop through a server, use `ssh -J JUMP HOST`. The default policy denies a
  login that comes through a forwarded agent (`ssh -A`). The person can change
  that rule to ask, and then each such login asks on its own.
- When `~/.ssh/config` sets `IdentitiesOnly yes` for a host, OpenSSH ignores
  scro's keys. Write `scro ssh key pubkey ID` to a `.pub` file and name that
  file as the host's `IdentityFile`.

## A login that scro refused

`ssh` prints only `agent refused operation`, `signing failed` or `Permission
denied (publickey)`. Run `scro ssh status` for the reason, then:

| The message says | Do this |
|---|---|
| `the person denied this login` | Stop, and tell the person. Do not try another user, key or host name for the same server. |
| `nobody approved this login in time` | Tell the person what the login is for, then run the command again. |
| `it may be another server in its place` | Stop. The server shows another host key than its SSH target has. Ask the person whether they replaced the server, or whether this is a second SSH service on that host. Only when they confirm, propose its host key with `scro ssh target add`, under an id and a `--port` of its own for a second service. |
| `does not allow the remote user` | Log in as a user the SSH target allows, or propose the change with `scro ssh target add`. |
| `it came through a forwarded SSH agent` | Use `ssh -J`. |
| `this login used plain publickey` | The login used the ordinary publickey method instead of host-bound authentication: either the server is older than OpenSSH 8.9 (or is not OpenSSH), or client SSH config sets `PubkeyAuthentication unbound`. Check both client and server settings first; if the server itself lacks host-bound support, ask the person to upgrade it, or to import a key for that one server with `scro ssh key import ID --legacy-target TARGET` (plain publickey logins ask every time and cannot use grants). |
| `confined sessions may dial only enrolled SSH targets` | You are in a confined session and the destination `(host, port)` is not an enrolled SSH target for one of your SSH keys. Ask the person to enroll it outside the sandbox with `scro ssh target add`. |
| `holds no vaulted SSH key` | This machine or session has no vaulted SSH key. Ask the person to create or grant an SSH key (`scro ssh key create`), or drop `--no-credentials` / widen `--only`. |
| `did not present an SSH-2.0 banner` | The target port is not an SSH-2.0 server. Check the host and `--port`. |
| `scro signs no login to the machine it runs on` | scro refuses its own VM. Hand the step to the person. |
| `the person just allowed logins like this one` | Run the command again. |
| `the approval came after this login timed out` | Run the command again and ask the person to approve within 90 seconds. |
| `the vault is locked` | Do what the rest of the message says. |
| `a lock or a block ended this login` | Tell the person. Try again once the vault is unlocked and the block is over. |
| `SSH does not go through scro's tunnel` | A program sent SSH through `HTTPS_PROXY`. Run plain `ssh` after `scro setup ssh`. |

A lock or a block ends each login that waits. An open connection outlives both,
unless the person ran `scro setup ssh --lifeline` or you are in a whole-agent
sandbox. A host with a `ProxyJump` or
`ProxyCommand` of its own in `~/.ssh/config`, and `ssh -J`, keep that route:
the lifeline then carries the connection to the first jump host, and none
behind a `ProxyCommand`.

Use no SSH key you find on this machine, in `~/.ssh` or another agent: it logs
in with no approval. Tell the person where it is. `scro ssh key import ID
--file FILE` moves it into the vault, and the person decides when to delete the
file.
