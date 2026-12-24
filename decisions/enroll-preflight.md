- C-enroll-preflight [setup] `scro setup forwarder --enroll` refuses what it can already tell this machine would refuse before it opens the machine offer — accepting an offer with `--replace` revokes the old token, so a later local refusal strands the machine.

Before the offer, setup checks the forwarder's OS user, the ownership of the
installed binary and the setup lock. It runs `read-setup-env` as NAME, which
checks `~/.config/scro` and every env file there, with the CLI that runs setup,
since the installed binary may be missing or older. Without `--agent`,
`--replace` takes the machine name of the stored record with that token id, so
the checks cover the files setup later writes.

Setup repeats its checks after the offer, since the machine can change while
the person decides. These can still fail only then: reading the proxy CA whose
hash the vault returns, copying the binary, and a direct profile that points at
another proxy than the vault names.

Env files of CLIs before v0.11.0 wrote `ca-bundle.pem` at the shell's umask,
0664 on Ubuntu. Installing or enrolling with forwarder setup accepts that mode
on an owned regular file. It never reads the bundle and rebuilds it in a new
file at 0644 from the system roots and the new proxy CA, so nothing the group
wrote stays trusted. It still refuses a symlink, another owner and write
permission for others. `--new-secret`, `--refresh-ca` and every other command
still refuse a group-writable bundle.
