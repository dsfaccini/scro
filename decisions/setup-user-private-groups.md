- C-setup-user-private-groups [setup] Directory trust checks accept group-writable owned directories only for verified sole-member Linux User Private Groups, tighten `~/.config/scro` to `0700`, and still refuse shared-group, unverifiable, or world-writable directories and group-writable files — supports Ubuntu/Debian `umask 002` homes without granting write access to other users.

`prepareSetupDirectory` (`gate/apps/cli/src/keys/setup-trust.ts`), `scro doctor`
(`scroDirNotes`), and `readConfinementConfig` share `isDirectoryWritableByOthers`.
On Linux, a group-writable directory owned by the current user passes only when
`getent group <gid>` and `getent passwd` (or local `/etc/{passwd,group}` when
`getent` is absent and `/etc/nsswitch.conf` is absent or files-only) verify that
the group is the user's primary group, matches the user's name (or `gid === uid`
for `uid >= 1000`), has no other primary-group users, and lists no other
supplementary members. Lookup failures, non-Linux hosts, world-writable bits
(`0o002`), shared groups, and group-writable files inside `~/.config/scro` fail
closed.

When a parent directory (`~`, `~/.config`, or a non-sticky ancestor) genuinely
grants write access to other users, the refusal names a one-step
`chmod go-w <path>` remedy before instructing the person to move
`~/.config/scro` aside and reconnect.
