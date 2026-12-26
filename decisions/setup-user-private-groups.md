- C-setup-user-private-groups [setup] Directory trust checks accept group-writable owned directories only for verified sole-member Linux User Private Groups, tighten `~/.config/scro` to `0700`, and still refuse shared-group, unverifiable, or world-writable directories and group-writable files — supports Ubuntu/Debian `umask 002` homes without granting write access to other users.

`prepareSetupDirectory` (`gate/apps/cli/src/keys/setup-trust.ts`), `scro doctor`
(`scroDirNotes`), and `readConfinementConfig` share `isDirectoryWritableByOthers`
and `createPrivateGroupChecker`. On Linux, before accepting `g+w` on an owned
directory, scro inspects `/etc/nsswitch.conf` (`passwd`, `group`, `initgroups`,
`passwd_compat`, and `group_compat`) and fails closed whenever any remote,
non-enumerating, or compat NSS backend (such as `sss`, `winbind`, `ldap`,
`oslogin`, `nis`, `db`, or `compat`) is configured or when `passwd:`/`group:`
is empty or missing.

When `/etc/nsswitch.conf` is absent (minimal containers) or strictly `files`,
scro reads `/etc/passwd` and `/etc/group` directly; when `files` and `systemd`
are configured, it enumerates the full `getent passwd` and `getent group`
tables. A group passes only when `uid !== 0`, `gid !== 0`, `uid` appears in the
full user table, `gid` has exactly one group record (rejecting duplicate GIDs),
`gid` is `uid`'s primary group, the group name matches `uid`'s username, no
other UID shares `gid` or that username, and no other user appears in `gr_mem`.
NIS `+`/`-` entries, lookup errors, non-Linux hosts, world-writable bits
(`0o002`), shared groups, and group-writable files inside `~/.config/scro` fail
closed.

When a parent directory (`~`, `~/.config`, or a non-sticky ancestor) genuinely
grants write access to other users, the refusal raises
`ParentDirectoryWritableError` and names a one-step `chmod go-w <path>` remedy
before instructing the person to move `~/.config/scro` aside and reconnect.
