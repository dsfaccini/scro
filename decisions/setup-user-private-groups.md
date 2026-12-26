- C-setup-user-private-groups [setup] Directory trust checks accept group-writable owned directories only for verified sole-member Linux User Private Groups, tighten `~/.config/scro` to `0700`, and still refuse shared-group, unverifiable, or world-writable directories and group-writable files — supports Ubuntu/Debian `umask 002` homes without granting write access to other users.

`prepareSetupDirectory` (`gate/apps/cli/src/keys/setup-trust.ts`), `scro doctor`
(`scroDirNotes`), and `readConfinementConfig` share `isDirectoryWritableByOthers`
and `createPrivateGroupChecker`. On Linux, before accepting `g+w` (`0o020`) on an
owned directory, scro checks two things and fails closed on either:

1. `/etc/nsswitch.conf` (`parseNsswitch`): parses physical lines (matching glibc,
   without `\` line continuations), requires `passwd:` and `group:` to list only
   `files`/`systemd` with enumeration-preserving `[...]` actions (`SUCCESS=return`,
   `SUCCESS=merge`, `SUCCESS=continue`, `NOTFOUND=continue`, `UNAVAIL=continue`,
   `TRYAGAIN=continue`), rejects `passwd_compat:`/`group_compat:` and duplicate
   directives, and requires every `initgroups:` source to also appear in `group:`.
   Any remote, non-enumerating, or compat backend (such as `sss`, `winbind`,
   `ldap`, `oslogin`, `nis`, `db`, or `compat`) fails closed.
2. Linux POSIX.1e extended ACL check (`linuxListingHasNoExtendedAcl`): because
   extended POSIX ACLs map `stat.mode`'s group bits (`0o070`) to `ACL_MASK`,
   every directory relying on the `0o020` UPG waiver runs `ls -ldq -- <path>`
   (`LC_ALL=C`, fixed `PATH=/usr/bin:/bin`) and fails closed unless the single
   mode field matches `/^d[rwxstST-]{9}\.?$/` (accepting plain and SELinux-only
   `.`, refusing `+` and any command or parse error). Directories without `0o020`
   (`0700`, `0755`) skip this check.

When `/etc/nsswitch.conf` is absent (minimal containers) or strictly `files`,
scro reads `/etc/passwd` and `/etc/group` directly; when `systemd` is configured
for `passwd:` or `group:` (alone or alongside `files`), it enumerates the full
`getent passwd` and `getent group` tables (note: standalone `libnss_systemd`
`.membership` drop-ins outside `getent group` are not enumerated). A group passes
only when `uid !== 0`, `gid !== 0`, `uid` appears in the full user table, `gid`
has exactly one group record (rejecting duplicate GIDs), `gid` is `uid`'s primary
group, the group name matches `uid`'s username, no other UID shares `gid` or that
username, and no other user appears in `gr_mem`. NIS `+`/`-` entries, lookup
errors, non-Linux hosts, world-writable bits (`0o002`), shared groups, and
group-writable files inside `~/.config/scro` fail closed.

When a parent directory (`~`, `~/.config`, or a non-sticky ancestor) genuinely
grants write access to other users, the refusal raises
`ParentDirectoryWritableError` and names a one-step `chmod go-w <path>` remedy
before instructing the person to move `~/.config/scro` aside and reconnect.
