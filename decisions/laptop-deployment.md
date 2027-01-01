- C-laptop-deployment [deploy] Support laptop deployment after launch on the person's own machine. Release each OS only with verified whole-agent confinement. Ship Linux first if its profile passes and macOS remains unverified. — Save a separate VM while keeping agents away from the vault and the person's approval session.

[Laptop deployment](../docs/design/laptop-mode.md) section 3.1 sets the
requirements each profile must pass. Both Linux whole-agent confinement
(`bwrap --unshare-net` with an in-process UDS-to-TCP proxy bridge and
`--signal-fd` `SIGINT`/`SIGTERM`/`SIGHUP` forwarding across `--new-session`) and macOS whole-agent confinement
(deny-default `system.sb` Seatbelt with single leased loopback port, closed
Keychain/IOKit HID/Authorization Services/GUI/cross-process access,
`XCRUN_CACHE_PATH` and root-owned CLT `git` file verification, `.git`
`file-write-unlink` and linked-worktree protection, and kernel-backed nested
detection), home-installed tool/runtime prefix binding, bundled skill seeding
inside isolated sandbox `$HOME`, `Effect.acquireRelease` teardown safety,
namespace/context-aware `scro forwarder confinement why`, private Unix-socket
seams, suspend-aware deadlines, and `sudo scro setup laptop` are implemented
and qualified via `gate/e2e/src/whole-agent-qualification.test.ts`
(`gate/docs/deploy/laptop.md`). On macOS, `sudo scro setup laptop` currently
refuses port 443 and `--tailnet-ip` (use non-privileged loopback ports until
launchd multi-socket activation is added). Both approval surfaces keep the
amber same-address notice.
