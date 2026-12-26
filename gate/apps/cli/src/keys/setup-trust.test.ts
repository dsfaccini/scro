import { chmodSync, mkdirSync, mkdtempSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { afterEach, assert, describe, it } from "@effect/vitest"
import {
  chmodTarget,
  type GroupDatabase,
  type GroupEntry,
  isUserPrivateGroup,
  isVerifiedUserPrivateGroup,
  linuxListingHasNoExtendedAcl,
  parseGroupLine,
  parseNsswitch,
  parsePasswdLine,
  type PasswdEntry,
  prepareSetupDirectory,
  setupTrustMessage,
} from "./setup-trust"

const createdDirs: Array<string> = []

const makeTempHome = () => {
  const root = mkdtempSync(join(tmpdir(), "scro-trust-"))
  createdDirs.push(root)
  chmodSync(root, 0o700)
  const home = join(root, "home")
  const config = join(home, ".config")
  const scro = join(config, "scro")
  mkdirSync(scro, { recursive: true, mode: 0o700 })
  chmodSync(home, 0o700)
  chmodSync(config, 0o700)
  chmodSync(scro, 0o700)
  const info = statSync(home)
  return { root, home, config, scro, uid: info.uid, gid: info.gid }
}

const makeGroupDb = (options: {
  readonly users?: ReadonlyArray<PasswdEntry>
  readonly groups?: ReadonlyArray<GroupEntry>
  readonly fail?: boolean
}): GroupDatabase => ({
  listGroups: async () => (options.fail ? undefined : options.groups),
  listUsers: async () => (options.fail ? undefined : options.users),
})

const failureError = async (fn: () => Promise<unknown>): Promise<unknown> => {
  try {
    await fn()
    return undefined
  } catch (error) {
    return error
  }
}

const failureReason = async (fn: () => Promise<unknown>): Promise<string> => {
  const error = await failureError(fn)
  return error instanceof Error ? error.message : error === undefined ? "" : String(error)
}

afterEach(() => {
  while (createdDirs.length > 0) {
    const dir = createdDirs.pop()
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true })
  }
})

describe("setup-trust group database parsing and UPG verification", () => {
  it("parses valid passwd and group lines and rejects malformed or NIS compat +/- lines", () => {
    assert.deepStrictEqual(parsePasswdLine("alice:x:1001:1001:Alice:/var/empty:/bin/bash"), {
      name: "alice",
      uid: 1001,
      gid: 1001,
    })
    assert.deepStrictEqual(parseGroupLine("alice:x:1001:"), { name: "alice", gid: 1001, members: [] })
    assert.deepStrictEqual(parseGroupLine("users:x:100:alice,bob"), {
      name: "users",
      gid: 100,
      members: ["alice", "bob"],
    })
    assert.isUndefined(parsePasswdLine("broken:line"))
    assert.isUndefined(parsePasswdLine(":x:1001:1001::/var/empty:/bin/sh"))
    assert.isUndefined(parsePasswdLine("alice:x:abc:1001::/var/empty:/bin/sh"))
    assert.isUndefined(parsePasswdLine("+::::::"))
    assert.isUndefined(parsePasswdLine("+@netgroup:x:1001:1001::/var/empty:/bin/sh"))
    assert.isUndefined(parsePasswdLine("-alice:x:1001:1001::/var/empty:/bin/sh"))
    assert.isUndefined(parseGroupLine("broken:line"))
    assert.isUndefined(parseGroupLine("alice:x:notnum:"))
    assert.isUndefined(parseGroupLine(":x:1001:"))
    assert.isUndefined(parseGroupLine("+:::"))
    assert.isUndefined(parseGroupLine("-alice:x:1001:"))
    assert.isUndefined(parseGroupLine("alice:x:1001:+@netgroup"))
  })

  it("classifies /etc/nsswitch.conf and fails closed on non-enumerating, mismatched, or malformed directives", () => {
    assert.strictEqual(parseNsswitch("# comment\npasswd: files # inline comment\ngroup: files\n"), "files-only")
    assert.strictEqual(parseNsswitch("passwd: files systemd\ngroup: files systemd\n"), "local-enumerable")
    assert.strictEqual(
      parseNsswitch("passwd: files [SUCCESS=return] systemd\ngroup: files [success=merge NOTFOUND=continue] systemd\ninitgroups: files\n"),
      "local-enumerable",
    )
    assert.strictEqual(parseNsswitch("passwd: files\ngroup: files\ninitgroups: files systemd\n"), "unsafe")
    assert.strictEqual(parseNsswitch("passwd: files systemd\ngroup: files [SUCCESS=continue] systemd\n"), "unsafe")
    assert.strictEqual(parseNsswitch("passwd: systemd [SUCCESS=continue] files\ngroup: files systemd\n"), "unsafe")
    assert.strictEqual(parseNsswitch("passwd: files systemd\ngroup: files [NOTFOUND=return] systemd\n"), "unsafe")
    assert.strictEqual(parseNsswitch("passwd: files systemd\ngroup: files [!UNAVAIL=return] systemd\n"), "unsafe")
    assert.strictEqual(parseNsswitch("passwd: files systemd\ngroup: files [UNAVAIL=return] systemd\n"), "unsafe")
    assert.strictEqual(parseNsswitch("hosts: files \\\ninitgroups: files sss\npasswd: files\ngroup: files\n"), "unsafe")
    assert.strictEqual(parseNsswitch("hosts: files \\\ngroup_compat: files\npasswd: files\ngroup: files\n"), "unsafe")
    assert.strictEqual(parseNsswitch("passwd: files\ngroup: files\ngroup_compat: files\n"), "unsafe")
    assert.strictEqual(parseNsswitch("passwd: files\npasswd: files\ngroup: files\n"), "unsafe")
    assert.strictEqual(parseNsswitch("passwd: files\ngroup: files [] systemd\n"), "unsafe")
    assert.strictEqual(parseNsswitch("passwd: files\ngroup: files [SUCCESS=return systemd\n"), "unsafe")
    assert.strictEqual(parseNsswitch("passwd: files\ngroup: files SUCCESS=return] systemd\n"), "unsafe")
    assert.strictEqual(parseNsswitch("passwd: files\ngroup: files [[SUCCESS=return]] systemd\n"), "unsafe")
    assert.strictEqual(parseNsswitch("passwd: files\ngroup: [SUCCESS=return]\n"), "unsafe")
    assert.strictEqual(parseNsswitch("passwd: files sss\ngroup: files sss\n"), "unsafe")
    assert.strictEqual(parseNsswitch("passwd: files\ngroup: files\ninitgroups: files sss\n"), "unsafe")
    assert.strictEqual(parseNsswitch("passwd: files winbind\ngroup: files winbind\n"), "unsafe")
    assert.strictEqual(parseNsswitch("passwd: files oslogin\ngroup: files oslogin\n"), "unsafe")
    assert.strictEqual(parseNsswitch("passwd: files ldap\ngroup: files\n"), "unsafe")
    assert.strictEqual(parseNsswitch("passwd: compat\ngroup: compat\n"), "unsafe")
    assert.strictEqual(parseNsswitch("passwd: files\ngroup: files\npasswd_compat: files\n"), "unsafe")
    assert.strictEqual(parseNsswitch("passwd:\ngroup: files\n"), "unsafe")
    assert.strictEqual(parseNsswitch("passwd: files\n"), "unsafe")
  })

  it("verifies Linux ls -ldq mode fields for extended POSIX ACL markers", () => {
    assert.isTrue(linuxListingHasNoExtendedAcl("drwxrwxr-x 2 alice alice 4096 Dec 26 12:00 /var/empty/.config\n"))
    assert.isTrue(linuxListingHasNoExtendedAcl("drwxrwxr-x. 2 alice alice 4096 Dec 26 12:00 /var/empty/.config\n"))
    assert.isFalse(linuxListingHasNoExtendedAcl("drwxrwxr-x+ 2 alice alice 4096 Dec 26 12:00 /var/empty/.config\n"))
    assert.isFalse(linuxListingHasNoExtendedAcl("drwxrwxr-x@ 2 alice alice 4096 Dec 26 12:00 /var/empty/.config\n"))
    assert.isFalse(linuxListingHasNoExtendedAcl("lrwxrwxrwx 1 alice alice 12 Dec 26 12:00 /var/empty/.config\n"))
    assert.isFalse(linuxListingHasNoExtendedAcl("-rwxrwxr-x 1 alice alice 12 Dec 26 12:00 /var/empty/.config\n"))
    assert.isFalse(linuxListingHasNoExtendedAcl(""))
    assert.isFalse(linuxListingHasNoExtendedAcl("drwxrwxr-x 2 alice alice 4096 Dec 26 12:00 a\ndrwxrwxr-x 2 alice alice 4096 Dec 26 12:00 b\n"))
  })

  it("recognizes sole-member User Private Groups and rejects shared, duplicate, root, or incomplete entries", () => {
    const root: PasswdEntry = { name: "root", uid: 0, gid: 0 }
    const alice: PasswdEntry = { name: "alice", uid: 1001, gid: 1001 }
    const bob: PasswdEntry = { name: "bob", uid: 1002, gid: 1002 }

    // Standard Ubuntu/Debian UPG (empty supplementary member list)
    assert.isTrue(
      isVerifiedUserPrivateGroup(1001, 1001, {
        allGroups: [{ name: "alice", gid: 1001, members: [] }],
        allUsers: [root, alice, bob],
      }),
    )

    // UPG listing the owner explicitly in gr_mem
    assert.isTrue(
      isVerifiedUserPrivateGroup(1001, 1001, {
        allGroups: [{ name: "alice", gid: 1001, members: ["alice"] }],
        allUsers: [root, alice, bob],
      }),
    )

    // UPG where gid differs from uid but group name matches username and no other members exist
    assert.isTrue(
      isVerifiedUserPrivateGroup(1001, 1005, {
        allGroups: [{ name: "alice", gid: 1005, members: [] }],
        allUsers: [root, { name: "alice", uid: 1001, gid: 1005 }, bob],
      }),
    )

    // Refused: another user listed as supplementary member of alice's group
    assert.isFalse(
      isVerifiedUserPrivateGroup(1001, 1001, {
        allGroups: [{ name: "alice", gid: 1001, members: ["bob"] }],
        allUsers: [root, alice, bob],
      }),
    )

    // Refused: duplicate GID record granting supplementary access to another user
    assert.isFalse(
      isVerifiedUserPrivateGroup(1001, 1001, {
        allGroups: [
          { name: "alice", gid: 1001, members: [] },
          { name: "shared", gid: 1001, members: ["bob"] },
        ],
        allUsers: [root, alice, bob],
      }),
    )

    // Refused: another user shares the same primary gid
    assert.isFalse(
      isVerifiedUserPrivateGroup(1001, 1001, {
        allGroups: [{ name: "alice", gid: 1001, members: [] }],
        allUsers: [root, alice, { name: "bob", uid: 1002, gid: 1001 }],
      }),
    )

    // Refused: non-matching group name even when gid === uid >= 1000
    assert.isFalse(
      isVerifiedUserPrivateGroup(1001, 1001, {
        allGroups: [{ name: "developers", gid: 1001, members: [] }],
        allUsers: [root, alice],
      }),
    )

    // Refused: shared/system group (e.g. users gid 100) even with no other current users
    assert.isFalse(
      isVerifiedUserPrivateGroup(1001, 100, {
        allGroups: [{ name: "users", gid: 100, members: [] }],
        allUsers: [root, { name: "alice", uid: 1001, gid: 100 }],
      }),
    )

    // Refused: duplicate username across distinct UIDs
    assert.isFalse(
      isVerifiedUserPrivateGroup(1001, 1001, {
        allGroups: [{ name: "alice", gid: 1001, members: [] }],
        allUsers: [root, alice, { name: "alice", uid: 1002, gid: 1002 }],
      }),
    )

    // Refused: root uid or root gid
    assert.isFalse(
      isVerifiedUserPrivateGroup(0, 0, {
        allGroups: [{ name: "root", gid: 0, members: [] }],
        allUsers: [root],
      }),
    )
    assert.isFalse(
      isVerifiedUserPrivateGroup(1001, 0, {
        allGroups: [{ name: "root", gid: 0, members: [] }],
        allUsers: [root, alice],
      }),
    )

    // Refused: uid absent from allUsers (incomplete enumeration) or missing tables
    assert.isFalse(
      isVerifiedUserPrivateGroup(1001, 1001, {
        allGroups: [{ name: "alice", gid: 1001, members: [] }],
        allUsers: [root, bob],
      }),
    )
    assert.isFalse(isVerifiedUserPrivateGroup(1001, 1001, { allGroups: undefined, allUsers: [root, alice] }))
    assert.isFalse(isVerifiedUserPrivateGroup(1001, 1001, { allGroups: [{ name: "alice", gid: 1001, members: [] }], allUsers: [] }))
  })

  it("formats shell-safe chmod targets while preserving tilde expansion", () => {
    assert.strictEqual(chmodTarget("~"), "~")
    assert.strictEqual(chmodTarget("~/.config"), "~/.config")
    assert.strictEqual(chmodTarget("/tmp/scro-parent"), "/tmp/scro-parent")
    assert.strictEqual(chmodTarget("~/my config"), "~/'my config'")
    assert.strictEqual(chmodTarget("/tmp/it's here"), "'/tmp/it'\\''s here'")
  })
})

describe("prepareSetupDirectory trust boundaries", () => {
  it("accepts 0700 and 0755 directories and tightens ~/.config/scro to 0700", async () => {
    const { home, config, scro, uid } = makeTempHome()
    assert.strictEqual(await prepareSetupDirectory(home, false, uid), scro)
    assert.strictEqual(statSync(config).mode & 0o777, 0o700)
    assert.strictEqual(statSync(scro).mode & 0o777, 0o700)

    chmodSync(home, 0o755)
    chmodSync(config, 0o755)
    chmodSync(scro, 0o755)
    assert.strictEqual(await prepareSetupDirectory(home, false, uid), scro)
    assert.strictEqual(statSync(config).mode & 0o777, 0o755)
    assert.strictEqual(statSync(scro).mode & 0o777, 0o700)
  })

  it("accepts Ubuntu UPG 0775 parent and config directories (sole member), memoizes table reads, and tightens ~/.config/scro to 0700", async () => {
    const { home, config, scro, uid, gid } = makeTempHome()
    let userReads = 0
    let groupReads = 0
    const upgDb: GroupDatabase = {
      listUsers: async () => {
        userReads++
        return [
          { name: "root", uid: 0, gid: 0 },
          { name: "alice", uid, gid },
          { name: "bob", uid: uid + 1, gid: gid + 1 },
        ]
      },
      listGroups: async () => {
        groupReads++
        return [{ name: "alice", gid, members: [] }]
      },
    }

    chmodSync(home, 0o775)
    chmodSync(config, 0o775)
    chmodSync(scro, 0o775)

    assert.strictEqual(await prepareSetupDirectory(home, false, uid, { groupDatabase: upgDb }), scro)
    assert.strictEqual(userReads, 1)
    assert.strictEqual(groupReads, 1)
    // Parent directories stay at their existing UPG permissions; ~/.config/scro is tightened to 0700.
    assert.strictEqual(statSync(home).mode & 0o777, 0o775)
    assert.strictEqual(statSync(config).mode & 0o777, 0o775)
    assert.strictEqual(statSync(scro).mode & 0o777, 0o700)
  })

  it("refuses UPG 0775 directories carrying a Linux extended POSIX ACL", async () => {
    const { home, config, scro, uid, gid } = makeTempHome()
    const upgDb = makeGroupDb({
      users: [
        { name: "root", uid: 0, gid: 0 },
        { name: "alice", uid, gid },
      ],
      groups: [{ name: "alice", gid, members: [] }],
    })

    chmodSync(config, 0o775)
    chmodSync(scro, 0o755)
    const configAclReason = await failureReason(() =>
      prepareSetupDirectory(home, false, uid, {
        groupDatabase: upgDb,
        checkNoLinuxAcl: async (dirPath) => dirPath !== config,
      }),
    )
    assert.strictEqual(configAclReason, "~/.config grants write permission to other users. Run chmod go-w ~/.config")
    assert.strictEqual(statSync(scro).mode & 0o777, 0o755)

    chmodSync(config, 0o755)
    chmodSync(scro, 0o775)
    const scroAclReason = await failureReason(() =>
      prepareSetupDirectory(home, false, uid, {
        groupDatabase: upgDb,
        checkNoLinuxAcl: async (dirPath) => dirPath !== scro,
      }),
    )
    assert.match(scroAclReason, /^~\/\.config\/scro grants write permission/)
    assert.strictEqual(statSync(scro).mode & 0o777, 0o775)
  })

  it("refuses shared-group 0775 parent directory with a one-step chmod remedy and leaves ~/.config/scro untouched", async () => {
    const { home, config, scro, uid, gid } = makeTempHome()
    const sharedMemberDb = makeGroupDb({
      users: [
        { name: "root", uid: 0, gid: 0 },
        { name: "alice", uid, gid },
        { name: "bob", uid: uid + 1, gid: gid + 1 },
      ],
      groups: [{ name: "alice", gid, members: ["bob"] }],
    })

    chmodSync(config, 0o775)
    chmodSync(scro, 0o755)

    const error = await failureError(() => prepareSetupDirectory(home, false, uid, { groupDatabase: sharedMemberDb }))
    assert.instanceOf(error, Error)
    assert.strictEqual(error instanceof Error ? error.message : "", "~/.config grants write permission to other users. Run chmod go-w ~/.config")
    assert.strictEqual(
      setupTrustMessage(error),
      "~/.config grants write permission to other users. Run chmod go-w ~/.config, then move ~/.config/scro aside and run scro setup env --connect with a fresh setup line from the vault page. For a forwarded machine, run scro setup forwarder again instead.",
    )
    assert.strictEqual(statSync(scro).mode & 0o777, 0o755)
  })

  it("refuses shared-group 0775 (primary-gid, duplicate-gid, or unverifiable group) on ~/.config/scro without tightening it", async () => {
    const { home, scro, uid, gid } = makeTempHome()
    chmodSync(scro, 0o775)

    const sharedPrimaryDb = makeGroupDb({
      users: [
        { name: "root", uid: 0, gid: 0 },
        { name: "alice", uid, gid },
        { name: "bob", uid: uid + 1, gid },
      ],
      groups: [{ name: "alice", gid, members: [] }],
    })
    const primaryReason = await failureReason(() =>
      prepareSetupDirectory(home, false, uid, { groupDatabase: sharedPrimaryDb }),
    )
    assert.match(primaryReason, /^~\/\.config\/scro grants write permission/)
    assert.strictEqual(statSync(scro).mode & 0o777, 0o775)

    const duplicateGidDb = makeGroupDb({
      users: [
        { name: "root", uid: 0, gid: 0 },
        { name: "alice", uid, gid },
        { name: "bob", uid: uid + 1, gid: gid + 1 },
      ],
      groups: [
        { name: "alice", gid, members: [] },
        { name: "extra", gid, members: ["bob"] },
      ],
    })
    const duplicateReason = await failureReason(() =>
      prepareSetupDirectory(home, false, uid, { groupDatabase: duplicateGidDb }),
    )
    assert.match(duplicateReason, /^~\/\.config\/scro grants write permission/)
    assert.strictEqual(statSync(scro).mode & 0o777, 0o775)

    const failingDb = makeGroupDb({ fail: true })
    const failClosedReason = await failureReason(() =>
      prepareSetupDirectory(home, false, uid, { groupDatabase: failingDb }),
    )
    assert.match(failClosedReason, /^~\/\.config\/scro grants write permission/)
    assert.strictEqual(statSync(scro).mode & 0o777, 0o775)
  })

  it("refuses world-writable 0777 on parent or ~/.config/scro even when the group is a UPG", async () => {
    const { home, config, scro, uid, gid } = makeTempHome()
    const upgDb = makeGroupDb({
      users: [
        { name: "root", uid: 0, gid: 0 },
        { name: "alice", uid, gid },
      ],
      groups: [{ name: "alice", gid, members: [] }],
    })

    chmodSync(config, 0o777)
    const configReason = await failureReason(() => prepareSetupDirectory(home, false, uid, { groupDatabase: upgDb }))
    assert.strictEqual(configReason, "~/.config grants write permission to other users. Run chmod go-w ~/.config")

    chmodSync(config, 0o775)
    chmodSync(scro, 0o777)
    const scroReason = await failureReason(() => prepareSetupDirectory(home, false, uid, { groupDatabase: upgDb }))
    assert.match(scroReason, /^~\/\.config\/scro grants write permission/)
    assert.strictEqual(statSync(scro).mode & 0o777, 0o777)
  })

  it("still refuses group-writable files inside ~/.config/scro even under a UPG", async () => {
    const { home, scro, uid, gid } = makeTempHome()
    const upgDb = makeGroupDb({
      users: [
        { name: "root", uid: 0, gid: 0 },
        { name: "alice", uid, gid },
      ],
      groups: [{ name: "alice", gid, members: [] }],
    })

    const caPath = join(scro, "ca.pem")
    writeFileSync(caPath, "fixture ca", { mode: 0o644 })
    chmodSync(caPath, 0o664)
    const reason = await failureReason(() => prepareSetupDirectory(home, false, uid, { groupDatabase: upgDb }))
    assert.match(reason, /^~\/\.config\/scro\/ca\.pem grants write permission/)
  })

  it("refuses symlinks and foreign-owned directories", async () => {
    const { root, home, config, scro, uid, gid } = makeTempHome()
    const upgDb = makeGroupDb({
      users: [
        { name: "root", uid: 0, gid: 0 },
        { name: "alice", uid, gid },
      ],
      groups: [{ name: "alice", gid, members: [] }],
    })

    const foreignReason = await failureReason(() => prepareSetupDirectory(home, false, uid + 1, { groupDatabase: upgDb }))
    assert.match(foreignReason, /must be owned by (?:root or )?the current user/)

    const realScro = join(root, "real-scro")
    mkdirSync(realScro, { mode: 0o700 })
    rmSync(scro, { recursive: true, force: true })
    symlinkSync(realScro, scro)
    const scroLinkReason = await failureReason(() => prepareSetupDirectory(home, false, uid, { groupDatabase: upgDb }))
    assert.match(scroLinkReason, /~\/\.config\/scro must be a directory without a symlink/)

    rmSync(config, { recursive: true, force: true })
    const realConfig = join(root, "real-config")
    mkdirSync(join(realConfig, "scro"), { recursive: true, mode: 0o700 })
    symlinkSync(realConfig, config)
    const configLinkReason = await failureReason(() => prepareSetupDirectory(home, false, uid, { groupDatabase: upgDb }))
    assert.match(configLinkReason, /~\/\.config must be a directory without a symlink/)
  })

  it.skipIf(process.platform !== "linux")("queries the real Linux group database and refuses root gid for a non-root user", async () => {
    const uid = process.geteuid?.()
    if (uid === undefined || uid === 0) return
    assert.isFalse(await isUserPrivateGroup(uid, 0))
  })
})
