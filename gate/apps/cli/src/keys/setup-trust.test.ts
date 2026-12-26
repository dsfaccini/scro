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
  parseGroupLine,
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
  lookupGroup: async (gid) => (options.fail ? undefined : options.groups?.find((g) => g.gid === gid)),
  lookupUser: async (uid) => (options.fail ? undefined : options.users?.find((u) => u.uid === uid)),
  listUsers: async () => (options.fail ? undefined : options.users),
})

const failureReason = async (fn: () => Promise<unknown>): Promise<string> => {
  try {
    await fn()
    return ""
  } catch (error) {
    return error instanceof Error ? error.message : String(error)
  }
}

afterEach(() => {
  while (createdDirs.length > 0) {
    const dir = createdDirs.pop()
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true })
  }
})

describe("setup-trust group database parsing and UPG verification", () => {
  it("parses valid passwd and group lines and rejects malformed lines", () => {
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
    assert.isUndefined(parseGroupLine("broken:line"))
    assert.isUndefined(parseGroupLine("alice:x:notnum:"))
    assert.isUndefined(parseGroupLine(":x:1001:"))
  })

  it("recognizes sole-member User Private Groups and rejects shared, system, or unverifiable groups", () => {
    const root: PasswdEntry = { name: "root", uid: 0, gid: 0 }
    const alice: PasswdEntry = { name: "alice", uid: 1001, gid: 1001 }
    const bob: PasswdEntry = { name: "bob", uid: 1002, gid: 1002 }

    // Standard Ubuntu/Debian UPG (empty supplementary member list)
    assert.isTrue(
      isVerifiedUserPrivateGroup(1001, 1001, {
        user: alice,
        group: { name: "alice", gid: 1001, members: [] },
        allUsers: [root, alice, bob],
      }),
    )

    // UPG listing the owner explicitly in gr_mem
    assert.isTrue(
      isVerifiedUserPrivateGroup(1001, 1001, {
        user: alice,
        group: { name: "alice", gid: 1001, members: ["alice"] },
        allUsers: [root, alice, bob],
      }),
    )

    // UPG where gid differs from uid but group name matches username and no other members exist
    assert.isTrue(
      isVerifiedUserPrivateGroup(1001, 1005, {
        user: { name: "alice", uid: 1001, gid: 1005 },
        group: { name: "alice", gid: 1005, members: [] },
        allUsers: [root, { name: "alice", uid: 1001, gid: 1005 }, bob],
      }),
    )

    // Refused: another user listed as supplementary member of alice's group
    assert.isFalse(
      isVerifiedUserPrivateGroup(1001, 1001, {
        user: alice,
        group: { name: "alice", gid: 1001, members: ["bob"] },
        allUsers: [root, alice, bob],
      }),
    )

    // Refused: another user shares the same primary gid
    assert.isFalse(
      isVerifiedUserPrivateGroup(1001, 1001, {
        user: alice,
        group: { name: "alice", gid: 1001, members: [] },
        allUsers: [root, alice, { name: "bob", uid: 1002, gid: 1001 }],
      }),
    )

    // Refused: shared/system group (e.g. users gid 100) even with no other current users
    assert.isFalse(
      isVerifiedUserPrivateGroup(1001, 100, {
        user: { name: "alice", uid: 1001, gid: 100 },
        group: { name: "users", gid: 100, members: [] },
        allUsers: [root, { name: "alice", uid: 1001, gid: 100 }],
      }),
    )

    // Refused: root group (gid 0) for non-root user
    assert.isFalse(
      isVerifiedUserPrivateGroup(1001, 0, {
        user: alice,
        group: { name: "root", gid: 0, members: [] },
        allUsers: [root, alice],
      }),
    )

    // Refused: missing group, missing user, or empty user database (fail closed)
    assert.isFalse(isVerifiedUserPrivateGroup(1001, 1001, { user: alice, group: undefined, allUsers: [root, alice] }))
    assert.isFalse(isVerifiedUserPrivateGroup(1001, 1001, { user: undefined, group: { name: "alice", gid: 1001, members: [] }, allUsers: [root, alice] }))
    assert.isFalse(isVerifiedUserPrivateGroup(1001, 1001, { user: alice, group: { name: "alice", gid: 1001, members: [] }, allUsers: [] }))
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

  it("accepts Ubuntu UPG 0775 parent and config directories (sole member) and tightens ~/.config/scro to 0700", async () => {
    const { home, config, scro, uid, gid } = makeTempHome()
    const upgDb = makeGroupDb({
      users: [
        { name: "root", uid: 0, gid: 0 },
        { name: "alice", uid, gid },
        { name: "bob", uid: uid + 1, gid: gid + 1 },
      ],
      groups: [{ name: "alice", gid, members: [] }],
    })

    chmodSync(home, 0o775)
    chmodSync(config, 0o775)
    chmodSync(scro, 0o775)

    assert.strictEqual(await prepareSetupDirectory(home, false, uid, { groupDatabase: upgDb }), scro)
    // Parent directories stay at their existing UPG permissions; ~/.config/scro is tightened to 0700.
    assert.strictEqual(statSync(home).mode & 0o777, 0o775)
    assert.strictEqual(statSync(config).mode & 0o777, 0o775)
    assert.strictEqual(statSync(scro).mode & 0o777, 0o700)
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

    const reason = await failureReason(() => prepareSetupDirectory(home, false, uid, { groupDatabase: sharedMemberDb }))
    assert.strictEqual(reason, "~/.config grants write permission to other users. Run chmod go-w ~/.config")
    assert.strictEqual(
      setupTrustMessage(new Error(reason)),
      "~/.config grants write permission to other users. Run chmod go-w ~/.config, then move ~/.config/scro aside and run scro setup env --connect with a fresh setup line from the vault page. For a forwarded machine, run scro setup forwarder again instead.",
    )
    assert.strictEqual(statSync(scro).mode & 0o777, 0o755)
  })

  it("refuses shared-group 0775 (primary-gid or unverifiable group) on ~/.config/scro without tightening it", async () => {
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
