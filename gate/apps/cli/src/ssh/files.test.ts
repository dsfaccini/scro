/** The files scro's SSH commands read and write, checked with OpenSSH's own `ssh` and `ssh-keygen`. */
import { spawnSync } from "node:child_process"
import { createHmac } from "node:crypto"
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { afterEach, assert, beforeEach, describe, it } from "vitest"
import { publicKeyLine, publicKeyOf, sshFingerprint } from "./public-key"
import { machineSocketPath, sshConfigPath, sshLifelineConfigPath } from "./paths"
import { removeSshSetup, setUpSsh, sshIncludeLine, sshIsInstalled, sshLifelineLines, sshSetupFix, sshSetupState } from "./setup"
import { hostKeysOf, parseSshTargetFile, type SshTargetFile, sshTargetOf } from "./targets"

let home: string
beforeEach(() => {
  home = mkdtempSync(join(realpathSync("/tmp"), "scro-ssh-files-"))
})
afterEach(() => rmSync(home, { recursive: true, force: true }))

const run = (command: string, args: ReadonlyArray<string>, env: Readonly<Record<string, string>> = {}) => {
  const r = spawnSync(command, args, { encoding: "utf8", env: { PATH: process.env["PATH"], HOME: home, ...env } })
  assert.strictEqual(r.status, 0, `${command} ${args.join(" ")}: ${r.stderr}`)
  return r.stdout
}
const keygen = (name: string, ...args: ReadonlyArray<string>) => {
  const path = join(home, name)
  run("ssh-keygen", ["-q", "-C", name, "-f", path, ...args])
  return path
}

describe("the public half of a private key file", () => {
  const types: ReadonlyArray<readonly [string, ReadonlyArray<string>]> = [
    ["p384", ["-t", "ecdsa", "-b", "384"]],
    ["p521", ["-t", "ecdsa", "-b", "521"]],
    ["ed25519", ["-t", "ed25519"]],
    ["rsa", ["-t", "rsa", "-b", "2048"]],
  ]
  for (const [name, args] of types) {
    it(`is the one ssh-keygen writes beside an OpenSSH ${name} file`, () => {
      const path = keygen(name, "-N", "", ...args)
      const key = publicKeyOf(readFileSync(path))
      if ("problem" in key) return assert.fail(key.problem)
      assert.strictEqual(`${publicKeyLine(key)} ${name}`, readFileSync(`${path}.pub`, "utf8").trim())
      assert.include(run("ssh-keygen", ["-l", "-f", `${path}.pub`]), ` ${sshFingerprint(key.blob)} `)
    })
  }

  it("is the same for an RSA key in PEM", () => {
    const path = keygen("rsa-pem", "-N", "", "-t", "rsa", "-b", "2048", "-m", "PEM")
    const key = publicKeyOf(readFileSync(path))
    if ("problem" in key) return assert.fail(key.problem)
    assert.include(readFileSync(`${path}.pub`, "utf8"), publicKeyLine(key))
  })

  it("is refused with the next step for a passphrase, a public key and a torn file", () => {
    const problem = (bytes: Uint8Array) => {
      const key = publicKeyOf(bytes)
      return "problem" in key ? key.problem : assert.fail("took the file")
    }
    const locked = keygen("locked", "-N", "a passphrase", "-t", "ed25519")
    assert.include(problem(readFileSync(locked)), "ssh-keygen -p")
    const lockedPem = keygen("locked-pem", "-N", "a passphrase", "-t", "rsa", "-b", "2048", "-m", "PEM")
    assert.include(problem(readFileSync(lockedPem)), "ssh-keygen -p")
    assert.include(problem(readFileSync(`${locked}.pub`)), "no private key")
    const open = readFileSync(keygen("open", "-N", "", "-t", "ed25519"), "utf8").split("\n")
    assert.include(problem(Buffer.from([open[0], open[1]?.slice(0, 40), open.at(-2)].join("\n"))), "damaged")
  })
})

describe("host keys for an SSH target", () => {
  const hostKey = () => readFileSync(`${keygen("host", "-N", "", "-t", "ed25519")}.pub`, "utf8").trim().split(" ").slice(0, 2).join(" ")

  it("come from a .pub file, or from the known_hosts lines of that host and port", () => {
    const line = hostKey()
    const blob = line.split(" ")[1] ?? ""
    const salt = Buffer.alloc(20, 7)
    const hashed = `|1|${salt.toString("base64")}|${createHmac("sha1", salt).update("[build.example.com]:2222").digest("base64")} ${line}`
    assert.deepStrictEqual(hostKeysOf(`${line} root@build\n`, "build.example.com", 22), [blob])
    assert.deepStrictEqual(hostKeysOf(`# mine\nother.example.com,Build.example.com ${line}\n`, "BUILD.example.com", 22), [blob])
    assert.deepStrictEqual(hostKeysOf(`${hashed}\n`, "build.example.com", 2222), [blob])
  })

  it("are never another host's, a certificate authority or a revoked key", () => {
    const line = hostKey()
    assert.include(hostKeysOf(`other.example.com ${line}\n`, "build.example.com", 22), "no host key for build.example.com")
    assert.include(hostKeysOf(`build.example.com ${line}\n`, "build.example.com", 2222), "[build.example.com]:2222")
    assert.include(hostKeysOf(`@cert-authority build.example.com ${line}\n@revoked build.example.com ${line}\n`, "build.example.com", 22), "no SSH host key")
  })
})

describe("an SSH target file", () => {
  const target: SshTargetFile = { id: "build-box", env: "staging", host_keys: [{ public_key_b64: "AAAA" }], allowed_users: ["deploy"] }

  it("takes ssh.target.v1 and refuses a member it does not know or names twice", () => {
    assert.deepStrictEqual(parseSshTargetFile(JSON.stringify(target)), target)
    assert.include(parseSshTargetFile(JSON.stringify({ ...target, host: "build" })), "no ssh.target.v1 target")
    assert.include(parseSshTargetFile(JSON.stringify({ ...target, allowed_users: [] })), "no ssh.target.v1 target")
    assert.include(parseSshTargetFile('{"id":"a","id":"b"}'), "twice")
  })

  it("is what scro ssh target add proposes", () => {
    const made = sshTargetOf({
      id: "build-box",
      label: undefined,
      env: "staging",
      host: "Build.example.com",
      port: 2222,
      users: ["deploy"],
      keys: ["deploy-key"],
      approver: "ios_required",
      hostKeys: ["AAAA"],
    })
    assert.deepStrictEqual(parseSshTargetFile(JSON.stringify(made)), {
      ...target,
      dial_host: "build.example.com",
      port: 2222,
      allowed_credential_ids: ["deploy-key"],
      approver_requirement: "ios_required",
    })
  })
})

describe("scro setup ssh", () => {
  const lifelineCommand = /^\/usr\/bin\/true '.*' ssh dial --host %h --port %p$/
  const setup = (lifeline = false) => ({ home, self: ["/usr/bin/true", "a 100% odd name"], lifeline })
  const userConfig = () => join(home, ".ssh", "config")
  const scroConfig = () => sshConfigPath(home)
  const user = () => readFileSync(userConfig(), "utf8")
  const writeUser = (text: string) => {
    mkdirSync(join(home, ".ssh"), { recursive: true, mode: 0o700 })
    writeFileSync(userConfig(), text, { mode: 0o600 })
  }
  /** What OpenSSH makes of `~/.ssh/config` for a command line. */
  const read = (env: Readonly<Record<string, string>> = {}, ...args: ReadonlyArray<string>) => {
    // OpenSSH takes `~` from the password database, not from HOME.
    const copy = join(home, "expanded")
    writeFileSync(copy, user().replaceAll("Include ~/", `Include ${home}/`))
    return new Map(
      run("ssh", ["-F", copy, "-G", ...(args.length === 0 ? ["build.example.com"] : args)], env)
        .split("\n")
        .map((line) => [line.slice(0, line.indexOf(" ")), line.slice(line.indexOf(" ") + 1)]),
    )
  }
  const gaps = async () => (await sshSetupState(home)).gaps.map((g) => g.what)

  it("points OpenSSH at the machine's agent, and at a session's agent inside a session", async () => {
    await setUpSsh(setup())
    const config = read()
    assert.strictEqual(config.get("identityagent"), join(home, ".config", "scro", "ssh", "agent.sock"))
    assert.strictEqual(config.get("forwardagent"), "no")
    assert.strictEqual(config.get("controlmaster"), "false")
    assert.isUndefined(config.get("proxycommand"))
    assert.include(read({ SCRO_SSH_AUTH_SOCK: "/tmp/session.sock" }).get("identityagent") ?? "", "SCRO_SSH_AUTH_SOCK")
  })

  it("escapes no quote in a Match line, which OpenSSH 9.6 cannot read", async () => {
    await setUpSsh(setup())
    const matches = readFileSync(scroConfig(), "utf8").split("\n").filter((line) => line.startsWith("Match exec"))
    assert.strictEqual(matches.length, 2)
    for (const line of matches) assert.match(line, /^Match exec "[^"\\]*"$/)
    assert.notInclude(read({ SCRO_SSH_AUTH_SOCK: "" }).get("identityagent") ?? "", "SCRO_SSH_AUTH_SOCK")
  })

  it("writes nothing for a path of scro's own that OpenSSH cannot read", async () => {
    for (const path of ['/opt/a"b/scro', "/opt/a'b/scro", "/opt/a\\b/scro"]) {
      const error = await setUpSsh({ home, self: [path], lifeline: true }).then(() => undefined, String)
      assert.include(error ?? "", "Install scro at another path")
    }
    assert.isFalse(existsSync(scroConfig()))
    assert.isFalse(existsSync(userConfig()))
  })

  it("carries connections through scro ssh dial with --lifeline", async () => {
    await setUpSsh(setup(true))
    assert.match(read().get("proxycommand") ?? "", lifelineCommand)
    assert.strictEqual(read().get("forwardagent"), "no")
  })

  it("leaves each host its own route under --lifeline, including Match final, and carries every other", async () => {
    writeUser(
      [
        "Host direct-jump",
        "    ProxyJump jump.example.invalid",
        "Host via-command",
        "    ProxyCommand /usr/bin/true existing-route",
        "Match final host finalized.example.invalid",
        "    ProxyJump jump.example.invalid",
        "",
      ].join("\n"),
    )
    await setUpSsh(setup(true))
    const evalHost = (...args: ReadonlyArray<string>) => read({}, "-o", "CanonicalizeHostname=no", ...args)
    const directJump = evalHost("direct-jump")
    assert.strictEqual(directJump.get("proxyjump"), "jump.example.invalid")
    assert.isUndefined(directJump.get("proxycommand"))
    assert.strictEqual(evalHost("via-command").get("proxycommand"), "/usr/bin/true existing-route")
    const finalized = evalHost("finalized.example.invalid")
    assert.strictEqual(finalized.get("proxyjump"), "jump.example.invalid")
    assert.isUndefined(finalized.get("proxycommand"))
    const plain = evalHost("plain.example.invalid")
    assert.match(plain.get("proxycommand") ?? "", lifelineCommand)
    assert.isUndefined(plain.get("proxyjump"))
    // The connection to a jump host is an ssh of its own, which reads the same config.
    assert.match(evalHost("jump.example.invalid").get("proxycommand") ?? "", lifelineCommand)
    const jumped = evalHost("-J", "jump.example.invalid", "plain.example.invalid")
    assert.strictEqual(jumped.get("proxyjump"), "jump.example.invalid")
    assert.isUndefined(jumped.get("proxycommand"))
    for (const host of ["direct-jump", "via-command", "finalized.example.invalid", "plain.example.invalid"]) {
      assert.strictEqual(evalHost(host).get("identityagent"), machineSocketPath(home), host)
    }
  })

  it("keeps the lifeline last, and takes it out again", async () => {
    const mine = "Host inner\n    ProxyJump jump.example.com\n"
    writeUser(mine)
    await setUpSsh(setup(true))
    const written = [sshIncludeLine, "", mine.trimEnd(), "", ...sshLifelineLines, ""].join("\n")
    assert.strictEqual(user(), written)
    assert.isFalse(await setUpSsh(setup(true)))
    writeUser(`${written}Host late\n    ProxyJump jump.example.com\n`)
    assert.include((await gaps()).join(), "not included last")
    await setUpSsh(setup(true))
    assert.isEmpty(await gaps())
    assert.strictEqual(read({}, "late").get("proxyjump"), "jump.example.com")
    await setUpSsh(setup())
    assert.isUndefined(read().get("proxycommand"))
    assert.deepStrictEqual(await sshSetupState(home), { installed: true, lifeline: false, gaps: [] })
    await setUpSsh(setup(true))
    await removeSshSetup(home)
    assert.notInclude(user(), "scro")
    assert.notInclude(user(), "Match all")
    assert.include(user(), mine)
    assert.isFalse(existsSync(sshLifelineConfigPath(home)))
  })

  it("is no longer active once ~/.ssh/config was replaced, as OpenSSH reads it", async () => {
    await setUpSsh(setup(true))
    assert.deepStrictEqual(await sshSetupState(home), { installed: true, lifeline: true, gaps: [] })
    writeUser("Host build\n    HostName build.example.com\n")
    const state = await sshSetupState(home)
    assert.isTrue(state.installed)
    assert.lengthOf(state.gaps, 2)
    assert.isUndefined(read().get("identityagent"))
    assert.isUndefined(read().get("proxycommand"))
  })

  it("includes its file first, once, and keeps the rest of a config, its mode and its symlink", async () => {
    mkdirSync(join(home, ".ssh"), { mode: 0o700 })
    mkdirSync(join(home, "dotfiles"))
    const mine = "Host build\n    HostName build.example.com\n"
    writeFileSync(join(home, "dotfiles", "ssh"), mine, { mode: 0o644 })
    symlinkSync(join(home, "dotfiles", "ssh"), userConfig())
    assert.isTrue(await setUpSsh(setup()))
    assert.isFalse(await setUpSsh(setup()))
    assert.strictEqual(readFileSync(userConfig(), "utf8"), `${sshIncludeLine}\n\n${mine}`)
    assert.isTrue(lstatSync(userConfig()).isSymbolicLink())
    assert.strictEqual(statSync(userConfig()).mode & 0o777, 0o644)
    assert.isTrue(await sshIsInstalled(home))
    assert.isTrue(await removeSshSetup(home))
    assert.strictEqual(readFileSync(userConfig(), "utf8"), mine)
    assert.isFalse(existsSync(scroConfig()))
    assert.isFalse(await removeSshSetup(home))
  })

  it("moves its include back to the top", async () => {
    await setUpSsh(setup())
    writeUser(`Host *\n    IdentityAgent none\n${sshIncludeLine}\n`)
    assert.include((await gaps()).join(), "not included first")
    await setUpSsh(setup())
    assert.strictEqual(readFileSync(userConfig(), "utf8"), `${sshIncludeLine}\n\nHost *\n    IdentityAgent none\n`)
  })

  it("reports its file as missing while ~/.ssh/config still includes it", async () => {
    assert.deepStrictEqual(await sshSetupState(home), { installed: false, lifeline: false, gaps: [] })
    await setUpSsh(setup())
    rmSync(scroConfig())
    const state = await sshSetupState(home)
    assert.include(state.gaps.map((g) => g.what).join(), "missing")
    assert.strictEqual(sshSetupFix(state), "Run scro setup ssh again.")
  })

  it("names what an edit of its file undid", async () => {
    await setUpSsh(setup())
    const text = readFileSync(scroConfig(), "utf8")
    writeFileSync(scroConfig(), text.replace("ForwardAgent no", "ForwardAgent yes"))
    assert.deepStrictEqual(await gaps(), ["it no longer sets ForwardAgent no"])
    writeFileSync(scroConfig(), text.replace("    ControlPath none\n", ""))
    assert.deepStrictEqual(await gaps(), ["it no longer sets ControlPath none"])
  })

  it("reports a replaced or deleted lifeline file while preserving --lifeline in the repair command", async () => {
    await setUpSsh(setup(true))
    assert.deepStrictEqual(await sshSetupState(home), { installed: true, lifeline: true, gaps: [] })

    // 1. Replaced with a comment: ssh keeps IdentityAgent and loses ProxyCommand.
    writeFileSync(sshLifelineConfigPath(home), "# commented out\n", { mode: 0o600 })
    const commented = await sshSetupState(home)
    assert.strictEqual(commented.installed, true)
    assert.strictEqual(commented.lifeline, true)
    assert.isNotEmpty(commented.gaps)
    assert.isTrue(commented.gaps.some((g) => g.source === "~/.config/scro/ssh_lifeline_config"))
    assert.strictEqual(sshSetupFix(commented), "Run scro setup ssh --lifeline again.")
    assert.strictEqual(read().get("identityagent"), machineSocketPath(home))
    assert.isUndefined(read().get("proxycommand"))

    // 2. Deleted while ~/.ssh/config still includes it: still reports lifeline gap and --lifeline fix.
    rmSync(sshLifelineConfigPath(home))
    const deleted = await sshSetupState(home)
    assert.strictEqual(deleted.installed, true)
    assert.strictEqual(deleted.lifeline, true)
    assert.isNotEmpty(deleted.gaps)
    assert.isTrue(deleted.gaps.some((g) => g.source === "~/.config/scro/ssh_lifeline_config" && g.what.includes("missing")))
    assert.strictEqual(sshSetupFix(deleted), "Run scro setup ssh --lifeline again.")
    assert.strictEqual(read().get("identityagent"), machineSocketPath(home))
    assert.isUndefined(read().get("proxycommand"))

    // 3. scro's main file is gone while the lifeline stays: SSH goes around the SSH agent.
    assert.isTrue(await setUpSsh(setup(true)))
    rmSync(scroConfig())
    const headless = await sshSetupState(home)
    assert.isFalse(headless.installed)
    assert.isTrue(headless.lifeline)
    assert.deepStrictEqual(headless.gaps.map((g) => g.source), ["~/.config/scro/ssh_config"])
    assert.strictEqual(sshSetupFix(headless), "Run scro setup ssh --lifeline again.")
    assert.isUndefined(read().get("identityagent"))

    // 4. Re-running setup repairs it.
    assert.isTrue(await setUpSsh(setup(true)))
    assert.deepStrictEqual(await sshSetupState(home), { installed: true, lifeline: true, gaps: [] })
    assert.match(read().get("proxycommand") ?? "", lifelineCommand)
  })
})
