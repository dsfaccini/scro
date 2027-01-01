/** The files scro's SSH commands read and write, checked with OpenSSH's own `ssh` and `ssh-keygen`. */
import { spawnSync } from "node:child_process"
import { createHmac } from "node:crypto"
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { afterEach, assert, beforeEach, describe, it } from "vitest"
import { publicKeyLine, publicKeyOf, sshFingerprint } from "./public-key"
import { includesFirst, removeSshSetup, renderSshConfig, setUpSsh, sshConfigGaps, sshIncludeLine, sshIsSetUp } from "./setup"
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
  const setup = (lifeline = false) => ({ home, self: ["/usr/bin/true", "a 100% \"odd\" name"], lifeline })
  const userConfig = () => join(home, ".ssh", "config")
  const scroConfig = () => join(home, ".config", "scro", "ssh_config")
  /** What OpenSSH makes of scro's file alone. */
  const read = (env: Readonly<Record<string, string>> = {}) =>
    new Map(
      run("ssh", ["-F", scroConfig(), "-G", "build.example.com"], env)
        .split("\n")
        .map((line) => [line.slice(0, line.indexOf(" ")), line.slice(line.indexOf(" ") + 1)]),
    )

  it("points OpenSSH at the machine's agent, and at a session's agent inside a session", async () => {
    await setUpSsh(setup())
    const config = read()
    assert.strictEqual(config.get("identityagent"), join(home, ".config", "scro", "ssh", "agent.sock"))
    assert.strictEqual(config.get("forwardagent"), "no")
    assert.strictEqual(config.get("controlmaster"), "false")
    assert.isUndefined(config.get("proxycommand"))
    assert.include(read({ SCRO_SSH_AUTH_SOCK: "/tmp/session.sock" }).get("identityagent") ?? "", "SCRO_SSH_AUTH_SOCK")
  })

  it("carries connections through scro ssh dial with --lifeline", async () => {
    await setUpSsh(setup(true))
    assert.match(read().get("proxycommand") ?? "", /^exec \/usr\/bin\/true '.*' ssh dial --host %h --port %p$/)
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
    assert.isTrue(await sshIsSetUp(home))
    assert.isTrue(await removeSshSetup(home))
    assert.strictEqual(readFileSync(userConfig(), "utf8"), mine)
    assert.isFalse(existsSync(scroConfig()))
    assert.isFalse(await removeSshSetup(home))
  })

  it("moves its include back to the top", async () => {
    mkdirSync(join(home, ".ssh"), { mode: 0o700 })
    writeFileSync(userConfig(), `Host *\n    IdentityAgent none\n${sshIncludeLine}\n`)
    assert.isFalse(includesFirst(readFileSync(userConfig(), "utf8")))
    await setUpSsh(setup())
    assert.strictEqual(readFileSync(userConfig(), "utf8"), `${sshIncludeLine}\n\nHost *\n    IdentityAgent none\n`)
  })

  it("names what an edit of its file undid", () => {
    const text = renderSshConfig(setup())
    assert.isEmpty(sshConfigGaps(text))
    assert.deepStrictEqual(sshConfigGaps(text.replace("ForwardAgent no", "ForwardAgent yes")), ["ForwardAgent no"])
    assert.deepStrictEqual(sshConfigGaps(text.replace("    ControlPath none\n", "")), ["ControlPath none"])
  })
})
