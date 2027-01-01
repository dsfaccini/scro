/** The SSH agent of a `scro run` session, what its sandbox shows of it, and the keys `scro doctor` knows. */
import { spawnSync } from "node:child_process"
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { createServer, type Server } from "node:net"
import { join } from "node:path"
import { afterEach, assert, beforeEach, describe, it } from "vitest"
import { buildBwrapArgs } from "../confinement/bwrap"
import { buildSeatbeltProfile } from "../confinement/seatbelt"
import { readSshAgentStatus } from "./agent-server"
import { knownSshKeys, startSessionAgent } from "./host"
import { agentSocketOf, machineSocketPath, sshLifelineConfigPath } from "./paths"
import { setUpSsh } from "./setup"

let home: string
beforeEach(() => {
  home = mkdtempSync(join(realpathSync("/tmp"), "scro-ssh-session-"))
  mkdirSync(join(home, ".config", "scro"), { recursive: true, mode: 0o700 })
  mkdirSync(join(home, "project"))
})
afterEach(() => rmSync(home, { recursive: true, force: true }))
const setup = () => setUpSsh({ home, self: ["/usr/bin/true"], lifeline: true })

describe("a session's SSH agent", () => {
  it("exists only after scro setup ssh, and goes with its session", async () => {
    assert.isUndefined(await startSessionAgent(home, "http://laptop:x@127.0.0.1:9"))
    await setup()
    const agent = await startSessionAgent(home, "http://laptop:x@127.0.0.1:9")
    if (agent === undefined) return assert.fail("no agent")
    const socket = agentSocketOf({ home, env: agent.env })
    assert.notStrictEqual(socket, machineSocketPath(home))
    assert.strictEqual(agent.env["SSH_AUTH_SOCK"], socket)
    assert.isDefined(await readSshAgentStatus(socket))
    await agent.close()
    assert.isFalse(existsSync(agent.directory))
  })

  it("is what bwrap shows, after the masks that hide the machine's own", async () => {
    await setup()
    const args = await buildBwrapArgs({ home, cwd: join(home, "project"), command: ["/usr/bin/true"], visibleDirs: ["/tmp/scro-ssh-x"] })
    const at = (...words: ReadonlyArray<string>) => args.findIndex((_, i) => words.every((word, n) => args[i + n] === word))
    const scro = join(home, ".config", "scro")
    assert.isAbove(at("--ro-bind", "/tmp/scro-ssh-x", "/tmp/scro-ssh-x"), at("--tmpfs", "/tmp"))
    for (const name of ["ssh_config", "ssh_lifeline_config"]) assert.isAbove(at("--ro-bind", join(scro, name), join(scro, name)), at("--tmpfs", scro))
    assert.notInclude(args.join(" "), machineSocketPath(home))
  })
})

describe.runIf(process.platform === "darwin")("Seatbelt", () => {
  let server: Server
  beforeEach(async () => {
    await setup()
    server = createServer((socket) => socket.end("open"))
    await new Promise<void>((resolve) => server.listen(machineSocketPath(home), () => resolve()))
  })
  afterEach(() => new Promise<void>((resolve) => server.close(() => resolve())))

  it("lets a confined command read scro's SSH configs, and not reach the machine's SSH agent", async () => {
    const profile = await buildSeatbeltProfile({
      home,
      cwd: join(home, "project"),
      lease: { port: 50001, pool_start: 50001, pool_end: 50002, management_port: 50000 },
      extraDeniedPorts: [],
    })
    const confined = (...command: ReadonlyArray<string>) => spawnSync("/usr/bin/sandbox-exec", ["-p", profile, ...command], { encoding: "utf8" })
    const config = confined("/bin/cat", join(home, ".config", "scro", "ssh_config"))
    assert.include(config.stdout, "ForwardAgent no")
    assert.include(confined("/bin/cat", sshLifelineConfigPath(home)).stdout, "ssh dial")
    const reach = confined("/usr/bin/nc", "-z", "-U", machineSocketPath(home))
    assert.notStrictEqual(reach.status, 0)
  })
})

describe("the vault's SSH keys scro doctor knows", () => {
  it("are none for a missing or torn file", async () => {
    assert.deepStrictEqual(await knownSshKeys(home), [])
    await setup()
    writeFileSync(join(home, ".config", "scro", "ssh", "keys.json"), '{"keys":[{"id":')
    assert.deepStrictEqual(await knownSshKeys(home), [])
  })
})
