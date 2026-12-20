import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Schema } from "effect"
import { readTerminalQr } from "../read-terminal-qr"
import { offlineNetwork, runCli } from "../run-cli"
import { MachineNetwork, parseVaultOrigin, suggestAgentId } from "./mint-request"

const Link = Schema.Struct({
  name: Schema.String,
  vault_host: Schema.String,
  agent_id: Schema.String,
  cidr: Schema.NullOr(Schema.String),
  host: Schema.String,
  url: Schema.String,
})
const pinned = Schema.decodeUnknownSync(Schema.Struct({ mint_requests: Schema.Array(Link) }))(
  JSON.parse(readFileSync(new URL("../../../../../proxy/docs/testdata/link_fragments.json", import.meta.url), "utf8")),
)

/** The VM's tailnet address, which a tailnet deployment's names resolve to. */
const vmTailnet = "100.80.0.7"
const unused = "http://127.0.0.1:1"
const mintRequest = (network: Parameters<typeof offlineNetwork>[0], ...args: Array<string>) =>
  runCli({ url: unused, network: offlineNetwork(network) }, "mint-request", ...args)

const scanAndOpen = (agent: string, cidr: string | null, host: string) =>
  `Scan the QR code on the approver device, or open the URL there. The vault page opens its mint form filled with machine name ${agent}${
    cidr === null ? "" : `, source CIDR ${cidr}`
  } and proxy host ${host}. Tick the credentials there and add it with your passkey. The link holds no secret.`

describe("scro mint-request", () => {
  it.effect("prints the QR code and the URL of each mint request in link_fragments.json, which the vault page reads back", () =>
    Effect.gen(function* () {
      for (const link of pinned.mint_requests) {
        const network = link.cidr === null ? {} : { tailnetIPv4: link.cidr.replace("/32", ""), resolves: { [link.host]: [vmTailnet] } }
        const r = yield* mintRequest(network, "--agent", link.agent_id, "--vault-host", link.vault_host, "--proxy-host", link.host)
        assert.strictEqual(r.code, 0, r.err.join("\n"))
        const read = readTerminalQr(r.out)
        assert.strictEqual(read.text, link.url, link.name)
        assert.deepStrictEqual(read.rest.slice(0, 2), [link.url, scanAndOpen(link.agent_id, link.cidr, link.host)], link.name)
      }
    }),
  )

  it.effect("takes the tailnet address when the proxy host, by default the vault host, resolves into the tailnet; --json carries the same", () =>
    Effect.gen(function* () {
      const network = { tailnetIPv4: "100.101.102.103", resolves: { "vault.example.com": [vmTailnet] } }
      const r = yield* mintRequest(network, "--agent", "laptop-claude", "--vault-host", "vault.example.com")
      const url = "https://vault.example.com/#mint=laptop-claude&cidr=100.101.102.103/32&host=vault.example.com"
      assert.deepStrictEqual(readTerminalQr(r.out), { text: url, rest: [url, scanAndOpen("laptop-claude", "100.101.102.103/32", "vault.example.com")] })
      const asJson = yield* mintRequest(network, "--agent", "laptop-claude", "--vault-host", "vault.example.com", "--json")
      assert.deepStrictEqual(JSON.parse(asJson.out.join("\n")), { url, agentId: "laptop-claude", cidr: "100.101.102.103/32", host: "vault.example.com" })
    }),
  )

  it.effect("without Tailscale, or with a proxy host outside the tailnet, leaves the source CIDR out and says so", () =>
    Effect.gen(function* () {
      const typeIt = "The token binds to the address of its first use instead."
      const cases: ReadonlyArray<readonly [Parameters<typeof offlineNetwork>[0], string]> = [
        [{}, "Tailscale gave this machine no tailnet IPv4 address (tailscale ip -4)"],
        [{ tailnetIPv4: "192.168.1.20" }, "Tailscale gave this machine no tailnet IPv4 address (tailscale ip -4)"],
        [{ tailnetIPv4: "100.101.102.103" }, "vault.example.com does not resolve here"],
        [
          { tailnetIPv4: "100.101.102.103", resolves: { "vault.example.com": ["203.0.113.9"] } },
          "vault.example.com resolves to 203.0.113.9, outside the tailnet, so the proxy process does not see this machine's tailnet address",
        ],
      ]
      for (const [network, why] of cases) {
        const r = yield* mintRequest(network, "--agent", "laptop-claude", "--vault-host", "vault.example.com")
        const url = "https://vault.example.com/#mint=laptop-claude&host=vault.example.com"
        assert.strictEqual(r.code, 0)
        assert.deepStrictEqual(readTerminalQr(r.out), {
          text: url,
          rest: [url, scanAndOpen("laptop-claude", null, "vault.example.com"), `No source CIDR: ${why}. ${typeIt}`],
        })
      }
    }),
  )

  it.effect("refuses a machine name or a host the vault page would refuse, and prints no link", () =>
    Effect.gen(function* () {
      for (const [args, message] of [
        [["--agent", "laptop claude", "--vault-host", "vault.example.com"], 'scro: --agent "laptop claude" is not a machine name'],
        [["--agent", "Mac", "--vault-host", "vault.example.com"], 'scro: --agent "Mac" is not a machine name'],
        [["--agent", "laptop", "--vault-host", "https://vault.example.com"], 'scro: --vault-host "https://vault.example.com" is not a host name'],
        [["--agent", "laptop", "--vault-host", "Vault.example.com"], 'scro: --vault-host "Vault.example.com" is not a host name'],
        [["--agent", "laptop", "--vault-host", "vault.example.com", "--proxy-host", "vault.example.com:8080"], 'scro: --proxy-host "vault.example.com:8080" is not a host name'],
      ] as const) {
        const r = yield* mintRequest({}, ...args)
        assert.strictEqual(r.code, 1)
        assert.deepStrictEqual(r.out, [])
        assert.isTrue(r.err[0]?.startsWith(message), r.err[0])
      }
    }),
  )

  it("suggests a valid lowercase machine name by C102 and parses vault_origin with or without a port", () => {
    assert.strictEqual(suggestAgentId("David"), "david")
    assert.strictEqual(suggestAgentId("my agent!"), "my-agent-")
    assert.strictEqual(suggestAgentId("---My_Agent.1"), "my_agent.1")
    assert.strictEqual(suggestAgentId("!!!"), "")
    assert.strictEqual(suggestAgentId("a".repeat(80)).length, 64)

    assert.deepStrictEqual(parseVaultOrigin("https://vault.example.com"), { vaultHost: "vault.example.com" })
    assert.deepStrictEqual(parseVaultOrigin("https://vault.example.com:23456"), { vaultHost: "vault.example.com", vaultPort: "23456" })
    assert.strictEqual(parseVaultOrigin("http://vault.example.com"), undefined)
    assert.strictEqual(parseVaultOrigin("https://vault.example.com/path"), undefined)
    assert.strictEqual(parseVaultOrigin("not a url"), undefined)
  })
})

describe("MachineNetwork.layer", () => {
  const withTailscale = (script: string | null) => {
    const bin = mkdtempSync(join(tmpdir(), "scro-tailscale-"))
    if (script !== null) {
      writeFileSync(join(bin, "tailscale"), `#!/bin/sh\n${script}\n`)
      chmodSync(join(bin, "tailscale"), 0o755)
    }
    return bin
  }
  const tailnetIPv4 = (bin: string) =>
    Effect.gen(function* () {
      const path = process.env["PATH"]
      process.env["PATH"] = bin
      try {
        return yield* MachineNetwork.use((n) => n.tailnetIPv4)
      } finally {
        process.env["PATH"] = path
      }
    }).pipe(Effect.provide(MachineNetwork.layer))

  it.effect("reads the first line of tailscale ip -4, and nothing from a stopped or missing Tailscale", () =>
    Effect.gen(function* () {
      assert.strictEqual(yield* tailnetIPv4(withTailscale('[ "$*" = "ip -4" ] && echo 100.101.102.103')), "100.101.102.103")
      assert.strictEqual(yield* tailnetIPv4(withTailscale("echo 'Tailscale is stopped.' >&2; exit 1")), undefined)
      assert.strictEqual(yield* tailnetIPv4(withTailscale(null)), undefined)
    }),
  )

  it.effect("resolves a name from the hosts file, and nothing for a name that does not resolve", () =>
    Effect.gen(function* () {
      const network = yield* MachineNetwork
      assert.include(yield* network.resolveIPv4("localhost"), "127.0.0.1")
      assert.deepStrictEqual(yield* network.resolveIPv4("scro.invalid"), [])
    }).pipe(Effect.provide(MachineNetwork.layer)),
  )
})
