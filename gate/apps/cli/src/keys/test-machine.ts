/** Test helper: an agent machine whose env file holds the setup lines the vault page prints, in shell. */
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Layer } from "effect"
import { AgentMachine } from "../intake/source"
import { envFileLoaded } from "../run"
import { caBundleLine, envFileText } from "./env-file"

export const token = "scro_tok0000000001_secretsecretsecretsecret"

export const proxyLine = (agent: string) => `export HTTPS_PROXY=https://${agent}:${token}@vault.example.com:8080`

export const legacyCABundleLine = 'cat "$roots" "$HOME/.config/scro/ca.pem" > "$HOME/.config/scro/ca-bundle.pem.$$"; mv -f "$HOME/.config/scro/ca-bundle.pem.$$" "$HOME/.config/scro/ca-bundle.pem"'

/** The lines after `HTTPS_PROXY` of a token that uses one GitHub credential. */
export const githubLines = [
  'roots=/etc/ssl/certs/ca-certificates.crt; [ -f "$roots" ] || roots=/etc/ssl/cert.pem',
  caBundleLine,
  'export SSL_CERT_FILE="$HOME/.config/scro/ca-bundle.pem"',
  'export REQUESTS_CA_BUNDLE="$SSL_CERT_FILE"',
  "export NO_PROXY=localhost,::1,10.0.0.0/8",
  'export no_proxy="$NO_PROXY"',
  "export GH_TOKEN=scro-github-main",
]

/**
 * A home with `~/.config/scro/env` holding `lines` after the `HTTPS_PROXY`
 * line of `agent`, or no env file. `loaded` runs commands in this process, as
 * this CLI does once it runs itself with the env file loaded.
 */
export const keyMachine = (
  options: {
    readonly agent?: string
    readonly lines?: ReadonlyArray<string>
    readonly envFile?: boolean
    readonly loaded?: boolean
    readonly env?: Readonly<Record<string, string>>
  } = {},
) => {
  const home = mkdtempSync(join(tmpdir(), "scro-keys-"))
  const dir = join(home, ".config", "scro")
  const envFile = join(dir, "env")
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  writeFileSync(join(dir, "ca.pem"), "-----BEGIN CERTIFICATE-----\nproxy CA\n-----END CERTIFICATE-----\n", { mode: 0o644 })
  if (options.envFile !== false) {
    writeFileSync(envFile, envFileText(proxyLine(options.agent ?? "laptop"), [...(options.lines ?? githubLines)]), { mode: 0o600 })
  }
  const env = {
    HOME: home,
    PATH: process.env["PATH"] ?? "/usr/bin:/bin",
    ...(options.loaded === false ? {} : { [envFileLoaded]: "1" }),
    ...options.env,
  }
  const layer = Layer.succeed(AgentMachine, AgentMachine.of({ cwd: home, home, etc: "/etc", env }))
  return { home, envFile, layer }
}
