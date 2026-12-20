/**
 * The agent machine: the real `gh` and `git`, configured only with the
 * broker's proxy line, its CA and a placeholder token. The environment is
 * built from scratch, so nothing from the caller's shell (a real `GH_TOKEN`,
 * `~/.config/gh`, a git credential helper) reaches it.
 */
import { join } from "node:path"
import { scroBinary, toolPath } from "./paths"
import { run, type RunResult } from "./processes"
import type { Bootstrap } from "./stack"

/** What the agent holds instead of a GitHub token. */
export const placeholderToken = "scro-placeholder"

/** How long a command may run: longer than the scro hold (90 s), shorter than the proxy process's gate timeout plus slack. */
const commandTimeoutMs = 150_000

export class Agent {
  readonly env: Readonly<Record<string, string>>

  constructor(
    /** HOME, GH_CONFIG_DIR and the git working copies live here. */
    readonly home: string,
    readonly boot: Bootstrap,
  ) {
    this.env = {
      PATH: toolPath("gh", "git", "timeout"),
      HOME: home,
      XDG_CONFIG_HOME: join(home, ".config"),
      XDG_CACHE_HOME: join(home, ".cache"),
      XDG_STATE_HOME: join(home, ".state"),
      XDG_DATA_HOME: join(home, ".data"),
      HTTPS_PROXY: boot.https_proxy,
      SSL_CERT_FILE: boot.ca_pem_path,
      GH_TOKEN: placeholderToken,
      GH_CONFIG_DIR: join(home, "gh"),
      GH_NO_UPDATE_NOTIFIER: "1",
      GH_NO_EXTENSION_UPDATE_NOTIFIER: "1",
      GH_PROMPT_DISABLED: "1",
      GH_TELEMETRY: "false",
      DO_NOT_TRACK: "1",
      NO_COLOR: "1",
      GIT_SSL_CAINFO: boot.ca_pem_path,
      GIT_PROXY_SSL_CAINFO: boot.ca_pem_path,
      // git's default anyauth hangs on a TLS proxy (proxy D95).
      GIT_HTTP_PROXY_AUTHMETHOD: "basic",
      GIT_TERMINAL_PROMPT: "0",
      GIT_CONFIG_NOSYSTEM: "1",
      GIT_AUTHOR_NAME: "e2e agent",
      GIT_AUTHOR_EMAIL: "agent@example.invalid",
      GIT_COMMITTER_NAME: "e2e agent",
      GIT_COMMITTER_EMAIL: "agent@example.invalid",
    }
  }

  gh(args: ReadonlyArray<string>): Promise<RunResult> {
    return this.#run("gh", args, this.env, commandTimeoutMs)
  }

  /** `gh` under `timeout`, as a harness with a short command timeout runs it: killed after `seconds`, exit 124. */
  ghKilledAfter(seconds: number, args: ReadonlyArray<string>): Promise<RunResult> {
    return this.#run("timeout", [String(seconds), "gh", ...args], this.env, commandTimeoutMs)
  }

  /** `extraEnv` adds to the agent's environment, e.g. `GIT_TRACE_CURL`. */
  git(args: ReadonlyArray<string>, extraEnv: Readonly<Record<string, string>> = {}): Promise<RunResult> {
    return this.#run("git", args, { ...this.env, ...extraEnv }, commandTimeoutMs)
  }

  /** `git` under `timeout`, as `ghKilledAfter` runs `gh`. */
  gitKilledAfter(seconds: number, args: ReadonlyArray<string>, extraEnv: Readonly<Record<string, string>> = {}): Promise<RunResult> {
    return this.#run("timeout", [String(seconds), "git", ...args], { ...this.env, ...extraEnv }, commandTimeoutMs)
  }

  /** The `scro` CLI, calling its default `https://scro.agent` through the proxy process. */
  scro(args: ReadonlyArray<string>, timeoutMs = commandTimeoutMs): Promise<RunResult> {
    return this.#run(scroBinary, args, this.env, timeoutMs)
  }

  /**
   * `gh` going around the proxy process: `HTTPS_PROXY` names `proxy`, a plain tunnel
   * to GitHub, and `caFile` is the CA GitHub's certificate chains to. The rest
   * is the agent's environment, its placeholder token included.
   */
  ghAroundBroker(args: ReadonlyArray<string>, proxy: string, caFile: string): Promise<RunResult> {
    return this.#run("gh", args, { ...this.env, HTTPS_PROXY: proxy, SSL_CERT_FILE: caFile }, 30_000)
  }

  /** With `E2E_VERBOSE=1`, prints each command and what the agent saw. */
  async #run(command: string, args: ReadonlyArray<string>, env: Readonly<Record<string, string>>, timeoutMs: number) {
    const result = await run(command, args, { env, allowFailure: true, timeoutMs })
    if (process.env["E2E_VERBOSE"] === "1") {
      console.log(`$ ${command} ${args.join(" ")}\nexit ${result.code}\n${result.stdout}${result.stderr}`)
    }
    return result
  }
}
