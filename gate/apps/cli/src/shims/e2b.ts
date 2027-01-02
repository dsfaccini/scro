/**
 * Managed `e2b` CLI shim configuration (`scro setup e2b`).
 *
 * `@e2b/cli@2.26.2` builds on the JS SDK's `undici.Agent`, which ignores
 * `HTTPS_PROXY` on Node.js (`>= 22.19.0`) even with `NODE_USE_ENV_PROXY=1`.
 * Running the resolved real E2B CLI entry point under Bun through `scro run`
 * (isolated from checkout `bunfig.toml` preloads, `.env` files, and
 * `BUN_OPTIONS`/`NODE_OPTIONS`) routes its requests through `HTTPS_PROXY` and
 * `SSL_CERT_FILE`. Simplify to `scro run -- e2b` only after upstream
 * `e2b-dev/E2B#2288` ships in a released `@e2b/cli`.
 */
import { open } from "node:fs/promises"
import type { Effect } from "effect"
import type { AgentMachine } from "../intake/source"
import type { KeyInput } from "../keys/key-input"
import {
  type ManageShimOutcome,
  type ShimChoice,
  type ShimConfig,
  type ShimMutationHooks,
  manageShim,
  renderPosixShim,
  shellArg,
  shimHeaderPrefix,
} from "./managed-shim"

export const e2bShimHeaderPrefix = shimHeaderPrefix("e2b")
export const e2bShimVersion = "v2"

const e2bShimOptions = {
  command: "e2b",
  headerComment: [
    "Installed by `scro setup e2b`.",
    "Runs the real installed @e2b/cli under Bun through `scro run` because",
    "Node.js @e2b/cli ignores HTTPS_PROXY. Simplify to `scro run -- e2b` only",
    "after upstream e2b-dev/E2B#2288 is available in a released CLI.",
  ],
  preflightBlock: `_bun=$(command -v bun 2>/dev/null || true)
if [ -z "$_bun" ] || [ ! -x "$_bun" ]; then
  printf 'scro: Bun is required to run e2b through scro (Node.js @e2b/cli ignores HTTPS_PROXY; refusing to run e2b directly).\\n' >&2
  printf 'Install Bun from https://bun.sh (for example: curl -fsSL https://bun.sh/install | bash, or brew install oven-sh/tap/bun), then run e2b again.\\n' >&2
  exit 127
fi`,
  missingTargetMessage:
    "scro: real e2b CLI not found on PATH; install @e2b/cli (for example: bun install -g @e2b/cli or npm install -g @e2b/cli)",
  execRealBlock: `_cr=$(printf '\\r')
_shebang=""
IFS= read -r _shebang < "$_real" 2>/dev/null || _shebang=""
_shebang=\${_shebang%"$_cr"}
_use_bun_direct=0
case "$_shebang" in
  '#!'*)
    _interp=\${_shebang#\\#!}
    while :; do
      case "$_interp" in
        ' '*|'\t'*) _interp=\${_interp#?} ;;
        *) break ;;
      esac
    done
    _w1=\${_interp%%[ \t]*}
    _rest_sb=\${_interp#"$_w1"}
    while :; do
      case "$_rest_sb" in
        ' '*|'\t'*) _rest_sb=\${_rest_sb#?} ;;
        *) break ;;
      esac
    done
    _w2=\${_rest_sb%%[ \t]*}
    _rest_sb2=\${_rest_sb#"$_w2"}
    while :; do
      case "$_rest_sb2" in
        ' '*|'\t'*) _rest_sb2=\${_rest_sb2#?} ;;
        *) break ;;
      esac
    done
    _w3=\${_rest_sb2%%[ \t]*}
    case "$_w1" in
      */node|*/bun) _use_bun_direct=1 ;;
      */env)
        case "$_w2" in
          node|bun) _use_bun_direct=1 ;;
          -S)
            case "$_w3" in
              node|bun) _use_bun_direct=1 ;;
            esac
            ;;
        esac
        ;;
    esac
    ;;
esac

if [ "$_use_bun_direct" = "1" ]; then
  unset BUN_OPTIONS NODE_OPTIONS
  SCRO_E2B_SHIM_ACTIVE=1 exec "$_scro" run -- "$_bun" --config=/dev/null --no-env-file run --bun -- "$_real" "$@"
fi

printf 'scro: refusing to run %s because scro cannot verify it will execute under Bun (a shell or binary wrapper can invoke Node directly and bypass HTTPS_PROXY).\\n' "$_real" >&2
printf 'Install @e2b/cli so e2b resolves to a JavaScript entry point (for example: bun install -g @e2b/cli or npm install -g @e2b/cli).\\n' >&2
exit 126`,
}

/** Exact complete bytes of the v1 managed `e2b` shim retained for exact-byte upgrade. */
export const e2bShimScriptV1: string = renderPosixShim({ ...e2bShimOptions, version: "v1" })

/** Exact complete bytes of the current shipped managed `e2b` shim. */
export const e2bShimScript: string = renderPosixShim({
  ...e2bShimOptions,
  version: e2bShimVersion,
  leadingScroFlags: true,
})

/** Checks whether a shebang line matches the shim's supported `node` or `bun` entry-point rule. */
export const isSupportedE2bShebang = (firstLine: string): boolean => {
  const line = firstLine.endsWith("\r") ? firstLine.slice(0, -1) : firstLine
  if (!line.startsWith("#!")) return false
  const tokens = line.slice(2).trimStart().split(/[ \t]+/)
  const w1 = tokens[0] ?? ""
  const w2 = tokens[1] ?? ""
  const w3 = tokens[2] ?? ""
  if (w1.endsWith("/node") || w1.endsWith("/bun")) return true
  if (w1.endsWith("/env")) {
    if (w2 === "node" || w2 === "bun") return true
    if (w2 === "-S" && (w3 === "node" || w3 === "bun")) return true
  }
  return false
}

const validateE2bTarget = async (targetPath: string): Promise<string | undefined> => {
  const handle = await open(targetPath, "r").catch(() => undefined)
  if (handle === undefined) {
    return "could not be read to verify its JavaScript entry-point shebang. Install @e2b/cli with bun install -g @e2b/cli or npm install -g @e2b/cli."
  }
  try {
    const buf = Buffer.alloc(256)
    const { bytesRead } = await handle.read(buf, 0, buf.length, 0)
    const head = buf.subarray(0, bytesRead).toString("utf8")
    const nl = head.indexOf("\n")
    const firstLine = nl < 0 ? head : head.slice(0, nl)
    if (isSupportedE2bShebang(firstLine)) return undefined
    return "cannot be verified to run under Bun (a shell or binary wrapper can invoke Node directly and bypass HTTPS_PROXY). Install @e2b/cli so e2b resolves to a JavaScript entry point (for example: bun install -g @e2b/cli or npm install -g @e2b/cli)."
  } finally {
    await handle.close().catch(() => undefined)
  }
}

export const formatE2bManualCommand = (resolvedTargetPath: string | undefined): string => {
  const target = resolvedTargetPath === undefined ? "/path/to/real-e2b" : shellArg(resolvedTargetPath)
  return `env -u BUN_OPTIONS -u NODE_OPTIONS scro run -- bun --config=/dev/null --no-env-file run --bun -- ${target}`
}

export const e2bShimConfig: ShimConfig = {
  command: "e2b",
  setupSubcommand: "scro setup e2b",
  script: e2bShimScript,
  previousShipped: [e2bShimScriptV1],
  outsideScroNote:
    "Without the managed shim, running plain `e2b` can run outside scro unless the environment is already set up for it (and Node.js `@e2b/cli` ignores HTTPS_PROXY even with the env file loaded).",
  formatManualCommand: formatE2bManualCommand,
  validateTarget: validateE2bTarget,
  installSummary: "It runs the real installed e2b CLI under Bun through scro run.",
  requiredRuntime: {
    binary: "bun",
    missingNote: "Bun was not found on PATH. The managed e2b shim requires Bun (https://bun.sh) and does not fall back to running e2b directly.",
  },
  missingTargetNote:
    "No other e2b executable was found on PATH yet. Install @e2b/cli (for example: bun install -g @e2b/cli or npm install -g @e2b/cli) before running e2b.",
}

/** Installs, declines, upgrades, or removes the managed `e2b` shim. */
export const setupE2bShim = (input: {
  readonly dir?: string | undefined
  readonly remove: boolean
  readonly choice: ShimChoice
  readonly hooks?: ShimMutationHooks | undefined
  readonly previousShipped?: ReadonlyArray<string> | undefined
}): Effect.Effect<ManageShimOutcome, never, AgentMachine | KeyInput> =>
  manageShim(
    input.previousShipped === undefined ? e2bShimConfig : { ...e2bShimConfig, previousShipped: input.previousShipped },
    { dir: input.dir, remove: input.remove, choice: input.choice, hooks: input.hooks },
  )
