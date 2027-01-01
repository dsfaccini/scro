/**
 * Shared managed CLI shim mechanism (`gate/apps/cli/src/shims/AGENTS.md`).
 *
 * Ownership is established strictly by exact complete-file bytes against known
 * shipped shim variants (never a self-attested checksum or header prefix).
 * Fresh installs publish with POSIX no-clobber `link(2)` so a concurrent file
 * or symlink at the destination is never overwritten. Upgrades and removals
 * capture the destination with `rename(2)`, re-verify exact bytes via
 * `lstat` + `O_NOFOLLOW`, and restore any concurrent replacement without
 * clobbering.
 */
import { randomBytes } from "node:crypto"
import { access, chmod, constants, link, lstat, mkdir, mkdtemp, open, readlink, realpath, rename, rmdir, stat, symlink, unlink } from "node:fs/promises"
import { basename, dirname, isAbsolute, join, resolve } from "node:path"
import { Effect, Result } from "effect"
import { AgentMachine, displayPath } from "../intake/source"
import { KeyInput } from "../keys/key-input"

/** Returns the line-2 marker prefix used by runtime PATH scanning and modified-file detection. */
export const shimHeaderPrefix = (command: string): string => `# scro-managed-shim: ${command}`

/** Default directory for managed CLI shims: `~/.local/bin`. */
export const defaultShimDir = (home: string): string => join(home, ".local", "bin")

const strictUtf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true })
const utf8Encoder = new TextEncoder()

const bytesEqual = (a: Uint8Array, b: Uint8Array): boolean => {
  if (a.byteLength !== b.byteLength) return false
  for (let i = 0; i < a.byteLength; i += 1) {
    if (a[i] !== b[i]) return false
  }
  return true
}

const errorCode = (error: unknown) => (error instanceof Error && "code" in error ? error.code : undefined)

const hasControlChar = (value: string): boolean => {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i)
    if (code <= 0x1f || code === 0x7f) return true
  }
  return false
}

export const shellArg = (value: string): string =>
  /^[A-Za-z0-9_./:@+-]+$/.test(value) ? value : `'${value.replaceAll("'", "'\\''")}'`

export const shellPathEntry = (dir: string, home: string): string => {
  if (home !== "" && dir === home) return '"$HOME"'
  if (home !== "" && dir.startsWith(`${home}/`)) {
    const rel = dir.slice(home.length + 1)
    if (!/[$`"\\]/.test(rel)) return `"$HOME/${rel}"`
  }
  return `'${dir.replaceAll("'", "'\\''")}'`
}

/**
 * Preflights an optional `--dir` path (absolute, no control characters, and no
 * non-directory or broken-symlink target/ancestor) before mutating any shim.
 */
export const preflightShimDir = (dir: string | undefined): Effect.Effect<string | undefined> =>
  Effect.gen(function* () {
    if (dir === undefined) return undefined
    if (dir === "" || !isAbsolute(dir) || hasControlChar(dir)) {
      return `--dir must be an absolute path without control characters; got ${JSON.stringify(dir)}.`
    }
    const targetDir = resolve(dir)
    const dirProblem = yield* Effect.promise(async (): Promise<string | undefined> => {
      let current = targetDir
      for (;;) {
        const linkInfo = await lstat(current).catch((err: unknown): "missing" | "uninspectable" => {
          const code = err instanceof Error && "code" in err ? String(err.code) : undefined
          return code === "ENOENT" ? "missing" : "uninspectable"
        })
        if (linkInfo === "uninspectable") return `Refused to manage shim: could not inspect ${dir}. Nothing written.`
        if (linkInfo === "missing") {
          const parent = dirname(current)
          if (parent === current) return undefined
          current = parent
          continue
        }
        const isExact = current === targetDir
        if (linkInfo.isSymbolicLink()) {
          const targetInfo = await stat(current).catch((err: unknown): "broken" | "uninspectable" => {
            const code = err instanceof Error && "code" in err ? String(err.code) : undefined
            return code === "ENOENT" ? "broken" : "uninspectable"
          })
          if (targetInfo === "uninspectable") return `Refused to manage shim: could not inspect ${dir}. Nothing written.`
          if (targetInfo === "broken") {
            return isExact
              ? `Refused to manage shim: ${dir} is a broken symlink. Nothing written.`
              : `Refused to manage shim: ${dir} has a broken symlink ancestor (${current}). Nothing written.`
          }
          if (!targetInfo.isDirectory()) {
            return isExact
              ? `Refused to manage shim: ${dir} is not a directory. Nothing written.`
              : `Refused to manage shim: ${dir} has a non-directory ancestor (${current}). Nothing written.`
          }
          return undefined
        }
        if (!linkInfo.isDirectory()) {
          return isExact
            ? `Refused to manage shim: ${dir} is not a directory. Nothing written.`
            : `Refused to manage shim: ${dir} has a non-directory ancestor (${current}). Nothing written.`
        }
        return undefined
      }
    })
    return dirProblem
  })

/** Renders a strictly leading POSIX `/bin/sh` loop that parses `--scro-*` metadata flags before the first tool arg. */
export const renderLeadingScroFlags = (command: string): string => {
  const safeCmd = command.replaceAll("'", "'\\''")
  return `while [ "$#" -gt 0 ]; do
  case "$1" in
    --scro-note)
      if [ "$#" -lt 2 ]; then
        printf 'scro: --scro-note requires a value\\n' >&2
        exit 2
      fi
      SCRO_NOTE=$2
      export SCRO_NOTE
      shift 2
      ;;
    --scro-note=*)
      SCRO_NOTE=\${1#--scro-note=}
      export SCRO_NOTE
      shift
      ;;
    --scro-hold-timeout)
      if [ "$#" -lt 2 ]; then
        printf 'scro: --scro-hold-timeout requires a value\\n' >&2
        exit 2
      fi
      SCRO_HOLD_TIMEOUT=$2
      export SCRO_HOLD_TIMEOUT
      shift 2
      ;;
    --scro-hold-timeout=*)
      SCRO_HOLD_TIMEOUT=\${1#--scro-hold-timeout=}
      export SCRO_HOLD_TIMEOUT
      shift
      ;;
    --scro-reply-timeout)
      if [ "$#" -lt 2 ]; then
        printf 'scro: --scro-reply-timeout requires a value\\n' >&2
        exit 2
      fi
      SCRO_REPLY_TIMEOUT=$2
      export SCRO_REPLY_TIMEOUT
      shift 2
      ;;
    --scro-reply-timeout=*)
      SCRO_REPLY_TIMEOUT=\${1#--scro-reply-timeout=}
      export SCRO_REPLY_TIMEOUT
      shift
      ;;
    --scro-label)
      if [ "$#" -lt 2 ]; then
        printf 'scro: --scro-label requires a value\\n' >&2
        exit 2
      fi
      SCRO_SESSION_LABEL=$2
      export SCRO_SESSION_LABEL
      shift 2
      ;;
    --scro-label=*)
      SCRO_SESSION_LABEL=\${1#--scro-label=}
      export SCRO_SESSION_LABEL
      shift
      ;;
    --scro-help)
      printf 'Usage: ${safeCmd} [--scro-note TEXT] [--scro-hold-timeout DUR] [--scro-reply-timeout DUR] [--scro-label LABEL] [--scro--] <args...>\\n'
      printf '  --scro-note TEXT           Attach a creation-time plain-text note (SCRO_NOTE)\\n'
      printf '  --scro-hold-timeout DUR    Proxy inline hold timeout, 0s..90s or default (SCRO_HOLD_TIMEOUT)\\n'
      printf '  --scro-reply-timeout DUR   Ask agent reply timeout, 0s..15m (SCRO_REPLY_TIMEOUT)\\n'
      printf '  --scro-label LABEL         Display-only session label on approvals (SCRO_SESSION_LABEL)\\n'
      printf '  --scro--                   Stop leading --scro-* parsing (use --help for ${safeCmd} help)\\n'
      exit 0
      ;;
    --scro--)
      shift
      break
      ;;
    --scro-*)
      printf 'scro: unknown leading flag %s (valid: --scro-note, --scro-hold-timeout, --scro-reply-timeout, --scro-label, --scro-help, --scro--)\\n' "$1" >&2
      exit 2
      ;;
    *)
      break
      ;;
  esac
done`
}

/**
 * Renders a POSIX `/bin/sh` managed shim with shared recursion guard, `scro`
 * check, and safe `PATH` walk that skips itself and any managed shim for
 * `input.command`, followed by `input.execRealBlock` (which receives `$_scro`
 * and `$_real`).
 */
export const renderPosixShim = (input: {
  readonly command: string
  readonly version: string
  readonly headerComment: ReadonlyArray<string>
  readonly leadingScroFlags?: boolean
  readonly preflightBlock?: string
  readonly resolveCommands?: ReadonlyArray<string>
  readonly skipHeaderPrefixes?: ReadonlyArray<string>
  readonly missingTargetMessage: string
  readonly execRealBlock: string
}): string => {
  const activeVar = `SCRO_${input.command.toUpperCase().replaceAll(/[^A-Z0-9]/g, "_")}_SHIM_ACTIVE`
  const prefix = shimHeaderPrefix(input.command)
  const skipPrefixes = input.skipHeaderPrefixes ?? [prefix]
  const skipCasePattern = skipPrefixes.map((p) => `'${p.replaceAll("'", "'\\''")}'*`).join("|")
  const resolveCommands = input.resolveCommands ?? [input.command]
  const comments = input.headerComment.map((line) => `# ${line}`).join("\n")
  const leadingFlags = input.leadingScroFlags === true ? `\n${renderLeadingScroFlags(input.command)}\n` : ""
  const preflight = input.preflightBlock === undefined ? "" : `\n${input.preflightBlock.trimEnd()}\n`
  const searchBlock =
    resolveCommands.length === 1 && resolveCommands[0] === input.command
      ? `_real=""
_rest="\${PATH:-}:"
while [ -n "$_rest" ]; do
  _dir=\${_rest%%:*}
  _rest=\${_rest#*:}
  [ -z "$_dir" ] && continue
  case "$_dir" in
    /*) ;;
    *) _dir=$(cd "$_dir" 2>/dev/null && pwd) || continue ;;
  esac
  if [ "$_dir" = "/" ]; then
    _cand="/${input.command}"
  else
    _cand="\${_dir%/}/${input.command}"
  fi
  [ -f "$_cand" ] && [ -x "$_cand" ] || continue
  if [ "$_cand" = "$_self" ] || [ "$_cand" -ef "$_self" ]; then
    continue
  fi
  _l1=""
  _l2=""
  { IFS= read -r _l1; IFS= read -r _l2; } < "$_cand" 2>/dev/null || true
  case "$_l2" in
    ${skipCasePattern}) continue ;;
  esac
  _real="$_cand"
  break
done`
      : `_real=""
for _name in ${resolveCommands.map(shellArg).join(" ")}; do
  _rest="\${PATH:-}:"
  while [ -n "$_rest" ]; do
    _dir=\${_rest%%:*}
    _rest=\${_rest#*:}
    [ -z "$_dir" ] && continue
    case "$_dir" in
      /*) ;;
      *) _dir=$(cd "$_dir" 2>/dev/null && pwd) || continue ;;
    esac
    if [ "$_dir" = "/" ]; then
      _cand="/$_name"
    else
      _cand="\${_dir%/}/$_name"
    fi
    [ -f "$_cand" ] && [ -x "$_cand" ] || continue
    if [ "$_cand" = "$_self" ] || [ "$_cand" -ef "$_self" ]; then
      continue
    fi
    _l1=""
    _l2=""
    { IFS= read -r _l1; IFS= read -r _l2; } < "$_cand" 2>/dev/null || true
    case "$_l2" in
      ${skipCasePattern}) continue ;;
    esac
    _real="$_cand"
    break
  done
  [ -n "$_real" ] && break
done`
  return `#!/bin/sh
${prefix} ${input.version}
${comments}
set -eu
set -f

if [ "\${${activeVar}:-}" = "1" ]; then
  printf 'scro: ${input.command} shim recursion detected; check PATH so the real ${input.command} CLI can be found\\n' >&2
  exit 126
fi
${leadingFlags}${preflight}
_scro=$(command -v scro 2>/dev/null || true)
if [ -z "$_scro" ] || [ ! -x "$_scro" ]; then
  printf 'scro: scro command not found on PATH; install @scro/cli or add it to PATH\\n' >&2
  exit 127
fi

_self=$0
case "$_self" in
  */*) ;;
  *) _self=$(command -v -- "$_self" 2>/dev/null || printf '%s' "$_self") ;;
esac

${searchBlock}

if [ -z "$_real" ]; then
  printf '${input.missingTargetMessage.replaceAll("'", "'\\''")}\\n' >&2
  exit 127
fi

${input.execRealBlock.trimEnd()}
`
}

export interface TrustedSha256Tool {
  readonly path: string
  readonly args: ReadonlyArray<string>
  /** `"first"` takes the first whitespace-delimited field (`sha256sum`/`shasum`); `"last"` takes the last (`openssl dgst -sha256`). */
  readonly outputFormat: "first" | "last"
}

/** Fixed absolute paths for trusted system `env` binaries; never looked up on `PATH`. */
export const defaultTrustedEnvPaths: ReadonlyArray<string> = ["/usr/bin/env", "/bin/env"]

/** Fixed absolute paths for trusted system SHA-256 helpers; never looked up on `PATH`. */
export const defaultTrustedSha256Tools: ReadonlyArray<TrustedSha256Tool> = [
  { path: "/usr/bin/sha256sum", args: [], outputFormat: "first" },
  { path: "/bin/sha256sum", args: [], outputFormat: "first" },
  { path: "/usr/bin/shasum", args: ["-a", "256"], outputFormat: "first" },
  { path: "/usr/bin/openssl", args: ["dgst", "-sha256"], outputFormat: "last" },
]

/**
 * Renders a POSIX `/bin/sh` nested-call recursion guard for shims whose real
 * CLI can legitimately invoke the same command again on `PATH` (such as `gh`
 * shell aliases). Computes a bounded SHA-256 fingerprint of `(target, argv)`
 * streamed over a pipe to a trusted fixed-path system SHA-256 binary executed
 * in a clean minimal child environment (`env -i PATH=/usr/bin:/bin LC_ALL=C`
 * via fixed-path `/usr/bin/env` or `/bin/env`, isolating interpreter/crypto
 * startup variables such as `PERL5OPT`, `PERL5LIB`, `PERLLIB`, and
 * `OPENSSL_CONF` while preserving the caller's environment for `scro run`).
 * Never falls back to `PATH`, `cksum`, or length heuristics, never exports raw
 * arguments into the inherited environment, verifies the helper's exit status
 * and exact 64-hex digest (failing closed with `127` when missing and `126` on
 * failure or malformed output), and tracks up to 8 active frames with exact
 * literal comparison (no `eval`, no globbing), so different nested commands
 * succeed through `scro run` while wrapper cycles (same-args or mutating) and
 * self-recursive aliases exit `126`.
 */
export const renderNestedFrameGuard = (
  command: string,
  options?: {
    readonly trustedSha256Tools?: ReadonlyArray<TrustedSha256Tool>
    readonly trustedEnvPaths?: ReadonlyArray<string>
  },
): string => {
  const upper = command.toUpperCase().replaceAll(/[^A-Z0-9]/g, "_")
  const depthVar = `SCRO_${upper}_SHIM_DEPTH`
  const framePrefix = `SCRO_${upper}_SHIM_FRAME_`
  const msg = `scro: ${command} shim recursion detected; check PATH so the real ${command} CLI can be found`
  const envPaths = options?.trustedEnvPaths ?? defaultTrustedEnvPaths
  for (const envPath of envPaths) {
    if (!isAbsolute(envPath)) {
      throw new Error(`trustedEnvPaths entry must be absolute: ${envPath}`)
    }
  }
  const tools = options?.trustedSha256Tools ?? defaultTrustedSha256Tools
  for (const tool of tools) {
    if (!isAbsolute(tool.path)) {
      throw new Error(`trustedSha256Tools path must be absolute: ${tool.path}`)
    }
    if (tool.path.includes("=")) {
      throw new Error(`trustedSha256Tools path must not contain '=': ${tool.path}`)
    }
  }
  const missingEnvMsg = `scro: ${command} shim requires a trusted system env tool (/usr/bin/env or /bin/env)`
  const missingToolMsg = `scro: ${command} shim requires a trusted system SHA-256 tool (/usr/bin/sha256sum, /bin/sha256sum, /usr/bin/shasum, or /usr/bin/openssl)`
  const failedHashMsg = `scro: ${command} shim failed to compute a valid SHA-256 frame fingerprint`
  const envSelectBlock =
    envPaths.length === 0
      ? `printf '${missingEnvMsg.replaceAll("'", "'\\''")}\\n' >&2
exit 127`
      : [
          ...envPaths.map((envPath, index) => {
            const kw = index === 0 ? "if" : "elif"
            const quoted = shellArg(envPath)
            return `${kw} [ -f ${quoted} ] && [ -x ${quoted} ]; then
  _env=${quoted}`
          }),
          `else
  printf '${missingEnvMsg.replaceAll("'", "'\\''")}\\n' >&2
  exit 127
fi`,
        ].join("\n")
  const missingBranch = `  printf '${missingToolMsg.replaceAll("'", "'\\''")}\\n' >&2
  exit 127`
  const toolSelectBlock =
    tools.length === 0
      ? `printf '${missingToolMsg.replaceAll("'", "'\\''")}\\n' >&2
exit 127`
      : [
          ...tools.map((tool, index) => {
            const kw = index === 0 ? "if" : "elif"
            const quotedPath = shellArg(tool.path)
            const invoke = ['"$_env"', "-i", "PATH=/usr/bin:/bin", "LC_ALL=C", quotedPath, ...tool.args.map(shellArg)].join(" ")
            const extract = tool.outputFormat === "first" ? "_hex=${_raw%%[ \t]*}" : "_hex=${_raw##* }"
            return `${kw} [ -f ${quotedPath} ] && [ -x ${quotedPath} ]; then
  _raw=$(_scro_emit_frame "$@" | ${invoke}) || _hash_err=1
  ${extract}`
          }),
          `else
${missingBranch}
fi`,
        ].join("\n")
  return `_scro_emit_frame() {
  printf '%s:%s\\n' "\${#_real}" "$_real"
  for _arg in "$@"; do
    printf '%s:%s\\n' "\${#_arg}" "$_arg"
  done
}
_env=""
${envSelectBlock}
_raw=""
_hex=""
_hash_err=0
${toolSelectBlock}
case "$_raw" in
  *"
"*) _hash_err=1 ;;
esac
case "$_hex" in
  *[!0-9a-f]*) _hash_err=1 ;;
esac
if [ "$_hash_err" != "0" ] || [ "\${#_hex}" != "64" ]; then
  printf '${failedHashMsg.replaceAll("'", "'\\''")}\\n' >&2
  exit 126
fi
_sig="s256:\${_hex}"
_depth="\${${depthVar}:-0}"
case "$_depth" in
  [0-7]) ;;
  *)
    printf '${msg}\\n' >&2
    exit 126
    ;;
esac
_dup=0
if [ "$_depth" -ge 1 ] && [ "\${${framePrefix}1:-}" = "$_sig" ]; then _dup=1; fi
if [ "$_depth" -ge 2 ] && [ "\${${framePrefix}2:-}" = "$_sig" ]; then _dup=1; fi
if [ "$_depth" -ge 3 ] && [ "\${${framePrefix}3:-}" = "$_sig" ]; then _dup=1; fi
if [ "$_depth" -ge 4 ] && [ "\${${framePrefix}4:-}" = "$_sig" ]; then _dup=1; fi
if [ "$_depth" -ge 5 ] && [ "\${${framePrefix}5:-}" = "$_sig" ]; then _dup=1; fi
if [ "$_depth" -ge 6 ] && [ "\${${framePrefix}6:-}" = "$_sig" ]; then _dup=1; fi
if [ "$_depth" -ge 7 ] && [ "\${${framePrefix}7:-}" = "$_sig" ]; then _dup=1; fi
if [ "$_dup" = "1" ]; then
  printf '${msg}\\n' >&2
  exit 126
fi
_next=$((_depth + 1))
export ${depthVar}="$_next"
case "$_next" in
  1) export ${framePrefix}1="$_sig" ;;
  2) export ${framePrefix}2="$_sig" ;;
  3) export ${framePrefix}3="$_sig" ;;
  4) export ${framePrefix}4="$_sig" ;;
  5) export ${framePrefix}5="$_sig" ;;
  6) export ${framePrefix}6="$_sig" ;;
  7) export ${framePrefix}7="$_sig" ;;
  8) export ${framePrefix}8="$_sig" ;;
esac`
}

export interface ShimConfig {
  /** Executable name installed on PATH (for example `"e2b"`). */
  readonly command: string
  /** Setup subcommand that manages this shim (for example `"scro setup e2b"`). */
  readonly setupSubcommand: string
  /** Exact complete bytes of the current shipped shim script. */
  readonly script: string
  /** Exact complete bytes of any earlier unmodified shipped shim variants eligible for upgrade or removal. */
  readonly previousShipped: ReadonlyArray<string>
  /** Explains that the ordinary command can run outside scro unless the environment is already set up. */
  readonly outsideScroNote: string
  /** Formats the manual command shown when the user declines the shim, using the verified target path when found. */
  readonly formatManualCommand: (resolvedTargetPath: string | undefined) => string
  /** Optional target validator matching the shim's runtime target check; returns a refusal reason when unsupported. */
  readonly validateTarget?: (targetPath: string) => Promise<string | undefined>
  /** One-line description printed after installing or updating the shim. */
  readonly installSummary: string
  /** Optional runtime binary that must be on PATH for the shim to run. */
  readonly requiredRuntime?: {
    readonly binary: string
    readonly missingNote: string
  }
  /** Note printed when no other `<command>` executable is currently on PATH. */
  readonly missingTargetNote: string
}

export type ShimFileState =
  | { readonly _tag: "Absent" }
  | { readonly _tag: "Current" }
  | { readonly _tag: "CurrentNonExecutable" }
  | { readonly _tag: "ManagedOther" }
  | { readonly _tag: "Modified" }
  | { readonly _tag: "Unrelated" }
  | { readonly _tag: "Refused"; readonly reason: string }

/**
 * Classifies complete file bytes strictly against known shipped shim variants
 * before UTF-8 decoding (so a leading UTF-8 BOM cannot match a shipped variant).
 * Any change to any line produces `Modified` (or `Unrelated` if the marker prefix itself is altered).
 */
export const classifyShimBytes = (
  bytes: Uint8Array,
  config: Pick<ShimConfig, "command" | "script" | "previousShipped">,
): Extract<ShimFileState, { readonly _tag: "Current" | "ManagedOther" | "Modified" | "Unrelated" }> => {
  if (bytesEqual(bytes, utf8Encoder.encode(config.script))) return { _tag: "Current" }
  for (const variant of config.previousShipped) {
    if (bytesEqual(bytes, utf8Encoder.encode(variant))) return { _tag: "ManagedOther" }
  }
  const decoded = Result.try(() => strictUtf8.decode(bytes))
  if (Result.isFailure(decoded)) return { _tag: "Unrelated" }
  const prefix = shimHeaderPrefix(config.command)
  for (const line of decoded.success.split("\n")) {
    if (line.startsWith(prefix)) return { _tag: "Modified" }
  }
  return { _tag: "Unrelated" }
}

/**
 * Inspects `path` without following symlinks (`lstat` + `open(O_RDONLY | O_NOFOLLOW)`)
 * and verifies exact complete-file bytes against `config`.
 */
export const inspectShimPath = async (
  path: string,
  config: Pick<ShimConfig, "command" | "script" | "previousShipped">,
): Promise<ShimFileState> => {
  const info = await lstat(path).catch((error: unknown) => (errorCode(error) === "ENOENT" ? undefined : "could not be inspected"))
  if (info === undefined) return { _tag: "Absent" }
  if (typeof info === "string") return { _tag: "Refused", reason: info }
  if (info.isSymbolicLink()) return { _tag: "Refused", reason: "is a symlink" }
  if (!info.isFile()) return { _tag: "Refused", reason: "is not a regular file" }

  const openFlags = constants.O_RDONLY | constants.O_NOFOLLOW
  const opened = await open(path, openFlags).then(
    (handle) => ({ ok: true as const, handle }),
    (error: unknown) => ({ ok: false as const, code: errorCode(error) }),
  )
  if (!opened.ok) {
    if (opened.code === "ENOENT") return { _tag: "Absent" }
    if (opened.code === "ELOOP") return { _tag: "Refused", reason: "is a symlink" }
    return { _tag: "Refused", reason: "could not be read" }
  }
  try {
    const fdInfo = await opened.handle.stat().catch(() => undefined)
    if (fdInfo === undefined || !fdInfo.isFile()) return { _tag: "Refused", reason: "is not a regular file" }
    const bytes = await opened.handle.readFile().catch(() => undefined)
    if (bytes === undefined) return { _tag: "Refused", reason: "could not be read" }
    const classified = classifyShimBytes(new Uint8Array(bytes), config)
    if (classified._tag === "Current") {
      const hasExecBit = (fdInfo.mode & 0o111) !== 0
      const canExec = hasExecBit && (await access(path, constants.X_OK).then(() => true, () => false))
      if (!canExec) return { _tag: "CurrentNonExecutable" }
    }
    return classified
  } finally {
    await opened.handle.close().catch(() => undefined)
  }
}

/** Deterministic hooks for unit tests covering concurrent replacement, retained-fd, and stat-error paths. */
export interface ShimMutationHooks {
  readonly beforeCapture?: () => Promise<void> | void
  readonly afterVerify?: () => Promise<void> | void
  readonly beforeLink?: () => Promise<void> | void
  readonly lstatBackup?: (path: string) => Promise<{ readonly mode: number }>
}

const fsyncDir = async (dir: string) => {
  const handle = await open(dir, "r").catch(() => undefined)
  await handle?.sync().catch(() => undefined)
  await handle?.close().catch(() => undefined)
}

const makeTempPath = (dest: string, tag: string): string =>
  join(dirname(dest), `.${basename(dest)}.scro-${tag}-${randomBytes(6).toString("hex")}`)

const writeTempExecutable = async (dest: string, bytes: Uint8Array, tag: string): Promise<string | undefined> => {
  const temp = makeTempPath(dest, tag)
  const opened = await open(temp, "wx", 0o600).catch(() => undefined)
  if (opened === undefined) return undefined
  try {
    await opened.writeFile(bytes)
    await opened.sync()
  } catch {
    await opened.close().catch(() => undefined)
    await unlink(temp).catch(() => undefined)
    return undefined
  }
  await opened.close().catch(() => undefined)
  const chmodOk = await chmod(temp, 0o755).then(
    () => true,
    () => false,
  )
  if (!chmodOk) {
    await unlink(temp).catch(() => undefined)
    return undefined
  }
  return temp
}

const isLinkUnsupported = (code: unknown): boolean =>
  code === "ENOTSUP" || code === "EOPNOTSUPP" || code === "EPERM" || code === "EXDEV"

type RestoreResult = { readonly restored: true } | { readonly restored: false; readonly preservedAt: string }

/**
 * Restores a captured file or symlink to `dest` without clobbering any newer entry at `dest`.
 * Symlinks are restored via no-clobber `symlink(readlink(...), dest)` (safe on both Linux and macOS);
 * regular files are restored via no-clobber `link(capture, dest)`. Never deletes user data on conflict.
 */
const restoreCaptured = async (capturePath: string, dest: string): Promise<RestoreResult> => {
  const info = await lstat(capturePath).catch(() => undefined)
  if (info === undefined) return { restored: false, preservedAt: capturePath }
  if (info.isSymbolicLink()) {
    const target = await readlink(capturePath).catch(() => undefined)
    if (target === undefined) return { restored: false, preservedAt: capturePath }
    const linked = await symlink(target, dest).then(
      () => true,
      () => false,
    )
    if (!linked) return { restored: false, preservedAt: capturePath }
    await unlink(capturePath).catch(() => undefined)
    await fsyncDir(dirname(dest))
    return { restored: true }
  }
  if (info.isFile()) {
    const linked = await link(capturePath, dest).then(
      () => true,
      () => false,
    )
    if (!linked) return { restored: false, preservedAt: capturePath }
    await unlink(capturePath).catch(() => undefined)
    await fsyncDir(dirname(dest))
    return { restored: true }
  }
  return { restored: false, preservedAt: capturePath }
}

interface RetainedBackup {
  readonly path: string
  readonly mode: number | undefined
}

type MutationOutcome =
  | { readonly ok: true; readonly alreadyAbsent?: boolean; readonly backup?: RetainedBackup }
  | { readonly ok: false; readonly reason: string; readonly backup?: RetainedBackup }

const formatOctalMode = (mode: number | undefined): string =>
  mode === undefined ? "unknown" : `0${(mode & 0o777).toString(8).padStart(3, "0")}`

const formatBackupDetail = (backup: RetainedBackup, home: string): string =>
  `retained prior inode at ${displayPath(backup.path, home)} (mode ${formatOctalMode(backup.mode)})`

const createBackupSlot = async (dest: string, command: string): Promise<{ readonly dir: string; readonly path: string } | undefined> => {
  const dir = await mkdtemp(join(dirname(dest), `.${command}.scro-backup-`)).catch(() => undefined)
  if (dir === undefined) return undefined
  await chmod(dir, 0o700).catch(() => undefined)
  return { dir, path: join(dir, command) }
}

const finalizeRetainedBackup = async (
  backupDir: string,
  backupPath: string,
  destDir: string,
  hooks?: ShimMutationHooks,
): Promise<RetainedBackup> => {
  // Keep the captured inode linked inside the private 0700 backup directory without
  // mutating its mode, so late writes through an open descriptor survive and any
  // concurrent or pre-existing hard link to the inode keeps its exact permissions.
  const statFn = hooks?.lstatBackup ?? lstat
  const info = await statFn(backupPath).catch(() => undefined)
  const mode = info === undefined ? undefined : info.mode & 0o777
  await fsyncDir(backupDir)
  await fsyncDir(destDir)
  return { path: backupPath, mode }
}

/** Publishes `bytes` to `dest` via no-clobber `link(2)` so no concurrent file or symlink can be overwritten. */
const publishNoClobber = async (
  dest: string,
  shownPath: string,
  bytes: Uint8Array,
  setupSubcommand: string,
  hooks?: ShimMutationHooks,
): Promise<MutationOutcome> => {
  const temp = await writeTempExecutable(dest, bytes, "shim")
  if (temp === undefined) return { ok: false, reason: `${shownPath} could not be written. Nothing written.` }
  try {
    await hooks?.beforeLink?.()
    const linked = await link(temp, dest).then(
      () => ({ ok: true as const }),
      (error: unknown) => ({ ok: false as const, code: errorCode(error) }),
    )
    if (!linked.ok) {
      if (linked.code === "EEXIST") {
        return {
          ok: false,
          reason: `${shownPath} appeared while ${setupSubcommand} ran; left the existing file untouched. Nothing written.`,
        }
      }
      if (isLinkUnsupported(linked.code)) {
        return {
          ok: false,
          reason: `${shownPath} cannot be published safely because this filesystem does not support no-clobber hard links. Nothing written.`,
        }
      }
      return { ok: false, reason: `${shownPath} could not be published. Nothing written.` }
    }
    await unlink(temp).catch(() => undefined)
    await fsyncDir(dirname(dest))
    return { ok: true }
  } finally {
    await unlink(temp).catch(() => undefined)
  }
}

/**
 * Removes a managed shim by capturing `dest` into a fresh private `0700`
 * same-directory backup folder, re-verifying exact shipped bytes via `lstat` +
 * `O_NOFOLLOW`, and retaining the captured inode with its mode unchanged so an
 * already-open writable descriptor cannot lose late edits and any hard link
 * keeps its permissions. Any concurrent replacement before capture is restored
 * without clobbering (or kept in the backup folder on conflict).
 */
const removeCapturedManagedShim = async (
  dest: string,
  shownPath: string,
  home: string,
  config: ShimConfig,
  hooks?: ShimMutationHooks,
): Promise<MutationOutcome> => {
  await hooks?.beforeCapture?.()
  const slot = await createBackupSlot(dest, config.command)
  if (slot === undefined) return { ok: false, reason: `${shownPath} could not be removed.` }
  const captured = await rename(dest, slot.path).then(
    () => ({ ok: true as const }),
    (error: unknown) => ({ ok: false as const, code: errorCode(error) }),
  )
  if (!captured.ok) {
    await rmdir(slot.dir).catch(() => undefined)
    if (captured.code === "ENOENT") return { ok: true, alreadyAbsent: true }
    return { ok: false, reason: `${shownPath} could not be removed.` }
  }

  const verified = await inspectShimPath(slot.path, config)
  if (verified._tag === "Current" || verified._tag === "CurrentNonExecutable" || verified._tag === "ManagedOther") {
    await hooks?.afterVerify?.()
    const backup = await finalizeRetainedBackup(slot.dir, slot.path, dirname(dest), hooks)
    return { ok: true, backup }
  }

  const restored = await restoreCaptured(slot.path, dest)
  if (restored.restored) {
    await rmdir(slot.dir).catch(() => undefined)
    return {
      ok: false,
      reason: `${shownPath} changed while ${config.setupSubcommand} --remove ran; preserved the replacement file. Nothing removed.`,
    }
  }
  const preservedInfo = await lstat(restored.preservedAt).catch(() => undefined)
  const preservedMode = preservedInfo === undefined ? undefined : preservedInfo.mode & 0o777
  return {
    ok: false,
    backup: { path: restored.preservedAt, mode: preservedMode },
    reason: `${shownPath} changed while ${config.setupSubcommand} --remove ran and another file appeared at ${shownPath}; preserved your replaced file at ${displayPath(restored.preservedAt, home)}. Nothing deleted.`,
  }
}

/**
 * Upgrades an unmodified earlier shipped shim by capturing `dest` into a fresh
 * private `0700` same-directory backup folder, re-verifying exact shipped bytes,
 * and publishing the new shim via no-clobber `link(2)`. The captured inode is
 * retained with its mode unchanged on both publication and `EEXIST` so late
 * edits through an already-open writable descriptor survive intact and any hard
 * link keeps its permissions. Any concurrent replacement before capture is
 * restored without clobbering.
 */
const upgradeCapturedManagedShim = async (
  dest: string,
  shownPath: string,
  home: string,
  bytes: Uint8Array,
  config: ShimConfig,
  hooks?: ShimMutationHooks,
): Promise<MutationOutcome> => {
  const newTemp = await writeTempExecutable(dest, bytes, "shim")
  if (newTemp === undefined) return { ok: false, reason: `${shownPath} could not be written. Nothing written.` }

  await hooks?.beforeCapture?.()
  const slot = await createBackupSlot(dest, config.command)
  if (slot === undefined) {
    await unlink(newTemp).catch(() => undefined)
    return { ok: false, reason: `${shownPath} could not be updated. Nothing written.` }
  }
  const captured = await rename(dest, slot.path).then(
    () => ({ ok: true as const }),
    (error: unknown) => ({ ok: false as const, code: errorCode(error) }),
  )
  if (!captured.ok) {
    await unlink(newTemp).catch(() => undefined)
    await rmdir(slot.dir).catch(() => undefined)
    return { ok: false, reason: `${shownPath} changed while ${config.setupSubcommand} ran. Nothing written.` }
  }

  const verified = await inspectShimPath(slot.path, config)
  if (verified._tag !== "ManagedOther" && verified._tag !== "Current" && verified._tag !== "CurrentNonExecutable") {
    await unlink(newTemp).catch(() => undefined)
    const restored = await restoreCaptured(slot.path, dest)
    if (restored.restored) {
      await rmdir(slot.dir).catch(() => undefined)
      return {
        ok: false,
        reason: `${shownPath} changed while ${config.setupSubcommand} ran; preserved the replacement file. Nothing written.`,
      }
    }
    const preservedInfo = await lstat(restored.preservedAt).catch(() => undefined)
    const preservedMode = preservedInfo === undefined ? undefined : preservedInfo.mode & 0o777
    return {
      ok: false,
      backup: { path: restored.preservedAt, mode: preservedMode },
      reason: `${shownPath} changed while ${config.setupSubcommand} ran and another file appeared at ${shownPath}; preserved your replaced file at ${displayPath(restored.preservedAt, home)}. Nothing deleted.`,
    }
  }

  await hooks?.afterVerify?.()
  await hooks?.beforeLink?.()
  const linked = await link(newTemp, dest).then(
    () => ({ ok: true as const }),
    (error: unknown) => ({ ok: false as const, code: errorCode(error) }),
  )
  await unlink(newTemp).catch(() => undefined)

  if (!linked.ok) {
    if (linked.code === "EEXIST") {
      const backup = await finalizeRetainedBackup(slot.dir, slot.path, dirname(dest), hooks)
      return {
        ok: false,
        backup,
        reason: `${shownPath} was replaced while ${config.setupSubcommand} updated the older shim; left the new file untouched and ${formatBackupDetail(backup, home)}. Nothing written.`,
      }
    }
    const restored = await restoreCaptured(slot.path, dest)
    if (restored.restored) {
      await rmdir(slot.dir).catch(() => undefined)
    }
    const preservedInfo = restored.restored ? undefined : await lstat(restored.preservedAt).catch(() => undefined)
    const preservedMode = preservedInfo === undefined ? undefined : preservedInfo.mode & 0o777
    const preservedBackup: RetainedBackup | undefined = restored.restored
      ? undefined
      : { path: restored.preservedAt, mode: preservedMode }
    const extra = restored.restored ? "" : ` Preserved the previous shim at ${displayPath(restored.preservedAt, home)}.`
    if (isLinkUnsupported(linked.code)) {
      return {
        ok: false,
        ...(preservedBackup === undefined ? {} : { backup: preservedBackup }),
        reason: `${shownPath} cannot be updated safely because this filesystem does not support no-clobber hard links.${extra} Nothing written.`,
      }
    }
    return {
      ok: false,
      ...(preservedBackup === undefined ? {} : { backup: preservedBackup }),
      reason: `${shownPath} could not be updated.${extra}`,
    }
  }

  const backup = await finalizeRetainedBackup(slot.dir, slot.path, dirname(dest), hooks)
  return { ok: true, backup }
}

const isExecutableFile = async (path: string): Promise<boolean> => {
  const info = await stat(path).catch(() => undefined)
  if (info === undefined || !info.isFile()) return false
  return access(path, constants.X_OK).then(
    () => true,
    () => false,
  )
}

export const isManagedShimCandidate = async (path: string, command: string): Promise<boolean> => {
  // Read-only PATH lookup (never used for mutation): follow symlinks so a symlink to a managed shim is skipped.
  const opened = await open(path, constants.O_RDONLY).catch(() => undefined)
  if (opened === undefined) return false
  try {
    const info = await opened.stat().catch(() => undefined)
    if (info === undefined || !info.isFile()) return false
    const bytes = await opened.readFile().catch(() => undefined)
    if (bytes === undefined) return false
    const decoded = Result.try(() => strictUtf8.decode(new Uint8Array(bytes)))
    if (Result.isFailure(decoded)) return false
    const firstNl = decoded.success.indexOf("\n")
    if (firstNl < 0) return false
    const secondNl = decoded.success.indexOf("\n", firstNl + 1)
    const line2 = secondNl < 0 ? decoded.success.slice(firstNl + 1) : decoded.success.slice(firstNl + 1, secondNl)
    return line2.startsWith(shimHeaderPrefix(command))
  } finally {
    await opened.close().catch(() => undefined)
  }
}

type ResolvedTarget =
  | { readonly _tag: "Missing" }
  | { readonly _tag: "Supported"; readonly path: string }
  | { readonly _tag: "Unsupported"; readonly path: string; readonly reason: string }

interface PathScan {
  readonly onPath: boolean
  readonly shadowedBy?: string
  readonly runtimeFound: boolean
  readonly target: ResolvedTarget
}

const canonicalDir = (dir: string): Promise<string> => realpath(dir).catch(() => resolve(dir))

const scanPath = (
  config: ShimConfig,
  dir: string,
  shimPath: string,
  pathEnv: string,
  cwd: string,
  options?: { readonly includeDestinationDir?: boolean },
) =>
  Effect.promise(async (): Promise<PathScan> => {
    const includeDestinationDir = options?.includeDestinationDir === true
    const normalizedDir = await canonicalDir(dir)
    const normalizedShim = await realpath(shimPath).catch(() => resolve(shimPath))
    const entries = pathEnv.split(":").filter((entry) => entry !== "")
    let onPath = false
    let shadowedBy: string | undefined
    let runtimeFound = config.requiredRuntime === undefined
    let target: ResolvedTarget = { _tag: "Missing" }
    for (const rawEntry of entries) {
      const resolvedEntry = isAbsolute(rawEntry) ? resolve(rawEntry) : resolve(cwd, rawEntry)
      const entryDir = await canonicalDir(resolvedEntry)
      if (!runtimeFound && config.requiredRuntime !== undefined && (await isExecutableFile(join(resolvedEntry, config.requiredRuntime.binary)))) {
        runtimeFound = true
      }
      if (entryDir === normalizedDir) {
        onPath = true
        if (!includeDestinationDir) continue
      }
      const candidate = join(resolvedEntry, config.command)
      if (!includeDestinationDir) {
        const canonicalCandidate = await realpath(candidate).catch(() => resolve(candidate))
        if (canonicalCandidate === normalizedShim) continue
      }
      if (!(await isExecutableFile(candidate))) continue
      if (await isManagedShimCandidate(candidate, config.command)) continue
      if (target._tag === "Missing") {
        const unsupportedReason = config.validateTarget === undefined ? undefined : await config.validateTarget(candidate)
        target =
          unsupportedReason === undefined
            ? { _tag: "Supported", path: candidate }
            : { _tag: "Unsupported", path: candidate, reason: unsupportedReason }
      }
      if (!onPath && shadowedBy === undefined) {
        shadowedBy = candidate
      }
    }
    return { onPath, ...(shadowedBy === undefined ? {} : { shadowedBy }), runtimeFound, target }
  })

export type ShimChoice = "prompt" | "install" | "decline"

export interface ManageShimOutcome {
  readonly action: "wrote" | "replaced" | "unchanged" | "removed" | "absent" | "declined"
  /** Path with `~` for the home directory. */
  readonly path: string
  readonly onPath?: boolean
  readonly shadowedBy?: string
  /** Retained path of the captured prior inode in a private `0700` backup folder on upgrade or `--remove`. */
  readonly backupPath?: string
  readonly lines: ReadonlyArray<string>
  /** Why nothing was changed, when setup refused. */
  readonly refused?: string
}

const refuseOutcome = (path: string, refused: string, backupPath?: string): ManageShimOutcome => ({
  action: "unchanged",
  path,
  ...(backupPath === undefined ? {} : { backupPath }),
  lines: [],
  refused,
})

const removeCommandHint = (setupSubcommand: string, dir: string | undefined): string =>
  dir === undefined ? `${setupSubcommand} --remove` : `${setupSubcommand} --dir ${shellArg(dir)} --remove`

const declineLines = (config: ShimConfig, shownPath: string, home: string, scan: PathScan): ReadonlyArray<string> => {
  const lines: Array<string> = [
    `Skipped installing the managed ${config.command} shim at ${shownPath}. Nothing written.`,
    config.outsideScroNote,
  ]
  if (!scan.runtimeFound && config.requiredRuntime !== undefined) {
    lines.push(config.requiredRuntime.missingNote)
  }
  switch (scan.target._tag) {
    case "Supported":
      lines.push(`To run ${config.command} through scro manually: ${config.formatManualCommand(scan.target.path)}`)
      break
    case "Unsupported":
      lines.push(`${displayPath(scan.target.path, home)} cannot be used for the manual ${config.command} command: ${scan.target.reason}`)
      lines.push(`Once a supported ${config.command} entry point is installed, run it through scro manually with: ${config.formatManualCommand(undefined)}`)
      break
    case "Missing":
      lines.push(config.missingTargetNote)
      lines.push(`Once installed, run ${config.command} through scro manually with: ${config.formatManualCommand(undefined)}`)
      break
  }
  return lines
}

const pathNotes = (
  config: ShimConfig,
  dir: string,
  shownDir: string,
  shownPath: string,
  home: string,
  scan: PathScan,
): ReadonlyArray<string> => {
  const notes: Array<string> = []
  if (!scan.onPath) {
    notes.push(`Add ${shownDir} before the real ${config.command} binary on PATH, for example: export PATH=${shellPathEntry(dir, home)}:"$PATH"`)
  } else if (scan.shadowedBy !== undefined) {
    notes.push(
      `${displayPath(scan.shadowedBy, home)} appears before ${shownPath} on PATH; put ${shownDir} earlier on PATH so ${config.command} uses the managed shim.`,
    )
  }
  if (!scan.runtimeFound && config.requiredRuntime !== undefined) {
    notes.push(config.requiredRuntime.missingNote)
  }
  if (scan.target._tag === "Missing") {
    notes.push(config.missingTargetNote)
  } else if (scan.target._tag === "Unsupported") {
    notes.push(`${displayPath(scan.target.path, home)} will be refused by the managed shim: ${scan.target.reason}`)
  }
  return notes
}

/**
 * Shared setup entrypoint for installing, declining, upgrading, or removing a
 * managed CLI shim.
 */
export const manageShim = (
  config: ShimConfig,
  input: {
    readonly dir?: string | undefined
    readonly remove: boolean
    readonly choice: ShimChoice
    readonly hooks?: ShimMutationHooks | undefined
  },
): Effect.Effect<ManageShimOutcome, never, AgentMachine | KeyInput> =>
  Effect.gen(function* () {
    const machine = yield* AgentMachine
    const keys = yield* KeyInput

    if (input.dir !== undefined) {
      if (input.dir === "" || !isAbsolute(input.dir) || hasControlChar(input.dir)) {
        return refuseOutcome(input.dir, `--dir must be an absolute path without control characters; got ${JSON.stringify(input.dir)}.`)
      }
    } else if (machine.home === "" || !isAbsolute(machine.home)) {
      return refuseOutcome(
        `~/.local/bin/${config.command}`,
        `HOME is not set to an absolute path. Set HOME or pass --dir <path>, then run ${config.setupSubcommand} again.`,
      )
    }

    const dir = input.dir === undefined ? defaultShimDir(machine.home) : resolve(input.dir)
    const shimPath = join(dir, config.command)
    const shownPath = displayPath(shimPath, machine.home)
    const shownDir = displayPath(dir, machine.home)

    const dirInfo = yield* Effect.promise(() =>
      stat(dir).catch((error: unknown) => (errorCode(error) === "ENOENT" ? undefined : "could not be inspected")),
    )
    if (typeof dirInfo === "string") {
      return refuseOutcome(shownPath, `${shownDir}: ${dirInfo}. Nothing changed.`)
    }
    if (dirInfo !== undefined && !dirInfo.isDirectory()) {
      return refuseOutcome(shownPath, `${shownDir} exists and is not a directory. Nothing changed.`)
    }

    const state = yield* Effect.promise(() => inspectShimPath(shimPath, config))

    if (input.remove) {
      switch (state._tag) {
        case "Absent":
          return { action: "absent", path: shownPath, lines: [`No managed ${config.command} shim at ${shownPath}. Nothing changed.`] }
        case "Refused":
          return refuseOutcome(shownPath, `${shownPath} ${state.reason}; leaving it untouched. Nothing removed.`)
        case "Unrelated":
          return refuseOutcome(shownPath, `${shownPath} is not managed by scro; leaving it untouched. Nothing removed.`)
        case "Modified":
          return refuseOutcome(
            shownPath,
            `${shownPath} was modified after scro wrote it; preserving your changes. Remove it manually if you no longer want it. Nothing removed.`,
          )
        case "Current":
        case "CurrentNonExecutable":
        case "ManagedOther": {
          const outcome = yield* Effect.promise(() =>
            removeCapturedManagedShim(shimPath, shownPath, machine.home, config, input.hooks),
          )
          if (!outcome.ok) {
            return refuseOutcome(
              shownPath,
              outcome.reason,
              outcome.backup === undefined ? undefined : displayPath(outcome.backup.path, machine.home),
            )
          }
          if (outcome.alreadyAbsent) {
            return { action: "absent", path: shownPath, lines: [`No managed ${config.command} shim at ${shownPath}. Nothing changed.`] }
          }
          const shownBackup = outcome.backup === undefined ? undefined : displayPath(outcome.backup.path, machine.home)
          return {
            action: "removed",
            path: shownPath,
            ...(shownBackup === undefined ? {} : { backupPath: shownBackup }),
            lines: [
              outcome.backup === undefined
                ? `Removed the managed ${config.command} shim at ${shownPath}.`
                : `Removed the managed ${config.command} shim at ${shownPath} (${formatBackupDetail(outcome.backup, machine.home)}).`,
            ],
          }
        }
      }
    }

    if (input.choice === "decline") {
      const scan = yield* scanPath(config, dir, shimPath, machine.env["PATH"] ?? "", machine.cwd, {
        includeDestinationDir: true,
      })
      return { action: "declined", path: shownPath, lines: declineLines(config, shownPath, machine.home, scan) }
    }

    switch (state._tag) {
      case "Refused":
        return refuseOutcome(shownPath, `${shownPath} ${state.reason}; leaving it untouched. Nothing written.`)
      case "Unrelated":
        return refuseOutcome(
          shownPath,
          `${shownPath} already exists and is not managed by scro; leaving it untouched. Remove or move it, or pass --dir to install in another directory earlier on PATH. Nothing written.`,
        )
      case "Modified":
        return refuseOutcome(
          shownPath,
          `${shownPath} was modified after scro wrote it; preserving your changes. Remove or move it if you want ${config.setupSubcommand} to reinstall the managed shim. Nothing written.`,
        )
      case "CurrentNonExecutable":
        return refuseOutcome(
          shownPath,
          `${shownPath} matches the managed ${config.command} shim but is not executable, so PATH will skip it. Run chmod 755 ${shellArg(shimPath)} to restore execute permission, or run ${removeCommandHint(config.setupSubcommand, input.dir === undefined ? undefined : dir)} and install it again. Nothing changed.`,
        )
      case "Current": {
        const scan = yield* scanPath(config, dir, shimPath, machine.env["PATH"] ?? "", machine.cwd)
        return {
          action: "unchanged",
          path: shownPath,
          onPath: scan.onPath,
          ...(scan.shadowedBy === undefined ? {} : { shadowedBy: displayPath(scan.shadowedBy, machine.home) }),
          lines: [
            `Managed ${config.command} shim at ${shownPath} is already up to date. Nothing changed.`,
            ...pathNotes(config, dir, shownDir, shownPath, machine.home, scan),
          ],
        }
      }
      case "Absent":
      case "ManagedOther": {
        if (input.choice === "prompt") {
          if (!keys.isTTY) {
            return refuseOutcome(
              shownPath,
              `Noninteractive setup requires an explicit shim choice. Pass --shim to install the managed ${config.command} shim at ${shownPath}, or --no-shim to decline and show the manual command. Nothing written.`,
            )
          }
          const promptAction = state._tag === "Absent" ? "Install" : "Update"
          const accepted = yield* keys
            .confirm(
              `${promptAction} the managed ${config.command} shim at ${shownPath}? (${config.outsideScroNote} Remove later with ${removeCommandHint(config.setupSubcommand, input.dir === undefined ? undefined : dir)}.)`,
            )
            .pipe(Effect.catch(() => Effect.succeed(false)))
          if (!accepted) {
            const scan = yield* scanPath(config, dir, shimPath, machine.env["PATH"] ?? "", machine.cwd, {
              includeDestinationDir: true,
            })
            return { action: "declined", path: shownPath, lines: declineLines(config, shownPath, machine.home, scan) }
          }
        }

        const bytes = new TextEncoder().encode(config.script)
        let retainedBackup: RetainedBackup | undefined
        if (state._tag === "Absent") {
          if (dirInfo === undefined) {
            const made = yield* Effect.promise(() =>
              mkdir(dir, { recursive: true, mode: 0o755 }).then(
                () => true,
                () => false,
              ),
            )
            if (!made) return refuseOutcome(shownPath, `${shownDir} could not be created. Nothing written.`)
          }
          const published = yield* Effect.promise(() =>
            publishNoClobber(shimPath, shownPath, bytes, config.setupSubcommand, input.hooks),
          )
          if (!published.ok) return refuseOutcome(shownPath, published.reason)
        } else {
          const upgraded = yield* Effect.promise(() =>
            upgradeCapturedManagedShim(shimPath, shownPath, machine.home, bytes, config, input.hooks),
          )
          if (!upgraded.ok) {
            return refuseOutcome(
              shownPath,
              upgraded.reason,
              upgraded.backup === undefined ? undefined : displayPath(upgraded.backup.path, machine.home),
            )
          }
          retainedBackup = upgraded.backup
        }

        const backupPath = retainedBackup === undefined ? undefined : displayPath(retainedBackup.path, machine.home)
        const scan = yield* scanPath(config, dir, shimPath, machine.env["PATH"] ?? "", machine.cwd)
        const action = state._tag === "Absent" ? "wrote" : "replaced"
        const headline =
          action === "wrote"
            ? `Wrote the managed ${config.command} shim at ${shownPath}.`
            : retainedBackup === undefined
              ? `Updated the managed ${config.command} shim at ${shownPath}.`
              : `Updated the managed ${config.command} shim at ${shownPath} (${formatBackupDetail(retainedBackup, machine.home)}).`
        return {
          action,
          path: shownPath,
          onPath: scan.onPath,
          ...(scan.shadowedBy === undefined ? {} : { shadowedBy: displayPath(scan.shadowedBy, machine.home) }),
          ...(backupPath === undefined ? {} : { backupPath }),
          lines: [
            headline,
            `${config.installSummary} Remove it with ${removeCommandHint(config.setupSubcommand, input.dir === undefined ? undefined : dir)}.`,
            ...pathNotes(config, dir, shownDir, shownPath, machine.home, scan),
          ],
        }
      }
    }
  })
