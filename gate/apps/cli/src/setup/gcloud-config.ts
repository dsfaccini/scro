/**
 * `scro setup gcloud` for a credential of the preset `gcp`
 * (`docs/design/google-cloud.md` §2.4, §5.3): the placeholder ADC file, which
 * every Google SDK that reads ADC refreshes through the proxy process's token
 * endpoint answer, and gcloud's access token file, whose content gcloud sends
 * as its bearer token. It writes only placeholders, the proxy CA bundle's
 * path and the project.
 */
import { lstat, mkdir, readFile } from "node:fs/promises"
import { dirname, isAbsolute, join } from "node:path"
import { Effect, Option, Result } from "effect"
import { writeAtomically } from "../intake/rewrite"
import { AgentMachine, displayPath } from "../intake/source"
import { isPlaceholder } from "../intake/wire"
import { googleSecrets, googleType, jsonObject } from "../keys/google-root"
import { type Setting, setSettings } from "./ini"

/** The name the preset gcp's placeholder goes by in the env file. */
export const gcpPlaceholderName = "GOOGLE_OAUTH_ACCESS_TOKEN"

/** gcloud's config directory: `CLOUDSDK_CONFIG`, else `~/.config/gcloud` (`googlecloudsdk/core/config.py` `Paths.global_config_dir`). */
export const gcloudConfigDir = (machine: { readonly home: string; readonly env: Readonly<Record<string, string>> }): string => {
  const set = machine.env["CLOUDSDK_CONFIG"]
  return set === undefined || set === "" ? join(machine.home, ".config", "gcloud") : set
}

/** gcloud's ADC path in its config directory, which google-auth reads too. */
export const adcPath = (dir: string): string => join(dir, "application_default_credentials.json")

/** The file `auth/access_token_file` names: the placeholder alone. */
export const tokenFilePath = (home: string): string => join(home, ".config", "scro", "gcloud-access-token")

/** gcloud's 100Mi default is over the proxy process's 64 MiB request body limit. */
const uploadChunkSize = "32Mi"

/**
 * Every upload resumable: gcloud's simple upload sends a multipart body with
 * LF line ends that the gate cannot read, so it would always ask and never
 * take a grant; a resumable start sends its metadata as JSON (C339).
 */
const resumableThreshold = "0"

/** A configuration name gcloud takes (`named_configs.py` `_VALID_CONFIG_NAME_REGEX`). */
const configName = /^[a-z][-a-z0-9]*$/

/** A project id, or a domain-scoped one such as `example.com:my-project`. */
const projectId = /^(?:[a-z0-9.-]+:)?[a-z][a-z0-9-]{4,28}[a-z0-9]$/

const errorCode = (error: unknown) => (error instanceof Error && "code" in error ? error.code : undefined)

const strictUtf8 = new TextDecoder("utf-8", { fatal: true })

/** A file's text and mode, `undefined` for a missing file, or why scro setup gcloud does not edit it. */
export const readText = (path: string) =>
  Effect.promise(async (): Promise<{ readonly text: string; readonly mode: number } | undefined | string> => {
    const stat = await lstat(path).catch((error: unknown) => (errorCode(error) === "ENOENT" ? undefined : "could not be read"))
    if (stat === undefined || typeof stat === "string") return stat
    if (stat.isSymbolicLink()) return "a symlink, which the rename would replace. Replace it with the file it points to"
    if (!stat.isFile()) return "not a file"
    const bytes = await readFile(path).catch(() => undefined)
    if (bytes === undefined) return "could not be read"
    const text = Result.try(() => strictUtf8.decode(bytes))
    bytes.fill(0)
    return Result.isFailure(text) ? "not UTF-8 text" : { text: text.success, mode: stat.mode & 0o7777 }
  })

/** The placeholder ADC file for `placeholder`, with the quota project when there is one. */
export const placeholderAdc = (placeholder: string, quotaProject: string | undefined): string =>
  `${JSON.stringify(
    {
      type: "authorized_user",
      client_id: "scro",
      client_secret: "scro",
      refresh_token: placeholder,
      ...(quotaProject === undefined ? {} : { quota_project_id: quotaProject }),
    },
    null,
    2,
  )}\n`

export type AdcNow =
  | { readonly _tag: "None" }
  | { readonly _tag: "Placeholder"; readonly quotaProject: string | undefined }
  | { readonly _tag: "Refused"; readonly reason: string }

/**
 * What the ADC file there now is: none, a placeholder ADC file with its quota
 * project, or why scro setup gcloud does not replace it.
 */
export const adcNow = (text: string | undefined): AdcNow => {
  if (text === undefined) return { _tag: "None" }
  const m = jsonObject(text)
  if (Option.isNone(m)) return { _tag: "Refused", reason: "is not a JSON object" }
  const type = googleType(m.value)
  if (type === "service_account") return { _tag: "Refused", reason: "holds a service account key" }
  if (type !== "authorized_user") return { _tag: "Refused", reason: `holds a Google credential of type ${JSON.stringify(type)}` }
  if (googleSecrets(m.value).some((secret) => !isPlaceholder(secret))) return { _tag: "Refused", reason: "holds a real Google login" }
  const quota = m.value["quota_project_id"]
  return { _tag: "Placeholder", quotaProject: typeof quota === "string" && projectId.test(quota) ? quota : undefined }
}

export interface SetupOutcome {
  readonly lines: ReadonlyArray<string>
  /** True when gcloud config, ADC, or access token files were created or modified on this run. */
  readonly changed?: boolean
  /** Why nothing was written, when scro setup gcloud refused. */
  readonly refused?: string
}

const again = "then run scro setup gcloud again"

const shellArg = (value: string): string =>
  /^[~A-Za-z0-9_./:@+-]+$/.test(value) ? value : `'${value.replaceAll("'", "'\\''")}'`

/**
 * Writes the placeholder ADC file and gcloud's access token file from this
 * machine's gcp placeholder, and sets `auth/access_token_file`,
 * `core/custom_ca_certs_file`, `storage/upload_chunk_size`,
 * `storage/resumable_threshold` and, with
 * `project`, `core/project` in gcloud's active configuration. Every other
 * line of its properties file stays. Run with the env file loaded.
 */
export const setupGcloudConfig = (project: string | undefined): Effect.Effect<SetupOutcome, never, AgentMachine> =>
  Effect.gen(function* () {
    const machine = yield* AgentMachine
    const refuse = (refused: string): SetupOutcome => ({ lines: [], refused })
    const placeholder = machine.env[gcpPlaceholderName] ?? ""
    if (!isPlaceholder(placeholder)) {
      return refuse(`this machine has no gcp credential: its env file sets no ${gcpPlaceholderName} placeholder. Run scro key request gcp, ${again}`)
    }
    const ca = machine.env["SSL_CERT_FILE"] ?? ""
    if (!isAbsolute(ca) || /[\r\n%]/.test(ca)) return refuse(`the env file sets no SSL_CERT_FILE path. Run scro setup env, ${again}`)
    if (project !== undefined && !projectId.test(project)) return refuse(`--project takes a project id, such as my-project-123; got ${JSON.stringify(project)}`)
    const dir = gcloudConfigDir(machine)
    if (!isAbsolute(dir)) return refuse(`CLOUDSDK_CONFIG is not an absolute path. Set it to one, ${again}`)
    const show = (path: string) => displayPath(path, machine.home)

    const fromEnv = machine.env["CLOUDSDK_ACTIVE_CONFIG_NAME"] ?? ""
    const activePath = join(dir, "active_config")
    const activeFile = fromEnv === "" ? yield* readText(activePath) : undefined
    if (typeof activeFile === "string") return refuse(`${show(activePath)}: ${activeFile}. Nothing written.`)
    const name = fromEnv !== "" ? fromEnv : activeFile === undefined || activeFile.text === "" ? "default" : activeFile.text
    if (!configName.test(name)) return refuse(`gcloud's active configuration ${JSON.stringify(name)} is none scro setup gcloud edits; activate one with gcloud config configurations activate, ${again}`)

    const adc = adcPath(dir)
    const adcFile = yield* readText(adc)
    if (typeof adcFile === "string") return refuse(`${show(adc)}: ${adcFile}. Nothing written.`)
    const now = adcNow(adcFile?.text)
    if (now._tag === "Refused") {
      const shown = show(adc)
      const arg = shellArg(shown)
      return refuse(`${shown} ${now.reason}. Store it with scro key add gcp ${arg} if not already in the vault, remove it here (rm ${arg}), ${again}. Nothing written.`)
    }
    const adcText = placeholderAdc(placeholder, project ?? (now._tag === "Placeholder" ? now.quotaProject : undefined))

    const tokenPath = tokenFilePath(machine.home)
    const properties = join(dir, "configurations", `config_${name}`)
    const propsFile = yield* readText(properties)
    if (typeof propsFile === "string") return refuse(`${show(properties)}: ${propsFile}. Nothing written.`)
    const settings: ReadonlyArray<Setting> = [
      { section: "auth", key: "access_token_file", value: tokenPath },
      { section: "core", key: "custom_ca_certs_file", value: ca },
      ...(project === undefined ? [] : [{ section: "core", key: "project", value: project }]),
      { section: "storage", key: "upload_chunk_size", value: uploadChunkSize },
      { section: "storage", key: "resumable_threshold", value: resumableThreshold },
    ]
    const edit = setSettings(propsFile?.text ?? "", settings)
    if (edit._tag === "Refused") return refuse(`${show(properties)}: ${edit.reason}; fix the file, ${again}. Nothing written.`)

    const tokenFile = yield* readText(tokenPath)
    if (typeof tokenFile === "string") return refuse(`${show(tokenPath)}: ${tokenFile}. Nothing written.`)
    const writes = [
      ...(tokenFile?.text === `${placeholder}\n` ? [] : [{ path: tokenPath, text: `${placeholder}\n`, mode: 0o600, line: `Wrote gcloud's access token file, ${show(tokenPath)}.` }]),
      ...(adcFile?.text === adcText ? [] : [{ path: adc, text: adcText, mode: 0o600, line: `Wrote the placeholder ADC file, ${show(adc)}.` }]),
      ...(edit.changed.length === 0
        ? []
        : [{ path: properties, text: edit.text, mode: propsFile?.mode ?? 0o600, line: `Set ${edit.changed.map((s) => `${s.section}/${s.key}`).join(", ")} in ${show(properties)}.` }]),
      // Without it, gcloud's first run would make config_default anew from its legacy properties file.
      ...(fromEnv === "" && activeFile === undefined ? [{ path: activePath, text: name, mode: 0o600, line: `Made ${name} gcloud's active configuration.` }] : []),
    ]
    for (const w of writes) {
      const failed = yield* Effect.promise(() =>
        mkdir(dirname(w.path), { recursive: true, mode: 0o700 })
          .then(() => writeAtomically(w.path, new TextEncoder().encode(w.text), w.mode, "setup"))
          .then(() => false, () => true),
      )
      if (failed) return refuse(`${show(w.path)} could not be written.`)
    }
    if (writes.length === 0) return { changed: false, lines: ["gcloud and the placeholder ADC file already use this machine's gcp placeholder. Nothing changed."] }
    return { changed: true, lines: writes.map((w) => w.line) }
  })
