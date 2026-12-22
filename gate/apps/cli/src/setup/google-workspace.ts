/**
 * `scro setup google-workspace` for a credential of the preset
 * `google-workspace`: an `authorized_user` file at a path scro owns, whose
 * refresh token is the placeholder. A Google SDK that loads it refreshes
 * through the proxy process's token endpoint answer and sends the placeholder.
 * It is never the ADC file, which belongs to the preset `gcp`.
 */
import { mkdir } from "node:fs/promises"
import { dirname, join } from "node:path"
import { Effect } from "effect"
import { writeAtomically } from "../intake/rewrite"
import { AgentMachine, displayPath } from "../intake/source"
import { isPlaceholder } from "../intake/wire"
import { adcNow, placeholderAdc, readText, type SetupOutcome } from "./gcloud-config"

/** The names the preset's placeholder goes by: gws's, then gog's. */
export const workspaceTokenNames: ReadonlyArray<string> = ["GOOGLE_WORKSPACE_CLI_TOKEN", "GOG_ACCESS_TOKEN"]

/** The placeholder file for Google's SDKs. */
export const workspaceFilePath = (home: string): string => join(home, ".config", "scro", "google-workspace.json")

const again = "then run scro setup google-workspace again"

/** Writes the placeholder file from this machine's placeholder. Run with the env file loaded. */
export const setupGoogleWorkspace: Effect.Effect<SetupOutcome, never, AgentMachine> = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const refuse = (refused: string): SetupOutcome => ({ lines: [], refused })
  const placeholder = workspaceTokenNames.map((name) => machine.env[name] ?? "").find(isPlaceholder)
  if (placeholder === undefined) {
    return refuse(
      `this machine has no google-workspace credential: its env file sets no ${workspaceTokenNames.join(" or ")} placeholder. Run scro key request google-workspace, ${again}`,
    )
  }
  const path = workspaceFilePath(machine.home)
  const shown = displayPath(path, machine.home)
  const file = yield* readText(path)
  if (typeof file === "string") return refuse(`${shown}: ${file}. Nothing written.`)
  const now = adcNow(file?.text)
  if (now._tag === "Refused") return refuse(`${shown} ${now.reason}. Move it away, ${again}. Nothing written.`)
  const text = placeholderAdc(placeholder, undefined)
  if (file?.text === text) return { changed: false, lines: [`${shown} already holds this machine's google-workspace placeholder. Nothing changed.`] }
  const failed = yield* Effect.promise(() =>
    mkdir(dirname(path), { recursive: true, mode: 0o700 })
      .then(() => writeAtomically(path, new TextEncoder().encode(text), 0o600, "setup"))
      .then(() => false, () => true),
  )
  if (failed) return refuse(`${shown} could not be written.`)
  return {
    changed: true,
    lines: [`Wrote the placeholder file for Google's SDKs, ${shown}. Load it by its path, such as with google-auth's Credentials.from_authorized_user_file.`],
  }
})
