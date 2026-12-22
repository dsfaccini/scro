/**
 * `scro setup azure`: logs `az` in as the service principal with the
 * placeholder as its client secret. The proxy process answers the token
 * endpoint itself, so `az` keeps only placeholders.
 */
import { spawn } from "node:child_process"
import { Effect } from "effect"
import { AgentMachine } from "../intake/source"
import { isPlaceholder } from "../intake/wire"

export interface AzureSetupOutcome {
  readonly refused?: string
}

const names = ["AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET"] as const

const refuse = (refused: string): AzureSetupOutcome => ({ refused })

export const setupAzureLogin = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const [tenant = "", client = "", secret = ""] = names.map((name) => machine.env[name] ?? "")
  if (!isPlaceholder(secret)) {
    return refuse(
      "AZURE_CLIENT_SECRET holds no scro placeholder: store a service principal with scro key add azure FILE for this machine, or run scro key request azure. Nothing was run.",
    )
  }
  if (tenant === "" || client === "") {
    return refuse("AZURE_TENANT_ID and AZURE_CLIENT_ID are not both set. With several Azure credentials, set them for the one to log in. Nothing was run.")
  }
  const args = ["login", "--service-principal", "--username", client, "--password", secret, "--tenant", tenant, "--output", "none"]
  const code = yield* Effect.promise(
    () =>
      new Promise<number | undefined>((resolve) => {
        const child = spawn("az", args, { env: { ...machine.env }, stdio: "inherit" })
        child.on("error", () => resolve(undefined))
        child.on("close", (status) => resolve(status ?? 1))
      }),
  )
  if (code === undefined) return refuse("az is not on PATH. Install the Azure CLI, then run scro setup azure again.")
  if (code !== 0) return refuse("az login failed; its message is above.")
  const done: AzureSetupOutcome = {}
  return done
})
