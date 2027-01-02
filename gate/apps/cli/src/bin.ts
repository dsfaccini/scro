import { BunRuntime, BunServices } from "@effect/platform-bun"
import { Effect } from "effect"
import { AttestationTransport } from "./attestation/live"
import { startScro } from "./cli"
import { ScroClient } from "./client"
import { readableColors } from "./colors"
import { innerBridgeArg, runInnerTcpToUdsBridge } from "./confinement/linux-bridge"
import { ForwarderSystem } from "./forwarder/setup"
import { runUserHomeHelperCli, userHomeHelperArg } from "./forwarder/user-home"
import { ServiceSystem } from "./gateway/setup"
import { LaptopSystem } from "./laptop/setup"
import { Ask } from "./intake/ask"
import { AgentMachine } from "./intake/source"
import { Clipboard, KeyInput } from "./keys/key-input"
import { SelfCommand } from "./run"
import { MachineNetwork } from "./setup/mint-request"

if (process.argv[2] === userHomeHelperArg) {
  const code = await runUserHomeHelperCli(process.argv.slice(3))
  process.exit(code)
}

if (process.argv[2] === innerBridgeArg) {
  const code = await runInnerTcpToUdsBridge(process.argv.slice(3))
  process.exit(code)
}

startScro(process.argv.slice(2)).pipe(
  Effect.provide(ScroClient.layer),
  Effect.provide(AgentMachine.layer),
  Effect.provide(MachineNetwork.layer),
  Effect.provide(Ask.layer),
  Effect.provide(KeyInput.layer),
  Effect.provide(Clipboard.layer),
  Effect.provide(SelfCommand.layer),
  Effect.provide(ServiceSystem.layer),
  Effect.provide(ForwarderSystem.layer),
  Effect.provide(LaptopSystem.layer),
  Effect.provide(AttestationTransport.layer),
  Effect.provide(readableColors),
  Effect.provide(BunServices.layer),
  BunRuntime.runMain,
)
