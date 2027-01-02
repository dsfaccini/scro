import { readFileSync } from "node:fs"
import { Effect, Schema } from "effect"
import { spawnInherited } from "../run"

const RunnerConfigSchema = Schema.Struct({
  command: Schema.String,
  args: Schema.Array(Schema.String),
  env: Schema.Record(Schema.String, Schema.String),
  cwd: Schema.String,
  signalPipe: Schema.Boolean,
})

const configPath = process.argv[2]
if (configPath === undefined || configPath === "") {
  console.error("usage: pty-spawn-runner.ts <config-json-path>")
  process.exit(2)
}

const config = Schema.decodeUnknownSync(Schema.fromJsonString(RunnerConfigSchema))(
  readFileSync(configPath, "utf8"),
)

const code = await Effect.runPromise(
  spawnInherited(config.command, config.args, config.env, {
    signalPipe: config.signalPipe,
    cwd: config.cwd,
  }),
)
process.exit(code)
