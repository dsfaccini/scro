// Writes deploy/proxy-gate.env.example, the proxy process settings
// the gate process ships, and deploy/railway/template.json, the Railway
// template that carries the same fetch lists. Run after a read-through query
// or path changes:
//   bun apps/web/scripts/proxy-gate-env.ts
import { mkdirSync, writeFileSync } from "node:fs"
import { brokerAuthorizerEnv, brokerEnvFile } from "../src/server/github/read-through/broker-env"
import { railwayTemplateFile, railwayTemplateJson } from "./railway-template"

const files: ReadonlyArray<readonly [string, string]> = [
  [brokerEnvFile, brokerAuthorizerEnv()],
  [railwayTemplateFile, railwayTemplateJson()],
]
for (const [file, bytes] of files) {
  const target = new URL(`../../../${file}`, import.meta.url)
  mkdirSync(new URL(".", target), { recursive: true })
  writeFileSync(target, bytes)
  console.log(`wrote ${file}`)
}
