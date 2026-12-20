/**
 * Standalone single-file preview check for R21 security notices.
 *
 * Run on the Mac without installing workspace dependencies or running full suites:
 *   bun run gate/apps/web/test/r21-security-notices-preview/preview-check.ts
 * Pass `--show` to also print the formatted display preview for all dummy events.
 */
import process from "node:process"
import { previewCheckCases } from "./assertions"
import { FakeDeliveryCollector, formatDisplayReport } from "./collector"
import {
  DUMMY_SECURITY_EVENTS,
  SYNTHETIC_PREVIEW_NOW,
  SYNTHETIC_RECIPIENTS,
  SYNTHETIC_VAULT_ORIGIN,
} from "./fixtures"

for (const check of previewCheckCases) {
  check.run()
  console.log(`PASS: ${check.name}`)
}

if (process.argv.includes("--show")) {
  const collector = new FakeDeliveryCollector(SYNTHETIC_VAULT_ORIGIN)
  const batches = DUMMY_SECURITY_EVENTS.map((event) =>
    collector.collect(event, SYNTHETIC_RECIPIENTS, { nowIso: SYNTHETIC_PREVIEW_NOW }),
  )
  console.log("")
  console.log(formatDisplayReport(batches))
}
