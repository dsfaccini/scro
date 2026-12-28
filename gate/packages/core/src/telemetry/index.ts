/** Telemetry's closed vocabulary: the counter list, the report and the counter read (`docs/design/telemetry.md`). */
export * from "./lists"
export { closedMap, ProxyCounterRead, ProxyInventory, ProxyLiveCounts, ProxySettings } from "./proxy-counters"
export {
  Bucket,
  bucketOf,
  encodeReport,
  maxCliVersions,
  maxReportBytes,
  releaseVersion,
  ReportRefused,
  reportSchemaVersion,
  TelemetryReport,
  Version,
} from "./report"
