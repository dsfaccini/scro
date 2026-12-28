- C-telemetry-dark-default [telemetry] Telemetry is built but dark: `SCRO_GATE_TELEMETRY` is `off` unless set, and no build holds an endpoint address, so no setting can make scro send a report — a lawyer reads the EU consent rule before anything leaves an install, and people can read a real report before that.

The setting takes `off`, `local`, `ask` and `on`; any other value is `off`,
with a warning at start. `local` counts and writes each week's report to the
telemetry log and never sends one. `ask` and `on` keep the meaning they had in
`docs/design/telemetry.md` §4.6 and §4.9, and also only write the log today.

The address is an `Option` in `TelemetryEndpoint`
(`gate/apps/web/src/server/telemetry/service.ts`), `None` in the one layer the
app wires. An environment variable for it would let a typo, or an agent with
root, start a send, so there is none. Tests provide an address and a fake
`OutboundFetch`, and check the exact payload, the log written before the first
try, the retries, and that the default configuration makes no request.

A **Send** a person taps while telemetry is dark starts the counting only. The
first build that can send asks again, so nobody's earlier tap starts a send.

This holds back on by default outside the EU until a release sends. The
release that adds the address needs a decision that replaces this one.
