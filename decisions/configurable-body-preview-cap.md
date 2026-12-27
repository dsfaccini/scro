- C-configurable-body-preview-cap [seam] The proxy configures the request-body preview cap globally (SCRO_PROXY_BODY_PREVIEW_LIMIT) and per gate (SCRO_PROXY_GATE_{ID}_BODY_PREVIEW_LIMIT), bounded to 4 KiB..4 MiB, and sends non-default caps as body_preview_limit on /v1/authorize — large payloads on any gate classify whole without code changes, config drift, or memory exhaustion.

Defaults stay 1 MiB for `github` and `azure` and 64 KiB for every other gate.
`SCRO_PROXY_BODY_PREVIEW_LIMIT` replaces the 64 KiB base default while keeping
`github` and `azure` at `max(base, 1 MiB)` unless explicitly overridden by
`SCRO_PROXY_GATE_GITHUB_BODY_PREVIEW_LIMIT` or
`SCRO_PROXY_GATE_AZURE_BODY_PREVIEW_LIMIT`. Per-gate overrides are also
accepted in `SCRO_PROXY_GATES_FILE` and reloaded live on `SIGHUP` alongside
fetch lists; `llm` joins the configurable gate list in `proxy/internal/config`.

All three boundaries stay aligned from one contract pinned in
`proxy/docs/testdata/body_preview_limits.json`:
- Proxy preview truncation (`proxy/internal/gate/gate.go` `PreviewLimits`,
  `Client.SetPreviewLimits`, plus MCP structural trimming in
  `proxy/internal/proxy/terminated.go` and stdio MCP framing in
  `proxy/internal/proxy/mcp_oauth.go`) truncates at the effective cap and
  emits optional `body_preview_limit` (excluded from `request_hash`) whenever
  the effective cap differs from the gate's built-in default.
- Gate schema validation (`gate/packages/core/src/authorize-request.ts`
  `BodyPreviewLimit`, `effectiveBodyPreviewLimit`, `AuthorizeRequest`) bounds
  `body_preview_limit` to `[4 KiB, 4 MiB]` and rejects any `body_b64` whose
  decoded length exceeds the effective cap.
- Gate HTTP framing (`gate/apps/web/src/server/authorize/authorize.ts`)
  computes `maxCallBytes` from `maxAuthorizeCallBytes(maxBodyPreviewLimit)`
  (1 MiB envelope plus base64url of 4 MiB) and checks exact truncated lengths
  against `effectiveBodyPreviewLimit(call)`.

Routes whose body must be classified whole preserve fail-closed
`truncated-body` / `body-truncated` refusals past the configured cap and
format the effective cap in their refusal messages. Tests:
`TestBodyPreviewLimits`, `TestParseGatesFileBodyPreviewLimit`,
`TestBodyPreviewLimitVectors`, `TestConfigurablePreviewLimitAuthorize`,
`TestConfigurableBodyPreviewProxyAndReload`, `authorize-request.test.ts`, and
`authorize.test.ts`.
