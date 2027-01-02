package proxy

import (
	"bufio"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/azure"
	"github.com/dsfaccini/scro/proxy/internal/bodyfield"
	"github.com/dsfaccini/scro/proxy/internal/cloudflare"
	"github.com/dsfaccini/scro/proxy/internal/e2b"
	"github.com/dsfaccini/scro/proxy/internal/fly"
	"github.com/dsfaccini/scro/proxy/internal/gcp"
	"github.com/dsfaccini/scro/proxy/internal/hetzner"
	"github.com/dsfaccini/scro/proxy/internal/lifetimecap"
	"github.com/dsfaccini/scro/proxy/internal/mcp"
	"github.com/dsfaccini/scro/proxy/internal/npm"
	"github.com/dsfaccini/scro/proxy/internal/polar"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/railway"
	"github.com/dsfaccini/scro/proxy/internal/sigv4"
	"github.com/dsfaccini/scro/proxy/internal/sipcall"
	"github.com/dsfaccini/scro/proxy/internal/slack"
	"github.com/dsfaccini/scro/proxy/internal/ssbroker"
	"github.com/dsfaccini/scro/proxy/internal/workspace"
	"github.com/dsfaccini/scro/proxy/internal/wsframe"
)

// refusal is one kind of refusal the proxy process itself produces on a terminated
// connection (D115). The gate's own deny is not a refusal.
type refusal int

const (
	refHeaderTooLarge refusal = iota
	refLengthAndChunked
	refMalformedRequest
	refMethod
	refTargetForm
	refHostMismatch
	refServerName
	refExpect
	refVaultLocked
	refVaultRestarted
	refVaultWindowEnded
	refVaultPersonLocked
	refRestarting
	refTokenInvalid
	refEphemeralLocked
	refEphemeralPersonLocked
	refEphemeralEnded
	refEphemeralRestarting
	refNotAllowed
	refDenyRule
	refSeveralCredentials
	refNoInjection
	refGateNotConfigured
	refDuplicateHeader
	refMethodOverride
	refTargetNotExact
	refMalformedBody
	refBodyTooLarge
	refGateUnavailable
	refCredentialUnavailable
	refCredentialChanged
	refBodyStalled
	refVaultReopened
	refInjectionFailed
	refUpstreamFailed
	refUpstreamEncoding
	refAgentPath
	refAgentUnavailable
	refAgentEncoding
	refNotAWSCredential
	refAWSCredentials
	refQueryAuth
	refAWSChunked
	refAWSProtocol
	refContentEncoding
	refUndeclaredHeader
	refReservedBucket
	refQueryString
	refNoCanonicalForm
	refMintGuard
	refMintGuardTooLarge
	refHeaderName
	refRangeOrConditional
	refMintGuardPartial
	refTokenExpired
	refBlocked
	refBodyBudget
	refGoogleBearer
	refGoogleQueryAuth
	refGoogleGRPC
	refGoogleContentEncoding
	refGoogleEncryptionKey
	refGoogleToken
	refGoogleRootRefused
	refGoogleExchange
	refNotGoogleCredential
	refGoogleRealRefresh
	refGoogleQuery
	refGoogleUnlistedHost
	refGoogleUnnamedHost
	refWorkspaceBearer
	refWorkspacePath
	refWorkspaceBatch
	refWorkspaceLegacyToken
	refWorkspaceDriveV2
	refWorkspaceResumableMail
	refWorkspaceBodyTooLarge
	refWorkspaceMail
	refWorkspaceRootRefused
	refNotWorkspaceCredential
	refSearchConsoleBearer
	refNotSearchConsoleCredential
	refAzureBearer
	refAzureQueryAuth
	refAzureAuxiliary
	refAzureContentEncoding
	refAzureQuery
	refAzureToken
	refAzureScope
	refAzureRealSecret
	refAzureRootRefused
	refAzureExchange
	refNotAzureCredential
	refAzureUnnamedVault
	refAzureMintGuard
	refCloudflareHeader
	refCloudflareR2Key
	refCloudflareContentEncoding
	refR2Credential
	refR2Digest
	refR2BodyTooLarge
	refRailwayCredentials
	refSocketRoute
	refSocketHost
	refSocketGated
	refSocketAsk
	refSocketMalformed
	refSocketKeyPosition
	refSocketBadAnswer
	refSocketTokenLimit
	refSocketProcessLimit
	refSocketChanged
	refSIPCall
	refE2BSandboxCreate
	refLifetimeCap
	refGitHubTokenPermission
	refGitHubReleaseBody
	refGitHubReleaseRedirect
)

// refusalKinds are the kinds telemetry counts refusals by, each on
// counters.RefusalKinds.
var refusalKinds = map[refusal]string{
	refHeaderTooLarge:             "header_too_large",
	refLengthAndChunked:           "length_and_chunked",
	refMalformedRequest:           "malformed_request",
	refMethod:                     "method",
	refTargetForm:                 "target_form",
	refHostMismatch:               "host_mismatch",
	refServerName:                 "server_name",
	refExpect:                     "expect",
	refVaultLocked:                "vault_locked",
	refVaultRestarted:             "vault_restarted",
	refVaultWindowEnded:           "vault_window_ended",
	refVaultPersonLocked:          "vault_person_locked",
	refRestarting:                 "restarting",
	refTokenInvalid:               "token_unknown",
	refEphemeralLocked:            "ephemeral_locked",
	refEphemeralPersonLocked:      "ephemeral_person_locked",
	refEphemeralEnded:             "ephemeral_ended",
	refEphemeralRestarting:        "ephemeral_restarting",
	refNotAllowed:                 "no_rule",
	refDenyRule:                   "deny_rule",
	refSeveralCredentials:         "several_credentials",
	refNoInjection:                "no_injection",
	refGateNotConfigured:          "gate_not_configured",
	refDuplicateHeader:            "duplicate_header",
	refMethodOverride:             "method_override",
	refTargetNotExact:             "target_not_exact",
	refMalformedBody:              "malformed_body",
	refBodyTooLarge:               "body_too_large",
	refGateUnavailable:            "gate_unavailable",
	refCredentialUnavailable:      "credential_unavailable",
	refCredentialChanged:          "credential_changed",
	refBodyStalled:                "body_stalled",
	refVaultReopened:              "vault_reopened",
	refInjectionFailed:            "injection_failed",
	refUpstreamFailed:             "upstream_failed",
	refUpstreamEncoding:           "upstream_encoding",
	refAgentPath:                  "agent_path",
	refAgentUnavailable:           "agent_unavailable",
	refAgentEncoding:              "agent_encoding",
	refNotAWSCredential:           "not_aws_credential",
	refAWSCredentials:             "aws_credentials",
	refQueryAuth:                  "query_auth",
	refAWSChunked:                 "aws_chunked",
	refAWSProtocol:                "aws_protocol",
	refContentEncoding:            "content_encoding",
	refUndeclaredHeader:           "undeclared_header",
	refReservedBucket:             "reserved_bucket",
	refQueryString:                "query_string",
	refNoCanonicalForm:            "no_canonical_form",
	refMintGuard:                  "mint_guard",
	refMintGuardTooLarge:          "mint_guard_too_large",
	refHeaderName:                 "header_name",
	refRangeOrConditional:         "range_or_conditional",
	refMintGuardPartial:           "mint_guard_partial",
	refTokenExpired:               "token_expired",
	refBlocked:                    "blocked",
	refBodyBudget:                 "body_budget",
	refGoogleBearer:               "google_bearer",
	refGoogleQueryAuth:            "google_query_auth",
	refGoogleGRPC:                 "google_grpc",
	refGoogleContentEncoding:      "google_content_encoding",
	refGoogleEncryptionKey:        "google_encryption_key",
	refGoogleToken:                "google_token",
	refGoogleRootRefused:          "google_root_refused",
	refGoogleExchange:             "google_exchange",
	refNotGoogleCredential:        "not_google_credential",
	refGoogleRealRefresh:          "google_real_refresh",
	refGoogleQuery:                "google_query",
	refGoogleUnlistedHost:         "google_unlisted_host",
	refGoogleUnnamedHost:          "google_unnamed_host",
	refWorkspaceBearer:            "workspace_bearer",
	refWorkspacePath:              "workspace_path",
	refWorkspaceBatch:             "workspace_batch",
	refWorkspaceLegacyToken:       "workspace_legacy_token",
	refWorkspaceDriveV2:           "workspace_drive_v2",
	refWorkspaceResumableMail:     "workspace_resumable_mail",
	refWorkspaceBodyTooLarge:      "workspace_body_too_large",
	refWorkspaceMail:              "workspace_mail",
	refWorkspaceRootRefused:       "workspace_root_refused",
	refNotWorkspaceCredential:     "not_workspace_credential",
	refSearchConsoleBearer:        "search_console_bearer",
	refNotSearchConsoleCredential: "not_search_console_credential",
	refAzureBearer:                "azure_bearer",
	refAzureQueryAuth:             "azure_query_auth",
	refAzureAuxiliary:             "azure_auxiliary",
	refAzureContentEncoding:       "azure_content_encoding",
	refAzureQuery:                 "azure_query",
	refAzureToken:                 "azure_token",
	refAzureScope:                 "azure_scope",
	refAzureRealSecret:            "azure_real_secret",
	refAzureRootRefused:           "azure_root_refused",
	refAzureExchange:              "azure_exchange",
	refNotAzureCredential:         "not_azure_credential",
	refAzureUnnamedVault:          "azure_unnamed_vault",
	refAzureMintGuard:             "azure_mint_guard",
	refCloudflareHeader:           "cloudflare_header",
	refCloudflareR2Key:            "cloudflare_r2_key",
	refR2Credential:               "cloudflare_r2_credential",
	refR2Digest:                   "cloudflare_r2_digest",
	refR2BodyTooLarge:             "cloudflare_r2_body_too_large",
	refCloudflareContentEncoding:  "cloudflare_content_encoding",
	refRailwayCredentials:         "railway_credentials",
	refSocketRoute:                "socket_route",
	refSocketHost:                 "socket_host",
	refSocketGated:                "socket_gated",
	refSocketAsk:                  "socket_ask",
	refSocketMalformed:            "socket_malformed",
	refSocketKeyPosition:          "socket_key_position",
	refSocketBadAnswer:            "socket_bad_answer",
	refSocketTokenLimit:           "socket_limit",
	refSocketProcessLimit:         "socket_limit",
	refSocketChanged:              "socket_changed",
	refSIPCall:                    "sip_call",
	refE2BSandboxCreate:           "e2b_sandbox_create",
	refLifetimeCap:                "lifetime_cap",
	refGitHubTokenPermission:      "github_token_permission",
	refGitHubReleaseBody:          "github_release_body",
	refGitHubReleaseRedirect:      "github_release_redirect",
}

// refusalSpec is a refusal's status and its fixed reason for the agent:
// "<reason>; <what to do>". {route} becomes the request's method and path
// without query. logAs is the request log decision.
type refusalSpec struct {
	status int
	reason string
	logAs  string
}

// refusals is the one table of refusal reasons; docs/ARCHITECTURE.md
// "Refusals" lists it. A reason never holds a query string, a raw header value,
// a body, a secret or a token (refGitHubTokenPermission carries only validated
// name=level pairs parsed from X-Accepted-GitHub-Permissions).
var refusals = map[refusal]refusalSpec{
	refHeaderTooLarge:             {http.StatusRequestHeaderFieldsTooLarge, "request header too large; send fewer or shorter headers", "deny"},
	refLengthAndChunked:           {http.StatusBadRequest, "request has both Content-Length and Transfer-Encoding; send one of them", "deny"},
	refMalformedRequest:           {http.StatusBadRequest, "malformed HTTP request; check the client", "deny"},
	refMethod:                     {http.StatusBadRequest, "method must be one of GET HEAD POST PUT PATCH DELETE OPTIONS in uppercase; resend with one of them", "deny"},
	refTargetForm:                 {http.StatusBadRequest, "absolute-form and asterisk request targets are refused; send an origin-form path", "deny"},
	refHostMismatch:               {http.StatusMisdirectedRequest, "Host header differs from the CONNECT host; open a connection to the host you address", "deny"},
	refServerName:                 {http.StatusMisdirectedRequest, "the connection was opened to another name or address than its TLS server name; open a connection to the server name itself", "deny"},
	refExpect:                     {http.StatusExpectationFailed, "only Expect: 100-continue is supported; drop the Expect header", "deny"},
	refVaultLocked:                {http.StatusServiceUnavailable, "vault locked; ask the person to open an unlock window on the vault page", "deny"},
	refVaultRestarted:             {http.StatusServiceUnavailable, "vault locked: scro restarted, which locks the vault, and the person was told; run scro vault wait, which returns once it is unlocked, then send the same request again", "deny"},
	refVaultWindowEnded:           {http.StatusServiceUnavailable, "vault locked: its unlock window ended, and the person was told; run scro vault wait, which returns once it is unlocked, then send the same request again", "deny"},
	refVaultPersonLocked:          {http.StatusServiceUnavailable, "vault locked: the person locked the vault; stop work through scro and tell the person", "deny"},
	refRestarting:                 {http.StatusServiceUnavailable, "the proxy process is restarting and sent nothing upstream; run scro vault wait, then send the same request again; a request that asked the person joins its approval", "error"},
	refTokenInvalid:               {http.StatusForbidden, "machine token expired or revoked; ask the person to renew it or mint a new one", "deny"},
	refTokenExpired:               {http.StatusForbidden, "machine token expired at {expires_at}; ask the person to renew it on the vault page", "deny"},
	refBlocked:                    {http.StatusForbidden, "the person blocked your requests until {until}; stop work through scro and tell the person", "deny"},
	refEphemeralLocked:            {http.StatusServiceUnavailable, "vault locked, which ended this ephemeral token; ask the person to unlock the vault, then exchange a new JWT at POST /v1/oidc/exchange (proxy password oidc:JWT) and send the same request again with the new token", "deny"},
	refEphemeralPersonLocked:      {http.StatusServiceUnavailable, "vault locked: the person locked the vault, which ended this ephemeral token; stop work through scro and tell the person; once they unlock the vault, exchange a new JWT at POST /v1/oidc/exchange (proxy password oidc:JWT) for a new token", "deny"},
	refEphemeralEnded:             {http.StatusForbidden, "this ephemeral token has ended; exchange a new JWT at POST /v1/oidc/exchange (proxy password oidc:JWT), then send the same request again with the new token", "deny"},
	refEphemeralRestarting:        {http.StatusServiceUnavailable, "the proxy process is restarting, which ends every ephemeral token, and sent nothing upstream; exchange a new JWT at POST /v1/oidc/exchange (proxy password oidc:JWT), which refuses while the vault is locked, then send the same request again with the new token", "error"},
	refNotAllowed:                 {http.StatusForbidden, "no credential allows {route}: no allow rule matches; ask the person whether the token should reach this route", "deny"},
	refDenyRule:                   {http.StatusForbidden, "no credential allows {route}: a deny rule matches; this route is not available through the proxy process", "deny"},
	refSeveralCredentials:         {http.StatusForbidden, "several credentials match {route} and they are not one credential group, and the request does not carry exactly one of their placeholders; ask the person to check the placeholders on the machine or narrow the token's credentials", "deny"},
	refNoInjection:                {http.StatusForbidden, "the matching credential has no injection for this host; ask the person to fix the credential", "deny"},
	refGateNotConfigured:          {http.StatusServiceUnavailable, "the credential carries a gate and the proxy process has no gate process configured; ask the person to check the proxy process's configuration", "deny"},
	refDuplicateHeader:            {http.StatusBadRequest, "a forwarded or declared header appears more than once; send it once", "deny"},
	refMethodOverride:             {http.StatusBadRequest, "method override headers are refused; send the method you mean without X-HTTP-Method-Override, X-HTTP-Method or X-Method-Override", "deny"},
	refTargetNotExact:             {http.StatusBadRequest, "request target cannot be reproduced exactly; send a normalized path", "deny"},
	refMalformedBody:              {http.StatusBadRequest, "malformed request body; check the client", "deny"},
	refBodyTooLarge:               {http.StatusRequestEntityTooLarge, "request body over the proxy process's limit; send a smaller body", "deny"},
	refGateUnavailable:            {http.StatusServiceUnavailable, "the gate process did not answer or its answer was invalid; try again later", "error"},
	refBodyBudget:                 {http.StatusServiceUnavailable, "the proxy process holds as many request bodies as it may at once; send the request again in a minute", "error"},
	refCredentialUnavailable:      {http.StatusServiceUnavailable, "credential unavailable: its record does not verify; ask the person to check the proxy process", "deny"},
	refCredentialChanged:          {http.StatusConflict, "the credential or its rules changed while this request waited; send the same request again", "deny"},
	refVaultReopened:              {http.StatusServiceUnavailable, "the window closed while this request waited; send the same request again", "deny"},
	refBodyStalled:                {http.StatusRequestTimeout, "the request body stopped arriving; send the same request again", "deny"},
	refInjectionFailed:            {http.StatusServiceUnavailable, "the credential could not be attached; ask the person to check the credential", "deny"},
	refUpstreamFailed:             {http.StatusBadGateway, "the upstream request failed; try again later", "error"},
	refUpstreamEncoding:           {http.StatusBadGateway, "the upstream response has a content encoding the proxy process cannot scrub; retry without a Range header", "deny"},
	refAgentPath:                  {http.StatusForbidden, "the agent host serves only /v1/agent/ and /v1/intake/ paths; use one of them", "deny"},
	refAgentUnavailable:           {http.StatusBadGateway, "the gate process did not answer; try again later", "error"},
	refAgentEncoding:              {http.StatusBadGateway, "the gate process's response has a content encoding the proxy process cannot scrub; try again later", "deny"},
	refNotAWSCredential:           {http.StatusForbidden, "the matching credential does not fit this host: a host of the sigv4 host table takes only a credential with the gate aws and sigv4 injections, and such a credential signs only there; ask the person to store the credential again", "deny"},
	refAWSCredentials:             {http.StatusForbidden, "set AWS_ACCESS_KEY_ID to a unique placeholder for an AWS credential allowed to make this request. Run scro key list to see your placeholder names", "deny"},
	refQueryAuth:                  {http.StatusForbidden, "the URL carries query authentication (X-Amz-Signature or another X-Amz-* signing parameter, or SigV2's Signature, AWSAccessKeyId or another of its parameters); send the request without a presigned URL, and the proxy process signs it", "deny"},
	refAWSChunked:                 {http.StatusBadRequest, "the body is framed as aws-chunked (Content-Encoding aws-chunked, X-Amz-Trailer, X-Amz-Decoded-Content-Length or a STREAMING- X-Amz-Content-Sha256), which the proxy process never signs; set AWS_REQUEST_CHECKSUM_CALCULATION=when_required and pass no ChecksumAlgorithm", "deny"},
	refContentEncoding:            {http.StatusBadRequest, "this AWS host takes no request Content-Encoding; send the body unencoded", "deny"},
	refUndeclaredHeader:           {http.StatusBadRequest, "the request carries an x-amz-*, x-amzn-* or smithy-protocol* header the gate does not declare; send the request without it", "deny"},
	refAWSProtocol:                {http.StatusBadRequest, "the request uses an AWS wire protocol, header or RPC path scro does not support (such as Smithy RPC v2 CBOR, smithy-protocol, x-amz-target outside a JSON protocol host, or a path other than / on a query, EC2 or JSON host); send the request using the service's standard protocol on / without CBOR headers", "deny"},
	refReservedBucket:             {http.StatusBadRequest, "the request names an S3 bucket whose name ends with a suffix S3 reserves for access point aliases, Object Lambda aliases, Multi-Region Access Points, directory buckets or table buckets, which the proxy process does not reach; address a general-purpose bucket by its own name", "deny"},
	refQueryString:                {http.StatusBadRequest, "this AWS host takes no query string, not even a bare ?; send every parameter in the body", "deny"},
	refNoCanonicalForm:            {http.StatusBadRequest, "the request path, query or a header value has no single canonical form for AWS signing (an empty or dot segment, a trailing /, an S3 path not in UriEncode form, a raw + or a stray % in the query, a byte outside printable ASCII); send the request in normal form", "deny"},
	refMintGuard:                  {http.StatusForbidden, "the response carried a new credential; the proxy process withheld it", "deny"},
	refMintGuardTooLarge:          {http.StatusBadGateway, "the response is over the " + strconv.Itoa(MintGuardMaxBytes>>20) + " MiB the proxy process reads to check it for a new credential; ask for fewer results per call", "deny"},
	refHeaderName:                 {http.StatusBadRequest, "a header the proxy process would forward has a name that is not an HTTP token, such as one with a space before the colon; send the name without it", "deny"},
	refRangeOrConditional:         {http.StatusBadRequest, "the IAM, STS and SSM hosts take no Range, If-Range, If-Match, If-None-Match, If-Modified-Since or If-Unmodified-Since header, since the proxy process checks only a whole answer there for a new credential; send the request without it", "deny"},
	refMintGuardPartial:           {http.StatusForbidden, "the response was partial (status 206 or a Content-Range header), which the proxy process cannot check for a new credential; the proxy process withheld it", "deny"},
	refGoogleBearer:               {http.StatusUnauthorized, "this Google API host takes only a scro placeholder as the bearer token; run scro setup gcloud, so clients send the placeholder from the ADC file or gcloud's access token file", "deny"},
	refGoogleQueryAuth:            {http.StatusForbidden, "the URL carries a credential or an upload session in its query (access_token, key, oauth_token or upload_id); send the request without it, and the proxy process attaches the credential", "deny"},
	refGoogleGRPC:                 {http.StatusBadRequest, "the proxy process reads only REST on Google APIs, not gRPC or protobuf; switch the client to its REST transport", "deny"},
	refGoogleContentEncoding:      {http.StatusBadRequest, "Google API hosts take no request Content-Encoding through the proxy process; send the body unencoded", "deny"},
	refGoogleEncryptionKey:        {http.StatusBadRequest, "the request carries a customer-supplied encryption key header (x-goog-encryption-* or x-goog-copy-source-encryption-*), a secret the proxy process never forwards; use an object without a customer-supplied key", "deny"},
	refGoogleToken:                {http.StatusForbidden, "the proxy process answers only the refresh of a scro placeholder at oauth2.googleapis.com (POST /token, grant_type refresh_token); for Google Cloud run scro setup gcloud, and for Google Workspace run scro setup google-workspace", "deny"},
	refGoogleRootRefused:          {http.StatusForbidden, "Google refused the stored Google root: it may be revoked or need a new sign-in; ask the person to store a new root", "deny"},
	refGoogleExchange:             {http.StatusBadGateway, "the proxy process could not get a Google access token; try again in a minute", "error"},
	refNotGoogleCredential:        {http.StatusForbidden, "the matching credential does not fit this host: a host of the Google host table takes only a credential with the gate gcp and google_oauth injections; ask the person to store the credential again", "deny"},
	refGoogleRealRefresh:          {http.StatusBadRequest, "the token request refreshes a Google credential that is not a scro placeholder, so a real Google credential is on this machine; tell the person where it is, never its value, and for Google Cloud run scro setup gcloud, for Google Workspace scro setup google-workspace", "deny"},
	refGoogleQuery:                {http.StatusBadRequest, "Google API hosts take through the proxy process no system parameter but $alt, alt at most once, and no ';' in the query; send the plain parameter instead", "deny"},
	refGoogleUnlistedHost:         {http.StatusForbidden, "{host} is not in scro's Google Cloud host table, so scro cannot attach a Google Cloud credential there; hand this step to the person", "deny"},
	refGoogleUnnamedHost:          {http.StatusForbidden, "the credential {credential} does not name {host}; ask the person to add it on the vault page, under Credentials, {credential}, Edit rules: the allow rule * {host}/** and, under How the secret is sent, {host} google_oauth", "deny"},
	refWorkspaceBearer:            {http.StatusUnauthorized, "this Google Workspace host takes only the placeholder of a Google Workspace credential this token may use, as the bearer token; send the value of GOOGLE_WORKSPACE_CLI_TOKEN or GOG_ACCESS_TOKEN, or use the credentials file scro setup google-workspace writes", "deny"},
	refWorkspacePath:              {http.StatusForbidden, "a Google Workspace credential attaches only on /gmail/v1/ and /upload/gmail/v1/ of gmail.googleapis.com and on /drive/v3/, /upload/drive/v3/ and /calendar/v3/ of www.googleapis.com, with no empty path segment; call one of those APIs", "deny"},
	refWorkspaceBatch:             {http.StatusBadRequest, "Google Workspace hosts take no batch request through the proxy process, since each call in it needs its own decision; send each call on its own", "deny"},
	refWorkspaceLegacyToken:       {http.StatusBadRequest, "this is an older Google token URL, which the proxy process does not answer; refresh the placeholder at https://oauth2.googleapis.com/token", "deny"},
	refWorkspaceDriveV2:           {http.StatusBadRequest, "the proxy process passes Drive API v3 only; send the request to /drive/v3/ instead of /drive/v2/", "deny"},
	refWorkspaceResumableMail:     {http.StatusBadRequest, "a resumable Gmail upload sends its message after the request that is decided; send the message with uploadType=media or uploadType=multipart, or base64url-encoded in raw", "deny"},
	refWorkspaceBodyTooLarge:      {http.StatusRequestEntityTooLarge, "the request body is over the proxy process's limit; upload a large Drive file with uploadType=resumable in smaller chunks, and link a large file in a message instead of attaching it", "deny"},
	refWorkspaceMail:              {http.StatusBadRequest, "the proxy process cannot read this message the way every recipient would, so the person cannot decide it; {what}", "deny"},
	refWorkspaceRootRefused:       {http.StatusForbidden, "Google refused the stored sign-in of credential {credential}: a changed Google password ends a sign-in with Gmail access, as does removing the app from the Google account, and a sign-in to an app in Testing ends after 7 days; ask the person to reconnect it with scro key replace {credential} --client FILE", "deny"},
	refNotWorkspaceCredential:     {http.StatusForbidden, "the matching credential does not fit this host: a Google Workspace host takes only a credential with the gate googleworkspace, google_oauth injections and a recorded Google account; ask the person to add the preset google-workspace again", "deny"},
	refSearchConsoleBearer:        {http.StatusUnauthorized, "this Google Search Console host takes only the placeholder of a google-search-console credential this token may use, as the bearer token; send the value of GOOGLE_SEARCH_CONSOLE_ACCESS_TOKEN", "deny"},
	refNotSearchConsoleCredential: {http.StatusForbidden, "the matching credential does not fit this host: searchconsole.googleapis.com takes only an ungated google-search-console credential with google_oauth injections; ask the person to add the preset google-search-console", "deny"},
	refAzureBearer:                {http.StatusForbidden, "this Azure host takes only a scro placeholder as the bearer token; run scro setup azure, which logs az in with the placeholder, and do not run az login yourself", "deny"},
	refAzureQueryAuth:             {http.StatusForbidden, "the URL carries a credential in its query (an access_token or a shared access signature); send the request without it, and the proxy process attaches the credential", "deny"},
	refAzureAuxiliary:             {http.StatusBadRequest, "the request carries bearer tokens for other tenants (x-ms-authorization-auxiliary), which the proxy process never forwards; send it without that header and work in one tenant at a time", "deny"},
	refAzureContentEncoding:       {http.StatusBadRequest, "Azure hosts take no request Content-Encoding through the proxy process; send the body unencoded", "deny"},
	refAzureQuery:                 {http.StatusBadRequest, "Azure hosts take through the proxy process api-version at most once and no ';' in the query; send the request in that form", "deny"},
	refAzureToken:                 {http.StatusForbidden, "the proxy process answers at login.microsoftonline.com only a service principal login (grant_type client_credentials) whose client secret is this machine's scro placeholder; run scro setup azure, and do not run az login yourself", "deny"},
	refAzureScope:                 {http.StatusBadRequest, "scro gives an Azure token only for Resource Manager and Key Vault; do not run az login, which cannot add another scope. Microsoft Graph commands such as az ad do not work through scro: name a principal by its object id, as in az role assignment create --assignee-object-id ID --assignee-principal-type ServicePrincipal", "deny"},
	refAzureRealSecret:            {http.StatusBadRequest, "the token request carries an Azure client secret that is not a scro placeholder, so a real client secret is on this machine; tell the person where it is, never its value, and run scro setup azure", "deny"},
	refAzureRootRefused:           {http.StatusForbidden, "Entra refused the stored client secret or certificate of {credential}: it may be expired or removed; ask the person to make a new one and run scro key replace {credential}", "deny"},
	refAzureExchange:              {http.StatusBadGateway, "the proxy process could not get an Azure access token; try again in a minute", "error"},
	refNotAzureCredential:         {http.StatusForbidden, "the matching credential does not fit this host: a host of the Azure host table takes only a credential with the gate azure and azure_oauth injections; ask the person to store the credential again", "deny"},
	refAzureUnnamedVault:          {http.StatusForbidden, "the credential {credential} does not name the Key Vault {vault}; ask the person to add it on the vault page, under Credentials, {credential}, Edit rules: the allow rule * {vault}.vault.azure.net/** and, under How the secret is sent, {vault}.vault.azure.net azure_oauth", "deny"},
	refAzureMintGuard:             {http.StatusForbidden, "the response held a credential in its member {member}, so the proxy process withheld it; read only the fields you need with az graph query, and to get a key call the resource's own operation that returns it, such as list keys, which asks the person", "deny"},
	refCloudflareHeader:           {http.StatusBadRequest, "the request carries a cf-*, tus-* or upload-* header the proxy process does not forward to Cloudflare; send the request without it", "deny"},
	refCloudflareR2Key:            {http.StatusBadRequest, "the request carries an R2 access key header (r2-access-key-id or r2-secret-access-key), a secret the proxy process never forwards; this route is not available through the proxy process", "deny"},
	refCloudflareContentEncoding:  {http.StatusBadRequest, "api.cloudflare.com takes a request Content-Encoding through the proxy process only on an R2 object upload; send the body unencoded", "deny"},
	refR2Credential:               {http.StatusForbidden, "the matching credential does not fit this host: an R2 S3 host takes only a credential with the gate cloudflare and sigv4 injections; ask the person to add the preset cloudflare-r2", "deny"},
	refR2Digest:                   {http.StatusBadRequest, "the body does not match the SHA-256 the request declares, so the proxy process ended the upload before R2 had all of it; send the part again with the SHA-256 of its bytes", "deny"},
	refR2BodyTooLarge:             {http.StatusRequestEntityTooLarge, "a body over the proxy process's limit goes to R2 only with a Content-Length and its SHA-256 in x-amz-content-sha256; set payload_signing_enabled = true under s3 in the AWS config, or upload in smaller parts", "deny"},
	refRailwayCredentials:         {http.StatusForbidden, "several Railway credentials match {route}, and the request picks none of them: the proxy process takes the one whose placeholder the request carries, a project token's in the project-access-token header and a workspace or account token's as the bearer, and for a request with neither header the one named RAILWAY_TOKEN, else the one named RAILWAY_API_TOKEN; the railway CLI sends RAILWAY_TOKEN in project-access-token when it is set, else RAILWAY_API_TOKEN as the bearer, so set RAILWAY_TOKEN to a project token's placeholder, or unset it and set RAILWAY_API_TOKEN to a workspace or account token's, and give a token the name of its kind with scro key names", "deny"},
	// The WebSocket handshake's refusals (docs/design/websocket.md §7). 429,
	// not 503, over a limit: the websockets library retries a 5xx.
	refSocketRoute:        {http.StatusForbidden, "no rule allows a WebSocket on {route}; ask the person whether the token should open WebSockets on this route", "deny"},
	refSocketHost:         {http.StatusForbidden, "the proxy process carries no WebSocket on this host or route; this WebSocket is not available through the proxy process", "deny"},
	refSocketGated:        {http.StatusForbidden, "the proxy process carries no WebSocket for a gated credential; this WebSocket is not available through the proxy process", "deny"},
	refSocketAsk:          {http.StatusForbidden, "the proxy process carries no WebSocket on a route that asks; this WebSocket is not available through the proxy process", "deny"},
	refSocketMalformed:    {http.StatusBadRequest, "not a WebSocket handshake the proxy process carries: {what}; check the client", "deny"},
	refSocketKeyPosition:  {http.StatusBadRequest, "send the key in the {header} header; the proxy process injects no key into a query string or Sec-WebSocket-Protocol", "deny"},
	refSocketBadAnswer:    {http.StatusBadGateway, "the provider's WebSocket answer was not one the proxy process carries: {what}; tell the person the message", "error"},
	refSocketTokenLimit:   {http.StatusTooManyRequests, "this machine token already has " + strconv.Itoa(maxSocketsPerToken) + " WebSockets open; close one, then open this one again", "deny"},
	refSocketProcessLimit: {http.StatusTooManyRequests, "the proxy process already carries " + strconv.Itoa(maxSockets) + " WebSockets; close one, or open this one again in a minute", "error"},
	refSocketChanged:      {http.StatusConflict, "the credential or its rules changed while this WebSocket opened; open it again", "deny"},
	// The SIP call check's refusal for a SIP transport; the other ways a
	// request on its route fails take sipCallReasons.
	refSIPCall: {http.StatusForbidden, "{route} asks for a phone call over SIP, which no rule allows; send transport.type \"webrtc\", or hand the step to the person", "deny"},
	// The E2B sandbox-create check's refusal for sensitive fields (iam,
	// network.rules, network.egressProxy) or an unreadable body.
	refE2BSandboxCreate: {http.StatusForbidden, "{route} sets workload identity, egress credential transforms or an egress proxy, which scro refuses; omit iam, network.rules and network.egressProxy, or hand the step to the person", "deny"},
	// The lifetime cap's refusal for a lifetime over the cap; the other
	// ways a request on a capped route fails take lifetimeCapReasons.
	refLifetimeCap: {http.StatusForbidden, "{route} asks for a client secret that lasts {n} s; scro allows at most {cap} s, so send {field} of {cap} or less", "deny"},
	// GitHub returned 403 with X-Accepted-GitHub-Permissions for a vaulted
	// token missing the endpoint's permission (or repository access).
	refGitHubTokenPermission: {http.StatusForbidden, "GitHub refused the vaulted token {credential} on {route} (needs {permissions}); ask the person to add that permission to the token at " + presets.GitHubTokenEditPage() + " (and check repository access), then send the request again", "allow"},
	// Anonymous public GitHub release asset download checks.
	refGitHubReleaseBody:     {http.StatusBadRequest, "anonymous GitHub release asset download must not carry a request body; send GET without a body", "deny"},
	refGitHubReleaseRedirect: {http.StatusForbidden, "anonymous GitHub release asset download requires an HTTPS 302 or 307 redirect to " + presets.ReleaseAssetsHost + "; check that the repository, release tag and asset are public, or use the GitHub API for private releases", "deny"},
}

// lifetimeCapReasons is the lifetime cap refusal's reason for each other way
// a request on a capped route fails (docs/design/websocket.md §8.1), with
// {route}, {field} and {cap} filled in. lifetimeCapQuery and lifetimeCapType
// are the two checks the proxy process makes before lifetimecap.Route.Check.
var lifetimeCapReasons = map[lifetimecap.Refusal]string{
	lifetimecap.RefContentEncoding: "{route} asks for a client secret in an encoded body, whose lifetime scro cannot read; send the body without a Content-Encoding",
	lifetimecap.RefNotObject:       "{route} asks for a client secret in a body that is not one JSON object in UTF-8; send one JSON object",
	lifetimecap.RefTooDeep:         "{route} asks for a client secret in a body nested deeper than " + strconv.Itoa(lifetimecap.MaxDepth) + " levels; send a body nested less deeply",
	lifetimecap.RefDuplicateKey:    "{route} asks for a client secret with a key twice on the path to {field}; send each key once",
	lifetimecap.RefKeySpelling:     "{route} asks for a client secret with another spelling of a key of {field}; spell it {field}",
	lifetimecap.RefNotWhole:        "{route} asks for a client secret whose {field} is not a whole number of seconds; send a whole number from 1 to {cap}",
	lifetimecap.RefTooShort:        "{route} asks for a client secret that lasts under 1 s; send {field} from 1 to {cap}",
	lifetimecap.RefTooLong:         "{route} asks for a client secret that lasts over {cap} s; scro allows at most {cap} s, so send {field} of {cap} or less",
	lifetimecap.RefMissing:         "{route} asks for a client secret without {field}, which then lasts as long as the provider sets; scro allows at most {cap} s, so set {field} to {cap} or less",
}

// sipCallReasons is the SIP call refusal's reason for each other way a
// request on a route of internal/sipcall fails, with {route} filled in.
// sipCallQuery and sipCallType are the two checks the proxy process makes
// before sipcall.Route.Check.
var sipCallReasons = map[sipcall.Refusal]string{
	sipcall.RefContentEncoding: "{route} asks for a call in an encoded body, whose transport scro cannot read; send the body without a Content-Encoding",
	sipcall.RefNotObject:       "{route} asks for a call in a body that is not one JSON object in UTF-8; send one JSON object",
	sipcall.RefTooDeep:         "{route} asks for a call in a body nested deeper than " + strconv.Itoa(bodyfield.MaxDepth) + " levels; send a body nested less deeply",
	sipcall.RefDuplicateKey:    "{route} asks for a call with a key twice on the path to transport.type; send each key once",
	sipcall.RefKeySpelling:     "{route} asks for a call with another spelling of a key of transport.type; spell it transport.type",
	sipcall.RefTransport:       "{route} asks for a call over a transport scro cannot tell from SIP, which may place a phone call; send transport.type \"webrtc\"",
}

const (
	sipCallQuery = "{route} asks for a call with a query string, where scro cannot read its transport; send every parameter in the JSON body"
	sipCallType  = "{route} asks for a call in a body that is not application/json, where scro cannot read its transport; send the body as application/json"
)

// e2bCreateReasons is the E2B sandbox-create check's refusal reason for each
// way a request on POST /sandboxes or POST /v2/sandboxes fails, with {route}
// filled in.
var e2bCreateReasons = map[e2b.Refusal]string{
	e2b.RefContentEncoding: "{route} sends an encoded body, whose sandbox options scro cannot inspect; send the body without a Content-Encoding",
	e2b.RefNotObject:       "{route} sends a body that is not one JSON object in UTF-8; send one JSON object",
	e2b.RefTooDeep:         "{route} sends a body nested deeper than " + strconv.Itoa(bodyfield.MaxDepth) + " levels; send a body nested less deeply",
	e2b.RefDuplicateKey:    "{route} sends a duplicate key on the path to iam or network; send each key once",
	e2b.RefKeySpelling:     "{route} sends another spelling of iam, network, network.rules or network.egressProxy; use the documented field names",
	e2b.RefIAM:             "{route} sets iam, which enables signed workload identity tokens for the sandbox; omit iam or hand the step to the person",
	e2b.RefNetwork:         "{route} sets network to a value other than a JSON object; send a network object without rules or egressProxy, or omit network",
	e2b.RefNetworkRules:    "{route} sets network.rules, which configures egress credential transforms for the sandbox; omit network.rules or hand the step to the person",
	e2b.RefEgressProxy:     "{route} sets network.egressProxy, which routes sandbox egress through a caller-picked SOCKS5 proxy; omit network.egressProxy or hand the step to the person",
}

const (
	e2bCreateQuery = "{route} carries a query string, where scro cannot inspect sandbox create options; send every parameter in the JSON body"
	e2bCreateType  = "{route} sends a body that is not application/json, where scro cannot inspect sandbox create options; send the body as application/json"
)

// denyNoteMessage is the deny rule refusal of route with the preset's note on
// the deny rule that matched: why it denies the route, what to do instead,
// and that the person can allow it.
func denyNoteMessage(route string, n presets.DenyNote) string {
	msg := "scro: no credential allows " + route + ": a deny rule matches: " + n.Why
	if n.Instead != "" {
		msg += "; " + n.Instead
	}
	return msg + ". The person can allow this route in Edit rules on the vault page."
}

const (
	lifetimeCapQuery = "{route} asks for a client secret with a query string, where scro cannot read its lifetime; send every parameter in the JSON body"
	lifetimeCapType  = "{route} asks for a client secret in a body that is not application/json, where scro cannot read its lifetime; send the body as application/json"
)

// socketClose is the close frame the proxy process sends when it ends a
// carried socket itself: a close code and a reason, which with "scro: "
// before it is at most 123 bytes (RFC 6455 §5.5) and holds the phrase the
// agent skill keys on for the refusal of the same event.
type socketClose struct {
	code   uint16
	reason string
}

// socketCloses is the close frame of each end of a carried socket that the
// proxy process makes (docs/design/websocket.md §6), beside the refusals
// whose phrases they share. {expires_at} and {until} are filled in as
// untilMessage fills them.
var socketCloses = map[socketCause]socketClose{
	causeVaultRestarted:    {wsframe.ClosePolicyViolation, "vault locked: scro restarted; run scro vault wait, then open the WebSocket again"},
	causeVaultWindowEnded:  {wsframe.ClosePolicyViolation, "vault locked: its unlock window ended; run scro vault wait, then open the WebSocket again"},
	causeVaultPersonLocked: {wsframe.ClosePolicyViolation, refusals[refVaultPersonLocked].reason},
	causeVaultLocked:       {wsframe.ClosePolicyViolation, refusals[refVaultLocked].reason},
	causeTokenExpired:      {wsframe.ClosePolicyViolation, refusals[refTokenExpired].reason},
	causeTokenInvalid:      {wsframe.ClosePolicyViolation, refusals[refTokenInvalid].reason},
	causeBlocked:           {wsframe.ClosePolicyViolation, refusals[refBlocked].reason},
	causeNotAllowed:        {wsframe.ClosePolicyViolation, "no credential allows this WebSocket now: no allow rule matches; ask the person whether the token should reach it"},
	causeDenyRule:          {wsframe.ClosePolicyViolation, "no credential allows this WebSocket now: a deny rule matches; it is not available through the proxy process"},
	causeChanged:           {wsframe.ClosePolicyViolation, "the credential or its rules changed after this WebSocket opened; open it again"},
	causeStopping:          {wsframe.CloseGoingAway, "the proxy process is restarting; run scro vault wait, then open the WebSocket again"},
	causeIdle:              {wsframe.CloseGoingAway, "no byte either way for " + strconv.Itoa(int(socketIdle/time.Minute)) + " minutes; open the WebSocket again when you need it"},
	causeProtocol:          {wsframe.CloseProtocolError, "the provider sent a WebSocket frame the proxy process does not carry; open the WebSocket again"},
}

// ephemeralRefusals is the refusal that replaces another on an ephemeral
// token's connection: the other says to wait, unlock or renew, and none of
// those brings an ephemeral token back.
var ephemeralRefusals = map[refusal]refusal{
	refVaultLocked:       refEphemeralLocked,
	refVaultRestarted:    refEphemeralLocked,
	refVaultWindowEnded:  refEphemeralLocked,
	refVaultPersonLocked: refEphemeralPersonLocked,
	refVaultReopened:     refEphemeralEnded,
	refTokenInvalid:      refEphemeralEnded,
	refTokenExpired:      refEphemeralEnded,
	refRestarting:        refEphemeralRestarting,
}

// ephemeralCloses is the close frame that replaces socketCloses' on an
// ephemeral token's socket, as ephemeralRefusals does a refusal.
var ephemeralCloses = map[socketCause]socketClose{
	causeVaultRestarted:    ephemeralLockClose,
	causeVaultWindowEnded:  ephemeralLockClose,
	causeVaultLocked:       ephemeralLockClose,
	causeVaultPersonLocked: {wsframe.ClosePolicyViolation, "vault locked: the person locked the vault; stop and tell the person; once unlocked, exchange a new JWT"},
	causeTokenExpired:      ephemeralEndClose,
	causeTokenInvalid:      ephemeralEndClose,
	causeStopping:          {wsframe.CloseGoingAway, "the proxy process is restarting; once the vault is unlocked, exchange a new JWT, then open the WebSocket again"},
}

var (
	ephemeralLockClose = socketClose{wsframe.ClosePolicyViolation, "vault locked; once it is unlocked, exchange a new JWT, then open the WebSocket again with the new token"}
	ephemeralEndClose  = socketClose{wsframe.ClosePolicyViolation, "this ephemeral token has ended; exchange a new JWT, then open the WebSocket again with the new token"}
)

// text is the close frame's reason for end: "scro: " and the reason, with the
// token's expiry or the block's end filled in.
func (c socketClose) text(end socketEnd) string {
	return "scro: " + fillTime(c.reason, end.at)
}

// cloudflareRefusal is the refusal for a cloudflare.Check result.
var cloudflareRefusal = map[cloudflare.Refusal]refusal{
	cloudflare.RefHeader:          refCloudflareHeader,
	cloudflare.RefR2Key:           refCloudflareR2Key,
	cloudflare.RefContentEncoding: refCloudflareContentEncoding,
}

// googleRefusal is the refusal for a gcp.Check result.
var googleRefusal = map[gcp.Refusal]refusal{
	gcp.RefQueryAuth:       refGoogleQueryAuth,
	gcp.RefGRPC:            refGoogleGRPC,
	gcp.RefContentEncoding: refGoogleContentEncoding,
	gcp.RefEncryptionKey:   refGoogleEncryptionKey,
	gcp.RefBearer:          refGoogleBearer,
	gcp.RefQuery:           refGoogleQuery,
}

// workspaceRefusal is the refusal for a workspace.CheckRoute result.
var workspaceRefusal = map[workspace.Route]refusal{
	workspace.RouteBatch:         refWorkspaceBatch,
	workspace.RouteLegacyToken:   refWorkspaceLegacyToken,
	workspace.RouteDriveV2:       refWorkspaceDriveV2,
	workspace.RouteResumableMail: refWorkspaceResumableMail,
}

// azureRefusal is the refusal for an azure.Check result.
var azureRefusal = map[azure.Refusal]refusal{
	azure.RefAuxiliary:       refAzureAuxiliary,
	azure.RefQueryAuth:       refAzureQueryAuth,
	azure.RefContentEncoding: refAzureContentEncoding,
	azure.RefQuery:           refAzureQuery,
}

// azureOAuthCode is the OAuth error code of a refusal on Entra's token host,
// for those that have one of their own.
var azureOAuthCode = map[refusal]string{
	refAzureScope:      azure.OAuthInvalidScope,
	refAzureRealSecret: azure.OAuthInvalidClient,
}

// awsProtocolRESTReason is refAWSProtocol's message for REST-JSON and REST-XML
// hosts, whose URL path selects the resource and operation.
const awsProtocolRESTReason = "the request uses an AWS wire protocol or header scro does not support (such as Smithy RPC v2 CBOR, smithy-protocol, or x-amz-target); send the request to its REST operation path using the service's standard protocol without CBOR headers"

// awsProtocolMessage returns the protocol-aware message for refAWSProtocol so
// RPC protocols advise / while REST protocols advise keeping the REST
// operation path.
func awsProtocolMessage(row sigv4.Row) string {
	switch row.Protocol {
	case sigv4.ProtocolRestJSON, sigv4.ProtocolRestXML:
		return "scro: " + awsProtocolRESTReason
	default:
		return refAWSProtocol.message(nil)
	}
}

const (
	awsInvalidAcceptReason      = "the Accept header is not valid RFC 9110 media-range syntax (each entry must match type/subtype with optional valid parameters); send valid media ranges without comments or malformed parameters"
	awsInvalidContentTypeReason = "the Content-Type header must be a single valid RFC 9110 media type (type/subtype with optional valid parameters, not empty or a comma-separated list); send a single valid Content-Type"
)

// awsInvalidMediaTypeMessage returns guidance specific to malformed, empty, or
// multi-value Accept / Content-Type headers instead of CBOR removal advice.
func awsInvalidMediaTypeMessage(lowerName string) string {
	if lowerName == "content-type" {
		return "scro: " + awsInvalidContentTypeReason
	}
	return "scro: " + awsInvalidAcceptReason
}

// awsRefusal is the refusal for a sigv4.Check result.
var awsRefusal = map[sigv4.Refusal]refusal{
	sigv4.RefuseQueryAuth:           refQueryAuth,
	sigv4.RefuseAWSChunked:          refAWSChunked,
	sigv4.RefuseContentEncoding:     refContentEncoding,
	sigv4.RefuseUndeclaredHeader:    refUndeclaredHeader,
	sigv4.RefuseReservedBucket:      refReservedBucket,
	sigv4.RefuseQueryString:         refQueryString,
	sigv4.RefuseNoCanonicalForm:     refNoCanonicalForm,
	sigv4.RefuseHeaderName:          refHeaderName,
	sigv4.RefuseRangeOrConditional:  refRangeOrConditional,
	sigv4.RefuseUnsupportedProtocol: refAWSProtocol,
}

// message is the agent-facing text of kind for req: "scro: " and the
// reason, with {route} filled from req's method and path without query.
func (kind refusal) message(req *http.Request) string {
	reason := refusals[kind].reason
	route := "this request"
	if req != nil {
		route = req.Method + " " + pathOnly(req.RequestURI)
	}
	return "scro: " + strings.ReplaceAll(reason, "{route}", route)
}

// messageWith is message with the other values of kind's reason, such as
// {what}, filled in from old, new pairs.
func (kind refusal) messageWith(req *http.Request, oldnew ...string) string {
	return strings.NewReplacer(oldnew...).Replace(kind.message(req))
}

// expiredPrefix starts expiredMessage.
var expiredPrefix, _, _ = strings.Cut(refTokenExpired.message(nil), "{expires_at}")

// expiryLayout writes a token's expiry in UTC to the minute.
const expiryLayout = "2006-01-02 15:04 UTC"

// expiredMessage is the refusal of a token whose agent id and secret match
// but which expired at at, on the CONNECT's 407 and on a terminated
// connection (C179): the time in UTC to the minute and the next step. Only
// whoever holds the secret reads it.
func expiredMessage(at time.Time) string {
	return untilMessage(refTokenExpired, at)
}

// untilMessage is the message of kind, whose reason names a time, with at
// filled in: a token's expiry or the end of a block.
func untilMessage(kind refusal, at time.Time) string {
	return fillTime(kind.message(nil), at)
}

// fillTime fills the time a refusal's reason names, in UTC to the minute: a
// token's expiry, which has passed, to the minute it fell in; the end of a
// block rounded up, so an agent that retries at the time it read is past it.
func fillTime(reason string, at time.Time) string {
	until := at.Truncate(time.Minute)
	if until.Before(at) {
		until = until.Add(time.Minute)
	}
	return strings.NewReplacer("{expires_at}", at.UTC().Format(expiryLayout), "{until}", until.UTC().Format(expiryLayout)).Replace(reason)
}

// writeRefusal counts kind and writes it.
func (p *Proxy) writeRefusal(bw *bufio.Writer, req *http.Request, kind refusal, msg string, s *session) {
	p.cfg.Counters.Refusal(refusalKinds[kind])
	writeRefusal(bw, req, kind, msg, s)
}

// writeRefusal writes kind as JSON, {"message": …} with its status, or, for a
// POST to /graphql, status 200 with {"errors": [{"message": …}]} so gh shows
// it (D115, as D111 for a gate's deny). A git smart HTTP route gets
// text/plain, which git prints as "remote:" lines (D123). An intake route on
// the agent host and any route of ssh.scro.agent get
// {"error": …, "message": …}, as their own refusals (docs/intake.md §3). On a host of the sigv4 host table the refusal takes
// the error shape of its row's protocol, so the AWS SDK prints it. On a host
// of the Google host table and on a Google Workspace host it takes Google's error shape with the reason
// SCRO_DENIED, and on Google's token host OAuth's error shape, which
// google-auth reads (docs/design/google-cloud.md §2.3, §3).
// On a host of the Azure host table it takes Azure's error shape with the code
// azure.CodeDenied, and on Entra's token host OAuth's error shape.
// On api.cloudflare.com it takes Cloudflare's v4 error envelope with the
// code cloudflare.CodeDenied, which Wrangler and cf print
// (docs/design/cloudflare.md §7.4), and on an R2 S3 host S3's error shape.
// On backboard.railway.com it takes, on
// railway up's upload, status 400 and {"message": …}, the one refusal there
// whose message the Railway CLI prints, and on any other route GraphQL's
// error envelope with the code railway.CodeDenied and the refusal's status
// (docs/design/railway.md §7.2). On a host of the gate fly it takes the
// shape flyctl prints on the route (fly.RefusalBody): GraphQL's envelope with
// status 200, which flyctl's GraphQL client alone reads, flaps' errorResponse
// or the registry's error envelope with the refusal's status
// (docs/design/fly.md §5.3). On a host of the gate slack it takes the Web
// API's error shape, with status 200 on slack.com and the refusal's status on
// files.slack.com (slack.RefusalBody). On api.polar.sh it takes Polar's error
// shape with the refusal's status (polar.RefusalBody). On a host of the gate ssbroker it
// takes the broker's error shape (ssbroker.RefusalBody). On
// registry.npmjs.org it adds the member npm prints (npm.RefusalBody). s is the connection the request came on.
func writeRefusal(bw *bufio.Writer, req *http.Request, kind refusal, msg string, s *session) error {
	status := refusals[kind].status
	if s.fly {
		path := ""
		if req != nil {
			path = pathOnly(req.RequestURI)
		}
		code, body := fly.RefusalBody(fly.SurfaceOf(s.name, path), status, msg)
		return writeSimple(bw, req, code, "application/json", body, true)
	}
	if s.hetzner {
		code, body := hetzner.RefusalBody(status, msg)
		return writeSimple(bw, req, code, "application/json", body, true)
	}
	if s.ssbroker {
		code, body := ssbroker.RefusalBody(status, msg)
		return writeSimple(bw, req, code, "application/json", body, true)
	}
	if s.slack {
		code, body := slack.RefusalBody(s.name, status, msg)
		return writeSimple(bw, req, code, "application/json", body, true)
	}
	if s.polar {
		if kind == refUpstreamFailed && req != nil && req.Method != http.MethodGet && req.Method != http.MethodHead {
			status, msg = polar.LostStatus, polar.LostAnswer(pathOnly(req.RequestURI))
		}
		code, body := polar.RefusalBody(status, msg)
		return writeSimple(bw, req, code, "application/json", body, true)
	}
	if s.mcp {
		code, body := mcp.RefusalBody(status, msg)
		return writeSimple(bw, req, code, "application/json", body, true)
	}
	if s.railway {
		if req != nil && railway.UpRoute(req.Method, pathOnly(req.RequestURI)) {
			return writeSimple(bw, req, http.StatusBadRequest, "application/json", railway.UpErrorBody(msg), true)
		}
		return writeSimple(bw, req, status, "application/json", railway.ErrorBody(railway.CodeDenied, msg, ""), true)
	}
	if s.cloudflare {
		return writeSimple(bw, req, status, "application/json", cloudflare.ErrorBody(cloudflare.CodeDenied, msg, ""), true)
	}
	if s.r2 != nil {
		contentType, body := awsErrorBody(*s.r2, status, msg)
		return writeSimple(bw, req, status, contentType, body, true)
	}
	if s.npm {
		return writeSimple(bw, req, status, "application/json", npm.RefusalBody(msg), true)
	}
	if s.googleToken {
		return writeSimple(bw, req, status, "application/json", gcp.OAuthError(status, msg), true)
	}
	if s.gcp != nil || s.workspace || s.searchConsole || s.unlistedGoogle {
		return writeSimple(bw, req, status, "application/json", gcp.ErrorBody(status, gcp.StatusName(status), "SCRO_DENIED", msg, nil), true)
	}
	if s.azureToken {
		return writeSimple(bw, req, status, "application/json", azure.OAuthError(status, azureOAuthCode[kind], msg), true)
	}
	if s.azure != nil {
		return writeSimple(bw, req, status, "application/json", azure.ErrorBody(azure.CodeDenied, msg), true)
	}
	if s.aws != nil {
		contentType, body := awsErrorBody(*s.aws, status, msg)
		return writeSimple(bw, req, status, contentType, body, true)
	}
	if s.route == routeSSH || s.route == routeAgent && req != nil && isProxyRoute(req.RequestURI) {
		body, _ := json.Marshal(map[string]string{"error": kind.code(), "message": msg})
		return writeSimple(bw, req, status, "application/json", append(body, '\n'), true)
	}
	if req != nil && gitRoute(pathOnly(req.RequestURI)) {
		return writeSimple(bw, req, status, "text/plain; charset=utf-8", []byte(msg+"\n"), true)
	}
	var body []byte
	if req != nil && req.Method == http.MethodPost && pathOnly(req.RequestURI) == "/graphql" {
		status = http.StatusOK
		body, _ = json.Marshal(map[string]any{"errors": []map[string]string{{"message": msg}}})
	} else {
		body, _ = json.Marshal(map[string]string{"message": msg})
	}
	return writeSimple(bw, req, status, "application/json", append(body, '\n'), true)
}

// awsErrorBody is a refusal with status and message in the error shape of
// row's protocol (docs/seam.md §1, "AWS deny shapes"), with no RequestId: the
// proxy process's own refusals carry none. The code is AccessDenied or
// AccessDeniedException for a 4xx, ServiceUnavailable or
// ServiceUnavailableException for a 5xx, which the SDK retries.
func awsErrorBody(row sigv4.Row, status int, msg string) (contentType string, body []byte) {
	code, typ := "AccessDenied", "Sender"
	if status >= 500 {
		code, typ = "ServiceUnavailable", "Receiver"
	}
	switch row.Protocol {
	case sigv4.ProtocolQuery:
		return "text/xml", []byte(`<ErrorResponse xmlns="` + row.XMLNamespace + `"><Error><Type>` + typ + `</Type><Code>` + code +
			`</Code><Message>` + xmlText(msg) + `</Message></Error></ErrorResponse>`)
	case sigv4.ProtocolEC2:
		return "text/xml", []byte(`<Response><Errors><Error><Code>` + code +
			`</Code><Message>` + xmlText(msg) + `</Message></Error></Errors></Response>`)
	case sigv4.ProtocolRestXML:
		return "application/xml", []byte(`<Error><Code>` + code + `</Code><Message>` + xmlText(msg) + `</Message></Error>`)
	}
	contentType = "application/json"
	if row.Protocol == sigv4.ProtocolJSON {
		contentType = "application/x-amz-json-" + row.JSONVersion
	}
	body, _ = json.Marshal(map[string]string{"__type": code + "Exception", "message": msg})
	return contentType, body
}

// xmlText escapes &, < and > as the AWS deny shapes do, and nothing else.
func xmlText(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// code is kind's error code on an intake route.
func (kind refusal) code() string {
	switch kind {
	case refVaultLocked, refVaultRestarted, refVaultWindowEnded, refVaultPersonLocked, refEphemeralLocked, refEphemeralPersonLocked:
		return "vault_locked"
	case refTokenInvalid, refTokenExpired, refEphemeralEnded:
		return "token_invalid"
	case refBodyTooLarge, refWorkspaceBodyTooLarge, refR2BodyTooLarge:
		return "too_large"
	}
	switch status := refusals[kind].status; {
	case status == http.StatusBadRequest:
		return "bad_request"
	case status >= 500:
		return "unavailable"
	default:
		return strings.ReplaceAll(strings.ToLower(http.StatusText(status)), " ", "_")
	}
}

// gitRoute reports whether path is a git smart HTTP endpoint.
func gitRoute(path string) bool {
	return strings.HasSuffix(path, "/info/refs") || strings.HasSuffix(path, "/git-upload-pack") || strings.HasSuffix(path, "/git-receive-pack")
}
