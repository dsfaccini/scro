- C-unverified-jwt-one-answer [jwt] A JWT whose signature no stored trust vouches for gets one answer, and the request log has the reason; `vault_locked` and the refusals after the signature stay specific — the answers must not tell a caller nobody vouches for which issuers and trusts the vault holds, and must tell a real workload what to do.

`exchangeRefusal` in
`proxy/internal/proxy/exchange.go` gives `jwttrust.CodeUnverified` and
`jwttrust.CodeJWKSUnavailable` the one answer. `vault_locked` stays, since the
vault listener's `GET /v1/status` says it to anyone. The answer tells the
workload to wait a minute first, for an issuer whose JWKS is down. Test:
`TestUnverifiedJWTGetsOneAnswer`.

Two things stay visible:

- Anyone with a GitHub account can get a JWT that GitHub signed, so they can
  still tell whether the vault trusts GitHub Actions.
- How long the answer takes can still show a configured issuer, since the proxy
  process may fetch its keys.
