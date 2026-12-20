- C-recheck-before-attach [proxy] The proxy process checks the token, the window and the credential again before it attaches the credential, right before the request goes upstream, and while a streamed body arrives; a client that sends nothing of a body for 2 minutes gets `408` — a revoke, an expiry, a lock or a removed credential must also end the requests already under way.

`attachFault` in `proxy/internal/proxy/recheck.go`
runs before `Vault.OpenSecret`, on the first write to the upstream connection
after its TLS handshake (`checkAtSend`), and on a stream route's body every
second (`streamRecheck`) and at its end. It refuses as a new request would be
refused; a credential whose record changed gets `refCredentialChanged`, unless
only its folder or label did.

`Proxy.WindowClosed`, from `Vault.OnClose`, makes a lock and an unlock fail the
requests in between, as C49 says. It cancels each call the gate holds, so the
gate spends no approval on a request the closed window ended.

The agent host's routes check the token again once the body arrived. `idleBody`
ends a body that sends nothing for `bodyIdle`; a slow upload goes on. A
WebSocket's own checks (C533) run before its handshake goes out too. Tests:
`recheck_test.go`.
