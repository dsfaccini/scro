- C-token-lasts-ttl [jwt] An ephemeral token lasts the `ttl_s` its trust was signed with, also past its JWT's `exp`; an expired JWT still cannot sign in — a job can wait for an approval or run past GitHub's 5 minutes without a longer-lived capability token stored at GitHub, and the trust shows the lifetime its tokens get. Partly supersedes C550.

The product owner chose this over C550's cap at the JWT's `exp`. GitHub's JWT
lasts 300 s, Claude Tag's 600 s and a Managed Agents grant at most 45 s, so for
these the cap always won over the 900 s the form suggests. What it costs: the
token is a bearer token bound to no address, so a copy that leaks out of a job
works for up to `ttl_s` (the vault page's form takes at most 1 h) instead of 5
minutes. A lock, a restart, a trust edit or removal, and the workload's own
`DELETE /v1/oidc/exchange` still end it at once. An exchange refuses a JWT past
its `exp`, without the 60 s clock skew the verifier allows, since that skew
would let an expired JWT mint a token of full length. The form's hint about the
JWT's expiry goes with the cap.
