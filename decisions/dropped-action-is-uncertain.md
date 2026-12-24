- C-dropped-action-is-uncertain [vault] When the connection closes after the ingress fence sent an action, the fence answers `502 fence_upstream_closed` and the vault page says No answer, never Not done — so the person checks before they repeat a signed action that may have landed.

`503 fence_admission_blocked` promises that an action was not sent. The fence
counts writes on the attested connection to tell the two apart. A read, a
challenge request and a relay `begin` keep the 503, because each is safe to
repeat. The page offers no Retry for the 502. A ceremony keeps Start again,
which reads the current state and asks for a new tap.

Test: `TestUpstreamDropAfterForwardIsUncertain`.
