- C-agent-update-notice [deploy] Serve a versioned agent update notice at the installed agent endpoint from before a planned service stop until the selected services and route answer — let agents wait and then retry their work.

The listener sends a 503 with `Retry-After`. It uses pre-issued TLS leaves
for the installed proxy identities and `scro.agent`. It refuses other
CONNECT targets before any inner TLS session. The route follows the
installed Docker port bindings and forwarding policy. Caddy serves the
browser hosts independently.
