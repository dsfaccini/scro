- C-shared-google-token-host [proxy] The gates `gcp` and `googleworkspace` share `oauth2.googleapis.com`, and nothing else: each placeholder works only on its own gate's hosts — one machine can use both, and a cloud credential never reaches a mailbox.

The proxy process answers the token endpoint itself with the placeholder the
client sent, so the answer decides nothing. On an API host the bearer
placeholder must belong to a credential of that host's gate.

The two presets share no name on the machine either: `google-workspace` uses
`GOOGLE_WORKSPACE_CLI_TOKEN`, `GOG_ACCESS_TOKEN` and
`~/.config/scro/google-workspace.json`, never the ADC file.
