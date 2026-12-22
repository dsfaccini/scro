- C-google-names-the-grant [proxy] The proxy process reads a `google-workspace` credential's account and scopes from Google when it stores the credential, never from the offer alone — the person signs what Google granted, not what a machine claims.

The offer carries both, so the vault page can show them before the tap. The
store is refused when Google's answer differs, when it names no verified email
address, or when the scopes hold `cloud-platform`. The record MAC covers the
result (`google_grant`), and a replacement must be of the same account.
