- C-settings-digest-complete [attestation] `settings_sha256` covers every validated tenant setting, `tenant_incarnation` included, except the schema version, which is pinned to `1` — so a verifier that pins the digest detects a swap of any one setting, such as a rollback to an earlier incarnation of the same tenant.

`TestSettingsSHA256CoversEverySetting` in `image/internal/config/config_test.go` changes each setting in turn, and fails when the digest stays the same or a new setting has no case. `gate/apps/cli/attestation.md` lists the canonical fields.
