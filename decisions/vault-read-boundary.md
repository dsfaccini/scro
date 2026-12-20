- C-vault-read-boundary [vault] Require vault read authorization for approval details, request records and state-dependent reads — shared hand-off links can name the request while the vault controls access to its contents. Partly supersedes C302.

Keep setup, unlock and sign-in bootstrap available on the vault listener. A
read tap resumes the same hand-off on the vault origin. A gate app session
has its own cookie. The approval tap still signs the reviewed change, and
the gate and proxy recheck their action conditions.

A configured private approval range admits direct TLS peers for approval
links.

Gate reads use the passkey list verified during unlock. A read cookie binds
the public key as well as its credential ID. Browsers sign in again when
upgrading from the earlier cookie format.
