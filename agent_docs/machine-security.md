# Machine security and token forwarder

Machine security in scro rests on two local walls plus forwarder-minted
session groups (C-hardware-machine-identity). Terms are defined in
`GLOSSARY.md`.

## Default machine installation

Treat the token forwarder with 1-tap key enrollment as the default machine
setup path in code, CLI guidance, and docs:

- Default command:
  `sudo scro setup forwarder --enroll --user NAME --vault URL` (or
  `--proxy HOST:PORT --ca-sha256 HEX` for a machine that reaches only the
  proxy listener on `:8080`, plus optional `--agent ID` and
  `--replace TOKEN_ID`). It opens a `machine_offer` verified by an 8-digit
  code and completes with one passkey tap on the vault page.
- Fallback command: `scro setup env --connect` for containers and machines
  without root or admin access. Keep this path working for bearer tokens that
  have no machine key (`key_tier` absent).

## Non-negotiable invariants

- Keep the two walls separate:
  - Wall 1 (OS user isolation): the token forwarder runs as its own OS user
    (`_scro` on macOS, `scro` on Linux) and holds the machine token
    (`scro_…`) and machine key. Agent env files hold only a loopback
    forwarder secret (`scrofw_…`) and `scro-*` placeholders.
  - Wall 2 (machine key binding): the token forwarder binds each enrolled
    machine token to a P-256 machine key (`key_tier`) and signs every
    upstream TLS 1.3 `CONNECT` with `Scro-Key-Proof` over the RFC 8446 §7.5
    exported keying material (`EXPORTER-scro-connect-v1`). Missing or invalid
    proofs fail closed with `407`.
- Describe `key_tier` honestly in code, UI copy, and docs:
  - `secure_enclave`: non-exportable macOS Secure Enclave P-256 key via the
    bundled root-owned `libscro_se.dylib` CryptoKit bridge.
  - `tpm2`: non-exportable Linux TPM 2.0 P-256 signing key sealed under the
    Owner hierarchy SRK via `/dev/tpmrm0`.
  - `forwarder`: OS-isolated software P-256 key held by `_scro`/`scro` when
    no hardware module is available.
  - Never describe `key_tier` as vendor-attested. The proxy process records
    the tier reported at enrollment under the token record MAC; proof of
    possession proves key control, not remote hardware attestation.
- Keep IP source CIDRs off enrolled machine tokens: hardware-bound and
  forwarder-bound tokens use `source_cidrs: []` and refuse `bind_first_use`,
  because per-CONNECT key proof replaces IP binding on roaming laptops and
  behind L4 TCP proxies.
- Keep local session attenuation monotonic:
  - `scro session {init,fork,spawn,list,end}` and
    `scro run {--session,--isolated,--only,--no-credentials,--ttl}` mint
    in-memory loopback session secrets (`scrofw_s_…`) in the token forwarder.
  - Subsessions may only narrow `allowed_credential_ids` (down to the empty
    set `set:` via `--no-credentials`) and shorten `expires_at`. Never widen
    an inherited `scrofw_s_…` back to the base env file in nested `scro run`
    or env-file wrapper commands.
  - Forking from a member-scoped session retains its `m_<member>` suffix so a
    blocked member cannot mint a sibling identity. Isolated children get a
    new group (`fw:<token_id>:g_<new_group>`) and carry signed
    `ancestor_suffixes` so ancestor blocks still stop them while parent group
    grants never leak to them.
  - Every forwarder session request is refused `403 subsession_forbidden` on
    `/v1/intake/*` and non-GET `/v1/credential-*` on the agent host.
- State the local session isolation boundary accurately: session groups
  (`fw:<token_id>:g_<group>[/m_<member>]`) are cooperative within one OS
  user and kernel-enforced across separate OS users or containers.
- Preserve group grant and group block semantics: a `group grant` scopes
  `grants.group_id` to `fw:<token_id>:g_<group>` (or a cloud-job run
  `jwt:<trust_id>:<key>`). Blocking `fw:<token_id>:g_<group>/*` stops every
  member and isolated descendant of that group and revokes that group's
  grants without touching sibling groups.

## Authoritative sources

Read the source directly before changing wire formats, protocols, or tests:

- Product boundaries: `proxy/PRODUCT.md` ("Machine", "Machine token")
- Design and wire format: `docs/design/hardware-machine-identity.md`
- Token forwarder design: `docs/design/token-forwarder.md`
- Decision record: `decisions/hardware-machine-identity.md`
- Formal model: `verification/tla/ScopeAuthority.tla`
