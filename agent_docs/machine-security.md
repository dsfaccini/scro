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
- Keep opt-in local command confinement fail-closed and honest
  (C-local-confinement):
  - Saved per machine/login in `~/.config/scro/confinement.json` (mode `0600`,
    default `none` when missing; symlinks, group/world-writable modes, wrong
    UID, invalid JSON, or unknown schema fields fail closed). Selectable via
    `sudo scro setup forwarder --confinement`, `scro forwarder confinement set`,
    or `scro run --confinement`.
  - On macOS (`darwin-seatbelt`), the forwarder reserves a dual-stack loopback
    session lease port (`49100..49199` by default, configurable with
    `--lease-pool`) before returning `201`. Lease ports refuse non-`CONNECT` and
    `X-Scro-Forwarder-Control` requests with `403`, accept `CONNECT` only for
    their mapped active session secret at the current record generation, and
    destroy active sockets and close TCP listeners before returning the port to
    the free pool. Seatbelt denies the management port, sibling pool ports,
    other configured forwarder ports, `~/.config/scro` (keeping public CA files
    readable), and writes to high-value persistence targets and `.git/hooks`.
  - On Linux (`linux-bwrap`), `bwrap` runs in shared-loopback compatibility
    mode with private user/PID namespaces, fresh `/proc`, `--tmpfs /tmp`,
    read-only temp `HOME` when under `/tmp/`, writable checkout/common gitdir
    (keeping `HOME` read-only when `cwd === HOME`), read-only overlays for
    hooks and dotfiles, and trailing `--tmpfs ~/.config/scro` with read-only
    public CA re-binds.
  - Parent `scro run` parses the env file in memory, atomically builds
    `~/.config/scro/ca-bundle.pem` (`0644`), strips root secrets and
    multiplexer/agent socket vars, and passes no open fd 3 or `/bin/sh` wrapper
    to the sandboxed child.
    After `scro setup ssh` it then sets `SSH_AUTH_SOCK` and `SCRO_SSH_AUTH_SOCK`
    to an SSH agent of that session alone.
    Nested runs inside an active sandbox reuse only the inherited session URL
    and refuse `--confinement=none` and scope-changing flags.
  - Seatbelt denies `~/.config/scro/ssh`, the folder of the machine's SSH agent,
    and bwrap hides it. Both keep `~/.config/scro/ssh_config` readable.
  - Boundary statement: confinement hardens individual commands against local
    scro credential reads, accidental lateral session use, and common dotfile
    or hook persistence. It is not mutual hostile-tenant isolation across
    processes sharing one OS login, and Linux v1 shares host loopback.

- Keep SSH in a whole-agent sandbox behind scro (C-ssh-keys):
  - The session's SSH agent runs outside the sandbox. Only its socket, the
    session's SSH config and the SSH targets' host keys are inside.
  - The session's SSH config goes out through `scro ssh dial` and the session's
    forwarder URL. Never open a direct route to port 22 or mount the person's
    `~/.ssh`.

- Keep scro's SSH agent a carrier, never a holder (C-ssh-keys):
  - It runs as the agents' own OS user. It holds no private key and no approval;
    it passes each login to the proxy process, which alone decides and signs.
  - Everything it reports about the caller, such as `peer_hint` and
    `dial_host`, is unverified. Use it to refuse or to display, never to allow.

## Authoritative sources

Read the source directly before changing wire formats, protocols, or tests:

- Product boundaries: `proxy/PRODUCT.md` ("Machine", "Machine token")
- Design and wire format: `docs/design/hardware-machine-identity.md`
- Token forwarder design: `docs/design/token-forwarder.md`
- Decision record: `decisions/hardware-machine-identity.md`
- Formal model: `verification/tla/ScopeAuthority.tla`
- Breach-canary model and decision: `verification/tla/CanaryResponse.tla`, `decisions/breach-canaries.md` (opt-in `--canaries`, `alert` default, zero `scro doctor` oracle so agent-UID processes cannot enumerate decoys)
