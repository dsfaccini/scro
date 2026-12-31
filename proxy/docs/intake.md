# Intake contract

Status: the proxy process's half is built (C25): the intake in memory,
`intake.open` and `intake.cancel`, the agent host routes, the vault listener
read, the seal, and the vault page's "Import from a machine". `scro key import`
in `gate/apps/cli` is the other half. Phase 4 step 3
(`docs/design/ui-merge.md`, C6, `gate/docs/design/scro.md` §11). It fixes
what the vault page, the proxy
process and `scro key import` exchange. The proxy PM owns this file; the gate PM,
who builds `scro key import` in `gate/apps/cli`, signs off each change. Terms are
in `../GLOSSARY.md`.

## Lifecycle

An intake is in proxy process memory only, never in `state.json`. Its states
are `open`, `uploaded`, `sealed` and `closed`, and a transition function
refuses every other move:

| From | Event | To |
|---|---|---|
| — | `intake.open` commits | `open` |
| `open` | the first valid upload | `uploaded` |
| `uploaded` | a `credential.put_many` naming it commits | `sealed` |
| any but `closed` | 10 min since open, `intake.cancel`, five wrong codes, lock, restart | `closed` |

`sealed` stays readable until the intake closes, and reading it changes
nothing, so a result lost in transit can be read again. One seal per intake: a
second `put_many` naming a `sealed` intake is refused.

At most one intake is open at a time. A second `intake.open` while one is not
`closed` gets `409 intake_open`.

## 1. `intake.open`, on the vault page

- A change, so it takes an assertion over its own challenge (`docs/formats.md`)
  and needs an unlocked vault. Either passkey kind may sign it.
- Members: `kind` `"intake.open"`, `public_key`, the page's one-time HPKE
  public key: an uncompressed P-256 point (65 bytes), base64url without
  padding.
- The page makes the key pair with WebCrypto, with the private key not
  extractable. The private key never leaves the page; a reload loses it, and
  the person opens a new intake.
- The answer: `{intake_id, code, expires_at}`.
  - `intake_id` is base64url of 16 random bytes.
  - `code` is 10 characters of Crockford base32 (50 bits), shown on the page
    as two groups of five. It is the setup code's pattern (proxy D49): valid
    10 min, closed after five wrong codes in all.
- `intake.cancel` (members `kind`, `intake_id`) closes an intake. It takes an
  assertion too: an unauthenticated cancel would be a denial of service (proxy
  D7).

## 2. HPKE

RFC 9180 base mode: KEM DHKEM(P-256, HKDF-SHA256) `0x0010`, KDF HKDF-SHA256
`0x0001`, AEAD AES-256-GCM `0x0002`, one message.

- `info` = `"cram/v1/intake"` ‖ `0x0A` ‖ `intake_id` (its base64url text), so
  a ciphertext opens only for the intake it was made for. `aad` is empty.
- The vault page and `scro key import` build it from WebCrypto (ECDH P-256,
  HMAC-SHA256 for HKDF's labeled steps, AES-GCM); D71 holds on the page.
  WebCrypto refuses an empty HMAC key, so the empty salt of `eae_prk`,
  `psk_id_hash` and `info_hash` goes in as 32 zero bytes, RFC 5869's default.
- Vectors: `docs/testdata/intake.json`. `rfc9180` and each of `cases` give
  both key pairs with the `ikm` DeriveKeyPair takes, and every key schedule
  intermediate; a refusal gives the recipient key pair, `info`, `enc` and the
  ciphertext.
  - `rfc9180` is RFC 9180's own vector for this suite, mode base, its
    `encryptions[0]`: the one such entry in the file the RFC cites as
    [TestVectors], `test-vectors.json` at `cfrg/draft-irtf-cfrg-hpke` commit
    `5f503c564da00b0687b3de75f1dfbdfc4079ad31`. Appendix A prints no
    AES-256-GCM suite on P-256.
  - `cases` open and pass the plaintext checks: one per source kind, one at
    each bound, one with the same `name` twice, one with control characters
    in `value`.
  - `refusals` must be refused, as `refused_by` says: by HPKE (a wrong `info`,
    a flipped ciphertext byte, a flipped `enc` byte) or by the plaintext
    checks.
  - `internal/intake/vectors_test.go` generates the file from Go's standard
    library and checks every case with `crypto/hpke`; regenerate with
    `go test ./internal/intake -run TestIntakeVectors -update`.
    `intake.ParsePlaintext` holds the plaintext checks.

The plaintext is strict JSON, under the canonical-action parser's rules
(`docs/formats.md`) and with exactly these members:

```
{"entries": [{"index": 0, "source": "~/project/.env", "name": "OPENAI_API_KEY", "value": "…"}, …]}
```

- The whole plaintext is at most 65 520 bytes, so its ciphertext, with
  AES-GCM's 16-byte tag, fits the 64 KiB upload (§3). `scro key import` splits
  nothing: when its entries would pass the cap, it uploads none and says how
  many entries to leave for a second intake.
- 1 to 64 entries. Each `index` is its entry's position, 0 up (C23).
- `source`, `name` and `value` are each at least 1 byte; `source` at most
  512 bytes, `name` at most 128, `value` at most 8 KiB. Bounds count UTF-8
  bytes of the decoded string, not UTF-16 code units.
- `source` and `name` contain no C0 control character (U+0000 to U+001F) and
  no DEL (U+007F). `value` may contain any character but U+0000.
- Two entries may have the same `name`, such as `OPENAI_API_KEY` in two
  `.env` files: their sources tell them apart, and the page reviews each.
- `source` names where the CLI found the value, as the person would write the
  path, with `~` for the home directory. Sources: `.env` files, the
  profiles of the AWS shared credentials and config files, where botocore
  reads them (`AWS_SHARED_CREDENTIALS_FILE` and `AWS_CONFIG_FILE`, else
  `~/.aws/credentials` and `~/.aws/config`; C60), the `gh` token, and the
  package registries' logins below.
- **AWS profiles:** one entry per key, named `[name] aws_access_key_id` and
  so on; the page joins a profile's two keys into one credential from the
  preset `aws`, whose one ciphertext holds `{access key id}:{secret access
  key}` (`design/aws-proxy.md` §6), each entry with its own `env_name`,
  `AWS_ACCESS_KEY_ID` or `AWS_SECRET_ACCESS_KEY`. It joins a `.env` file's
  `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` the same way. A profile or
  file that also holds a session token, lacks one of the two keys or holds a
  temporary `ASIA` key ID is listed, not sealed. The person names the
  credential's regions on the page, which a profile's region prefills.
  - The CLI takes the profile name verbatim between the brackets. It
    normalizes the config file's `[profile name]` and the credentials file's
    `[name]` to `[name]`.
  - A profile appears once. When both files have keys for it, the credentials
    file wins, as the AWS SDKs do.
  - **The region:** a setting entry named `[name] region`, the profile name
    normalized as for its keys, whose `value` is the profile's `region` and
    whose `source` is the file it came from: the credentials file when that
    file sets it, else the config file, as botocore 1.43.123
    `Session.full_config` lays the credentials file's profiles over the config
    file's. For example:
    `{"index": 8, "source": "~/.aws/credentials", "name": "[dev] region", "value": "eu-west-1"}`.
    One per profile with a region, a profile with no key pair or one the CLI
    skips (below) included, after every key entry. None for a region set twice
    in one file, continued on the next line, or empty (C62). None either when
    the profile name puts `[name] region` past the 128-byte `name` bound; the
    CLI lists it under "Not uploaded", as any entry past a bound. The
    plaintext carries no setting marker, so the page knows the entry by its
    name. A setting entry is never sealed, so the CLI never rewrites it: the
    file keeps its region line, as a `.env` file keeps `AWS_REGION` (proxy
    D164). The page lists it with the local settings and prefills the regions
    of the same profile's key pair with it, as the `.env` import prefills from
    `AWS_REGION` and `AWS_DEFAULT_REGION`. A value that fails the preset
    `aws`'s region pattern prefills nothing, nor does an entry whose profile
    has no key pair; the person then types the regions.
  - The CLI skips, and lists as skipped, a profile with `aws_session_token`,
    `sso_*` or `credential_process`: those keys are temporary or come from
    elsewhere.
- **gh's login:** the CLI reads it with `gh auth token`, which also reads
  the keyring, and uploads none of it: scro never stores gh's own login
  token (C321). It lists the login as left behind, under the source
  `gh auth token` and the path of the gh it ran, with
  `env -u GH_TOKEN -u GITHUB_TOKEN -u GH_ENTERPRISE_TOKEN -u GITHUB_ENTERPRISE_TOKEN gh auth logout --no-revoke`, which clears the login
  without revoking the token at GitHub (C452). A CLI before C452 uploads
  it as `GH_TOKEN`.
- **Package registries' logins:** one entry per token, whose `name` the page
  maps to a preset and a placeholder name (`dotenv.js` `REGISTRY_ENTRIES`;
  C-package-registry-presets):

  | `name` | From | Preset | `env_name` |
  |---|---|---|---|
  | `[registry.npmjs.org] _authToken` | `//registry.npmjs.org/:_authToken` in `~/.npmrc` | `npm` | `NPM_TOKEN` |
  | `[pypi] password` | `password` of `[pypi]` in `~/.pypirc` | `pypi` | `TWINE_PASSWORD` |
  | `[testpypi] password` | `password` of `[testpypi]` in `~/.pypirc` | `testpypi` | `TWINE_PASSWORD` |
  | `[registry] token` | `token` of `[registry]` in `~/.cargo/credentials.toml` or `~/.cargo/credentials` | `crates-io` | `CARGO_REGISTRY_TOKEN` |

  The CLI lists as skipped, and leaves on disk, a login for another registry,
  a login with a password, a `.pypirc` section whose `repository` is on
  another host, a file that is a symlink, and any but the last of a key set
  twice. It ignores a value in `~/.npmrc` that names a variable, such as
  `${NPM_TOKEN}`.

## 3. The agent host routes, for `scro key import`

On the agent host (`SCRO_PROXY_AGENT_HOST`) under `/v1/intake/`, served by the
proxy process itself and never forwarded to the gate. Each needs a valid
machine token and an unlocked vault, as the agent host does (proxy D58).
A token with no credentials will do (C138), so the first credential can come
in through `scro key import`; after the seal the page offers to add the new
credentials to it (§4).
The code travels in the body, never the path: the request log records paths.
Every body is strict JSON; every refusal is `{error, message}`. A request with a
query string gets `400 bad_request`. The proxy listener refuses some requests
before any route. A `CONNECT` without a valid machine token gets `407`,
whose body never reaches the client. On an open tunnel, a token revoked or
expired since gets `403 token_invalid`, and a locked vault gets
`503 vault_locked`. The lock closed the intake, so a read after the unlock
gets `404`. The proxy process compares codes in
Crockford's canonical form: upper case, spaces and hyphens dropped, `I` and `L`
read as `1`, `O` as `0`. `scro key import` sends that form.

| Route | Body | Answer |
|---|---|---|
| `POST /v1/intake/key` | `{code}` | `{intake_id, public_key}` |
| `POST /v1/intake/upload` | `{code, enc, ciphertext}` | `202 {}` |
| `POST /v1/intake/result` | `{code}` | `{state, entries}` |

- A wrong code gets `404 not_found` and counts toward the five. So does the
  code of a closed or expired intake. The answer never says whether an intake
  exists.
- `upload`: `enc` is the 65-byte encapsulated key, `ciphertext` at most 64 KiB,
  both base64url. The proxy process cannot open it and does not try. A second
  upload gets `409 already_uploaded`; the CLI then tells the person to cancel
  the intake on the vault page. The proxy process records the uploading
  token's machine name and agent addr with it.
- `result`: `state` is `open`, `uploaded` or `sealed`. When `sealed`, it
  carries:
  - `entries`: `[{index, credential_id, env_name, placeholder}]`, one per entry
    the person sealed. It never names a setting entry (§2): the page never
    seals one, and the CLI refuses a result that names one and rewrites
    nothing. `env_name` is the placeholder name that entry's value
    answers to, one of its credential's `env`. So a credential joined from
    several entries, such as an AWS pair, says which name each entry gets.
    `placeholder` is the value the setup lines give that name (proxy D163):
    the credential's own placeholder when it has one in D163's shape (C93),
    else the preset's. The CLI never invents one: an SDK that reads a key's
    shape, such as pydantic-ai's gateway provider, needs a well-formed fake.
  - `setup`: the shell lines the sealed credentials need on the machine:
    each preset's `setup` lines once, then `export NAME=placeholder` per
    `env_name`, in proxy D163's shapes. A line that holds a host param, such
    as the preset `aws`'s `AWS_REGION={r}`, takes the one region the sealed
    credentials from that preset name, and is left out when they name
    several. The CA lines and `HTTPS_PROXY` are left
    out, since `scro key import` already reached the proxy process through them.
  Otherwise `entries` and `setup` are `[]`.
- `scro key import` replaces exactly the sealed entries with placeholders and
  lists the others but setting entries (§2), which stay on disk. Until it
  reads `sealed`, it changes nothing on disk. It keeps each file's comments,
  order and unrelated keys, writes atomically, and keeps mode `600`. The
  rewrite keeps each file's own key, such as `OPENAI_API_KEY` or
  `//registry.npmjs.org/:_authToken`, and replaces only its value with
  `placeholder`; `env_name` drives the setup lines, not the rewrite.
- These routes are the proxy process's, not the gate's, so their refusals
  carry their own `{error, message}`. The CLI prints `message`.

## 4. The vault listener, for the page

- `GET /v1/intakes/{intake_id}` answers `{state, agent_id, agent_addr,
  uploaded_at, enc, ciphertext}` to a browser with a vault read cookie. The
  ciphertext opens only with the page's private key. A closed or unknown
  intake gets `404`.
- The page opens the ciphertext, runs the `.env` import review (proxy D155) on
  the entries, and shows the uploading machine name and agent addr. As in the
  `.env` import, each kept key is stored as a new credential under an id the
  page assigns, the preset's name and a random suffix, with an optional
  display label, or replaces a stored credential of its preset without a gate
  that the person picks; no one types an id (C149).
- **A credential on a host of a preset with a gate is never sealed through the
  intake, but a new AWS credential.** `credential.put_many` refuses such hosts
  (proxy D134, C11), and takes a new credential with gate `aws` (C31). The
  review lists such an entry, a `GH_TOKEN` or a `CLOUDFLARE_API_TOKEN` from
  a `.env` file, with a button to its preset's single-key flow, prefilled
  with its value (C357). That `credential.put` is the person's own change
  outside the intake. `scro key import` leaves such a token on disk, and the
  review says to replace its value with the placeholder by hand.
  When an upload holds only such entries, the person stores them through
  their flows and cancels the intake.
  `scro key import` then sees `404` and says nothing was rewritten.
- The seal is `credential.put_many` with one new member, `intake`:
  `{id, entries: [{credential_id, index, env_name}]}`, sorted by `index`, each
  `credential_id` one of the action's items, each `index` one of the upload's
  entries and each `env_name` one of that item's `env`. It is absent when the import is not from an intake, so
  today's vectors stay valid. The proxy process refuses a `put_many` whose
  `intake` names an intake not `uploaded`, a `credential_id` not in the items,
  an `index` twice, or an `env_name` not in its item's `env`.
- On commit the proxy process stores the mapping in the intake and moves it to
  `sealed`.
- Rotation comes next on the page (C6, proxy D136). So does
  `token.set_credentials` when the uploading token lacks the new credentials
  (proxy D162).

## Taps

Three on an unlocked vault: `intake.open`, then `credential.put_many`'s two
(read the vault key, sign). Plus one for `token.set_credentials` when it is
needed.
