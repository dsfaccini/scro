# Key onboarding

Approved by the owner on 2026-11-26: K1 to K10 as recommended, yes to each
but K7, no (§13). Built: §9's steps 1 to 4 (C219 to C222). Not built: step 5,
and the gate app's "Waiting for you" rows (§4.3). Feedback items 30 and 31
(2026-11-26). Terms are in `GLOSSARY.md`; §12 adds four. D and F
numbers are those of `docs/reviews/design-review-2026-11-26.md`, but proxy
D7, D92, D106, D131, D135 and D150, which are `proxy/DECISIONS.md`'s.

How a person adds an API key to the vault with the least friction: the key
is made on the person's computer, sealed there to the vault, stored with one
tap on the phone, and picked up by the machine without a pasted line.

## 1. The problem

To vault a new DeepSeek key for buildbox, the owner followed four steps on
two devices:

1. Unlock: 1 tap.
2. Credentials → Add credential → DeepSeek, paste the key: 2 taps. The first
   reads the vault key and seals the secret, the second signs
   `credential.put` (`proxy/docs/how-it-works.md`, step 4).
3. Tokens → buildbox → Edit credentials, tick it: 1 tap and the second
   confirmation (D92).
4. Copy the setup command of that dialog into buildbox's shell.

Keys are made at the provider's website, on the computer; the vault page is
on the phone. So the key crosses from the computer to the phone by
clipboard, and step 4 crosses back. Item 31 asks for (a) the whole flow on
the computer, (b) one screen and one tap for "store it and let these tokens
use it", (c) a machine that picks up its placeholders, (d) an agent
that asks for a key. The owner's proposal, the primary flow here: a scro
command on the computer sends the key, the phone prompts the store with the
key filled in and the preset, label, tokens and folder proposed, one tap
finishes it, and the machine picks up the placeholder itself.

## 2. What the design keeps

- **The key is sealed end to end to the vault.** Sealed on the computer, it
  opens only in the proxy process while unlocked. The gate process and every
  agent never see it, and in the computer's path the phone does not either.
- **Every access change takes a passkey assertion over its canonical change**
  (proxy D7). Storing a key and letting tokens use it is one change, one tap.
- **A prompt appears only after the person chose to act**, and the screen
  says what it signs before the button (C176). No tap for a routine step, no
  tap to dismiss.
- **No machine the agents work on reaches the vault origin** (`proxy/PRODUCT.md`,
  "Sequester"), and the person's computer does not either (K7).
- **The machine the person sets scro up from is trusted** (C153).
- **Less text per screen.** The store button on a phone's first screen,
  390 × 844, the rest folded (D1's rule).

## 3. The recommended flow

```
computer                         proxy process                      phone, vault page
scro add-key deepseek            credential offer: the sealed       notice: "A DeepSeek key
  --for buildbox                 key, unopened, 10 min              from Mac waits"
  key at a hidden prompt  ──agent host──▶                ◀──read──  Store a DeepSeek key
  sealed to the seal key         credential.add: opens it,          code 4821 9930
  code 4821 9930                 seals it under the vault key,      buildbox ticked
  waits ◀──result──              adds it to buildbox's token  ◀───  one tap
  "Stored as deepseek-k3n9x2ab"
                                         ▲
buildbox: scro run ──GET setup lines─────┘  env file gains DEEPSEEK_API_KEY
```

1. The person makes the key at DeepSeek and runs
   `scro add-key deepseek --for buildbox` on the computer. It reads the key
   at a hidden prompt, seals it to the vault's seal key (§4.1), sends it
   through the proxy listener as a credential offer (§4.3), and prints a
   code.
2. The gate process notifies the phone (§4.5). The notice opens the vault
   page's "Store a DeepSeek key", with the code, the sender and buildbox
   ticked.
3. The person checks the code against the terminal and taps once:
   `credential.add` stores the key and adds it to buildbox's token (§4.2).
4. buildbox's next `scro run` rewrites its env file from the setup lines the
   proxy process serves for its token (§4.6). Nothing is pasted.

An agent can start it: `scro request-key deepseek` on buildbox notifies the
person, and the person's `scro add-key deepseek` answers it (§4.4).

## 4. The pieces

### 4.1 The seal key: one tap to store

**Why two taps today.** A credential ciphertext is AES-256-GCM under the
vault key (`proxy/docs/formats.md`, "Vault crypto"), and `credential.put`
signs its `ciphertext_sha256`. The page holds no vault key, so tap 1's PRF
output unwraps it, the page seals, and tap 2 signs. An assertion signs a
challenge fixed before it runs, and the PRF output arrives with that
assertion, so the second tap cannot fold into the first.

**The seal key** is an HPKE key pair the proxy process derives from the vault
key: RFC 9180 base mode in the intake's suite (DHKEM(P-256, HKDF-SHA256),
HKDF-SHA256, AES-256-GCM, `proxy/docs/intake.md` §2), with the key pair
`DeriveKeyPair(HKDF-SHA256(ikm = vault key, salt = empty, info = "scro/v1/seal-key", L = 32))`.
C501 adds a second in-memory MLKEM768-X25519 seal key (`seal_key_mlkem768_x25519`
on `GET /v1/seal-key`, `proxy/docs/formats.md`, "Seal key") that `scro key add`
and `scro key replace` prefer while the vault page keeps P-256.

- It exists exactly while the vault key is in memory: derived at each unlock,
  and at setup once D7 leaves the vault unlocked; zeroed at the lock. The
  vault key does not change, so neither does the public key.
- The public key is served while unlocked: `seal_key` in `GET /v1/status` on
  the vault listener, and `GET /v1/seal-key` on the agent host. Go's
  `crypto/hpke` has `DeriveKeyPair` (`internal/intake/vectors_test.go`
  uses it), so no dependency is added.
- Anything can seal a secret to it, and only the unlocked proxy process opens
  it. A change then names `sealed_sha256`, the SHA-256 of `enc ‖ ciphertext`,
  which is known before the tap: **one tap stores.**
- Each seal names its use in `info`: a credential offer's
  `"scro/v1/credential-offer" ‖ 0x0A ‖ offer id ‖ 0x0A ‖ preset` (§4.3), the
  page's own `"scro/v1/credential-add" ‖ 0x0A ‖ credential id`, ids as their
  base64url or id text. A sealed key opens only for the use it was made for.
- At the commit, under the mutation lock and after the assertion verifies,
  the proxy process opens the sealed secret, checks it as the intake checks a
  value (1 byte to 8 KiB, no U+0000; the preset `aws`'s key pair rules),
  seals it under the vault key as today, stores that ciphertext and zeroes
  the plaintext.
- **Trust.** The plaintext is in proxy process memory for the store, as it is
  for every attach; during a window whoever controls the VM can read every
  credential already (`proxy/PRODUCT.md`, "Custodian"). At rest nothing
  changes: the private key is never on disk. The page no longer reads the
  vault key to store, so either passkey kind may sign a store, as either
  signs `intake.open`.

**What D7 changes.** D7, setup leaving the vault unlocked, evaluates the PRF
in setup's second assertion. That works because at setup the page made the
vault key itself and needs no PRF output to build that challenge. It does
not fold the store's two taps, whose
challenge needs the sealed secret first; the seal key does. With D7 the
vault is unlocked after setup, so the proxy process holds the seal key from
setup on: the setup computer sends its first key with no unlock. The first
run end to end goes from 13 taps to 12 with D7, and to 11 with D7 and the
seal key (§7).

### 4.2 `credential.add`: store and let tokens use it

A new change for a new credential:

| kind | Members |
|---|---|
| `credential.add` | `credential.put`'s members for a new credential, with `sealed_sha256` (hex) in place of `ciphertext_sha256` and no `replaces`; `tokens`, the stored token ids that gain it, sorted, unique, absent for none; `offer`, the credential offer's id, absent when the page sealed the secret |

The request carries `assertion`, and `sealed` (`{enc, ciphertext}`) when the
action names no `offer`.

- **Checks:** every check of `credential.put` (gate, credential group and
  D106, placeholder, retired ids), and for each token those of
  `token.set_credentials` (stored, not revoked, the group invariant). With
  `SCRO_PROXY_TOKEN_SET_CREDENTIALS=off`, an action with `tokens` gets
  `403 action_off` (D135), and the page offers the store alone.
- **With `offer`:** the offer waits, its `sealed_sha256` is the action's, and
  every host the action names is a host of the offer's preset, the preset
  `aws`'s host templates filled. A key sent for DeepSeek is only ever
  attached on DeepSeek's hosts.
- **One commit, one vault audit record:** the action, plus the
  `ciphertext_sha256` the proxy process stored. `audit verify` checks the
  assertion over the action, and the record names the ciphertext the store
  holds.
- **No second confirmation.** In Edit credentials (D92) a widening sits
  among other edits of a list, so it is called out. Here the grant is the
  screen's subject: its first line and its button, "Store for buildbox with
  passkey". Adding an existing credential to a token keeps D92's
  confirmation.
- Replace stays `credential.put` with its two taps (§11).

### 4.3 Credential offers: `scro add-key`

```
scro add-key <preset> [--for <machine name>]... [--label <text>] [--folder <name>] [--region <region>]...
             [--allow <rule>]... [--drop-deny <rule>]... [--stdin]
scro add-key custom --host <host>... --allow <rule>... --inject <injection>... [--deny <rule>]...
             [--field <field>]... [--env <name>]... [--for <machine name>]... [--label <text>] [--folder <name>] [--stdin]
```

**A key for a service with no preset** (C297): `custom` takes its hosts,
allow and deny rules, injections (`host scheme [name]` as the vault page
writes them, or `scheme [name]` for every `--host`) and placeholder names.
Before it reads the key, the CLI sends them to
`POST /v1/credential-offers/check`, where the proxy process checks them by
the credential form's rules: no host of a preset with a gate or of the
sigv4 host table, rules and injections on the named hosts only, one
injection for each allow host, and names by D150 and C204. While the
check runs, the CLI says so and turns the terminal's echo off, dropping
what the person types, so a key pasted before the prompt neither shows nor
reaches the shell after an error; it says when it dropped input, and
Ctrl-C stops it (C385). The offer
carries them as `hosts`, `deny`, `inject`, `env` and `fields`, each absent when
empty, and the agent host checks them again. The store screen shows every
host, rule, injection and name in red, and its button waits for the second
confirmation; `credential.add` checks the same rules at the challenge and
stores the key only on the offer's hosts.

**A key with several values** (C-multifield-custom-credentials): each
`--field` names one credential field, `app_key secret` or
`client_id identifier VALUE`, with `env=NAME` after it for its variable, and
each `--inject` line one placement, such as `header X-App-Key <- app_key`,
`basic user:password` or `query key <- app_key`. The CLI asks for each secret
field at a hidden prompt of its own, or reads one line of stdin for each, and
seals them together. It refuses a secret written into `--field` without
repeating it. `scro key replace` asks for every secret field again.

**The CLI.**

- Belongs on a computer where the person watches the agents. In a
  machine's terminal, anything running as the same user, a terminal
  multiplexer, a process on the same terminal or ptrace, reads the
  keystrokes, so the help and the docs send the person to
  `scro request-key` there (§4.4), which keeps the key off that machine.
  The CLI cannot tell the two apart and checks nothing.
- Reads the key at a hidden prompt; the preset `aws` asks for the access key
  ID, then the secret access key, and joins them with `:`. Never from argv or
  the environment, as `scro import` reads its code (`intake/ask.ts`).
  `--stdin` reads one line, for an agent that holds a key it found.
- Runs its calls with the env file loaded, as `scro run` does, so it works
  from a shell that does not load it.
- Gets the seal key (`GET /v1/seal-key`), makes the offer id (16 random
  bytes), seals the key with the offer's `info` (§4.1), zeroes it, and sends
  `POST /v1/credential-offers`
  `{offer_id, preset, label, folder, for, regions, allow, drop_deny, enc, ciphertext}`,
  plus `google_root`, `{type, client_id | client_email}`, exactly for the
  preset `gcp`, whose `regions` are Vertex AI locations (C335) (the preset `ss-broker`
  puts its one admin host in `regions`), and
  `{type, client_id, account, scopes}` for the preset `google-workspace`,
  whose key is a Google sign-in the CLI runs (`gate/apps/cli/src/keys/google-sign-in.ts`,
  `proxy/docs/formats.md`, "Google root offers").
- `--allow 'RULE'` adds an allow rule and `--drop-deny 'RULE'` drops one of
  the preset's deny rules, each RULE in the vault page's rule-line form,
  `METHODS host/path`, for a use the preset's default refuses, such as
  reading a Cloudflare tunnel token. The proxy process takes an allow rule
  only on the preset's hosts and a dropped rule only if the preset denies
  it; the store screen lists both in red, and its button waits for the
  second confirmation. The default stays safe for everyone else, and the
  person still taps once.
- When the clipboard holds the same value, it empties it (`pbcopy` on
  macOS; elsewhere when `wl-copy` or `xclip` is installed) and says so.
- Prints the code, then reads `POST /v1/credential-offers/result {offer_id}`
  every 2 s until the offer is stored or closed. Ctrl-C stops waiting; the
  offer still waits.
- Agents may run it, as they may run `scro import` (C153, A1). The code and
  the sender line are what the person checks.

**The proxy process** keeps the offers in memory, in one box with the
credential requests (§4.4): at most 8 waiting, each 10 min, closed at the
lock and at a restart. It records the sending token's machine name, token label
and agent addr, and never opens the sealed key before `credential.add`. An
offer of a preset for which a credential request is open proposes that
request's agent too and names it as `answers`.

**The code** is the first 4 bytes of
`SHA-256("scro/v1/credential-offer-code" ‖ 0x00 ‖ offer id ‖ sealed SHA-256)`,
the id's 16 bytes and the hash's 32, as a big-endian integer, modulo 10^8,
in two groups of 4 digits, as a passkey offer's (`formats.md`, "Passkey
offers"). The CLI prints it; the
vault page derives it from the offer id and `sealed_sha256`, which its tap
signs. Any machine token can send an offer, so the code is how the person
tells their own from one an agent sent at the same moment.

**The phone.** The gate's notice opens `#offer=<offer id>` on the vault page
(§6.5). For a person whose notifications are off, the gate app lists each
waiting offer and request under "Waiting for you" (Now, C197; the approvals
queue until Now exists), each row opening the vault page, and the vault
page's Credentials view lists them where keys are added.

**Several credentials in one offer** (C-batch-key-add): `scro key add-batch
FILE [--stdin]` reads a JSON file that describes 2 to 32 credentials and holds
no key, asks for each distinct key once, and sends one batch offer. Credentials
that name one `key_name` store the same key, each with its own id, rules and
machines. The offer's code covers every sealed key. The routes and bounds are
in `proxy/docs/ARCHITECTURE.md`, "Keys from a machine"; the action, in
`proxy/docs/formats.md`.

### 4.4 Credential requests: `scro request-key`

```
scro request-key <preset> [--timeout <duration>]
```

- For agents. `POST /v1/credential-requests {preset}` on the agent host. The
  proxy process keeps `{request_id, preset, machine name, token id, agent addr,
  asked_at}` in the box: at most 16, one per token and preset (asking again
  returns the open one), 1 h, closed at the lock and at a restart. The
  request holds no secret, so the key never touches the machine.
- Refused when the asking token already uses a credential on a host of the
  preset; the CLI names it and `scro setup env`.
- **Answered is derived**, never stored: the asking token uses such a
  credential. Three ways answer it: an offer of that preset from the
  person's computer, a key pasted on the phone, or "Let buildbox use
  deepseek-k3n9x2ab" for a stored one (Edit credentials, with D92's
  confirmation).
- The command waits up to `--timeout`, 100 s unless set, under common 2 min
  command limits as `scro wait`. Answered, it runs `scro setup env` and
  prints the new names; not yet, it exits 2 with the step to keep waiting.
- `#request=<request id>` opens it on the vault page (§6.5).
- **Secret page params** (C313): the ask may carry `secret_page`, an object
  the preset's `SecretPageFor` checks and builds its secret page from; only
  the preset `cloudflare` takes any, `{"permissions": [{"key", "type"}, …]}`
  from `scro request-key cloudflare --permission`. The request keeps the
  built URL, and the latest ask names it. The vault page links it from the
  request's screen, only under the origin of the preset's own secret page
  (`docs/design/cloudflare.md` §3).

### 4.5 Notices

The proxy process holds the offers and requests; the gate process notifies.

- **The notice read**, `GET /v1/notices` on the fetch listener with the seam
  secret, while unlocked, as the credential read (`proxy/docs/seam.md` §8):

  ```
  {"notices": [
    {"kind": "credential_offer", "id": "…", "preset": "deepseek", "title": "DeepSeek", "agent_id": "zeppelin-claude", "token_label": "Mac", "code": "4821 9930", "expires_at": "…"},
    {"kind": "credential_request", "id": "…", "preset": "deepseek", "title": "DeepSeek", "agent_id": "buildbox", "token_label": "", "expires_at": "…"}
  ]}
  ```

  No secret, no sealed bytes. `503` while locked. It becomes seam §10.
- The gate process polls it every 3 s: the person waits at the computer, and
  the 1 min polls of §7 and §9 are too slow for that. It sends one notice
  per new item on the lock alerts' channels, Web Push and ntfy, under a
  window of one a minute per agent (`noticeWindowMillis`), and
  its sweep (C263) closes a notice once the read no longer lists the item.
  The gate app lists each item under Now's Waiting for you, with Store or
  Add, which opens this page's `#offer=` or `#request=` (C260).
- `title` is the preset's display name. It moves from the page's
  `PRESET_TITLES` (`app.js`) into `internal/presets`, served in
  `GET /v1/presets`.
- Item 30's asks (renew a token, unlock the vault) would join this read;
  they are not designed here.
- A passkey offer joins it too (C412): the gate notifies it as its own kind,
  `passkey_offer`, opening the Passkeys view, and lists it under Waiting for
  you with Review.

### 4.6 The machine picks up its placeholders

- **`GET /v1/setup-lines` on the agent host**, served by the proxy process
  itself, machine token and unlocked vault: `{lines}`, the setup lines of
  the token's credentials as stored, every line but `HTTPS_PROXY`: the CA
  lines, `NO_PROXY`, each preset's `setup` lines, one
  `export NAME=placeholder` per placeholder name. The intake's result builds
  the preset and export lines in Go already (`intake.md` §3); the Go builder
  and the page's `setupLines` pin one vector file,
  `proxy/docs/testdata/setup_lines.json`.
- **`scro setup env`** rewrites the env file from it, keeps its
  `HTTPS_PROXY` line, writes atomically with mode `600`, and prints the
  names it added and removed. It refuses a line outside the page's shapes (a
  D150 name, a value of `[A-Za-z0-9_.-]{1,256}`, `export NAME=word` or
  `export NAME="$NAME"`), since the env file is shell.
- **The git credential lines** follow the `HTTPS_PROXY` line in every env
  file. Git can pass the proxy password to matching configured helpers.
  The last line appends an empty `credential.<proxy URL>.helper` to
  `GIT_CONFIG_PARAMETERS` and clears earlier helper matches for that proxy
  URL. `scro setup env`, its `--connect`, the token forwarder's setup and
  the vault page's setup command write them
  (`proxy/docs/testdata/git_credential_lines.json`). In a shell already
  using scro, reload the refreshed env file before running Git again.
- **`scro run`** runs it before it loads the env file. A read that fails or
  is refused keeps the file as it is, silently; a change prints one line on
  stderr.
- A running agent keeps the environment it started with. A new name reaches
  the commands it runs as `scro run -- <command>`, and its next session.
- With D2, `scro mint-request` writes the env file the same way.
- Edit credentials' done dialog says "buildbox picks it up at its next scro
  run, or with scro setup env there." in place of the setup command; "Show
  setup lines" stays under the row's More, for an older CLI.

### 4.7 Network reach

`scro add-key` and `scro request-key` reach one thing: **the proxy
listener**, by `CONNECT` to the agent host with a machine token, as
`scro import` does. Not the vault origin, not the UI origin, not SSH.

- A machine reaches it already.
- On a tailnet, the policy template gives your admin machine SSH and page
  access (`gate/deploy/host/tailnet-policy.hujson`). Add 8080 to send keys
  from it with `scro key add`.
- **A computer no agent works on pairs once** with a token that
  names no credentials (C138). It reaches only the agent host and blind
  tunnels, and no shell needs to load its env file. With D2 the pairing is
  `scro mint-request` and one tap; before D2, the mint's setup command once.
- With no route to the proxy listener, the person pastes the key on the
  vault page's own form, one tap with K1 and K2.

### 4.8 Grouping

- **Folders** (C95, C108) group credentials on the vault page for display and
  selection; the proxy process never reads one. An offer may name one
  (`--folder`), and the store screen shows it under More with the folders in
  use.
- **What groups keys for use is a token's credential list**, which "Machines
  that use it" edits (`proxy/docs/design/credential-sets.md`, "a stored
  named set would be a second place to keep that list"). A folder that
  tokens follow would put authority in a display concept (C95), so the
  design adds none.
- Credential groups, the gate's choice between GitHub tokens per owner, stay
  as they are.

## 5. Flows

In the model of `docs/design/ui-states.md` §3: each flow is a state union, a
transition table and one view per state; a move the table lacks is refused.

### 5.1 Server lifecycles

A new package, `internal/keybox` in `proxy/`, holds both in one `Box` with a
state type and `Transition`, as `internal/intake` does.

A credential offer:

```mermaid
stateDiagram-v2
  direction LR
  [*] --> waiting: send
  waiting --> stored: credential.add or credential.add_many naming it commits
  waiting --> rejected: Reject all, a batch offer only
  waiting --> closed: 10 min, lock, restart
  stored --> closed: 10 min after send, lock, restart
  rejected --> closed: 10 min after send, lock, restart
```

A credential request:

```mermaid
stateDiagram-v2
  direction LR
  [*] --> asked: ask
  asked --> closed: 1 h, lock, restart
```

`stored` stays readable until the offer closes, so a result lost in transit
can be read again. A request's `answered` is read, not a state (§4.4).

### 5.2 CLI: `scro add-key`

```mermaid
stateDiagram-v2
  [*] --> noToken: no env file
  [*] --> reading
  noToken --> [*]: the pairing step
  reading --> sending: key read, sealed, zeroed
  reading --> [*]: Ctrl-C, nothing sent
  sending --> waiting: 201, the code
  sending --> locked: 503 vault_locked
  sending --> refused: 400, 403, 409 offers_full
  locked --> sending: unlocked, within 10 min
  locked --> [*]: 10 min, nothing sent
  waiting --> stored: result stored
  waiting --> closed: result closed, or 404
  waiting --> [*]: Ctrl-C, the offer still waits
  stored --> [*]
  closed --> [*]
  refused --> [*]
```

### 5.3 Vault page: store a key

`#offer=`, `#request=`, and Review or Add on the Credentials view. A flow
`addKey` in `ui-flows.js`.

```mermaid
stateDiagram-v2
  [*] --> reading
  reading --> ready: an offer waits
  reading --> waitingForKey: a request, no offer yet
  reading --> gone: 404, stored, closed
  reading --> readFirst: a browser with no read cookie
  readFirst --> reading: read, by this tap
  waitingForKey --> ready: an offer answers it, or a key pasted
  waitingForKey --> gone: the request closed or was answered
  waitingForKey --> handedToEdit: Let it use this
  ready --> ready: tick an agent, label, folder, regions
  ready --> prompting: Store … with passkey
  prompting --> ready: prompt cancelled
  prompting --> storing: assertion
  storing --> done: stored
  storing --> failed: refused
  failed --> reading: Start again
  ready --> dismissed: Dismiss
  ready --> rejected: Reject all, a batch offer only
  failed --> rejected: Reject all, a batch offer only
  waitingForKey --> dismissed: Dismiss
  handedToEdit --> [*]
  done --> [*]: Done
  dismissed --> [*]
  rejected --> [*]
  gone --> [*]: Back to credentials
```

| State | Shows |
|---|---|
| reading | "Reading the key…" |
| readFirst | the read tap first, since the machines that get the key come from the vault, and **Show the machines** (C302) |
| waitingForKey | who asked and when; the step on the computer; a paste field; a stored credential of the preset with "Let it use this"; Dismiss. No store button: no key yet (R1) |
| ready | the store screen of §6.5: the source, the code for an offer, "Machines that use it", for a Cloudflare key the store choice (C365), More, the one line of what it signs, the button; the fold "Everything the passkey signs" |
| prompting, storing | the button disabled, "Follow your device's passkey prompt." |
| done | in place of everything: the credential id, which agents get which names, the next step as a button (R5): with "Let agents do what this token allows", the link to the gate app's page that signs it, unless Cloudflare's active policy already allows actions on that account, in which case that state is shown with no asks warning or sign button (`docs/design/service-onboarding.md` §6.7) |
| failed | under the button: the refusal in words and **Start again**, the code under Details (F18) |
| gone | one sentence and **Back to credentials** |
| dismissed | the Credentials view; the offer waits until it closes, as a passkey offer's Dismiss hides it on this page only |
| handedToEdit | Edit credentials of the asking token, the stored credential ticked: the change flow of ui-states §4.8 |

`waitingForKey` reads `GET /v1/credential-requests/{id}` every 2 s while
visible, and on return to view (R4).

The vault page's own Add credential form, a paste, keeps the credential
dialog's flow (ui-states §4.9) and signs `credential.add`: form, confirm
with one tap, done.

### 5.4 CLI: `scro request-key`

```mermaid
stateDiagram-v2
  [*] --> asking
  asking --> hasIt: this token uses one already
  asking --> waiting: 201
  asking --> refused: 400, 409 requests_full
  waiting --> answered: the token uses one now; scro setup env
  waiting --> timedOut: --timeout passed, exit 2, the request stays
  waiting --> closed: the request closed
  hasIt --> [*]
  answered --> [*]
  timedOut --> [*]
  closed --> [*]
  refused --> [*]
```

## 6. Commands and screens

### 6.1 `scro add-key`

Help, one line, in F20's "For you" group once it exists:

```
add-key       Send a key you made to the vault; store it with one tap on your phone
```

The run:

```
$ scro add-key deepseek --for buildbox
DeepSeek key (hidden, then Enter):
Emptied the clipboard.
Sealed for the vault and sent. It answers buildbox's request from 12:03.
Code 4821 9930. Store it on your phone only if the phone shows the same.
Waiting for you until 12:14. Ctrl-C stops waiting; the key still waits.
Stored as deepseek-k3n9x2ab. buildbox gets DEEPSEEK_API_KEY at its next scro run.
```

"Emptied the clipboard." shows only when it held the key; "It answers …"
only for an open request. When this machine's own token is among the agents,
the last line adds "This machine's env file now sets DEEPSEEK_API_KEY."
With no agent: "Stored as deepseek-k3n9x2ab. No machine uses it yet."

Each refusal names one next step:

| When | Text |
|---|---|
| no env file (without `--for`, or all `--for` skipped) | `This computer has no machine token. Enroll it with sudo scro setup forwarder --enroll --user NAME --vault HOST (recommended), or pair it once with scro token request --agent NAME --vault-host HOST. Then run scro key add again.` (With `--for NAME`, C543 offers the inline mint-request flow at a terminal or `--new-agent` non-interactively.) |
| vault locked | `The vault is locked. Unlock it on your phone by 12:14; scro add-key sends the key then.` |
| unknown preset | the proxy's message: `scro has no preset deepseekk. Presets: anthropic, aws, …` |
| 8 offers wait | `8 keys already wait on the vault page. Store or dismiss them there, then run this again.` |
| closed, time out | `Not stored by 12:14. Run scro add-key deepseek again.` |
| closed, locked | `Not stored: the vault locked. Unlock it, then run scro add-key deepseek again.` |
| no terminal | `scro add-key reads the key at a terminal. Run it there, or pass --stdin.` |

### 6.2 `scro request-key`

Help, under "For agents": `request-key   Ask the person for a key; wait until this machine can use it`

```
$ scro request-key deepseek
Asked the person for a DeepSeek key. Waiting up to 100 s.
If the provider can limit the key by IP address, tell the person to allow every vault egress IP the vault page shows on this request.
Stored as deepseek-k3n9x2ab. The env file now sets DEEPSEEK_API_KEY.
Run commands that need it as scro run -- <command>.
```

| When | Text | Exit |
|---|---|---|
| not yet | `Not stored yet. The request stays open until 13:03. Run scro request-key deepseek again to keep waiting.` | 2 |
| has one | `This token already uses deepseek-k3n9x2ab (DEEPSEEK_API_KEY). If the env file lacks it, run scro setup env.` | 0 |
| closed | `The request closed: the vault locked. Ask again once it is unlocked.` | 1 |
| 16 open | `16 requests already wait for the person. Ask again later.` | 1 |

### 6.3 `scro setup env` and `scro run`

```
$ scro setup env
~/.config/scro/env: added DEEPSEEK_API_KEY.
```

Unchanged: `~/.config/scro/env is up to date.` `scro run`, on stderr, only
when the file changed: `scro run: ~/.config/scro/env now sets DEEPSEEK_API_KEY.`

### 6.4 Notices

| Kind | Title | Body | Opens |
|---|---|---|---|
| credential offer | `A DeepSeek key from Mac waits` | `Code 4821 9930. Store it on the vault page.` | `#offer=<id>` |
| credential request | `buildbox asks for a DeepSeek key` | `Add it on the vault page.` | `#request=<id>` |

The sender is the token label, else the machine name.

### 6.5 Vault page

**Store a key, an offer** (`ready`). The first screen:

```
Store a DeepSeek key
From Mac (zeppelin-claude) at 12:04, 35 characters.
Code 4821 9930. Store it only if your terminal shows the same.

Machines that use it
  [x] buildbox                     proposed
  [ ] Mac (zeppelin-claude)
More: label, folder

Stores it for api.deepseek.com only and lets buildbox use it.
[ Store for buildbox with passkey ]
Then confirm with your passkey.
Dismiss

> Everything the passkey signs
```

- Ticked: each stored token whose machine name the offer proposes, marked
  "proposed" (K4).
- The button names its reach: "Store with passkey" with none ticked; "Store
  for buildbox and ci-runner with passkey"; "Store for 3 machines with
  passkey".
- More: Label, with the credential id beside it (C149); Folder, a select of
  the folders in use and None; for the preset `aws`, Regions, shown on the
  first screen while it is empty.
- The fold holds the change's rows: the credential id, the preset's rules
  folded as D131 folds them, the placeholder names and placeholder, the
  tokens, the offer id and the sealed SHA-256.
- Words follow `docs/design/in-force-now.md` §5: the agent's name, a clock
  time, the button named for its outcome, ids in the fold.

**Store a key, pasted on the phone** (`ready` from a request). As above,
with the source line "Pasted on this page, 35 characters." and no code
line.

**A request with no key yet** (`waitingForKey`):

```
Add a DeepSeek key
buildbox asked at 12:03.

On your computer, make a key at DeepSeek API keys, then run
  scro add-key deepseek
This page fills in when it arrives.

Or paste it here
  [                    ]

Or let buildbox use deepseek-k3n9x2ab   [ Let it use this ]
Dismiss
```

"DeepSeek API keys" links the preset's key page from the rotation table
(`app.js`); the stored-credential line shows only when one of the preset
exists.

**Store a batch** (`scro key add-batch`, C-batch-key-add): the source and code
lines, then one card per credential with its key ("Key 1, 40 characters,
shared with write"), key check, machines, hosts, placeholder names, rules, gate,
folder and id. What widens a preset shows in red, and one checkbox confirms all
of it; names of the credential's own show in red without it, as for one key.
The buttons come after the last card and do not stick to the screen, so the
person passes every card. The page checks every key first and says so under the
code; a key its service refuses, or a service that does not answer, keeps **Store
all 3 with passkey** off and offers **Check again**. **Reject all 3** drops the
batch without a passkey, after a second press confirms it. Nothing on the screen is editable.

**Done:**

```
Stored as deepseek-k3n9x2ab.
buildbox gets DEEPSEEK_API_KEY at its next scro run.
[ Done ]
```

With no agent: "Stored as deepseek-k3n9x2ab. No machine uses it yet." with
**Let a machine use it** before **Done** (ui-states §4.9).

**Gone:** "This offer no longer waits: it was stored or rejected, it was not stored by
12:14, or the vault locked." For a request: "This request is closed:
buildbox has a DeepSeek key, it was not answered by 13:03, or the vault
locked." Then **Back to credentials**.

**Credentials view**, above the folders, only while one waits:

```
Waiting
  DeepSeek key from Mac · 12:04 · code 4821 9930      [ Review ]
  buildbox asks for a DeepSeek key · 12:03            [ Add ]
```

**Add credential** (the page's own form) gains "Machines that use it", the mint
form's checkboxes grouped by folder, above its button, which reads as the
offer's does: one tap.

## 7. Taps per flow

Passkey prompts, counted from `proxy/docs/ARCHITECTURE.md` ("Taps per
flow") and design review §2. An unlock, when the vault is locked, adds 1 to
each.

| Flow | Today | Designed |
|---|---|---|
| A key made on the computer, for one existing token | 3 and a second confirmation, the key carried to the phone, the setup command carried back | **1**, nothing carried |
| 2 to 32 keys made on the computer (`scro key add-batch`) | 1 each | **1** |
| A key pasted on the phone, for one existing token | 3 and a second confirmation, the setup command carried | **1** |
| An agent asks; the person sends from the computer | no flow | **1** |
| `.env` import of up to 32 keys | 2 | 1 (step 5, §9) |
| Intake, with its tokens | 3, then 1 and a second confirmation | 2 (step 5) |
| First run end to end (design review §2) | 13; 12 with D7 | 11 with D7 and the seal key |

## 8. What changes where

| Where | Change |
|---|---|
| `proxy/internal/vault` | derive the seal key with the vault key, zero it at the lock |
| `proxy/internal/keybox` (new) | the box of credential offers and requests, its state type and `Transition`; pure |
| `proxy/internal/proxy` | agent host routes, served by the proxy process: `GET /v1/seal-key`, `POST /v1/credential-offers`, `POST /v1/credential-offers/result`, `POST /v1/credential-requests`, `POST /v1/credential-requests/result`, `GET /v1/setup-lines`; under the intake's rules (strict JSON, ids in the body, no query, `{error, message}`) |
| `proxy/internal/admin` | `credential.add`. The credential offer and request lists and reads by id require a vault read cookie, as does `seal_key` in `GET /v1/status`. |
| `proxy/internal/fetch` | the notice read, `GET /v1/notices` |
| `proxy/internal/presets` | `Title`, served in `GET /v1/presets`; the setup lines builder the intake and `/v1/setup-lines` share |
| `proxy/internal/audit` | `audit verify` takes `credential.add` |
| `proxy/internal/admin/assets` | `vault.js`: the HPKE seal to the seal key, the offer code, `credential.add`'s canonical action, `#offer=` and `#request=` in `parseLinkFragment`; `ui-flows.js`: `addKey`; `app.js`: §6.5's screens, the Waiting section, Add credential's agents, Edit credentials' done dialog |
| `proxy/docs/` | `formats.md`: seal key, `credential.add`, offer code, the `info` strings; `seam.md` §10, the notice read; `ARCHITECTURE.md`: routes, vault page, taps per flow; `how-it-works.md`: step 4 and Day to day; `PRODUCT.md` (K3) |
| `proxy/docs/testdata/` | `seal_key.json` (derivation from a vault key, a seal and its open, an offer code), `setup_lines.json`, new cases in `link_fragments.json` |
| `gate/apps/web/src/server/notify` | a key notice poller of the notice read every 3 s, the per-agent window, the sweep's ids in the push |
| `gate/apps/web` | the offers and requests under "Waiting for you" (Now, C197), or in the approvals queue until Now exists, each row a link to the vault page |
| `gate/apps/cli` | `scro add-key`, `scro request-key`, `scro setup env`; `scro run` refreshes the env file; the HPKE seal of `intake/hpke.ts` reused; help groups (F20) |
| `gate/skills/scro/SKILL.md` | when a key is missing, `scro request-key <preset>`; never ask the person for a key in chat, a file or a shell |
| `gate/deploy/host/tailnet-policy.hujson` | the admin machine's comment, §4.7 |
| `docs/design/ui-states.md` | §4.13 points here; §6 gains the steps of §9 |
| `GLOSSARY.md` | §12's terms; "secret" is in proxy process memory while attached or stored; "setup lines" are also served on the agent host |
| `gate/docs/design/github-actions-setup.md` §4.6 | "a new key" names `scro add-key` |

Tests: the table tests of ui-states §5.3 for `addKey` and both CLI flows;
`browser.mjs` asserts the store button on the 390 × 844 first screen for an
offer and a paste; the vectors above on Go, the page and the CLI; the agent
host routes' refusals as `intake_test.go` pins the intake's.

## 9. Build order

Each step a commit series with its checks green and a decision: steps 1 to 4
are C219 to C222, and each later step adds a file in `decisions/`.

1. **The seal key and `credential.add`** (K1, K2): the page's own Add
   credential form stores with one tap and lets tokens use it. Fixes item 31
   (b) for a key pasted on the phone.
2. **Setup lines on the agent host** (K6): `scro setup env`, the refresh in
   `scro run`, Edit credentials' dialog. Fixes item 31 (c).
3. **Credential offers** (K3, K4, K9): `scro add-key`, the box, the vault
   listener reads, `#offer=`, the notice read, the gate's notices, the
   template comment. The owner's flow.
4. **Credential requests** (K5): `scro request-key`, `#request=`, the
   skill. Item 31 (d).
5. **`credential.put_many` on the seal key** (K10): the `.env` import in one
   tap, the intake's seal with `tokens`.
6. **CE.** `gate/skills/scro/SKILL.md` (step 4's rule); `proxy/AGENTS.md`'s
   invariants name the seal key's private half beside the vault key: never
   on disk, no route returns it; `GLOSSARY.md`; `proxy/PRODUCT.md`
   "Sequester" and "Out of scope" amended (K3).

D2 and D7 are independent of these steps. D7 makes the seal key exist from
setup; D2 makes pairing a computer no agent works on one tap.

## 10. Rejected

- **The vault page in the computer's browser** (item 31 a): K7.
- **The intake as it is**, with the phone first: the person opens an intake
  on the phone, types its code on the computer, then seals: 3 taps, and the
  order the owner's flow reverses.
- **A QR code of the sealed key** on the computer's screen, read by the
  phone's camera: it needs no network, but gives no notice, needs a link
  that carries the sealed key, and a second way to make an offer, with no
  token, on the vault listener. No machine needs it today.
- **An SSH relay through `scro-host`**: the admin account and `sudo` for each
  key, the custodian's door for a routine task.
- **The proxy process calling the gate process for each notice**: a new seam
  call where the gate's alerts poll the fetch listener (§7, §9); a 3 s poll
  gives the latency.
- **A request as a link the agent prints** (`#add=deepseek&for=buildbox`, C150's
  style): any agent could name any other; the box names the asking token.
- **A folder tokens follow:** §4.8.

## 11. Scope decisions

Each deliberate:

- **Replace from the computer**, to rotate a key (`--replaces
  deepseek-k3n9x2ab`), is left for later: `credential.add` with `replaces`.
  Replace keeps `credential.put`'s two taps until then.
- **A rehosted Pydantic AI Gateway key** (`host_env`) goes through the
  phone's form: an offer's hosts are its preset's.
- **A GitHub token by offer** stores as on the form, in the `github` group;
  the link to map its owner in the policy waits for items 19 and 21.
- **Item 30's asks** (renew a token, unlock) only get their place, the notice
  read.
- **Whether a running agent's shell tool sees an env file rewritten during
  its session** differs per harness and is not verified; the design relies
  only on `scro run` and new sessions.
- **iOS opening the notice's vault page link** takes the expiry alerts' path
  (C179), a link to the vault origin from the home-screen app, and is not
  checked on a device here.

## 12. New terms

| Term | Meaning |
|---|---|
| seal key | The HPKE key pair the proxy process derives from the vault key, so a secret can be sealed to the vault without the vault key. Its private half lives only while the vault key does, never on disk; its public half is served while unlocked. |
| credential offer | A key the person's computer sealed to the seal key and sent with `scro add-key`, with a proposed preset, label, folder and agents, waiting in proxy process memory for 10 min to be stored with `credential.add`. Its code, 8 digits, tells it apart on the phone. |
| credential request | An agent's ask for a credential of one preset, from `scro request-key`: no secret, in proxy process memory for 1 h. Answered once the asking token uses a credential of that preset. |
| notice read | `GET /v1/notices` on the fetch listener: the credential offers and requests the gate process notifies the person of. |

## 13. Decisions for the owner

Each a yes or no, with the recommendation. The owner answered on 2026-11-26:
yes to each as recommended, and no to K7, as recommended.

1. **K1.** Add the seal key, so storing a new credential takes one tap
   instead of two, and either passkey kind may sign it? **Yes.** The proxy
   process then sees the key at the store, as it does at every attach
   during a window; nothing changes at rest.
2. **K2.** Add `credential.add`, one change that stores a new credential
   and adds it to the tokens it names, without the second confirmation that
   Edit credentials asks? **Yes.** The grant is the screen's first line and
   its button; with `SCRO_PROXY_TOKEN_SET_CREDENTIALS=off` it stores only.
3. **K3.** Add `scro add-key`: the person's computer reads a key at a hidden
   prompt, seals it to the seal key and sends it through the proxy listener
   as a credential offer, and the phone stores it after the person checks
   the code? **Yes.** It amends `proxy/PRODUCT.md`: "Sequester" (a person
   may seal a new credential on their own computer and store it from the
   approver device) and "Out of scope" (a second local uploader).
4. **K4.** Tick the agents an offer proposes, marked "proposed" and named in
   the button, where a mint request ticks no credential (C150)? **Yes.** An
   offer brings its own key, and the code checks the sender.
5. **K5.** Add credential requests: `scro request-key` notifies the person,
   and an offer from the computer, a key pasted on the phone or a stored
   credential answers it? **Yes.**
6. **K6.** Serve each token's setup lines on the agent host, refresh the env
   file in `scro run` and with `scro setup env`, and drop the setup command
   from Edit credentials' dialog? **Yes.**
7. **K7.** Open the vault origin to the person's computer, so the whole
   flow runs in its browser with a synced passkey (item 31 a)? **No.** An
   agent on that computer can open the vault page and press its buttons, so
   a passkey prompt there can be one the person did not start, which C153
   rules out; the phone keeps every tap, and the tailnet template keeps "No
   pages" for it.
8. **K8.** Keep folders for display only, let an offer name one, and add no
   other grouping? **Yes.** A token's credential list already groups keys
   for use.
9. **K9.** Need only the proxy listener from the person's computer: pair a
   computer no agent works on with a token that names no
   credentials, and add 8080 to the admin machine's comment in the tailnet
   template? **Yes.**
10. **K10.** Move the `.env` import and the intake's seal onto the seal key
    and `tokens` too, one tap and two? **Yes**, as step 5, after the single
    key works.
