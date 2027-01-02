# Keys and credentials of this machine

## Ask for a key `scro key request PRESET` alone does not cover

- For `google-workspace` there is no key to paste. The person makes an OAuth
  client of type Desktop app at
  https://console.cloud.google.com/auth/clients, downloads its JSON file, and
  runs `scro key add google-workspace --client FILE --label LABEL --for AGENT`
  on their own computer. Give them that command with this machine's name.
- When no preset covers the service, scro still holds its key as a custom
  credential, however the service takes it: as a bearer token, `token`,
  Basic auth, a header of its own name or a query parameter, and as several
  values, such as an API key and an app key.
- For one key sent as a bearer token, `token`, Basic auth or a header, ask
  with the hosts, the narrowest allow rules and the placeholder name the task
  needs:
  `scro key request custom --host api.example.com --allow 'GET api.example.com/v1/**' --inject 'header x-api-key' --env EXAMPLE_API_KEY --label Example`.
  Add `--ask` for a call the person should approve each time and `--deny` for
  one the key must never make. The person reviews all of it in red, pastes the
  key on the vault page and signs it once.
- For a service that needs several values, or takes its key in the URL,
  `scro key request custom` does not work. Give the person the
  `scro key add custom` command for their computer. Name
  each value with `--field` and each place with `--inject`:
  `scro key add custom --label search --host api.example.com --allow 'GET api.example.com/v1/**' --field 'app_key secret env=EXAMPLE_APP_KEY' --inject 'query apikey <- app_key'`.
  Use a header when the service takes one: a URL reaches the service's logs,
  so the vault page asks the person to confirm a query parameter. Never write
  a secret into `--field`; the command asks for it at a hidden prompt.
- When this machine already has a key of the preset and the task needs a
  second one, such as a narrower Cloudflare token, ask under a name of its
  own: `scro key request cloudflare --env CLOUDFLARE_WORKERS_AI_API_TOKEN`.
  Each key gets its own placeholder, and a request picks the key whose
  placeholder it carries, so point the command at the new name. A name
  another key of this machine holds is refused.
- When a key this machine uses needs other placeholder names, such as when
  two keys of one service both hold `CLOUDFLARE_API_TOKEN`, run
  `scro key names CREDENTIAL_ID --env NAME`. It prints a link that opens
  the vault page's Edit placeholders with those names, and waits until the
  credential has them. Give the person the link, and never write them steps
  for the vault page. The credential id is the one `scro key request`
  printed, or the end of the name's placeholder value: `cloudflare-ypaaqvqu`
  in `scro-cloudflare-ypaaqvqu`. A credential with fields refuses it
  (`has_fields`): its names change only when the person stores it again with
  other `env=NAME` parts.
- When the person has several keys to add, write them the file of
  `scro key add-batch` with each credential's preset, label, machines and
  names, and never a key. They save it on the computer where they watch the
  agents and run the command there: one tap then stores them all.
- Never ask the person to run `scro key add`, `scro key add-batch` or `scro key replace` in this
  machine's terminal: anything running as their user here, a terminal
  multiplexer or another agent included, can read what they type. Each belongs
  on a computer where they watch the agents.

## Have the person limit the key by IP address

- Each time you ask for a key, tell the person to limit it to the vault egress
  IPs when the provider can. The vault page shows them, IPv4 and IPv6, each
  with a Copy button, on the screen that takes the key. The key needs every one
  it shows.
- scro does not give you these addresses. Never look them up or ask for them:
  point the person to the vault page. When it shows none, or the scro VM is
  behind NAT, the person sets `SCRO_EGRESS_IPS` for the proxy process.
- These providers have a filter:
  - Cloudflare, R2 included: Client IP Address Filtering on the token
    (`cloudflare.md`).
  - AWS: a policy condition on the IAM user (`aws.md`).
  - npm: Allowed IP Ranges on the granular token, as `/32` and `/128`.
  - Vultr: the access control list of the API user. The person adds the IPv4
    and IPv6 addresses, then disables the defaults `0.0.0.0/0` and `::/0`.
- GitHub fine-grained tokens, Polar tokens and Google OAuth clients have no IP
  filter of their own: say so. A GitHub Enterprise Cloud organization can add
  the addresses to its IP allow list.
- For another provider, tell the person to use its IP filter if it has one.

## Change this machine's credentials

- Run `scro key list` (or `scro whoami`) to see which credential ids this
  machine's token currently uses, along with their services, labels and
  placeholder names.
- To run one command with fewer credentials, use
  `scro run --only CREDENTIAL_ID -- COMMAND`. It asks no one and leaves other
  agents alone.
- When no agent on this machine needs a credential any more, run
  `scro key release CREDENTIAL_ID_OR_PRESET ...`. The person approves it with
  a passkey, since every agent that uses this token loses it. Exit 0:
  released, and the env file is rewritten. Exit 2: not decided yet; run it
  again to keep waiting. Exit 3: the person rejected it or kept some; do not
  ask again. If a later call fails with a message that names a released
  credential, ask for it back with `scro key request CREDENTIAL_ID`.
- When nothing anywhere needs a stored credential any more, such as after you
  moved a service to a new key, propose deleting it for good:
  `scro key delete CREDENTIAL_ID --reason 'replaced by openai-p4m7c2xd'`. The
  person reads your reason and every machine that uses it. Exit 0: deleted.
  Exit 2: not decided yet; the same command reads the answer. Exit 3: the
  person kept it; do not ask again unless something changed.
- When you know the stored credential id(s) this machine's token needs added
  (and optionally dropped at the same time), run
  `scro key request CREDENTIAL_ID ... [--release ID_OR_PRESET ...]`. It opens
  one change prompt on the vault page, notifies the person, waits up to
  100 s, and rewrites the env file once applied.
- To rotate a stored key this machine already uses without changing its id,
  rules, placeholder names, or policies, tell the person to run
  `scro key replace CREDENTIAL_ID` on their computer (with the id from
  `scro key list`), not `scro key add`. A `google-workspace` credential also
  takes `--client FILE`, and a `gcp` one `--stdin < FILE`. One passkey tap replaces the secret in
  place, so nothing changes on machines.
- When a credential this machine uses needs route-rule changes (such as a missing `allow` route on a `custom` credential, moving a route to `ask`, or widening a `custom` credential to another `--host`), run `scro key rules propose CREDENTIAL_ID --allow "METHODS host/path" ...` (supports `--allow`, `--ask`, `--deny`, `--remove-allow`, `--remove-ask`, `--remove-deny`, `--replace`, and `--host` / `--inject` for `custom` credentials; one with fields takes lines such as `api.example.com header X-App-Key <- app_key`). It validates rule syntax and host forms locally, prints the vault page link that opens **Edit rules** prefilled with the proposed diff and widening warnings, and waits up to 100 s for the person's passkey tap (`credential.set_rules`). Exit 0 once applied, 2 still pending. Give the person the link instead of typing manual Edit rules instructions.
- In a rule's path, `*` alone is one segment, `*` beside other characters is
  any text within that segment, and a final `**` is everything below. For
  names that share a start, write one rule such as
  `PUT registry.npmjs.org/app-*` instead of one per name or `*` for all. It
  takes `/app-` and `/app-cli`, not `/app-cli/x`. `**` is never part of a
  segment: `app-**` is refused. In an allow rule, a `*` beside other
  characters never takes an encoded `/`: `/@scope*` does not cover
  `/@scope%2fname`, the form npm sends to publish a scoped package.
- Never write the person step-by-step instructions for clicking through the
  vault page to tick or untick credentials: run `scro key release` to ask
  to drop them, or `scro key request` to send a one-tap prompt.

## Move this machine's keys with scro key import

`scro key import` moves the credentials on this machine into the vault. It
uploads them encrypted to a key the vault page made. The person reviews the
names and seals what they keep with their passkey. It reads `.env` files, AWS
profiles, and the npm, PyPI, TestPyPI and crates.io tokens in `~/.npmrc`,
`~/.pypirc` and `~/.cargo/credentials.toml` (or `~/.cargo/credentials`), and
lists `gh`'s login as left behind; `--source` limits it to one of
them: `env`, `aws`, `npm`, `pypi`, `cargo` or `gh`.

- Run `scro key import --code CODE --yes` when the person wants this machine's
  keys moved. Ask them to open an intake on the vault page (**Credentials**,
  **Add credential**, **Import from a machine**) and to give you the code it
  shows.
- Run it once per code. Each wrong code counts toward five, and then the
  intake closes. When it fails, show the person its message and let them
  decide.
- Never print the credentials it finds or the values in the files it
  rewrites.
