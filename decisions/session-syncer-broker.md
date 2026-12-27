- C-session-syncer-broker [gates] The `ss-broker` preset names one broker admin host and carries the gate `ssbroker`: reads pass, each write asks, and an `allow` covers a `controller` enrollment only when the rule names that tier — an agent can run throwaway machines without gaining one that commands the others.

Session Syncer passes messages between coding agents on a person's machines.
Its broker's admin API enrolls and revokes those broker machines.

- **Host.** Each broker runs on its own host, so the person names it
  (`scro key add ss-broker --host HOST`). A credential holds exactly one, as a
  lowercase DNS name with no port. The credential's gate, not a fixed host
  list, sends its requests to the gate, so a custom credential on the same host
  has no gate.
- **Routes.** The preset allows ten admin routes. The proxy process refuses
  every other method and path, and the classifier refuses them again.
- **Bodies.** The gate refuses a body that is cut, is not a JSON object, holds
  a key twice, or gives a field another type than the broker reads. A field the
  approval does not show goes under "Not shown here" and stops any grant.
- **Grants.** Only for an `ephemeral` enrollment, pinned to the broker machine,
  broker, projects and latest expiry, with any keys, and for a revoke of one
  broker machine. The built-in cap is 60 minutes and 10 uses.
- **Rules from now on.** Offered for the same two requests. The rule names the
  broker machine, the broker and, for an enrollment, the tier `ephemeral`. It
  covers any keys, projects and expiry.
- **Directory.** The approval shows each broker machine's tier, key fingerprint,
  expiry, projects and revoke time, so swapped keys or wider projects never
  read as before. It leaves out the enrollment times and the signature. scro
  neither checks the signature nor compares the directory with the last one,
  and the page says so: a comparison would need a lookup, and each machine
  checks the signature against its pinned root key.
- **Warnings.** What approving does beyond the request's values, such as what a
  controller can do, is part of what the person signs, so the gate app and the
  vault page both show it in the open.
- **Targets a request does not name.** A revoke does not prove the machine's
  tier, and a directory reaches every machine. Such a request asks. An `allow`
  that names the missing target does not match it; an `ask` or `deny` does.
- **No key check.** The preset has none: it would send the key to a host the
  person has not confirmed yet.
- **`scro doctor`.** An `ss_admin_` token outside the vault is a bypass. The
  machine's own `ss_host_` token in Session Syncer's key file is not: it is
  that machine's identity and reaches only the message API. Doctor notes the
  file when other users can read or write it.
