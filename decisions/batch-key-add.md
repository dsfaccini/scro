- C-batch-key-add [vault, CLI] `scro key add-batch` sends 2 to 32 credentials as one offer: one screen shows each in full, and one tap stores all or none. A key several share is typed once and stored as a credential of its own for each — so moving many keys costs one tap, and rotating or releasing one never changes another.

- The file `scro key add-batch` reads holds no key: `key_name` names a key
  that several credentials share, and each key is typed at a hidden prompt or
  read from a line of stdin. A refusal never repeats a `key_name`, since a
  person may have written the key there.
- One action, `credential.add_many`, carries every credential's full spec, so
  the one assertion covers each host, rule, name and machine. One commit
  stores them, with one audit record.
- Each distinct key is sealed once, to its place in the batch, and the offer's
  code covers every sealed key. The proxy process seals each credential's own
  ciphertext under the vault key.
- A failed key check, whether the service refused the key or did not answer,
  holds the whole batch, and so does a batch whose check has not run: the proxy
  process gives no challenge for it. A single offer stores after a failed
  check; a batch does not, because a person who reads up to 32 cards can miss
  one failure. A service scro has no check for shows "not checked" and does
  not hold the batch.
- The batch's screen edits nothing: label, folder and machines are the file's.
  The person stores all of it or rejects all of it. Reject needs no passkey,
  since it only drops what waits, but asks once more, since the person would
  have to type the keys again.
- Each card shows its rules, also where they equal the preset's (folded to one
  line each), and the buttons come after the last card: the one tap signs all
  of it.
- A machine name the vault does not know does not hold the batch. The screen
  names it before the buttons, and the credential is stored without it.
- Left to `scro key add`: a key that is a file or a sign-in (`gcp`,
  `google-search-console`, `google-workspace`, `azure`), an MCP OAuth
  sign-in, adding a new machine, and Cloudflare's choice to let agents do
  everything. `scro key replace` stays one key at a time.
