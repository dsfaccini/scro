- C-atomic-ca-bundle [setup] Each env file load writes the CA bundle to an exclusive temporary file in the same directory and atomically replaces the bundle only after the write succeeds — concurrent loads and readers need a complete bundle.

The loader requires a nonempty proxy CA, keeps system roots optional, and
sets the bundle to mode 0644 before renaming. A failed write removes the temporary
file and leaves the existing bundle in place. Subshells may share a shell
PID, so each load creates its own file with `mktemp`.

The CLI verifies ownership, file types and write permissions from the
filesystem root through the setup paths. On Linux it accepts sticky ancestors
such as `/tmp` when the next entry has a trusted owner. On macOS the CLI
requires ancestors writable only by their owners and accepts only ACL entries
that deny access. It sets a verified `~/.config/scro` to 0700. A directory
that grants group or other write permission needs fresh setup from a pinned
vault setup line. The person moves the old directory aside before reconnecting.
Installing or enrolling with forwarder setup accepts a group-writable bundle
and rebuilds it (C-enroll-preflight).
`scro doctor` reports those write permissions as a note.

`GET /v1/setup-lines` keeps the exact bundle line that released CLIs accept.
The CLI loads the env file from a verified descriptor. It replaces an exact
legacy bundle line in a private copy before sourcing it, even offline. A
successful refresh saves the atomic form to the env file.
