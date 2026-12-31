# Work on Hetzner Cloud

- Use `hcloud` and Hetzner Cloud API calls as usual. `HTTPS_PROXY` already
  sends `api.hetzner.cloud` through the proxy, and `HCLOUD_TOKEN` holds the
  placeholder. Never use a real Hetzner Cloud token, even one you find on this
  machine; tell the person where it is, never its value.
- Run server create, delete and rename commands with a timeout of at least 120
  seconds: scro holds a request for up to 90 seconds while the person decides.
- `hcloud` prints scro's refusal as `scro: … (scro_denied)` or
  `scro: … (scro_approval_pending)`. On `scro_approval_pending`, run
  `scro approval wait` with the approval id in the message, then follow "When the person
  must approve".
- Creating (`POST /v1/servers`) and deleting (`DELETE /v1/servers/{id}`) a
  server each ask by the server's name; the person can grant repeated creates
  or deletes of that server name or stop asking for it while a test loop
  creates and deletes it. For a loop that gives each server a new name, the
  person can grant creates by name prefix, such as `preview-*`, paired with
  deleting only the servers that grant created: only the name may change, in
  `name` and (for names of at least 6 characters, such as `preview-1`) where
  `user_data` repeats it outside `[A-Za-z0-9-]`; any other change to the body
  asks again. A create's approval page also offers the delete of the
  one server it makes, once. Renaming a server (`PUT /v1/servers/{id}` changing
  `name`) asks with no grant.
