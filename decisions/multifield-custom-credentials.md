- C-multifield-custom-credentials [vault, CLI] A custom credential may hold up to 8 named fields, secret or identifier, sealed as one secret and sent by placements in headers, Basic auth or the query — so a service that needs two keys is still one credential to store, rotate and release. A query placement needs a second confirmation, since a URL reaches logs a header does not.

- The fields are one secret: a JSON object of the secret fields, sealed as a
  single secret is. The seal formats, the record MACs of stored credentials
  and the rule that one credential matches a request stay as they were.
- An identifier field is shown and signed, and a machine gets its value. A
  value the person marks secret never appears outside the seal.
- Every secret field shares the credential's one placeholder, so a request
  that carries it in any placement picks the credential.
- The proxy process drops what the request itself puts in a header or
  parameter a placement fills. Rendered placements are capped at `16 KiB`
  (`store.MaxRenderedPlacementBytes`). Every secret field and exact
  wire-injected placement (including Basic base64 and percent-encoded query
  values) is scrubbed unconditionally from the response; language-specific
  URL-encoded, JSON-escaped, and base64 variants are admitted within the
  tiered redactor caps (`C-streaming-multiencoding-redactor`). Like the rest
  of the scrub it is a backstop: a service can still write a value another way.
- `query` returns after proxy D53 removed it, for custom credentials with
  fields only. No preset uses it, a carried socket refuses it, and the audit
  log names the parameter and never a secret field's value. A parameter that
  starts to carry a secret field needs the second confirmation again.
- Fields change only when the credential is stored again; Edit rules may move
  the placements. `scro key replace` takes every secret field at once.
- Left out: fields on a preset, on a credential with a gate, in
  `scro key add-batch` and in `scro key import`.
