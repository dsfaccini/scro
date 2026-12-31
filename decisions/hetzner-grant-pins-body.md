- C-hetzner-grant-pins-body [hetzner] An exact server create grant covers only a byte-for-byte repeat of the approved request body; a `namePrefix` grant lets only the server name vary, its whole-word copies in `user_data` included — a passkey tap lets the agent repeat the same create, including the fields the approval names without showing their values.

The signed grant scope includes the request's body HMAC. The gate compares
it in constant time before a grant covers a create. Stored create grants
without a body HMAC cover no requests and are omitted from the grant list.
The time and use caps still apply.

The approval labels the grant "This exact create". Delete grants still
match by server name, including a re-created server with a new id. A
standing rule from "Stop asking" covers creates of that name with any body.

A `namePrefix` grant pins `bodyNoNameHmac` instead, the keyed HMAC of
`canonicalBodyWithoutName`. A test loop often writes each server's name into
its cloud-init `user_data`, so that form leaves out the name there too:

- The gate splits a `user_data` string at each occurrence of the request's own
  `name`. The canonical form is then the array `[members without name or
  user_data, segments]`. A body with no split stays an object, so no text in
  `user_data` can pass for an occurrence of the name.
- An occurrence next to an ASCII letter, digit or hyphen stays pinned:
  `preview-1` does not match inside `preview-10`. Any other character ends the
  name, `.` and `_` included, so `preview-1.example.com` matches.
- A name shorter than 6 characters, or one that forms no prefix, stays pinned
  in `user_data`, because a short name can equal unrelated text.
- Every other byte of `user_data`, another server's name and nested `name`
  fields such as `labels.name` stay pinned.

Accepted limit: a longer name can also equal text with another meaning, such as
an image or a path. A later create may then change that text, but only to its
own server name, which the signed prefix bounds.

A body whose `user_data` is not split keeps the HMAC it had before this rule.
A `namePrefix` grant signed before the rule, for a body whose `user_data`
repeats an eligible name, covers no later create, and the gate asks again.
