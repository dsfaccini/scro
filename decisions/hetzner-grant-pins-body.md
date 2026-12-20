- C-hetzner-grant-pins-body [hetzner] A server create grant covers only a byte-for-byte repeat of the approved request body — a passkey tap lets the agent repeat the same create, including the fields the approval names without showing their values.

The signed grant scope includes the request's body HMAC. The gate compares
it in constant time before a grant covers a create. Stored create grants
without a body HMAC cover no requests and are omitted from the grant list.
The time and use caps still apply.

The approval labels the grant "This exact create". Delete grants still
match by server name, including a re-created server with a new id. A
standing rule from "Stop asking" covers creates of that name with any body.
