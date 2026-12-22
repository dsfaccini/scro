- C-own-mail-parser [proxy] The proxy process reads mail with a strict parser of its own and refuses what recipients could read in different ways — the approval must show what every recipient sees, and the process that holds the vault adds no dependency for it.

`proxy/internal/workspace` `ParseMail` refuses a repeated address or subject
header, a stray CR or LF, an address that does not parse, a `Resent-*` header
and a charset outside a short list. A lenient parser would guess, and Gmail
could guess differently. The vectors both processes test are
`proxy/docs/testdata/googleworkspace_mail.json`.
