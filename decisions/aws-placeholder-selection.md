- C-aws-placeholder-selection [aws] The access key ID picks an AWS credential when several match or the machine token holds another under distinct names. The gate checks that credential and the proxy signs with it — an agent can use several keys and each request reaches AWS under the chosen key.

The proxy compares the access key ID in SigV4 `Authorization` with the
effective placeholders of AWS credentials the token may use. A missing,
unknown or ambiguous placeholder is refused before the gate. The selected
credential's rules must allow the request. With one match, placeholder
selection applies only when both the match and another AWS credential have
access key placeholder names and share none. `AWS_SECRET_ACCESS_KEY` and
`AWS_SESSION_TOKEN` do not count as access key names. The gate receives
exactly one candidate (partly supersedes proxy D106).

AWS credentials may share placeholder names, which the setup lines export
for the first holder. Give the second key its own names with
`scro key request aws --env NAME` to export its placeholder (partly
supersedes C414).

A verified STS account for the selected credential's current stamp that
differs from its signed policy mapping denies the call before classification
(partly supersedes C85 and C90). A missing or failed verification leaves the
candidate unmapped. Policy rules still use the target account when the
request names one.
