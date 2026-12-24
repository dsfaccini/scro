- C-replacement-prefill [vault page] The Enroll form of a machine offer that replaces a token starts from that token and names the credentials the new token keeps — a blank form took every credential from the machine with one tap.

The form takes the old token's machine name, label, credentials still stored
and expiry alerts. The lifetime does not carry over, as with **New token like
this** (C176), and neither do source CIDRs: an enrolled token has none
(C-hardware-machine-identity), and the form says that the new token works from
any address with the machine's key. The page reads the tokens and credentials
again before it fills the form, so an older read never decides it. The proxy
process accepts a replacement only under the old token's machine name, so the
form shows that name and says when the machine proposed another.

The offer names the token, and whoever runs setup wrote it. So the person
still compares the 8-digit code before the tap, and can untick any credential.
When the vault no longer stores the token, the form fills in nothing, says so,
and refuses before any tap.
