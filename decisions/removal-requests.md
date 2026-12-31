- C-removal-requests [keys,approvals,cli] An agent may ask, with a reason, that the person delete a stored credential (`scro key delete`) or remove a bundle template (`scro bundle delete`); only the person's passkey does it, on a page that names what stops working — obsolete authority should be easy to end, and an agent must not end it for others.

- A deletion signs `credential.delete` as the person's own does. The page names
  each machine that uses the credential. An agent may name a credential its
  token does not use, since a finished migration often leaves it with only the
  new key.
- A template removal signs `bundle.remove`, bound to the template's version and
  digest, so a new version cannot be removed by an old request. Any listed
  passkey signs it, since it only narrows.
- The reason is untrusted agent text: one line, at most 200 characters, always
  shown as the agent's. Notices never carry it.
- Keeping the credential or the template takes no passkey, and the agent reads
  that the person said no.
- `docs/design/credential-prompts.md` §5.7 and `docs/design/grant-bundles.md`
  §9.4.
