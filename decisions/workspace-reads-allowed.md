- C-workspace-reads-allowed [gate] The gate `googleworkspace` allows reading mail, files and events by default — the person chose that access on Google's consent screen, and asking on every read trains people to approve without looking.

Drafts, labels, files created outside any folder, and events without guests on
the primary calendar are allowed too, since they reach nobody else. Sending,
sharing and inviting ask.

The cost: an agent that reads a mailbox can read password-reset links and
sign-in codes for other services. `mail.read` carries a loophole warning that
says so. A person who does not accept that sets `mail.read` to `ask` or signs
in without a Gmail scope.
