- C-workspace-reads-allowed [gate] The gate `googleworkspace` allows reading mail, files and events by default — the person chose that access on Google's consent screen, and asking on every read trains people to approve without looking.

Drafts, labels, files created outside any folder, and events on the primary
calendar are allowed too, as long as scro sees them reach nobody else. So these
ask: an event with guests or another organizer, an event that declines
meetings, a sharing setting, and content that becomes a Google file, whose
formulas may make Google fetch an outside address (not verified). Sending,
sharing and inviting ask.

The cost: an agent that reads a mailbox can read password-reset links and
sign-in codes for other services. `mail.read` carries a loophole warning that
says so. A person who does not accept that sets `mail.read` to `ask` or signs
in without a Gmail scope.
