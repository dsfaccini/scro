- C-approval-names-unshown-fields [approvals] Name unseen request fields before the tap and refuse asks with more than the page can name. For GitHub Actions REST secret creation or updates, give the fully parsed encrypted payload a signed disclosure and keep unseen access scope and extras in the warning. — The person needs to know what the approval leaves unseen.

- For the GitHub Actions REST `PUT` operations
  `actions/create-or-update-repo-secret`, `actions/create-or-update-environment-secret`
  and `actions/create-or-update-org-secret`, one nonempty string `encrypted_value`
  and one nonempty string `key_id` in a strictly parsed body get one signed
  disclosure before the tap. Visibility, selected repositories and other
  unseen fields keep the warning. Unread bodies and other operations retain
  their existing warning or refusal.

- The helpers are `gate/packages/core/src/unshown.ts`: one fact,
  `request:unshown`, "Not shown here", which each presenter puts in the
  approval's first section, the one the vault page shows before the tap; and
  one context line, "Approving sends these fields unseen." or "Approving
  sends the body unseen." The gate app shows that line above its decision.
- The warning fact uses code style for the other unshown members because the
  agent chose their names. More than `unshownLimit` (16) members, or a name longer than
  `unshownNameLength` (64) characters, and the gate denies the ask as
  one the vault page cannot show (`unshownProblem`, in the authorize flow),
  with "Send it with fewer fields." 16 names of 64 characters take about 25
  lines of a 390 px phone screen, about half of it.
- The generic gate warns about the whole body. AWS, Google Cloud,
  Cloudflare, Railway, Fly.io, GitHub and Hetzner Cloud name omitted
  inputs when the gate can read their fields. A grouped mutation names
  the operation each omitted field belongs to. An opaque body is named whole.
- The generic gate keeps no body text: the gate's database and audit log
  hold its intent, which names the body by its body HMAC alone (C86,
  `gate/AGENTS.md`'s security invariants). Showing the body before the tap
  without storing it is not built.
- The generic and Hetzner Cloud gates show the address as sent in the first
  section when it carries a query, which the title leaves out.
