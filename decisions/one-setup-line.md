- C-one-setup-line [vault] After a mint the vault page shows one setup line, one copy button and the token forwarder's command; **Env file only** and **Every shell** fold under **Other ways to set it up** — every command takes the same line, so a choice before the copy makes the person wonder which line is theirs. Partly supersedes C261.

- The token forwarder stays the default, since it keeps the machine token away
  from the agents.
- Each folded way holds its own command, its hint and, under **Without the scro
  CLI**, its setup command.
- **Show setup lines** of a stored token keeps its choice, "Where scro applies":
  there each option copies a different command.
- `scripts/check-ui-static.mjs` refuses the removed picker, and
  `proxy/e2e/browser/browser.mjs` checks that the page has nothing to pick.
