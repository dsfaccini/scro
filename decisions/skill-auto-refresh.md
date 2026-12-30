- C-skill-auto-refresh [cli] After a CLI upgrade, `scro run` replaces each installed copy of the agent skill that an older CLI wrote and nobody edited, and names an edited copy once per CLI version — an upgraded CLI must not leave agents reading an old skill, and scro never overwrites a person's edits silently.

- `scro setup skill` records the CLI version and the SHA-256 of each file it wrote in `~/.config/scro/skill-installs.json`. The record is outside the skill directory, so that directory holds only the release's files, whose hash `cli-release.yml` checks.
- A copy is unedited when every file in it has its recorded digest or the digest of this CLI's file. The second case, and the digests recorded after a failed write, let a later run finish a refresh that stopped halfway. A file scro cannot read counts as edited.
- v0.7.0 to v0.13.3 wrote `SKILL.md` alone and no record. `skill-refresh.ts` holds the digests of those files. Later releases record what they write, so that list never grows.
- A refresh installs no skill where none is, writes through no symlink, never replaces a newer CLI's copy, and does nothing in a confined run. Its failure never stops the command.
- Only `scro run` refreshes: an agent's session starts with it, and the managed shims go through it. `scro doctor` still changes nothing.
- A CLI built from source has version 0.0.0, so it never counts as newer and refreshes only copies without a record.
- Tests: `gate/apps/cli/src/setup/skill-refresh.test.ts`.
