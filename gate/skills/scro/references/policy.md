# Policy edits and loophole warnings

## Write the edits of a proposal

Each example below is one complete edit of the GitHub policy. The other
policies take `AddRule`, `RemoveRule`, `SetGrantCap` and `RemoveGrantCap`,
in the shape `scro policy actions --gate <gate> --json` shows. AWS also takes
`MapCredential` (`references/aws.md`). GitHub's edits:

| Edit kind | Example |
|---|---|
| `AddRule` | `{"_tag":"AddRule","rule":{"action":"pr.merge","repo":"acme/web","when":{"base":"~DEFAULT_BRANCH"},"mode":"ask"}}` |
| `RemoveRule` | `{"_tag":"RemoveRule","rule":{"action":"label.manage","repo":"acme/web","mode":"allow"}}` |
| `AddOwner` | `{"_tag":"AddOwner","owner":"acme-labs"}` |
| `RemoveOwner` | `{"_tag":"RemoveOwner","owner":"old-org"}` |
| `AddGateLabel` | `{"_tag":"AddGateLabel","label":"deploy-*"}` |
| `RemoveGateLabel` | `{"_tag":"RemoveGateLabel","label":"safe-to-test"}` |
| `AddMergeLabel` | `{"_tag":"AddMergeLabel","label":"ship-it"}` |
| `RemoveMergeLabel` | `{"_tag":"RemoveMergeLabel","label":"merge-when-green"}` |
| `AddChatopsCommand` | `{"_tag":"AddChatopsCommand","chatops":{"command":"/ship","action":"pr.merge"}}` |
| `RemoveChatopsCommand` | `{"_tag":"RemoveChatopsCommand","chatops":{"command":"/lgtm","action":"review.approve"}}` |
| `SetChatopsMatch` | `{"_tag":"SetChatopsMatch","command":"/gemini","match":"word"}` |
| `SetGrantCap` | `{"_tag":"SetGrantCap","override":{"action":"pr.merge","cap":{"minutes":15,"uses":1}}}` |
| `RemoveGrantCap` | `{"_tag":"RemoveGrantCap","action":"pr.merge"}` |
| `SetReadCredential` | `{"_tag":"SetReadCredential","credential":"github-a1b2c3d4"}` |

Every policy:

- A rule names an `action`, its targets and an optional `when`, and a
  `mode`: `allow`, `ask` or `deny` (`ssh` rules take only `ask` or `deny`,
  never `allow`). `action` is an action name, a pattern
  with `*` for one segment, or `*`. A target or condition left out matches
  any; GitHub's rules always name `repo`. `scro policy actions --gate <gate> --json`
  shows the targets and conditions of that policy.
- Among the rules that match a request, a rule drops out when another
  matching rule is at least as narrow in every part (action, targets and
  each condition) and narrower in one. The strictest mode among the rules
  left applies. So a narrower `allow` beats a broader `deny`, a broad `allow`
  never loosens a narrower `ask`, and two rules each narrower in a different
  part tie, where the stricter one decides. To loosen a rule, add one with
  the same conditions and a narrower target or action.
- An omitted field ranks below `"*"`: for example, an `allow` with
  `"account": "<id>"` and no `resource` ties with a `deny` carrying
  `"account": "*"` and `"resource": "*"`, so the `deny` always wins until you
  add `"resource": "*"` to the `allow`. `scro policy show` emits a shadow
  warning for any rule in the policy that can never win against an incomparable
  stricter rule, and `scro policy propose` warns whenever a proposal introduces
  one, naming the shadowing rule and the missing `"*"` field(s) to add.
- `RemoveRule` names the rule exactly as `scro policy show --gate <gate> --json`
  prints it.
- `SetGrantCap` takes `{"minutes", "uses"}` within the action's
  `builtInGrantCap`, or `"none"` for no grants.
- Locked actions stay `deny` in every policy. Do not propose to loosen them.
- An `allow` of an action `scro policy actions --gate <gate> --json` marks
  `highImpact` is a high-impact edit. scro refuses a proposal that bundles a
  high-impact edit with any other edit, and refuses a proposal too large for
  its diff work budget. Split the edits so each high-impact edit is its own
  single-edit proposal, and never hand the person rule JSON to type in.
- scro refuses an edit with a key that policy's edits lack, such as GitHub's
  `repo` in another policy's rule. Write each edit in the shape
  `scro policy actions --gate <gate> --json` shows.
- When `scro policy propose` refuses the edits, it says what is wrong; for
  GitHub's policy it names the edit and prints a valid edit of that kind.
  Fix that edit and propose again.
- When `scro policy propose` warns that an edit changes nothing, the policy decides
  every request the same without that edit. Tell the person, and propose a
  narrower edit if the work still needs one.
- `scro policy proposals` shows whether the person applied or rejected a proposal,
  or whether you withdrew it.
  A rejected proposal can carry the person's reason. Read the reason before
  you propose again. The person may apply only some edits; the state then
  names them. Do not propose the edits they left out again unless they ask.
  Use `scro policy withdraw <proposal-id>` to withdraw an open (or stale)
  proposal you filed.

GitHub's policy:

- A rule is `{"action", "repo", "when", "mode"}`; `when` is optional.
  `repo` is `*`, `owner/*`, `owner/prefix*` or `owner/name`, lower-case.
- `when` takes only the conditions `scro policy actions --json` lists for the
  action. A value is `*`, `prefix*` or an exact value; a `bot.invoke`
  `command` is exact only. `~DEFAULT_BRANCH` in
  `base`, `branch` or `ref` matches the repo's default branch. `~GATE_LABEL` in
  `label` matches the gate labels. `"ownerListed": false` matches owners the
  policy does not list.
- `RemoveChatopsCommand` names the command exactly as `scro policy show --json`
  prints it.
- A chatops command takes an optional `"match"`: `"anywhere"`, the default,
  or `"word"`, which matches only where no letter, digit, `-`, `_` or `/`
  touches the command. `SetChatopsMatch` changes the match of a command the
  policy has, and keeps its action.
- A rule on `bot.invoke` can allow one command of one bot on a repo, such as
  `@coderabbitai review`: then a comment that is exactly that command goes
  through, and any other text to the bot still asks. Check with
  `scro policy check bot.invoke owner/repo#12 --bot @coderabbitai --command review`.
- When a text asks for `bot.invoke` only because a link or a model id holds
  `/gemini`, and `scro policy show --json` shows `/gemini` without
  `"match":"word"`, propose `SetChatopsMatch` with `/gemini` and `"word"`.
  The person signs it as a loosening.
- `SetReadCredential` sets the GitHub read credential used for gate lookups
  and unrouted reads. Use it when `scro whoami` or a lookup deny shows the
  current read credential is no longer in the vault. It must name a stored
  GitHub credential id in the vault (`scro key list` lists your token's
  credentials); the policy diff shows the swap as a loosening and the person
  signs it.
- High-impact edits — making a high-impact action `allow` (merges,
  auto-merge, approving reviews, pushes to the default branch or `release/*`,
  tags, releases, deployments, environment approvals, secrets, variables,
  workflow dispatch, approval and management, reruns of runs that
  `pull_request` did not trigger, commit statuses, invoking another bot,
  removing keys, tokens or access, publishing a security advisory or
  requesting its CVE, changing an advisory's collaborators — `scro policy actions
  --json` marks them `highImpact`), dropping an ask label or a merge label
  (`RemoveGateLabel`, `RemoveMergeLabel`), making `label.add` or
  `label.remove` of an ask label `allow`, dropping a chatops command
  (`RemoveChatopsCommand`; to remap one, drop it in its own proposal first
  and add the new mapping once signed), or switching any chatops command
  other than `/gemini` from `anywhere` to `word` (`SetChatopsMatch`) — can be
  proposed, but each must be proposed on its own (one edit per proposal) so
  a high-impact change never hides inside a larger proposal. The proposal
  review shows it in red under "Only you can make this change" and keeps the
  sign button disabled until the person ticks the confirmation.
- Switching `/gemini` from `anywhere` to `word` is a plain loosening (not
  red) because its reader, the Gemini Code Assist app, parses its own
  commands; it may sit with other edits.

## Explain and narrow loophole warnings

`scro policy show --gate <gate> --json` lists in `loopholes` the loophole warnings the person
sees beside the rules on the policy page. Each entry names the rule by its
index in `policy.rules`, from 0, and gives the `action`, the `risk` and the
`narrower` alternative. `scro policy show` prints each warning under its rule.

- When the person asks about the warnings, explain each one: what the rule
  lets leak outside scro, and the narrower rule the alternative suggests.
- To narrow a rule, ask the person for the values the narrower alternative
  names, such as the repos, the branch prefix, the workflow, the ref or the
  environment. Never pick these values yourself.
- Then propose, in one proposal, `RemoveRule` of the rule as
  `scro policy show --gate <gate> --json` prints it and `AddRule` of the narrower rule. A
  narrower `allow` of a high-impact action makes no request `allow` that the
  policy in force does not, so it needs no extra red confirmation.
- A warning stays beside a rule while the rule allows the action, however
  narrow the rule is. Tell the person what the narrower rule still allows.
  Never tell them the warning is gone.
