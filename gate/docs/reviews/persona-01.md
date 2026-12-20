# Persona review 01: an OSS maintainer with several agents

**Verdict: adopt after fixes.** Routine work is as fast as without canupls, and
nothing I denied reached GitHub. But a git push that asks tells the agent
nothing. Releases and tags, the actions I most need to guard, get blind approval
pages, and a tag grant lets the agent move the tag. I would not run it for real
until those three are fixed and it has run once against the real GitHub.

## Who and what

I maintain a popular Python framework and run Claude Code, Codex and others in
parallel. A team I know had its GitHub credentials stolen. I want the agents to
keep their speed, with none of them holding a token that can merge, release,
change protection or mint keys. I review on my phone.

What I ran:

- canupls `overnight` at `24a9db4` and egress-broker `overnight` at `e7a8cfb`.
- `deploy/run-local.sh start` with `BROKER_BUILD=test`, pointed at the e2e fake
  GitHub (`e2e/src/fake-github/server.ts`, started standalone). The broker admin
  side was played by `egress-broker-testkit bootstrap`, so I did not judge the
  broker admin screens.
- The agent was a shell with a scratch `HOME` and only the setup lines from
  `docs/deploy/vm.md` step 6, plus the canupls CLI and the MCP server. Half way
  through I re-bootstrapped the broker as a second agent, `laptop-codex`.
- The approver was headless Chromium at 390×844 with an iPhone user agent and a
  CDP virtual authenticator (`agent_docs/browser.md`).

What I could not test:

- Web Push, because headless Chromium has no Push API in incognito.
- A real phone, Docker, the real GitHub, and token or vault expiry over days.
- Actually force-moving a tag. A local hook on this box blocks force pushes, so
  problem 2 rests on a dry run and the source.

## The day, from the agent's side

| Agent ran | canupls | Time |
|---|---|---|
| `gh pr view`, `gh repo view`, `git clone` | allow | 0.3–0.7 s |
| `gh pr comment 2 --body …` | allow | 0.5 s |
| `git push -u origin fix-counter` | allow | 0.47 s |
| `gh pr create` | allow | 0.43 s |
| `gh api …/issues/2/labels labels[]=bug` | allow | instant |
| `gh pr merge 3 --merge` (no pin) | deny, clear message | 0.45 s |
| `gh pr merge 3 --merge --match-head-commit …` | held, approved on phone, exit 0 | 33 s first time, 7 s routine |
| `git push origin main` (commit GitHub lacks) | deny, message hidden by git | 0.18 s |
| same commit pushed to a branch, then `main` | held, approved, landed | 23 s |
| `gh release create v1.2.0` | held, timed out, `canupls wait`, retry passed | 90 s + retry |
| `gh api -X PATCH repos/…` (settings) | deny, clear message | instant |
| `gh api -X PUT …/branches/main/protection` | deny, clear message | instant |
| `gh repo deploy-key add` | broker deny, no reason shown | instant |
| `gh repo edit --visibility public` | locked deny, clear message | instant |
| gate label `safe-to-test`, approved with a 1 h grant, then again | second one passed at once | 0 s |
| `git tag v1.3.0 && git push origin v1.3.0` | held 91 s, then a generic git error | 91 s |
| workflow dispatch `docs.yml` after my signed proposal | allow | instant |

What reached the fake GitHub matched what I approved: two `mergePullRequest`,
four `git-receive-pack`, and none of the denied writes. Every upstream request
carried the vaulted token, never the placeholder.

## Problems, ranked by how much they stop me adopting

### 1. A git push that asks or is denied tells the agent nothing

**Did:** the agent pushed a tag (`git push origin v1.3.0`), and before that a
commit GitHub lacked to `main`.

**Happened:** the tag push hung 91 s, then printed only this:

```
error: RPC failed; HTTP 403 curl 22 The requested URL returned error: 403
send-pack: unexpected disconnect while reading sideband packet
fatal: the remote end hung up unexpectedly
Everything up-to-date
exit=1 after 91s
```

The output has no `canupls`, no approval id and no link, and "Everything
up-to-date" is false. The push to `main` printed the same thing in 0.18 s.
canupls's real message is a good one, but I found it only with
`GIT_TRACE_CURL=1`:

```
canupls denied git.push on e2e-owner/widgets branch main: GitHub does not have commit 7e623e2…,
so the approval page cannot show what the push changes.Push the commits to another branch first
(git push origin 7e623e2…:refs/heads/<branch>), then push main again..
```

That message also has a missing space before "Push" and a double period.

**Expected:** git output that carries the canupls message, for example a
receive-pack report-status `ng` line, which git prints as
`! [remote rejected] main -> main (canupls: …)`. The skill's table covers only
messages that start with `canupls`. An agent that follows it has no row for a
bare 403 from git. It will retry, or tell me auth is broken. Pushes to `main`,
`release/*` and tags are the core ask flows, and they all go through git. The
skill should at least say: when a push fails with a bare 403, run
`canupls approvals --pending`.

### 2. Release and tag approvals are blind, and a tag grant lets the agent move the tag

**Did:** approved `release.publish` for `v1.2.0` and `tag.push` for `v1.3.0` and
`v1.4.0` on the phone.

**Happened:** the release page shows the repo, the tag, the method and URL, and
`Body SHA-256 70cb5863…`. It shows no target commit, no release notes, and no
word on whether the tag exists
([release-approval.png](persona-01/release-approval.png)). The tag page's
"Commit" is the annotated tag object's SHA (`a4bf6252…`), not the commit it
points at, `7e623e2` on `main` ([tag-approval.png](persona-01/tag-approval.png)).

I approved `v1.4.0` with **This tag for 15 minutes**. The confirm text said:
"Approve lets this request through, and tag.push on e2e-owner/widgets tag v1.4.0
from laptop-codex for 15 minutes or 20 uses". Then I checked a tag move:

```
$ canupls can tag.push e2e-owner/widgets --tag v1.4.0
allow: grant gr_T_o9p2dLTktplxpQ covers it; sending the request spends 1 use
```

`pinnedGrantTargets` in `packages/core/src/grant.ts` pins a commit only for
merges, default-branch pushes and statuses. So for 15 minutes the agent can
point `v1.4.0` at any commit it pushed to a branch, without asking. I did not
run the force push itself because a local hook blocks it.

**Expected:** for a library, a tag or a release is a PyPI publish. It is the
supply-chain action I bought canupls to guard. These pages need the commit the
tag resolves to, whether that commit is on the default branch, CI at that
commit, and the notes. A tag grant must pin the commit, the same way a
default-branch push grant does. The README lists the missing facts as a known
limit (D142). The unpinned tag grant is not listed.

### 3. On the phone I can't look at the change, and every approval costs scrolling and two passkeys

**Did:** approved merges and a push to `main` at 390×844.

**Happened:**

- The approval page has no link to GitHub: no PR, no compare, no commit. The
  only links on it are the nav links. I get counts ("files changed 1",
  "lines +3 −1", "sensitive paths none") but cannot open the diff.
- **Approve** sits 2,165 px down on a first-time merge and 1,774 px down on a
  routine one, which is 2.1 to 2.6 screens of scrolling
  ([merge-approval-top.png](persona-01/merge-approval-top.png),
  [merge-approval-bottom.png](persona-01/merge-approval-bottom.png)).
- Sessions end 30 minutes after sign-in and do not extend
  (`sessionTtlMillis` in `apps/web/src/server/sessions.ts`). An approval opened
  from a notification after that shows "Sign in to canupls" first. That is one
  passkey to sign in and a second to approve.
- After **Approve**, the page stays scrolled to the PR facts, and the
  confirmation is off screen at the top
  ([merge-after-approve.png](persona-01/merge-after-approve.png)). The
  confirmation also reads "Approved. The agent's next identical request goes
  through once, within 15 minutes.", although `gh` was waiting and had already
  merged. Only after a reload does it say "Approved and used."

**Expected:** a "View on GitHub" link to the PR or compare. Decision buttons I
can reach without scrolling, or a sticky bar. One passkey per approval in the
normal case. A confirmation that says the merge went through.

### 4. A deny does not stick, the queue lists requests no agent waits on, and "Deny all" has no undo

**Did:** I denied the gate label `deploy-prod` while no agent was waiting on it.
I let several holds time out. Then I tapped **Deny all from laptop-claude for
1 h**.

**Happened:**

- The agent retried the same request after my deny. It got no "the person
  denied" message. canupls opened a new approval
  (`apr_rkpHCw5zTsY468GJ` after the denied `apr_jMlxntCvndz3bI9V`), held the
  agent 90 s and asked me again. Only `canupls wait <old id>` reports the deny.
- Requests whose 90 s hold had ended still show as "waiting for you" and
  "5 waiting" ([approvals-five-waiting.png](persona-01/approvals-five-waiting.png)).
  They count toward the cap of five. In a burst of seven requests, four got
  `canupls: agent laptop-claude already has 5 pending approvals`. Two of the
  five slots were held by approvals from 4 and 8 minutes earlier, which no
  agent was waiting on any more. The approval page also says "The
  only request laptop-claude is waiting on." on approvals that are already
  consumed.
- **Deny all** took one tap, with no confirmation. It blocked reads too:
  `HTTP 403: canupls: the person denied all requests from agent laptop-claude
  until 2026-10-23T10:50:32.106Z`. Afterwards the Approvals page said "Nothing
  is waiting for you", showed no block, and offered no way to lift it. A grep
  for "unblock" in `apps/web/src` finds nothing. A fat finger on the phone
  stops an agent for an hour.

**Expected:** an identical request I denied in the last hour is denied at once
with "the person denied this at …". The list tells "the agent is waiting now"
apart from "the agent gave up; approving lets one retry through". Deny-all asks
"Block laptop-claude for 1 h?", shows the block with an Unblock button, and
lets me lift it with a passkey.

### 5. "Set up sensible permissions for my repos" is not yet pleasant or trustworthy

**Did:** as the agent with the skill loaded, I read `canupls policy` and
`canupls actions`, then proposed six edits. These let agents manage labels and
dispatch `docs.yml`, deny `issue.delete`, add a gate label, ask for merges to
the default branch, and shorten the merge grant cap. Later the agent proposed
`allow * on e2e-owner/*` plus an extra owner.

**Happened:**

- The skill gives no shape for `SetGrantCap`, so the agent guessed and got
  `canupls: The edits are not a valid proposal: Missing key at [5]["override"]`.
  The skill does not document `when` either. The agent learned it from
  `canupls policy --json`.
- The effective diff is honest about red and green, but it lists lines that did
  not happen ([proposal-diff.png](persona-01/proposal-diff.png)). It said
  `pr.merge on e2e-owner/widgets (off the default branch): ask → deny` and
  `workflow.dispatch on e2e-owner/widgets (workflow (none)): ask → deny`. After
  I signed,
  `canupls can pr.merge e2e-owner/widgets#9 --base develop` still answers
  `ask (rule 8: ask pr.merge on *)`. Six of the thirteen "less access" lines
  were about the one gate label, two of them `on (no repo)`. A security
  review screen with phantom lines teaches me to stop reading it.
- `allow * on e2e-owner/*` changed nothing, because a narrower `ask pr.merge on
  *` still wins. canupls accepted it silently, while the agent's reason said
  "stop asking for every merge and tag in e2e-owner". Neither the agent nor I
  was told the rule was a no-op. Signing it would leave a dead rule in the
  policy.
- A proposal is all or nothing, and **Reject** takes no reason, so the agent
  cannot learn what I wanted.

What worked: a locked loosening was refused up front, with
`credential.write is locked; a rule cannot loosen it`. Adding an owner showed
all 23 widened cells in red. Signing needed an explicit "I understand"
checkbox.

**Expected:** the edit shapes in the skill. A warning, to both the agent and me,
for an edit that changes nothing. A diff that shows only contexts a real
request can reach, in words ("merges into branches other than main") rather
than `(base (none))`. A reason field on reject that `canupls proposals`
returns.

### 6. One GitHub owner per broker

D154 limits v1 to one owner per fine-grained token. My agents work in the org,
in my fork, and in a second org. A fork-based PR (push to `me/repo`, open into
`org/repo`) needs two owners. The docs push me away from the classic token,
which is the only way around that. Onboarding step 4 also contradicts the
README: it says "A fine-grained token has one owner, so vault one token per
owner", while the README says one owner per broker.

### 7. The ops around it are friction I would have to carry daily or weekly

- There are two apps, two passkeys, two setup codes and two DNS names. The
  canupls setup code is `MGE3-FQEV-TNTM` and the broker's is
  `7WHQISYB6TII3WQI44MF775CZU`.
- The vault unlock window is at most 12 h (`EGRESS_MAX_WINDOW`), so I unlock on
  the broker site, not the canupls site, at least daily. Capability tokens live
  at most 7 days (`EGRESS_MAX_TOKEN_TTL`), so every agent machine needs new
  setup lines weekly. Both come from the broker config and docs; I did not
  exercise them over days. The canupls getting-started page mentions neither.
- When the vault is locked, the agent sees this:

  ```
  HTTP 503: 503 Service Unavailable (https://api.github.com/graphql)
  invalid character 'e' looking for beginning of value
  remote: egress-broker: vault locked
  ```

  The skill does not cover it, and I get no notification that the vault
  locked. Only `canupls whoami` says "vault locked".
- A deploy key is denied by the broker, not by canupls. `gh repo deploy-key add`
  prints only `HTTP 403: 403 Forbidden`, and `gh api` prints
  `egress-broker: no credential this token may use allows POST … (github-main:
  deny rule 20 matched …)`. Both contradict the README's "Every canupls deny
  message starts with `canupls`", and the skill has no row for either.

### 8. The docs drift where a new user copies them

- `docs/deploy/vm.md` step 6 omits `GIT_PROXY_SSL_CAINFO`. With its lines,
  `gh repo clone` fails: `SSL certificate verification failed: certificate
  signer not trusted. (CAfile: /etc/ssl/certs/ca-certificates.crt …)`. The
  broker admin page's own setup lines include it.
- The skill says "Keep `HTTPS_PROXY`, `SSL_CERT_FILE` and `NODE_EXTRA_CA_CERTS`
  as they are", but no setup line sets `NODE_EXTRA_CA_CERTS`.
- The CLI has to be built from a canupls checkout with bun, and the result is a
  110 MB binary. No doc says how to get it onto an agent machine, or where to
  install `SKILL.md` for Claude Code or Codex.
- The policy page heads the chatops table "COMMENT STARTS A LINE WITH", while
  `docs/actions.md` says a command matches "anywhere, mid-line and in quoted
  lines too".
- The policy page says `secret.write` covers "Codespaces secret", while
  `docs/actions.md` says Codespaces secrets are `codespace.access`.

### 9. Smaller things on the screens

- The PR title box is headed "PR #3 TITLE — WRITTEN BY THE AGENT". On an OSS
  repo a contributor usually wrote that title. "Untrusted text from GitHub"
  would be accurate.
- Merge and default-branch-push grants offer "This PR at this head commit for
  1 hour … up to 20 times". A merge pinned to one head cannot happen 20 times,
  so the option is noise on the screen I use most.
- If I refuse the notification permission, the page says "The passkey prompt
  was closed, timed out or found no canupls passkey." `subscribeHere` errors go
  through `errorMessage` in `apps/web/src/lib/client.ts`, which maps every
  `NotAllowedError` to the passkey text.
- The sign-in page says "An agent is waiting for your decision" for an approval
  that is already used.
- The approvals list shows no PR title, and no history of what I decided or
  what was allowed today. The audit log exists (D111) but has no page. After a
  credential scare, "what did my agents do today" is the first thing I would
  open.
- The policy editor is 23 phone screens long with no search. In practice I
  would edit only through proposals.

## Taps on a normal day (estimate)

My guess at a day: 5 merges, a release (one tag and one publish), 3 gate
labels or fork-workflow approvals, and 1 push to `main`. That is about 11
approvals. Each one costs a notification tap, often a sign-in passkey, two
screens of scrolling, Approve and an approval passkey: about 4 taps and 1–2
passkey prompts. That makes about 45 taps and 15–20 passkey prompts, plus the
daily vault unlock on the broker site. This is an estimate, not a measurement.
Grants do not help much here, because merges and releases are one-off by
nature.

## What I would be afraid of

- Releases and tags (problem 2): the riskiest actions get the least
  information, and an approval can be stretched to a different commit.
- An agent that misreads a git 403 and "fixes" it by hunting for a token. The
  skill tells it not to look for one, but git gives it nothing to act on.
- The broker VM. Whoever controls it while the vault is unlocked holds the
  token, and the unlock window is up to 12 h a day.
- Being the first to run it on the real GitHub, Docker and a real phone. The
  README marks all three unverified.

## Before I would run it for real

1. Make canupls messages visible in git output for every push that asks or is
   denied.
2. Give tag and release approvals real facts, and pin tag grants to a commit.
3. Add a link to the PR or compare on every approval, put the decision within
   reach, and drop the second passkey prompt.
4. Make denials stick. Mark stale holds. Add a confirmation and an Unblock to
   deny-all.
5. Make proposals precise: document the edit shapes, flag no-op edits, drop
   phantom diff lines, add a reject reason.
6. Run one end-to-end pass against the real GitHub on a throwaway repo.

## What delighted me

- Routine work costs nothing. Comments, labels, feature pushes, PR creation and
  clones answer in under a second, and I never saw them.
- Approving while `gh` waits is magic. `gh pr merge --match-head-commit` simply
  finished, 7 s after I tapped Approve.
- The deny messages that `gh` shows are the best I have seen from a policy
  tool. They name the action, the target and the reason, and say what to do:
  `canupls denied repo.protection on e2e-owner/widgets branch main: the policy
  denies it`, and the waiting message with the approval URL and "retry the same
  command within 15 minutes".
- The merge page leads with facts canupls looked up itself (head SHA, files,
  lines, sensitive paths, CI and checks). It fences the agent's text in a
  dashed "canupls did not check what it says" box and flags "First request from
  this agent".
- Onboarding is calm and honest: what canupls cannot see, how to scope the
  token, and an explicit "I understand that the changes in red give agents more
  access" ([onboarding.png](persona-01/onboarding.png)). It accepted the setup
  code typed in lowercase with spaces.
- `canupls can` and its MCP twin are exactly what an agent needs to plan.
  `canupls wait` exits 0, 2 or 3 with a one-line next step, and the MCP tool
  descriptions read like the skill.
- The pending cap of five, the one-tap panic button, and locked actions that no
  proposal can loosen. Even a wildcard proposal could not touch them.
