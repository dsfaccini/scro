# Chatops matching

Design only, for the owner's decisions in §8. No product code, no
`DECISIONS.md` entry until he decides. Checked at `a2b4de9`.

## 1. The problem

`chatopsCommandsIn` in `gate/packages/core/src/github/policy.ts` finds a
chatops command with `chatopsKey(body).includes(chatopsKey(command))`: a
substring test on the folded text. Its callers are `withChatops` in
`classify/graphql-mutations.ts` and `chatops` in `classify/act.ts`, so every
comment, review, issue body and PR body goes through it.

A substring test cannot tell a command from a longer word that holds it.
`/gemini` (`bot.invoke`, D244) is inside `https://ai.google.dev/gemini-api/…`
and `models/gemini-2.5-flash`. `/deploy` (`deployment.create`) is inside
`https://vercel.com/docs/deployments`. Each asks the person, though the text
invokes nothing. When the problem was first reported, pydantic-ai's `docs/`
and `pydantic_ai_slim/` held 97 lines with `/gemini`, and its `tests/` 442
files.

D136 chose the substring test on purpose: a workflow's
`contains(github.event.comment.body, '/deploy')` reads the whole raw body, and
the line-start matcher of D68 let `ok, /deploy now` through
(`gate/docs/reviews/spar-03-core.md` §2).

## 2. What the design must keep

- **A miss is worse than a false ask.** A text that makes a bot or workflow
  act and does not ask lets an agent start a deploy, or a bot that holds
  secrets. Fail closed (`gate/AGENTS.md`, "Security invariants").
- **A chatops command only tightens** (D68). A change that makes fewer texts
  match is a loosening. It needs a passkey signature, and an agent's proposal
  dropping a chatops command or narrowing one other than `/gemini` to `word`
  must carry only that one edit and requires red confirmation before signing
  (remapping splits into a single-edit drop followed by an add once signed;
  `gate/docs/actions.md`, "High-impact actions"; D244, C495).
- **Signed policies keep their own list** (D244). `Policy.chatops` is one list
  per policy, for every repo.
- **No text hides a command**: the match ignores case, format characters and
  how whitespace is spelled (D136, `chatopsKey`).
- The person can be told the rule in one sentence.

## 3. Research

### 3.1 How each consumer reads the text

A chatops command has a consumer: the program that reads the text and acts.
The consumers read in three different ways.

**A workflow expression reads the raw text.**

- `contains(search, item)` "Returns `true` if `search` contains `item`" and
  "is not case sensitive"; `startsWith` and `endsWith` the same; `==` "ignores
  case when comparing strings"
  ([GitHub docs, expressions](https://docs.github.com/en/actions/reference/workflows-and-actions/expressions)).
  The expression sees the body as posted. A code fence, a quote or a link does
  not hide a command from it, and `contains(body, '/deploy')` is true for
  `https://vercel.com/docs/deployments`.
- Public workflows test a comment for `/deploy` in all three ways. GitHub code
  search, exact phrase under `.github/workflows`, on 2026-11-26:
  `contains(github.event.comment.body, '/deploy')` 113 results,
  `startsWith(github.event.comment.body, '/deploy')` 60,
  `github.event.comment.body == '/deploy'` 41. Search counts, not a census.
  `contains` is the most common form.
- A mention can be a workflow test too. The example workflow of
  `anthropics/claude-code-action` starts its job on
  `contains(github.event.comment.body, '@claude')`
  ([`examples/claude.yml`](https://github.com/anthropics/claude-code-action/blob/main/examples/claude.yml)).
  The action then tests the raw text itself with
  `(^|\s)@claude([\s.,!?;:]|$)`, on comments, reviews, issue and PR bodies
  ([`checkContainsTrigger` in `src/github/validation/trigger.ts`](https://github.com/anthropics/claude-code-action/blob/main/src/github/validation/trigger.ts)).
  So the job, with its checkout and its secrets, starts on any text holding
  `@claude`; Claude runs only on the word. The regex has no notion of Markdown:
  `@claude` on a line inside a code fence, or after `> `, matches.

**A chatops action or bot parses the raw text with its own grammar.**

| Consumer | How it decides | Source |
|---|---|---|
| `peter-evans/slash-command-dispatch` | first line only, which must start with `/`; the first token must equal a registered command | [`src/main.ts`](https://github.com/peter-evans/slash-command-dispatch/blob/main/src/main.ts) |
| `github/branch-deploy` | the body starts with the trigger, followed by whitespace or the end | [`triggerCheck` in `src/functions/trigger-check.ts`](https://github.com/github/branch-deploy/blob/main/src/functions/trigger-check.ts) |
| gh-aw `slash_command` | "The command must be the **first word** of the comment or body text" | [`command-triggers.md`](https://github.com/github/gh-aw/blob/main/docs/src/content/docs/reference/command-triggers.md) |
| Prow | a regex per line: `(?mi)^/lgtm(?: no-issue)?\s*$`; approve reads `(?m)^/([^\s]+)[\t ]*([^\n\r]*)` | [`lgtm.go`](https://github.com/kubernetes-sigs/prow/blob/main/pkg/plugins/lgtm/lgtm.go), [`approve.go`](https://github.com/kubernetes-sigs/prow/blob/main/pkg/plugins/approve/approve.go) |
| bors-ng | each line against `^(bors\|bros):?\s(.+)` | [`lib/web/command.ex`](https://github.com/bors-ng/bors-ng/blob/master/lib/web/command.ex) |
| Mergify | "only reads a command that starts the comment"; "`Please @Mergifyio rebase` runs nothing" | [docs.mergify.com/commands](https://docs.mergify.com/commands/) |
| Dependabot | "responds to simple commands in comments"; position unstated | [GitHub docs](https://docs.github.com/en/code-security/reference/supply-chain-security/dependabot-pull-request-comment-commands) |
| Gemini Code Assist app | commands `/gemini`, `/gemini review`, `/gemini summary`, `/gemini help` "in the main comments page on the pull request"; the parser is not published | [Google Cloud docs](https://docs.cloud.google.com/gemini/docs/code-review/use-code-assist-github) |

Every published grammar is stricter than a substring test, and none skips
Markdown. Two limits:

- The Gemini app's parser is closed. The same page says it "listens to
  comments from any pull request contributor, and decides whether it should
  respond". So no text match covers everything the app may answer; the gate
  can cover the documented command only. Its docs name pull requests only,
  and do not say what the app does with a `/gemini` in an issue.
- `@gemini-code-assist` (D244) is on neither docs page.

**GitHub's own mentions follow Markdown.** GitHub's mention filter takes
`@login` only after a non-word character, without a trailing `/`, and ignores
"mentions within `<pre>`, `<code>`, and `<a>` elements"
([`mention_filter.rb` in html-pipeline](https://github.com/gjtorikian/html-pipeline/blob/main/lib/html_pipeline/node_filter/mention_filter.rb)).
That is the only Markdown-aware reader found, and no consumer above uses it:
each gets the raw body in the webhook or the event.

### 3.2 pydantic-ai's own triggers

`pydantic/pydantic-ai` at `8374858`, `.github/workflows/`:

- `at-claude.yml` is the only workflow that tests a posted text. Its first job
  runs on `contains(…, '@claude')` over `comment.body`, `review.body`,
  `issue.body` and `issue.title`, and only for an `OWNER`, `MEMBER` or
  `COLLABORATOR`. Its `anthropics/claude-code-action` steps set no `prompt`
  and no `trigger_phrase`, so the action's own regex above decides.
- `pr-review-gates-events.yml` runs on every review and review comment and
  echoes one line. `pydantic-ai-pr-review.md` runs on a submitted review under
  gh-aw's role gate. `bots.yml` runs on labels. None tests the text.
- No workflow tests `/gemini`, `/deploy` or any other slash command.
- `.gemini/config.yaml` holds `code_review: disable: true`.
  `gemini-code-assist[bot]` has commented on 14 PRs there; the newest of them
  was opened 2026-07-03 (`search/issues`, `commenter:gemini-code-assist[bot]`).
  Whether the app is still installed, and whether `disable` also stops the
  `/gemini` commands, was not verified.

So in pydantic-ai today a `/gemini` inside a URL invokes nothing, and a real
`/gemini review` on a PR may or may not.

### 3.3 Can the gate know a repo's real trigger?

**For workflows, yes, and it already can.** Chatops discovery
(`gate/packages/core/src/github/chatops-discovery.ts`, D290) reads the
workflow files on the default branch, evaluates each job's `if:` and offers
every text a job tests as a chatops command for `bot.invoke`. The person runs
it from the policy page and signs the edits. It turns `contains`,
`startsWith`, `endsWith` and `==` into the same substring command, which is a
superset of all four.

**For apps, no.** A hosted app's trigger is not in the repo. Listing a repo's
installations needs the app's own JWT or organisation admin rights, which a
vaulted user token does not have.

**Reading the workflows on every request to loosen is not worth it.** It
would let the gate drop `/deploy` in a repo where no workflow tests it. Three
things stand against it:

- The default branch is not the whole truth. `issue_comment`, `issues` and
  `discussion_comment` run the default branch's workflow file, but
  `pull_request_review` and `pull_request_review_comment` run the one on the
  PR merge ref
  ([GitHub docs, events](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows)).
  A same-repo PR branch can carry its own workflow.
- A cached read goes stale, and stale here means a miss.
- Discovery is a budgeted fetch that only the signed-in person starts
  (`apps/web/src/server/github/discover.ts`). Running it for an agent's
  request changes that.

Discovery only tightens today. It should stay that way.

### 3.4 What Markdown changes

Nothing that helps. A workflow expression, the Claude action, slash-command
dispatch, Prow and bors all read the raw body. Skipping code fences, inline
code, quotes or links would let `contains(body, '/deploy')` fire on a fenced
`/deploy` without an ask, and would hand an agent a way to dodge the gate on
purpose. Markdown characters can serve one sound purpose: as the edge of a
word (§5).

## 4. Options compared

| Option | False asks of §1 | Miss it opens | Verdict |
|---|---|---|---|
| A. Substring for every command (today) | all remain | none | the problem |
| B. Whole word for every command | all gone | a `contains()` workflow fires on `x/deploy` or `/deployments`, and the agent can write that on purpose; 113 public workflows test `/deploy` this way | no |
| C. Whole word for `bot.invoke` commands only | `/gemini` gone, `/deploy` remains | the action is the wrong key: `@claude` is `bot.invoke` and its consumer is a workflow `contains()`; every discovered command is `bot.invoke` (D290) and is a workflow test by construction | no |
| D. Skip code fences, inline code, quotes, links | the backticked model id only; the URLs remain | every raw-text consumer in §3.1 | no |
| E. The gate reads the repo's workflows on each request | `/deploy` where no workflow tests it | stale reads, PR-branch workflows; apps stay invisible | no (§3.3) |
| F. Each command says how its consumer reads it | `/gemini` gone; `/deploy` remains | only what the person signs, per command | **recommended** |

B and C fail for the same reason: they pick the matcher by the command's shape
or action. What decides whether a text invokes anything is the consumer.
A workflow `contains()` fires on a substring. A bot with a grammar fires on a
word. The gate cannot see the consumer, but the policy can say it.

## 5. The recommended design

**One sentence for the person:** scro asks wherever a command's letters
appear, except for a command you marked "whole word", which asks only when it
stands as a word of its own.

- A chatops command gains an optional `match`. Absent means `anywhere`:
  today's substring test, the fail-closed default. `word` is the new kind.
- **`word`**: the command matches at a place in `chatopsKey(body)` where no
  letter, digit, `-`, `_` or `/` touches it on either side. Space, line
  break, backtick, `>`, brackets, quotes and `.,!?;:` are edges. So Markdown
  never hides a command; it only ends a word. Case, format characters and
  whitespace spelling fold as today.
- **A command is `word` only when its consumer is known to parse commands and
  never to be a workflow `contains()`**, with a source. In `defaultChatops`
  that is `/gemini` alone (§8, Q2 and Q3).
- `anywhere` → `word` is a loosening: the policy diff shows it as one and
  the person signs it; for commands other than `/gemini`, a proposal carrying
  it must hold only that one edit and takes the red confirmation (C495).
  `word` → `anywhere` tightens.
- Discovery keeps offering `anywhere` commands, since a workflow test is a
  substring test or narrower.
- A signed policy keeps its list as it signed it. Its `/gemini` stays
  `anywhere` until the person signs the edit.

Why `-`, `_` and `/` count as part of a word: `/gemini-api`,
`/gemini-enterprise-…` and `models/gemini-2.5-flash` are one path segment or
one id, and `https://gemini.google.com` puts `/` before the command. A `.`
does not join, so `/gemini.` at the end of a sentence still asks.

### The cases

Today's column is `chatopsCommandsIn` with `defaultChatops` at `a2b4de9`; the
first, second, third, fifth and sixth rows are the cases first reported,
each reproduced with `scro can`. The new column is a prototype of the `word` rule
above with `/gemini` as the only `word` command.

| Body | Today | New |
|---|---|---|
| `See https://docs.cloud.google.com/gemini-enterprise-agent-platform/models/model-versions#gemini-models` | ask `/gemini` | allow |
| `See https://ai.google.dev/gemini-api/docs/models` | ask `/gemini` | allow |
| ``Model id `gemini-2.5-flash`, path `models/gemini-2.5-flash` `` | ask `/gemini` | allow |
| `openrouter:google/gemini-3-pro-preview` | ask `/gemini` | allow |
| `See https://aistudio.google.com/docs/deprecations#gemini-2.5-pro-models` | allow | allow |
| `See https://vercel.com/docs/deployments` | ask `/deploy` | ask `/deploy` |
| `see https://example.com/gemini` | ask `/gemini` | allow |
| `see https://gemini.google.com/app` | ask `/gemini` | allow |
| `/gemini review` | ask `/gemini` | ask `/gemini` |
| `please /gemini summary` | ask `/gemini` | ask `/gemini` |
| `> /gemini review` | ask `/gemini` | ask `/gemini` |
| ``Run `/gemini review` on the PR`` | ask `/gemini` | ask `/gemini` |
| `/gemini review` alone in a code fence | ask `/gemini` | ask `/gemini` |
| `(/gemini review)` | ask `/gemini` | ask `/gemini` |
| `/gemini.` | ask `/gemini` | ask `/gemini` |
| `/Gemini review` with a zero-width space after `Gemini` | ask `/gemini` | ask `/gemini` |
| `ok, /deploy now` | ask `/deploy` | ask `/deploy` |
| `x/deploy` | ask `/deploy` | ask `/deploy` |
| `mail noreply@claude.ai` | ask `@claude` | ask `@claude` |
| `bors r=alice` | ask `bors r=` | ask `bors r=` |

The Vercel row keeps asking. `/deploy` names no known consumer: it stands for
whatever workflow a repo may have, and the most common such workflow fires on
that URL.

### What the build touches

- `ChatopsCommand` and `chatopsCommandsIn` in `github/policy.ts`;
  `defaultChatops` (`/gemini`).
- `diffChatops` in `github/proposal-diff.ts`, which compares command and
  action only, and flags non-`/gemini` loosening proposals for single-edit
  red confirmation.
- The policy editor's command row and the approval page's wording.
- `gate/docs/actions.md` "Chatops commands", `GLOSSARY.md` "chatops command",
  a `C` entry that partly supersedes D136.
- Tests: the table above, plus one per default command that a glued text still
  asks.

## 6. Scope decisions

- **Mentions stay `anywhere`.** A longer login can be the same bot
  (`@copilot-swe-agent`, `@dependabot-preview`), which `word` would let
  through. Their false asks are an email address or a longer login, both rare.
- **Generic slash commands stay `anywhere`**: `/deploy`, `/merge`, `/lgtm`,
  `/approve`, `/ok-to-test`. Prow reads `/lgtm` per line, but a repo's own
  workflow may test the same text with `contains()`.
- **`bors r=` cannot be `word`**: a name follows the `=` directly.
- **No match by surface.** The Gemini docs name PR comments only, so a
  `/gemini` in a new issue body likely invokes nothing. The docs do not say
  so, and a per-surface list is a second axis in the policy. Left out.
- **No `starts` or `whole` kind** for `startsWith` and `==` workflows.
  `anywhere` covers both; two kinds are enough to explain.

## 7. What works today without a change

A signed rule can already allow one bot on one repo: `allow bot.invoke` on
`pydantic/pydantic-ai` with `bot: "/gemini"` (`gate/docs/actions.md`, "Chatops
commands"). It stops the asks there, false and real alike, so it fits only a
repo where the app is known to be off.

## 8. Decisions for the owner

| # | Question | Recommendation |
|---|---|---|
| Q1 | Give each chatops command a `match`, `anywhere` by default and `word` by choice (§5)? | Yes |
| Q2 | Make `/gemini` a `word` command in the default policy? | Yes |
| Q3 | Make the default bot mentions (`@copilot`, `@coderabbitai`, `@dependabot`, …) `word` too? | No: rare false asks, and a longer login may be the same bot |
| Q4 | Make `/deploy`, `/merge`, `/lgtm`, `/approve`, `/ok-to-test` `word`? | No: a `contains()` workflow fires on the glued text, and an agent can write it on purpose |
| Q5 | Skip commands inside code fences, inline code, quotes or links? | No: every consumer found reads the raw body |
| Q6 | Switch a signed policy's `/gemini` to `word` without a signature? | No: it loosens a signed list; the person signs one edit |
| Q7 | Have the gate read a repo's workflows on each request, to drop commands no workflow tests? | No: stale reads and PR-branch workflows are misses; apps stay invisible |
| Q8 | Before Q2 ships, post `https://ai.google.dev/gemini-api/docs` as a PR comment in a repo with the Gemini app on, and confirm it does not answer? | Yes: the app's parser is the one unsourced assumption |
