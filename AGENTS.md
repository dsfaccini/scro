# scro

scro gates what AI coding agents may do with the credentials they use. It is
one product that runs as two processes:

- The gate process, in `gate/` (TypeScript, formerly canupls). It classifies
  each request into actions and answers `allow`, `deny`, or asks the person to
  approve with a passkey. Read `gate/AGENTS.md` before you change `gate/`.
- The proxy process, in `proxy/` (Go, formerly egress-broker). It holds the
  credentials as ciphertext and attaches one only to a request that its
  allowlist and the gate allow. Read `proxy/AGENTS.md` before you change
  `proxy/`.

Read `agent_docs/machine-security.md` before you change machine setup,
token custody, the token forwarder, session groups, or how scro describes
its machine security boundaries.

Read `agent_docs/how-people-use-scro.md` before designing or placing a UI
surface, notice, or workflow.

The iOS app's push relay lives in `push-relay/`. Its protocol is in
`docs/design/push-relay.md`.

The plan for the merged product is `gate/docs/design/scro.md`. Code, env
prefixes, binaries and wire strings use the scro names (`docs/rename-scro.md`,
C147; the first rename's map is `docs/rename.md`, C9). The old names remain
only where a string enters a signature, hash or MAC, such as the
`egress-broker/v1/…` and `cram/v1/…` labels; in the placeholder marker, which
takes `cram` too; in `scro-host migrate-from` and the refusal of `CRAM_*`
variables; and in history: the frozen logs, `docs/canary/`, `docs/reviews/`
and `docs/research/`.

`GLOSSARY.md` is the vocabulary for both folders. Use its terms in code, docs,
logs and UI copy. Add a term there before you introduce a new concept. The
docs site shows the first sentence of a term's meaning when a reader hovers
over the term, so make that sentence define the term on its own.

## Roles

A task may name a role. Read the role's `ROLE.md` before you start.

- Onboarding owner: `agent_docs/roles/onboarding/ROLE.md`. Also read it
  before you change how a person moves a service's keys into scro or removes
  what bypasses scro: `scro doctor`, `scro key import`, `scro key add`,
  `scro key replace`, `scro setup`, the credential form, or the gate app's
  onboarding page.
  Its standing session is `claude --agent onboarding-owner`,
  `agy --agent onboarding-owner`, or Codex's `onboarding-owner` subagent.
- Design and UX owner: `agent_docs/roles/design-ux/ROLE.md`. Follow
  `docs/design/design-system.md` for routine UI bugfixes and copy edits; also
  read `ROLE.md` and `agent_docs/roles/design-ux/ui-change/SKILL.md` before you
  add a screen, change a layout or interaction pattern, or edit visual tokens in
  `gate/apps/web/`, `proxy/internal/admin/assets/` or `site/src/styles/`.
  Its standing session is `claude --agent design-ux-owner`,
  `agy --agent design-ux-owner`, or Codex's `design-ux-owner` subagent.
- SEO and AEO owner: `agent_docs/roles/seo-aeo/ROLE.md`. Also read it before
  you change `site/`, `site/pages.ts`, `README.md`,
  `gate/apps/cli/packaging/README.md`, `llms.txt`, `robots.txt` or public
  indexing and crawler settings.
  Its standing session is `claude --agent seo-aeo-owner`,
  `agy --agent seo-aeo-owner`, or Codex's `seo-aeo-owner` subagent.

## Text on screen

These rules govern every word the gate app and the vault page show.

- Show the fewest words that let the person act.
- Keep a sentence on screen only when the person needs it to act right now.
- Put every explanation behind an info hint, a fold or Details: why a thing
  works, what a term means, what happens later.
- Give a page or a section no intro paragraph. On tab-named views, omit the
  redundant visible title and put page help in a quiet `.about-end` fold at the
  end of the view (or a `44x44px` inline info hint in the policy bar); on
  non-tabbed views, cards and controls, put the explanation in a `44x44px`
  inline info hint beside the title or control.
- Keep the words an error, a decision and a passkey tap need: what failed and
  the next step, what each choice does, what the tap signs, and a warning the
  person must read before signing.

The reason: the person opens a screen to do one thing, often on a phone, and
every sentence they do not need pushes that thing further down. The gate app's
parts for this are `Page`'s and `Card`'s `about` and `Hint`
(`gate/agent_docs/web.md`); the vault page's are `details.about` beside a
heading and `details.help`.

## Moving between views

These rules govern how a gate app view loads and updates.

- Show a view's last content at once when the person returns to it. Never show
  an empty page or a loading line in its place.
- Refresh a view in place: replace its content once, when the new read
  arrives, and only where the content changed.
- Reserve the space each part of a view takes before its data arrives. Nothing
  below a part moves when its data lands.
- After the person acts, update the view from what the app already knows, such
  as the request they decided or the row they ended. Then read the server
  again in place, to confirm.

The reason: the person moves between views many times in a minute, often on a
phone. A view that blanks or jumps makes every tap feel slow, and content that
moves makes the next tap land on the wrong thing.

## Docs site

`site/` builds the docs site at `https://scro.dev/docs/` (Astro
Starlight, bun) from the user docs where they are. `site/pages.ts` lists the
published pages with their routes and one-line descriptions, in sidebar order.
The build also serves each page as Markdown at its route with `.md`, the agent
skill as `/docs/scro-skill.tar.gz`, and `llms.txt`, which lists every page.

- When you move, rename or delete a file that `site/pages.ts` lists, update
  `site/pages.ts` in the same commit.
- Edit a published page in its source file. `site/src/content/docs/` and the
  Markdown files and the archive in `site/public/` are generated and ignored
  by git.
- For a standalone page outside `/docs/`, set its root canonical in the Astro
  page and move its directory and sitemap entry in `site/scripts/postbuild.ts`.
  Use a build route that does not collide with a docs page. Keep links to
  shared assets rooted at `/docs/`.
- In guides, put verification and history notes in closed `<details>`
  blocks with a short `<summary>`. Keep instructions the reader needs in
  the guide's main flow.
- A blog post is a dated piece, served at `/blog/<name>/`. Write it as
  `docs/blog/<date>-<name>.md` with an H1, and list it first in `posts` in
  `site/pages.ts`, with the slug `blog/<name>`, its date and a description.
  The blog and its index at `/blog/` build only once `posts` lists one. A
  page you keep current, such as `docs/why-scro.md`, goes in the docs.
- A legal page, such as the terms or the privacy policy, serves at
  `/<slug>/`. Write it as `docs/legal/<slug>.md` with an H1 and its effective
  date, and list it in `legalPages` in `site/pages.ts` with a description.
  The site publishes its text as written, and the footer of every docs page
  links it. Change its text only with the product owner's approval.
- Keep Cloudflare Access in front of `scro.dev` until the pre-launch
  static SEO and discovery items in `agent_docs/roles/seo-aeo/ROLE.md` are live
  and the product owner approves lifting it.
- Write none of scro's prices in a doc, published or not: no plan,
  subscription or fee amount. The pricing page is their only source: a doc
  that needs a price links to it, and until that page is published, a doc
  gives neither a price nor a link.
- Published pages show no decision ids: the sync step drops each id in
  parentheses, such as "(C-decision-files)", "(C128)" or "(proxy D124)". Write
  each sentence so it reads whole without its ids.
- `/docs/demo/` is the interactive demo (`site/demo/README.md`).
  `site/scripts/postbuild.ts` copies it to the homepage, which is its
  canonical URL and the only page Google reads the site name from. The build
  records its data from the real gate, CLI and proxy, and builds the gate app
  and the vault page into it. Run `bun install` in `gate/` and put Go on
  `PATH` before `bun run build` in `site/`.
- Before you deploy `site/`, and after you change `site/demo/`,
  `gate/apps/web/demo/` or a test that records the demo's data, run
  `bun scripts/demo-browser.ts` in `site/` after the build. It plays the
  whole demo in headless Chrome; no CI runs it.
- No CI deploys `site/`. Deploy from `main` after that check: in `site/`,
  `wrangler deploy` uploads `dist/` to the Worker `scro-docs`
  (`site/wrangler.jsonc`). Its Cloudflare token needs Workers Scripts edit on
  the account, and DNS and Workers Routes edit on the zone `scro.dev`. Through
  scro, run the installed `wrangler` binary: `npx` can bypass the proxy.

## Review of a docs change

Before you push a change to a doc, have a reviewer with a fresh context review
it: a subagent or a new session that has not seen your work. A doc is a page
`site/pages.ts` lists, `GLOSSARY.md`, or a Markdown file under `docs/`,
`gate/docs/` or `proxy/docs/`, except the history in `canary/`, `reviews/`
and `research/`.

- Give the reviewer the diff, this file, and the code and docs the change
  describes.
- Ask for every finding, each with its confidence: a statement the code
  contradicts, another doc the change leaves in disagreement, a term
  `GLOSSARY.md` lacks or defines another way, and a broken rule of this file.
  No finding is a valid answer.
- Also give it the question, and only the question, of each row of
  `agent_docs/doc-questions.md` whose answer a changed file gives. Ask it to
  answer each one from the docs before it reads the code. Compare its answer
  with the row's right answer, and count a wrong answer as a finding.
- Fix each finding, or say in your report why you left it.

The reason: the writer of a doc stops seeing its gaps after a long session,
and a fresh reader with the rules in mind finds them.

## Docs that answer

People and agents learn what scro can do from the docs, the agent skill, the
CLI's help, the MCP server's tool descriptions and scro's messages. Each
should give the right answer at the first read.

- When an answer drawn from them turns out wrong, find the text that led to
  it, or the place that lacks the answer, and fix it there. When an open pull
  request changes that file, post the fix as a review comment there instead.
- When the right answer shows a gap in scro itself, such as a command that
  lacks what the server supports, fix the code in the same change. When the
  fix has to wait, open an issue in this repo: the text says what works today
  and links the issue, and so does the log row.
- Add the question to `agent_docs/doc-questions.md`, with the right answer,
  the file that gives it and a quote of the text that misled. Add the row in
  commit that makes the fix.
- When your change makes a row's answer wrong, or moves it to another file,
  update the row in the same commit.

The reason: the text that misled one reader misleads the next until someone
traces it, and a wrong answer about what scro can do sends people around
scro.

## Testing

- Choose the lowest test layer that exercises the boundary your change touches, rather than running every layer on every edit:
  1. Fast unit, lint and typecheck (`bun run check` in `gate/`, `make check` in `proxy/`): run first whenever pure logic, classifiers, evaluators or single-package handlers cover the change.
  2. Targeted single-process browser checks (`bun run browser` in `gate/`, `make browser` in `proxy/`): run after layout, accessibility, CSP or single-origin UI changes.
  3. Autonomous rehearsal (`bun run rehearse <scenario>` in `gate/`): run during iteration whenever a change crosses process, origin, browser, relay, cache-header or real-CLI boundaries, or when reproducing a multi-component bug against local test upstreams is faster than mocking.
  4. Cross-process Vitest seam suite (`bun run e2e` in `gate/`, `make e2e` in `proxy/`): run for full pre-merge seam regression coverage.
- Before you run or extend autonomous rehearsal, read `gate/agent_docs/rehearse.md`.
- For each new surface, consider TLA+ before choosing tests. Use a model
  when a property depends on the order of events, such as concurrent
  requests or recovery after a restart. See `verification/README.md`.
  In the pull request description or direct-to-main commit message, name
  the properties the model checks or explain why tests can cover the
  relevant behavior directly.
- Test user workflows and observable experience through their real entry
  points. Keep a check that can fail for each security or performance
  invariant the change affects. Remove cases another test already covers
  when they add no distinct behavior or failure mode.
- Point each scro testing agent or skill to this section when you create
  or revise its instructions.

## Workflow

These rules are for the maintainers' agents. An outside contributor follows
`CONTRIBUTING.md`.

- `main` is the integration branch.
- A bare `#N` names an issue of this repo. Cite no issue of the private
  repo: not in a file, a commit message or a pull request.
- Link each new issue as a GitHub Sub-issue under its matching pinned epic:
  `#27` (CLI, setup & local safety), `#28` (presets, rules & provider gates),
  or `#29` (deploy guides, packaging & docs), with
  `gh api -X POST repos/dsfaccini/scro/issues/<epic>/sub_issues -F sub_issue_id=<issue-id>`.
- Work in the main checkout on `main`. Use a branch in its own git worktree,
  cut from `origin/main`, only while another agent edits overlapping files at
  the same time. Keep each branch to one concern.
- Before every commit, run the check of each folder you changed: `bun run check`
  in `gate/`, `make check` in `proxy/` and `push-relay/`, and `bun run build`
  in `site/`. After a change to any Markdown file, also run `bun run sync`
  in `site/`. A commit with a failing check does not merge.
- On `main`, when the checks pass, rebase on `origin/main`, resolve conflicts
  yourself, and push with `git push origin HEAD:main`. Fast-forward only; never
  force push.
- A branch reaches `main` only through a pull request. Open it with
  `gh pr create --base main` as soon as the branch's checks pass, so the review
  and its discussion happen on GitHub.
- Put `Fixes #N` or `Closes #N` in the pull request description for each
  issue in this repo the change resolves. Record private issue links in the
  private merge handoff.
- The reviewer posts each finding as a review comment on the pull request. The
  branch's author answers each one with a commit or a reply.
- Before merging, the reviewer verifies the closing keywords and GitHub issue
  links for each resolved issue in this repo. The reviewer merges with
  `gh pr merge --squash` once CI is green and no review thread is open.
  The squash commit message keeps the branch's commit messages.
- A pull request that adds a gate also needs a review by the design and UX
  owner (`agent_docs/roles/design-ux/ROLE.md`) before it merges. Ask for that
  review when you open the pull request. In its description, show the gate's
  approval page and policy page at phone width, and quote each refusal the
  gate can send an agent, so the review needs no build. The reason: each gate
  brings its own approval page, policy page and refusals, and the person must
  find them alike from one gate to the next.
- To resolve a conflict on a pushed branch, merge `origin/main` into it. Never
  rebase a pushed branch: that needs a force push.
- Push over HTTPS only.
- Never run `git pull`. It needs David's interactive approval, and the call
  blocks until he answers. Use `git fetch` and `git rebase origin/main`.

## CI

- Run CI on GitHub-hosted runners. Use `ubuntu-latest` unless the job needs
  another platform. Give jobs that need no write access `permissions:
  contents: read` and set `persist-credentials: false` on their checkouts.
- `cli-release.yml` restores no cache: every setup step in it turns its cache
  off so release builds use fresh dependencies.
- Each folder's workflow runs on a change to its folder or its workflow file:
  `gate-*.yml` for `gate/`, `proxy-*.yml` for `proxy/`, `push-relay-ci.yml`
  for `push-relay/` and `image-ci.yml` for `image/`. The push relay and image
  workflows run on pull requests and pushes to `main`, and skip changes to
  their Markdown files.
- `gate-ci.yml` and `proxy-ci.yml` also skip a push that changes only the
  negated paths in their `paths` lists. When a test starts to read a file that
  a negated path covers, make that file trigger the workflow again in the same
  commit: drop its negation, or list it after the negations, as `proxy-ci.yml`
  lists `proxy/docs/vault-relay.md`.
- `gate-docker.yml` and `proxy-docker.yml` run only on a push that changes a
  file their image is built from, a file a step reads, or the workflow itself.
  The header comment of each lists those files. When the image starts to read
  another file, or a step reads one, add that path to the workflow's `paths`
  list in the same commit.
- When a check starts to read a file in the other folder, add that path to the
  workflow's `paths` list in the same commit.
- `site-sync.yml` runs `bun run build:docs` (static UI check, sync, Astro build,
  discovery files, link/SEO/AEO/budget/parity/private-leak checks) on a pull
  request or a push to `main` that changes a Markdown file, `site/`,
  `gate/apps/cli/packaging/names.json`, `gate/packages/core/src/`,
  `scripts/check-ui-static.mjs`, or `docs/design/tokens.json`.
- `seam-e2e.yml` runs the cross-process e2e only on a pull request or a push to
  `main` that changes a path in its `paths` list. A change that moves seam code
  updates that list in the same commit.
- `aws-models.md` is the AWS model job (C34, C38), `cloudflare-models.md`
  the Cloudflare model job (C354), `railway-models.md` the Railway model
  job (C403), and `fly-models.md` the Fly model job (C439). Each is a GitHub
  Agentic Workflow that runs weekly and on dispatch. `verification-critic.md`
  is a GitHub Agentic Workflow that runs only on manual dispatch from the
  default branch. When you edit a GitHub Agentic Workflow, regenerate its
  `.lock.yml` with gh-aw v1.0.1:
  `gh extension install github/gh-aw --pin v1.0.1`, then
  `gh aw compile <name> --strict`, such as `aws-models`. Commit both files and
  `.github/aw/actions-lock.json`. When `gh aw version` prints another version,
  run both commands with `XDG_DATA_HOME` set to a directory of their own, so
  the installed version stays.
- `cli-release.yml` releases the CLI (C143, C146). It publishes only on a
  `v<X.Y.Z>` tag, then its `registry` job installs the published version from
  npm and PyPI on each platform. A dispatch builds and installs but publishes
  nothing. A push to `main` that changes the packaging (its `paths` list)
  builds and installs on linux-x64 only. Its `npm` and `pypi` jobs run in the
  GitHub environments of those names. The registries' trusted publishers name
  the workflow file and the environment, so renaming either breaks publishing.
  The command and package names live only in
  `gate/apps/cli/packaging/names.json`.
- When your change adds a CI job or step, or a test much slower than the rest
  of its suite, name it and its runtime in your report. Every push waits on
  CI.

## Research log

The research log is `docs/research-log.md` in the private repo,
`dsfaccini/scro-private`: every question an agent researched for scro, with its
answer and the doc that holds the sources. Skip this section when you cannot
read that repo.

- Before you research a question, search the research log.
- When a row answers it, use that answer and its doc. Re-check a price or a
  vendor fact older than a month.
- When you finish research someone could ask again, add a row there when
  you push the change it informed.

The reason: several sessions research for scro at once, and research costs
the most to repeat.

## Telemetry

`docs/design/telemetry.md` §2 is the counter list: every value scro's weekly
telemetry report may carry besides the install id. Telemetry is planned, not
built.

- When your change adds or changes a feature, decide whether the feature
  needs a counter.
- A feature is a page, a UI flow, a CLI command, an action, a preset, a
  change or a setting.
- A feature needs a counter when the team cannot otherwise tell how people
  use it.
- Add each counter the feature needs to the counter list in the same commit.
- Give each counter its name, its type from §2.1, its source and why it is
  safe.
- When your change removes or renames what a counter counts, change that
  counter in the same commit.
- Never put a secret, a path, an address, an id or free text in a counter.
- Never put the name of a repo, an owner, a host or a person in a counter.
- Add a type to §2.1 only with the product owner's approval.

The reason: the counters show how people use scro, and the published list
is the promise of what leaves a scro VM.

## Decisions

- Keep commercial product material in the private repository until the
  offering it describes is available (C-docs-publication).
- Log every product or design decision that a later change must still respect
  in a file of its own, `decisions/<name>.md`, so that parallel branches never
  edit the same lines. Name it for what it decides, in two to five lowercase
  words joined by hyphens. Cite it as `C-<name>`, such as (C-decision-files).
- Write its first line as `- C-<name> [area] decision — why.`: at most 400
  characters, plain words, glossary terms. Write the why as the goal the
  decision serves, so a reader can judge cases it does not name.
- Below a blank line, add the details worth keeping, such as build steps, test
  names and how it came about.
- A fix that sets no such rule goes in its commit message only; the release's
  `CHANGELOG.md` entry picks up the ones users notice.
- To read every decision in force, run
  `cat DECISIONS.md; grep -h '^- C-' decisions/*.md`.
- `DECISIONS.md` and `DECISIONS-HISTORY.md` hold C1 to C568. Never add a new
  decision there.
- When later decisions together replace all of an older one, append
  `(superseded by C-<name>)`, naming them, to the older one's first line. Move
  its file to `decisions/superseded/`. A numbered one leaves `DECISIONS.md`, and
  its entry in `DECISIONS-HISTORY.md` takes the note; copy the line there first
  if it has no entry.
- When they replace only part, rewrite the older one's first line, or its line
  in `DECISIONS.md`, to what still holds, and append
  `(partly superseded by C-<name>)`.
- `gate/DECISIONS.md` and `proxy/DECISIONS.md` are frozen history. Never add an
  entry there. The only edit they get is appending `(superseded by C-<name>)` to
  an entry that a decision supersedes, or `(partly superseded by C-<name>)` when
  the decision replaces only part of it.
