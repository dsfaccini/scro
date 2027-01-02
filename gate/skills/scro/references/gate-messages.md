# Gate messages

`SKILL.md`, "Act on every gate message", holds the rows for a merge without its
head commit, a pending approval, a denial, a locked action and a policy deny.
Every other gate message has its row here:

| The message says | Do this |
|---|---|
| `… sits inside the longer word …` | Your text has the command only inside a path, URL or identifier, where a workflow that tests the text with `contains()` still fires. Follow the `… is waiting for approval …` row of `SKILL.md`. In your one line to the person, add that the command sits only inside the word the message names, and if the message says approving freezes the PR's head branch, tell them that too. Do not split or reword that word to get around the ask. |
| `scro is not set up yet` | The person has not signed the first policy. Stop GitHub work and tell them the onboarding address the message names. Send the request again once they signed it. |
| `could not read on AWS what the action changes` | scro could not look up the current state on AWS. Check that the bucket, role, policy or secret the request names exists. If it does, send the same request again once, after a minute; if it fails again, tell the person. The message names the AWS permission the vaulted key needs. |
| `changed on AWS since the person approved it` | AWS changed after the approval, such as a bucket policy or a role. Check the target again, then send the request again to ask again. |
| `the vault page cannot show its approval` | The request is too large for the person to review, such as a `DeleteObjects` of 1000 keys, or sends more fields, or a longer field name, than its approval can name. Do what the message says: send it as several smaller requests, or with fewer fields. |
| `denied a call with several AWS credentials`, `denied a call with several Cloudflare credentials`, `denied a call with several Fly.io credentials` | The proxy is set up wrong. Tell the person the message. |
| `could not read the event it changes`, `could not read the file's name` | scro could not look up on Google what the request reaches. Check that the event or the file exists. If it does, send the same request again once, after a minute; if it fails again, tell the person. |
| `names a draft but not its content` | Send the draft with its content, as `references/google-workspace.md` says. |
| `denied a call with several Google Workspace credentials` | Send the placeholder of one credential as the bearer token. `scro key list` names each credential's placeholder variables. |
| `denied a call with several message broker credentials` | Send the placeholder of one credential as the token. `scro key list` names each credential's placeholder variables. |
| `could not read … on Cloudflare` | scro could not look up what the request names on Cloudflare, such as the zone, the DNS record or the Worker. Check that it exists. If it does, send the same request again once, after a minute; if it fails again, tell the person. The message names the token permission the vaulted token needs. |
| `could not read … on Fly.io` | scro could not look up the app or the volume the request names on Fly.io. Check that it exists. If it does, send the same request again once, after a minute; if it fails again, tell the person. |
| `could not read … on Polar` | scro could not look up what the request names. Do what the message says: check the id, wait until the time it names, or tell the person the missing scope. |
| `could not tell whether a snapshot restores the volume` | scro could not read the volume's snapshots, so it counts the delete as destroying the volume, which no policy allows. Check that the volume exists, and send the same request again once, after a minute. If it fails again, hand the step to the person. |
| `the app still holds a volume` | Deleting the Fly.io app would destroy the volume and its snapshots, which no policy allows. Delete its volumes first, or give the person the dashboard link the message names. `references/fly.md` says how long a deleted volume still counts. |
| `could not read the app and its volumes` | scro could not check that the Fly.io app holds no volume, so it counts the delete as destroying one, which no policy allows. Check that the app exists, and send the same request again once, after a minute. If it fails again, hand the step to the person. |
| `could not tell whether it destroys a Durable Object` | scro could not read the Worker's settings, so it counts the delete as destroying a Durable Object, which no policy allows. Check that the Worker exists, and send the same request again once, after a minute. If it fails again, hand the step to the person. |
| `could not look up`, `could not check`, `could not compare` | scro could not read GitHub. Check that what the request names exists: the PR, issue, run, ref, release or commit. If it does, send the same request again once, after a minute; if it fails again, tell the person. Send it again by the same route, never by another, such as REST after a failed GraphQL call, even when `scro policy check` allows that route: the other route skips the check that failed. |
| `rate limit for the vaulted token is spent`, `fetch budget of the gate on the proxy process is spent` | A limit stopped scro's own lookup, not your request. Wait until the time the message names, then send the same request again once; if it fails again, tell the person. |
| `is not in the vault` | The policy names a GitHub credential the vault no longer holds. Do not retry. Tell the person to update GitHub tokens on the policy page. |
| `GitHub has no repo … that the vaulted token can read` | Check the repo name. If it is right, tell the person: the vaulted token cannot read the repo. |
| `Send the body with Content-Type: application/json` | Your client sent a JSON body without that header. Set the header in the client and send the request again, or send the same request with `gh api`, which sets it. scro never adds or changes a header. |
| `conditions on its …, and the request names none` | A rule needs a value this request does not carry, such as a workflow file. Send a request that names it, or tell the person which rule does not fit. |
| `its … was … and is now …`, `it no longer does what was approved`, `the merge pins head …` | GitHub changed after the approval: a PR's base or head, a release's commit or assets, the commit a dispatch's ref points to, an issue's labels. Check the target again, then send the request again to ask again. |
| `GitHub does not have the commit` (a push to the default branch or a tag) | Do what the message says next: push the commit to another branch first, then push again. When it says the repo has no default branch yet, push no other branch first, since that branch would become the default: create the default branch with one commit through the contents API as the message shows, fetch it, rebase onto it, push the rebased commits to another branch, then push the default branch (or for a tag, push the commit to another branch, then push the tag). |
| `already has … requests waiting for the person's approval` | Wait until the person decides them. Do not open more. |
| `already has 15 requests pending the person's approval, counting those it stopped waiting for` | Withdraw any abandoned asks with `scro approval withdraw <approval-id>`, or wait until the person decides them or they expire, an hour after each was asked. Do not open more. |
| `question_pending` | The person asked a question before deciding. Do not treat it as a deny. Run `scro approval reply <apr_id> "<plain-text answer>"` (or `scro bundle reply <id> "<answer>"`), running `scro approval ack <apr_id> --timeout 2m` first if checking takes more than 15s. `reply` waits by default until the person approves (`exit 0`), then re-run the original command within 15 minutes. |
| `… so scro froze its head branch …` | Auto-merge is on for that PR, a bot was told to merge or approve it, or a merge label is on it, so its branch takes no pushes. Wait until the PR merges or closes. For auto-merge, to push a fix now, turn auto-merge off with the command the message names, push, then ask again for auto-merge at the new head. For GitHub's merge queue, turning auto-merge off does not take the PR out: wait for the queue to merge it, or take it out of the queue as the message says, push, then ask again. For a merge label, removing it asks the person; once removed, push, then ask again to add it at the new head. For a bot, wait for the PR to close. In each case you may instead ask the person to unfreeze it: run `scro branch unfreeze <owner/repo>#<pr>` with the PR the message names, which notifies them, and push again once they have. |

## Grants on the generic gate

- The approval opens on "just once". Before you send several alike requests,
  such as a cleanup of ten items, tell the person to pick a time and the path
  pattern on the first one.
- The grant then covers up to 10 requests in 1 hour on paths that match the
  pattern `scro grant list` shows. Keep the method, query, headers and body the
  same: a request that changes one asks again.
- These ask each time: Tailscale device deletes and expiries, Hetzner Cloud
  server deletes on a credential without the `hetzner` gate, and every request
  this gate holds for npm, PyPI, crates.io or Polar.
- No grant bundle takes a generic gate action.
