- C-bot-start-routes [classify] A GitHub route that starts a bot is `bot.invoke`, and enabling Copilot's Agent Merge is also `pr.auto_merge` that freezes the PR's head branch until the PR closes — a bot started by a route acts with the same token and secrets as one a comment calls, so no route may be an easier way in, and a rule that allows auto-merge alone must not start Copilot.

- The routes, each with its `bot` and `command`, are in `gate/docs/actions.md`, "Chatops commands".
- GitHub's published description lets Agent Merge fix CI and resolve merge conflicts, and names no merge. It counts as an auto-merge because of its name and purpose, until GitHub documents that it never merges.
- GitHub's `auto_merge` field does not show Agent Merge. The `pr.auto_merge` action therefore carries a `command`, so its freeze is a bot command's, which only the PR closing or the person ends. A plain auto-merge freeze would end after two minutes.
- The request pins no head, so the action carries the head the PR has when the agent asks, and the re-check denies it when the head moved.
- Turning Agent Merge off is `pr.edit`, as GraphQL's `disablePullRequestAutoMerge` is. It ends no freeze.
- For a run whose instructions GitHub stores (`botRun` in `gate/packages/core/src/github/intent-facts.ts`), the approval page says what the bot works from instead of showing it. Denying would block every such run, since the request has no text to show.
- Creating or editing an automation, starting an agent task, and every write of a pull request or issue artifact stay `write.other`, which asks. `locked-category.test.ts` lists the agent and Copilot writes left there, so a new one fails the test until someone decides it.
