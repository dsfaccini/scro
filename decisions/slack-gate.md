- C-slack-gate [slack] The `slack` gate classifies Web API calls by method name from one closed table, refuses a method it does not list, and asks before it posts, shares or invites, judged by who would see it — the path says nothing of the risk, so the person must see the conversation and the message before the tap.

- Both presets, `slack` (bot token) and `slack-user` (user token), carry the gate. They share their rules, and the placeholder picks the credential. No preset ships a Slack token without the gate.
- A bot token reads every conversation the bot is in without asking, private channels and its own direct messages included: someone added the bot to each. A user token asks before it reads a private channel or a direct message.
- A conversation scro cannot read asks: it never matches an `allow` rule that names an audience and gets no grant. Refusing would block a bot that only has `chat:write`.
- A rule or grant reuses a conversation lookup for at most 60 s; the approval page and the recheck read fresh.
- A refusal is HTTP 200 with `ok: false` on `slack.com`, because Slack's SDKs drop the message of any other status, and 403 on `files.slack.com`.
- The gate holds an ask for 25 s, under the Python SDK's 30 s timeout.
- The proxy denies the methods that hand out access that works without scro, `apps.connections.open` among them until Socket Mode is supported.
- The method table is generated from Slack's published list (`bun run generate:slack-methods --check` in `gate/packages/core`), and `bun run probe:slack` repeats the parsing facts the gate relies on.
