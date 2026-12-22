# Use Slack through scro

Your agent calls Slack with a placeholder. scro's proxy process attaches the
token only to a request the `slack` gate allows. A post, an edit, a delete or
an invite asks you first, and the approval page shows the conversation, who
sees it and the message as readers will see it.

## Which token

| Preset | Token | What it reaches |
| --- | --- | --- |
| `slack` | Bot token, `xoxb-`, in `SLACK_BOT_TOKEN` | The conversations the bot is in. It reads them without asking and posts as the bot. Use this one. |
| `slack-user` | User token, `xoxp-`, in `SLACK_USER_TOKEN` | Everything you can see, your direct messages included. It reads public channels without asking and posts as you. |

Leave token rotation off for the Slack app: scro stores no rotating token.
scro takes no incoming webhook URL, which is itself the secret; use a bot
token and allow one channel.

## Set it up

1. At [api.slack.com/apps](https://api.slack.com/apps), create an app, add the
   scopes your agent needs, and install it in the workspace. Add
   `channels:read` and `groups:read`, so scro can show who sees a message:
   without them every post asks.
2. On the agent's machine, run `scro key request slack` and paste the token on
   your phone.
3. Invite the bot to the channels it should work in.

To let the agent post in one channel without asking, choose **From now on** on
an approval page, or add a rule on the policy page. A message that notifies a
group, and a channel later shared with another company, still ask.

## Client limits

- Python's standard library, which Slack's Python SDK uses, cannot reach a
  proxy whose address starts with `https://`. Such a machine needs the token
  forwarder (`sudo scro setup forwarder`).
- Node refuses a TLS proxy addressed by an IP address: give the proxy a host
  name.
- Socket Mode does not work yet. Read messages with `conversations.history`.
