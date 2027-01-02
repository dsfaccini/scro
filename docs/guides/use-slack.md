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
   scopes your agent needs, and install it in the workspace. So that scro can
   show who sees a message, add `channels:read`, `groups:read`, `im:read`,
   `mpim:read` and `users:read`, and `files:read` for files. A post to a
   conversation scro cannot read asks, even under a rule that allows it.
2. On the agent's machine, run `scro key request slack` and paste the token on
   your phone.
3. Invite the bot to the channels it should work in.

To let the agent post in one channel without asking, choose **From now on** on
an approval page, or add a rule on the policy page. A message that notifies a
group, and a channel later shared with another company, still ask, unless the
rule names them.

## Timeouts, refusals, and client limits

- scro holds an asked Slack request for up to **25 seconds** while the person
  decides (give Codex `timeout_ms >= 60000`). A refusal answers with HTTP
  `200`, `ok: false`, and `error` set to `scro_denied` or
  `scro_approval_pending`, with the reason in `response_metadata.messages`. On
  `scro_approval_pending`, run `scro approval wait <approval-id>` and resend
  the exact same request within 15 minutes.
- Downloads from `files.slack.com` answer with HTTP `403` on refusal instead
  of a `200` JSON body. Upload files with `files.getUploadURLExternal`, a
  `POST` of the bytes to the returned URL, and `files.completeUploadExternal`
  (which asks); SDK `files_upload_v2` / `filesUploadV2` helpers use this flow.
- Python's standard library, which Slack's Python SDK uses, cannot reach a
  proxy whose address starts with `https://`. Such a machine needs the token
  forwarder (`sudo scro setup forwarder --enroll --user NAME --vault https://vault.example.com`).
- Node refuses a TLS proxy addressed by an IP address: give the proxy a host
  name.
- Socket Mode does not work yet. Read messages with `conversations.history`.
