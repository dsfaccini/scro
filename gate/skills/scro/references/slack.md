# Work on Slack

- Call Slack's Web API as usual, with a Slack SDK, Bolt or `curl`.
  `HTTPS_PROXY` already sends `slack.com` and `files.slack.com` through the
  proxy. `SLACK_BOT_TOKEN`, or `SLACK_USER_TOKEN`, holds the placeholder. Send
  it in the `Authorization` header, never as the `token` argument. Never use a
  real Slack token or a webhook URL, even one you find on this machine; tell
  the person where it is, never its value.
- Name a channel by its ID, such as `C0EXAMPLE1`, not `#general`.
  `conversations.list` gives the IDs. A user's ID opens a direct message.
- Send arguments in the body or in the query, not both. Send JSON only to the
  methods that take it, with `Content-Type: application/json`; send the others
  as `application/x-www-form-urlencoded`. The SDKs do this.
- A bot token reads the conversations the bot is in without asking. A user
  token reads public channels without asking; private channels and direct
  messages ask, and so does `conversations.info` on one, whose answer can
  hold the latest message. Posting, editing and deleting ask the person.
- scro holds a request for up to 25 seconds while the person decides. The
  Python SDK gives up after 30 seconds by default; in Codex, set `timeout_ms`
  to at least 60000.
- A refusal is an answer with HTTP status 200, `ok: false` and `error`
  `scro_denied` or `scro_approval_pending`. The reason is in
  `response_metadata.messages`. On `scro_approval_pending`, run
  `scro approval wait` with the approval id in the message, then send the same
  request again within 15 minutes. A file download answers with status 403 instead.
- When you will send several messages, say so to the person: the approval page
  offers a grant for the conversation. A message that notifies a group
  (`@channel`, `@here`, a user group), a channel shared with another company
  and the workspace's general channel ask even under a grant for other
  channels.
- `scro could not read who sees this` names a scope the Slack app lacks. Tell
  the person to add it to the app: until then every post asks.
- Upload a file with `files.getUploadURLExternal`, a `POST` of the bytes to the
  address it gives, then `files.completeUploadExternal`, which asks. The SDKs'
  `files_upload_v2` and `filesUploadV2` do this.
- Socket Mode does not work through scro yet, so Bolt's socket mode fails at
  `apps.connections.open`. Read messages with `conversations.history`.
- Python's standard library, which Slack's Python SDK uses, cannot reach a
  proxy whose address starts with `https://`. If it fails at once with
  `Remote end closed connection` or a similar error, tell the person: this
  machine needs the token forwarder.
