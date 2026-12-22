# Let agents use Gmail, Drive and Calendar

With the preset `google-workspace`, your agents read mail and files and write
drafts, while sending, sharing and inviting wait for a passkey tap that shows
who receives what. You sign in to Google once, on your own computer. The vault
keeps the sign-in, and the agents' machines hold a placeholder.

You make your own OAuth client at Google. scro ships none.

## Before you start

- **A machine connected to scro**
  ([Getting started](../../gate/docs/getting-started.md)).
- **The scro CLI on a computer with your browser**, where you watch the
  agents. Do not run the sign-in on an agent factory.
- **A Google account.** Each machine uses one account, since `gws` and `gog`
  read one placeholder each. A second account goes to another machine.

## 1. Make an OAuth client

In the [Google Cloud console](https://console.cloud.google.com/auth/clients),
with a project of your own:

1. Turn on the APIs you want: the Gmail API, the Google Drive API and the
   Google Calendar API.
2. Set up the app's audience. Pick the first type that fits:

   | Type | Fits | Know this |
   |---|---|---|
   | [Personal](https://support.google.com/cloud/answer/15544987#personal-mode-onboarding) | one Google account | Only the account that made the app can sign in. You cannot change the type later |
   | [Internal](https://support.google.com/cloud/answer/15549945) | an account of a Google Workspace organization | An admin may have to allow the app |
   | External, in Testing | nothing else fits | Google ends the sign-in after 7 days |

3. Create a client of the type **Desktop app**.
4. Tick **Use this client for an AI-powered agent** on it, which
   [Google asks for](https://support.google.com/cloud/answer/15549257#agentic-client).
5. Download the client's JSON file, and keep it: you need it to sign in again.

## 2. Sign in and store the credential

On your computer, with `buildbox` as the machine the agents use:

```sh
scro key add google-workspace --client client_secret.json --label personal --for buildbox
```

The command asks what the agents may reach in each product, prints Google's
sign-in link and opens it when it can. The browser must run on the same
computer. Then open the vault page link it prints and store the credential
with one tap.

What you pick is what Google allows, whatever scro's policy says:

| Flag | Values | Google scope |
|---|---|---|
| `--gmail` | `read`, `modify`, `send`, `none` | `gmail.readonly`, `gmail.modify`, `gmail.send` |
| `--drive` | `read`, `app-files`, `full`, `none` | `drive.readonly`, `drive.file`, `drive` |
| `--calendar` | `read`, `events`, `none` | `calendar.readonly`, `calendar.events` |

- `--gmail modify` reads, drafts, organizes, trashes and sends mail. It cannot
  delete mail for good. `--gmail send` can neither read nor draft.
- `--drive app-files` reaches only files this client made or was given.
- `--calendar events` cannot change a calendar's sharing.

The command writes the sign-in to no file. It calls Google's token endpoint
without the scro proxy, so that computer needs its own way to the internet.

## 3. Use it on the machine

`gws` and `gog` need no setup. They read the placeholder from
`GOOGLE_WORKSPACE_CLI_TOKEN` and `GOG_ACCESS_TOKEN`:

```sh
scro run -- gws gmail users messages list --params '{"userId": "me"}'
```

For a program that uses a Google SDK, write the placeholder file once:

```sh
scro setup google-workspace
```

It writes `~/.config/scro/google-workspace.json` and leaves gcloud's own
credentials file alone. In Python, load it by its path:

```python
from pathlib import Path

from google.auth.transport.requests import AuthorizedSession
from google.oauth2.credentials import Credentials

path = Path.home() / ".config/scro/google-workspace.json"
session = AuthorizedSession(Credentials.from_authorized_user_file(str(path)))
session.get("https://gmail.googleapis.com/gmail/v1/users/me/profile").raise_for_status()
```

`google-api-python-client` sends its requests with `httplib2`, which needs more:

- Set `HTTPLIB2_CA_CERTS="$SSL_CERT_FILE"`, so it trusts the proxy CA.
- Call `socket.setdefaulttimeout(120)`, so a request can wait for your tap.
- Use a machine with the token forwarder. `httplib2` cannot reach a proxy
  whose URL starts with `https://`.

## What asks you

| The agent | scro |
|---|---|
| reads mail, files or events | allows it |
| writes a draft, archives or labels mail, creates a file outside any folder | allows it |
| adds or changes an event on your primary calendar that has no guests, no organizer but you, and declines no meetings | allows it |
| adds or changes an event on another calendar, deletes or moves an event | asks you |
| sends mail, shares a file, invites guests, answers an invitation | asks you |
| adds or changes an out-of-office or focus-time event that declines meetings | asks you, and shows the message it sends |
| changes who can share, copy or open a file | asks you, as a share |
| uploads or copies content into a Google Docs, Sheets, Slides or Drawings file, or makes an Apps Script project | asks you each time |
| edits, copies, moves, comments on or trashes a file, creates one in a folder, trashes mail | asks you |
| sets up a filter that forwards mail to another address, transfers a file's ownership | denies it, until you sign a rule that allows it |
| gives another person access to your mailbox | denies it, whatever the policy says |

- **A sending approval** shows every recipient, Bcc included, the subject, the
  body, and each attachment's name, type and size. It says when a long body is
  cut. scro changes nothing in the message it sends.
- **An invitation** shows its guests, title, time, place and description. A
  change to an event shows its title, time, place and description now, and
  what replaces them.
- **An approval by ID only.** scro reads the name of a file and the title of
  an event. It cannot read which message an agent trashes or deletes, or whose
  access to a file it takes away, and the approval says so.
- **Internal domains** are a list you sign in the policy. An approval marks an
  address outside them as external, and "anyone at this domain" is offered
  only for a domain on the list. A policy refuses the domain of a well-known
  public mail provider, such as `gmail.com`.
- **A rule for one file** (`file.write`) covers edits to it. Moving or copying
  the file into a folder needs a rule that names the folder, since everyone who
  can open the folder can then open the file. Sharing settings need a rule for
  `file.share`.
- **Reading mail reaches further than mail.** An agent that reads your mailbox
  can read password-reset links and sign-in codes for other services. To
  prevent that, set `mail.read` to `ask`, or sign in with `--gmail none`.
- **A program that gives up early** loses the answer, not the approval. `gog`
  stops waiting after 30 seconds, and scro holds a request for up to 90. Once
  you approve, the agent sends the message again. It goes through only with the
  same recipients, subject, text and attachments.

scro refuses Google's batch requests, gRPC, resumable Gmail uploads and
Calendar's deprecated `sendNotifications=true`, and says what to send instead.
It also refuses a message that mail apps could show in different ways, or that
holds a header the approval cannot show, such as `List-Unsubscribe`.
Google Docs, Sheets and Slides APIs, service accounts with domain-wide
delegation, and the Admin SDK are not supported.

scro stores no new custom credential on `www.googleapis.com`, such as a key
for another Google API on that host. One stored earlier keeps working.

## When Google ends the sign-in

A sign-in with Gmail access ends when you change your Google password. Any
sign-in ends when you remove the app from your Google account. The agent's
request then fails, and the message names the command that reconnects the
credential:

```sh
scro key replace google-workspace-a1b2c3d4 --client client_secret.json
```

Sign in with the same Google account. The machines keep their placeholder.

## Remove logins that bypass scro

`scro doctor` finds the logins `gws` and `gog` keep on a machine. Remove them
with `gws auth logout` and `gog auth remove EMAIL`. Both delete the local copy
only: to end the sign-in at Google, remove the app at
[your Google account's connections](https://myaccount.google.com/connections).
Doctor cannot see a `gog` login in a Linux desktop keyring. `gog auth list`
shows it.

<details>
<summary>What was checked, and what was not</summary>

Read in the source of `gws` (commit `a03c82b`), `gog` (commit `1e69a22`),
`google-api-python-client` 2.204.1 and `httplib2` 0.32.1 on 2026-12-22:

- the token variables, and that both tools use them before a stored login
- where each tool stores its logins
- that both honor `HTTPS_PROXY` and `SSL_CERT_FILE`
- each client's timeout, and what `httplib2` needs

Not checked:

- a run of `gws`, `gog` or a Python client through scro against Google
- a sign-in with a Personal app
- whether Google accepts the narrower scopes `gmail.drafts.create` and
  `gmail.send.self`, which scro does not offer
- whether a resumable Drive upload continues without a credential
- whether a formula in uploaded content makes Google fetch an outside address,
  which is why such an upload asks
- whether Google declines meetings when an out-of-office event names no
  `autoDeclineMode`, which scro allows

</details>
