# Your coding agent can do anything your token can

Your coding agent needs your GitHub token to push its branch. The token gh
logged in with can also push to main, publish a release and rewrite your
workflows, so the agent can too. Whether it ever would is a different
question, and the token doesn't care about the answer.

## The token is the permission

Most fixes narrow the token: fewer repos, fewer scopes, a shorter life. That
helps, and one problem stays: the permission that pushes a feature branch is
the same permission that merges into main. A token can't hold one without the
other.

scro tells them apart by request.

## Keys on one server, placeholders everywhere else

The real keys live on a server your agent can't log into, encrypted with a
key only your passkey opens. The agent's machine gets placeholders, like
`GH_TOKEN=scro-github-k3n9x2ab`, and its requests go out through scro's
proxy. git, gh, the AWS CLI and Wrangler work as before.

For each request, scro's gate decides:

- **A push to a feature branch** goes straight through.
- **A merge** waits up to 90 seconds while your phone asks you. Tap your
  passkey and it lands; ignore it and it doesn't.
- **A call that would mint the agent a new token** fails, every time.

That's how it works for GitHub. AWS, Google Cloud, Cloudflare, Railway,
Fly.io and Hetzner Cloud get gates of their own, and any other API key can
sit in the vault with rules of its own.

## It looks before it asks

An approval that says "PUT /bucket/policy" teaches you to tap yes. So for
some actions scro reads the current state first. When an agent sends a new
bucket policy, scro reads the bucket's policy before it asks, and the approval
flags that the new one names `*`: anyone could read that bucket.

You approve what the request would do, not the shape of the URL.

## Set the rules for what keeps asking

Your policy can let agents push feature branches and still ask for your
passkey before they merge into main. Some approvals offer a temporary grant.
While the grant lasts and has uses left, matching requests that would
otherwise need your approval go through.

To allow matching work from now on, choose the **from now on** option
(**Stop asking**) when offered and sign the policy change with your passkey.
An agent can also propose a GitHub policy change, such as letting agents
create labels in one repository. The review page shows what the change would
allow. It takes effect only if you sign it.

## What it doesn't cover

- While the vault is unlocked, whoever controls the scro server can read the
  keys. Keep unlock windows short.
- SSH goes around it: use HTTPS remotes, and make sure GitHub accepts no SSH
  key from the agent's machine. `scro doctor` lists the GitHub SSH remotes and
  real tokens it finds there.
- It runs on its own server, never on the agent's machine. That's the point.
- It never copies a key into the services you deploy. A deployed service
  either sends its requests through scro, with a machine token and a
  placeholder of its own, or gets an API key of its own, never the one your
  agents use. Through scro, its requests stop while the vault is locked.

## Try it

The demo runs in your browser, no signup: an agent ships a release while
scro holds its keys. At one point it tries to remove the required reviewer on
production. Go see what happens :)

- Demo: https://scro.dev
- Self-host on a VM, Fly.io or Railway: https://scro.dev/docs/deploy/
- Code, Apache 2.0: https://github.com/dsfaccini/scro
