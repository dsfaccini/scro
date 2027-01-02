# scro proxy process

A proxy that attaches stored credentials only to requests that match that credential's allowlist. At rest the proxy stores ciphertext. A passkey unwraps the vault key for a window the person chooses. An agent never holds a real credential on disk or in its environment. The vault key is unwrapped only on a device where the person completes a passkey prompt: their phone or one of their own machines, never an agent factory (C153).

## Goal

- Every credential a local CLI or agent would use is encrypted before it reaches the proxy.
- The proxy can decrypt a credential only during an unlock window a person opened with a passkey.
- The proxy attaches a credential only when the request matches that credential's allowlist.
- An agent on the machine cannot read a real credential, copy one off the machine, extend an unlock window, or change who may use one.

## Proxy

- The proxy runs on a VM where no agent holds root or the admin account; agents log in there only as the agent user, if one exists (C127). On the person's own machine, a verified laptop deployment (`gate/docs/deploy/laptop.md`, C-laptop-deployment) may host the proxy and gate processes under a dedicated OS user (`_scro` on macOS, `scro` on Linux) with private `0600` Unix-socket seams, `0700` data directories, and no proxy CA in OS keychains, paired with verified whole-agent confinement (`bwrap --unshare-net` on Linux, deny-default `system.sb` Seatbelt on macOS). An unconfined agent machine or an agent factory never hosts the proxy.
- The proxy accepts a raw TCP connection and speaks HTTP `CONNECT`.
- The proxy terminates TLS with its own CA, checks the allowlist, attaches the credential, and opens its own connection to the upstream host.
- Cloudflare Workers do not host the proxy. A Worker cannot accept `CONNECT` or mint a certificate for an upstream host.
- Cloudflare Containers do not host the proxy. Inbound TCP reaches a Container only through Spectrum to a Worker (public beta since 2026-11-19), on one port per Pro or Business zone without Spectrum Enterprise. The Container's disk is ephemeral, and each host restart locks the vault.
- Fly.io meets the TCP requirement when the app's HTTP and TLS handlers are removed. Any other VM that forwards raw TCP meets it too.
- The proxy has no route that returns a credential or the vault key.
- The proxy loads a credential only after the allowlist matches and only while an unlock window is open.

## Machine

- The machine runs no service that holds a credential, and no port on it hands one out. A local process may hold a machine token: the loopback gateway and the token forwarder. The sole exception for the vault itself is a verified laptop deployment under a dedicated OS user (`_scro` or `scro`) with whole-agent confinement (`gate/docs/deploy/laptop.md`), which still exposes no credential to the agent's OS user or sandbox.
- The machine sets `HTTPS_PROXY` to the VM, or to the local token forwarder on loopback (or its isolated UDS bridge in whole-agent confinement), which connects to the proxy.
- The machine trusts the proxy CA only through the process environment (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`). The system keychain does not trust that CA.
- The machine holds a machine token and, after sequester, placeholder credential files.
- An agent that unsets `HTTPS_PROXY` gets a failed call. The agent does not get a credential.

## Allowlist

- Each credential has its own allowlist of host, path, and method.
- The proxy matches the URL it will actually request. A `Host` header does not select the credential.
- The proxy does not follow redirects. Every hop is checked against the allowlist on its own.
- The allowlist denies any route whose response contains a new credential. Where one route serves many operations, as AWS's Query and JSON APIs do, the gate's locked actions deny them, and the proxy withholds any answer that carries a new credential.
- The exception is a client secret that works for a short, bounded time, at most the lifetime cap where the request names it. The preset shows a mint note for its route (C534).
- Denied routes include GitHub token creation, `sts:GetSessionToken`, `iam:CreateAccessKey`, and the Cloudflare routes that read Worker secrets.
- Scrubbing a response body is a backstop. The denylist is the control.

## Machine token

- The machine token is what the machine sends so the proxy will attach credentials.
- The token is short-lived.
- The token authorizes allowlisted calls only. The token does not authorize reading the vault or editing an allowlist.
- The token is bound to a hardware key on the machine when enrolled through the token forwarder (`secure_enclave` on macOS, `tpm2` on Linux, or an OS-isolated `forwarder` key when hardware is unavailable). Each TLS 1.3 `CONNECT` proves possession of the enrolled machine key via `Scro-Key-Proof` over the exported keying material, so a copy of the token does not authenticate from another host (C-hardware-machine-identity). Bearer tokens bound by source CIDR stay available as a fallback when no forwarder is installed.
- An agent on the machine can still use the proxy while the agent is running here.

## Sequester

- `gh`, `gcloud`, `wrangler`, and the AWS CLI write real credentials into files and the keychain. Those copies have to leave the machine.
- A person seals each new credential from an approver device, while a window is open. The proxy stores it encrypted under the vault key. `scro key import` may carry the credential to that device, encrypted to a one-time key the device made. The local file then gets a placeholder.
- A person may also seal a new or replacement credential on their own computer with `scro key add`, `scro key add-batch` or `scro key replace`, to the seal key the proxy derives from the vault key. The approver device stores it with one tap, after the person checks its code. A batch is stored whole or not at all.
- An agent factory does not reach the vault origin where the network can keep it off, such as the tailnet policy's ACL. On the person's own machines an agent can reach it, and opens nothing there: every vault change needs the person's passkey tap, and the person approves only prompts they started (C153).
- No process on the machine watches for new credentials. `scro key import` uploads ciphertext only, and only when the person runs it with a code from the approver device.
- Until sequester runs, the file on disk is the leak.

## CLIs

- `gh` is first. It uses a bearer token on `api.github.com`. Sequester deletes the keychain entry and the token in `hosts.yml`.
- Bearer and query API keys are the same pattern: Anthropic, OpenAI, Google, OpenRouter, Hugging Face.
- `wrangler` and its successor `cf` are next. Both use a bearer token on `api.cloudflare.com` from `CLOUDFLARE_API_TOKEN` (`docs/design/cloudflare.md`). Sequester deletes their OAuth files. The allowlist denies Worker secret reads.
- AWS comes after the bearer path works. The long-lived key stays on the proxy. A short-lived scoped STS credential on the machine is an accepted leak until it expires, and only until the proxy re-signs requests itself.
- `gcloud` comes after AWS. The Google root (the ADC refresh token or a service account key) moves to the proxy, which exchanges it for access tokens and keeps them. The machine holds only a placeholder, and the proxy answers the token endpoint itself (`docs/design/google-cloud.md`, C327).
- `az` and the Azure SDKs go through scro. The vault holds a service principal's secret or certificate, and the proxy exchanges it for access tokens (`docs/design/azure-cli.md`, C-azure-service-principal).

## Vault

- The proxy stores ciphertext only. It does not store a credential in a form it can read on its own.
- A random vault key encrypts each credential. A passkey wraps that vault key.
- The passkey uses the WebAuthn PRF extension. The authenticator returns 32 bytes during an assertion. Those bytes unwrap the vault key. The passkey does not mint an expiring key. The same assertion with the same input returns the same bytes every time.
- The person opens a window from an approver device: their phone, or one of their own machines where agents work as their assistants while they watch, never an agent factory (C153). The assertion's challenge names the action and the duration. The vault page on that device unwraps the vault key and sends the vault key to the proxy. No route gives an agent the vault key or the PRF output.
- On the person's own machine an agent may raise a passkey prompt, so the person approves only prompts they started (C153).
- The proxy keeps the vault key in memory and destroys it when the window ends. The person picks the duration at unlock.
- A passkey cannot force a running proxy to forget a key it already holds. During an open window the proxy can read the credentials, because attaching one requires the plaintext. After the wipe, a copy of the disk is ciphertext.
- An OIDC token does not unlock the vault. OIDC identifies a person. It does not wrap a key.
- A second passkey can wrap the same vault key. Adding or removing a passkey requires an assertion from a passkey that already wraps it.

## SSH logins

- The proxy signs an SSH login with a private key that stays in the vault. No machine receives the key.
- It signs only for the server whose host key signed that session, except with a key the person imported for one older server. It signs only under a passkey assertion it verified itself, or a grant such an assertion made. The gate process's `allow` alone is not enough.
- The SSH connection runs from the machine to the server. The proxy does not carry it and does not see its commands.

## Access changes

- Changing an allowlist, an unlock duration, a stored credential, or a passkey requires a fresh passkey assertion.
- The challenge names that change. An assertion for one action does not authorize a different action.
- The proxy appends an audit record for every unlock and every access change: passkey id, action, duration, time. The agent cannot write or delete that record.

## Custodian

- During an open window, whoever controls the VM (or holds root on a laptop deployment host) can read the credentials.
- At rest, control of the VM (or laptop host) does not reveal the credentials. The vault key is not on the disk.
- An agent on the machine cannot open a window.

## Out of scope

- Browser cookies, and SSH key files that stay on a machine.
- A sandbox runner, a conversation store, or any other part of OneCLI beyond the CONNECT proxy, the vault, and scro's policy and approval UI.
- A local MITM, a local service that holds or watches for credentials (outside a verified laptop deployment under a dedicated OS user with whole-agent confinement), or a local uploader other than `scro key import`, `scro key add`, `scro key add-batch` and `scro key replace`.
- Using an OIDC login as the vault unlock.
- Writing a vaulted key into another platform's secrets, such as a Worker secret or `fly secrets set`, for a deployed service. That service sends its requests through scro with its own machine token and placeholder, or holds an API key of its own (C568).
