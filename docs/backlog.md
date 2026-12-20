# Backlog

Work the product owner has asked to track, ranked by what it saves the person. Each item names the
decision behind it. The first real deployment (2026-11-25) surfaced most of them.

1. **Get scro at all.** Each release tag publishes the CLI prebuilt on
   npm and PyPI (C143). From `v0.10.0` on, the tag's GitHub release also carries the CLI's binary
   for each platform, with SHA256SUMS (C526). The host kit installs from a clone of the release tag
   (`gate/docs/deploy/vm.md`, step 3), so it needs the repo public: the whole repo becomes public
   (C266) and stays private until then. A Homebrew tap is not started.
2. **QR codes that prefill** (C131): done (C150). `scro-host setup-code --qr` and `scro
   mint-request`. With public ports the mint request carries no source CIDR, since the
   machine cannot learn its public address without an outside service: the person types it.
3. **A ghcr.io preset** (C131). The [container registry design](design/container-registries.md)
   is accepted and implementation is pending (C-staged-registry-credentials). Stage 1
   reports saved registry logins in `scro doctor`. Stage 2 keeps registry logins
   in the proxy process and applies policy to manifest publication and deletion.
   The [earlier ghcr.io proposal](ghcr-preset.md) holds the registry research.
4. **Vault-assigned credential ids** (C129): done (C149). Open for the product owner: C149's
   reading of "unsigned" for the display label, outside the credential record but changed with its
   own passkey tap.
5. **Migrating logins** beyond `scro import`'s `.env`, `~/.aws` and `gh`: OAuth subscription CLIs
   (the proxy holds the refresh tokens and hands the CLI placeholders) and gcloud with a profile
   picker. Design and questions: `docs/login-migration.md`.
6. **A run wrapper**: done (C151), `scro run -- COMMAND`.
7. **A narrower DNS token**: delegate `_acme-challenge` for the two names by CNAME to a zone that
   holds nothing else. Needs Caddy's DNS-challenge override (option name unverified). Low: the token's
   IP filter already confines it to the VM.
8. **A native approver app** (C131). It must run WebAuthn with PRF for unlock (unverified on iOS's
   native API), keep the vault host as RP ID, and stay the approver device.
10. **A philosophy page** on the docs site: why scro exists and why it is designed as it is. Every
    machine will run agents; machines differ in how many agents run, how varied their tasks are, and
    how much oversight they get (an agent factory against agents as a person's assistants, C153).
    Explain why the docs offer stricter and lighter setups for different threat models, and which
    protections hold in every one of them. Explain why scro does no hidden operations: it never
    rewrites a request into one the client did not send, such as adding the missing Content-Type of
    a JSON write (C183), since a hidden rewrite leads to bugs that are harder to understand.
11. **A security audit of all of scro before going public**, by a Fable subagent, once the product
    stops changing daily. Scope includes public guidance, the code, and the
    user, request, and device flows.
12. **A performance audit before going public**, the same way: the user interface feels instant
    (phone and computer), and the proxy and gate add as little latency and load as they can.

Open with the product owner, not decided:

- **Provider-neutral onboarding**: today onboarding cannot finish without a GitHub owner. Proposed:
  GitHub's steps as its gate module inside a neutral frame, plus a path with no gate.
