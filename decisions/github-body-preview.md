- C-github-body-preview [github] The GitHub gate reads a request body of up to 1 MiB whole by default, and every other gate defaults to 64 KiB (azure 1 MiB) — GitHub's longest text bodies, such as 125,000 characters of release notes, must get a decision, and a JSON body is classified only whole (partly superseded by C-configurable-body-preview-cap).

The proxy process sends the gate `github` up to 1 MiB of a body
(`GitHubBodyPreviewLimit`, `PreviewLimit` in `proxy/internal/gate`;
`githubBodyPreviewLimit`, `bodyPreviewLimitOf` in `gate/packages/core`), so a
release's notes fit even with every character JSON-escaped to 6 bytes. The
classifier still refuses a cut body but on git and release asset uploads
(`canonicalize`, `truncated-body`), now as "runs past the 1 MiB scro reads":
it never classifies a prefix of JSON, where a key past the cut could change
what it checked. The authorize call grows to 1 MiB plus the base64url of that
preview. `scro can --body` sends the same preview, so past about 190 KB it
fails with the agent API's 256 KiB call cap rather than answer.

Release notes longer than the vault page's longest signed string (65,536)
go in the intent as consecutive parts, "notes, part 1 of 2", so the person
still sees every character they approve; no part ends inside a surrogate
pair. An approval whose intent passes the vault page's 192 KiB is refused as
before. Tests: `TestPreviewLimitPerGate`, the release create past 64 KiB in
`authorize.test.ts`, and the notes split in `intent-facts.test.ts`.
