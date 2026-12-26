- C-public-hygiene-guard [ci] Run `scripts/check-public-hygiene.mjs` on every push and pull request via `.github/workflows/public-hygiene.yml` — catches private-boundary leaks, decision-log drift, and new `gate/` TypeScript `any` or `as` casts in seconds without embedding private literals.

`scripts/check-public-hygiene.mjs` uses zero external dependencies so CI executes it directly on Node without installing workspace packages. It matches forbidden companion-repo names and removed private directory/file paths by SHA-256 hash and structural patterns so the guard script itself holds no private strings.

Explicit zero-growth baselines cap audited pre-existing test/instruction references so counts can shrink without breaking CI while any new occurrence fails immediately. `gate/` TypeScript static checks default to a zero baseline across all non-generated files (skipping `*.gen.ts`, `*.gen.tsx`, and `vendor/`). Self-tests live in `scripts/check-public-hygiene.test.mjs`.
