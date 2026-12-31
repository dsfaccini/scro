# Work on E2B

- On Node.js, stock `@e2b/cli` ignores `HTTPS_PROXY` and may run outside scro
  even with the env file loaded. Before installing the managed `e2b` shim,
  offer `scro setup e2b` to the person and let them decline; do not run
  `scro setup e2b --shim` without their consent.
- If they accept, run `scro setup e2b` interactively (or `scro setup e2b
  --shim` once they confirm) and ensure its directory (default `~/.local/bin`)
  precedes the real `e2b` on `PATH`. The shim requires Bun and a
  `node`/`bun`-shebang `@e2b/cli` entry point (such as
  `bun install -g @e2b/cli` or `npm install -g @e2b/cli`), with no direct `e2b`
  or wrapper fallback. Remove it later with `scro setup e2b --remove`.
- If they decline (or run `scro setup e2b --no-shim`), explain that ordinary
  `e2b` may run outside scro unless the environment is already set up for it,
  and run the verified `node`/`bun`-shebang `@e2b/cli` entry point (never a
  managed shim or shell/binary wrapper) through scro manually with:
  `env -u BUN_OPTIONS -u NODE_OPTIONS scro run -- bun --config=/dev/null --no-env-file run --bun -- /path/to/real-e2b …`
  (`scro setup e2b --no-shim` resolves and prints the exact path for this machine).
- With `E2B_API_KEY`, sandbox and template commands work through scro;
  `e2b workspace`, `e2b project`, `e2b auth login` and `e2b auth configure`
  require an E2B OAuth login, not an API key.
