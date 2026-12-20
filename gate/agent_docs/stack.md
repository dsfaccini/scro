# Stack

bun workspaces, TypeScript 7, Effect 4, vitest 5, oxlint. `bun.lock` pins every
version. `packageManager` in `package.json` pins bun. `.node-version` pins Node 24.

## Where code goes

- `packages/core` (`@scro/core`): pure domain code. No I/O.
  - `src/*.ts` is the generic core: modes, the policy evaluator, grants, the
    approval state machine, the intent, the re-check, proposals and the
    `GateModule` interface (`docs/ARCHITECTURE.md`, "Gate modules"). It names
    no service; a lint rule stops it from importing a gate module.
  - `src/github/` is the GitHub gate module, `@scro/core/github`: actions,
    targets, classifier, resolver, GitHub's policy, grants and intent. Its
    index re-exports the generic core, bound to GitHub where the core is
    generic, so GitHub code imports from `@scro/core/github` alone.
  - Its tsconfig sets `types: []`, so Node and Bun globals do not typecheck there.
  - Export the generic API from `src/index.ts` and the GitHub gate module's
    from `src/github/index.ts`. Apps import the TypeScript source directly.
    Core has no build step.
  - Its `package.json` says `"sideEffects": false` (C236), so the web build
    drops every core module no page uses; without it, every page loads the
    GitHub classifier and the GraphQL parser. A core module never runs code
    at import that another module needs: one imported only for that would
    vanish from the bundle.
- `apps/web` (`@scro/web`): TanStack Start with React.
  - Pages: `src/routes/*.tsx`.
  - HTTP endpoints: server routes in `src/routes/`, e.g. `src/routes/api/health.ts`.
  - Handler logic: plain functions in `src/server/`. Tests call them without the
    router.
  - `agent_docs/web.md` covers the server layout, migrations, server routes and
    WebAuthn tests.
- `apps/cli` (`@scro/cli`): the `scro` CLI on `effect/cli`. Command tree in
  `src/cli.ts`, entry point in `src/bin.ts`.
  - `client.ts` calls the agent API at `SCRO_GATE_URL` (default
    `https://scro.agent`) with the platform `fetch`; `operations.ts` holds
    the calls the commands and the MCP tools share; `mcp.ts` is `scro mcp`.
  - Print every string from the gate through `terminal.ts`.
  - `src/intake/` is `scro import`, the CLI half of the intake
    (`../proxy/docs/intake.md`): `sources/` holds one module per credential
    source, listed in `sources/index.ts`; `hpke.ts` seals with WebCrypto;
    `flow.ts` runs the routes; `rewrite.ts` puts the placeholders in place.
    `intake-vectors.test.ts` checks the seal against
    `../proxy/docs/testdata/intake.json`.
  - `scro import` never prints, logs or writes a credential value. It shows a
    value's length only.
  - The CLI tests run the web app's agent API in process
    (`@scro/web/test/agent`). `proxy.test.ts` runs the CLI under Bun through
    an HTTPS proxy and needs `bun` and `openssl` on PATH.
- `e2e` (`@scro/e2e`): the end-to-end run, `agent_docs/e2e.md`. Its
  scenarios are not in `bun run test`.
- Put each test next to its code as `*.test.ts`.
- Each package's `tsconfig.json` extends `tsconfig.base.json`.
- bun installs dependencies isolated. A package can import only its own
  dependencies and the root's devDependencies. Run `bun add` in the directory of
  the package that imports the dependency.
- `.oxlintrc.json` configures the linter.
- To import core from an app, run `bun add '@scro/core@workspace:*'` in the
  app's directory.
- `vite dev` and `vite build` regenerate `apps/web/src/routeTree.gen.ts`. Commit
  the file. Do not edit it. CI fails when the committed file is stale.

## Runtimes

- `apps/web` runs on Node 24 for dev, build and start. `bun run` honors the
  `#!/usr/bin/env node` shebang of `vite` and `srvx`. Never pass `--bun` to a web
  script.
- `start` serves the build with srvx. `dist/server/server.js` handles requests,
  `dist/client` holds static assets. `PORT` sets the port. The default is 3000.
- `apps/cli` runs on Bun. `bun build --compile` writes one binary to
  `apps/cli/dist/scro`.
- Pass `--no-compile-autoload-dotenv --no-compile-autoload-bunfig` on every
  `bun build --compile` line (C451). Without them the binary loads the `.env`
  files and runs the `bunfig.toml` preload of the directory it runs in.
- vitest runs every test on Node, CLI tests included. `BunServices.layer` from
  `@effect/platform-bun` works under Node.

## Effect 4

`effect` is 4.x. Most published examples show Effect 3, and Effect 4 moved and
renamed many APIs.

- Read the docs that ship in the package before you write Effect code:
  `packages/core/node_modules/effect/AGENTS.md` and
  `packages/core/node_modules/effect/ai-docs/src/`.
- Do not add `@effect/cli` or `@effect/platform`. Both require Effect 3. The CLI
  module is `effect/cli`. Platform services come from `@effect/platform-bun` or
  `@effect/platform-node`.

### Write a service

Key the service by package name and file path.

```ts
// packages/core/src/greeter.ts
import { Context, Effect, Layer } from "effect"

export class Greeter extends Context.Service<
  Greeter,
  { greet(name: string): Effect.Effect<string> }
>()("@scro/core/Greeter") {
  static readonly layer = Layer.succeed(
    Greeter,
    Greeter.of({ greet: (name) => Effect.succeed(`hello ${name}`) }),
  )
}
```

### Test it

```ts
// packages/core/src/greeter.test.ts
import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { Greeter } from "./greeter"

describe("Greeter", () => {
  it.effect("greets by name", () =>
    Effect.gen(function* () {
      const greeter = yield* Greeter
      assert.strictEqual(yield* greeter.greet("ada"), "hello ada")
    }).pipe(Effect.provide(Greeter.layer)),
  )
})
```

- `it.effect` provides `TestClock` and `TestConsole`. `it.live` uses the real
  clock and console.
- `apps/cli/src/cli.test.ts` runs a command and reads its output from
  `TestConsole`.

## Commands

Run these from the repo root.

- `bun run check`: typecheck, lint and tests for every package.
- `bun run test --project @scro/core`: one package's tests. The project name
  is the package name.
- `bun run test packages/core/src/mode.test.ts`: one test file.
- `bun run --filter @scro/web dev`: dev server on http://localhost:3000.
- `bun run --filter @scro/web build`, then
  `bun run --filter @scro/web start`: production build and server.
- `bun run --filter @scro/cli build`: writes `apps/cli/dist/scro`.

## Deploy

- `apps/web/Dockerfile` builds the web image from the repo root.
  `deploy/compose.yml` runs it next to the proxy process and Caddy. The guides are
  in `docs/deploy/`.
- The image installs only the web app's `dependencies`. Add a package the
  server bundle imports at run time to `dependencies`. Add a package only the
  build needs to `devDependencies`.
- `vite.config.ts` bundles `@tanstack/react-query` into the server build
  (`ssr.noExternal`), so it is a devDependency. As a dependency, the image
  would install its optional peer `@types/react`, which the image check in
  `gate-docker.yml` refuses.
- Docker is not reachable on this machine (D11). Run the compose topology as
  processes with `deploy/run-local.sh`; its header covers end-to-end runs.
- The image smoke test is `.github/workflows/docker.yml`.
