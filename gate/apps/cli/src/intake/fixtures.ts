/** Test helper: an agent machine in a temp directory, with a home, a project and a fake `gh`. */
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { Layer } from "effect"
import { AgentMachine } from "./source"

export interface Fixture {
  readonly root: string
  readonly home: string
  readonly project: string
  readonly bin: string
  /** Writes `content` at `path` under the root, creating directories. */
  write(path: string, content: string, mode?: number): string
  /** A `gh` that prints `token` for `auth token`, or fails when `token` is undefined. It prints `LEAKED` when a token variable reached it. */
  gh(token: string | undefined): void
  layer(env?: Readonly<Record<string, string>>): Layer.Layer<AgentMachine>
}

export const fixture = (): Fixture => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "scro-import-")))
  const home = join(root, "home")
  const project = join(home, "project")
  const bin = join(root, "bin")
  for (const dir of [home, project, bin]) mkdirSync(dir, { recursive: true })
  const write = (path: string, content: string, mode = 0o600) => {
    const at = join(root, path)
    mkdirSync(dirname(at), { recursive: true })
    writeFileSync(at, content)
    chmodSync(at, mode)
    return at
  }
  return {
    root,
    home,
    project,
    bin,
    write,
    gh: (token) => {
      const script =
        token === undefined
          ? '#!/bin/sh\necho "no oauth token found for github.com" >&2\nexit 1\n'
          : `#!/bin/sh\nif [ -n "$GH_TOKEN$GITHUB_TOKEN" ]; then echo LEAKED; exit 0; fi\n[ "$1 $2 $3 $4" = "auth token --hostname github.com" ] || exit 2\necho '${token}'\n`
      write("bin/gh", script, 0o755)
    },
    layer: (env = {}) =>
      Layer.succeed(
        AgentMachine,
        AgentMachine.of({
          cwd: project,
          home,
          etc: join(root, "etc"),
          env: { PATH: `${bin}:/usr/bin:/bin`, HOME: home, GH_TOKEN: "scro", ...env },
        }),
      ),
  }
}
