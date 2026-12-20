/**
 * Sensitive paths (D29, spar 2.3, spar-07 H8): files whose change runs code
 * in CI, at install or build time or when a tool starts without being named
 * (a test runner's `conftest.py`, a bundler's `vite.config.ts`, a build
 * script's `build.rs`), changes who must review, changes dependencies, or
 * changes how the project deploys. The approval page lists every one a PR or a default-branch push
 * touches. This is the one list; paths are matched through `fold`, since a
 * looser match only shows the person more. A submodule is sensitive whatever
 * its name (spar-08 §6); the lookups name them, by tree entry type or by
 * `.gitmodules`, and `intent-facts.ts` marks them.
 */
import { fold } from "../fold"

/** Top-level directories CI services read. */
const rootDirectories = new Set([".github", ".circleci", ".buildkite", ".woodpecker"])

/** Directory names at any depth that hold deploy or infrastructure config. */
const directoryNames = new Set([
  "deploy",
  "deployment",
  "deployments",
  "infra",
  "infrastructure",
  "terraform",
  "k8s",
  "kubernetes",
  "helm",
  "ansible",
])

/**
 * Directory names at any depth whose files tools run on their own: git hooks
 * (`.husky`), dev containers, Cargo and Maven config, Yarn's plugins and the
 * Yarn release it runs.
 */
const toolDirectoryNames = new Set([".husky", ".devcontainer", ".cargo", ".mvn", ".yarn"])

/** Paths whose last two segments tools run: VS Code tasks can run when a folder opens. */
const toolFiles = new Set([".vscode/tasks.json"])

/** File names at any depth: review rules, CI config, deploy config, package manifests and lockfiles. */
const fileNames = new Set(
  [
    // Review rules and code GitHub runs.
    "CODEOWNERS",
    "action.yml",
    "action.yaml",
    ".gitmodules",
    // CI config outside .github/.
    ".gitlab-ci.yml",
    ".travis.yml",
    "Jenkinsfile",
    "azure-pipelines.yml",
    "bitbucket-pipelines.yml",
    ".drone.yml",
    ".woodpecker.yml",
    "appveyor.yml",
    ".appveyor.yml",
    "cloudbuild.yaml",
    "cloudbuild.yml",
    "buildspec.yml",
    ".pre-commit-config.yaml",
    ".pre-commit-hooks.yaml",
    // Code that test runners, task runners and build tools load without being named.
    "conftest.py",
    "noxfile.py",
    "tox.ini",
    "pytest.ini",
    "sitecustomize.py",
    "usercustomize.py",
    "hatch_build.py",
    "build.py",
    "Makefile",
    "GNUmakefile",
    "justfile",
    ".justfile",
    "Taskfile.yml",
    "Taskfile.yaml",
    "Rakefile",
    "Earthfile",
    "Tiltfile",
    "magefile.go",
    "CMakeLists.txt",
    "meson.build",
    "configure",
    "configure.ac",
    "BUILD",
    "BUILD.bazel",
    "WORKSPACE",
    "WORKSPACE.bazel",
    "MODULE.bazel",
    ".bazelrc",
    "build.sbt",
    "build.rs",
    "rust-toolchain",
    "rust-toolchain.toml",
    ".pnpmfile.cjs",
    "lefthook.yml",
    ".lefthook.yml",
    "lefthook-local.yml",
    ".lintstagedrc",
    "gradlew",
    "gradlew.bat",
    "gradle-wrapper.properties",
    "mvnw",
    "mvnw.cmd",
    ".envrc",
    "default.nix",
    "shell.nix",
    "devbox.json",
    ".tool-versions",
    "mise.toml",
    ".mise.toml",
    ".devcontainer.json",
    // Deploy config.
    "Procfile",
    "fly.toml",
    "vercel.json",
    "netlify.toml",
    "wrangler.toml",
    "wrangler.json",
    "wrangler.jsonc",
    "render.yaml",
    // Package manifests and package manager config.
    "package.json",
    "pnpm-workspace.yaml",
    ".npmrc",
    ".yarnrc",
    ".yarnrc.yml",
    "bunfig.toml",
    "deno.json",
    "deno.jsonc",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "Pipfile",
    "Cargo.toml",
    "go.mod",
    "go.work",
    "Gemfile",
    "composer.json",
    "mix.exs",
    "Package.swift",
    "Podfile",
    "pubspec.yaml",
    "flake.nix",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
    // Lockfiles.
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "bun.lockb",
    "deno.lock",
    "uv.lock",
    "poetry.lock",
    "pdm.lock",
    "Pipfile.lock",
    "Cargo.lock",
    "go.sum",
    "Gemfile.lock",
    "composer.lock",
    "mix.lock",
    "Package.resolved",
    "Podfile.lock",
    "pubspec.lock",
    "flake.lock",
    "gradle.lockfile",
    "packages.lock.json",
  ].map(fold),
)

/** File name patterns, matched against the folded name (`fold.ts`). */
const fileNamePatterns: ReadonlyArray<RegExp> = [
  /^requirements.*\.txt$/,
  // Tool config written as code or loaded by a tool: vite, vitest, jest, eslint, next, babel, karma, grunt, gulp.
  /\.config\.[a-z0-9]+$/,
  /^\.[a-z0-9-]+rc\.[cm]?[jt]s$/,
  /\.conf\.[cm]?[jt]s$/,
  /^(?:gruntfile|gulpfile)\./,
  // Python runs a `.pth` file's import lines at startup; make includes `.mk` files.
  /\.pth$/,
  /\.mk$/,
  /\.gemspec$/,
  /\.tf$/,
  /^dockerfile/,
  /^(docker-)?compose.*\.ya?ml$/,
]

/** Whether a path in the repo (`apps/web/package.json`, no leading slash) is a sensitive path. */
export const isSensitivePath = (path: string): boolean => {
  const segments = fold(path).split("/")
  const name = segments.at(-1) ?? ""
  const directories = segments.slice(0, -1)
  return (
    (directories[0] !== undefined && rootDirectories.has(directories[0])) ||
    directories.some((d) => directoryNames.has(d) || toolDirectoryNames.has(d)) ||
    toolFiles.has(segments.slice(-2).join("/")) ||
    fileNames.has(name) ||
    fileNamePatterns.some((pattern) => pattern.test(name))
  )
}

const configEscapes = new Map([
  ["n", "\n"],
  ["t", "\t"],
  ["b", "\b"],
])

/**
 * The `path` of every submodule a `.gitmodules` lists (spar-08 §6), read as
 * git reads its config: the key in any case, a value in quotes or not, `\`
 * escapes, a `#` or `;` outside quotes starting a comment. A line it cannot
 * read is skipped; a `path` in any section counts, since a looser read only
 * marks more paths.
 */
export const gitmodulesPaths = (text: string): ReadonlyArray<string> =>
  text.split("\n").flatMap((line) => {
    const match = /^\s*path\s*=(.*)$/i.exec(line)
    if (match === null) return []
    let value = ""
    let quoted = false
    let pending = ""
    const raw = match[1] ?? ""
    for (let at = 0; at < raw.length; at++) {
      const c = raw[at] ?? ""
      if (c === "\\" && at + 1 < raw.length) {
        const next = raw[++at] ?? ""
        value += pending + (configEscapes.get(next) ?? next)
        pending = ""
      } else if (c === '"') {
        value += pending
        pending = ""
        quoted = !quoted
      } else if (!quoted && (c === "#" || c === ";")) {
        break
      } else if (!quoted && /\s/.test(c)) {
        if (value !== "") pending += c
      } else {
        value += pending + c
        pending = ""
      }
    }
    return value === "" ? [] : [value]
  })
