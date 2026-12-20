/**
 * Builds what the demo page (src/pages/demo.astro) loads, into public/demo/,
 * from the product's own code, so a change to scro reaches the demo at the
 * next build:
 *
 * - data/gate.json: the story played through the real gate
 *   (gate/apps/web/demo/story.test.ts): what the gate app's pages and the
 *   vault relay answer at each step of every run of the story.
 * - data/cli.json: what `scro key request openai` prints
 *   (gate/apps/cli/src/demo-lines.test.ts).
 * - data/vault.json: what the vault page reads from the proxy process in the
 *   key beat (proxy/internal/admin/demo_test.go).
 * - app/: the gate app's real routes, built client-only with the demo's shim
 *   (gate/apps/web/demo/vite.config.ts), its header showing the latest
 *   release in CHANGELOG.md.
 * - vault/: the vault page's real files (proxy/internal/admin/assets), with
 *   the demo's shim (demo/vault-shim.js) loaded before app.js.
 *
 * Needs `bun install` in gate/ and Go (proxy/AGENTS.md).
 */
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { homedir } from "node:os"
import { join, resolve } from "node:path"

const repo = resolve(import.meta.dir, "../..")
const site = join(repo, "site")
const out = join(site, "public/demo")
const data = join(out, "data")
const base = "/docs/demo"

const run = (cmd: ReadonlyArray<string>, cwd: string, env: Record<string, string> = {}) => {
	const path = `${join(homedir(), ".local/go/bin")}:${process.env.PATH ?? ""}`
	const result = Bun.spawnSync([...cmd], { cwd, env: { ...process.env, PATH: path, ...env }, stdout: "inherit", stderr: "inherit" })
	if (result.exitCode !== 0) throw new Error(`${cmd.join(" ")} in ${cwd} exited ${result.exitCode}`)
}

if (!existsSync(join(repo, "gate/node_modules"))) throw new Error("run bun install in gate/ first: the demo builds the gate app")

rmSync(out, { recursive: true, force: true })
mkdirSync(data, { recursive: true })

run(["bunx", "vitest", "run", "demo/story.test.ts"], join(repo, "gate/apps/web"), { SCRO_DEMO_FIXTURE: join(data, "gate.json") })
run(["bunx", "vitest", "run", "src/demo-lines.test.ts"], join(repo, "gate/apps/cli"), { SCRO_DEMO_CLI_LINES: join(data, "cli.json") })
run(["go", "test", "./internal/admin", "-run", "^TestDemoVault$", "-count=1"], join(repo, "proxy"), { SCRO_DEMO_VAULT_FIXTURE: join(data, "vault.json") })

// The header shows the latest release: the first release heading of CHANGELOG.md.
const version = /^## (v\d+\.\d+\.\d+) /m.exec(readFileSync(join(repo, "CHANGELOG.md"), "utf8"))?.[1]
if (version === undefined) throw new Error("CHANGELOG.md has no release heading such as ## v0.6.0 — 2026-11-30")
const app = join(out, "app")
run(["bunx", "vite", "build", "--config", "demo/vite.config.ts", "--logLevel", "warn"], join(repo, "gate/apps/web"), { SCRO_DEMO_APP_OUT: app, SCRO_DEMO_VERSION: version })
// The app links its icons and manifest from the domain root, where it runs in production; here they sit under app/.
const shell = readFileSync(join(app, "_shell.html"), "utf8")
const rooted = ["/favicon.svg", "/apple-touch-icon.png", "/manifest.json"]
for (const href of rooted) if (!shell.includes(`href="${href}"`)) throw new Error(`the gate app's shell no longer links ${href} as the demo expects`)
writeFileSync(join(app, "index.html"), rooted.reduce((page, href) => page.replace(`href="${href}"`, `href="${base}/app${href}"`), shell))
rmSync(join(app, "_shell.html"))
// The demo serves no service worker: the app's notifications are the demo page's own.
rmSync(join(app, "sw.js"), { force: true })

cpSync(join(repo, "gate/apps/web/public/favicon.svg"), join(out, "scro-icon.svg"))

const assets = join(repo, "proxy/internal/admin/assets")
const vault = join(out, "vault")
mkdirSync(join(vault, "assets"), { recursive: true })
for (const name of readdirSync(assets)) {
	if (name !== "index.html") cpSync(join(assets, name), join(vault, "assets", name))
}
cpSync(join(site, "demo/vault-shim.js"), join(vault, "shim.js"))
const page = readFileSync(join(assets, "index.html"), "utf8")
const appScript = '<script type="module" src="/assets/app.js"></script>'
if (!page.includes(appScript)) throw new Error("the vault page no longer loads /assets/app.js as the demo expects")
writeFileSync(
	join(vault, "index.html"),
	page
		.replace(appScript, `<script type="module" src="${base}/vault/shim.js"></script>\n${appScript}`)
		.replaceAll('"/assets/', `"${base}/vault/assets/`),
)
console.log(`demo: wrote ${out}`)
