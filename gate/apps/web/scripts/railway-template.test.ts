import { readFileSync } from "node:fs"
import { assert, describe, it } from "@effect/vitest"
import { railwayTemplate, railwayTemplateFile, railwayTemplateJson } from "./railway-template"

const services = Object.values(railwayTemplate().services)

/** The shell blocks of `docs/deploy/railway.md` step 1, with continued lines joined. */
const guideStep1 = () => {
  const guide = readFileSync(new URL("../../../docs/deploy/railway.md", import.meta.url), "utf8")
  const step = guide.split("## 1. Deploy")[1]?.split("## 2. DNS")[0] ?? ""
  return [...step.matchAll(/```sh\n([\s\S]*?)```/g)].map((m) => (m[1] ?? "").replace(/\\\n\s*/g, " ")).join("\n")
}

describe("the Railway template", () => {
  it(`${railwayTemplateFile} is current`, () => {
    const shipped = readFileSync(new URL(`../../../${railwayTemplateFile}`, import.meta.url), "utf8")
    assert.strictEqual(
      shipped,
      railwayTemplateJson(),
      "stale: run bun apps/web/scripts/proxy-gate-env.ts, commit, and tell the owner to change the template on Railway to match: Railway has no API for it",
    )
  })

  it("references only its own services, the variables they set, and a TCP proxy's variables where one is", () => {
    const byName = new Map(services.map((s) => [s.name, s]))
    let references = 0
    for (const s of services) {
      for (const v of Object.values(s.variables)) {
        for (const [ref, target = s.name, variable = ""] of (v.defaultValue ?? "").matchAll(/\$\{\{\s*(?:(\w+)\.)?(\w+)\s*\}\}/g)) {
          references++
          const t = byName.get(target)
          assert.isDefined(t, `${s.name} ${ref}: no service ${target}`)
          const known = variable.startsWith("RAILWAY_TCP_PROXY_")
            ? "tcpProxies" in (t?.networking ?? {})
            : variable.startsWith("RAILWAY_") || variable in (t?.variables ?? {})
          assert.isTrue(known, `${s.name} ${ref}: ${target} has no ${variable}`)
        }
      }
    }
    assert.isAbove(references, 0)
  })

  it("matches the guide's CLI steps: root directories, TCP proxies and variables", () => {
    const shell = guideStep1()
    const roots = Object.fromEntries([...shell.matchAll(/railway up (\S+) --path-as-root --service (\w+)/g)].map(([, dir, name]) => [name, dir]))
    const ports = Object.fromEntries([...shell.matchAll(/railway tcp-proxy create --service (\w+) --port (\d+)/g)].map(([, name, port]) => [name, [port]]))
    const guide = new Map<string, Map<string, string | undefined>>()
    for (const line of shell.split("\n").filter((l) => l.includes("railway variable set"))) {
      const name = /--service (\w+)/.exec(line)?.[1] ?? ""
      const vars = guide.get(name) ?? new Map<string, string | undefined>()
      guide.set(name, vars)
      const stdin = /--stdin (\w+)/.exec(line)?.[1]
      if (stdin !== undefined) vars.set(stdin, undefined)
      else for (const [, key = "", value] of line.matchAll(/'?\b([A-Z][A-Z0-9_]*)=([^'\s]*)'?/g)) vars.set(key, value)
    }
    assert.deepStrictEqual(Object.fromEntries(services.map((s) => [s.name, s.source.rootDirectory])), roots)
    assert.deepStrictEqual(
      Object.fromEntries(services.flatMap((s) => ("tcpProxies" in s.networking ? [[s.name, Object.keys(s.networking.tcpProxies)]] : []))),
      ports,
    )
    for (const s of services) {
      const vars = guide.get(s.name) ?? new Map<string, string | undefined>()
      const own = Object.entries(s.variables).filter(([key]) => !/^SCRO_PROXY_GATE_\w+_FETCH_/.test(key))
      assert.deepStrictEqual(own.map(([key]) => key).sort(), [...vars.keys()].sort(), s.name)
      for (const [key, v] of own) {
        const value = vars.get(key)
        if (v.defaultValue !== undefined && value !== undefined) assert.strictEqual(v.defaultValue, value, `${s.name} ${key}`)
      }
    }
  })
})
