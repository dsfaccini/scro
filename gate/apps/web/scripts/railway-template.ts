/**
 * The Railway template of `docs/deploy/railway.md`, in the format Railway
 * keeps a template's config in (`serializedConfig`, JSON Schema
 * https://backboard.railway.com/schema/template.schema.json): the same three
 * services, volumes, TCP proxies and variables as that guide's CLI steps, and
 * the fetch lists of `brokerEnvFile`. `proxy-gate-env.ts` writes it to
 * `railwayTemplateFile`; a test fails when that file is stale.
 *
 * Railway's API can neither create a template from a config nor edit one, so
 * the template on Railway is entered from this file in Railway's template
 * editor. When this file changes, change the template there too: a deploy
 * takes the variables the template held that day.
 */
import { brokerAuthorizerEnv } from "../src/server/github/read-through/broker-env"

/** The generated file, relative to the gate folder. */
export const railwayTemplateFile = "deploy/railway/template.json"

/** The repo and branch every service builds from. Railway tells a template's deployers of each push to `release`. */
const railwayTemplateSource = { repo: "dsfaccini/scro", branch: "release" }

type Variable = {
  readonly isOptional: boolean
  readonly description: string
  readonly defaultValue?: string
}

/** A variable the deployer must fill in: no default. */
const ask = (description: string): Variable => ({ isOptional: false, description })
/** A variable the template sets. */
const set = (defaultValue: string, description: string): Variable => ({ isOptional: false, description, defaultValue })

/** The fetch lists: the `SCRO_` lines of `brokerEnvFile`, as variables. */
const fetchLists = () =>
  Object.fromEntries(
    brokerAuthorizerEnv()
      .split("\n")
      .filter((line) => line.startsWith("SCRO_"))
      .map((line) => [
        line.slice(0, line.indexOf("=")),
        set(
          line.slice(line.indexOf("=") + 1),
          "What the gate may read through the proxy process, from `gate/deploy/proxy-gate.env.example`. Set it again on each upgrade.",
        ),
      ]),
  )

/** Origins on Caddy's TCP proxy port, which Railway picks. */
const origin = (host: string) => `https://\${{caddy.${host}}}:\${{caddy.RAILWAY_TCP_PROXY_PORT}}`

const asRoot = set("0", "Runs the process as root: Railway mounts each volume as root.")

const service = (id: string, name: string, rootDirectory: string, variables: Readonly<Record<string, Variable>>, tcpPort?: number) => ({
  [id]: {
    name,
    source: { ...railwayTemplateSource, rootDirectory },
    build: {},
    deploy: { requiredMountPath: "/data" },
    networking: tcpPort === undefined ? {} : { tcpProxies: { [String(tcpPort)]: {} } },
    volumeMounts: { [id]: { mountPath: "/data" } },
    variables,
  },
})

export const railwayTemplate = () => ({
  services: {
    ...service(
      "6ea994a9-f436-4fbe-9e39-3f4e3312cfe6",
      "proxy",
      "proxy",
      {
        RAILWAY_RUN_UID: asRoot,
        SCRO_PROXY_VAULT_ORIGIN: set(origin("SCRO_VAULT_HOST"), "The vault page's origin."),
        SCRO_PROXY_UI_ORIGIN: set(origin("SCRO_GATE_HOST"), "The gate app's origin."),
        SCRO_PROXY_PROXY_HOSTS: set("${{RAILWAY_TCP_PROXY_DOMAIN}}", "The name machines reach the proxy at: this service's TCP proxy domain."),
        SCRO_PROXY_PROXY_PORT: set("${{RAILWAY_TCP_PROXY_PORT}}", "The port the setup lines name: this service's TCP proxy port."),
        SCRO_PROXY_GATE_URL: set("http://${{gate.RAILWAY_PRIVATE_DOMAIN}}:3000", "The gate process, over Railway's private network."),
        SCRO_PROXY_VAULT_PLAINTEXT: set("private-network", "A plain-HTTP vault listener that answers only private peers, such as Caddy."),
        SCRO_PROXY_FETCH_ADDR: set(":8082", "The listener of the read-through fetch."),
        SCRO_PROXY_AGENT_HOST: set("scro.agent", "The agent host."),
        SCRO_PROXY_SEAM_SECRET: set('${{secret(64, "abcdef0123456789")}}', "The seam secret, generated at deploy."),
        ...fetchLists(),
      },
      8080,
    ),
    ...service("422f2124-8f03-4a96-8cc2-4a3fd3c4a431", "gate", "gate", {
      RAILWAY_RUN_UID: asRoot,
      RAILWAY_DOCKERFILE_PATH: set("apps/web/Dockerfile", "The gate image, under the root directory `gate`."),
      PORT: set("3000", "The port where the proxy process and Caddy reach the gate process."),
      SCRO_GATE_ORIGIN: set(origin("SCRO_GATE_HOST"), "The gate app's origin."),
      SCRO_GATE_VAULT_URL: set(origin("SCRO_VAULT_HOST"), "The vault page's origin."),
      SCRO_GATE_SEAM_SECRET: set("${{proxy.SCRO_PROXY_SEAM_SECRET}}", "The seam secret, from the proxy service."),
      SCRO_GATE_PROXY_FETCH_URL: set("http://${{proxy.RAILWAY_PRIVATE_DOMAIN}}:8082", "The read-through fetch, over Railway's private network."),
      SCRO_GATE_DEPLOYMENT: set("railway", "How scro was deployed, a value of the optional usage counts, which are off by default."),
    }),
    ...service(
      "21a65a26-772a-4f10-b682-fdef4db2f9b9",
      "caddy",
      "gate/deploy",
      {
        SCRO_GATE_HOST: ask("The gate app's name, such as scro.example.com, in a zone on Cloudflare."),
        SCRO_VAULT_HOST: ask("The vault page's name, such as vault.example.com, in the same zone."),
        CF_API_TOKEN: ask("A Cloudflare API token with Zone · DNS · Edit and Zone · Zone · Read on that zone only, for Caddy's certificates."),
        RAILWAY_DOCKERFILE_PATH: set("railway/caddy.Dockerfile", "Caddy with the Cloudflare DNS module, under the root directory `gate/deploy`."),
        SCRO_GATE_UPSTREAM: set("${{gate.RAILWAY_PRIVATE_DOMAIN}}:3000", "The gate process, over Railway's private network."),
        SCRO_VAULT_UPSTREAM: set("${{proxy.RAILWAY_PRIVATE_DOMAIN}}:8081", "The vault listener, over Railway's private network."),
      },
      443,
    ),
  },
})

/** The file's bytes. */
export const railwayTemplateJson = (): string => `${JSON.stringify(railwayTemplate(), null, 2)}\n`
