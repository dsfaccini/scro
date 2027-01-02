/**
 * The files of the agent skill, `gate/skills/scro/`, which bun build embeds
 * in the binary (C-skill-references). Bun embeds only a file an import names,
 * so a new reference needs its import and its entry here; `skill.test.ts`
 * fails until both exist.
 */
import skill from "../../../../skills/scro/SKILL.md" with { type: "text" }
import aws from "../../../../skills/scro/references/aws.md" with { type: "text" }
import azure from "../../../../skills/scro/references/azure.md" with { type: "text" }
import bundles from "../../../../skills/scro/references/bundles.md" with { type: "text" }
import cloudflare from "../../../../skills/scro/references/cloudflare.md" with { type: "text" }
import commands from "../../../../skills/scro/references/commands.md" with { type: "text" }
import e2b from "../../../../skills/scro/references/e2b.md" with { type: "text" }
import fly from "../../../../skills/scro/references/fly.md" with { type: "text" }
import gateMessages from "../../../../skills/scro/references/gate-messages.md" with { type: "text" }
import googleCloud from "../../../../skills/scro/references/google-cloud.md" with { type: "text" }
import googleWorkspace from "../../../../skills/scro/references/google-workspace.md" with { type: "text" }
import hetzner from "../../../../skills/scro/references/hetzner.md" with { type: "text" }
import keys from "../../../../skills/scro/references/keys.md" with { type: "text" }
import mcp from "../../../../skills/scro/references/mcp.md" with { type: "text" }
import packageRegistries from "../../../../skills/scro/references/package-registries.md" with { type: "text" }
import polar from "../../../../skills/scro/references/polar.md" with { type: "text" }
import policy from "../../../../skills/scro/references/policy.md" with { type: "text" }
import postgres from "../../../../skills/scro/references/postgres.md" with { type: "text" }
import proxyMessages from "../../../../skills/scro/references/proxy-messages.md" with { type: "text" }
import railway from "../../../../skills/scro/references/railway.md" with { type: "text" }
import setup from "../../../../skills/scro/references/setup.md" with { type: "text" }
import slack from "../../../../skills/scro/references/slack.md" with { type: "text" }
import ssBroker from "../../../../skills/scro/references/ss-broker.md" with { type: "text" }
import ssh from "../../../../skills/scro/references/ssh.md" with { type: "text" }

/** `SKILL.md`: what every task needs, and when to read each reference. */
export const skillText: string = skill

/** Each reference's text, by its name without `.md`. */
export const skillReferences: Readonly<Record<string, string>> = {
  aws,
  azure,
  bundles,
  cloudflare,
  commands,
  e2b,
  fly,
  "gate-messages": gateMessages,
  "google-cloud": googleCloud,
  "google-workspace": googleWorkspace,
  hetzner,
  keys,
  mcp,
  "package-registries": packageRegistries,
  polar,
  policy,
  postgres,
  "proxy-messages": proxyMessages,
  railway,
  setup,
  slack,
  "ss-broker": ssBroker,
  ssh,
}

/** Each reference by its path from the skill's directory. */
export const referenceFiles: Readonly<Record<string, string>> = Object.fromEntries(
  Object.entries(skillReferences).map(([name, text]) => [`references/${name}.md`, text]),
)
