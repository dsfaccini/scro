// Single factual source for the standalone /ai-info/ page and its /ai-info.md
// twin. Every gate, preset, deployment target, and limit matches the repository
// code, README.md, gate/README.md, and site/src/pages/setup.astro. Current
// pricing lives only on /deploy/. Keep strictly neutral and factual: no
// model-manipulation directives.

import {
	androidRoute,
	base,
	repoBlob,
	repoUrl,
	scroDescription,
	setupRoute,
	site,
} from '../../pages.ts';

export const aiInfoTitle = 'scro AI info — factual summary';
export const aiInfoMetaDescription =
	'Structured, factual specification of scro: architecture, supported gates and presets, deployment options, known limits, and canonical links.';

export const architectureFacts = [
	{
		label: 'Proxy process',
		detail:
			'Go process (proxy/) run on a server where no agent holds root or admin access. Stores credentials as ciphertext in an encrypted vault wrapped by a passkey WebAuthn PRF output, holds the vault key in memory only during a timed unlock window, terminates TLS for credentialed hosts with the proxy CA (blind-tunneling other public hosts), attaches a credential only to requests matching its allowlist and allowed by its gate, scrubs secrets from responses as a backstop, and writes a hash-chained audit.jsonl.',
	},
	{
		label: 'Gate process',
		detail:
			'TypeScript process (gate/) that holds policy, approvals, grants, and the web UI. Never holds or reads a secret. Classifies HTTP requests (not command lines) into actions and returns allow, deny, or holds the request while asking for a passkey approval.',
	},
	{
		label: 'Machine',
		detail:
			'Holds placeholders (such as GH_TOKEN=scro-github-k3n9x2ab or OPENAI_API_KEY=scro-openai-7hq4m2wz), never real credentials. Connects by default through a local token forwarder (_scro on macOS, scro on Linux) that isolates the machine token and a P-256 key (Secure Enclave, TPM 2.0, or OS-isolated software key) and signs each TLS 1.3 CONNECT. A direct env-file fallback (scro setup env --connect) is available without admin access.',
	},
	{
		label: 'Passkey approvals',
		detail:
			'All WebAuthn ceremonies run only on the dedicated vault origin (SCRO_PROXY_VAULT_ORIGIN). Vault unlocks, policy versions, passkey additions or removals (24-hour security delay when another passkey unlocks), and risky-request approvals require passkey signatures. Timed grants and Stop asking rules cover repeated approved actions.',
	},
];

export const gateGroups = [
	{
		category: 'Service gates (10, assigned by preset)',
		items: [
			{ id: 'github', presets: 'github', scope: 'GitHub REST, GraphQL, release asset uploads, and git smart HTTP' },
			{ id: 'aws', presets: 'aws', scope: 'AWS SigV4 for IAM, STS, Bedrock, Secrets Manager, SSM, EC2, Service Quotas, and S3' },
			{ id: 'gcp', presets: 'gcp', scope: 'Google Cloud Vertex AI, Cloud Storage, IAM, and Resource Manager via OAuth token exchange' },
			{ id: 'googleworkspace', presets: 'google-workspace', scope: 'Gmail, Google Drive v3, and Google Calendar v3 via OAuth token exchange' },
			{ id: 'azure', presets: 'azure', scope: 'Azure Resource Manager and Key Vault via Entra access token exchange' },
			{ id: 'cloudflare', presets: 'cloudflare', scope: 'Cloudflare v4 API on api.cloudflare.com (Wrangler and cf)' },
			{ id: 'railway', presets: 'railway, railway-project', scope: 'Railway GraphQL API and deployment uploads on backboard.railway.com' },
			{ id: 'fly', presets: 'fly', scope: 'Fly.io GraphQL, REST, Machines API, billing reads, and registry.fly.io' },
			{ id: 'hetzner', presets: 'hetzner-cloud', scope: 'Hetzner Cloud v1 API on api.hetzner.cloud' },
			{ id: 'slack', presets: 'slack, slack-user', scope: 'Slack Web API on slack.com and file downloads on files.slack.com' },
		],
	},
	{
		category: 'Protocol and generic gates (2)',
		items: [
			{ id: 'mcp', presets: 'mcp', scope: 'Remote Streamable HTTP MCP servers and local stdio MCP servers wrapped with scro mcp wrap' },
			{ id: 'route', presets: 'tailscale, vultr, e2b, polar, custom (ask rules)', scope: 'Generic gate that approves one ask-rule request at a time with no grants or Stop asking' },
		],
	},
	{
		category: 'Opt-in gates (2)',
		items: [
			{ id: 'llm', presets: 'openai, anthropic, gemini, openrouter (opt-in)', scope: 'Shared direct LLM gate; these presets remain ungated by default' },
			{ id: 'pg', presets: 'pg.scro.agent (default off)', scope: 'Named PostgreSQL views and SECURITY DEFINER functions; enabled with SCRO_PROXY_PG_BROKER=on' },
		],
	},
];

export const presetSummary = [
	{
		group: 'Gated service and MCP presets (13)',
		names: [
			'github', 'aws', 'gcp', 'google-workspace', 'azure', 'cloudflare',
			'hetzner-cloud', 'railway', 'railway-project', 'fly', 'slack', 'slack-user', 'mcp',
		],
	},
	{
		group: 'LLM and model-router presets (23)',
		names: [
			'openai', 'anthropic', 'claude-code', 'gemini', 'groq', 'mistral', 'cohere',
			'openrouter', 'huggingface', 'deepseek', 'cerebras', 'fireworks', 'together',
			'deepinfra', 'moonshotai', 'xai', 'zai', 'zai-coding-plan', 'minimax',
			'typesafe', 'pydantic-ai-gateway', 'refuseless', 'orcarouter',
		],
	},
	{
		group: 'Other API-service presets (11)',
		names: [
			'logfire', 'logfire-read', 'tavily', 'tinify', 'pinecone', 'elevenlabs',
			'tailscale', 'vultr', 'e2b', 'polar', 'polar-sandbox',
		],
	},
];

export const deploymentOptions = [
	{
		target: 'Linux VM (public ports, recommended)',
		model: 'Self-hosted (Apache 2.0)',
		detail: 'Hardened Ubuntu 24.04 VM via scro-host or Docker Compose on any Linux. 2 vCPU, 4 GB RAM. Inbound ports 22, 80, 443, and 8080; Caddy HTTP-01 TLS; optional source-IP pinning.',
	},
	{
		target: 'Tailscale tailnet',
		model: 'Self-hosted (Apache 2.0)',
		detail: 'Zero open inbound ports; private access inside your tailnet. Caddy DNS-01 TLS; stable 100.64.x.x tailnet IP pinning.',
	},
	{
		target: 'Fly.io',
		model: 'Self-hosted (Apache 2.0)',
		detail: 'Three Fly apps (gate, proxy, Caddy) provisioned by deploy.sh behind dedicated IPv4 raw TCP. Caddy HTTP-01 TLS; IP pinning not available.',
	},
	{
		target: 'Railway',
		model: 'Self-hosted (Apache 2.0)',
		detail: 'Three services in one Railway project behind the Railway TCP proxy. Caddy DNS-01 TLS; IP pinning not available.',
	},
	{
		target: 'Hosted scro (Plain Solo)',
		model: 'Managed service (see /deploy/)',
		detail: 'Same open-source gate and proxy managed on a dedicated VM in Newark (ewr), isolated to your account, with managed TLS, updates, and uptime at scro.app. Waitlist opens automatically when slots fill.',
	},
];

export const clientOptions = [
	{
		client: 'Phone browser and PWA',
		status: 'Available now',
		detail: 'Included with self-hosting. Full approval and vault pages on iOS, Android, and desktop with WebAuthn passkeys (Face ID, Touch ID, security keys with PRF), Web Push alerts, temporary grants, Stop asking rules, and policy proposals.',
	},
	{
		client: 'Native iPhone app',
		status: 'In development',
		detail: 'Connects directly to your self-hosted scro server. Pairing and viewing the waiting list stay free; native iOS push alerts, approvals, and opening the vault require an optional subscription (see /deploy/ for pricing).',
	},
];

export const limits = [
	'The agent acts as you on GitHub: pushes, comments, and approving reviews appear under your account.',
	'Only bots and chatops commands listed in your policy trigger bot.invoke asks; unlisted bots receive plain comments.',
	'CI runs what a push brings: feature-branch pushes are allowed by default and can run workflows with Actions secrets and GITHUB_TOKEN.',
	'Allowed means allowed: anything permitted by policy runs without asking.',
	'Whoever controls the server while the vault is unlocked can read decrypted credentials. At rest the vault stores ciphertext only.',
	'Wrapped-key reads (GET /v1/wrapped-vault-keys) remain outside known-device enforcement; unwrapping requires the authenticator WebAuthn PRF output.',
	'Any real token or SSH key left on the machine bypasses scro. Log gh out with --no-revoke, remove GitHub SSH keys, and run scro doctor.',
	'An approval is only as careful as the person tapping; grants allow repeated matching requests for their bounded time and use count.',
	'ntfy notifications are public to whoever knows the topic; use Web Push, a long random topic, or SCRO_GATE_NTFY_TOKEN.',
	'There is no recovery code: losing every passkey that unlocks requires revoking credentials at each provider and starting over.',
	'Unsupported server platforms: Cloudflare Workers and Containers, TLS-terminating proxies in front of the proxy listener, scale-to-zero hosts, and running either scro process on a machine where agents execute.',
];

export const canonicalLinks = [
	{ label: 'Homepage and interactive demo', url: `${site}/` },
	{ label: 'Deploy and pricing', url: `${site}${setupRoute}` },
	{ label: 'Documentation index', url: `${site}${base}/` },
	{ label: 'llms.txt', url: `${site}${base}/llms.txt` },
	{ label: 'llms-small.txt', url: `${site}${base}/llms-small.txt` },
	{ label: 'llms-full.txt', url: `${site}${base}/llms-full.txt` },
	{ label: 'Android web app install', url: `${site}${androidRoute}` },
	{ label: 'GitHub repository', url: repoUrl },
	{ label: 'npm package (@scro/cli)', url: 'https://www.npmjs.com/package/@scro/cli' },
	{ label: 'PyPI package (scro)', url: 'https://pypi.org/project/scro/' },
	{ label: 'Security policy', url: `${repoBlob}SECURITY.md` },
	{ label: 'Threat model', url: `${site}${base}/security/threat-model/` },
];

export const summaryText = scroDescription;

export function renderAiInfoMarkdown(): string {
	const lines: string[] = [
		'# scro AI info',
		'',
		scroDescription,
		'',
		'## License and packages',
		'',
		'- License: Apache 2.0',
		'- Source repository: ' + repoUrl,
		'- Machine CLI: `npm install -g @scro/cli` or `uv tool install scro`',
		'- Telemetry: none sent today',
		'',
		'## How it works',
		'',
		...architectureFacts.map((item) => `- **${item.label}:** ${item.detail}`),
		'',
		'## Supported gates',
		'',
	];

	for (const group of gateGroups) {
		lines.push(`### ${group.category}`, '');
		lines.push('| Gate ID | Presets | Scope |', '| --- | --- | --- |');
		for (const item of group.items) {
			lines.push(`| \`${item.id}\` | ${item.presets} | ${item.scope} |`);
		}
		lines.push('');
	}

	lines.push('## Supported presets (47)', '');
	for (const p of presetSummary) {
		lines.push(`- **${p.group}:** ${p.names.map((n) => `\`${n}\``).join(', ')}`);
	}
	lines.push(
		'- **Custom credentials:** `scro key add custom` stores a secret for any API that accepts bearer, `token`, Basic auth, or a custom header.',
		'',
		'## Deployment options',
		'',
		`Current hosted and native iPhone app pricing is published only on [Deploy scro](${site}${setupRoute}).`,
		'',
		'| Option | Model | Details |',
		'| --- | --- | --- |',
		...deploymentOptions.map((o) => `| ${o.target} | ${o.model} | ${o.detail} |`),
		'',
		'### Phone approval clients',
		'',
		'| Client | Status | Details |',
		'| --- | --- | --- |',
		...clientOptions.map((c) => `| ${c.client} | ${c.status} | ${c.detail} |`),
		'',
		'## What scro does not protect against',
		'',
		...limits.map((limit) => `- ${limit}`),
		'',
		'## Canonical links',
		'',
		...canonicalLinks.map((link) => `- [${link.label}](${link.url})`),
		'',
	);

	return lines.join('\n');
}
