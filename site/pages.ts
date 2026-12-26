// The docs pages, in sidebar order; the blog's posts and the legal pages are
// below. `source` is a path from the repo root; `slug` is the page's route under
// /docs/, a post's under /blog/ and a legal page's at the root. The build copies
// only these files.
// `label` overrides the sidebar label where the page title would repeat another.
// `names` names a JSON file whose keys fill the source's ${key} placeholders.
// `description` is the page's purpose in one line, for llms.txt and the page's
// meta description. `omitFromSmall` names H2 sections llms-small.txt leaves out.

export interface Page {
	source: string;
	slug: string;
	description: string;
	title?: string;
	headTitle?: string;
	label?: string;
	names?: string;
	omitFromSmall?: string[];
}

export interface Group {
	label: string;
	pages: Page[];
}

export const agentMachineGroup = 'Connect a machine';

// Design docs for the product owner's review: in the sidebar, but excluded from
// llms.txt, llms-small.txt and llms-full.txt, which are for agents setting scro up.
export const designGroup = 'Design (planned)';

export const groups: Group[] = [
	{
		label: 'Start here',
		pages: [
			{
				source: 'README.md',
				slug: 'index',
				headTitle: 'scro — Credential Broker for AI Coding Agents',
				label: 'Overview',
				description: 'What scro is, what happens when your agent pushes, and its two processes, the gate and the proxy.',
				omitFromSmall: ['Why scro?', 'Security measures'],
			},
			{
				source: 'gate/docs/getting-started.md',
				slug: 'connect/getting-started',
				description:
					'What scro protects, setup in seven steps with 1-tap hardware-bound enrollment, expirations, lost passkeys, GitHub tokens, and limits.',
			},
			{
				source: 'proxy/docs/how-it-works.md',
				slug: 'evaluate/how-it-works',
				description:
					'The proxy process and the gate process, per-CONNECT Scro-Key-Proof verification, one request end to end, and the setup step by step.',
			},
			{
				source: 'docs/why-scro.md',
				slug: 'evaluate/why-scro',
				label: 'Why scro',
				description:
					"Why agent tokens grant too much, and how scro's two-wall hardware-bound identity keeps keys off the host and gates risky requests.",
			},
		],
	},
	{
		label: 'Guides',
		pages: [
			{
				source: 'docs/guides/keep-api-keys-out-of-claude-code.md',
				slug: 'guides/keep-api-keys-out-of-claude-code',
				description:
					"Keep Claude Code's API keys in scro's vault and start Claude Code with scro run: it holds placeholders, and risky requests wait for your tap.",
			},
			{
				source: 'docs/guides/coding-agents-with-scro.md',
				slug: 'guides/coding-agents-with-scro',
				label: 'Codex, Cursor & other agents',
				description: 'Run Codex CLI, Cursor, and other coding agents through scro run with session narrowing.',
			},
			{
				source: 'docs/guides/github-gate-for-ai-agents.md',
				slug: 'guides/github-gate-for-ai-agents',
				label: 'GitHub gate (gh & git push)',
				description: 'Gate gh and git push with pinned merges, frozen branches, grants, and proposals.',
			},
			{
				source: 'docs/guides/aws-credentials-for-ai-agents.md',
				slug: 'guides/aws-credentials-for-ai-agents',
				label: 'AWS credentials (SigV4)',
				description: 'AWS SigV4 proxy for Bedrock, S3 path-style, IAM, STS, and SSM with ScroApprovalPending.',
			},
			{
				source: 'docs/guides/cloudflare-wrangler-gate.md',
				slug: 'guides/cloudflare-wrangler-gate',
				label: 'Cloudflare (Wrangler & cf)',
				description: 'Gate Wrangler and cf with NODE_USE_ENV_PROXY=1, 50s hold, deploy grants, and 9403/9428.',
			},
			{
				source: 'docs/guides/google-cloud-credentials-for-ai-agents.md',
				slug: 'guides/google-cloud-credentials-for-ai-agents',
				label: 'Google Cloud (gcloud & Vertex)',
				description: 'Use gcloud, Vertex AI, and Storage via placeholder ADC, REST, and SCRO_APPROVAL_PENDING.',
			},
			{
				source: 'docs/guides/use-slack.md',
				slug: 'guides/slack',
				description: 'Let an agent use Slack without holding its token: what asks, which token to store, and client limits.',
			},
			{
				source: 'docs/guides/approve-from-your-phone.md',
				slug: 'guides/approve-from-your-phone',
				label: 'Approve from your phone',
				description:
					"Approve an agent's git push to main or its wrangler deploy with a passkey tap on your phone, and the grants that cover later requests.",
			},
			{
				source: 'docs/guides/google-workspace.md',
				slug: 'guides/google-workspace',
				label: 'Gmail, Drive and Calendar',
				description:
					"Let agents read Gmail, Drive and Calendar and write drafts through scro, while sending, sharing and inviting wait for your tap.",
			},
			{
				source: 'docs/guides/polar.md',
				slug: 'guides/polar',
				label: 'Polar',
				description:
					'Give an agent a Polar token through scro: the sandbox preset leaves it open, the production preset asks before risky writes and denies refunds.',
			},
			{
				source: 'docs/guides/jwt-trust.md',
				slug: 'guides/jwt-trust',
				label: 'Sign in with a JWT',
				description:
					'Let a GitHub Actions job, or any workload with a signed JWT, sign in to scro as a cloud job, with no stored scro secret.',
			},
		],
	},
	{
		label: 'Deploy',
		pages: [
			{
				source: 'gate/docs/deploy/README.md',
				slug: 'deploy',
				description:
					'Pick a network model, public ports or a tailnet; what every model needs, what install hardens, where passkeys live, the custody transfer.',
				omitFromSmall: ['Appendix: a late custody transfer'],
			},
			{
				source: 'gate/docs/deploy/vm.md',
				slug: 'deploy/vm',
				description:
					'Deploy on a VM with public ports with the host kit, set up the vault and the policy from a phone, connect a machine, approve a first request, operate.',
				omitFromSmall: ['Memory settings for a small VM', 'By hand on another Linux'],
			},
			{
				source: 'gate/docs/deploy/tailnet.md',
				slug: 'deploy/tailnet',
				description: 'Deploy on a VM reachable only over a Tailscale tailnet, and join machines to the tailnet.',
			},
			{
				source: 'gate/docs/deploy/fly.md',
				slug: 'deploy/fly',
				description: 'Deploy as three Fly.io apps with raw TCP services on dedicated IPv4s.',
			},
			{
				source: 'gate/docs/deploy/gcp.md',
				slug: 'deploy/gcp',
				description:
					"Deploy on a Google Cloud VM with the host kit; a new account's Free Trial credit covers it during the trial, and a Google AI Ultra plan's credit may.",
			},
			{
				source: 'gate/docs/deploy/railway.md',
				slug: 'deploy/railway',
				description: 'Deploy as three Railway services behind its TCP proxy, with DNS-01 certificates.',
			},
			{
				source: 'gate/docs/deploy/unsupported.md',
				slug: 'deploy/unsupported',
				description:
					'Setups that do not work and why: Cloudflare Workers and Containers, a TLS-terminating proxy, scale-to-zero, either process on a machine agents work on.',
			},
			{
				source: 'proxy/docs/deploy.md',
				slug: 'deploy/proxy',
				description:
					"The proxy process's listeners, environment and operations, running agents unattended, AWS credentials, lost passkeys.",
				omitFromSmall: ['Fly.io', 'Running the preset `aws`'],
			},
		],
	},
	{
		label: agentMachineGroup,
		pages: [
			{
				source: 'gate/docs/agent-machine.md',
				slug: 'connect/agent-machine',
				label: 'Checklist',
				description:
					'Connect a machine with default forwarder --enroll (OS + Secure Enclave/TPM 2.0) or env --connect fallback, log gh out, and retire old tokens.',
				omitFromSmall: ['Managed CLI shims', 'E2B', 'Apps that ignore HTTPS_PROXY'],
			},
			{
				source: 'gate/apps/cli/packaging/README.md',
				slug: 'connect/cli',
				title: 'Install the scro CLI',
				label: 'Install the CLI',
				names: 'gate/apps/cli/packaging/names.json',
				description: 'Install the scro CLI and MCP server on a machine, and the version each command needs.',
			},
			{
				source: 'gate/skills/scro/SKILL.md',
				slug: 'connect/agent-skill',
				description:
					'The agent skill: what each scro message means, waiting on an approval, proposing a policy change. scro setup skill installs it on a machine.',
				omitFromSmall: [
					'Work on AWS',
					'Work on Google Cloud',
					'Work on Google Workspace',
					'Work on Azure',
					'Work on Cloudflare',
					'Work on Railway',
					'Work on Fly.io',
					'Work on Hetzner Cloud',
					'Work on Polar',
					'Work on Slack',
					'Work on E2B',
					'Managed CLI shims',
					'Ask for a Cloudflare token',
				],
			},
		],
	},
	{
		label: 'GitHub Actions',
		pages: [
			{
				source: 'gate/docs/github-actions.md',
				slug: 'github-actions/today',
				label: 'Today',
				description:
					'Use scro in a GitHub Actions job with a machine token in an Actions secret: the scro step, asks, what it costs.',
			},
			{
				source: 'gate/docs/github-actions-planned.md',
				slug: 'github-actions/planned',
				label: 'Planned (not built)',
				description:
					'Planned, not built: scro ci init and the scro Action, which set up a cloud job and placeholder secrets for you. Nothing on this page works yet.',
			},
		],
	},
	{
		label: 'Reference',
		pages: [
			{
				source: 'gate/README.md',
				slug: 'reference/gate',
				description:
					'The gate process: what an approval and a deny look like, the default policy, the CLI, what scro cannot protect, status.',
			},
			{
				source: 'docs/security/README.md',
				slug: 'security',
				label: 'Security measures',
				description: 'Overview of scro security layers, trust boundaries, built vs. planned controls, and canonical references.',
			},
			{
				source: 'THREAT_MODEL.md',
				slug: 'security/threat-model',
				label: 'Threat model',
				description: 'Assets, trust boundaries, in-scope attacker profiles, concrete vulnerabilities, and explicitly accepted risks.',
			},
			{
				source: 'CHANGELOG.md',
				slug: 'reference/changelog',
				label: 'Changelog',
				description: 'Each release of the scro host and CLI: what changed, and how to upgrade.',
			},
			{
				source: 'proxy/README.md',
				slug: 'reference/proxy',
				description:
					"The proxy process: running it, the whole setup command the vault page prints, the proxy process's common refusals.",
			},
			{
				source: 'GLOSSARY.md',
				slug: 'reference/glossary',
				label: 'Glossary',
				description: "scro's terms and what each means. The other pages link each term's first use here.",
			},
		],
	},
	{
		label: designGroup,
		pages: [
			{
				source: 'docs/design/recovery.md',
				slug: 'design/recovery',
				label: 'Recovery',
				description:
					'Planned, not built: lost and stolen phones, lockdown, the recovery passkey, start over, and the gaps in scro today.',
			},
			{
				source: 'docs/design/telemetry.md',
				slug: 'design/telemetry',
				label: 'Telemetry',
				description: 'Planned, not built: the counter list, the weekly report, the opt-out and the EU question.',
			},
		],
	},
];

export const pages: Page[] = groups.flatMap((group) => group.pages);

// The blog's dated posts, newest first. A post's source is docs/blog/<date>-<name>.md
// and its slug blog/<name>. The docs build it under /docs/blog/, and postbuild.ts
// moves the blog to /blog/ at the domain root, where route() points. Posts stay
// out of the sidebar and the llms*.txt bundles; llms.txt lists them. Under
// `astro dev` the blog stays at /docs/blog/, so its /blog/ links 404 there.
export interface Post extends Page {
	date: string;
}
export const blogPrefix = 'blog/';
export const blogRoute = '/blog/';
export const posts: Post[] = [];

// The legal pages, such as the terms and the privacy policy. A legal page's
// source is docs/legal/<slug>.md, and it serves at /<slug>/ at the domain root.
// The docs build it under /docs/<slug>/, and postbuild.ts moves it and its
// Markdown version to the root. Its text is published as approved: no
// decision ids dropped, no glossary links and no last-updated date, since the
// text carries its own date. Legal pages stay out of the sidebar and the
// llms*.txt bundles; the footer of every docs page links them, and llms.txt
// lists them. Under `astro dev` they stay at /docs/<slug>/, so the footer's
// links 404 there.
export const legalPages: Page[] = [
	{
		source: 'docs/legal/terms.md',
		slug: 'terms',
		description: 'Terms of Use for scro, its website, its software, its iOS app, its subscription and the push relay.',
	},
	{
		source: 'docs/legal/privacy.md',
		slug: 'privacy',
		description: 'Privacy Policy for scro, its website, its software, its iOS app and the push relay.',
	},
];

export const publishedPages: Page[] = [...pages, ...posts, ...legalPages];

// postDate writes a post's date (YYYY-MM-DD) as the blog shows it.
export function postDate(date: string): string {
	return new Date(`${date}T00:00:00Z`).toLocaleDateString('en-GB', {
		day: 'numeric',
		month: 'long',
		year: 'numeric',
		timeZone: 'UTC',
	});
}

// The pages in the order llms.txt and its bundles list them: the machine
// pages first, then the sidebar order.
export const llmsPages: Page[] = [
	...groups.filter((group) => group.label === agentMachineGroup),
	...groups.filter((group) => group.label !== agentMachineGroup && group.label !== designGroup),
].flatMap((group) => group.pages);

export const designSlugs: string[] = groups
	.filter((group) => group.label === designGroup)
	.flatMap((group) => group.pages.map((page) => page.slug));

// Exclusions for the full and abridged LLM bundles (keeps llms-full.txt < 420 KB
// and llms-small.txt < 280 KB; excluded pages remain linked in llms.txt). The
// changelog grows with every release, so neither bundle carries it.
export const llmsFullExclude: string[] = [
	'guides/coding-agents-with-scro',
	'guides/github-gate-for-ai-agents',
	'guides/aws-credentials-for-ai-agents',
	'guides/cloudflare-wrangler-gate',
	'guides/google-cloud-credentials-for-ai-agents',
	'guides/google-workspace',
	'github-actions/planned',
	'reference/changelog',
	'reference/glossary',
	'security',
	'security/threat-model',
	...designSlugs,
];
export const llmsSmallExclude: string[] = [
	'evaluate/why-scro',
	'guides/keep-api-keys-out-of-claude-code',
	'guides/coding-agents-with-scro',
	'guides/github-gate-for-ai-agents',
	'guides/aws-credentials-for-ai-agents',
	'guides/cloudflare-wrangler-gate',
	'guides/google-cloud-credentials-for-ai-agents',
	'guides/approve-from-your-phone',
	'guides/google-workspace',
	'guides/jwt-trust',
	'guides/polar',
	'security',
	'security/threat-model',
	'deploy/tailnet',
	'deploy/fly',
	'deploy/gcp',
	'deploy/railway',
	'deploy/unsupported',
	'github-actions/planned',
	'reference/changelog',
	'reference/glossary',
	...designSlugs,
];

export const site = 'https://scro.dev';
export const base = '/docs';
export const setupRoute = '/deploy/';
export const androidRoute = '/android/';
export const aiInfoRoute = '/ai-info/';
export const iosSetupRoute = '/ios-setup/';
export const repoUrl = 'https://github.com/dsfaccini/scro';
export const repoBlob = `${repoUrl}/blob/main/`;
export const repoTree = `${repoUrl}/tree/main/`;

// Matches the text in site/og-image.svg, the source of public/og-image.png.
export const ogImageAlt = 'scro — Credential broker for AI coding agents';

// The one-sentence description the JSON-LD, llms.txt and the launch posts share.
// README.md, the CLI's package README and SUMMARY in
// gate/apps/cli/packaging/build.py open with it too (C-scro-description-hardware-bound).
export const scroDescription =
	'scro is a self-hosted credential broker for AI coding agents: they use your keys without holding them, with hardware-bound tokens and passkey approvals.';

// The JSON-LD nodes for the site and its publisher, on every page. Google
// takes the site name from the WebSite node on the homepage only.
export const organizationId = `${site}/#organization`;
export const webSiteId = `${site}/#website`;
export const siteGraph = [
	{
		'@type': 'Organization',
		'@id': organizationId,
		name: 'scro',
		description: scroDescription,
		url: `${site}/`,
		logo: `${site}${base}/logo.png`,
		sameAs: [repoUrl],
	},
	{
		'@type': 'WebSite',
		'@id': webSiteId,
		name: 'scro',
		alternateName: 'scro.dev',
		url: `${site}/`,
		publisher: { '@id': organizationId },
	},
];

// Shared SoftwareApplication + SoftwareSourceCode JSON-LD nodes for /, /docs/, and /docs/connect/cli/.
export const softwareGraph: Array<Record<string, unknown>> = [
	{
		'@type': 'SoftwareApplication',
		'@id': `${site}/#software`,
		name: 'scro',
		applicationCategory: 'DeveloperApplication',
		operatingSystem: 'Linux, macOS',
		url: `${site}${base}/`,
		license: 'https://www.apache.org/licenses/LICENSE-2.0',
		description: scroDescription,
		sameAs: ['https://www.npmjs.com/package/@scro/cli', 'https://pypi.org/project/scro/'],
		author: { '@id': organizationId },
	},
	{
		'@type': 'SoftwareSourceCode',
		'@id': `${site}/#source`,
		name: 'scro',
		codeRepository: repoUrl,
		license: 'https://www.apache.org/licenses/LICENSE-2.0',
		programmingLanguage: ['TypeScript', 'Go'],
		author: { '@id': organizationId },
	},
];

// IndexNow's key, served at /<key>.txt. It is public: whoever holds it can
// only ask search engines to recrawl scro.dev's own URLs.
export const indexNowKey = '24881fed2865c0f5e97b3696459d62eb';

// The Contact lines of /.well-known/security.txt (RFC 9116), most preferred
// first: the routes SECURITY.md names.
export const securityContacts = [`${repoUrl}/security/advisories/new`];

// The class of the element that wraps each omitFromSmall section.
export const omitFromSmallClass = 'llms-small-omit';

// The agent skill's directory, served as one archive that unpacks to scro/.
export const skillSource = 'gate/skills/scro';
export const skillArchive = 'scro-skill.tar.gz';

// servesAtRoot says whether the page serves outside the docs base: a blog post,
// whose slug starts with blogPrefix, or a legal page.
export function servesAtRoot(slug: string): boolean {
	return slug.startsWith(blogPrefix) || legalPages.some((page) => page.slug === slug);
}

function routeBase(slug: string): string {
	return servesAtRoot(slug) ? '' : base;
}

export function route(slug: string): string {
	return slug === 'index' ? `${base}/` : `${routeBase(slug)}/${slug}/`;
}

// markdownRoute is the page's Markdown version, beside its HTML.
export function markdownRoute(slug: string): string {
	return `${routeBase(slug)}/${slug}.md`;
}
