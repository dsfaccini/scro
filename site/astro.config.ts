import starlight from '@astrojs/starlight';
import { defineConfig } from 'astro/config';
import mermaid from 'astro-mermaid';
import starlightLlmsTxt from 'starlight-llms-txt';
import {
	base,
	blogRoute,
	groups,
	legalPages,
	llmsPages,
	llmsSmallExclude,
	markdownRoute,
	omitFromSmallClass,
	type Page,
	posts,
	route,
	scroDescription,
	site,
	skillArchive,
} from './pages.ts';
import { titleOf } from './scripts/source.ts';

const archive = `${site}${base}/${skillArchive}`;
const titles = new Map(llmsPages.map((page) => [page, titleOf(page)]));
// A title two pages share gives way to the sidebar label.
const listed = (page: Page) => {
	const title = titles.get(page) ?? page.slug;
	const shared = [...titles.values()].filter((other) => other === title).length > 1;
	return shared && page.label ? page.label : title;
};

const mdUrl = (slug: string) => `${site}${markdownRoute(slug)}`;

// llms.txt lists scope, common developer questions, every page with its
// Markdown twin, the interactive demo, the agent skill and the legal pages.
const details = [
	'## When to use scro',
	[
		'- **Use scro** when AI coding agents on Linux or macOS need to use GitHub, AWS, Azure, Google Cloud, Google Workspace, Cloudflare, Railway, Fly.io, Hetzner Cloud, Slack or API-key services (such as OpenAI, Anthropic or Tailscale) without holding real credentials on the machine, with risky operations held for passkey approval.',
		`- **Not for:** setups that cannot run a persistent stateful TCP proxy — Cloudflare Workers or Containers, TLS-terminating proxies, scale-to-zero hosts, or running either process on a machine agents work on ([Unsupported setups](${mdUrl('deploy/unsupported')})).`,
	].join('\n'),
	'## Questions these docs answer',
	[
		`- How does scro route a request end to end without putting secrets on the machine? → [How scro works](${mdUrl('evaluate/how-it-works')})`,
		`- How do I connect a machine (CLI, skill, machine token, setup line, timeouts)? → [Connect a machine](${mdUrl('connect/agent-machine')})`,
		`- How do I keep API keys out of Claude Code? → [Keep API keys out of Claude Code](${mdUrl('guides/keep-api-keys-out-of-claude-code')})`,
		`- How do I approve an agent's git push or deploy from my phone? → [Approve from your phone](${mdUrl('guides/approve-from-your-phone')})`,
		`- How do I install or upgrade the scro CLI and MCP server? → [Install the scro CLI](${mdUrl('connect/cli')})`,
		`- How does an agent handle scro: refusals, wait on approvals, and propose policy changes? → [Agent skill](${mdUrl('connect/agent-skill')})`,
		`- Which deploy model should I pick (VM public ports, Tailscale tailnet, Fly.io, Railway)? → [Deploy scro](${mdUrl('deploy')})`,
		`- Which deployments do not work with scro and why? → [Unsupported setups](${mdUrl('deploy/unsupported')})`,
		`- How do I use scro in GitHub Actions today? → [GitHub Actions today](${mdUrl('github-actions/today')})`,
		`- How does a GitHub Actions job sign in without a stored token? → [Sign in with a JWT](${mdUrl('guides/jwt-trust')})`,
		`- What expires, how do lost passkeys work, and what can scro not protect? → [Getting started](${mdUrl('connect/getting-started')})`,
		`- What changed in each release and how do I upgrade? → [Changelog](${mdUrl('reference/changelog')})`,
		`- What does a scro term mean? → [Glossary](${mdUrl('reference/glossary')})`,
	].join('\n'),
	'## Interactive demo',
	`- [Try the demo](${site}/): walk through an AI coding agent requesting an OpenAI key, pushing to main, creating a release tag, and hitting a policy deny.`,
	'## Pages',
	'Each page also has a Markdown version, linked after its title.',
	llmsPages
		.map(
			(page) =>
				`- [${listed(page)}](${site}${route(page.slug)}) ([Markdown](${site}${markdownRoute(page.slug)})): ${page.description}`,
		)
		.join('\n'),
	...(posts.length > 0
		? [
				'## Blog',
				`Dated posts, newest first, each with a Markdown version; the [index](${site}${blogRoute}) describes each.`,
				posts
					.map(
						(post) =>
							`- [${titleOf(post)}](${site}${route(post.slug)}) ([Markdown](${site}${markdownRoute(post.slug)})), ${post.date}`,
					)
					.join('\n'),
			]
		: []),
	'## Agent skill',
	[
		'- Install it with `scro setup skill`: it writes the skill that ships with the installed CLI to `~/.claude/skills/scro/` for Claude Code and `~/.agents/skills/scro/` for Codex, opencode, Gemini CLI and pi. Run it again after each upgrade of the CLI.',
		'- `scro skill` prints it, without its front matter, and `scro mcp` serves it as the resource `skill://scro/SKILL.md`.',
		`- [${skillArchive}](${archive}): the skill of this site's commit, which unpacks to \`scro/\`. It can name commands newer than the installed CLI.`,
	].join('\n'),
	...(legalPages.length > 0
		? [
				'## Legal',
				legalPages
					.map((page) => `- [${titleOf(page)}](${site}${route(page.slug)}) ([Markdown](${mdUrl(page.slug)}))`)
					.join('\n'),
			]
		: []),
].join('\n\n');

// The Worker serves dist/ at the domain root, so the pages build into dist/docs
// and the root's redirect to /docs/ sits beside them in dist/_redirects.
export default defineConfig({
	site,
	base,
	outDir: './dist/docs',
	trailingSlash: 'always',
	integrations: [
		mermaid({ autoTheme: true }),
		starlight({
			title: 'scro docs',
			description: scroDescription,
			social: [
				{
					icon: 'github',
					label: 'GitHub',
					href: 'https://github.com/dsfaccini/scro',
				},
			],
			components: {
				Footer: './src/components/Footer.astro',
				Head: './src/components/Head.astro',
				PageTitle: './src/components/PageTitle.astro',
				SocialIcons: './src/components/SocialIcons.astro',
			},
			routeMiddleware: './src/routeData.ts',
			customCss: ['./src/styles/custom.css'],
			plugins: [
				starlightLlmsTxt({
					projectName: 'scro',
					details,
					promote: llmsPages.map((page) => page.slug),
					exclude: llmsSmallExclude,
					minify: { whitespace: false },
					// Starlight's "Section titled" link beside each heading is noise in a bundle.
					customSelectors: { all: ['.sl-anchor-link'], small: [`.${omitFromSmallClass}`] },
				}),
			],
			// The demo page (src/pages/demo.astro) follows the first group's first page; it is no doc page, so pages.ts does not list it.
			sidebar: groups.map((group, i) => {
				const items = group.pages.map((page) => (page.label ? { slug: page.slug, label: page.label } : page.slug));
				// Start with `${site}/` so Starlight does not prepend `/docs/`; routeData.ts rewrites it to `/` and skips it in pagination.
				if (i === 0) items.splice(1, 0, { label: 'Home & demo ↗', link: `${site}/`, attrs: { target: '_blank', rel: 'noopener' } });
				if (i === 0 && posts.length > 0) items.push({ label: 'Blog', link: `${site}${blogRoute}` });
				return { label: group.label, items };
			}),
		}),
	],
});
