import starlight from '@astrojs/starlight';
import { defineConfig } from 'astro/config';
import mermaid from 'astro-mermaid';
import starlightLlmsTxt from 'starlight-llms-txt';
import {
	aiInfoRoute,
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
		'- **Use scro** for AI coding agents on Linux/macOS using GitHub, AWS, Azure, GCP, Workspace, Cloudflare, Railway, Fly.io, Hetzner, Slack, or API keys without holding real secrets.',
		`- **Not for:** Workers/Containers, TLS-terminating proxies, scale-to-zero hosts, or agent hosts ([Unsupported](${mdUrl('deploy/unsupported')})).`,
	].join('\n'),
	'## Questions these docs answer',
	[
		`- Request flow end to end → [How scro works](${mdUrl('evaluate/how-it-works')})`,
		`- Connect a machine → [Checklist](${mdUrl('connect/agent-machine')})`,
		`- Claude Code keys → [Keep API keys out of Claude Code](${mdUrl('guides/keep-api-keys-out-of-claude-code')})`,
		`- Phone approvals → [Approve from your phone](${mdUrl('guides/approve-from-your-phone')})`,
		`- Install/upgrade CLI & MCP → [Install CLI](${mdUrl('connect/cli')})`,
		`- Refusals, waits, proposals → [Agent skill](${mdUrl('connect/agent-skill')})`,
		`- Pick a deploy model → [Deploy](${mdUrl('deploy')})`,
		`- Unsupported setups → [Unsupported](${mdUrl('deploy/unsupported')})`,
		`- GitHub Actions today → [Today](${mdUrl('github-actions/today')})`,
		`- OIDC/JWT sign-in → [Sign in with a JWT](${mdUrl('guides/jwt-trust')})`,
		`- Expirations, lost passkeys, limits → [Getting started](${mdUrl('connect/getting-started')})`,
		`- Releases & upgrades → [Changelog](${mdUrl('reference/changelog')})`,
		`- Term definitions → [Glossary](${mdUrl('reference/glossary')})`,
	].join('\n'),
	'## Interactive demo',
	`- [Try the demo](${site}/): OpenAI key, push to main, release tag, and policy deny.`,
	'## Factual summary',
	`- [AI info](${site}${aiInfoRoute}) ([md](${site}/ai-info.md)): neutral facts, gates, presets, deploy/pricing, limits, links.`,
	'## Pages',
	llmsPages
		.map(
			(page) =>
				`- [${page.label ?? listed(page)}](${site}${route(page.slug)}) ([md](${site}${markdownRoute(page.slug)})): ${page.description}`,
		)
		.join('\n'),
	...(posts.length > 0
		? [
				'## Blog',
				posts
					.map(
						(post) =>
							`- [${titleOf(post)}](${site}${route(post.slug)}) ([md](${site}${markdownRoute(post.slug)})), ${post.date}`,
					)
					.join('\n'),
			]
		: []),
	'## Agent skill',
	[
		'- `scro setup skill` installs to `~/.claude/skills/scro/` and `~/.agents/skills/scro/`; `scro skill` prints it; `scro mcp` serves `skill://scro/SKILL.md`.',
		`- [${skillArchive}](${archive}): skill archive for this commit.`,
	].join('\n'),
	...(legalPages.length > 0
		? [
				'## Legal',
				legalPages
					.map((page) => `- [${titleOf(page)}](${site}${route(page.slug)}) ([md](${mdUrl(page.slug)}))`)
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
