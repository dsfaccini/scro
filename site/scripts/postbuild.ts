// Post-build step for site/: emits the homepage, moves standalone pages to their root routes, emits domain-root discovery files
// (robots.txt, sitemap.xml, the IndexNow key, 404.html, .well-known/security.txt,
// _redirects, _headers) and builds the
// budgeted llms-full.txt and cleaned llms-small.txt bundles in dist/.

import { copyFileSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import {
	aiInfoRoute,
	androidRoute,
	base,
	blogRoute,
	indexNowKey,
	iosSetupRoute,
	legalPages,
	llmsFullExclude,
	llmsPages,
	llmsSmallExclude,
	markdownRoute,
	posts,
	publishedPages,
	repoBlob,
	route,
	securityContacts,
	setupRoute,
	site,
} from '../pages.ts';
import { renderAiInfoMarkdown } from '../src/lib/ai-info.ts';
import { gitLastUpdated } from './source.ts';

const siteDir = resolve(import.meta.dir, '..');
const dist = join(siteDir, 'dist');
const docsDist = join(dist, base.replace(/^\//, ''));

// 1. Copy redirects.txt -> dist/_redirects
copyFileSync(join(siteDir, 'redirects.txt'), join(dist, '_redirects'));

// 2. Emit domain-root dist/robots.txt (allow all search + AI crawlers)
const robotsTxt = [
	'User-agent: *',
	'Allow: /',
	'',
	`Sitemap: ${site}${base}/sitemap-index.xml`,
	`Sitemap: ${site}/sitemap.xml`,
	'',
].join('\n');
writeFileSync(join(dist, 'robots.txt'), robotsTxt);

// Keep /docs/demo/ intact for standalone use and iframe embedding, and move
// /docs/home/ to the domain root (/).
const demoPage = join(docsDist, 'demo', 'index.html');
if (!existsSync(demoPage)) throw new Error(`postbuild: ${demoPage} is missing`);
const docsHome = join(docsDist, 'home');
const homePage = join(docsHome, 'index.html');
if (!existsSync(homePage)) throw new Error(`postbuild: ${homePage} is missing, and the homepage serves it`);
copyFileSync(homePage, join(dist, 'index.html'));
rmSync(docsHome, { recursive: true, force: true });

// /docs/deploy/ is already the deployment guide. Move the standalone setup page from /docs/setup/.
const docsSetup = join(docsDist, 'setup');
const setupDir = join(dist, setupRoute);
rmSync(setupDir, { recursive: true, force: true });
renameSync(docsSetup, setupDir);

// Move the standalone Android web app install page from /docs/android/ to /android/.
const docsAndroid = join(docsDist, 'android');
const androidDir = join(dist, androidRoute);
if (!existsSync(docsAndroid)) throw new Error(`postbuild: ${docsAndroid} is missing`);
rmSync(androidDir, { recursive: true, force: true });
renameSync(docsAndroid, androidDir);

// Move the standalone AI info facts page from /docs/ai-info/ to /ai-info/,
// strip any auto-injected executable script tags (such as astro-mermaid's
// global client module) so /ai-info/ stays zero-JS HTML + JSON-LD only,
// and emit /ai-info.md.
const docsAiInfo = join(docsDist, 'ai-info');
const aiInfoDir = join(dist, aiInfoRoute);
if (!existsSync(docsAiInfo)) throw new Error(`postbuild: ${docsAiInfo} is missing`);
rmSync(aiInfoDir, { recursive: true, force: true });
renameSync(docsAiInfo, aiInfoDir);
const aiInfoHtmlPath = join(aiInfoDir, 'index.html');
const aiInfoHtml = readFileSync(aiInfoHtmlPath, 'utf8').replace(
	/<script(?![^>]*type="application\/ld\+json")[^>]*>[\s\S]*?<\/script>/gi,
	'',
);
writeFileSync(aiInfoHtmlPath, aiInfoHtml);
writeFileSync(join(dist, 'ai-info.md'), renderAiInfoMarkdown());

// Move the headerless iOS self-host setup page from /docs/ios-setup/ to /ios-setup/.
const docsIosSetup = join(docsDist, 'ios-setup');
const iosSetupDir = join(dist, iosSetupRoute);
if (!existsSync(docsIosSetup)) throw new Error(`postbuild: ${docsIosSetup} is missing`);
rmSync(iosSetupDir, { recursive: true, force: true });
renameSync(docsIosSetup, iosSetupDir);

// Move /docs/releases/ to /releases/ so latest.json serves at the domain root.
const docsReleases = join(docsDist, 'releases');
const releasesDir = join(dist, 'releases');
if (!existsSync(join(docsReleases, 'latest.json'))) {
	throw new Error(`postbuild: ${join(docsReleases, 'latest.json')} is missing`);
}
rmSync(releasesDir, { recursive: true, force: true });
renameSync(docsReleases, releasesDir);

// The blog builds under /docs/blog/ and serves at /blog/ (site/pages.ts, posts).
const docsBlog = join(docsDist, 'blog');
if (existsSync(docsBlog) !== posts.length > 0) {
	throw new Error(`postbuild: ${docsBlog} must exist exactly when site/pages.ts lists a post`);
}
rmSync(join(dist, 'blog'), { recursive: true, force: true });
if (posts.length > 0) renameSync(docsBlog, join(dist, 'blog'));

// Each legal page and its Markdown version build under /docs/ and serve at the
// root (site/pages.ts, legalPages).
for (const page of legalPages) {
	for (const name of [page.slug, `${page.slug}.md`]) {
		const built = join(docsDist, name);
		if (!existsSync(built)) throw new Error(`postbuild: ${built} is missing, and ${route(page.slug)} serves it`);
		rmSync(join(dist, name), { recursive: true, force: true });
		renameSync(built, join(dist, name));
	}
}

// The /docs/ sitemap drops entries whose canonical URLs sit at the root.
const sitemapPath = join(docsDist, 'sitemap-0.xml');
const sitemap = readFileSync(sitemapPath, 'utf8');
const blogEntries = new RegExp(`<url><loc>${site.replaceAll('.', '\\.')}${base}/blog/[^<]*</loc></url>`, 'g');
const rootPageEntries = ['home', 'demo', 'setup', 'android', 'ios-setup', 'ai-info', ...legalPages.map((page) => page.slug)]
	.map((slug) => `<url><loc>${site}${base}/${slug}/</loc></url>`);
for (const entry of rootPageEntries) {
	if (!sitemap.includes(entry)) throw new Error(`postbuild: ${sitemapPath} has no entry ${entry} to drop`);
}
writeFileSync(
	sitemapPath,
	rootPageEntries.reduce((kept, entry) => kept.replace(entry, ''), sitemap.replace(blogEntries, '')),
);
// A sitemap lists only URLs under its own folder.
// A post's lastmod is its date, or the day of a later commit to it.
const lastmods = posts.map((post) => {
	const committed = gitLastUpdated(post.source)?.slice(0, 10);
	return committed && committed > post.date ? committed : post.date;
});
const rootUrls = [
	`<url><loc>${site}/</loc></url>`,
	`<url><loc>${site}${setupRoute}</loc></url>`,
	`<url><loc>${site}${androidRoute}</loc></url>`,
	`<url><loc>${site}${iosSetupRoute}</loc></url>`,
	`<url><loc>${site}${aiInfoRoute}</loc></url>`,
	...(posts.length > 0 ? [`<url><loc>${site}${blogRoute}</loc><lastmod>${lastmods.toSorted().at(-1)}</lastmod></url>`] : []),
	...posts.map((post, i) => `<url><loc>${site}${route(post.slug)}</loc><lastmod>${lastmods[i]}</lastmod></url>`),
	...legalPages.map((page) => {
		const committed = gitLastUpdated(page.source)?.slice(0, 10);
		return `<url><loc>${site}${route(page.slug)}</loc>${committed ? `<lastmod>${committed}</lastmod>` : ''}</url>`;
	}),
];
writeFileSync(
	join(dist, 'sitemap.xml'),
	`<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${rootUrls.join('')}</urlset>\n`,
);

// IndexNow reads its key at the domain root.
writeFileSync(join(dist, `${indexNowKey}.txt`), indexNowKey);

// 3. Emit domain-root dist/404.html with recoverable links
const notFoundHtml = `<!doctype html>
<html lang="en">
<head>
	<meta charset="utf-8" />
	<meta name="viewport" content="width=device-width, initial-scale=1" />
	<meta name="robots" content="noindex" />
	<title>Page not found | scro docs</title>
	<link rel="icon" href="${base}/favicon.svg" type="image/svg+xml" />
	<style>
		:root { color-scheme: light dark; font-family: system-ui, -apple-system, sans-serif; }
		body { margin: 0; padding: 3rem 1.25rem; line-height: 1.6; }
		main { max-width: 38rem; margin: 0 auto; }
		h1 { margin: 0 0 0.75rem; font-size: 1.75rem; }
		ul { padding-left: 1.25rem; }
		a { color: #2251cc; }
		@media (prefers-color-scheme: dark) {
			body { background: #111318; color: #e2e8f0; }
			a { color: #8db0ff; }
		}
	</style>
</head>
<body>
	<main>
		<h1>Page not found</h1>
		<p>That URL does not exist on this site. Try one of these entry points:</p>
		<ul>
			<li><a href="/">scro homepage</a></li>
			<li><a href="${setupRoute}">Deploy scro</a></li>
			<li><a href="${base}/">scro documentation</a></li>
			<li><a href="${base}/llms.txt">llms.txt (LLM documentation index)</a></li>
			<li><a href="${base}/sitemap-index.xml">XML sitemap</a></li>
		</ul>
	</main>
</body>
</html>
`;
writeFileSync(join(dist, '404.html'), notFoundHtml);

// 3b. Emit dist/.well-known/security.txt (RFC 9116). It expires 364 days after
//     the build, within the year the RFC recommends, so each deploy renews it.
const securityTxtPath = '/.well-known/security.txt';
const today = new Date();
const expires = new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), today.getUTCDate() + 364));
const securityTxt = [
	...securityContacts.map((contact) => `Contact: ${contact}`),
	`Expires: ${expires.toISOString().replace('.000Z', 'Z')}`,
	`Policy: ${repoBlob}SECURITY.md`,
	'Preferred-Languages: en',
	`Canonical: ${site}${securityTxtPath}`,
	'',
].join('\n');
mkdirSync(join(dist, '.well-known'), { recursive: true });
writeFileSync(join(dist, securityTxtPath), securityTxt);

// 4. Generate static dist/_headers for .md twins, HTML pages, and llms*.txt
const llmsUrl = `${site}${base}/llms.txt`;
const headerBlocks: string[] = [];

for (const page of publishedPages) {
	const htmlPath = route(page.slug);
	const mdPath = markdownRoute(page.slug);
	const canonicalHtml = `${site}${htmlPath}`;
	const mdTwin = `${site}${mdPath}`;

	headerBlocks.push(
		[
			mdPath,
			'  Content-Type: text/markdown; charset=utf-8',
			'  X-Robots-Tag: all',
			'  Cache-Control: public, max-age=3600',
			`  Link: <${canonicalHtml}>; rel="canonical", <${llmsUrl}>; rel="describedby"`,
		].join('\n'),
	);

	headerBlocks.push(
		[
			htmlPath,
			`  Link: <${mdTwin}>; rel="alternate"; type="text/markdown", <${llmsUrl}>; rel="describedby"`,
		].join('\n'),
	);
}

for (const name of ['llms.txt', 'llms-small.txt', 'llms-full.txt']) {
	headerBlocks.push(
		[
			`${base}/${name}`,
			'  Content-Type: text/plain; charset=utf-8',
			'  X-Robots-Tag: all',
			'  Cache-Control: public, max-age=3600',
		].join('\n'),
	);
}

headerBlocks.push(
	[
		'/ai-info.md',
		'  Content-Type: text/markdown; charset=utf-8',
		'  X-Robots-Tag: all',
		'  Cache-Control: public, max-age=3600',
		`  Link: <${site}${aiInfoRoute}>; rel="canonical", <${llmsUrl}>; rel="describedby"`,
	].join('\n'),
);

headerBlocks.push(
	[
		aiInfoRoute,
		`  Link: <${site}/ai-info.md>; rel="alternate"; type="text/markdown", <${llmsUrl}>; rel="describedby"`,
	].join('\n'),
);

headerBlocks.push(
	[
		'/releases/latest.json',
		'  Content-Type: application/json; charset=utf-8',
		'  Cache-Control: public, max-age=300',
		'  X-Content-Type-Options: nosniff',
	].join('\n'),
);

headerBlocks.push([securityTxtPath, '  Content-Type: text/plain; charset=utf-8'].join('\n'));

writeFileSync(join(dist, '_headers'), `${headerBlocks.join('\n\n')}\n`);

// 5. Rebuild dist/docs/llms-full.txt and dist/docs/llms-small.txt from the
//    clean .md twins so Markdown tables stay compact (no space-padding bloat)
//    and excluded pages / omitFromSmall H2 sections stay out of budget.
function stripFrontmatter(text: string): string {
	if (!text.startsWith('---\n')) return text;
	const end = text.indexOf('\n---\n', 4);
	return end === -1 ? text : text.slice(end + 5).replace(/^\s+/, '');
}

function stripOmitH2(text: string, omit?: string[]): string {
	if (!omit || omit.length === 0) return text;
	const omitted = new Set(omit);
	const lines = text.split('\n');
	const kept: string[] = [];
	let skipping = false;
	for (const line of lines) {
		const heading = /^##\s+(.*)$/.exec(line);
		if (heading) skipping = omitted.has(heading[1].trim());
		if (!skipping) kept.push(line);
	}
	return kept.join('\n').replace(/\n{3,}/g, '\n\n');
}

function buildBundle(excludedSlugs: string[], systemNote: string, stripOmittedSections: boolean): string {
	const excluded = new Set(excludedSlugs);
	const segments: string[] = [`<SYSTEM>${systemNote}</SYSTEM>`];
	for (const page of llmsPages) {
		if (excluded.has(page.slug)) continue;
		const mdFile = join(docsDist, `${page.slug}.md`);
		if (!existsSync(mdFile)) throw new Error(`postbuild: missing ${mdFile}`);
		const raw = stripFrontmatter(readFileSync(mdFile, 'utf8'));
		const body = stripOmittedSections ? stripOmitH2(raw, page.omitFromSmall) : raw;
		segments.push(body.trim());
	}
	return `${segments.join('\n\n')}\n`;
}

const fullPath = join(docsDist, 'llms-full.txt');
const smallPath = join(docsDist, 'llms-small.txt');

writeFileSync(
	fullPath,
	buildBundle(
		llmsFullExclude,
		`This is the full developer documentation for scro (excluding provider and agent guides listed in llms.txt, the planned GitHub Actions setup, planned design specs, the changelog at ${site}${markdownRoute('reference/changelog')} and the standalone glossary at ${site}${markdownRoute('reference/glossary')}).`,
		false,
	),
);

writeFileSync(
	smallPath,
	buildBundle(
		llmsSmallExclude,
		`This is the abridged developer documentation for scro. See ${site}${base}/llms.txt for individual Markdown pages, alternative deploy guides, unsupported hosts, changelog, and the glossary.`,
		true,
	),
);

const statSize = (file: string) => (existsSync(file) ? Buffer.byteLength(readFileSync(file, 'utf8')) : 0);
console.log(
	`postbuild ok: robots.txt, security.txt, 404.html, _redirects, _headers; llms.txt=${statSize(join(docsDist, 'llms.txt'))}B, llms-small.txt=${statSize(smallPath)}B, llms-full.txt=${statSize(fullPath)}B`,
);
