// Checks the built site: every published page and its Markdown version exist,
// internal and repo links resolve, domain-root discovery files and headers are
// present, metadata and llms*.txt budgets hold, no private-repo refs leak, and
// published docs stay in sync with the gate modules in code.

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import {
	aiInfoRoute,
	androidRoute,
	base,
	blogRoute,
	designSlugs,
	indexNowKey,
	iosSetupRoute,
	legalPages,
	markdownRoute,
	posts,
	publishedPages,
	repoBlob,
	repoTree,
	route,
	setupRoute,
	site,
	siteGraph,
	skillArchive,
} from '../pages.ts';

const siteDir = resolve(import.meta.dir, '..');
const repo = resolve(siteDir, '..');
const dist = join(siteDir, 'dist');
const docsDist = join(dist, base.replace(/^\//, ''));
const docsOnly = process.argv.includes('--docs-only');
const problems: string[] = [];
// The paths the checker treats as the site's own.
const sitePaths = [`${base}/`, setupRoute, androidRoute, iosSetupRoute, aiInfoRoute, '/ai-info.md', blogRoute, ...legalPages.flatMap((page) => [route(page.slug), markdownRoute(page.slug)])];

function filesIn(dir: string, extensions: RegExp): string[] {
	return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
		const path = join(dir, entry.name);
		if (entry.isDirectory()) return filesIn(path, extensions);
		return extensions.test(entry.name) ? [path] : [];
	});
}

function fileFor(pathname: string): string | undefined {
	const path = join(dist, decodeURIComponent(pathname));
	if (pathname.endsWith('/')) return existsSync(join(path, 'index.html')) ? join(path, 'index.html') : undefined;
	return existsSync(path) && statSync(path).isFile() ? path : undefined;
}

const idCache = new Map<string, Set<string>>();
function ids(file: string): Set<string> {
	let found = idCache.get(file);
	if (!found) {
		const html = readFileSync(file, 'utf8');
		found = new Set([...html.matchAll(/\sid="([^"]*)"/g)].map((match) => match[1]));
		idCache.set(file, found);
	}
	return found;
}

function decode(value: string): string {
	return value.replaceAll('&amp;', '&').replaceAll('&quot;', '"').replaceAll('&#39;', "'");
}

let checked = 0;
function check(url: string, file: string, from: string): void {
	if (url.startsWith(repoBlob) || url.startsWith(repoTree)) {
		const path = url.slice(url.startsWith(repoBlob) ? repoBlob.length : repoTree.length).split('#')[0];
		if (!existsSync(join(repo, decodeURIComponent(path)))) problems.push(`${from}: ${url} names no file in the repo`);
		checked++;
		return;
	}
	const local = sitePaths.some((path) => url.startsWith(`${site}${path}`)) ? url.slice(site.length) : url;
	if (/^[a-z][a-z0-9+.-]*:/i.test(local) || local.startsWith('//')) return;
	const target = new URL(local, `http://site${from}`);
	// In --docs-only mode, build-demo.ts has not generated public/demo/data/*.json.
	if (docsOnly && target.pathname.startsWith(`${base}/demo/data/`) && !existsSync(join(docsDist, 'demo/data'))) {
		return;
	}
	const targetFile = target.pathname === from ? file : fileFor(target.pathname);
	checked++;
	if (!targetFile) {
		problems.push(`${from}: ${url} names no file in dist`);
		return;
	}
	const fragment = decodeURIComponent(target.hash.slice(1));
	if (fragment && targetFile.endsWith('.html') && !ids(targetFile).has(fragment)) {
		problems.push(`${from}: ${url} names no id #${fragment}`);
	}
}

for (const page of publishedPages) {
	if (!fileFor(route(page.slug))) problems.push(`missing page ${route(page.slug)} (${page.source})`);
	if (!fileFor(markdownRoute(page.slug))) problems.push(`missing Markdown ${markdownRoute(page.slug)} (${page.source})`);
}
if (!fileFor(`${base}/${skillArchive}`)) problems.push(`missing ${base}/${skillArchive}`);
if (!fileFor(`${base}/og-image.png`)) problems.push(`missing ${base}/og-image.png`);
if (!fileFor(`${base}/favicon.svg`)) problems.push(`missing ${base}/favicon.svg`);
if (!fileFor(`${base}/logo.png`)) problems.push(`missing ${base}/logo.png`);

// Static release metadata manifest served at the domain root (/releases/latest.json).
const releasesLatestFile = join(dist, 'releases', 'latest.json');
if (existsSync(join(docsDist, 'releases'))) {
	problems.push(`${base}/releases/ is in dist: postbuild.ts moves it to /releases/`);
}
if (!existsSync(releasesLatestFile)) {
	problems.push('missing domain-root dist/releases/latest.json');
} else {
	const rawManifest = readFileSync(releasesLatestFile, 'utf8');
	if (/scro-private/i.test(rawManifest)) {
		problems.push('/releases/latest.json: leaked private-repo reference (scro-private)');
	}
	const validator = join(repo, 'gate/apps/cli/packaging/release_manifest.py');
	const res = Bun.spawnSync(
		['python3', '-B', validator, 'validate', releasesLatestFile, '--changelog-md', join(repo, 'CHANGELOG.md')],
		{ stdout: 'pipe', stderr: 'pipe' },
	);
	if (res.exitCode !== 0) {
		const err = res.stderr.toString('utf8').trim() || res.stdout.toString('utf8').trim();
		problems.push(`/releases/latest.json failed schema validation: ${err}`);
	} else {
		const manifest: unknown = JSON.parse(rawManifest);
		const changelogUrl =
			typeof manifest === 'object' && manifest !== null && 'changelogUrl' in manifest
				? manifest.changelogUrl
				: undefined;
		const changelogPrefix = `${site}${base}/reference/changelog/#`;
		const changelogHtml = fileFor(`${base}/reference/changelog/`);
		if (typeof changelogUrl === 'string' && changelogUrl.startsWith(changelogPrefix) && changelogHtml) {
			const fragment = changelogUrl.slice(changelogPrefix.length);
			if (!ids(changelogHtml).has(fragment)) {
				problems.push(`/releases/latest.json: changelogUrl anchor #${fragment} missing in ${base}/reference/changelog/`);
			}
		}
	}
}

// Domain-root static discovery files
for (const rootFile of ['robots.txt', '404.html', '.well-known/security.txt', '_redirects', '_headers', 'sitemap.xml']) {
	if (!existsSync(join(dist, rootFile))) problems.push(`missing domain-root dist/${rootFile}`);
}
if (existsSync(join(dist, 'robots.txt'))) {
	const robots = readFileSync(join(dist, 'robots.txt'), 'utf8');
	if (!robots.includes('Allow: /')) problems.push('dist/robots.txt does not allow crawling');
	for (const sitemap of [`${site}${base}/sitemap-index.xml`, `${site}/sitemap.xml`]) {
		if (!robots.includes(`Sitemap: ${sitemap}`)) problems.push(`dist/robots.txt missing Sitemap: ${sitemap}`);
	}
}
const indexNowFile = join(dist, `${indexNowKey}.txt`);
if (!existsSync(indexNowFile) || readFileSync(indexNowFile, 'utf8') !== indexNowKey) {
	problems.push(`dist/${indexNowKey}.txt does not hold the IndexNow key`);
}

// The homepage serves at the domain root and carries the WebSite node Google
// reads the site name from.
const homeFile = join(dist, 'index.html');
const home = existsSync(homeFile) ? readFileSync(homeFile, 'utf8') : '';
if (!home.includes(`<link rel="canonical" href="${site}/">`)) problems.push(`/index.html: canonical is not ${site}/`);
if (!home.includes(`<meta property="og:url" content="${site}/">`)) problems.push(`/index.html: og:url is not ${site}/`);
if (!home.includes(JSON.stringify({ '@context': 'https://schema.org', '@graph': siteGraph }))) {
	problems.push('/index.html: missing the JSON-LD of siteGraph (site/pages.ts)');
}

// The blog's index and posts serve at /blog/, and each legal page at /<slug>/:
// each is canonical there and listed in the root sitemap and llms.txt. Without
// a post there is no blog.
const rootSitemap = existsSync(join(dist, 'sitemap.xml')) ? readFileSync(join(dist, 'sitemap.xml'), 'utf8') : '';
const llmsIndex = existsSync(join(docsDist, 'llms.txt')) ? readFileSync(join(docsDist, 'llms.txt'), 'utf8') : '';
if (existsSync(join(docsDist, 'blog'))) problems.push(`${base}/blog/ is in dist: postbuild.ts moves the blog to ${blogRoute}`);
if (posts.length === 0 && existsSync(join(dist, 'blog'))) problems.push(`${blogRoute} is in dist, and site/pages.ts lists no post`);
const rootPages: Array<[string, string]> = [
	...(posts.length > 0 ? [blogRoute] : []),
	...posts.map((post) => route(post.slug)),
	...legalPages.map((page) => route(page.slug)),
].map((path) => [path, `${site}${path}`]);
for (const [path, url] of rootPages) {
	const file = fileFor(path);
	const html = file ? readFileSync(file, 'utf8') : '';
	if (!html.includes(`<link rel="canonical" href="${url}"/>`)) problems.push(`${path}: canonical is not ${url}`);
	if (!html.includes(`<meta property="og:url" content="${url}"/>`)) problems.push(`${path}: og:url is not ${url}`);
	if (!rootSitemap.includes(`<loc>${url}</loc>`)) problems.push(`dist/sitemap.xml does not list ${url}`);
	if (!llmsIndex.includes(`(${url})`)) problems.push(`${base}/llms.txt does not link ${url}`);
}
const docsSitemap = existsSync(join(docsDist, 'sitemap-0.xml')) ? readFileSync(join(docsDist, 'sitemap-0.xml'), 'utf8') : '';
const setupFile = fileFor(setupRoute);
if (!setupFile) problems.push(`missing setup page ${setupRoute}`);
else if (!readFileSync(setupFile, 'utf8').includes(`<link rel="canonical" href="${site}${setupRoute}"`)) {
	problems.push(`${setupRoute}: canonical is not ${site}${setupRoute}`);
}
if (!rootSitemap.includes(`<loc>${site}${setupRoute}</loc>`)) problems.push(`dist/sitemap.xml does not list ${setupRoute}`);
if (fileFor(`${base}/home/`) || docsSitemap.includes(`${site}${base}/home/`)) {
	problems.push(`${base}/home/ must only serve at /`);
}
const demoFile = fileFor(`${base}/demo/`);
if (!demoFile) problems.push(`missing demo page ${base}/demo/`);
else if (!readFileSync(demoFile, 'utf8').includes(`<link rel="canonical" href="${site}${base}/demo/">`)) {
	problems.push(`${base}/demo/: canonical is not ${site}${base}/demo/`);
}
if (fileFor(`${base}/setup/`) || docsSitemap.includes(`${site}${base}/setup/`)) {
	problems.push(`${base}/setup/ must only serve at ${setupRoute}`);
}
const androidFile = fileFor(androidRoute);
if (!androidFile) problems.push(`missing Android page ${androidRoute}`);
else if (!readFileSync(androidFile, 'utf8').includes(`<link rel="canonical" href="${site}${androidRoute}"`)) {
	problems.push(`${androidRoute}: canonical is not ${site}${androidRoute}`);
}
if (!rootSitemap.includes(`<loc>${site}${androidRoute}</loc>`)) problems.push(`dist/sitemap.xml does not list ${androidRoute}`);
if (fileFor(`${base}/android/`) || docsSitemap.includes(`${site}${base}/android/`)) {
	problems.push(`${base}/android/ must only serve at ${androidRoute}`);
}
const aiInfoFile = fileFor(aiInfoRoute);
if (!aiInfoFile) problems.push(`missing AI info page ${aiInfoRoute}`);
else {
	const aiInfoHtml = readFileSync(aiInfoFile, 'utf8');
	if (!aiInfoHtml.includes(`<link rel="canonical" href="${site}${aiInfoRoute}"`)) {
		problems.push(`${aiInfoRoute}: canonical is not ${site}${aiInfoRoute}`);
	}
	if (!aiInfoHtml.includes('rel="alternate" type="text/markdown" href="https://scro.dev/ai-info.md"')) {
		problems.push(`${aiInfoRoute}: missing alternate markdown link to /ai-info.md`);
	}
	if (!aiInfoHtml.includes('rel="describedby" href="https://scro.dev/docs/llms.txt"')) {
		problems.push(`${aiInfoRoute}: missing describedby link to /docs/llms.txt`);
	}
	const nonLdScripts = [...aiInfoHtml.matchAll(/<script(?![^>]*type="application\/ld\+json")[^>]*>/gi)];
	if (nonLdScripts.length > 0) {
		problems.push(`${aiInfoRoute}: contains executable <script> tag(s) (${nonLdScripts.map((m) => m[0]).join(', ')})`);
	}
	if (/\$[0-9]/.test(aiInfoHtml)) {
		problems.push(`${aiInfoRoute}: contains dollar pricing amount (pricing lives only on ${setupRoute})`);
	}
}
const aiInfoMdFile = fileFor('/ai-info.md');
if (!aiInfoMdFile) problems.push('missing /ai-info.md twin');
else if (/\$[0-9]/.test(readFileSync(aiInfoMdFile, 'utf8'))) {
	problems.push(`/ai-info.md: contains dollar pricing amount (pricing lives only on ${setupRoute})`);
}
if (!rootSitemap.includes(`<loc>${site}${aiInfoRoute}</loc>`)) problems.push(`dist/sitemap.xml does not list ${aiInfoRoute}`);
if (!llmsIndex.includes(`(${site}${aiInfoRoute})`)) problems.push(`${base}/llms.txt does not link ${site}${aiInfoRoute}`);
if (fileFor(`${base}/ai-info/`) || docsSitemap.includes(`${site}${base}/ai-info/`)) {
	problems.push(`${base}/ai-info/ must only serve at ${aiInfoRoute}`);
}
const iosSetupFile = fileFor(iosSetupRoute);
if (!iosSetupFile) problems.push(`missing iOS setup page ${iosSetupRoute}`);
else {
	const iosSetupHtml = readFileSync(iosSetupFile, 'utf8');
	if (!iosSetupHtml.includes(`<link rel="canonical" href="${site}${iosSetupRoute}"`)) {
		problems.push(`${iosSetupRoute}: canonical is not ${site}${iosSetupRoute}`);
	}
	if (/<header\b/i.test(iosSetupHtml)) {
		problems.push(`${iosSetupRoute}: must stay headerless (App Review Guideline 3.1.1(a))`);
	}
	const iosSetupLower = iosSetupHtml.toLowerCase();
	for (const pattern of [/(?<!\/docs)\/deploy\//i, /scro\.app/i, /(?<!self-)hosted scro/i, /\$/]) {
		if (pattern.test(iosSetupLower)) {
			problems.push(`${iosSetupRoute}: matches forbidden pattern ${pattern}`);
		}
	}
}
if (!rootSitemap.includes(`<loc>${site}${iosSetupRoute}</loc>`)) problems.push(`dist/sitemap.xml does not list ${iosSetupRoute}`);
if (fileFor(`${base}/ios-setup/`) || docsSitemap.includes(`${site}${base}/ios-setup/`)) {
	problems.push(`${base}/ios-setup/ must only serve at ${iosSetupRoute}`);
}
if (docsSitemap.includes(`${site}${base}/blog/`)) problems.push(`${base}/sitemap-0.xml lists a ${base}/blog/ URL`);
// Every published page's footer and the homepage's no-JavaScript text link each legal page.
for (const page of legalPages) {
	const path = route(page.slug);
	if (existsSync(join(docsDist, page.slug))) problems.push(`${base}/${page.slug}/ is in dist: postbuild.ts moves it to ${path}`);
	if (docsSitemap.includes(`${site}${base}/${page.slug}/`)) problems.push(`${base}/sitemap-0.xml lists ${base}/${page.slug}/`);
	if (!home.includes(`<a href="${path}"`)) problems.push(`/index.html: it does not link ${path}`);
}
if (legalPages.length > 0) {
	for (const page of publishedPages) {
		const file = fileFor(route(page.slug));
		const footer = /<nav class="legal-links"[^>]*>([\s\S]*?)<\/nav>/.exec(file ? readFileSync(file, 'utf8') : '')?.[1] ?? '';
		for (const legal of legalPages) {
			if (!footer.includes(`href="${route(legal.slug)}"`)) problems.push(`${route(page.slug)}: its footer does not link ${route(legal.slug)}`);
		}
	}
}
if (existsSync(join(dist, '_headers'))) {
	const headers = readFileSync(join(dist, '_headers'), 'utf8');
	for (const expectedLine of [
		'/ai-info.md',
		`Link: <${site}${aiInfoRoute}>; rel="canonical"`,
	]) {
		if (!headers.includes(expectedLine)) {
			problems.push(`dist/_headers missing "${expectedLine}" for /ai-info.md`);
		}
	}
	for (const expectedLine of [
		'/releases/latest.json',
		'Content-Type: application/json; charset=utf-8',
		'Cache-Control: public, max-age=300',
		'X-Content-Type-Options: nosniff',
	]) {
		if (!headers.includes(expectedLine)) {
			problems.push(`dist/_headers missing "${expectedLine}" for /releases/latest.json`);
		}
	}
	for (const page of publishedPages) {
		const mdPath = markdownRoute(page.slug);
		const expectedCanonical = `Link: <${site}${route(page.slug)}>; rel="canonical"`;
		if (!headers.includes(mdPath) || !headers.includes(expectedCanonical)) {
			problems.push(`dist/_headers missing canonical Link header for ${mdPath}`);
		}
	}
}

// Links, private-repo leak guard, unique titles, metadata length ratchets, and JSON-LD
const seenTitles = new Map<string, string>();
const retiredSchemaTypes = new Set(['FAQPage', 'HowTo', 'SearchAction']);

function collectSchemaTypes(node: unknown, out: Set<string>): void {
	if (Array.isArray(node)) {
		for (const item of node) collectSchemaTypes(item, out);
		return;
	}
	if (typeof node !== 'object' || node === null) return;
	for (const [key, value] of Object.entries(node)) {
		if (key === '@type') {
			if (typeof value === 'string') out.add(value);
			else if (Array.isArray(value)) {
				for (const t of value) if (typeof t === 'string') out.add(t);
			}
		} else {
			collectSchemaTypes(value, out);
		}
	}
}

const pageHtmlFiles = new Map(publishedPages.map((page) => [fileFor(route(page.slug)), page]));

for (const file of filesIn(dist, /\.(html|md|txt)$/)) {
	const text = readFileSync(file, 'utf8');
	const from = '/' + relative(dist, file).split('\\').join('/');
	if (/scro-private/i.test(text)) {
		problems.push(`${from}: leaked private-repo reference (scro-private)`);
	}
	if (file.endsWith('.html')) {
		// The 404 page's canonical link names a route it is not served at.
		const html = text.replace(/<link rel="canonical"[^>]*>/g, '');
		for (const match of html.matchAll(/\s(?:href|src)="([^"]*)"/g)) check(decode(match[1]), file, from);

		// Skip demo sub-app HTML (built from gate/proxy) and 404 pages for title/SEO checks.
		if (from.startsWith(`${base}/demo/app/`) || from.startsWith(`${base}/demo/vault/`)) continue;
		if (from === '/404.html' || from === `${base}/404.html`) continue;

		const titleMatch = /<title>([^<]+)<\/title>/.exec(text);
		if (!titleMatch) {
			problems.push(`${from}: missing <title>`);
		} else {
			const title = decode(titleMatch[1].trim());
			const prev = seenTitles.get(title);
			if (prev) problems.push(`${from}: duplicate <title> "${title}" (also on ${prev})`);
			else seenTitles.set(title, from);
			if (title.length > 70) problems.push(`${from}: <title> length ${title.length} > 70 ("${title}")`);
			if (title.length < 15) problems.push(`${from}: <title> length ${title.length} < 15 ("${title}")`);
		}

		const descMatch = /<meta\s+name="description"\s+content="([^"]*)"/.exec(text);
		if (!descMatch) {
			problems.push(`${from}: missing meta description`);
		} else {
			const desc = decode(descMatch[1].trim());
			if (desc.length === 0) problems.push(`${from}: empty meta description`);
			if (desc.length > 160 && pageHtmlFiles.has(file)) {
				problems.push(`${from}: meta description length ${desc.length} > 160`);
			}
		}

		if (pageHtmlFiles.has(file)) {
			if (!text.includes('rel="alternate" type="text/markdown"')) {
				problems.push(`${from}: missing <link rel="alternate" type="text/markdown">`);
			}
			if (!text.includes(`rel="describedby" href="${site}${base}/llms.txt"`)) {
				problems.push(`${from}: missing <link rel="describedby" href="${site}${base}/llms.txt">`);
			}
			if (!text.includes('property="og:image"')) {
				problems.push(`${from}: missing og:image meta tag`);
			}
			const ldMatches = [...text.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)];
			if (ldMatches.length === 0) {
				problems.push(`${from}: missing JSON-LD script`);
			} else {
				for (const m of ldMatches) {
					try {
						const parsed: unknown = JSON.parse(m[1]);
						const types = new Set<string>();
						collectSchemaTypes(parsed, types);
						for (const retired of retiredSchemaTypes) {
							if (types.has(retired)) problems.push(`${from}: retired JSON-LD @type ${retired}`);
						}
					} catch (err) {
						problems.push(`${from}: invalid JSON-LD (${String(err)})`);
					}
				}
			}
		}
	} else {
		const own = new RegExp(`${site.replaceAll('.', '\\.')}(?:${sitePaths.map((path) => path.replaceAll('.', '\\.')).join('|')})[^\\s)>\\]\`'"]*`, 'g');
		for (const match of text.matchAll(own)) check(match[0].replace(/[.,;:]+$/, ''), file, from);
	}
}

// llms*.txt size budgets & content rules
const llmsTxtPath = join(docsDist, 'llms.txt');
const llmsSmallPath = join(docsDist, 'llms-small.txt');
const llmsFullPath = join(docsDist, 'llms-full.txt');

if (!existsSync(llmsTxtPath)) {
	problems.push('missing dist/docs/llms.txt');
} else {
	const llmsTxt = readFileSync(llmsTxtPath, 'utf8');
	if (llmsTxt.length >= 12_000) problems.push(`llms.txt is ${llmsTxt.length} chars (budget < 12,000)`);
}

if (!existsSync(llmsSmallPath)) {
	problems.push('missing dist/docs/llms-small.txt');
} else {
	const smallBytes = Buffer.byteLength(readFileSync(llmsSmallPath, 'utf8'));
	if (smallBytes >= 280 * 1024) problems.push(`llms-small.txt is ${smallBytes} bytes (budget < 280 KB)`);
}

if (!existsSync(llmsFullPath)) {
	problems.push('missing dist/docs/llms-full.txt');
} else {
	const fullText = readFileSync(llmsFullPath, 'utf8');
	const fullBytes = Buffer.byteLength(fullText);
	if (fullBytes >= 420 * 1024) problems.push(`llms-full.txt is ${fullBytes} bytes (budget < 420 KB)`);
	for (const slug of designSlugs) {
		if (fullText.includes(`source_url: "${site}${route(slug)}"`)) {
			problems.push(`llms-full.txt includes excluded design page ${slug}`);
		}
	}
	if (fullText.includes('\n# Glossary\n')) {
		problems.push('llms-full.txt includes excluded glossary');
	}
}

// Code-derived gate list parity: every gate module folder in gate/packages/core/src/
// must be named in both README.md and proxy/docs/how-it-works.md.
const coreSrc = join(repo, 'gate/packages/core/src');
if (existsSync(coreSrc)) {
	const gateIds = readdirSync(coreSrc, { withFileTypes: true })
		.filter((entry) => entry.isDirectory())
		.map((entry) => entry.name)
		.sort();
	for (const docRel of ['README.md', 'proxy/docs/how-it-works.md']) {
		const docText = readFileSync(join(repo, docRel), 'utf8').toLowerCase();
		for (const gateId of gateIds) {
			const pattern = new RegExp(`\\b${gateId}\\b`, 'i');
			if (!pattern.test(docText)) {
				problems.push(`${docRel}: missing gate id "${gateId}" (derived from gate/packages/core/src/${gateId})`);
			}
		}
	}
}

if (problems.length > 0) {
	console.error(problems.join('\n'));
	process.exit(1);
}
console.log(`links and SEO/AEO checks ok: ${checked} internal and repo links in ${relative(siteDir, dist)}`);
