// Copies the pages in pages.ts into Starlight's content collection, and writes
// into public/ each page's Markdown version and the agent skill's archive.
// Each page gets its title from its first H1, which leaves the body. A relative
// link becomes the site route when its target is published, the copied file
// when it is an image, and the file on GitHub otherwise. A backtick path that
// names a published page becomes a link to it. A link to a page followed by
// `, step N` or `, "Section"` points at that heading. The source docs stay as
// they are, so they keep working on GitHub.

import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, normalize, posix, relative, resolve } from 'node:path';
import GithubSlugger from 'github-slugger';
import { htmlTagNames } from 'html-tag-names';
import type { Heading, Nodes, Root, RootContent, Text } from 'mdast';
import { toString } from 'mdast-util-to-string';
import { visit } from 'unist-util-visit';
import {
	base,
	markdownRoute,
	omitFromSmallClass,
	blogPrefix,
	legalPages,
	type Page,
	postDate,
	posts,
	publishedPages,
	repoBlob,
	repoTree,
	route,
	servesAtRoot,
	site,
	skillArchive,
	skillSource,
} from '../pages.ts';
import { type ArchiveEntry, tarGz } from './archive.ts';
import { dropIds, glossarySource, glossaryTerms, termAnchors, termLinker } from './prose.ts';
import { fail, gitLastUpdated, parse, readSource, repo } from './source.ts';

const siteDir = resolve(import.meta.dir, '..');
const contentDir = join(siteDir, 'src/content/docs');
const publicDir = join(siteDir, 'public');
const filesDir = join(publicDir, 'files');
const imageExtensions = /\.(png|jpe?g|gif|svg|webp|avif)$/i;
const knownTags = new Set(htmlTagNames);

const pageBySource = new Map(publishedPages.map((page) => [page.source, page]));

// Each post has a real YYYY-MM-DD date, comes after any newer one, and has the
// slug blog/<name> and the source docs/blog/<date>-<name>.md.
posts.forEach((post, i) => {
	const day = new Date(`${post.date}T00:00:00Z`);
	if (Number.isNaN(day.getTime()) || day.toISOString().slice(0, 10) !== post.date) {
		fail('site/pages.ts', `post ${post.slug}: date ${post.date} is no YYYY-MM-DD day`);
	}
	if (i > 0 && post.date > posts[i - 1].date) fail('site/pages.ts', `post ${post.slug}: posts go newest first`);
	if (!post.slug.startsWith(blogPrefix)) fail('site/pages.ts', `post ${post.slug}: its slug starts with ${blogPrefix}`);
	const source = `docs/blog/${post.date}-${post.slug.slice(blogPrefix.length)}.md`;
	if (post.source !== source) fail('site/pages.ts', `post ${post.slug}: its source is ${source}`);
});
// A legal page's slug is one lowercase word that names no folder or page the
// docs or the root already use, since postbuild.ts moves its folder from the
// docs to the root. Its source is docs/legal/<slug>.md.
const takenSlugs = new Set([
	'index',
	base.slice(1),
	blogPrefix.slice(0, -1),
	'demo',
	'files',
	'pagefind',
	'_astro',
	...publishedPages.filter((page) => !legalPages.includes(page)).map((page) => page.slug.split('/')[0]),
]);
for (const page of legalPages) {
	if (!/^[a-z][a-z-]*$/.test(page.slug) || takenSlugs.has(page.slug)) {
		fail('site/pages.ts', `legal page ${page.slug}: its slug is one lowercase word that no other page or folder uses (${[...takenSlugs].join(', ')})`);
	}
	if (page.source !== `docs/legal/${page.slug}.md`) fail('site/pages.ts', `legal page ${page.slug}: its source is docs/legal/${page.slug}.md`);
}
const glossaryPage = pageBySource.get(glossarySource);
if (!glossaryPage) fail('site/pages.ts', `${glossarySource} is not a published page`);
const termLinks = termLinker(glossaryTerms(), route(glossaryPage.slug));

// A page is rendered twice: for Starlight, with site routes, and as its
// Markdown version, with absolute URLs to the other Markdown versions.
type Mode = 'page' | 'markdown';

type Target = { page: Page; hash: string } | { url: string };

interface Edit {
	start: number;
	end: number;
	text: string;
}

function href(target: Target, mode: Mode): string {
	if ('url' in target) return target.url;
	return mode === 'page' ? route(target.page.slug) + target.hash : site + markdownRoute(target.page.slug) + target.hash;
}

function resolveUrl(url: string, source: string): Target | undefined {
	if (/^[a-z][a-z0-9+.-]*:/i.test(url) || url.startsWith('#') || url.startsWith('//')) return undefined;
	const hashAt = url.indexOf('#');
	const path = hashAt === -1 ? url : url.slice(0, hashAt);
	const hash = hashAt === -1 ? '' : url.slice(hashAt);
	const absolute = normalize(join(repo, dirname(source), decodeURIComponent(path)));
	const target = relative(repo, absolute).split('\\').join('/');
	if (target.startsWith('..')) fail(source, `link ${url} leaves the repo`);
	if (!existsSync(absolute)) fail(source, `link ${url} names a missing file`);
	if (statSync(absolute).isDirectory()) {
		const readme = pageBySource.get(target === '' ? 'README.md' : posix.join(target, 'README.md'));
		return readme ? { page: readme, hash } : { url: `${repoTree}${target}${hash}` };
	}
	const page = pageBySource.get(target);
	if (page) return { page, hash };
	if (imageExtensions.test(target)) {
		const copy = join(filesDir, target);
		mkdirSync(dirname(copy), { recursive: true });
		cpSync(absolute, copy);
		return { url: `${base}/files/${target}${hash}` };
	}
	return { url: `${repoBlob}${target}${hash}` };
}

// pathPage is the published page a backtick path names, or undefined. The
// path is relative to the source's folder or to one of its parents, as the
// docs write it: `vm.md`, `docs/deploy/vm.md` and `gate/docs/deploy/vm.md`
// all name one file. A folder names its README.md or SKILL.md. A top-level
// folder such as `gate/` names a working directory more often than its README,
// so it stays code.
function pathPage(value: string, source: string): Page | undefined {
	if (!/^[A-Za-z0-9_.][A-Za-z0-9_./-]*$/.test(value) || !(value.endsWith('.md') || value.endsWith('/'))) return undefined;
	let dir = posix.dirname(source);
	for (;;) {
		const target = posix.normalize(posix.join(dir === '.' ? '' : dir, value)).replace(/\/$/, '');
		if (!target.startsWith('..') && existsSync(join(repo, target))) {
			if (!value.endsWith('/')) return pageBySource.get(target);
			if (target.split('/').length < 2) return undefined;
			return pageBySource.get(`${target}/README.md`) ?? pageBySource.get(`${target}/SKILL.md`);
		}
		if (dir === '.') return undefined;
		dir = posix.dirname(dir);
	}
}

interface Anchors {
	steps: Map<string, string>;
	sections: Map<string, string>;
}

const anchorCache = new Map<Page, Anchors>();

// anchors lists a page's heading ids as Starlight gives them: by the heading's
// text, and for an H2 "N. …", by its step number N.
function anchors(page: Page): Anchors {
	const cached = anchorCache.get(page);
	if (cached) return cached;
	const text = readSource(page);
	const slugger = new GithubSlugger();
	const found: Anchors = { steps: new Map(), sections: new Map() };
	let sawTitle = false;
	visit(parse(text), 'heading', (node: Heading) => {
		if (node.depth === 1 && !sawTitle) {
			sawTitle = true;
			return;
		}
		const plain = toString(node);
		const id = slugger.slug(plain);
		const [start, end] = offsets(node, page.source);
		const raw = text.slice(start, end).replace(/^#+\s*/, '');
		for (const name of [plain, raw]) found.sections.set(name.replace(/\s+/g, ' '), id);
		const step = /^(\d+)\.\s/.exec(plain);
		if (step && node.depth === 2) found.steps.set(step[1], id);
	});
	anchorCache.set(page, found);
	return found;
}

// sectionHash is the #id of the step or section that the text after a
// reference to page names, such as `, step 4` or `, "Who runs what"`, or "".
function sectionHash(page: Page, after: string): string {
	const match = /^,?\s+(?:steps?\s+(\d+)|"([^"]+)")/.exec(after);
	if (!match) return '';
	const { steps, sections } = anchors(page);
	const id = match[1] ? steps.get(match[1]) : sections.get(match[2].replace(/\s+/g, ' '));
	return id ? `#${id}` : '';
}

function offsets(node: Nodes, source: string): [number, number] {
	const start = node.position?.start.offset;
	const end = node.position?.end.offset;
	if (start === undefined || end === undefined) fail(source, `${node.type} node without a position`);
	return [start, end];
}

// omitEdits wrap each H2 section that the page's omitFromSmall names, up to
// the next H2 or the end, in an element llms-small.txt drops.
function omitEdits(text: string, page: Page, children: RootContent[]): Edit[] {
	const names = new Set(page.omitFromSmall ?? []);
	const ranges: [number, number][] = [];
	children.forEach((node, at) => {
		if (node.type !== 'heading' || node.depth !== 2) return;
		const [start, end] = offsets(node, page.source);
		if (!names.delete(text.slice(start, end).replace(/^#+\s*/, ''))) return;
		const next = children.slice(at + 1).find((n) => n.type === 'heading' && n.depth <= 2);
		ranges.push([start, next ? offsets(next, page.source)[0] : text.length]);
	});
	if (names.size > 0) fail(page.source, `omitFromSmall names no H2 here: ${[...names].join(', ')}`);
	const merged: [number, number][] = [];
	for (const range of ranges) {
		const last = merged.at(-1);
		if (last && last[1] === range[0]) last[1] = range[1];
		else merged.push(range);
	}
	return merged.flatMap(([start, end]) => [
		{ start: end, end, text: '\n\n</div>\n\n' },
		{ start, end: start, text: `<div class="${omitFromSmallClass}">\n\n` },
	]);
}

// proseEdits drops the decision ids from each text node, and on a page in
// page mode links the glossary terms in it. Headings stay as they are, since
// links to a section are made from the source's headings.
function proseEdits(text: string, page: Page, mode: Mode, tree: Root): Edit[] {
	// A legal page's text is published as approved, with nothing dropped or linked.
	if (legalPages.includes(page)) return [];
	const kept: [number, number][] = [];
	const unlinked: [number, number][] = [];
	const tables: [number, number][] = [];
	visit(tree, (node) => {
		if (node.type === 'heading') kept.push(offsets(node, page.source));
		else if (node.type === 'link' || node.type === 'linkReference') unlinked.push(offsets(node, page.source));
		else if (node.type === 'table') {
			tables.push(offsets(node, page.source));
			if (node.children[0]) unlinked.push(offsets(node.children[0], page.source));
		}
	});
	const within = (ranges: [number, number][], at: number) => ranges.some(([start, end]) => start <= at && at < end);
	const link = mode === 'page' && page !== glossaryPage ? termLinks() : undefined;
	const edits: Edit[] = [];
	visit(tree, 'text', (node: Text) => {
		const [start, nodeEnd] = offsets(node, page.source);
		let end = nodeEnd;
		const prose = text.slice(start, end);
		const line = node.position?.start.line;
		let dropped = dropIds(prose);
		if (dropped === undefined || (within(kept, start) && dropped !== prose)) {
			fail(page.source, `line ${line}: the published page drops decision ids, and this one would leave the sentence broken: put it in a parenthetical such as (C128), or reword. Text: ${prose.trim().slice(0, 120)}`);
		}
		if (within(kept, start)) return;
		// An id dropped from the start of a parenthetical can leave "(" at a line
		// end; the next line's indent lies outside the node, so take it too.
		if (dropped !== prose && /\(\s*$/.test(dropped)) {
			end += /^\s*/.exec(text.slice(end))?.[0].length ?? 0;
			dropped = dropped.trimEnd();
		}
		if (link && !within(unlinked, start)) dropped = link(dropped, within(tables, start));
		if (dropped !== prose) edits.push({ start, end, text: dropped });
	});
	if (mode === 'page' && page === glossaryPage) {
		for (const [at, html] of termAnchors(tree)) edits.push({ start: at, end: at, text: html });
	}
	return edits;
}

function transform(text: string, page: Page, mode: Mode): { title: string; body: string } {
	const source = page.source;
	const tree = parse(text);
	const edits: Edit[] = proseEdits(text, page, mode, tree);
	let title: string | undefined;
	visit(tree, (node, _index, parent) => {
		if (node.type === 'heading' && node.depth === 1 && title === undefined) {
			title = toString(node);
			const [start, end] = offsets(node, source);
			edits.push({ start, end, text: '' });
		} else if (node.type === 'link' || node.type === 'image' || node.type === 'definition') {
			const [start, end] = offsets(node, source);
			const target = resolveUrl(node.url, source);
			if (!target) {
				// A bare URL ends at the next "<". Once that "<" is escaped below,
				// the URL would run on into the placeholder; bracket it.
				if (/^https?:\/\//.test(node.url) && text.slice(start, end) === node.url) {
					edits.push({ start, end, text: `<${node.url}>` });
				}
				return;
			}
			if ('page' in target && target.hash === '') target.hash = sectionHash(target.page, text.slice(end));
			const at = text.slice(start, end).lastIndexOf(node.url);
			if (at === -1) fail(source, `cannot find ${node.url} in its ${node.type}`);
			edits.push({ start: start + at, end: start + at + node.url.length, text: href(target, mode) });
		} else if (node.type === 'inlineCode') {
			if (parent && ['link', 'linkReference', 'heading'].includes(parent.type)) return;
			const named = pathPage(node.value, source);
			if (!named) return;
			const [start, end] = offsets(node, source);
			const link = href({ page: named, hash: sectionHash(named, text.slice(end)) }, mode);
			edits.push({ start, end, text: `[${text.slice(start, end)}](${link})` });
		} else if (node.type === 'html' && mode === 'page') {
			// A placeholder such as <project id> parses as an unknown HTML tag and
			// renders as nothing; show it as text.
			const tag = /^<\/?([A-Za-z][A-Za-z0-9-]*)/.exec(node.value);
			if (!tag || knownTags.has(tag[1].toLowerCase())) return;
			const [start, end] = offsets(node, source);
			edits.push({ start, end, text: node.value.replaceAll('<', '&lt;') });
		}
	});
	if (title === undefined) fail(source, 'no H1 to take the title from');
	if (mode === 'page') edits.push(...omitEdits(text, page, tree.children));
	// Apply the last edit first, so earlier offsets stay valid.
	edits.sort((a, b) => b.start - a.start);
	let body = text;
	for (const edit of edits) body = body.slice(0, edit.start) + edit.text + body.slice(edit.end);
	return { title, body: body.replace(/^\s+/, '') };
}

// removeMarkdown removes the Markdown files under dir, and each folder that
// leaves empty, so a removed page leaves no folder for the build to copy.
function removeMarkdown(dir: string): void {
	for (const entry of readdirSync(dir, { withFileTypes: true })) {
		const path = join(dir, entry.name);
		if (entry.isDirectory()) {
			removeMarkdown(path);
			if (readdirSync(path).every((name) => name.startsWith('.'))) rmSync(path, { recursive: true });
		} else if (entry.name.endsWith('.md')) rmSync(path);
	}
}

function archiveEntries(dir: string, prefix: string): ArchiveEntry[] {
	return [
		{ path: `${prefix}/`, mtime: statSync(dir).mtimeMs / 1000 },
		...readdirSync(dir, { withFileTypes: true })
			.sort((a, b) => a.name.localeCompare(b.name))
			.flatMap((entry) => {
				const path = join(dir, entry.name);
				if (entry.isDirectory()) return archiveEntries(path, `${prefix}/${entry.name}`);
				return [{ path: `${prefix}/${entry.name}`, data: readFileSync(path), mtime: statSync(path).mtimeMs / 1000 }];
			}),
	];
}

rmSync(contentDir, { recursive: true, force: true });
rmSync(filesDir, { recursive: true, force: true });
rmSync(join(publicDir, skillArchive), { force: true });
removeMarkdown(publicDir);


function assertNoPrivateRefs(label: string, content: string): void {
	const match = /scro-private[^\s)]*/i.exec(content);
	if (match) fail(label, `leaked private repository reference: ${match[0]}`);
}

for (const page of publishedPages) {
	const text = readSource(page);
	const { title: h1Title, body } = transform(text, page, 'page');
	const title = page.title ?? h1Title;
	const updated = legalPages.includes(page) ? undefined : gitLastUpdated(page.source);
	const file = join(contentDir, `${page.slug}.md`);
	const frontmatterLines = [
		'---',
		`title: ${JSON.stringify(title)}`,
		`description: ${JSON.stringify(page.description)}`,
	];
	if (updated) frontmatterLines.push(`lastUpdated: ${updated}`);
	const head: string[] = [];
	const post = posts.find((item) => item === page);
	// A post or a legal page builds under /docs/ and serves outside it
	// (postbuild.ts): its canonical URL is the latter, and the docs search
	// leaves it out.
	if (servesAtRoot(page.slug)) {
		const canonicalRoot = `${site}${route(page.slug)}`;
		frontmatterLines.push('pagefind: false');
		head.push(
			'  - tag: link',
			'    attrs:',
			'      rel: canonical',
			`      href: ${JSON.stringify(canonicalRoot)}`,
			'  - tag: meta',
			'    attrs:',
			'      property: og:url',
			`      content: ${JSON.stringify(canonicalRoot)}`,
		);
	}
	if (page.headTitle) {
		head.push(
			'  - tag: title',
			`    content: ${JSON.stringify(page.headTitle)}`,
			'  - tag: meta',
			'    attrs:',
			'      property: og:title',
			`      content: ${JSON.stringify(page.headTitle)}`,
		);
	}
	if (head.length > 0) frontmatterLines.push('head:', ...head);
	frontmatterLines.push('---', '');
	const dated = post ? `<p><time datetime="${post.date}">${postDate(post.date)}</time></p>\n\n` : '';
	const pageOutput = frontmatterLines.join('\n') + dated + body;
	assertNoPrivateRefs(`site/src/content/docs/${page.slug}.md`, pageOutput);
	mkdirSync(dirname(file), { recursive: true });
	writeFileSync(file, pageOutput);

	const markdown = join(publicDir, `${page.slug}.md`);
	const canonicalUrl = `${site}${route(page.slug)}`;
	const mdFrontmatter = [
		'---',
		`title: ${JSON.stringify(page.headTitle ?? title)}`,
		`description: ${JSON.stringify(page.description)}`,
		`source_url: ${JSON.stringify(canonicalUrl)}`,
		...(post ? [`published: ${JSON.stringify(post.date)}`] : []),
		...(updated ? [`updated: ${JSON.stringify(updated)}`] : []),
		'---',
		'',
	].join('\n');
	// A legal page's Markdown carries only its approved text under the title.
	const summary = legalPages.includes(page) ? '' : `> ${page.description}\n\n`;
	const markdownOutput = `${mdFrontmatter}# ${title}\n\n${summary}${transform(text, page, 'markdown').body}`;
	assertNoPrivateRefs(`site/public/${page.slug}.md`, markdownOutput);
	mkdirSync(dirname(markdown), { recursive: true });
	writeFileSync(markdown, markdownOutput);
}

const skillDir = join(repo, skillSource);
writeFileSync(join(publicDir, skillArchive), tarGz(archiveEntries(skillDir, posix.basename(skillSource))));

console.log(`synced ${publishedPages.length} pages into ${relative(siteDir, contentDir)}, and their Markdown and ${skillArchive} into public`);
