// Reads a published page's source as the build sees it, and its title. The
// sync step and astro.config.ts, which lists each page in llms.txt, share it.

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { Root } from 'mdast';
import { fromMarkdown } from 'mdast-util-from-markdown';
import { gfmFromMarkdown } from 'mdast-util-gfm';
import { toString } from 'mdast-util-to-string';
import { gfm } from 'micromark-extension-gfm';
import type { Page } from '../pages.ts';

export const repo = fileURLToPath(new URL('../../', import.meta.url));

export function fail(source: string, message: string): never {
	throw new Error(`${source}: ${message}`);
}

export function parse(text: string): Root {
	return fromMarkdown(text, { extensions: [gfm()], mdastExtensions: [gfmFromMarkdown()] });
}

function fillNames(text: string, namesPath: string, source: string): string {
	const parsed: unknown = JSON.parse(readFileSync(repo + namesPath, 'utf8'));
	if (typeof parsed !== 'object' || parsed === null) fail(namesPath, 'not a JSON object');
	const names = new Map(Object.entries(parsed));
	return text.replace(/\$\{(\w+)\}/g, (_, key: string) => {
		const value = names.get(key);
		if (typeof value !== 'string') fail(source, `no string ${key} in ${namesPath}`);
		return value;
	});
}

function stripFrontmatter(text: string): string {
	if (!text.startsWith('---\n')) return text;
	const end = text.indexOf('\n---\n', 4);
	return end === -1 ? text : text.slice(end + 5);
}

// A source marks text that stays in the repo but leaves the published page,
// such as a glossary's former names, between these two comments.
const repoOnly = /\n?<!-- repo-only -->[\s\S]*?<!-- \/repo-only -->\n?/g;

// readSource is the page's Markdown with its names filled, its front matter
// gone and its repo-only text dropped.
export function readSource(page: Page): string {
	const raw = readFileSync(repo + page.source, 'utf8');
	const filled = page.names ? fillNames(raw, page.names, page.source) : raw;
	return stripFrontmatter(filled).replace(repoOnly, '\n');
}

// titleOf is the page's explicit title when set, else the text of its first H1.
export function titleOf(page: Page): string {
	if (page.title) return page.title;
	for (const node of parse(readSource(page)).children) {
		if (node.type === 'heading' && node.depth === 1) return toString(node);
	}
	return fail(page.source, 'no H1 to take the title from');
}

// gitLastUpdated is the time of the last commit that changed source, or undefined.
export function gitLastUpdated(source: string): string | undefined {
	const res = Bun.spawnSync(['git', 'log', '-1', '--format=%cI', '--', source], {
		cwd: repo,
		stdout: 'pipe',
		stderr: 'pipe',
	});
	if (res.exitCode !== 0) return undefined;
	const raw = res.stdout.toString('utf8').trim();
	if (!raw) return undefined;
	const parsed = new Date(raw);
	return Number.isNaN(parsed.getTime()) ? undefined : parsed.toISOString();
}
