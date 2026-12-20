// Two edits the sync step makes to a published page's prose. It drops the
// decision ids (C-decision-files, C147, proxy D124, gate D56) that the source
// docs cite for maintainers, and links each glossary term's first use on a page
// to its row on the glossary page, with the term's first sentence shown on
// hover.

import { readFileSync } from 'node:fs';
import type { Root, Table, TableRow } from 'mdast';
import { toString } from 'mdast-util-to-string';
import { visit } from 'unist-util-visit';
import { parse, repo } from './source.ts';

export const glossarySource = 'GLOSSARY.md';

// D1 alone is Cloudflare's database, never a decision id.
const decision = String.raw`(?:C\d{1,4}|C(?:-[a-z0-9]+){2,5}|D(?!1(?!\d))\d{1,4})`;
const privateIssue = String.raw`dsfaccini/scro-private#\d+`;
const id = String.raw`(?:(?:(?:[Pp]roxy|[Gg]ate)\s+)?${decision}(?: \(\d+\))?|${privateIssue})`;
const sep = String.raw`(?:\s*[,;]|,?\s+and|\s+to)\s+`;
// A parenthetical that holds only decision ids or private issue refs goes, with
// the space or line break before it.
const wholeIds = new RegExp(String.raw`\s*\(\s*${id}(?:${sep}${id})*\s*\)`, 'g');
// An id among other items of a parenthetical goes with its separator.
const laterId = new RegExp(String.raw`${sep}${id}(?=\s*[,;)])`, 'g');
const firstId = new RegExp(String.raw`(?<=\()\s*${id}${sep}`, 'g');
const anyId = new RegExp(String.raw`(?<![\w-])${decision}(?![\w-])|scro-private`);

// dropIds removes the decision ids from prose. It returns undefined when an id
// stays that only a rewording can remove, such as "older than C128".
export function dropIds(prose: string): string | undefined {
	const dropped = prose.replace(wholeIds, '').replace(laterId, '').replace(firstId, '');
	return anyId.test(dropped) ? undefined : dropped;
}

export interface Term {
	name: string;
	id: string;
	summary: string;
}

function firstSentence(meaning: string): string {
	// "e.g." and "i.e." end no sentence, though the code after them may start
	// with a capital.
	const sentence = /^.*?(?<!\b(?:e\.g|i\.e))[.!?](?=\s+[A-Z(`"]|$)/s.exec(meaning)?.[0] ?? meaning;
	const flat = sentence.replace(/\s+/g, ' ').trim();
	return flat.length <= 280 ? flat : `${flat.slice(0, flat.lastIndexOf(' ', 279))}…`;
}

// The rows of the glossary's "Term | Meaning" tables.
function termRows(tree: Root): TableRow[] {
	const rows: TableRow[] = [];
	visit(tree, 'table', (table: Table) => {
		const [header, ...rest] = table.children;
		if (header.children.map((cell) => toString(cell)).join('|') === 'Term|Meaning') rows.push(...rest);
	});
	return rows;
}

const termId = (name: string) => `term-${name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')}`;

export function glossaryTerms(): Term[] {
	return termRows(parse(readFileSync(repo + glossarySource, 'utf8'))).map((row) => {
		const name = toString(row.children[0]).trim();
		const meaning = toString(row.children[1]);
		return { name, id: termId(name), summary: firstSentence(dropIds(meaning) ?? meaning) };
	});
}

// Terms the docs often use in their everyday sense or for another product's
// thing, such as a biometric fingerprint or a DERP relay, where a link would
// mislead more than help.
const everyday = new Set([
	'scro',
	'person',
	'change',
	'window',
	'extend',
	'mode',
	'hint',
	'removal',
	'menu',
	'finding',
	'draft',
	'folder',
	'machine',
	'block',
	'run',
	'candidates',
	'settled',
	'hold',
	'sweep',
	'rebase',
	'release',
	'challenge',
	'assertion',
	'possession',
	'session',
	'decision',
	'intent',
	'target',
	'request',
	'action',
	'secret',
	'rule',
	'relay',
	'fingerprint',
	'injection',
	're-check',
	'canary',
]);

const escapeRegExp = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const attribute = (text: string) =>
	text.replaceAll('&', '&amp;').replaceAll('"', '&quot;').replaceAll('<', '&lt;').replaceAll('|', '&#124;');

// termLinker makes, for each page, a function that wraps each term in prose
// that the page has not linked yet. A term in a table shows its sentence as a
// title, since a table scrolls and would clip the hover box.
export function termLinker(
	terms: Term[],
	glossaryRoute: string,
): () => (prose: string, inTable: boolean) => string {
	const linked = terms.filter((term) => !everyday.has(term.name));
	const byName = new Map(linked.map((term) => [term.name, term]));
	// Longest first, so "vault key" wins over "vault". Case counts, so a
	// lowercase term skips a name such as GitHub Actions; a space may be a line
	// break. A term never starts after "." or "/", as in a file name.
	const pattern = linked
		.map((term) => term.name)
		.sort((a, b) => b.length - a.length)
		.map((name) => escapeRegExp(name).replaceAll(' ', String.raw`\s+`))
		.join('|');
	const termRegex = new RegExp(String.raw`(?<![\w./-])(?:${pattern})(?:e?s)?(?![\w-])`, 'g');
	const lookup = (match: string): Term | undefined => {
		const flat = match.replace(/\s+/g, ' ');
		return byName.get(flat) ?? byName.get(flat.slice(0, -1)) ?? byName.get(flat.slice(0, -2));
	};
	return () => {
		const done = new Set<string>();
		return (prose, inTable) =>
			prose.replace(termRegex, (match) => {
				const term = lookup(match);
				if (!term || done.has(term.id)) return match;
				done.add(term.id);
				const hover = `${inTable ? 'title' : 'data-term'}="${attribute(term.summary)}"`;
				return `<a class="term" href="${glossaryRoute}#${term.id}" ${hover}>${match}</a>`;
			});
	};
}

// termAnchors gives each term cell on the glossary page the id its links
// name: an empty element at the given source offset.
export function termAnchors(tree: Root): [number, string][] {
	return termRows(tree).flatMap((row) => {
		const cell = row.children[0];
		const start = cell.children[0]?.position?.start.offset;
		return start === undefined ? [] : [[start, `<span id="${termId(toString(cell).trim())}"></span>`]];
	});
}
