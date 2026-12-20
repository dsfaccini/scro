import { getEntry } from 'astro:content';
import { legalPages, route } from '../../pages.ts';

// legalLinks are the legal pages' links (site/pages.ts, legalPages), each with
// the title scripts/sync-docs.ts gave its page.
export async function legalLinks(): Promise<Array<{ href: string; title: string }>> {
	return Promise.all(
		legalPages.map(async (page) => {
			const entry = await getEntry('docs', page.slug);
			if (!entry) throw new Error(`legal links: no docs entry for ${page.slug}`);
			return { href: route(page.slug), title: entry.data.title };
		}),
	);
}
