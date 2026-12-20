import { defineRouteMiddleware, type StarlightRouteData } from '@astrojs/starlight/route-data';
import { base, site } from '../pages.ts';

type SidebarEntry = StarlightRouteData['sidebar'][number];
type SidebarLink = Extract<SidebarEntry, { type: 'link' }>;

function flattenLinks(entries: ReadonlyArray<SidebarEntry>): SidebarLink[] {
	const out: SidebarLink[] = [];
	for (const entry of entries) {
		if (entry.type === 'link') out.push(entry);
		else out.push(...flattenLinks(entry.entries));
	}
	return out;
}

function isDocLink(link: SidebarLink): boolean {
	return link.attrs.target !== '_blank' && link.href.startsWith(`${base}/`);
}

export const onRequest = defineRouteMiddleware((context) => {
	const route = context.locals.starlightRoute;
	const links = flattenLinks(route.sidebar);

	// Rewrite the root-escape sidebar link from `${site}/` to `/` so it stays
	// on the current origin without Starlight prepending `/docs/`.
	for (const link of links) {
		if (link.href === `${site}/` && link.attrs.target === '_blank') {
			link.href = '/';
		}
	}

	// Skip external/new-tab sidebar items when Starlight computes prev/next pagination.
	const docLinks = links.filter(isDocLink);
	const currentIndex = docLinks.findIndex((link) => link.isCurrent);
	if (currentIndex === -1) return;

	if (route.pagination.prev && !isDocLink(route.pagination.prev) && route.entry.data.prev === undefined) {
		route.pagination.prev = docLinks[currentIndex - 1];
	}
	if (route.pagination.next && !isDocLink(route.pagination.next) && route.entry.data.next === undefined) {
		route.pagination.next = docLinks[currentIndex + 1];
	}
});
