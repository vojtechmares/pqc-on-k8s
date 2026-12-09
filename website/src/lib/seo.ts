// Everything the head of a page needs for search engines and link previews: the document title,
// the Open Graph card of each page and the structured data (JSON-LD).
import { createHash } from 'node:crypto';
import { getCollection, type CollectionEntry } from 'astro:content';

export const SITE = 'https://www.pqc-on-k8s.dev';
export const SITE_NAME = 'PQC on Kubernetes';
export const SHORT_NAME = 'PQC on K8s';
export const REPO = 'https://github.com/vojtechmares/pqc-on-k8s';
const AUTHOR = { name: 'Vojtech Mares', url: 'https://www.mares.cz' };
export const HOME_DESCRIPTION =
  'Kyverno policies, a standalone CLI and guides to find weak TLS keys in Kubernetes and move ingress and mesh traffic to hybrid post-quantum key exchange.';

/**
 * The URL path of a page, such as /guides/cli. The build writes each page to a file
 * (build.format 'file'), and while it does, Astro.url ends in .html: /guides/cli.html, and
 * /index.html for the home page. The dev server gives the path without it.
 */
export function pagePath(url: URL): string {
  return url.pathname.replace(/(?:\/index)?\.html$/, '') || '/';
}

/** The title tag: the page title and the site name, unless that is longer than search results show. */
export function documentTitle(title: string): string {
  if (title.includes(SITE_NAME)) return title;
  const full = `${title} | ${SITE_NAME}`;
  return full.length <= 60 ? full : title;
}

// --- Open Graph cards -------------------------------------------------------------------------

/*
 * Every page has a card, a 1200x630 page at /og-card/<key> drawn with the site's own styles.
 * scripts/og-images.mjs renders each card to /og/<key>.png with Cloudflare Browser Run at deploy
 * time. The image URL carries a hash of the card, so platforms that cache previews by URL fetch
 * the new image when the text changes. Bump CARD_VERSION when the card design changes.
 */
export const CARD_VERSION = 1;
export const CARD_WIDTH = 1200;
export const CARD_HEIGHT = 630;

export interface Card {
  key: string;
  kicker: string;
  title: string;
  /** Words shown in red after the title, like the end of the home page heading. */
  accent?: string;
}

export const staticCards = {
  home: { key: 'home', kicker: 'Kyverno policies · pqc-check CLI · Guides', title: 'Post-quantum readiness for', accent: 'Kubernetes TLS' },
  guides: { key: 'guides', kicker: 'Guides', title: 'Guides for post-quantum readiness on Kubernetes' },
  references: { key: 'references', kicker: 'References', title: 'Primary sources used by this site' },
} satisfies Record<string, Card>;

export function guideCard(entry: CollectionEntry<'guides'>): Card {
  return { key: `guides/${entry.id}`, kicker: `Guides / ${entry.data.section}`, title: entry.data.title };
}

export async function allCards(): Promise<Card[]> {
  const guides = await getCollection('guides');
  return [...Object.values(staticCards), ...guides.map(guideCard)];
}

export function cardImage(card: Card): { url: string; alt: string } {
  const version = createHash('sha256').update(JSON.stringify([CARD_VERSION, card])).digest('hex').slice(0, 10);
  const text = card.accent ? `${card.title} ${card.accent}` : card.title;
  return { url: `${SITE}/og/${card.key}.png?v=${version}`, alt: `${SHORT_NAME}: ${text}` };
}

// --- Structured data -------------------------------------------------------------------------

type Node = Record<string, unknown>;

export const ids = {
  website: `${SITE}/#website`,
  author: `${SITE}/#author`,
  webpage: (url: string) => `${url}#webpage`,
  breadcrumb: (url: string) => `${url}#breadcrumb`,
  article: (url: string) => `${url}#article`,
};

export function siteNodes(): Node[] {
  return [
    {
      '@type': 'WebSite',
      '@id': ids.website,
      url: `${SITE}/`,
      name: SITE_NAME,
      alternateName: SHORT_NAME,
      description: HOME_DESCRIPTION,
      inLanguage: 'en',
      publisher: { '@id': ids.author },
    },
    { '@type': 'Person', '@id': ids.author, name: AUTHOR.name, url: AUTHOR.url },
  ];
}

export interface Crumb {
  name: string;
  path: string;
}

export function breadcrumbNode(url: string, crumbs: Crumb[]): Node {
  return {
    '@type': 'BreadcrumbList',
    '@id': ids.breadcrumb(url),
    itemListElement: crumbs.map((c, i) => ({ '@type': 'ListItem', position: i + 1, name: c.name, item: new URL(c.path, SITE).href })),
  };
}

/** JSON for a script element: "<" is escaped so that no string in it can close the element. */
export function jsonLd(graph: Node[]): string {
  return JSON.stringify({ '@context': 'https://schema.org', '@graph': graph }).replace(/</g, '\\u003c');
}
