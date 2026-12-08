// The Open Graph card of each page, and the URL and description of its image.
import { createHash } from 'node:crypto';
import { getCollection, type CollectionEntry } from 'astro:content';

export const SITE = 'https://www.pqc-on-k8s.dev';
export const SHORT_NAME = 'PQC on K8s';

// --- Open Graph cards -------------------------------------------------------------------------

/*
 * Every page has a card, a 1200x630 page at /og-card/<key>/ drawn with the site's own styles.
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
