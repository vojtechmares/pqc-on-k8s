// The PDF handbooks the site offers for download. `make -C handbooks publish` builds them, copies
// each to public/files/handbooks/<name>.pdf and writes src/data/handbooks.json, which is read here:
// see handbooks/README.md. A handbook names the guides that offer it in its `listed-on` front
// matter field.
import data from '../data/handbooks.json';

export interface Handbook {
  /** The handbook's directory in handbooks/, and the name of its PDF. */
  name: string;
  /** The implementation, as the handbook's title gives it: "Traefik", "the Istio service mesh". */
  title: string;
  topic: string;
  pages: number;
  bytes: number;
  /** The guides that offer the handbook, by file name. */
  listedOn: string[];
}

export const handbooks: Handbook[] = data.handbooks;

/** Where the PDF is served. public/_headers makes the browser save it rather than open it. */
export const handbookHref = (h: Handbook) => `/files/handbooks/${h.name}.pdf`;

/** The file name the browser saves the PDF under. */
export const handbookFileName = (h: Handbook) => `pqc-on-k8s-${h.name}.pdf`;

/** The title on its own, as in a list: "The Istio service mesh". */
export const handbookLabel = (h: Handbook) => h.title.charAt(0).toUpperCase() + h.title.slice(1);

/** "PDF, 4 pages, 66 KB". */
export const handbookDetails = (h: Handbook) => `PDF, ${h.pages} pages, ${Math.max(1, Math.round(h.bytes / 1024))} KB`;

const byLabel = (a: Handbook, b: Handbook) =>
  handbookLabel(a).replace(/^The /, '').localeCompare(handbookLabel(b).replace(/^The /, ''), 'en');

/** Every handbook, by title. */
export const allHandbooks = (): Handbook[] => [...handbooks].sort(byLabel);

/** The handbooks a guide offers, by title. */
export const handbooksFor = (guide: string): Handbook[] => allHandbooks().filter((h) => h.listedOn.includes(guide));

/** Fails the build when a handbook names a guide that does not exist, so no download goes missing. */
export function checkHandbookGuides(guides: string[]) {
  for (const h of handbooks) {
    const unknown = h.listedOn.filter((g) => !guides.includes(g));
    if (unknown.length > 0) throw new Error(`handbooks.json: ${h.name} is listed on unknown guides: ${unknown.join(', ')}`);
    if (h.listedOn.length === 0) throw new Error(`handbooks.json: ${h.name} is listed on no guide`);
  }
}
