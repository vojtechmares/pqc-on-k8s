// Publication and modification dates of a source file, from the commits that touched it. Used in
// the structured data of the guides and in the sitemap. A file that is not committed yet, a build
// without git, or a shallow clone, whose history would give wrong dates, has no dates, and the
// pages leave them out.
import { execFileSync } from 'node:child_process';

/** @param {string[]} args */
const git = (args) => execFileSync('git', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });

/** @type {boolean | undefined} */
let fullHistory;

/** @type {Map<string, { published?: string, modified?: string }>} */
const cache = new Map();

/**
 * @param {string} file Path relative to the website directory, where the build runs.
 * @returns {{ published?: string, modified?: string }} ISO 8601 dates with offset.
 */
export function gitDates(file) {
  const hit = cache.get(file);
  if (hit) return hit;
  let dates = {};
  try {
    fullHistory ??= git(['rev-parse', '--is-shallow-repository']).trim() === 'false';
    if (fullHistory) {
      const lines = git(['log', '--follow', '--format=%cI', '--', file]).split('\n').filter(Boolean);
      if (lines.length > 0) dates = { modified: lines[0], published: lines[lines.length - 1] };
    }
  } catch {
    // No git, or not a repository: no dates.
    fullHistory = false;
  }
  cache.set(file, dates);
  return dates;
}

/**
 * The source file of a page, for the dates of its sitemap entry.
 * @param {string} pathname
 * @returns {string | undefined}
 */
export function sourceOf(pathname) {
  if (pathname === '/') return 'src/pages/index.astro';
  if (pathname === '/guides/') return 'src/pages/guides/index.astro';
  if (pathname === '/references/') return 'src/pages/references.astro';
  const guide = /^\/guides\/([^/]+)\/$/.exec(pathname);
  return guide ? `src/content/guides/${guide[1]}.md` : undefined;
}
