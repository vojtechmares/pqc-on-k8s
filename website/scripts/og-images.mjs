// Renders the Open Graph images with Cloudflare Browser Run, after `astro build` and before
// `wrangler deploy`: the build and cf-deploy scripts in package.json run it.
//
// Each page has a card at dist/og-card/<key>/index.html, drawn with the site's own CSS. This
// script inlines that CSS and its fonts into one self-contained HTML document, sends it to the
// Browser Run /screenshot endpoint, and writes the PNG to dist/og/<key>.png. Rendered images are
// kept under a hash of the document in node_modules/.astro/og-images/, which Workers Builds keeps
// between builds when build caching is on, so only changed cards are rendered again. Finally it
// checks that every og:image of every page points to a file that exists.
//
// Without credentials, cards that are not in the cache are an error with --require (cf-deploy)
// and on Workers Builds, and only a warning in a local build.
//
// Environment, only needed when a card has to be rendered:
//   CLOUDFLARE_ACCOUNT_ID   the account that runs Browser Run
//   BROWSER_RUN_API_TOKEN   an API token with the "Browser Run - Edit" permission. Or put a token that
//                           can also deploy the Worker in CLOUDFLARE_API_TOKEN: wrangler reads that
//                           variable too and prefers it over `wrangler login`
//   OG_RENDER_INTERVAL_MS   time between two renders, 10000 by default: Workers Free allows one
//                           Quick Action every 10 seconds, Workers Paid 30 a second
//   CLOUDFLARE_API_BASE_URL another API base URL, as for wrangler
import { createHash } from 'node:crypto';
import { copyFile, mkdir, readFile, readdir, writeFile } from 'node:fs/promises';
import path from 'node:path';

const WIDTH = 1200;
const HEIGHT = 630;
const READY = 'html[data-og-ready]';
const MAX_ATTEMPTS = 5;

const root = path.resolve(import.meta.dirname, '..');
const dist = path.join(root, 'dist');
const cacheDir = path.join(root, 'node_modules', '.astro', 'og-images');
const required = process.argv.includes('--require') || process.env.WORKERS_CI === '1';
const apiBase = (process.env.CLOUDFLARE_API_BASE_URL ?? 'https://api.cloudflare.com/client/v4').replace(/\/$/, '');
const interval = Number(process.env.OG_RENDER_INTERVAL_MS ?? 10_000);

const MIME = { '.woff2': 'font/woff2', '.woff': 'font/woff', '.svg': 'image/svg+xml', '.png': 'image/png' };

/** Every file under dir, as paths relative to it. */
async function walk(dir) {
  const entries = await readdir(dir, { recursive: true, withFileTypes: true });
  return entries.filter((e) => e.isFile()).map((e) => path.relative(dir, path.join(e.parentPath, e.name)));
}

/** A file of the build, by its URL path, such as /_astro/index.css. */
function distFile(urlPath) {
  const file = path.join(dist, decodeURIComponent(urlPath.split(/[?#]/)[0]));
  if (!file.startsWith(dist + path.sep)) throw new Error(`${urlPath} is outside dist/`);
  return file;
}

async function dataUri(urlPath) {
  const type = MIME[path.extname(urlPath.split(/[?#]/)[0])];
  if (!type) throw new Error(`no MIME type for ${urlPath}`);
  return `data:${type};base64,${(await readFile(distFile(urlPath))).toString('base64')}`;
}

/** The card page with its stylesheets and fonts inlined, and a flag set once the fonts are ready. */
async function selfContained(html) {
  let out = html;
  for (const [tag, href] of html.matchAll(/<link\b[^>]*\brel="stylesheet"[^>]*\bhref="([^"]+)"[^>]*>/g)) {
    let css = await readFile(distFile(href), 'utf8');
    for (const [match, quote, ref] of css.matchAll(/url\((["']?)([^)"']+)\1\)/g)) {
      if (ref.startsWith('data:')) continue;
      const uri = await dataUri(new URL(ref, `https://x${href}`).pathname);
      css = css.replace(match, () => `url(${quote}${uri}${quote})`);
    }
    out = out.replace(tag, () => `<style>${css}</style>`);
  }
  out = out.replace(/<script\b[\s\S]*?<\/script>/g, '');
  out = out.replace('</body>', `<script>document.fonts.ready.then(() => document.documentElement.setAttribute('data-og-ready', ''));</script></body>`);
  const external = out.match(/\b(?:src|href)="(?!data:)[^"#]+"|url\((?!["']?data:)[^)]+\)/);
  if (external) throw new Error(`the card still loads ${external[0]}`);
  return out;
}

function checkPng(buf) {
  const signature = '89504e470d0a1a0a';
  if (buf.subarray(0, 8).toString('hex') !== signature) throw new Error('the response is not a PNG');
  const width = buf.readUInt32BE(16);
  const height = buf.readUInt32BE(20);
  if (width !== WIDTH || height !== HEIGHT) throw new Error(`the PNG is ${width}x${height}, not ${WIDTH}x${HEIGHT}`);
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
let lastRequest = 0;

async function render(html, account, token) {
  for (let attempt = 1; ; attempt++) {
    await sleep(Math.max(0, lastRequest + interval - Date.now()));
    lastRequest = Date.now();
    const res = await fetch(`${apiBase}/accounts/${account}/browser-run/screenshot`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        html,
        viewport: { width: WIDTH, height: HEIGHT, deviceScaleFactor: 1 },
        gotoOptions: { waitUntil: 'load', timeout: 30_000 },
        waitForSelector: { selector: READY, timeout: 10_000 },
        screenshotOptions: { type: 'png' },
      }),
    });
    const body = Buffer.from(await res.arrayBuffer());
    if (res.ok) {
      checkPng(body);
      return { png: body, ms: Number(res.headers.get('X-Browser-Ms-Used') ?? 0) };
    }
    const retryable = res.status === 429 || res.status >= 500;
    if (!retryable || attempt === MAX_ATTEMPTS) {
      const hint = res.status === 401 || res.status === 403 ? ' The token needs the "Browser Run - Edit" permission.' : '';
      throw new Error(`Browser Run answered ${res.status}: ${body.toString('utf8').slice(0, 500)}${hint}`);
    }
    const wait = Number(res.headers.get('Retry-After')) * 1000 || interval * attempt;
    console.log(`  Browser Run answered ${res.status}, retrying in ${Math.round(wait / 1000)} s`);
    await sleep(wait);
  }
}

async function main() {
  const cardsDir = path.join(dist, 'og-card');
  const cards = (await walk(cardsDir))
    .filter((f) => path.basename(f) === 'index.html')
    .map((f) => ({ key: path.dirname(f).split(path.sep).join('/'), file: path.join(cardsDir, f) }))
    .sort((a, b) => a.key.localeCompare(b.key));
  if (cards.length === 0) throw new Error('no cards in dist/og-card: run astro build first');

  const jobs = [];
  for (const card of cards) {
    const html = await selfContained(await readFile(card.file, 'utf8'));
    const hash = createHash('sha256').update(JSON.stringify([WIDTH, HEIGHT, html])).digest('hex');
    jobs.push({ ...card, html, cached: path.join(cacheDir, `${hash}.png`), out: path.join(dist, 'og', `${card.key}.png`) });
  }

  const cachedFiles = new Set(await readdir(cacheDir).catch(() => []));
  const todo = jobs.filter((j) => !cachedFiles.has(path.basename(j.cached)));
  const account = process.env.CLOUDFLARE_ACCOUNT_ID;
  const token = process.env.BROWSER_RUN_API_TOKEN ?? process.env.CLOUDFLARE_API_TOKEN;
  if (todo.length > 0 && (!account || !token)) {
    const message =
      `${todo.length} of ${jobs.length} cards need rendering (${todo.map((j) => j.key).join(', ')}). ` +
      'Set CLOUDFLARE_ACCOUNT_ID and BROWSER_RUN_API_TOKEN, a token with the "Browser Run - Edit" permission.';
    if (required) throw new Error(message);
    console.warn(`og: ${message} Skipped: this build is not for deploying.`);
    return;
  }

  await mkdir(cacheDir, { recursive: true });
  let browserMs = 0;
  for (const [i, job] of todo.entries()) {
    console.log(`og: rendering ${job.key} (${i + 1}/${todo.length})`);
    const { png, ms } = await render(job.html, account, token);
    browserMs += ms;
    await writeFile(job.cached, png);
  }
  for (const job of jobs) {
    await mkdir(path.dirname(job.out), { recursive: true });
    await copyFile(job.cached, job.out);
  }

  // Every og:image must point to an image this script wrote.
  const missing = [];
  for (const page of (await walk(dist)).filter((f) => f.endsWith('.html') && !f.startsWith(`og-card${path.sep}`))) {
    const html = await readFile(path.join(dist, page), 'utf8');
    for (const [, url] of html.matchAll(/<meta property="og:image" content="([^"]+)"/g)) {
      const file = path.join(dist, new URL(url).pathname);
      if (!jobs.some((j) => j.out === file)) missing.push(`${page}: ${url}`);
    }
  }
  if (missing.length > 0) throw new Error(`og:image without a rendered image:\n${missing.join('\n')}`);

  const used = browserMs ? `, ${(browserMs / 1000).toFixed(1)} s of browser time` : '';
  console.log(`og: ${jobs.length} images, ${todo.length} rendered, ${jobs.length - todo.length} from the cache${used}`);
}

main().catch((err) => {
  console.error(`og: ${err.message}`);
  process.exit(1);
});
