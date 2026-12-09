# website

The site at <https://www.pqc-on-k8s.dev>, built with [Astro](https://astro.build) as a fully static
site and served by Cloudflare Workers static assets. Swiss style on white paper, with a dark footer. Inter Tight, Inter and IBM Plex Mono.

```sh
pnpm install
pnpm dev        # http://localhost:4321
pnpm build      # static output in dist/
pnpm preview
pnpm lint       # accessibility lint of the .astro templates
pnpm check      # types
```

## Content

Guides are Markdown files in `src/content/guides/`. Frontmatter fields: `title`, `description`,
`section` (`Context`, `Hardening` or `Tools`), `order`. The description is also the meta description
and the lead of the guide: keep it at 160 characters or fewer, as search results cut it there. The home page, references page
and layout are in `src/pages`, `src/layouts` and `src/components`. Fonts are self-hosted through
Fontsource, so pages make no request to a font CDN. The `pqc-check` output in the home page's quick
start is pasted from a real run: run the command again after changing the rules or the fixtures.

## Handbooks

The PDF handbooks from `handbooks/` in the repository root are served from `public/files/handbooks/`
and listed in `src/data/handbooks.json`. Do not edit either by hand: `make -C handbooks publish`
writes both, see `handbooks/README.md`. Each guide ends with a Handbooks chapter, which "On this
page" lists, holding the handbooks whose `listed-on` names that guide. The guides page lists them
all, and its build fails if a handbook names a guide that does not exist. The code is in
`src/lib/handbooks.ts` and `src/components/HandbookDownloads.astro`.

The links download the file instead of opening it: they carry the `download` attribute, which also
names the saved file `pqc-on-k8s-<name>.pdf`, and `public/_headers` sends
`Content-Disposition: attachment` for anyone who opens the address directly. That header names no
file, as a name there would win over the attribute. Each link's `aria-label` reads "Download
handbook: Traefik, PDF, 4 pages, 66 KB", which holds the visible text in the same order.

## Styles

Styles are [Tailwind CSS](https://tailwindcss.com) utilities in the markup, through the
`@tailwindcss/vite` plugin. `src/styles/global.css` holds only what utilities cannot: the fonts, the
theme tokens (colors, type sizes by role, breakpoints, the label column) and the default link and
focus styles. Class lists used in more than one place are in `src/styles/ui.mjs`.

Markdown cannot carry classes, so `plugins/rehype-prose-classes.mjs` writes them onto each element
of the rendered guides. Write every class out in full, in a template, `ui.mjs` or the plugin: Tailwind
finds classes by scanning the files, so a class put together from pieces gets no CSS. After changing
a rehype plugin, delete `node_modules/.astro`, or the build reuses the Markdown it rendered before.
That also clears the cached Open Graph images, which the next deploy renders again.

Rules for guide text: sentence case headings, hyphens and not en or em dashes, and only claims that a
linked source supports. Where support is not confirmed, say so.

## Search engines and link previews

`src/lib/seo.ts` holds what the layout puts in the head of every page:

- The title tag is the page title and the site name, or the page title alone when both would be
  longer than 60 characters. Every page has one `h1`.
- Open Graph and Twitter tags, with a 1200x630 image per page (see below). Guides are `article`,
  with their section and their dates.
- One JSON-LD graph per page: the `WebSite` and its author, the page as `WebPage` or
  `CollectionPage`, a `BreadcrumbList`, a `TechArticle` on each guide and an `ItemList` of the guides
  on the guides page. The guide dates are the first and the last commit of the Markdown file
  (`src/lib/git-dates.mjs`). A file that is not committed yet has none, and neither has any file in
  a shallow clone, where the history would give wrong dates. Builds on Workers Builds had no dates,
  so there `pnpm run build` first fetches the full history (`scripts/git-history.mjs`) and says in
  the build log what it found.
- The 404 page has `noindex` and no canonical URL or structured data. The sitemap takes its
  `lastmod` from the same commit dates.

The Open Graph images are rendered at deploy time with
[Cloudflare Browser Run](https://developers.cloudflare.com/browser-run/). Each page has a card,
`src/pages/og-card/[...key].astro`, drawn with the site's own CSS. `scripts/og-images.mjs`, which
runs after `astro build` in `pnpm run build`, inlines the CSS and fonts of each card, sends it to the
Browser Run
[/screenshot endpoint](https://developers.cloudflare.com/browser-run/quick-actions/screenshot-endpoint/)
and writes `dist/og/<key>.png`. It keeps rendered images in `node_modules/.astro/og-images/`, the
directory Workers Builds caches for Astro projects, so only changed cards are rendered again, and it
fails if any page's `og:image` has no image. Workers Free allows one render every 10 seconds, so
rendering all 20 cards from an empty cache takes about 3.5 minutes. Without credentials, a local
build skips the cards it cannot take from the cache and says so, while `cf-deploy` and Workers
Builds fail. The card
pages are not uploaded (`public/.assetsignore`) and not in the sitemap. The image URLs carry a hash
of the card's text, so link previews refresh when it changes: bump `CARD_VERSION` in `seo.ts` when
the card design changes.

Checked locally: every page's head and JSON-LD against the schema.org vocabulary, and the script
against a stand-in for the /screenshot endpoint that renders with headless Chrome. The script has
not called Browser Run itself.

## Deploy

`wrangler.jsonc` serves `dist/` as Workers static assets, with no Worker script and no Astro
adapter. It claims `www.pqc-on-k8s.dev` as a custom domain, so the `pqc-on-k8s.dev` zone must be on
the same Cloudflare account.

With Workers Builds, the build command must be `pnpm run build`, which renders the images. Set the
build variable `CLOUDFLARE_ACCOUNT_ID` under **Settings** > **Build** > **Build variables and
secrets**, and give the API token that Workers Builds created the **Browser Run: Edit** permission in
**My Profile** > **API Tokens**. Its default permissions do not include Browser Run. Instead, a
separate token with that permission can go in the build secret `BROWSER_RUN_API_TOKEN`, which the
script prefers. Without a token that can render, the build fails rather than deploy pages whose
preview images are missing. Turn on build caching to keep rendered images between builds.

From a machine:

```sh
pnpm exec wrangler login                # once
export CLOUDFLARE_ACCOUNT_ID=<account>  # for the Open Graph images
export BROWSER_RUN_API_TOKEN=<token>    # an API token with "Browser Run - Edit"
pnpm run cf-deploy                      # astro build, Open Graph images, wrangler deploy
```

The token is only needed when a card has to be rendered. Do not put a Browser Run token in
`CLOUDFLARE_API_TOKEN`: wrangler reads that variable too, prefers it over `wrangler login`, and the
deploy fails without Workers permissions. A token with both permissions can go there instead.

Use `pnpm run cf-deploy`, not `pnpm deploy`: `deploy` is a pnpm built-in for workspaces and would
win over the script.

`public/_headers` sets the security headers and the cache policy for `/_astro/*`. Checked locally
with `wrangler dev`: the headers are applied, an unknown path returns the 404 page with status 404,
and the browser console shows no CSP violation.

URLs have no trailing slash. Astro writes each page to a file (`build.format: 'file'`), such as
`dist/guides/cli.html` for `/guides/cli`, and `html_handling: "drop-trailing-slash"` in
`wrangler.jsonc` serves it there. A URL with a slash or `.html` redirects to the one without. The
old URLs with a slash get a permanent redirect from `public/_redirects`.

`public/_redirects` sends `/cli` and everything under it to the CLI guide. With the `go-import` meta
tag in the layout, this makes `go install pqc-on-k8s.dev/cli/pqc-check@latest` work: Go asks
`pqc-on-k8s.dev/cli/pqc-check` and `pqc-on-k8s.dev` where the code is, follows the redirects and reads
the tag, which names the GitHub repository. The module is in `cli/`, so its release tags start with
`cli/`, such as `cli/v0.1.0`. It works once the repository is public, the site is deployed and the
apex redirect below is in place.

**Manual step, not done in this repository:** turn on Always Use HTTPS for the zone (SSL/TLS, Edge
Certificates). On 8 December 2026 `http://www.pqc-on-k8s.dev/` answered 200 instead of redirecting,
so search engines can find each page twice.

**Manual step, not done in this repository:** redirect the apex domain to `www`. In the Cloudflare
dashboard, add a proxied DNS record for `pqc-on-k8s.dev` (a placeholder address such as `192.0.2.1`
works) and a Redirect Rule from `pqc-on-k8s.dev/*` to `https://www.pqc-on-k8s.dev/${1}` with a 301.

## Notes

- Astro 7 needs Node 22.23.4 or newer. pnpm 11 blocks dependency install scripts until approved,
  `pnpm-workspace.yaml` allows `esbuild` and `workerd`.
- The CSP in `public/_headers` allows only the Fathom Analytics script from `cdn.usefathom.com`,
  and its pageview image and beacon requests to the same origin. Adding any other client side script
  means changing it.
- `astro.config.mjs` selects the remark and rehype Markdown processor, because Astro 7's default
  processor does not run rehype plugins. `plugins/rehype-table-regions.mjs` needs it: it wraps each
  table in a focusable, labelled scroll region and adds line break hints to code inside tables. So
  does `plugins/rehype-prose-classes.mjs`, which runs after it.
- `pnpm lint` uses ESLint with `eslint-plugin-astro`. oxlint was tried first and does not read the
  markup of `.astro` files, only their script part, so it flags nothing in a template.
  The lint covers the templates. The Markdown guides are checked on the rendered pages with axe-core.
