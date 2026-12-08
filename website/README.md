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
`section` (`Context`, `Hardening` or `Tools`), `order`. The home page, references page
and layout are in `src/pages`, `src/layouts` and `src/components`. Fonts are self-hosted through
Fontsource, so pages make no request to a font CDN. The `pqc-check` output in the home page's quick
start is pasted from a real run: run the command again after changing the rules or the fixtures.

## Styles

Styles are [Tailwind CSS](https://tailwindcss.com) utilities in the markup, through the
`@tailwindcss/vite` plugin. `src/styles/global.css` holds only what utilities cannot: the fonts, the
theme tokens (colors, type sizes by role, breakpoints, the label column) and the default link and
focus styles. Class lists used in more than one place are in `src/styles/ui.mjs`.

Markdown cannot carry classes, so `plugins/rehype-prose-classes.mjs` writes them onto each element
of the rendered guides. Write every class out in full, in a template, `ui.mjs` or the plugin: Tailwind
finds classes by scanning the files, so a class put together from pieces gets no CSS. After changing
a rehype plugin, delete `node_modules/.astro`, or the build reuses the Markdown it rendered before.

Rules for guide text: sentence case headings, hyphens and not en or em dashes, and only claims that a
linked source supports. Where support is not confirmed, say so.

## Deploy

`wrangler.jsonc` serves `dist/` as Workers static assets, with no Worker script and no Astro
adapter. It claims `www.pqc-on-k8s.dev` as a custom domain, so the `pqc-on-k8s.dev` zone must be on
the same Cloudflare account.

```sh
pnpm exec wrangler login   # once
pnpm run cf-deploy         # astro build, then wrangler deploy
```

Use `pnpm run cf-deploy`, not `pnpm deploy`: `deploy` is a pnpm built-in for workspaces and would
win over the script.

`public/_headers` sets the security headers and the cache policy for `/_astro/*`. Checked locally
with `wrangler dev`: the headers are applied, `/guides` redirects to `/guides/`, an unknown path
returns the 404 page with status 404, and the browser console shows no CSP violation. Nothing has
been deployed.

`public/_redirects` sends `/cli` and everything under it to the CLI guide. With the `go-import` meta
tag in the layout, this makes `go install pqc-on-k8s.dev/cli/pqc-check@latest` work: Go asks
`pqc-on-k8s.dev/cli/pqc-check` and `pqc-on-k8s.dev` where the code is, follows the redirects and reads
the tag, which names the GitHub repository. The module is in `cli/`, so its release tags start with
`cli/`, such as `cli/v0.1.0`. It works once the repository is public, the site is deployed and the
apex redirect below is in place.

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
