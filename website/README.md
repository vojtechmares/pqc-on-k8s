# website

The site at <https://www.pqc-on-k8s.dev>, built with [Astro](https://astro.build) as a fully static
site and served by Cloudflare Workers static assets. Neobrutalist, light theme only.

```sh
pnpm install
pnpm dev        # http://localhost:4321
pnpm build      # static output in dist/
pnpm preview
```

## Content

Guides are Markdown files in `src/content/guides/`. Frontmatter fields: `title`, `description`,
`section` (`Context`, `Hardening` or `Tools`), `order`, `accent`. The home page, references page
and layout are in `src/pages`, `src/layouts` and `src/components`. Styles are in
`src/styles/global.css`. Fonts are self-hosted through Fontsource, so pages make no request to a
font CDN.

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

**Manual step, not done in this repository:** redirect the apex domain to `www`. In the Cloudflare
dashboard, add a proxied DNS record for `pqc-on-k8s.dev` (a placeholder address such as `192.0.2.1`
works) and a Redirect Rule from `pqc-on-k8s.dev/*` to `https://www.pqc-on-k8s.dev/${1}` with a 301.

## Notes

- Astro 7 needs Node 22.23.4 or newer. pnpm 11 blocks dependency install scripts until approved,
  `pnpm-workspace.yaml` allows `esbuild` and `workerd`.
- The CSP in `public/_headers` allows no scripts. Adding a client side script means changing it.
