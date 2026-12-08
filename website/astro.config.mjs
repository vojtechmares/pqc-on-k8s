// @ts-check
import { defineConfig } from 'astro/config';
import sitemap from '@astrojs/sitemap';

// The site is fully static. It is served by Cloudflare Workers static assets
// (see wrangler.jsonc), so no Astro adapter is needed.
export default defineConfig({
  site: 'https://www.pqc-on-k8s.dev',
  trailingSlash: 'always',
  build: { format: 'directory' },
  // Compression drops the space before an inline link that starts on a new
  // line in a template ("See the<a>references</a>"). Pages are small, keep it off.
  compressHTML: false,
  integrations: [sitemap()],
  markdown: {
    // A light code theme: this site is deliberately not dark or terminal styled.
    shikiConfig: { theme: 'github-light', wrap: true },
  },
});
