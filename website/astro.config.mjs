// @ts-check
import { defineConfig } from 'astro/config';
import sitemap from '@astrojs/sitemap';
import tailwindcss from '@tailwindcss/vite';
import { unified } from '@astrojs/markdown-remark';
import rehypeTableRegions from './plugins/rehype-table-regions.mjs';
import rehypeProseClasses from './plugins/rehype-prose-classes.mjs';
import { gitDates, sourceOf } from './src/lib/git-dates.mjs';

// The site is fully static. It is served by Cloudflare Workers static assets
// (see wrangler.jsonc), so no Astro adapter is needed.
export default defineConfig({
  site: 'https://www.pqc-on-k8s.dev',
  // URLs have no trailing slash: /guides/cli is built to guides/cli.html. wrangler.jsonc drops
  // the slash in the same way when it serves the files.
  trailingSlash: 'never',
  build: { format: 'file' },
  // Compression drops the space before an inline link that starts on a new
  // line in a template ("See the<a>references</a>"). Pages are small, keep it off.
  compressHTML: false,
  integrations: [
    sitemap({
      // The Open Graph cards are pages only so that they can be rendered to images.
      filter: (page) => !new URL(page).pathname.startsWith('/og-card/'),
      // lastmod is the date of the last commit to the page's source.
      serialize(item) {
        const file = sourceOf(new URL(item.url).pathname);
        const modified = file && gitDates(file).modified;
        return modified ? { ...item, lastmod: modified } : item;
      },
    }),
  ],
  vite: { plugins: [tailwindcss()] },
  markdown: {
    // A light code theme, in its high contrast variant so every token color passes WCAG AA.
    shikiConfig: { theme: 'github-light-high-contrast', wrap: true },
    // Astro 7 renders Markdown with Satteri by default, which does not run rehype plugins.
    // The table and class plugins are rehype plugins, so this site uses the remark/rehype processor.
    // Order matters: the class plugin styles the table regions the first one adds.
    processor: unified({ rehypePlugins: [rehypeTableRegions, rehypeProseClasses] }),
  },
});
