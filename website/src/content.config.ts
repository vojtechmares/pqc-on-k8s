import { defineCollection } from 'astro:content';
import { glob } from 'astro/loaders';
import { z } from 'astro/zod';

const guides = defineCollection({
  loader: glob({ pattern: '**/*.md', base: './src/content/guides' }),
  schema: z.object({
    title: z.string(),
    description: z.string(),
    // Groups guides on the index page.
    section: z.enum(['Context', 'Hardening', 'Tools']),
    // Sort order inside the whole list.
    order: z.number(),
  }),
});

export const collections = { guides };
