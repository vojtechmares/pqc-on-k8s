// Tailwind class lists used in more than one place: by the templates and by the Markdown plugin
// (plugins/rehype-prose-classes.mjs). Tailwind finds the class names by scanning this file, so
// every class has to be written out in full here, never put together from pieces.
// The tokens behind names such as text-label, tracking-label or grid-cols-page are in global.css.

/** The page frame: an 80rem column with a gutter of up to 80px on each side. */
export const wrap = 'mx-auto max-w-7xl px-gutter';

/** The two column grid: the label column (302px on a wide screen) and the content. One column below 64rem. */
export const pageGrid = 'grid grid-cols-1 gap-x-6 lg:grid-cols-page';

/** The space above and below a page, and below its title block. */
export const page = 'pt-[clamp(2rem,4vw,3rem)] pb-8';
export const pageHead = 'pb-[clamp(3rem,6vw,5rem)]';

/** Mono capitals for labels, kickers and table headers. Never below 12px. */
export const mono = 'font-mono text-label tracking-label uppercase';
export const label = 'mb-2 font-mono text-label tracking-label text-muted uppercase';
export const kicker = 'mb-7 font-mono text-label tracking-label text-ink uppercase';

/** Headings. Each sets its own size, leading and tracking. */
export const h1 = 'font-display text-h1 font-extrabold tracking-display text-balance wrap-break-word';
export const h2 = 'font-display text-h2 font-bold tracking-tight text-balance wrap-break-word';
export const h3 = 'font-display text-h3 font-bold tracking-snug text-balance wrap-break-word';

/** A big section number. It is decoration: put it in an aria-hidden element. */
export const numeral = 'font-display text-[3.5rem]/[0.85] font-bold tracking-display tabular-nums lg:text-numeral';

/** A lead paragraph or standfirst, set larger than the text. Its margins depend on where it is. */
export const lead = 'max-w-[36em] text-lead text-pretty';

/** Actions: one solid red button, the rest plain links. */
export const btns = 'flex flex-wrap items-center gap-x-7 gap-y-4';
export const btn = 'inline-flex min-h-13 items-center bg-accent px-6 text-ui font-semibold text-paper no-underline hover:bg-ink hover:text-paper';
/** The smaller red button in the header. */
export const btnSm = 'inline-flex min-h-11 items-center bg-accent px-5 text-ui font-semibold text-paper no-underline hover:bg-ink hover:text-paper';
export const btnAlt = 'inline-flex min-h-11 items-center text-ui font-medium text-ink hover:text-accent';

/**
 * A chapter heading of a guide: a decorative mono number from the chapter counter above the text.
 * chapterRule puts a 2px rule and space above it, for every chapter but the first. Used by the
 * guides' Markdown (plugins/rehype-prose-classes.mjs) and by the handbook downloads after a guide.
 */
export const chapterHeading =
  "font-display text-h2-prose font-bold tracking-tight text-balance wrap-break-word scroll-mt-6 [counter-increment:chap] before:mb-3 before:block before:font-mono before:text-label before:font-normal before:tracking-label before:content-[counter(chap,decimal-leading-zero)_/_'']";
export const chapterRule = 'mt-14 mb-5 border-t-2 border-ink pt-5 lg:mt-18';

/** A note set apart by a 6px red rule, no box. Its title is a strong element at the start. */
export const note = 'max-w-[44rem] border-t-6 border-accent pt-5 text-body';
export const noteTitle = 'mb-2 block font-display text-h3 font-bold tracking-snug';

/** A code block, phone settings first. The ! beats the background color the code theme writes inline. */
export const pre =
  'mt-6 mb-7 border-t-2 border-ink bg-tint! px-4 py-4 font-mono text-code-sm leading-[1.6] whitespace-pre-wrap wrap-break-word md:px-5 md:text-code';

/** Inline code, in text and in tables. break-word, not anywhere: anywhere lets a table column shrink until a name breaks mid word. */
export const code = 'bg-tint px-[0.32em] py-[0.12em] text-[0.875em] wrap-break-word';
export const codeInTable = 'bg-tint px-[0.25em] py-[0.1em] text-code-sm wrap-break-word';

/** Links on the dark footer: white, also on hover, with a white focus ring. Ink on paper when printed. */
export const footLink = 'text-paper hover:text-paper focus-visible:outline-paper print:text-ink';
