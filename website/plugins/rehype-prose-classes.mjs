// Gives the HTML rendered from the guides' Markdown its Tailwind classes.
//
// Markdown cannot carry classes, and Tailwind has no element selectors, so this plugin writes the
// utilities onto each element. It runs after rehype-table-regions, whose table-wrap and pin-first
// classes say which tables sit in a scroll region and which have a first column that stays in view.
// Every class is written out in full, so Tailwind finds it when it scans this file.
import { code, codeInTable, pre } from '../src/styles/ui.mjs';

const PROSE = {
  // Chapter headings: a 2px rule and a decorative mono number above the text. The number is CSS
  // generated content with empty alternative text, so screen readers skip it.
  h2: "font-display text-h2-prose font-bold tracking-tight text-balance wrap-break-word scroll-mt-6 [counter-increment:chap] before:mb-3 before:block before:font-mono before:text-label before:font-normal before:tracking-label before:content-[counter(chap,decimal-leading-zero)_/_'']",
  h2Rule: 'mt-14 mb-5 border-t-2 border-ink pt-5 lg:mt-18',
  h2First: 'mb-5',
  h3: 'mt-11 mb-3 scroll-mt-6 font-display text-h3 font-bold tracking-snug text-balance wrap-break-word',
  h4: 'mt-7 mb-2 scroll-mt-6 font-display text-body/[1.1] font-bold text-balance wrap-break-word',
  p: 'mb-[1.15rem]',
  list: 'mb-[1.3rem] pl-[1.3rem]',
  nestedList: 'mt-[0.4rem] mb-[0.6rem] pl-[1.3rem]',
  ul: ['list-disc', 'list-[circle]', 'list-[square]'],
  ol: 'list-decimal',
  li: 'my-[0.4rem] pl-[0.2rem]',
  blockquote: 'my-8 border-t-2 border-ink pt-4 text-quote leading-normal',
  hr: 'my-12 border-t-2 border-ink',
  strong: 'font-bold',
  // Text keeps a readable measure. Tables, code blocks, chapter headings and rules get the full column.
  measure: 'max-w-measure',
  // A scrollbar that stays visible, and only exists when the table is wider than the page. Overlay
  // scrollbars hide themselves and leave no sign that more columns are off to the right. Plain colors
  // on purpose: a background image here would stop contrast checkers from reading the cells.
  tableWrap:
    'mt-7 mb-10 overflow-x-auto focus-visible:outline-offset-2 [&::-webkit-scrollbar]:h-[0.6rem] [&::-webkit-scrollbar-thumb]:rounded-[0.3rem] [&::-webkit-scrollbar-thumb]:bg-muted [&::-webkit-scrollbar-track]:bg-tint supports-[not_selector(::-webkit-scrollbar)]:[scrollbar-color:var(--color-muted)_var(--color-tint)] supports-[not_selector(::-webkit-scrollbar)]:[scrollbar-width:thin]',
  // Black rules only, mono capitals in the header, left aligned.
  table: 'w-full min-w-[40rem] text-small leading-normal tabular-nums',
  th: 'border-y-2 border-ink py-[0.9rem] text-left align-bottom font-mono text-label font-semibold tracking-label uppercase',
  td: 'border-b border-ink py-[0.9rem] text-left align-top',
  cellGap: 'pr-4',
  lastCellGap: 'pr-1',
  // Below 56rem a narrow first column gets a fixed width: left to the table, a first column full of
  // text claims most of a phone screen. It stays in view while the other columns scroll, except on
  // the narrowest phones, where it would take half the screen.
  pinned:
    'max-md:w-34 max-md:max-w-34 max-md:pr-3 max-md:min-[22rem]:sticky max-md:min-[22rem]:left-0 max-md:min-[22rem]:z-1 max-md:min-[22rem]:bg-paper max-md:min-[22rem]:shadow-[1px_0_0_var(--color-hair)]',
  flag: 'whitespace-nowrap',
};

// Markdown gives classes as className; the code highlighter writes them as class. Both are kept.
const classesOf = (node) =>
  [node.properties?.className, node.properties?.class].flatMap((c) => (Array.isArray(c) ? c : typeof c === 'string' ? c.split(/\s+/) : [])).filter(Boolean);
const add = (node, ...lists) => {
  const classes = [...classesOf(node), ...lists.join(' ').split(/\s+/).filter(Boolean)];
  node.properties = { ...node.properties, className: classes };
  delete node.properties.class;
};
const elementsOf = (node) => (node.children ?? []).filter((c) => c.type === 'element');

function style(node, ctx) {
  const tag = node.tagName;
  const siblings = ctx.siblings;
  const first = siblings[0] === node;
  const last = siblings[siblings.length - 1] === node;

  switch (tag) {
    case 'h2':
      add(node, PROSE.h2, ctx.top && first ? PROSE.h2First : PROSE.h2Rule);
      break;
    case 'h3':
    case 'h4':
      add(node, PROSE[tag]);
      break;
    case 'p':
      add(node, ctx.parent === 'blockquote' && last ? 'mb-0' : PROSE.p);
      break;
    case 'ul':
    case 'ol':
      add(node, ctx.listDepth > 0 ? PROSE.nestedList : PROSE.list, tag === 'ol' ? PROSE.ol : PROSE.ul[Math.min(ctx.listDepth, 2)]);
      break;
    case 'li':
    case 'blockquote':
    case 'hr':
    case 'strong':
    case 'table':
      add(node, PROSE[tag]);
      break;
    case 'pre':
      add(node, pre);
      break;
    case 'code':
      if (ctx.inPre) break;
      if (ctx.inTable) add(node, codeInTable, classesOf(node).includes('flag') ? PROSE.flag : '');
      else add(node, code);
      break;
    case 'th':
    case 'td':
      add(node, PROSE[tag], last ? PROSE.lastCellGap : PROSE.cellGap, ctx.pin && first ? PROSE.pinned : '');
      break;
    case 'div':
      if (classesOf(node).includes('table-wrap')) add(node, PROSE.tableWrap);
      break;
  }

  // Top level elements get the measure, except the ones that use the whole column.
  if (ctx.top && !['h2', 'pre', 'hr'].includes(tag) && !classesOf(node).includes('table-wrap')) add(node, PROSE.measure);
}

function walk(parent, ctx) {
  const siblings = elementsOf(parent);
  for (const node of siblings) {
    style(node, { ...ctx, siblings });
    walk(node, {
      top: false,
      siblings: [],
      inPre: ctx.inPre || node.tagName === 'pre',
      inTable: ctx.inTable || node.tagName === 'table',
      parent: node.tagName,
      listDepth: ctx.listDepth + (node.tagName === 'ul' || node.tagName === 'ol' ? 1 : 0),
      pin: ctx.pin || classesOf(node).includes('pin-first'),
    });
  }
}

export default function rehypeProseClasses() {
  return (tree) => walk(tree, { top: true, siblings: [], parent: 'root', inPre: false, inTable: false, listDepth: 0, pin: false });
}
