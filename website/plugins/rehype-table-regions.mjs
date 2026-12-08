// Wraps every table in the rendered markdown in a scroll region that works with a keyboard.
//
// A wide table has to scroll sideways on a narrow screen. A scrollable area that cannot take
// focus is out of reach for keyboard users, and giving `display: block` to the table itself makes
// some screen readers drop the table semantics. So the table stays a plain table and sits inside
// a focusable region with a name. The name is the heading above the table, with a number added
// when two tables share a heading, because region names have to be unique on a page.

const textOf = (node) => (node.type === 'text' ? node.value : (node.children ?? []).map(textOf).join(''));

// Identifiers such as spec.listeners[].tls.certificateRefs have no place where a browser may break
// a line, so a table column holding them cannot get narrower than the whole name and the table
// ends up wider than the page. A <wbr> is a hint, not a character: it adds a break point after a
// dot, slash, underscore or colon, after a hyphen between two letters or digits, and before a
// bracket. Copying the text is unchanged. The dashes of a flag such as --fail-on are never split.
const BREAK_AFTER_OR_BEFORE = /(?<=[./_:])|(?<=[A-Za-z0-9]-)(?=[A-Za-z0-9])|(?=\[)/;
const wbr = () => ({ type: 'element', tagName: 'wbr', properties: {}, children: [] });

function addBreakHints(node, inCode = false) {
  if (!node.children) return;
  node.children = node.children.flatMap((child) => {
    if (child.type === 'text' && inCode) {
      const parts = child.value.split(BREAK_AFTER_OR_BEFORE).filter(Boolean);
      return parts.flatMap((value, i) => (i < parts.length - 1 ? [{ type: 'text', value }, wbr()] : [{ type: 'text', value }]));
    }
    if (child.type === 'element') {
      const text = textOf(child);
      if (child.tagName === 'code' && text.startsWith('-')) {
        child.properties = { ...child.properties, className: ['flag'] };
        return [child];
      }
      addBreakHints(child, inCode || child.tagName === 'code');
    }
    return [child];
  });
}

// The first column can stay in view while the others scroll, but only if it is narrow. A column
// with a long word or a long command in it would take most of a phone screen, or wrap over many
// lines, and leave no room for the rest. So a column is pinned only when its longest unbreakable
// piece is short (14 characters is about what fits in the pinned width at the table font size) and
// its longest cell is short (40 characters, three or so lines). Flags are kept in one piece, so a
// flag counts as a single piece.
const PIN_MAX_WORD = 14;
const PIN_MAX_CELL = 40;
const BREAKABLE = /[\s./_:]+|(?<=[A-Za-z0-9])-(?=[A-Za-z0-9])|(?=\[)/;
const isFlag = (node) => node.type === 'element' && node.tagName === 'code' && textOf(node).startsWith('-');

function unbreakablePieces(node) {
  if (node.type === 'text') return node.value.split(BREAKABLE);
  if (isFlag(node)) return [textOf(node)];
  return (node.children ?? []).flatMap(unbreakablePieces);
}
function firstColumnIsNarrow(table) {
  const cells = [];
  const collect = (node) => {
    for (const child of node.children ?? []) {
      if (child.type !== 'element') continue;
      if (child.tagName === 'tr') {
        const first = child.children.find((c) => c.type === 'element' && (c.tagName === 'td' || c.tagName === 'th'));
        if (first) cells.push(first);
      } else collect(child);
    }
  };
  collect(table);
  const longestPiece = (cell) => Math.max(0, ...unbreakablePieces(cell).map((w) => w.length));
  return cells.length > 0 && cells.every((c) => longestPiece(c) <= PIN_MAX_WORD && textOf(c).trim().length <= PIN_MAX_CELL);
}

export default function rehypeTableRegions() {
  return (tree) => {
    const used = new Map();
    let heading = 'Table';

    const walk = (parent) => {
      parent.children = parent.children.map((node) => {
        if (node.type !== 'element') return node;
        if (/^h[1-6]$/.test(node.tagName)) heading = textOf(node).trim() || heading;
        // Markdown tables only have a header row, so every th names a column.
        if (node.tagName === 'th') node.properties = { ...node.properties, scope: 'col' };
        if (node.tagName === 'table') {
          walk(node);
          const pin = firstColumnIsNarrow(node);
          addBreakHints(node);
          const base = `${heading}, table`;
          const n = (used.get(base) ?? 0) + 1;
          used.set(base, n);
          return {
            type: 'element',
            tagName: 'div',
            properties: { className: pin ? ['table-wrap', 'pin-first'] : ['table-wrap'], role: 'region', tabIndex: 0, ariaLabel: n === 1 ? base : `${base} ${n}` },
            children: [node],
          };
        }
        walk(node);
        return node;
      });
    };
    walk(tree);
  };
}
