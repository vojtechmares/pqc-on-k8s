-- The pandoc filter every handbook is built with. Paths are relative to the handbooks directory,
-- where the build runs.
--
--   ::: {.include src="shared/why-now.md"}   is replaced by the blocks of that file.
--   ::: website-index                         becomes the list of the website's pages, read from
--                                             the guides' front matter, so it never falls behind.
--   ::: {.qr url="https://..."}               becomes a QR code for the URL, drawn by segno.
--   [text](/guides/x)                         links to the website get its full address.
--
-- It also sets the metadata the template needs: a plain text description and the title size.

local SITE = 'https://www.pqc-on-k8s.dev'
local GUIDES = '../website/src/content/guides'
local SECTIONS = { 'Context', 'Hardening', 'Tools' }

local stringify = pandoc.utils.stringify

local function read_file(path)
  local fh = io.open(path, 'r')
  if not fh then
    error('handbook.lua: cannot read ' .. path)
  end
  local text = fh:read('a')
  fh:close()
  return text
end

-- ::: {.include src="..."}: the blocks of another Markdown file, in place of the div.
local includes = {
  Div = function(div)
    if not div.classes:includes('include') then
      return nil
    end
    local src = div.attributes.src
    if not src then
      error('handbook.lua: an include div needs a src attribute')
    end
    return pandoc.read(read_file(src), 'markdown').blocks
  end,
}

-- The guides of the website, from their front matter: title, section and order.
local function read_guides()
  local guides = {}
  for _, name in ipairs(pandoc.system.list_directory(GUIDES)) do
    local slug = name:match('^(.+)%.md$')
    if slug then
      local meta = pandoc.read(read_file(GUIDES .. '/' .. name), 'markdown').meta
      table.insert(guides, {
        slug = slug,
        title = stringify(meta.title or slug),
        section = stringify(meta.section or ''),
        order = tonumber(stringify(meta.order or '')) or 999,
      })
    end
  end
  table.sort(guides, function(a, b)
    if a.order ~= b.order then
      return a.order < b.order
    end
    return a.slug < b.slug
  end)
  return guides
end

-- One page: its title as a link, and its path, as the section names the site once.
local function entry(title, path, related)
  local url = SITE .. path
  local shown = path == '/' and SITE:gsub('^https://', '') or path
  return pandoc.Div({
    pandoc.Para({ pandoc.Span({ pandoc.Link(title, url) }, { class = 'title' }) }),
    pandoc.Para({ pandoc.Span(shown, { class = 'url' }) }),
  }, { class = related and 'entry related' or 'entry' })
end

local function group(label, entries)
  local blocks = { pandoc.Para({ pandoc.Str(label) }) }
  blocks[1] = pandoc.Div({ blocks[1] }, { class = 'group-label' })
  for _, e in ipairs(entries) do
    table.insert(blocks, e)
  end
  return pandoc.Div(blocks, { class = 'group' })
end

-- ::: website-index: every page of the website, grouped like its guides page. The guides named in
-- the handbook's `guides` front matter field are marked as the ones it draws on.
local function website_index(related)
  local guides = read_guides()
  local groups = {
    group('Start', {
      entry('Home: the tools and a quick start', '/', false),
      entry('All guides', '/guides', false),
      entry('References: every primary source', '/references', related['references'] or false),
    }),
  }
  for _, section in ipairs(SECTIONS) do
    local entries = {}
    for _, g in ipairs(guides) do
      if g.section == section then
        table.insert(entries, entry(g.title, '/guides/' .. g.slug, related[g.slug] or false))
      end
    end
    if #entries > 0 then
      table.insert(groups, group(section, entries))
    end
  end
  return pandoc.Div(groups, { class = 'website-index' })
end

-- ::: {.qr url="..."}: a QR code as an inline SVG image, with the URL as its caption.
local QR_SCRIPT = [[
import sys, segno
qr = segno.make(sys.argv[1], error='m')
sys.stdout.write(qr.svg_data_uri(scale=4, border=0, dark='#111111', light=None))
]]

local function qr(url, caption)
  local uri = pandoc.pipe('python3', { '-c', QR_SCRIPT, url }, '')
  local alt = 'QR code for ' .. url:gsub('^https://', '')
  local html = string.format(
    '<figure class="qr"><img src="%s" alt="%s"><figcaption>%s</figcaption></figure>',
    uri, alt, caption)
  return pandoc.RawBlock('html', html)
end

local function blocks_filter(related)
  return {
    Div = function(div)
      if div.classes:includes('website-index') then
        return website_index(related)
      end
      if div.classes:includes('qr') then
        local url = div.attributes.url
        if not url then
          error('handbook.lua: a qr div needs a url attribute')
        end
        return qr(url, div.attributes.caption or url:gsub('^https://', ''))
      end
      return nil
    end,
    -- Links to pages of the website, written as /guides/x like on the website itself.
    Link = function(link)
      if link.target:match('^/') then
        link.target = SITE .. link.target
        return link
      end
      return nil
    end,
  }
end

local function set_meta(meta)
  local title = stringify(meta.title or '')
  local length = #title
  meta['title-class'] = length <= 16 and 'title-short' or (length <= 30 and 'title-medium' or 'title-long')
  if meta.lead then
    meta.description = stringify(meta.lead)
  end
  return meta
end

function Pandoc(doc)
  local related = {}
  if doc.meta.guides then
    for _, g in ipairs(doc.meta.guides) do
      related[stringify(g)] = true
    end
  end
  doc = doc:walk(includes)
  doc = doc:walk(blocks_filter(related))
  doc.meta = set_meta(doc.meta)
  return doc
end
