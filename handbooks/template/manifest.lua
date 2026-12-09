-- Writes the list of handbooks the website offers for download, as JSON on standard output:
--
--   pandoc lua template/manifest.lua > ../website/src/data/handbooks.json
--
-- Run it in the handbooks directory after the PDFs are copied to the website. For each handbook it
-- gives the name, the title, the topic, the guides that offer it (the `listed-on` front matter
-- field), and the page count and size of its PDF. It fails when a handbook names no guide, a guide
-- that does not exist, or has no PDF. Keys keep a fixed order, so an unchanged set of handbooks
-- gives an unchanged file.

local FILES = '../website/public/files/handbooks'
local GUIDES = '../website/src/content/guides'

local stringify = pandoc.utils.stringify
local encode = pandoc.json.encode

local function read(path)
  local fh = io.open(path, 'rb')
  if not fh then
    return nil
  end
  local text = fh:read('a')
  fh:close()
  return text
end

local guides = {}
for _, file in ipairs(pandoc.system.list_directory(GUIDES)) do
  local slug = file:match('^(.+)%.md$')
  if slug then
    guides[slug] = true
  end
end

local names = {}
for _, entry in ipairs(pandoc.system.list_directory('.')) do
  if read(entry .. '/handbook.md') then
    table.insert(names, entry)
  end
end
table.sort(names)

local lines = {}
for _, name in ipairs(names) do
  local meta = pandoc.read(read(name .. '/handbook.md'), 'markdown').meta
  local listed = {}
  for _, slug in ipairs(meta['listed-on'] or {}) do
    slug = stringify(slug)
    if not guides[slug] then
      error(name .. ': listed-on names ' .. slug .. ', which is not a guide in ' .. GUIDES)
    end
    table.insert(listed, encode(slug))
  end
  if #listed == 0 then
    error(name .. ': listed-on names no guide, so no page would offer the handbook')
  end

  local pdf = FILES .. '/' .. name .. '.pdf'
  local bytes = read(pdf)
  if not bytes then
    error(name .. ': no PDF at ' .. pdf)
  end
  local pages = pandoc.pipe('pdfinfo', { pdf }, ''):match('Pages:%s+(%d+)')

  table.insert(lines, string.format(
    '    {"name": %s, "title": %s, "topic": %s, "pages": %d, "bytes": %d, "listedOn": [%s]}',
    encode(name), encode(stringify(meta.title)), encode(stringify(meta.topic)),
    tonumber(pages), #bytes, table.concat(listed, ', ')))
end

io.write('{\n  "handbooks": [\n', table.concat(lines, ',\n'), '\n  ]\n}\n')
