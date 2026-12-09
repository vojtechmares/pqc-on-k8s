# handbooks

Short PDF handbooks, one per implementation: an ingress controller, a Gateway API implementation,
a service mesh, a network plugin, a Kubernetes distribution, a cloud load balancer, a database or
a broker. Each is three to five A4 pages:

1. **Introduction**: the issue for that implementation, why now, and why key exchange comes first.
2. **Remediation**: numbered steps, with the settings and commands.
3. **On the website**: every page of www.pqc-on-k8s.dev, with the ones the handbook draws on marked.
4. **About the author**, with a QR code for www.mares.cz.

The content is drawn from the website's guides in `website/src/content/guides`, and follows the
same rules: sentence case headings, hyphens and not en or em dashes, and only claims that a linked
source supports. Where support is not confirmed, say so.

## Build

Needs Docker, or Podman with `CONTAINER=podman`. Nothing else is installed on the host.

```sh
make                      # every handbook, into dist/pqc-on-k8s-<name>.pdf
make HANDBOOK=traefik     # one handbook, or a space separated list
make preview              # also render every page to PNG in dist/preview/
make publish              # every handbook, then copy them to the website
make clean
```

`make` builds the image from `template/Dockerfile` and runs the build inside it, with the
repository mounted and as your own user. From the repository root, `make handbooks` does the same.

## On the website

The website offers every handbook for download. `make publish` builds and checks all of them,
replaces `website/public/files/handbooks/` with a copy of each PDF as `<name>.pdf`, and writes
`website/src/data/handbooks.json` with `template/manifest.lua`: each handbook's title, topic, page
count, size, and the guides that offer it. Each guide named in a handbook's `listed-on` field shows
its download link, and the guides page lists them all. Run it after changing a handbook, and commit
the PDFs and the list with the change.

The PDFs are in Git, not Git LFS. They are small, about 60 KB each, and nothing confirms that
Workers Builds, which builds the site, fetches LFS files: without them it would serve pointer files.
The builds are reproducible, so only the PDFs whose content changed become new files in Git.

The image pins every tool and checks it against a hash: pandoc 3.14 from its GitHub release,
WeasyPrint 70.0 and segno from `template/requirements.txt`, and the website's fonts (Inter, Inter
Tight and IBM Plex Mono) from Fontsource on npm. Inter's latin and latin-ext subsets, the second
for the author's name, are merged into one file per weight by `template/merge-fonts.py`, because
WeasyPrint draws the wrong glyphs from a family split over two files. To change a Python version, edit
`template/requirements.in` and lock it again:

```sh
docker run --rm -v "$PWD/template:/w" -w /w python:3.13-slim-trixie sh -c \
  'pip install -q uv && uv pip compile -q --generate-hashes --universal --python-version 3.13 --no-header --no-annotate -o requirements.txt requirements.in'
```

## Checks

After the build, `make` checks every PDF and fails when:

- it has fewer than three or more than five pages,
- the last page is not the website and the author alone,
- it uses a font other than the three of the design, which happens when the text has a character
  those fonts lack, such as an arrow.

It warns when the page before the back page holds fewer than eight lines of text: trim the
handbook so that it ends a page earlier.

## Layout

```text
<name>/handbook.md       one handbook
shared/why-now.md         the "Why now" and "Key exchange first" rows of every introduction
shared/certificate-keys.md, shared/verify-tls.md
                          text that several handbooks include in a step
shared/back-matter.md     the last page: the website and the author
shared/metadata.yaml      metadata for every handbook, such as the date the sources were read
template/                 the container, the pandoc options, the HTML template, the stylesheet,
                          the Lua filter and the script that lists the handbooks for the website
```

## Write a handbook

Create `<name>/handbook.md`. The front matter:

| Field | Meaning |
| --- | --- |
| `title` | The implementation's name. The title reads "Post-quantum readiness for" and this, in red. |
| `topic` | What kind of implementation it is, shown above the title. |
| `covers` | What the handbook covers, in a few words, beside the lead. |
| `lead` | One to three sentences: the situation and what to do. |
| `rules` | The `pqc-check` rules that apply. Leave it empty when the tools check nothing. |
| `guides` | The website guides it draws on, by file name. They get a red mark on the last page. |
| `listed-on` | The website guides that offer the handbook for download, by file name: the ones that cover the implementation. At least one. |
| `date` | Optional: when the sources were read, if not the date in `shared/metadata.yaml`. |

The body has two parts, as level one headings, and a level two heading for each row:

```markdown
# Introduction

## The issue

...

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## A step

...
```

Each level two heading in the remediation part becomes a numbered step. Link to the website with
paths, such as `/guides/service-mesh`: the filter turns them into full addresses. Keep code lines
at 80 characters or fewer, and use only characters the fonts have, which the build checks.

## How it works

`pandoc` reads the handbook and `shared/back-matter.md` with the options in
`template/defaults.yaml`, runs `template/handbook.lua` and writes HTML with
`template/handbook.html`. WeasyPrint lays that out on A4 paper with `template/handbook.css`. The
filter:

- replaces `::: {.include src="..."}` with the blocks of that file,
- replaces `::: website-index` with the list of the website's pages, read from the front matter of
  the guides, so the last page never falls behind the website,
- replaces `::: {.qr url="..."}` with a QR code drawn by segno,
- gives links to website paths the site's address.

The stylesheet carries the website's design over to paper: its colors, fonts, 2px rules, red
accent and large numerals, and a label column beside the content. The line at the top of every
page is red over the label column and black over the content column, and the page numbers are
black numerals.
