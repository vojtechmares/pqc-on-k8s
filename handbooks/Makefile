# The handbooks: one A4 PDF for each <name>/handbook.md, written to dist/pqc-on-k8s-<name>.pdf.
#
#   make                     build the container image, then every PDF inside it, then check them
#   make HANDBOOK=traefik    the same for one handbook, or a space separated list
#   make preview             also render every page to PNG in dist/preview/, to look at
#   make publish             build and check every handbook, then copy the PDFs to the website, in
#                            website/public/files/handbooks/, with the list the website reads
#   make clean               remove dist/
#
# Everything runs in the image built from template/Dockerfile, so the PDFs do not depend on what is
# installed on this machine. CONTAINER=podman works too.

CONTAINER ?= docker
IMAGE ?= pqc-on-k8s-handbooks

# The whole repository is mounted: the back page lists the website's guides, read from
# website/src/content/guides.
ROOT := $(abspath $(CURDIR)/..)

HANDBOOK ?= $(patsubst %/handbook.md,%,$(wildcard */handbook.md))
PDFS := $(foreach h,$(HANDBOOK),dist/pqc-on-k8s-$(h).pdf)

# What every PDF depends on besides its own Markdown.
SHARED := $(wildcard shared/*) $(wildcard template/*) $(wildcard ../website/src/content/guides/*.md)

# A handbook is three to five pages.
MIN_PAGES := 3
MAX_PAGES := 5

# Where the website serves the PDFs from, and the list of them it reads.
WEBSITE_FILES := ../website/public/files/handbooks
MANIFEST := ../website/src/data/handbooks.json

RUN = $(CONTAINER) run --rm --user $(shell id -u):$(shell id -g) -v '$(ROOT):/repo' -w /repo/handbooks $(IMAGE)

.PHONY: all preview publish image pdf check png site-files clean

all: image
	$(RUN) make pdf check HANDBOOK='$(HANDBOOK)'

preview: image
	$(RUN) make pdf check png HANDBOOK='$(HANDBOOK)'

# Always every handbook, whatever HANDBOOK says: the website lists them all.
publish: image
	$(RUN) make pdf check site-files

image:
	$(CONTAINER) build -q -t $(IMAGE) template

clean:
	rm -rf dist

# ---- The targets below run inside the container. ----------------------------------------------

pdf: $(PDFS)

dist/pqc-on-k8s-%.pdf: %/handbook.md $(SHARED)
	@mkdir -p dist
	pandoc --defaults template/defaults.yaml $< shared/back-matter.md -o $@

# Fails when a handbook is too short or too long, when the website and the author do not have the
# last page to themselves, or when a font other than the three of the design was used, which is
# what happens when the text has a character those fonts do not have. Warns when the page before
# the back page holds only a few lines, a sign that the text should be trimmed to save a page.
STUB_LINES := 8

check: $(PDFS)
	@status=0; \
	for pdf in $(PDFS); do \
	  pages=$$(pdfinfo "$$pdf" | awk '/^Pages:/ { print $$2 }'); \
	  if [ "$$pages" -lt $(MIN_PAGES) ] || [ "$$pages" -gt $(MAX_PAGES) ]; then \
	    echo "$$pdf: $$pages pages, not $(MIN_PAGES) to $(MAX_PAGES)"; status=1; \
	  fi; \
	  last=$$(pdftotext -f "$$pages" -l "$$pages" "$$pdf" -); \
	  before=$$(pdftotext -f $$((pages - 1)) -l $$((pages - 1)) "$$pdf" -); \
	  if ! echo "$$last" | grep -q 'On the website' || ! echo "$$last" | grep -q 'About the author' \
	     || echo "$$before" | grep -q 'About the author'; then \
	    echo "$$pdf: the last page is not the website and the author alone"; status=1; \
	  fi; \
	  lines=$$(echo "$$before" | grep -c '[a-z]' || true); \
	  if [ "$$lines" -lt $(STUB_LINES) ]; then \
	    echo "$$pdf: warning, page $$((pages - 1)) holds only $$lines lines"; \
	  fi; \
	  fonts=$$(pdffonts "$$pdf" | tail -n +3 | awk '{ print $$1 }' | sed 's/^[A-Z]*+//' | grep -vE '^(Inter|Inter-Tight|IBM-Plex-Mono)(-|$$)' || true); \
	  if [ -n "$$fonts" ]; then \
	    echo "$$pdf: fonts outside the design: $$fonts"; status=1; \
	  fi; \
	  echo "$$pdf: $$pages pages"; \
	done; \
	exit $$status

png: $(PDFS)
	@mkdir -p dist/preview
	@for pdf in $(PDFS); do \
	  name=$$(basename "$$pdf" .pdf); \
	  rm -f dist/preview/$$name-*.png; \
	  pdftoppm -r 80 -png "$$pdf" "dist/preview/$$name"; \
	done
	@echo "pages rendered to dist/preview/"

# The website serves each PDF as files/handbooks/<name>.pdf. The folder is emptied first, so the PDF
# of a removed handbook goes too. The list is written to a temporary file first, so a failure
# leaves the old list in place.
site-files: $(PDFS)
	rm -rf $(WEBSITE_FILES)
	mkdir -p $(WEBSITE_FILES) $(dir $(MANIFEST))
	for h in $(HANDBOOK); do cp dist/pqc-on-k8s-$$h.pdf $(WEBSITE_FILES)/$$h.pdf; done
	pandoc lua template/manifest.lua > $(MANIFEST).tmp
	mv $(MANIFEST).tmp $(MANIFEST)
	@echo "$(words $(HANDBOOK)) handbooks copied to $(WEBSITE_FILES), listed in $(MANIFEST)"
