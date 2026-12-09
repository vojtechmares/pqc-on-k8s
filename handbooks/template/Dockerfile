# syntax=docker/dockerfile:1
#
# The handbook build: pandoc turns each handbook into HTML with the shared template, and WeasyPrint
# lays that out as an A4 PDF. pandoc, the Python packages and the fonts are pinned and checked
# against their hashes, so the same sources give the same PDFs on any machine.
FROM python:3.13-slim-trixie

# Set by docker build from the platform: amd64 or arm64.
ARG TARGETARCH

# make runs the build, poppler-utils counts and previews the pages, and WeasyPrint needs Pango.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl make poppler-utils \
      libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 \
 && rm -rf /var/lib/apt/lists/*

# pandoc, from its GitHub release. The hashes are the digests GitHub lists for the release assets.
ARG PANDOC_VERSION=3.14
ARG PANDOC_SHA256_AMD64=dedb81f20345b76d7168ba551d90abceb707977fece789a79874094fe3833915
ARG PANDOC_SHA256_ARM64=3e8e676a641ff752284d474951fe7a7f4a08c04cb3915fe0b20049c1be27f6c4
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) sum="$PANDOC_SHA256_AMD64" ;; \
      arm64) sum="$PANDOC_SHA256_ARM64" ;; \
      *) echo "no pandoc package for $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSLo /tmp/pandoc.deb "https://github.com/jgm/pandoc/releases/download/$PANDOC_VERSION/pandoc-$PANDOC_VERSION-1-$TARGETARCH.deb"; \
    echo "$sum  /tmp/pandoc.deb" | sha256sum -c -; \
    dpkg -i /tmp/pandoc.deb; \
    rm /tmp/pandoc.deb

# WeasyPrint and segno, which draws the QR code. requirements.txt pins every package with its hashes.
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt && rm /tmp/requirements.txt

# The website's fonts, Inter, Inter Tight and IBM Plex Mono, from the same Fontsource project the
# website installs them from. The website uses the variable fonts; the PDFs use the static weights,
# one file per weight. The latin subset of each, and for Inter also latin-ext, as the website does,
# for the author's name (ě, š). merge-fonts.py joins Inter's two subsets into one file per weight,
# as WeasyPrint draws the wrong glyphs from a family split over two files. The hashes are the npm
# registry's sha512 integrity values, in hex.
COPY merge-fonts.py /usr/local/bin/merge-fonts.py
ARG INTER_VERSION=5.3.1
ARG INTER_SHA512=45a5023a5b5509c1edd7448ee912b9fbddebf937d092f82a64d7adced77111f1306fffa72cd1ab0ebc832a0de089a0efe70e5bf632f7586161e0f2015078511f
ARG INTER_TIGHT_VERSION=5.3.1
ARG INTER_TIGHT_SHA512=abcd3d237a7fb73c1d48a69d1cad03f4a2fc7ae62eaada2663aa735bc8bfd26df8a4bcafa98eb756cb52a1c6808991e71d4e1992bfec3cf06913ccf6ae4a9261
ARG PLEX_MONO_VERSION=5.3.2
ARG PLEX_MONO_SHA512=153892d848a4bf6e4078ca39aac949844015e155b3444404dfb57381709ddde91c70d08669e804849763fab3d3bc023135bb212261751b339c2c5411f5de93ff
RUN set -eu; \
    mkdir -p /opt/handbook-fonts; \
    fetch() { \
      name="$1"; \
      curl -fsSLo /tmp/font.tgz "https://registry.npmjs.org/@fontsource/$name/-/$name-$2.tgz"; \
      echo "$3  /tmp/font.tgz" | sha512sum -c -; \
      rm -rf /tmp/font; \
      mkdir /tmp/font; \
      tar -xzf /tmp/font.tgz -C /tmp/font; \
      cp /tmp/font/package/LICENSE "/opt/handbook-fonts/LICENSE-$name"; \
      shift 3; \
      for style in "$@"; do cp "/tmp/font/package/files/$name-latin-$style.woff2" /opt/handbook-fonts/; done; \
    }; \
    fetch inter "$INTER_VERSION" "$INTER_SHA512" 400-normal 400-italic 600-normal 700-normal \
      ext-400-normal ext-400-italic ext-600-normal ext-700-normal; \
    fetch inter-tight "$INTER_TIGHT_VERSION" "$INTER_TIGHT_SHA512" 700-normal 800-normal; \
    fetch ibm-plex-mono "$PLEX_MONO_VERSION" "$PLEX_MONO_SHA512" 400-normal 600-normal; \
    cd /opt/handbook-fonts; \
    for style in 400-normal 400-italic 600-normal 700-normal; do \
      python3 -I /usr/local/bin/merge-fonts.py "inter-$style.ttf" \
        "inter-latin-$style.woff2" "inter-latin-ext-$style.woff2"; \
      rm "inter-latin-$style.woff2" "inter-latin-ext-$style.woff2"; \
    done; \
    rm -rf /tmp/font.tgz /tmp/font; \
    ls /opt/handbook-fonts

# The build runs as the user who calls make, so fontconfig needs a cache it can write to.
ENV XDG_CACHE_HOME=/tmp/cache
