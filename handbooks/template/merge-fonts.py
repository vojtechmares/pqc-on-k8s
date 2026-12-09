"""Merge subsets of one font into a single TrueType file.

Usage: merge-fonts.py OUT.ttf IN.woff2 [IN.woff2 ...]

Fontsource ships each font as subsets, such as latin and latin-ext. WeasyPrint draws the wrong
glyphs when one family is split over several files with unicode-range, so the handbooks use one
merged file per weight instead. The merged font keeps the first subset's timestamps, as the merge
would otherwise stamp the current time: the same subsets give the same file, and the same PDFs.
"""
import os
import sys
import tempfile

from fontTools.merge import Merger
from fontTools.ttLib import TTFont


def main(out, sources):
    with tempfile.TemporaryDirectory() as tmp:
        parts = []
        for i, src in enumerate(sources):
            font = TTFont(src, recalcTimestamp=False)
            font.flavor = None
            part = os.path.join(tmp, f'part{i}.ttf')
            font.save(part)
            parts.append(part)
        first = TTFont(parts[0], recalcTimestamp=False)
        merged = Merger().merge(parts)
        merged['head'].created = first['head'].created
        merged['head'].modified = first['head'].modified
        merged.recalcTimestamp = False
        merged.save(out)


if __name__ == '__main__':
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2:])
