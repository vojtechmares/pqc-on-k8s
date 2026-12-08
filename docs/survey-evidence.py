#!/usr/bin/env python3
"""Recomputes the ingress provider shares used in website/src/content/guides/controller-matrix.md.

Source: the CNCF end user survey data in https://github.com/cncf/surveys (Apache-2.0), pinned to
the commit that was read. The question is multiple choice ("select all that apply"), so shares add
up to more than 100%. Respondents are self-selected CNCF contacts, not a random sample, and the
answers name products, not controllers. Standard library only.

Usage: python3 docs/survey-evidence.py
"""
import collections
import csv
import io
import re
import urllib.request
import xml.etree.ElementTree as ET
import zipfile

COMMIT = "e2dd7c5405be150184d8f6921340927fccac7db2"
BASE = f"https://raw.githubusercontent.com/cncf/surveys/{COMMIT}/cloudnative/"
ALIASES = {"NGINX (Part of F5)": "NGINX", "nginx": "NGINX", "Project Contour": "Contour"}
NS = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
M = "{%s}" % NS["m"]


def fetch(name):
    with urllib.request.urlopen(BASE + name, timeout=120) as r:
        return r.read()


def csv_year(name, question_prefix):
    """Share of respondents per option, from a survey CSV where the options follow the question."""
    csv.field_size_limit(10**8)
    rows = list(csv.reader(io.StringIO(fetch(name).decode("utf-8", "replace"))))
    header, rows = rows[0], rows[1:]
    q = next(i for i, h in enumerate(header) if h.startswith(question_prefix))
    end = q + 1
    while end < len(header) and not header[end].strip():
        end += 1  # option columns have a blank header until the next question
    counts, free_text = {}, collections.Counter()
    answered = 0
    for row in rows:
        cells = [row[i].strip() if len(row) > i else "" for i in range(q, end)]
        answered += any(cells)
    for i in range(q, end):
        values = collections.Counter(row[i].strip() for row in rows if len(row) > i and row[i].strip())
        if len(values) == 1:  # one distinct label: an option column
            (label, n), = values.items()
            counts[ALIASES.get(label, label)] = n
        else:  # several distinct values: the free text "other" column
            free_text.update(values)
    return answered, counts, free_text


def xlsx_2021(name, sheet_name):
    """Total row of the 2021 crosstab sheet: each option has a share column and a count column."""
    z = zipfile.ZipFile(io.BytesIO(fetch(name)))
    strings = [
        "".join(t.text or "" for t in si.iter(M + "t"))
        for si in ET.fromstring(z.read("xl/sharedStrings.xml")).findall("m:si", NS)
    ]
    rels = {r.get("Id"): r.get("Target") for r in ET.fromstring(z.read("xl/_rels/workbook.xml.rels"))}
    rid = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"
    sheet = next(
        "xl/" + rels[s.get(rid)].lstrip("/").replace("xl/", "")
        for s in ET.fromstring(z.read("xl/workbook.xml")).find("m:sheets", NS)
        if s.get("name") == sheet_name
    )

    def colnum(ref):
        n = 0
        for ch in re.match(r"[A-Z]+", ref).group(0):
            n = n * 26 + ord(ch) - 64
        return n

    rows = {}
    for _, el in ET.iterparse(z.open(sheet)):
        if el.tag == M + "row":
            cells = {}
            for c in el.findall("m:c", NS):
                v = c.find("m:v", NS)
                if v is not None:
                    cells[colnum(c.get("r"))] = strings[int(v.text)] if c.get("t") == "s" else v.text
            rows[int(el.get("r"))] = cells
            el.clear()
    labels = rows[3]
    total = next(r for r in rows.values() if r.get(1) == "Total")
    n = int(float(total[max(labels) + 1]))  # the count next to the "Total" column label
    counts = {}
    for col, label in labels.items():
        if label in ("Total", "Other (please specify)"):
            continue
        counts[ALIASES.get(label, label)] = int(float(total[col + 1]))
    return n, counts


def main():
    n19, c19, f19 = csv_year("Cloud_Native_Survey_2019.csv", "What Kubernetes ingress provider(s)")
    n20, c20, f20 = csv_year("Cloud_Native_Survey_1H_2020.csv", "What ingress provider(s)")
    n21, c21 = xlsx_2021("Cloud_Native_Survey_2021-Part_2.xlsx", "Question 19")
    years = [("2019", n19, c19), ("2020", n20, c20), ("2021", n21, c21)]
    print(f"cncf/surveys at {COMMIT}")
    print("respondents who answered: " + ", ".join(f"{y} {n}" for y, n, _ in years))
    names = sorted(set(c19) | set(c20) | set(c21), key=lambda k: -c21.get(k, 0) / n21)
    print(f"\n{'option':<22}{'2019':>8}{'2020':>8}{'2021':>8}   (percent of respondents)")
    for name in names:
        cells = [f"{100 * c.get(name, 0) / n:7.1f}" if name in c else "      -" for _, n, c in years]
        print(f"{name:<22}" + " ".join(cells))
    for y, free in (("2019", f19), ("2020", f20)):
        print(f"\nfree text answers {y}, most common: {free.most_common(5)}")


if __name__ == "__main__":
    main()
