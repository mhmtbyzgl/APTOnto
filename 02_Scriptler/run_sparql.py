#!/usr/bin/env python3
"""
APTOnto — SPARQL CQ Runner
==========================

APTOnto_SPARQL_Sorgulari.md içindeki tüm SPARQL bloklarını aptonto-full.ttl
üzerinde çalıştırır. Protégé'ye GEREK YOK — tam SPARQL 1.1 (rdflib) kullanır.

Çıktılar:
  * Konsola özet (her CQ: satır sayısı + ilk birkaç sonuç + coverage)
  * APTOnto_SPARQL_Sonuclari.md : her CQ'nun TÜM sonuçları (tablo halinde)

Kullanım:
  pip install rdflib
  python3 run_sparql.py                      # hepsini çalıştır + sonuç dosyası yaz
  python3 run_sparql.py --query "SELECT ..." # tek bir sorgu çalıştır (interaktif)
  python3 run_sparql.py --qfile q.rq         # dosyadan tek sorgu
"""

import argparse
import re
import sys
import rdflib

HEAD_RE = re.compile(r"^###\s+(CQ\d+[^\n]*)", re.M)
BLOCK_RE = re.compile(r"```sparql\s*(.*?)```", re.S)
PREFIX = "PREFIX apt: <http://www.semanticweb.org/aptonto#>\n"


def extract(md_text):
    pairs = []
    for m in BLOCK_RE.finditer(md_text):
        q = m.group(1).strip()
        head_before = HEAD_RE.findall(md_text[: m.start()])
        pairs.append((head_before[-1].strip() if head_before else "?", q))
    return pairs


def rows_of(res):
    cols = [str(v) for v in res.vars] if res.vars else []
    data = []
    for row in res:
        data.append([("" if v is None else
                      (str(v).split("#")[-1] if str(v).startswith("http") else str(v)))
                     for v in row])
    return cols, data


def md_table(cols, data, cap=1000):
    out = ["| " + " | ".join(cols) + " |", "|" + "|".join(["---"] * len(cols)) + "|"]
    for r in data[:cap]:
        out.append("| " + " | ".join(c.replace("|", "\\|")[:120] for c in r) + " |")
    if len(data) > cap:
        out.append(f"| _... +{len(data)-cap} satır daha_ |")
    return "\n".join(out)


def run_one(g, q):
    if "PREFIX" not in q.upper():
        q = PREFIX + q
    return g.query(q)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ttl", default="aptonto-full.ttl")
    ap.add_argument("--md", default="APTOnto_SPARQL_Sorgulari.md")
    ap.add_argument("--out", default="APTOnto_SPARQL_Sonuclari.md")
    ap.add_argument("--query", help="tek bir SPARQL sorgusu (string)")
    ap.add_argument("--qfile", help="tek bir SPARQL sorgu dosyası")
    args = ap.parse_args()

    print(f"Graf yükleniyor: {args.ttl} ...", file=sys.stderr)
    g = rdflib.Graph(); g.parse(args.ttl, format="turtle")
    print(f"  {len(g)} triple\n", file=sys.stderr)

    # --- tek sorgu modu ---
    if args.query or args.qfile:
        q = args.query or open(args.qfile, encoding="utf-8").read()
        cols, data = rows_of(run_one(g, q))
        print(" | ".join(cols)); print("-" * 60)
        for r in data:
            print(" | ".join(r))
        print(f"\n[{len(data)} satır]")
        return

    # --- toplu mod ---
    pairs = extract(open(args.md, encoding="utf-8").read())
    cq_answered, seen_cq = set(), set()
    doc = ["# APTOnto — SPARQL CQ Sonuçları\n",
           f"Kaynak graf: `{args.ttl}` · Sorgu seti: `{args.md}`\n"]

    for title, q in pairs:
        cq_id = title.split("—")[0].strip().split()[0]
        seen_cq.add(cq_id)
        try:
            cols, data = rows_of(run_one(g, q))
        except Exception as e:
            print(f"✗ {title}\n    HATA: {e}\n")
            doc += [f"\n## {title}\n", "```sparql\n" + q + "\n```", f"\n**HATA:** {e}\n"]
            continue
        n = len(data)
        if n > 0:
            cq_answered.add(cq_id)
        flag = "✓" if n > 0 else "∅"
        print(f"{flag} {title}  —  {n} satır")
        for r in data[:3]:
            print("     " + " | ".join(r)[:140])
        print()
        doc += [f"\n## {title}\n", "```sparql\n" + q + "\n```",
                f"\n**{n} satır**\n", md_table(cols, data) if n else "_(sonuç yok)_", ""]

    cov = len(cq_answered)
    summary = f"CQ coverage: {cov}/{len(seen_cq)} (%{round(100*cov/len(seen_cq))}) · {len(pairs)} sorgu bloğu"
    print("=" * 60); print(summary)
    doc.insert(2, f"\n**{summary}**\n")
    open(args.out, "w", encoding="utf-8").write("\n".join(doc))
    print(f"\nTüm sonuçlar yazıldı: {args.out}", file=sys.stderr)


if __name__ == "__main__":
    main()
