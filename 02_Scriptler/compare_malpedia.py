# -*- coding: utf-8 -*-
"""Haziran 2026 HTML taraması ile Malpedia REST API çıktısını karşılaştırır.

Alan düzeyinde (ad, eş anlamlılar, ülke, aileler, açıklama) ve projedeki
build_instances.Builder.match ile verilen eşleştirme kararı düzeyinde.
"""
import json
import os
import sys
from collections import Counter

PROJ = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..") + "/"
sys.path.insert(0, PROJ + "02_Scriptler")
import build_instances as bi  # noqa: E402

html = {a["slug"]: a for a in json.load(open(PROJ + "05_Kaynak_Veri/Malpedia/malpedia_scraper.json", encoding="utf-8"))["actors"]}
api = {a["slug"]: a for a in json.load(open(sys.argv[1], encoding="utf-8"))["actors"]}

b = bi.Builder()
b.load_mitre(PROJ + "05_Kaynak_Veri/MITRE/enterprise-attack.json")


def names(a):
    return [n for n in [a.get("common_name", "")] + list(a.get("aka") or []) if n]


def fams(a):
    return set(f["id"] for f in (a.get("associated_families") or []))


c = Counter()
diff_decisions = []
for slug, h in html.items():
    a = api.get(slug)
    if a is None or a.get("error"):
        c["api_yok_veya_hata"] += 1
        continue
    c["karsilastirilan"] += 1
    c["ad_ayni"] += h.get("common_name", "") == a.get("common_name", "")
    c["aka_ayni"] += set(h.get("aka") or []) == set(a.get("aka") or [])
    c["ulke_ayni"] += (h.get("country_code") or None) == (a.get("country_code") or None)
    c["aile_ayni"] += fams(h) == fams(a)
    c["aciklama_ayni"] += " ".join((h.get("description") or "").split()) == " ".join((a.get("description") or "").split())
    k1, g1, _ = b.match(names(h), [])
    k2, g2, _ = b.match(names(a), [])
    k1 = "gid" if k1 == "alias-gid" else k1
    k2 = "gid" if k2 == "alias-gid" else k2
    same = (k1, g1) == (k2, g2)
    c["karar_ayni"] += same
    if not same:
        diff_decisions.append({"slug": slug, "html": [k1, g1], "api": [k2, g2],
                               "aka_eklenen": sorted(set(a.get("aka") or []) - set(h.get("aka") or []))[:8],
                               "aka_cikan": sorted(set(h.get("aka") or []) - set(a.get("aka") or []))[:8]})
    if k1 not in ("none", "ambiguous"):
        c["html_eslesen"] += 1
        c["html_eslesen_karar_ayni"] += same

out = {"ozet": dict(c), "karar_farklari": diff_decisions}
json.dump(out, open(sys.argv[2], "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print(json.dumps(dict(c), ensure_ascii=False))
print("karar farkı:", len(diff_decisions))
for d in diff_decisions[:20]:
    print(" ", d["slug"], d["html"], "->", d["api"], "+", d["aka_eklenen"], "-", d["aka_cikan"])
