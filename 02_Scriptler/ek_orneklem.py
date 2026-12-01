# -*- coding: utf-8 -*-
"""Eşleştirme doğrulaması için ek örneklem (Kullanım: python3 ek_orneklem.py cikti.json).
Ek örneklem: orijinal 50 kayıt aynı üreteçle (seed=42) çekildikten sonra, aynı üreteç
sürdürülerek kalan kayıtlardan katman başına ek kayıt çekilir. Her kayıt için MITRE v19.1
STIX verisinde bağımsız aday araması yapılır (ad, takma ad, açıklama, dış kaynak açıklamaları)."""
import csv, json, random, re, sys, unicodedata
import os
BASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..") + "/"
audit = list(csv.DictReader(open(BASE + "04_Raporlar/match_audit.csv", encoding="utf-8")))
etda = {v["actor"]: v for v in json.load(open(BASE + "05_Kaynak_Veri/ETDA/Threat Group Card - All groups.json"))["values"]}
mal = {a.get("common_name", ""): a for a in json.load(open(BASE + "05_Kaynak_Veri/Malpedia/malpedia_scraper.json"))["actors"] if not a.get("error")}
mitre = json.load(open(BASE + "05_Kaynak_Veri/MITRE/enterprise-attack.json"))["objects"]
strata = {"Kimlik (G-ID / gömülü G-ID)": [r for r in audit if r["method"] in ("gid", "alias-gid")],
          "Takma ad": [r for r in audit if r["method"] == "alias"],
          "Belirsiz": [r for r in audit if r["method"] == "ambiguous"],
          "Eşleşmeyen": [r for r in audit if r["method"] == "none"]}
n = {"Kimlik (G-ID / gömülü G-ID)": 15, "Takma ad": 15, "Belirsiz": 6, "Eşleşmeyen": 14}
add = {"Kimlik (G-ID / gömülü G-ID)": 15, "Takma ad": 15, "Belirsiz": 0, "Eşleşmeyen": 60}
rng = random.Random(42)
orig = []
for k, rows in strata.items():
    pick = rows if len(rows) <= n[k] else rng.sample(rows, n[k])
    orig += [(k, r) for r in pick]
assert len(orig) == 50
ids = {id(r) for _, r in orig}
ext = []
for k, rows in strata.items():
    if add[k]:
        rest = [r for r in rows if id(r) not in ids]
        ext += [(k, r) for r in rng.sample(rest, add[k])]
print("orijinal ilk 3:", [r["source_actor"] for _, r in orig[:3]], "ek:", len(ext))

def norm(s): return re.sub(r"[^a-z0-9]", "", unicodedata.normalize("NFKD", s).lower())
groups = {}
for o in mitre:
    if o["type"] == "intrusion-set" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
        gid = [x["external_id"] for x in o["external_references"] if x.get("source_name") == "mitre-attack"][0]
        text = " ".join([o.get("description", "")] + [x.get("description", "") for x in o["external_references"]])
        groups[gid] = (o["name"], [a for a in o.get("aliases", []) if a != o["name"]], text)
def names_of(r):
    if r["source"] == "ETDA":
        v = etda.get(r["source_actor"])
        return [x["name"] for x in (v or {}).get("names", [])] or [r["source_actor"]]
    a = mal.get(r["source_actor"])
    return ([a.get("common_name", "")] + list(a.get("aka", []))) if a else [r["source_actor"]]
def cands(r):
    out = {}
    for nm in names_of(r):
        k = norm(nm)
        if len(k) < 4 or re.fullmatch(r"g\d{4}", k): continue
        for g, (gn, al, text) in groups.items():
            if k in {norm(x) for x in [gn] + al}: out.setdefault(g, set()).add("ad/takma ad: " + nm)
            elif re.search(r"(?<![A-Za-z0-9])" + re.escape(nm) + r"(?![A-Za-z0-9])", text, re.I): out.setdefault(g, set()).add("açıklamada: " + nm)
    for nm in names_of(r):
        if re.fullmatch(r"G\d{4}", nm): out.setdefault(nm, set()).add("kaynakta G-ID")
    if r["source"] == "ETDA":
        for u in (etda.get(r["source_actor"]) or {}).get("mitre-attack", []) or []:
            m = re.search(r"G\d{4}", u)
            if m: out.setdefault(m.group(0), set()).add("ETDA MITRE bağlantısı")
    return {g: sorted(v) for g, v in out.items()}
res = []
for i, (k, r) in enumerate(ext, 51):
    res.append({"no": i, "katman": k, "source": r["source"], "actor": r["source_actor"], "method": r["method"],
                "sys_gid": r["mitre_gid"], "sys_name": r["mitre_name"], "evidence": r["evidence"],
                "names": names_of(r), "cands": cands(r),
                "link": (("; ".join((etda.get(r["source_actor"]) or {}).get("mitre-attack", []) or []) or "") if r["source"] == "ETDA"
                         else "https://malpedia.caad.fkie.fraunhofer.de/actor/" + (mal.get(r["source_actor"]) or {}).get("slug", ""))})
json.dump({"groups": {g: [v[0], v[1]] for g, v in groups.items()}, "ext": res}, open(sys.argv[1], "w", encoding="utf-8"), ensure_ascii=False, indent=1)
