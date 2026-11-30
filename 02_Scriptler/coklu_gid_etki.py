# -*- coding: utf-8 -*-
"""Çoklu G-ID kuralının etkisi: orijinal kural ile birincil adı esas alan kuralın karşılaştırılması."""
import json
import os
import sys
from collections import Counter

PROJ = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..") + "/"
OUT = sys.argv[1]
sys.path.insert(0, PROJ + "02_Scriptler")
import rdflib  # noqa: E402
import build_instances as bi  # noqa: E402

A = rdflib.Namespace("http://www.semanticweb.org/aptonto#")


class Fixed(bi.Builder):
    def match(self, names, link_gids):
        kind, gid, info = super().match(names, link_gids)
        if kind == "alias-gid":
            gids = [g for nm in names for g in bi.GID_RE.findall(nm) if g in self.gid2uri]
            if len(set(gids)) > 1 and names:
                prim = bi.norm(names[0])
                for g in dict.fromkeys(gids):
                    if prim in {k for k, v in self.alias2gid.items() if g in v}:
                        return ("alias-gid", g, names[0])
        return kind, gid, info


def build(cls):
    b = cls()
    b.load_mitre(PROJ + "05_Kaynak_Veri/MITRE/enterprise-attack.json")
    b.merge_etda(PROJ + "05_Kaynak_Veri/ETDA/Threat Group Card - All groups.json")
    b.merge_malpedia(PROJ + "05_Kaynak_Veri/Malpedia/malpedia_scraper.json")
    b.finalize()
    return b


def metrics(b):
    g = b.g
    actors = set(g.subjects(rdflib.RDF.type, A.ThreatActor)) | set(g.subjects(rdflib.RDF.type, A.APTGroup)) | set(g.subjects(rdflib.RDF.type, A.CybercrimeGroup))
    m = {"triples": len(g), "actors": len(actors)}
    m["enriched"] = sum(1 for a in actors if (a, A.etdaId, None) in g or (a, A.malpediaId, None) in g)
    for p in ["uses", "aliasName", "attributedTo", "malpediaId", "etdaId", "motivation", "firstSeenDate", "targets", "conductedCampaign", "sponsor"]:
        m["d_" + p] = sum(1 for a in actors if (a, A[p], None) in g)
    m["state_pattern"] = sum(1 for a in g.subjects(rdflib.RDF.type, A.APTGroup) if (a, A.attributedTo, None) in g)
    rans = set(g.subjects(rdflib.RDF.type, A.Ransomware))
    m["ransom_pattern"] = sum(1 for a in actors if any(o in rans for o in g.objects(a, A.uses)))
    m["audit_malpedia"] = Counter(r["method"] for r in b.audit if r["source"] == "Malpedia")
    return m


orig = build(bi.Builder)
fixed = build(Fixed)
mo, mf = metrics(orig), metrics(fixed)
diff = {k: (mo[k], mf[k]) for k in mo if mo[k] != mf[k]}
changed = [(r1["source_actor"], r1["mitre_gid"], r2["mitre_gid"]) for r1, r2 in zip(
    sorted(orig.audit, key=lambda r: (r["source"], r["source_actor"])), sorted(fixed.audit, key=lambda r: (r["source"], r["source_actor"])))
    if r1["mitre_gid"] != r2["mitre_gid"]]
orig.g.serialize(destination=OUT + "/orig_instances.ttl", format="turtle")
fixed.g.serialize(destination=OUT + "/fixed_instances.ttl", format="turtle")
res = {"orijinal": {k: (dict(v) if isinstance(v, Counter) else v) for k, v in mo.items()},
       "duzeltilmis": {k: (dict(v) if isinstance(v, Counter) else v) for k, v in mf.items()},
       "degisen_atamalar": changed}
json.dump(res, open(OUT + "/impact.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print("orijinal:", {k: v for k, v in mo.items() if k != "audit_malpedia"})
print("farklar :", {k: v for k, v in diff.items() if k != "audit_malpedia"})
print("değişen atamalar:", changed)
