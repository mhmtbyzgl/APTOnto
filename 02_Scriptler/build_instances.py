#!/usr/bin/env python3
"""
APTOnto — Instance Builder
==========================

MITRE ATT&CK gruplarını omurga alıp ETDA (ThaiCERT Threat Group Cards) ve
Malpedia (Fraunhofer FKIE) verisiyle zenginleştirir; tek bir RDF/Turtle
instance dosyası (aptonto-instances.ttl) ve bir eşleşme raporu üretir.

Tasarım (bkz. APTOnto_Entegrasyon_Dokumantasyonu.md):
  * MITRE-merkezli: her aktör MITRE G-ID ile anahtarlanır (apt:G####).
  * ETDA / Malpedia kayıtları G-ID veya normalize-alias ile eşleştirilir.
  * Eşleşmeyen ETDA/Malpedia aktörleri DAHİL EDİLMEZ.

Kullanım:
  pip install rdflib
  python3 build_instances.py \
      --mitre   "MITRE/enterprise-attack.json" \
      --etda    "ETDA/Threat Group Card - All groups.json" \
      --malpedia "malpedia_scraper/malpedia_scraper.json" \
      -o aptonto-instances.ttl
"""

import argparse
import json
import re
import sys
import unicodedata
from collections import defaultdict

from rdflib import Graph, Namespace, Literal, URIRef
from rdflib.namespace import RDF, RDFS, OWL, XSD

APT = Namespace("http://www.semanticweb.org/aptonto#")
GID_RE = re.compile(r"\bG\d{4}\b")


# ----------------------------------------------------------------------------- helpers
def norm(s):
    """Eşleştirme için isim normalize: küçük harf + sadece harf/rakam."""
    s = unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]", "", s)


def slug(s):
    """URI local-name için güvenli slug."""
    s = unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode()
    s = re.sub(r"[^A-Za-z0-9]+", "_", s).strip("_")
    return s or "x"


# yaygın ülke adı eşitlemeleri (tekilleştirme için)
COUNTRY_CANON = {
    "us": "United States", "usa": "United States",
    "unitedstates": "United States", "unitedstatesofamerica": "United States",
    "uk": "United Kingdom", "unitedkingdom": "United Kingdom",
    "southkorea": "South Korea", "republicofkorea": "South Korea",
    "northkorea": "North Korea", "dprk": "North Korea",
    "democraticpeoplesrepublicofkorea": "North Korea",
    "russia": "Russia", "russianfederation": "Russia",
    "china": "China", "peoplesrepublicofchina": "China",
    "iran": "Iran", "islamicrepublicofiran": "Iran",
    "uae": "United Arab Emirates",
}


def country_canon(name):
    return COUNTRY_CANON.get(norm(name), name.strip())


def malware_subclass(o):
    """MITRE malware bireyini ad+açıklamadaki anahtar kelimeyle alt sınıfa ata.

    MITRE'da yapısal tür etiketi (malware_types) yok; bu yüzden açıklama metnine
    bakıyoruz. Öncelik: Ransomware > Wiper > RAT > Backdoor > (genel Malware).
    """
    text = ((o.get("name") or "") + " " + (o.get("description") or "")).lower()
    if "ransomware" in text:
        return APT.Ransomware
    if "wiper" in text or "wiping malware" in text:
        return APT.Wiper
    if "remote access trojan" in text or "(rat)" in text or " rat " in text:
        return APT.RAT
    if "backdoor" in text:
        return APT.Backdoor
    return APT.Malware


def first_seen_literal(val):
    """ETDA first-seen / operation date -> düz string literal.

    NOT: xsd:gYear / xsd:gYearMonth / xsd:date OWL 2 datatype haritasında
    olmadığından HermiT/Pellet bunları reddediyor. Bu yüzden tarih benzeri
    değerleri xsd:string olarak saklıyoruz (yıl/ay metni aynen korunur).
    """
    if not val:
        return None
    v = str(val).strip()
    return Literal(v) if v else None


# ----------------------------------------------------------------------------- builder
class Builder:
    def __init__(self):
        self.g = Graph()
        self.g.bind("apt", APT)
        self.g.bind("owl", OWL)
        self.g.bind("rdfs", RDFS)
        self.stix2uri = {}          # STIX id -> URIRef
        self.gid2uri = {}           # G#### -> URIRef (aktör)
        self.alias2gid = defaultdict(set)   # norm(alias) -> {G####}
        self.software_idx = {}      # norm(name/alias) -> URIRef (MITRE software)
        self.country_uri = {}       # canonical country name -> URIRef
        self.sector_uri = {}        # slug -> URIRef
        self.actor_aliases = defaultdict(set)   # gid -> set(alias string) (dedupe)
        self.actor_motiv = defaultdict(list)
        self.actor_sponsor = {}
        self.gid2name = {}          # G#### -> MITRE birincil ad
        self.audit = []             # eşleşme denetim kayıtları
        self.report = defaultdict(int)

    # -- temel ekleyiciler
    def add(self, s, p, o):
        self.g.add((s, p, o))

    def country(self, name):
        canon = country_canon(name)
        if canon not in self.country_uri:
            u = APT["country_" + slug(canon)]
            self.country_uri[canon] = u
            self.add(u, RDF.type, APT.Country)
            self.add(u, APT.hasName, Literal(canon))
        return self.country_uri[canon]

    def sector(self, name):
        s = slug(name).lower()
        if s not in self.sector_uri:
            u = APT["sector_" + s]
            self.sector_uri[s] = u
            self.add(u, RDF.type, APT.Sector)
            self.add(u, APT.hasName, Literal(name.strip()))
        return self.sector_uri[s]

    # ----------------------------------------------------------------- MITRE
    def load_mitre(self, path):
        objs = json.load(open(path, encoding="utf-8"))["objects"]
        by_id = {o["id"]: o for o in objs}

        def ext_id(o):
            for r in o.get("external_references", []):
                if r.get("source_name") == "mitre-attack":
                    return r.get("external_id")
            return None

        def active(o):
            return not o.get("revoked") and not o.get("x_mitre_deprecated")

        # Tactics
        short2tactic = {}
        for o in objs:
            if o["type"] == "x-mitre-tactic" and active(o):
                eid = ext_id(o)
                u = APT[eid]
                self.stix2uri[o["id"]] = u
                self.add(u, RDF.type, APT.Tactic)
                self.add(u, APT.hasName, Literal(o["name"]))
                self.add(u, APT.mitreId, Literal(eid))
                short2tactic[o.get("x_mitre_shortname")] = u

        # Techniques / SubTechniques
        for o in objs:
            if o["type"] == "attack-pattern" and active(o):
                eid = ext_id(o)
                if not eid:
                    continue
                u = APT[eid.replace(".", "_")]
                self.stix2uri[o["id"]] = u
                cls = APT.SubTechnique if o.get("x_mitre_is_subtechnique") else APT.Technique
                self.add(u, RDF.type, cls)
                self.add(u, APT.hasName, Literal(o["name"]))
                self.add(u, APT.mitreId, Literal(eid))
                for ph in o.get("kill_chain_phases", []):
                    t = short2tactic.get(ph.get("phase_name"))
                    if t is not None:
                        self.add(u, APT.partOfTactic, t)
                self.report["mitre_techniques"] += 1

        # Software (malware + tool)
        for o in objs:
            if o["type"] in ("malware", "tool") and active(o):
                eid = ext_id(o)
                if not eid:
                    continue
                u = APT[eid]
                self.stix2uri[o["id"]] = u
                if o["type"] == "tool":
                    cls = APT.Tool
                else:
                    cls = malware_subclass(o)   # ad/açıklama anahtar kelimesiyle alt sınıf
                self.add(u, RDF.type, cls)
                self.add(u, APT.hasName, Literal(o["name"]))
                self.add(u, APT.mitreId, Literal(eid))
                self.software_idx[norm(o["name"])] = u
                for al in o.get("x_mitre_aliases", []):
                    self.software_idx.setdefault(norm(al), u)
                self.report["mitre_software"] += 1

        # Mitigations
        for o in objs:
            if o["type"] == "course-of-action" and active(o):
                eid = ext_id(o)
                if not eid:
                    continue
                u = APT[eid]
                self.stix2uri[o["id"]] = u
                self.add(u, RDF.type, APT.Mitigation)
                self.add(u, APT.hasName, Literal(o["name"]))
                self.add(u, APT.mitreId, Literal(eid))
                self.report["mitre_mitigations"] += 1

        # Intrusion-sets (aktörler)
        for o in objs:
            if o["type"] == "intrusion-set" and active(o):
                eid = ext_id(o)
                if not eid:
                    continue
                u = APT[eid]
                self.stix2uri[o["id"]] = u
                self.gid2uri[eid] = u
                self.gid2name[eid] = o["name"]
                # sınıf sonra (classify) — şimdilik ThreatActor
                self.add(u, RDF.type, APT.ThreatActor)
                self.add(u, APT.hasName, Literal(o["name"]))
                self.add(u, APT.mitreId, Literal(eid))
                if o.get("description"):
                    self.add(u, APT.hasDescription, Literal(o["description"], lang="en"))
                for al in o.get("aliases", []):
                    if al != o["name"]:
                        self.actor_aliases[eid].add(al)
                    self.alias2gid[norm(al)].add(eid)
                self.alias2gid[norm(o["name"])].add(eid)
                self.report["mitre_groups"] += 1

        # Relationships
        for o in objs:
            if o["type"] != "relationship" or not active(o):
                continue
            rt = o.get("relationship_type")
            su = self.stix2uri.get(o.get("source_ref"))
            tu = self.stix2uri.get(o.get("target_ref"))
            if su is None or tu is None:
                continue
            src = by_id.get(o["source_ref"], {}).get("type")
            tgt = by_id.get(o["target_ref"], {}).get("type")
            if rt == "uses":
                if src == "intrusion-set" and tgt in ("attack-pattern", "malware", "tool"):
                    self.add(su, APT.uses, tu)
                elif src in ("malware", "tool") and tgt == "attack-pattern":
                    self.add(su, APT.implementsTechnique, tu)
            elif rt == "subtechnique-of" and src == "attack-pattern" and tgt == "attack-pattern":
                self.add(su, APT.subTechniqueOf, tu)
            elif rt == "mitigates" and src == "course-of-action" and tgt == "attack-pattern":
                self.add(su, APT.mitigates, tu)

    # ----------------------------------------------------------------- eşleştirme
    def match(self, names, link_gids):
        """(kind, gid, info) döndürür. info: eşleşmeyi sağlayan ipucu / adaylar."""
        for gd in link_gids:
            if gd in self.gid2uri:
                return ("gid", gd, gd)
        for nm in names:
            for gd in GID_RE.findall(nm):
                if gd in self.gid2uri:
                    return ("alias-gid", gd, nm)        # hangi alias G-ID içeriyordu
        hits = set()
        hit_via = {}
        for nm in names:
            for gd in self.alias2gid.get(norm(nm), set()):
                hits.add(gd)
                hit_via.setdefault(gd, nm)
        if len(hits) == 1:
            gd = next(iter(hits))
            return ("alias", gd, hit_via[gd])          # hangi alias eşleşti
        if len(hits) > 1:
            cand = "; ".join(f"{gd}({self.gid2name.get(gd,'?')})" for gd in sorted(hits))
            return ("ambiguous", None, cand)           # aday gruplar
        return ("none", None, "")

    def software_for(self, name):
        """ETDA tool adını MITRE software'e eşle; yoksa yeni Software bireyi yarat."""
        u = self.software_idx.get(norm(name))
        if u is not None:
            return u
        u = APT["sw_" + slug(name).lower()]
        if (u, RDF.type, APT.Software) not in self.g:
            self.add(u, RDF.type, APT.Software)
            self.add(u, APT.hasName, Literal(name.strip()))
        self.software_idx[norm(name)] = u
        return u

    def malpedia_family(self, fam):
        fid = fam.get("id") or fam.get("name")
        name = fam.get("name") or fid
        u = APT["fam_" + slug(fid).lower()]
        if (u, RDF.type, APT.Malware) not in self.g:
            self.add(u, RDF.type, APT.Malware)
            self.add(u, APT.hasName, Literal(name))
            self.add(u, APT.malpediaId, Literal(fid))
        return u

    # ----------------------------------------------------------------- ETDA
    def merge_etda(self, path):
        for v in json.load(open(path, encoding="utf-8"))["values"]:
            names = [n["name"] for n in v.get("names", []) if n.get("name")]
            links = [g for u in (v.get("mitre-attack") or []) for g in GID_RE.findall(u)]
            kind, gid, info = self.match(names, links)
            self.report["etda_" + kind] += 1
            self.audit.append({
                "source": "ETDA", "source_actor": v.get("actor", names[0] if names else ""),
                "method": kind, "mitre_gid": gid or "",
                "mitre_name": self.gid2name.get(gid, ""), "evidence": info,
            })
            if gid is None:
                continue
            u = self.gid2uri[gid]
            self.report["etda_merged"] += 1
            for nm in names:
                self.actor_aliases[gid].add(nm)
            for c in v.get("country", []) or []:
                self.add(u, APT.attributedTo, self.country(c))
            for s in v.get("observed-sectors", []) or []:
                self.add(u, APT.targets, self.sector(s))
            for c in v.get("observed-countries", []) or []:
                self.add(u, APT.targets, self.country(c))
            for t in v.get("tools", []) or []:
                self.add(u, APT.uses, self.software_for(t))
            for m in v.get("motivation", []) or []:
                self.add(u, APT.motivation, Literal(m))
                self.actor_motiv[gid].append(m)
            if v.get("sponsor"):
                self.add(u, APT.sponsor, Literal(v["sponsor"]))
                self.actor_sponsor[gid] = v["sponsor"]
            fs = first_seen_literal(v.get("first-seen"))
            if fs is not None:
                self.add(u, APT.firstSeenDate, fs)
            for i, op in enumerate(v.get("operations", []) or [], 1):
                act = (op.get("activity") or "").strip()
                if not act:
                    continue
                cu = APT[f"camp_{gid}_{i}"]
                self.add(cu, RDF.type, APT.Campaign)
                self.add(cu, APT.hasName, Literal(act.splitlines()[0][:120]))
                self.add(cu, APT.hasDescription, Literal(act[:1000]))
                d = first_seen_literal(op.get("date"))
                if d is not None:
                    self.add(cu, APT.firstSeenDate, d)
                self.add(u, APT.conductedCampaign, cu)
            if v.get("uuid"):
                self.add(u, APT.etdaId, Literal(v["uuid"]))

    # ----------------------------------------------------------------- Malpedia
    def merge_malpedia(self, path):
        for a in json.load(open(path, encoding="utf-8"))["actors"]:
            if a.get("error"):
                continue
            names = [a.get("common_name", "")] + a.get("aka", [])
            names = [n for n in names if n]
            kind, gid, info = self.match(names, [])
            self.report["malpedia_" + kind] += 1
            self.audit.append({
                "source": "Malpedia", "source_actor": a.get("common_name", ""),
                "method": kind, "mitre_gid": gid or "",
                "mitre_name": self.gid2name.get(gid, ""), "evidence": info,
            })
            if gid is None:
                continue
            u = self.gid2uri[gid]
            self.report["malpedia_merged"] += 1
            for nm in names:
                self.actor_aliases[gid].add(nm)
            if a.get("country"):
                self.add(u, APT.attributedTo, self.country(a["country"]))
            for fam in a.get("associated_families", []) or []:
                self.add(u, APT.uses, self.malpedia_family(fam))
            if a.get("slug"):
                self.add(u, APT.malpediaId, Literal(a["slug"]))
            # açıklama yedeği: MITRE'de yoksa
            if a.get("description") and (u, APT.hasDescription, None) not in self.g:
                self.add(u, APT.hasDescription, Literal(a["description"], lang="en"))

    # ----------------------------------------------------------------- final
    def finalize(self):
        # alias stringleri (hasName hariç) ekle
        for gid, names in self.actor_aliases.items():
            u = self.gid2uri[gid]
            primary = str(next(self.g.objects(u, APT.hasName)))
            seen = {norm(primary)}
            for nm in sorted(names):
                if norm(nm) in seen:
                    continue
                seen.add(norm(nm))
                self.add(u, APT.aliasName, Literal(nm))
        # aktör sınıflandırması (APTGroup / CybercrimeGroup / Hacktivist)
        for gid, u in self.gid2uri.items():
            mot = " ".join(self.actor_motiv.get(gid, [])).lower()
            spons = (self.actor_sponsor.get(gid, "") or "").lower()
            if "hacktivism" in mot or "ideolog" in mot or "doxing" in mot:
                cls = APT.Hacktivist
            elif "state" in spons or "espionage" in mot or "sabotage" in mot:
                cls = APT.APTGroup
            elif "financial" in mot or "crime" in mot:
                cls = APT.CybercrimeGroup
            else:
                cls = APT.APTGroup
            self.add(u, RDF.type, cls)
            self.report["class_" + str(cls).split("#")[1]] += 1


def main():
    ap = argparse.ArgumentParser(description="APTOnto instance builder")
    ap.add_argument("--mitre", default="MITRE/enterprise-attack.json")
    ap.add_argument("--etda", default="ETDA/Threat Group Card - All groups.json")
    ap.add_argument("--malpedia", default="malpedia_scraper/malpedia_scraper.json")
    ap.add_argument("-o", "--output", default="aptonto-instances.ttl")
    ap.add_argument("--report", default="match_report.json")
    ap.add_argument("--audit", default="match_audit.csv")
    args = ap.parse_args()

    b = Builder()
    print("MITRE yükleniyor...", file=sys.stderr)
    b.load_mitre(args.mitre)
    print("ETDA birleştiriliyor...", file=sys.stderr)
    b.merge_etda(args.etda)
    print("Malpedia birleştiriliyor...", file=sys.stderr)
    b.merge_malpedia(args.malpedia)
    b.finalize()

    b.g.serialize(destination=args.output, format="turtle")
    rep = dict(sorted(b.report.items()))
    rep["total_triples"] = len(b.g)
    json.dump(rep, open(args.report, "w", encoding="utf-8"), ensure_ascii=False, indent=2)

    # eşleşme denetim dosyası (CSV) — yanlış birleştirmeleri elle gözden geçirmek için
    import csv
    audit = sorted(b.audit, key=lambda r: (r["source"], r["method"], r["mitre_gid"]))
    with open(args.audit, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["source", "source_actor", "method",
                                          "mitre_gid", "mitre_name", "evidence"])
        w.writeheader()
        w.writerows(audit)
    print(f"Denetim: {args.audit}  ({len(audit)} satır)", file=sys.stderr)

    print(f"\nYazıldı: {args.output}  ({len(b.g)} triple)", file=sys.stderr)
    print(f"Rapor:   {args.report}", file=sys.stderr)
    for k, v in rep.items():
        print(f"  {k:24s} {v}", file=sys.stderr)


if __name__ == "__main__":
    main()
