#!/usr/bin/env python3
"""Malpedia aktör verisini REST API üzerinden indirir.

Çıktı, malpedia_scraper.py'nin ürettiği JSON ile aynı şemadadır; bu nedenle
build_instances.py --malpedia <çıktı> ile doğrudan kullanılabilir.

Kullanılan uç noktalar (kimlik doğrulama gerektirmez):
  GET https://malpedia.caad.fkie.fraunhofer.de/api/list/actors
  GET https://malpedia.caad.fkie.fraunhofer.de/api/get/actor/<slug>

API hız sınırı uygular (HTTP 429). Betik bu durumda bekleyip yeniden dener ve
her başarılı yanıtı --cache klasörüne yazar; kesilirse kaldığı yerden devam eder.

Kullanım:
  python3 malpedia_api.py -o malpedia_api.json            # tüm aktörler
  python3 malpedia_api.py --slugs malpedia_scraper.json   # yalnızca bu dosyadaki aktörler
"""
import argparse
import datetime as dt
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = "https://malpedia.caad.fkie.fraunhofer.de"
UA = {"User-Agent": "APTOnto-research-script/1.0"}


def get(path, max_wait_retries=30):
    for attempt in range(max_wait_retries):
        try:
            req = urllib.request.Request(BASE + path, headers=UA)
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code == 429:                       # hız sınırı: bekle ve yeniden dene
                wait = int(e.headers.get("Retry-After") or 60)
                print(f"429 – {wait} sn bekleniyor ({path})", flush=True)
                time.sleep(wait)
                continue
            if e.code == 404:
                return {"__error__": "404"}
            time.sleep(10)
        except Exception:  # geçici ağ hatası
            time.sleep(10)
    return {"__error__": "yeniden deneme sınırı aşıldı"}


def to_record(slug, d):
    if "__error__" in d:
        return {"slug": slug, "error": d["__error__"]}
    meta = d.get("meta") or {}
    fams = sorted((d.get("families") or {}).keys())
    cc = (meta.get("country") or "").lower() or None
    return {
        "slug": slug,
        "common_name": d.get("value", ""),
        "country_code": cc,
        "aka": list(meta.get("synonyms") or []),
        "description": (d.get("description") or "").strip(),
        "associated_families": [{"id": f, "name": f} for f in fams],
        "url": f"{BASE}/actor/{slug}",
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-o", "--output", default="malpedia_api.json")
    ap.add_argument("--slugs", help="slug listesini bu malpedia_scraper.json dosyasından al")
    ap.add_argument("--cache", default="malpedia_api_cache", help="ham API yanıtlarının saklanacağı klasör")
    ap.add_argument("--delay", type=float, default=1.0, help="istekler arası bekleme (sn)")
    a = ap.parse_args()
    os.makedirs(a.cache, exist_ok=True)
    if a.slugs:
        slugs = [r["slug"] for r in json.load(open(a.slugs, encoding="utf-8"))["actors"]]
    else:
        slugs = get("/api/list/actors")
    actors = []
    for i, s in enumerate(slugs, 1):
        cp = os.path.join(a.cache, urllib.parse.quote(s, safe="") + ".json")
        if os.path.exists(cp):
            d = json.load(open(cp, encoding="utf-8"))
        else:
            d = get("/api/get/actor/" + urllib.parse.quote(urllib.parse.unquote(s), safe=""))
            if "__error__" not in d:
                json.dump(d, open(cp, "w", encoding="utf-8"), ensure_ascii=False)
            time.sleep(a.delay)
        actors.append(to_record(s, d))
        if i % 100 == 0:
            print(f"{i}/{len(slugs)}", flush=True)
    out = {
        "source": "Malpedia (Fraunhofer FKIE) REST API",
        "source_url": BASE + "/api",
        "license": "See https://malpedia.caad.fkie.fraunhofer.de/usage/tos",
        "fetched_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "actor_count": len(actors),
        "actors": actors,
    }
    json.dump(out, open(a.output, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print("yazıldı:", a.output, "aktör:", len(actors), "hata:", sum(1 for x in actors if x.get("error")))


if __name__ == "__main__":
    main()
