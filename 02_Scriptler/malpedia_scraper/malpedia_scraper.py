#!/usr/bin/env python3
"""
Malpedia Threat-Actor Scraper
=============================

Malpedia (Fraunhofer FKIE) aktör sayfalarından APTOnto ontolojisi için veri çeker.

Her aktör için toplanan alanlar:
  - common_name          : sayfa başlığı (h2)
  - country_code/country : başlıktaki bayrak (flag-icon-XX)  -> attributedTo
  - aka                  : "aka:" satırındaki synonym listesi  -> hasAlias
  - description          : açıklama paragrafı                  -> hasDescription
  - associated_families  : "Associated Families" badge'leri    -> uses (Software/Malware)

NOT: Aktör LİSTE sayfası (/actors) JavaScript ile render edilir, bu yüzden slug
listesi API'den (/api/get/actors) alınır. Aktör DETAY sayfaları (/actor/<slug>)
ise server-rendered HTML'dir ve doğrudan parse edilebilir.

Çıktı: tek birleşik JSON dosyası (varsayılan: malpedia_actors.json)

Kullanım:
  pip install requests beautifulsoup4
  python3 malpedia_scraper.py                 # tüm aktörler
  python3 malpedia_scraper.py --limit 10      # ilk 10 (test)
  python3 malpedia_scraper.py --delay 1.0     # istekler arası bekleme (sn)
  python3 malpedia_scraper.py -o cikti.json   # çıktı dosyası
"""

import argparse
import json
import re
import sys
import time
from datetime import datetime, timezone

from urllib.parse import quote

import requests
from bs4 import BeautifulSoup

BASE = "https://malpedia.caad.fkie.fraunhofer.de"
ACTORS_API = f"{BASE}/api/get/actors"
ACTOR_PAGE = f"{BASE}/actor/{{slug}}"
HEADERS = {
    "User-Agent": "APTOnto-Research-Scraper/1.0 (academic Semantic Web project)"
}

# ISO 3166-1 alpha-2 -> ülke adı (Malpedia bayrak kodları için; eksikse kod döner)
COUNTRY_NAMES = {
    "ae": "United Arab Emirates", "ar": "Argentina", "br": "Brazil", "by": "Belarus",
    "ca": "Canada", "cn": "China", "co": "Colombia", "cz": "Czechia", "de": "Germany",
    "eg": "Egypt", "es": "Spain", "fr": "France", "gb": "United Kingdom", "ge": "Georgia",
    "in": "India", "ir": "Iran", "iq": "Iraq", "il": "Israel", "it": "Italy",
    "jp": "Japan", "kp": "North Korea", "kr": "South Korea", "lb": "Lebanon",
    "ly": "Libya", "mx": "Mexico", "my": "Malaysia", "ng": "Nigeria", "nl": "Netherlands",
    "kz": "Kazakhstan", "pk": "Pakistan", "ps": "Palestine", "ro": "Romania",
    "ru": "Russia", "sa": "Saudi Arabia", "sd": "Sudan", "se": "Sweden", "sy": "Syria",
    "th": "Thailand", "tr": "Turkey", "tw": "Taiwan", "ua": "Ukraine", "us": "United States",
    "uz": "Uzbekistan", "vn": "Vietnam",
}


def get_actor_slugs(session):
    """Malpedia API'sinden tüm aktör slug'larını al."""
    r = session.get(ACTORS_API, timeout=120)
    r.raise_for_status()
    data = r.json()
    # API genelde slug -> {meta...} sözlüğü ya da slug listesi döndürür; ikisini de destekle.
    if isinstance(data, dict):
        slugs = list(data.keys())
    elif isinstance(data, list):
        slugs = []
        for item in data:
            if isinstance(item, str):
                slugs.append(item)
            elif isinstance(item, dict):
                slug = item.get("slug") or item.get("common_name") or item.get("name")
                if slug:
                    slugs.append(slug)
    else:
        raise ValueError(f"Beklenmeyen API yanıtı tipi: {type(data)}")
    slugs = [s.strip() for s in slugs if s and s.strip()]
    return sorted(set(slugs))


def _extract_country(h2):
    """h2 içindeki flag-icon span'inden ülke kodunu çıkar."""
    flag = h2.select_one("span.flag-icon")
    if not flag:
        return None, None
    for cls in flag.get("class", []):
        m = re.fullmatch(r"flag-icon-([a-z]{2})", cls)
        if m:
            code = m.group(1)
            return code, COUNTRY_NAMES.get(code, code.upper())
    return None, None


def _extract_common_name(h2):
    """h2 metninden 'common name' çıkar ('(Back to overview)' linkini temizle)."""
    h2c = BeautifulSoup(str(h2), "html.parser").h2
    # bayrak span'ini ve geri-dönüş linkini at
    for sp in h2c.select("span"):
        sp.decompose()
    name = h2c.get_text(" ", strip=True)
    name = name.replace("(Back to overview)", "").replace("\xa0", " ")
    return re.sub(r"\s+", " ", name).strip()


def _extract_aka(content_div):
    """h2'den sonraki ilk 'aka:' div'inden synonym listesini çıkar."""
    h2 = content_div.find("h2")
    if not h2:
        return []
    for div in h2.find_all_next("div"):
        text = div.get_text(" ", strip=True)
        if text.lower().startswith("aka:"):
            text = text[4:]  # "aka:" önekini at
            parts = [p.strip() for p in text.split(",")]
            return [p for p in parts if p]
    return []


def _extract_description(content_div):
    """aka div'i ile ilk h5 arasındaki <p> paragraflarını birleştir."""
    h2 = content_div.find("h2")
    if not h2:
        return ""
    paras = []
    for el in h2.find_all_next():
        if el.name == "h5":          # 'Associated Families' / 'References' başlığına ulaştık
            break
        if el.name == "p":
            t = el.get_text(" ", strip=True)
            if t:
                paras.append(t)
    return re.sub(r"\s+", " ", " ".join(paras)).strip()


def _extract_families(content_div):
    """'Associated Families' başlığından sonraki badge'leri çıkar."""
    families = []
    target_h5 = None
    for h5 in content_div.find_all("h5"):
        if "associated families" in h5.get_text(strip=True).lower():
            target_h5 = h5
            break
    if not target_h5:
        return families
    fam_div = target_h5.find_next("div")
    if not fam_div:
        return families
    for span in fam_div.select("span.badge-custom"):
        name = span.get_text(strip=True)
        href = span.get("data-href", "")
        fam_id = href.split("/details/")[-1] if "/details/" in href else name
        if name:
            families.append({"id": fam_id, "name": name})
    return families


def parse_actor_html(html, slug):
    """Bir aktör detay sayfası HTML'ini parse edip dict döndür."""
    soup = BeautifulSoup(html, "html.parser")
    # ana içerik bloğu: h2'yi barındıran col-xl-12
    content_div = None
    for div in soup.select("div.col-xl-12"):
        if div.find("h2"):
            content_div = div
            break
    if content_div is None:
        content_div = soup

    h2 = content_div.find("h2")
    country_code, country = _extract_country(h2) if h2 else (None, None)
    return {
        "slug": slug,
        "common_name": _extract_common_name(h2) if h2 else slug,
        "country_code": country_code,
        "country": country,
        "aka": _extract_aka(content_div),
        "description": _extract_description(content_div),
        "associated_families": _extract_families(content_div),
        "url": ACTOR_PAGE.format(slug=quote(slug)),
    }


def fetch_actor(session, slug, url=None, retries=3):
    """Aktör detay sayfasını çek (basit retry ile).

    url verilmezse slug'dan oluşturulur; index dosyasından gelen hazır
    (zaten encode'lu) URL'ler doğrudan kullanılabilir.
    """
    if url is None:
        url = ACTOR_PAGE.format(slug=quote(slug))
    for attempt in range(1, retries + 1):
        try:
            r = session.get(url, timeout=60)
            r.raise_for_status()
            rec = parse_actor_html(r.text, slug)
            rec["url"] = r.url  # redirect sonrası kanonik URL (ör. .../actor/313_team)
            return rec
        except Exception as e:
            if attempt == retries:
                return {"slug": slug, "url": url, "error": str(e)}
            time.sleep(2 * attempt)


def load_index(path):
    """Index JSON'dan (common_name, url, slug) kayıtlarını oku.

    Desteklenen biçimler:
      - {"actors": [{"common_name","url","slug"}, ...]}
      - bare list: [{"url"/"slug"...}, ...]
      - bare list of URL/slug stringleri
    """
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    items = data.get("actors", data) if isinstance(data, dict) else data
    entries = []
    for it in items:
        if isinstance(it, str):
            if it.startswith("http"):
                url = it
                slug = it.rstrip("/").split("/actor/")[-1]
            else:
                slug = it.strip()
                url = ACTOR_PAGE.format(slug=quote(slug))
            entries.append({"slug": slug, "url": url, "common_name": slug})
            continue
        url = it.get("url")
        slug = it.get("slug")
        if not slug and url:
            slug = url.rstrip("/").split("/actor/")[-1]
        if not url and slug:
            url = ACTOR_PAGE.format(slug=quote(slug))
        if url:
            entries.append({
                "slug": slug or url,
                "url": url,
                "common_name": it.get("common_name", slug or ""),
            })
    return entries


def main():
    ap = argparse.ArgumentParser(description="Malpedia threat-actor scraper")
    ap.add_argument("-o", "--output", default="malpedia_scraper.json")
    ap.add_argument("-i", "--input", default=None,
                    help="malpedia_list_to_index.py ile üretilmiş index JSON "
                         "(verilirse API yerine bu dosyadaki linkler taranır)")
    ap.add_argument("--limit", type=int, default=None, help="sadece ilk N aktör (test)")
    ap.add_argument("--delay", type=float, default=0.7, help="istekler arası bekleme (sn)")
    args = ap.parse_args()

    session = requests.Session()
    session.headers.update(HEADERS)

    if args.input:
        print(f"Index dosyasından okunuyor: {args.input}", file=sys.stderr)
        entries = load_index(args.input)
    else:
        print("Aktör listesi alınıyor (/api/get/actors)...", file=sys.stderr)
        entries = [{"slug": s, "url": None} for s in get_actor_slugs(session)]

    if args.limit:
        entries = entries[: args.limit]
    total = len(entries)
    print(f"{total} aktör işlenecek.", file=sys.stderr)

    actors = []
    errors = 0
    for i, e in enumerate(entries, 1):
        rec = fetch_actor(session, e["slug"], url=e.get("url"))
        if rec.get("error"):
            errors += 1
        actors.append(rec)
        if i % 25 == 0 or i == total:
            print(f"  [{i}/{total}] işlendi (hata: {errors})", file=sys.stderr)
        # periyodik checkpoint (uzun taramada veri kaybını önler)
        if i % 100 == 0:
            _dump(args.output, actors, total)
        time.sleep(args.delay)

    _dump(args.output, actors, total)
    print(f"Tamamlandı: {len(actors)} aktör -> {args.output} (hata: {errors})", file=sys.stderr)


def _dump(path, actors, total):
    payload = {
        "source": "Malpedia (Fraunhofer FKIE)",
        "source_url": BASE + "/actors",
        "license": "see https://malpedia.caad.fkie.fraunhofer.de/usage/tos",
        "scraped_at": datetime.now(timezone.utc).isoformat(),
        "actor_count": len(actors),
        "expected_total": total,
        "actors": actors,
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()
