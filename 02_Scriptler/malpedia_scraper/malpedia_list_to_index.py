#!/usr/bin/env python3
"""
Malpedia Aktör Listesi -> Index JSON
====================================

Malpedia /actors sayfası JavaScript ile render edildiği için doğrudan
fetch edilemez. Bu script, tarayıcıda açıp KAYDETTİĞİN /actors sayfasının
HTML'ini girdi olarak alır ve her aktör için:

  - common_name : grup adı
  - url         : aktör detay sayfasının linki
  - slug        : URL'deki aktör kısa adı

içeren tek bir index JSON dosyası üretir. Bu dosya daha sonra
malpedia_scraper.py'ye `--input` olarak verilir.

Kullanım:
  1) https://malpedia.caad.fkie.fraunhofer.de/actors sayfasını tarayıcıda aç
  2) Sayfayı kaydet (Ctrl+S) -> actors.html
  3) python3 malpedia_list_to_index.py actors.html -o malpedia_actors_index.json
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from urllib.parse import urljoin

from bs4 import BeautifulSoup

BASE = "https://malpedia.caad.fkie.fraunhofer.de"


def parse_list_html(html):
    """Liste sayfası HTML'inden aktör (common_name, url, slug) kayıtlarını çıkar."""
    soup = BeautifulSoup(html, "html.parser")
    actors = []
    seen = set()
    for tr in soup.select("tr.clickable-row"):
        href = tr.get("data-href")
        if not href or not href.startswith("/actor/"):
            continue
        name_td = tr.select_one("td.common_name")
        common_name = name_td.get_text(strip=True) if name_td else ""
        url = urljoin(BASE, href)            # /actor/... -> tam URL (zaten encode'lu)
        slug = href[len("/actor/"):]         # data-href'teki ham slug
        if url in seen:
            continue
        seen.add(url)
        actors.append({
            "common_name": common_name,
            "url": url,
            "slug": slug,
        })
    return actors


def main():
    ap = argparse.ArgumentParser(description="Malpedia actor list HTML -> index JSON")
    ap.add_argument("html_file", help="kaydedilmiş /actors sayfasının HTML dosyası")
    ap.add_argument("-o", "--output", default="malpedia_actors_index.json")
    args = ap.parse_args()

    with open(args.html_file, encoding="utf-8") as f:
        html = f.read()

    actors = parse_list_html(html)
    if not actors:
        print("UYARI: hiç aktör satırı bulunamadı. Doğru sayfayı mı kaydettin?",
              file=sys.stderr)

    payload = {
        "source": "Malpedia (Fraunhofer FKIE) - actors list",
        "source_url": BASE + "/actors",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "actor_count": len(actors),
        "actors": actors,
    }
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    print(f"{len(actors)} aktör -> {args.output}", file=sys.stderr)


if __name__ == "__main__":
    main()
