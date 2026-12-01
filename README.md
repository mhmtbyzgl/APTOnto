# APTOnto — APT Threat Actor Profiling Ontology (Teslim Paketi)

Semantic Web dönem projesi. MITRE ATT&CK gruplarını, ETDA (ThaiCERT Threat Group Cards)
ve Malpedia (Fraunhofer FKIE) verisiyle zenginleştiren bir OWL ontolojisi ve onu
besleyen veri hattı.

## Klasör Yapısı

```
01_Ontoloji/
    aptonto.ttl            → Şema (TBox): sınıflar, property'ler, aksiyomlar
    aptonto-instances.ttl  → Veri (ABox): MITRE+ETDA+Malpedia bireyleri (~46K triple)
    aptonto-full.ttl       → Şema + veri birleşik (PROTÉGÉ'DE BUNU AÇ)

02_Scriptler/
    build_instances.py     → 3 kaynağı birleştirip aptonto-instances.ttl üretir
    run_sparql.py          → 20 CQ'yu çalıştırır + sonuç dosyası yazar
    requirements.txt       → pip bağımlılıkları (rdflib, requests, beautifulsoup4)
    malpedia_scraper/
        malpedia_list_to_index.py → /actors HTML'inden ad+link index'i çıkarır
        malpedia_scraper.py       → index'teki linklerden aka/desc/aile çeker
        malpedia_actors_index.json→ Malpedia aktör listesi (1010)
        malpedia_scraper.json     → Malpedia'dan çekilen veri

03_Dokumanlar/
    APTOnto_Proje_Plani.md             → Proje planı, CQ'lar, metodoloji
    APTOnto_Schema_Dokumantasyonu.md   → Sınıf/property tek tek tanımlar
    APTOnto_Entegrasyon_Dokumantasyonu.md → 3 kaynak entegrasyonu + eşleştirme
    APTOnto_SPARQL_Sorgulari.md        → 20 competency question SPARQL sorgusu
    APTOnto_SPARQL_Sonuclari.md        → Sorguların tam sonuç tabloları
    APTOnto_Evaluation_Raporu.md       → Consistency + CQ coverage + OOPS! + OntoMetrics

04_Raporlar/
    match_report.json   → Eşleştirme istatistikleri (kaç kayıt nasıl eşleşti)
    match_audit.csv     → Her eşleşmenin denetim kaydı (manuel doğrulama için)
    eslestirme_dogrulama.xlsx → 140 kayıtlık elle doğrulama tablosu

05_Kaynak_Veri/
    MITRE/enterprise-attack.json          → MITRE ATT&CK STIX (omurga)
    ETDA/Threat Group Card - All groups.json → ETDA 503 aktör
    Malpedia/malpedia_scraper.json            → Malpedia'dan scrape edilen veri (1010 aktör)
    Malpedia/malpedia_actors_index.json       → Malpedia aktör listesi (ad + link)
```

## Hızlı Başlangıç

**Protégé'de görüntüleme:**
1. `01_Ontoloji/aptonto-full.ttl`'i aç.
2. `Reasoner → HermiT → Start reasoner`.

**SPARQL sorgularını çalıştırma (Protégé'siz):**
```
pip install -r 02_Scriptler/requirements.txt
python3 02_Scriptler/run_sparql.py --ttl 01_Ontoloji/aptonto-full.ttl --md 03_Dokumanlar/APTOnto_SPARQL_Sorgulari.md
```

## Veriyi Yeniden Üretme

MITRE ATT&CK STIX dosyası boyutu nedeniyle (≈51 MB) depoya eklenmemiştir. Çalışmada **ATT&CK Enterprise v19.1** kullanılmıştır:

```
mkdir -p 05_Kaynak_Veri/MITRE
curl -L -o 05_Kaynak_Veri/MITRE/enterprise-attack.json \
  https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-19.1.json

pip install -r 02_Scriptler/requirements.txt
python3 02_Scriptler/build_instances.py \
    --mitre    "05_Kaynak_Veri/MITRE/enterprise-attack.json" \
    --etda     "05_Kaynak_Veri/ETDA/Threat Group Card - All groups.json" \
    --malpedia "05_Kaynak_Veri/Malpedia/malpedia_scraper.json" \
    -o 01_Ontoloji/aptonto-instances.ttl \
    --report 04_Raporlar/match_report.json --audit 04_Raporlar/match_audit.csv
```

## Veri Kaynakları ve Lisanslar

| Kaynak | Sürüm / tarih | Lisans / koşullar |
|---|---|---|
| MITRE ATT&CK Enterprise | v19.1 (12.05.2026) | MITRE ATT&CK Terms of Use — © The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. |
| ETDA (ThaiCERT) Threat Group Cards | son güncelleme 16.08.2025 | CC BY-NC-SA 4.0 |
| Malpedia (Fraunhofer FKIE) | 19.06.2026'da çekildi | CC BY-NC-SA 3.0 (https://malpedia.caad.fkie.fraunhofer.de/usage/tos) |

ETDA ve Malpedia verilerinden türetilen dosyalar (`aptonto-instances.ttl`, `aptonto-full.ttl`, `04_Raporlar/`) bu kaynakların ticari olmayan kullanım ve aynı lisansla paylaşım koşullarına tabidir.

## Eşleştirme Doğrulaması

`04_Raporlar/eslestirme_dogrulama.xlsx`, `match_audit.csv`'deki 1.513 kayıttan tabakalı rastgele seçilen 140 kaydın elle doğrulamasını içerir (seed = 42):

- **İlk 50 kayıt:** 15 kimlik, 15 takma ad, 6 belirsiz (tamamı), 14 eşleşmeyen. Birinci yazar MITRE ATT&CK grup sayfalarından etiketledi.
- **Ek 90 kayıt (Aralık 2026):** aynı üreteç sürdürülerek kalan kayıtlardan 15 kimlik, 15 takma ad, 60 eşleşmeyen. Etiketler ATT&CK v19.1 STIX verisindeki ad, takma ad ve açıklamalar ile kaynak kaydın açıklaması taranarak çıkarıldı ve birinci yazar tarafından gözden geçirildi. Her kararın gerekçesi `Not` sütunundadır.

Ek örneklem `02_Scriptler/ek_orneklem.py` ile yeniden üretilebilir (`05_Kaynak_Veri/MITRE/enterprise-attack.json` gerekir). Katman bazında %95 Clopper–Pearson aralıkları `Sonuç` sayfasında hesaplanır.

## Malpedia Verisini REST API ile İndirme

Çalışmadaki Malpedia verisi 19.06.2026'da web sayfalarından toplanmıştır (`malpedia_scraper/`). Aynı alanlar kimlik doğrulama gerektirmeyen REST API ile de alınabilir; çıktı `build_instances.py --malpedia` ile doğrudan kullanılabilir:

```
python3 02_Scriptler/malpedia_scraper/malpedia_api.py \
    --slugs 05_Kaynak_Veri/Malpedia/malpedia_scraper.json \
    -o malpedia_api.json --cache malpedia_api_cache
```

API hız sınırı (HTTP 429) uygular; betik bekleyip yeniden dener ve kesilirse önbellekten devam eder.
30.11.2026'da indirilen veri `05_Kaynak_Veri/Malpedia/malpedia_api_2026-11-30.json` dosyasındadır.

`02_Scriptler/compare_malpedia.py` iki yolu alan ve eşleştirme kararı düzeyinde karşılaştırır (`04_Raporlar/malpedia_api_karsilastirma.json`): 1.010 aktörün 1.005'inde (%99,5) eşleştirme kararı aynıdır.

## Bilinen Sorun: Birden Fazla G-ID İçeren Eş Anlamlı Listeleri

Gömülü kimlik kuralı, eş anlamlılar listesinde birden fazla MITRE kimliği bulunan kayıtlarda listede ilk karşılaştığı kimliği seçer. Bu durum 7 Malpedia kaydından 6'sını (APT17, APT19, APT41, DragonOK, FIN7, Naikon) kaydın birincil adının gösterdiği gruptan farklı bir gruba bağlamıştır. `02_Scriptler/coklu_gid_etki.py`, birincil adı esas alan düzeltilmiş kuralın etkisini ölçer (`04_Raporlar/coklu_gid_etki.json`): zenginleşen grup 164 → 165, köken ülke atfı 151 → 152, StateSponsoredAPT 129 → 130. Depodaki ontoloji dosyaları ve bölümdeki değerler yayımlanan (düzeltilmemiş) bütünleştirmeye aittir.
