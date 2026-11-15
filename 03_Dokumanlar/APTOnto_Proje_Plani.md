# APTOnto: APT Threat Actor Profiling Ontology

**Semantic Web Dönem Projesi — Detaylı Plan**

Tarih: 26 Mayıs 2026
Domain: Cyber Threat Intelligence (CTI) — APT Attribution & Profiling
Veri kaynakları: MITRE ATT&CK v11 + SAG (STIX Attribution Graph) enrichment

---

## 1. Proje Özeti

APT (Advanced Persistent Threat) gruplarını **teknik DNA'ları** (kullandıkları teknikler, malware, araçlar) ve **attribution boyutu** (köken ülke, hedef sektör/coğrafya) açısından modelleyen bir OWL ontolojisi tasarlamak ve mevcut MITRE ATT&CK + SAG verisiyle popüle ederek SPARQL ile sorgulanabilir bir bilgi grafı (Knowledge Graph) üretmek.

**Akademik değer:** Sıfırdan tasarım değil — STIX 2.1 endüstri standardına ve MITRE ATT&CK gold standard'ına dayalı bir modelleme. Ground truth'a karşı **ölçülebilir validasyon** (coverage analizi, competency question testleri) sunulacak.

**Çıktılar:**
1. `aptonto.owl` — Protégé ile düzenlenebilir OWL ontolojisi
2. `aptonto-instances.ttl` — MITRE + SAG'den dönüştürülmüş RDF instance verisi
3. SPARQL sorgu seti (20 competency question için)
4. Evaluation raporu (CQ coverage + OOPS! + reasoner sonuçları)

---

## 2. Domain Gerekçesi

**Neden CTI / APT Attribution?**
- Doğal olarak **bağlantılı veri** (linked data): APT → teknik → malware → CVE → kampanya → hedef
- Hazır benchmark veri kaynakları zengin (MITRE, SAG, STIX standardı)
- Akademik kabul yüksek (peer-reviewed ontolojiler: UCO, STIX, CTIM)
- Reasoning için zengin örnekler (transitive subtechniqueOf, symmetric hasAlias, vb.)
- Kullanıcının mevcut çalışma alanıyla (Siber güvenlik) örtüşüyor

**Neden mevcut dataset üzerinden gidiyoruz?**
- Akademik savunulabilirlik: "Ben ontolojimi tasarladım VE benchmark'ta %X başarı elde ettim"
- "Sıfırdan ontoloji" boş laf riskini ortadan kaldırıyor
- Ölçülebilir metrikler (coverage, precision/recall) sunuyor

---

## 3. Veri Kaynakları (Mevcut Durum)

### 3.1 MITRE ATT&CK v11 (`enterprise-attack-11.1.json`, 35 MB)
| STIX obje tipi | Sayı | Ontoloji karşılığı |
|---|---|---|
| intrusion-set | 140 | `:ThreatActor` (APT grupları) |
| attack-pattern | 719 | `:Technique` |
| malware | 508 | `:Malware` |
| tool | 79 | `:Tool` |
| course-of-action | 284 | `:Mitigation` |
| x-mitre-tactic | 14 | `:Tactic` (Kill Chain) |
| relationship | 15,777 | Object properties |

**Relationship dağılımı:**
- 11,805 `uses` (malware/group → technique, group → tool)
- 1,782 `detects` (data-component → technique)
- 1,660 `mitigates` (course-of-action → technique)
- 388 `subtechnique-of` (technique → technique) — **transitive reasoning örneği**

### 3.2 SAG Enrichment (`SAG/enterprise-attack-enrich.json`)
**Attribution boyutunu ekliyor:**
- 20 standalone APT grubu (FIN7, APT38, APT41, TA505, Wizard Spider vb.)
- 50 sektör identity (banking, healthcare, energy, government, defense...)
- 567 ilişki:
  - 476 `targets` → grubun hedeflediği sektör/coğrafya
  - 71 `originates-from` → grubun köken ülkesi (Iran, North Korea, Russia, Pakistan...)
  - 20 `derived-from` → grup alias linking

**Bu kombinasyon ne sunar?**

> "APT38'in Kuzey Kore kökenli olduğunu, finans sektörünü hedef aldığını VE T1059 (Command-Line Interface) tekniğini kullandığını AYNI SPARQL sorgusunda gösterebilirsin."

---

## 4. Ontoloji Tasarımı

### 4.1 Namespace
```
@prefix apt:    <http://www.semanticweb.org/aptonto#> .
@prefix attack: <http://attack.mitre.org/ns#> .
@prefix stix:   <http://docs.oasis-open.org/cti/ns/stix#> .
@prefix rdf:    <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
@prefix rdfs:   <http://www.w3.org/2000/01/rdf-schema#> .
@prefix owl:    <http://www.w3.org/2002/07/owl#> .
@prefix xsd:    <http://www.w3.org/2001/XMLSchema#> .
```

### 4.2 Sınıf Hiyerarşisi (Class Hierarchy)

```
owl:Thing
├── apt:ThreatActor
│   ├── apt:APTGroup           (state-sponsored)
│   ├── apt:CybercrimeGroup    (financially motivated, ör. FIN7)
│   └── apt:Hacktivist
├── apt:Tactic                 (14 MITRE tactic — Kill Chain aşamaları)
├── apt:Technique
│   └── apt:SubTechnique        (Technique alt sınıfı)
├── apt:Software
│   ├── apt:Malware
│   │   ├── apt:RAT
│   │   ├── apt:Ransomware
│   │   ├── apt:Backdoor
│   │   └── apt:Wiper
│   └── apt:Tool                (legitimate, ör. PsExec, Mimikatz)
├── apt:Campaign
├── apt:Mitigation
├── apt:Target
│   ├── apt:Sector              (finance, healthcare, energy...)
│   └── apt:Country             (köken veya hedef ülke)
└── apt:Vulnerability          (CVE — future work)
```

### 4.3 Object Properties (İlişkiler)

| Property | Domain → Range | Karakteristik |
|---|---|---|
| `apt:uses` | ThreatActor → Technique \| Software | — |
| `apt:usedBy` | Software \| Technique → ThreatActor | inverse of `uses` |
| `apt:implementsTechnique` | Software → Technique | — |
| `apt:partOfTactic` | Technique → Tactic | — |
| `apt:subTechniqueOf` | SubTechnique → Technique | **transitive** |
| `apt:hasAlias` | ThreatActor → ThreatActor | **symmetric** |
| `apt:attributedTo` | ThreatActor → Country | — |
| `apt:targets` | ThreatActor → Target | — |
| `apt:conductedCampaign` | ThreatActor → Campaign | — |
| `apt:mitigates` | Mitigation → Technique | — |
| `apt:detects` | DataComponent → Technique | — |
| `apt:collaboratesWith` | ThreatActor → ThreatActor | **symmetric** |

### 4.4 Data Properties

| Property | Range |
|---|---|
| `apt:hasName` | xsd:string |
| `apt:hasDescription` | xsd:string |
| `apt:firstSeenDate` | xsd:date |
| `apt:lastActiveDate` | xsd:date |
| `apt:mitreId` | xsd:string (ör. "G0007", "T1059") |
| `apt:sophisticationLevel` | xsd:string (low/medium/high) |
| `apt:resourceLevel` | xsd:string |

### 4.5 OWL Reasoning Örnekleri

1. **Transitive:** `apt:subTechniqueOf`
   ```
   :T1059.001 apt:subTechniqueOf :T1059 .
   :T1059 apt:partOfTactic :Execution .
   ⇒ Reasoner :T1059.001'in Execution tactic'inde olduğunu çıkarır
   ```

2. **Symmetric:** `apt:hasAlias`
   ```
   :APT28 apt:hasAlias :FancyBear .
   ⇒ :FancyBear apt:hasAlias :APT28 (otomatik)
   ```

3. **Inverse:** `apt:uses ↔ apt:usedBy`

4. **Class Restriction:**
   ```
   StateSponsoredAPT ≡ APTGroup ⊓ ∃attributedTo.Country
   ```
   Bir APT grubunun ülke attribution'ı varsa, otomatik olarak "state-sponsored" kategorisine girer.

5. **Disjoint Classes:**
   ```
   APTGroup ⊓ Hacktivist ≡ ∅
   ```

---

## 5. Competency Questions (CQ) — Ontolojinin Test Soruları

Bu sorular ontolojinin neyi cevaplaması gerektiğinin **resmi tanımı**dır. Evaluation aşamasında her birinin SPARQL ile cevaplanıp cevaplanamadığı test edilecek.

### CQ Kategorileri

**Kategori A: Temel Sorgular (Basic Retrieval)**
1. CQ1: APT28'in kullandığı tüm teknikler hangileridir?
2. CQ2: APT28'in tüm alias'ları nelerdir?
3. CQ3: APT28 hangi sektörleri hedef almıştır?
4. CQ4: APT28 hangi ülke kökenlidir?

**Kategori B: Attribution Sorguları**
5. CQ5: Kuzey Kore kökenli tüm APT grupları hangileri?
6. CQ6: Rusya kökenli APT'lerin ortak teknikleri nelerdir?
7. CQ7: Finans sektörünü hedef alan APT'ler ve ortak TTP'leri?
8. CQ8: Sağlık sektörüne yönelik en aktif APT'ler kimlerdir?

**Kategori C: TTP Analizi**
9. CQ9: Mimikatz aracını kullanan tüm APT grupları kimlerdir?
10. CQ10: Lateral Movement tactic'i altındaki teknikleri kullanan gruplar hangileri?
11. CQ11: Hangi mitigation, en çok teknik için savunma sağlıyor?
12. CQ12: Ransomware kategorisindeki tüm malware'ler ve hangi grup tarafından kullanıldığı?

**Kategori D: Reasoning Sorguları (OWL inference gerektirir)**
13. CQ13 (transitive): T1059.001 hangi tactic'e aittir? (subtechniqueOf chain)
14. CQ14 (symmetric): "Fancy Bear" diye geçen rapordaki grup, MITRE'da hangi G-ID ile bilinir?
15. CQ15 (class restriction): State-sponsored APT'leri otomatik kategorize et.
16. CQ16 (inverse): T1003 tekniği hangi gruplar tarafından kullanılıyor?

**Kategori E: Karşılaştırmalı Analiz**
17. CQ17: APT28 ve APT29 ortak hangi teknikleri kullanıyor?
18. CQ18: Aynı ülkeden olup farklı sektörleri hedef alan APT'ler?
19. CQ19: Hem ransomware hem RAT kullanan gruplar?
20. CQ20: En çok teknik kullanan top 10 APT grubu?

---

## 6. Örnek SPARQL Sorguları

### CQ1: APT28'in kullandığı teknikler
```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>

SELECT ?techName ?techId WHERE {
  ?actor a apt:APTGroup ;
         apt:hasName "APT28" ;
         apt:uses ?tech .
  ?tech a apt:Technique ;
        apt:hasName ?techName ;
        apt:mitreId ?techId .
}
ORDER BY ?techId
```

### CQ7: Finans sektörünü hedef alan APT'lerin ortak TTP'leri
```sparql
SELECT ?tech ?techName (COUNT(?actor) AS ?howManyGroups) WHERE {
  ?actor a apt:APTGroup ;
         apt:targets ?finance ;
         apt:uses ?tech .
  ?finance apt:hasName ?sectorName .
  FILTER (CONTAINS(LCASE(?sectorName), "financial") ||
          CONTAINS(LCASE(?sectorName), "banking"))
  ?tech apt:hasName ?techName .
}
GROUP BY ?tech ?techName
HAVING (COUNT(?actor) >= 2)
ORDER BY DESC(?howManyGroups)
```

### CQ14: "Fancy Bear" alias ile APT bilgilerini bul (symmetric reasoning)
```sparql
SELECT ?info WHERE {
  ?actor apt:hasAlias+ ?aliasNode .
  ?aliasNode apt:hasName "Fancy Bear" .
  ?actor ?p ?info .
}
```

### CQ15: State-sponsored APT'leri otomatik kategorize (class restriction)
```sparql
SELECT ?actor ?country WHERE {
  ?actor a apt:StateSponsoredAPT ;     # reasoner inferred
         apt:attributedTo ?country .
}
```

---

## 7. Çalışma Planı (6 Hafta)

| Hafta | İş | Çıktı |
|---|---|---|
| **1** | Literatür taraması: STIX, UCO, MITRE ATT&CK schema, CTI ontolojileri. APT Attribution Survey notlarının güncellenmesi. | Literature review notu |
| **2** | Competency Questions kesinleştirme (20 soru). Ontoloji taslağının Protégé'de oluşturulması (sınıflar + property'ler). | `aptonto.owl` taslak |
| **3** | MITRE JSON → RDF dönüşüm scripti (Python rdflib). 20 APT grubu, 30-40 teknik, 20 malware seçilip instance olarak eklenir. | `aptonto-instances.ttl` |
| **4** | SAG verisi entegrasyonu (targets, originates-from). HermiT/Pellet reasoner ile inconsistency testi. | Genişletilmiş ontology |
| **5** | 20 CQ için SPARQL sorgu yazımı + test. Apache Jena Fuseki ile SPARQL endpoint kurulumu. | SPARQL sorgu seti + sonuçlar |
| **6** | Evaluation: CQ coverage, OOPS! pitfall scan, OntoMetrics metrikleri, MITRE ATT&CK coverage karşılaştırması. Rapor yazımı. | Final rapor + sunum |

**Kapsam yönetimi (önemli!):** Tüm 140 APT'yi modellemiyoruz — **kalite > nicelik**:
- 15-20 APT grubu (SAG'daki 20 + APT28/APT29/Lazarus gibi 5 ana grup)
- 30-40 teknik
- 20-25 malware/tool
- Tüm hedef sektörler (50 SAG identity)
- 10-15 Country

---

## 8. Evaluation Metodolojisi

### 8.1 Competency Question Coverage (Ana Metrik)
- 20 CQ tanımlandı (yukarıda)
- Her CQ için SPARQL sorgusu yazıldı
- **Metrik:** Cevap üretebilen CQ sayısı / Toplam CQ sayısı
- Hedef: %85+ coverage

### 8.2 Reasoning Consistency
Protégé'de **HermiT** veya **Pellet** çalıştırılır:
- Inconsistency = 0
- Inferred class hierarchy mantıklı mı?
- Unsatisfiable classes yok mu?

### 8.3 OOPS! (OntOlogy Pitfall Scanner)
- Web aracı: `oops.linkeddata.es`
- 40+ kalite metriği taraması
- Critical / Important / Minor pitfall sınıflandırması
- Hedef: 0 Critical, <5 Important

### 8.4 OntoMetrics (Yapısal Metrikler)
- `ontometrics.informatik.uni-rostock.de`
- Schema metrics: Class/property oranı, inheritance richness
- Instance metrics: Class assertion sayısı, average population

### 8.5 Gold Standard Karşılaştırması (Coverage Analysis)
- **MITRE ATT&CK schema** ile karşılaştırma
- Concept coverage: MITRE'ın kaç konseptini kapsadık? (%)
- Yeni eklenen genişletmeler (örn. Country, Sector attribution)

### 8.6 Use Case Validation
3-5 gerçek dünya senaryosu ile test:
- "APT28 saldırı zinciri rekonstrüksiyonu"
- "Finans sektörüne yönelik tehdit görünürlüğü"
- "Belirli bir CVE'yi exploit eden gruplar"

---

## 9. Riskler ve Sınırlamalar

| Risk | Etki | Azaltma |
|---|---|---|
| MITRE JSON çok büyük (35MB), tümünü modellemek zor | Yüksek | Scope sınırlama: 15-20 APT |
| OWL reasoner performans sorunu | Orta | İlk başta sadece RDF + SPARQL, sonra OWL ekle |
| STIX → OWL mapping'i tam değil | Orta | UCO ve ATT&CK ontology referansları kullan |
| Protégé experience yok | Düşük | OWL skelet dosyası hazır verilecek (Adım 3) |

---

## 10. Sonraki Adım

Bu plan onaylandıktan sonra **Adım 3** olarak Protégé'de direkt açabileceğin `.owl` iskelet dosyası üreteceğim. İçerik:
- Tüm sınıf hiyerarşisi (yukarıdaki yapı)
- 12 object property + karakteristikler (transitive, symmetric vb.)
- 7 data property
- 5 örnek instance (APT28, APT29, FIN7, Lazarus, APT38)
- Birkaç örnek triple (uses, targets, attributedTo)

Bu dosyayı Protégé'de açıp HermiT reasoner'ı çalıştırarak hemen `StateSponsoredAPT` inference'ını test edebilirsin.

---

## Kaynaklar

- [1] APT Attribution Survey (Rani et al., 2024), arXiv:2409.11415
- [2] MITRE ATT&CK Enterprise v11
- [3] STIX 2.1 Specification, OASIS CTI TC
- [4] APTNotes — kbandla/APTnotes
- [5] UCO (Unified Cyber Ontology)
- [6] DNRTI (Wang et al., 2020), IEEE TrustCom
- [7] APTNER (Wang et al., 2022), IEEE CSCWD
- [8] CyberNER (Ech-chammakhy et al., 2025), arXiv:2510.26499
- [9] AttackER (Deka et al., 2024), arXiv:2408.05149
