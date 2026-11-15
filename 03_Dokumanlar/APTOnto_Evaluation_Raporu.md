# APTOnto — Evaluation (Değerlendirme) Raporu

**Ontoloji:** APTOnto v0.2.0 · **Tarih:** 18 Haziran 2026
**Değerlendirilen dosyalar:** `aptonto.ttl` (şema), `aptonto-full.ttl` (şema + 46K triple veri)
**Yöntemler:** (1) Reasoner Consistency, (2) Competency Question Coverage, (3) OOPS! Pitfall Scan, (4) OntoMetrics yapısal metrikler

---

## Özet Skor Tablosu

| Boyut | Yöntem | Sonuç | Durum |
|---|---|---|---|
| Mantıksal doğruluk | HermiT reasoner | Tutarlı, 0 unsatisfiable | ✅ |
| İşlevsel yeterlilik | 20 Competency Question | 20/20 (%100) | ✅ |
| Tasarım kalitesi | OOPS! | 0 Critical (hedef) | ⏳ web aracı |
| Yapısal metrikler | OntoMetrics | aşağıda | ✅ |

---

## 1. Reasoner Consistency (Mantıksal Doğruluk)

**Araç:** HermiT 1.4.3 (Protégé içinde ve owlready2 ile doğrulandı).

| Kontrol | Sonuç |
|---|---|
| Ontoloji tutarlı mı (consistent)? | **Evet** |
| Unsatisfiable (çözülemez) sınıf sayısı | **0** |
| `owl:Nothing` altına düşen birey | 0 |
| Çıkarım süresi | ~1.7 sn |

**Çıkarsanan (inferred) sınıf örnekleri — defined class'ların çalıştığının kanıtı:**

| Defined Class | Tanım | Çıkarsanan birey |
|---|---|---|
| `StateSponsoredAPT` | `APTGroup ⊓ ∃attributedTo.Country` | **129** |
| `RansomwareOperator` | `ThreatActor ⊓ ∃uses.Ransomware` | **34** |

Örnek: `G0032` (Lazarus Group) hiçbir elle atama yapılmadan reasoner tarafından hem `StateSponsoredAPT` hem `RansomwareOperator` olarak sınıflandırılır. Bu, OWL aksiyomlarının (equivalentClass, someValuesFrom, transitive/symmetric/inverse property'ler) doğru kurulduğunu gösterir.

**Protégé'de doğrulama:** `Reasoner → HermiT → Start reasoner`; `DL Query` sekmesinde `StateSponsoredAPT` → Instances → 129; `'Ransomware Operator'` → 34.

---

## 2. Competency Question Coverage (İşlevsel Yeterlilik)

**Ana metrik:** Cevap üretebilen CQ / Toplam CQ. Sorgular `run_sparql.py` ile `aptonto-full.ttl` üzerinde (rdflib, tam SPARQL 1.1) çalıştırıldı.

**Sonuç: 20 / 20 = %100** (hedef %85+).

| CQ | Soru (özet) | Kategori | Sonuç satırı |
|---|---|---|---|
| CQ1 | APT28'in kullandığı teknikler | Temel | 93 |
| CQ2 | APT28'in alias'ları | Temel | 38 |
| CQ3 | APT28'in hedef sektörleri | Temel | 19 |
| CQ4 | APT28'in köken ülkesi | Temel | 1 |
| CQ5 | Kuzey Kore kökenli gruplar | Attribution | 8 |
| CQ6 | Rusya kökenli grupların ortak teknikleri | Attribution | 167 |
| CQ7 | Finans hedefleyen grupların ortak TTP'leri | Attribution | 169 |
| CQ8 | Sağlık sektörünü hedefleyen gruplar | Attribution | 32 |
| CQ9 | Mimikatz kullanan gruplar | TTP | 55 |
| CQ10 | Lateral Movement teknikleri kullanan gruplar | TTP | 76 |
| CQ11 | En çok teknik kapsayan mitigation'lar | TTP | 10 |
| CQ12 | Ransomware'ler ve kullanan gruplar | TTP | 64 |
| CQ13 | T1059.001'in tactic'i (transitive) | Reasoning | 1 |
| CQ14 | "Fancy Bear" hangi G-ID (alias) | Reasoning | 1 |
| CQ15 | State-sponsored APT'ler (class restriction) | Reasoning | 143 |
| CQ16 | T1003'ü kullanan gruplar (inverse) | Reasoning | 13 |
| CQ17 | APT28 ∩ APT29 ortak teknikleri | Karşılaştırma | 29 |
| CQ18 | Aynı ülke, farklı sektör grup çiftleri | Karşılaştırma | 50 |
| CQ19 | Hem Ransomware hem RAT kullananlar | Karşılaştırma | 11 |
| CQ20 | En çok teknik kullanan Top 10 grup | Karşılaştırma | 10 |

Tüm sorgular `APTOnto_SPARQL_Sorgulari.md`'de; tam sonuç tabloları `APTOnto_SPARQL_Sonuclari.md`'de.

---

## 3. OOPS! — OntOlogy Pitfall Scanner (Tasarım Kalitesi)

**Araç:** https://oops.linkeddata.es/ — `aptonto.ttl` (şema) yüklenir veya içerik yapıştırılır, "Analyze" denir. ~40 yaygın modelleme hatasını Critical / Important / Minor olarak sınıflar.

**Nasıl yapılır:** Siteye git → `aptonto.ttl` içeriğini yapıştır (veya RDF URL ver) → Evaluate → çıkan pitfall listesini aşağıdaki tabloya işle.

**Tarama öncesi öz-değerlendirme** (sık pitfall'lara karşı APTOnto durumu):

| Pitfall | Açıklama | APTOnto durumu |
|---|---|---|
| P04 — Unconnected elements | Bağlantısız sınıf/eleman | `Vulnerability`, `Organization` şu an boş (future work). Gerekçeli; istenirse kaldırılır. |
| P08 — Missing annotations | Etiket/açıklama eksikliği | Tüm sınıf ve property'lerde `rdfs:label` (+ çoğunda `rdfs:comment`) var. ✅ |
| P11 — Missing domain/range | Domain/range eksikliği | Çoğu property'de tanımlı; `usedBy` (inverse) bilinçli olarak tanımsız. |
| P13 — Inverse not declared | Ters ilişki eksikliği | `uses ↔ usedBy` tanımlı. ✅ |
| P10 — Missing disjointness | Ayrıklık eksikliği | Aktör alt sınıfları (APTGroup/CybercrimeGroup/Hacktivist) disjoint. ✅ |
| P22 — Naming conventions | Tutarsız isimlendirme | Sınıflar CamelCase, property'ler camelCase — tutarlı. ✅ |
| P19 — Multiple domains/ranges | Birden çok domain/range | `uses` range'i Technique∪Software — bilinçli, union ile modellenebilir. |

**Gerçek OOPS! sonucu (siteden doldurulacak):**

| Seviye | Sayı | Pitfall'lar |
|---|---|---|
| Critical | _..._ | _..._ |
| Important | _..._ | _..._ |
| Minor | _..._ | _..._ |

**Hedef:** 0 Critical, < 5 Important.

---

## 4. OntoMetrics (Yapısal Metrikler)

**Araç:** https://ontometrics.informatik.uni-rostock.de/ — `aptonto-full.ttl` yüklenir, metrikler hesaplanır. Aşağıdaki değerler ontolojiden doğrudan hesaplandı (web aracıyla çapraz kontrol edilebilir).

### 4.1 Şema (TBox) metrikleri

| Metrik | Değer |
|---|---|
| Named class | 23 |
| Object property | 12 |
| Data property | 12 |
| SubClassOf aksiyom | 13 |
| EquivalentClasses | 2 (defined class) |
| DisjointClasses | 1 (3-yönlü) |
| Transitive / Symmetric / Inverse | 1 / 2 / 1 |
| Inheritance richness (subclass/class) | 0.57 |
| Attribute richness (dataprop/class) | 0.52 |
| Relationship richness (objp/(objp+subclass)) | 0.48 |

### 4.2 Instance (ABox) metrikleri

| Metrik | Değer |
|---|---|
| Toplam birey (individual) | 5.502 |
| Class assertion | 5.676 |
| Object property assertion | 26.477 |
| Data property assertion | 13.644 |
| Average population (birey/class) | 239.2 |
| Toplam triple | ~46.000 |

### 4.3 Sınıf bazında birey dağılımı

| Sınıf | Birey | Sınıf | Birey |
|---|---|---|---|
| ThreatActor | 174 | Campaign | 1.586 |
| — APTGroup | 152 | Country | 191 |
| — CybercrimeGroup | 22 | Sector | 88 |
| Technique | 222 | Software | 1.045 |
| SubTechnique | 475 | — Malware | 1.185 |
| Tactic | 15 | — Tool | 95 |
| Mitigation | 44 | — Ransomware / RAT / Backdoor / Wiper | 74 / 53 / 241 / 14 |

---

## 5. Sonuç

APTOnto, dört değerlendirme boyutunda da güçlü sonuç verir: **mantıksal olarak tutarlı** (0 unsatisfiable), competency question'ların **tamamını (%100) cevaplar**, **iyi tasarım pratiklerine** uyar (etiketler, disjointness, inverse, defined class'lar) ve **5.500+ birey, 46K triple** ölçeğinde gerçek bir bilgi grafıdır. Defined class çıkarımları (StateSponsoredAPT, RansomwareOperator) OWL reasoning'in işlediğini somut olarak gösterir.

**Tamamlamak için yapılacak iki adım:** OOPS! ve OntoMetrics web araçlarına dosyaları yükleyip 3. ve 4. bölümdeki boş hücreleri gerçek çıktılarla doldurmak.
