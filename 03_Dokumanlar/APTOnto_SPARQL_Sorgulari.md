# APTOnto — Competency Question SPARQL Sorguları

**Versiyon:** 1.0 · **Hedef veri:** `aptonto-full.ttl` (şema + instances)

Bu dosya, ontolojinin **competency question**'larını (CQ) test eden 20 SPARQL sorgusunu içerir. Her sorgu kopyalanıp **Protégé SPARQL Query** sekmesinde veya **Apache Jena Fuseki**'de çalıştırılabilir (prefix'ler her sorguya dahildir).

**Çalıştırma notları:**
- Sorguların çoğu *asserted* (açıkça yazılmış) veri üzerinde çalışır; reasoner gerekmez.
- CQ13 ve CQ15 reasoning ile ilgilidir: CQ15'in defined-class sürümü (`a apt:StateSponsoredAPT`) yalnızca **reasoner açıkken** sonuç verir; burada aynı sonucu veren *pattern* (asserted) sürümünü de veriyoruz.
- Aktörler MITRE G-ID ile anahtarlanır; `hasName` ile sorgulanır (örn. "APT28").
- Alias'lar `apt:aliasName` (string) ile tutulur.

Tümünü otomatik çalıştırıp sonuç/coverage almak için: `python3 run_sparql.py`

---

## Kategori A — Temel Sorgular

### CQ1 — APT28'in kullandığı teknikler
```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT ?techId ?techName WHERE {
  ?a apt:hasName "APT28" ; apt:uses ?t .
  ?t apt:mitreId ?techId ; apt:hasName ?techName .
  FILTER(REGEX(?techId, "^T[0-9]"))
} ORDER BY ?techId
```

### CQ2 — APT28'in tüm alias'ları
```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT DISTINCT ?alias WHERE {
  ?a apt:hasName "APT28" ; apt:aliasName ?alias .
} ORDER BY ?alias
```

### CQ3 — APT28 hangi sektörleri hedef aldı
```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT DISTINCT ?sector WHERE {
  ?a apt:hasName "APT28" ; apt:targets ?s .
  ?s a apt:Sector ; apt:hasName ?sector .
} ORDER BY ?sector
```

### CQ4 — APT28 hangi ülke kökenli
```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT DISTINCT ?country WHERE {
  ?a apt:hasName "APT28" ; apt:attributedTo ?c .
  ?c apt:hasName ?country .
}
```

---

## Kategori B — Attribution Sorguları

### CQ5 — Kuzey Kore kökenli tüm gruplar
```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT ?gid ?name WHERE {
  ?g apt:attributedTo ?c . ?c apt:hasName "North Korea" .
  ?g apt:mitreId ?gid ; apt:hasName ?name .
} ORDER BY ?name
```

### CQ6 — Rusya kökenli grupların ortak teknikleri (≥2 grup)
```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT ?techName (COUNT(DISTINCT ?g) AS ?groupCount) WHERE {
  ?g apt:attributedTo ?c . ?c apt:hasName "Russia" .
  ?g apt:uses ?t . ?t apt:mitreId ?tid ; apt:hasName ?techName .
  FILTER(REGEX(?tid, "^T[0-9]"))
} GROUP BY ?techName HAVING (COUNT(DISTINCT ?g) >= 2) ORDER BY DESC(?groupCount)
```

### CQ7 — Finans sektörünü hedef alan grupların ortak TTP'leri (≥3 grup)
```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT ?techName (COUNT(DISTINCT ?g) AS ?groupCount) WHERE {
  ?g apt:targets ?s . ?s a apt:Sector ; apt:hasName ?sn .
  FILTER(CONTAINS(LCASE(?sn), "financ") || CONTAINS(LCASE(?sn), "bank"))
  ?g apt:uses ?t . ?t apt:mitreId ?tid ; apt:hasName ?techName .
  FILTER(REGEX(?tid, "^T[0-9]"))
} GROUP BY ?techName HAVING (COUNT(DISTINCT ?g) >= 3) ORDER BY DESC(?groupCount)
```

### CQ8 — Sağlık sektörünü hedef alan gruplar (teknik sayısına göre)
```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT ?name (COUNT(DISTINCT ?t) AS ?techCount) WHERE {
  ?g apt:targets ?s . ?s a apt:Sector ; apt:hasName ?sn .
  FILTER(CONTAINS(LCASE(?sn), "health"))
  ?g apt:hasName ?name .
  OPTIONAL { ?g apt:uses ?t . ?t apt:mitreId ?tid . FILTER(REGEX(?tid, "^T[0-9]")) }
} GROUP BY ?name ORDER BY DESC(?techCount)
```

---

## Kategori C — TTP Analizi

### CQ9 — Mimikatz aracını kullanan tüm gruplar
```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT ?name WHERE {
  ?sw apt:hasName "Mimikatz" .
  ?g a apt:ThreatActor ; apt:uses ?sw ; apt:hasName ?name .
} ORDER BY ?name
```

### CQ10 — Lateral Movement tactic'i altındaki teknikleri kullanan gruplar
```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT DISTINCT ?name WHERE {
  ?tac apt:hasName "Lateral Movement" .
  ?t apt:partOfTactic ?tac .
  ?g a apt:ThreatActor ; apt:uses ?t ; apt:hasName ?name .
} ORDER BY ?name
```

### CQ11 — En çok tekniğe karşı savunma sağlayan mitigation'lar (Top 10)
```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT ?mName (COUNT(DISTINCT ?t) AS ?techCount) WHERE {
  ?m a apt:Mitigation ; apt:hasName ?mName ; apt:mitigates ?t .
} GROUP BY ?mName ORDER BY DESC(?techCount) LIMIT 10
```

### CQ12 — Ransomware kategorisindeki malware'ler ve kullanan gruplar
```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT ?malware ?group WHERE {
  ?m a apt:Ransomware ; apt:hasName ?malware .
  ?g a apt:ThreatActor ; apt:uses ?m ; apt:hasName ?group .
} ORDER BY ?malware ?group
```

---

## Kategori D — Reasoning Sorguları

### CQ13 — (Transitive) T1059.001 hangi tactic'lere ait? (subTechniqueOf zinciri)
```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT DISTINCT ?tactic WHERE {
  ?st apt:mitreId "T1059.001" .
  ?st apt:subTechniqueOf*/apt:partOfTactic ?tac .
  ?tac apt:hasName ?tactic .
}
```

### CQ14 — (Alias) "Fancy Bear" diye geçen grup MITRE'da hangi G-ID?
```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT ?gid ?name WHERE {
  ?g apt:aliasName ?al ; apt:mitreId ?gid ; apt:hasName ?name .
  FILTER(LCASE(STR(?al)) = "fancy bear")
}
```

### CQ15 — (Class restriction) State-sponsored APT'ler
**Reasoner açıkken (defined class):**
```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT ?name ?country WHERE {
  ?g a apt:StateSponsoredAPT ; apt:hasName ?name ; apt:attributedTo ?c .
  ?c apt:hasName ?country .
} ORDER BY ?name
```
**Reasoner olmadan (eşdeğer pattern — asserted veride çalışır):**
```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT ?name ?country WHERE {
  ?g a apt:APTGroup ; apt:attributedTo ?c ; apt:hasName ?name .
  ?c apt:hasName ?country .
} ORDER BY ?name
```

### CQ16 — (Inverse) T1003 tekniğini hangi gruplar kullanıyor?
```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT ?name WHERE {
  ?t apt:mitreId "T1003" .
  ?g a apt:ThreatActor ; apt:uses ?t ; apt:hasName ?name .
} ORDER BY ?name
```

---

## Kategori E — Karşılaştırmalı Analiz

### CQ17 — APT28 ve APT29'un ortak teknikleri
```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT ?techId ?techName WHERE {
  ?a apt:hasName "APT28" ; apt:uses ?t .
  ?b apt:hasName "APT29" ; apt:uses ?t .
  ?t apt:mitreId ?techId ; apt:hasName ?techName .
  FILTER(REGEX(?techId, "^T[0-9]"))
} ORDER BY ?techId
```

### CQ18 — Aynı ülkeden olup farklı sektör hedefleyen grup çiftleri
```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT DISTINCT ?country ?g1 ?g2 WHERE {
  ?a apt:attributedTo ?c ; apt:hasName ?g1 ; apt:targets ?s1 . ?s1 a apt:Sector .
  ?b apt:attributedTo ?c ; apt:hasName ?g2 .
  ?c apt:hasName ?country .
  FILTER(STR(?g1) < STR(?g2))
  FILTER NOT EXISTS { ?b apt:targets ?s1 }
} LIMIT 50
```

### CQ19 — Hem Ransomware hem RAT kullanan gruplar
```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT DISTINCT ?name WHERE {
  ?g a apt:ThreatActor ; apt:hasName ?name .
  ?g apt:uses ?m1 . ?m1 a apt:Ransomware .
  ?g apt:uses ?m2 . ?m2 a apt:RAT .
} ORDER BY ?name
```

### CQ20 — En çok teknik kullanan Top 10 grup
```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT ?name (COUNT(DISTINCT ?t) AS ?techCount) WHERE {
  ?g a apt:ThreatActor ; apt:hasName ?name ; apt:uses ?t .
  ?t apt:mitreId ?tid . FILTER(REGEX(?tid, "^T[0-9]"))
} GROUP BY ?name ORDER BY DESC(?techCount) LIMIT 10
```
