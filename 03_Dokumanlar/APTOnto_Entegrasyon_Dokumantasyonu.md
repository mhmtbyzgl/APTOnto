# APTOnto — Veri Entegrasyon & Şema Dokümantasyonu

**Proje:** APT Threat Actor Profiling Ontology
**Versiyon:** 0.2.0
**Tarih:** 18 Haziran 2026
**Kapsam:** MITRE ATT&CK gruplarının, ETDA (ThaiCERT Threat Group Cards) ve Malpedia (Fraunhofer FKIE) verisiyle zenginleştirilmesi.

---

## 0. Bu Doküman Ne Anlatır?

Bu doküman, ontolojinin **veri katmanını** (ABox) nasıl ürettiğimizi açıklar:

- Hangi veri kaynağını kullanıyoruz ve ne sağlıyor (Bölüm 2)
- Modelin omurgası: **MITRE-merkezli** tasarım (Bölüm 3)
- Bir ETDA/Malpedia kaydını doğru MITRE grubuna nasıl bağlıyoruz (Bölüm 4)
- Her kaynak alanının hangi ontoloji property'sine gittiği (Bölüm 5)
- Instance üretim hattı ve örnek (Bölüm 6–7)

Sınıf ve property tanımlarının ayrıntısı `APTOnto_Schema_Dokumantasyonu.md` içindedir; burada **entegrasyon** anlatılır.

**Namespace:**

```
apt:    http://www.semanticweb.org/aptonto#
```

---

## 1. Genel Hiyerarşi (Bird's Eye View)

Sınıf hiyerarşisi değişmedi; tek değişiklik, aktörlere eklenen **zenginleştirme property'leri** (sponsor, motivation, kaynak ID'leri). `ⓘ` ile işaretli sınıflar reasoner tarafından otomatik çıkarsanır.

```
owl:Thing
│
├── apt:ThreatActor                  ← Tehdit aktörü (MITRE intrusion-set; G-ID ile anahtarlanır)
│   ├── apt:APTGroup                 ← Devlet destekli
│   ├── apt:CybercrimeGroup          ← Finansal motivasyonlu
│   ├── apt:Hacktivist               ← İdeolojik motivasyonlu
│   ├── apt:StateSponsoredAPT  ⓘ     ← Çıkarsanan: APTGroup ⊓ ∃attributedTo.Country
│   └── apt:RansomwareOperator ⓘ     ← Çıkarsanan: ThreatActor ⊓ ∃uses.Ransomware
│
├── apt:Tactic                       ← Kill Chain aşaması (MITRE x-mitre-tactic)
│
├── apt:Technique                    ← Saldırı tekniği (MITRE attack-pattern)
│   └── apt:SubTechnique             ← Alt teknik
│
├── apt:Software                     ← Saldırı yazılımı (MITRE malware + tool)
│   ├── apt:Malware
│   │   ├── apt:RAT
│   │   ├── apt:Ransomware
│   │   ├── apt:Backdoor
│   │   └── apt:Wiper
│   └── apt:Tool                     ← Meşru ama kötüye kullanılan araç
│
├── apt:Campaign                     ← Kampanya / operasyon (ETDA operations)
│
├── apt:Mitigation                   ← Savunma önlemi (MITRE course-of-action)
│
├── apt:Target                       ← Saldırı hedefi
│   ├── apt:Sector                   ← Sektör (ETDA observed-sectors)
│   ├── apt:Country                  ← Ülke (köken veya hedef)
│   └── apt:Organization             ← Kurum
│
└── apt:Vulnerability                ← CVE (gelecek iş)
```

**Aktör düğümüne (ThreatActor) bağlanan veriler — kaynak rengiyle:**

```
                         ┌─────────────────────────────────────────────┐
                         │   apt:ThreatActor  (örn. apt:G0032 = Lazarus)│
                         └─────────────────────────────────────────────┘
   MITRE ─────────────────────────┐         ┌───────────────── ETDA + Malpedia
   • hasName, mitreId (G####)      │         │   • hasAlias  (names / aka / synonyms)
   • hasDescription                │         │   • attributedTo → Country  (country)
   • uses → Technique              │         │   • targets → Sector  (observed-sectors)
   • uses → Software (malware/tool)│         │   • targets → Country (observed-countries)
   • (Technique) partOfTactic      │         │   • uses → Software   (tools / families)
   • (Technique) subTechniqueOf    │         │   • conductedCampaign → Campaign (operations)
   • (Mitigation) mitigates        │         │   • sponsor, motivation, firstSeenDate
                                   │         │   • etdaId, malpediaId (provenance)
                                   ▼         ▼
                            Tek, birleşik aktör profili
```

> **Kritik ilke:** Aktör düğümleri **yalnızca MITRE'dan** doğar (174 aktif grup). ETDA ve Malpedia yeni aktör eklemez; sadece mevcut MITRE gruplarını zenginleştirir. Bir ETDA/Malpedia kaydı hiçbir MITRE grubuyla eşleşmiyorsa **dahil edilmez**.

---

## 2. Veri Kaynakları ve Rolleri

| Kaynak | Dosya | Sağladığı |
|---|---|---|
| **MITRE ATT&CK** | `MITRE/enterprise-attack.json` | Aktör iskeleti (174 grup), teknik/taktik hiyerarşisi, malware/tool, mitigation, `uses`/`subtechnique-of`/`mitigates` ilişkileri |
| **ETDA** | `ETDA/Threat Group Card - All groups.json` | 503 aktör: alias, köken ülke, hedef sektör/ülke, kullanılan araçlar, operasyonlar, sponsor, motivasyon, ilk görülme |
| **Malpedia** | `malpedia_scraper/malpedia_scraper.json` | 1010 aktör: alias (synonym), açıklama, ilişkili malware aileleri, ülke |

MITRE **omurga**, ETDA + Malpedia **zenginleştirme** katmanıdır.

---

## 3. MITRE-Merkezli Tasarım

Her aktör, MITRE ATT&CK **G-ID**'si ile tek bir kanonik kimliğe sahiptir. Instance URI'si bu ID üzerine kurulur:

```turtle
apt:G0032 a apt:APTGroup ;
    apt:mitreId "G0032" ;
    apt:hasName "Lazarus Group" .
```

ETDA ve Malpedia'dan gelen tüm bilgiler **aynı** `apt:G0032` düğümüne eklenir. Böylece:

- Tek aktör = tek düğüm (alias karmaşası yok).
- Çapraz kaynak sorgu mümkün ("Kuzey Kore kökenli, finans hedefleyen, X tekniğini kullanan gruplar").
- Provenance korunur (`mitreId`, `etdaId`, `malpediaId` ile hangi verinin nereden geldiği izlenebilir).

---

## 4. Eşleştirme (Entity Resolution): Doğru MITRE Grubunu Bulma

Bir ETDA/Malpedia kaydını MITRE grubuna bağlamak için **öncelik sıralı** anahtar hiyerarşisi:

### 4.1 Anahtar Hiyerarşisi

1. **Doğrudan MITRE G-ID** *(en güçlü, hatasız)*
   - ETDA: `mitre-attack` alanındaki `https://attack.mitre.org/groups/G####` linki.
   - Malpedia: `aka` listesindeki gömülü `G####` token'ı (MISP Galaxy bunları alias olarak tutar).
2. **Normalize alias/ad eşleştirmesi**
   - MITRE her grubun `name` + `aliases[]`'ından bir indeks kurulur.
   - Normalizasyon: küçük harf + boşluk/noktalama/aksan kaldırma → `"APT 28"`, `"APT-28"`, `"apt28"` hepsi `apt28`.
   - ETDA `names[]` / Malpedia `aka[]` normalize edilip indekste aranır.
3. **Belirsizlik (ambiguous)**: bir kaydın alias'ları birden çok MITRE grubuna düşerse (örn. *OilRig / APT34 / Cleaver / Chrysene* ortak alias paylaşır) → varsa G-ID kazanır; yoksa otomatik birleştirme **yapılmaz**, manuel inceleme için işaretlenir.

### 4.2 Gerçek Eşleşme Oranları

| | ETDA (503) | Malpedia (1010) |
|---|---|---|
| Doğrudan G-ID | 120 | 74 |
| Alias eşleşme | 43 | 106 |
| Belirsiz | 3 | 3 |
| Eşleşmeyen (dahil edilmez) | 337 | 827 |

**MITRE kapsamı:** 174 aktif gruptan **164'ü** ETDA+Malpedia ile zenginleşir; yalnızca **10 grup** hiçbir kaynaktan eşleşmez (MITRE-only kalır).

---

## 5. Kaynak Alanı → Ontoloji Property Eşlemesi

### 5.1 MITRE ATT&CK

| STIX / MITRE | Ontoloji | Not |
|---|---|---|
| `intrusion-set.name` | `apt:hasName` | |
| `external_id` (G####) | `apt:mitreId` | birincil anahtar |
| `aliases[]` | `apt:aliasName` | ham string |
| `description` | `apt:hasDescription` | |
| `relationship: uses` (group→technique) | `apt:uses` → Technique | |
| `relationship: uses` (group→software) | `apt:uses` → Software | |
| `attack-pattern` + kill_chain_phases | `apt:Technique`, `apt:partOfTactic` | |
| `relationship: subtechnique-of` | `apt:subTechniqueOf` | transitive |
| `malware` / `tool` | `apt:Malware` / `apt:Tool` | |
| `course-of-action` + `mitigates` | `apt:Mitigation`, `apt:mitigates` | |

### 5.2 ETDA (Threat Group Cards)

| ETDA alanı | Kapsam | Ontoloji |
|---|---|---|
| `names[].name` | %100 | `apt:aliasName` |
| `country` | %100 | `apt:attributedTo` → Country |
| `description` | %100 | `apt:hasDescription` (MITRE yoksa) |
| `motivation[]` | %93 | `apt:motivation` |
| `first-seen` | %93 | `apt:firstSeenDate` |
| `observed-countries[]` | %83 | `apt:targets` → Country |
| `tools[]` | %82 | `apt:uses` → Software |
| `observed-sectors[]` | %67 | `apt:targets` → Sector |
| `operations[]` | %51 | `apt:conductedCampaign` → Campaign |
| `sponsor` | %23 | `apt:sponsor` |
| `mitre-attack` | %25 | eşleştirme anahtarı (G-ID) |
| `uuid` | %100 | `apt:etdaId` (provenance) |

### 5.3 Malpedia

| Malpedia alanı | Ontoloji |
|---|---|
| `aka[]` (synonyms) | `apt:aliasName` |
| `description` | `apt:hasDescription` (MITRE yoksa) |
| `associated_families[]` | `apt:uses` → Malware (Malpedia slug = `apt:malpediaId`) |
| `country` (bayrak) | `apt:attributedTo` → Country |
| `slug` | `apt:malpediaId` (provenance) |

> **Açıklama önceliği:** `hasDescription` için kaynak önceliği MITRE > ETDA > Malpedia (en otoriter olan kazanır). Alias'lar ise **birleştirilir** (tüm kaynaklardan toplanır, tekilleştirilir).

---

## 5.4 MITRE'ye Sonradan Eklenen Alanlar (Kaynak Bazında Özet)

Aşağıdaki alanlar **MITRE ATT&CK grubunda bulunmayan**, bizim ETDA ve Malpedia'dan ekleyerek zenginleştirdiğimiz verilerdir. Her instance'ta hangi triple'ın hangi kaynaktan geldiği `apt:etdaId` / `apt:malpediaId` ile izlenebilir.

### MITRE'nin kendisinin sağladığı (omurga, referans)

`hasName`, `mitreId` (G####), `aliasName` (MITRE aliases), `hasDescription`, `uses` → Technique, `uses` → Software, `partOfTactic`, `subTechniqueOf`, `mitigates`.
→ Köken ülke, hedef sektör/ülke, sponsor, motivasyon, operasyon, ilk görülme tarihi **MITRE'de yoktur.**

### ETDA'dan eklenen alanlar

| Eklenen triple | Property | MITRE'de var mıydı? |
|---|---|---|
| Köken ülke | `apt:attributedTo` → Country | ❌ yeni boyut |
| Hedef sektörler | `apt:targets` → Sector | ❌ yeni boyut |
| Hedef ülkeler | `apt:targets` → Country | ❌ yeni boyut |
| Sponsor | `apt:sponsor` | ❌ yeni alan |
| Motivasyon | `apt:motivation` | ❌ yeni alan |
| İlk görülme | `apt:firstSeenDate` | ❌ yeni alan |
| Operasyonlar | `apt:conductedCampaign` → Campaign | ❌ yeni boyut |
| Kullanılan araçlar | `apt:uses` → Software | ✳️ MITRE'yi tamamlar |
| Ek alias'lar | `apt:aliasName` | ✳️ MITRE alias'larını genişletir |
| Kaynak izi | `apt:etdaId` | ❌ provenance |

### Malpedia'dan eklenen alanlar

| Eklenen triple | Property | MITRE'de var mıydı? |
|---|---|---|
| Synonym'ler | `apt:aliasName` | ✳️ alias'ları genişletir |
| İlişkili malware aileleri | `apt:uses` → Malware (`apt:malpediaId`) | ✳️ MITRE software'i tamamlar |
| Köken ülke (bayrak) | `apt:attributedTo` → Country | ✳️ ETDA yoksa doldurur |
| Açıklama (yedek) | `apt:hasDescription` | ✳️ MITRE/ETDA yoksa |
| Kaynak izi | `apt:malpediaId` | ❌ provenance |

> ❌ = MITRE'de hiç olmayan, tamamen yeni alan/boyut.  ✳️ = MITRE'de kısmen olup kaynakla tamamlanan/genişletilen alan.

---

## 6. Instance Üretim Hattı (Pipeline)

`build_instances.py` adımları:

1. **MITRE'ı yükle** → 174 aktif grubu `ThreatActor` olarak oluştur (G-ID URI). Teknik, taktik, malware, tool, mitigation bireylerini ve MITRE ilişkilerini ekle.
2. **Alias indeksi kur** → MITRE `name + aliases` → normalize → G-ID.
3. **ETDA'yı eşleştir & birleştir** → her kayıt için anahtar hiyerarşisini uygula; eşleşeni ilgili `apt:G####` düğümüne `hasAlias`, `attributedTo`, `targets`, `uses`, `conductedCampaign`, `sponsor`, `motivation`, `firstSeenDate`, `etdaId` olarak yaz.
4. **Malpedia'yı eşleştir & birleştir** → `hasAlias`, `attributedTo`, `uses` (families), `malpediaId`, gerekiyorsa `hasDescription`.
5. **Ülke/Sektör bireylerini normalize et** → tekrar eden ülke/sektör adlarını tek bireye indirge.
6. **`aptonto-instances.ttl` yaz** → `aptonto.ttl` (şema) ile birlikte Protégé'de açılır.
7. **Eşleşme raporu** → kaç grup zenginleşti, kaç belirsiz/eşleşmeyen kayıt atlandı.

---

## 7. Örnek: Lazarus Group (G0032) Birleşik Profili

```turtle
apt:G0032 a apt:APTGroup ;
    apt:mitreId      "G0032" ;
    apt:hasName      "Lazarus Group" ;
    apt:hasDescription "North Korean state-sponsored cyber threat group..."@en ;   # MITRE
    apt:firstSeenDate "2007"^^xsd:gYear ;                                          # ETDA
    apt:sponsor      "State-sponsored, Bureau/Unit 211" ;                          # ETDA
    apt:motivation   "Information theft and espionage", "Financial crime" ;        # ETDA
    apt:attributedTo apt:NorthKorea ;                                              # ETDA + Malpedia
    apt:targets      apt:FinanceSector, apt:DefenseSector ;                        # ETDA
    apt:targets      apt:SouthKorea, apt:USA ;                                     # ETDA observed-countries
    apt:uses         apt:T1059, apt:WannaCry ;                                     # MITRE
    apt:uses         apt:malware_win_dtrack ;                                      # Malpedia family
    apt:conductedCampaign apt:op_OperationTroy ;                                   # ETDA operations
    apt:aliasName    "Hidden Cobra", "APT38", "Labyrinth Chollima", "ZINC" ;       # 3 kaynak birleşik (string)
    apt:etdaId       "41dcfaff-d5f0-484d-8649-ef8c61588eec" ;                      # provenance
    apt:malpediaId   "lazarus_group" .                                            # provenance
```

Reasoner çalışınca: `apt:G0032` otomatik olarak `apt:StateSponsoredAPT` (ülke attribution'ı var) **ve** `apt:RansomwareOperator` (WannaCry kullanıyor) olarak sınıflanır.

---

## 8. Sonraki Adım

Bu doküman onaylandıktan sonra `build_instances.py` yazılır (Bölüm 6 hattı). Çıktı: `aptonto-instances.ttl` + eşleşme raporu.
