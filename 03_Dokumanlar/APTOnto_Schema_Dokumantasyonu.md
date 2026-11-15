# APTOnto — Ontoloji Schema Dokümantasyonu

**Proje:** APT Threat Actor Profiling Ontology
**Versiyon:** 0.1 (Skelet)
**Tarih:** 26 Mayıs 2026
**Hedef:** Bu dokümandaki her sınıf, property ve aksiyom Protégé'de manuel olarak veya `aptonto.ttl` import edilerek kurulabilir.

---

## 0. Önsöz — Bu Doküman Nasıl Okunur?

Bu doküman, **APTOnto** ontolojisinin yapısını madde madde açıklar. Her bölümde şu bilgileri bulacaksın:

- **Adı** (Protégé'de göreceğin IRI)
- **Türkçe açıklama** — kavramın ne anlama geldiği
- **Üst sınıf / Domain / Range** — hiyerarşik konumu
- **Karakteristik** (varsa) — transitive, symmetric, inverse
- **Kaynağı** — MITRE ATT&CK'te hangi STIX nesnesinden geliyor
- **Örnek** — gerçek bir instance üzerinden gösterim

**Namespace prefix'leri:**

```
apt:    http://www.semanticweb.org/aptonto#
owl:    http://www.w3.org/2002/07/owl#
rdfs:   http://www.w3.org/2000/01/rdf-schema#
xsd:    http://www.w3.org/2001/XMLSchema#
```

Tüm sınıflar ve property'ler `apt:` prefix'i altındadır.

---

## 1. Genel Hiyerarşi (Bird's Eye View)

OWL'da her şeyin kökü `owl:Thing`'tir. Onun altındaki yapı:

```
owl:Thing
│
├── apt:ThreatActor                  ← Tehdit aktörü (genel)
│   ├── apt:APTGroup                 ← Devlet destekli
│   ├── apt:CybercrimeGroup          ← Finansal motivasyonlu
│   ├── apt:Hacktivist               ← İdeolojik motivasyonlu
│   ├── apt:StateSponsoredAPT  ⓘ     ← Çıkarsanan (defined) sınıf
│   └── apt:RansomwareOperator ⓘ    ← Çıkarsanan (defined) sınıf
│
├── apt:Tactic                       ← Kill Chain aşaması (14 MITRE tactic)
│
├── apt:Technique                    ← Saldırı tekniği
│   └── apt:SubTechnique             ← Alt teknik
│
├── apt:Software                     ← Saldırıda kullanılan yazılım (genel)
│   ├── apt:Malware                  ← Kötü amaçlı yazılım
│   │   ├── apt:RAT                  ← Remote Access Trojan
│   │   ├── apt:Ransomware           ← Fidye yazılımı
│   │   ├── apt:Backdoor             ← Arka kapı
│   │   └── apt:Wiper                ← Veri silici
│   └── apt:Tool                     ← Meşru ama kötüye kullanılan araç
│
├── apt:Campaign                     ← Saldırı kampanyası
│
├── apt:Mitigation                   ← Savunma önlemi
│
├── apt:Target                       ← Saldırı hedefi (genel)
│   ├── apt:Sector                   ← Sektör (finans, sağlık vb.)
│   ├── apt:Country                  ← Ülke (köken veya hedef)
│   └── apt:Organization             ← Kurum
│
└── apt:Vulnerability                ← CVE — yazılım açığı
```

**ⓘ İşaretli sınıflar = Defined Class** — reasoner tarafından otomatik çıkarsanır, manuel atama yapılmaz.

---

## 2. Sınıflar (Classes) — Tek Tek

### 2.1 apt:ThreatActor

**Anlamı:** Herhangi bir tehdit aktörünün genel/soyut sınıfı. Tüm saldırgan birey ve grupların kökü.

**Üst sınıf:** `owl:Thing`

**Notlar:**
- Bu **soyut** bir sınıftır — doğrudan instance oluşturmamalısın. Bunun yerine bir alt sınıfını (APTGroup, CybercrimeGroup, Hacktivist) kullan.
- 3 alt sınıfı **birbirinden disjoint**'tir: bir aktör aynı anda hem APTGroup hem Hacktivist olamaz.

**Kaynak:** STIX `intrusion-set` + `threat-actor` objesinin generalizasyonu.

**Örnek triple:**
```turtle
apt:APT28 a apt:APTGroup .          # APT28, APTGroup → otomatik olarak ThreatActor
```

---

### 2.2 apt:APTGroup

**Anlamı:** Advanced Persistent Threat — devlet destekli (state-sponsored), uzun vadeli, hedefli saldırılar yürüten gelişmiş tehdit grupları.

**Üst sınıf:** `apt:ThreatActor`

**Karakteristik:** `CybercrimeGroup` ve `Hacktivist` ile disjoint.

**Tipik özellikler:**
- Yüksek sofistikasyon (`sophisticationLevel = "high"`)
- Ülke attribution'ı var (`attributedTo` property'si dolu)
- Casusluk / sabotaj / jeopolitik amaçlar
- Yıllarca süren kampanyalar

**Kaynak:** STIX `intrusion-set` (MITRE ATT&CK G-ID'leri).

**Örnekler (MITRE ATT&CK):**
- `apt:APT28` (G0007) — Rusya GRU
- `apt:APT29` (G0016) — Rusya SVR
- `apt:Lazarus` (G0032) — Kuzey Kore
- `apt:APT41` (G0096) — Çin
- `apt:APT34` (G0049) — İran

---

### 2.3 apt:CybercrimeGroup

**Anlamı:** Finansal motivasyonlu suç grupları. Para kazanmak için saldırır — devletten bağımsız çalışırlar.

**Üst sınıf:** `apt:ThreatActor`

**Tipik özellikler:**
- Ransomware operatörleri, kart bilgisi hırsızları, bankacılık dolandırıcılığı
- Genelde Doğu Avrupa / Rusya kökenli ama "devlet ajansı" değil
- Hedef genelde finans, perakende, sağlık (zengin sektörler)

**Kaynak:** MITRE ATT&CK'te `FIN*` ve `TA*` prefix'li gruplar.

**Örnekler:**
- `apt:FIN7` (G0046)
- `apt:TA505` (G0092)
- `apt:WizardSpider` (G0102)
- `apt:Cobalt Group` (G0080)

---

### 2.4 apt:Hacktivist

**Anlamı:** İdeolojik veya politik motivasyonla saldıran gruplar/bireyler. Para veya devlet hedefi yok — mesaj vermek istiyorlar.

**Üst sınıf:** `apt:ThreatActor`

**Tipik özellikler:**
- DDoS saldırıları, website defacement, doxxing, leak yayınlama
- Kısa süreli, gürültülü saldırılar
- Daha az teknik sofistikasyon

**Örnekler:**
- Anonymous, LulzSec (MITRE ATT&CK'te az temsil ediliyor — daha çok APT odaklı)

**Not:** MITRE ATT&CK'te bu kategori dar; bu yüzden projende az instance olacak.

---

### 2.5 apt:StateSponsoredAPT ⓘ (Defined Class)

**Anlamı:** Devlet destekli APT'leri **otomatik çıkarsayan** sınıf. Sen manuel olarak atama yapmazsın — reasoner çıkarır.

**Tanım (OWL aksiomu):**
```
StateSponsoredAPT ≡ APTGroup ⊓ ∃attributedTo.Country
```

**Türkçesi:** "Bir aktör hem `APTGroup` ise hem de en az bir `Country`'ye `attributedTo` ilişkisi varsa, o `StateSponsoredAPT`'dir."

**Nasıl çalışır?**
1. Sen şunu yazarsın: `apt:APT28 a apt:APTGroup ; apt:attributedTo apt:Russia .`
2. HermiT/Pellet reasoner çalışınca: `apt:APT28 a apt:StateSponsoredAPT` triple'ını **otomatik üretir.**

**Neden faydalı?** Hocan'a "OWL inference çalışıyor" demek için gözle görülür bir örnek.

---

### 2.6 apt:RansomwareOperator ⓘ (Defined Class)

**Anlamı:** Ransomware kullanan aktörleri otomatik tespit eden sınıf.

**Tanım (OWL aksiomu):**
```
RansomwareOperator ≡ ThreatActor ⊓ ∃uses.Ransomware
```

**Türkçesi:** "Bir tehdit aktörünün kullandığı yazılımlardan en az biri `Ransomware` türündeyse, o aktör `RansomwareOperator`'dür."

**Örnek inference:**
```
apt:Lazarus apt:uses apt:WannaCry .
apt:WannaCry a apt:Ransomware .
─────────────────────────────────
⇒ apt:Lazarus a apt:RansomwareOperator  (reasoner tarafından eklenir)
```

---

### 2.7 apt:Tactic

**Anlamı:** MITRE ATT&CK Kill Chain'in bir aşaması. Saldırının "ne yapmaya çalıştığını" temsil eder (taktiksel hedef).

**Üst sınıf:** `owl:Thing`

**Toplam sayı:** MITRE'da **14 tactic** var (Enterprise matrix için).

**Tam liste:**
| Tactic ID | İsim | Anlamı |
|---|---|---|
| TA0043 | Reconnaissance | Hedef hakkında bilgi toplama |
| TA0042 | Resource Development | Altyapı/araç hazırlama |
| TA0001 | Initial Access | Ağa ilk giriş |
| TA0002 | Execution | Kötü amaçlı kod çalıştırma |
| TA0003 | Persistence | Sistemde kalıcılık sağlama |
| TA0004 | Privilege Escalation | Yetki yükseltme |
| TA0005 | Defense Evasion | Tespiti atlatma |
| TA0006 | Credential Access | Kimlik bilgisi çalma |
| TA0007 | Discovery | İç keşif |
| TA0008 | Lateral Movement | Yatay hareket |
| TA0009 | Collection | Veri toplama |
| TA0011 | Command and Control | Uzaktan komuta |
| TA0010 | Exfiltration | Veri sızdırma |
| TA0040 | Impact | Etki/hasar |

**Kaynak:** STIX `x-mitre-tactic`.

**Örnek:**
```turtle
apt:Execution a apt:Tactic ;
    apt:hasName "Execution" ;
    apt:mitreId "TA0002" .
```

---

### 2.8 apt:Technique

**Anlamı:** Bir tactic'i gerçekleştirmek için kullanılan somut yöntem. Saldırının "**nasıl**" yapıldığını temsil eder.

**Üst sınıf:** `owl:Thing`

**Toplam sayı:** MITRE Enterprise'da **~719 teknik** (v11).

**Notlar:**
- Her teknik en az bir `Tactic`'e bağlıdır (`partOfTactic`).
- Tekniklerin alt teknikleri olabilir (`SubTechnique`).

**Kaynak:** STIX `attack-pattern`.

**Örnekler:**
```turtle
apt:T1059 a apt:Technique ;
    apt:hasName "Command and Scripting Interpreter" ;
    apt:mitreId "T1059" ;
    apt:partOfTactic apt:Execution .

apt:T1003 a apt:Technique ;
    apt:hasName "OS Credential Dumping" ;
    apt:mitreId "T1003" ;
    apt:partOfTactic apt:CredentialAccess .
```

---

### 2.9 apt:SubTechnique

**Anlamı:** Bir tekniğin daha spesifik varyantı. MITRE bunları `T1059.001` gibi notasyonla gösterir.

**Üst sınıf:** `apt:Technique` (her sub-technique aynı zamanda bir technique'tir)

**Karakteristik:** `subTechniqueOf` property'si **transitive**.

**Örnek:**
```turtle
apt:T1059_001 a apt:SubTechnique ;
    apt:hasName "PowerShell" ;
    apt:mitreId "T1059.001" ;
    apt:subTechniqueOf apt:T1059 .       # T1059 = Command and Scripting Interpreter
```

**Reasoning örneği:**
- Eğer `T1059 partOfTactic Execution` ise, reasoner sayesinde `T1059.001` de Execution tactic'ine ait sayılabilir (transitive zincirleme).

---

### 2.10 apt:Software

**Anlamı:** Saldırıda kullanılan herhangi bir yazılım için **soyut üst sınıf**. Hem kötü amaçlı (Malware) hem de meşru ama kötüye kullanılabilen (Tool) yazılımları kapsar.

**Üst sınıf:** `owl:Thing`

**Doğrudan instance oluşturma** — bunun yerine `Malware` veya `Tool` alt sınıfını kullan.

**Kaynak:** STIX `malware` + `tool`.

---

### 2.11 apt:Malware

**Anlamı:** Açıkça kötü amaçlı oluşturulmuş yazılım. Üretici amacı zararlı.

**Üst sınıf:** `apt:Software`

**Kaynak:** STIX `malware`.

**Örnekler:**
- `apt:WannaCry` (Ransomware alt sınıfı)
- `apt:NotPetya` (Wiper alt sınıfı)
- `apt:Emotet` (Backdoor)

---

### 2.12 apt:RAT

**Anlamı:** Remote Access Trojan — saldırgana uzaktan tam kontrol sağlayan trojan.

**Üst sınıf:** `apt:Malware`

**Örnekler:** PlugX, Gh0st RAT, Quasar RAT, NjRAT.

---

### 2.13 apt:Ransomware

**Anlamı:** Verileri şifreleyip fidye isteyen kötü amaçlı yazılım.

**Üst sınıf:** `apt:Malware`

**Önemli kullanım:** `RansomwareOperator` defined class'ı bu sınıfa bakar — eğer bir aktör Ransomware tipinde bir şey `uses`'larsa, otomatik olarak `RansomwareOperator` olur.

**Örnekler:** WannaCry, Ryuk, REvil, LockBit, Conti.

---

### 2.14 apt:Backdoor

**Anlamı:** Sistemde gizli, kalıcı erişim noktası sağlayan malware.

**Üst sınıf:** `apt:Malware`

**Örnekler:** Emotet, Cobalt Strike Beacon (kısmen), DoublePulsar.

---

### 2.15 apt:Wiper

**Anlamı:** Veri yok eden, geri dönüşü olmayan zarar veren malware. Ransomware'in aksine para isteme amacı yok — yıkım amaçlı.

**Üst sınıf:** `apt:Malware`

**Örnekler:** NotPetya, Shamoon, WhisperGate, HermeticWiper.

**Akademik not:** Wiper'lar genelde devlet destekli operasyonlarda (sabotaj) kullanılır — APTGroup ↔ Wiper ilişkisi attribution açısından önemli.

---

### 2.16 apt:Tool

**Anlamı:** Meşru amaçla geliştirilmiş ama saldırganlar tarafından kötüye kullanılan yazılım. "Living off the land" konsepti.

**Üst sınıf:** `apt:Software`

**Kaynak:** STIX `tool`.

**Örnekler:**
- `apt:Mimikatz` (S0002) — credential dumping
- `apt:CobaltStrike` (S0154) — penetration testing
- `apt:PsExec` (S0029) — sysadmin tool
- `apt:PowerShell` — Windows scripting
- `apt:BloodHound` (S0521) — AD enumeration

---

### 2.17 apt:Campaign

**Anlamı:** Belirli bir zaman aralığında, belirli bir hedef seti için yürütülen koordineli saldırı operasyonu.

**Üst sınıf:** `owl:Thing`

**Kaynak:** STIX `campaign`.

**Tipik özellikler:**
- Başlangıç/bitiş tarihi var
- Belirli bir aktör tarafından yürütülmüş
- Belirli teknikler kullanılmış
- Belirli hedefler vurulmuş

**Örnekler:**
- SolarWinds saldırısı (APT29, 2020)
- NotPetya (Sandworm, 2017)
- Operation Aurora (APT17, 2009)

---

### 2.18 apt:Mitigation

**Anlamı:** Bir veya daha fazla tekniğe karşı uygulanabilecek savunma önlemi.

**Üst sınıf:** `owl:Thing`

**Kaynak:** STIX `course-of-action` (MITRE M-ID'leri).

**Örnekler:**
- `apt:M1026` — Privileged Account Management
- `apt:M1041` — Encrypt Sensitive Information
- `apt:M1030` — Network Segmentation

---

### 2.19 apt:Target

**Anlamı:** Bir saldırının hedefi olabilecek varlıkların **soyut üst sınıfı**. 3 somut alt sınıfı var.

**Üst sınıf:** `owl:Thing`

**Notlar:** Doğrudan instance oluşturma — Sector, Country veya Organization kullan.

---

### 2.20 apt:Sector

**Anlamı:** Endüstri sektörü. APT'lerin sektörel hedefleme paterni analiz için kritik.

**Üst sınıf:** `apt:Target`

**Kaynak:** SAG enrichment'te 50 sektör var (`identity` objesi, `identity_class = "class"`).

**SAG'daki tüm sektörler:**

| Sektör | İngilizce |
|---|---|
| Bankacılık | banking |
| Finans | financial |
| Sağlık | healthcare |
| Hastane | hospital |
| Enerji | energy |
| Yenilenebilir Enerji | renewable-energy |
| Yenilenmeyen Enerji | non-renewable-energy |
| Nükleer | nuclear |
| Petrol | petroleum |
| Kritik altyapı | critical-infrastructure |
| Hükümet | government |
| Savunma | defense |
| Havacılık | aerospace |
| Havayolu | aviation |
| Denizcilik | maritime |
| Telekom | telecommunications |
| BT | information-and-communications-technology |
| Yazılım | software |
| Elektronik | electronics-and-hardware |
| İmalat | manufacturing |
| Otomotiv | automotive |
| Kimya | chemical |
| İlaç | pharmaceutical |
| Biyoteknoloji | biotechnology |
| Kozmetik | cosmetics |
| Eğitim | education |
| Araştırma | research |
| Think-tank | think-tank |
| İnsan hakları | human-rights |
| İnsani yardım | humanitarian-aid |
| Sivil toplum | nonprofit |
| Medya | media |
| Hukuk | legal-services |
| Danışmanlık | consulting |
| Perakende | retail |
| Konaklama | lodging |
| Eğlence | gambling |
| Video oyunu | video-game |
| Lojistik | logistics-and-shipping |
| Ulaşım | transportation |
| Tarım | agriculture |
| Gıda | food |
| Maden | mining |
| Metal | metals |
| Su | water |
| Barajlar | dams |
| Acil servisler | emergency-services |
| İnşaat | construction |
| Ticari (genel) | commercial |

**Örnek:**
```turtle
apt:FinanceSector a apt:Sector ;
    apt:hasName "Financial Services" ;
    apt:hasDescription "Banks, payment processors, insurance, capital markets." .
```

---

### 2.21 apt:Country

**Anlamı:** Bir ülke. Hem **köken** (APT'nin nereden geldiği) hem de **hedef** (hangi ülkenin saldırıya uğradığı) olarak kullanılır.

**Üst sınıf:** `apt:Target`

**Kaynak:** SAG `location` + STIX OASIS common location vocabulary.

**Önemli ülkeler (SAG'da `originates-from` ile geçen):**
- Russia (Russian Federation)
- China (People's Republic of China)
- North Korea (DPRK)
- Iran (Islamic Republic of Iran)
- Pakistan
- South Korea (Republic of Korea)

**Hedef olarak da geçenler:** USA, Ukraine, Israel, India, Vietnam, Nepal, Belarus, çoğu Avrupa ülkesi...

**Örnek:**
```turtle
apt:Russia a apt:Country ;
    apt:hasName "Russian Federation" ;
    apt:hasDescription "Russia — origin of GRU and SVR-attributed APTs." .

apt:APT28 apt:attributedTo apt:Russia .   # APT28 Rusya kökenli
apt:APT28 apt:targets apt:Ukraine .        # Ukrayna'yı hedefliyor
```

---

### 2.22 apt:Organization

**Anlamı:** Belirli bir kuruluş (şirket, devlet kurumu, NGO). Spesifik hedef olarak kullanılabilir.

**Üst sınıf:** `apt:Target`

**Notlar:** MITRE ATT&CK bu seviyede detay vermez, ama use case'lerinde "Mariott saldırısı" gibi senaryolar için yardımcı.

---

### 2.23 apt:Vulnerability

**Anlamı:** Bilinen bir güvenlik açığı — CVE numarası ile tanımlanır.

**Üst sınıf:** `owl:Thing`

**Notlar:** MITRE ATT&CK'te direkt CVE listesi yok ama tekniklerle ilişkili. NVD'den (National Vulnerability Database) doldurabilirsin.

**Future work:** Bu sınıf şu an taslakta — projende dahil edersen `apt:exploits` ile bağlanır.

**Örnek:**
```turtle
apt:CVE_2017_0144 a apt:Vulnerability ;
    apt:cveId "CVE-2017-0144" ;
    apt:hasDescription "EternalBlue — SMBv1 RCE, exploited by WannaCry and NotPetya." .
```

---

## 3. Object Properties (Nesne İlişkileri)

Object property'ler iki **birey arasındaki** ilişkileri tanımlar. `Domain → Range` formatında okunur.

### 3.1 apt:uses

**Anlamı:** Bir tehdit aktörünün bir tekniği veya yazılımı kullandığını ifade eder.

| Özellik | Değer |
|---|---|
| **Domain** | `apt:ThreatActor` |
| **Range** | `apt:Technique` veya `apt:Software` |
| **Karakteristik** | inverse of `apt:usedBy` |
| **MITRE karşılığı** | STIX `relationship` `relationship_type = "uses"` |

**Sayısal önem:** MITRE'da en yaygın ilişki — **11,805 adet** uses triple var.

**Örnek:**
```turtle
apt:APT28 apt:uses apt:T1059 .              # APT28 PowerShell scripting kullanıyor
apt:APT28 apt:uses apt:Mimikatz .           # APT28 Mimikatz aracı kullanıyor
apt:Lazarus apt:uses apt:WannaCry .          # Lazarus WannaCry yayıyor
```

---

### 3.2 apt:usedBy

**Anlamı:** `uses` property'sinin tersi. "Bu teknik/yazılım kim tarafından kullanılıyor?"

| Özellik | Değer |
|---|---|
| **Domain** | `apt:Technique` veya `apt:Software` |
| **Range** | `apt:ThreatActor` |
| **Karakteristik** | `owl:inverseOf apt:uses` |

**Nasıl çalışır?** Sen `usedBy` triple'ı yazmazsın — reasoner `uses`'tan otomatik üretir.

**SPARQL örneği:**
```sparql
SELECT ?actor WHERE { apt:Mimikatz apt:usedBy ?actor }
# Sonuç: Mimikatz'i kullanan tüm aktörler (inverse reasoning sayesinde)
```

---

### 3.3 apt:implementsTechnique

**Anlamı:** Bir yazılımın hangi tekniği uyguladığını söyler. (Örn: Mimikatz, T1003 OS Credential Dumping tekniğini implement eder.)

| Özellik | Değer |
|---|---|
| **Domain** | `apt:Software` |
| **Range** | `apt:Technique` |

**Örnek:**
```turtle
apt:Mimikatz apt:implementsTechnique apt:T1003 .
```

**`uses` ile farkı:** `uses` aktör → araç/teknik, `implementsTechnique` araç → teknik.

---

### 3.4 apt:partOfTactic

**Anlamı:** Bir tekniğin hangi Kill Chain aşamasına (Tactic) ait olduğunu söyler.

| Özellik | Değer |
|---|---|
| **Domain** | `apt:Technique` |
| **Range** | `apt:Tactic` |

**Önemli:** Bir teknik birden fazla tactic'e ait olabilir (örn. PowerShell hem Execution hem Defense Evasion için kullanılabilir).

**Örnek:**
```turtle
apt:T1059 apt:partOfTactic apt:Execution .
apt:T1003 apt:partOfTactic apt:CredentialAccess .
```

---

### 3.5 apt:subTechniqueOf 🔁 (TRANSITIVE)

**Anlamı:** Bir sub-tekniğin parent tekniğini gösterir.

| Özellik | Değer |
|---|---|
| **Domain** | `apt:Technique` |
| **Range** | `apt:Technique` |
| **Karakteristik** | `owl:TransitiveProperty` |

**Transitive ne demek?** Eğer `A subTechniqueOf B` ve `B subTechniqueOf C` ise, reasoner `A subTechniqueOf C`'yi otomatik üretir.

**Pratik örnek:**
```turtle
apt:T1059_001 apt:subTechniqueOf apt:T1059 .   # PowerShell, scripting'in alt tekniği
# MITRE'da derin hiyerarşi yok ama varsa otomatik akar
```

**MITRE'daki sayı:** 388 subtechnique-of ilişkisi var.

---

### 3.6 apt:hasAlias 🔁 (SYMMETRIC)

**Anlamı:** Bir tehdit aktörünün farklı isim/lakap'larını birbirine bağlar.

| Özellik | Değer |
|---|---|
| **Domain** | `apt:ThreatActor` |
| **Range** | `apt:ThreatActor` |
| **Karakteristik** | `owl:SymmetricProperty` |

**Symmetric ne demek?** Eğer `A hasAlias B` yazarsan, reasoner `B hasAlias A`'yı otomatik ekler.

**Pratik örnek:**
```turtle
apt:APT28 apt:hasAlias apt:FancyBear .
# Reasoner çıkarır: apt:FancyBear apt:hasAlias apt:APT28
```

**Akademik değer:** APT'lerin onlarca alias'ı vardır (APT28 = Fancy Bear = Sofacy = Sednit = Strontium = Pawn Storm...). Bir raporda "Fancy Bear" geçiyorsa, sorgu APT28 için tüm bilgileri getirebilmeli.

---

### 3.7 apt:collaboratesWith 🔁 (SYMMETRIC)

**Anlamı:** İki tehdit aktörünün birlikte/koordineli çalıştığını ifade eder.

| Özellik | Değer |
|---|---|
| **Domain** | `apt:ThreatActor` |
| **Range** | `apt:ThreatActor` |
| **Karakteristik** | `owl:SymmetricProperty` |

**Örnek:** APT38, Lazarus'un alt grubu ve birlikte operasyon yapıyor.
```turtle
apt:APT38 apt:collaboratesWith apt:Lazarus .
# Reasoner ters yönü de ekler
```

**MITRE karşılığı:** Yok — bu enrichment için, SAG `derived-from` ilişkisinden zenginleştirilebilir.

---

### 3.8 apt:attributedTo

**Anlamı:** Bir aktörün hangi ülkeye atfedildiğini (köken) söyler.

| Özellik | Değer |
|---|---|
| **Domain** | `apt:ThreatActor` |
| **Range** | `apt:Country` |
| **SAG karşılığı** | `originates-from` (71 triple) |

**Kritik öneme sahip:** `StateSponsoredAPT` defined class'ı bu property'ye bakar.

**Örnek:**
```turtle
apt:APT28 apt:attributedTo apt:Russia .
apt:Lazarus apt:attributedTo apt:NorthKorea .
apt:APT34 apt:attributedTo apt:Iran .
```

---

### 3.9 apt:targets

**Anlamı:** Bir aktörün hangi hedefi (sektör, ülke, organizasyon) saldırdığını söyler.

| Özellik | Değer |
|---|---|
| **Domain** | `apt:ThreatActor` |
| **Range** | `apt:Target` (Sector, Country, Organization) |
| **SAG karşılığı** | `targets` (476 triple) |

**Örnek:**
```turtle
apt:APT28 apt:targets apt:GovernmentSector .
apt:APT28 apt:targets apt:DefenseSector .
apt:APT38 apt:targets apt:FinanceSector .
apt:APT41 apt:targets apt:HealthcareSector .
```

---

### 3.10 apt:conductedCampaign

**Anlamı:** Bir aktörün yürüttüğü bir kampanyaya bağlar.

| Özellik | Değer |
|---|---|
| **Domain** | `apt:ThreatActor` |
| **Range** | `apt:Campaign` |

**Örnek:**
```turtle
apt:APT29 apt:conductedCampaign apt:SolarWindsAttack .
```

---

### 3.11 apt:mitigates

**Anlamı:** Bir savunma önleminin hangi tekniğe karşı koruma sağladığını söyler.

| Özellik | Değer |
|---|---|
| **Domain** | `apt:Mitigation` |
| **Range** | `apt:Technique` |
| **MITRE karşılığı** | `relationship_type = "mitigates"` (1,660 triple) |

**Örnek:**
```turtle
apt:M1026 apt:mitigates apt:T1003 .       # Privileged Account Mgmt → Credential Dumping
apt:M1030 apt:mitigates apt:T1021 .       # Network Segmentation → Remote Services
```

---

### 3.12 apt:exploits

**Anlamı:** Bir aktörün hangi güvenlik açığını sömürdüğünü söyler.

| Özellik | Değer |
|---|---|
| **Domain** | `apt:ThreatActor` |
| **Range** | `apt:Vulnerability` |

**Örnek:**
```turtle
apt:APT28 apt:exploits apt:CVE_2017_0144 .   # EternalBlue
```

---

## 4. Data Properties (Veri Özellikleri)

Data property'ler bir bireyin **değer/atribut** bilgisini taşır (string, sayı, tarih).

### 4.1 apt:hasName

**Anlamı:** Bir varlığın okunabilir adı.

| Özellik | Değer |
|---|---|
| **Range** | `xsd:string` |
| **Kullanım** | Tüm sınıflar |

**Örnek:** `apt:APT28 apt:hasName "APT28" .`

---

### 4.2 apt:hasDescription

**Anlamı:** Varlığın metin açıklaması (insanın okuyup anlayacağı doğal dil).

| Özellik | Değer |
|---|---|
| **Range** | `xsd:string` |
| **Kullanım** | Çoğunlukla ThreatActor, Technique, Software |

**Örnek:** `apt:APT28 apt:hasDescription "Russian state-sponsored APT attributed to GRU 85th GTsSS."@en .`

---

### 4.3 apt:mitreId

**Anlamı:** MITRE ATT&CK'in resmi ID'si. Çapraz referans için kritik.

| Özellik | Değer |
|---|---|
| **Range** | `xsd:string` |
| **Pattern** | `G####` (group), `T####` (technique), `S####` (software), `M####` (mitigation), `TA####` (tactic) |

**Örnek:**
- `apt:APT28 apt:mitreId "G0007"`
- `apt:T1059 apt:mitreId "T1059"`
- `apt:Mimikatz apt:mitreId "S0002"`

---

### 4.4 apt:firstSeenDate

**Anlamı:** Aktörün/kampanyanın ilk gözlemlenme tarihi.

| Özellik | Değer |
|---|---|
| **Range** | `xsd:date` |

**Örnek:** `apt:APT28 apt:firstSeenDate "2004-01-01"^^xsd:date .`

---

### 4.5 apt:lastActiveDate

**Anlamı:** Aktörün/kampanyanın son aktivite tarihi.

| Özellik | Değer |
|---|---|
| **Range** | `xsd:date` |

---

### 4.6 apt:sophisticationLevel

**Anlamı:** Aktörün teknik gelişmişlik düzeyi.

| Özellik | Değer |
|---|---|
| **Range** | `xsd:string` |
| **İzin verilen değerler** | `"low"`, `"medium"`, `"high"`, `"strategic"` |

**Örnek:** `apt:APT28 apt:sophisticationLevel "strategic" .`

---

### 4.7 apt:cveId

**Anlamı:** Bir Vulnerability'nin CVE numarası.

| Özellik | Değer |
|---|---|
| **Range** | `xsd:string` |
| **Pattern** | `CVE-YYYY-NNNNN` |

**Örnek:** `apt:CVE_2017_0144 apt:cveId "CVE-2017-0144" .`

---

## 5. Aksiyomlar (Axioms) — OWL Mantıksal Kısıtlar

Bu kısım Protégé'nin **Axioms** sekmesinde göreceğin "kuralları" listeler.

### 5.1 AllDisjointClasses

```
{ APTGroup, CybercrimeGroup, Hacktivist } pairwise disjoint
```

**Anlamı:** Bir tehdit aktörü aynı anda hem APTGroup hem CybercrimeGroup olamaz. Bu aksiyom olmazsa reasoner her şeyi her şey olarak kabul eder — proje akademik gücünü kaybeder.

---

### 5.2 Class Equivalence — StateSponsoredAPT

```
StateSponsoredAPT ≡ APTGroup ⊓ ∃attributedTo.Country
```

Yukarıda anlattım. (Bölüm 2.5)

---

### 5.3 Class Equivalence — RansomwareOperator

```
RansomwareOperator ≡ ThreatActor ⊓ ∃uses.Ransomware
```

Yukarıda anlattım. (Bölüm 2.6)

---

### 5.4 Inverse Property

```
uses ≡ inverseOf usedBy
```

`uses` ve `usedBy` birbirinin tersi. Birini yazınca diğeri otomatik gelir.

---

### 5.5 Transitive Property

```
TransitiveProperty(subTechniqueOf)
```

Eğer A → B → C ise A → C otomatik çıkar.

---

### 5.6 Symmetric Properties

```
SymmetricProperty(hasAlias)
SymmetricProperty(collaboratesWith)
```

Bir yönü yazınca tersi otomatik çıkar.

---

## 6. Protégé'de Bu Şemayı Kurma Rehberi

İki seçeneğin var:

### Seçenek A: Hazır .ttl dosyasını import et (önerilen)

1. Protégé'yi aç (5.6.4 veya üzeri)
2. `File → Open` → `aptonto.ttl` dosyasını seç
3. Protégé otomatik olarak tüm sınıfları, property'leri ve aksiyomları yükler
4. `Reasoner → Start reasoner` (HermiT veya Pellet)
5. Inferred class hierarchy'yi göreceksin — `StateSponsoredAPT` ve `RansomwareOperator` otomatik dolacak

### Seçenek B: Sıfırdan manuel kur

Protégé'nin sekmelerini sırayla doldur:

**1. Ontology IRI:**
- `Active Ontology` sekmesi → `Ontology IRI` = `http://www.semanticweb.org/aptonto`

**2. Classes sekmesi:**
- Bölüm 2'deki tüm sınıfları sırayla ekle
- Alt sınıf eklerken parent'a sağ tık → `Add subclass`
- Disjoint aksiyomu için: `APTGroup`'a tıkla → `Disjoint With` panelinden ekle

**3. Object Properties sekmesi:**
- Bölüm 3'teki 12 property'yi ekle
- Her birinin Domain ve Range'ini set et
- Karakteristikleri (Transitive/Symmetric/Inverse) sağ panelden işaretle

**4. Data Properties sekmesi:**
- Bölüm 4'teki 7 property'yi ekle
- Range'leri xsd:string, xsd:date, vb. olarak set et

**5. Defined Classes (Equivalent To kullanarak):**
- `StateSponsoredAPT` sınıfını oluştur
- "Description" panelinde `Equivalent To` ekle
- Manchester syntax'ta: `APTGroup and (attributedTo some Country)`

**6. Reasoner:**
- `Reasoner` menüsünden `HermiT` veya `Pellet` seç
- `Start reasoner`'a bas
- `Inferred class hierarchy` görünümünde değişiklikleri kontrol et

---

## 7. Sıradaki Adım — Otomatik Instance Population

Bu şema iskelet hazır. Şimdi sıradaki iş:

**Python script (`stix_to_rdf.py`):**
1. `MITRE/enterprise-attack.json` ve `SAG/enterprise-attack-enrich.json` dosyalarını parse et
2. Her STIX nesnesini uygun OWL sınıfına map et
3. Tüm ilişkileri (`uses`, `targets`, `originates-from`, vb.) RDF triple'larına dönüştür
4. `aptonto-instances.ttl` dosyasını üret
5. Bu dosyayı `aptonto.ttl` ile beraber Protégé'de açtığında: tüm 140 APT, 719 teknik, 508 malware popüle olmuş olacak

**Hazır olduğunu söylediğinde** bu scripti yazabiliriz.

---

## Hızlı Referans Tablo

| Öğe Türü | Sayı | Konum |
|---|---|---|
| Class | 24 (22 normal + 2 defined) | Bölüm 2 |
| Object Property | 12 (1 transitive, 2 symmetric, 1 inverse) | Bölüm 3 |
| Data Property | 7 | Bölüm 4 |
| Disjoint aksiyom | 1 (3-yönlü) | 5.1 |
| Class equivalence | 2 | 5.2-5.3 |
