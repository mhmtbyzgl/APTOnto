# APTOnto — SPARQL CQ Sonuçları

Kaynak graf: `aptonto-full.ttl` · Sorgu seti: `APTOnto_SPARQL_Sorgulari.md`


**CQ coverage: 20/20 (%100) · 21 sorgu bloğu**


## CQ1 — APT28'in kullandığı teknikler

```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT ?techId ?techName WHERE {
  ?a apt:hasName "APT28" ; apt:uses ?t .
  ?t apt:mitreId ?techId ; apt:hasName ?techName .
  FILTER(REGEX(?techId, "^T[0-9]"))
} ORDER BY ?techId
```

**93 satır**

| techId | techName |
|---|---|
| T1001.001 | Junk Data |
| T1003 | OS Credential Dumping |
| T1003.001 | LSASS Memory |
| T1003.003 | NTDS |
| T1005 | Data from Local System |
| T1014 | Rootkit |
| T1021.002 | SMB/Windows Admin Shares |
| T1025 | Data from Removable Media |
| T1027.013 | Encrypted/Encoded File |
| T1030 | Data Transfer Size Limits |
| T1036 | Masquerading |
| T1036.005 | Match Legitimate Resource Name or Location |
| T1037.001 | Logon Script (Windows) |
| T1039 | Data from Network Shared Drive |
| T1040 | Network Sniffing |
| T1048.002 | Exfiltration Over Asymmetric Encrypted Non-C2 Protocol |
| T1056.001 | Keylogging |
| T1057 | Process Discovery |
| T1059.001 | PowerShell |
| T1059.003 | Windows Command Shell |
| T1068 | Exploitation for Privilege Escalation |
| T1070.004 | File Deletion |
| T1070.006 | Timestomp |
| T1071.001 | Web Protocols |
| T1071.003 | Mail Protocols |
| T1074.001 | Local Data Staging |
| T1074.002 | Remote Data Staging |
| T1078 | Valid Accounts |
| T1078.004 | Cloud Accounts |
| T1083 | File and Directory Discovery |
| T1090.002 | External Proxy |
| T1090.003 | Multi-hop Proxy |
| T1091 | Replication Through Removable Media |
| T1092 | Communication Through Removable Media |
| T1098.002 | Additional Email Delegate Permissions |
| T1102.002 | Bidirectional Communication |
| T1105 | Ingress Tool Transfer |
| T1110 | Brute Force |
| T1110.001 | Password Guessing |
| T1110.003 | Password Spraying |
| T1113 | Screen Capture |
| T1114.002 | Remote Email Collection |
| T1119 | Automated Collection |
| T1120 | Peripheral Device Discovery |
| T1133 | External Remote Services |
| T1134.001 | Token Impersonation/Theft |
| T1137.002 | Office Test |
| T1140 | Deobfuscate/Decode Files or Information |
| T1189 | Drive-by Compromise |
| T1190 | Exploit Public-Facing Application |
| T1199 | Trusted Relationship |
| T1203 | Exploitation for Client Execution |
| T1204.001 | Malicious Link |
| T1204.002 | Malicious File |
| T1210 | Exploitation of Remote Services |
| T1211 | Exploitation for Stealth |
| T1213 | Data from Information Repositories |
| T1213.002 | Sharepoint |
| T1218.011 | Rundll32 |
| T1221 | Template Injection |
| T1498 | Network Denial of Service |
| T1505.003 | Web Shell |
| T1528 | Steal Application Access Token |
| T1542.003 | Bootkit |
| T1546.015 | Component Object Model Hijacking |
| T1547.001 | Registry Run Keys / Startup Folder |
| T1550.001 | Application Access Token |
| T1550.002 | Pass the Hash |
| T1557.004 | Evil Twin |
| T1559.002 | Dynamic Data Exchange |
| T1560 | Archive Collected Data |
| T1560.001 | Archive via Utility |
| T1564.001 | Hidden Files and Directories |
| T1564.003 | Hidden Window |
| T1566.001 | Spearphishing Attachment |
| T1567 | Exfiltration Over Web Service |
| T1573.001 | Symmetric Cryptography |
| T1583.001 | Domains |
| T1583.003 | Virtual Private Server |
| T1583.006 | Web Services |
| T1584.008 | Network Devices |
| T1586.002 | Email Accounts |
| T1588.002 | Tool |
| T1588.007 | Artificial Intelligence |
| T1589.001 | Credentials |
| T1591 | Gather Victim Org Information |
| T1595.002 | Vulnerability Scanning |
| T1596 | Search Open Technical Databases |
| T1598 | Phishing for Information |
| T1598.003 | Spearphishing Link |
| T1669 | Wi-Fi Networks |
| T1684.001 | Impersonation |
| T1685.005 | Clear Windows Event Logs |


## CQ2 — APT28'in tüm alias'ları

```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT DISTINCT ?alias WHERE {
  ?a apt:hasName "APT28" ; apt:aliasName ?alias .
} ORDER BY ?alias
```

**38 satır**

| alias |
|---|
| APT-C-20 |
| ATG2 |
| ATK 5 |
| Blue Athena |
| BlueDelta |
| CrisisFour |
| FANCY BEAR |
| FROZENLAKE |
| Fighting Ursa |
| Forest Blizzard |
| G0007 |
| Grey-Cloud |
| Grizzly Steppe |
| Group 74 |
| Group-4127 |
| GruesomeLarch |
| HELLFIRE |
| IRON TWILIGHT |
| ITG05 |
| Operation Pawn Storm |
| Pawn Storm |
| SIG40 |
| SNAKEMACKEREL |
| STRONTIUM |
| Sednit |
| Sofacy |
| Swallowtail |
| T-APT-12 |
| TA422 |
| TAG-0700 |
| TAG-110 |
| TG-4127 |
| Threat Group-4127 |
| Tsar Team |
| UAC-0001 |
| UAC-0028 |
| UAC-0063 |
| Z-Lom Team |


## CQ3 — APT28 hangi sektörleri hedef aldı

```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT DISTINCT ?sector WHERE {
  ?a apt:hasName "APT28" ; apt:targets ?s .
  ?s a apt:Sector ; apt:hasName ?sector .
} ORDER BY ?sector
```

**19 satır**

| sector |
|---|
| Automotive |
| Aviation |
| Chemical |
| Construction |
| Defense |
| Education |
| Embassies |
| Energy |
| Engineering |
| Financial |
| Government |
| Healthcare |
| IT |
| Industrial |
| Intelligence organizations |
| Media |
| NGOs |
| Oil and gas |
| Think Tanks |


## CQ4 — APT28 hangi ülke kökenli

```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT DISTINCT ?country WHERE {
  ?a apt:hasName "APT28" ; apt:attributedTo ?c .
  ?c apt:hasName ?country .
}
```

**1 satır**

| country |
|---|
| Russia |


## CQ5 — Kuzey Kore kökenli tüm gruplar

```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT ?gid ?name WHERE {
  ?g apt:attributedTo ?c . ?c apt:hasName "North Korea" .
  ?g apt:mitreId ?gid ; apt:hasName ?name .
} ORDER BY ?name
```

**8 satır**

| gid | name |
|---|---|
| G0067 | APT37 |
| G0082 | APT38 |
| G0138 | Andariel |
| G1049 | AppleJeus |
| G1052 | Contagious Interview |
| G0094 | Kimsuky |
| G0032 | Lazarus Group |
| G1036 | Moonstone Sleet |


## CQ6 — Rusya kökenli grupların ortak teknikleri (≥2 grup)

```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT ?techName (COUNT(DISTINCT ?g) AS ?groupCount) WHERE {
  ?g apt:attributedTo ?c . ?c apt:hasName "Russia" .
  ?g apt:uses ?t . ?t apt:mitreId ?tid ; apt:hasName ?techName .
  FILTER(REGEX(?tid, "^T[0-9]"))
} GROUP BY ?techName HAVING (COUNT(DISTINCT ?g) >= 2) ORDER BY DESC(?groupCount)
```

**167 satır**

| techName | groupCount |
|---|---|
| PowerShell | 17 |
| Ingress Tool Transfer | 15 |
| Malicious File | 15 |
| Spearphishing Attachment | 15 |
| Windows Command Shell | 14 |
| Tool | 14 |
| Data from Local System | 12 |
| Web Protocols | 11 |
| Malicious Link | 11 |
| Registry Run Keys / Startup Folder | 11 |
| Spearphishing Link | 11 |
| Match Legitimate Resource Name or Location | 10 |
| Scheduled Task | 10 |
| Valid Accounts | 9 |
| File and Directory Discovery | 9 |
| Exploit Public-Facing Application | 9 |
| Command Obfuscation | 9 |
| System Information Discovery | 9 |
| File Deletion | 8 |
| External Remote Services | 8 |
| Deobfuscate/Decode Files or Information | 8 |
| Rundll32 | 8 |
| Domains | 8 |
| Visual Basic | 8 |
| JavaScript | 8 |
| Malware | 8 |
| Windows Management Instrumentation | 8 |
| Masquerading | 7 |
| Exploitation for Client Execution | 7 |
| Email Accounts | 7 |
| Modify Registry | 7 |
| LSASS Memory | 6 |
| Bidirectional Communication | 6 |
| Screen Capture | 6 |
| Drive-by Compromise | 6 |
| Web Shell | 6 |
| Virtual Private Server | 6 |
| Web Services | 6 |
| Vulnerability Scanning | 6 |
| Remote System Discovery | 6 |
| Domain Account | 6 |
| System Owner/User Discovery | 6 |
| Remote Desktop Protocol | 6 |
| NTDS | 5 |
| SMB/Windows Admin Shares | 5 |
| Process Discovery | 5 |
| Local Data Staging | 5 |
| Multi-hop Proxy | 5 |
| Exploitation of Remote Services | 5 |
| Masquerade Task or Service | 5 |
| Remote Access Tools | 5 |
| Local Account | 5 |
| Exfiltration to Cloud Storage | 5 |
| Disable or Modify Tools | 5 |
| Security Account Manager | 5 |
| Mshta | 5 |
| Compromise Software Supply Chain | 5 |
| Upload Malware | 5 |
| Exploitation for Privilege Escalation | 4 |
| Brute Force | 4 |
| Remote Email Collection | 4 |
| Automated Collection | 4 |
| Trusted Relationship | 4 |
| Template Injection | 4 |
| Pass the Hash | 4 |
| Dynamic Data Exchange | 4 |
| Archive via Utility | 4 |
| Hidden Window | 4 |
| Windows Service | 4 |
| Query Registry | 4 |
| System Network Configuration Discovery | 4 |
| Internet Connection Discovery | 4 |
| Process Injection | 4 |
| Domain Groups | 4 |
| Proxy | 4 |
| Native API | 4 |
| Security Software Discovery | 4 |
| Lateral Tool Transfer | 4 |
| Server | 4 |
| Exfiltration Over C2 Channel | 4 |
| Domain Accounts | 4 |
| Data Encrypted for Impact | 4 |
| Non-Standard Port | 4 |
| Acquire Infrastructure | 4 |
| Command and Scripting Interpreter | 4 |
| SSH | 4 |
| Protocol Tunneling | 4 |
| Credentials In Files | 4 |
| Data from Removable Media | 3 |
| Encrypted/Encoded File | 3 |
| Keylogging | 3 |
| Replication Through Removable Media | 3 |
| Password Spraying | 3 |
| Peripheral Device Discovery | 3 |
| Archive Collected Data | 3 |
| Hidden Files and Directories | 3 |
| Clear Windows Event Logs | 3 |
| Disable or Modify System Firewall | 3 |
| System Network Connections Discovery | 3 |
| Dynamic-link Library Injection | 3 |
| Python | 3 |
| Local Accounts | 3 |
| Web Service | 3 |
| LSA Secrets | 3 |
| Service Stop | 3 |
| Credentials from Web Browsers | 3 |
| Network Share Discovery | 3 |
| VNC | 3 |
| DNS | 3 |
| Code Signing | 3 |
| Kerberoasting | 3 |
| Network Service Discovery | 3 |
| Regsvr32 | 3 |
| OS Credential Dumping | 2 |
| Logon Script (Windows) | 2 |
| Data from Network Shared Drive | 2 |
| Network Sniffing | 2 |
| Timestomp | 2 |
| Mail Protocols | 2 |
| Cloud Accounts | 2 |
| External Proxy | 2 |
| Additional Email Delegate Permissions | 2 |
| Password Guessing | 2 |
| Steal Application Access Token | 2 |
| Symmetric Cryptography | 2 |
| Gather Victim Org Information | 2 |
| Impersonation | 2 |
| System Service Discovery | 2 |
| Internal Proxy | 2 |
| System Time Discovery | 2 |
| Databases | 2 |
| Windows Management Instrumentation Event Subscription | 2 |
| Winlogon Helper DLL | 2 |
| Windows Credential Manager | 2 |
| Software Packing | 2 |
| Bypass User Account Control | 2 |
| Mark-of-the-Web Bypass | 2 |
| Dynamic Resolution | 2 |
| Digital Certificates | 2 |
| Obfuscated Files or Information | 2 |
| Email Account | 2 |
| Standard Encoding | 2 |
| Supply Chain Compromise | 2 |
| Inhibit System Recovery | 2 |
| External Defacement | 2 |
| Steal Web Session Cookie | 2 |
| Disk Structure Wipe | 2 |
| Social Media Accounts | 2 |
| Email Addresses | 2 |
| Business Relationships | 2 |
| Search Open Websites/Domains | 2 |
| Additional Local or Domain Groups | 2 |
| Drive-by Target | 2 |
| Junk Code Insertion | 2 |
| Video Capture | 2 |
| Service Execution | 2 |
| Reflective Code Loading | 2 |
| Automated Exfiltration | 2 |
| Non-Application Layer Protocol | 2 |
| Fast Flux DNS | 2 |
| DLL | 2 |
| Permission Groups Discovery | 2 |
| Software Discovery | 2 |
| Remote Services | 2 |
| Windows Remote Management | 2 |
| Default Accounts | 2 |
| Gather Victim Identity Information | 2 |


## CQ7 — Finans sektörünü hedef alan grupların ortak TTP'leri (≥3 grup)

```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT ?techName (COUNT(DISTINCT ?g) AS ?groupCount) WHERE {
  ?g apt:targets ?s . ?s a apt:Sector ; apt:hasName ?sn .
  FILTER(CONTAINS(LCASE(?sn), "financ") || CONTAINS(LCASE(?sn), "bank"))
  ?g apt:uses ?t . ?t apt:mitreId ?tid ; apt:hasName ?techName .
  FILTER(REGEX(?tid, "^T[0-9]"))
} GROUP BY ?techName HAVING (COUNT(DISTINCT ?g) >= 3) ORDER BY DESC(?groupCount)
```

**169 satır**

| techName | groupCount |
|---|---|
| PowerShell | 32 |
| Ingress Tool Transfer | 31 |
| Malicious File | 31 |
| Spearphishing Attachment | 30 |
| Tool | 29 |
| Windows Command Shell | 26 |
| Scheduled Task | 25 |
| Match Legitimate Resource Name or Location | 23 |
| Spearphishing Link | 22 |
| LSASS Memory | 21 |
| Data from Local System | 21 |
| Malicious Link | 21 |
| Visual Basic | 21 |
| Web Protocols | 20 |
| Registry Run Keys / Startup Folder | 19 |
| File Deletion | 18 |
| Valid Accounts | 18 |
| File and Directory Discovery | 18 |
| Exploitation for Client Execution | 18 |
| Windows Management Instrumentation | 18 |
| System Information Discovery | 18 |
| Malware | 15 |
| Remote Desktop Protocol | 15 |
| System Network Connections Discovery | 14 |
| Process Discovery | 14 |
| Local Account | 14 |
| Domains | 14 |
| Exploit Public-Facing Application | 14 |
| Web Shell | 14 |
| Remote System Discovery | 14 |
| Code Signing | 14 |
| System Owner/User Discovery | 14 |
| Network Service Discovery | 14 |
| System Network Configuration Discovery | 13 |
| Archive via Utility | 13 |
| Encrypted/Encoded File | 13 |
| Keylogging | 13 |
| Rundll32 | 13 |
| Command Obfuscation | 13 |
| Credentials from Web Browsers | 12 |
| DLL | 12 |
| Domain Account | 12 |
| Modify Registry | 12 |
| SMB/Windows Admin Shares | 11 |
| Deobfuscate/Decode Files or Information | 11 |
| JavaScript | 11 |
| Email Accounts | 10 |
| External Remote Services | 10 |
| Drive-by Compromise | 10 |
| Masquerade Task or Service | 10 |
| Non-Standard Port | 10 |
| Credentials In Files | 10 |
| Exploitation for Privilege Escalation | 9 |
| Local Data Staging | 9 |
| Web Services | 9 |
| Windows Service | 9 |
| SSH | 9 |
| Pass the Hash | 8 |
| Masquerading | 8 |
| External Proxy | 8 |
| Bidirectional Communication | 8 |
| Exploitation of Remote Services | 8 |
| Native API | 8 |
| Disable or Modify Tools | 8 |
| Data Encrypted for Impact | 8 |
| Process Injection | 8 |
| Automated Collection | 7 |
| Network Share Discovery | 7 |
| NTDS | 7 |
| Screen Capture | 7 |
| Dynamic Data Exchange | 7 |
| Security Account Manager | 7 |
| LSA Secrets | 7 |
| Software Packing | 7 |
| Mshta | 7 |
| Bypass User Account Control | 7 |
| Lateral Tool Transfer | 7 |
| Protocol Tunneling | 7 |
| Social Media Accounts | 6 |
| Remote Email Collection | 6 |
| OS Credential Dumping | 6 |
| Brute Force | 6 |
| Password Spraying | 6 |
| Archive Collected Data | 6 |
| Hidden Files and Directories | 6 |
| Hidden Window | 6 |
| Symmetric Cryptography | 6 |
| Vulnerability Scanning | 6 |
| Clear Windows Event Logs | 6 |
| Query Registry | 6 |
| Exfiltration Over C2 Channel | 6 |
| Exfiltration Over Unencrypted Non-C2 Protocol | 6 |
| Obfuscated Files or Information | 6 |
| Domain Accounts | 6 |
| Upload Malware | 6 |
| Security Software Discovery | 6 |
| Service Execution | 6 |
| Credentials from Password Stores | 6 |
| System Service Discovery | 5 |
| Timestomp | 5 |
| Multi-hop Proxy | 5 |
| Trusted Relationship | 5 |
| Remote Access Tools | 5 |
| Python | 5 |
| Spearphishing via Service | 5 |
| Server | 5 |
| Rename Legitimate Utilities | 5 |
| Standard Encoding | 5 |
| Disk Structure Wipe | 5 |
| Proxy | 5 |
| Code Signing Certificates | 5 |
| Command and Scripting Interpreter | 5 |
| DNS | 5 |
| Exfiltration to Cloud Storage | 5 |
| Compiled HTML File | 5 |
| Web Service | 5 |
| Data from Network Shared Drive | 4 |
| Cloud Accounts | 4 |
| Impersonation | 4 |
| Indicator Removal from Tools | 4 |
| Regsvr32 | 4 |
| Accessibility Features | 4 |
| Internet Connection Discovery | 4 |
| Fallback Channels | 4 |
| Clear Command History | 4 |
| Service Stop | 4 |
| Email Addresses | 4 |
| Windows Host Firewall | 4 |
| Email Account | 4 |
| Compromise Software Supply Chain | 4 |
| Cached Domain Credentials | 4 |
| Asymmetric Cryptography | 4 |
| Local Email Collection | 3 |
| Rootkit | 3 |
| Network Sniffing | 3 |
| Remote Data Staging | 3 |
| Additional Email Delegate Permissions | 3 |
| Peripheral Device Discovery | 3 |
| Bootkit | 3 |
| Virtual Private Server | 3 |
| Gather Victim Org Information | 3 |
| Disable or Modify System Firewall | 3 |
| Local Accounts | 3 |
| Windows Management Instrumentation Event Subscription | 3 |
| Mark-of-the-Web Bypass | 3 |
| Digital Certificates | 3 |
| Local Groups | 3 |
| Msiexec | 3 |
| Establish Accounts | 3 |
| Dynamic-link Library Injection | 3 |
| Internal Proxy | 3 |
| Multi-Stage Channels | 3 |
| Data Destruction | 3 |
| System Shutdown/Reboot | 3 |
| Software Deployment Tools | 3 |
| Supply Chain Compromise | 3 |
| Acquire Infrastructure | 3 |
| VNC | 3 |
| Process Hollowing | 3 |
| BITS Jobs | 3 |
| Junk Code Insertion | 3 |
| Domain Groups | 3 |
| Video Capture | 3 |
| Kerberoasting | 3 |
| Gather Victim Identity Information | 3 |
| Default Accounts | 3 |
| Additional Local or Domain Groups | 3 |
| Steganography | 3 |
| Permission Groups Discovery | 3 |


## CQ8 — Sağlık sektörünü hedef alan gruplar (teknik sayısına göre)

```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT ?name (COUNT(DISTINCT ?t) AS ?techCount) WHERE {
  ?g apt:targets ?s . ?s a apt:Sector ; apt:hasName ?sn .
  FILTER(CONTAINS(LCASE(?sn), "health"))
  ?g apt:hasName ?name .
  OPTIONAL { ?g apt:uses ?t . ?t apt:mitreId ?tid . FILTER(REGEX(?tid, "^T[0-9]")) }
} GROUP BY ?name ORDER BY DESC(?techCount)
```

**32 satır**

| name | techCount |
|---|---|
| Kimsuky | 130 |
| APT28 | 93 |
| Lazarus Group | 93 |
| Mustang Panda | 85 |
| APT41 | 82 |
| Magic Hound | 78 |
| MuddyWater | 68 |
| APT29 | 66 |
| Wizard Spider | 64 |
| menuPass | 46 |
| Fox Kitten | 41 |
| Tropic Trooper | 40 |
| APT-C-36 | 38 |
| FIN8 | 36 |
| TA505 | 34 |
| Indrik Spider | 33 |
| APT42 | 32 |
| APT33 | 31 |
| APT37 | 29 |
| Darkhotel | 24 |
| APT1 | 23 |
| BlackTech | 14 |
| APT18 | 12 |
| Dark Caracal | 12 |
| FIN4 | 12 |
| Deep Panda | 10 |
| Carbanak | 9 |
| Winnti Group | 6 |
| Mofang | 6 |
| Cleaver | 5 |
| Suckfly | 5 |
| Orangeworm | 2 |


## CQ9 — Mimikatz aracını kullanan tüm gruplar

```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT ?name WHERE {
  ?sw apt:hasName "Mimikatz" .
  ?g a apt:ThreatActor ; apt:uses ?sw ; apt:hasName ?name .
} ORDER BY ?name
```

**55 satır**

| name |
|---|
| APT1 |
| APT28 |
| APT29 |
| APT32 |
| APT33 |
| APT38 |
| APT39 |
| APT41 |
| APT5 |
| Agrius |
| Akira |
| BRONZE BUTLER |
| BackdoorDiplomacy |
| BlackByte |
| Blue Mockingbird |
| Carbanak |
| Chimera |
| Cleaver |
| Cobalt Group |
| DarkHydrus |
| Dragonfly |
| Earth Lusca |
| FIN13 |
| FIN6 |
| FIN7 |
| GALLIUM |
| HEXANE |
| Indrik Spider |
| Ke3chang |
| Kimsuky |
| LAPSUS$ |
| Lazarus Group |
| Leafminer |
| Lotus Blossom |
| Magic Hound |
| Medusa Group |
| Mofang |
| MuddyWater |
| Mustang Panda |
| OilRig |
| PittyTiger |
| Play |
| Salt Typhoon |
| Sandworm Team |
| Scattered Spider |
| TA505 |
| TEMP.Veles |
| Threat Group-3390 |
| Thrip |
| Tonto Team |
| Turla |
| Volt Typhoon |
| Whitefly |
| Wizard Spider |
| menuPass |


## CQ10 — Lateral Movement tactic'i altındaki teknikleri kullanan gruplar

```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT DISTINCT ?name WHERE {
  ?tac apt:hasName "Lateral Movement" .
  ?t apt:partOfTactic ?tac .
  ?g a apt:ThreatActor ; apt:uses ?t ; apt:hasName ?name .
} ORDER BY ?name
```

**76 satır**

| name |
|---|
| APT-C-36 |
| APT1 |
| APT28 |
| APT29 |
| APT3 |
| APT32 |
| APT39 |
| APT41 |
| APT5 |
| Agrius |
| Akira |
| Aoqin Dragon |
| Aquatic Panda |
| Axiom |
| BRONZE BUTLER |
| BlackByte |
| BlackTech |
| Blue Mockingbird |
| Chimera |
| Cinnamon Tempest |
| Cobalt Group |
| Darkhotel |
| Deep Panda |
| Dragonfly |
| Earth Lusca |
| Ember Bear |
| FIN10 |
| FIN13 |
| FIN6 |
| FIN7 |
| FIN8 |
| Fox Kitten |
| GALLIUM |
| GCMAN |
| Gamaredon Group |
| HAFNIUM |
| HEXANE |
| INC Ransom |
| Indrik Spider |
| Ke3chang |
| Kimsuky |
| Lazarus Group |
| Leviathan |
| LuminousMoth |
| Magic Hound |
| Medusa Group |
| MirrorFace |
| Moses Staff |
| MuddyWater |
| Mustang Panda |
| OilRig |
| Orangeworm |
| Patchwork |
| Play |
| RedCurl |
| Rocke |
| Salt Typhoon |
| Sandworm Team |
| Scattered Spider |
| Silence |
| Star Blizzard |
| Storm-0501 |
| Storm-1811 |
| TeamTNT |
| Threat Group-1314 |
| Threat Group-3390 |
| ToddyCat |
| Tonto Team |
| Tropic Trooper |
| Turla |
| UNC3886 |
| VOID MANTICORE |
| Velvet Ant |
| Volt Typhoon |
| Wizard Spider |
| menuPass |


## CQ11 — En çok tekniğe karşı savunma sağlayan mitigation'lar (Top 10)

```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT ?mName (COUNT(DISTINCT ?t) AS ?techCount) WHERE {
  ?m a apt:Mitigation ; apt:hasName ?mName ; apt:mitigates ?t .
} GROUP BY ?mName ORDER BY DESC(?techCount) LIMIT 10
```

**10 satır**

| mName | techCount |
|---|---|
| User Account Management | 119 |
| Privileged Account Management | 112 |
| Audit | 110 |
| Pre-compromise | 88 |
| Execution Prevention | 79 |
| Disable or Remove Feature or Program | 71 |
| User Training | 60 |
| Restrict File and Directory Permissions | 60 |
| Network Intrusion Prevention | 59 |
| Behavior Prevention on Endpoint | 51 |


## CQ12 — Ransomware kategorisindeki malware'ler ve kullanan gruplar

```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT ?malware ?group WHERE {
  ?m a apt:Ransomware ; apt:hasName ?malware .
  ?g a apt:ThreatActor ; apt:uses ?m ; apt:hasName ?group .
} ORDER BY ?malware ?group
```

**64 satır**

| malware | group |
|---|---|
| Akira | Akira |
| Akira _v2 | Akira |
| Apostle | Agrius |
| Bad Rabbit | Sandworm Team |
| Bazar | EXOTIC LILY |
| Bazar | Wizard Spider |
| BitPaymer | Indrik Spider |
| Black Basta | Storm-1811 |
| BlackByte 2.0 Ransomware | BlackByte |
| BlackByte Ransomware | BlackByte |
| BlackCat | FIN8 |
| BlackCat | Scattered Spider |
| Bumblebee | EXOTIC LILY |
| Bumblebee | TA578 |
| Cheerscrypt | Cinnamon Tempest |
| Clop | Carbanak |
| Clop | TA505 |
| Conti | Wizard Spider |
| DCSrv | Moses Staff |
| Diavol | Wizard Spider |
| Embargo | Storm-0501 |
| GrimAgent | FIN6 |
| GrimAgent | Wizard Spider |
| HUI Loader | APT41 |
| HUI Loader | Cinnamon Tempest |
| HUI Loader | menuPass |
| INC Ransomware | INC Ransom |
| IPsec Helper | Agrius |
| KillDisk | APT38 |
| KillDisk | Lazarus Group |
| KillDisk | Sandworm Team |
| LockerGoga | FIN6 |
| Maze | FIN6 |
| Maze | FIN7 |
| Medusa Ransomware | Medusa Group |
| Megazord | Akira |
| Moneybird | Agrius |
| NotPetya | Sandworm Team |
| Pay2Key | Fox Kitten |
| Pikabot | TA577 |
| Playcrypt | Play |
| Prestige | Sandworm Team |
| QakBot | Storm-1811 |
| QakBot | TA551 |
| QakBot | TA577 |
| Qilin | Moonstone Sleet |
| Qilin | Water Galura |
| REvil | FIN7 |
| REvil | GOLD SOUTHFIELD |
| Ragnar Locker | FIN8 |
| Raspberry Robin | Indrik Spider |
| Ryuk | FIN6 |
| Ryuk | Wizard Spider |
| SocGholish | Indrik Spider |
| SocGholish | Mustard Tempest |
| SystemBC | FIN7 |
| SystemBC | Fox Kitten |
| SystemBC | Wizard Spider |
| TrickBot | TA505 |
| TrickBot | Wizard Spider |
| WannaCry | Lazarus Group |
| WastedLocker | Indrik Spider |
| WhisperGate | Ember Bear |
| Xbash | Rocke |


## CQ13 — (Transitive) T1059.001 hangi tactic'lere ait? (subTechniqueOf zinciri)

```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT DISTINCT ?tactic WHERE {
  ?st apt:mitreId "T1059.001" .
  ?st apt:subTechniqueOf*/apt:partOfTactic ?tac .
  ?tac apt:hasName ?tactic .
}
```

**1 satır**

| tactic |
|---|
| Execution |


## CQ14 — (Alias) "Fancy Bear" diye geçen grup MITRE'da hangi G-ID?

```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT ?gid ?name WHERE {
  ?g apt:aliasName ?al ; apt:mitreId ?gid ; apt:hasName ?name .
  FILTER(LCASE(STR(?al)) = "fancy bear")
}
```

**1 satır**

| gid | name |
|---|---|
| G0007 | APT28 |


## CQ15 — (Class restriction) State-sponsored APT'ler

```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT ?name ?country WHERE {
  ?g a apt:StateSponsoredAPT ; apt:hasName ?name ; apt:attributedTo ?c .
  ?c apt:hasName ?country .
} ORDER BY ?name
```

**0 satır**

_(sonuç yok)_


## CQ15 — (Class restriction) State-sponsored APT'ler

```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT ?name ?country WHERE {
  ?g a apt:APTGroup ; apt:attributedTo ?c ; apt:hasName ?name .
  ?c apt:hasName ?country .
} ORDER BY ?name
```

**143 satır**

| name | country |
|---|---|
| APT-C-23 | Gaza |
| APT-C-23 | [Gaza] |
| APT-C-23 | Palestine |
| APT-C-36 | Colombia |
| APT1 | China |
| APT12 | China |
| APT16 | China |
| APT17 | China |
| APT18 | China |
| APT28 | Russia |
| APT29 | Russia |
| APT3 | China |
| APT30 | China |
| APT32 | Vietnam |
| APT33 | Iran |
| APT37 | North Korea |
| APT39 | Iran |
| APT41 | China |
| APT42 | Iran |
| APT5 | China |
| Agrius | Iran |
| Ajax Security Team | Iran |
| Andariel | North Korea |
| Aoqin Dragon | China |
| AppleJeus | North Korea |
| Aquatic Panda | China |
| Axiom | China |
| BITTER | India |
| BITTER | [South Asia] |
| BRONZE BUTLER | China |
| BlackOasis | Middle East |
| BlackOasis | [Middle East] |
| BlackTech | China |
| CURIUM | Iran |
| Chimera | China |
| Cinnamon Tempest | China |
| Cleaver | Iran |
| Confucius | India |
| Contagious Interview | North Korea |
| CopyKittens | Iran |
| Daggerfly | China |
| Dark Caracal | Lebanon |
| DarkHydrus | Iran |
| Darkhotel | South Korea |
| Deep Panda | China |
| DragonOK | China |
| Dragonfly | Russia |
| Earth Lusca | China |
| Elderwood | China |
| Ember Bear | Russia |
| Equation | United States |
| Evilnum | [Unknown] |
| Ferocious Kitten | Iran |
| Fox Kitten | Iran |
| GALLIUM | China |
| Gallmaker | [Unknown] |
| Gamaredon Group | Russia |
| Gorgon Group | Pakistan |
| Group5 | Iran |
| HAFNIUM | China |
| HEXANE | Iran |
| Higaisa | South Korea |
| Inception | Russia |
| IndigoZebra | China |
| Ke3chang | China |
| Kimsuky | North Korea |
| Lazarus Group | North Korea |
| LazyScripter | [Unknown] |
| Leafminer | Iran |
| Leviathan | China |
| Lotus Blossom | China |
| Machete | [Unknown] |
| Magic Hound | Iran |
| MirrorFace | China |
| Moafee | China |
| Mofang | China |
| Mofang | [Unknown] |
| Molerats | Gaza |
| Molerats | [Gaza] |
| Molerats | Palestine |
| Moonstone Sleet | North Korea |
| Moses Staff | Iran |
| MoustachedBouncer | Belarus |
| MuddyWater | Iran |
| Mustang Panda | China |
| NEODYMIUM | Turkey |
| Naikon | China |
| Nomadic Octopus | Russia |
| OilRig | Iran |
| Orangeworm | [Unknown] |
| PLATINUM | China |
| POLONIUM | Lebanon |
| PROMETHIUM | Turkey |
| Patchwork | India |
| PittyTiger | China |
| Poseidon Group | Brazil |
| Putter Panda | China |
| Rancor | China |
| RedCurl | [Unknown] |
| RedEcho | China |
| Salt Typhoon | China |
| Sandworm Team | Iran |
| Sandworm Team | Russia |
| Scarlet Mimic | China |
| Sea Turtle | Turkey |
| SideCopy | Pakistan |
| Sidewinder | India |
| Silent Librarian | Iran |
| SilverTerrier | Nigeria |
| Sowbug | [Unknown] |
| Star Blizzard | Russia |
| Star Blizzard | [Unknown] |
| Stealth Falcon | United Arab Emirates |
| Strider | United States |
| Suckfly | China |
| TA2541 | [Unknown] |
| TA459 | China |
| TA577 | Russia |
| TEMP.Veles | Russia |
| The White Company | [Unknown] |
| Threat Group-3390 | China |
| ToddyCat | China |
| Tonto Team | China |
| Transparent Tribe | Pakistan |
| Tropic Trooper | China |
| Turla | Russia |
| UNC3886 | China |
| VOID MANTICORE | Iran |
| Velvet Ant | China |
| Volatile Cedar | Lebanon |
| Volt Typhoon | China |
| WIRTE | Middle East |
| WIRTE | [Middle East] |
| WIRTE | Palestine |
| Windshift | Middle East |
| Windshift | [Middle East] |
| Windshift | [Unknown] |
| Winnti Group | China |
| Winter Vivern | Russia |
| Winter Vivern | [Unknown] |
| ZIRCONIUM | China |
| admin@338 | China |
| menuPass | China |


## CQ16 — (Inverse) T1003 tekniğini hangi gruplar kullanıyor?

```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT ?name WHERE {
  ?t apt:mitreId "T1003" .
  ?g a apt:ThreatActor ; apt:uses ?t ; apt:hasName ?name .
} ORDER BY ?name
```

**13 satır**

| name |
|---|
| APT28 |
| APT32 |
| APT39 |
| Axiom |
| BlackByte |
| Ember Bear |
| Leviathan |
| Mustang Panda |
| Poseidon Group |
| Sowbug |
| Storm-0501 |
| Suckfly |
| Tonto Team |


## CQ17 — APT28 ve APT29'un ortak teknikleri

```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT ?techId ?techName WHERE {
  ?a apt:hasName "APT28" ; apt:uses ?t .
  ?b apt:hasName "APT29" ; apt:uses ?t .
  ?t apt:mitreId ?techId ; apt:hasName ?techName .
  FILTER(REGEX(?techId, "^T[0-9]"))
} ORDER BY ?techId
```

**29 satır**

| techId | techName |
|---|---|
| T1005 | Data from Local System |
| T1036.005 | Match Legitimate Resource Name or Location |
| T1059.001 | PowerShell |
| T1068 | Exploitation for Privilege Escalation |
| T1070.004 | File Deletion |
| T1070.006 | Timestomp |
| T1078 | Valid Accounts |
| T1078.004 | Cloud Accounts |
| T1090.002 | External Proxy |
| T1090.003 | Multi-hop Proxy |
| T1098.002 | Additional Email Delegate Permissions |
| T1105 | Ingress Tool Transfer |
| T1110.001 | Password Guessing |
| T1110.003 | Password Spraying |
| T1114.002 | Remote Email Collection |
| T1133 | External Remote Services |
| T1190 | Exploit Public-Facing Application |
| T1199 | Trusted Relationship |
| T1203 | Exploitation for Client Execution |
| T1204.001 | Malicious Link |
| T1204.002 | Malicious File |
| T1505.003 | Web Shell |
| T1528 | Steal Application Access Token |
| T1547.001 | Registry Run Keys / Startup Folder |
| T1566.001 | Spearphishing Attachment |
| T1583.006 | Web Services |
| T1586.002 | Email Accounts |
| T1588.002 | Tool |
| T1595.002 | Vulnerability Scanning |


## CQ18 — Aynı ülkeden olup farklı sektör hedefleyen grup çiftleri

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

**50 satır**

| country | g1 | g2 |
|---|---|---|
| Middle East | BlackOasis | WIRTE |
| [Middle East] | BlackOasis | WIRTE |
| Middle East | BlackOasis | Windshift |
| [Middle East] | BlackOasis | Windshift |
| Lebanon | Dark Caracal | Volatile Cedar |
| Lebanon | Dark Caracal | POLONIUM |
| Iran | Cleaver | Sandworm Team |
| Iran | Cleaver | Group5 |
| Iran | Cleaver | OilRig |
| Iran | Cleaver | CopyKittens |
| Iran | Cleaver | Magic Hound |
| Iran | Cleaver | MuddyWater |
| Iran | Cleaver | Leafminer |
| Iran | Cleaver | DarkHydrus |
| Iran | Cleaver | Fox Kitten |
| Iran | Cleaver | Silent Librarian |
| Iran | Cleaver | Ferocious Kitten |
| Iran | Cleaver | HEXANE |
| Iran | Cleaver | Moses Staff |
| Iran | Cleaver | VOID MANTICORE |
| China | APT18 | Axiom |
| China | APT18 | Moafee |
| China | APT18 | Ke3chang |
| China | APT18 | Deep Panda |
| China | APT18 | PittyTiger |
| China | APT18 | APT30 |
| China | APT18 | DragonOK |
| China | APT18 | admin@338 |
| China | APT18 | Naikon |
| China | APT18 | APT3 |
| China | APT18 | Putter Panda |
| China | APT18 | Threat Group-3390 |
| China | APT18 | Scarlet Mimic |
| China | APT18 | Lotus Blossom |
| China | APT18 | Suckfly |
| China | APT18 | Winnti Group |
| China | APT18 | menuPass |
| China | APT18 | BRONZE BUTLER |
| China | APT18 | TA459 |
| China | APT18 | Leviathan |
| China | APT18 | Elderwood |
| China | APT18 | PLATINUM |
| China | APT18 | Rancor |
| China | APT18 | Tropic Trooper |
| China | APT18 | GALLIUM |
| China | APT18 | APT41 |
| China | APT18 | BlackTech |
| China | APT18 | Mofang |
| China | APT18 | Rocke |
| China | APT18 | Chimera |


## CQ19 — Hem Ransomware hem RAT kullanan gruplar

```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT DISTINCT ?name WHERE {
  ?g a apt:ThreatActor ; apt:hasName ?name .
  ?g apt:uses ?m1 . ?m1 a apt:Ransomware .
  ?g apt:uses ?m2 . ?m2 a apt:RAT .
} ORDER BY ?name
```

**11 satır**

| name |
|---|
| APT38 |
| APT41 |
| Carbanak |
| Cinnamon Tempest |
| FIN6 |
| FIN7 |
| Lazarus Group |
| Sandworm Team |
| Scattered Spider |
| TA505 |
| menuPass |


## CQ20 — En çok teknik kullanan Top 10 grup

```sparql
PREFIX apt: <http://www.semanticweb.org/aptonto#>
SELECT ?name (COUNT(DISTINCT ?t) AS ?techCount) WHERE {
  ?g a apt:ThreatActor ; apt:hasName ?name ; apt:uses ?t .
  ?t apt:mitreId ?tid . FILTER(REGEX(?tid, "^T[0-9]"))
} GROUP BY ?name ORDER BY DESC(?techCount) LIMIT 10
```

**10 satır**

| name | techCount |
|---|---|
| Kimsuky | 130 |
| APT28 | 93 |
| Lazarus Group | 93 |
| Mustang Panda | 85 |
| APT41 | 82 |
| Volt Typhoon | 81 |
| Sandworm Team | 79 |
| APT32 | 78 |
| Magic Hound | 78 |
| OilRig | 76 |
