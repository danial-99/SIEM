# CompanyGuard SIEM portal

Company ke 35 devices ke liye chhota sa, Splunk jaisa security portal. Is mein yeh hai:
- login, MFA aur roles
- alerts, devices aur blocked IPs
- Isolate, Block IP aur Scan ke buttons
- audit log

**Abhi ki halat (Phase 1):** sab kuch **DEMO** mode mein chalta hai. Data nakli hai (35 devices = 7 OS × 5, plus firewalls aur switches, aur ek hafte ke alerts). Isolate, Block aur Scan sirf simulate hote hain. Kisi asal device ko kuch nahi bheja jata.

## Laptop par chalana (Phase 1, Docker ki zaroorat nahi)

Zaroori: Java 17+ aur Node 20+.

```powershell
$env:CG_DEMO_PASSWORD = 'Apna-Lab-Password-2026'   # 12+ characters, letters aur numbers
powershell -ExecutionPolicy Bypass -File .\start-dev.ps1
```

Ya alag alag:

```powershell
cd backend;  .\mvnw.cmd spring-boot:run     # API: http://localhost:8080
cd frontend; npm install; npm run dev       # Portal: http://localhost:5173
```

Browser mein http://localhost:5173 kholein. Users: `admin`, `analyst`, `viewer`, sab ka password `CG_DEMO_PASSWORD`. Agar yeh set na ho to backend console mein ek random password print hota hai.

Dev mode mein data memory (H2) mein rehta hai, is liye restart par sab reset ho jata hai.

### Tests

```powershell
cd backend;  .\mvnw.cmd test     # login, lockout, MFA, roles, protected assets
cd frontend; npm run build       # TypeScript check + production build
```

## Roles

| Role | Kya kar sakta hai |
|---|---|
| ADMIN | Sab kuch: Isolate, Block IP, users, audit log |
| ANALYST | Alerts handle karna (acknowledge, resolve, notes) aur Scan |
| VIEWER | Sirf dekhna |

## Hifazati qawaid (code mein lagu)

- Har Isolate, Block aur Scan ke liye **wajah likhna zaroori** hai. Sab kuch audit log mein jata hai, aur har action wapas liya ja sakta hai (unisolate / unblock).
- **Protected assets** kabhi isolate nahi ho sakte: Wazuh manager, firewalls, Proxmox.
- **Protected IPs** kabhi block nahi ho sakte. Yeh list `backend/src/main/resources/application.yml` mein `cg.response.protected-ips` par hai. **Apne asal office subnets yahan likhein.**
- Sirf IP likhi ja sakti hai, hostname nahi (DNS lookup nahi hota).
- 5 ghalat login ke baad account 15 minute ke liye band ho jata hai. Ghalat login par bas aam sa error aata hai, is se pata nahi chalta ke username sahi tha ya nahi.
- MFA (TOTP: Google ya Microsoft Authenticator). Jab tak MFA off ho, har page par yaad dihani aati hai.
- Kisi ka role badlein ya use disable karein to asar foran hota hai, purana token kaam nahi karta.
- Aakhri admin ko hataya nahi ja sakta.
- `CG_RESPONSE_MODE=LIVE` abhi har action ko **mana** karta hai. Asal integration Phase 6 mein aayegi.

## Phase 2 lab: Wazuh + PostgreSQL (Docker)

Zaroori: Docker Desktop aur Ubuntu WSL distro (Docker integration on). Laptop par kam az kam 8 GB RAM free.

**Pehli dafa (sirf ek baar):**

```powershell
wsl -u root bash infra/wazuh/setup-wazuh.sh <laptop-ki-LAN-IP>   # Wazuh 5.0 single-node, certificates, random passwords
wsl -u root bash infra/make-portal-env.sh                       # .env banata hai, portal password print karta hai
```

**Har dafa (restart ke baad bhi):**

```powershell
powershell -ExecutionPolicy Bypass -File .\start-lab.ps1
```

Yeh pehle Docker Desktop, phir Ubuntu ke andar se Wazuh, phir portal start karta hai. Restart ke baad Docker khud Wazuh chalane ki koshish karta hai lekin Ubuntu abhi up nahi hota, is liye containers exit code 127 ke saath ruk jate hain. Yeh script us masle ko theek karta hai.

| Kya | Kahan |
|---|---|
| Portal | http://127.0.0.1:3000 (users: `admin`, `analyst`, `viewer`, password `.env` mein `CG_DEMO_PASSWORD`) |
| Wazuh dashboard | https://localhost:8443 (user `admin`, password: `setup-wazuh.sh` ke aakhir mein likhi command se) |
| Wazuh API | sirf `127.0.0.1:55000`; portal isay andar ke Docker network se TLS (Wazuh root CA) ke saath padhta hai |
| Agent ports | 1517 (5.x), 1514/1515 (4.x): LAN par khule, Phase 3 ke liye |

## Phase 3: asal devices (Wazuh 5.0 agents)

Wazuh 5.0 mein agent **enrollment token** se judta hai (port 1517). Har token sirf ek dafa chalta hai aur 2 din mein khatam ho jata hai.

```powershell
# 1. Isi laptop par: naye device ke liye token (file mein save hota hai, screen par nahi aata)
powershell -ExecutionPolicy Bypass -File infra\agents\new-enrollment-token.ps1 -Name lt-ali
# 2. Naye laptop par, PowerShell "Run as administrator" mein (token file aur script wahan copy karein):
powershell -ExecutionPolicy Bypass -File install-windows-agent.ps1 -TokenFile .\lt-ali.token -AgentName lt-ali
```

Install script official MSI ka SHA512 aur Wazuh, Inc ka digital signature check karti hai, aur agent ko `windows` group mein daalti hai. Group ki settings privacy policy ke mutabiq hain (`infra/wazuh/groups/windows/agent.conf`).

**Pehla agent judte hi portal LIVE ho jata hai:**
- demo data hamesha ke liye hat jata hai, lekin audit log rehta hai
- Devices Wazuh se har minute update hote hain
- Wazuh ki findings (`low` aur us se upar) har 30 second mein portal ke Alerts ban jati hain (`CG_WAZUH_MIN_ALERT_LEVEL`)
- har user ke liye MFA lazmi ho jata hai, us ke baghair sirf Settings khulti hai

Search mein indexes: `wazuh` (device logs), `findings` (rule matches), `network`, `alerts`, `_internal` (sirf naam lene par). Splunk jaise chhote field naam bhi chalte hain: `host`, `user`, `src_ip`, `action`, `EventCode`, `signature`, `severity`.

## IP ki location (GeoIP)

Har public IP ke saath mulk, sheher aur ISP (ASN) aata hai: Search mein `src_country`, `src_city`, `src_org`, `src_asn`, aur alert ki tafseel mein IP ke saath. Office ke IP par us device aur us ke user ka naam aata hai.

- Data: **DB-IP Lite** (muft, open data, CC BY 4.0, company use ki ijazat). Shart yeh hai ke credit diya jaye: *IP data by DB-IP* (https://db-ip.com).
- Backend har mahine `db-ip.com` se nayi file download karta hai aur woh SHA-1 check karta hai jo DB-IP apne page par deta hai. File `geoip` volume mein rehti hai. Lookup isi server par hota hai, is liye koi IP bahar nahi jata.
- Band karne ke liye: `.env` mein `CG_GEOIP_ENABLED=false`.
- Kisi bande ka **naam** kisi bahar ke IP se nahi milta. Sirf mulk, sheher aur ISP milte hain.

## Search (Splunk jaisa)

Portal mein **Search** page (sirf Admin aur Analyst ke liye) Splunk SPL ki tarah kaam karta hai:

```
index=wazuh sourcetype=linux_secure action=failure NOT user=root
  | stats count dc(user) as users by src_ip | where count>20 | sort -count | head 10
```

- Commands: `search`, `where`, `stats` (count, dc, sum, avg, min, max, values), `timechart`, `top`, `rare`, `table`, `fields`, `sort`, `head`, `tail`, `dedup`, `rename`
- Time picker, ya search ke andar `earliest=-15m` / `-7d@d` / `@d`
- Timeline, fields sidebar (field par click karne se top values aate hain, value par click karne se woh search mein jud jati hai), aur Events / Statistics / Visualization tabs
- Saved searches (private ya team ke saath shared)
- Har search audit log mein jati hai

Indexes: `alerts` (portal ke alerts, hamesha), `wazuh` aur `network` (abhi demo logs: Windows, Linux, macOS, FortiGate, ASA, pfSense, Suricata, Zeek, Cisco).

**Asal Wazuh data ke liye** indexer mein read-only user banayein (admin password screen par nahi aata):

```powershell
wsl -u root bash infra/wazuh/create-portal-reader.sh
docker compose up -d backend
```

Is ke baad Search demo logs ki jagah Wazuh indexer (`wazuh-*`) padhta hai. Agents (Phase 3) lagne tak wahan data kam hoga.

Dashboard par "Wazuh 5.0.0 connected" aur agents ki ginti nazar aati hai. Phase 2 mein portal Wazuh se **sirf padhta** hai. Alerts aur devices abhi bhi demo data hain, aur PostgreSQL mein restart ke baad bhi rehte hain.

## Structure

```
backend/   Spring Boot 4 (Java 17): REST API, JWT + TOTP MFA, JPA
  domain/    entities (Device, Alert, BlockedIp, ResponseAction, AuditEntry, AppUser)
  service/   business rules; ResponseExecutor = DEMO (ab) / LIVE (Phase 6)
  demo/      demo data seeder
frontend/  React 19 + TypeScript (Vite): portal UI
```

## Agle phases

1. ~~Design aur demo portal~~ ✅
2. ~~Lab: Wazuh 5.0 single-node Docker, PostgreSQL, portal ↔ Wazuh API (read-only)~~ ✅
3. Wazuh agents: pehle 2–3 devices. 🔄 Abhi chal raha hai: pehla Windows 11 laptop juda hua hai, colleague ka laptop, Mac aur RHEL baqi hain.
4. Firewall syslog (FortiGate, ASA, pfSense), Suricata aur Zeek.
5. Detection rules, Slack aur email alerts, Prometheus aur Grafana.
6. `WazuhResponseExecutor`: asal Isolate, Scan, aur pfSense par Block. `ResponseExecutor` interface ko implement karein.
7. Testing (EICAR), playbook, backups, privacy policy. **Note:** privacy policy agents lagane (Phase 3) se pehle chahiye.
