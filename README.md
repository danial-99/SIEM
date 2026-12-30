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
3. Wazuh agents: pehle 2–3 devices (Windows 11, Ubuntu, macOS).
4. Firewall syslog (FortiGate, ASA, pfSense), Suricata aur Zeek.
5. Detection rules, Slack aur email alerts, Prometheus aur Grafana.
6. `WazuhResponseExecutor`: asal Isolate, Scan, aur pfSense par Block. `ResponseExecutor` interface ko implement karein.
7. Testing (EICAR), playbook, backups, privacy policy. **Note:** privacy policy agents lagane (Phase 3) se pehle chahiye.
