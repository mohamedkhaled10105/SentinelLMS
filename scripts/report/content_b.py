"""Sections 2 and 3."""
import json
from pathlib import Path

HERE = Path(__file__).parent
REG = {r["id"]: r for r in json.loads((HERE / "register.json").read_text(encoding="utf-8"))}
FIGS = HERE / "figs"
EV = Path(r"C:\Users\hp\Desktop\SentinelLMS\docs\evidence")

SHORT_REG = {
    "UK GDPR Art. 5(1)(f), 32, 33-34": "GDPR Art. 5(1)(f), 32-34; PDPL; FERPA § 99.30-31 (disclosure)",
    "UK GDPR Art. 32(1)(b)-(c)": "GDPR Art. 32(1)(b)-(c) availability; breach if data lost",
    "UK GDPR Art. 5(1)(c),(e)": "GDPR Art. 5-7, 12-22; PDPL; FERPA § 99.7, 99.10 (rights)",
    "FERPA 99.20": "FERPA § 99.20; GDPR Art. 5(1)(d) (accuracy)",
    "Egypt Law 175/2018": "Law 175/2018 (log retention); GDPR Art. 5(2)",
    "UK GDPR Art. 32 (encryption": "GDPR Art. 32; Art. 33-34 if exploited",
}


def level(s):
    return "Critical" if s >= 20 else "High" if s >= 10 else "Medium" if s >= 5 else "Low"


def short_reg(text):
    for k, v in SHORT_REG.items():
        if text.startswith(k):
            return v
    return text


def reg_rows(ids):
    rows = []
    for i in ids:
        r = REG[i]
        s = r["L"] * r["I"]
        rows.append([i, r["asset"], r["risk"], short_reg(r["reg"]), r["L"], r["I"], s, level(s)])
    return rows


KEY = ["R5", "R1", "R9", "R85", "R2", "R3", "R15", "R39", "R57", "R59", "R63", "R92", "R4", "R8", "R10", "R14",
       "R55", "R56", "R58", "R61", "R62", "R6", "R11", "R74", "R91", "R100"]

BLOCKS = [
    ("pagebreak",),
    ("h1", "2. Comprehensive Risk Assessment (25% of Mark)"),
    ("mlo", "Aligned with MLO 2 & Milestone 1"),
    ("h2", "2.1 Risk Assessment Methodology"),
    ("bl", "Framework & Scoring Criteria",
     "I used **NIST SP 800-30 Rev. 1** (Joint Task Force, 2012) as the process: prepare, identify threats, score, "
     "treat and monitor. It is aligned with **ISO/IEC 27005:2022** (ISO/IEC, 2022b) and the module's risk-management lecture (Hataba, 2026d), so the register can feed an ISO 27001 ISMS. "
     "Threats were found with **STRIDE** (Shostack, 2014), applied to every element and data flow of the DFD "
     "(Section 4.2, Figure 4) and of the data-centre design (Figure 2). Each risk is scored twice on a 5 × 5 matrix: "
     "*inherent* (before controls) and *residual* (after them), as Likelihood × Impact (Table 6). The register "
     "was reviewed at the end of every build phase, and the *Phase added* column shows when each risk was found. "
     "It grew from 14 risks in the proposal to 101."),
    ("table", ["Score", "Likelihood", "Impact"],
     [["1", "Rare: less than once in 5 years", "Negligible: no data exposed, no downtime"],
      ["2", "Unlikely: once in 2-5 years", "Minor: brief outage, no personal data"],
      ["3", "Possible: about once a year", "Moderate: a few users' data, or hours of outage"],
      ["4", "Likely: several times a year", "Major: many users, grades affected, a day's outage"],
      ["5", "Almost certain: monthly or more", "Severe: institution-wide breach, grade integrity lost, legal penalties"]],
     [0.6, 2.6, 3.4], "Likelihood and impact scales. Level = L × I: Low 1-4 (accept and monitor), Medium 5-9 (mitigate "
                      "within the milestone), High 10-16 (mitigate before go-live), Critical 20-25 (block go-live)"),

    ("h2", "2.2 Threat & Vulnerability Identification"),
    ("bl", "On-Premises Infrastructure Risks",
     "**Capacity exhaustion (R55, inherent 9):** submissions, logs and backups compete for the same 1 TB array. "
     "Once it fills, the database stops writing. **Single points of failure (R56, 9):** one database server and "
     "one perimeter firewall, so a disk or power-supply fault stops every course. **Flat network (R57, 15):** "
     "any infected lab PC or compromised staff laptop can reach PostgreSQL and the file servers directly, and "
     "that is the path ransomware takes. **Ransomware reaching the backups (R63, 15):** backups on the same array "
     "and network are encrypted along with the data. **Physical and environmental threats (R58, 10):** fire, flood, "
     "power loss or theft in a single server room. In the prototype the same threats appear as laptop failure "
     "(R8), laptop theft (R12), the VM being off (R14), backups on the laptop's own disk (R91) and clock drift "
     "breaking MFA (R100, found in the rehearsal)."),
    ("bl", "Cloud Integration Risks",
     "**Misconfigured IAM / cloud account takeover (R59, 15):** an attacker with the Cloudflare login could "
     "redirect DNS, replace the tunnel or switch off the WAF. **Insecure cloud APIs and tokens (R15, R59):** API "
     "tokens and the tunnel token are credentials and must be scoped and kept in secrets. **Shared-responsibility "
     "gap (R61, 12):** assuming the edge WAF protects the origin, when Cloudflare only protects traffic that "
     "passes through it. **Data in transit on the hybrid link (R62, 10):** traffic between the edge and the origin "
     "must be encrypted and the origin authenticated. **Over-sharing with processors (R60):** e-mail relays and "
     "backup providers must only receive what they need."),
    ("bl", "Web Application / LMS Risks",
     "The LMS was checked against every OWASP Top 10:2025 category (OWASP Foundation, 2025a). **Broken access control (A01):** IDOR on "
     "grades and submissions (R2, 15), a new page that forgets the scope check (R39, 15), privilege creep (R36, "
     "R94) and an insider granting themself a role (R37). **Injection (A05):** SQL injection and stored or "
     "reflected XSS through forums, course pages and announcements (R3, R47, R66), and CSV formula injection in "
     "exports (R78). **Authentication failures (A07):** credential stuffing (R1), phishing (R5, 20), helpdesk "
     "social engineering (R31), session hijacking (R34), reset-link leakage (R32) and account enumeration (R33). "
     "**Integrity failures (A08):** grade tampering (R6), back-dated submissions (R50), quiz cheating (R51). "
     "**Supply chain (A03):** vulnerable dependencies and images (R9, R95). **Logging failures (A09):** attacks "
     "that go unnoticed (R85, 16), logs deleted or altered (R13, R86, R88). File uploads add malware and polyglot "
     "files (R4, R45, R46)."),
    ("img", FIGS / "fig_heatmaps.png", "Inherent and residual heat maps of all 101 risks (from the register's "
                                        "Heat Map sheets)", 6.6),

    ("h2", "2.3 Risk Register"),
    ("p", "Table 7 shows the 26 most important risks across the infrastructure, cloud and application layers, "
          "with their inherent scores. The full register of 101 risks, with STRIDE category, controls, residual "
          "score, owner, status and evidence, is in Appendix A and in `docs/risk/SentinelLMS_Risk_Register.xlsx`."),
    ("table", ["Risk ID", "Asset / Component", "Threat & Vulnerability", "Regulatory Impact", "L", "I", "Score", "Severity"],
     reg_rows(KEY), [0.45, 1.1, 2.05, 1.6, 0.27, 0.27, 0.42, 0.62],
     "Key risks (inherent scores, before controls)", 8, True, 7),
    ("p", "Two observations shaped the plan. First, the highest-scoring risks are about **people and identity** "
          "(R5, R1) and **detection** (R85), not exotic exploits, so MFA for everyone and alerting came first. "
          "Second, the scenario's data-centre risks (R55-R63) cannot be closed by application code. They need the "
          "network and backup redesign in Section 3.3, which is why their residual scores stay Medium until that "
          "investment is made."),

    # ------------------------------------------------------------------ Section 3
    ("pagebreak",),
    ("h1", "3. Mitigation Plan & Hybrid Security Architecture (20% of Mark)"),
    ("mlo", "Aligned with MLO 1, MLO 2, MLO 3 & Milestone 2"),
    ("h2", "3.1 Risk Treatment Plan"),
    ("bl", "Prioritized Mitigation Roadmap",
     "95 risks are **mitigated**, 1 is **avoided** (R84: the log collector never gets the Docker socket), and 5 "
     "Low or Medium risks are **accepted** with a reason (R28, R35, R42, R90, R98). Two risks are partly "
     "**transferred**: DDoS absorption to Cloudflare's network under its service terms (R10), and the financial "
     "impact of a site disaster to cyber insurance (R58, recommended). Table 8 orders the work by risk reduction "
     "per unit of cost. Phase 0 is already built and tested in SentinelLMS; Phases 1-3 are the data-centre "
     "programme."),
    ("table", ["Phase / timing", "Risks", "Treatment and controls", "Cost / benefit"],
     [["**0. Built (prototype)**", "R1, R5, R29-R34", "Mitigate: TOTP MFA for every account, Argon2id, 12-character minimum + "
       "breached-password check, lockout after 5 failures, per-IP throttle, new-device e-mail alerts, awareness page",
       "Software only; removes the Critical risk (R5 20 → 8)"],
      ["", "R2, R39, R52, R69", "Mitigate: one central scoped-RBAC checker, default deny, access-matrix tests for every role",
       "Development time; IDOR found 0 times in 45 WSTG checks"],
      ["", "R3, R47, R66, R78", "Mitigate: ORM only, auto-escaping, nh3, strict CSP, ModSecurity CRS 4, CSV escaping",
       "Open source; sqlmap and ZAP found no injection"],
      ["", "R4, R45, R46", "Mitigate: libmagic allow-list, ClamAV fail-closed, quarantine, forced download with sandbox CSP",
       "One container (1.5 GB RAM)"],
      ["", "R9, R15, R16, R95", "Mitigate: hash-pinned dependencies, pip-audit, Trivy, Semgrep, Dependabot, Docker secrets, "
       "`check --deploy` in CI", "Free CI minutes; blocks bad releases"],
      ["", "R13, R85, R86, R88, R92", "Mitigate: Loki + Grafana, 10 alerts mapped to MITRE ATT&CK (MITRE, 2026), hash-chained audit log, nightly "
       "hashed export, AIDE, auditd", "Open source; detection in minutes instead of never"],
      ["**1. 0-3 months**", "R57, R19, R62", "Mitigate: VLANs, DMZ, HA NGFW with IPS; TLS on every internal link (done in prototype)",
       "Largest capital item; removes the ransomware path"],
      ["", "R63, R91, R8", "Mitigate: 3-2-1 backups with an immutable off-site copy, monthly restore test",
       "Low: object storage billed per GB"],
      ["", "R59, R61", "Mitigate: university domain on Cloudflare with hardware-key MFA, scoped API tokens, DNSSEC, "
       "Authenticated Origin Pulls; edge rate rules", "Cloudflare Pro per month; closes F-01 (TLS 1.0/1.1)"],
      ["**2. 3-6 months**", "R56, R14, R90", "Mitigate: second app server, PostgreSQL streaming replica, documented failover",
       "One server; RTO from a day to under 4 hours"],
      ["", "R55", "Mitigate: storage expansion, quotas (25 MB/file, 10 submissions/hour), retention job, disk alerts",
       "Expansion shelf; avoids a hard outage"],
      ["**3. 6-12 months**", "R5, R41, R31", "Mitigate further: FIDO2 security keys for privileged staff, phishing "
       "simulations, helpdesk identity-check script", "Keys for a small privileged group"],
      ["", "R58", "Transfer + mitigate: cyber insurance; fire suppression and UPS in the server room; second site "
       "for backups", "Insurance premium against a catastrophic loss"],
      ["**Accepted**", "R28, R35, R42, R90, R98", "Accept: Low/Medium, controls in place, owner signs off (Section 5.3)",
       "Further spending not justified"]],
     [1.05, 1.15, 3.0, 1.4], "Prioritised risk treatment roadmap", 8.5),

    ("h2", "3.2 Critical Evaluation of Cryptographic & Authentication Methods (MLO 1)"),
    ("bl", "Authentication & Access Control Evaluation",
     "Table 9 compares the options I considered and gives the reason for each choice."),
    ("table", ["Decision", "Options compared", "Choice and justification"],
     [["Second factor", "SMS OTP; **TOTP** (RFC 6238); **FIDO2/WebAuthn** passkeys",
       "**TOTP for every account now, WebAuthn next.** SMS is weak to SIM swap and NIST SP 800-63B-4 restricts it (Temoshok et al., 2025). "
       "WebAuthn (W3C, 2021) is phishing-resistant, because the key is bound to the origin, so it would fully close R5. But it "
       "needs a security key or a modern device for every student, and recovery is harder. TOTP (M'Raihi et al., 2011) works on any phone "
       "at no cost. It is still phishable in real time, so it is backed by new-device alerts, short sessions and "
       "replay protection: a code is accepted only once, and the wait doubles after each wrong code. WebAuthn for "
       "privileged staff is roadmap Phase 3."],
      ["Single sign-on", "Local accounts; **OAuth 2.0 / OpenID Connect** with the university IdP; SAML",
       "**Local accounts with MFA in the prototype**, because the case study has no identity provider yet. OIDC "
       "(Sakimura et al., 2014), with the authorisation-code flow and PKCE, is the right target: one place to disable leavers (R36), central MFA, "
       "fewer passwords to steal. Its risk is concentration: one compromised IdP opens every system, so the IdP "
       "itself needs phishing-resistant MFA. OAuth 2.0 alone (Hardt, 2012) is authorisation, not authentication. OIDC adds the "
       "signed ID token that the LMS must validate (issuer, audience, nonce)."],
      ["Access control model", "**RBAC**; **ABAC**; ACLs",
       "**Scoped RBAC** (Sandhu et al., 1996): 15 roles, each granted *within a scope* (institution, faculty, "
       "department, programme, offering, student). This adds the one attribute that matters most here, "
       "organisational position, without full ABAC (Hu et al., 2014). Rules stay auditable: a reviewer can read "
       "who can do what from the catalogue. Pure ABAC would express time or location rules (e.g. release dates), "
       "but every policy becomes code that must be tested. Those few cases are enforced in services instead "
       "(release dates, grade locks, quiz windows)."]],
     [1.05, 1.6, 3.95], "Authentication and access-control options", 8.5),
    ("bl", "Encryption & Key Management Evaluation",
     "Table 10 compares the encryption options for data at rest, data in transit and stored credentials."),
    ("table", ["Purpose", "Options compared", "Choice and justification"],
     [["Data at rest (fields)", "**AES-256-GCM** (AEAD); **Fernet** (AES-128-CBC + HMAC-SHA256); database **TDE**",
       "**Fernet at application level + LUKS2 (AES-XTS-512) for the whole data disk.** TDE (or a LUKS-only design) "
       "protects stolen disks but not a stolen database dump or a read-only reporting role, because the database "
       "decrypts for anyone who can query. Field encryption in the application means PostgreSQL only ever holds "
       "ciphertext for national IDs, MFA secrets and advising notes. AES-256-GCM would give a larger key and "
       "faster AEAD. Fernet was chosen because its well-reviewed construction (random IV, encrypt-then-MAC) leaves "
       "no nonce-reuse risk, which GCM has with 96-bit random nonces at scale, and it has built-in key rotation "
       "(MultiFernet) (Python Cryptographic Authority, 2026; Hataba, 2026b). AES-128 stays outside the reach of brute force; the 256-bit margin matters mainly against "
       "future quantum attacks (Grover)."],
      ["Key management", "Keys in code or env; Docker secrets; KMS/HSM",
       "**Docker secrets files** (0600, never in images, environment variables or Git), generated per "
       "environment; separate keys for Fernet, the blind index (HMAC) and receipts; rotation by adding a new Fernet "
       "key first. Production target: keys in an HSM or cloud KMS, so the key and the data are never in the same "
       "backup."],
      ["Data in transit", "TLS 1.2; **TLS 1.3**; IPsec",
       "**TLS 1.3 preferred, 1.2 minimum** (Rescorla, 2018; McKay and Cooper, 2019). TLS 1.3 removes RSA key "
       "exchange, CBC and static DH, and every handshake has forward secrecy. The origin offers only 1.2/1.3 "
       "(testssl). The internal links (Django → PostgreSQL and Redis) use TLS with certificate verification "
       "against a private P-256 CA (`verify-full`), and PostgreSQL reports `TLS_AES_256_GCM_SHA384`. The hybrid "
       "link uses IPsec IKEv2 with AES-256-GCM."],
      ["Credential storage", "**Argon2id**; **bcrypt**; PBKDF2",
       "**Argon2id** (Biryukov et al., 2021), the OWASP first choice (OWASP Foundation, 2026): memory-hard, so GPU and ASIC cracking cost far more than "
       "for bcrypt, which uses only 4 KB of memory and truncates passwords at 72 bytes. PBKDF2 is acceptable only "
       "when FIPS is required. The cost is server memory per login, which is acceptable at university scale and "
       "limited further by the login rate limits."],
      ["Integrity", "Plain logs; **SHA-256 hash chain**; digital signatures",
       "**Hash chain enforced by database triggers** (Hataba, 2026c) for the audit log, and **HMAC-SHA256** receipts for "
       "submissions. Signatures would add non-repudiation against the operator. That is a roadmap item, together "
       "with off-site anchoring of the chain head."]],
     [1.05, 1.6, 3.95], "Encryption, key management and hashing options", 8.5),

    ("h2", "3.3 Data Center Expansion & Secure Cloud Integration (MLO 3)"),
    ("bl", "Network Segmentation & Perimeter Defense",
     "Figure 2 is the target design, applying the defence-in-depth and segmentation principles of Hataba (2026a). The flat network becomes **five security zones**: a **DMZ** (VLAN 10) with "
     "the reverse proxy and WAF; an **application** VLAN (20); a **data** VLAN (30) with no route to the "
     "internet; a **management** VLAN (40) reachable only through a bastion with key-only SSH and MFA; and "
     "separate **user** VLANs (50-90), where guest and IoT networks have no route to the LMS at all. An **HA "
     "pair of next-generation firewalls** enforces a default-deny policy between zones (users → DMZ 443; DMZ → "
     "App 8443; App → Data 5432/6379; Mgmt → all through the bastion). **IDS/IPS** inspects north-south "
     "traffic inline, with a SPAN sensor on east-west traffic to catch lateral movement. Publishing uses an "
     "**outbound-only Cloudflare Tunnel** (Cloudflare, 2026) from the DMZ, so no inbound port is open at all. The cloud backup "
     "uses a **site-to-site IPsec VPN**, or a dedicated interconnect if volumes grow. SentinelLMS already "
     "implements this zoning on one host (Figure 3). The edge, app, data and monitoring Docker networks play the "
     "role of the VLANs, and Nmap from inside the edge network confirmed that it reaches only Nginx 8443 (T-23)."),
    ("img", FIGS / "fig_network.png", "Proposed network and security architecture for Simpsons University: VLAN "
                                       "segmentation, DMZ, NGFW, IDS/IPS and encrypted links to the cloud", 6.7),
    ("img", FIGS / "fig_deploy.png", "SentinelLMS as deployed: the same zones as Docker networks inside one hardened VM",
     6.7),
    ("bl", "Business Continuity & Disaster Recovery (BCDR)",
     "Recovery objectives follow NIST SP 800-34 (Swanson et al., 2010) and the classification in Table 2 (Table 11). Backups follow "
     "**3-2-1 with one immutable copy**:"),
    ("bl", "**three copies:** live data, a local backup server and cloud object storage;"),
    ("bl", "**two media:** array snapshots and backup disks;"),
    ("bl", "**one copy off-site and immutable:** Object Lock, so ransomware with admin rights cannot delete it, "
           "even though it can reach the backup server."),
    ("p", "All copies are encrypted with restic (AES-256) before leaving the server, so the cloud provider holds "
          "ciphertext only."),
    ("table", ["Service / data", "RPO", "RTO", "How it is met"],
     [["Grades, records (PostgreSQL)", "15 min (target); 24 h (prototype)", "4 h",
       "Streaming replica + WAL archiving; nightly `pg_dump` in restic"],
      ["Submissions and materials (file store)", "24 h", "8 h", "Nightly restic snapshot; array snapshots hourly (target)"],
      ["Audit and security logs", "24 h", "24 h", "Hash-chained nightly export, included in backups"],
      ["Whole LMS after site loss", "24 h", "48 h", "Rebuild from Git + scripts (`harden.sh`, `quicktunnel_up.sh`) "
       "and restore from the off-site copy"]],
     [1.8, 1.25, 0.6, 2.95], "Recovery objectives"),
    ("p", "**Failover procedures.** Against a server failure, the replica is promoted and the tunnel connector on "
          "the standby host takes over. Against **ransomware**, the runbook isolates the affected VLAN at the "
          "NGFW, revokes credentials, rebuilds hosts from scripts rather than cleaning them, and restores from the "
          "immutable copy older than the infection. Against a **natural disaster**, the service is restored at a "
          "secondary site or in cloud compute from the off-site copy. Personal data is restored only into an "
          "Egyptian region, or on premises, to meet PDPL. **What is proven today:** the nightly restic backup "
          "(7 daily, 4 weekly, 6 monthly) and an automatic **monthly restore test**. The test restores into a "
          "scratch database and compares row counts with the live data: on the first run, 11 users and 12 audit "
          "rows matched. The prototype's backup repository is on the laptop's disk rather than two external "
          "drives, which is a recorded deviation (R91)."),
]
