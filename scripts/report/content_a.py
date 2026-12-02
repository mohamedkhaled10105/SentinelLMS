"""Cover, executive summary and Section 1."""

COVER = {
    "Student Full Name": "Mohamed Khaled Mohamed Hassan",
    "Student ID & Cohort": "CU2300114  |  September Cohort",
    "Submission Date": "05 / 12 / 2026  (final deadline 5 December 2026, confirmed by the module lecturer)",
    "Code Repository / Archive": "SentinelLMS.zip (source code, evidence, risk register); public GitHub repository: "
                                 "https://github.com/mohamedkhaled10105/SentinelLMS",
}

BLOCKS = [
    ("pagebreak",),
    ("toc",),
    ("pagebreak",),
    ("h1", "Executive Summary"),
    ("bl", "Context & Objective",
     "Simpsons University's student data is growing faster than its on-premises data centre can handle. The "
     "servers are mixed and ageing, the single 1 TB storage array is close to full, and the network is flat. The "
     "university is moving teaching onto an electronic Learning Management System (LMS) and wants to use the cloud "
     "where it saves money, without breaking GDPR, FERPA or Egyptian law. As the university's CISO, I assessed the "
     "risks across the infrastructure, the cloud boundary and the application. I then designed the target "
     "architecture and **built and tested a working, security-first LMS, SentinelLMS**, as the reference "
     "implementation of the application, DMZ and data tiers. SentinelLMS is a Django 5.2 and PostgreSQL 16 system "
     "with 15 scoped roles. It runs in a hardened Ubuntu 24.04 virtual machine and is published only through an "
     "outbound Cloudflare Tunnel, behind a ModSecurity web application firewall (WAF)."),
    ("bl", "Key Risk Findings",
     "The risk register holds **101 risks** scored with NIST SP 800-30 and STRIDE on a 5 × 5 matrix. Before "
     "controls, 1 risk is Critical and 57 are High. The Critical risk is phishing that leads to staff account "
     "takeover (R5, 20). The leading High risks are credential stuffing (R1), vulnerable dependencies (R9), "
     "undetected attacks (R85), broken access control/IDOR (R2, R39), injection (R3), leaked secrets (R15), the flat "
     "campus network (R57), takeover of the cloud account (R59), and ransomware that reaches the backups (R63). "
     "Each is mapped to the GDPR, Egypt PDPL 151/2020 and FERPA obligations it would breach."),
    ("bl", "Summary of Security Architecture & Controls",
     "The proposed data centre splits the flat network into DMZ, application, data, management and user VLANs. "
     "These sit behind a high-availability next-generation firewall (NGFW) with IDS/IPS. Personal data stays on "
     "premises, while edge security, static content, e-mail relay and an immutable off-site backup copy move to "
     "the cloud. The application uses: MFA (TOTP) for every account; Argon2id password hashing; scoped role-based "
     "access control (RBAC) with default deny; Fernet field encryption; TLS on every internal link; a SHA-256 "
     "hash-chained audit log that the database itself protects; and ClamAV scanning of every upload. Testing "
     "covered 45/45 OWASP WSTG checks, authenticated OWASP ZAP baseline and active scans, sqlmap, Nikto, "
     "testssl.sh, Nmap, Trivy, pip-audit and 301 automated tests. Every High and Medium finding was fixed and "
     "re-tested (D-01 to D-08). After controls, **no risk is above Medium**: 75 are Low and 26 Medium, and the "
     "26 Medium risks are formally accepted with owners (Section 5.3)."),
    ("p", "**Scope note.** The live prototype runs on one laptop. Docker networks stand in for the VLANs, and the "
          "module lecturer approved a temporary trycloudflare.com address in place of a university domain. "
          "Section 6 and Appendix C list every difference between the prototype and the proposal, and how it "
          "would be closed in production."),
    ("pagebreak",),

    # ------------------------------------------------------------------ Section 1
    ("h1", "1. System Analysis & Regulatory Compliance Scope"),
    ("mlo", "Aligned with MLO 2 & Scenario Background"),
    ("h2", "1.1 Baseline Infrastructure & Asset Inventory"),
    ("bl", "On-Premises Data Center Assets",
     "Table 1 lists the existing estate described in the case study and the weakness that matters most for each "
     "asset. The common pattern is **capacity with no headroom and no segmentation**. One storage array holds "
     "everything, servers are configured differently (so hardening is inconsistent), and every campus PC can "
     "reach every server. Backups sit in the same room as the data they protect."),
    ("table", ["Asset", "Current state (case study)", "Main weakness", "Owner"],
     [["Application and database servers", "Several physical servers with mixed hardware, OS versions and configuration",
       "Inconsistent patching and hardening; each server is a single point of failure (R56)", "System Admin"],
      ["1 TB storage array", "Shared storage for files, databases and backups", "Near capacity as enrolment grows (R55); "
       "ransomware on one host can encrypt everything (R63)", "System Admin"],
      ["Routers and switches", "Campus core and access switching, one routed internal network",
       "Flat network: an infected lab PC can reach the database (R57)", "Network team"],
      ["Perimeter firewall", "Stateful port and address filtering", "No application awareness, IPS or TLS inspection "
       "policy; no DMZ", "Security Officer"],
      ["Backup system", "Local backups on the storage array or tapes in the server room",
       "Not immutable and not off-site; one fire or one ransomware run can destroy both copies (R58, R63)", "System Admin"],
      ["Server room", "Power, cooling and physical access", "Fire, flood, power cut, theft (R58)", "Facilities"],
      ["End-user devices", "Staff PCs, student labs, Wi-Fi", "Phishing target; route to servers (R5, R41, R57)", "IT Helpdesk"],
      ["New LMS (SentinelLMS)", "Django application, PostgreSQL, Redis, file store, logs",
       "Holds every education record: the highest-value target", "CISO / DPO"]],
     [1.35, 1.95, 2.35, 0.95], "On-premises asset inventory and baseline weaknesses"),
    ("bl", "Data Sensitivity Classification",
     "Every data type the LMS stores was given a classification and a confidentiality (C), integrity (I) and "
     "availability (A) rating from 1 (low) to 3 (high). The rating decides the controls: **Restricted** data is "
     "encrypted at field level and its every access is audited, and **Confidential** data is limited by scope. "
     "Table 2 is used again in the DPIA (`docs/report/privacy/dpia.md`) and the records of processing."),
    ("table", ["Data", "Examples (table)", "Class", "C", "I", "A", "Key controls"],
     [["Authentication secrets", "password_hash, mfa_devices.secret, recovery_codes", "Restricted", "3", "3", "2",
       "Argon2id; Fernet-encrypted TOTP secrets; hashed recovery codes; never logged"],
      ["Identity documents", "users.national_id, phone", "Restricted", "3", "2", "1",
       "Fernet field encryption + HMAC blind index; optional fields"],
      ["Grades and transcripts", "grades, grade_changes, exam_sessions", "Confidential (high integrity)", "3", "3", "2",
       "Scoped RBAC; draft/released/locked states; insert-only change history; audit chain"],
      ["Submissions", "submissions, stored_files", "Confidential", "3", "3", "2",
       "ClamAV, SHA-256 receipt (HMAC-signed), owner/offering scope, LUKS disk"],
      ["Advising notes", "advising_links.notes", "Restricted", "3", "2", "1",
       "Fernet encryption; one advisor per advisee; read-only DB role cannot read the column"],
      ["Attendance, enrolments", "attendance_records, enrolments", "Confidential", "2", "3", "2", "Scope per offering"],
      ["Messages and forums", "messages, forum_posts", "Confidential", "2", "2", "2",
       "Contacts-only messaging; content never logged; nh3 sanitising"],
      ["Audit and security logs", "audit_log, security_events, Loki", "Confidential (evidential)", "2", "3", "3",
       "Hash chain, DB triggers, 180-day retention, hashed nightly export"],
      ["Course materials", "materials, course_modules", "Internal", "1", "3", "3",
       "Release dates enforced on the server; WAF; staff-only edit"],
      ["Public information", "privacy notice, security.txt", "Public", "1", "2", "2", "Integrity only"]],
     [1.2, 1.55, 0.95, 0.25, 0.25, 0.25, 2.15], "Data classification with CIA ratings (1 low, 3 high)"),

    ("h2", "1.2 Hybrid Cloud & LMS Migration Scope"),
    ("bl", "Workload Partitioning",
     "I used one rule: **personal data and anything that can change a record stays on premises; work that is "
     "stateless, public or needed for resilience goes to the cloud.** This keeps education records under the "
     "university's physical control and in Egypt (PDPL data-localisation duties). The cloud absorbs the growth that "
     "is most expensive to build on premises: internet-scale DDoS capacity, global caching, and an off-site "
     "backup copy (Table 3)."),
    ("table", ["Workload", "Placement", "Reason"],
     [["LMS application servers, PostgreSQL, Redis, file store", "On premises (VLANs 20 and 30)",
       "All education records and credentials; PDPL localisation; lowest latency to the data"],
      ["Malware scanning (ClamAV workers)", "On premises", "Must see the files before they are released"],
      ["SIEM (Loki, Grafana) and the audit-log export", "On premises (VLAN 40) + off-site backup",
       "Evidential data; 180-day retention under Law 175/2018"],
      ["Edge security: DNS, TLS termination, DDoS, managed WAF, rate limiting", "Cloud (Cloudflare)",
       "Scales without hardware; hides the origin IP; no inbound port opened (Cloudflare Tunnel)"],
      ["Static assets and public pages", "Cloud cache (CDN)", "No personal data; offloads up to most of the bandwidth"],
      ["Transactional e-mail (password reset, alerts)", "Cloud relay over TLS",
       "Deliverability (SPF, DKIM, DMARC); only names and links leave, never records"],
      ["Third backup copy", "Cloud object storage with Object Lock (immutable), second region",
       "Survives a site disaster or ransomware; data is encrypted before it leaves (restic AES-256)"],
      ["Development and CI", "GitHub Actions (cloud)", "No real data; scans every push"]],
     [2.35, 1.75, 2.5], "Workload partitioning between the data centre and the cloud"),
    ("bl", "Budget & Operational Constraints",
     "The design spends money only where an open-source tool cannot carry the risk. The whole software stack is "
     "open source with no licence cost: Django, PostgreSQL, Nginx with ModSecurity, CrowdSec, Fail2ban, the "
     "Grafana stack, restic and ClamAV. Cloudflare's free and Pro plans and object storage are billed per use. "
     "The capital spending goes to three things that remove the highest risks:"),
    ("num", "an HA pair of NGFWs with IPS, which removes the flat network (R57) and the perimeter single point of failure;"),
    ("num", "a second application/database server for replication (R56);"),
    ("num", "a storage expansion with snapshot support (R55)."),
    ("p", "Lower-value spending is deferred, such as a commercial SIEM, hardware security modules and a second "
          "data centre. The prototype proves the point: it reaches a Lynis hardening index of 86 and passes every "
          "security test on a single laptop, at no cost."),

    ("h2", "1.3 Regulatory & Legal Compliance Requirements"),
    ("p", "Simpsons University is in Egypt, so **Egypt's Personal Data Protection Law 151/2020** (with its 2025 "
          "Executive Regulations) and the **Anti-Cyber and IT Crimes Law 175/2018** are binding (Arab Republic of Egypt, 2018, 2020). The **UK GDPR** (European Parliament and Council of the "
          "European Union, 2016; UK Parliament, 2018) applies as good practice for a UK awarding partner, and the brief also requires **FERPA** (United States Congress, 1974). Where they "
          "overlap, SentinelLMS applies the strictest rule. One example is answering access requests in 30 days "
          "(GDPR month) rather than FERPA's 45. The register's *Regulatory impact* column links each risk to these "
          "laws."),
    ("bl", "GDPR Compliance",
     "Table 4 maps each GDPR principle and duty to the control that implements it and to the evidence."),
    ("table", ["GDPR principle / duty", "Technical and organisational control in SentinelLMS", "Evidence"],
     [["Lawfulness, transparency (Art. 5(1)(a), 13)", "Versioned privacy notice that must be accepted at first "
       "sign-in, and again when it changes; acceptance stored with its version in `consents`",
       "`test_first_login_requires_mfa_enrolment_then_privacy_consent`"],
      ["Purpose limitation, minimisation (5(1)(b)-(c))", "Records of processing with a purpose per field; no public "
       "directory; optional, encrypted national ID and phone; advisors see released grades only",
       "`records-of-processing.md`, DPIA"],
      ["Accuracy, rectification (5(1)(d), 16)", "Rectify requests; grade-change workflow with approval",
       "Phase 6 and 8 tests"],
      ["Storage limitation (5(1)(e))", "Nightly retention job (dry run and audit): submissions after study + 1 year, "
       "expired exports, messages deleted by both parties", "`privacy` retention tests"],
      ["Integrity and confidentiality (5(1)(f), 32)", "MFA for all, Argon2id, TLS everywhere, Fernet fields, LUKS disk, "
       "scoped RBAC, WAF, hash-chained audit", "Sections 4 and 5"],
      ["Data-subject rights (Art. 15-21)", "Self-service privacy page: consents, access (full ZIP export behind a fresh "
       "MFA code), rectify, erase (anonymises but keeps legally required records), object; due in 30 days",
       "`test_access_request_export_needs_a_fresh_code_and_only_the_owner_gets_it`"],
      ["Privacy by design, DPIA (Art. 25, 35)", "DPIA completed; default-deny roles; pseudonymised QA results",
       "`docs/report/privacy/dpia.md`"],
      ["Breach notification within 72 hours (Art. 33-34)", "Breach register for the DPO with a 72-hour clock, alerts when "
       "recorded and at 24 h left; NIST SP 800-61 runbook (Nelson et al., 2025); logs to scope the breach",
       "`test_breach_register_72_hour_clock_and_alerts`, `incident-response.md`"],
      ["Accountability (Art. 5(2), 30)", "Records of processing, DPO role, audit chain, this risk register",
       "`records-of-processing.md`"]],
     [1.75, 3.25, 1.6], "GDPR principles mapped to controls and evidence", 8.5),
    ("p", "**72-hour readiness in practice.** Detection does not depend on a person noticing. Grafana alerts fire on "
          "brute force, permission-denial bursts, malware, audit-chain breaks and log gaps (seven alerts proven in "
          "the Phase 11 drill). The runbook then sets out containment steps (lock the account, end sessions, block "
          "at the edge, pause the VM) and the evidence to collect. The DPO records the breach, and the register "
          "counts down to the PDPL/GDPR deadline."),
    ("bl", "FERPA & Privacy Laws",
     "FERPA protects *education records*. In SentinelLMS these are grades, grade changes, submissions, quiz "
     "attempts, attendance, enrolments and advising notes. Table 5 condenses the full mapping in "
     "`docs/report/ferpa-mapping.md`."),
    ("table", ["FERPA requirement (34 CFR 99)", "Safeguard"],
     [["Consent before disclosure (§ 99.30)", "No export, API or sharing feature that discloses records outside the university"],
      ["School officials with a legitimate educational interest; \"reasonable methods\" (§ 99.31)",
       "Scoped RBAC: a lecturer reaches only their offering, a Head of Department their department, an advisor their "
       "advisees; System Administrator, Helpdesk, Security Officer, Executive and QA cannot read grades at all"],
      ["Record of access and disclosure (§ 99.32)", "`record.view` audit entries for gradebooks, transcripts and advisees; "
       "refusals logged as security events"],
      ["Inspect and review (§ 99.10), amendment (§ 99.20)", "Own records visible directly; full export in 30 days; "
       "rectify requests and the grade-change workflow, refusals need a reason"],
      ["Annual notification (§ 99.7)", "Privacy notice v2026-12 has a \"Your rights over your education records\" section"],
      ["Directory information (§ 99.37)", "None designated: stricter than FERPA, so no opt-out is needed"],
      ["Rights belong to the eligible student (§ 99.5)", "No parent, guest or alumni role exists"]],
     [2.4, 4.2], "FERPA requirements and SentinelLMS safeguards"),
    ("p", "**Egyptian law.** PDPL 151/2020 requires: consent and a purpose for each field; a register of "
          "processing; a DPO; data-subject rights; breach notification to the Personal Data Protection Centre; and "
          "keeping data in Egypt. These are met by the same controls, and the data stays on premises. Law 175/2018 "
          "(Art. 2) requires service providers to keep traffic and access logs for 180 days. Loki keeps 180 days "
          "online (`retention_period: 4320h`). A hash-chained nightly export, included in the encrypted backups, "
          "keeps the history beyond that, and lets anyone check that it was not altered later."),
]
