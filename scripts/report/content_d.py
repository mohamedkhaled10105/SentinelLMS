"""Section 6, references and appendices."""
import json
from pathlib import Path

HERE = Path(__file__).parent
REG = json.loads((HERE / "register.json").read_text(encoding="utf-8"))
ACCESSED = "[2 December 2026]"


def level(s):
    return "Critical" if s >= 20 else "High" if s >= 10 else "Medium" if s >= 5 else "Low"


BLOCKS = [
    ("pagebreak",),
    ("h1", "6. Conclusion & Future Recommendations (15% of Mark)"),
    ("mlo", "Aligned with Milestone 5"),
    ("bl", "Overall Security Evaluation",
     "The evaluation shows that Simpsons University's main exposure is not the LMS software itself. It is "
     "**identity, a flat network, and backups that share the fate of the data**. The proposed architecture deals "
     "with each at the layer where it belongs. The **security policy** is enforced in code rather than in a "
     "document only: least privilege and default deny (scoped RBAC, tested for every role), separation of duties "
     "(TA, Lecturer and Registrar), MFA for every account, encryption at rest and in transit, and accountability "
     "through an audit trail the database itself refuses to change. **GDPR and FERPA obligations** are met "
     "with working features rather than promises: consent records, a privacy page with every data-subject right, "
     "exports behind step-up MFA, erasure that keeps legally required records, a 72-hour breach register, and "
     "no parent or directory disclosure. On **budget**, the whole application and monitoring stack is open "
     "source. The proof is a laptop-hosted prototype that passes 45/45 WSTG checks, an authenticated ZAP active "
     "scan with no High findings, and a Lynis index of 86. Capital spending is focused on the three items that "
     "remove the remaining Medium risks: segmentation, replication and immutable off-site backups."),
    ("p", "The work also showed the limits of testing in isolation. Four real defects (D-05 to D-08) appeared only "
          "when the system was rehearsed on its production VM: large uploads, cookies in the WAF audit log, a "
          "default error page, and clock drift that broke MFA. Each became a test case and a register entry. That "
          "is the strongest argument for the roadmap's continuous testing in production-like environments."),
    ("p", "**Deviations from the proposal**, each agreed or recorded in the register:"),
    ("table", ["Proposal", "Delivered", "Reason / treatment"],
     [["University domain on Cloudflare (DNSSEC, named tunnel, Full (strict) TLS, edge WAF and rate rules)",
       "Cloudflare quick tunnel (`*.trycloudflare.com`), live during the viva",
       "Approved by the module lecturer; the domain was not available in time. The origin WAF, rate limits and TLS "
       "are unchanged; R42 accepted, F-01 noted"],
      ["Brevo SMTP with SPF/DKIM/DMARC", "Mailpit catches all mail on the VM (shown through an SSH tunnel)",
       "Follows from the missing domain; no mail leaves the system"],
      ["Backups on two external drives", "restic repository off the VM, on the laptop disk", "R91; one setting "
       "(`RESTIC_REPOSITORY`) moves it to USB drives"],
      ["MFA for staff", "MFA for **every** account, students included", "Stronger than proposed"],
      ["36 tables", "38 tables (`personal_data_breaches`, `exam_sessions`)", "Breach register and exam timetables"],
      ["Egypt PDPL, UK GDPR", "Plus a FERPA mapping", "Required by the final brief"],
      ["2 vCPU VM, chrony", "4 vCPU VM, systemd-timesyncd", "Rehearsal: database timeouts on 2 vCPU; NTP off (R100)"]],
     [2.2, 2.0, 2.4], "Deviations from the Milestone 1 proposal", 8.5),
    ("bl", "Strategic Roadmap for Further Improvement",
     "Maturity should grow in four phases, each building on the controls already in place:"),
    ("num", "**0-6 months: perimeter and resilience.** Deliver the segmented data centre (VLANs, HA NGFW with "
            "IPS, bastion), the immutable 3-2-1 backups and the PostgreSQL replica. Move to the university domain "
            "with DNSSEC, Authenticated Origin Pulls and edge rate rules, and turn on the minimum TLS 1.2 setting "
            "(closes F-01)."),
    ("num", "**6-12 months: identity.** University-wide OIDC single sign-on, FIDO2/WebAuthn for privileged "
            "roles and then for all staff, automatic de-provisioning from HR records, and phishing simulations."),
    ("num", "**12-18 months: detection and response.** Grow the Loki/Grafana stack into a SIEM with SOAR "
            "playbooks (for example, auto-lock an account on impossible travel), add host EDR, and integrate "
            "CrowdSec decisions with the NGFW. Make the DevSecOps gates stricter: signed container images, an "
            "SBOM per release, and DAST in the pipeline against a staging copy."),
    ("num", "**18-36 months: Zero Trust and certification.** Move from network location to identity- and "
            "device-based access (Zero Trust Network Access for staff and administrators, following Rose et al., 2020). Run an "
            "ISMS on ISO/IEC 27001:2022 (ISO/IEC, 2022a), using this register and its Statement of Applicability as the starting "
            "point, with an external audit for certification."),

    # ------------------------------------------------------------------ references
    ("pagebreak",),
    ("h1", "References"),
    ("ref", "Arab Republic of Egypt (2018) *Law No. 175 of 2018 on Combating Information Technology Crimes*. Cairo: Official Gazette."),
    ("ref", "Arab Republic of Egypt (2020) *Law No. 151 of 2020 Promulgating the Personal Data Protection Law*. Cairo: Official Gazette."),
    ("ref", "Biryukov, A., Dinu, D., Khovratovich, D. and Josefsson, S. (2021) *Argon2 Memory-Hard Function for Password "
            f"Hashing and Proof-of-Work Applications*. RFC 9106. Available from <https://www.rfc-editor.org/rfc/rfc9106> {ACCESSED}"),
    ("ref", "Center for Internet Security (2024) *CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0*. East Greenbush, NY: CIS."),
    ("ref", f"Cloudflare (2026) *Cloudflare Tunnel*. Available from <https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/> {ACCESSED}"),
    ("ref", f"Django Software Foundation (2026) *Security in Django (Django 5.2 documentation)*. Available from <https://docs.djangoproject.com/en/5.2/topics/security/> {ACCESSED}"),
    ("ref", "European Parliament and Council of the European Union (2016) 'Regulation (EU) 2016/679 (General Data Protection "
            "Regulation)'. *Official Journal of the European Union* L119, 1-88."),
    ("ref", "Hardt, D. (2012) *The OAuth 2.0 Authorization Framework*. RFC 6749. Available from "
            f"<https://www.rfc-editor.org/rfc/rfc6749> {ACCESSED}"),
    ("ref", "Hataba, M. (2026a) 'Lecture 4: Network Security II'. *KH6000CMD Foundations of Cyber Security* [lecture]. "
            "Cairo: The Knowledge Hub Universities."),
    ("ref", "Hataba, M. (2026b) 'Lecture 7: Cryptography I'. *KH6000CMD Foundations of Cyber Security* [lecture]. "
            "Cairo: The Knowledge Hub Universities."),
    ("ref", "Hataba, M. (2026c) 'Lecture 8: Cryptography II'. *KH6000CMD Foundations of Cyber Security* [lecture]. "
            "Cairo: The Knowledge Hub Universities."),
    ("ref", "Hataba, M. (2026d) 'Lecture 10: Risk Management'. *KH6000CMD Foundations of Cyber Security* [lecture]. "
            "Cairo: The Knowledge Hub Universities."),
    ("ref", "Hu, V.C., Ferraiolo, D., Kuhn, R., Schnitzer, A., Sandlin, K., Miller, R. and Scarfone, K. (2014) *Guide to "
            "Attribute Based Access Control (ABAC) Definition and Considerations*. NIST SP 800-162. Gaithersburg, MD: NIST. "
            f"Available from <https://doi.org/10.6028/NIST.SP.800-162> {ACCESSED}"),
    ("ref", "ISO/IEC (2022a) *ISO/IEC 27001:2022 Information Security, Cybersecurity and Privacy Protection: Information "
            "Security Management Systems: Requirements*. Geneva: ISO."),
    ("ref", "ISO/IEC (2022b) *ISO/IEC 27005:2022 Guidance on Managing Information Security Risks*. Geneva: ISO."),
    ("ref", "Joint Task Force Transformation Initiative (2012) *Guide for Conducting Risk Assessments*. NIST SP 800-30 Rev. 1. "
            f"Gaithersburg, MD: NIST. Available from <https://doi.org/10.6028/NIST.SP.800-30r1> {ACCESSED}"),
    ("ref", "McKay, K. and Cooper, D. (2019) *Guidelines for the Selection, Configuration, and Use of Transport Layer "
            "Security (TLS) Implementations*. NIST SP 800-52 Rev. 2. Gaithersburg, MD: NIST. Available from "
            f"<https://doi.org/10.6028/NIST.SP.800-52r2> {ACCESSED}"),
    ("ref", f"MITRE (2026) *MITRE ATT&CK*. Available from <https://attack.mitre.org/> {ACCESSED}"),
    ("ref", "M'Raihi, D., Machani, S., Pei, M. and Rydell, J. (2011) *TOTP: Time-Based One-Time Password Algorithm*. "
            f"RFC 6238. Available from <https://www.rfc-editor.org/rfc/rfc6238> {ACCESSED}"),
    ("ref", "Nelson, A., Rekhi, S., Souppaya, M. and Scarfone, K. (2025) *Incident Response Recommendations and "
            "Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile*. NIST SP 800-61 Rev. 3. "
            f"Gaithersburg, MD: NIST. Available from <https://doi.org/10.6028/NIST.SP.800-61r3> {ACCESSED}"),
    ("ref", f"OWASP Foundation (2020) *Web Security Testing Guide v4.2*. Available from <https://owasp.org/www-project-web-security-testing-guide/> {ACCESSED}"),
    ("ref", f"OWASP Foundation (2025a) *OWASP Top 10:2025*. Available from <https://owasp.org/Top10/> {ACCESSED}"),
    ("ref", "OWASP Foundation (2025b) *Application Security Verification Standard 5.0*. Available from "
            f"<https://owasp.org/www-project-application-security-verification-standard/> {ACCESSED}"),
    ("ref", "OWASP Foundation (2026) *Password Storage Cheat Sheet*. Available from "
            f"<https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html> {ACCESSED}"),
    ("ref", f"Python Cryptographic Authority (2026) *Fernet (Symmetric Encryption)*. Available from <https://cryptography.io/en/latest/fernet/> {ACCESSED}"),
    ("ref", "Rescorla, E. (2018) *The Transport Layer Security (TLS) Protocol Version 1.3*. RFC 8446. Available from "
            f"<https://www.rfc-editor.org/rfc/rfc8446> {ACCESSED}"),
    ("ref", "Rose, S., Borchert, O., Mitchell, S. and Connelly, S. (2020) *Zero Trust Architecture*. NIST SP 800-207. "
            f"Gaithersburg, MD: NIST. Available from <https://doi.org/10.6028/NIST.SP.800-207> {ACCESSED}"),
    ("ref", "Sakimura, N., Bradley, J., Jones, M., de Medeiros, B. and Mortimore, C. (2014) *OpenID Connect Core 1.0*. "
            f"OpenID Foundation. Available from <https://openid.net/specs/openid-connect-core-1_0.html> {ACCESSED}"),
    ("ref", "Sandhu, R.S., Coyne, E.J., Feinstein, H.L. and Youman, C.E. (1996) 'Role-Based Access Control Models'. "
            "*Computer* 29 (2), 38-47."),
    ("ref", "Shostack, A. (2014) *Threat Modeling: Designing for Security*. Indianapolis, IN: Wiley."),
    ("ref", "Swanson, M., Bowen, P., Phillips, A.W., Gallup, D. and Lynes, D. (2010) *Contingency Planning Guide for "
            "Federal Information Systems*. NIST SP 800-34 Rev. 1. Gaithersburg, MD: NIST. Available from "
            f"<https://doi.org/10.6028/NIST.SP.800-34r1> {ACCESSED}"),
    ("ref", "Temoshok, D., Fenton, J.L., Choong, Y.-Y., Lefkovitz, N., Regenscheid, A., Galluzzo, R. and Richer, J.P. "
            "(2025) *Digital Identity Guidelines: Authentication and Authenticator Management*. NIST SP 800-63B-4. "
            f"Gaithersburg, MD: NIST. Available from <https://doi.org/10.6028/NIST.SP.800-63B-4> {ACCESSED}"),
    ("ref", "UK Parliament (2018) *Data Protection Act 2018* (c. 12). London: The Stationery Office."),
    ("ref", "United States Congress (1974) *Family Educational Rights and Privacy Act* (20 U.S.C. § 1232g; regulations at "
            "34 CFR Part 99). Washington, DC: U.S. Government Publishing Office."),
    ("ref", "W3C (2021) *Web Authentication: An API for Accessing Public Key Credentials Level 2*. W3C Recommendation. "
            f"Available from <https://www.w3.org/TR/webauthn-2/> {ACCESSED}"),

]

# ---------------------------------------------------------------------- Appendix A (landscape)
rows = []
for r in REG:
    s, rs = r["L"] * r["I"], r["rL"] * r["rI"]
    rows.append([r["id"], r["risk"], r["asset"], r["stride"], f"{r['L']}×{r['I']} = {s} {level(s)}", r["treat"],
                 f"{r['rL']}×{r['rI']} = {rs} {level(rs)}", r["owner"], r["status"]])
APPENDIX_A = [
    ("h1", "Appendices"),
    ("h2", "Appendix A – Complete Risk Register & Treatment Plan"),
    ("p", "All 101 risks. Controls, evidence and the regulatory-impact text for each risk are in the spreadsheet "
          "`docs/risk/SentinelLMS_Risk_Register.xlsx` (sheets *Risk Register*, *Heat Map Inherent*, *Heat Map "
          "Residual*), together with the full STRIDE category, threat source and vulnerability. Status *Planned*, "
          "*In progress* or *Open* means part of the control depends on the data-centre roadmap or the "
          "university domain."),
    ("table", ["ID", "Risk", "Asset", "STRIDE", "Inherent", "Treatment", "Residual", "Owner", "Status"],
     rows, [0.42, 3.0, 1.55, 0.5, 0.95, 0.68, 0.95, 0.85, 0.75], "Complete risk register (101 risks)", 7.5, True, [4, 6]),
]

APPENDIX_REST = [
    ("h2", "Appendix B – Full Vulnerability Scan Logs & Hardening Configs"),
    ("p", "The raw outputs are in the submitted archive and are not repeated here because of their length "
          "(Table 16). Session cookies in the ZAP and sqlmap output are redacted."),
    ("table", ["Evidence file (docs/evidence/…)", "Content"],
     [["phase13/zap-baseline-student.html, -after.html, zap-full-student.html (+ .json)", "Authenticated OWASP ZAP baseline before and after fixes; full active scan"],
      ["phase13/wstg-results.md", "45 scripted OWASP WSTG checks with request, response and verdict"],
      ["phase13/sqlmap.txt, nikto.txt, testssl-origin.txt, nmap.txt, public-checks.txt", "Injection, server, TLS and port scans (internal and public)"],
      ["phase13/trivy.txt, pip-audit.txt, axe-results.md", "Container and dependency CVEs; WCAG 2.2 AA results"],
      ["phase12/lynis-before.dat.txt, lynis-after.dat.txt, vm-checks.txt", "Lynis 60 → 86; UFW, LUKS, SSH, Fail2ban, auditd, AIDE, timers, backup and restore test"],
      ["phase2 … phase11/*.png, ui/*.png", "Screenshots of each control working (captions in docs/evidence/README.md)"],
      ["docs/testing/phase0 … phase13 *.md", "Verification report of every build phase"]],
     [3.3, 3.3], "Evidence files in the archive", 8.5),
    ("p", "**Firewall (UFW) on the VM** (`ufw status verbose`):"),
    ("code", '''Status: active          Logging: on (low)
Default: deny (incoming), allow (outgoing), deny (routed)
22/tcp   ALLOW IN   10.0.2.0/24   # SSH via VirtualBox NAT only; Fail2ban bans guessing'''),
    ("p", "**SSH effective settings** (`sshd -T`) and **encryption at rest** (`cryptsetup luksDump`):"),
    ("code", '''maxauthtries 3          permitrootlogin no       passwordauthentication no
authenticationmethods publickey                  allowusers mohamed
x11forwarding no        allowtcpforwarding local (Grafana tunnel only)
LUKS2  cipher aes-xts-plain64  key 512 bits  PBKDF argon2id
/dev/mapper/sentinel-data /srv/data rw,nosuid,nodev,noexec  (PostgreSQL, file store, Loki, exports)'''),
    ("p", "**Edge rules.** The Nginx configuration (`docker/nginx/default.conf.template`) applies: "
          "`server_tokens off`; limits of 10 requests/min (burst 5) on authentication pages; security headers "
          "with `always`; and ModSecurity v3 with OWASP CRS 4 in blocking mode, paranoia level 1. Exclusion rule "
          "1001 lifts only the XSS rules, only for the `body` argument and only on the rich-text endpoints, "
          "because nh3 cleans that field (R48). The ModSecurity audit log keeps parts A, H and Z only (D-06)."),

    ("h2", "Appendix C – Web Application Source Code & Deployment Guide"),
    ("p", "**Directory structure** of the submitted archive:"),
    ("code", '''SentinelLMS/
  src/            Django project: accounts, rbac, organisation, courses, content, assessments,
                  communication, attendance, reports, audit, privacy, core; templates; static
  docker/         Dockerfiles: app (multi-stage, non-root), nginx (ModSecurity, read-only), postgres,
                  redis (TLS), loki, alloy, grafana
  compose.yaml    production stack; compose.dev.yaml / compose.scan.yaml for development and scanning
  infra/vm/       VM configuration: sshd, UFW, Fail2ban, CrowdSec, auditd, AIDE, sysctl, compose override
  scripts/        gen_secrets.py, vm/ (harden.sh, setup_data_disk.sh, unlock_data.sh, quicktunnel_up.sh,
                  backup and restore test), demo/signin.py, screenshots/shoot.py (evidence automation)
  security/       Semgrep project rules
  requirements/   hash-pinned dependencies
  docs/           proposal, risk register, testing reports, evidence, privacy (DPIA, ROPA), FERPA mapping,
                  incident-response runbook, demo guide
  .github/        CI: lint, Bandit, Semgrep, pip-audit, tests, check --deploy, Trivy'''),
    ("p", "**Deployment** (Ubuntu Server 24.04 VM, 4 vCPU, 3 GB RAM, second 20 GB disk):"),
    ("num", "Copy the project to `/opt/sentinellms` and run `sudo bash scripts/vm/harden.sh`, which applies CIS Level 1 settings (Center for Internet Security, "
            "2024): UFW, SSH, Fail2ban, "
            "CrowdSec, auditd, AIDE, sysctl, NTP and Docker daemon settings."),
    ("num", "Encrypt the data disk once with `sudo bash scripts/vm/setup_data_disk.sh`. The administrator types "
            "the LUKS passphrase; nobody else sees it."),
    ("num", "Secrets are generated **on the VM** by `scripts/gen_secrets.py`, which `quicktunnel_up.sh` runs on "
            "the first start. It creates the database passwords, the Django key, Fernet and HMAC keys, and the "
            "internal CA and certificates, so production secrets are never created on, or copied from, another "
            "machine."),
    ("num", "After every boot, run `sudo bash scripts/vm/unlock_data.sh`. It syncs the clock, unlocks and mounts "
            "the disk, and starts the stack."),
    ("num", "Then run `sudo bash scripts/vm/quicktunnel_up.sh`. It builds the images, runs migrations as "
            "`lms_migrate`, starts the tunnel and prints the public HTTPS address."),
    ("num", "Optionally run `docker compose exec web python manage.py seed_demo --yes-demo-data` for demonstration "
            "data."),
    ("p", "**Test credentials.** Demo accounts (one per role) are generated by `seed_demo`, with random passwords "
          "and their own TOTP secrets. They are written only to a git-ignored file on the presenter's laptop and "
          "shown at the demonstration. They are deliberately **not** printed in this report, because a document "
          "is not a safe place for working credentials. The live address changes each time the tunnel starts and "
          "will be given at the discussion."),

    ("h2", "Appendix D – Information Security Policy (summary)"),
    ("p", "The policy for the LMS follows the structure taught in the module (purpose, scope, roles, policy "
          "statements, compliance) and the SANS templates. Each statement below is enforced by a technical "
          "control, so compliance can be checked rather than assumed:"),
    ("table", ["Policy area", "Statement", "Enforced by"],
     [["Scope and roles", "Applies to everyone with an LMS account and to every system that stores LMS data. The CISO "
       "owns the policy; the DPO owns personal-data decisions; system owners are named in the risk register",
       "Role catalogue; register Owner column"],
      ["Access control", "Access is granted per role and scope, on least privilege; nobody approves their own access; "
       "access is reviewed every quarter and removed on leaving", "Scoped RBAC, grantor rules, access review, grant expiry"],
      ["Authentication", "MFA for every account; passwords of at least 12 characters, not breached, not reused; no "
       "shared accounts", "TOTP, validators, lockout"],
      ["Acceptable use and awareness", "Staff read the security-awareness page before their roles activate; records "
       "must not be forwarded to personal accounts", "Awareness acknowledgement gate"],
      ["Data protection", "Data is classified (Table 2); Restricted data is encrypted at field level; retention "
       "periods apply; data-subject requests are answered within 30 days", "Fernet, retention job, privacy module"],
      ["Cryptography", "TLS 1.2+ (1.3 preferred) in transit; AES-based encryption at rest; Argon2id for passwords; keys "
       "kept apart from data and rotatable", "Settings, LUKS, Docker secrets"],
      ["Secure development", "Changes pass SAST, dependency and image scans, and tests before deployment; no secrets "
       "in code", "GitHub Actions gates"],
      ["Logging and monitoring", "Security events are logged without secrets, kept for 180 days, and protected "
       "against change; alerts are triaged", "Audit chain, Loki, Grafana alerts"],
      ["Incident response", "Incidents follow the NIST SP 800-61 runbook; personal-data breaches are assessed and "
       "notified within 72 hours", "Runbook, breach register"],
      ["Backup and continuity", "Nightly encrypted backups, 3-2-1 with one immutable copy, monthly restore test",
       "restic timers, restore test"],
      ["Compliance", "Breaches of this policy are handled under university disciplinary rules; the policy and the "
       "register are reviewed every year and after major incidents", "Review cycle"]],
     [1.3, 3.5, 1.8], "Information security policy statements and their enforcement", 8.5),
]
