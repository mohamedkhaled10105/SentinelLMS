"""Draw the report's figures (PNG, 200 dpi) with matplotlib."""
import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

OUT = Path(sys.argv[1])
OUT.mkdir(parents=True, exist_ok=True)
NAVY, BLUE, GREY, TXT = "#0F2C59", "#0066B2", "#64748B", "#1E293B"
FILL = {"edge": "#FDECEC", "dmz": "#FFF4E0", "app": "#E8F1FB", "data": "#E9F7EF", "mgmt": "#F1ECFA",
        "user": "#F1F5F9", "cloud": "#EAF6FB"}
plt.rcParams.update({"font.family": "Calibri", "font.size": 9})


def box(ax, x, y, w, h, text, fc="#FFFFFF", ec=NAVY, fs=8.5, bold=False, lw=1.0, ls="-", color=TXT):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.008,rounding_size=0.012",
                                fc=fc, ec=ec, lw=lw, ls=ls))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs, color=color,
            fontweight="bold" if bold else "normal", wrap=True, linespacing=1.25)


def zone(ax, x, y, w, h, title, fc, ec=GREY, ls="--"):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.004,rounding_size=0.015",
                                fc=fc, ec=ec, lw=1.1, ls=ls))
    ax.text(x + 0.008, y + h - 0.012, title, ha="left", va="top", fontsize=8.5, color=NAVY,
            fontweight="bold")


def arrow(ax, x1, y1, x2, y2, text="", color=NAVY, both=False, fs=7.5, off=(0, 0.012), ls="-"):
    ax.annotate("", xy=(x2, y2), xytext=(x1, y1),
                arrowprops=dict(arrowstyle="<|-|>" if both else "-|>", color=color, lw=1.1,
                                shrinkA=0, shrinkB=0, linestyle=ls))
    if text:
        ax.text((x1 + x2) / 2 + off[0], (y1 + y2) / 2 + off[1], text, ha="center", va="bottom",
                fontsize=fs, color=color, style="italic")


def canvas(w, h):
    fig = plt.figure(figsize=(w, h))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")
    return fig, ax


def save(fig, name):
    fig.savefig(OUT / name, dpi=200, facecolor="white")
    plt.close(fig)


# ------------------------------------------------------------------ 1. target hybrid architecture
def network():
    fig, ax = canvas(10, 7.4)
    ax.text(0.5, 0.985, "Simpsons University: proposed segmented data centre and hybrid cloud",
            ha="center", va="top", fontsize=11, color=NAVY, fontweight="bold")
    # cloud
    zone(ax, 0.02, 0.80, 0.96, 0.15, "PUBLIC CLOUD (non-critical workloads, edge security, off-site copy)",
         FILL["cloud"])
    box(ax, 0.04, 0.815, 0.20, 0.09, "Cloudflare edge\nDNS + DNSSEC, TLS 1.3,\nDDoS, managed WAF, rate limits")
    box(ax, 0.27, 0.815, 0.20, 0.09, "Static assets / CDN cache\npublic pages, course\nresources (non-personal)")
    box(ax, 0.50, 0.815, 0.21, 0.09, "Off-site immutable backup\nobject storage, Object Lock\n(restic, AES-256), 2nd region")
    box(ax, 0.74, 0.815, 0.22, 0.09, "Managed e-mail relay (SMTP/TLS)\nSPF, DKIM, DMARC p=reject\nno student records")
    box(ax, 0.27, 0.715, 0.24, 0.045, "Internet users (students, staff off-campus)", fc="#FFFFFF", ec=GREY)
    arrow(ax, 0.30, 0.76, 0.21, 0.815, "HTTPS", off=(0.035, -0.012))
    # perimeter
    zone(ax, 0.02, 0.555, 0.96, 0.135, "PERIMETER (HA pair, on-premises)", FILL["edge"])
    box(ax, 0.05, 0.565, 0.27, 0.085, "Next-generation firewall (active/passive)\napplication-aware rules, TLS policy,\ngeo/IP reputation, default deny", bold=False)
    box(ax, 0.36, 0.565, 0.27, 0.085, "IDS/IPS (Suricata / NGFW engine)\ninline on north-south traffic,\nSPAN sensor on east-west VLANs")
    box(ax, 0.67, 0.565, 0.29, 0.085, "Site-to-site IPsec VPN (IKEv2, AES-256-GCM)\nto the cloud backup + outbound-only\nCloudflare Tunnel (no inbound port)")
    arrow(ax, 0.10, 0.65, 0.10, 0.815, "Cloudflare Tunnel (outbound)", ls="--", both=True, off=(0.09, -0.01))
    arrow(ax, 0.69, 0.815, 0.69, 0.65, "IPsec VPN", ls="--", both=True, off=(0.045, -0.01))
    # internal zones
    y0, h = 0.215, 0.315
    zone(ax, 0.02, y0, 0.225, h, "VLAN 10: DMZ", FILL["dmz"])
    box(ax, 0.035, y0 + 0.19, 0.195, 0.08, "Reverse proxy\nNginx + ModSecurity\n(OWASP CRS 4)")
    box(ax, 0.035, y0 + 0.09, 0.195, 0.08, "cloudflared connector\n(2 replicas)")
    box(ax, 0.035, y0 + 0.01, 0.195, 0.06, "No direct route to data", fc="#FFFFFF", ec=GREY, fs=7.5)
    zone(ax, 0.26, y0, 0.225, h, "VLAN 20: Application", FILL["app"])
    box(ax, 0.275, y0 + 0.19, 0.195, 0.08, "LMS app servers x2\nDjango + Gunicorn\n(load-balanced)")
    box(ax, 0.275, y0 + 0.09, 0.195, 0.08, "Workers: Celery\n+ ClamAV scanning")
    box(ax, 0.275, y0 + 0.01, 0.195, 0.06, "Redis (TLS): sessions,\nqueue", fs=7.5)
    zone(ax, 0.50, y0, 0.225, h, "VLAN 30: Data (no internet)", FILL["data"])
    box(ax, 0.515, y0 + 0.19, 0.195, 0.08, "PostgreSQL 16 primary\n+ streaming replica\n(TLS, LUKS)")
    box(ax, 0.515, y0 + 0.09, 0.195, 0.08, "1 TB storage array\n(+ expansion shelf)\nfile store, encrypted")
    box(ax, 0.515, y0 + 0.01, 0.195, 0.06, "Backup server\n(pull-only, 2nd copy)", fs=7.5)
    zone(ax, 0.74, y0, 0.24, h, "VLAN 40: Management", FILL["mgmt"])
    box(ax, 0.755, y0 + 0.19, 0.21, 0.08, "Bastion / jump host\nkey-only SSH + MFA\n(VPN for admins)")
    box(ax, 0.755, y0 + 0.09, 0.21, 0.08, "SIEM: Loki + Grafana\nalerting, log archive\n(180 days + 1 year)")
    box(ax, 0.755, y0 + 0.01, 0.21, 0.06, "Hypervisor + switch\nmanagement interfaces", fs=7.5)
    # flows
    arrow(ax, 0.185, 0.57, 0.13, y0 + h, "", both=False)
    arrow(ax, 0.23, y0 + 0.23, 0.275, y0 + 0.23, "8443 only", off=(0, 0.004))
    arrow(ax, 0.47, y0 + 0.23, 0.515, y0 + 0.23, "5432 TLS", off=(0, 0.004))
    arrow(ax, 0.47, y0 + 0.13, 0.515, y0 + 0.13, "files", off=(0, 0.004))
    arrow(ax, 0.755, y0 + 0.13, 0.71, y0 + 0.13, "logs", off=(0, 0.004))
    # users
    zone(ax, 0.02, 0.025, 0.96, 0.165, "CAMPUS USER VLANs (behind the internal firewall; reach the LMS only through the DMZ proxy)",
         FILL["user"])
    for i, t in enumerate(["VLAN 50: Staff PCs\n(802.1X, EDR)", "VLAN 60: Student labs\n(no admin rights)",
                           "VLAN 70: Wi-Fi (WPA3-Enterprise)\nstudents and staff", "VLAN 80: Guest Wi-Fi\n(internet only)",
                           "VLAN 90: IoT / CCTV,\nbuilding systems"]):
        box(ax, 0.035 + i * 0.19, 0.04, 0.165, 0.095, t, fs=8)
    arrow(ax, 0.12, 0.135, 0.12, y0, "")
    ax.text(0.5, 0.003, "Inter-VLAN traffic passes the internal NGFW zone policy: users -> DMZ (443) only; DMZ -> App (8443); App -> Data (5432/6379/NFS); "
            "Mgmt -> all (SSH via bastion). Guest and IoT VLANs have no route to the LMS.",
            ha="center", va="bottom", fontsize=7.2, color=GREY)
    save(fig, "fig_network.png")


# ------------------------------------------------------------------ 2. DFD with trust boundaries
def dfd():
    fig, ax = canvas(10, 5.6)
    ax.text(0.5, 0.985, "Level-1 data flow diagram of SentinelLMS with trust boundaries",
            ha="center", va="top", fontsize=11, color=NAVY, fontweight="bold")

    def tb(x, label):
        ax.plot([x, x], [0.10, 0.92], color="#DC2626", lw=1.4, ls=(0, (6, 4)))
        ax.text(x, 0.93, label, ha="center", va="bottom", fontsize=7.8, color="#DC2626", fontweight="bold")

    ent = dict(fc="#F1F5F9", ec=GREY)
    box(ax, 0.01, 0.62, 0.12, 0.12, "Student /\nstaff browser\n(untrusted)", **ent)
    box(ax, 0.01, 0.12, 0.12, 0.1, "Administrator\n(laptop, SSH key)", **ent)
    tb(0.15, "TB1 Internet | Cloudflare")
    box(ax, 0.165, 0.62, 0.11, 0.12, "1.0 Cloudflare\nedge: TLS,\nDDoS, WAF", fc="#FDECEC")
    tb(0.29, "TB2 Tunnel | VM")
    box(ax, 0.305, 0.62, 0.125, 0.12, "2.0 Nginx +\nModSecurity:\nWAF, rate limits,\nheaders", fc="#FFF4E0")
    tb(0.445, "TB3 Edge | App")
    box(ax, 0.46, 0.70, 0.15, 0.13, "3.0 Authenticate\npassword (Argon2id)\n+ TOTP, lockout,\nsession", fc="#E8F1FB")
    box(ax, 0.46, 0.48, 0.15, 0.17, "4.0 Authorise and\nprocess request\nscoped RBAC (default\ndeny), forms, ORM,\nnh3, audit record", fc="#E8F1FB")
    box(ax, 0.46, 0.25, 0.15, 0.13, "5.0 Scan upload\nCelery + ClamAV,\nlibmagic type check\n(quarantine->clean)", fc="#E8F1FB")
    tb(0.63, "TB4 App | Data (internal net)")
    st = dict(fc="#E9F7EF")
    box(ax, 0.65, 0.625, 0.16, 0.09, "D1 PostgreSQL: users,\ngrades, records (TLS,\nFernet fields)", **st, fs=8)
    box(ax, 0.65, 0.515, 0.16, 0.08, "D2 audit_log (hash chain,\ninsert-only triggers)", **st, fs=8)
    box(ax, 0.65, 0.75, 0.16, 0.08, "D3 Redis (TLS):\nsessions, lockout, queue", **st, fs=8)
    box(ax, 0.65, 0.40, 0.16, 0.09, "D4 File store on LUKS:\nquarantine / clean", **st, fs=8)
    tb(0.83, "TB5 Monitoring net")
    box(ax, 0.845, 0.55, 0.145, 0.12, "D5 Loki logs +\nGrafana alerts\n(loopback only)", fc="#F1ECFA", fs=8)
    box(ax, 0.845, 0.25, 0.145, 0.12, "6.0 Backup:\nrestic AES-256\n(off the VM)", fc="#F1ECFA", fs=8)
    a = arrow
    a(ax, 0.13, 0.68, 0.165, 0.68, "HTTPS", both=True, off=(0, 0.01))
    a(ax, 0.275, 0.68, 0.305, 0.68, "", both=True)
    ax.text(0.29, 0.585, "outbound\ntunnel,\nTLS", ha="center", fontsize=7, color=NAVY, style="italic")
    a(ax, 0.43, 0.70, 0.46, 0.75, "")
    a(ax, 0.43, 0.66, 0.46, 0.58, "")
    a(ax, 0.535, 0.70, 0.535, 0.65, "")
    a(ax, 0.535, 0.48, 0.535, 0.38, "file")
    a(ax, 0.61, 0.79, 0.65, 0.79, "", both=True)
    a(ax, 0.61, 0.72, 0.65, 0.68, "", both=True)
    a(ax, 0.61, 0.61, 0.65, 0.66, "", both=True)
    a(ax, 0.61, 0.53, 0.65, 0.55, "")
    a(ax, 0.61, 0.31, 0.65, 0.44, "", both=True)
    a(ax, 0.81, 0.555, 0.845, 0.60, "logs", off=(0, 0.0))
    a(ax, 0.81, 0.44, 0.845, 0.31, "nightly", off=(0.005, 0.0))
    a(ax, 0.13, 0.17, 0.845, 0.17, "key-only SSH on 127.0.0.1:2222; Grafana via SSH tunnel", ls="--", off=(-0.06, 0.006))
    ax.text(0.5, 0.06, "Every request crossing TB1-TB3 is untrusted until 2.0 (WAF) and 3.0/4.0 (identity and permission) accept it. "
            "Only processes 3.0-5.0 reach D1-D4, each through a least-privilege database role over TLS.",
            ha="center", fontsize=7.5, color=GREY)
    save(fig, "fig_dfd.png")


# ------------------------------------------------------------------ 3. SentinelLMS as built
def deploy():
    fig, ax = canvas(10, 4.6)
    ax.text(0.5, 0.98, "SentinelLMS as built and deployed (prototype of the DMZ, application and data tiers)",
            ha="center", va="top", fontsize=11, color=NAVY, fontweight="bold")
    box(ax, 0.01, 0.55, 0.11, 0.2, "Browser\n(HTTPS)", fc="#F1F5F9", ec=GREY)
    box(ax, 0.14, 0.55, 0.12, 0.2, "Cloudflare\nquick tunnel\n(*.trycloudflare\n.com)", fc="#FDECEC")
    zone(ax, 0.28, 0.04, 0.71, 0.86, "Windows 11 laptop  >  VirtualBox NAT  >  Ubuntu 24.04 VM (4 vCPU; UFW, CrowdSec, Fail2ban, auditd, AIDE; LUKS data disk)",
         "#FFFFFF", ec=NAVY, ls="-")
    zone(ax, 0.295, 0.12, 0.15, 0.68, "edge network", FILL["dmz"])
    box(ax, 0.305, 0.55, 0.13, 0.14, "cloudflared")
    box(ax, 0.305, 0.30, 0.13, 0.17, "Nginx +\nModSecurity CRS 4\n(read-only)")
    zone(ax, 0.46, 0.12, 0.17, 0.68, "app network", FILL["app"])
    box(ax, 0.47, 0.50, 0.15, 0.17, "Django 5.2 +\nGunicorn (web)")
    box(ax, 0.47, 0.20, 0.15, 0.22, "Celery worker\n+ beat,\nClamAV")
    zone(ax, 0.645, 0.12, 0.16, 0.68, "data network (internal)", FILL["data"])
    box(ax, 0.655, 0.50, 0.14, 0.17, "PostgreSQL 16\n(TLS, 3 roles,\n38 tables)")
    box(ax, 0.655, 0.20, 0.14, 0.22, "Redis 7\n(TLS only)\n+ file store")
    zone(ax, 0.82, 0.12, 0.16, 0.68, "mon network", FILL["mgmt"])
    box(ax, 0.83, 0.50, 0.14, 0.17, "Loki + Alloy")
    box(ax, 0.83, 0.20, 0.14, 0.22, "Grafana\n(127.0.0.1:3000,\nSSH tunnel only)")
    arrow(ax, 0.12, 0.65, 0.14, 0.65, "", both=True)
    arrow(ax, 0.305, 0.62, 0.26, 0.65, "outbound", off=(0, 0.01))
    arrow(ax, 0.37, 0.55, 0.37, 0.47, "TLS")
    arrow(ax, 0.435, 0.40, 0.47, 0.58, "")
    arrow(ax, 0.62, 0.585, 0.655, 0.585, "")
    arrow(ax, 0.62, 0.31, 0.655, 0.31, "")
    arrow(ax, 0.545, 0.50, 0.545, 0.42, "")
    ax.text(0.635, 0.07, "Docker networks replace VLANs on one host. The data and mon networks are internal: no route to the internet.",
            ha="center", fontsize=7.5, color=GREY)
    save(fig, "fig_deploy.png")


# ------------------------------------------------------------------ 4. heat maps
def heatmaps(register):
    import numpy as np
    fig, axes = plt.subplots(1, 2, figsize=(10, 4.3))
    colour = lambda s: "#DC2626" if s >= 20 else "#F97316" if s >= 10 else "#FACC15" if s >= 5 else "#22C55E"
    for ax, (lk, ik, title) in zip(axes, [("L", "I", "Inherent risk (before controls)"),
                                          ("rL", "rI", "Residual risk (after controls)")]):
        grid = np.zeros((5, 5), dtype=int)
        for r in register:
            grid[r[lk] - 1][r[ik] - 1] += 1
        for L in range(1, 6):
            for I in range(1, 6):
                ax.add_patch(plt.Rectangle((I - 0.5, L - 0.5), 1, 1, fc=colour(L * I), ec="white", lw=2, alpha=0.85))
                n = grid[L - 1][I - 1]
                ax.text(I, L, str(n) if n else "", ha="center", va="center", fontsize=12, fontweight="bold", color=TXT)
        ax.set_xlim(0.5, 5.5)
        ax.set_ylim(0.5, 5.5)
        ax.set_xticks(range(1, 6))
        ax.set_yticks(range(1, 6))
        ax.set_xlabel("Impact (1-5)")
        ax.set_ylabel("Likelihood (1-5)")
        ax.set_title(title, color=NAVY, fontweight="bold")
        ax.set_aspect("equal")
        for s in ax.spines.values():
            s.set_visible(False)
    fig.text(0.5, 0.01, "Number of the 101 risks in each cell. Green Low (1-4), yellow Medium (5-9), orange High (10-16), red Critical (20-25).",
             ha="center", fontsize=8.5, color=GREY)
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    save(fig, "fig_heatmaps.png")


if __name__ == "__main__":
    reg = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
    network()
    dfd()
    deploy()
    heatmaps(reg)
    print("ok")
