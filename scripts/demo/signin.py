"""Print what you need to sign in as a demo account: the password and the current 6-digit MFA code.

The demo accounts' passwords and TOTP secrets live only in git-ignored files in secrets/ (written by
`seed_demo`). This reads them and computes the code exactly like an authenticator app would
(RFC 6238: SHA-1, 6 digits, 30-second steps), so the presenter does not need 17 phone entries.

    py scripts/demo/signin.py --list            # every demo account and its role
    py scripts/demo/signin.py DEMO-STU1         # local copy (secrets/demo_accounts.json)
    py scripts/demo/signin.py DEMO-STU1 --vm    # live VM   (secrets/vm_demo_accounts.json)

A code works once: the site refuses the same code twice (replay protection), so for a second
sign-in wait for the next code.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import struct
import sys
import time
from pathlib import Path

SECRETS = Path(__file__).resolve().parents[2] / "secrets"


def totp(secret: str, now: float) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", int(now // 30)), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("university_id", nargs="?", help="e.g. DEMO-STU1")
    parser.add_argument("--vm", action="store_true", help="use the live VM's demo accounts")
    parser.add_argument("--list", action="store_true", help="list the demo accounts")
    parser.add_argument(
        "--passwords", action="store_true", help="with --list: also show each account's password"
    )
    parser.add_argument(
        "--setup-key", action="store_true", help="show the key for a phone authenticator app"
    )
    args = parser.parse_args()

    path = SECRETS / ("vm_demo_accounts.json" if args.vm else "demo_accounts.json")
    if not path.exists():
        print(f"{path} not found: run seed_demo first (see docs/demo/show-me-guide.md).", file=sys.stderr)
        return 1
    accounts = {a["university_id"]: a for a in json.loads(path.read_text(encoding="utf-8"))["accounts"]}
    where = "live VM" if args.vm else "local copy"

    if args.list or not args.university_id:
        print(f"Demo accounts ({where}):")
        for uid, a in accounts.items():
            extra = f"  {a['password']}" if args.passwords else ""
            print(f"  {uid:<12} {a['role']:<20} {a['name']:<20}{extra}")
        if args.passwords:
            print("Keep this window private; close it when you are done.")
        return 0

    account = accounts.get(args.university_id.upper())
    if account is None:
        print(f"No {args.university_id} in {path.name}. Use --list.", file=sys.stderr)
        return 1
    if args.setup_key:
        key = account["totp_secret"]
        print(f"Add {account['university_id']} ({where}) to Google or Microsoft Authenticator:")
        print("  1. In the app: + (Add) -> 'Enter a setup key'")
        print("     (Microsoft Authenticator: 'Other account', then 'Enter code manually')")
        print(f"  2. Account name : SentinelLMS {account['university_id']}")
        print(f"  3. Key          : {' '.join(key[i:i + 4] for i in range(0, len(key), 4))}")
        print("  4. Type: Time based (TOTP), 6 digits. The spaces in the key do not matter.")
        print("Re-running seed_demo creates a new key; add the account again after that.")
        return 0

    now = time.time()
    print(f"{account['name']} ({account['role']}), {where}")
    print(f"  University ID : {account['university_id']}")
    print(f"  Password      : {account['password']}")
    left = 30 - int(now) % 30
    print(f"  MFA code now  : {totp(account['totp_secret'], now)}  (valid for {left} more seconds)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
