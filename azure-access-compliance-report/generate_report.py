#!/usr/bin/env python3
"""
Azure Access Compliance Report
--------------------------------
Reads an identity/access export (e.g. from Microsoft Entra ID / Graph API)
and produces a compliance report flagging common access-review issues:

  - Privileged roles that haven't been reviewed in over 90 days (stale review)
  - Privileged accounts without MFA registered
  - Disabled accounts that still hold an active role assignment
  - Accounts with no sign-in activity in the last 60 days

Input:  CSV export of users with role assignments (see sample_data/users.csv)
Output: A Markdown compliance report + a CSV of flagged findings

This mirrors a recurring access-review task in enterprise Entra ID
environments: turning a raw user/role export into something a security
or compliance reviewer can act on directly, instead of scanning it by hand.

Usage:
    python generate_report.py --input sample_data/users.csv --output report
"""

import argparse
import csv
from datetime import datetime, date
from pathlib import Path

STALE_REVIEW_DAYS = 90
INACTIVITY_DAYS = 60


def parse_args():
    parser = argparse.ArgumentParser(description="Generate an Azure/Entra ID access compliance report.")
    parser.add_argument("--input", required=True, help="Path to input CSV of users/roles")
    parser.add_argument("--output", default="report", help="Output file prefix (default: report)")
    parser.add_argument("--as-of", default=None, help="Reference date YYYY-MM-DD (default: today)")
    return parser.parse_args()


def load_users(path):
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        return list(reader)


def days_between(d1: date, d2: date) -> int:
    return (d1 - d2).days


def evaluate(users, as_of: date):
    findings = []

    for u in users:
        upn = u["user_principal_name"]
        name = u["display_name"]
        role = u["assigned_role"]
        role_type = u["role_type"]
        enabled = u["account_enabled"].strip().upper() == "TRUE"
        mfa = u["mfa_registered"].strip().upper() == "TRUE"
        last_sign_in = datetime.strptime(u["last_sign_in"], "%Y-%m-%d").date()
        last_review = datetime.strptime(u["last_role_review"], "%Y-%m-%d").date()

        # 1. Stale privileged role review
        if role_type == "privileged":
            review_age = days_between(as_of, last_review)
            if review_age > STALE_REVIEW_DAYS:
                findings.append({
                    "user": upn, "name": name, "issue": "Stale privileged role review",
                    "detail": f"'{role}' last reviewed {review_age} days ago (limit: {STALE_REVIEW_DAYS})",
                    "severity": "High",
                })

        # 2. Privileged account without MFA
        if role_type == "privileged" and not mfa:
            findings.append({
                "user": upn, "name": name, "issue": "Privileged account missing MFA",
                "detail": f"'{role}' assigned but MFA not registered",
                "severity": "Critical",
            })

        # 3. Disabled account with an active role assignment
        if not enabled:
            findings.append({
                "user": upn, "name": name, "issue": "Disabled account retains role assignment",
                "detail": f"Account disabled but still holds '{role}'",
                "severity": "Medium",
            })

        # 4. Inactive account (no recent sign-in)
        inactivity = days_between(as_of, last_sign_in)
        if inactivity > INACTIVITY_DAYS:
            findings.append({
                "user": upn, "name": name, "issue": "Inactive account",
                "detail": f"No sign-in for {inactivity} days (limit: {INACTIVITY_DAYS})",
                "severity": "Low" if role_type == "standard" else "Medium",
            })

    return findings


def write_csv(findings, path):
    fieldnames = ["severity", "user", "name", "issue", "detail"]
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    findings_sorted = sorted(findings, key=lambda f: order.get(f["severity"], 9))
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(findings_sorted)


def write_markdown(findings, path, as_of, total_users):
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    findings_sorted = sorted(findings, key=lambda f: order.get(f["severity"], 9))

    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    lines = []
    lines.append(f"# Access Compliance Report")
    lines.append("")
    lines.append(f"**Run date:** {as_of.isoformat()}  ")
    lines.append(f"**Users evaluated:** {total_users}  ")
    lines.append(f"**Findings:** {len(findings)} "
                 f"({counts['Critical']} critical, {counts['High']} high, "
                 f"{counts['Medium']} medium, {counts['Low']} low)")
    lines.append("")
    lines.append("| Severity | User | Issue | Detail |")
    lines.append("|---|---|---|---|")
    for f in findings_sorted:
        lines.append(f"| {f['severity']} | {f['name']} ({f['user']}) | {f['issue']} | {f['detail']} |")
    lines.append("")

    if not findings:
        lines.append("No findings. All accounts reviewed are within policy.")

    Path(path).write_text("\n".join(lines), encoding="utf-8")


def main():
    args = parse_args()
    as_of = datetime.strptime(args.as_of, "%Y-%m-%d").date() if args.as_of else date.today()

    users = load_users(args.input)
    findings = evaluate(users, as_of)

    csv_path = f"{args.output}.csv"
    md_path = f"{args.output}.md"
    write_csv(findings, csv_path)
    write_markdown(findings, md_path, as_of, len(users))

    print(f"Evaluated {len(users)} users as of {as_of.isoformat()}")
    print(f"Findings: {len(findings)}")
    print(f"  -> {csv_path}")
    print(f"  -> {md_path}")


if __name__ == "__main__":
    main()
