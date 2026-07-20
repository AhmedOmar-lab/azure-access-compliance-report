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
import base64
from io import BytesIO
from collections import Counter
from datetime import datetime, date
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

STALE_REVIEW_DAYS = 90
INACTIVITY_DAYS = 60

SEVERITY_COLORS = {
    "Critical": "#E5484D",
    "High": "#F2A93B",
    "Medium": "#4FC3E8",
    "Low": "#6EE7A8",
}
SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"]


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


def _style_axes(ax):
    ax.set_facecolor("#111927")
    ax.figure.set_facecolor("#0A0F1A")
    ax.tick_params(colors="#8A97AC", labelsize=9)
    for spine in ax.spines.values():
        spine.set_color("#233047")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.title.set_color("#E7EDF5")
    ax.xaxis.label.set_color("#8A97AC")
    ax.yaxis.label.set_color("#8A97AC")


def build_severity_chart(findings, path):
    counts = Counter(f["severity"] for f in findings)
    values = [counts.get(s, 0) for s in SEVERITY_ORDER]
    colors = [SEVERITY_COLORS[s] for s in SEVERITY_ORDER]

    fig, ax = plt.subplots(figsize=(6, 3.6), dpi=150)
    bars = ax.bar(SEVERITY_ORDER, values, color=colors, width=0.55)
    for bar, val in zip(bars, values):
        if val > 0:
            ax.text(bar.get_x() + bar.get_width() / 2, val + 0.05, str(val),
                    ha="center", va="bottom", color="#E7EDF5", fontsize=10, fontweight="bold")
    ax.set_title("Findings by severity", fontsize=12, fontweight="bold", loc="left", pad=14)
    ax.set_ylim(0, max(values + [1]) + 1)
    _style_axes(ax)
    fig.tight_layout()
    fig.savefig(path, facecolor=fig.get_facecolor())
    plt.close(fig)


def build_issue_chart(findings, path):
    counts = Counter(f["issue"] for f in findings)
    items = sorted(counts.items(), key=lambda kv: kv[1])
    labels = [k for k, v in items]
    values = [v for k, v in items]

    fig, ax = plt.subplots(figsize=(6.5, 3.6), dpi=150)
    ax.barh(labels, values, color="#4FC3E8", height=0.5)
    for i, val in enumerate(values):
        ax.text(val + 0.05, i, str(val), va="center", color="#E7EDF5", fontsize=9)
    ax.set_title("Findings by issue type", fontsize=12, fontweight="bold", loc="left", pad=14)
    _style_axes(ax)
    fig.tight_layout()
    fig.savefig(path, facecolor=fig.get_facecolor())
    plt.close(fig)


def img_to_base64(path):
    return base64.b64encode(Path(path).read_bytes()).decode("utf-8")


def write_html(findings, path, as_of, total_users, severity_chart_path, issue_chart_path):
    order = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    findings_sorted = sorted(findings, key=lambda f: order.get(f["severity"], 9))
    counts = Counter(f["severity"] for f in findings)

    severity_b64 = img_to_base64(severity_chart_path)
    issue_b64 = img_to_base64(issue_chart_path)

    rows = "\n".join(
        f'<tr><td><span class="badge {f["severity"].lower()}">{f["severity"]}</span></td>'
        f'<td>{f["name"]}<br><span class="muted">{f["user"]}</span></td>'
        f'<td>{f["issue"]}</td><td class="muted">{f["detail"]}</td></tr>'
        for f in findings_sorted
    )

    html = f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8">
<title>Access Compliance Report — {as_of.isoformat()}</title>
<style>
  body{{background:#0A0F1A;color:#E7EDF5;font-family:'Segoe UI',Inter,sans-serif;padding:32px;max-width:920px;margin:0 auto;}}
  h1{{font-size:24px;margin-bottom:4px;}}
  .meta{{color:#8A97AC;font-size:13px;margin-bottom:24px;}}
  .stats{{display:flex;gap:12px;margin-bottom:28px;}}
  .stat{{border:1px solid #233047;border-radius:8px;padding:14px 18px;background:#111927;flex:1;}}
  .stat .n{{font-size:22px;font-weight:700;}}
  .stat .l{{color:#8A97AC;font-size:12px;text-transform:uppercase;letter-spacing:0.04em;}}
  .charts{{display:flex;gap:16px;margin-bottom:28px;flex-wrap:wrap;}}
  .charts img{{border:1px solid #233047;border-radius:8px;max-width:100%;}}
  table{{width:100%;border-collapse:collapse;font-size:13px;}}
  th{{text-align:left;color:#8A97AC;font-size:11px;text-transform:uppercase;letter-spacing:0.04em;padding:8px 10px;border-bottom:1px solid #233047;}}
  td{{padding:10px;border-bottom:1px solid #182338;vertical-align:top;}}
  .muted{{color:#8A97AC;font-size:12px;}}
  .badge{{font-size:11px;padding:3px 8px;border-radius:4px;font-weight:600;}}
  .badge.critical{{background:rgba(229,72,77,0.15);color:#E5484D;}}
  .badge.high{{background:rgba(242,169,59,0.15);color:#F2A93B;}}
  .badge.medium{{background:rgba(79,195,232,0.15);color:#4FC3E8;}}
  .badge.low{{background:rgba(110,231,168,0.15);color:#6EE7A8;}}
</style></head>
<body>
  <h1>Access Compliance Report</h1>
  <div class="meta">Run date: {as_of.isoformat()} · {total_users} users evaluated</div>
  <div class="stats">
    <div class="stat"><div class="n">{len(findings)}</div><div class="l">Total findings</div></div>
    <div class="stat"><div class="n">{counts.get('Critical',0)}</div><div class="l">Critical</div></div>
    <div class="stat"><div class="n">{counts.get('High',0)}</div><div class="l">High</div></div>
    <div class="stat"><div class="n">{counts.get('Medium',0)}</div><div class="l">Medium</div></div>
    <div class="stat"><div class="n">{counts.get('Low',0)}</div><div class="l">Low</div></div>
  </div>
  <div class="charts">
    <img src="data:image/png;base64,{severity_b64}" width="440">
    <img src="data:image/png;base64,{issue_b64}" width="460">
  </div>
  <table>
    <tr><th>Severity</th><th>User</th><th>Issue</th><th>Detail</th></tr>
    {rows}
  </table>
</body></html>"""
    Path(path).write_text(html, encoding="utf-8")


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
    html_path = f"{args.output}.html"
    severity_chart_path = f"{args.output}_severity_chart.png"
    issue_chart_path = f"{args.output}_issue_chart.png"

    write_csv(findings, csv_path)
    write_markdown(findings, md_path, as_of, len(users))
    build_severity_chart(findings, severity_chart_path)
    build_issue_chart(findings, issue_chart_path)
    write_html(findings, html_path, as_of, len(users), severity_chart_path, issue_chart_path)

    print(f"Evaluated {len(users)} users as of {as_of.isoformat()}")
    print(f"Findings: {len(findings)}")
    print(f"  -> {csv_path}")
    print(f"  -> {md_path}")
    print(f"  -> {html_path}  (open this in a browser for the visual dashboard)")
    print(f"  -> {severity_chart_path}")
    print(f"  -> {issue_chart_path}")


if __name__ == "__main__":
    main()
