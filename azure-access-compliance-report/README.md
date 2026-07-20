# Azure Access Compliance Report

A Python tool that turns a Microsoft Entra ID user/role export into an actionable access-compliance report — flagging stale privileged role reviews, privileged accounts missing MFA, disabled accounts that still hold role assignments, and inactive accounts.

This mirrors a recurring identity governance task in enterprise Azure environments: instead of manually scanning a user/role export for access-review issues, this script does it in seconds and outputs a report a security or compliance reviewer can act on directly.

## What it checks

| Check | Why it matters |
|---|---|
| Privileged role not reviewed in 90+ days | Stale access reviews are a common audit finding |
| Privileged account without MFA registered | High-risk accounts should always have MFA |
| Disabled account still holding a role assignment | Role assignments should be removed on offboarding |
| No sign-in in 60+ days | Inactive accounts are a common attack surface |

## Usage

```bash
pip install -r requirements.txt  # no external deps, but kept for consistency
python generate_report.py --input sample_data/users.csv --output report
```

This produces:
- `report.md` — human-readable Markdown report, sorted by severity
- `report.csv` — the same findings in CSV, for feeding into a dashboard or ticketing system

### Example output

```
Evaluated 10 users as of 2026-07-21
Findings: 8
  -> report.csv
  -> report.md
```

See [`sample_data/report.md`](sample_data/report.md) for a full example run against the included sample dataset.

## Input format

A CSV with one row per user/role assignment:

```
user_principal_name,display_name,department,account_enabled,mfa_registered,last_sign_in,assigned_role,role_type,last_role_review
```

In a real environment, this export can be produced from Microsoft Graph API (`/users`, `/roleManagement/directory/roleAssignments`) or the Entra ID portal's access review export.

## Why I built this

Part of my day-to-day work involves Entra ID identity and access management for an enterprise environment (1,000+ users), including running access reviews and compliance reporting. This script automates the parts of that process that used to be manual — checking review dates, MFA status, and account activity against policy thresholds — so review time goes toward judgment calls, not data-gathering.

## Tech

Python 3, standard library only (`csv`, `argparse`, `datetime`) — no external dependencies required, so it runs anywhere Python is installed.

---
Built by [Ahmed Omar](https://linkedin.com/in/ahmed-omar-9b6b36222) — Cloud Infrastructure Engineer, Microsoft
