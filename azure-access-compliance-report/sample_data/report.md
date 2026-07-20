# Access Compliance Report

**Run date:** 2026-07-21  
**Users evaluated:** 10  
**Findings:** 8 (2 critical, 3 high, 2 medium, 1 low)

| Severity | User | Issue | Detail |
|---|---|---|---|
| Critical | Farid Hassan (farid.hassan@contoso.com) | Privileged account missing MFA | 'Security Administrator' assigned but MFA not registered |
| Critical | Jakub Baran (jakub.baran@contoso.com) | Privileged account missing MFA | 'Privileged Role Administrator' assigned but MFA not registered |
| High | Bartek Kowalski (bartek.kowalski@contoso.com) | Stale privileged role review | 'Global Administrator' last reviewed 192 days ago (limit: 90) |
| High | Dawid Wojcik (dawid.wojcik@contoso.com) | Stale privileged role review | 'User Access Administrator' last reviewed 243 days ago (limit: 90) |
| High | Hassan Ali (hassan.ali@contoso.com) | Stale privileged role review | 'Global Administrator' last reviewed 354 days ago (limit: 90) |
| Medium | Ewa Zielinska (ewa.zielinska@contoso.com) | Disabled account retains role assignment | Account disabled but still holds 'Reader' |
| Medium | Hassan Ali (hassan.ali@contoso.com) | Inactive account | No sign-in for 170 days (limit: 60) |
| Low | Ewa Zielinska (ewa.zielinska@contoso.com) | Inactive account | No sign-in for 232 days (limit: 60) |
