# Entra ID KQL Identity Threat-Hunting & Readiness Pack

Sanitized Kusto Query Language (KQL) detection and pre-enforcement readiness queries for Microsoft Entra ID routed to Azure Monitor / Log Analytics / Microsoft Sentinel.

---

## Architecture & Operational Fit

Each query directly validates or monitors a control codified elsewhere in this repository:

| Query File | Log Table | Linked Control | Purpose |
| :--- | :--- | :--- | :--- |
| [01-break-glass-signin-alert.kql](./01-break-glass-signin-alert.kql) | `SigninLogs` | Break-Glass Design (`docs/sprint1-identity-governance-runbook.md`) | High-severity detection whenever CA-excluded emergency accounts sign in. |
| [02-report-only-ca-impact.kql](./02-report-only-ca-impact.kql) | `SigninLogs` | Conditional Access (`02-conditional-access/main.tf`) | Expands `ConditionalAccessPolicies` to surface `reportOnlyFailure` hits before enforcing policies. |
| [03-legacy-auth-exposure.kql](./03-legacy-auth-exposure.kql) | `SigninLogs` | `CA002` (Block Legacy Authentication) | Identifies legacy protocols (`Exchange ActiveSync`, `Other clients`) bypassing MFA over the last 14 days. |
| [04-app-credential-persistence.kql](./04-app-credential-persistence.kql) | `AuditLogs` | App Hygiene (`scripts/audit-app-consent.ps1` & WIF) | Alerts on `ApplicationManagement` secret/certificate additions before attackers use the new credential. |

---

## Key Entra Telemetry Mechanics

- **Time Direction (`> ago(Xh)`):** In KQL, timestamps grow larger toward the present. `TimeGenerated > ago(24h)` retrieves events from the **last 24 hours** (newer than 24 hours ago).
- **Result Codes (`ResultType`):** `"0"` indicates a successful sign-in; `"53003"` (`AADSTS53003`) indicates access blocked by an enforced Conditional Access policy.
- **Report-Only Isolation:** Policies in `enabledForReportingButNotEnforced` do **not** set top-level `ConditionalAccessStatus` to `"failure"` or emit `53003`. They must be unpacked with `mv-expand` on `ConditionalAccessPolicies` and filtered on `result == "reportOnlyFailure"`.
- **Control Plane vs. Data Plane:** `AuditLogs` detects *persistence* (adding a secret or role), whereas `SigninLogs` / `AADServicePrincipalSignInLogs` detect *usage* (authenticating with it).

---

## Usage Notes

1. Replace placeholder `<tenant>` UPNs in `01-break-glass-signin-alert.kql` with your environment's `*.onmicrosoft.com` emergency access UPNs inside your private Log Analytics / Sentinel workspace.
2. Never commit real tenant domains, UPNs, or exported query results back to version control.
