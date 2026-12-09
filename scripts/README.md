# Entra ID Identity & Application Hygiene Scripts

Cross-platform Microsoft Graph PowerShell scripts for non-intrusive Entra ID security auditing and safe lifecycle dry-runs.

> **Operational Safety First:** Never commit exported `.csv` files or tenant PII to Git. Both scripts write or assume outputs outside the repository tree (`~/exports` on Linux/macOS, `%USERPROFILE%\exports` on Windows).

---

## 1. `audit-app-consent.ps1` (Strictly Read-Only)

Audits application security posture across your Microsoft Entra ID tenant without modifying any directory objects, policies, or settings.

### What It Inspects
1. **Delegated OAuth2 Permission Grants (`oAuth2PermissionGrants`):**
   - Lists user-consented and admin-consented delegated permissions (`scp`).
   - Flags `ConsentType = AllPrincipals` (`TenantWide`) vs. `SingleUser`, unverified publishers, and high-risk scopes (`Mail.*`, `Files.Read.All`, `Files.ReadWrite*`, `Directory.ReadWrite*`, `RoleManagement.ReadWrite*`, `offline_access`).
2. **Application-Only Permissions (`appRoleAssignedTo`):**
   - Inspects Resource Service Principals (such as Microsoft Graph) for app-only (`roles`) permissions granted to Service Principals and Managed Identities.
   - Decodes raw `AppRoleId` GUIDs into human-readable permission names and flags high-risk privileges.
3. **App Registration Credential Hygiene (`PasswordCredentials` & `KeyCredentials`):**
   - Evaluates client secrets and certificates against a 90-day maximum lifetime baseline (`Over90dPolicy`) and flags `Expired` or `ExpiringSoon` (within 30 days) credentials.

### Safety Guarantees
- **Read-Only Graph Scopes Only:** Requests only `Application.Read.All` and `Directory.Read.All`.
- **Zero Write Calls:** Contains no `Update-`, `New-`, `Set-`, `Remove-`, or `Revoke-` cmdlets.
- **Zero Repo Leakage:** Exports three timestamped CSVs directly to `$HOME/exports` (`C:\Users\<username>\exports` on Windows, `~/exports` on Linux/macOS)—never inside this Git folder.

### Safe Execution Steps (Office Laptop / Windows or Linux)

1. **Pull the latest repository:**
   ```powershell
   git pull origin main
   ```

2. **(Windows Only, if script execution is restricted) Allow scripts for this terminal session only:**
   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
   ```
   *(Applies only to the open PowerShell window and reverts automatically when closed.)*

3. **Run the read-only audit:**
   ```powershell
   .\scripts\audit-app-consent.ps1
   ```
   - Missing `Microsoft.Graph.*` modules are automatically installed under `-Scope CurrentUser` (no admin rights required on the local workstation).
   - A browser sign-in prompt will open (`Connect-MgGraph`) requesting only `Application.Read.All` and `Directory.Read.All`.

4. **Optional parameters (still 100% read-only):**
   ```powershell
   .\scripts\audit-app-consent.ps1 -MaxLifetimeDays 90 -ExpiryWarningDays 30 -OutputDir "$HOME\exports"
   ```

5. **Review exported files & disconnect:**
   Check the terminal summary and inspect the generated CSVs in `$HOME\exports\`:
   - `entra-oauth-grants-<timestamp>.csv`
   - `entra-app-role-assignments-<timestamp>.csv`
   - `entra-app-credentials-<timestamp>.csv`

   Close your Graph session when finished:
   ```powershell
   Disconnect-MgGraph
   ```

---

## 2. `offboard-entra-user.ps1` (Dry-Run Default / `-Commit` Live)

Demonstrates automated Zero Trust user offboarding:
1. Revokes active refresh tokens and CAE sessions (`Revoke-MgUserSignInSession`)
2. Disables account (`AccountEnabled = $false`)
3. Scrambles password with a 24-character random string
4. Removes directly assigned M365 license SKUs (`Set-MgUserLicense`)
5. Removes group memberships while protecting `break-glass` groups (`Remove-MgGroupMemberByRef`)
6. Hides user from the Global Address List (`ShowInAddressList = $false`)

### Safe Dry-Run Usage (No Tenant Changes)
```powershell
# Default mode runs every mutating cmdlet with -WhatIf
.\scripts\offboard-entra-user.ps1 -UserPrincipalName "testuser@contoso.com"
```

> **Warning:** Only pass `-Commit` against an explicitly authorized **test account**. Do not run `-Commit` against production user accounts without change approval.
