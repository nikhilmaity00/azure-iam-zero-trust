<#
.SYNOPSIS
    Dry‑run (WhatIf) user off‑boarding script for Azure AD / Entra ID.
.DESCRIPTION
    This script demonstrates the safe sequence for de‑provisioning a user.
    All Graph cmdlets are invoked with the `-WhatIf` switch so no production
    changes occur. Replace `-WhatIf` with nothing once you have verified the
    plan.
.PARAMETER UserPrincipalName
    The UPN of the user to off‑board (e.g. jdoe@contoso.com).
.EXAMPLE
    # Dry‑run off‑boarding for a user
    .\offboard-entra-user.ps1 -UserPrincipalName "jdoe@contoso.com"
#>
param(
    [Parameter(Mandatory=$true,HelpMessage='UserPrincipalName (e.g. user@domain.com)')]
    [string]$UserPrincipalName
)

# Ensure Microsoft.Graph modules are loaded (read‑only for safety)
Import-Module Microsoft.Graph.Users -MinimumVersion 2.0 -Force -ErrorAction Stop
Import-Module Microsoft.Graph.Identity.DirectoryManagement -MinimumVersion 2.0 -Force -ErrorAction Stop

# Helper to write what‑if output in a consistent style
function Write-WhatIf { param([string]$Message) Write-Host "[WhatIf] $Message" -ForegroundColor Cyan }

# Resolve the user object (no -WhatIf needed – read‑only)
$user = Get-MgUser -Filter "userPrincipalName eq '$UserPrincipalName'" -ConsistencyLevel eventual -CountVariable cnt
if (-not $user) { Write-Error "User '$UserPrincipalName' not found in tenant."; return }

# 1. Revoke all active sign‑in sessions
Write-WhatIf "Revoke-MgUserSignInSession for $UserPrincipalName"
Revoke-MgUserSignInSession -UserId $user.Id -WhatIf

# 2. Disable the account
Write-WhatIf "Disable account for $UserPrincipalName"
Update-MgUser -UserId $user.Id -AccountEnabled:$false -WhatIf

# 3. Scramble password (random strong password, force change on next sign‑in)
# Note: The password is generated only for the WhatIf log – it is not stored.
$randomPwd = [System.Web.Security.Membership]::GeneratePassword(16,3)
Write-WhatIf "Set random password for $UserPrincipalName (ForceChangePasswordNextSignIn)"
Update-MgUser -UserId $user.Id -PasswordProfile @{ Password = $randomPwd; ForceChangePasswordNextSignIn = $true } -WhatIf

# 4. Remove all assigned licenses
$licenses = Get-MgUserLicenseDetail -UserId $user.Id
foreach($lic in $licenses) {
    Write-WhatIf "Remove license $($lic.SkuId) from $UserPrincipalName"
    Remove-MgUserLicense -UserId $user.Id -SkuId $lic.SkuId -WhatIf
}

# 5. Remove from all groups (except break‑glass accounts – assume they are excluded by naming convention)
$groups = Get-MgUserMemberOf -UserId $user.Id
foreach($grp in $groups) {
    # simple guard: do not remove from groups whose displayName contains 'break-glass'
    if($grp.DisplayName -match "break[-_]glass") { continue }
    Write-WhatIf "Remove $UserPrincipalName from group $($grp.DisplayName)"
    Remove-MgGroupMember -GroupId $grp.Id -UserId $user.Id -WhatIf
}

# 6. Hide from Global Address List (GAL)
Write-WhatIf "Set ShowInAddressList = $false for $UserPrincipalName"
Update-MgUser -UserId $user.Id -ShowInAddressList:$false -WhatIf

Write-Host "Dry‑run complete. Review the WhatIf output above. Remove -WhatIf flags to apply the changes." -ForegroundColor Green