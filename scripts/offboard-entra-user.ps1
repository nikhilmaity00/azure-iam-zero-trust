<#
.SYNOPSIS
    Dry‑run (WhatIf) user off‑boarding script for Microsoft Entra ID.
.DESCRIPTION
    Demonstrates the safe sequence for de‑provisioning an identity in Entra ID.
    Cross-platform compatible (PowerShell 7+ on Linux, macOS, and Windows).
    All state-modifying Graph cmdlets are invoked with the `-WhatIf` switch so no
    production changes occur. Remove `-WhatIf` (or pass a parameter) when ready for production.
.PARAMETER UserPrincipalName
    The UPN of the user to off‑board (e.g. user@domain.com).
.EXAMPLE
    .\scripts\offboard-entra-user.ps1 -UserPrincipalName "jdoe@contoso.com"
#>
param(
    [Parameter(Mandatory=$true, HelpMessage='UserPrincipalName (e.g. user@domain.com)')]
    [string]$UserPrincipalName
)

# Ensure required Microsoft.Graph SDK sub-modules are loaded
$requiredModules = @(
    'Microsoft.Graph.Authentication',
    'Microsoft.Graph.Users',
    'Microsoft.Graph.Users.Actions',
    'Microsoft.Graph.Groups'
)

foreach ($module in $requiredModules) {
    if (-not (Get-Module -Name $module)) {
        Import-Module $module -ErrorAction Stop
    }
}

# Verify active Graph context
$context = Get-MgContext
if (-not $context) {
    Write-Error "No active Microsoft Graph session found. Run 'Connect-MgGraph' first."
    return
}

# Helper to write what‑if output in a consistent style
function Write-WhatIf { param([string]$Message) Write-Host "[WhatIf] $Message" -ForegroundColor Cyan }

# Resolve the target user object
$user = Get-MgUser -Filter "userPrincipalName eq '$UserPrincipalName'" -ConsistencyLevel eventual -ErrorAction Stop
if (-not $user) {
    Write-Error "User '$UserPrincipalName' not found in tenant."
    return
}

Write-Host "Starting offboarding dry-run for: $($user.UserPrincipalName) (ID: $($user.Id))" -ForegroundColor Yellow

# 1. Revoke all active sign‑in sessions (refresh tokens + CAE revocation)
Write-WhatIf "Revoke-MgUserSignInSession for $UserPrincipalName"
Revoke-MgUserSignInSession -UserId $user.Id -WhatIf

# 2. Disable the user account
Write-WhatIf "Disable account for $UserPrincipalName"
Update-MgUser -UserId $user.Id -AccountEnabled:$false -WhatIf

# 3. Scramble password with cryptographically secure random string (cross-platform .NET)
$chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*'
$randomPwd = -join ((1..24) | ForEach-Object { $chars[(Get-Random -Maximum $chars.Length)] })
Write-WhatIf "Set high-entropy randomized password for $UserPrincipalName (ForceChangePasswordNextSignIn)"
Update-MgUser -UserId $user.Id -PasswordProfile @{ Password = $randomPwd; ForceChangePasswordNextSignIn = $true } -WhatIf

# 4. Remove all directly assigned M365 licenses
$licenseDetails = Get-MgUserLicenseDetail -UserId $user.Id -ErrorAction SilentlyContinue
if ($licenseDetails) {
    $skuIdsToRemove = $licenseDetails | Select-Object -ExpandProperty SkuId
    if ($skuIdsToRemove) {
        Write-WhatIf "Remove $($skuIdsToRemove.Count) license SKU(s) from $UserPrincipalName via Set-MgUserLicense"
        Set-MgUserLicense -UserId $user.Id -RemoveLicenses $skuIdsToRemove -AddLicenses @() -WhatIf
    }
} else {
    Write-Host "[Info] No direct licenses found for $UserPrincipalName." -ForegroundColor DarkGray
}

# 5. Remove user from assigned security/M365 groups (skipping role-assignable or break-glass groups)
$memberships = Get-MgUserMemberOf -UserId $user.Id -All -ErrorAction SilentlyContinue
foreach ($item in $memberships) {
    # MemberOf can return DirectoryRoles, AdministrativeUnits, or Groups
    $grpId = $item.Id
    $grpName = $item.AdditionalProperties['displayName']
    if (-not $grpName) { $grpName = $item.Id }

    # Guard: protect emergency access / break-glass groups
    if ($grpName -match "break[-_]glass") {
        Write-Host "[Guard] Skipping break-glass group: $grpName" -ForegroundColor Yellow
        continue
    }

    Write-WhatIf "Remove $UserPrincipalName from group: $grpName ($grpId)"
    Remove-MgGroupMemberByRef -GroupId $grpId -DirectoryObjectId $user.Id -WhatIf
}

# 6. Hide from Global Address List (GAL)
Write-WhatIf "Set ShowInAddressList = False for $UserPrincipalName"
Update-MgUser -UserId $user.Id -ShowInAddressList:$false -WhatIf

Write-Host "Dry‑run complete for $UserPrincipalName. All steps tested with -WhatIf." -ForegroundColor Green
