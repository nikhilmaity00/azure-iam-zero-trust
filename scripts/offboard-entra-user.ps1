<#
.SYNOPSIS
    Automated, self-contained user off‑boarding script for Microsoft Entra ID.
.DESCRIPTION
    Safely de‑provisions an identity in Entra ID following Zero Trust principles:
    1. Checks and automatically installs required Microsoft.Graph modules.
    2. Verifies or initiates an interactive Connect-MgGraph session with exact required scopes.
    3. Revokes all active refresh tokens & CAE sessions immediately.
    4. Disables the account.
    5. Scrambles password with a 24-character cryptographic string.
    6. Removes directly assigned M365 license SKUs.
    7. Strips user from security and M365 groups (protecting break-glass accounts).
    8. Hides user from the Global Address List (GAL).
    
    Default behavior is safe dry-run (-WhatIf). Pass -Commit to apply real changes.
.PARAMETER UserPrincipalName
    The UPN of the user to off‑board (e.g. user@domain.com).
.PARAMETER Commit
    Switch to actually execute live changes against Entra ID. Without this,
    the script runs in safe dry-run mode (-WhatIf).
.EXAMPLE
    # Safe Dry-run (default)
    .\scripts\offboard-entra-user.ps1 -UserPrincipalName "testuser@contoso.com"

    # Live execution (makes real changes)
    .\scripts\offboard-entra-user.ps1 -UserPrincipalName "testuser@contoso.com" -Commit
#>
[CmdletBinding(SupportsShouldProcess=$true)]
param(
    [Parameter(Mandatory=$true, HelpMessage='UserPrincipalName (e.g. user@domain.com)')]
    [string]$UserPrincipalName,

    [Parameter(Mandatory=$false)]
    [switch]$Commit
)

# -------------------------------------------------------------
# 0. Dependency Check & Auto-Installation
# -------------------------------------------------------------
$requiredModules = @(
    'Microsoft.Graph.Authentication',
    'Microsoft.Graph.Users',
    'Microsoft.Graph.Users.Actions',
    'Microsoft.Graph.Groups'
)

foreach ($module in $requiredModules) {
    if (-not (Get-Module -ListAvailable -Name $module)) {
        Write-Host "[INIT] Module '$module' not found locally. Installing from PSGallery..." -ForegroundColor Yellow
        Install-Module -Name $module -Scope CurrentUser -Repository PSGallery -Force -AllowClobber -ErrorAction Stop
    }
    if (-not (Get-Module -Name $module)) {
        Import-Module $module -ErrorAction Stop
    }
}

# -------------------------------------------------------------
# 1. Connection & Scope Verification
# -------------------------------------------------------------
$targetScopes = @(
    'User.ReadWrite.All',
    'User.RevokeSessions.All',
    'GroupMember.ReadWrite.All',
    'Directory.AccessAsUser.All'
)

$context = Get-MgContext
$needsConnection = $false

if (-not $context) {
    $needsConnection = $true
} else {
    # Check if existing session has all required scopes
    $missingScopes = $targetScopes | Where-Object { $context.Scopes -notcontains $_ }
    if ($missingScopes) {
        Write-Host "[INIT] Current session lacks required scopes: $($missingScopes -join ', '). Re-authenticating..." -ForegroundColor Yellow
        Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null
        $needsConnection = $true
    }
}

if ($needsConnection) {
    Write-Host "[INIT] Initiating Microsoft Graph connection with required scopes..." -ForegroundColor Cyan
    Connect-MgGraph -Scopes $targetScopes -NoWelcome -ErrorAction Stop
    $context = Get-MgContext
}

Write-Host "[INIT] Connected as: $($context.Account) (Tenant: $($context.TenantId))`n" -ForegroundColor DarkGray

# -------------------------------------------------------------
# 2. Mode & Safety Banners
# -------------------------------------------------------------
$isDryRun = -not $Commit
if ($isDryRun) {
    Write-Host "[MODE] Running in DRY-RUN mode (-WhatIf). Pass -Commit to make real changes." -ForegroundColor Cyan
} else {
    Write-Host "[MODE] LIVE EXECUTION MODE (-Commit). Real changes will be made to $UserPrincipalName!" -ForegroundColor Red
}

function Log-Action {
    param([string]$Message, [string]$Level = "INFO")
    $color = switch ($Level) {
        "WARN" { "Yellow" }
        "LIVE" { "Green" }
        "DRY"  { "Cyan" }
        default { "White" }
    }
    Write-Host "[$Level] $Message" -ForegroundColor $color
}

# Resolve the target user object
$user = Get-MgUser -Filter "userPrincipalName eq '$UserPrincipalName'" -ConsistencyLevel eventual -ErrorAction Stop
if (-not $user) {
    Write-Error "User '$UserPrincipalName' not found in tenant."
    return
}

Write-Host "Target: $($user.UserPrincipalName) (ID: $($user.Id))`n" -ForegroundColor Yellow

# Splatting table for WhatIf vs Live
$p = @{}
if ($isDryRun) { $p['WhatIf'] = $true }

# -------------------------------------------------------------
# 3. Execution Sequence
# -------------------------------------------------------------

# Step 1: Revoke all active sign-in sessions (CAE + Refresh Tokens)
Log-Action "Step 1: Revoking active sessions for $UserPrincipalName" ($isDryRun ? "DRY" : "LIVE")
Revoke-MgUserSignInSession -UserId $user.Id @p

# Step 2: Disable the user account
Log-Action "Step 2: Disabling account for $UserPrincipalName" ($isDryRun ? "DRY" : "LIVE")
Update-MgUser -UserId $user.Id -AccountEnabled:$false @p

# Step 3: Scramble password with 24-character cryptographic string
$chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*'
$randomPwd = -join ((1..24) | ForEach-Object { $chars[(Get-Random -Maximum $chars.Length)] })
Log-Action "Step 3: Scrambling password (ForceChangePasswordNextSignIn)" ($isDryRun ? "DRY" : "LIVE")
Update-MgUser -UserId $user.Id -PasswordProfile @{ Password = $randomPwd; ForceChangePasswordNextSignIn = $true } @p

# Step 4: Remove all directly assigned M365 licenses
$licenseDetails = Get-MgUserLicenseDetail -UserId $user.Id -ErrorAction SilentlyContinue
if ($licenseDetails) {
    $skuIdsToRemove = $licenseDetails | Select-Object -ExpandProperty SkuId
    if ($skuIdsToRemove) {
        Log-Action "Step 4: Removing $($skuIdsToRemove.Count) license SKU(s) via Set-MgUserLicense" ($isDryRun ? "DRY" : "LIVE")
        Set-MgUserLicense -UserId $user.Id -RemoveLicenses $skuIdsToRemove -AddLicenses @() @p
    }
} else {
    Log-Action "Step 4: No direct licenses assigned to $UserPrincipalName" "INFO"
}

# Step 5: Remove user from assigned security & M365 groups
$memberships = Get-MgUserMemberOf -UserId $user.Id -All -ErrorAction SilentlyContinue
if ($memberships) {
    foreach ($item in $memberships) {
        $grpId = $item.Id
        $grpName = $item.AdditionalProperties['displayName']
        if (-not $grpName) { $grpName = $item.Id }

        # Guard: protect emergency access / break-glass groups
        if ($grpName -match "break[-_]glass") {
            Log-Action "Step 5: [GUARD] Skipping break-glass group: $grpName" "WARN"
            continue
        }

        Log-Action "Step 5: Removing from group: $grpName ($grpId)" ($isDryRun ? "DRY" : "LIVE")
        Remove-MgGroupMemberByRef -GroupId $grpId -DirectoryObjectId $user.Id @p
    }
} else {
    Log-Action "Step 5: User is not a direct member of any groups" "INFO"
}

# Step 6: Hide from Global Address List (GAL)
Log-Action "Step 6: Hiding from Global Address List (ShowInAddressList = False)" ($isDryRun ? "DRY" : "LIVE")
Update-MgUser -UserId $user.Id -ShowInAddressList:$false @p

Write-Host "`nProcess completed for $UserPrincipalName." -ForegroundColor Green
