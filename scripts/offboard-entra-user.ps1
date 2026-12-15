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
    7. Removes assigned group memberships, skipping dynamic and break-glass groups.
    8. Removes direct enterprise application app role assignments.
    9. Hides user from the Global Address List (GAL).
    Group-inherited application access follows group membership; application-local
    accounts, sessions, and delegated OAuth consent grants are outside this step.
    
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
    'Microsoft.Graph.Groups',
    'Microsoft.Graph.Applications'
)

$graphVersion = [version]'2.42.0'
$conflictingModules = @(Get-Module Microsoft.Graph* | Where-Object { $_.Version -ne $graphVersion })
if ($conflictingModules.Count -gt 0) {
    throw "A different Graph module version is already loaded. Start pwsh -NoProfile and rerun this script; required version is $graphVersion."
}

# Resolve every dependency before importing any Graph assemblies.
$modulePaths = foreach ($module in $requiredModules) {
    $installed = Get-Module -ListAvailable -Name $module |
        Where-Object { $_.Version -eq $graphVersion } | Select-Object -First 1
    if (-not $installed) {
        Write-Host "[INIT] Installing '$module' version $graphVersion from PSGallery..." -ForegroundColor Yellow
        Install-Module -Name $module -RequiredVersion $graphVersion -Scope CurrentUser -Repository PSGallery -Force -AllowClobber -ErrorAction Stop
        $installed = Get-Module -ListAvailable -Name $module |
            Where-Object { $_.Version -eq $graphVersion } | Select-Object -First 1
    }
    if (-not $installed) {
        throw "Required module '$module' version $graphVersion was not found after installation."
    }
    $installed.Path
}

# Explicit paths prevent an older CurrentUser copy shadowing AllUsers modules.
foreach ($modulePath in $modulePaths) {
    try {
        Import-Module -Name $modulePath -ErrorAction Stop
    } catch {
        throw "Failed to load Graph $graphVersion from '$modulePath'. If an older assembly is already loaded, start pwsh -NoProfile. Original error: $($_.Exception.Message)"
    }
}

# -------------------------------------------------------------
# 1. Connection & Scope Verification
# -------------------------------------------------------------
$targetScopes = @(
    'User.ReadWrite.All',
    'User.RevokeSessions.All',
    'GroupMember.ReadWrite.All',
    'AppRoleAssignment.ReadWrite.All',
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
$p = @{ ErrorAction = 'Stop' }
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
$licenseDetails = Get-MgUserLicenseDetail -UserId $user.Id -ErrorAction Stop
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
$groupFailures = [System.Collections.Generic.List[string]]::new()
$memberships = Get-MgUserMemberOf -UserId $user.Id -All -ErrorAction Stop
if ($memberships) {
    foreach ($item in $memberships) {
        $grpId = $item.Id
        $grpName = $item.AdditionalProperties['displayName']
        if (-not $grpName) { $grpName = $item.Id }

        $objectType = $item.AdditionalProperties['@odata.type']
        if ($objectType -and $objectType -ne '#microsoft.graph.group') {
            Log-Action "Step 5: Skipping non-group membership: $grpName ($objectType)" "INFO"
            continue
        }

        try {
            # memberOf may return only basic properties; read group metadata before removal.
            $group = Get-MgGroup -GroupId $grpId -Property Id,DisplayName,GroupTypes -ErrorAction Stop
            if (-not $group -or -not $group.DisplayName -or $null -eq $group.GroupTypes) {
                throw "Group metadata is incomplete; membership was not changed."
            }
            $grpName = $group.DisplayName

            if ($grpName -match "break[-_]glass") {
                Log-Action "Step 5: [GUARD] Skipping break-glass group: $grpName ($grpId)" "WARN"
                continue
            }
            if ($group.GroupTypes -contains 'DynamicMembership') {
                Log-Action "Step 5: Skipping dynamic group: $grpName ($grpId). Membership is controlled by its rule." "INFO"
                continue
            }

            Log-Action "Step 5: Removing from group: $grpName ($grpId)" ($isDryRun ? "DRY" : "LIVE")
            Remove-MgGroupMemberByRef -GroupId $grpId -DirectoryObjectId $user.Id @p
        } catch {
            $failure = "$grpName ($grpId): $($_.Exception.Message)"
            $groupFailures.Add($failure)
            Log-Action "Step 5: FAILED: $failure. Continuing with remaining groups." "WARN"
        }
    }
} else {
    Log-Action "Step 5: User is not a direct member of any groups" "INFO"
}

# Step 6: Remove direct enterprise application assignments (including default access).
$appFailures = [System.Collections.Generic.List[string]]::new()
try {
    $appAssignments = @(Get-MgUserAppRoleAssignment -UserId $user.Id -All -ConsistencyLevel eventual -CountVariable appAssignmentCount -ErrorAction Stop)
    $directAssignmentCount = 0
    foreach ($assignment in $appAssignments) {
        $appName = $assignment.ResourceDisplayName
        if (-not $appName) { $appName = $assignment.ResourceId }
        try {
            if (-not $assignment.PrincipalId -or -not $assignment.Id) {
                throw 'Assignment metadata is incomplete; assignment was not changed.'
            }
            # The user endpoint can include assignments inherited through groups.
            if ($assignment.PrincipalId -ne $user.Id) {
                Log-Action "Step 6: Skipping inherited application assignment: $appName (principal: $($assignment.PrincipalId))" "INFO"
                continue
            }
            $directAssignmentCount++
            Log-Action "Step 6: Removing direct application assignment: $appName (assignment: $($assignment.Id), role: $($assignment.AppRoleId))" ($isDryRun ? "DRY" : "LIVE")
            Remove-MgUserAppRoleAssignment -UserId $user.Id -AppRoleAssignmentId $assignment.Id @p
        } catch {
            $failure = "Application '$appName' (assignment: $($assignment.Id)): $($_.Exception.Message)"
            $appFailures.Add($failure)
            Log-Action "Step 6: FAILED: $failure. Continuing with remaining assignments." "WARN"
        }
    }
    if ($directAssignmentCount -eq 0 -and $appFailures.Count -eq 0) {
        Log-Action "Step 6: No direct enterprise application assignments found for $UserPrincipalName" "INFO"
    }
} catch {
    $failure = "Could not enumerate enterprise application assignments: $($_.Exception.Message)"
    $appFailures.Add($failure)
    Log-Action "Step 6: FAILED: $failure" "WARN"
}

# Step 7: Hide from Global Address List (GAL)
Log-Action "Step 7: Hiding from Global Address List (ShowInAddressList = False)" ($isDryRun ? "DRY" : "LIVE")
Update-MgUser -UserId $user.Id -ShowInAddressList:$false @p

$accessFailures = @($groupFailures.ToArray()) + @($appFailures.ToArray())
if ($accessFailures.Count -gt 0) {
    throw "Offboarding incomplete for $UserPrincipalName. $($accessFailures.Count) group/application operation(s) failed and need follow-up:`n$($accessFailures -join "`n")"
}

Write-Host "`nProcess completed for $UserPrincipalName. Any skipped memberships are listed above." -ForegroundColor Green
