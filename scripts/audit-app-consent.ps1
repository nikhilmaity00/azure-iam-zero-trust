<#
.SYNOPSIS
    Read-only Microsoft Entra ID OAuth2 consent and application credential auditor.
.DESCRIPTION
    Non-intrusive, read-only audit script for Microsoft Graph PowerShell (v2+):
    1. Audits all delegated OAuth2 permission grants (oAuth2PermissionGrants),
       resolving client/resource Service Principals, publisher verification status,
       tenant-wide vs. single-user consent scope, and high-risk scopes.
    2. Audits all non-human Application Permissions (appRoleAssignedTo) granted
       to Service Principals and Managed Identities (e.g., Mail.Read, Directory.ReadWrite.All).
    3. Audits all App Registration PasswordCredentials (client secrets) and
       KeyCredentials (certificates) against a configurable lifetime policy
       (default 90 days) and upcoming expiration window (default 30 days).
    4. Exports sanitized CSV reports outside the Git tree (default: ~/exports)
       so tenant data is never staged in source control.
.PARAMETER OutputDir
    Directory where CSV audit reports are saved. Defaults to "$HOME/exports".
.PARAMETER MaxLifetimeDays
    Maximum allowed credential lifetime in days before flagging OverPolicy. Default: 90.
.PARAMETER ExpiryWarningDays
    Threshold in days to flag credentials as ExpiringSoon. Default: 30.
.EXAMPLE
    .\scripts\audit-app-consent.ps1
.EXAMPLE
    .\scripts\audit-app-consent.ps1 -MaxLifetimeDays 90 -ExpiryWarningDays 14
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$OutputDir = (Join-Path $HOME "exports"),

    [Parameter(Mandatory = $false)]
    [int]$MaxLifetimeDays = 90,

    [Parameter(Mandatory = $false)]
    [int]$ExpiryWarningDays = 30
)

# -------------------------------------------------------------
# 0. Dependency Check & Module Import
# -------------------------------------------------------------
$requiredModules = @(
    'Microsoft.Graph.Authentication',
    'Microsoft.Graph.Applications',
    'Microsoft.Graph.Identity.SignIns',
    'Microsoft.Graph.Users'
)

foreach ($module in $requiredModules) {
    if (-not (Get-Module -ListAvailable -Name $module)) {
        Write-Host "[INIT] Installing missing module '$module' from PSGallery..." -ForegroundColor Yellow
        Install-Module -Name $module -Scope CurrentUser -Repository PSGallery -Force -AllowClobber -ErrorAction Stop
    }
    if (-not (Get-Module -Name $module)) {
        Import-Module $module -ErrorAction Stop
    }
}

# -------------------------------------------------------------
# 1. Read-Only Graph Connection & Scope Verification
# -------------------------------------------------------------
$targetScopes = @(
    'Application.Read.All',
    'Directory.Read.All'
)

$context = Get-MgContext
$needsConnection = $false

if (-not $context) {
    $needsConnection = $true
} else {
    $missingScopes = $targetScopes | Where-Object { $context.Scopes -notcontains $_ }
    if ($missingScopes) {
        Write-Host "[INIT] Session missing read scopes ($($missingScopes -join ', ')). Re-authenticating..." -ForegroundColor Yellow
        Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null
        $needsConnection = $true
    }
}

if ($needsConnection) {
    Write-Host "[INIT] Connecting to Microsoft Graph (Read-Only)..." -ForegroundColor Cyan
    Connect-MgGraph -Scopes $targetScopes -NoWelcome -ErrorAction Stop
    $context = Get-MgContext
}

Write-Host "[INIT] Connected as: $($context.Account) (Tenant: $($context.TenantId))" -ForegroundColor DarkGray

if (-not (Test-Path -Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

# -------------------------------------------------------------
# 2. Build Service Principal Lookup Cache
# -------------------------------------------------------------
Write-Host "[STEP 1/4] Indexing Service Principals..." -ForegroundColor Cyan
$spById = @{}
Get-MgServicePrincipal -All -Property Id, AppId, DisplayName, AppOwnerOrganizationId, VerifiedPublisher, AppRoles | ForEach-Object {
    $spById[$_.Id] = $_
}

# -------------------------------------------------------------
# 3. Audit OAuth2 Delegated Permission Grants (scp)
# -------------------------------------------------------------
Write-Host "[STEP 2/4] Auditing OAuth2 delegated grants (oAuth2PermissionGrants)..." -ForegroundColor Cyan

$highRiskPatterns = @(
    '^Mail\.',
    '^MailboxSettings\.',
    '^Files\.Read\.All$',
    '^Files\.ReadWrite',
    '^Sites\.ReadWrite',
    '^Directory\.ReadWrite',
    '^RoleManagement\.ReadWrite',
    '^AppRoleAssignment\.ReadWrite',
    '^Application\.ReadWrite',
    '^User\.ReadWrite\.All$',
    '^GroupMember\.ReadWrite\.All$',
    '^offline_access$',
    '^full_access_as_user$'
)

function Test-IsHighRiskPermission {
    param([string]$PermissionName)
    foreach ($pattern in $highRiskPatterns) {
        if ($PermissionName -match $pattern) { return $true }
    }
    return $false
}

$userUpnCache = @{}
function Resolve-UserPrincipalName {
    param([string]$UserId)
    if (-not $UserId) { return "" }
    if ($userUpnCache.ContainsKey($UserId)) { return $userUpnCache[$UserId] }

    $u = Get-MgUser -UserId $UserId -Property UserPrincipalName -ErrorAction SilentlyContinue
    $upn = if ($u -and $u.UserPrincipalName) { $u.UserPrincipalName } else { $UserId }
    $userUpnCache[$UserId] = $upn
    return $upn
}

$grantFindings = Get-MgOauth2PermissionGrant -All | ForEach-Object {
    $clientSp   = $spById[$_.ClientId]
    $resourceSp = $spById[$_.ResourceId]

    $clientName   = if ($clientSp) { $clientSp.DisplayName } else { "Unresolved ($($_.ClientId))" }
    $clientAppId  = if ($clientSp) { $clientSp.AppId } else { "" }
    $resourceName = if ($resourceSp) { $resourceSp.DisplayName } else { "Unresolved ($($_.ResourceId))" }

    $publisherName = if ($clientSp -and $clientSp.VerifiedPublisher.DisplayName) {
        $clientSp.VerifiedPublisher.DisplayName
    } else {
        "Unverified"
    }
    $isVerified = $publisherName -ne "Unverified"

    $scopes = ($_.Scope -split '\s+' | Where-Object { $_ })
    $matchedHighRisk = $scopes | Where-Object { Test-IsHighRiskPermission -PermissionName $_ }

    $scopeBlast = if ($_.ConsentType -eq "AllPrincipals") { "TenantWide" } else { "SingleUser" }
    $principalUpn = if ($_.ConsentType -eq "Principal") { Resolve-UserPrincipalName -UserId $_.PrincipalId } else { "AllUsers" }

    $riskLevel = if ($matchedHighRisk -and ($scopeBlast -eq "TenantWide" -or -not $isVerified)) {
        "High"
    } elseif ($matchedHighRisk -or (-not $isVerified -and $scopes.Count -gt 1)) {
        "Medium"
    } else {
        "Low"
    }

    [PSCustomObject]@{
        RiskLevel       = $riskLevel
        ClientAppName   = $clientName
        ClientAppId     = $clientAppId
        Publisher       = $publisherName
        ResourceAPI     = $resourceName
        ConsentScope    = $scopeBlast
        Principal       = $principalUpn
        HighRiskScopes  = ($matchedHighRisk -join ' ')
        AllScopes       = ($scopes -join ' ')
        GrantId         = $_.Id
    }
}

# -------------------------------------------------------------
# 4. Audit Non-Human Application Permissions (roles / appRoleAssignedTo)
# -------------------------------------------------------------
Write-Host "[STEP 3/4] Auditing Application Permissions (appRoleAssignedTo)..." -ForegroundColor Cyan

$appRoleFindings = New-Object System.Collections.Generic.List[object]
$emptyRoleGuid = '00000000-0000-0000-0000-000000000000'

foreach ($resourceSp in $spById.Values) {
    $appTypeRoles = @($resourceSp.AppRoles | Where-Object { $_.AllowedMemberTypes -contains 'Application' })
    if ($appTypeRoles.Count -eq 0) { continue }

    $roleNameById = @{}
    foreach ($r in $appTypeRoles) {
        $roleNameById[$r.Id] = if ($r.Value) { $r.Value } else { $r.DisplayName }
    }

    $assignments = Get-MgServicePrincipalAppRoleAssignedTo -ServicePrincipalId $resourceSp.Id -All -ErrorAction SilentlyContinue
    foreach ($a in $assignments) {
        if ($a.PrincipalType -ne 'ServicePrincipal' -or $a.AppRoleId -eq $emptyRoleGuid) { continue }

        $clientSp      = $spById[$a.PrincipalId]
        $clientAppId   = if ($clientSp) { $clientSp.AppId } else { "" }
        $publisherName = if ($clientSp -and $clientSp.VerifiedPublisher.DisplayName) {
            $clientSp.VerifiedPublisher.DisplayName
        } else {
            "Unverified"
        }

        $permName   = if ($roleNameById.ContainsKey($a.AppRoleId)) { $roleNameById[$a.AppRoleId] } else { $a.AppRoleId }
        $isHighRisk = Test-IsHighRiskPermission -PermissionName $permName

        $riskLevel = if ($isHighRisk) {
            "High"
        } elseif ($publisherName -eq "Unverified") {
            "Medium"
        } else {
            "Low"
        }

        $appRoleFindings.Add([PSCustomObject]@{
            RiskLevel      = $riskLevel
            ClientAppName  = $a.PrincipalDisplayName
            ClientAppId    = $clientAppId
            Publisher      = $publisherName
            ResourceAPI    = $resourceSp.DisplayName
            Permission     = $permName
            GrantedUtc     = if ($a.CreatedDateTime) { $a.CreatedDateTime.ToString("yyyy-MM-dd") } else { "" }
            AssignmentId   = $a.Id
        })
    }
}

# -------------------------------------------------------------
# 5. Audit App Registration Secrets & Certificates
# -------------------------------------------------------------
Write-Host "[STEP 4/4] Auditing App Registration credentials (Secrets & Certificates)..." -ForegroundColor Cyan

$now = (Get-Date).ToUniversalTime()

function New-CredentialFinding {
    param(
        [object]$App,
        [object]$Credential,
        [string]$CredentialType
    )

    $start = $Credential.StartDateTime
    $end   = $Credential.EndDateTime

    $lifetimeDays = if ($start -and $end) { [math]::Round(($end - $start).TotalDays, 1) } else { $null }
    $daysLeft     = if ($end) { [math]::Round(($end - $now).TotalDays, 1) } else { $null }

    $flags = @()
    if ($daysLeft -ne $null -and $daysLeft -lt 0) {
        $flags += "Expired"
    } elseif ($daysLeft -ne $null -and $daysLeft -le $ExpiryWarningDays) {
        $flags += "ExpiringSoon"
    }
    if ($lifetimeDays -ne $null -and $lifetimeDays -gt $MaxLifetimeDays) {
        $flags += "Over${MaxLifetimeDays}dPolicy"
    }

    $status = if ($flags.Count -gt 0) { $flags -join '+' } else { "Compliant" }

    [PSCustomObject]@{
        Status          = $status
        AppDisplayName  = $App.DisplayName
        ClientId        = $App.AppId
        ObjectId        = $App.Id
        CredentialType  = $CredentialType
        CredentialName  = if ($Credential.DisplayName) { $Credential.DisplayName } else { "(unnamed)" }
        KeyId           = $Credential.KeyId
        StartDateUtc    = if ($start) { $start.ToString("yyyy-MM-dd") } else { "" }
        EndDateUtc      = if ($end) { $end.ToString("yyyy-MM-dd") } else { "" }
        LifetimeDays    = $lifetimeDays
        DaysUntilExpiry = $daysLeft
    }
}

$credFindings = New-Object System.Collections.Generic.List[object]
Get-MgApplication -All -Property Id, AppId, DisplayName, PasswordCredentials, KeyCredentials | ForEach-Object {
    $app = $_
    foreach ($secret in $app.PasswordCredentials) {
        $credFindings.Add((New-CredentialFinding -App $app -Credential $secret -CredentialType "ClientSecret"))
    }
    foreach ($cert in $app.KeyCredentials) {
        $credFindings.Add((New-CredentialFinding -App $app -Credential $cert -CredentialType "Certificate"))
    }
}

# -------------------------------------------------------------
# 6. Export Reports Outside Git Tree & Print Summary
# -------------------------------------------------------------
$timestamp    = Get-Date -Format "yyyyMMdd-HHmmss"
$grantsCsv    = Join-Path $OutputDir "entra-oauth-grants-$timestamp.csv"
$appRolesCsv  = Join-Path $OutputDir "entra-app-role-assignments-$timestamp.csv"
$credsCsv     = Join-Path $OutputDir "entra-app-credentials-$timestamp.csv"

$grantFindings   | Sort-Object RiskLevel, ClientAppName | Export-Csv -Path $grantsCsv -NoTypeInformation
$appRoleFindings | Sort-Object RiskLevel, ClientAppName | Export-Csv -Path $appRolesCsv -NoTypeInformation
$credFindings    | Sort-Object Status, DaysUntilExpiry   | Export-Csv -Path $credsCsv -NoTypeInformation

$highGrants   = @($grantFindings   | Where-Object { $_.RiskLevel -eq "High" }).Count
$medGrants    = @($grantFindings   | Where-Object { $_.RiskLevel -eq "Medium" }).Count
$highAppRoles = @($appRoleFindings | Where-Object { $_.RiskLevel -eq "High" }).Count
$flaggedCreds = @($credFindings    | Where-Object { $_.Status -ne "Compliant" }).Count

Write-Host "`n--- Audit Summary ---" -ForegroundColor Yellow
Write-Host "Delegated OAuth2 Grants : $($grantFindings.Count) (High Risk: $highGrants | Medium Risk: $medGrants)"
Write-Host "App-Only Permissions    : $($appRoleFindings.Count) (High Risk: $highAppRoles)"
Write-Host "App Credentials Found   : $($credFindings.Count) (Flagged Non-Compliant/Expiring: $flaggedCreds)"
Write-Host "Reports Written To      :" -ForegroundColor Green
Write-Host "  - $grantsCsv"
Write-Host "  - $appRolesCsv"
Write-Host "  - $credsCsv"
