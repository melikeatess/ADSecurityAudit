<#
.SYNOPSIS
    Invoke-ADSecurityAudit.ps1 - Comprehensive Active Directory security audit script.

.DESCRIPTION
    Connects to the specified Active Directory domain and collects user accounts, computer
    objects, Group Policy Objects, privileged group memberships, SYSVOL contents, trust
    relationships, domain controllers, and more. All findings are compiled into a
    colour-coded HTML dashboard report, per-category CSV/text detail files, and a ZIP archive.

.PARAMETER DomainName
    Target domain name to audit. Defaults to the current forest root if omitted.

.PARAMETER AuditorName
    Name of the person running the audit (recorded in the report header).

.PARAMETER DebugMode
    Pauses execution after each major step — intended for testing and troubleshooting.

.PARAMETER RemoveFilesAfterArchive
    Deletes the raw report folder after the ZIP archive has been created,
    leaving only the compressed archive.

.PARAMETER Verbose
    Displays additional progress output during execution.

.EXAMPLE
    .\Invoke-ADSecurityAudit.ps1
    Audits the current forest root domain interactively.

.EXAMPLE
    .\Invoke-ADSecurityAudit.ps1 -DomainName contoso.com -AuditorName "John Smith"
    Audits the specified domain with the auditor name pre-filled.

.EXAMPLE
    .\Invoke-ADSecurityAudit.ps1 -DomainName contoso.com -RemoveFilesAfterArchive
    Audits the domain and removes raw files after archiving — only the ZIP remains.

.NOTES
    Requirements:
      - Windows PowerShell 5.1 or PowerShell 7+
      - ActiveDirectory module (via RSAT or on a Domain Controller)
      - GroupPolicy module (required for GPO reports)
      - Domain Administrator privileges
#>

[CmdletBinding()]
Param (
    [Parameter(Mandatory = $false)]
    [string]$DomainName,

    [Parameter(Mandatory = $false)]
    [string]$AuditorName,

    [Parameter(Mandatory = $false)]
    [switch]$DebugMode,

    [Parameter(Mandatory = $false)]
    [switch]$RemoveFilesAfterArchive
)

Set-StrictMode -Off

###############################################################################
# HELPER FUNCTIONS
###############################################################################

function Write-AuditLog {
    param (
        [string]$Message,
        [ValidateSet('Info','Warning','Critical')]
        [string]$Level = 'Info'
    )
    $timestamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
    $entry     = "[$timestamp][$Level] $Message"

    Add-Content -Path $script:LogFile    -Value $entry
    Add-Content -Path $script:LogAllFile -Value ""
    Add-Content -Path $script:LogAllFile -Value ("#" * 110)
    Add-Content -Path $script:LogAllFile -Value $entry
    Add-Content -Path $script:LogAllFile -Value ("#" * 110)
    Add-Content -Path $script:LogAllFile -Value ""

    switch ($Level) {
        'Warning'  { Write-Host -ForegroundColor Yellow  $Message }
        'Critical' { Write-Host -BackgroundColor DarkRed -ForegroundColor White $Message }
        default    { Write-Host -ForegroundColor Cyan    $Message }
    }

    if ($DebugMode) { pause }
}

# Converts a comma-separated group membership string into an HTML <ul> list
function Format-GroupMembershipHtml {
    param ([string]$MembershipString)
    if ([string]::IsNullOrWhiteSpace($MembershipString)) { return "<em>No groups</em>" }
    $items = $MembershipString -split "," | Where-Object { $_ -ne "" } | ForEach-Object { "<li>$($_.Trim())</li>" }
    return "<ul>$($items -join '')</ul>"
}

# Generates a standard HTML table row for a user object
function New-UserTableRow {
    param ($User)
    $grpHtml = Format-GroupMembershipHtml -MembershipString $User."Group Membership"
    return @"
            <tr>
                <td>$($User."Windows Logon Name")</td>
                <td>$($User."Full Name")</td>
                <td class="dn-cell">$($User."Distinguished Name")</td>
                <td>$($User."Date Created (UTC)")</td>
                <td>$($User."Date Changed (UTC)")</td>
                <td>$grpHtml</td>
            </tr>
"@
}

# Returns all domain controllers in the specified domain
function Get-ForestDomainControllers {
    param ([string]$Domain)
    Write-Verbose "  -> Get-ForestDomainControllers: $Domain"
    return Get-ADDomainController -Filter * -Server $Domain |
           Select-Object Name, HostName, IPv4Address, OperationMasterRoles,
                         Site, IsGlobalCatalog, IsReadOnly, OperatingSystem,
                         LdapPort, SslPort, NTDSSettingsObjectDN, Partitions
}

###############################################################################
# COLUMN LABEL DEFINITIONS (Label/Expression pairs for Select-Object)
###############################################################################

$lblName               = @{ Label = "Full Name";                        Expression = { $_.Name } }
$lblDN                 = @{ Label = "Distinguished Name";               Expression = { $_.DistinguishedName } }
$lblCanonical          = @{ Label = "Canonical Name (CN)";              Expression = { $_.CanonicalName } }
$lblChanged            = @{ Label = "Date Changed (UTC)";               Expression = { if ($null -eq $_.whenChanged)  { "N/A" } else { (Get-Date $_.whenChanged).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss") } } }
$lblCreated            = @{ Label = "Date Created (UTC)";               Expression = { if ($null -eq $_.whenCreated)  { "N/A" } else { (Get-Date $_.whenCreated).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss") } } }
$lblDisplayName        = @{ Label = "Display Name";                     Expression = { $_.DisplayName } }
$lblPasswordNotReq     = @{ Label = "Password Not Required";            Expression = { $_.PasswordNotRequired } }
$lblPwdNeverExpires    = @{ Label = "Password Never Expires";           Expression = { $_.PasswordNeverExpires } }
$lblEmail              = @{ Label = "E-Mail Address";                   Expression = { $_.EmailAddress } }
$lblEnabled            = @{ Label = "Account Enabled";                  Expression = { $_.Enabled } }
$lblPrimaryGroup       = @{ Label = "Primary Group";                    Expression = { if ($null -eq $_.PrimaryGroup) { "N/A" } else { (Get-ADGroup $_.PrimaryGroup).Name } } }
$lblDescription        = @{ Label = "Account Description";              Expression = { $_.Description } }
$lblObjectClass        = @{ Label = "Object Class";                     Expression = { $_.ObjectClass } }
$lblObjectSID          = @{ Label = "Object SID";                       Expression = { $_.objectSID } }
$lblCompoundIdent      = @{ Label = "Compound Identity Supported";      Expression = { if ($null -eq $_.CompoundIdentitySupported) { "N/A" } else { $_.CompoundIdentitySupported -join ", " } } }
$lblDelegatePrincipals = @{ Label = "Principals Allowed To Delegate";   Expression = { if ($null -eq $_.PrincipalsAllowedToDelegateToAccount) { "N/A" } else { $_.PrincipalsAllowedToDelegateToAccount -join ", " } } }
$lblSamAccount         = @{ Label = "Windows Logon Name";               Expression = { $_.SamAccountName } }
$lblUPN                = @{ Label = "User Principal Name";              Expression = { $_.UserPrincipalName } }
$lblFirstName          = @{ Label = "First Name";                       Expression = { $_.GivenName } }
$lblLastName           = @{ Label = "Last Name";                        Expression = { $_.Surname } }
$lblProxy              = @{ Label = "Proxy Addresses";                  Expression = { $_.ProxyAddresses -join ", " } }
$lblPwdLastSet         = @{ Label = "pwdLastSet Value (UTC)";           Expression = { if ($_.pwdLastSet -eq 0) { "N/A" } else { [System.DateTime]::FromFileTime([int64]"$($_.pwdLastSet)").ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss") } } }
$lblPasswordLastSet    = @{ Label = "PasswordLastSet Value (UTC)";      Expression = { if ($null -eq $_.PasswordLastSet) { "N/A" } else { (Get-Date $_.PasswordLastSet).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss") } } }
$lblLastLogonTS        = @{ Label = "lastLogonTimestamp Value (UTC)";   Expression = { if ($null -eq $_.lastLogonTimestamp) { "N/A" } else { [System.DateTime]::FromFileTime([int64]"$($_.lastLogonTimestamp)").ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss") } } }
$lblLastLogoff         = @{ Label = "lastlogoff Value (UTC)";           Expression = { if ($_.lastlogoff -eq 0 -or $null -eq $_.lastlogoff) { "N/A" } else { [System.DateTime]::FromFileTime([int64]"$($_.lastlogoff)").ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss") } } }
$lblBadPwdTime         = @{ Label = "badPasswordTime Value (UTC)";      Expression = { if ($_.badPasswordTime -eq 0 -or $null -eq $_.badPasswordTime) { "N/A" } else { [System.DateTime]::FromFileTime([int64]"$($_.badPasswordTime)").ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss") } } }
$lblBadPwdCount        = @{ Label = "Bad Password Attempts";            Expression = { $_.badPwdCount } }
$lblLastBadPwd         = @{ Label = "Last Bad Password Attempt (UTC)";  Expression = { if ($null -eq $_.LastBadPasswordAttempt) { "N/A" } else { (Get-Date $_.LastBadPasswordAttempt).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss") } } }
$lblAccountExpires     = @{ Label = "Account Expiration Date (UTC)";    Expression = { if ($_.accountExpires -eq 9223372036854775807) { "Never" } else { [System.DateTime]::FromFileTime([int64]"$($_.accountExpires)").ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss") } } }
$lblMemberOf           = @{ Label = "Group Membership";                 Expression = { (Get-ADPrincipalGroupMembership -Identity $_.SamAccountName | Select-Object -ExpandProperty SamAccountName) -join ", " } }
$lblOS                 = @{ Label = "Operating System";                 Expression = { $_.OperatingSystem } }
$lblOSHotfix           = @{ Label = "Operating System Hotfix";          Expression = { $_.OperatingSystemHotfix } }
$lblOSSP               = @{ Label = "Operating System Service Pack";    Expression = { $_.OperatingSystemServicePack } }
$lblOSVersion          = @{ Label = "Operating System Version";         Expression = { $_.OperatingSystemVersion } }
$lblComputerDesc       = @{ Label = "Computer Description";             Expression = { $_.Description } }
$lblKrbEnc             = @{ Label = "KRB Encryption Types";             Expression = { $_.KerberosEncryptionType -join ", " } }
$lblSPNs               = @{ Label = "Service Principal Names";          Expression = { if ($null -eq $_.ServicePrincipalNames) { "N/A" } else { $_.ServicePrincipalNames -join ", " } } }
$lblSPN                = @{ Label = "Service Principal Name";           Expression = { if ($null -eq $_.ServicePrincipalName)  { "N/A" } else { $_.ServicePrincipalName  -join ", " } } }
$lblSvcAccount         = @{ Label = "Service Account";                  Expression = { if ($null -eq $_.ServiceAccount) { "N/A" } else { $_.ServiceAccount -join ", " } } }
$lblCert               = @{ Label = "Certificate";                      Expression = { if ($null -eq $_.userCertificate) { "N/A" } else { $_.userCertificate -join ", " } } }
$lblDNSHost            = @{ Label = "DNS HostName";                     Expression = { $_.DNSHostName } }
$lblIPv4               = @{ Label = "IPv4 Address";                     Expression = { $_.IPv4Address } }
$lblFsmo               = @{ Label = "FSMO Roles";                       Expression = { if (($_.OperationMasterRoles).Count -eq 0) { "No roles assigned" } else { $_.OperationMasterRoles -join ", " } } }
$lblIsGC               = @{ Label = "Is Global Catalog";                Expression = { $_.IsGlobalCatalog } }
$lblIsRODC             = @{ Label = "Is Read Only (RODC)";              Expression = { $_.IsReadOnly } }
$lblLdapPort           = @{ Label = "LDAP Port";                        Expression = { $_.LdapPort } }
$lblSslPort            = @{ Label = "SSL LDAP Port";                    Expression = { $_.SslPort } }
$lblNTDSdn             = @{ Label = "NTDS Settings DN";                 Expression = { $_.NTDSSettingsObjectDN } }
$lblPartitions         = @{ Label = "Partitions";                       Expression = { if ($null -eq $_.Partitions) { "No partitions" } else { $_.Partitions -join ", " } } }
$lblGpoCreated         = @{ Label = "Creation Time (UTC)";              Expression = { (Get-Date $_.CreationTime).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss") } }
$lblGpoChanged         = @{ Label = "Modification Time (UTC)";          Expression = { (Get-Date $_.ModificationTime).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss") } }
$lblGpoStatus          = @{ Label = "GPO Status";                       Expression = { $_.GpoStatus } }
$lblGpoPath            = @{ Label = "GPO Path Distinguished Name";      Expression = { $_.Path } }
$lblDomainLabel        = @{ Label = "Domain Name";                      Expression = { $_.DomainName } }
$lblTrustType          = @{ Label = "Trust Type";                       Expression = { $_.TrustType } }
$lblForestTransitive   = @{ Label = "Forest Transitive";                Expression = { $_.ForestTransitive } }
$lblTGTDelegation      = @{ Label = "TGT Delegation";                   Expression = { $_.TGTDelegation } }
$lblTrustAttribs       = @{ Label = "Trust Attributes";                 Expression = { "0x" + ('{0:x}' -f [int]$_.TrustAttributes) } }
$lblTrustedPolicy      = @{ Label = "Trusted Policy";                   Expression = { $_.TrustedPolicy } }
$lblTrustingPolicy     = @{ Label = "Trusting Policy";                  Expression = { $_.TrustingPolicy } }
$lblSelectiveAuth      = @{ Label = "Selective Authentication";         Expression = { $_.SelectiveAuthentication } }
$lblUplevelOnly        = @{ Label = "Uplevel Only";                     Expression = { $_.UplevelOnly } }
$lblSubnets            = @{ Label = "Site Subnets";                     Expression = { $_.Subnets -join ", " } }
$lblSiteDN             = @{ Label = "Site Distinguished Name";          Expression = { $_.Site } }
$lblMemberOfFSP        = @{ Label = "Group Membership";                 Expression = { $_.memberOf -join "; " } }
$lblAdminDesc          = @{ Label = "adminDescription Value";           Expression = { if ($null -eq $_.adminDescription) { "N/A" } else { $_.adminDescription } } }
$lblFileCreated        = @{ Label = "Creation Time (UTC)";              Expression = { if ($null -eq $_.CreationTimeUtc) { "N/A" } else { (Get-Date $_.CreationTimeUtc).ToString("yyyy-MM-dd HH:mm:ss") } } }
$lblFileModified       = @{ Label = "Modification Time (UTC)";          Expression = { if ($null -eq $_.LastWriteTime)    { "N/A" } else { (Get-Date $_.LastWriteTime).ToString("yyyy-MM-dd HH:mm:ss") } } }
$lblFileSize           = @{ Label = "File Size (in bytes)";             Expression = { $_.Length } }

# Properties to exclude from user output (already represented by custom labels above)
$hideUserProps = @(
    "PropertyNames","PrimaryGroup","Modified","modifyTimeStamp","Name","Initials","Enabled",
    "PasswordLastSet","PasswordNeverExpires","PasswordNotRequired","Surname","LastLogonDate",
    "Created","createTimeStamp","AddedProperties","RemovedProperties","PropertyCount",
    "ModifiedProperties","ProxyAddresses","memberOf","AuthenticationPolicy",
    "AuthenticationPolicySilo","Certificates","CompoundIdentitySupported",
    "dSCorePropagationData","KerberosEncryptionType","nTSecurityDescriptor",
    "PrincipalsAllowedToDelegateToAccount","ServicePrincipalNames","SIDHistory",
    "userCertificate","accountExpires","LastBadPasswordAttempt","badPasswordTime",
    "badPwdCount","lastlogoff","lastLogonTimestamp","ObjectGUID","ObjectClass",
    "pwdLastSet","sAMAccountType","whenChanged","whenCreated","lastLogon","objectSid",
    "UserPrincipalName","GivenName","DisplayName","Description","DistinguishedName","EmailAddress"
)
$hideComputerProps = @(
    "PropertyNames","PrimaryGroup","CanonicalName","DisplayName","DistinguishedName",
    "DNSHostName","LastBadPasswordAttempt","Created","createTimeStamp","IPv4Address",
    "IPv6Address","Enabled","Name","BadLogonCount","badPwdCount","LastLogonDate","Modified",
    "modifyTimeStamp","OperatingSystem","OperatingSystemHotfix","OperatingSystemServicePack",
    "OperatingSystemVersion","PasswordLastSet","PasswordNeverExpires","PasswordNotRequired",
    "pwdLastSet","whenChanged","whenCreated","ObjectGUID","lastLogonTimeStamp","lastLogon",
    "badPasswordTime","AuthenticationPolicy","AuthenticationPolicySilo","Certificates",
    "CompoundIdentitySupported","msDFSR-ComputerReferenceBL","msDS-GenerationId",
    "nTSecurityDescriptor","rIDSetReferences","serverReferenceBL","dSCorePropagationData",
    "PrincipalsAllowedToDelegateToAccount","ServiceAccount","servicePrincipalName",
    "servicePrincipalNames","SIDHistory","userCertificate","accountExpires",
    "AddedProperties","RemovedProperties","PropertyCount","ModifiedProperties",
    "memberOf","KerberosEncryptionType"
)

# Well-known privileged AD group definitions with descriptions
$privilegedGroups = [ordered]@{
    "Domain Admins"               = "Authorized to administer the domain. Members have full access to all domain controllers and can modify all administrative accounts."
    "Enterprise Admins"           = "Authorized to make forest-wide changes in Active Directory. Exists only in the forest root domain."
    "Schema Admins"               = "Can modify the Active Directory schema. Exists only in the forest root domain."
    "Administrators"              = "Complete and unrestricted access to the computer. On a DC, members have full domain-level privileges."
    "Account Operators"           = "Grants limited account creation privileges. Members can log on locally to domain controllers."
    "Backup Operators"            = "Can back up and restore all files regardless of permissions. Can also log on to and shut down domain controllers."
    "DNSAdmins"                   = "Access to network DNS information. Known attack vector for DLL injection privilege escalation."
    "DHCP Administrators"         = "Can manage the DHCP service. Not a member of Administrators but has administrative rights over DHCP."
    "Print Operators"             = "Can manage printers connected to DCs and log on locally to domain controllers."
    "Server Operators"            = "Can administer domain controllers. Default group has no members."
    "Remote Desktop Users"        = "Grants RDP access to domain controllers. Rarely should be populated — high risk of unintended DC access."
    "Group Policy Creator Owners" = "Authorized to create, edit, and delete Group Policy Objects in the domain."
}

###############################################################################
# INITIALISATION: VARIABLES AND DIRECTORY STRUCTURE
###############################################################################

Clear-Host

if ([string]::IsNullOrEmpty($DomainName)) {
    $defaultDomain = (Get-ADDomain).Forest
    $DomainName    = Read-Host "Target domain name? [Press ENTER for: $defaultDomain]"
    if ([string]::IsNullOrEmpty($DomainName)) { $DomainName = $defaultDomain }
}

if ([string]::IsNullOrEmpty($AuditorName)) {
    $AuditorName = Read-Host "Name of the person running this audit?"
}

$utcStamp      = (Get-Date).ToUniversalTime().ToString("yyyyMMdd'T'HHmmss'Z'")
$outputRoot    = ".\ADSecAudit-$DomainName-$utcStamp"
$reportDir     = "$outputRoot\Reports"
$logDir        = "$outputRoot\Logs"
$htmlReport    = "$outputRoot\ADSecAudit-Report-$DomainName-$utcStamp.html"
$script:LogFile    = "$logDir\Audit-Log-$utcStamp.log"
$script:LogAllFile = "$logDir\Audit-AllData-$DomainName-$utcStamp.txt"

New-Item -ItemType Directory -Path $outputRoot -Force | Out-Null
New-Item -ItemType Directory -Path $reportDir  -Force | Out-Null
New-Item -ItemType Directory -Path $logDir     -Force | Out-Null

$fileCounter   = 0
$forestDomains = (Get-ADForest).Domains
$runnerHost    = ($env:COMPUTERNAME + "." + $env:USERDNSDOMAIN).ToLower()
[array]$allDCs = @()

# Risk counters — incremented during data collection, used in the dashboard
$riskCritical = 0
$riskWarning  = 0

###############################################################################
# HTML REPORT TEMPLATE
###############################################################################

$htmlStyle = @"
<html lang="en">
<head>
<meta charset="UTF-8">
<title>AD Security Audit Report - $DomainName</title>
<style>
  :root {
    --bg: #f5f7fa; --card: #ffffff; --primary: #1a3a5c; --accent: #2e86de;
    --success: #27ae60; --warn: #f39c12; --danger: #c0392b; --info: #2980b9;
    --text: #2c3e50; --muted: #7f8c8d; --border: #dce1e7;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: 'Segoe UI', Arial, sans-serif; font-size: 13px; background: var(--bg); color: var(--text); }
  header { background: var(--primary); color: white; padding: 20px 30px; }
  header h1 { font-size: 22px; }
  header p  { font-size: 12px; opacity: .8; margin-top: 4px; }
  .container { max-width: 1400px; margin: 0 auto; padding: 20px 30px; }

  /* Dashboard stat cards */
  .dashboard { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 14px; margin-bottom: 28px; }
  .stat-card  { background: var(--card); border-radius: 8px; padding: 16px; border-left: 5px solid var(--accent); box-shadow: 0 2px 6px rgba(0,0,0,.08); }
  .stat-card.critical { border-color: var(--danger); }
  .stat-card.warning  { border-color: var(--warn); }
  .stat-card.ok       { border-color: var(--success); }
  .stat-card .val  { font-size: 28px; font-weight: 700; }
  .stat-card .lbl  { font-size: 11px; color: var(--muted); margin-top: 4px; }

  /* Section cards */
  .section { background: var(--card); border-radius: 8px; margin-bottom: 20px; box-shadow: 0 2px 6px rgba(0,0,0,.06); overflow: hidden; }
  .section-header { background: var(--primary); color: white; padding: 12px 18px; font-size: 14px; font-weight: 600; display: flex; align-items: center; gap: 8px; }
  .section-header .badge { font-size: 11px; background: rgba(255,255,255,.25); padding: 2px 8px; border-radius: 12px; }
  .section-body { padding: 16px 18px; }
  .section-body p { margin-bottom: 10px; color: var(--muted); font-size: 12px; line-height: 1.6; max-width: 800px; }

  /* Tables */
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 8px; }
  th { background: #eef1f5; color: var(--primary); text-align: left; padding: 8px 10px; border-bottom: 2px solid var(--border); white-space: nowrap; }
  td { padding: 7px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
  tr:hover td { background: #f0f5ff; }
  td.dn-cell { font-size: 11px; color: var(--muted); word-break: break-all; }
  td.risk-critical { background: #fdecea; color: var(--danger); font-weight: 600; }
  td.risk-warning  { background: #fef9e7; color: #b7770d; }
  td.risk-ok       { background: #eafaf1; color: #1e8449; }
  ul { padding-left: 16px; margin: 2px 0; }
  li { margin-bottom: 2px; }

  /* Report links */
  .report-links { margin-top: 10px; font-size: 12px; }
  .report-links a { display: inline-block; margin-right: 10px; color: var(--accent); text-decoration: none; border: 1px solid var(--accent); padding: 3px 10px; border-radius: 4px; }
  .report-links a:hover { background: var(--accent); color: white; }

  /* Risk badges */
  .risk-badge { display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 11px; font-weight: 600; }
  .risk-badge.critical { background: #fdecea; color: var(--danger); }
  .risk-badge.warning  { background: #fef9e7; color: #b7770d; }
  .risk-badge.ok       { background: #eafaf1; color: #1e8449; }

  footer { text-align: center; padding: 20px; font-size: 11px; color: var(--muted); border-top: 1px solid var(--border); margin-top: 20px; }
</style>
</head>
<body>
<header>
  <h1>🔍 Active Directory Security Audit Report</h1>
  <p>Domain: <strong>$DomainName</strong> &nbsp;|&nbsp; Auditor: <strong>$AuditorName</strong> &nbsp;|&nbsp; Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') UTC &nbsp;|&nbsp; Host: $runnerHost</p>
</header>
<div class="container">
"@

$htmlBody = ""
$htmlDashboardPlaceholder = "##DASHBOARD##"
$htmlBody += $htmlDashboardPlaceholder

###############################################################################
# DATA COLLECTION
###############################################################################

Write-AuditLog "Audit started | Domain: $DomainName | Auditor: $AuditorName"

# Collect all domain controllers across the entire forest
foreach ($dom in $forestDomains) {
    $allDCs += Get-ForestDomainControllers -Domain $dom
}
Write-AuditLog "Found $($allDCs.Count) Domain Controller(s) in the forest."

###############################################################################
# 1. DOMAIN OVERVIEW
###############################################################################

$fileCounter++
$rptFile = "$fileCounter-Domain-Overview.txt"
Write-AuditLog "Collecting domain overview information. See: $rptFile"

$adCreation  = Get-ADObject -SearchBase (Get-ADForest).PartitionsContainer `
                            -LDAPFilter "(&(objectClass=crossRef)(systemFlags=3))" -Property * |
                            Select-Object -First 1
$userCount   = (Get-ADUser     -Filter * | Measure-Object).Count
$cpuCount    = (Get-ADComputer -Filter * | Measure-Object).Count
$schemaMap   = @{88='Win Server 2019/2022';87='Win Server 2016';69='Win Server 2012 R2';
                 56='Win Server 2012';47='Win Server 2008 R2';44='Win Server 2008';
                 31='Win Server 2003 R2';30='Win Server 2003';13='Win Server 2000'}
$schemaObj   = Get-ADObject (Get-ADRootDSE).schemaNamingContext -Property *
$schemaVer   = $schemaObj.objectVersion
$schemaLabel = $schemaMap[$schemaVer]
$cfgNC       = (Get-ADRootDSE).configurationNamingContext
$tombDays    = (Get-ADObject -Identity "CN=Directory Service,CN=Windows NT,CN=Services,$cfgNC" `
                             -Partition $cfgNC -Properties tombstoneLifetime).tombstoneLifetime

@"
Domain Overview
===============
Domain Name      : $DomainName
Creation Date    : $($adCreation.createTimeStamp)
Total Users      : $userCount
Total Computers  : $cpuCount
Schema Version   : $schemaVer ($schemaLabel)
Tombstone Lifetime: $tombDays days
"@ | Tee-Object $script:LogAllFile -Append | Out-File -FilePath "$reportDir\$rptFile" -Append

$htmlBody += @"
<div class="section">
  <div class="section-header">📋 Domain Overview</div>
  <div class="section-body">
    <table>
      <tr><th>Field</th><th>Value</th></tr>
      <tr><td>Domain Name</td><td><strong>$DomainName</strong></td></tr>
      <tr><td>Creation Date (UTC)</td><td>$($adCreation.createTimeStamp)</td></tr>
      <tr><td>Total User Objects</td><td>$userCount</td></tr>
      <tr><td>Total Computer Objects</td><td>$cpuCount</td></tr>
      <tr><td>Schema Version</td><td>$schemaVer — $schemaLabel</td></tr>
      <tr><td>Tombstone Lifetime</td><td>$tombDays days</td></tr>
    </table>
    <div class="report-links"><a href=".\Reports\$rptFile" target="_blank">Full Report</a></div>
  </div>
</div>
"@

###############################################################################
# 2. ALL USER ACCOUNTS
###############################################################################

$fileCounter++
$rptFile = "$fileCounter-All-Users.csv"
Write-AuditLog "Collecting all user accounts. See: $rptFile"

$rawUsers    = Get-ADUser -Filter * -ResultPageSize ($userCount + 100) -Properties *
$allUsers    = $rawUsers | Select-Object -Property $lblSamAccount,$lblName,$lblEnabled,$lblChanged,
               $lblCreated,$lblBadPwdTime,$lblPasswordLastSet,$lblPwdLastSet,$lblBadPwdCount,
               $lblLastBadPwd,$lblLastLogonTS,$lblLastLogoff,$lblDescription,$lblDisplayName,
               $lblFirstName,$lblLastName,$lblEmail,$lblPasswordNotReq,$lblPwdNeverExpires,
               $lblDN,$lblUPN,$lblProxy,$lblAccountExpires,$lblMemberOf,$lblPrimaryGroup,
               $lblCompoundIdent,$lblDelegatePrincipals,* -ExcludeProperty $hideUserProps

$allUsers | ConvertTo-Csv  -NoTypeInformation | Out-File $script:LogAllFile -Append
$allUsers | Export-Csv     -Path "$reportDir\$rptFile" -NoTypeInformation

$topUsers = $allUsers | Where-Object { $_."Account Enabled" -eq $true } |
            Sort-Object "Date Changed (UTC)" -Descending | Select-Object -First 10

$userRowsHtml = ($topUsers | ForEach-Object { New-UserTableRow $_ }) -join "`n"

$htmlBody += @"
<div class="section">
  <div class="section-header">👥 Most Recently Modified Enabled User Accounts <span class="badge">Top 10</span></div>
  <div class="section-body">
    <p>Threat actors may create user accounts that appear legitimate. Verify any recently modified accounts.</p>
    <table>
      <tr><th>Logon Name</th><th>Full Name</th><th>Distinguished Name</th><th>Created (UTC)</th><th>Modified (UTC)</th><th>Group Membership</th></tr>
      $userRowsHtml
    </table>
    <p>The domain contains a total of <strong>$($allUsers.Count)</strong> user account(s).</p>
    <div class="report-links"><a href=".\Reports\$rptFile" target="_blank">Full Report (CSV)</a></div>
  </div>
</div>
"@

###############################################################################
# 3. PASSWORD POLICY
###############################################################################

$fileCounter++
$rptFile = "$fileCounter-PasswordPolicy.txt"
Write-AuditLog "Retrieving default domain password policy. See: $rptFile"

$pwdPolicy = Get-ADDefaultDomainPasswordPolicy
$pwdPolicy | Tee-Object $script:LogAllFile -Append | Out-File -FilePath "$reportDir\$rptFile"

# Evaluate password policy risk against NIST 800-63B baselines
$pwdRisk = 'ok'
if (-not $pwdPolicy.ComplexityEnabled -or $pwdPolicy.MinPasswordLength -lt 8) {
    $pwdRisk = 'critical'; $riskCritical++
} elseif ($pwdPolicy.MinPasswordLength -lt 12 -or $pwdPolicy.LockoutThreshold -eq 0) {
    $pwdRisk = 'warning'; $riskWarning++
}

# Pre-compute CSS risk classes (inline if-expressions are not expanded inside here-strings)
$pwdComplexClass  = if (-not $pwdPolicy.ComplexityEnabled)              { 'risk-critical' } else { 'risk-ok' }
$pwdMinLenClass   = if ($pwdPolicy.MinPasswordLength -lt 8)             { 'risk-critical' } elseif ($pwdPolicy.MinPasswordLength -lt 12) { 'risk-warning' } else { 'risk-ok' }
$pwdLockoutClass  = if ($pwdPolicy.LockoutThreshold -eq 0)              { 'risk-critical' } elseif ($pwdPolicy.LockoutThreshold -gt 10) { 'risk-warning' } else { 'risk-ok' }
$pwdRevEncClass   = if ($pwdPolicy.ReversibleEncryptionEnabled)          { 'risk-critical' } else { 'risk-ok' }

$htmlBody += @"
<div class="section">
  <div class="section-header">🔑 Domain Password Policy <span class="badge risk-badge $pwdRisk">$($pwdRisk.ToUpper())</span></div>
  <div class="section-body">
    <p>A strong password policy is critical for protecting user accounts. NIST 800-63B recommends a minimum of 8 characters with complexity enforcement.</p>
    <table>
      <tr><th>Complexity</th><th>Min Length</th><th>Max Age</th><th>Min Age</th><th>Lockout Duration</th><th>Lockout Threshold</th><th>Password History</th><th>Reversible Encryption</th></tr>
      <tr>
        <td class="$pwdComplexClass">$($pwdPolicy.ComplexityEnabled)</td>
        <td class="$pwdMinLenClass">$($pwdPolicy.MinPasswordLength)</td>
        <td>$($pwdPolicy.MaxPasswordAge)</td>
        <td>$($pwdPolicy.MinPasswordAge)</td>
        <td>$($pwdPolicy.LockoutDuration)</td>
        <td class="$pwdLockoutClass">$($pwdPolicy.LockoutThreshold)</td>
        <td>$($pwdPolicy.PasswordHistoryCount)</td>
        <td class="$pwdRevEncClass">$($pwdPolicy.ReversibleEncryptionEnabled)</td>
      </tr>
    </table>
    <div class="report-links"><a href=".\Reports\$rptFile" target="_blank">Full Report</a></div>
  </div>
</div>
"@

###############################################################################
# 4. SYSVOL CONTENTS
###############################################################################

$fileCounter++
$rptCsv  = "$fileCounter-SYSVOL-Listing.csv"
$rptTxt  = "$fileCounter-SYSVOL-Listing.txt"
Write-AuditLog "Enumerating SYSVOL folder contents. See: $rptCsv / $rptTxt"

$domainDNS     = (Get-ADDomain).DNSROOT
$sysvolItems   = Get-ChildItem -Path "\\$domainDNS\sysvol\$domainDNS" -Recurse -Force -File |
                 Select-Object Name, $lblFileCreated, $lblFileSize, $lblFileModified, Directory, Extension
$sysvolItems   | Export-Csv -Path "$reportDir\$rptCsv" -NoTypeInformation
$sysvolItems   | Tee-Object $script:LogAllFile -Append | Out-File -FilePath "$reportDir\$rptTxt"
$topSysvol     = $sysvolItems | Sort-Object "Modification Time (UTC)" -Descending | Select-Object -First 10

$sysvolRowsHtml = if ($sysvolItems.Count -gt 0) {
    ($topSysvol | ForEach-Object {
        "<tr><td>$($_.Name)</td><td>$($_.'Creation Time (UTC)')</td><td>$($_.'Modification Time (UTC)')</td><td class='dn-cell'>$($_.Directory)</td></tr>"
    }) -join "`n"
} else { "<tr><td colspan='4'><em>No files found in SYSVOL.</em></td></tr>" }

$htmlBody += @"
<div class="section">
  <div class="section-header">📁 SYSVOL Contents (Most Recently Modified) <span class="badge">Top 10</span></div>
  <div class="section-body">
    <p>SYSVOL is a common target for malware distribution. Pay close attention to recently created or modified content.</p>
    <table>
      <tr><th>File Name</th><th>Created (UTC)</th><th>Modified (UTC)</th><th>Path</th></tr>
      $sysvolRowsHtml
    </table>
    <p>SYSVOL contains a total of <strong>$($sysvolItems.Count)</strong> file(s).</p>
    <div class="report-links">
      <a href=".\Reports\$rptCsv" target="_blank">CSV Report</a>
      <a href=".\Reports\$rptTxt" target="_blank">Text Report</a>
    </div>
  </div>
</div>
"@

# Check for executable files in SYSVOL
$execExtensions = @(".exe",".bat",".vbs",".ps1",".cmd",".com",".msi",".dll")
$sysvolExecs    = $sysvolItems | Where-Object { $execExtensions -contains $_.Extension }
if ($sysvolExecs.Count -gt 0) {
    $riskCritical++
    $fileCounter++
    $rptCsvEx = "$fileCounter-SYSVOL-Executables.csv"
    $rptTxtEx = "$fileCounter-SYSVOL-Executables.txt"
    Write-AuditLog "Found $($sysvolExecs.Count) executable file(s) in SYSVOL!" -Level Warning
    $sysvolExecs | Export-Csv -Path "$reportDir\$rptCsvEx" -NoTypeInformation
    $sysvolExecs | Tee-Object $script:LogAllFile -Append | Out-File -FilePath "$reportDir\$rptTxtEx"
    $execRowsHtml = ($sysvolExecs | Sort-Object "Modification Time (UTC)" -Descending | Select-Object -First 10 | ForEach-Object {
        "<tr class=''><td>$($_.Name)</td><td>$($_.'Creation Time (UTC)')</td><td>$($_.'Modification Time (UTC)')</td><td class='dn-cell'>$($_.Directory)</td></tr>"
    }) -join "`n"
    $htmlBody += @"
<div class="section">
  <div class="section-header">⚠️ Executable Files in SYSVOL <span class="badge">CRITICAL</span></div>
  <div class="section-body">
    <p>Executable files (.exe, .ps1, .bat, etc.) found in SYSVOL are high-risk and should be verified immediately.</p>
    <table>
      <tr><th>File Name</th><th>Created (UTC)</th><th>Modified (UTC)</th><th>Path</th></tr>
      $execRowsHtml
    </table>
    <p>A total of <strong>$($sysvolExecs.Count)</strong> executable file(s) were found in SYSVOL.</p>
    <div class="report-links">
      <a href=".\Reports\$rptCsvEx" target="_blank">CSV Report</a>
      <a href=".\Reports\$rptTxtEx" target="_blank">Text Report</a>
    </div>
  </div>
</div>
"@
} else {
    Write-AuditLog "No executable files found in SYSVOL." -Level Info
    $htmlBody += @"
<div class="section">
  <div class="section-header">✅ Executable Files in SYSVOL</div>
  <div class="section-body"><p>No executable files were found in the SYSVOL directory.</p></div>
</div>
"@
}

###############################################################################
# 5. GROUP POLICY OBJECTS
###############################################################################

$fileCounter++
$rptFile = "$fileCounter-GPO-Summary.csv"
Write-AuditLog "Retrieving GPO summary list. See: $rptFile"

$gpoList = @()
foreach ($dc in $allDCs) {
    try {
        $gpoList += Get-GPO -All -Server $dc.HostName -EA Stop |
                    Select-Object $lblDisplayName,$lblGpoCreated,$lblGpoChanged,$lblGpoPath,
                                  Owner,$lblDomainLabel,$lblGpoStatus,Description
        break
    } catch { continue }
}
$gpoList | ConvertTo-Csv -NoTypeInformation | Out-File $script:LogAllFile -Append
$gpoList | Export-Csv    -Path "$reportDir\$rptFile" -NoTypeInformation
$topGPO  = $gpoList | Sort-Object "Modification Time (UTC)" -Descending | Select-Object -First 10

$gpoRowsHtml = if ($gpoList.Count -gt 0) {
    ($topGPO | ForEach-Object {
        "<tr><td>$($_.'Display Name')</td><td>$($_.'Creation Time (UTC)')</td><td>$($_.'Modification Time (UTC)')</td><td class='dn-cell'>$($_.'GPO Path Distinguished Name')</td></tr>"
    }) -join "`n"
} else { "<tr><td colspan='4'><em>No GPOs found.</em></td></tr>" }

$htmlBody += @"
<div class="section">
  <div class="section-header">📜 Most Recently Modified Group Policy Objects <span class="badge">Top 10</span></div>
  <div class="section-body">
    <p>Threat actors may abuse GPOs to distribute malware or maintain persistent access. Verify recently created or modified GPOs.</p>
    <table>
      <tr><th>GPO Name</th><th>Created (UTC)</th><th>Modified (UTC)</th><th>GPO Path</th></tr>
      $gpoRowsHtml
    </table>
    <p>The domain contains a total of <strong>$($gpoList.Count)</strong> Group Policy Object(s).</p>
    <div class="report-links"><a href=".\Reports\$rptFile" target="_blank">Full Report</a></div>
  </div>
</div>
"@

# Generate detailed GPO HTML and XML reports
$fileCounter++
$gpoHtmlFile = "$fileCounter-GPOReport.html"
$gpoXmlFile  = "$fileCounter-GPOReport.xml"
$workDir     = (Resolve-Path $reportDir).Path
Write-AuditLog "Generating detailed GPO report. See: $gpoHtmlFile"
foreach ($dc in $allDCs) {
    try {
        Get-GPOReport -All -Domain $DomainName -Server $dc.HostName -ReportType HTML -Path "$workDir\$gpoHtmlFile" -EA Stop
        Get-GPOReport -All -Domain $DomainName -Server $dc.HostName -ReportType XML  -Path "$workDir\$gpoXmlFile"  -EA Stop
        break
    } catch { continue }
}
$htmlBody += @"
<div class="section">
  <div class="section-header">📄 GPO Detailed Report — $DomainName</div>
  <div class="section-body">
    <p>Full GPO settings report including all configured policies and their details.</p>
    <div class="report-links">
      <a href=".\Reports\$gpoHtmlFile" target="_blank">HTML Report</a>
      <a href=".\Reports\$gpoXmlFile"  target="_blank">XML Report</a>
    </div>
  </div>
</div>
"@

###############################################################################
# 6. COMPUTER OBJECTS
###############################################################################

$fileCounter++
$rptFile = "$fileCounter-Computers-All.csv"
Write-AuditLog "Collecting all computer objects. See: $rptFile"

$rawComputers = Get-ADComputer -Filter * -ResultPageSize ($cpuCount + 100) -Properties *
$allComputers = $rawComputers | Select-Object -Property $lblName,$lblDNSHost,$lblComputerDesc,
                $lblCreated,$lblChanged,$lblEnabled,$lblIPv4,$lblDN,$lblCanonical,$lblOS,$lblOSHotfix,
                $lblOSSP,$lblOSVersion,$lblPasswordLastSet,$lblLastLogonTS,$lblBadPwdTime,$lblLastBadPwd,
                $lblAccountExpires,$lblPwdLastSet,$lblPasswordNotReq,$lblPwdNeverExpires,$lblKrbEnc,
                $lblMemberOf,$lblPrimaryGroup,$lblSPN,$lblSPNs,$lblSvcAccount,$lblCert,
                $lblCompoundIdent,$lblDelegatePrincipals,* -ExcludeProperty $hideComputerProps

$allComputers | ConvertTo-Csv -NoTypeInformation | Out-File $script:LogAllFile -Append
$allComputers | Export-Csv    -Path "$reportDir\$rptFile" -NoTypeInformation
$topComputers = $allComputers | Where-Object { $_."Account Enabled" -eq $true } |
                Sort-Object "Date Changed (UTC)" -Descending | Select-Object -First 10

$cpuRowsHtml = ($topComputers | ForEach-Object {
    "<tr><td>$($_.'Full Name')</td><td>$($_.'IPv4 Address')</td><td class='dn-cell'>$($_.'Distinguished Name')</td><td>$($_.'Date Created (UTC)')</td><td>$($_.'Date Changed (UTC)')</td><td>$($_.'Operating System')</td></tr>"
}) -join "`n"

$htmlBody += @"
<div class="section">
  <div class="section-header">🖥️ Most Recently Modified Enabled Computer Objects <span class="badge">Top 10</span></div>
  <div class="section-body">
    <p>Threat actors may create computer objects to perform authentication tasks. Verify recently modified computer objects.</p>
    <table>
      <tr><th>Computer Name</th><th>IP Address</th><th>Distinguished Name</th><th>Created (UTC)</th><th>Modified (UTC)</th><th>Operating System</th></tr>
      $cpuRowsHtml
    </table>
    <p>The domain contains a total of <strong>$($allComputers.Count)</strong> computer object(s).</p>
    <div class="report-links"><a href=".\Reports\$rptFile" target="_blank">Full Report</a></div>
  </div>
</div>
"@

###############################################################################
# 7. EXCHANGE OBJECTS
###############################################################################

Write-AuditLog "Checking for Microsoft Exchange objects..."
$cfgNCForExchange  = (Get-ADRootDSE).configurationNamingContext
$exchangeObjs = Get-ADObject -Filter * `
                             -SearchBase "CN=Microsoft Exchange,CN=Services,$cfgNCForExchange" `
                             -Properties * -ErrorAction SilentlyContinue
if ($null -ne $exchangeObjs) {
    $fileCounter++
    $rptFile    = "$fileCounter-Exchange.csv"
    Write-AuditLog "Exchange objects found. See: $rptFile"
    $exObjects  = $exchangeObjs | Select-Object $lblName,$lblDN,$lblCreated,$lblChanged,* -ExcludeProperty $hideUserProps
    $exObjects  | ConvertTo-Csv -NoTypeInformation | Out-File $script:LogAllFile -Append
    $exObjects  | Export-Csv    -Path "$reportDir\$rptFile" -NoTypeInformation
    $topEx      = $exObjects | Sort-Object "Date Changed (UTC)" -Descending | Select-Object -First 10
    $exRowsHtml = ($topEx | ForEach-Object {
        "<tr><td>$($_.'Full Name')</td><td class='dn-cell'>$($_.'Distinguished Name')</td><td>$($_.'Date Created (UTC)')</td><td>$($_.'Date Changed (UTC)')</td></tr>"
    }) -join "`n"
    $htmlBody += @"
<div class="section">
  <div class="section-header">📧 Most Recently Modified Exchange Objects <span class="badge">Top 10</span></div>
  <div class="section-body">
    <table>
      <tr><th>Object Name</th><th>Distinguished Name</th><th>Created (UTC)</th><th>Modified (UTC)</th></tr>
      $exRowsHtml
    </table>
    <p>The domain contains a total of <strong>$($exObjects.Count)</strong> Exchange object(s).</p>
    <div class="report-links"><a href=".\Reports\$rptFile" target="_blank">Full Report</a></div>
  </div>
</div>
"@
} else {
    Write-AuditLog "No Exchange objects found." -Level Info
    $htmlBody += @"
<div class="section">
  <div class="section-header">📧 Exchange Objects</div>
  <div class="section-body"><p>No Microsoft Exchange objects were detected in this domain.</p></div>
</div>
"@
}

###############################################################################
# 8. adminCount OBJECTS
###############################################################################

$fileCounter++
$rptCsv  = "$fileCounter-adminCount-Objects.csv"
$rptTxt  = "$fileCounter-adminCount-Objects.txt"
Write-AuditLog "Collecting objects with adminCount attribute set. See: $rptCsv"

$adminCountObjs = Get-ADObject -Filter { adminCount -eq 1 } -Properties * |
                  Select-Object $lblName,$lblDN,$lblObjectClass,$lblCreated,$lblChanged,$lblObjectSID
$adminCountObjs | ConvertTo-Csv -NoTypeInformation | Out-File $script:LogAllFile -Append
$adminCountObjs | Export-Csv    -Path "$reportDir\$rptCsv" -NoTypeInformation
$adminCountObjs | Format-Table  -AutoSize | Tee-Object $script:LogAllFile -Append | Out-File -Width 200 -FilePath "$reportDir\$rptTxt"
$topAdminCount  = $adminCountObjs | Sort-Object "Date Changed (UTC)" -Descending | Select-Object -First 10

$acRowsHtml = if ($adminCountObjs.Count -gt 0) {
    ($topAdminCount | ForEach-Object {
        "<tr><td>$($_.'Full Name')</td><td class='dn-cell'>$($_.'Distinguished Name')</td><td>$($_.'Object Class')</td><td>$($_.'Date Created (UTC)')</td><td>$($_.'Date Changed (UTC)')</td></tr>"
    }) -join "`n"
} else { "<tr><td colspan='5'><em>No objects with adminCount attribute found.</em></td></tr>" }

$htmlBody += @"
<div class="section">
  <div class="section-header">🔒 Objects with adminCount Attribute Set</div>
  <div class="section-body">
    <p>The adminCount attribute indicates the object was a member of a privileged group and had its ACLs modified by AD. Monitor this list regularly for unauthorised additions.</p>
    <table>
      <tr><th>Name</th><th>Distinguished Name</th><th>Object Class</th><th>Created (UTC)</th><th>Modified (UTC)</th></tr>
      $acRowsHtml
    </table>
    <p>A total of <strong>$($adminCountObjs.Count)</strong> object(s) have the adminCount attribute set.</p>
    <div class="report-links">
      <a href=".\Reports\$rptCsv" target="_blank">CSV Report</a>
      <a href=".\Reports\$rptTxt" target="_blank">Text Report</a>
    </div>
  </div>
</div>
"@

###############################################################################
# 9. PRIVILEGED GROUP SUMMARY
###############################################################################

$fileCounter++
$rptFile = "$fileCounter-PrivilegedGroups-Summary.csv"
Write-AuditLog "Building privileged group summary. See: $rptFile"

$privGroupResults = foreach ($grp in $privilegedGroups.GetEnumerator()) {
    $members = $allUsers | Where-Object { $_.'Group Membership' -and $_.'Group Membership' -match [regex]::Escape($grp.Key) }
    [PSCustomObject]@{
        Name        = $grp.Key
        Description = $grp.Value
        Total       = ($members | Measure-Object).Count
        Members     = $members
    }
}
$privGroupResults | Select-Object Name, Total | ConvertTo-Csv -NoTypeInformation | Out-File $script:LogAllFile -Append
$privGroupResults | Select-Object Name, Total | Export-Csv -Path "$reportDir\$rptFile" -NoTypeInformation

$privSummaryRows = ($privGroupResults | ForEach-Object {
    $riskClass = if ($_.Total -eq 0) { 'risk-ok' } elseif ($_.Total -le 3) { '' } else { 'risk-warning' }
    "<tr><td>$($_.Name)</td><td class='$riskClass'><strong>$($_.Total)</strong></td></tr>"
}) -join "`n"

$htmlBody += @"
<div class="section">
  <div class="section-header">👑 Privileged Group Membership Counts</div>
  <div class="section-body">
    <table><tr><th>Group Name</th><th>Member Count</th></tr>$privSummaryRows</table>
    <div class="report-links"><a href=".\Reports\$rptFile" target="_blank">Summary Report</a></div>
  </div>
</div>
"@

# Generate a detailed report for each privileged group
foreach ($grpResult in $privGroupResults) {
    if ($grpResult.Total -gt 0) {
        $fileCounter++
        $safeName    = $grpResult.Name -replace '\s',''
        $grpRptFile  = "$fileCounter-PrivGroup-$safeName.csv"
        Write-AuditLog "$($grpResult.Name) has $($grpResult.Total) member(s). See: $grpRptFile"
        $grpResult.Members | Export-Csv -Path "$reportDir\$grpRptFile" -NoTypeInformation
        $topGrpMembers = $grpResult.Members | Sort-Object "Date Changed (UTC)" -Descending | Select-Object -First 10
        $grpRowsHtml   = ($topGrpMembers | ForEach-Object { New-UserTableRow $_ }) -join "`n"
        $htmlBody += @"
<div class="section">
  <div class="section-header">👑 Accounts in $($grpResult.Name) <span class="badge">$($grpResult.Total) Member(s)</span></div>
  <div class="section-body">
    <p>$($grpResult.Description)</p>
    <table>
      <tr><th>Logon Name</th><th>Full Name</th><th>Distinguished Name</th><th>Created (UTC)</th><th>Modified (UTC)</th><th>Groups</th></tr>
      $grpRowsHtml
    </table>
    <div class="report-links"><a href=".\Reports\$grpRptFile" target="_blank">Full Report</a></div>
  </div>
</div>
"@
    } else {
        $htmlBody += @"
<div class="section">
  <div class="section-header">✅ $($grpResult.Name) — No Members</div>
  <div class="section-body"><p>$($grpResult.Description)</p></div>
</div>
"@
    }
}

###############################################################################
# 10. DISABLED ACCOUNTS
###############################################################################

$fileCounter++
$rptFile         = "$fileCounter-Disabled-Accounts.csv"
Write-AuditLog "Listing disabled user accounts. See: $rptFile"
$disabledAccts   = $allUsers | Where-Object { $_."Account Enabled" -eq $false }
$disabledAccts   | Export-Csv -Path "$reportDir\$rptFile" -NoTypeInformation
$topDisabled     = $disabledAccts | Select-Object -First 10
$disRowsHtml     = if ($disabledAccts.Count -gt 0) {
    ($topDisabled | ForEach-Object { New-UserTableRow $_ }) -join "`n"
} else { "<tr><td colspan='6'><em>No disabled accounts found.</em></td></tr>" }

if ($disabledAccts.Count -gt 20) { $riskWarning++ }

$htmlBody += @"
<div class="section">
  <div class="section-header">🚫 Disabled User Accounts</div>
  <div class="section-body">
    <p>Disabled accounts should be removed after a reasonable retention period. Group memberships should also be cleared to prevent potential misuse.</p>
    <table>
      <tr><th>Logon Name</th><th>Full Name</th><th>Distinguished Name</th><th>Created (UTC)</th><th>Modified (UTC)</th><th>Groups</th></tr>
      $disRowsHtml
    </table>
    <p>The domain contains a total of <strong>$($disabledAccts.Count)</strong> disabled account(s).</p>
    <div class="report-links"><a href=".\Reports\$rptFile" target="_blank">Full Report</a></div>
  </div>
</div>
"@

###############################################################################
# 11. ACCOUNTS WITH PASSWORD NOT REQUIRED
###############################################################################

$fileCounter++
$rptFile    = "$fileCounter-PasswordNotRequired.csv"
Write-AuditLog "Listing accounts with Password Not Required flag set. See: $rptFile"
$noPassReq  = $allUsers | Where-Object { $_."Password Not Required" -eq $true }
$noPassReq  | Export-Csv -Path "$reportDir\$rptFile" -NoTypeInformation
$topNoPass  = $noPassReq | Select-Object -First 10

if ($noPassReq.Count -gt 0) { $riskCritical++ }

$npRowsHtml = if ($noPassReq.Count -gt 0) {
    ($topNoPass | ForEach-Object { New-UserTableRow $_ }) -join "`n"
} else { "<tr><td colspan='6'><em>No accounts with Password Not Required found.</em></td></tr>" }

$noPassBadge = if ($noPassReq.Count -gt 0) { '<span class="badge">CRITICAL</span>' } else { '' }
$noPassLinks = if ($noPassReq.Count -gt 0) { "<div class='report-links'><a href='.\Reports\$rptFile' target='_blank'>Full Report</a></div>" } else { '' }

$htmlBody += @"
<div class="section">
  <div class="section-header">⚠️ Accounts with Password Not Required $noPassBadge</div>
  <div class="section-body">
    <p>Accounts with the Password Not Required flag enabled pose a significant security risk and should be remediated immediately.</p>
    <table>
      <tr><th>Logon Name</th><th>Full Name</th><th>Distinguished Name</th><th>Created (UTC)</th><th>Modified (UTC)</th><th>Groups</th></tr>
      $npRowsHtml
    </table>
    <p>A total of <strong>$($noPassReq.Count)</strong> account(s) do not require a password.</p>
    $noPassLinks
  </div>
</div>
"@

###############################################################################
# 12. ACCOUNTS WITH PASSWORD NEVER EXPIRES
###############################################################################

$fileCounter++
$rptFile    = "$fileCounter-PasswordNeverExpires.csv"
Write-AuditLog "Listing accounts with Password Never Expires flag set. See: $rptFile"
$neverExp   = $allUsers | Where-Object { $_."Password Never Expires" -eq $true }
$neverExp   | Export-Csv -Path "$reportDir\$rptFile" -NoTypeInformation
$topNever   = $neverExp | Select-Object -First 10

if (@($neverExp).Count -gt 5) { $riskWarning++ }

$neRowsHtml = if ($neverExp.Count -gt 0) {
    ($topNever | ForEach-Object { New-UserTableRow $_ }) -join "`n"
} else { "<tr><td colspan='6'><em>No accounts with non-expiring passwords found.</em></td></tr>" }

$neverExpLinks = if (@($neverExp).Count -gt 0) { "<div class='report-links'><a href='.\Reports\$rptFile' target='_blank'>Full Report</a></div>" } else { '' }

$htmlBody += @"
<div class="section">
  <div class="section-header">♾️ Accounts with Password Never Expires</div>
  <div class="section-body">
    <p>Accounts with non-expiring passwords allow credentials to remain unchanged indefinitely, increasing the risk of compromise over time.</p>
    <table>
      <tr><th>Logon Name</th><th>Full Name</th><th>Distinguished Name</th><th>Created (UTC)</th><th>Modified (UTC)</th><th>Groups</th></tr>
      $neRowsHtml
    </table>
    <p>A total of <strong>$(@($neverExp).Count)</strong> account(s) have non-expiring passwords.</p>
    $neverExpLinks
  </div>
</div>
"@

###############################################################################
# 13. DNS APPLICATION PARTITIONS
###############################################################################

$fileCounter++
$rptFile = "$fileCounter-DNS-Partitions.csv"
Write-AuditLog "Retrieving DNS application directory partitions. See: $rptFile"

$dnsPartitions = @()
foreach ($dom in $forestDomains) {
    try {
        foreach ($partition in (Get-DnsServerDirectoryPartition -ComputerName $dom -EA Stop)) {
            $dnsPartitions += [PSCustomObject]@{
                Name             = $partition.DirectoryPartitionName
                "Partition DN"   = $partition.DirectoryPartitionDistinguishedName
                State            = $partition.State
                Flags            = $partition.Flags
                "Zone Count"     = $partition.ZoneCount
                "Data Source"    = $dom
                "CrossRef DN"    = $partition.CrossReferenceDistinguishedName
                Replica          = ($partition.ReplicaDistinguishedName -join ", ")
            }
        }
    } catch { continue }
}
$dnsPartitions | Export-Csv -Path "$reportDir\$rptFile" -NoTypeInformation
$dnsPartitions | ConvertTo-Csv -NoTypeInformation | Out-File $script:LogAllFile -Append
$dpRowsHtml = if ($dnsPartitions.Count -gt 0) {
    ($dnsPartitions | ForEach-Object {
        "<tr><td>$($_.Name)</td><td class='dn-cell'>$($_.'Partition DN')</td><td>$($_.State)</td><td>$($_.'Zone Count')</td></tr>"
    }) -join "`n"
} else { "<tr><td colspan='4'><em>No DNS partitions found.</em></td></tr>" }

$htmlBody += @"
<div class="section">
  <div class="section-header">🌐 DNS Application Directory Partitions</div>
  <div class="section-body">
    <p>AD-integrated DNS stores zone data in application directory partitions, which replicate independently of domain data.</p>
    <table>
      <tr><th>Partition Name</th><th>Distinguished Name</th><th>State</th><th>Zone Count</th></tr>
      $dpRowsHtml
    </table>
    <div class="report-links"><a href=".\Reports\$rptFile" target="_blank">Full Report</a></div>
  </div>
</div>
"@

###############################################################################
# 14. AD SITES AND SUBNETS
###############################################################################

$fileCounter++
$rptFile = "$fileCounter-Sites-Subnets.csv"
Write-AuditLog "Retrieving AD replication sites and subnets. See: $rptFile"

$adSites = Get-ADReplicationSite -Filter * -Properties *
$adSites | Select-Object Name, $lblCreated, $lblChanged, $lblSubnets, $lblDN |
           Export-Csv -Path "$reportDir\$rptFile" -NoTypeInformation

$fileCounter++
$rptSubnet = "$fileCounter-Subnets.csv"
$adSubnets = Get-ADReplicationSubnet -Filter * -Properties * |
             Select-Object $lblName, $lblCreated, $lblChanged, $lblDN, $lblSiteDN
$adSubnets | Export-Csv -Path "$reportDir\$rptSubnet" -NoTypeInformation
$topSubnets = $adSubnets | Sort-Object "Date Changed (UTC)" -Descending | Select-Object -First 10

$snRowsHtml = if ($adSubnets.Count -gt 0) {
    ($topSubnets | ForEach-Object {
        "<tr><td>$($_.'Full Name')</td><td>$($_.'Date Created (UTC)')</td><td>$($_.'Date Changed (UTC)')</td><td class='dn-cell'>$($_.'Distinguished Name')</td><td class='dn-cell'>$($_.'Site Distinguished Name')</td></tr>"
    }) -join "`n"
} else { "<tr><td colspan='5'><em>No subnets found.</em></td></tr>" }

$htmlBody += @"
<div class="section">
  <div class="section-header">🗺️ AD Sites and Subnets</div>
  <div class="section-body">
    <p>Undefined or misconfigured subnets can cause clients to authenticate against suboptimal or remote domain controllers.</p>
    <table>
      <tr><th>Subnet</th><th>Created (UTC)</th><th>Modified (UTC)</th><th>Distinguished Name</th><th>Site</th></tr>
      $snRowsHtml
    </table>
    <p>A total of <strong>$($adSubnets.Count)</strong> subnet(s) are configured.</p>
    <div class="report-links">
      <a href=".\Reports\$rptFile"    target="_blank">Sites Report</a>
      <a href=".\Reports\$rptSubnet"  target="_blank">Subnets Report</a>
    </div>
  </div>
</div>
"@

###############################################################################
# 15. TRUST RELATIONSHIPS
###############################################################################

$fileCounter++
$rptFile = "$fileCounter-Trusts.csv"
Write-AuditLog "Retrieving forest trust relationships. See: $rptFile"

$rawTrusts = @()
foreach ($dom in $forestDomains) {
    try { $rawTrusts += Get-ADTrust -Server $dom -Filter * -Properties * -EA Stop } catch { continue }
}
$allTrusts = $rawTrusts | Select-Object Name, $lblTrustType, Direction, Source, Target,
             $lblCreated, $lblChanged, $lblDN, $lblForestTransitive, $lblTGTDelegation,
             $lblTrustAttribs, $lblSelectiveAuth, IntraForest, $lblObjectClass, $lblUplevelOnly
$allTrusts | Export-Csv -Path "$reportDir\$rptFile" -NoTypeInformation
$topTrusts  = $allTrusts | Sort-Object "Date Changed (UTC)" -Descending | Select-Object -First 10

$trRowsHtml = if ($allTrusts.Count -gt 0) {
    ($topTrusts | ForEach-Object {
        "<tr><td>$($_.Name)</td><td>$($_.'Trust Type')</td><td>$($_.Direction)</td><td>$($_.Source)</td><td>$($_.Target)</td><td>$($_.'Date Created (UTC)')</td><td>$($_.'Date Changed (UTC)')</td></tr>"
    }) -join "`n"
} else { "<tr><td colspan='7'><em>No trust relationships found.</em></td></tr>" }

$htmlBody += @"
<div class="section">
  <div class="section-header">🤝 Active Directory Trust Relationships</div>
  <div class="section-body">
    <p>A trust relationship extends the security boundary of one AD domain or forest to include another, allowing cross-domain authentication.</p>
    <table>
      <tr><th>Name</th><th>Type</th><th>Direction</th><th>Source</th><th>Target</th><th>Created (UTC)</th><th>Modified (UTC)</th></tr>
      $trRowsHtml
    </table>
    <p>The forest contains a total of <strong>$($allTrusts.Count)</strong> trust relationship(s).</p>
    <div class="report-links"><a href=".\Reports\$rptFile" target="_blank">Full Report</a></div>
  </div>
</div>
"@

###############################################################################
# 16. DOMAIN CONTROLLERS AND FSMO ROLES
###############################################################################

$fileCounter++
$rptFile = "$fileCounter-DomainControllers.csv"
Write-AuditLog "Retrieving Domain Controller list and FSMO role assignments. See: $rptFile"

$allDCsReport = $allDCs | Select-Object Name, HostName, IPv4Address, $lblFsmo, Site,
                           $lblIsGC, $lblIsRODC, $lblOS, $lblLdapPort, $lblSslPort,
                           $lblNTDSdn, $lblPartitions -ExcludeProperty Partitions
$allDCsReport | ConvertTo-Csv -NoTypeInformation | Out-File $script:LogAllFile -Append
$allDCsReport | Export-Csv    -Path "$reportDir\$rptFile" -NoTypeInformation

$dcRowsHtml = ($allDCs | ForEach-Object {
    $fsmoHtml = if (($_.OperationMasterRoles).Count -gt 0) {
        "<ul>" + (($_.OperationMasterRoles | ForEach-Object { "<li>$($_.ToString())</li>" }) -join '') + "</ul>"
    } else { "<em>No roles assigned</em>" }
    $parHtml = if (($_.Partitions).Count -gt 0) {
        "<ul>" + (($_.Partitions | ForEach-Object { "<li>$($_.ToString())</li>" }) -join '') + "</ul>"
    } else { "<em>No partitions</em>" }
    "<tr><td>$($_.Name)</td><td>$($_.HostName)</td><td>$($_.IPv4Address)</td><td>$fsmoHtml</td><td>$parHtml</td><td>$($_.Site)</td></tr>"
}) -join "`n"

$htmlBody += @"
<div class="section">
  <div class="section-header">🏛️ Domain Controllers and FSMO Roles</div>
  <div class="section-body">
    <p>FSMO roles are specialised AD operations hosted on a single DC at any given time. The five roles are: PDC Emulator, RID Master, Infrastructure Master, Schema Master, and Domain Naming Master.</p>
    <table>
      <tr><th>DC Name</th><th>FQDN</th><th>IP Address</th><th>FSMO Roles</th><th>Partitions</th><th>Site</th></tr>
      $dcRowsHtml
    </table>
    <p>The forest contains a total of <strong>$($allDCsReport.Count)</strong> Domain Controller(s).</p>
    <div class="report-links"><a href=".\Reports\$rptFile" target="_blank">Full Report</a></div>
  </div>
</div>
"@

###############################################################################
# DASHBOARD — Inject risk summary at top of report
###############################################################################

$totalRisk     = $riskCritical + $riskWarning
$dashRiskClass = if ($riskCritical -gt 0) { 'critical' } elseif ($riskWarning -gt 0) { 'warning' } else { 'ok' }

$dashboardHtml = @"
<div class="dashboard">
  <div class="stat-card $dashRiskClass">
    <div class="val">$totalRisk</div>
    <div class="lbl">Total Risk Findings</div>
  </div>
  <div class="stat-card critical">
    <div class="val">$riskCritical</div>
    <div class="lbl">Critical</div>
  </div>
  <div class="stat-card warning">
    <div class="val">$riskWarning</div>
    <div class="lbl">Warning</div>
  </div>
  <div class="stat-card">
    <div class="val">$userCount</div>
    <div class="lbl">Total Users</div>
  </div>
  <div class="stat-card">
    <div class="val">$cpuCount</div>
    <div class="lbl">Total Computers</div>
  </div>
  <div class="stat-card">
    <div class="val">$($allDCsReport.Count)</div>
    <div class="lbl">Domain Controllers</div>
  </div>
  <div class="stat-card">
    <div class="val">$($gpoList.Count)</div>
    <div class="lbl">Group Policy Objects</div>
  </div>
  <div class="stat-card">
    <div class="val">$($allTrusts.Count)</div>
    <div class="lbl">Trust Relationships</div>
  </div>
</div>
"@

$htmlBody = $htmlBody -replace $htmlDashboardPlaceholder, $dashboardHtml

###############################################################################
# WRITE HTML REPORT TO DISK
###############################################################################

$htmlFoot = @"
<footer>
  <p>⚠️ All data in this report and associated files is privileged and confidential. Store and transmit with appropriate security controls.</p>
  <p>Data retrieved during this audit may be incomplete if Active Directory resources are damaged or degraded.</p>
</footer>
</div>
</body>
</html>
"@

($htmlStyle + $htmlBody + $htmlFoot) | Out-File -FilePath $htmlReport -Encoding UTF8
Write-AuditLog "HTML report written to: $htmlReport"

###############################################################################
# ARCHIVE OUTPUT
###############################################################################

Write-AuditLog "Compressing output folder..."
$zipPath = ".\ADSecAudit-$DomainName-$utcStamp.zip"

if (Test-Path ".\7za.exe") {
    .\7za.exe a "$zipPath" -tZIP "$outputRoot" | Out-Null
} else {
    Compress-Archive -Path $outputRoot -DestinationPath $zipPath -Force
}
Write-AuditLog "Archive created: $zipPath"

###############################################################################
# CLEANUP (optional)
###############################################################################

if ($RemoveFilesAfterArchive) {
    Remove-Item -Force -Recurse $outputRoot
    Write-AuditLog "Raw report files removed. Archive retained at: $zipPath"
} else {
    Write-AuditLog "Raw files retained. Use -RemoveFilesAfterArchive to delete them after archiving."
}

Write-AuditLog "=== Audit complete. Archive: $zipPath ===" -Level Info
