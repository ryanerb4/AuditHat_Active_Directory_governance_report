<#
.SYNOPSIS
    AuditHat - Active Directory and Group Policy audit report. Version 3.21.0
    https://audithat.com

    Produces a detailed HTML review of every GPO in the domain, plus a separate
    print-ready committee review with control mapping and change tracking.

.DESCRIPTION
    Read-only. Run on a domain controller, or any domain-joined machine with RSAT.

    Output lands in <OutputPath>\AD-Report-<domain>-YYYYMMDD\ :
      AD-Report-<domain>-YYYYMMDD.html            <- detailed review (left-nav app)
      AD-Committee-Review-<domain>-YYYYMMDD.html  <- committee packet document
      PerGPO\<gpo name>.html                      <- native GPMC report per GPO
      GPO-Settings.csv / GPO-Scope.csv            <- every setting, every link
      Cleanup-*.csv                               <- disabled / stale accounts
      LogonRestrictions.csv                       <- per-user logon limits
      ServiceAccounts.csv                         <- service accounts and their logon restriction
      Baseline.csv                                <- every security baseline check and result
      FrameworkAnalysis.csv                       <- every framework reference and the checks behind it
      AllUsers.csv                                <- every user account, for the auditor
      AllComputers.csv                            <- every computer account
      MassStorage.csv                             <- removable-storage restrictions and exceptions
      MassStorage-Affected.csv                    <- every user and computer: denied, excepted or allowed
      EntraIntune.csv                             <- what AD shows of Entra ID sync, hybrid join and Intune enrollment
      Trusts.csv                                  <- every trust, with direction and SID filtering
      CrossDomain-Accounts.csv / -Computers.csv   <- accounts and computers found in a second domain too
      OtherDomain-Indicators.csv                  <- evidence of AD domains that are not connected
      Drift-Changes.csv                           <- every change in the drift window
      ad-snapshot.json                            <- state, for the next run's comparison

    The detailed report has a left navigation with separate views:
      Audit
        Focus areas       - which GPOs configure each area auditors ask about
        Privileged groups - Administrators / Domain / Enterprise / Schema Admins
        Security baseline - 41 Active Directory hardening checks anchored on
                            NIST CSF 2.0 and the CRI Profile, scored by area
        Framework analysis- the baseline results turned around by framework:
                            NIST CSF 2.0 / CRI, SP 800-53, FFIEC, CIS Controls v8
        Service accounts  - what looks like a service account, whether it is
                            restricted from interactive logon, and how it scores
                            against the service account standard
        Logon restrictions- per-user logon hours (7x24 grid), workstations, expiry
        Mass storage      - who removable storage is denied to, and the exceptions,
                            resolved down to every user and every computer
      Domain structure
        Forest & trusts   - where this domain sits in its forest, every trust and
                            its direction, accounts from other domains holding
                            privilege here, and evidence of unconnected domains
        Domain comparison - this domain against a connected one: accounts and
                            computers present in both, which domain each computer
                            is joined to, policy side by side
        Entra ID & Intune - directory sync, hybrid join, seamless SSO and the
                            Intune auto-enrollment GPO, as far as AD records them
      Inventory
        All users         - the complete user account inventory
        All computers     - the complete computer account inventory
        All GPOs          - the full nested inventory with search
        Scope index       - every link in the domain, by container
        Unlinked GPOs     - GPOs that are not applying anywhere
      Cleanup             - disabled users, stale users, stale computers

    Group Policy does not cross a domain boundary: a GPO in one domain never
    applies to another, parent or child. This report therefore covers ONE
    domain. Where the domain has a parent, children or trusts, the report names
    the connected domains so each can be scanned as well, and compares against
    them when it can - live through the trust where the trust direction allows
    it, otherwise from the other domain's ad-snapshot.json (-CompareSnapshot).

    The committee review is a separate, print-ready document: cover sheet,
    executive summary, item-level configuration drift over a fixed window
    (-DriftDays, default 30), control mapping and sign-off block. Drift is
    reported as five differential tables - control areas, Group Policy
    settings, privileged group membership, user accounts, computer accounts -
    and each one states plainly when nothing changed.

    The focus areas cover what auditors ask for by name:
        A. Password policy (users and administrators, incl. fine-grained PSOs)
        B. Account lockout
        C. Audit policy (basic, advanced and event log)
        D. Inactivity / screen lock / idle session limits
        E. USB and removable-storage restrictions
        F. Logon banner (legal notice text and title)

    Active Directory is read through the ActiveDirectory module when ADWS is
    reachable, and falls back to LDAP (TCP 389) when it is not.

.PARAMETER Domain
    FQDN of the domain to inventory. Defaults to the current computer's domain.

.PARAMETER Server
    Specific DC to read from. Defaults to whatever the GroupPolicy module picks (PDCe).

.PARAMETER OutputPath
    Root folder for the report. Defaults to C:\AuditHatReports. A timestamped subfolder is created.
    Versions before 3.18.0 defaulted to C:\GPOReports; when -OutputPath is not given, earlier
    snapshots there are still used for the change comparison.

.PARAMETER Name
    Optional wildcard filter(s) on GPO display name, e.g. -Name 'Server*','*Baseline*'

.PARAMETER SkipPerGpoHtml
    Skip generating the individual GPMC HTML reports (much faster on big domains).

.PARAMETER SkipPrivilegedGroups
    Skip the privileged-group membership section (Administrators, Domain Admins,
    Enterprise Admins, Schema Admins). That section needs the ActiveDirectory module.

.PARAMETER UtcOffsetHours
    UTC offset used to draw the logon-hour grids. logonHours is stored in UTC;
    the grids are drawn in local time. Default: this machine's current offset.

.PARAMETER SkipServiceAccounts
    Skip the service account review (which accounts look like service accounts,
    and whether anything stops them logging on interactively).

.PARAMETER SkipBaseline
    Skip the AD security baseline (the hardening checks anchored on NIST CSF 2.0
    and the CRI Profile).

.PARAMETER ScanDomainControllers
    For the security baseline, also read each domain controller's effective
    settings: SMB signing, LDAP signing and channel binding, the NTLM level,
    LAN Manager hash storage (remote registry, read-only) and the Print Spooler
    service. Needs the Remote Registry service and RPC access to each DC.
    Without it those checks are read from Group Policy.

.PARAMETER SkipCommitteeReport
    Skip the separate committee review HTML (AD-Committee-Review-<domain>-YYYYMMDD.html).

.PARAMETER SkipCleanup
    Skip the AD cleanup views (disabled users, stale users, stale computers).

.PARAMETER StaleUserDays
    A user with no logon in this many days is listed as stale. Default 30.

.PARAMETER StaleComputerDays
    A computer with no check-in in this many days is listed as stale. Default 60.

.PARAMETER DriftDays
    Size of the drift window, in days, used by the committee review. Drift is
    measured against the state recorded this many days ago - NOT against the
    previous run. Default 30. The newest snapshot that is at least this old is
    used as the baseline; if none is that old yet, the oldest available snapshot
    is used and the report states the period actually covered.

.PARAMETER SkipUserDrift
    Skip the per-account (user and computer) differential tables in the
    committee review. Control-area and privileged-group drift are still
    reported. Use on very large domains if the snapshot file size matters.

.PARAMETER CompareSnapshot
    One or more paths to another domain's ad-snapshot.json (or to a folder that
    holds one), produced by running this script in that domain. Used for the
    Domain comparison view when the other domain cannot be read live through a
    trust. Snapshots for other domains found under -OutputPath are picked up
    automatically, so this is only needed when the file lives somewhere else.

.PARAMETER SkipDomainStructure
    Skip the forest, trust and cross-domain sections.

.PARAMETER ProbeSubnets
    Also look for domain controllers of OTHER domains by testing TCP 389 on
    every address in this machine's local /24 subnet(s) and reading each
    responder's public directory header. Read-only, but it is a port sweep and
    may raise an IDS or SOC alert - off unless you ask for it.

.PARAMETER NoCsv
    Skip the flat CSV exports.

.PARAMETER ShowWhenDone
    Open index.html in the default browser when finished.

.EXAMPLE
    .\Export-ADAuditReport.ps1

.EXAMPLE
    .\Export-ADAuditReport.ps1 -OutputPath D:\Audit -Name '*Baseline*' -ShowWhenDone

.EXAMPLE
    .\Export-ADAuditReport.ps1 -ScanDomainControllers

.EXAMPLE
    .\Export-ADAuditReport.ps1 -CompareSnapshot '\\fs01\audit\AD-Report-other.local-20261112\ad-snapshot.json'
    Compare this domain with another one that was scanned separately.

.NOTES
    Read-only. Requires GPO Read permission on every GPO you want reported
    (Domain Admins / GPO readers). Run in an elevated-ish context that can read SYSVOL.
#>

#Requires -Version 5.1

# -----------------------------------------------------------------------------
#  TO REBRAND THE REPORTS: edit the BRANDING block directly below param().
#  (PowerShell requires param() to be the first statement, so it cannot go
#  any higher than that.)
# -----------------------------------------------------------------------------

[CmdletBinding()]
param(
    [string]   $Domain,
    [string]   $Server,
    [string]   $OutputPath = (Join-Path $env:SystemDrive 'AuditHatReports'),
    [string[]] $Name,
    [switch]   $SkipPerGpoHtml,
    [switch]   $SkipPrivilegedGroups,
    [switch]   $SkipCleanup,
    [switch]   $SkipServiceAccounts,
    [switch]   $SkipCommitteeReport,
    [switch]   $SkipBaseline,
    [switch]   $ScanDomainControllers,
    [int]      $UtcOffsetHours = 9999,
    [int]      $StaleUserDays = 30,
    [int]      $StaleComputerDays = 60,
    [ValidateRange(1, 3650)]
    [int]      $DriftDays = 30,
    [switch]   $SkipUserDrift,
    [string[]] $CompareSnapshot,
    [switch]   $SkipDomainStructure,
    [switch]   $ProbeSubnets,
    [switch]   $NoCsv,
    [switch]   $ShowWhenDone
)

# =============================================================================
#  BRANDING  -  edit this block to put your own name on the reports
# =============================================================================
#  Everything the reader sees that identifies who produced the report comes
#  from here: the name and link in the left nav and on the committee cover,
#  the logo, the accent color, the report title, and the footer.
#
#  Leave a value as '' to fall back to the default shown in the comment.
# -----------------------------------------------------------------------------
$Branding = @{

    # Name shown in the nav badge, the committee cover and the footer.
    Name          = 'AuditHat'

    # Where the name links to. '' for no link.
    Url           = 'https://audithat.com'

    # One line under the name on the committee cover.
    Tagline       = 'Baseline and drift reporting for financial institutions'

    # Optional logo, used in place of the text badge. Either:
    #   - a data URI  (data:image/png;base64,....)  - recommended: the report
    #     stays self-contained and works offline, and opening it makes no
    #     network request
    #   - an https:// URL - works, but the report then fetches the image from
    #     that server every time it is opened
    # '' shows the Name as a text badge instead.
    LogoUrl       = ''

    # Accent color for headings, links, buttons and the nav highlight. Hex.
    Accent        = '#0b5fff'

    # Accent used when the viewer's system is in dark mode. '' = derive a
    # lighter shade of Accent automatically.
    AccentDark    = '#6ea8fe'

    # Committee report heading and the line beneath it.
    ReportTitle   = 'Active Directory & Group Policy Review'
    ReportSubtitle = 'Prepared for IT Committee / IT Steering Committee review'

    # Organization preparing the review, shown on the committee cover beside
    # the account that ran the script - e.g. your MSP or the bank's IT dept.
    # '' shows the account only.
    PreparedByOrg = ''

    # Extra line for the footer of both reports - a support contact, a
    # confidentiality notice, an engagement reference. '' for none.
    FooterNote    = ''

    # When Name is something other than AuditHat, keep a small
    # "Powered by AuditHat" credit in the footer. $false removes it.
    ShowPoweredBy = $true
}
# =============================================================================

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$script:ScriptVersion = '3.21.0'
$script:ScriptName    = 'Export-ADAuditReport.ps1'

# ---- resolve the branding block into what the rest of the script uses
function Resolve-BrandValue {
    param([hashtable]$B, [string]$Key, [string]$Default)
    if ($B.ContainsKey($Key) -and -not [string]::IsNullOrWhiteSpace([string]$B[$Key])) { return ([string]$B[$Key]).Trim() }
    return $Default
}
function Test-HexColor { param([string]$C) return ($C -match '^#[0-9a-fA-F]{6}$') }
function Get-ContrastInk {
    # black or white text, whichever reads better on the given background
    param([string]$Hex)
    $r = [convert]::ToInt32($Hex.Substring(1, 2), 16) / 255
    $g = [convert]::ToInt32($Hex.Substring(3, 2), 16) / 255
    $b = [convert]::ToInt32($Hex.Substring(5, 2), 16) / 255
    $lin = { param($c) if ($c -le 0.03928) { $c / 12.92 } else { [math]::Pow(($c + 0.055) / 1.055, 2.4) } }
    $L = 0.2126 * (& $lin $r) + 0.7152 * (& $lin $g) + 0.0722 * (& $lin $b)
    if ($L -gt 0.36) { return '#0d1117' } else { return '#ffffff' }
}
function Get-LighterHex {
    # mix toward white - a readable accent on a dark background
    param([string]$Hex, [double]$Amount = 0.42)
    $parts = foreach ($i in 1, 3, 5) {
        $v = [convert]::ToInt32($Hex.Substring($i, 2), 16)
        [int][math]::Round($v + (255 - $v) * $Amount)
    }
    return ('#{0:x2}{1:x2}{2:x2}' -f $parts[0], $parts[1], $parts[2])
}

$script:BrandDefaultName = 'AuditHat'
$script:BrandDefaultUrl  = 'https://audithat.com'

$script:Brand          = Resolve-BrandValue $Branding 'Name'           $script:BrandDefaultName
$script:BrandUrl       = Resolve-BrandValue $Branding 'Url'            ''
$script:BrandTag       = Resolve-BrandValue $Branding 'Tagline'        ''
$script:BrandLogo      = Resolve-BrandValue $Branding 'LogoUrl'        ''
$script:ReportTitle    = Resolve-BrandValue $Branding 'ReportTitle'    'Active Directory & Group Policy Review'
$script:ReportSubtitle = Resolve-BrandValue $Branding 'ReportSubtitle' 'Prepared for IT Committee / IT Steering Committee review'
$script:PreparedByOrg  = Resolve-BrandValue $Branding 'PreparedByOrg'  ''
$script:FooterNote     = Resolve-BrandValue $Branding 'FooterNote'     ''
$script:ShowPoweredBy  = $true
if ($Branding.ContainsKey('ShowPoweredBy') -and $null -ne $Branding['ShowPoweredBy']) { $script:ShowPoweredBy = [bool]$Branding['ShowPoweredBy'] }

# a URL we will put in an href must be http(s) - never javascript: or similar
if ($script:BrandUrl -and $script:BrandUrl -notmatch '^https?://') {
    Write-Host ("[!] Branding.Url '{0}' is not an http(s) link - ignored." -f $script:BrandUrl) -ForegroundColor Yellow
    $script:BrandUrl = ''
}
if ($script:BrandLogo -and $script:BrandLogo -notmatch '^(https://|data:image/(png|jpe?g|gif|svg\+xml|webp);base64,)') {
    Write-Host '[!] Branding.LogoUrl must be an https:// URL or a data:image/...;base64, URI - ignored, showing the text badge.' -ForegroundColor Yellow
    $script:BrandLogo = ''
}

$script:Accent = Resolve-BrandValue $Branding 'Accent' '#0b5fff'
if (-not (Test-HexColor $script:Accent)) {
    Write-Host ("[!] Branding.Accent '{0}' is not a #rrggbb color - using the default." -f $script:Accent) -ForegroundColor Yellow
    $script:Accent = '#0b5fff'
}
$script:AccentDark = Resolve-BrandValue $Branding 'AccentDark' ''
if (-not $script:AccentDark) { $script:AccentDark = Get-LighterHex $script:Accent }
elseif (-not (Test-HexColor $script:AccentDark)) {
    Write-Host ("[!] Branding.AccentDark '{0}' is not a #rrggbb color - deriving one from Accent." -f $script:AccentDark) -ForegroundColor Yellow
    $script:AccentDark = Get-LighterHex $script:Accent
}
$script:OnAccent     = Get-ContrastInk $script:Accent
$script:OnAccentDark = Get-ContrastInk $script:AccentDark

# "Powered by" only makes sense once the report carries someone else's name
$script:IsRebranded = ($script:Brand -ne $script:BrandDefaultName)

function Get-BrandMarkHtml {
    <# The name-or-logo element, linked when a URL is set. #>
    param([string]$Class, [string]$ImgStyle = '')
    $inner = if ($script:BrandLogo) {
        ("<img src='{0}' alt='{1}' style='{2}'>" -f (HtmlEnc $script:BrandLogo), (HtmlEnc $script:Brand), $ImgStyle)
    } else { HtmlEnc $script:Brand }
    if ($script:BrandUrl) {
        return ("<a class='{0}' href='{1}' target='_blank' rel='noopener'>{2}</a>" -f $Class, (HtmlEnc $script:BrandUrl), $inner)
    }
    return ("<span class='{0}'>{1}</span>" -f $Class, $inner)
}

function Get-FooterBrandHtml {
    <# Footer credit: the brand, an optional note, and "Powered by" when rebranded. #>
    $parts = @()
    if ($script:FooterNote) { $parts += (HtmlEnc $script:FooterNote) }
    if ($script:IsRebranded -and $script:ShowPoweredBy) {
        $parts += ("Powered by <a href='{0}' target='_blank' rel='noopener'>AuditHat</a>" -f $script:BrandDefaultUrl)
    }
    return ($parts -join ' &middot; ')
}

# Most rows any single drift table will print. The complete, uncapped list is
# always written to Drift-Changes.csv.
$script:DriftRowCap   = 150

# ------------------------------------------------------------------ helpers --

function Write-Step { param([string]$Message) Write-Host "[*] $Message" -ForegroundColor Cyan }
function Write-Warn { param([string]$Message) Write-Host "[!] $Message" -ForegroundColor Yellow }

function HtmlEnc { param($Text) [System.Net.WebUtility]::HtmlEncode([string]$Text) }

function Format-CsvField {
    <# One CSV field: collapse whitespace, double the quotes, quote when needed. #>
    param($Value)
    $v = ([string]$Value) -replace '\s+', ' '
    $v = $v.Trim()
    if ($v -match '[",]') { return '"' + ($v -replace '"', '""') + '"' }
    return $v
}

function Get-Elem {
    param($Node)
    if ($null -eq $Node) { return @() }
    return @($Node.ChildNodes | Where-Object { $_.NodeType -eq 'Element' })
}

function Get-ChildText {
    param($Node, [string]$LocalName)
    $c = Get-Elem $Node | Where-Object { $_.LocalName -eq $LocalName } | Select-Object -First 1
    if ($c) { return ([string]$c.InnerText).Trim() }
    return $null
}

function Get-ChildNode {
    param($Node, [string]$LocalName)
    Get-Elem $Node | Where-Object { $_.LocalName -eq $LocalName } | Select-Object -First 1
}

$script:SkipAttrs = @('clsid', 'uid', 'image', 'changed', 'bypassErrors', 'userContext', 'removePolicy', 'desc', 'status')

function Format-Attrs {
    param($Node, [string[]]$Exclude = @())
    $parts = @()
    if ($null -eq $Node -or $null -eq $Node.Attributes) { return , $parts }
    foreach ($a in $Node.Attributes) {
        if ($a.NamespaceURI -like '*XMLSchema-instance*') { continue }
        if ($a.Prefix -eq 'xmlns' -or $a.LocalName -eq 'xmlns') { continue }
        if ($script:SkipAttrs -contains $a.LocalName) { continue }
        if ($Exclude -contains $a.LocalName) { continue }
        if ([string]::IsNullOrWhiteSpace($a.Value)) { continue }
        $parts += ('{0}={1}' -f $a.LocalName, $a.Value)
    }
    return , $parts
}

function New-Setting {
    param([string]$Side, [string]$Container, [string]$Name, [string]$Value)
    [pscustomobject]@{
        Side      = $Side
        Container = $Container
        Name      = $Name
        Value     = $Value
    }
}

function Format-Hours {
    param([double]$Minutes)
    $h = [math]::Round($Minutes / 60, 2)
    if ($h -eq [math]::Floor($h)) { return ('{0} hour{1}' -f [long]$h, $(if ([long]$h -eq 1) { '' } else { 's' })) }
    return ('{0} hours' -f $h)
}

function Format-TimeSpanAsHours {
    param($Value)
    if ($null -eq $Value) { return '' }
    try {
        $t = [timespan]$Value
        return ('{0} ({1})' -f (Format-Hours $t.TotalMinutes), $t.ToString())
    }
    catch { return "$Value" }
}

function Format-TimeSpanAsDays {
    param($Value)
    if ($null -eq $Value) { return '' }
    try {
        $t = [timespan]$Value
        if ($t.TotalDays -ge 1) { return ('{0} days' -f [math]::Round($t.TotalDays, 2)) }
        return (Format-Hours $t.TotalMinutes)
    }
    catch { return "$Value" }
}

function Format-AccountPolicyValue {
    <#
      Account Policy values arrive as bare numbers. GptTmpl.inf stores lockout
      timers in MINUTES and password ages in DAYS - render them with units so a
      reader does not have to know that.

      -1 means "never / forever" and is reported by the GPO XML in its unsigned
      form, 4294967295. Never cast these to Int32.
    #>
    param([string]$SettingName, $Value)

    $raw = "$Value"
    if ([string]::IsNullOrWhiteSpace($raw)) { return $raw }

    $n = 0.0
    if (-not [double]::TryParse($raw, [ref]$n)) { return $raw }

    # -1, or its unsigned spelling, is the "never / forever" sentinel
    $never = ($n -lt 0) -or ($n -ge 4294967295)

    try {
        switch -Regex ($SettingName) {

            '^LockoutDuration$' {
                if ($never -or $n -le 0) { return 'Until an administrator unlocks the account' }
                return ('{0}  ({1} minutes)' -f (Format-Hours $n), [long]$n)
            }
            '^(ResetLockoutCount|LockoutObservationWindow)$' {
                if ($never) { return 'Never resets automatically' }
                if ($n -le 0) { return '0 minutes' }
                return ('{0}  ({1} minutes)' -f (Format-Hours $n), [long]$n)
            }
            '^LockoutBadCount$' {
                if ($never) { return $raw }
                if ($n -le 0) { return '0 - account lockout is DISABLED' }
                return ('{0} failed attempts' -f [long]$n)
            }
            '^MaximumPasswordAge$' {
                if ($never -or $n -le 0) { return 'Passwords never expire' }
                return ('{0} days' -f [long]$n)
            }
            '^MinimumPasswordAge$' {
                if ($never) { return $raw }
                if ($n -le 0) { return '0 days - users may change their password immediately' }
                return ('{0} day{1}' -f [long]$n, $(if ([long]$n -eq 1) { '' } else { 's' }))
            }
            '^MinimumPasswordLength$' {
                if ($never) { return $raw }
                return ('{0} characters' -f [long]$n)
            }
            '^PasswordHistorySize$' {
                if ($never) { return $raw }
                return ('{0} passwords remembered' -f [long]$n)
            }
            '^(PasswordComplexity|ClearTextPassword|RequireLogonToChangePassword|ForceLogoffWhenHourExpire)$' {
                return $(if ($n -eq 1) { 'Enabled' } else { 'Disabled' })
            }
            '^MaxTicketAge$'  { if ($never) { return $raw }; return ('{0} hours' -f [long]$n) }
            '^MaxRenewAge$'   { if ($never) { return $raw }; return ('{0} days' -f [long]$n) }
            '^MaxServiceAge$' { if ($never) { return $raw }; return ('{0} minutes  ({1})' -f [long]$n, (Format-Hours $n)) }
            '^MaxClockSkew$'  { if ($never) { return $raw }; return ('{0} minutes' -f [long]$n) }
            default           { return $raw }
        }
    }
    catch { return $raw }
}

function Convert-AuditValue {
    param($Value)
    switch ("$Value") {
        '0'       { 'No auditing' }
        '1'       { 'Success' }
        '2'       { 'Failure' }
        '3'       { 'Success, Failure' }
        default   { "$Value" }
    }
}

# ---------------------------------------------------------- control map ----
# Default control references used by the committee review. EDIT THESE to match
# your institution's own control set / house citations.
#   FFIEC = IT Examination Handbook, Information Security booklet (current)
#   CSF   = NIST Cybersecurity Framework 2.0 category, as a cross-reference for
#           institutions aligned to the CRI Profile or to CSF directly
$script:ControlMap = @{
    'pwd'        = 'FFIEC IS II.C.7 User Security Controls; II.C.15 Logical Security | NIST CSF 2.0 PR.AA | CRI Profile PR.AA | CIS Controls v8 5.2, 6.3'
    'lockout'    = 'FFIEC IS II.C.7 User Security Controls | NIST CSF 2.0 PR.AA | CRI Profile PR.AA | CIS Controls v8 6.3; CIS Benchmark - Account Lockout Policy'
    'audit'      = 'FFIEC IS II.C Risk Mitigation (logging and monitoring); Audit booklet | NIST CSF 2.0 DE.CM, PR.PS | CRI Profile DE.CM, PR.PS | CIS Controls v8 8.2, 8.5, 8.11'
    'inactivity' = 'FFIEC IS II.C.7 User Security Controls; II.C.15 Logical Security | NIST CSF 2.0 PR.AA | CRI Profile PR.AA, PR.PS | CIS Controls v8 4.3'
    'usb'        = 'FFIEC IS II.C.13 Control of Information | NIST CSF 2.0 PR.DS, PR.PS | CRI Profile PR.DS, PR.PS | CIS Controls v8 3.6, 10.3'
    'banner'     = 'FFIEC IS II.C.15 Logical Security | NIST CSF 2.0 PR.AT, GV.PO | CRI Profile PR.AT, PR.PS | CIS Controls v8 4.1; CIS Benchmark - Interactive logon message'
    'privileged' = 'FFIEC IS II.C.7 User Security Controls (least privilege, access rights administration) | NIST CSF 2.0 PR.AA | CRI Profile PR.AA | CIS Controls v8 5.4, 6.8'
    'stale'      = 'FFIEC IS II.C.7 User Security Controls (provisioning and deprovisioning) | NIST CSF 2.0 PR.AA, ID.AM | CRI Profile PR.AA, ID.AM | CIS Controls v8 5.1, 5.3'
    'logon'      = 'FFIEC IS II.C.7 User Security Controls; II.C.15 Logical Security | NIST CSF 2.0 PR.AA | CRI Profile PR.AA | CIS Controls v8 6.1, 6.2'
    'service'    = 'FFIEC IS II.C.7 User Security Controls (authentication, least privilege) | NIST CSF 2.0 PR.AA | CRI Profile PR.AA | CIS Controls v8 5.1, 5.4'
    'gpo'        = 'FFIEC IS II.C.2 Technology Design; Architecture, Infrastructure and Operations booklet | NIST CSF 2.0 PR.PS | CRI Profile PR.PS | CIS Controls v8 4.1, 4.2'
    'structure'  = 'FFIEC IS II.C.5 Inventory and Classification of Assets; II.C.7 User Security Controls; II.C.9 Network Controls | NIST CSF 2.0 ID.AM, PR.AA | CRI Profile ID.AM, PR.AA | CIS Controls v8 1.1, 5.1, 12.2'
}

# ------------------------------------------------------- recommendations ----
# The recommended action printed under each open item in the committee review.
# One entry per kind of finding - edit the wording here to match your own
# standards and every report picks it up. Keep each one to what management
# should actually do; the finding above it already says what is wrong.
$script:Recommendations = @{

    # ---- a whole control area has no applying GPO
    'pwd'        = 'Create a password policy in a GPO linked at the domain root: minimum length of at least 14 characters, complexity enabled, a password history of 24, and a maximum age that matches the institution''s password policy. Apply a stricter fine-grained password policy (PSO) to administrative accounts.'
    'lockout'    = 'Create an account lockout policy in a GPO linked at the domain root: lock the account after 5 invalid attempts, for 60 minutes, and reset the failed-attempt counter after 15 minutes. During that hour only an administrator can unlock the account, so route unlock requests through the help desk where each one is verified and ticketed. If the institution requires an administrator to unlock every lockout, set the lockout duration to 0 (locked until an administrator unlocks it) instead.'
    'audit'      = 'Create an audit policy GPO that enables advanced audit policy for logon events, account logon, account management, security group management, policy change and privilege use (success and failure), linked to domain controllers and servers. Size the Security event log so it holds at least the retention period your log review procedure requires, and forward it to the SIEM.'
    'inactivity' = 'Implement a policy that automatically locks a workstation after 15 to 30 minutes of inactivity: set "Interactive logon: Machine inactivity limit" to 900-1800 seconds and require a password on resume from the screen saver. Apply matching idle-session limits to Remote Desktop sessions.'
    'usb'        = 'Create a policy that denies read and write access to removable storage (All Removable Storage classes: Deny all access) on workstations and servers. Grant exceptions through a named security group that is approved and reviewed, rather than by unlinking or disabling the policy.'
    'banner'     = 'Create a logon banner policy that sets both "Interactive logon: Message title" and "Message text for users attempting to log on", linked so it applies to every domain-joined workstation and server. Have the wording approved by management and legal counsel.'

    # ---- specific conditions
    'pwd-profile'      = 'Raise the minimum password length to 14 characters for users and administrators alike, then pick ONE expiry profile and apply it consistently. Examiner profile: a maximum password age of 365 days or less, which keeps a defined expiry on the books while dropping the 60 and 90 day cycles that push users into predictable patterns. NIST profile (SP 800-63B): no expiry at all - a maximum password age of 0 - on the basis that forced rotation produces weaker passwords. NIST allows that only with compensating controls, and an examiner will ask for them: screen new passwords against a list of known-compromised passwords, force a change on any evidence of compromise, and require multi-factor authentication. Set administrators through a fine-grained password policy so their standard does not drift from the domain''s, and make the institution''s written password policy say the same thing as the directory.'
    'banner-partial'   = 'Set the missing value. Windows only displays the banner when both the message title and the message text are configured.'
    'lockout-disabled' = 'Create a lockout policy that locks the account after 5 invalid attempts for 60 minutes, with the failed-attempt counter resetting after 15 minutes. During that hour only an administrator can unlock it, so unlock requests go through the help desk and are ticketed. If every lockout must be released by an administrator, set the duration to 0 (locked until unlocked). A threshold of 0 - the current setting - means an attacker can guess passwords indefinitely.'
    'priv-disabled'    = 'Review the administrative accounts. Remove every disabled account from Domain Admins, Enterprise Admins, Schema Admins and Administrators, and make removal from privileged groups a step in the deprovisioning checklist.'
    'priv-stale'       = 'Review the administrative accounts. Confirm each unused privileged account is still needed; disable or delete those that are not, and document the owner and business need for any that remain.'
    'priv-pne'         = 'A password that never expires meets the standard when multi-factor authentication protects the account. For each account listed, either confirm MFA is enforced for it and record that in the MFA attestation block at the top of the script, or apply a fine-grained password policy with a maximum password age of 365 days or longer. Move service accounts to group Managed Service Accounts (gMSA) where the application supports it; where it does not, document the exception and rotate the password on a defined schedule.'
    'stale-users'      = 'Review each account with the account owner or their manager. Disable accounts that are no longer needed and delete them after the retention period in the deprovisioning procedure.'
    'stale-computers'  = 'Confirm each computer has been retired or replaced, then disable and remove the account. Reconcile against the hardware asset inventory.'
    'svc-interactive'  = 'Restrict these accounts, or convert them to managed service accounts. To restrict: put the service accounts in a security group and add that group to "Deny log on locally" and "Deny log on through Remote Desktop Services" in a GPO linked where they could otherwise sign in - leaving "Log on as a service" and "Log on as a batch job" in place, because services and scheduled tasks need those and removing them stops the application. To convert: a group Managed Service Account (gMSA) has its password owned by Active Directory, which generates it at 240 random characters and ROTATES IT AUTOMATICALLY every 30 days by default, releasing it only to the hosts you authorise. Nobody ever knows the password, it cannot be typed at a logon prompt, and it never needs manual rotation - which also removes the password-never-expires exception. The domain needs a KDS root key and the application must support gMSA (SQL Server, IIS application pools and scheduled tasks do; many third-party applications do not). Where neither is possible, document the exception and rotate the password on a defined schedule. The change request carries the full service account standard so the remaining controls can be applied in the same change.'
    'svc-nopolicy'     = 'Create a GPO that denies interactive logon to service and administrative accounts: add the relevant security groups to "Deny log on locally" and "Deny log on through Remote Desktop Services", linked to the workstation and server OUs. Without it the Windows defaults apply and any enabled account can sign in at a console wherever it has access. Apply the rest of the service account standard in the change request at the same time.'
    'unlinked'         = 'Review each unlinked GPO. Delete those that are obsolete; for any kept deliberately, record why in the GPO description.'

    # ---- domain structure: connected domains and what a comparison found
    'structure-unscanned'       = 'Run this same report in each connected domain and bring it to the committee alongside this one. Group Policy, password policy and privileged groups are set separately in every domain, so a review of one says nothing about the others. Until each has been reviewed, treat the connected domain as an unreviewed route into this one.'
    'structure-dup-accounts'    = 'Decide which domain is the home for each person and retire the account in the other. Where both are required, record why, make sure the two passwords cannot be the same, and hold both domains to the stricter password and lockout policy. Disable the duplicate first, then delete it after the retention period in the deprovisioning procedure.'
    'structure-dup-computers'   = 'Confirm which domain each computer is really joined to - the more recent check-in - then disable and delete the leftover account in the other domain.'
    'structure-split-computers' = 'Decide which domain workstations belong in, document it, and move the workstations that are in the other one. A workstation takes its Group Policy, password rules and lockout rules from the domain it is joined to, so until they are in one domain the same controls have to be built, and reviewed, twice.'
    'structure-policy-mismatch' = 'Bring the weaker domain up to the stricter password and lockout policy, or document and approve the difference. Where a trust lets accounts from one domain reach the other, the trusted domain''s policy is the one protecting both.'
    'structure-foreign-priv'    = 'Remove accounts that belong to another domain from this domain''s privileged groups unless there is a documented need. Where one must stay, name its owner, include it in this domain''s access review, and confirm the other domain''s password and lockout policy is at least as strict as this one''s.'
    'structure-sidfilter'       = 'Turn SID filtering back on for the trust: "netdom trust <this domain> /domain:<other domain> /quarantine:yes" for an external trust, or "/enablesidhistory:no" for a forest trust. If a migration that depends on SID history is in progress, record its end date and turn filtering back on when it finishes.'
    'structure-indicators'      = 'Establish who owns each domain named, whether the organization''s staff or computers use it, and whether it should exist. Scan any that is in use and decommission any that is not.'
}

# --------------------------------------------------- recommended settings ----
# The exact settings printed in each open item's exhibit: the setting's name as
# it appears in the Group Policy editor, the value to set, and where it lives.
# 'Match' is how the report finds the CURRENT value among this domain's GPOs.
# Same keys as $script:Recommendations; edit the values to your own standard.
$script:GpoPathPwd     = 'Computer Configuration > Policies > Windows Settings > Security Settings > Account Policies > Password Policy'
$script:GpoPathLockout = 'Computer Configuration > Policies > Windows Settings > Security Settings > Account Policies > Account Lockout Policy'
$script:GpoPathSecOpt  = 'Computer Configuration > Policies > Windows Settings > Security Settings > Local Policies > Security Options'
$script:GpoPathAudit   = 'Computer Configuration > Policies > Windows Settings > Security Settings > Advanced Audit Policy Configuration > Audit Policies'
$script:GpoPathEvtLog  = 'Computer Configuration > Policies > Windows Settings > Security Settings > Event Log'
$script:GpoPathUsb     = 'Computer Configuration > Policies > Administrative Templates > System > Removable Storage Access'
$script:GpoPathSaver   = 'User Configuration > Policies > Administrative Templates > Control Panel > Personalization'
$script:GpoPathRds     = 'Computer Configuration > Policies > Administrative Templates > Windows Components > Remote Desktop Services > Remote Desktop Session Host > Session Time Limits'

# ------------------------------------------------- password strength bar ----
# The two profiles the report measures password policy against. Both want the
# same minimum length; they differ on expiry, and a domain can only satisfy one
# of them at a time, so the report reports against the examiner profile and
# offers the NIST profile as the alternative. Edit these to your own standard.
$script:PwdMinLength       = 14     # characters, both profiles
$script:PwdExaminerMaxAge  = 365    # days - examiner profile: expire at least this often
$script:PwdNistMaxAge      = 0      # days - NIST profile: 0 = passwords do not expire

function New-RecSetting { param([string]$Setting, [string]$Recommended, [string]$Path, [string]$Match)
    [pscustomobject]@{ Setting = $Setting; Recommended = $Recommended; Path = $Path; Match = $Match } }

$script:RecommendedSettings = @{
    'pwd' = @(
        (New-RecSetting 'Minimum password length'                                   '14 characters'                         $script:GpoPathPwd 'MinimumPasswordLength|Minimum password length')
        (New-RecSetting 'Password must meet complexity requirements'               'Enabled'                               $script:GpoPathPwd 'PasswordComplexity|complexity requirements')
        (New-RecSetting 'Enforce password history'                                 '24 passwords remembered'               $script:GpoPathPwd 'PasswordHistorySize|password history')
        (New-RecSetting 'Maximum password age'                                     'Examiner profile: 365 days or less. NIST profile: 0 (never expires), with breached-password screening and MFA in place' $script:GpoPathPwd 'MaximumPasswordAge|Maximum password age')
        (New-RecSetting 'Minimum password age'                                     '1 day'                                 $script:GpoPathPwd 'MinimumPasswordAge|Minimum password age')
        (New-RecSetting 'Store passwords using reversible encryption'              'Disabled'                              $script:GpoPathPwd 'ClearTextPassword|reversible encryption')
    )
    'lockout' = @(
        (New-RecSetting 'Account lockout threshold'                                '5 invalid logon attempts'              $script:GpoPathLockout 'LockoutBadCount|lockout threshold')
        (New-RecSetting 'Account lockout duration'                                 '60 minutes  (0 = locked until an administrator unlocks it)' $script:GpoPathLockout 'LockoutDuration|lockout duration')
        (New-RecSetting 'Reset account lockout counter after'                      '15 minutes'                            $script:GpoPathLockout 'ResetLockoutCount|Reset account lockout')
    )
    'inactivity' = @(
        (New-RecSetting 'Interactive logon: Machine inactivity limit'              '900 seconds (15 min) - no more than 1800 (30 min)' $script:GpoPathSecOpt 'InactivityTimeoutSecs|Machine inactivity limit')
        (New-RecSetting 'Screen saver timeout'                                     'Enabled - 900 seconds'                 $script:GpoPathSaver 'Screen saver timeout|ScreenSaveTimeOut')
        (New-RecSetting 'Password protect the screen saver'                        'Enabled'                               $script:GpoPathSaver 'Password protect the screen saver|ScreenSaverIsSecure')
        (New-RecSetting 'Set time limit for active but idle Remote Desktop Services sessions' 'Enabled - 15 minutes'       $script:GpoPathRds 'active but idle')
    )
    'audit' = @(
        (New-RecSetting 'Audit Credential Validation'                              'Success and Failure'                   $script:GpoPathAudit 'Credential Validation')
        (New-RecSetting 'Audit Logon'                                              'Success and Failure'                   $script:GpoPathAudit 'Audit Logon$|AuditLogonEvents|Audit Logon\b')
        (New-RecSetting 'Audit User Account Management'                            'Success and Failure'                   $script:GpoPathAudit 'User Account Management|AuditAccountManage')
        (New-RecSetting 'Audit Security Group Management'                          'Success and Failure'                   $script:GpoPathAudit 'Security Group Management')
        (New-RecSetting 'Audit Audit Policy Change'                                'Success and Failure'                   $script:GpoPathAudit 'Audit Policy Change|AuditPolicyChange')
        (New-RecSetting 'Audit Sensitive Privilege Use'                            'Success and Failure'                   $script:GpoPathAudit 'Sensitive Privilege Use|AuditPrivilegeUse')
        (New-RecSetting 'Maximum security log size'                                'At least 1,048,576 KB (1 GB), or enough to meet log retention' $script:GpoPathEvtLog 'Security.*MaximumLogSize|Security event log: Maximum log size|Maximum security log size')
        (New-RecSetting 'Audit: Force audit policy subcategory settings to override audit policy category settings' 'Enabled' $script:GpoPathSecOpt 'Force audit policy subcategory')
    )
    'usb' = @(
        (New-RecSetting 'All Removable Storage classes: Deny all access'           'Enabled'                               $script:GpoPathUsb 'All Removable Storage classes')
        (New-RecSetting 'Exceptions'                                               'A named, approved security group excluded through the GPO''s security filtering - reviewed with the access review' 'GPO > Delegation > Advanced (Deny "Apply group policy")' '^$')
    )
    'banner' = @(
        (New-RecSetting 'Interactive logon: Message title for users attempting to log on' 'AUTHORIZED USE NOTICE'          $script:GpoPathSecOpt 'title for users attempting|LegalNoticeCaption')
        (New-RecSetting 'Interactive logon: Message text for users attempting to log on'  '(see the recommended wording below)' $script:GpoPathSecOpt 'text for users attempting|LegalNoticeText')
    )
}
$script:RecommendedSettings['lockout-disabled'] = $script:RecommendedSettings['lockout']
$script:RecommendedSettings['banner-partial']   = $script:RecommendedSettings['banner']

# ------------------------------------------------- security baseline -------
# The AD security baseline: Active Directory hardening checks anchored on
# NIST CSF 2.0 and the CRI Profile, with the setting-level expectation taken
# from NIST SP 800-53 Rev 5 and NIST SP 800-63B. Each check also carries the
# FFIEC and CIS Controls v8 reference. EDIT the thresholds below to match the
# institution's own standard; every report picks them up.

# Passwords. Current NIST guidance (SP 800-63B) is long passwords and no forced
# periodic change. A maximum password age of BaselineMaxPwdAgeDays or longer is
# the standard; "never expires" meets it when MFA covers the account (below).
# A shorter maximum age is reported as informational, not as a shortfall.
$script:BaselineMinPwdLength      = 14     # domain minimum password length
$script:BaselineMinPwdLengthFloor = 8      # below this is a failure, not a warning
$script:BaselineAdminPwdLength    = 15     # minimum a PSO should enforce for administrators
$script:BaselineMaxPwdAgeDays     = 365    # 1 year or longer, up to never
$script:BaselinePwdHistory        = 24
$script:BaselineLockoutMax        = 10     # lockout threshold of 1 to this many attempts
$script:BaselineKrbtgtMaxDays     = 180    # change the krbtgt password at least this often
$script:BaselineBackupMaxDays     = 7      # newest Active Directory backup should be this recent
$script:BaselineLapsPassPct       = 100    # LAPS coverage of active Windows computers to pass
$script:BaselineLapsWarnPct       = 90     # ... and below this it is a failure

# MFA attestation. Multi-factor authentication usually lives outside Active
# Directory (Duo, Microsoft Entra ID, a VPN or RDP gateway), so the script
# cannot read it. Once management has confirmed MFA is enforced, record it
# here. The report labels everything that relies on it "management-attested".
$script:MfaAttestation = @{
    Attested   = $false                     # $true once management confirms MFA is enforced
    Groups     = @()                        # groups whose members MFA covers, e.g. @('Domain Users'). '*' = every account
    Accounts   = @()                        # individual accounts covered, by sAMAccountName
    Provider   = ''                         # e.g. 'Duo Security' or 'Microsoft Entra ID'
    Coverage   = ''                         # what it protects, e.g. 'Workstation logon, RDP, VPN and Microsoft 365'
    AttestedBy = ''                         # who confirmed it
    AttestedOn = ''                         # when, yyyy-MM-dd
}

# Reference strings shared by many checks
$script:BlFfiecUser = 'FFIEC IS II.C.7 User Security Controls'
$script:BlFfiecPriv = 'FFIEC IS II.C.7 User Security Controls (least privilege, access rights administration)'
$script:BlFfiecLog  = 'FFIEC IS II.C.15 Logical Security'
$script:BlFfiecDsgn = 'FFIEC IS II.C.2 Technology Design; Architecture, Infrastructure and Operations booklet'
$script:BlFfiecBcm  = 'FFIEC Business Continuity Management booklet'
$script:BlFfiecMon  = 'FFIEC IS II.C Risk Mitigation (logging and monitoring)'

# Where each Group Policy setting lives, for the change requests
$script:GpoPathSecOptDc = 'Computer Configuration > Policies > Windows Settings > Security Settings > Local Policies > Security Options (GPO linked to the Domain Controllers OU)'
$script:GpoPathSvcDc    = 'Computer Configuration > Policies > Windows Settings > Security Settings > System Services (GPO linked to the Domain Controllers OU)'

function New-BlCheck {
    param([string]$Id, [string]$Area, [string]$Title, [string]$Sev, [string]$Csf, [string]$Sp,
          [string]$Ffiec, [string]$Cis, [string]$Expected, [string]$Exec, [string]$Fix,
          [string]$Path = '', [string]$Linked = '')
    # Linked: the key(s) of an open item the report already raises for the same
    # condition, separated by '|'. When that item is raised, the check does not
    # raise a second one - it still counts in the score.
    [pscustomobject]@{
        Id = $Id; Area = $Area; Title = $Title; Sev = $Sev; Csf = $Csf; Sp = $Sp; Ffiec = $Ffiec
        Cis = $Cis; Expected = $Expected; Exec = $Exec; Fix = $Fix; Path = $Path; Linked = $Linked
    }
}

# The order the areas are shown in, with the NIST CSF 2.0 category each rolls up to
$script:BaselineAreas = @(
    [pscustomobject]@{ Name = 'Authentication and passwords'; Csf = 'PR.AA'; Plain = 'How people and services prove who they are' }
    [pscustomobject]@{ Name = 'Account hygiene';              Csf = 'PR.AA'; Plain = 'Accounts with weak or unsafe settings' }
    [pscustomobject]@{ Name = 'Privileged access';            Csf = 'PR.AA'; Plain = 'Who holds administrative control of the domain' }
    [pscustomobject]@{ Name = 'Directory configuration';      Csf = 'PR.PS'; Plain = 'How the directory itself is configured' }
    [pscustomobject]@{ Name = 'Domain controller hardening';  Csf = 'PR.PS'; Plain = 'Protections on the servers that run Active Directory' }
    [pscustomobject]@{ Name = 'Platform support';             Csf = 'PR.PS'; Plain = 'Operating systems that still receive security updates' }
    [pscustomobject]@{ Name = 'Resilience and monitoring';    Csf = 'PR.DS'; Plain = 'Recovering the directory and recording what happens in it' }
)

$script:BaselineChecks = @(

    # ---- authentication and passwords
    (New-BlCheck 'AD-01' 'Authentication and passwords' 'Minimum password length' 'Medium' 'PR.AA-01' 'IA-5(1)' $script:BlFfiecUser '5.2' `
        ('{0} characters or more' -f $script:BaselineMinPwdLength) `
        'Short passwords can be guessed or cracked quickly.' `
        ('Set "Minimum password length" to {0} or more in the GPO linked at the domain root (normally Default Domain Policy). NIST SP 800-63B favours length over complexity rules.' -f $script:BaselineMinPwdLength) `
        $script:GpoPathPwd 'pwd')
    (New-BlCheck 'AD-02' 'Authentication and passwords' 'Maximum password age' 'Medium' 'PR.AA-01' 'IA-5(1)' $script:BlFfiecUser '5.2' `
        ('{0} days or longer; never expires when MFA covers the accounts' -f $script:BaselineMaxPwdAgeDays) `
        'Passwords that never expire are acceptable only where multi-factor authentication protects the accounts.' `
        ('Either confirm that MFA covers user sign-in and record it in the MFA attestation block at the top of the script, or set "Maximum password age" to {0} days or longer. Current NIST guidance (SP 800-63B) is not to force frequent password changes; change a password when there is evidence it has been compromised.' -f $script:BaselineMaxPwdAgeDays) `
        $script:GpoPathPwd)
    (New-BlCheck 'AD-03' 'Authentication and passwords' 'Password history' 'Low' 'PR.AA-01' 'IA-5(1)' $script:BlFfiecUser '5.2' `
        ('{0} passwords remembered' -f $script:BaselinePwdHistory) `
        'Without a history, users can put back a password that was previously exposed.' `
        ('Set "Enforce password history" to {0} in the GPO linked at the domain root.' -f $script:BaselinePwdHistory) `
        $script:GpoPathPwd 'pwd')
    (New-BlCheck 'AD-04' 'Authentication and passwords' 'Account lockout threshold' 'High' 'PR.AA-03' 'AC-7' $script:BlFfiecUser '4.1' `
        ('Lock after 1 to {0} invalid attempts' -f $script:BaselineLockoutMax) `
        'Without lockout, an attacker can guess passwords without limit.' `
        $script:Recommendations['lockout'] `
        $script:GpoPathLockout 'lockout|lockout-disabled')
    (New-BlCheck 'AD-05' 'Authentication and passwords' 'Reversible password encryption' 'High' 'PR.AA-01' 'IA-5(1), SC-28' $script:BlFfiecUser '3.11' `
        'Disabled in the domain policy and on every account' `
        'Passwords stored with reversible encryption can be recovered in clear text by anyone who obtains a copy of the directory.' `
        'Disable "Store passwords using reversible encryption" in the domain password policy and clear "Store password using reversible encryption" on each account listed, then have those passwords changed. The old reversible copy is removed only when the password changes.' `
        $script:GpoPathPwd)
    (New-BlCheck 'AD-06' 'Authentication and passwords' 'Multi-factor authentication (management-attested)' 'High' 'PR.AA-03' 'IA-2(1), IA-2(2)' $script:BlFfiecUser '6.3, 6.4, 6.5' `
        'MFA enforced for administrators and remote access, attested by management' `
        'Multi-factor authentication is the control that makes a stolen password insufficient on its own.' `
        'Confirm with the MFA provider that MFA is enforced for every administrative account and all remote access, then record the attestation (provider, coverage, who confirmed it and when) in the MFA attestation block at the top of the script. Keep the provider''s enforcement report with the committee packet as evidence.')
    (New-BlCheck 'AD-07' 'Authentication and passwords' 'Stronger password policy for administrators' 'Medium' 'PR.AA-01' 'IA-5(1), AC-6(5)' $script:BlFfiecUser '5.2, 5.4' `
        ('A fine-grained password policy (PSO) of {0}+ characters covers every privileged account' -f $script:BaselineAdminPwdLength) `
        'Administrative passwords protect the whole domain and should be longer than ordinary ones.' `
        ('Create a password settings object (PSO) with a minimum length of {0} or more and apply it to Domain Admins, Enterprise Admins, Schema Admins and Administrators (or a group containing every administrative account).' -f $script:BaselineAdminPwdLength))

    # ---- account hygiene
    (New-BlCheck 'AD-08' 'Account hygiene' 'Accounts allowed a blank password' 'High' 'PR.AA-01' 'IA-5' $script:BlFfiecUser '5.2' `
        'No enabled account has "password not required" set' `
        'An account flagged "password not required" can be given an empty password, whatever the password policy says.' `
        'Clear the PASSWD_NOTREQD flag on each account listed (Set-ADUser <account> -PasswordNotRequired $false) and set a compliant password. Find out which provisioning process set the flag and correct it.')
    (New-BlCheck 'AD-09' 'Account hygiene' 'Kerberos pre-authentication' 'High' 'PR.AA-03' 'IA-2, IA-5' $script:BlFfiecUser '5.2' `
        'Pre-authentication required on every enabled account' `
        'Accounts without Kerberos pre-authentication let anyone request data that can be cracked offline to recover the password (AS-REP roasting).' `
        'Untick "Do not require Kerberos preauthentication" on each account listed. Confirm first with the owner that no legacy application depends on it.')
    (New-BlCheck 'AD-10' 'Account hygiene' 'DES-only Kerberos encryption' 'Medium' 'PR.DS-02' 'SC-13' $script:BlFfiecUser '3.10' `
        'No account is limited to DES encryption' `
        'DES encryption is obsolete and can be broken.' `
        'Untick "Use Kerberos DES encryption types for this account" on each account listed, then reset the password so AES keys are generated.')
    (New-BlCheck 'AD-11' 'Account hygiene' 'krbtgt password age' 'High' 'PR.AA-01' 'IA-5, SC-12' $script:BlFfiecUser '5.2' `
        ('Changed within the last {0} days' -f $script:BaselineKrbtgtMaxDays) `
        'The krbtgt password signs every Kerberos ticket. Whoever obtains it can forge access to anything in the domain (a "golden ticket") until it is changed twice.' `
        'Change the krbtgt password twice, at least 10 hours apart (longer than the maximum ticket lifetime), using Microsoft''s New-KrbtgtKeys script or the documented manual procedure. Schedule it at least every 180 days and after any suspected compromise or departure of a domain administrator.')
    (New-BlCheck 'AD-12' 'Account hygiene' 'Guest account' 'Medium' 'PR.AA-05' 'AC-2, CM-7' $script:BlFfiecUser '4.7' `
        'Disabled' `
        'An enabled Guest account allows sign-in without a known identity.' `
        'Disable the built-in Guest account.')
    (New-BlCheck 'AD-13' 'Account hygiene' 'Dormant enabled accounts' 'Medium' 'PR.AA-01' 'AC-2(3)' $script:BlFfiecUser '5.3' `
        'No enabled account unused beyond the stale threshold' `
        'Dormant accounts are unmonitored ways in.' `
        $script:Recommendations['stale-users'] '' 'stale-users')

    # ---- privileged access
    (New-BlCheck 'AD-14' 'Privileged access' 'Privileged accounts open to Kerberoasting' 'High' 'PR.AA-05' 'AC-6(5), IA-5' $script:BlFfiecPriv '5.4' `
        'No privileged account has a service principal name' `
        'A privileged account with a service principal name lets any domain user request a ticket that can be cracked offline to recover an administrator password.' `
        'Remove the service principal name from each account listed, or move the service to a separate, non-privileged account (preferably a gMSA). Where an SPN must stay, set a 25+ character password and allow AES only.')
    (New-BlCheck 'AD-15' 'Privileged access' 'Administrator credential protection' 'Medium' 'PR.AA-05' 'AC-6(5), IA-2' $script:BlFfiecPriv '5.4' `
        'Every enabled privileged account is in Protected Users or marked "sensitive and cannot be delegated"' `
        'Administrative credentials left unprotected can be cached or delegated to other servers, where they can be stolen.' `
        'Add administrative user accounts to the Protected Users group (test first: it blocks NTLM, DES/RC4 and delegation for those accounts), or at least tick "Account is sensitive and cannot be delegated". Do not add service accounts or computer accounts to Protected Users.')
    (New-BlCheck 'AD-16' 'Privileged access' 'Schema Admins membership' 'Medium' 'PR.AA-05' 'AC-6(5)' $script:BlFfiecPriv '5.4, 6.8' `
        'Empty except during an approved schema change' `
        'Schema Admins can change the structure of the whole forest and is only needed during schema updates.' `
        'Remove every member from Schema Admins. Add an account only for an approved schema change and remove it afterwards.')
    (New-BlCheck 'AD-17' 'Privileged access' 'Operator and DnsAdmins groups' 'Medium' 'PR.AA-05' 'AC-6, AC-6(5)' $script:BlFfiecPriv '5.4, 6.8' `
        'Account, Server, Print and Backup Operators and DnsAdmins are empty or hold only approved accounts' `
        'These built-in groups carry rights that lead to full control of a domain controller, and are often overlooked in access reviews.' `
        'Review each member listed. Remove those without an approved need and grant only the specific rights required. Include these groups in the periodic privileged access review.')
    (New-BlCheck 'AD-18' 'Privileged access' 'Former administrators still protected (adminCount)' 'Low' 'PR.AA-05' 'AC-2, AC-6' $script:BlFfiecPriv '5.4' `
        'No enabled account has adminCount = 1 without being in a protected group' `
        'Accounts that once held administrative rights keep locked-down permissions and are easy to overlook in reviews.' `
        'Confirm each account listed no longer needs privileged access, then clear adminCount (set it to 0) and re-enable permission inheritance on the account.')
    (New-BlCheck 'AD-19' 'Privileged access' 'SID history' 'Medium' 'PR.AA-05' 'AC-3, AC-6' $script:BlFfiecPriv '5.4' `
        'No account or group carries SID history' `
        'SID history left over from a migration can silently grant the rights of another account, including privileged ones.' `
        'Confirm the migration that added the SID history is complete, then remove sIDHistory from each object listed.')
    (New-BlCheck 'AD-20' 'Privileged access' 'Unconstrained delegation' 'High' 'PR.AA-05' 'AC-6' $script:BlFfiecPriv '5.4' `
        'Only domain controllers are trusted for unconstrained delegation' `
        'A server trusted for unconstrained delegation keeps the credentials of everyone who connects to it, including administrators; compromising it compromises them.' `
        'Change each account listed to constrained delegation to the specific services it needs ("Trust this computer for delegation to specified services only"), or remove delegation. Mark administrative accounts "sensitive and cannot be delegated".')
    (New-BlCheck 'AD-21' 'Privileged access' 'Directory replication rights (DCSync)' 'High' 'PR.AA-05' 'AC-3, AC-6(5)' $script:BlFfiecPriv '5.4, 6.8' `
        'Only domain controllers and administrators can replicate password data' `
        'Any account with "Replicating Directory Changes All" can extract every password hash in the domain without touching a domain controller.' `
        'Remove the replication permissions from each principal listed on the domain root object (Active Directory Users and Computers > domain > Properties > Security > Advanced). The Microsoft Entra Connect sync account legitimately holds them; confirm any such account is the current one and is protected as a privileged account.')
    (New-BlCheck 'AD-22' 'Privileged access' 'AdminSDHolder permissions' 'High' 'PR.AA-05' 'AC-3, AC-6' $script:BlFfiecPriv '5.4' `
        'Only SYSTEM, Domain Admins, Enterprise Admins and Administrators have control of AdminSDHolder' `
        'Permissions on AdminSDHolder are copied to every administrative account every hour, so an extra entry there is a persistent backdoor to all of them.' `
        'Remove each entry listed from the AdminSDHolder object (CN=AdminSDHolder,CN=System) and investigate how it was added.')
    (New-BlCheck 'AD-23' 'Privileged access' 'Who can edit Group Policy' 'Medium' 'PR.AA-05' 'CM-5, AC-6' $script:BlFfiecPriv '5.4, 4.1' `
        'Only Domain Admins, Enterprise Admins and SYSTEM can edit GPOs' `
        'Anyone who can edit a Group Policy Object can run code on every computer it applies to.' `
        'Remove edit rights from each principal listed (Group Policy Management > GPO > Delegation), or record the approved delegation and its owner.')
    (New-BlCheck 'AD-24' 'Privileged access' 'Disabled accounts in privileged groups' 'High' 'PR.AA-05' 'AC-2' $script:BlFfiecPriv '5.3' `
        'No disabled account remains in a privileged group' `
        'Disabled accounts in administrative groups regain full control the moment they are re-enabled.' `
        $script:Recommendations['priv-disabled'] '' 'priv-disabled')

    # ---- directory configuration
    (New-BlCheck 'AD-25' 'Directory configuration' 'Domain and forest functional level' 'Medium' 'PR.PS-01' 'CM-6' $script:BlFfiecDsgn '4.1' `
        'Windows Server 2016 or higher' `
        'Older functional levels hold back security features such as Protected Users protections, Kerberos armoring and authentication policies.' `
        'Once every domain controller runs Windows Server 2016 or later, raise the domain functional level and then the forest functional level to Windows Server 2016 (Active Directory Domains and Trusts). The change is one-way; take a backup first.')
    (New-BlCheck 'AD-26' 'Directory configuration' 'Who can join computers to the domain' 'Medium' 'PR.PS-01' 'CM-6, AC-2' $script:BlFfiecDsgn '4.1' `
        'ms-DS-MachineAccountQuota = 0' `
        'By default any user can add up to 10 computers to the domain, which several attacks rely on.' `
        'Set ms-DS-MachineAccountQuota to 0 on the domain object and delegate "Create computer objects" on the workstation OUs to the IT staff who join computers.')
    (New-BlCheck 'AD-27' 'Directory configuration' 'Pre-Windows 2000 Compatible Access' 'Medium' 'PR.AA-05' 'AC-3, CM-6' $script:BlFfiecLog '3.3' `
        'Does not contain Everyone or Anonymous Logon' `
        'Everyone or Anonymous Logon in this group lets unauthenticated users read user and group information.' `
        'Remove Everyone and Anonymous Logon from the Pre-Windows 2000 Compatible Access group. Test first with any legacy NAS or application that reads the directory anonymously.')
    (New-BlCheck 'AD-28' 'Directory configuration' 'Active Directory Recycle Bin' 'Low' 'PR.DS-11' 'CP-10' $script:BlFfiecBcm '11.1' `
        'Enabled' `
        'Without the Recycle Bin, a deleted account or OU cannot be restored with its group memberships intact.' `
        'Enable the Recycle Bin (Active Directory Administrative Center > domain > Enable Recycle Bin, or Enable-ADOptionalFeature). It requires the Windows Server 2008 R2 forest functional level and cannot be turned off.')
    (New-BlCheck 'AD-29' 'Directory configuration' 'Tombstone lifetime' 'Low' 'PR.DS-11' 'CP-10, CM-6' $script:BlFfiecBcm '11.1' `
        '180 days or more' `
        'The tombstone lifetime limits how old a usable Active Directory backup can be.' `
        'Set tombstoneLifetime to 180 on CN=Directory Service,CN=Windows NT,CN=Services in the configuration partition.')
    (New-BlCheck 'AD-30' 'Directory configuration' 'Trust SID filtering' 'High' 'PR.AA-05' 'AC-3, AC-20' $script:BlFfiecLog '6.8' `
        'Every external and forest trust filters SIDs' `
        'A trust without SID filtering lets the other domain claim the rights of accounts in this one, including Domain Admins.' `
        'Enable SID filtering on each trust listed (netdom trust <this domain> /domain:<other> /quarantine:yes for external trusts; /enablesidhistory:no for forest trusts). Remove trusts that are no longer needed.')
    (New-BlCheck 'AD-31' 'Directory configuration' 'Local administrator passwords (LAPS)' 'High' 'PR.AA-01' 'IA-5, AC-2' $script:BlFfiecUser '5.2, 4.7' `
        ('LAPS manages the local administrator password on {0}% of active Windows computers' -f $script:BaselineLapsPassPct) `
        'Where every computer shares a local administrator password, one stolen password opens them all.' `
        'Deploy Windows LAPS (built into current Windows) by GPO to every workstation and member server, and confirm each computer has written a password. Restrict who can read the passwords.')

    # ---- domain controller hardening
    (New-BlCheck 'AD-32' 'Domain controller hardening' 'SMB signing on domain controllers' 'High' 'PR.DS-02' 'SC-8, SC-23' $script:BlFfiecDsgn '3.10' `
        'Microsoft network server: Digitally sign communications (always) = Enabled' `
        'Without required SMB signing, connections to domain controllers can be intercepted and relayed.' `
        'Set "Microsoft network server: Digitally sign communications (always)" to Enabled in a GPO linked to the Domain Controllers OU (Default Domain Controllers Policy sets it by default).' `
        $script:GpoPathSecOptDc)
    (New-BlCheck 'AD-33' 'Domain controller hardening' 'LDAP signing' 'High' 'PR.DS-02' 'SC-8, SC-23' $script:BlFfiecDsgn '3.10' `
        'Domain controller: LDAP server signing requirements = Require signing' `
        'Unsigned LDAP lets an attacker on the network relay credentials to a domain controller and change the directory.' `
        'Set "Domain controller: LDAP server signing requirements" to "Require signing" in a GPO linked to the Domain Controllers OU. First check the Directory Service event log for event 2889, which lists clients still binding without signing.' `
        $script:GpoPathSecOptDc)
    (New-BlCheck 'AD-34' 'Domain controller hardening' 'LDAP channel binding' 'Medium' 'PR.DS-02' 'SC-8, SC-23' $script:BlFfiecDsgn '3.10' `
        'Domain controller: LDAP server channel binding token requirements = Always' `
        'Without channel binding, LDAPS connections can still be relayed.' `
        'Set "Domain controller: LDAP server channel binding token requirements" to "Always" in a GPO linked to the Domain Controllers OU, after checking event 3039 for clients that would fail.' `
        $script:GpoPathSecOptDc)
    (New-BlCheck 'AD-35' 'Domain controller hardening' 'NTLM authentication level' 'High' 'PR.AA-03' 'IA-5, SC-8' $script:BlFfiecDsgn '3.10' `
        'Network security: LAN Manager authentication level = Send NTLMv2 response only. Refuse LM & NTLM' `
        'LM and NTLMv1 responses can be cracked or relayed almost immediately.' `
        'Set "Network security: LAN Manager authentication level" to "Send NTLMv2 response only. Refuse LM & NTLM" in a GPO linked at the domain root. Audit NTLM use first if legacy devices (copiers, NAS) authenticate to the domain.' `
        $script:GpoPathSecOpt)
    (New-BlCheck 'AD-36' 'Domain controller hardening' 'LAN Manager hash storage' 'Medium' 'PR.DS-01' 'IA-5(1), SC-28' $script:BlFfiecDsgn '3.11' `
        'Network security: Do not store LAN Manager hash value on next password change = Enabled' `
        'LAN Manager hashes can be cracked in seconds.' `
        'Set "Network security: Do not store LAN Manager hash value on next password change" to Enabled in a GPO linked at the domain root.' `
        $script:GpoPathSecOpt)
    (New-BlCheck 'AD-37' 'Domain controller hardening' 'Print Spooler on domain controllers' 'High' 'PR.PS-01' 'CM-7' $script:BlFfiecDsgn '4.8' `
        'Print Spooler disabled on every domain controller' `
        'The Print Spooler on a domain controller can be used to force it to authenticate to an attacker (PrintNightmare and related attacks).' `
        'Set the Print Spooler service to Disabled in a GPO linked to the Domain Controllers OU. Domain controllers should not be print servers.' `
        $script:GpoPathSvcDc)
    (New-BlCheck 'AD-38' 'Domain controller hardening' 'Domain controller operating systems' 'High' 'PR.PS-02' 'SI-2, SA-22' $script:BlFfiecDsgn '2.2' `
        'Every domain controller runs a Windows Server version that receives security updates' `
        'A domain controller without security updates exposes the whole domain to known, published attacks.' `
        'Plan and schedule replacement of each domain controller listed with a supported Windows Server version, then demote the old one.')

    # ---- platform support
    (New-BlCheck 'AD-39' 'Platform support' 'Computers on unsupported Windows versions' 'High' 'PR.PS-02' 'SA-22, SI-2' $script:BlFfiecDsgn '2.2' `
        'No active computer runs a Windows version past end of support' `
        'Computers that no longer receive security updates cannot be patched against new attacks.' `
        'Replace or upgrade each computer listed. Where that is not possible yet, record the exception, enrol it in Extended Security Updates if available, and isolate it on the network.')

    # ---- resilience and monitoring
    (New-BlCheck 'AD-40' 'Resilience and monitoring' 'Active Directory backup' 'High' 'PR.DS-11' 'CP-9' $script:BlFfiecBcm '11.2' `
        ('A system-state backup of the directory within the last {0} days' -f $script:BaselineBackupMaxDays) `
        'Without a recent backup the directory cannot be recovered after ransomware or corruption.' `
        'Take a system-state backup of at least one domain controller per domain every day with a backup product that uses the Active Directory VSS writer, keep copies offline or immutable, and test a restore at least annually.')
    (New-BlCheck 'AD-41' 'Resilience and monitoring' 'Audit policy' 'High' 'DE.CM-03' 'AU-2, AU-12' $script:BlFfiecMon '8.2' `
        'An applying GPO configures audit policy' `
        'Without an audit policy there is no record of sign-ins, account changes or privilege use to investigate.' `
        $script:Recommendations['audit'] $script:GpoPathAudit 'audit')
)

# Recommended logon banner, offered when the domain has none configured.
# Deliberately generic so it can be used as a standard configuration anywhere.
$script:BannerTitle = 'AUTHORIZED USE NOTICE'
$script:BannerText = @'
This computer system is provided for authorized business use only.

By continuing, you acknowledge and agree to comply with the organization's Information Security, Acceptable Use, and Computer Use Policies.

Use of this system may be monitored, recorded, and reviewed by authorized personnel. Users should have no expectation of privacy when using organization-owned systems, networks, email, internet access, or other technology resources.

Unauthorized access or misuse of this system is prohibited and may result in disciplinary, civil, or criminal action.

By continuing to log on, you acknowledge and consent to these conditions.
'@

# Extension display name -> root container path shown in the report.
$script:ExtRootMap = @{
    'Security'                       = 'Policies\Windows Settings\Security Settings'
    'Audit Policy Configuration'     = 'Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration'
    'Public Key'                     = 'Policies\Windows Settings\Security Settings\Public Key Policies'
    'Windows Firewall'               = 'Policies\Windows Settings\Security Settings\Windows Defender Firewall with Advanced Security'
    'Wireless Group Policy'          = 'Policies\Windows Settings\Security Settings\Wireless Network (802.11) Policies'
    '802.3 Group Policy'             = 'Policies\Windows Settings\Security Settings\Wired Network (802.3) Policies'
    'Software Restriction'           = 'Policies\Windows Settings\Security Settings\Software Restriction Policies'
    'Application Control'            = 'Policies\Windows Settings\Security Settings\Application Control Policies (AppLocker)'
    'IP Security'                    = 'Policies\Windows Settings\Security Settings\IP Security Policies'
    'Scripts'                        = 'Policies\Windows Settings\Scripts'
    'Folder Redirection'             = 'Policies\Windows Settings\Folder Redirection'
    'Deployed Printer Connections'   = 'Policies\Windows Settings\Deployed Printers'
    'Software Installation'          = 'Policies\Software Settings\Software installation'
    'Internet Explorer Maintenance'  = 'Policies\Windows Settings\Internet Explorer Maintenance'
    'Central Access Policy'          = 'Policies\Windows Settings\Security Settings\File System\Central Access Policy'
    'Registry'                       = 'Preferences\Windows Settings\Registry'
    'Files'                          = 'Preferences\Windows Settings\Files'
    'Folders'                        = 'Preferences\Windows Settings\Folders'
    'Ini Files'                      = 'Preferences\Windows Settings\Ini Files'
    'Shortcuts'                      = 'Preferences\Windows Settings\Shortcuts'
    'Network Shares'                 = 'Preferences\Windows Settings\Network Shares'
    'Environment'                    = 'Preferences\Windows Settings\Environment'
    'Applications'                   = 'Preferences\Windows Settings\Applications'
    'Drive Maps'                     = 'Preferences\Windows Settings\Drive Maps'
    'Data Sources'                   = 'Preferences\Control Panel Settings\Data Sources'
    'Devices'                        = 'Preferences\Control Panel Settings\Devices'
    'Folder Options'                 = 'Preferences\Control Panel Settings\Folder Options'
    'Internet Settings'              = 'Preferences\Control Panel Settings\Internet Settings'
    'Local Users and Groups'         = 'Preferences\Control Panel Settings\Local Users and Groups'
    'Network Options'                = 'Preferences\Control Panel Settings\Network Options'
    'Power Options'                  = 'Preferences\Control Panel Settings\Power Options'
    'Printers'                       = 'Preferences\Control Panel Settings\Printers'
    'Regional Options'               = 'Preferences\Control Panel Settings\Regional Options'
    'Scheduled Tasks'                = 'Preferences\Control Panel Settings\Scheduled Tasks'
    'Services'                       = 'Preferences\Control Panel Settings\Services'
    'Start Menu'                     = 'Preferences\Control Panel Settings\Start Menu'
}

# ------------------------------------------------------- auditor focus ------
# Each area is matched (case-insensitively) against "<container> | <setting> | <value>"
# of every configured setting found in every GPO.
# ---------------------------------------------------- framework analysis ----
# Names printed in the Framework analysis view. The mapping itself lives on each
# baseline check (above) and in $script:ControlMap; these only label it. NIST
# texts are public domain. CIS Controls titles are cited for identification.
$script:FwCsfFunctions = [ordered]@{
    'GV' = @{ Name = 'Govern';   Note = 'Governance is evidenced mainly by board-approved policy, risk management and oversight records, not by a directory scan.' }
    'ID' = @{ Name = 'Identify'; Note = 'This report supplies the account and computer inventory. Risk assessment is evidenced separately.' }
    'PR' = @{ Name = 'Protect';  Note = 'The main focus of this report.' }
    'DE' = @{ Name = 'Detect';   Note = 'This report checks that audit logging is configured. Whether the logs are reviewed is evidenced by the log review procedure and SIEM records.' }
    'RS' = @{ Name = 'Respond';  Note = 'Not assessed by a directory scan. Evidenced by the incident response plan and its testing.' }
    'RC' = @{ Name = 'Recover';  Note = 'Not assessed by a directory scan. Evidenced by recovery plans and test results. Backup age is checked under Protect (PR.DS-11).' }
}
$script:FwCsfCategories = @{
    'GV.OC' = 'Organizational Context'; 'GV.RM' = 'Risk Management Strategy'; 'GV.RR' = 'Roles, Responsibilities, and Authorities'
    'GV.PO' = 'Policy'; 'GV.OV' = 'Oversight'; 'GV.SC' = 'Cybersecurity Supply Chain Risk Management'
    'ID.AM' = 'Asset Management'; 'ID.RA' = 'Risk Assessment'; 'ID.IM' = 'Improvement'
    'PR.AA' = 'Identity Management, Authentication, and Access Control'; 'PR.AT' = 'Awareness and Training'
    'PR.DS' = 'Data Security'; 'PR.PS' = 'Platform Security'; 'PR.IR' = 'Technology Infrastructure Resilience'
    'DE.CM' = 'Continuous Monitoring'; 'DE.AE' = 'Adverse Event Analysis'
    'RS.MA' = 'Incident Management'; 'RS.AN' = 'Incident Analysis'; 'RS.CO' = 'Incident Response Reporting and Communication'; 'RS.MI' = 'Incident Mitigation'
    'RC.RP' = 'Incident Recovery Plan Execution'; 'RC.CO' = 'Incident Recovery Communication'
}
$script:FwCsfSubcategories = @{
    'PR.AA-01' = 'Identities and credentials for authorized users, services, and hardware are managed by the organization'
    'PR.AA-02' = 'Identities are proofed and bound to credentials based on the context of interactions'
    'PR.AA-03' = 'Users, services, and hardware are authenticated'
    'PR.AA-04' = 'Identity assertions are protected, conveyed, and verified'
    'PR.AA-05' = 'Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties'
    'PR.AA-06' = 'Physical access to assets is managed, monitored, and enforced commensurate with risk'
    'PR.DS-01' = 'The confidentiality, integrity, and availability of data-at-rest are protected'
    'PR.DS-02' = 'The confidentiality, integrity, and availability of data-in-transit are protected'
    'PR.DS-10' = 'The confidentiality, integrity, and availability of data-in-use are protected'
    'PR.DS-11' = 'Backups of data are created, protected, maintained, and tested'
    'PR.PS-01' = 'Configuration management practices are established and applied'
    'PR.PS-02' = 'Software is maintained, replaced, and removed commensurate with risk'
    'PR.PS-03' = 'Hardware is maintained, replaced, and removed commensurate with risk'
    'PR.PS-04' = 'Log records are generated and made available for continuous monitoring'
    'DE.CM-01' = 'Networks and network services are monitored to find potentially adverse events'
    'DE.CM-03' = 'Personnel activity and technology usage are monitored to find potentially adverse events'
    'DE.CM-09' = 'Computing hardware and software, runtime environments, and their data are monitored to find potentially adverse events'
}
$script:FwSpFamilies = @{
    'AC' = 'Access Control'; 'AU' = 'Audit and Accountability'; 'CM' = 'Configuration Management'; 'CP' = 'Contingency Planning'
    'IA' = 'Identification and Authentication'; 'SA' = 'System and Services Acquisition'; 'SC' = 'System and Communications Protection'
    'SI' = 'System and Information Integrity'
}
$script:FwSpControls = @{
    'AC-2' = 'Account Management'; 'AC-3' = 'Access Enforcement'; 'AC-6' = 'Least Privilege'; 'AC-7' = 'Unsuccessful Logon Attempts'
    'AC-20' = 'Use of External Systems'; 'AU-2' = 'Event Logging'; 'AU-12' = 'Audit Record Generation'
    'CM-5' = 'Access Restrictions for Change'; 'CM-6' = 'Configuration Settings'; 'CM-7' = 'Least Functionality'
    'CP-9' = 'System Backup'; 'CP-10' = 'System Recovery and Reconstitution'
    'IA-2' = 'Identification and Authentication (Organizational Users)'; 'IA-5' = 'Authenticator Management'
    'SA-22' = 'Unsupported System Components'; 'SC-8' = 'Transmission Confidentiality and Integrity'
    'SC-12' = 'Cryptographic Key Establishment and Management'; 'SC-13' = 'Cryptographic Protection'; 'SC-23' = 'Session Authenticity'
    'SC-28' = 'Protection of Information at Rest'; 'SI-2' = 'Flaw Remediation'
}
$script:FwCisSafeguards = @{
    '2.2'  = 'Ensure authorized software is currently supported'
    '3.3'  = 'Configure data access control lists'
    '3.10' = 'Encrypt sensitive data in transit'
    '3.11' = 'Encrypt sensitive data at rest'
    '4.1'  = 'Establish and maintain a secure configuration process'
    '4.7'  = 'Manage default accounts on enterprise assets and software'
    '4.8'  = 'Uninstall or disable unnecessary services on enterprise assets and software'
    '5.2'  = 'Use unique passwords'
    '5.3'  = 'Disable dormant accounts'
    '5.4'  = 'Restrict administrator privileges to dedicated administrator accounts'
    '6.3'  = 'Require MFA for externally-exposed applications'
    '6.4'  = 'Require MFA for remote network access'
    '6.5'  = 'Require MFA for administrative access'
    '6.8'  = 'Define and maintain role-based access control'
    '8.2'  = 'Collect audit logs'
    '11.1' = 'Establish and maintain a data recovery process'
    '11.2' = 'Perform automated backups'
}
$script:FwFfiec = @{
    'FFIEC IS II.C.7 User Security Controls' = 'Information Security booklet: user access, authentication, least privilege and access rights administration'
    'FFIEC IS II.C.2 Technology Design'      = 'Information Security booklet: security built into the design of systems and networks'
    'FFIEC IS II.C.15 Logical Security'      = 'Information Security booklet: logical access controls on systems and data'
    'FFIEC IS II.C Risk Mitigation'          = 'Information Security booklet: controls that mitigate risk, including logging and monitoring'
    'FFIEC Architecture, Infrastructure and Operations booklet' = 'Secure configuration and operation of infrastructure'
    'FFIEC Business Continuity Management booklet'              = 'Backup, recovery and resilience of critical systems'
}

$script:FocusAreas = @(
    [pscustomobject]@{
        Key = 'pwd'; Letter = 'A'; Title = 'Password policy - users and administrators'
        Hint = 'Domain password policy comes from a GPO linked at the DOMAIN root. Separate rules for admins are normally fine-grained password policies (PSOs), listed underneath.'
        Pattern = 'Account Policies\\Password Policy|Minimum password|Maximum password|Enforce password history|Password must meet complexity|reversible encryption|Do not store LAN Manager hash|Prompt user to change password|MinimumPasswordAge|MaximumPasswordAge|MinimumPasswordLength|PasswordComplexity|PasswordHistorySize|ClearTextPassword'
    }
    [pscustomobject]@{
        Key = 'lockout'; Letter = 'B'; Title = 'Account lockout'
        Hint = 'Threshold, duration and reset counter. Also applied at the domain root.'
        Pattern = 'Account Lockout Policy|Machine account lockout threshold|LockoutBadCount|LockoutDuration|ResetLockoutCount|Account lockout'
    }
    [pscustomobject]@{
        Key = 'audit'; Letter = 'C'; Title = 'Audit policy and event logs'
        Hint = 'Basic audit policy, advanced audit subcategories, and event log size / retention.'
        Pattern = 'Local Policies\\Audit Policy|Advanced Audit Policy Configuration|Event Log|Audit:|Audit Credential|Audit Logon|Audit Account|Audit Policy Configuration|Force audit policy subcategory|unable to log security audits|MaximumLogSize|RetentionDays|AuditLog'
    }
    [pscustomobject]@{
        Key = 'inactivity'; Letter = 'D'; Title = 'Inactivity - screen lock and idle sessions'
        Hint = 'Machine inactivity limit, screen saver lock, and RDP / SMB idle session timeouts.'
        Pattern = 'Machine inactivity limit|InactivityTimeoutSecs|screen ?saver|ScreenSave|idle time required before suspending|time limit for active but idle|time limit for disconnected|Idle session limit|Set time limit for active|Lock Screen|Interactive logon: Machine inactivity'
    }
    [pscustomobject]@{
        Key = 'usb'; Letter = 'E'; Title = 'USB and removable storage restrictions'
        Hint = 'Removable Storage Access policies, device installation restrictions, and the USBSTOR service.'
        Pattern = 'Removable Storage|Removable Disk|USBSTOR|\bUSB\b|Device Installation|WPD Devices|CD and DVD: Deny|Floppy Drives: Deny|Tape Drives: Deny|Allowed to format and eject removable media|Restrict CD-ROM access|Restrict floppy access|Portable Operating System|Custom Classes: Deny'
    }
    [pscustomobject]@{
        Key = 'banner'; Letter = 'F'; Title = 'Logon banner - legal notice'
        Hint = 'Both the message TEXT and the message TITLE must be set, or no banner is displayed.'
        Pattern = 'Message text for users attempting to log on|Message title for users attempting to log on|legalnotice|Logon Banner|Interactive logon: Message'
    }
)

# key -> short label, used by the drift tables
$script:AreaTitle = @{}
foreach ($fa in $script:FocusAreas) { $script:AreaTitle[$fa.Key] = ('{0}. {1}' -f $fa.Letter, ($fa.Title -split ' - ')[0]) }

# ---------------------------------------------------- setting extractors ----

function Convert-AdmPolicy {
    param($PolicyNode, [string]$Side, [string]$RootPath)

    $category = Get-ChildText $PolicyNode 'Category'
    $name     = Get-ChildText $PolicyNode 'Name'
    $state    = Get-ChildText $PolicyNode 'State'
    if ($category) { $category = $category -replace '/', '\' }
    $container = if ($category) { "$RootPath\$category" } else { $RootPath }

    $valueTypes = @('EditText', 'DropDownList', 'Numeric', 'ListBox', 'CheckBox', 'Text', 'Boolean', 'MultiTextBox')
    $extras = @()

    foreach ($c in (Get-Elem $PolicyNode)) {
        if ($valueTypes -notcontains $c.LocalName) { continue }

        $subName = Get-ChildText $c 'Name'
        if (-not $subName) { $subName = $c.LocalName }
        $subName = $subName.TrimEnd(':', ' ')

        $valNode = Get-ChildNode $c 'Value'
        if (-not $valNode) { $valNode = Get-ChildNode $c 'State' }
        $v = $null
        if ($valNode) {
            $kids = @(Get-Elem $valNode)
            if ($kids.Count -gt 0) {
                $v = (($kids | ForEach-Object {
                    $gk = @(Get-Elem $_)
                    if ($gk.Count -gt 0) { (($gk | ForEach-Object { ([string]$_.InnerText).Trim() }) -join ' = ') }
                    else { ([string]$_.InnerText).Trim() }
                }) -join '; ')
            }
            else { $v = ([string]$valNode.InnerText).Trim() }
        }
        if ($null -eq $v -or $v -eq '') { $v = ([string]$c.InnerText).Trim() }
        $extras += ('{0}: {1}' -f $subName, $v)
    }

    $value = $state
    if ($extras.Count -gt 0) { $value = ($state + '  |  ' + ($extras -join '  |  ')) }
    return (New-Setting $Side $container $name $value)
}

function Convert-SecurityNode {
    param($Node, [string]$Side, [string]$RootPath, [System.Collections.ArrayList]$Out)

    $ln = $Node.LocalName
    $sub = $null
    $name = $null
    $value = $null

    switch ($ln) {

        'Account' {
            $mode = ''
            try { $mode = [string]$Node.GetAttribute('mode') } catch { $mode = '' }
            $sub = switch ($mode) {
                'Password' { 'Account Policies\Password Policy' }
                'Lockout'  { 'Account Policies\Account Lockout Policy' }
                'Kerberos' { 'Account Policies\Kerberos Policy' }
                default    { 'Account Policies' }
            }
            $name  = Get-ChildText $Node 'Name'
            $value = Get-ChildText $Node 'SettingNumber'
            if ($null -eq $value) { $value = Get-ChildText $Node 'SettingBoolean' }
            if ($null -eq $value) { $value = Get-ChildText $Node 'SettingString' }
            $value = Format-AccountPolicyValue -SettingName $name -Value $value
        }

        'EventAudit' {
            $sub   = 'Local Policies\Audit Policy'
            $name  = Get-ChildText $Node 'Name'
            $value = Convert-AuditValue (Get-ChildText $Node 'SettingValue')
        }

        'AuditSetting' {
            $target = Get-ChildText $Node 'PolicyTarget'
            $sub    = if ($target) { $target } else { 'System' }
            $name   = Get-ChildText $Node 'SubcategoryName'
            $value  = Convert-AuditValue (Get-ChildText $Node 'SettingValue')
        }

        'UserRightsAssignment' {
            $sub  = 'Local Policies\User Rights Assignment'
            $name = Get-ChildText $Node 'Name'
            $members = @(Get-Elem $Node | Where-Object { $_.LocalName -eq 'Member' } | ForEach-Object {
                $mn = Get-ChildText $_ 'Name'
                if (-not $mn) { $mn = ([string]$_.InnerText).Trim() }
                $mn
            })
            $value = if ($members.Count) { $members -join '; ' } else { '(no members defined)' }
        }

        'SecurityOptions' {
            $sub = 'Local Policies\Security Options'
            $disp = Get-ChildNode $Node 'Display'
            if ($disp) {
                $name = Get-ChildText $disp 'Name'
                $value = Get-ChildText $disp 'DisplayString'
                if ($null -eq $value) { $value = Get-ChildText $disp 'DisplayBoolean' }
                if ($null -eq $value) { $value = Get-ChildText $disp 'DisplayNumber' }
                if ($null -eq $value) {
                    $ds = Get-ChildNode $disp 'DisplayStrings'
                    if ($ds) { $value = ((Get-Elem $ds | ForEach-Object { ([string]$_.InnerText).Trim() }) -join '; ') }
                }
                if ($null -eq $value) {
                    $dl = Get-ChildNode $disp 'DisplayFields'
                    if ($dl) {
                        $value = ((Get-Elem $dl | ForEach-Object {
                            (('{0}: {1}' -f (Get-ChildText $_ 'Name'), (Get-ChildText $_ 'Value')))
                        }) -join '; ')
                    }
                }
            }
            if (-not $name) { $name = Get-ChildText $Node 'KeyName' }
            if ($null -eq $value) { $value = Get-ChildText $Node 'SettingString' }
            if ($null -eq $value) { $value = Get-ChildText $Node 'SettingNumber' }
            if ($null -eq $value) {
                $sn = Get-ChildNode $Node 'SettingStrings'
                if ($sn) { $value = ((Get-Elem $sn | ForEach-Object { ([string]$_.InnerText).Trim() }) -join '; ') }
            }
        }

        'RestrictedGroups' {
            $sub = 'Restricted Groups'
            $gn  = Get-ChildNode $Node 'GroupName'
            $name = if ($gn) { Get-ChildText $gn 'Name' } else { $null }
            $mem = @(Get-Elem $Node | Where-Object { $_.LocalName -eq 'Member' } | ForEach-Object { Get-ChildText $_ 'Name' })
            $memOf = @(Get-Elem $Node | Where-Object { $_.LocalName -eq 'Memberof' } | ForEach-Object { Get-ChildText $_ 'Name' })
            $bits = @()
            if ($mem.Count)   { $bits += ('Members: '   + ($mem   -join '; ')) }
            if ($memOf.Count) { $bits += ('Member of: ' + ($memOf -join '; ')) }
            $value = if ($bits.Count) { $bits -join '  |  ' } else { 'Members: (none)' }
        }

        'SystemServices' {
            $sub   = 'System Services'
            $name  = Get-ChildText $Node 'Name'
            $value = 'Startup mode: ' + (Get-ChildText $Node 'StartupMode')
        }

        'RegistrySetting' {
            $sub  = 'Registry'
            $name = Get-ChildText $Node 'KeyName'
            $vals = @(Get-Elem $Node | Where-Object { $_.LocalName -eq 'SettingString' -or $_.LocalName -eq 'SettingNumber' } |
                        ForEach-Object { ([string]$_.InnerText).Trim() })
            $value = if ($vals.Count) { $vals -join '; ' } else { '(permissions only)' }
        }

        'RegistryValue' {
            $sub  = 'Registry'
            $name = Get-ChildText $Node 'KeyName'
            $value = Get-ChildText $Node 'SettingString'
            if ($null -eq $value) { $value = Get-ChildText $Node 'SettingNumber' }
        }

        'File' {
            $sub  = 'File System'
            $name = Get-ChildText $Node 'Path'
            $value = 'Mode: ' + (Get-ChildText $Node 'PropagationMode')
        }

        { $_ -eq 'EventLog' -or $_ -eq 'LogSettings' } {
            $sub  = 'Event Log'
            $name = (Get-ChildText $Node 'Log') + ' - ' + (Get-ChildText $Node 'Name')
            $value = Get-ChildText $Node 'SettingNumber'
            if ($null -eq $value) { $value = Get-ChildText $Node 'SettingBoolean' }
            if ($null -eq $value) { $value = Get-ChildText $Node 'SettingString' }
        }

        default { return $false }
    }

    if (-not $name) { $name = $ln }
    if ($null -eq $value) { $value = '' }
    [void]$Out.Add((New-Setting $Side "$RootPath\$sub" $name $value))
    return $true
}

function Convert-GenericNode {
    param($Node, [string]$Side, [string]$Path, [int]$Depth, [System.Collections.ArrayList]$Out)

    if ($Depth -gt 12) { return }

    $children = @(Get-Elem $Node)
    $complex  = @($children | Where-Object { @(Get-Elem $_).Count -gt 0 })
    $simple   = @($children | Where-Object { @(Get-Elem $_).Count -eq 0 })
    $attrs    = Format-Attrs $Node

    $label = ''
    try { $label = [string]$Node.GetAttribute('name') } catch { $label = '' }
    if (-not $label) { $label = Get-ChildText $Node 'Name' }
    if (-not $label) {
        foreach ($alt in @('Command', 'Path', 'KeyName', 'DisplayName', 'SubcategoryName', 'Log', 'Location', 'Id')) {
            $v = Get-ChildText $Node $alt
            if ($v) { $label = $v; break }
        }
    }
    if (-not $label) { $label = $Node.LocalName }

    if ($simple.Count -gt 0 -or $attrs.Count -gt 0) {

        $parts = @()
        $parts += @($attrs | Where-Object { $_ -notlike 'name=*' })

        foreach ($s in $simple) {
            if ($s.LocalName -eq 'Name') { continue }
            $sa  = Format-Attrs $s
            $txt = ([string]$s.InnerText).Trim()
            $seg = $s.LocalName
            if ($sa.Count -gt 0) { $seg += ' (' + ($sa -join ', ') + ')' }
            if ($txt)            { $seg += ': ' + $txt }
            $parts += $seg
        }

        $parts = @($parts | Where-Object { $_ -and $_.Trim() })

        if ($parts.Count -eq 0 -and $complex.Count -gt 0) {
            # pure grouping node - do not emit a row, just descend
        }
        else {
            [void]$Out.Add((New-Setting $Side $Path $label (($parts -join '  |  '))))
        }

        foreach ($c in $complex) { Convert-GenericNode $c $Side "$Path\$label" ($Depth + 1) $Out }
    }
    else {
        foreach ($c in $children) { Convert-GenericNode $c $Side $Path ($Depth + 1) $Out }
    }
}

function Get-GpoSettings {
    param($Xml, [string]$Side)

    $out = New-Object System.Collections.ArrayList
    $root = Get-Elem $Xml.DocumentElement | Where-Object { $_.LocalName -eq $Side } | Select-Object -First 1
    if (-not $root) { return @() }

    foreach ($ed in (Get-Elem $root | Where-Object { $_.LocalName -eq 'ExtensionData' })) {

        $extName = Get-ChildText $ed 'Name'
        if (-not $extName) { $extName = 'Unknown extension' }

        $ext = Get-ChildNode $ed 'Extension'
        if (-not $ext) { continue }

        $children = @(Get-Elem $ext)
        if ($children.Count -eq 0) { continue }

        $isAdm = @($children | Where-Object { $_.LocalName -eq 'Policy' -and (Get-ChildText $_ 'Category') }).Count -gt 0

        if ($isAdm) { $rootPath = 'Policies\Administrative Templates' }
        elseif ($script:ExtRootMap.ContainsKey($extName)) { $rootPath = $script:ExtRootMap[$extName] }
        else { $rootPath = $extName }

        $isSecurity = ($extName -eq 'Security' -or $extName -eq 'Audit Policy Configuration')

        foreach ($c in $children) {

            if ($isAdm -and $c.LocalName -eq 'Policy') {
                [void]$out.Add((Convert-AdmPolicy $c $Side $rootPath))
                continue
            }

            if ($isSecurity) {
                $handled = Convert-SecurityNode $c $Side $rootPath $out
                if ($handled) { continue }
                Convert-GenericNode $c $Side ("$rootPath\" + $c.LocalName) 0 $out
                continue
            }

            Convert-GenericNode $c $Side $rootPath 0 $out
        }
    }

    return $out.ToArray()
}

# --------------------------------------------------------- scope extractor --

function Get-GpoScope {
    param($Gpo, $Xml, [hashtable]$GpParams)

    $links = @()
    foreach ($l in (Get-Elem $Xml.DocumentElement | Where-Object { $_.LocalName -eq 'LinksTo' })) {
        $links += [pscustomobject]@{
            SOMName  = (Get-ChildText $l 'SOMName')
            SOMPath  = (Get-ChildText $l 'SOMPath')
            Enabled  = (Get-ChildText $l 'Enabled')
            Enforced = (Get-ChildText $l 'NoOverride')
        }
    }

    $applyTo    = @()
    $denyApply  = @()
    $editors    = @()
    $applyDet   = @()   # same principals, with the type AD reports for them
    $denyDet    = @()
    try {
        $perms = Get-GPPermission -Guid $Gpo.Id -All @GpParams
        foreach ($p in $perms) {
            $trustee = $p.Trustee.Name
            if (-not $trustee) { $trustee = $p.Trustee.Sid.Value }

            $ttype = 'Principal'
            try {
                switch -Wildcard ("$($p.Trustee.SidType)") {
                    'User'            { $ttype = 'User' }
                    'Computer'        { $ttype = 'Computer' }
                    'Group'           { $ttype = 'Group' }
                    'WellKnownGroup'  { $ttype = 'Group' }
                    'LocalGroup'      { $ttype = 'Group' }
                    default           { $ttype = 'Principal' }
                }
            }
            catch { $ttype = 'Principal' }
            if ($trustee -like '*$') { $ttype = 'Computer' }

            switch -Wildcard ("$($p.Permission)") {
                'GpoApply' {
                    if ($p.Denied) {
                        $denyApply += $trustee
                        $denyDet   += [pscustomobject]@{ Name = $trustee; Type = $ttype }
                    }
                    else {
                        $applyTo  += $trustee
                        $applyDet += [pscustomobject]@{ Name = $trustee; Type = $ttype }
                    }
                }
                'GpoEdit*' { if (-not $p.Denied) { $editors += $trustee } }
            }
        }
    }
    catch {
        $applyTo = @('(could not read permissions: ' + $_.Exception.Message + ')')
    }

    $wmi = $null
    try { if ($Gpo.WmiFilter) { $wmi = $Gpo.WmiFilter.Name } } catch { $wmi = $null }

    [pscustomobject]@{
        Links          = $links
        ApplyTo        = $applyTo
        DenyApply      = $denyApply
        ApplyToDetail  = $applyDet
        DenyApplyDetail = $denyDet
        Editors      = ($editors | Select-Object -Unique)
        WmiFilter    = $wmi
        Status       = "$($Gpo.GpoStatus)"
        Owner        = "$($Gpo.Owner)"
        Created      = $Gpo.CreationTime
        Modified     = $Gpo.ModificationTime
        CompVersion  = ('AD {0} / SYSVOL {1}' -f $Gpo.Computer.DSVersion, $Gpo.Computer.SysvolVersion)
        UserVersion  = ('AD {0} / SYSVOL {1}' -f $Gpo.User.DSVersion,     $Gpo.User.SysvolVersion)
    }
}

# =============================================================== AD ACCESS ==
# Two ways in:
#   Module - the ActiveDirectory cmdlets, which require ADWS (TCP 9389)
#   LDAP   - System.DirectoryServices against TCP 389, which is what the
#            GroupPolicy module already uses, so it works whenever GPOs do
# $script:AdMode is set during the prerequisite check and everything below
# dispatches on it, so the rest of the script never cares which one is live.

function Get-LdapEscapedDn {
    param([string]$Dn)
    return ($Dn -replace '\\', '\5c' -replace '\(', '\28' -replace '\)', '\29' -replace '\*', '\2a')
}

function Get-LdapSidFilter {
    <#
      Builds the escaped-binary objectSid filter by hand rather than via
      System.Security.Principal.SecurityIdentifier, which is Windows-only.
      SID binary layout: revision(1) + subAuthorityCount(1) +
      identifierAuthority(6, big-endian) + subAuthorities(4 each, little-endian).
    #>
    param([string]$Sid)

    $parts = "$Sid".Split('-')
    if ($parts.Count -lt 3 -or $parts[0] -ne 'S') { throw "Not a SID: $Sid" }

    $rev  = [byte]$parts[1]
    $auth = [uint64]$parts[2]
    $subs = @()
    for ($i = 3; $i -lt $parts.Count; $i++) { $subs += [uint32]$parts[$i] }

    $bytes = New-Object System.Collections.Generic.List[byte]
    $bytes.Add($rev)
    $bytes.Add([byte]$subs.Count)
    for ($i = 5; $i -ge 0; $i--) { $bytes.Add([byte](($auth -shr (8 * $i)) -band 0xFF)) }
    foreach ($sa in $subs) {
        foreach ($b in [System.BitConverter]::GetBytes([uint32]$sa)) { $bytes.Add($b) }
    }

    return ('(objectSid=' + ((($bytes | ForEach-Object { '\{0:x2}' -f $_ }) -join '')) + ')')
}

function Invoke-LdapSearch {
    <# Returns raw SearchResult objects. Kept as its own function so it can be stubbed. #>
    param([string]$Root, [string]$Filter, [string[]]$Props, [string]$Scope = 'Subtree')

    $entry = New-Object System.DirectoryServices.DirectoryEntry($Root)
    $ds = New-Object System.DirectoryServices.DirectorySearcher($entry)
    $ds.Filter     = $Filter
    $ds.SizeLimit  = 0
    $ds.SearchScope = $Scope
    if ($Scope -ne 'Base') { $ds.PageSize = 1000 }
    foreach ($p in $Props) { [void]$ds.PropertiesToLoad.Add($p) }
    try   { return @($ds.FindAll()) }
    finally { $ds.Dispose(); $entry.Dispose() }
}

function Get-LdapVal {
    param($Result, [string]$Name)
    try {
        if ($Result.Properties.Contains($Name) -and @($Result.Properties[$Name]).Count -gt 0) {
            return $Result.Properties[$Name][0]
        }
    }
    catch { }
    return $null
}

function Get-LdapVals {
    <# Every value of a multi-valued attribute, as strings. #>
    param($Result, [string]$Name)
    $out = @()
    try {
        if ($Result.Properties.Contains($Name)) {
            foreach ($v in $Result.Properties[$Name]) { $out += [string]$v }
        }
    }
    catch { }
    return $out
}

function ConvertFrom-AdFileTime {
    <# AD stores these as 100-ns ticks since 1601. 0 and the max value both mean "never". #>
    param($Value)
    if ($null -eq $Value) { return $null }
    $l = 0L
    if (-not [int64]::TryParse("$Value", [ref]$l)) { return $null }
    if ($l -le 0 -or $l -ge 9223372036854775807) { return $null }
    try { return [datetime]::FromFileTime($l) } catch { return $null }
}

function ConvertFrom-AdInterval {
    <# msDS-* durations are stored as NEGATIVE 100-ns intervals. #>
    param($Value)
    if ($null -eq $Value) { return $null }
    $l = 0L
    if (-not [int64]::TryParse("$Value", [ref]$l)) { return $null }
    if ($l -eq 0) { return [timespan]::Zero }
    try { return [timespan]::FromTicks([math]::Abs($l)) } catch { return $null }
}

# ------------------------------------------------------------------ users --

$script:DirUserCache = $null
$script:DirCompCache = $null

function Get-DirUsers {
    <# Every user account, normalised to the shape the rest of the script expects. #>
    param([string]$Server)

    if ($null -ne $script:DirUserCache) { return $script:DirUserCache }

    $out = @()

    if ($script:AdMode -eq 'Module') {
        $adp = @{}
        if ($Server) { $adp['Server'] = $Server }
        $props = @('Enabled', 'LastLogonDate', 'PasswordLastSet', 'PasswordNeverExpires',
                   'whenCreated', 'Description', 'logonHours', 'LogonWorkstations', 'AccountExpirationDate',
                   'ServicePrincipalNames', 'userAccountControl', 'manager',
                   'msDS-SupportedEncryptionTypes', 'msDS-AllowedToDelegateTo', 'UserPrincipalName')
        $out = @(Get-ADUser -Filter * -Properties $props @adp)
    }
    elseif ($script:AdMode -eq 'LDAP') {
        $props = @('samaccountname', 'name', 'displayname', 'distinguishedname', 'useraccountcontrol',
                   'lastlogontimestamp', 'pwdlastset', 'accountexpires', 'whencreated', 'description',
                   'logonhours', 'userworkstations', 'serviceprincipalname', 'manager',
                   'msds-supportedencryptiontypes', 'msds-allowedtodelegateto', 'userprincipalname')
        $filter = '(&(objectCategory=person)(objectClass=user))'
        foreach ($r in (Invoke-LdapSearch -Root $script:LdapRoot -Filter $filter -Props $props)) {

            $uac = 0
            $uacRaw = Get-LdapVal $r 'useraccountcontrol'
            if ($null -ne $uacRaw) { [void][int]::TryParse("$uacRaw", [ref]$uac) }

            $nm = Get-LdapVal $r 'displayname'
            if (-not $nm) { $nm = Get-LdapVal $r 'name' }

            $out += [pscustomobject]@{
                Name                  = [string]$nm
                SamAccountName        = [string](Get-LdapVal $r 'samaccountname')
                DistinguishedName     = [string](Get-LdapVal $r 'distinguishedname')
                Enabled               = (($uac -band 0x2) -eq 0)          # ACCOUNTDISABLE
                PasswordNeverExpires  = (($uac -band 0x10000) -ne 0)      # DONT_EXPIRE_PASSWORD
                LastLogonDate         = (ConvertFrom-AdFileTime (Get-LdapVal $r 'lastlogontimestamp'))
                PasswordLastSet       = (ConvertFrom-AdFileTime (Get-LdapVal $r 'pwdlastset'))
                AccountExpirationDate = (ConvertFrom-AdFileTime (Get-LdapVal $r 'accountexpires'))
                whenCreated           = (Get-LdapVal $r 'whencreated')
                Description           = [string](Get-LdapVal $r 'description')
                logonHours            = (Get-LdapVal $r 'logonhours')
                LogonWorkstations     = [string](Get-LdapVal $r 'userworkstations')
                ServicePrincipalNames = @(Get-LdapVals $r 'serviceprincipalname')
                userAccountControl    = $uac
                manager               = [string](Get-LdapVal $r 'manager')
                'msDS-SupportedEncryptionTypes' = (Get-LdapVal $r 'msds-supportedencryptiontypes')
                'msDS-AllowedToDelegateTo'      = @(Get-LdapVals $r 'msds-allowedtodelegateto')
                UserPrincipalName     = [string](Get-LdapVal $r 'userprincipalname')
            }
        }
    }

    $script:DirUserCache = @($out)
    return $script:DirUserCache
}

function Get-DirComputers {
    param([string]$Server)

    if ($null -ne $script:DirCompCache) { return $script:DirCompCache }

    $out = @()

    if ($script:AdMode -eq 'Module') {
        $adp = @{}
        if ($Server) { $adp['Server'] = $Server }
        $props = @('Enabled', 'LastLogonDate', 'PasswordLastSet', 'OperatingSystem', 'whenCreated', 'Description', 'DNSHostName')
        $out = @(Get-ADComputer -Filter * -Properties $props @adp)
    }
    elseif ($script:AdMode -eq 'LDAP') {
        $props = @('name', 'distinguishedname', 'useraccountcontrol', 'lastlogontimestamp',
                   'pwdlastset', 'operatingsystem', 'whencreated', 'description', 'dnshostname')
        foreach ($r in (Invoke-LdapSearch -Root $script:LdapRoot -Filter '(objectCategory=computer)' -Props $props)) {

            $uac = 0
            $uacRaw = Get-LdapVal $r 'useraccountcontrol'
            if ($null -ne $uacRaw) { [void][int]::TryParse("$uacRaw", [ref]$uac) }

            $out += [pscustomobject]@{
                Name              = [string](Get-LdapVal $r 'name')
                DistinguishedName = [string](Get-LdapVal $r 'distinguishedname')
                Enabled           = (($uac -band 0x2) -eq 0)
                OperatingSystem   = [string](Get-LdapVal $r 'operatingsystem')
                LastLogonDate     = (ConvertFrom-AdFileTime (Get-LdapVal $r 'lastlogontimestamp'))
                PasswordLastSet   = (ConvertFrom-AdFileTime (Get-LdapVal $r 'pwdlastset'))
                whenCreated       = (Get-LdapVal $r 'whencreated')
                Description       = [string](Get-LdapVal $r 'description')
                DNSHostName       = [string](Get-LdapVal $r 'dnshostname')
            }
        }
    }

    $script:DirCompCache = @($out)
    return $script:DirCompCache
}

# ------------------------------------------------------- privileged groups --

function Get-LdapPrivilegedGroupReport {
    <# Same output shape as Get-PrivilegedGroupReport, built over LDAP. #>

    $targets = @(
        [pscustomobject]@{ Label = 'Administrators (built-in)'; Sid = 'S-1-5-32-544';          Root = $script:LdapRoot;     Scope = $script:LdapDomainName }
        [pscustomobject]@{ Label = 'Domain Admins';             Sid = "$($script:DomainSid)-512"; Root = $script:LdapRoot; Scope = $script:LdapDomainName }
        [pscustomobject]@{ Label = 'Enterprise Admins';         Sid = "$($script:RootSid)-519";   Root = $script:LdapRootRoot; Scope = "$($script:LdapRootName) (forest root)" }
        [pscustomobject]@{ Label = 'Schema Admins';             Sid = "$($script:RootSid)-518";   Root = $script:LdapRootRoot; Scope = "$($script:LdapRootName) (forest root)" }
    )

    $out = @()
    foreach ($t in $targets) {

        $entry = [pscustomobject]@{
            Label = $t.Label; Scope = $t.Scope; Group = $null
            Members = @(); Nested = @(); Error = $null
        }

        try {
            $g = @(Invoke-LdapSearch -Root $t.Root -Filter (Get-LdapSidFilter $t.Sid) -Props @('name', 'distinguishedname')) |
                    Select-Object -First 1
            if (-not $g) { throw "Group with SID $($t.Sid) not found." }

            $entry.Group = [string](Get-LdapVal $g 'name')
            $gDn = [string](Get-LdapVal $g 'distinguishedname')
            $esc = Get-LdapEscapedDn $gDn

            # direct members - a search avoids member-attribute range retrieval entirely
            $direct = @(Invoke-LdapSearch -Root $t.Root -Filter "(memberOf=$esc)" -Props @('samaccountname', 'distinguishedname', 'objectclass', 'name'))
            $directDns = @($direct | ForEach-Object { [string](Get-LdapVal $_ 'distinguishedname') })
            $entry.Nested = @($direct | Where-Object {
                                @($_.Properties['objectclass']) -contains 'group'
                            } | ForEach-Object { [string](Get-LdapVal $_ 'name') })

            # effective users, expanded through nesting (LDAP_MATCHING_RULE_IN_CHAIN)
            $chain = "(&(objectCategory=person)(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=$esc))"
            $all = @(Invoke-LdapSearch -Root $t.Root -Filter $chain `
                        -Props @('samaccountname', 'name', 'displayname', 'distinguishedname',
                                 'useraccountcontrol', 'lastlogontimestamp', 'pwdlastset'))

            $members = @()
            foreach ($m in $all) {
                $uac = 0
                $uacRaw = Get-LdapVal $m 'useraccountcontrol'
                if ($null -ne $uacRaw) { [void][int]::TryParse("$uacRaw", [ref]$uac) }

                $nm = Get-LdapVal $m 'displayname'
                if (-not $nm) { $nm = Get-LdapVal $m 'name' }

                $members += [pscustomobject]@{
                    Name            = [string]$nm
                    Sam             = [string](Get-LdapVal $m 'samaccountname')
                    Direct          = ($directDns -contains [string](Get-LdapVal $m 'distinguishedname'))
                    Enabled         = (($uac -band 0x2) -eq 0)
                    PwdNeverExpires = (($uac -band 0x10000) -ne 0)
                    PwdLastSet      = (ConvertFrom-AdFileTime (Get-LdapVal $m 'pwdlastset'))
                    LastLogon       = (ConvertFrom-AdFileTime (Get-LdapVal $m 'lastlogontimestamp'))
                }
            }
            $entry.Members = @($members | Sort-Object Name)
        }
        catch { $entry.Error = $_.Exception.Message }

        $out += $entry
    }
    return $out
}

# --------------------------------------------- fine-grained password policy --

function Get-LdapPsos {
    $container = "LDAP://CN=Password Settings Container,CN=System,$($script:DomainDn)"
    $props = @('name', 'msds-passwordsettingsprecedence', 'msds-minimumpasswordlength',
               'msds-passwordcomplexityenabled', 'msds-passwordhistorylength',
               'msds-maximumpasswordage', 'msds-minimumpasswordage', 'msds-lockoutthreshold',
               'msds-lockoutduration', 'msds-lockoutobservationwindow',
               'msds-passwordreversibleencryptionenabled', 'msds-psoappliesto')

    $out = @()
    foreach ($r in (Invoke-LdapSearch -Root $container -Filter '(objectClass=msDS-PasswordSettings)' -Props $props)) {
        $applies = @()
        try {
            if ($r.Properties.Contains('msds-psoappliesto')) {
                $applies = @($r.Properties['msds-psoappliesto'] | ForEach-Object { (("$_" -split ',', 2)[0] -replace '^CN=', '') })
            }
        }
        catch { }

        $out += [pscustomobject]@{
            Name         = [string](Get-LdapVal $r 'name')
            Precedence   = (Get-LdapVal $r 'msds-passwordsettingsprecedence')
            MinLength    = (Get-LdapVal $r 'msds-minimumpasswordlength')
            Complexity   = (Get-LdapVal $r 'msds-passwordcomplexityenabled')
            History      = (Get-LdapVal $r 'msds-passwordhistorylength')
            MaxAge       = (ConvertFrom-AdInterval (Get-LdapVal $r 'msds-maximumpasswordage'))
            MinAge       = (ConvertFrom-AdInterval (Get-LdapVal $r 'msds-minimumpasswordage'))
            LockThresh   = (Get-LdapVal $r 'msds-lockoutthreshold')
            LockDuration = (ConvertFrom-AdInterval (Get-LdapVal $r 'msds-lockoutduration'))
            LockWindow   = (ConvertFrom-AdInterval (Get-LdapVal $r 'msds-lockoutobservationwindow'))
            Reversible   = (Get-LdapVal $r 'msds-passwordreversibleencryptionenabled')
            AppliesTo    = ($applies -join ', ')
            AppliesToList = @($applies)
        }
    }
    return $out
}

# ------------------------------------------------------------ AD cleanup ----

function Get-Prop {
    param($Obj, [string]$PropName)
    if ($null -eq $Obj) { return $null }
    $pp = $Obj.PSObject.Properties[$PropName]
    if ($pp) { return $pp.Value }
    return $null
}

function Get-CleanupData {
    <#
      Disabled users, users with no logon in $UserDays, computers with no
      check-in in $ComputerDays. Accounts that have NEVER logged on are only
      listed once they are older than the same threshold, so freshly created
      accounts are not flagged.
    #>
    param([string]$Server, [int]$UserDays, [int]$ComputerDays)

    $now     = Get-Date
    $userCut = $now.AddDays(-$UserDays)
    $compCut = $now.AddDays(-$ComputerDays)

    $allUsers = @(Get-DirUsers -Server $Server)
    $allComps = @(Get-DirComputers -Server $Server)

    $disabled  = @()
    $staleU    = @()
    $unknownEn = 0
    $rosterU   = @()   # every user, compact - drift baseline
    $rosterC   = @()   # every computer, compact - drift baseline

    foreach ($u in $allUsers) {
        $ll = Get-Prop $u 'LastLogonDate'
        $wc = Get-Prop $u 'whenCreated'

        # tri-state: $true / $false / unknown. Only an explicit $false is disabled.
        $enRaw   = Get-Prop $u 'Enabled'
        $enKnown = ($null -ne $enRaw)
        $en      = if ($enKnown) { [bool]$enRaw } else { $true }
        if (-not $enKnown) { $unknownEn++ }

        $row = [pscustomobject]@{
            Name        = $u.Name
            Sam         = $u.SamAccountName
            OU          = ($u.DistinguishedName -split ',', 2)[1]
            Enabled     = $en
            LastLogon   = $ll
            DaysIdle    = $(if ($ll) { [int]($now - $ll).TotalDays } elseif ($wc) { [int]($now - $wc).TotalDays } else { $null })
            PwdLastSet  = (Get-Prop $u 'PasswordLastSet')
            PwdNever    = [bool](Get-Prop $u 'PasswordNeverExpires')
            Created     = $wc
            Description = (Get-Prop $u 'Description')
        }

        # compact roster row - this is what gets compared run to run
        $expU = Get-Prop $u 'AccountExpirationDate'
        $rosterU += [pscustomobject]@{
            s = [string]$u.SamAccountName
            n = [string]$u.Name
            e = $en
            p = $row.PwdNever
            x = $(if ($expU) { ([datetime]$expU).ToString('yyyy-MM-dd') } else { '' })
            o = [string]$row.OU
        }

        if ($enKnown -and -not $en) { $disabled += $row; continue }

        if ($ll) { if ($ll -lt $userCut) { $staleU += $row } }
        elseif ($wc -and $wc -lt $userCut) { $staleU += $row }
    }

    # Self-check: nothing but explicitly disabled accounts may sit on this list.
    $leaked = @($disabled | Where-Object { $_.Enabled -ne $false })
    if ($leaked.Count -gt 0) {
        Write-Warn ("Disabled-user list validation FAILED: {0} account(s) are not disabled - {1}" -f `
            $leaked.Count, (($leaked | ForEach-Object { $_.Sam }) -join ', '))
    }
    if ($unknownEn -gt 0) {
        Write-Warn ("{0} account(s) did not return an Enabled value and were treated as enabled, not disabled." -f $unknownEn)
    }

    $staleC = @()
    foreach ($c in $allComps) {
        $ll = Get-Prop $c 'LastLogonDate'
        $wc = Get-Prop $c 'whenCreated'

        $rosterC += [pscustomobject]@{
            s = [string]$c.Name
            n = [string](Get-Prop $c 'OperatingSystem')
            e = [bool](Get-Prop $c 'Enabled')
            o = [string](($c.DistinguishedName -split ',', 2)[1])
            l = $(if ($ll) { ([datetime]$ll).ToString('yyyy-MM-dd') } else { '' })
        }

        $stale = $false
        if ($ll) { $stale = ($ll -lt $compCut) }
        elseif ($wc) { $stale = ($wc -lt $compCut) }

        if (-not $stale) { continue }

        $staleC += [pscustomobject]@{
            Name        = $c.Name
            OU          = ($c.DistinguishedName -split ',', 2)[1]
            Enabled     = [bool](Get-Prop $c 'Enabled')
            OS          = (Get-Prop $c 'OperatingSystem')
            LastLogon   = $ll
            DaysIdle    = $(if ($ll) { [int]($now - $ll).TotalDays } elseif ($wc) { [int]($now - $wc).TotalDays } else { $null })
            PwdLastSet  = (Get-Prop $c 'PasswordLastSet')
            Created     = $wc
            Description = (Get-Prop $c 'Description')
        }
    }

    [pscustomobject]@{
        Checked          = $true
        DisabledVerified = ($leaked.Count -eq 0)
        UnknownEnabled   = $unknownEn
        TotalUsers       = $allUsers.Count
        TotalComputers   = $allComps.Count
        RosterUsers      = @($rosterU)
        RosterComputers  = @($rosterC)
        Disabled       = @($disabled | Sort-Object Name)
        StaleUsers     = @($staleU   | Sort-Object { $_.DaysIdle } -Descending)
        StaleComputers = @($staleC   | Sort-Object { $_.DaysIdle } -Descending)
    }
}


$script:DayNames = @('Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday')
$script:DayShort = @('Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat')

function ConvertFrom-LogonHours {
    <#
      logonHours is 21 bytes = 168 bits, one per hour of the week, in UTC.
      Bit 0 of byte 0 = Sunday 00:00-00:59 UTC, least-significant-bit first.
      Returns [bool[]] of 168 entries indexed (day * 24 + hour) in LOCAL time.
    #>
    param([byte[]]$Bytes, [int]$OffsetHours)

    $utc = [bool[]]::new(168)
    for ($i = 0; $i -lt 168; $i++) {
        $b = $Bytes[[int][math]::Floor($i / 8)]
        $utc[$i] = ((([int]$b -shr ($i % 8)) -band 1) -eq 1)
    }
    $local = [bool[]]::new(168)
    for ($i = 0; $i -lt 168; $i++) {
        $j = ((($i + $OffsetHours) % 168) + 168) % 168
        $local[$j] = $utc[$i]
    }
    return , $local
}

function Get-DayRangeText {
    param([bool[]]$Map, [int]$Day)
    $hours = @(0..23 | Where-Object { $Map[($Day * 24) + $_] })
    if ($hours.Count -eq 0)  { return 'None' }
    if ($hours.Count -eq 24) { return 'All day' }
    $ranges = @()
    $start = $hours[0]; $prev = $hours[0]
    foreach ($h in ($hours | Select-Object -Skip 1)) {
        if ($h -eq ($prev + 1)) { $prev = $h; continue }
        $ranges += ('{0:00}:00-{1:00}:00' -f $start, ($prev + 1))
        $start = $h; $prev = $h
    }
    $ranges += ('{0:00}:00-{1:00}:00' -f $start, ($prev + 1))
    return ($ranges -join ', ')
}

function Get-ScheduleSummary {
    param([bool[]]$Map)
    $perDay = @(0..6 | ForEach-Object { Get-DayRangeText -Map $Map -Day $_ })
    $parts = @()
    $i = 0
    while ($i -lt 7) {
        $j = $i
        while (($j + 1) -lt 7 -and $perDay[$j + 1] -eq $perDay[$i]) { $j++ }
        $label = if ($j -gt $i) { ('{0}-{1}' -f $script:DayShort[$i], $script:DayShort[$j]) } else { $script:DayShort[$i] }
        $parts += ('{0} {1}' -f $label, $perDay[$i])
        $i = $j + 1
    }
    return ($parts -join ' &middot; ')
}

function Get-LogonHoursBytes {
    <# The raw 21-byte logonHours value, or $null when the attribute is not set. #>
    param($User)
    $pp = $User.PSObject.Properties['logonHours']
    if (-not $pp -or -not $pp.Value) { return $null }
    $b = $null
    try { $b = [byte[]]$pp.Value } catch { return $null }
    if ($null -eq $b -or $b.Length -lt 21) { return $null }
    return , $b
}

function Test-LogonHoursDenyAll {
    <#
      True when logonHours is set and all 168 bits are 0. The domain controller
      then refuses every authentication by the account at any hour - interactive,
      Remote Desktop, network, service and scheduled task alike - so the account
      cannot be used while still showing as enabled. Some administrators apply
      this deliberately as a "no interactive logon" control.
    #>
    param($User)
    $b = Get-LogonHoursBytes $User
    if ($null -eq $b) { return $false }
    foreach ($x in $b) { if ($x -ne 0) { return $false } }
    return $true
}

function Get-UserLogonRestrictions {
    <#
      Every user account, with whatever limits it carries on WHEN it may sign
      in (logonHours), WHERE it may sign in from (logonWorkstations), and UNTIL
      when the account is valid (accountExpires).

      Returns both lists: .Rows is the accounts that carry at least one of the
      three (what the nav count, the CSV and the drift snapshot mean by a
      "restriction"), and .AllRows is every account scanned, so the report can
      also show who has NO restriction at all.
    #>
    param([string]$Server, [int]$OffsetHours)

    $users = @(Get-DirUsers -Server $Server)
    $rows  = @()
    $allOn = @()   # schedule saved, but every hour allowed - not a restriction

    foreach ($u in $users) {

        # --- when may this account sign in?
        $bytes = Get-LogonHoursBytes $u

        $map = $null
        $allowed = 168
        $scheduleSet = ($null -ne $bytes)
        if ($scheduleSet) {
            $m = ConvertFrom-LogonHours -Bytes $bytes -OffsetHours $OffsetHours
            $a = @($m | Where-Object { $_ }).Count
            if ($a -lt 168) { $map = $m; $allowed = $a }
        }

        # --- where from, and until when?
        $ws = ''
        $wp = $u.PSObject.Properties['LogonWorkstations']
        if ($wp -and $wp.Value) { $ws = [string]$wp.Value }

        $exp = $null
        $ep = $u.PSObject.Properties['AccountExpirationDate']
        if ($ep -and $ep.Value) { $exp = $ep.Value }

        # A schedule that allows all 168 hours is what AD stores when the Logon
        # Hours dialog is saved unchanged, or when a restriction is later cleared.
        # It is not a restriction, so it is listed separately - that lets the
        # report be reconciled with tools that print every populated logonHours.
        if ($scheduleSet -and $null -eq $map) {
            $allOn += [pscustomobject]@{
                Name      = $u.Name
                Sam       = $u.SamAccountName
                Enabled   = [bool]$u.Enabled
                OU        = ($u.DistinguishedName -split ',', 2)[1]
                LastLogon = (Get-Prop $u 'LastLogonDate')
            }
        }

        $rows += [pscustomobject]@{
            Name           = $u.Name
            Sam            = $u.SamAccountName
            Enabled        = [bool]$u.Enabled
            OU             = ($u.DistinguishedName -split ',', 2)[1]
            Map            = $map
            ScheduleSet    = $scheduleSet
            AllowedHours   = $allowed
            HourRestricted = ($null -ne $map)
            NeverAllowed   = (($null -ne $map) -and ($allowed -eq 0))
            Workstations   = $ws
            Expires        = $exp
            Restricted     = (($null -ne $map) -or [bool]$ws -or ($null -ne $exp))
            LastLogon      = (Get-Prop $u 'LastLogonDate')
            Summary        = $(if ($map) { Get-ScheduleSummary -Map $map } else { 'Any hour of any day' })
        }
    }

    $sorted = @($rows | Sort-Object Name)
    [pscustomobject]@{
        Total   = $users.Count
        Rows    = @($sorted | Where-Object { $_.Restricted })
        AllRows = $sorted
        AllHoursRows = @($allOn | Sort-Object Name)
    }
}

# ------------------------------------------------- privileged group report --

function Get-PrivilegedGroupReport {
    param([string]$Server)

    $adp = @{}
    if ($Server) { $adp['Server'] = $Server }

    $domain = Get-ADDomain @adp
    $forest = Get-ADForest @adp
    $rootSrv = $forest.RootDomain
    $rootDom = Get-ADDomain -Identity $forest.RootDomain -Server $forest.RootDomain

    $dsid = $domain.DomainSID.Value
    $rsid = $rootDom.DomainSID.Value
    $thisSrv = if ($Server) { $Server } else { $domain.DNSRoot }

    $targets = @(
        [pscustomobject]@{ Label = 'Administrators (built-in)'; Sid = 'S-1-5-32-544'; Srv = $thisSrv; Scope = $domain.DNSRoot }
        [pscustomobject]@{ Label = 'Domain Admins';             Sid = "$dsid-512";    Srv = $thisSrv; Scope = $domain.DNSRoot }
        [pscustomobject]@{ Label = 'Enterprise Admins';         Sid = "$rsid-519";    Srv = $rootSrv; Scope = "$rootSrv (forest root)" }
        [pscustomobject]@{ Label = 'Schema Admins';             Sid = "$rsid-518";    Srv = $rootSrv; Scope = "$rootSrv (forest root)" }
    )

    $out = @()
    foreach ($t in $targets) {

        $entry = [pscustomobject]@{
            Label   = $t.Label
            Scope   = $t.Scope
            Group   = $null
            Members = @()
            Nested  = @()
            Error   = $null
        }

        try {
            $grp = Get-ADGroup -Identity $t.Sid -Server $t.Srv -ErrorAction Stop
            $entry.Group = $grp.Name

            $direct = @()
            try { $direct = @(Get-ADGroupMember -Identity $grp -Server $t.Srv -ErrorAction Stop) } catch { }
            $directDns = @($direct | ForEach-Object { $_.distinguishedName })
            $entry.Nested = @($direct | Where-Object { $_.objectClass -eq 'group' } | ForEach-Object { $_.name })

            $all = @()
            try { $all = @(Get-ADGroupMember -Identity $grp -Recursive -Server $t.Srv -ErrorAction Stop) }
            catch { $all = @($direct | Where-Object { $_.objectClass -ne 'group' }) }

            $members = @()
            foreach ($m in ($all | Sort-Object name -Unique)) {
                $u = $null
                try {
                    $u = Get-ADUser -Identity $m.distinguishedName -Server $t.Srv `
                            -Properties Enabled, LastLogonDate, PasswordLastSet, PasswordNeverExpires, Description -ErrorAction Stop
                }
                catch { }

                $members += [pscustomobject]@{
                    Name            = $m.name
                    Sam             = $(if ($u) { $u.SamAccountName } else { $m.SamAccountName })
                    Direct          = ($directDns -contains $m.distinguishedName)
                    Enabled         = $(if ($u) { [bool]$u.Enabled } else { $null })
                    PwdNeverExpires = $(if ($u) { [bool]$u.PasswordNeverExpires } else { $null })
                    PwdLastSet      = $(if ($u) { $u.PasswordLastSet } else { $null })
                    LastLogon       = $(if ($u) { $u.LastLogonDate } else { $null })
                }
            }
            $entry.Members = $members
        }
        catch {
            $entry.Error = $_.Exception.Message
        }

        $out += $entry
    }
    return $out
}

# ------------------------------------------------------------------- setup --

Write-Host ''
Write-Host ("  {0}  " -f $script:Brand) -ForegroundColor Black -BackgroundColor White -NoNewline
Write-Host ("  {0}" -f $script:BrandUrl) -ForegroundColor DarkGray
Write-Host ("  {0} v{1}" -f $script:ScriptName, $script:ScriptVersion) -ForegroundColor DarkGray
if ($script:BrandTag) { Write-Host ("  {0}" -f $script:BrandTag) -ForegroundColor DarkGray }
if ($script:IsRebranded -and $script:ShowPoweredBy) { Write-Host '  Powered by AuditHat - https://audithat.com' -ForegroundColor DarkGray }
Write-Host ''
Write-Step 'Checking prerequisites'

if (-not (Get-Module -ListAvailable -Name GroupPolicy)) {
    throw "The GroupPolicy PowerShell module is not present. Install it with: Install-WindowsFeature GPMC   (server)  or  Add-WindowsCapability -Online -Name Rsat.GroupPolicy.Management.Tools~~~~0.0.1.0   (client)"
}
Import-Module GroupPolicy -ErrorAction Stop

if ($UtcOffsetHours -eq 9999) {
    $rawOffset = [System.TimeZoneInfo]::Local.GetUtcOffset([datetime]::Now).TotalHours
    $UtcOffsetHours = [int][math]::Round($rawOffset)
    $script:TzLabel = ('{0} (UTC{1}{2})' -f [System.TimeZoneInfo]::Local.Id, $(if ($UtcOffsetHours -ge 0) { '+' } else { '-' }), [math]::Abs($UtcOffsetHours))
}
else {
    $script:TzLabel = ('UTC{0}{1} (set with -UtcOffsetHours)' -f $(if ($UtcOffsetHours -ge 0) { '+' } else { '-' }), [math]::Abs($UtcOffsetHours))
}

# Two possible routes into AD. The ActiveDirectory module needs ADWS (TCP 9389),
# which is often stopped or blocked; LDAP (TCP 389) is what the GroupPolicy module
# already uses, so it works whenever the GPO half of this report works.
$script:AdMode = 'None'
$adError       = $null

function Initialize-LdapContext {
    param([string]$PreferredServer)
    try {
        $rootDse = New-Object System.DirectoryServices.DirectoryEntry('LDAP://RootDSE')
        $dn      = [string]$rootDse.Properties['defaultNamingContext'][0]
        $rootDn  = [string]$rootDse.Properties['rootDomainNamingContext'][0]
        if (-not $dn) { return $false }
        if (-not $rootDn) { $rootDn = $dn }

        $script:DomainDn     = $dn
        $script:LdapRoot     = if ($PreferredServer) { "LDAP://$PreferredServer/$dn" } else { "LDAP://$dn" }
        $script:LdapRootRoot = if ($PreferredServer -and ($rootDn -eq $dn)) { "LDAP://$PreferredServer/$rootDn" } else { "LDAP://$rootDn" }

        $dom = New-Object System.DirectoryServices.DirectoryEntry($script:LdapRoot)
        $script:DomainSid = (New-Object System.Security.Principal.SecurityIdentifier(([byte[]]$dom.Properties['objectSid'][0]), 0)).Value

        if ($rootDn -eq $dn) { $script:RootSid = $script:DomainSid }
        else {
            $rt = New-Object System.DirectoryServices.DirectoryEntry($script:LdapRootRoot)
            $script:RootSid = (New-Object System.Security.Principal.SecurityIdentifier(([byte[]]$rt.Properties['objectSid'][0]), 0)).Value
        }

        $script:LdapDomainName = ($dn     -replace 'DC=', '' -replace ',', '.')
        $script:LdapRootName   = ($rootDn -replace 'DC=', '' -replace ',', '.')
        return $true
    }
    catch {
        $script:LdapError = $_.Exception.Message
        return $false
    }
}

# --- route 1: the ActiveDirectory module over ADWS
if (Get-Module -ListAvailable -Name ActiveDirectory) {

    Import-Module ActiveDirectory -ErrorAction SilentlyContinue -WarningAction SilentlyContinue

    $candidates = @()
    if ($Server) { $candidates += $Server }
    $candidates += ''
    try { $candidates += ([System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()).PdcRoleOwner.Name } catch { }
    $candidates += $env:COMPUTERNAME

    foreach ($cand in ($candidates | Select-Object -Unique)) {
        try {
            if ($cand) { $null = Get-ADDomain -Server $cand -ErrorAction Stop }
            else       { $null = Get-ADDomain -ErrorAction Stop }
            $script:AdMode = 'Module'
            if ($cand -and -not $Server) { $Server = $cand }
            break
        }
        catch { $adError = $_.Exception.Message }
    }
}

# --- route 2: straight LDAP, no ADWS required
if ($script:AdMode -eq 'None') {
    if (Initialize-LdapContext -PreferredServer $Server) { $script:AdMode = 'LDAP' }
}

switch ($script:AdMode) {
    'Module' {
        if ($Server) { Write-Step "AD access   : ActiveDirectory module via $Server" }
        else         { Write-Step 'AD access   : ActiveDirectory module (ADWS)' }
    }
    'LDAP' {
        Write-Warn 'Active Directory Web Services (ADWS, TCP 9389) is not reachable - falling back to LDAP.'
        Write-Step ("AD access   : LDAP fallback on {0}" -f $script:LdapRoot)
        Write-Step '              All AD sections are still produced. To use the faster ActiveDirectory'
        Write-Step '              module instead, start the ADWS service on a DC (Get-Service ADWS).'
    }
    default {
        Write-Warn 'Could not reach Active Directory by either route:'
        Write-Warn '  - ActiveDirectory module / ADWS on TCP 9389'
        Write-Warn '  - LDAP on TCP 389'
        Write-Warn 'The GPO inventory is unaffected. Privileged groups, logon restrictions, fine-grained'
        Write-Warn 'password policies and the cleanup views will be marked NOT CHECKED.'
    }
}

$adAvailable = ($script:AdMode -ne 'None')

# why the AD-backed sections are missing, shown in the report itself
$script:AdSkipReason = ''
if (-not $adAvailable) {
    $script:AdSkipReason = 'Active Directory could not be reached from the machine that produced this report - neither Active Directory Web Services (ADWS, TCP 9389) nor LDAP (TCP 389) responded, so this section was not checked. Re-run from a domain-joined machine that can reach a domain controller, or pass -Server naming one.'
    if ($adError) { $script:AdSkipReason += ' Reported error: ' + $adError }
}

if (-not $Domain) {
    if ($env:USERDNSDOMAIN) { $Domain = $env:USERDNSDOMAIN }
    else { $Domain = (Get-CimInstance -ClassName Win32_ComputerSystem).Domain }
}
if (-not $Domain -or $Domain -eq 'WORKGROUP') { throw 'Could not determine a domain. Pass -Domain <fqdn>.' }

$gpParams = @{ Domain = $Domain }
if ($Server) { $gpParams['Server'] = $Server }

# Folders searched for an earlier snapshot. Before 3.18.0 the default output folder
# was C:\GPOReports; keep reading it so a client's history carries over.
$script:SnapshotRoots = @($OutputPath)
if (-not $PSBoundParameters.ContainsKey('OutputPath')) {
    $legacyOut = Join-Path $env:SystemDrive 'GPOReports'
    if (Test-Path -LiteralPath $legacyOut) { $script:SnapshotRoots += $legacyOut }
}

# AD-Report-<domain>-YYYYMMDD  - the folder and the HTML share the same name.
# A second run on the same day gets -HHmm appended so it never overwrites the first.
$script:ReportName = ('AD-Report-{0}-{1}' -f ($Domain -replace '[^\w\.\-]', '_'), (Get-Date -Format 'yyyyMMdd'))
$reportDir = Join-Path $OutputPath $script:ReportName
if (Test-Path -LiteralPath $reportDir) {
    $script:ReportName = ('{0}-{1}' -f $script:ReportName, (Get-Date -Format 'HHmm'))
    $reportDir = Join-Path $OutputPath $script:ReportName
}
$perGpoDir = Join-Path $reportDir 'PerGPO'

New-Item -ItemType Directory -Path $reportDir -Force | Out-Null
if (-not $SkipPerGpoHtml) { New-Item -ItemType Directory -Path $perGpoDir -Force | Out-Null }

Write-Step "Domain      : $Domain"
Write-Step "Output      : $reportDir"

Write-Step 'Enumerating GPOs'
$allGpos = @(Get-GPO -All @gpParams | Sort-Object DisplayName)

if ($Name) {
    $allGpos = @($allGpos | Where-Object {
        $g = $_
        ($Name | Where-Object { $g.DisplayName -like $_ }).Count -gt 0
    })
}

if ($allGpos.Count -eq 0) { throw 'No GPOs matched.' }
Write-Step ("Found {0} GPO(s)" -f $allGpos.Count)

# ------------------------------------------------------------ data gather --

$records      = New-Object System.Collections.ArrayList
$flatSettings = New-Object System.Collections.ArrayList
$flatScope    = New-Object System.Collections.ArrayList
$usedFiles    = @{}
$i = 0

foreach ($gpo in $allGpos) {

    $i++
    $pct = [int](($i / $allGpos.Count) * 100)
    Write-Progress -Activity 'Reading GPOs' -Status ("[{0}/{1}] {2}" -f $i, $allGpos.Count, $gpo.DisplayName) -PercentComplete $pct

    try {
        [xml]$xml = Get-GPOReport -Guid $gpo.Id -ReportType Xml @gpParams
    }
    catch {
        Write-Warn ("Could not read '{0}': {1}" -f $gpo.DisplayName, $_.Exception.Message)
        continue
    }

    try { $scope = Get-GpoScope -Gpo $gpo -Xml $xml -GpParams $gpParams }
    catch {
        Write-Warn ("Could not read scope for '{0}': {1}" -f $gpo.DisplayName, $_.Exception.Message)
        $scope = [pscustomobject]@{
            Links = @(); ApplyTo = @(); DenyApply = @(); Editors = @(); WmiFilter = $null
            ApplyToDetail = @(); DenyApplyDetail = @()
            Status = "$($gpo.GpoStatus)"; Owner = ''; Created = $null; Modified = $null
            CompVersion = ''; UserVersion = ''
        }
    }

    $compSet = @()
    $userSet = @()
    try { $compSet = @(Get-GpoSettings -Xml $xml -Side 'Computer') }
    catch { Write-Warn ("Could not parse Computer settings in '{0}': {1}" -f $gpo.DisplayName, $_.Exception.Message) }
    try { $userSet = @(Get-GpoSettings -Xml $xml -Side 'User') }
    catch { Write-Warn ("Could not parse User settings in '{0}': {1}" -f $gpo.DisplayName, $_.Exception.Message) }

    # per-GPO native GPMC HTML
    $htmlFile = $null
    if (-not $SkipPerGpoHtml) {
        $safe = ($gpo.DisplayName -replace '[\\/:*?"<>|]', '_').Trim()
        if ($safe.Length -gt 90) { $safe = $safe.Substring(0, 90) }
        if ($usedFiles.ContainsKey($safe.ToLower())) { $safe = "$safe`_$($gpo.Id.ToString().Substring(0,8))" }
        $usedFiles[$safe.ToLower()] = $true
        $htmlFile = "$safe.html"
        try {
            Get-GPOReport -Guid $gpo.Id -ReportType Html -Path (Join-Path $perGpoDir $htmlFile) @gpParams | Out-Null
        }
        catch {
            Write-Warn ("HTML export failed for '{0}': {1}" -f $gpo.DisplayName, $_.Exception.Message)
            $htmlFile = $null
        }
    }

    $liveLinks = @($scope.Links | Where-Object { $_.Enabled -eq 'true' })

    [void]$records.Add([pscustomobject]@{
        Gpo       = $gpo
        Scope     = $scope
        Computer  = $compSet
        User      = $userSet
        HtmlFile  = $htmlFile
        Anchor    = ('gpo-' + $gpo.Id.ToString())
        Applying  = (($liveLinks.Count -gt 0) -and ($scope.Status -ne 'AllSettingsDisabled'))
        LinkPaths = (($liveLinks | ForEach-Object { $_.SOMPath }) -join '; ')
    })

    foreach ($s in ($compSet + $userSet)) {
        [void]$flatSettings.Add([pscustomobject]@{
            GPO       = $gpo.DisplayName
            GUID      = $gpo.Id
            Side      = $s.Side
            Container = $s.Container
            Setting   = $s.Name
            Value     = $s.Value
        })
    }

    if ($scope.Links.Count -eq 0) {
        [void]$flatScope.Add([pscustomobject]@{
            GPO = $gpo.DisplayName; GUID = $gpo.Id; SOMPath = '(not linked)'
            LinkEnabled = ''; Enforced = ''; GpoStatus = $scope.Status
            SecurityFiltering = ($scope.ApplyTo -join '; '); WmiFilter = $scope.WmiFilter
        })
    }
    else {
        foreach ($l in $scope.Links) {
            [void]$flatScope.Add([pscustomobject]@{
                GPO = $gpo.DisplayName; GUID = $gpo.Id; SOMPath = $l.SOMPath
                LinkEnabled = $l.Enabled; Enforced = $l.Enforced; GpoStatus = $scope.Status
                SecurityFiltering = ($scope.ApplyTo -join '; '); WmiFilter = $scope.WmiFilter
            })
        }
    }
}
Write-Progress -Activity 'Reading GPOs' -Completed

# ----------------------------------------------------- collect focus areas --

Write-Step 'Collecting auditor focus areas'

$focus = @{}
foreach ($fa in $script:FocusAreas) { $focus[$fa.Key] = New-Object System.Collections.ArrayList }

foreach ($r in $records) {
    foreach ($sx in (@($r.Computer) + @($r.User))) {
        $hay = ('{0} | {1} | {2}' -f $sx.Container, $sx.Name, $sx.Value)
        foreach ($fa in $script:FocusAreas) {
            if ($hay -match $fa.Pattern) {
                [void]$focus[$fa.Key].Add([pscustomobject]@{
                    Gpo       = $r.Gpo.DisplayName
                    Anchor    = $r.Anchor
                    Applying  = $r.Applying
                    LinkPaths = $r.LinkPaths
                    Scope     = $r.Scope
                    Side      = $sx.Side
                    Container = $sx.Container
                    Name      = $sx.Name
                    Value     = $sx.Value
                })
            }
        }
    }
}

# Fine-grained password policies (PSOs) - how admins usually get a stricter policy
$psos = @()
if ($adAvailable) {
    try {
        if ($script:AdMode -eq 'LDAP') { $psos = @(Get-LdapPsos) }
        else {
        $psoParams = @{}
        if ($Server) { $psoParams['Server'] = $Server }
        foreach ($pso in @(Get-ADFineGrainedPasswordPolicy -Filter * @psoParams)) {
            $applies = @()
            try { $applies = @($pso.AppliesTo | ForEach-Object { ($_ -split ',', 2)[0] -replace '^CN=', '' }) } catch { }
            $psos += [pscustomobject]@{
                Name         = $pso.Name
                Precedence   = $pso.Precedence
                MinLength    = $pso.MinPasswordLength
                Complexity   = $pso.ComplexityEnabled
                History      = $pso.PasswordHistoryCount
                MaxAge       = $pso.MaxPasswordAge
                MinAge       = $pso.MinPasswordAge
                LockThresh   = $pso.LockoutThreshold
                LockDuration = $pso.LockoutDuration
                LockWindow   = $pso.LockoutObservationWindow
                Reversible   = $pso.ReversibleEncryptionEnabled
                AppliesTo    = ($applies -join ', ')
                AppliesToList = @($applies)
            }
        }
        }
    }
    catch { Write-Warn ("Could not read fine-grained password policies: {0}" -f $_.Exception.Message) }
}

# ------------------------------------------------- privileged group report --

$privGroups = @()
if (-not $SkipPrivilegedGroups -and $adAvailable) {
    Write-Step 'Reading privileged group membership'
    try {
        if ($script:AdMode -eq 'LDAP') { $privGroups = @(Get-LdapPrivilegedGroupReport) }
        else                           { $privGroups = @(Get-PrivilegedGroupReport -Server $Server) }
    }
    catch { Write-Warn ("Privileged group report failed: {0}" -f $_.Exception.Message) }
}

$script:PrivChecked = ($privGroups.Count -gt 0)

# sAMAccountName -> the privileged groups that account is effectively a member of
$script:PrivMap = @{}
foreach ($pg in $privGroups) {
    if ($pg.Error) { continue }
    foreach ($pm in @($pg.Members)) {
        $key = "$($pm.Sam)".ToLower()
        if ([string]::IsNullOrWhiteSpace($key)) { continue }
        $lbl = ($pg.Label -replace ' \(built-in\)', '')
        if (-not $script:PrivMap.ContainsKey($key)) { $script:PrivMap[$key] = @() }
        if ($script:PrivMap[$key] -notcontains $lbl) { $script:PrivMap[$key] += $lbl }
    }
}

# --------------------------------------------------------------- cleanup ---

$cleanup = [pscustomobject]@{
    Checked = $false; DisabledVerified = $false; UnknownEnabled = 0
    TotalUsers = 0; TotalComputers = 0
    RosterUsers = @(); RosterComputers = @()
    Disabled = @(); StaleUsers = @(); StaleComputers = @()
}
if (-not $SkipCleanup -and $adAvailable) {
    Write-Step ("Scanning for cleanup candidates (users idle > {0}d, computers idle > {1}d)" -f $StaleUserDays, $StaleComputerDays)
    try { $cleanup = Get-CleanupData -Server $Server -UserDays $StaleUserDays -ComputerDays $StaleComputerDays }
    catch { Write-Warn ("Cleanup scan failed: {0}" -f $_.Exception.Message) }
}


# ------------------------------------------------------- service accounts ---
# There is no attribute in Active Directory that says "this is a service
# account", so the report collects EVIDENCE and shows it, rather than asserting.
# Edit these patterns to match your own naming standard.
$script:ServiceAccountNamePatterns = @(
    '^svc[._-]?', '[._-]svc$', '^sa[._-]', '^srv[._-]?', '^service[._-]?',
    '[._-]service$', '^app[._-]', '^task[._-]', '^backup[._-]?', '^sql[._-]'
)
# Words in the description that suggest the account runs something
$script:ServiceAccountDescPattern = 'service account|service acct|\bservice\b|scheduled task|application account|integration|api |daemon|unattended'

# ---- the service account standard
# Every service account is scored against the controls marked Scored = $true.
# The whole list is printed as the standard on the Service accounts view and is
# appended to every service-account change request in the committee review.
# Edit the thresholds and wording here to match the institution's own standard.
$script:SvcPasswordMaxAgeDays = 365                                    # rotate at least this often
$script:SvcMinPasswordLength  = 25                                     # length the PSO should enforce
$script:SvcGroupName          = 'SG-ServiceAccounts-DenyInteractive'   # suggested group name, used in the wording

$script:ServiceAccountStandard = @(
    [pscustomobject]@{ Id = 'gmsa'; Scored = $false; Short = 'gMSA'
        Title = 'Use a group Managed Service Account (gMSA) wherever the application supports it'
        How   = 'Active Directory generates a 240-character password, rotates it every 30 days and releases it only to the hosts you authorise. Nobody knows it and it cannot be used at a logon prompt. The domain needs a KDS root key, created once. Every control below applies to service accounts that have to remain normal user accounts.' }
    [pscustomobject]@{ Id = 'group'; Scored = $false; Short = 'Group'
        Title = 'Keep every service account in one OU and one security group'
        How   = ('Create an OU for service accounts and a global security group such as {0}. The deny-logon GPO and the password policy below are applied to that group, so adding an account to the group is what brings it under the standard.' -f $script:SvcGroupName) }
    [pscustomobject]@{ Id = 'interactive'; Scored = $true; Short = 'Interactive logon denied'
        Title = 'Deny interactive and Remote Desktop logon'
        How   = 'Add the group to "Deny log on locally" and "Deny log on through Remote Desktop Services" in a GPO linked to the server and workstation OUs. Leave "Log on as a service" and "Log on as a batch job" in place: services and scheduled tasks need them, and removing them stops the application.' }
    [pscustomobject]@{ Id = 'logonto'; Scored = $true; Short = 'Limited to named hosts'
        Title = 'Limit each account to the hosts it runs on'
        How   = 'Set "Log On To" on the Account tab (the userWorkstations attribute) to the servers the service runs on, so a stolen password cannot be used anywhere else. Use this rather than logon hours: logon hours block every kind of sign-in, including the service itself, so an overnight job or a service restart outside the window fails.' }
    [pscustomobject]@{ Id = 'owner'; Scored = $true; Short = 'Owner recorded'
        Title = 'Record a named owner and purpose'
        How   = 'Set the Manager field on the Organization tab to the person accountable for the account, and put the application and host in the description. List the account in the exception register that management approves.' }
    [pscustomobject]@{ Id = 'rotation'; Scored = $true; Short = 'Password rotated'
        Title = ('Change the password at least every {0} days' -f $script:SvcPasswordMaxAgeDays)
        How   = 'Rotate on schedule and whenever someone who knew the password leaves. "Password never expires" may stay set so the service does not stop without warning, but rotation is then a scheduled, ticketed task.' }
    [pscustomobject]@{ Id = 'pso'; Scored = $true; Short = 'Long-password policy'
        Title = ('Apply a fine-grained password policy of {0} or more characters' -f $script:SvcMinPasswordLength)
        How   = ('Create a password settings object (PSO) with a minimum length of {0}, applied to the service account group, so a short or guessable password cannot be set.' -f $script:SvcMinPasswordLength) }
    [pscustomobject]@{ Id = 'privileged'; Scored = $true; Short = 'Not privileged'
        Title = 'Keep service accounts out of privileged groups'
        How   = 'No service account belongs in Domain Admins, Enterprise Admins, Schema Admins or Administrators. Grant only the rights the application needs, on the servers where it needs them.' }
    [pscustomobject]@{ Id = 'kerberos'; Scored = $true; Short = 'Kerberos hardened'
        Title = 'Harden Kerberos'
        How   = 'Keep Kerberos pre-authentication required. For an account with a service principal name, allow AES only (msDS-SupportedEncryptionTypes = 24) so its tickets cannot be requested with RC4 and cracked offline (Kerberoasting), then reset the password so AES keys are generated.' }
    [pscustomobject]@{ Id = 'delegation'; Scored = $true; Short = 'Delegation restricted'
        Title = 'Restrict delegation'
        How   = 'Tick "Account is sensitive and cannot be delegated" unless the application needs delegation. Where it does, use constrained delegation to named services. Never use "Trust this user for delegation to any service".' }
    [pscustomobject]@{ Id = 'review'; Scored = $false; Short = 'Review'
        Title = 'Monitor and review'
        How   = 'Alert on interactive or Remote Desktop sign-ins by these accounts (event 4624, logon types 2 and 10). Review the list, owners and rotation dates quarterly, and disable any account that has no owner.' }
)
# The committee review's recommendation for accounts below the standard, and
# the exhibit for a domain with no deny-logon GPO at all
$script:Recommendations['svc-standard'] = ('Adopt the service account standard in the change request as the institution''s documented standard, and bring each account listed up to it: deny interactive logon, limit each account to the servers it runs on with "Log On To", record a named owner, change the password at least every {0} days under a fine-grained password policy of {1} or more characters, keep service accounts out of privileged groups, allow AES-only Kerberos and restrict delegation. Convert to a group Managed Service Account wherever the application supports it. Do not use logon hours to restrict a service account: they block the service itself as well as interactive sign-in. Record every exception with its compensating control and the owner''s approval, and review the list quarterly.' -f $script:SvcPasswordMaxAgeDays, $script:SvcMinPasswordLength)
$script:GpoPathUra = 'Computer Configuration > Policies > Windows Settings > Security Settings > Local Policies > User Rights Assignment'
$script:RecommendedSettings['svc-nopolicy'] = @(
    (New-RecSetting 'Deny log on locally'                          ('{0}, plus any other non-interactive account groups' -f $script:SvcGroupName) $script:GpoPathUra 'SeDenyInteractiveLogonRight|Deny log on locally')
    (New-RecSetting 'Deny log on through Remote Desktop Services'  ('{0}, plus any other non-interactive account groups' -f $script:SvcGroupName) $script:GpoPathUra 'SeDenyRemoteInteractiveLogonRight|Deny log on through Remote')
)

# The one-line fix for each scored control, used in the ticket for each account
$script:SvcStandardFix = @{
    'interactive' = ('Add to {0} (denied interactive and RDP logon)' -f $script:SvcGroupName)
    'logonto'     = 'Set "Log On To" to the hosts the service runs on'
    'owner'       = 'Set Manager to the accountable owner; record purpose in the description'
    'rotation'    = 'Change the password and record the next rotation date'
    'pso'         = ('Bring under a PSO with a {0}+ character minimum' -f $script:SvcMinPasswordLength)
    'privileged'  = 'Remove from privileged groups; grant only the rights the application needs'
    'kerberos'    = 'Require pre-authentication; allow AES only, then reset the password'
    'delegation'  = 'Tick "Account is sensitive and cannot be delegated", or use constrained delegation'
}

# The two rights that stop an account being used to sign in at a console or
# over RDP. Everything else (log on as a service, batch job) must stay.
$script:DenyInteractiveRights = @{
    'SeDenyInteractiveLogonRight'       = 'Deny log on locally'
    'SeDenyRemoteInteractiveLogonRight' = 'Deny log on through Remote Desktop Services'
}
$script:AllowInteractiveRights = @{
    'SeInteractiveLogonRight'       = 'Allow log on locally'
    'SeRemoteInteractiveLogonRight' = 'Allow log on through Remote Desktop Services'
}
# Principals that effectively cover every account when named in a deny right
$script:CatchAllPrincipals = @('everyone', 'authenticated users', 'domain users', 'users', 'all users')

# group name -> recursive member sAMAccountNames, filled on demand
$script:GroupMemberCache = @{}

function Get-PrincipalLeaf {
    <# "CONTOSO\Svc Accounts" / "BUILTIN\Users" / "CN=x,..." -> "svc accounts" #>
    param([string]$Name)
    $n = "$Name".Trim()
    if (-not $n) { return '' }
    if ($n -match '^CN=([^,]+)') { $n = $Matches[1] }
    if ($n -match '\\') { $n = ($n -split '\\')[-1] }
    return $n.Trim().ToLower()
}

function Get-PrivGroupsTextSafe {
    <# Privileged groups this account is in, or '' - safe before PrivMap exists. #>
    param([string]$SamLower)
    try {
        if ($script:PrivMap -and $script:PrivMap.ContainsKey($SamLower)) { return (@($script:PrivMap[$SamLower]) -join ', ') }
    }
    catch { }
    return ''
}

function Get-InteractiveLogonRights {
    <#
      Every applying GPO that sets one of the interactive logon rights, with the
      principals it names. Returns one row per GPO per right.
    #>
    param($Records)

    $rows = @()
    foreach ($r in @($Records)) {
        foreach ($sx in (@($r.Computer) + @($r.User))) {
            if ("$($sx.Container)" -notmatch 'User Rights Assignment') { continue }
            $rightName = "$($sx.Name)".Trim()
            $kind = ''
            if ($script:DenyInteractiveRights.ContainsKey($rightName))       { $kind = 'Deny' }
            elseif ($script:AllowInteractiveRights.ContainsKey($rightName))  { $kind = 'Allow' }
            else { continue }

            $label = if ($kind -eq 'Deny') { $script:DenyInteractiveRights[$rightName] } else { $script:AllowInteractiveRights[$rightName] }
            $members = @()
            if ("$($sx.Value)" -and "$($sx.Value)" -ne '(no members defined)') {
                $members = @(("$($sx.Value)" -split ';') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            }
            $rows += [pscustomobject]@{
                Gpo = $r.Gpo.DisplayName; Anchor = $r.Anchor; Applying = $r.Applying
                LinkPaths = $r.LinkPaths; Right = $rightName; Label = $label; Kind = $kind
                Members = $members
            }
        }
    }
    return $rows
}

function Get-GroupMemberSams {
    <# Recursive members of one group, as lower-case sAMAccountNames. Empty on failure. #>
    param([string]$Server, [string]$GroupName)

    $key = "$GroupName".ToLower()
    if ($script:GroupMemberCache.ContainsKey($key)) { return $script:GroupMemberCache[$key] }

    $sams = @()
    try {
        if ($script:AdMode -eq 'Module') {
            $p = @{ Identity = $GroupName; Recursive = $true; ErrorAction = 'Stop' }
            if ($Server) { $p['Server'] = $Server }
            $sams = @(Get-ADGroupMember @p | ForEach-Object { "$($_.SamAccountName)".ToLower() } | Where-Object { $_ })
        }
        elseif ($script:AdMode -eq 'LDAP') {
            $g = @(Invoke-LdapSearch -Root $script:LdapRoot -Filter ("(&(objectClass=group)(samAccountName={0}))" -f $GroupName) -Props @('distinguishedname'))
            if ($g.Count -gt 0) {
                $dn = [string](Get-LdapVal $g[0] 'distinguishedname')
                if ($dn) {
                    # LDAP_MATCHING_RULE_IN_CHAIN - members at any nesting depth
                    $f = "(memberOf:1.2.840.113556.1.4.1941:=$dn)"
                    $sams = @(Invoke-LdapSearch -Root $script:LdapRoot -Filter $f -Props @('samaccountname') |
                                ForEach-Object { "$(Get-LdapVal $_ 'samaccountname')".ToLower() } | Where-Object { $_ })
                }
            }
        }
    }
    catch { }

    $script:GroupMemberCache[$key] = @($sams)
    return $script:GroupMemberCache[$key]
}

function Get-ManagedServiceAccounts {
    <# gMSA and legacy sMSA objects. These are not returned by the user query. #>
    param([string]$Server)

    $out = @()
    try {
        if ($script:AdMode -eq 'Module') {
            $p = @{ Filter = '*'; ErrorAction = 'Stop' }
            if ($Server) { $p['Server'] = $Server }
            foreach ($m in @(Get-ADServiceAccount @p -Properties Enabled, PasswordLastSet, Description, objectClass, PrincipalsAllowedToRetrieveManagedPassword)) {
                $hosts = @()
                try { $hosts = @((Get-Prop $m 'PrincipalsAllowedToRetrieveManagedPassword') | ForEach-Object { ($_ -split ',', 2)[0] -replace '^CN=', '' }) } catch { }
                $out += [pscustomobject]@{
                    Sam = "$($m.SamAccountName)"; Name = "$($m.Name)"; DN = "$($m.DistinguishedName)"
                    Enabled = [bool](Get-Prop $m 'Enabled'); PwdLastSet = (Get-Prop $m 'PasswordLastSet')
                    Description = [string](Get-Prop $m 'Description')
                    Kind = $(if ("$($m.objectClass)" -match 'Group') { 'gMSA' } else { 'sMSA' })
                    Hosts = @($hosts)
                }
            }
        }
        elseif ($script:AdMode -eq 'LDAP') {
            $f = '(|(objectClass=msDS-GroupManagedServiceAccount)(objectClass=msDS-ManagedServiceAccount))'
            foreach ($r in (Invoke-LdapSearch -Root $script:LdapRoot -Filter $f -Props @('samaccountname', 'name', 'distinguishedname', 'useraccountcontrol', 'pwdlastset', 'description', 'objectclass'))) {
                $uac = 0
                $uacRaw = Get-LdapVal $r 'useraccountcontrol'
                if ($null -ne $uacRaw) { [void][int]::TryParse("$uacRaw", [ref]$uac) }
                $classes = @(Get-LdapVals $r 'objectclass')
                $out += [pscustomobject]@{
                    Sam = [string](Get-LdapVal $r 'samaccountname'); Name = [string](Get-LdapVal $r 'name')
                    DN = [string](Get-LdapVal $r 'distinguishedname'); Enabled = (($uac -band 0x2) -eq 0)
                    PwdLastSet = (ConvertFrom-AdFileTime (Get-LdapVal $r 'pwdlastset'))
                    Description = [string](Get-LdapVal $r 'description')
                    Kind = $(if (($classes -join ' ') -match 'GroupManaged') { 'gMSA' } else { 'sMSA' })
                    Hosts = @()
                }
            }
        }
    }
    catch { }
    return $out
}

function Get-DnLeaf {
    <# "CN=Erb\, Ryan,OU=Staff,DC=x" -> "Erb, Ryan" #>
    param([string]$Dn)
    if ("$Dn" -match '^CN=((?:\\,|[^,])+)') { return ($Matches[1] -replace '\\,', ',') }
    return "$Dn"
}

function Get-ServiceAccountPsoMap {
    <#
      Lower-case sAMAccountName or name -> the PSO that wins for it (lowest
      precedence), from each PSO's applies-to list: the account named directly,
      or a member, at any depth, of a group that is named.
    #>
    param([string]$Server, $Psos)
    $map = @{}
    foreach ($p in @($Psos | Where-Object { $_ })) {
        $prec = 0; [void][int]::TryParse("$($p.Precedence)", [ref]$prec)
        $targets = @()
        if ($p.PSObject.Properties['AppliesToList']) { $targets = @($p.AppliesToList) }
        elseif ($p.AppliesTo) { $targets = @("$($p.AppliesTo)" -split ',\s*') }
        foreach ($t in @($targets | Where-Object { $_ })) {
            $leaf = "$t".Trim().ToLower()
            $hit = @($leaf) + @(Get-GroupMemberSams -Server $Server -GroupName $leaf)
            foreach ($k in $hit) {
                if (-not $map.ContainsKey($k) -or $prec -lt $map[$k].Prec) {
                    $map[$k] = [pscustomobject]@{ Name = "$($p.Name)"; Prec = $prec; MinLength = $p.MinLength }
                }
            }
        }
    }
    return $map
}

function Test-ServiceAccountStandard {
    <#
      Scores one service account against the scored controls in
      $script:ServiceAccountStandard. Returns one row per control:
      Id, Short, Pass, Note. Managed accounts meet every control by design.
    #>
    param($Account, $PsoMap)

    $a = $Account
    $managed = ($a.Kind -ne 'User account')
    $uac = 0; [void][int]::TryParse("$($a.Uac)", [ref]$uac)
    $out = @()
    foreach ($c in @($script:ServiceAccountStandard | Where-Object { $_.Scored })) {
        $pass = $false; $note = ''
        # a managed account meets every control by design - except privilege, which is still a choice
        if ($managed -and $c.Id -ne 'privileged') { $out += [pscustomobject]@{ Id = $c.Id; Short = $c.Short; Pass = $true; Note = ('Managed ({0})' -f $a.Kind) }; continue }
        switch ($c.Id) {
            'interactive' {
                $pass = ($a.Status -eq 'Restricted')
                $note = switch ($a.Status) { 'Restricted' { 'Denied local and RDP logon' } 'Partly restricted' { 'Only one of the two deny rights applies' } default { 'Nothing denies interactive logon' } }
            }
            'logonto' {
                $pass = (@($a.LogonTo).Count -gt 0)
                $note = if ($pass) { ('Log On To: {0}' -f (@($a.LogonTo) -join ', ')) } else { 'Can sign in on any computer' }
            }
            'owner' {
                $pass = [bool]$a.Owner
                $note = if ($pass) { ('Manager: {0}' -f $a.Owner) } else { 'Manager field is empty' }
            }
            'rotation' {
                $pass = ($null -ne $a.PwdAgeDays -and $a.PwdAgeDays -le $script:SvcPasswordMaxAgeDays)
                $note = if ($null -eq $a.PwdAgeDays) { 'Password has never been set' } else { ('Changed {0} days ago' -f $a.PwdAgeDays) }
            }
            'pso' {
                $k1 = "$($a.Sam)".ToLower(); $k2 = "$($a.Name)".ToLower()
                $pso = if ($PsoMap.ContainsKey($k1)) { $PsoMap[$k1] } elseif ($k2 -and $PsoMap.ContainsKey($k2)) { $PsoMap[$k2] } else { $null }
                $len = 0; if ($pso) { [void][int]::TryParse("$($pso.MinLength)", [ref]$len) }
                $pass = ($null -ne $pso -and $len -ge $script:SvcMinPasswordLength)
                $note = if ($null -eq $pso) { 'Domain policy only - no PSO applies' } else { ('PSO {0}: minimum {1} characters' -f $pso.Name, $len) }
            }
            'privileged' {
                $pass = (-not $a.Privileged)
                $note = if ($pass) { 'Not in a privileged group' } else { ('Member of {0}' -f $a.Privileged) }
            }
            'kerberos' {
                $enc = 0; $encSet = [int]::TryParse("$($a.EncTypes)", [ref]$enc)
                if ($uac -band 0x400000)     { $pass = $false; $note = 'Pre-authentication not required (AS-REP roastable)' }
                elseif ($uac -band 0x200000) { $pass = $false; $note = 'Use DES encryption only' }
                elseif (@($a.Spns).Count -eq 0) { $pass = $true; $note = 'No service principal name - not Kerberoastable' }
                elseif (-not $encSet -or $enc -eq 0) { $pass = $false; $note = 'Has an SPN; encryption types not set, so RC4 is allowed' }
                elseif ($enc -band 0x4)      { $pass = $false; $note = 'Has an SPN; RC4 is allowed' }
                elseif (-not ($enc -band 0x18)) { $pass = $false; $note = 'Has an SPN; AES is not enabled' }
                else { $pass = $true; $note = 'Has an SPN; AES only' }
            }
            'delegation' {
                if ($uac -band 0x80000)       { $pass = $false; $note = 'Unconstrained delegation - trusted for delegation to any service' }
                elseif ($uac -band 0x100000)  { $pass = $true;  $note = 'Sensitive and cannot be delegated' }
                elseif (@($a.DelegateTo).Count -gt 0 -or ($uac -band 0x1000000)) { $pass = $true; $note = ('Constrained delegation to {0} service(s)' -f @($a.DelegateTo).Count) }
                else { $pass = $false; $note = 'Not marked sensitive and cannot be delegated' }
            }
        }
        $out += [pscustomobject]@{ Id = $c.Id; Short = $c.Short; Pass = [bool]$pass; Note = $note }
    }
    return $out
}

function Get-ServiceAccountReview {
    <#
      Finds the accounts that look like service accounts, then works out whether
      anything stops them being used to log on interactively.

      Checked = $false means the directory could not be read - which is not the
      same as "there are none", and the report says so.
    #>
    param([string]$Server, $Records, [int]$StaleDays, $Psos)

    $res = [pscustomobject]@{
        Checked = $false; Error = ''
        Accounts = @(); Rights = @(); DenyGpos = @(); AllowGpos = @()
        AnyDenyPolicy = $false; Unrestricted = 0; Managed = 0; BelowStandard = 0
    }

    # ---- which GPOs set the interactive logon rights
    $rights = @(Get-InteractiveLogonRights -Records $Records)
    $res.Rights    = $rights
    $res.DenyGpos  = @($rights | Where-Object { $_.Kind -eq 'Deny' })
    $res.AllowGpos = @($rights | Where-Object { $_.Kind -eq 'Allow' })
    $res.AnyDenyPolicy = (@($res.DenyGpos | Where-Object { $_.Applying }).Count -gt 0)

    # ---- who those deny rules cover: named principals, plus group members
    $deniedDirect = @{}   # lower-case sam or group leaf -> list of "GPO (right)"
    $deniedVia    = @{}   # lower-case sam -> list of "Group via GPO (right)"
    $catchAll     = @()
    foreach ($d in @($res.DenyGpos | Where-Object { $_.Applying })) {
        foreach ($m in @($d.Members)) {
            $leaf = Get-PrincipalLeaf $m
            if (-not $leaf) { continue }
            $tag = ('{0} ({1})' -f $d.Gpo, $d.Label)
            if ($script:CatchAllPrincipals -contains $leaf) { $catchAll += $tag; continue }
            if (-not $deniedDirect.ContainsKey($leaf)) { $deniedDirect[$leaf] = @() }
            if ($deniedDirect[$leaf] -notcontains $tag) { $deniedDirect[$leaf] += $tag }

            foreach ($gm in @(Get-GroupMemberSams -Server $Server -GroupName $leaf)) {
                if (-not $deniedVia.ContainsKey($gm)) { $deniedVia[$gm] = @() }
                $via = ('{0} (member of {1})' -f $tag, $m)
                if ($deniedVia[$gm] -notcontains $via) { $deniedVia[$gm] += $via }
            }
        }
    }

    # ---- candidate accounts
    $accounts = @()
    try {
        $users = @(Get-DirUsers -Server $Server)
        $res.Checked = $true

        foreach ($u in $users) {
            $sam  = "$($u.SamAccountName)"
            if (-not $sam) { continue }
            $samL = $sam.ToLower()
            $desc = [string](Get-Prop $u 'Description')
            $spns = @(Get-Prop $u 'ServicePrincipalNames')
            if ($spns.Count -eq 0) { $spns = @(Get-Prop $u 'servicePrincipalName') }
            $spns = @($spns | Where-Object { $_ })

            $why = @()
            if ($spns.Count -gt 0) { $why += ('Service principal name registered ({0})' -f $spns.Count) }
            if ([bool](Get-Prop $u 'PasswordNeverExpires')) { $why += 'Password never expires' }
            foreach ($pat in $script:ServiceAccountNamePatterns) {
                if ($samL -match $pat) { $why += ('Name matches "{0}"' -f $pat); break }
            }
            if ($desc -and ($desc -match $script:ServiceAccountDescPattern)) { $why += 'Description mentions a service' }
            $ll = Get-Prop $u 'LastLogonDate'
            if ($why.Count -gt 0 -and -not $ll) { $why += 'Has never signed in' }

            if ($why.Count -eq 0) { continue }

            $accounts += [pscustomobject]@{
                Sam = $sam; Name = "$($u.Name)"; DN = "$($u.DistinguishedName)"
                OU = (("$($u.DistinguishedName)" -split ',', 2)[1])
                Enabled = $(if ($null -ne (Get-Prop $u 'Enabled')) { [bool](Get-Prop $u 'Enabled') } else { $true })
                Kind = 'User account'
                Evidence = $why
                Spns = @($spns)
                PwdLastSet = (Get-Prop $u 'PasswordLastSet')
                PwdAgeDays = $(if (Get-Prop $u 'PasswordLastSet') { [int]((Get-Date) - [datetime](Get-Prop $u 'PasswordLastSet')).TotalDays } else { $null })
                LastLogon = $ll
                Description = $desc
                Privileged = (Get-PrivGroupsTextSafe $samL)
                Hosts = @()
                DenyAllHours = (Test-LogonHoursDenyAll $u)
                LogonTo    = @(("$(Get-Prop $u 'LogonWorkstations')" -split ',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
                Owner      = $(if (Get-Prop $u 'manager') { Get-DnLeaf ([string](Get-Prop $u 'manager')) } else { '' })
                Uac        = (Get-Prop $u 'userAccountControl')
                EncTypes   = (Get-Prop $u 'msDS-SupportedEncryptionTypes')
                DelegateTo = @(@(Get-Prop $u 'msDS-AllowedToDelegateTo') | Where-Object { $_ })
            }
        }

        # ---- the managed ones: already rotating, nothing to restrict
        foreach ($m in @(Get-ManagedServiceAccounts -Server $Server)) {
            if (-not $m.Sam) { continue }
            $accounts += [pscustomobject]@{
                Sam = $m.Sam; Name = $m.Name; DN = $m.DN
                OU = (("$($m.DN)" -split ',', 2)[1])
                Enabled = $m.Enabled; Kind = $m.Kind
                Evidence = @(('Managed service account ({0})' -f $m.Kind))
                Spns = @(); PwdLastSet = $m.PwdLastSet
                PwdAgeDays = $(if ($m.PwdLastSet) { [int]((Get-Date) - [datetime]$m.PwdLastSet).TotalDays } else { $null })
                LastLogon = $null; Description = $m.Description
                Privileged = (Get-PrivGroupsTextSafe ("$($m.Sam)".ToLower()))
                Hosts = @($m.Hosts)
                DenyAllHours = $false
                LogonTo = @(); Owner = ''; Uac = $null; EncTypes = $null; DelegateTo = @()
            }
        }
    }
    catch {
        $res.Error = $_.Exception.Message
        return $res
    }

    # ---- which fine-grained password policy each account falls under
    $psoMap = @{}
    try { $psoMap = Get-ServiceAccountPsoMap -Server $Server -Psos $Psos } catch { }

    # ---- restriction status per account
    $out = @()
    foreach ($a in $accounts) {
        $samL = "$($a.Sam)".ToLower().TrimEnd('$')
        $by = @()
        if ($catchAll.Count -gt 0) { $by += $catchAll }
        if ($deniedDirect.ContainsKey($samL)) { $by += $deniedDirect[$samL] }
        if ($deniedVia.ContainsKey($samL))    { $by += $deniedVia[$samL] }
        if ($a.DenyAllHours) { $by += 'Logon hours deny every hour (no interactive, remote, network or service logon at any time)' }
        $by = @($by | Select-Object -Unique)

        $status = 'Not restricted'
        if ($a.Kind -eq 'gMSA' -or $a.Kind -eq 'sMSA') {
            $status = 'Managed - cannot log on interactively'
        }
        elseif ($a.DenyAllHours) {
            # Every hour denied: the DC refuses the logon outright, whatever its type.
            $status = 'Restricted'
        }
        elseif ($by.Count -gt 0) {
            $hasLocal = (@($by | Where-Object { $_ -match 'Deny log on locally' }).Count -gt 0)
            $hasRdp   = (@($by | Where-Object { $_ -match 'Remote Desktop' }).Count -gt 0)
            $status = if ($hasLocal -and $hasRdp) { 'Restricted' } else { 'Partly restricted' }
        }

        $row = [pscustomobject]@{
            Sam = $a.Sam; Name = $a.Name; OU = $a.OU; Enabled = $a.Enabled; Kind = $a.Kind
            Evidence = $a.Evidence; Spns = $a.Spns; PwdLastSet = $a.PwdLastSet; PwdAgeDays = $a.PwdAgeDays
            LastLogon = $a.LastLogon; Description = $a.Description; Privileged = $a.Privileged
            Hosts = $a.Hosts; Status = $status; RestrictedBy = $by; DenyAllHours = $a.DenyAllHours
            LogonTo = $a.LogonTo; Owner = $a.Owner; Uac = $a.Uac; EncTypes = $a.EncTypes; DelegateTo = $a.DelegateTo
            Standard = @(); StdMet = 0; StdTotal = 0; Gaps = @()
        }
        # ---- score it against the service account standard
        $std = @(Test-ServiceAccountStandard -Account $row -PsoMap $psoMap)
        $row.Standard = $std
        $row.StdTotal = $std.Count
        $row.StdMet   = @($std | Where-Object { $_.Pass }).Count
        $row.Gaps     = @($std | Where-Object { -not $_.Pass } | ForEach-Object { $_.Id })
        $out += $row
    }

    $res.Accounts     = @($out | Sort-Object @{ e = { @{ 'Not restricted' = 0; 'Partly restricted' = 1; 'Restricted' = 2 }[$_.Status] } }, Sam)
    $res.Unrestricted = @($out | Where-Object { $_.Status -eq 'Not restricted' -and $_.Enabled }).Count
    $res.Managed      = @($out | Where-Object { $_.Kind -ne 'User account' }).Count
    $res.BelowStandard = @($out | Where-Object { $_.Enabled -and @($_.Gaps).Count -gt 0 }).Count
    return $res
}

# ---------------------------------------------------------- logon hours ----

$logonScan = $null
if ($adAvailable) {
    Write-Step 'Checking user logon restrictions'
    try { $logonScan = Get-UserLogonRestrictions -Server $Server -OffsetHours $UtcOffsetHours }
    catch { Write-Warn ("Logon-hours check failed: {0}" -f $_.Exception.Message) }
}

# --------------------------------------------------------- user inventory ---
# Auditors ask for the complete list of user accounts, not just the exceptions.
# Built straight from the directory so it is present even with -SkipCleanup.

$userInv = [pscustomobject]@{ Checked = $false; Error = ''; Rows = @() }
if ($adAvailable) {
    Write-Step 'Building the full user inventory'
    try {
        $invNow  = Get-Date
        $invRows = @()
        foreach ($u in @(Get-DirUsers -Server $Server)) {
            $sam = "$($u.SamAccountName)"
            if (-not $sam) { continue }
            $enRaw = Get-Prop $u 'Enabled'
            $ll    = Get-Prop $u 'LastLogonDate'
            $pls   = Get-Prop $u 'PasswordLastSet'
            $wc    = Get-Prop $u 'whenCreated'
            $invRows += [pscustomobject]@{
                Sam          = $sam
                Name         = "$($u.Name)"
                Enabled      = $(if ($null -ne $enRaw) { [bool]$enRaw } else { $true })
                EnabledKnown = ($null -ne $enRaw)
                OU           = (("$($u.DistinguishedName)" -split ',', 2)[1])
                Privileged   = (@($script:PrivMap["$($sam.ToLower())"]) -join ', ')
                PwdLastSet   = $pls
                PwdAgeDays   = $(if ($pls) { [int]($invNow - [datetime]$pls).TotalDays } else { $null })
                PwdNever     = [bool](Get-Prop $u 'PasswordNeverExpires')
                LastLogon    = $ll
                DaysIdle     = $(if ($ll) { [int]($invNow - [datetime]$ll).TotalDays } elseif ($wc) { [int]($invNow - [datetime]$wc).TotalDays } else { $null })
                Expires      = (Get-Prop $u 'AccountExpirationDate')
                Created      = $wc
                Description  = [string](Get-Prop $u 'Description')
                Spns         = @(@(Get-Prop $u 'ServicePrincipalNames') | Where-Object { $_ }).Count
                DenyAllHours = (Test-LogonHoursDenyAll $u)
            }
        }
        $userInv.Rows    = @($invRows | Sort-Object Sam)
        $userInv.Checked = $true
    }
    catch { $userInv.Error = $_.Exception.Message; Write-Warn ("User inventory failed: {0}" -f $_.Exception.Message) }
}
else { $userInv.Error = $script:AdSkipReason }

# ------------------------------------------------------- service accounts ---

# ======================================== mass storage / removable media ====

# Setting names, by what they actually do to removable storage. The name puts a
# setting in a family; its VALUE then decides which way it lands (a "Deny all
# access" set to Disabled permits, it does not restrict).
#   Restrict - denies USB / removable-disk storage, or every removable class
#   Partial  - denies only optical, floppy or tape media; USB storage is untouched
#   Allow    - explicitly opens access, or lets someone override a restriction
#   Note     - about removable media, but neither opens nor closes access
#              (auditing, BitLocker recovery, who may eject a disk, CD-ROM sharing)
$script:MsDenyNames = 'All Removable Storage classes: Deny|All Removable Storage: Deny|Removable Disks: Deny|' +
    'WPD Devices: Deny|Custom Classes: Deny|Deny write access to removable drives not protected by BitLocker|' +
    'Prevent installation of removable devices|Prevent installation of devices|USBSTOR'
$script:MsPartialNames = 'CD and DVD: Deny|Floppy Drives: Deny|Tape Drives: Deny'
$script:MsAllowNames = 'Allow administrators to override|Allow installation of devices|' +
    'Allow direct access in remote sessions|Allow access to removable|Allow remote access to removable'

function Get-MsSettingEffect {
    <# Restrict / Partial / Allow / Note for one removable-storage setting. #>
    param([string]$Name, [string]$Value)

    $v = "$Value"

    if ($Name -match '^Audit\b') { return 'Note' }

    if ($Name -match 'USBSTOR') {
        if ($v -match '\b4\b|Disabled')         { return 'Restrict' }
        if ($v -match '\b3\b|Manual|Automatic') { return 'Allow' }
        return 'Note'
    }
    if ($Name -match $script:MsAllowNames) {
        if ($v -match '^\s*Disabled')  { return 'Note' }
        return 'Allow'
    }
    if ($Name -match $script:MsPartialNames) {
        if ($v -match '^\s*Disabled|Not configured') { return 'Note' }
        return 'Partial'
    }
    if ($Name -match $script:MsDenyNames) {
        if ($v -match '^\s*Disabled')   { return 'Allow' }
        if ($v -match 'Not configured') { return 'Note' }
        return 'Restrict'
    }
    return 'Note'
}

# ============================================= password policy evaluation ===

function Get-PwdNumber {
    <# First whole number in a Group Policy value string: "8 characters" -> 8. #>
    param([string]$Value)
    if ($Value -match '(-?\d+)') { return [int]$Matches[1] }
    return $null
}

function Get-PasswordPolicyState {
    <#
      Minimum length and maximum age as the APPLYING GPOs set them, measured
      against the two profiles. Returns one object per policy - the domain
      policy, plus one per fine-grained password policy - because administrators
      are usually governed by a PSO rather than the domain policy.
    #>
    param($PwdHits, $Psos)

    $out = @()

    # Password policy only takes effect from a GPO linked at the DOMAIN ROOT, so
    # prefer those hits; anything else is read as a fallback and named in Source.
    $rootPath = "$Domain"
    $lenHit = @(@($PwdHits | Where-Object { $_.Applying -and $_.Name -match 'MinimumPasswordLength|Minimum password length' }) |
                    Sort-Object @{ Expression = { if ("$($_.LinkPaths)" -eq $rootPath) { 0 } else { 1 } } })
    $ageHit = @(@($PwdHits | Where-Object { $_.Applying -and $_.Name -match 'MaximumPasswordAge|Maximum password age' }) |
                    Sort-Object @{ Expression = { if ("$($_.LinkPaths)" -eq $rootPath) { 0 } else { 1 } } })

    $len = if ($lenHit.Count -gt 0) { Get-PwdNumber $lenHit[0].Value } else { $null }
    $age = if ($ageHit.Count -gt 0) { Get-PwdNumber $ageHit[0].Value } else { $null }
    $src = @(@($lenHit + $ageHit) | ForEach-Object { $_.Gpo } | Select-Object -Unique)

    $out += [pscustomobject]@{
        Scope     = 'Domain password policy'
        AppliesTo = 'Every account not covered by a fine-grained policy'
        Source    = $(if ($src.Count -gt 0) { ($src -join '; ') } else { '' })
        MinLength = $len
        MaxAge    = $age
    }

    foreach ($p in @($Psos)) {
        $pAge = $null
        try { if ($null -ne $p.MaxAge) { $pAge = [int]([timespan]$p.MaxAge).TotalDays } } catch { $pAge = $null }
        $out += [pscustomobject]@{
            Scope     = ('Fine-grained policy: {0}' -f $p.Name)
            AppliesTo = $(if ($p.AppliesTo) { [string]$p.AppliesTo } else { '(no principals assigned)' })
            Source    = 'Active Directory PSO'
            MinLength = $(try { [int]$p.MinLength } catch { $null })
            MaxAge    = $pAge
        }
    }

    foreach ($o in $out) {
        $gaps = @()
        $lenOk = ($null -ne $o.MinLength) -and ($o.MinLength -ge $script:PwdMinLength)
        if ($null -eq $o.MinLength) {
            $gaps += 'Minimum password length is not set by any applying policy'
        }
        elseif (-not $lenOk) {
            $gaps += ('Minimum password length is {0} characters, below the recommended {1}' -f $o.MinLength, $script:PwdMinLength)
        }

        # examiner profile: expires, and at least once a year
        $ageExaminerOk = ($null -ne $o.MaxAge) -and ($o.MaxAge -gt 0) -and ($o.MaxAge -le $script:PwdExaminerMaxAge)
        # NIST profile: does not expire at all
        $ageNistOk     = ($null -ne $o.MaxAge) -and ($o.MaxAge -eq $script:PwdNistMaxAge)

        if ($null -eq $o.MaxAge) {
            $gaps += 'Maximum password age is not set by any applying policy'
        }
        elseif ($o.MaxAge -gt $script:PwdExaminerMaxAge) {
            $gaps += ('Maximum password age is {0} days, longer than the recommended {1}' -f $o.MaxAge, $script:PwdExaminerMaxAge)
        }
        elseif ($o.MaxAge -eq 0) {
            $gaps += 'Passwords never expire, which meets the NIST profile but not the examiner profile'
        }

        Add-Member -InputObject $o -NotePropertyName 'LengthOk'   -NotePropertyValue $lenOk
        Add-Member -InputObject $o -NotePropertyName 'ExaminerOk' -NotePropertyValue ($lenOk -and $ageExaminerOk)
        Add-Member -InputObject $o -NotePropertyName 'NistOk'     -NotePropertyValue ($lenOk -and $ageNistOk)
        Add-Member -InputObject $o -NotePropertyName 'Gaps'       -NotePropertyValue @($gaps)
        Add-Member -InputObject $o -NotePropertyName 'LengthText' -NotePropertyValue `
            $(if ($null -eq $o.MinLength) { 'Not configured' } else { ('{0} characters' -f $o.MinLength) })
        Add-Member -InputObject $o -NotePropertyName 'AgeText'    -NotePropertyValue `
            $(if ($null -eq $o.MaxAge) { 'Not configured' }
              elseif ($o.MaxAge -eq 0) { 'Never expires' }
              else { ('{0} days' -f $o.MaxAge) })
    }

    @($out)
}

function Add-PasswordSuggestion {
    <#
      Shown in focus area A when a policy meets neither profile. Gives the
      examiner option and the NIST option side by side, because the two cannot
      both be satisfied and the institution has to choose one.
    #>
    param($States)

    $bad = @($States | Where-Object { -not $_.ExaminerOk })
    if ($bad.Count -eq 0) { return }

    A '<details class="sugg" open>'
    A ("<summary>Recommendation &ndash; password policy does not meet the examiner profile ({0} of {1} policies)</summary>" -f $bad.Count, @($States).Count)
    A '<div class="suggbody">'

    A '<p>Two profiles are in common use and they cannot both be satisfied, because one requires passwords to expire and the other requires that they do not. Pick one, write it into the institution&rsquo;s password policy, and configure Active Directory to match.</p>'

    A '<table class="psotbl"><tr><th>Policy</th><th>Applies to</th><th>Minimum length</th><th>Maximum age</th><th>Examiner profile</th><th>NIST profile</th></tr>'
    foreach ($s in @($States)) {
        A ("<tr><td>{0}<div class='where'>{1}</div></td><td class='where'>{2}</td><td class='{7}'>{3}</td><td class='{8}'>{4}</td><td>{5}</td><td>{6}</td></tr>" -f `
            (HtmlEnc $s.Scope), (HtmlEnc $s.Source), (HtmlEnc $s.AppliesTo),
            (HtmlEnc $s.LengthText), (HtmlEnc $s.AgeText),
            $(if ($s.ExaminerOk) { '<span class="badge ok">Met</span>' } else { '<span class="badge bad">Not met</span>' }),
            $(if ($s.NistOk)     { '<span class="badge ok">Met</span>' } else { '<span class="badge warn">Not met</span>' }),
            $(if ($s.LengthOk) { '' } else { 'bad' }),
            $(if ($s.ExaminerOk -or $s.NistOk) { '' } else { 'bad' }))
    }
    A '</table>'

    A '<h5>Option 1 &ndash; the banking examiner profile</h5>'
    A ("<div class='hint' style='margin-left:0'>Minimum password length <b>{0} characters</b> and maximum password age <b>{1} days or less</b>, for users and administrators alike. This keeps a defined expiry on the books, which is what examiners have historically looked for, while moving away from the 60 and 90 day cycles that drive users to predictable password patterns. Apply it to administrators through a fine-grained password policy if their standard is stricter than the domain&rsquo;s.</div>" -f `
        $script:PwdMinLength, $script:PwdExaminerMaxAge)

    A '<h5>Option 2 &ndash; the NIST profile</h5>'
    A ("<div class='hint' style='margin-left:0'>Minimum password length <b>{0} characters</b> and maximum password age <b>0, meaning passwords do not expire</b>. NIST SP 800-63B recommends against routine expiry because forced rotation produces weaker, more predictable passwords. It allows this only alongside compensating controls, and an examiner will ask for them: screen new passwords against a list of known-compromised passwords, force a change whenever there is evidence of compromise, and require multi-factor authentication. Do not remove expiry without those in place and documented, or the control reads as weaker rather than modern.</div>" -f `
        $script:PwdMinLength)

    A '<h5>Where to set it in Group Policy</h5>'
    A '<ol>'
    A '<li>Edit the GPO linked at the <b>domain root</b> &ndash; password policy applies to the domain from there, not from an OU.</li>'
    A ("<li>Browse to <code>{0}</code>.</li>" -f ((HtmlEnc $script:GpoPathPwd) -replace ' &gt; ', ' &rarr; '))
    A ("<li>Set <code>Minimum password length</code> to <b>{0}</b>.</li>" -f $script:PwdMinLength)
    A ("<li>Set <code>Maximum password age</code> to <b>{0}</b> for the examiner profile, or to <b>0</b> for the NIST profile.</li>" -f $script:PwdExaminerMaxAge)
    A '<li>For administrators, set the same values on their fine-grained password policy so the two do not drift apart.</li>'
    A '</ol>'
    A '<div class="cite">A maximum password age of 0 means the password never expires. Confirm the choice with the institution&rsquo;s written information security policy before changing it, so the policy document and the directory agree.</div>'
    A '</div></details>'
}

function New-MsRow {
    <# One "who is affected" row for the mass storage view. #>
    param([string]$Target, [string]$Type, [string]$Effect, [string]$Why, $First, [bool]$InForce, [string]$Settings)
    [pscustomobject]@{
        Target   = $Target
        Type     = $Type
        Effect   = $Effect
        Why      = $Why
        Gpo      = $First.Gpo
        Anchor   = $First.Anchor
        InForce  = $InForce
        Settings = $Settings
    }
}

function Get-MassStorageReview {
    <#
      Who removable storage is restricted for, and who is let off it. One row
      per GPO x target, where a target is a container the GPO is linked to, a
      principal in its security filtering, a principal explicitly denied Apply,
      or a WMI filter that narrows it further. Targets may be computers, users,
      groups, organizational units or a mix - that is what the Type column is.
    #>
    param($UsbHits)

    $rows = @()
    $gpoCards = @()

    foreach ($grp in @($UsbHits | Group-Object Anchor)) {

        $first = $grp.Group[0]
        $sc    = $first.Scope
        $sets  = @($grp.Group)

        $classified = @()
        foreach ($s in $sets) {
            $classified += [pscustomobject]@{
                Side   = $s.Side
                Name   = $s.Name
                Value  = $s.Value
                Effect = (Get-MsSettingEffect -Name $s.Name -Value $s.Value)
            }
        }
        $restrictSets = @($classified | Where-Object { $_.Effect -eq 'Restrict' })
        $partialSets  = @($classified | Where-Object { $_.Effect -eq 'Partial' })
        $allowSets    = @($classified | Where-Object { $_.Effect -eq 'Allow' })

        $activeLinks = @($sc.Links | Where-Object { $_.Enabled -eq 'true' })
        $inForce     = ($activeLinks.Count -gt 0) -and ($sc.Status -ne 'AllSettingsDisabled')

        $notInForceWhy = ''
        if (-not $inForce) {
            $notInForceWhy = if ($sc.Status -eq 'AllSettingsDisabled') { 'the GPO status is All settings disabled' }
                             elseif (@($sc.Links).Count -eq 0)          { 'the GPO is not linked to any container' }
                             else                                       { 'every link on the GPO is disabled' }
        }

        # what this GPO does when it does apply
        $verdict = 'None'
        if     ($restrictSets.Count -gt 0) { $verdict = 'Restricted' }
        elseif ($partialSets.Count  -gt 0) { $verdict = 'Partial' }
        elseif ($allowSets.Count    -gt 0) { $verdict = 'Allowed' }

        $settingText = @($classified | ForEach-Object { '{0} = {1}' -f $_.Name, $_.Value })

        $gpoCards += [pscustomobject]@{
            Gpo        = $first.Gpo
            Anchor     = $first.Anchor
            InForce    = $inForce
            Why        = $notInForceWhy
            Verdict    = $verdict
            Settings   = $classified
            Restricts  = $restrictSets.Count
            Allows     = $allowSets.Count
            Scope      = $sc
            Links      = (@($sc.Links | ForEach-Object { $_.SOMPath }) -join '; ')
        }

        # A GPO that only audits removable storage, sets BitLocker recovery or
        # says who may eject a disk neither denies nor permits access. It is
        # listed as related, and is not a target row.
        if ($verdict -eq 'None') { continue }

        $openWhy = $(if ($verdict -eq 'Partial') { 'The GPO applies here but only restricts optical, floppy or tape media. USB mass storage is not denied by it' }
                     else { 'The GPO applies here but only permits removable storage' })

        $setText = ($settingText -join ' | ')
        $bag = @()

        # ---- the containers it is linked to
        if (@($sc.Links).Count -eq 0) {
            $bag += (New-MsRow '(not linked to any container)' 'Container' 'Allowed' `
                'The GPO is not linked anywhere, so nothing it configures is in force' $first $inForce $setText)
        }
        foreach ($l in @($sc.Links)) {
            if ($l.Enabled -ne 'true') {
                $bag += (New-MsRow $l.SOMPath 'Container' 'Allowed' `
                    'The link to this container is disabled, so the GPO does not apply here' $first $inForce $setText)
            }
            elseif (-not $inForce) {
                $bag += (New-MsRow $l.SOMPath 'Container' 'Allowed' `
                    ('Configured but not in force: {0}' -f $notInForceWhy) $first $inForce $setText)
            }
            elseif ($verdict -eq 'Restricted') {
                $bag += (New-MsRow $l.SOMPath 'Container' 'Restricted' `
                    ('Removable storage is denied for everything in this container{0}' -f `
                        $(if ($l.Enforced -eq 'true') { ', and the link is enforced' } else { '' })) $first $inForce $setText)
            }
            else {
                $bag += (New-MsRow $l.SOMPath 'Container' 'Allowed' $openWhy $first $inForce $setText)
            }
        }

        # ---- the principals the GPO is filtered to
        foreach ($p in @($sc.ApplyToDetail)) {
            if (-not $inForce) {
                $bag += (New-MsRow $p.Name $p.Type 'Allowed' `
                    ('Configured but not in force: {0}' -f $notInForceWhy) $first $inForce $setText)
            }
            elseif ($verdict -eq 'Restricted') {
                $bag += (New-MsRow $p.Name $p.Type 'Restricted' `
                    'In the security filtering, so the deny settings reach it' $first $inForce $setText)
            }
            else {
                $bag += (New-MsRow $p.Name $p.Type 'Allowed' $openWhy $first $inForce $setText)
            }
        }

        # ---- the principals explicitly let off
        foreach ($p in @($sc.DenyApplyDetail)) {
            $bag += (New-MsRow $p.Name $p.Type 'Exception' `
                $(if ($verdict -eq 'Restricted') { 'Explicit Deny on "Apply group policy" - this restriction does not reach it' }
                  else { 'Explicit Deny on "Apply group policy"' }) $first $inForce $setText)
        }

        # ---- a WMI filter narrows it further
        if ($sc.WmiFilter -and $verdict -eq 'Restricted' -and $inForce) {
            $bag += (New-MsRow $sc.WmiFilter 'WMI filter' 'Exception' `
                'Targets are narrowed by this WMI filter - any machine that does not match is not restricted' `
                $first $inForce $setText)
        }

        $rows += @($bag)
    }

    # exceptions first, then allowed, then restricted - the review order
    $msOrder = @{ 'Exception' = 0; 'Allowed' = 1; 'Restricted' = 2 }
    foreach ($r in $rows) {
        $rank = 3
        if ($msOrder.ContainsKey($r.Effect)) { $rank = $msOrder[$r.Effect] }
        Add-Member -InputObject $r -NotePropertyName 'Rank' -NotePropertyValue $rank
    }

    [pscustomobject]@{
        Rows     = @($rows | Sort-Object Rank, Type, Target)
        Gpos     = @($gpoCards | Where-Object { $_.Verdict -ne 'None' } | Sort-Object Gpo)
        Related  = @($gpoCards | Where-Object { $_.Verdict -eq 'None' } | Sort-Object Gpo)
        AnyForce = (@($gpoCards | Where-Object { $_.InForce -and $_.Verdict -eq 'Restricted' }).Count -gt 0)
    }
}

function ConvertTo-CanonicalPath {
    <# OU=Tellers,OU=Staff,DC=corp,DC=local -> corp.local/Staff/Tellers - the form GPO links are reported in. #>
    param([string]$Dn)
    $dcs  = @()
    $rest = @()
    foreach ($part in @("$Dn" -split '(?<!\\),')) {
        $pt = $part.Trim()
        if (-not $pt) { continue }
        if ($pt -like 'DC=*') { $dcs += $pt.Substring(3) }
        else {
            $i = $pt.IndexOf('=')
            $rest += $(if ($i -ge 0) { $pt.Substring($i + 1) } else { $pt }) -replace '\\,', ','
        }
    }
    [array]::Reverse($rest)
    $path = ($dcs -join '.')
    if ($rest.Count -gt 0) { $path = $path + '/' + ($rest -join '/') }
    return $path
}

function Test-MsPrincipalMatch {
    <#
      Does this account fall under one of a GPO's security-filtering entries?
      Returns the entry that matched, or ''. Groups are expanded to their
      members at any nesting depth; the membership is cached per group.
    #>
    param($Principals, [string]$Sam, [string]$Kind, [bool]$IsDc)

    $samLow = "$Sam".ToLower()
    foreach ($p in @($Principals)) {
        $leaf = Get-PrincipalLeaf $p.Name
        if (-not $leaf) { continue }
        if ($leaf -eq 'authenticated users' -or $leaf -eq 'everyone') { return [string]$p.Name }
        if ($Kind -eq 'User'     -and $leaf -eq 'domain users')                         { return [string]$p.Name }
        if ($Kind -eq 'Computer' -and $leaf -eq 'domain computers'   -and -not $IsDc)   { return [string]$p.Name }
        if ($Kind -eq 'Computer' -and $leaf -eq 'domain controllers' -and $IsDc)        { return [string]$p.Name }
        if ($leaf -eq $samLow) { return [string]$p.Name }
        if ($p.Type -eq 'Group' -or $p.Type -eq 'Principal') {
            $members = @(Get-GroupMemberSams -Server $Server -GroupName $leaf)
            if ($members -contains $samLow) { return [string]$p.Name }
        }
    }
    return ''
}

function Get-MassStorageAffected {
    <#
      Every user and every computer, and whether an applying GPO actually
      denies it removable storage. A deny in Computer Configuration lands on
      computers; a deny in User Configuration lands on users. An account is
      Denied when a restricting GPO is linked above it AND its security
      filtering includes it; it is an Exception when the GPO is linked above
      it but the filtering leaves it out or explicitly denies it Apply.

      Not modelled: Block Inheritance on an OU, WMI filter results, and site
      links. The page says so.
    #>
    param($Review, $Users, $Computers, [string]$ThisDns)

    $cards     = @($Review.Gpos | Where-Object { $_.InForce -and $_.Verdict -eq 'Restricted' })
    $compCards = @()
    $userCards = @()
    $notes     = @()
    foreach ($cd in $cards) {
        $sides = @($cd.Settings | Where-Object { $_.Effect -eq 'Restrict' } | ForEach-Object { "$($_.Side)" } | Select-Object -Unique)
        if ($sides -contains 'Computer') { $compCards += $cd }
        if ($sides -contains 'User')     { $userCards += $cd }
        if ($cd.Scope.WmiFilter) {
            $notes += ('"{0}" carries the WMI filter "{1}". Computers that do not match the filter are not restricted, and that cannot be evaluated from here.' -f $cd.Gpo, $cd.Scope.WmiFilter)
        }
        foreach ($l in @($cd.Scope.Links)) {
            if ($l.Enabled -eq 'true' -and $ThisDns -and -not ("$($l.SOMPath)".StartsWith($ThisDns, [System.StringComparison]::OrdinalIgnoreCase))) {
                $notes += ('"{0}" is linked to the site "{1}". Site links are not resolved to individual accounts here.' -f $cd.Gpo, $l.SOMPath)
            }
        }
    }

    $rows = @()

    $objects = @()
    foreach ($c in @($Computers)) {
        $objects += [pscustomobject]@{ Kind = 'Computer'; Name = $c.Name; Sam = ('{0}$' -f $c.Name); Path = (ConvertTo-CanonicalPath $c.OU)
            OU = $c.OU; Enabled = [bool]$c.Enabled; IsDc = [bool]$c.IsDc; Detail = [string]$c.OS }
    }
    foreach ($u in @($Users)) {
        if ("$($u.Sam)".EndsWith('$')) { continue }     # trust and machine-style accounts are not people
        $objects += [pscustomobject]@{ Kind = 'User'; Name = $u.Name; Sam = $u.Sam; Path = (ConvertTo-CanonicalPath $u.OU)
            OU = $u.OU; Enabled = [bool]$u.Enabled; IsDc = $false; Detail = [string]$u.Description }
    }

    foreach ($o in $objects) {
        $deniedBy = @()
        $excused  = @()
        $relevant = $(if ($o.Kind -eq 'Computer') { $compCards } else { $userCards })

        foreach ($cd in @($relevant)) {
            $under = $false
            foreach ($l in @($cd.Scope.Links)) {
                if ($l.Enabled -ne 'true') { continue }
                $som = "$($l.SOMPath)"
                if (-not $som) { continue }
                if ($o.Path -eq $som -or $o.Path.StartsWith($som + '/', [System.StringComparison]::OrdinalIgnoreCase)) { $under = $true }
            }
            if (-not $under) { continue }

            $no  = Test-MsPrincipalMatch -Principals $cd.Scope.DenyApplyDetail -Sam $o.Sam -Kind $o.Kind -IsDc $o.IsDc
            $yes = Test-MsPrincipalMatch -Principals $cd.Scope.ApplyToDetail   -Sam $o.Sam -Kind $o.Kind -IsDc $o.IsDc
            if ($no)      { $excused  += ('"{0}" is linked above it, but {1} is denied Apply' -f $cd.Gpo, $no) }
            elseif ($yes) { $deniedBy += [string]$cd.Gpo }
            else          { $excused  += ('"{0}" is linked above it, but its security filtering does not include this account' -f $cd.Gpo) }
        }

        $effect = 'Allowed'
        $why    = ''
        if ($deniedBy.Count -gt 0) {
            $effect = 'Denied'
            $why    = ('Denied by {0}' -f ((@($deniedBy | Select-Object -Unique)) -join '; '))
        }
        elseif ($excused.Count -gt 0) {
            $effect = 'Exception'
            $why    = ((@($excused | Select-Object -Unique)) -join '. ')
        }
        elseif ($o.Kind -eq 'User' -and $compCards.Count -gt 0) {
            $effect = 'Follows the computer'
            $why    = 'No policy denies this account itself. Removable storage is denied to it on every computer in the Denied list and allowed on the rest'
        }
        elseif ($o.Kind -eq 'Computer') { $why = 'No applying GPO that denies removable storage reaches this computer' }
        else                            { $why = 'No applying GPO denies removable storage to this account, or to any computer' }

        $rows += [pscustomobject]@{
            Name    = $o.Name
            Sam     = $o.Sam
            Kind    = $o.Kind
            Effect  = $effect
            Why     = $why
            Enabled = $o.Enabled
            OU      = $o.OU
            Detail  = $o.Detail
        }
    }

    $rank = @{ 'Exception' = 0; 'Allowed' = 1; 'Follows the computer' = 2; 'Denied' = 3 }
    foreach ($r in $rows) { Add-Member -InputObject $r -NotePropertyName 'Rank' -NotePropertyValue $rank[$r.Effect] }

    [pscustomobject]@{
        Checked   = $true
        Rows      = @($rows | Sort-Object Rank, Kind, Name)
        Notes     = @($notes | Select-Object -Unique)
        CompSide  = $compCards.Count
        UserSide  = $userCards.Count
    }
}

$pwdStates = @()
try { $pwdStates = @(Get-PasswordPolicyState -PwdHits @($focus['pwd']) -Psos @($psos)) }
catch { Write-Warn ("Password policy evaluation failed: {0}" -f $_.Exception.Message) }

$msReview = $null
try { $msReview = Get-MassStorageReview -UsbHits @($focus['usb']) }
catch { Write-Warn ("Mass storage review failed: {0}" -f $_.Exception.Message) }
if ($null -eq $msReview) {
    $msReview = [pscustomobject]@{ Rows = @(); Gpos = @(); Related = @(); AnyForce = $false }
}

# ===================================================== DOMAIN STRUCTURE =====
# Where this domain sits in its forest, which trusts it has, who from another
# domain holds privilege here, and what evidence there is of other Active
# Directory domains nearby. Everything in this block is read over plain LDAP
# (System.DirectoryServices) in BOTH access modes: it needs nothing the
# ActiveDirectory module adds, and it keeps working when ADWS does not.
#
# Group Policy stops at the domain boundary, so nothing here changes what the
# rest of the report says about THIS domain. It exists to say which OTHER
# domains are connected and should be reviewed too.

$script:DsServer      = $(if ($Server) { $Server } else { $Domain })
$script:TrustAccounts = @{}     # lower-case sAMAccountName -> the domain the trust account belongs to
$script:BuiltinSams   = @('administrator', 'guest', 'krbtgt', 'defaultaccount', 'wdagutilityaccount')

function Get-DsPath {
    param([string]$Dn, [string]$OnServer = $script:DsServer)
    if ($OnServer) { return ('LDAP://{0}/{1}' -f $OnServer, $Dn) }
    return ('LDAP://{0}' -f $Dn)
}

function ConvertTo-DnsName {
    <# DC=corp,DC=example,DC=local -> corp.example.local #>
    param([string]$Dn)
    $parts = @("$Dn" -split ',' | Where-Object { $_ -like 'DC=*' } | ForEach-Object { $_.Substring(3) })
    return ($parts -join '.')
}

function ConvertTo-SidString {
    param($Bytes)
    if ($null -eq $Bytes) { return '' }
    try { return (New-Object System.Security.Principal.SecurityIdentifier(([byte[]]$Bytes), 0)).Value }
    catch { return '' }
}

function Get-SidDomainPart {
    <# S-1-5-21-a-b-c-1105 -> S-1-5-21-a-b-c #>
    param([string]$Sid)
    $i = "$Sid".LastIndexOf('-')
    if ($i -le 0) { return "$Sid" }
    return "$Sid".Substring(0, $i)
}

function Get-RootDse {
    <#
      The directory's public header. Readable without signing in, which is what
      lets the subnet probe name a domain controller it has no account on.
    #>
    param([string]$OnServer, [switch]$Anonymous)

    $out = @{ defaultNamingContext = ''; rootDomainNamingContext = ''; configurationNamingContext = ''; dnsHostName = '' }
    $de  = $null
    try {
        $path = Get-DsPath -Dn 'RootDSE' -OnServer $OnServer
        if ($Anonymous) {
            $de = New-Object System.DirectoryServices.DirectoryEntry($path, $null, $null, [System.DirectoryServices.AuthenticationTypes]::Anonymous)
        }
        else {
            $de = New-Object System.DirectoryServices.DirectoryEntry($path)
        }
        $de.RefreshCache()
        foreach ($n in @('defaultNamingContext', 'rootDomainNamingContext', 'configurationNamingContext', 'dnsHostName')) {
            try { if ($de.Properties[$n].Count -gt 0) { $out[$n] = [string]$de.Properties[$n][0] } } catch { }
        }
    }
    catch { }
    finally { if ($null -ne $de) { try { $de.Dispose() } catch { } } }
    return $out
}

function Invoke-LdapBaseRead {
    <# One object, by path. Used where a subtree search could wander into another partition. #>
    param([string]$Path, [string[]]$Props)
    $entry = New-Object System.DirectoryServices.DirectoryEntry($Path)
    $ds = New-Object System.DirectoryServices.DirectorySearcher($entry)
    $ds.Filter      = '(objectClass=*)'
    $ds.SearchScope = 'Base'
    foreach ($p in $Props) { [void]$ds.PropertiesToLoad.Add($p) }
    try   { return $ds.FindOne() }
    finally { $ds.Dispose(); $entry.Dispose() }
}

function Get-LdapRawVals {
    <# Every value of an attribute, untouched - for binary attributes such as sIDHistory. #>
    param($Result, [string]$Name)
    $out = @()
    try {
        if ($null -ne $Result -and $Result.Properties.Contains($Name)) {
            foreach ($v in $Result.Properties[$Name]) { $out += , $v }
        }
    }
    catch { }
    return , $out
}

function Test-TcpPort {
    param([string]$HostName, [int]$Port, [int]$TimeoutMs = 3000)
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $c.BeginConnect($HostName, $Port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) { return $false }
        try { $c.EndConnect($ar) } catch { return $false }
        return [bool]$c.Connected
    }
    catch { return $false }
    finally { try { $c.Close() } catch { } }
}

function Test-AdDomainDns {
    <#
      Is there a live Active Directory domain by this DNS name? Every AD domain
      publishes its domain controllers under _ldap._tcp.dc._msdcs.<domain>, so
      one lookup answers it without touching the domain itself.
    #>
    param([string]$Name)
    $res = [pscustomobject]@{ Live = 'Not checked'; Dcs = '' }
    if (-not $Name -or $Name -notmatch '\.') { return $res }
    if (-not (Get-Command Resolve-DnsName -ErrorAction SilentlyContinue)) { return $res }
    try {
        $recs = @(Resolve-DnsName -Name ('_ldap._tcp.dc._msdcs.{0}' -f $Name) -Type SRV -DnsOnly -ErrorAction Stop)
        $dcs  = @($recs | ForEach-Object { Get-Prop $_ 'NameTarget' } | Where-Object { $_ } | Select-Object -Unique)
        if ($dcs.Count -gt 0) { $res.Live = 'Yes'; $res.Dcs = ((@($dcs | Select-Object -First 4)) -join ', ') }
        else { $res.Live = 'No' }
    }
    catch { $res.Live = 'No' }
    return $res
}

function New-DomainStructure {
    [pscustomobject]@{
        Checked       = $false
        Error         = ''
        ThisDns       = "$Domain"
        DomainDn      = ''
        DomainSid     = ''
        NetBios       = ''
        ForestRoot    = ''
        ForestDomains = @()
        Position      = 'Unknown'
        PositionText  = ''
        Parent        = ''
        Children      = @()
        Trusts        = @()
        TrustsChecked = $false
        TrustsError   = ''
        DcName        = ''
    }
}

function ConvertTo-TrustRow {
    <# One trustedDomain object, in the words a committee can read. #>
    param($Result)

    $partner = [string](Get-LdapVal $Result 'trustpartner')
    $flat    = [string](Get-LdapVal $Result 'flatname')
    $dir = 0; [void][int]::TryParse("$(Get-LdapVal $Result 'trustdirection')",  [ref]$dir)
    $typ = 0; [void][int]::TryParse("$(Get-LdapVal $Result 'trusttype')",       [ref]$typ)
    $att = 0; [void][int]::TryParse("$(Get-LdapVal $Result 'trustattributes')", [ref]$att)
    $sid = ConvertTo-SidString (Get-LdapVal $Result 'securityidentifier')

    $nonTrans = (($att -band 0x1)  -ne 0)   # NON_TRANSITIVE
    $quar     = (($att -band 0x4)  -ne 0)   # QUARANTINED_DOMAIN  - SID filtering on an external trust
    $forestT  = (($att -band 0x8)  -ne 0)   # FOREST_TRANSITIVE   - a forest trust
    $selAuth  = (($att -band 0x10) -ne 0)   # CROSS_ORGANIZATION  - selective authentication
    $within   = (($att -band 0x20) -ne 0)   # WITHIN_FOREST
    $asExt    = (($att -band 0x40) -ne 0)   # TREAT_AS_EXTERNAL   - SID history allowed over a forest trust

    $trustsOut = (($dir -band 2) -ne 0)     # this domain trusts the partner: THEIR accounts can come in
    $trustsIn  = (($dir -band 1) -ne 0)     # the partner trusts this domain: OUR accounts can go out

    $dirName = 'Disabled'
    $meaning = 'The trust object exists but neither direction is active.'
    if ($trustsOut -and $trustsIn) {
        $dirName = 'Two-way'
        $meaning = ('Each domain trusts the other. Accounts from {0} can be given access here, and accounts from this domain can be given access in {0}.' -f $partner)
    }
    elseif ($trustsOut) {
        $dirName = 'One-way: this domain trusts the other'
        $meaning = ('This domain trusts {0}. Accounts from {0} can be given access to resources HERE. Accounts from this domain cannot sign in to {0} through this trust.' -f $partner)
    }
    elseif ($trustsIn) {
        $dirName = 'One-way: the other domain trusts this one'
        $meaning = ('{0} trusts this domain. Accounts from THIS domain can be given access to resources in {0}. Nothing from {0} can sign in here through this trust.' -f $partner)
    }

    $kind = 'External trust'
    if ($within)        { $kind = 'Same forest' }
    elseif ($forestT)   { $kind = 'Forest trust' }
    elseif ($typ -eq 3) { $kind = 'Kerberos realm (non-Windows)' }
    elseif ($typ -eq 1) { $kind = 'External trust (Windows NT style)' }

    $transitive = 'No'
    if ($within)                         { $transitive = 'Yes' }
    elseif ($forestT -and -not $nonTrans) { $transitive = 'Yes - reaches every domain in both forests' }

    # SID filtering protects the TRUSTING side, so it is only this domain's
    # control when this domain is the one doing the trusting.
    $sidFilter = 'On'
    $sidRisk   = $false
    if ($within) { $sidFilter = 'Not applicable (same forest)' }
    elseif (-not $trustsOut) { $sidFilter = ('Applied by {0}, not here' -f $partner) }
    elseif ($forestT) {
        if ($asExt) { $sidFilter = 'Relaxed - SID history is accepted across this trust'; $sidRisk = $true }
    }
    elseif (-not $quar) { $sidFilter = 'Off'; $sidRisk = $true }

    $auth = 'Domain-wide'
    if ($within)        { $auth = 'Forest-wide' }
    elseif ($selAuth)   { $auth = 'Selective' }
    elseif ($forestT)   { $auth = 'Forest-wide' }

    $created = ''
    $changed = ''
    try { $wc = Get-LdapVal $Result 'whencreated'; if ($wc) { $created = ([datetime]$wc).ToString('yyyy-MM-dd') } } catch { }
    try { $wm = Get-LdapVal $Result 'whenchanged'; if ($wm) { $changed = ([datetime]$wm).ToString('yyyy-MM-dd') } } catch { }

    [pscustomobject]@{
        Partner      = $partner
        Flat         = $flat
        Sid          = $sid
        Direction    = $dirName
        DirCode      = $dir
        TrustsOut    = $trustsOut
        TrustsIn     = $trustsIn
        Meaning      = $meaning
        Kind         = $kind
        WithinForest = $within
        Transitive   = $transitive
        SidFilter    = $sidFilter
        SidRisk      = $sidRisk
        Auth         = $auth
        Selective    = $selAuth
        Created      = $created
        Changed      = $changed
        Attributes   = $att
        TrustAccount = $(if ($trustsIn -and $flat) { ('{0}$' -f $flat) } else { '' })
    }
}

function Get-DomainStructure {
    <#
      Forest position and trusts. The forest's domains come from the Partitions
      container, which every domain controller in the forest carries, so this
      works from any domain - root, child or in between.
    #>
    $res = New-DomainStructure

    $dse = Get-RootDse -OnServer $script:DsServer
    $dn  = [string]$dse['defaultNamingContext']
    if (-not $dn) {
        $res.Error = 'The directory did not answer an LDAP query for its naming contexts, so the forest and trust layout could not be read.'
        return $res
    }
    $rootDn = [string]$dse['rootDomainNamingContext']
    if (-not $rootDn) { $rootDn = $dn }
    $cfgDn  = [string]$dse['configurationNamingContext']

    $res.DomainDn   = $dn
    $res.ThisDns    = ConvertTo-DnsName $dn
    $res.ForestRoot = ConvertTo-DnsName $rootDn
    $res.DcName     = [string]$dse['dnsHostName']

    try {
        $head = Invoke-LdapBaseRead -Path (Get-DsPath $dn) -Props @('objectsid')
        $res.DomainSid = ConvertTo-SidString (Get-LdapVal $head 'objectsid')
    }
    catch { }

    # ---- every domain in the forest
    $doms = @()
    try {
        if ($cfgDn) {
            $refs = @(Invoke-LdapSearch -Root (Get-DsPath ('CN=Partitions,{0}' -f $cfgDn)) `
                        -Filter '(&(objectClass=crossRef)(systemFlags:1.2.840.113556.1.4.803:=2))' `
                        -Props @('distinguishedname', 'ncname', 'dnsroot', 'netbiosname', 'trustparent'))
            foreach ($r in $refs) {
                $doms += [pscustomobject]@{
                    RefDn     = [string](Get-LdapVal $r 'distinguishedname')
                    Nc        = [string](Get-LdapVal $r 'ncname')
                    Dns       = [string](Get-LdapVal $r 'dnsroot')
                    NetBios   = [string](Get-LdapVal $r 'netbiosname')
                    ParentRef = [string](Get-LdapVal $r 'trustparent')
                    Relation  = ''
                    IsThis    = $false
                }
            }
        }
    }
    catch { $res.Error = ('The list of domains in the forest could not be read: {0}' -f $_.Exception.Message) }

    $me = $null
    foreach ($d in $doms) { if ($d.Nc -eq $dn) { $me = $d } }

    if ($null -ne $me) {
        $me.IsThis   = $true
        $me.Relation = 'This domain'
        $res.NetBios = $me.NetBios

        $parent   = $null
        $children = @()
        foreach ($d in $doms) {
            if ($me.ParentRef -and $d.RefDn -eq $me.ParentRef) { $parent = $d }
            if ($d.ParentRef -and $d.ParentRef -eq $me.RefDn)  { $children += $d }
        }
        if ($null -ne $parent) { $parent.Relation = 'Parent of this domain'; $res.Parent = $parent.Dns }
        foreach ($c in $children) { $c.Relation = 'Child of this domain' }
        $res.Children = @($children | ForEach-Object { $_.Dns })

        foreach ($d in $doms) {
            if ($d.Relation) { continue }
            if ($d.Nc -eq $rootDn) { $d.Relation = 'Forest root' }
            else                   { $d.Relation = 'Another domain in this forest' }
        }

        $isRoot = ($dn -eq $rootDn)
        if ($doms.Count -le 1) {
            $res.Position     = 'Single-domain forest'
            $res.PositionText = 'the only domain in its forest. There is no parent domain above it and no child domain below it'
        }
        elseif ($isRoot -and $children.Count -gt 0) {
            $res.Position     = 'Forest root'
            $res.PositionText = ('the forest root, at the TOP of the structure, with {0} child domain(s) beneath it: {1}' -f $children.Count, ($res.Children -join ', '))
        }
        elseif ($isRoot) {
            $res.Position     = 'Forest root'
            $res.PositionText = 'the forest root. The other domain(s) in the forest are separate trees rather than children of this one'
        }
        elseif ($null -ne $parent -and $children.Count -gt 0) {
            $res.Position     = 'Middle of the structure'
            $res.PositionText = ('in the MIDDLE of the structure: a child of {0} and the parent of {1}' -f $parent.Dns, ($res.Children -join ', '))
        }
        elseif ($null -ne $parent) {
            $res.Position     = 'Child domain'
            $res.PositionText = ('at the BOTTOM of the structure: a child of {0}, with no domains beneath it' -f $parent.Dns)
        }
        else {
            $res.Position     = 'Tree root'
            $res.PositionText = ('the root of its own tree inside the forest {0}' -f $res.ForestRoot)
        }
    }
    else {
        $res.Position     = 'Unknown'
        $res.PositionText = 'not listed in the forest partition table that was returned, so its position could not be placed'
    }
    $res.ForestDomains = @(@($doms | Where-Object { $_.IsThis }) + @($doms | Where-Object { -not $_.IsThis } | Sort-Object Dns))

    # ---- trusts
    try {
        $tds = @(Invoke-LdapSearch -Root (Get-DsPath ('CN=System,{0}' -f $dn)) -Filter '(objectClass=trustedDomain)' `
                    -Props @('trustpartner', 'flatname', 'trustdirection', 'trusttype', 'trustattributes', 'whencreated', 'whenchanged', 'securityidentifier'))
        $rows = @()
        foreach ($t in $tds) { $rows += (ConvertTo-TrustRow $t) }
        $res.Trusts        = @($rows | Sort-Object Partner)
        $res.TrustsChecked = $true
    }
    catch { $res.TrustsError = $_.Exception.Message }

    $res.Checked = $true
    return $res
}

function Get-ForeignPrivilegedMembers {
    <#
      Accounts from ANOTHER domain sitting directly in this domain's privileged
      groups. Read from the member attribute rather than through the group
      cmdlets, which can fail outright when a member lives across a trust.
    #>
    param($Structure)

    $out = @()
    if (-not $Structure.DomainSid) { return @() }

    $targets = @(
        @{ Label = 'Administrators (built-in)'; Sid = 'S-1-5-32-544' },
        @{ Label = 'Domain Admins';             Sid = ('{0}-512' -f $Structure.DomainSid) }
    )
    if ($Structure.ForestRoot -and ($Structure.ForestRoot -eq $Structure.ThisDns)) {
        $targets += @{ Label = 'Enterprise Admins'; Sid = ('{0}-519' -f $Structure.DomainSid) }
        $targets += @{ Label = 'Schema Admins';     Sid = ('{0}-518' -f $Structure.DomainSid) }
    }

    foreach ($t in $targets) {
        try {
            $g = Invoke-LdapBaseRead -Path (Get-DsPath ('<SID={0}>' -f $t['Sid'])) -Props @('member')
            if ($null -eq $g) { continue }
            foreach ($m in @(Get-LdapVals $g 'member')) {
                $mdn = [string]$m
                if ($mdn -match '^CN=(S-1-[0-9\-]+),CN=ForeignSecurityPrincipals,') {
                    $fsid = $Matches[1]
                    if ($fsid -notmatch '^S-1-5-21-') { continue }   # well-known principals, not another domain's accounts
                    $nm = ''
                    try { $nm = (New-Object System.Security.Principal.SecurityIdentifier($fsid)).Translate([System.Security.Principal.NTAccount]).Value }
                    catch { $nm = '' }
                    $out += [pscustomobject]@{
                        Group    = $t['Label']
                        Member   = $(if ($nm) { $nm } else { $fsid })
                        Sid      = $fsid
                        Origin   = $(if ($nm) { 'Another forest or an external domain, reached through a trust' }
                                     else { 'A domain that can no longer be resolved - the account behind this entry cannot be identified' })
                        Resolved = [bool]$nm
                    }
                }
                elseif ($Structure.DomainDn -and ($mdn -notlike ('*,{0}' -f $Structure.DomainDn))) {
                    $leaf = (($mdn -split ',', 2)[0] -replace '^CN=', '')
                    $out += [pscustomobject]@{
                        Group    = $t['Label']
                        Member   = ('{0} ({1})' -f $leaf, (ConvertTo-DnsName $mdn))
                        Sid      = ''
                        Origin   = 'Another domain in this forest'
                        Resolved = $true
                    }
                }
            }
        }
        catch { }
    }
    return @($out)
}

# ------------------------------------------------ other-domain indicators ---

function Add-DomainCandidate {
    param([hashtable]$Bag, [string]$Name, [string]$Evidence, [string]$Source)
    $shown = "$Name".Trim().TrimEnd('.')
    $key   = $shown.ToLower()
    if (-not $key) { return }
    if (-not $Bag.ContainsKey($key)) {
        $Bag[$key] = [pscustomobject]@{ Name = $shown; Evidence = @(); Sources = @(); Live = 'Not checked'; Dcs = '' }
    }
    if ($Bag[$key].Evidence -notcontains $Evidence) { $Bag[$key].Evidence += $Evidence }
    if ($Bag[$key].Sources  -notcontains $Source)   { $Bag[$key].Sources  += $Source }
}

function Find-SubnetDomainControllers {
    <#
      OPT-IN (-ProbeSubnets). Tests TCP 389 on every address in this machine's
      local /24 subnet(s) and, for each responder, reads the public directory
      header to learn which domain it serves. Read-only. Capped at the /24
      around each local address so a large flat network is never swept whole.
    #>
    $found = @()
    $nets  = @()
    try {
        foreach ($ni in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            if ("$($ni.OperationalStatus)" -ne 'Up') { continue }
            foreach ($ua in $ni.GetIPProperties().UnicastAddresses) {
                $ip = $ua.Address
                if ("$($ip.AddressFamily)" -ne 'InterNetwork') { continue }
                if ([System.Net.IPAddress]::IsLoopback($ip))   { continue }
                $o = $ip.GetAddressBytes()
                if ($o[0] -eq 169 -and $o[1] -eq 254) { continue }
                $prefix = ('{0}.{1}.{2}' -f $o[0], $o[1], $o[2])
                if ($nets -notcontains $prefix) { $nets += $prefix }
            }
        }
    }
    catch { }

    foreach ($prefix in @($nets | Select-Object -First 4)) {
        $pending = @()
        foreach ($h in 1..254) {
            $addr = ('{0}.{1}' -f $prefix, $h)
            try {
                $c  = New-Object System.Net.Sockets.TcpClient
                $ar = $c.BeginConnect($addr, 389, $null, $null)
                $pending += [pscustomobject]@{ Addr = $addr; Client = $c; Async = $ar }
            }
            catch { }
        }
        Start-Sleep -Milliseconds 700
        $open = @()
        foreach ($p in $pending) {
            try { if ($p.Async.IsCompleted -and $p.Client.Connected) { $open += $p.Addr } } catch { }
            try { $p.Client.Close() } catch { }
        }
        foreach ($addr in $open) {
            $dse = Get-RootDse -OnServer $addr -Anonymous
            $nc  = [string]$dse['defaultNamingContext']
            if (-not $nc) { continue }      # an LDAP server, but not an Active Directory domain controller
            $found += [pscustomobject]@{
                Address = $addr
                Domain  = (ConvertTo-DnsName $nc)
                Forest  = (ConvertTo-DnsName ([string]$dse['rootDomainNamingContext']))
                Host    = [string]$dse['dnsHostName']
            }
        }
    }
    [pscustomobject]@{ Subnets = @($nets | Select-Object -First 4 | ForEach-Object { '{0}.0/24' -f $_ }); Found = @($found) }
}

function Get-OtherDomainIndicators {
    <#
      A domain with no trust and no forest relationship is invisible to Active
      Directory - there is no list to read. This looks for EVIDENCE of one in
      places this domain already holds, then confirms each name with a single
      DNS lookup. It can report "no indicators found in the places checked";
      it can never report "no other domain exists".
    #>
    param($Structure, $Users, $Computers, $Settings, [switch]$Probe)

    $res = [pscustomobject]@{
        Checked    = $false
        Rows       = @()
        SidHistory = @()
        Notes      = @()
        ProbeRan   = $false
        ProbeText  = ''
    }

    $thisDns = "$($Structure.ThisDns)".ToLower()
    $known   = @{}
    if ($thisDns) { $known[$thisDns] = $true }
    foreach ($d in @($Structure.ForestDomains)) { if ($d.Dns)     { $known["$($d.Dns)".ToLower()] = $true } }
    foreach ($t in @($Structure.Trusts))        { if ($t.Partner) { $known["$($t.Partner)".ToLower()] = $true } }

    $sidNames = @{}
    if ($Structure.DomainSid) { $sidNames[$Structure.DomainSid] = $Structure.ThisDns }
    foreach ($t in @($Structure.Trusts)) { if ($t.Sid) { $sidNames[$t.Sid] = $t.Partner } }

    $bag = @{}

    # ---- 1. computers registered under a different DNS name
    $bySuffix = @{}
    foreach ($c in @($Computers)) {
        $dnsName = "$(Get-Prop $c 'DNSHostName')".ToLower()
        $i = $dnsName.IndexOf('.')
        if ($i -le 0) { continue }
        $suffix = $dnsName.Substring($i + 1)
        if (-not $suffix -or $known.ContainsKey($suffix)) { continue }
        if (-not $bySuffix.ContainsKey($suffix)) { $bySuffix[$suffix] = @() }
        $bySuffix[$suffix] += "$($c.Name)"
    }
    foreach ($k in $bySuffix.Keys) {
        Add-DomainCandidate $bag $k ('{0} computer account(s) in this domain are registered in DNS under this name, e.g. {1}' -f `
            @($bySuffix[$k]).Count, ((@($bySuffix[$k] | Select-Object -First 3)) -join ', ')) 'computer'
    }

    # ---- 2. logon-name (UPN) suffixes that are not this domain
    $byUpn = @{}
    foreach ($u in @($Users)) {
        $upn = "$(Get-Prop $u 'UserPrincipalName')".ToLower()
        $i = $upn.LastIndexOf('@')
        if ($i -lt 0) { continue }
        $suffix = $upn.Substring($i + 1)
        if (-not $suffix -or $known.ContainsKey($suffix)) { continue }
        if (-not $byUpn.ContainsKey($suffix)) { $byUpn[$suffix] = 0 }
        $byUpn[$suffix] = $byUpn[$suffix] + 1
    }
    foreach ($k in $byUpn.Keys) {
        Add-DomainCandidate $bag $k ('{0} account(s) sign in with this name after the @' -f $byUpn[$k]) 'upn'
    }

    # ---- 3. network paths inside Group Policy that point somewhere else
    $uncSeen = @{}
    foreach ($s in @($Settings)) {
        $text = ('{0} {1}' -f (Get-Prop $s 'Setting'), (Get-Prop $s 'Value'))
        foreach ($m in [regex]::Matches($text, '\\\\([A-Za-z0-9][A-Za-z0-9\-]*(?:\.[A-Za-z0-9\-]+)+)\\')) {
            $fq = $m.Groups[1].Value.ToLower()
            if ($fq -match '^\d+\.\d+\.\d+\.\d+$') { continue }
            if ($fq -eq $thisDns -or $fq.EndsWith('.' + $thisDns)) { continue }
            if ($uncSeen.Count -ge 60 -and -not $uncSeen.ContainsKey($fq)) { continue }
            if (-not $uncSeen.ContainsKey($fq)) { $uncSeen[$fq] = "$(Get-Prop $s 'GPO')" }
        }
    }

    # ---- 4. DNS conditional forwarders and stub zones on the domain controller
    if (Get-Command Get-DnsServerZone -ErrorAction SilentlyContinue) {
        $dnsTarget = $(if ($Structure.DcName) { $Structure.DcName } else { $env:COMPUTERNAME })
        try {
            foreach ($z in @(Get-DnsServerZone -ComputerName $dnsTarget -ErrorAction Stop)) {
                $zt = "$(Get-Prop $z 'ZoneType')"
                $zn = "$(Get-Prop $z 'ZoneName')".ToLower()
                if ($zt -notmatch 'Forwarder|Stub') { continue }
                if (-not $zn -or $zn -eq '.' -or $zn -like '*.arpa' -or $zn -like '_msdcs.*') { continue }
                if ($known.ContainsKey($zn)) { continue }
                Add-DomainCandidate $bag $zn ('DNS on {0} has a {1} zone for this name, so someone arranged for this domain to find it' -f `
                    $dnsTarget, $(if ($zt -match 'Stub') { 'stub' } else { 'conditional forwarder' })) 'dns'
            }
        }
        catch { $res.Notes += ('DNS conditional forwarders on {0} could not be read: {1}' -f $dnsTarget, $_.Exception.Message) }
    }
    else {
        $res.Notes += 'DNS conditional forwarders were not read: the DnsServer PowerShell module is not installed on the machine that ran this report. Run it on a domain controller to include them.'
    }

    # ---- 5. SID history - accounts migrated in from another domain
    try {
        $bySid = @{}
        foreach ($r in @(Invoke-LdapSearch -Root (Get-DsPath $Structure.DomainDn) -Filter '(sIDHistory=*)' -Props @('samaccountname', 'sidhistory'))) {
            $sam = [string](Get-LdapVal $r 'samaccountname')
            foreach ($raw in (Get-LdapRawVals $r 'sidhistory')) {
                $dp = Get-SidDomainPart (ConvertTo-SidString $raw)
                if (-not $dp) { continue }
                if (-not $bySid.ContainsKey($dp)) { $bySid[$dp] = @() }
                if ($bySid[$dp] -notcontains $sam) { $bySid[$dp] += $sam }
            }
        }
        foreach ($k in $bySid.Keys) {
            $nm = $(if ($sidNames.ContainsKey($k)) { $sidNames[$k] } else { '' })
            $res.SidHistory += [pscustomobject]@{
                DomainSid = $k
                Domain    = $(if ($nm) { $nm } else { 'A domain that is not a current trust partner' })
                Known     = [bool]$nm
                Count     = @($bySid[$k]).Count
                Examples  = ((@($bySid[$k] | Select-Object -First 5)) -join ', ')
            }
            if (-not $nm) {
                Add-DomainCandidate $bag ('Unknown domain (SID {0})' -f $k) ('{0} account(s) carry SID history from this domain, which means they were migrated from it, e.g. {1}' -f `
                    @($bySid[$k]).Count, ((@($bySid[$k] | Select-Object -First 3)) -join ', ')) 'sidhistory'
            }
        }
    }
    catch { $res.Notes += ('SID history could not be read: {0}' -f $_.Exception.Message) }

    # ---- 6. foreign security principals left behind by a domain that is no longer a trust partner
    try {
        $byFsp = @{}
        foreach ($r in @(Invoke-LdapSearch -Root (Get-DsPath ('CN=ForeignSecurityPrincipals,{0}' -f $Structure.DomainDn)) `
                            -Filter '(objectClass=foreignSecurityPrincipal)' -Props @('name'))) {
            $fsid = [string](Get-LdapVal $r 'name')
            if ($fsid -notmatch '^S-1-5-21-') { continue }
            $dp = Get-SidDomainPart $fsid
            if ($sidNames.ContainsKey($dp)) { continue }
            if (-not $byFsp.ContainsKey($dp)) { $byFsp[$dp] = 0 }
            $byFsp[$dp] = $byFsp[$dp] + 1
        }
        foreach ($k in $byFsp.Keys) {
            Add-DomainCandidate $bag ('Unknown domain (SID {0})' -f $k) ('{0} group member reference(s) point at accounts in this domain, which is not a current trust partner' -f $byFsp[$k]) 'fsp'
        }
    }
    catch { $res.Notes += ('Foreign security principals could not be read: {0}' -f $_.Exception.Message) }

    # ---- 7. opt-in: domain controllers answering on the local subnet
    if ($Probe) {
        try {
            $pr = Find-SubnetDomainControllers
            $res.ProbeRan = $true
            $others = @($pr.Found | Where-Object { $_.Domain -and -not $known.ContainsKey("$($_.Domain)".ToLower()) })
            $res.ProbeText = ('Probed {0}. {1} domain controller(s) answered; {2} belong to a domain other than this one and its known partners.' -f `
                $(if (@($pr.Subnets).Count -gt 0) { (@($pr.Subnets) -join ', ') } else { 'no usable local subnet' }), @($pr.Found).Count, $others.Count)
            foreach ($f in $others) {
                Add-DomainCandidate $bag $f.Domain ('Domain controller {0} ({1}) answered on the local subnet' -f $(if ($f.Host) { $f.Host } else { 'name not given' }), $f.Address) 'probe'
            }
        }
        catch { $res.Notes += ('The subnet probe failed: {0}' -f $_.Exception.Message) }
    }
    else {
        $res.ProbeText = 'The local subnet was not probed for other domain controllers. That check is opt-in (-ProbeSubnets) because it is a port sweep.'
    }

    # ---- confirm each DNS-style name with one lookup
    $lookups = 0
    foreach ($k in @($bag.Keys)) {
        $cand = $bag[$k]
        if ($cand.Name -like 'unknown domain*') { $cand.Live = 'Cannot be looked up - only the SID is known'; continue }
        if ($cand.Sources -contains 'probe')   { $cand.Live = 'Yes'; continue }
        if ($lookups -ge 40) { continue }
        $lookups++
        $chk = Test-AdDomainDns $cand.Name
        $cand.Live = $chk.Live
        $cand.Dcs  = $chk.Dcs
    }

    # network paths: \\other.local\share names a domain, \\server.other.local\share names a host in one.
    foreach ($fq in @($uncSeen.Keys)) {
        if ($lookups -ge 40) { break }
        $names = @($fq)
        $i = $fq.IndexOf('.')
        if ($i -gt 0 -and $fq.Substring($i + 1) -match '\.') { $names += $fq.Substring($i + 1) }
        foreach ($nm in $names) {
            if ($known.ContainsKey($nm)) { break }
            $lookups++
            $chk = Test-AdDomainDns $nm
            if ($chk.Live -eq 'Yes') {
                Add-DomainCandidate $bag $nm ('A network path to {0} is written into the GPO "{1}"' -f $fq, $uncSeen[$fq]) 'gpo'
                $bag[$nm].Live = 'Yes'
                $bag[$nm].Dcs  = $chk.Dcs
                break
            }
        }
    }

    # A logon suffix that is not a live AD domain is normally just the public
    # e-mail domain. It is not evidence of another directory, so it is dropped.
    $rows = @()
    foreach ($k in @($bag.Keys)) {
        $cand = $bag[$k]
        $onlyWeak = (@($cand.Sources | Where-Object { $_ -ne 'upn' -and $_ -ne 'gpo' }).Count -eq 0)
        if ($onlyWeak -and $cand.Live -eq 'No') { continue }
        $rows += $cand
    }

    $res.Rows    = @(@($rows | Where-Object { $_.Live -eq 'Yes' } | Sort-Object Name) + @($rows | Where-Object { $_.Live -ne 'Yes' } | Sort-Object Name))
    $res.Checked = $true
    return $res
}

# ------------------------------------------------- cross-domain comparison --

function New-PartnerData {
    param([string]$Dns, [string]$Source)
    [pscustomobject]@{
        Domain    = $Dns
        Source    = $Source
        When      = ''
        Ok        = $false
        Error     = ''
        Users     = @()      # s = account, n = name, e = enabled
        Computers = @()      # s = name, n = operating system, e = enabled, l = last check-in
        Policy    = [pscustomobject]@{ MinLength = $null; MaxAge = $null; LockThreshold = $null }
    }
}

function Get-DomainHeadPolicy {
    <#
      Password and lockout policy as the DOMAIN ITSELF holds it - the values the
      domain controllers enforce, whichever GPO wrote them. Readable by any
      signed-in account, which is what makes a cross-domain comparison possible.
    #>
    param([string]$Path)
    $pol = [pscustomobject]@{ MinLength = $null; MaxAge = $null; LockThreshold = $null }
    try {
        $h = Invoke-LdapBaseRead -Path $Path -Props @('minpwdlength', 'maxpwdage', 'lockoutthreshold')
        if ($null -eq $h) { return $pol }
        $v = Get-LdapVal $h 'minpwdlength'
        if ($null -ne $v) { $pol.MinLength = [int]$v }
        $v = Get-LdapVal $h 'lockoutthreshold'
        if ($null -ne $v) { $pol.LockThreshold = [int]$v }
        $v = Get-LdapVal $h 'maxpwdage'
        if ($null -ne $v) {
            $ticks = [int64]$v
            # 0 and the most negative value both mean "never expires"
            if ($ticks -eq 0 -or $ticks -eq [int64]::MinValue) { $pol.MaxAge = 0 }
            else { $pol.MaxAge = [int][math]::Round([math]::Abs([double]$ticks) / 864000000000) }
        }
    }
    catch { }
    return $pol
}

function Get-PartnerLiveData {
    <#
      Read another domain directly. Only works where that domain accepts this
      account - that is, where IT trusts US (or both are in one forest) - and
      where selective authentication, firewalls and DNS all allow it.
    #>
    param([string]$Dns)

    $res = New-PartnerData -Dns $Dns -Source 'Read live through the trust'
    $res.When = (Get-Date).ToString('yyyy-MM-dd HH:mm')

    if (-not (Test-TcpPort -HostName $Dns -Port 389 -TimeoutMs 4000)) {
        $res.Error = ('No domain controller for {0} answered on LDAP (TCP 389) from the machine that ran this report. DNS may not resolve that domain here, or a firewall sits between the two.' -f $Dns)
        return $res
    }
    $dse = Get-RootDse -OnServer $Dns
    $pdn = [string]$dse['defaultNamingContext']
    if (-not $pdn) {
        $res.Error = ('{0} answered but did not return its directory header.' -f $Dns)
        return $res
    }

    try {
        $root = Get-DsPath -Dn $pdn -OnServer $Dns

        $users = @()
        foreach ($r in @(Invoke-LdapSearch -Root $root -Filter '(&(objectCategory=person)(objectClass=user))' `
                            -Props @('samaccountname', 'displayname', 'name', 'useraccountcontrol'))) {
            $uac = 0; [void][int]::TryParse("$(Get-LdapVal $r 'useraccountcontrol')", [ref]$uac)
            $nm = Get-LdapVal $r 'displayname'
            if (-not $nm) { $nm = Get-LdapVal $r 'name' }
            $users += [pscustomobject]@{ s = [string](Get-LdapVal $r 'samaccountname'); n = [string]$nm; e = (($uac -band 0x2) -eq 0) }
        }
        if ($users.Count -eq 0) {
            $res.Error = ('{0} answered but returned no accounts to this sign-in. The trust does not run in the direction that lets this domain read it, or selective authentication is on.' -f $Dns)
            return $res
        }

        $comps = @()
        foreach ($r in @(Invoke-LdapSearch -Root $root -Filter '(objectCategory=computer)' `
                            -Props @('name', 'operatingsystem', 'useraccountcontrol', 'lastlogontimestamp'))) {
            $uac = 0; [void][int]::TryParse("$(Get-LdapVal $r 'useraccountcontrol')", [ref]$uac)
            $ll = ConvertFrom-AdFileTime (Get-LdapVal $r 'lastlogontimestamp')
            $comps += [pscustomobject]@{
                s = [string](Get-LdapVal $r 'name')
                n = [string](Get-LdapVal $r 'operatingsystem')
                e = (($uac -band 0x2) -eq 0)
                l = $(if ($ll) { ([datetime]$ll).ToString('yyyy-MM-dd') } else { '' })
            }
        }

        $res.Users     = @($users)
        $res.Computers = @($comps)
        $res.Policy    = Get-DomainHeadPolicy -Path $root
        $res.Ok        = $true
    }
    catch {
        $res.Error = ('{0} refused the query: {1}' -f $Dns, $_.Exception.Message)
    }
    return $res
}

function ConvertFrom-PartnerSnapshot {
    <# Another domain's ad-snapshot.json, in the same shape as a live read. #>
    param($Snap, [string]$File)

    $dns = [string](Get-Prop $Snap 'Domain')
    $res = New-PartnerData -Dns $dns -Source 'Snapshot file from a separate scan of that domain'
    $gen = Get-Prop $Snap 'Generated'
    try { if ($gen) { $res.When = ([datetime]$gen).ToString('yyyy-MM-dd HH:mm') } } catch { }

    $users = @()
    foreach ($u in @(Get-Prop $Snap 'Users')) {
        $s = Get-Prop $u 's'
        if (-not $s) { continue }
        $users += [pscustomobject]@{ s = [string]$s; n = [string](Get-Prop $u 'n'); e = [bool](Get-Prop $u 'e') }
    }
    $comps = @()
    foreach ($c in @(Get-Prop $Snap 'Computers')) {
        $s = Get-Prop $c 's'
        if (-not $s) { continue }
        $comps += [pscustomobject]@{ s = [string]$s; n = [string](Get-Prop $c 'n'); e = [bool](Get-Prop $c 'e'); l = [string](Get-Prop $c 'l') }
    }
    $res.Users     = @($users)
    $res.Computers = @($comps)

    # newer snapshots carry the policy outright; older ones only carry the GPO settings it came from
    $pol = Get-Prop $Snap 'Policy'
    if ($null -ne $pol) {
        foreach ($k in @('MinLength', 'MaxAge', 'LockThreshold')) {
            $v = Get-Prop $pol $k
            if ($null -ne $v) { $res.Policy.$k = [int]$v }
        }
    }
    else {
        foreach ($fs in @(Get-Prop $Snap 'FocusSettings')) {
            $n = [string](Get-Prop $fs 'n')
            $v = [string](Get-Prop $fs 'v')
            if     ($n -match 'MinimumPasswordLength|Minimum password length') { $res.Policy.MinLength     = Get-PwdNumber $v }
            elseif ($n -match 'MaximumPasswordAge|Maximum password age')       { $res.Policy.MaxAge        = Get-PwdNumber $v }
            elseif ($n -match 'LockoutBadCount|Account lockout threshold')     { $res.Policy.LockThreshold = Get-PwdNumber $v }
        }
    }

    if ($users.Count -eq 0 -and $comps.Count -eq 0) {
        $res.Error = ('The snapshot for {0} ({1}) holds no account list - it was produced with -SkipUserDrift or -SkipCleanup, or without Active Directory access. Re-run the scan of that domain without those switches.' -f $dns, $File)
    }
    else { $res.Ok = $true }
    return $res
}

function Format-PolicyValue {
    param([string]$Kind, $Value)
    if ($null -eq $Value) { return 'Not available' }
    switch ($Kind) {
        'len'  { return ('{0} characters' -f $Value) }
        'age'  { if ([int]$Value -eq 0) { return 'Never expires' } else { return ('{0} days' -f $Value) } }
        'lock' { if ([int]$Value -eq 0) { return 'Disabled - accounts never lock' } else { return ('{0} failed attempts' -f $Value) } }
    }
    return "$Value"
}

function Compare-DomainData {
    <# This domain against one other: who and what exists in both, and how the policies differ. #>
    param($HereUsers, $HereComputers, $HerePolicy, $There, [string]$Relationship)

    $res = [pscustomobject]@{
        Domain       = $There.Domain
        Relationship = $Relationship
        Source       = $There.Source
        When         = $There.When
        Ok           = $There.Ok
        Error        = $There.Error
        UsersHere    = @($HereUsers).Count
        UsersThere   = @($There.Users).Count
        CompsHere    = @($HereComputers).Count
        CompsThere   = @($There.Computers).Count
        DupUsers     = @()
        DupComputers = @()
        AllUsers     = @()      # every account in either domain, marked Both / Here / There
        AllComputers = @()      # every computer in either domain, marked Both / Here / There
        Policy       = @()
        PolicyDiff   = 0
        WksHere      = @($HereComputers | Where-Object { $_.Enabled -and -not $_.IsServer }).Count
        SrvHere      = @($HereComputers | Where-Object { $_.Enabled -and $_.IsServer }).Count
        WksThere     = 0
        SrvThere     = 0
    }
    if (-not $There.Ok) { return $res }

    $res.WksThere = @($There.Computers | Where-Object { $_.e -and ("$($_.n)" -notmatch 'Server') }).Count
    $res.SrvThere = @($There.Computers | Where-Object { $_.e -and ("$($_.n)" -match 'Server') }).Count

    $thereU = @{}
    foreach ($u in @($There.Users)) { if ($u.s) { $thereU["$($u.s)".ToLower()] = $u } }
    $dupU = @()
    foreach ($u in @($HereUsers)) {
        $k = "$($u.Sam)".ToLower()
        if (-not $k -or $k.EndsWith('$') -or ($script:BuiltinSams -contains $k)) { continue }
        if (-not $thereU.ContainsKey($k)) { continue }
        $o = $thereU[$k]
        $dupU += [pscustomobject]@{
            Sam          = $u.Sam
            NameHere     = $u.Name
            EnabledHere  = [bool]$u.Enabled
            Privileged   = [string]$u.Privileged
            NameThere    = [string]$o.n
            EnabledThere = [bool]$o.e
            BothEnabled  = ([bool]$u.Enabled -and [bool]$o.e)
        }
    }
    $res.DupUsers = @($dupU | Sort-Object Sam)

    $thereC = @{}
    foreach ($c in @($There.Computers)) { if ($c.s) { $thereC["$($c.s)".ToLower()] = $c } }
    $dupC = @()
    foreach ($c in @($HereComputers)) {
        $k = "$($c.Name)".ToLower()
        if (-not $k -or -not $thereC.ContainsKey($k)) { continue }
        $o  = $thereC[$k]
        $lh = $(if ($c.LastLogon) { ([datetime]$c.LastLogon).ToString('yyyy-MM-dd') } else { '' })
        $lt = [string]$o.l

        # a computer is joined to one domain at a time, so the newer check-in is the live one
        $live = 'Cannot tell - neither side has a check-in on record'
        if ($lh -and $lt) {
            if     ($lh -gt $lt) { $live = 'This domain' }
            elseif ($lt -gt $lh) { $live = [string]$There.Domain }
            else                 { $live = 'Same day on both' }
        }
        elseif ($lt) { $live = [string]$There.Domain }
        elseif ($lh) { $live = ('Cannot tell - no check-in date was supplied for {0}' -f $There.Domain) }

        $dupC += [pscustomobject]@{
            Name         = $c.Name
            OSHere       = [string]$c.OS
            EnabledHere  = [bool]$c.Enabled
            LastHere     = $lh
            OSThere      = [string]$o.n
            EnabledThere = [bool]$o.e
            LastThere    = $lt
            LiveIn       = $live
            BothEnabled  = ([bool]$c.Enabled -and [bool]$o.e)
        }
    }
    $res.DupComputers = @($dupC | Sort-Object Name)

    # ---- the whole population of both domains in one list, so the split is visible
    $hereU = @{}
    $allU  = @()
    foreach ($u in @($HereUsers)) {
        $k = "$($u.Sam)".ToLower()
        if (-not $k -or $k.EndsWith('$') -or ($script:BuiltinSams -contains $k)) { continue }
        $hereU[$k] = $true
        $inBoth = $thereU.ContainsKey($k)
        $allU += [pscustomobject]@{
            Sam          = $u.Sam
            Name         = $u.Name
            Where        = $(if ($inBoth) { 'Both' } else { 'Here' })
            EnabledHere  = [bool]$u.Enabled
            EnabledThere = $(if ($inBoth) { [bool]$thereU[$k].e } else { $null })
            Privileged   = [string]$u.Privileged
        }
    }
    foreach ($u in @($There.Users)) {
        $k = "$($u.s)".ToLower()
        if (-not $k -or $k.EndsWith('$') -or ($script:BuiltinSams -contains $k) -or $hereU.ContainsKey($k)) { continue }
        $allU += [pscustomobject]@{
            Sam = [string]$u.s; Name = [string]$u.n; Where = 'There'
            EnabledHere = $null; EnabledThere = [bool]$u.e; Privileged = ''
        }
    }
    $res.AllUsers = @($allU | Sort-Object Sam)

    $hereC   = @{}
    $allC    = @()
    $liveMap = @{}
    foreach ($x in $dupC) { $liveMap["$($x.Name)".ToLower()] = $x.LiveIn }
    foreach ($c in @($HereComputers)) {
        $k = "$($c.Name)".ToLower()
        if (-not $k) { continue }
        $hereC[$k] = $true
        $inBoth = $thereC.ContainsKey($k)
        $allC += [pscustomobject]@{
            Name         = $c.Name
            Where        = $(if ($inBoth) { 'Both' } else { 'Here' })
            OS           = [string]$c.OS
            IsServer     = [bool]$c.IsServer
            EnabledHere  = [bool]$c.Enabled
            LastHere     = $(if ($c.LastLogon) { ([datetime]$c.LastLogon).ToString('yyyy-MM-dd') } else { '' })
            EnabledThere = $(if ($inBoth) { [bool]$thereC[$k].e } else { $null })
            LastThere    = $(if ($inBoth) { [string]$thereC[$k].l } else { '' })
            JoinedTo     = $(if ($inBoth) { [string]$liveMap[$k] } else { 'This domain' })
        }
    }
    foreach ($c in @($There.Computers)) {
        $k = "$($c.s)".ToLower()
        if (-not $k -or $hereC.ContainsKey($k)) { continue }
        $allC += [pscustomobject]@{
            Name = [string]$c.s; Where = 'There'; OS = [string]$c.n; IsServer = ("$($c.n)" -match 'Server')
            EnabledHere = $null; LastHere = ''; EnabledThere = [bool]$c.e; LastThere = [string]$c.l
            JoinedTo = [string]$There.Domain
        }
    }
    $res.AllComputers = @($allC | Sort-Object Name)

    $pairs = @(
        @{ Label = 'Minimum password length'; Kind = 'len';  Here = $HerePolicy.MinLength;     There = $There.Policy.MinLength },
        @{ Label = 'Maximum password age';    Kind = 'age';  Here = $HerePolicy.MaxAge;        There = $There.Policy.MaxAge },
        @{ Label = 'Account lockout threshold'; Kind = 'lock'; Here = $HerePolicy.LockThreshold; There = $There.Policy.LockThreshold }
    )
    $prow = @()
    $diff = 0
    foreach ($p in $pairs) {
        $h = $p['Here']; $t = $p['There']
        $state = 'Cannot compare'
        if ($null -ne $h -and $null -ne $t) {
            if ([int]$h -eq [int]$t) { $state = 'Same' } else { $state = 'Different'; $diff++ }
        }
        $prow += [pscustomobject]@{
            Setting = $p['Label']
            Here    = (Format-PolicyValue $p['Kind'] $h)
            There   = (Format-PolicyValue $p['Kind'] $t)
            State   = $state
        }
    }
    $res.Policy     = @($prow)
    $res.PolicyDiff = $diff
    return $res
}

# ------------------------------------------- Microsoft Entra ID and Intune --

function Get-EntraIntuneState {
    <#
      What on-premises Active Directory shows about its connection to Microsoft
      Entra ID and Intune. AD holds the footprints of that connection - the sync
      account, the hybrid-join pointer, the single sign-on account, the device
      certificates, the enrollment GPO - but not the cloud side. Whether sync
      cycles succeed, which devices Entra ID holds, and which Intune policies
      are assigned all live in the tenant and are NOT read here.
    #>
    param($Users, $Computers, $Records)

    $res = [pscustomobject]@{
        Checked         = $false
        Error           = ''
        SyncAccounts    = @()
        CloudSyncAgents = @()
        SyncedUsers     = $null
        SyncedNote      = ''
        Sso             = $null
        CloudKerberos   = $false
        Scp             = [pscustomobject]@{ Checked = $false; Present = $false; TenantName = ''; TenantId = ''; Error = '' }
        HybridComputers = $null
        JoinGpo         = @()
        EnrollGpo       = @()
        EnrollState     = 'Not configured'
        Local           = $null
        Connected       = $false
    }

    $now = Get-Date

    $dse = Get-RootDse -OnServer $script:DsServer
    $dn  = [string]$dse['defaultNamingContext']
    if (-not $dn) {
        $res.Error = 'The directory did not answer an LDAP query, so the Entra ID and Intune footprints could not be read.'
        return $res
    }

    # ---- 1. Entra Connect Sync leaves an MSOL_ (or older AAD_) account in the domain
    foreach ($u in @($Users)) {
        $sam = "$($u.SamAccountName)"
        if ($sam -notmatch '^(MSOL_|AAD_)') { continue }
        $desc   = [string](Get-Prop $u 'Description')
        $server = ''
        $tenant = ''
        if ($desc -match 'running on computer\s+(\S+)') { $server = $Matches[1] }
        if ($desc -match 'synchronize to tenant\s+(\S+)') { $tenant = $Matches[1].TrimEnd('.') }
        $ll = Get-Prop $u 'LastLogonDate'
        $en = Get-Prop $u 'Enabled'
        $res.SyncAccounts += [pscustomobject]@{
            Sam        = $sam
            Server     = $server
            Tenant     = $tenant
            Enabled    = $(if ($null -ne $en) { [bool]$en } else { $true })
            LastLogon  = $ll
            DaysIdle   = $(if ($ll) { [int]($now - [datetime]$ll).TotalDays } else { $null })
            PwdLastSet = (Get-Prop $u 'PasswordLastSet')
        }
    }

    # ---- 2. Entra Cloud Sync uses a provisioning-agent gMSA instead
    try {
        foreach ($r in @(Invoke-LdapSearch -Root (Get-DsPath $dn) `
                            -Filter '(&(objectClass=msDS-GroupManagedServiceAccount)(sAMAccountName=pGMSA_*))' -Props @('samaccountname', 'whencreated'))) {
            $res.CloudSyncAgents += [string](Get-LdapVal $r 'samaccountname')
        }
    }
    catch { }

    # ---- 3. accounts carrying the sync anchor that Entra Connect writes back
    try {
        $res.SyncedUsers = @(Invoke-LdapSearch -Root (Get-DsPath $dn) `
                                -Filter '(&(objectCategory=person)(objectClass=user)(mS-DS-ConsistencyGuid=*))' -Props @('samaccountname')).Count
    }
    catch { $res.SyncedNote = ('The sync anchor could not be counted: {0}' -f $_.Exception.Message) }

    # ---- 4. seamless single sign-on, and the cloud Kerberos trust object
    foreach ($c in @($Computers)) {
        $nm = "$($c.Name)"
        if ($nm -eq 'AZUREADSSOACC') {
            $pls = Get-Prop $c 'PasswordLastSet'
            $res.Sso = [pscustomobject]@{
                PwdLastSet = $pls
                AgeDays    = $(if ($pls) { [int]($now - [datetime]$pls).TotalDays } else { $null })
                Enabled    = [bool](Get-Prop $c 'Enabled')
            }
        }
        if ($nm -eq 'AzureADKerberos') { $res.CloudKerberos = $true }
    }

    # ---- 5. the hybrid-join pointer (service connection point) in the forest configuration
    try {
        $cfg = [string]$dse['configurationNamingContext']
        if ($cfg) {
            $res.Scp.Checked = $true
            try {
                $scp = Invoke-LdapBaseRead -Path (Get-DsPath ('CN=62a0ff2e-97b9-4513-943f-0d221bd30080,CN=Device Registration Configuration,CN=Services,{0}' -f $cfg)) -Props @('keywords')
                if ($null -ne $scp) {
                    $res.Scp.Present = $true
                    foreach ($kw in @(Get-LdapVals $scp 'keywords')) {
                        if ($kw -match '^azureADName:(.+)$') { $res.Scp.TenantName = $Matches[1] }
                        if ($kw -match '^azureADId:(.+)$')   { $res.Scp.TenantId   = $Matches[1] }
                    }
                }
            }
            catch {
                # "no such object" is the normal answer when hybrid join was never set up
                if ("$($_.Exception.Message)" -notmatch 'no such object|0x80072030|does not exist') { $res.Scp.Error = $_.Exception.Message }
            }
        }
    }
    catch { $res.Scp.Error = $_.Exception.Message }

    # ---- 6. computers that have published a device certificate - the step a machine completes for hybrid join
    try {
        $res.HybridComputers = @(Invoke-LdapSearch -Root (Get-DsPath $dn) `
                                    -Filter '(&(objectCategory=computer)(userCertificate=*))' -Props @('name')).Count
    }
    catch { }

    # ---- 7. Group Policy: device registration, and Intune automatic enrollment
    foreach ($r in @($Records)) {
        foreach ($sx in (@($r.Computer) + @($r.User))) {
            $hay = ('{0} | {1}' -f $sx.Container, $sx.Name)
            $row = $null
            if ($hay -match 'automatic MDM enrollment|Auto MDM Enrollment|AutoEnrollMDM|Disable MDM Enrollment|Windows Components[\\/]MDM') {
                $row = [pscustomobject]@{ What = 'Enroll'; Gpo = $r.Gpo.DisplayName; Anchor = $r.Anchor; Applying = [bool]$r.Applying
                    LinkPaths = [string]$r.LinkPaths; Side = [string]$sx.Side; Name = [string]$sx.Name; Value = [string]$sx.Value }
                $res.EnrollGpo += $row
            }
            elseif ($hay -match 'Register domain[- ]joined computers? as devices?|Device Registration|\\CDJ\\AAD|Workplace Join') {
                $row = [pscustomobject]@{ What = 'Join'; Gpo = $r.Gpo.DisplayName; Anchor = $r.Anchor; Applying = [bool]$r.Applying
                    LinkPaths = [string]$r.LinkPaths; Side = [string]$sx.Side; Name = [string]$sx.Name; Value = [string]$sx.Value }
                $res.JoinGpo += $row
            }
        }
    }
    $enrollOn = @($res.EnrollGpo | Where-Object { $_.Name -match 'automatic MDM enrollment|Auto MDM Enrollment|AutoEnrollMDM' -and $_.Value -match '^\s*Enabled|\b1\b' })
    if (@($enrollOn | Where-Object { $_.Applying }).Count -gt 0) { $res.EnrollState = 'On' }
    elseif ($enrollOn.Count -gt 0)                               { $res.EnrollState = 'Configured but not applying' }
    elseif (@($res.EnrollGpo).Count -gt 0)                       { $res.EnrollState = 'Present but not switched on' }

    # ---- 8. this one computer's own registration state, as a single sample
    try {
        if (Get-Command dsregcmd.exe -ErrorAction SilentlyContinue) {
            $lines = @(& { $ErrorActionPreference = 'Continue'; dsregcmd.exe /status 2>&1 })
            $kv = @{}
            foreach ($ln in $lines) {
                if ("$ln" -match '^\s*([A-Za-z]+)\s*:\s*(.*)$') { $kv[$Matches[1]] = $Matches[2].Trim() }
            }
            if ($kv.Count -gt 0) {
                $res.Local = [pscustomobject]@{
                    Computer     = "$env:COMPUTERNAME"
                    AzureAdJoined = $(if ($kv.ContainsKey('AzureAdJoined')) { $kv['AzureAdJoined'] } else { '' })
                    DomainJoined = $(if ($kv.ContainsKey('DomainJoined')) { $kv['DomainJoined'] } else { '' })
                    TenantName   = $(if ($kv.ContainsKey('TenantName')) { $kv['TenantName'] } else { '' })
                    MdmUrl       = $(if ($kv.ContainsKey('MdmUrl')) { $kv['MdmUrl'] } else { '' })
                }
            }
        }
    }
    catch { }

    $res.Connected = ((@($res.SyncAccounts).Count -gt 0) -or (@($res.CloudSyncAgents).Count -gt 0) -or $res.Scp.Present)
    $res.Checked   = $true
    return $res
}

function Get-EntraSummaryRows {
    <#
      The six questions, each with a plain answer and the evidence behind it.
      Used by the detailed page, the committee report and the CSV, so all three
      say the same thing.
    #>
    param($State)

    $rows = @()
    $sync = @($State.SyncAccounts)
    $live = @($sync | Where-Object { $_.Enabled -and $null -ne $_.DaysIdle -and $_.DaysIdle -le 30 })

    # 1. is sync set up
    if ($sync.Count -gt 0 -or @($State.CloudSyncAgents).Count -gt 0) {
        $ev = @()
        foreach ($a in $sync) {
            $ev += ('{0}{1}{2}' -f $a.Sam, $(if ($a.Server) { ' on server ' + $a.Server } else { '' }), $(if ($a.Tenant) { ', to tenant ' + $a.Tenant } else { '' }))
        }
        foreach ($g in @($State.CloudSyncAgents)) { $ev += ('Cloud Sync provisioning agent account {0}' -f $g) }
        $rows += [pscustomobject]@{ Question = 'Is directory sync to Microsoft Entra ID set up?'; Answer = 'Yes'; Tone = 'ok'
            Evidence = ('{0} sync installation account(s) found: {1}.' -f ($sync.Count + @($State.CloudSyncAgents).Count), ($ev -join '; ')) }
    }
    else {
        $rows += [pscustomobject]@{ Question = 'Is directory sync to Microsoft Entra ID set up?'; Answer = 'No sync account found'; Tone = 'bad'
            Evidence = 'No Entra Connect Sync account (MSOL_...) and no Cloud Sync agent account (pGMSA_...) exists in this domain. Accounts here are not being synchronised to Microsoft Entra ID from this domain.' }
    }

    # 2. is it running
    if ($sync.Count -gt 0) {
        $ev = @()
        foreach ($a in $sync) {
            $ev += ('{0}: {1}{2}' -f $a.Sam,
                $(if ($null -eq $a.DaysIdle) { 'has never signed in' } else { ('last signed in {0} day(s) ago' -f $a.DaysIdle) }),
                $(if (-not $a.Enabled) { ', account disabled' } else { '' }))
        }
        $ans = 'No recent activity'; $tone = 'bad'
        if ($live.Count -gt 0) { $ans = 'Yes, by its sign-in activity'; $tone = 'ok' }
        $extra = ''
        if ($sync.Count -gt 1) { $extra = (' {0} installation accounts exist. Only one sync server should be active; the others are leftovers from an earlier installation and can be removed once that is established.' -f $sync.Count) }
        $rows += [pscustomobject]@{ Question = 'Is the sync running?'; Answer = $ans; Tone = $tone
            Evidence = (($ev -join '; ') + '. Active Directory records sign-ins with up to a 14-day lag, and cannot show whether each sync cycle succeeds. That is on the Entra side.' + $extra) }
    }
    elseif (@($State.CloudSyncAgents).Count -gt 0) {
        $rows += [pscustomobject]@{ Question = 'Is the sync running?'; Answer = 'Not visible from Active Directory'; Tone = ''
            Evidence = 'Cloud Sync runs from an agent and reports its health in the Entra admin center. Active Directory holds no record of it.' }
    }
    else {
        $rows += [pscustomobject]@{ Question = 'Is the sync running?'; Answer = 'No'; Tone = 'bad'; Evidence = 'There is no sync installation to run.' }
    }

    # 3. how many accounts are synced
    if ($null -ne $State.SyncedUsers) {
        $rows += [pscustomobject]@{ Question = 'How many accounts carry the sync anchor?'; Answer = ('{0} account(s)' -f $State.SyncedUsers); Tone = ''
            Evidence = $(if ($State.SyncedUsers -eq 0 -and $sync.Count -gt 0) { 'No account carries ms-DS-ConsistencyGuid. Older installations use objectGUID as the anchor and write nothing back, so this does not prove that nothing is synced.' }
                         else { 'Entra Connect writes ms-DS-ConsistencyGuid onto each account it synchronises. Accounts without it are not in scope of the sync, or have not been synced yet.' }) }
    }

    # 4. hybrid join
    $joinOn = @($State.JoinGpo | Where-Object { $_.Applying })
    if ($State.Scp.Present) {
        $rows += [pscustomobject]@{ Question = 'Are computers set up for Entra hybrid join?'; Answer = 'Yes'; Tone = 'ok'
            Evidence = ('The forest holds the hybrid-join pointer for tenant {0}{1}. {2}{3}' -f `
                $(if ($State.Scp.TenantName) { $State.Scp.TenantName } else { '(name not recorded)' }),
                $(if ($State.Scp.TenantId) { ' (' + $State.Scp.TenantId + ')' } else { '' }),
                $(if ($null -ne $State.HybridComputers) { ('{0} computer account(s) have published a device certificate, the step a computer completes to register.' -f $State.HybridComputers) } else { '' }),
                $(if ($joinOn.Count -gt 0) { (' Device registration is also set by Group Policy in: {0}.' -f ((@($joinOn | ForEach-Object { $_.Gpo } | Select-Object -Unique)) -join '; ')) } else { '' })) }
    }
    elseif ($joinOn.Count -gt 0) {
        $rows += [pscustomobject]@{ Question = 'Are computers set up for Entra hybrid join?'; Answer = 'By Group Policy only'; Tone = 'warn'
            Evidence = ('There is no forest-wide hybrid-join pointer, but device registration is set by Group Policy in: {0}. {1}' -f `
                ((@($joinOn | ForEach-Object { $_.Gpo } | Select-Object -Unique)) -join '; '),
                $(if ($null -ne $State.HybridComputers) { ('{0} computer account(s) have published a device certificate.' -f $State.HybridComputers) } else { '' })) }
    }
    elseif ($State.Scp.Checked) {
        $rows += [pscustomobject]@{ Question = 'Are computers set up for Entra hybrid join?'; Answer = 'No'; Tone = 'bad'
            Evidence = ('No hybrid-join pointer exists in the forest configuration and no applying GPO registers computers as devices. Domain computers are not being registered with Microsoft Entra ID.{0}' -f `
                $(if ($State.HybridComputers) { (' {0} computer account(s) nonetheless hold a certificate in userCertificate, which another product may have published.' -f $State.HybridComputers) } else { '' })) }
    }
    else {
        $rows += [pscustomobject]@{ Question = 'Are computers set up for Entra hybrid join?'; Answer = 'Not checked'; Tone = 'bad'
            Evidence = ('The forest configuration could not be read. {0}' -f $State.Scp.Error) }
    }

    # 5. seamless SSO
    if ($null -ne $State.Sso) {
        $old = ($null -ne $State.Sso.AgeDays -and $State.Sso.AgeDays -gt 30)
        $rows += [pscustomobject]@{ Question = 'Is seamless single sign-on enabled?'; Answer = $(if ($old) { 'Yes, key overdue for rollover' } else { 'Yes' }); Tone = $(if ($old) { 'warn' } else { 'ok' })
            Evidence = ('The AZUREADSSOACC computer account exists. Its Kerberos key was last changed {0}. Microsoft recommends rolling that key over at least every 30 days, because anyone who obtains it can sign in to Entra ID as any synced user.' -f `
                $(if ($null -ne $State.Sso.AgeDays) { ('{0} day(s) ago' -f $State.Sso.AgeDays) } else { 'at an unknown date' })) }
    }
    else {
        $rows += [pscustomobject]@{ Question = 'Is seamless single sign-on enabled?'; Answer = 'No'; Tone = ''
            Evidence = 'There is no AZUREADSSOACC computer account in this domain.' }
    }

    # 6. Intune auto-enrollment
    $enr = @($State.EnrollGpo)
    switch ($State.EnrollState) {
        'On' {
            $on = @($enr | Where-Object { $_.Applying })
            $rows += [pscustomobject]@{ Question = 'Is Intune automatic enrollment switched on by Group Policy?'; Answer = 'Yes'; Tone = 'ok'
                Evidence = ('Set in {0}, applying to: {1}.' -f ((@($on | ForEach-Object { $_.Gpo } | Select-Object -Unique)) -join '; '),
                    ((@($on | ForEach-Object { $_.LinkPaths } | Where-Object { $_ } | Select-Object -Unique)) -join '; ')) }
        }
        'Configured but not applying' {
            $rows += [pscustomobject]@{ Question = 'Is Intune automatic enrollment switched on by Group Policy?'; Answer = 'Configured but not applying'; Tone = 'warn'
                Evidence = ('The setting exists in {0}, but that GPO is unlinked or disabled, so no computer receives it.' -f ((@($enr | ForEach-Object { $_.Gpo } | Select-Object -Unique)) -join '; ')) }
        }
        'Present but not switched on' {
            $rows += [pscustomobject]@{ Question = 'Is Intune automatic enrollment switched on by Group Policy?'; Answer = 'No'; Tone = 'bad'
                Evidence = ('MDM enrollment settings exist in {0} but none of them enables automatic enrollment.' -f ((@($enr | ForEach-Object { $_.Gpo } | Select-Object -Unique)) -join '; ')) }
        }
        default {
            $rows += [pscustomobject]@{ Question = 'Is Intune automatic enrollment switched on by Group Policy?'; Answer = 'No'; Tone = 'bad'
                Evidence = 'No GPO sets "Enable automatic MDM enrollment using default Azure AD credentials". Domain computers are not being told to enroll in Intune by Group Policy. They can still be enrolled another way, such as Autopilot, co-management or by hand.' }
        }
    }

    # 7. are Intune policies being deployed
    $loc = ''
    if ($null -ne $State.Local) {
        $loc = (' As a single sample, the computer that ran this report ({0}) reports: Entra joined {1}, domain joined {2}, MDM enrollment address {3}.' -f `
            $State.Local.Computer, $(if ($State.Local.AzureAdJoined) { $State.Local.AzureAdJoined } else { 'not stated' }),
            $(if ($State.Local.DomainJoined) { $State.Local.DomainJoined } else { 'not stated' }),
            $(if ($State.Local.MdmUrl) { 'present, so it is enrolled' } else { 'absent, so it is not enrolled' }))
    }
    $rows += [pscustomobject]@{ Question = 'Are Intune policies being deployed?'; Answer = 'Not visible from Active Directory'; Tone = ''
        Evidence = ('Intune policies, their assignments and each device''s compliance are held in the Microsoft 365 tenant. Nothing in Active Directory records them, so this report cannot say. Read them from the Intune admin center or a tenant-side report.' + $loc) }

    return @($rows)
}

# ============================================================== gather ======

$domStruct     = New-DomainStructure
$foreignPriv   = @()
$otherDomains  = [pscustomobject]@{ Checked = $false; Rows = @(); SidHistory = @(); Notes = @(); ProbeRan = $false; ProbeText = '' }
$compInv       = [pscustomobject]@{ Checked = $false; Error = ''; Rows = @() }
$domCompare    = @()      # one entry per other domain that was, or should have been, compared
$herePolicy    = [pscustomobject]@{ MinLength = $null; MaxAge = $null; LockThreshold = $null }

# ---- every computer account, for the inventory and for the comparison
if ($adAvailable) {
    Write-Step 'Building the full computer inventory'
    try {
        $ciNow  = Get-Date
        $ciRows = @()
        foreach ($c in @(Get-DirComputers -Server $Server)) {
            $nm = "$($c.Name)"
            if (-not $nm) { continue }
            $ll = Get-Prop $c 'LastLogonDate'
            $wc = Get-Prop $c 'whenCreated'
            $os = [string](Get-Prop $c 'OperatingSystem')
            $ou = (("$($c.DistinguishedName)" -split ',', 2)[1])
            $ciRows += [pscustomobject]@{
                Name        = $nm
                DnsName     = [string](Get-Prop $c 'DNSHostName')
                OS          = $os
                Enabled     = [bool](Get-Prop $c 'Enabled')
                IsServer    = ($os -match 'Server')
                IsDc        = ("$ou" -match '^OU=Domain Controllers,')
                OU          = $ou
                LastLogon   = $ll
                DaysIdle    = $(if ($ll) { [int]($ciNow - [datetime]$ll).TotalDays } elseif ($wc) { [int]($ciNow - [datetime]$wc).TotalDays } else { $null })
                PwdLastSet  = (Get-Prop $c 'PasswordLastSet')
                Created     = $wc
                Description = [string](Get-Prop $c 'Description')
                InOther     = ''
            }
        }
        $compInv.Rows    = @($ciRows | Sort-Object Name)
        $compInv.Checked = $true
    }
    catch { $compInv.Error = $_.Exception.Message; Write-Warn ("Computer inventory failed: {0}" -f $_.Exception.Message) }
}
else { $compInv.Error = $script:AdSkipReason }

if ($SkipDomainStructure) {
    $domStruct.Error = 'Skipped - the report was run with -SkipDomainStructure.'
}
elseif (-not $adAvailable) {
    $domStruct.Error = $script:AdSkipReason
}
else {
    Write-Step 'Reading forest structure and trusts'
    try { $domStruct = Get-DomainStructure }
    catch {
        $domStruct = New-DomainStructure
        $domStruct.Error = $_.Exception.Message
        Write-Warn ("Forest and trust discovery failed: {0}" -f $_.Exception.Message)
    }

    if ($domStruct.Checked) {
        foreach ($t in @($domStruct.Trusts)) {
            if ($t.TrustAccount) { $script:TrustAccounts["$($t.TrustAccount)".ToLower()] = $t.Partner }
        }

        try { $foreignPriv = @(Get-ForeignPrivilegedMembers -Structure $domStruct) }
        catch { Write-Warn ("Foreign privileged-member check failed: {0}" -f $_.Exception.Message) }

        Write-Step 'Looking for evidence of other Active Directory domains'
        if ($ProbeSubnets) { Write-Step '              -ProbeSubnets is on: testing TCP 389 across the local /24 subnet(s)' }
        try {
            $otherDomains = Get-OtherDomainIndicators -Structure $domStruct -Users @(Get-DirUsers -Server $Server) `
                                -Computers @(Get-DirComputers -Server $Server) -Settings $flatSettings -Probe:$ProbeSubnets
        }
        catch { Write-Warn ("Other-domain indicator search failed: {0}" -f $_.Exception.Message) }

        $herePolicy = Get-DomainHeadPolicy -Path (Get-DsPath $domStruct.DomainDn)
    }
}

# the GPO-derived values stand in where the domain head could not be read
if ($null -eq $herePolicy.MinLength -and @($pwdStates).Count -gt 0) { $herePolicy.MinLength = $pwdStates[0].MinLength }
if ($null -eq $herePolicy.MaxAge    -and @($pwdStates).Count -gt 0) { $herePolicy.MaxAge    = $pwdStates[0].MaxAge }
if ($null -eq $herePolicy.LockThreshold) {
    $lk = @($focus['lockout'] | Where-Object { $_.Applying -and $_.Name -match 'LockoutBadCount|Account lockout threshold' })
    if ($lk.Count -gt 0) { $herePolicy.LockThreshold = Get-PwdNumber $lk[0].Value }
}

# ---- which other domains are there to compare against, and from what source
if (-not $SkipDomainStructure -and $adAvailable -and $userInv.Checked) {

    $thisLower = "$($domStruct.ThisDns)".ToLower()
    if (-not $thisLower) { $thisLower = "$Domain".ToLower() }

    # snapshots of OTHER domains: named on the command line, or sitting under the output folder
    $snapFiles = @()
    foreach ($cp in @($CompareSnapshot)) {
        if (-not $cp) { continue }
        try {
            if (Test-Path -LiteralPath $cp -PathType Leaf) { $snapFiles += (Resolve-Path -LiteralPath $cp).Path }
            elseif (Test-Path -LiteralPath $cp -PathType Container) {
                $snapFiles += @(Get-ChildItem -LiteralPath $cp -Filter 'ad-snapshot.json' -File -Recurse -Depth 2 -ErrorAction SilentlyContinue |
                                    ForEach-Object { $_.FullName })
            }
            else { Write-Warn ("-CompareSnapshot path not found: {0}" -f $cp) }
        }
        catch { Write-Warn ("-CompareSnapshot path could not be read: {0}" -f $cp) }
    }
    $snapRoots = @($OutputPath)
    if (Get-Variable -Name 'SnapshotRoots' -Scope Script -ErrorAction SilentlyContinue) { $snapRoots = @($script:SnapshotRoots) }
    foreach ($d in @(foreach ($sr in $snapRoots) { Get-ChildItem -Path $sr -Directory -Filter 'AD-Report-*' -ErrorAction SilentlyContinue })) {
        $f = Join-Path $d.FullName 'ad-snapshot.json'
        if (Test-Path -LiteralPath $f) { $snapFiles += $f }
    }

    $snapByDomain = @{}
    foreach ($f in @($snapFiles | Select-Object -Unique)) {
        try {
            $sn  = Get-Content -LiteralPath $f -Raw | ConvertFrom-Json
            $sd  = "$(Get-Prop $sn 'Domain')".ToLower()
            $gen = Get-Prop $sn 'Generated'
            if (-not $sd -or $sd -eq $thisLower -or $sd -eq "$Domain".ToLower() -or -not $gen) { continue }
            $when = [datetime]$gen
            if (-not $snapByDomain.ContainsKey($sd) -or $snapByDomain[$sd].When -lt $when) {
                $snapByDomain[$sd] = [pscustomobject]@{ Snap = $sn; File = $f; When = $when }
            }
        }
        catch { }
    }

    # connected domains, with how each relates to this one
    $connected = [ordered]@{}
    foreach ($d in @($domStruct.ForestDomains)) {
        if ($d.IsThis -or -not $d.Dns) { continue }
        $connected["$($d.Dns)".ToLower()] = [pscustomobject]@{ Dns = $d.Dns; Relationship = ('{0} (same forest)' -f $d.Relation); CanReadLive = $true }
    }
    foreach ($t in @($domStruct.Trusts)) {
        if (-not $t.Partner) { continue }
        $k = "$($t.Partner)".ToLower()
        if ($connected.Contains($k)) { continue }
        $connected[$k] = [pscustomobject]@{ Dns = $t.Partner; Relationship = ('{0} - {1}' -f $t.Kind, $t.Direction); CanReadLive = [bool]$t.TrustsIn }
    }
    foreach ($k in @($snapByDomain.Keys)) {
        if ($connected.Contains($k)) { continue }
        $connected[$k] = [pscustomobject]@{ Dns = $k; Relationship = 'No trust or forest relationship was found - compared because a scan of it was supplied'; CanReadLive = $false }
    }

    $hereUsers = @($userInv.Rows)
    $hereComps = @($compInv.Rows)

    foreach ($k in @($connected.Keys)) {
        $cd      = $connected[$k]
        $partner = $null
        $liveErr = ''

        if ($cd.CanReadLive) {
            Write-Step ("Reading connected domain {0} through the trust" -f $cd.Dns)
            try { $partner = Get-PartnerLiveData -Dns $cd.Dns } catch { $partner = $null; $liveErr = $_.Exception.Message }
            if ($null -ne $partner -and -not $partner.Ok) { $liveErr = $partner.Error; $partner = $null }
        }
        else {
            $liveErr = ('{0} does not accept sign-ins from this domain, so it cannot be read from here through the trust.' -f $cd.Dns)
        }

        if ($null -eq $partner -and $snapByDomain.ContainsKey($k)) {
            $partner = ConvertFrom-PartnerSnapshot -Snap $snapByDomain[$k].Snap -File $snapByDomain[$k].File
        }
        if ($null -eq $partner) {
            $partner = New-PartnerData -Dns $cd.Dns -Source 'Not compared'
            $partner.Error = ('{0} No snapshot file for {1} was found either. Run this script in {1} and pass its ad-snapshot.json to -CompareSnapshot, or copy its report folder next to this one.' -f $liveErr, $cd.Dns).Trim()
        }

        $domCompare += (Compare-DomainData -HereUsers $hereUsers -HereComputers $hereComps -HerePolicy $herePolicy `
                            -There $partner -Relationship $cd.Relationship)
    }

    # mark computers that also exist in another domain, for the inventory filter
    $dupNames = @{}
    foreach ($dc in @($domCompare)) {
        foreach ($x in @($dc.DupComputers)) { $dupNames["$($x.Name)".ToLower()] = $dc.Domain }
    }
    foreach ($r in @($compInv.Rows)) {
        $k = "$($r.Name)".ToLower()
        if ($dupNames.ContainsKey($k)) { $r.InOther = [string]$dupNames[$k] }
    }
}

# what Active Directory shows of the connection to Microsoft Entra ID and Intune
$entra = [pscustomobject]@{
    Checked = $false; Error = ''; Connected = $false; EnrollState = 'Not configured'
    SyncAccounts = @(); CloudSyncAgents = @(); SyncedUsers = $null; HybridComputers = $null
    JoinGpo = @(); EnrollGpo = @(); Local = $null; Sso = $null; CloudKerberos = $false
    Scp = [pscustomobject]@{ Checked = $false; Present = $false; TenantName = ''; TenantId = ''; Error = '' }
}
$entraRows = @()
if ($adAvailable) {
    Write-Step 'Reading Entra ID and Intune footprints in the directory'
    try {
        $entra = Get-EntraIntuneState -Users @(Get-DirUsers -Server $Server) -Computers @(Get-DirComputers -Server $Server) -Records $records
        if ($entra.Checked) { $entraRows = @(Get-EntraSummaryRows -State $entra) }
    }
    catch {
        $entra.Error = $_.Exception.Message
        Write-Warn ("Entra ID and Intune check failed: {0}" -f $_.Exception.Message)
    }
}
else { $entra.Error = $script:AdSkipReason }

# removable storage, resolved down to each user and each computer
$msAffected = [pscustomobject]@{ Checked = $false; Rows = @(); Notes = @(); CompSide = 0; UserSide = 0 }
if ($userInv.Checked -or $compInv.Checked) {
    Write-Step 'Resolving removable-storage policy to users and computers'
    try {
        $msAffected = Get-MassStorageAffected -Review $msReview -Users @($userInv.Rows) -Computers @($compInv.Rows) -ThisDns "$($domStruct.ThisDns)"
    }
    catch { Write-Warn ("Mass storage resolution failed: {0}" -f $_.Exception.Message) }
}

# every domain this one is connected to, by forest or by trust
$connectedNames = @()
foreach ($d in @($domStruct.ForestDomains)) { if (-not $d.IsThis -and $d.Dns -and $connectedNames -notcontains $d.Dns) { $connectedNames += $d.Dns } }
foreach ($t in @($domStruct.Trusts))        { if ($t.Partner -and $connectedNames -notcontains $t.Partner) { $connectedNames += $t.Partner } }

$svcReview = $null
if (-not $SkipServiceAccounts -and $adAvailable) {
    Write-Step 'Reviewing service accounts and interactive logon restrictions'
    try { $svcReview = Get-ServiceAccountReview -Server $Server -Records $records -StaleDays $StaleUserDays -Psos $psos }
    catch { Write-Warn ("Service account review failed: {0}" -f $_.Exception.Message) }
}
if ($null -eq $svcReview) {
    $svcReview = [pscustomobject]@{
        Checked = $false
        Error = $(if ($SkipServiceAccounts) { 'Skipped - the report was run with -SkipServiceAccounts.' }
                  elseif (-not $adAvailable) { 'Active Directory was not reachable.' }
                  else { 'The review did not run.' })
        Accounts = @(); Rights = @(); DenyGpos = @(); AllowGpos = @()
        AnyDenyPolicy = $false; Unrestricted = 0; Managed = 0; BelowStandard = 0
    }
}

# ======================================================= SECURITY BASELINE ==
# Runs the checks in $script:BaselineChecks. Read-only throughout: LDAP reads,
# the Group Policy settings already collected above and, with
# -ScanDomainControllers, read-only registry and service queries against each
# domain controller. Every check that cannot be evaluated is reported as
# NOT CHECKED, never as passing.

$script:MfaCoveredCache = $null

function Get-MfaAttestationText {
    $m = $script:MfaAttestation
    if (-not ($m -and $m['Attested'])) { return 'Not attested' }
    $parts = @()
    if ($m['Provider']) { $parts += [string]$m['Provider'] }
    if ($m['Coverage']) { $parts += [string]$m['Coverage'] }
    $who = @()
    if ($m['AttestedBy']) { $who += ('by ' + [string]$m['AttestedBy']) }
    if ($m['AttestedOn']) { $who += ('on ' + [string]$m['AttestedOn']) }
    $t = 'Attested by management'
    if ($parts.Count -gt 0) { $t += ': ' + ($parts -join ' - ') }
    if ($who.Count -gt 0)   { $t += ' (' + ($who -join ' ') + ')' }
    return $t
}

function Test-MfaCoversAll {
    <# '*' or Domain Users in the attested groups means every account. #>
    $m = $script:MfaAttestation
    if (-not ($m -and $m['Attested'])) { return $false }
    $g = @(@($m['Groups']) | ForEach-Object { "$_".Trim().ToLower() })
    return (($g -contains '*') -or ($g -contains 'domain users'))
}

function Test-MfaCovered {
    <# Is this account covered by the management-attested MFA? #>
    param([string]$Sam)
    $m = $script:MfaAttestation
    if (-not ($m -and $m['Attested'])) { return $false }
    if (Test-MfaCoversAll) { return $true }
    if ($null -eq $script:MfaCoveredCache) {
        $set = @{}
        foreach ($a in @($m['Accounts'])) { if ($a) { $set["$a".Trim().ToLower()] = $true } }
        foreach ($g in @($m['Groups'])) {
            if (-not $g) { continue }
            foreach ($s in @(Get-GroupMemberSams -Server $Server -GroupName ([string]$g))) { $set[$s] = $true }
        }
        $script:MfaCoveredCache = $set
    }
    return $script:MfaCoveredCache.ContainsKey("$Sam".Trim().ToLower())
}

function ConvertTo-BlInt {
    param($Value)
    if ($null -eq $Value) { return $null }
    $n = 0L
    if ([int64]::TryParse("$Value", [ref]$n)) { return $n }
    return $null
}

function ConvertTo-BlSid {
    param($Bytes)
    if ($null -eq $Bytes) { return '' }
    try { return (New-Object System.Security.Principal.SecurityIdentifier(([byte[]]$Bytes), 0)).Value } catch { return '' }
}

function Resolve-BlSid {
    param([string]$Sid)
    try { return (New-Object System.Security.Principal.SecurityIdentifier($Sid)).Translate([System.Security.Principal.NTAccount]).Value }
    catch { return $Sid }
}

function Get-BlPath {
    param([string]$Dn)
    if ($Server) { return ('LDAP://{0}/{1}' -f $Server, $Dn) }
    return ('LDAP://{0}' -f $Dn)
}

function Get-BlBase {
    <# One object, read with a base-scope search. $null when it is not there. #>
    param([string]$Dn, [string[]]$Props)
    $r = @(Invoke-LdapSearch -Root (Get-BlPath $Dn) -Filter '(objectClass=*)' -Props $Props -Scope 'Base')
    if ($r.Count -eq 0) { return $null }
    return $r[0]
}

function Get-BlGroupBySid {
    param([string]$Sid, [string]$Root)
    $g = @(Invoke-LdapSearch -Root $Root -Filter (Get-LdapSidFilter $Sid) -Props @('name', 'distinguishedname', 'member'))
    if ($g.Count -eq 0) { return $null }
    return $g[0]
}

function Get-BlGroupUserDns {
    <# Lower-case DNs of every user in a group, at any nesting depth. #>
    param($Group, [string]$Root)
    if ($null -eq $Group) { return @() }
    $esc = Get-LdapEscapedDn ([string](Get-LdapVal $Group 'distinguishedname'))
    $f = "(&(objectCategory=person)(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=$esc))"
    return @(Invoke-LdapSearch -Root $Root -Filter $f -Props @('distinguishedname') |
             ForEach-Object { ([string](Get-LdapVal $_ 'distinguishedname')).ToLower() })
}

function Get-BlAcl {
    <# The DACL of one object. Only the DACL is requested, so no SACL privilege is needed. #>
    param([string]$Path)
    $de = New-Object System.DirectoryServices.DirectoryEntry($Path)
    try {
        $de.Options.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl
        $de.RefreshCache([string[]]@('nTSecurityDescriptor'))
        return @($de.ObjectSecurity.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
    }
    finally { $de.Dispose() }
}

function Get-BlRiskyAces {
    <#
      Allow entries that give control of the object to anyone outside $OkSids.
      Entries that only apply to child objects (inherit-only) are ignored.
      Returns a hashtable: principal name -> list of what it can do.
    #>
    param([string]$Path, [string[]]$OkSids, [switch]$Replication)
    $ADR = [System.DirectoryServices.ActiveDirectoryRights]
    $getAll = [guid]'1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'   # DS-Replication-Get-Changes-All
    $out = @{}
    foreach ($ace in @(Get-BlAcl -Path $Path)) {
        if ("$($ace.AccessControlType)" -ne 'Allow') { continue }
        if ($ace.PropagationFlags.HasFlag([System.Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
        $sid = [string]$ace.IdentityReference.Value
        if ($OkSids -contains $sid) { continue }
        $rt = $ace.ActiveDirectoryRights
        $what = @()
        if ($rt.HasFlag($ADR::GenericAll)) { $what += 'Full control' }
        else {
            if ($rt.HasFlag($ADR::WriteDacl))  { $what += 'Modify permissions' }
            if ($rt.HasFlag($ADR::WriteOwner)) { $what += 'Take ownership' }
            if ($rt.HasFlag($ADR::WriteProperty) -and $ace.ObjectType -eq [guid]::Empty) { $what += 'Write all properties' }
            if ($Replication -and $rt.HasFlag($ADR::ExtendedRight) -and ($ace.ObjectType -eq $getAll -or $ace.ObjectType -eq [guid]::Empty)) {
                $what += 'Replicating Directory Changes All'
            }
        }
        if ($what.Count -eq 0) { continue }
        $nm = Resolve-BlSid $sid
        if (-not $out.ContainsKey($nm)) { $out[$nm] = @() }
        foreach ($w in $what) { if ($out[$nm] -notcontains $w) { $out[$nm] += $w } }
    }
    return $out
}

function Get-BlOsSupport {
    <# State: Supported, EndingSoon, Unsupported, or Unknown (not Windows). #>
    param([string]$Os)
    $o = "$Os"
    if ($o -notmatch 'Windows') { return [pscustomobject]@{ State = 'Unknown'; Note = '' } }
    if ($o -match 'Windows (XP|Vista|7|8|2000)\b|Server 200[038]|Server 2012') {
        return [pscustomobject]@{ State = 'Unsupported'; Note = 'past end of support' }
    }
    if ($o -match 'Windows 10') {
        if ($o -match 'LTSC') { return [pscustomobject]@{ State = 'Supported'; Note = 'LTSC servicing channel' } }
        return [pscustomobject]@{ State = 'Unsupported'; Note = 'Windows 10 support ended October 14, 2025 (Extended Security Updates only)' }
    }
    if ($o -match 'Server 2016') {
        if ((Get-Date) -ge [datetime]'2027-01-12') { return [pscustomobject]@{ State = 'Unsupported'; Note = 'extended support ended January 12, 2027' } }
        return [pscustomobject]@{ State = 'EndingSoon'; Note = 'extended support ends January 12, 2027' }
    }
    return [pscustomobject]@{ State = 'Supported'; Note = '' }
}

function Get-BlWorst {
    param([string[]]$States)
    if ($States -contains 'Fail') { return 'Fail' }
    if ($States -contains 'Warn') { return 'Warn' }
    if ($States -contains 'Pass') { return 'Pass' }
    return 'NotChecked'
}

function Get-BlGpoHits {
    <#
      Applying GPO settings whose name matches. When any of them is linked to
      the Domain Controllers OU, only those are returned - they are what the
      domain controllers actually get.
    #>
    param($Records, [string]$NamePattern, [string]$ContainerPattern = '')
    $hits = @()
    foreach ($r in @($Records | Where-Object { $_.Applying })) {
        foreach ($sx in @($r.Computer)) {
            if ("$($sx.Name)" -notmatch $NamePattern) { continue }
            if ($ContainerPattern -and "$($sx.Container)" -notmatch $ContainerPattern) { continue }
            $v = "$($sx.Value)"
            if ($v -eq 'true') { $v = 'Enabled' } elseif ($v -eq 'false') { $v = 'Disabled' }
            $hits += [pscustomobject]@{ Gpo = $r.Gpo.DisplayName; Links = $r.LinkPaths; Value = $v; DcOu = ("$($r.LinkPaths)" -match 'Domain Controllers') }
        }
    }
    $dc = @($hits | Where-Object { $_.DcOu })
    if ($dc.Count -gt 0) { return $dc }
    return $hits
}

function Get-BlDcLiveState {
    <# Read-only: remote registry values and the Print Spooler service on each DC. #>
    param($Dcs)
    $out = @()
    foreach ($dc in @($Dcs)) {
        $h = if ($dc.Host) { $dc.Host } else { $dc.Name }
        Write-Step ("  reading {0}" -f $h)
        $o = [pscustomobject]@{
            Name = $dc.Name; Host = $h; Reached = $false; RegOk = $false; Error = ''
            SmbSign = $null; LdapSign = $null; LdapCbt = $null; LmLevel = $null; NoLmHash = $null
            SpoolerStatus = ''; SpoolerStart = ''
        }
        try {
            $base = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $h)
            try {
                $k = $base.OpenSubKey('SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters')
                if ($k) { $o.SmbSign = $k.GetValue('RequireSecuritySignature'); $k.Close() }
                $k = $base.OpenSubKey('SYSTEM\CurrentControlSet\Services\NTDS\Parameters')
                if ($k) { $o.LdapSign = $k.GetValue('LDAPServerIntegrity'); $o.LdapCbt = $k.GetValue('LdapEnforceChannelBinding'); $k.Close() }
                $k = $base.OpenSubKey('SYSTEM\CurrentControlSet\Control\Lsa')
                if ($k) { $o.LmLevel = $k.GetValue('LmCompatibilityLevel'); $o.NoLmHash = $k.GetValue('NoLMHash'); $k.Close() }
            }
            finally { $base.Close() }
            $o.Reached = $true
            $o.RegOk = $true
        }
        catch { $o.Error = ('registry: {0}' -f $_.Exception.Message) }
        try {
            $svc = Get-Service -ComputerName $h -Name 'Spooler' -ErrorAction Stop
            $o.SpoolerStatus = "$($svc.Status)"
            $o.SpoolerStart  = "$(Get-Prop $svc 'StartType')"
            $o.Reached = $true
        }
        catch { $o.Error = (@($o.Error, ('service: {0}' -f $_.Exception.Message)) | Where-Object { $_ }) -join '; ' }
        $out += $o
    }
    return $out
}

function New-BlResult {
    param($Check, [string]$Status, [string]$Current, $Objects, [string]$Source, [string]$Note = '')
    [pscustomobject]@{
        Id = $Check.Id; Area = $Check.Area; Title = $Check.Title; Sev = $Check.Sev; Csf = $Check.Csf
        Sp = $Check.Sp; Ffiec = $Check.Ffiec; Cis = $Check.Cis; Expected = $Check.Expected
        Exec = $Check.Exec; Fix = $Check.Fix; Path = $Check.Path; Linked = $Check.Linked
        Status = $Status; Current = $Current; Objects = @(@($Objects) | Where-Object { $_ }); Source = $Source; Note = $Note
    }
}

function Get-BlRef {
    <# The '|'-separated reference string the committee review prints for a check. #>
    param($R)
    return ('{0} | NIST CSF 2.0 {1} | CRI Profile {1} | NIST SP 800-53 Rev 5 {2} | CIS Controls v8 {3}' -f $R.Ffiec, $R.Csf, $R.Sp, $R.Cis)
}

function Get-BlStatusText {
    param([string]$Status)
    switch ($Status) {
        'Pass'       { return 'Pass' }
        'Warn'       { return 'Needs attention' }
        'Fail'       { return 'Fail' }
        'Info'       { return 'Informational' }
        'NotChecked' { return 'Not checked' }
        default      { return $Status }
    }
}

function Get-BlScoreColor {
    <# Colour for a score: the detailed report and the committee review name their colours differently. #>
    param($Score, [switch]$Committee)
    if ($null -eq $Score) { return 'var(--mut)' }
    if ($Score -ge 85) { return 'var(--ok)' }
    if ($Score -ge 70) { if ($Committee) { return 'var(--med)' } else { return 'var(--warn)' } }
    if ($Committee) { return 'var(--hi)' } else { return 'var(--bad)' }
}

function Get-BlScore {
    <# Weighted score: High 3, Medium 2, Low 1. Pass counts fully, Warn half, Fail nothing. #>
    param($Results)
    $w = @{ 'High' = 3; 'Medium' = 2; 'Low' = 1 }
    $got = 0.0; $max = 0.0; $n = 0; $pass = 0; $warn = 0; $fail = 0
    foreach ($r in @($Results)) {
        if (@('Pass', 'Warn', 'Fail') -notcontains $r.Status) { continue }
        $wt = [double]$w[$r.Sev]
        $max += $wt; $n++
        switch ($r.Status) {
            'Pass' { $got += $wt; $pass++ }
            'Warn' { $got += $wt / 2; $warn++ }
            'Fail' { $fail++ }
        }
    }
    [pscustomobject]@{
        Score = $(if ($max -gt 0) { [int][math]::Round(100 * $got / $max) } else { $null })
        Scored = $n; Passed = $pass; Warned = $warn; Failed = $fail
    }
}

function Get-FwResultLabel {
    <# Met / Partly met / Not met / Not assessed, from a Get-BlScore result. #>
    param($Score)
    if ($Score.Scored -eq 0) { return 'Not assessed' }
    if ($Score.Passed -eq $Score.Scored) { return 'Met' }
    if (($Score.Passed + $Score.Warned) -eq 0) { return 'Not met' }
    return 'Partly met'
}

function Get-FwRows {
    <# One row per reference of a framework, with the baseline checks mapped to it. #>
    param($Results, [ValidateSet('csf', 'sp', 'ffiec', 'cis')][string]$Framework)
    $map = @{}
    $enh = @{}
    foreach ($r in @($Results)) {
        $refs = @()
        switch ($Framework) {
            'csf' { $refs = @("$($r.Csf)" -split ',') }
            'cis' { $refs = @("$($r.Cis)" -split ',') }
            'sp' {
                foreach ($x in @("$($r.Sp)" -split ',')) {
                    $x = $x.Trim(); if (-not $x) { continue }
                    $b = ($x -replace '\(.*$', '').Trim()
                    $refs += $b
                    if ($x -ne $b) { if (-not $enh.ContainsKey($b)) { $enh[$b] = @() }; if ($enh[$b] -notcontains $x) { $enh[$b] += $x } }
                }
            }
            'ffiec' {
                foreach ($x in @("$($r.Ffiec)" -split ';')) {
                    $x = ($x -replace '\s*\(.*$', '').Trim(); if (-not $x) { continue }
                    if ($x -notmatch '^FFIEC') { $x = 'FFIEC ' + $x }
                    $refs += $x
                }
            }
        }
        foreach ($x in ($refs | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)) {
            if (-not $map.ContainsKey($x)) { $map[$x] = New-Object System.Collections.ArrayList }
            [void]$map[$x].Add($r)
        }
    }
    $keys = @($map.Keys)
    switch ($Framework) {
        'sp'  { $keys = @($keys | Sort-Object @{ e = { ($_ -split '-')[0] } }, @{ e = { [int](($_ -split '-')[1]) } }) }
        'cis' { $keys = @($keys | Sort-Object @{ e = { try { [version]$_ } catch { [version]'99.0' } } }) }
        'ffiec' { $keys = @($keys | Sort-Object @{ e = { $_ -notmatch '^FFIEC IS ' } }, @{ e = { $m = [regex]::Match($_, 'II\.C\.(\d+)'); if ($m.Success) { [int]$m.Groups[1].Value } else { 0 } } }, @{ e = { $_ } }) }
        default { $keys = @($keys | Sort-Object) }
    }
    $stRank = @{ 'Fail' = 1; 'Warn' = 2; 'NotChecked' = 3; 'Info' = 4; 'Pass' = 5 }
    foreach ($k in $keys) {
        $rs = @($map[$k] | Sort-Object @{ e = { $stRank[$_.Status] } }, Id)
        $sc = Get-BlScore $rs
        $name = ''; $group = ''
        switch ($Framework) {
            'csf'   { $name = $script:FwCsfSubcategories[$k]; $c = ($k -split '-')[0]; $group = ('{0} {1}' -f $c, $script:FwCsfCategories[$c]) }
            'sp'    { $name = $script:FwSpControls[$k]; $f = ($k -split '-')[0]; $group = ('{0} {1}' -f $f, $script:FwSpFamilies[$f]) }
            'cis'   { $name = $script:FwCisSafeguards[$k]; $group = ('Control {0}' -f ($k -split '\.')[0]) }
            'ffiec' { $name = $script:FwFfiec[$k] }
        }
        [pscustomobject]@{
            Reference = $k; Name = "$name"; Group = $group
            Enhancements = $(if ($enh.ContainsKey($k)) { @($enh[$k]) } else { @() })
            Checks = $rs; Score = $sc; Result = (Get-FwResultLabel $sc)
        }
    }
}

function Get-FwSupplementary {
    <# The report's other reviews, with the NIST CSF categories $script:ControlMap gives them. #>
    param($Focus, [hashtable]$Reviewed)
    $out = @()
    foreach ($fa in $script:FocusAreas) {
        $on = (@($Focus[$fa.Key] | Where-Object { $_.Applying }).Count -gt 0)
        $out += [pscustomobject]@{ Key = $fa.Key; Label = ('{0}. {1}' -f $fa.Letter, ($fa.Title -split ' - ')[0]); State = $(if ($on) { 'Configured' } else { 'Not configured' }) }
    }
    foreach ($k in $Reviewed.Keys) { $out += [pscustomobject]@{ Key = $k; Label = $Reviewed[$k]; State = 'Reviewed' } }
    foreach ($o in $out) {
        $cats = @()
        if ($script:ControlMap.ContainsKey($o.Key)) {
            $m = [regex]::Match($script:ControlMap[$o.Key], 'NIST CSF 2\.0 ([^|]+)')
            if ($m.Success) { $cats = @($m.Groups[1].Value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^[A-Z]{2}\.[A-Z]{2}$' }) }
        }
        $o | Add-Member -NotePropertyName Cats -NotePropertyValue $cats
    }
    return $out
}

function Get-FwStackHtml {
    <# Alignment by framework: one 100% stacked bar per framework (met / partly met / not met / not assessed). #>
    param($Defs, [hashtable]$Data)
    $segs = @(
        @{ Key = 'Met'; Cls = 'met' }, @{ Key = 'Partly met'; Cls = 'part' },
        @{ Key = 'Not met'; Cls = 'not' }, @{ Key = 'Not assessed'; Cls = 'na' }
    )
    $o = New-Object System.Text.StringBuilder
    [void]$o.Append("<div class='fwc' role='img' aria-label='Alignment by framework'>")
    [void]$o.Append("<div class='fwc-legend'><span><i class='met'></i>Met</span><span><i class='part'></i>Partly met</span><span><i class='not'></i>Not met</span><span><i class='na'></i>Not assessed</span></div>")
    foreach ($fd in $Defs) {
        $rows = @($Data[$fd.Key]); $n = $rows.Count
        $met = @($rows | Where-Object { $_.Result -eq 'Met' }).Count
        [void]$o.Append(("<div class='fwc-row'><div class='fwc-lbl'>{0}</div><div class='fwc-stack'>" -f (HtmlEnc $fd.Title)))
        if ($n -eq 0) { [void]$o.Append("<span class='na' style='flex:1'></span>") }
        foreach ($sg in $segs) {
            $c = @($rows | Where-Object { $_.Result -eq $sg.Key }).Count
            if ($c -eq 0) { continue }
            $pct = 100.0 * $c / $n
            $tip = ('{0}: {1} of {2} {3} {4}' -f $fd.Title, $c, $n, $fd.Unit, $sg.Key.ToLower())
            [void]$o.Append(("<span class='{0}' style='flex:{1} 1 0' title='{2}'>{3}</span>" -f $sg.Cls, $c, (HtmlEnc $tip), $(if ($pct -ge 10) { $c } else { '' })))
        }
        [void]$o.Append(("</div><div class='fwc-end'>{0} of {1} met</div></div>" -f $met, $n))
    }
    [void]$o.Append('</div>')
    return $o.ToString()
}

function Get-FwBarsHtml {
    <# Score by reference: one horizontal bar per framework reference, 0-100, coloured by its result. #>
    param($Rows, [string]$Label)
    $cls = @{ 'Met' = 'met'; 'Partly met' = 'part'; 'Not met' = 'not'; 'Not assessed' = 'na' }
    $o = New-Object System.Text.StringBuilder
    [void]$o.Append(("<div class='fwc fwc-bars' role='img' aria-label='Score by {0}'>" -f (HtmlEnc $Label)))
    foreach ($row in @($Rows)) {
        $sc = $row.Score.Score
        $tip = ('{0} {1} - {2}{3} ({4} of {5} checks pass)' -f $row.Reference, $row.Name, $row.Result, $(if ($null -ne $sc) { ", $sc%" } else { '' }), $row.Score.Passed, $row.Score.Scored)
        $w = if ($null -ne $sc) { [math]::Max([int]$sc, 1) } else { 0 }
        [void]$o.Append(("<div class='fwc-row' title='{0}'><div class='fwc-lbl mono'>{1}</div><div class='fwc-track'><b class='{2}' style='width:{3}%'></b></div><div class='fwc-val'>{4}</div></div>" -f `
            (HtmlEnc $tip), (HtmlEnc $row.Reference), $cls[$row.Result], $w, $(if ($null -ne $sc) { "$sc%" } else { '&ndash;' })))
    }
    [void]$o.Append("<div class='fwc-row fwc-axis'><div></div><div class='fwc-ticks'><span>0</span><span>25</span><span>50</span><span>75</span><span>100%</span></div><div></div></div>")
    [void]$o.Append('</div>')
    return $o.ToString()
}

function Initialize-BlContext {
    <# The baseline reads over LDAP whichever route the rest of the report used. #>
    $have = Get-Variable -Name 'LdapRoot' -Scope Script -ErrorAction SilentlyContinue
    if (-not $have -or -not $script:LdapRoot) {
        if (-not (Initialize-LdapContext -PreferredServer $Server)) { return $false }
    }
    $script:BlConfigDn = ''
    try {
        $rd = New-Object System.DirectoryServices.DirectoryEntry($(if ($Server) { "LDAP://$Server/RootDSE" } else { 'LDAP://RootDSE' }))
        $script:BlConfigDn = [string]$rd.Properties['configurationNamingContext'].Value
        $rd.Dispose()
    }
    catch { $script:BlConfigDn = '' }
    return $true
}

function Invoke-AdBaseline {
    param($Records, $Psos, $Cleanup, $Focus, [int]$ActiveDays, [int]$StaleDays, [switch]$ScanDcs)

    $now  = Get-Date
    $dsid = $script:DomainSid
    $rsid = $script:RootSid

    $byId = @{}
    $res  = [ordered]@{}
    foreach ($c in $script:BaselineChecks) {
        $byId[$c.Id] = $c
        $res[$c.Id]  = New-BlResult $c 'NotChecked' 'Not checked' @() '' ''
    }
    $set = {
        param([string]$Id, [string]$Status, [string]$Current, $Objects = @(), [string]$Source = 'Directory', [string]$Note = '')
        $res[$Id] = New-BlResult $byId[$Id] $Status $Current $Objects $Source $Note
    }
    $miss = {
        param([string]$Id, $Err)
        $res[$Id] = New-BlResult $byId[$Id] 'NotChecked' ('Could not be checked: ' + $Err.Exception.Message) @() '' ''
        Write-Warn ("Baseline check {0} could not be completed: {1}" -f $Id, $Err.Exception.Message)
    }

    # ------------------------------------------------------- read the data --
    $dom = Get-BlBase -Dn $script:DomainDn -Props @('minpwdlength', 'maxpwdage', 'pwdhistorylength', 'pwdproperties',
            'lockoutthreshold', 'ms-ds-machineaccountquota', 'msds-behavior-version')

    $users = New-Object System.Collections.Generic.List[object]
    $uprops = @('samaccountname', 'name', 'distinguishedname', 'useraccountcontrol', 'admincount',
                'serviceprincipalname', 'sidhistory', 'pwdlastset', 'objectsid')
    foreach ($r in (Invoke-LdapSearch -Root $script:LdapRoot -Filter '(&(objectCategory=person)(objectClass=user))' -Props $uprops)) {
        $uac = [int](ConvertTo-BlInt (Get-LdapVal $r 'useraccountcontrol'))
        $sid = ConvertTo-BlSid (Get-LdapVal $r 'objectsid')
        $dn  = [string](Get-LdapVal $r 'distinguishedname')
        $users.Add([pscustomobject]@{
            Sam = [string](Get-LdapVal $r 'samaccountname'); Name = [string](Get-LdapVal $r 'name')
            Dn = $dn; DnL = $dn.ToLower(); Uac = $uac; Enabled = (($uac -band 0x2) -eq 0)
            AdminCount = [int](ConvertTo-BlInt (Get-LdapVal $r 'admincount'))
            Spns = @(Get-LdapVals $r 'serviceprincipalname').Count
            SidHistory = (@(Get-LdapVals $r 'sidhistory').Count -gt 0)
            PwdLastSet = (ConvertFrom-AdFileTime (Get-LdapVal $r 'pwdlastset'))
            Rid = $(if ($sid) { ($sid -split '-')[-1] } else { '' })
        })
    }
    $users = $users.ToArray()
    $enUsers = @($users | Where-Object { $_.Enabled })

    $comps = New-Object System.Collections.Generic.List[object]
    $cprops = @('name', 'dnshostname', 'distinguishedname', 'useraccountcontrol', 'operatingsystem', 'lastlogontimestamp',
                'primarygroupid', 'sidhistory', 'ms-mcs-admpwdexpirationtime', 'mslaps-passwordexpirationtime')
    $activeCut = $now.AddDays(-$ActiveDays)
    foreach ($r in (Invoke-LdapSearch -Root $script:LdapRoot -Filter '(objectCategory=computer)' -Props $cprops)) {
        $uac = [int](ConvertTo-BlInt (Get-LdapVal $r 'useraccountcontrol'))
        $pg  = [int](ConvertTo-BlInt (Get-LdapVal $r 'primarygroupid'))
        $ll  = ConvertFrom-AdFileTime (Get-LdapVal $r 'lastlogontimestamp')
        $en  = (($uac -band 0x2) -eq 0)
        $comps.Add([pscustomobject]@{
            Name = [string](Get-LdapVal $r 'name'); Host = [string](Get-LdapVal $r 'dnshostname')
            Uac = $uac; Enabled = $en; Os = [string](Get-LdapVal $r 'operatingsystem')
            IsDc = ((($uac -band 0x2000) -ne 0) -or (($uac -band 0x4000000) -ne 0) -or $pg -eq 516 -or $pg -eq 521)
            Active = ($en -and $null -ne $ll -and $ll -ge $activeCut)
            Laps = (($null -ne (Get-LdapVal $r 'ms-mcs-admpwdexpirationtime')) -or ($null -ne (Get-LdapVal $r 'mslaps-passwordexpirationtime')))
            SidHistory = (@(Get-LdapVals $r 'sidhistory').Count -gt 0)
        })
    }
    $comps = $comps.ToArray()
    $dcs = @($comps | Where-Object { $_.IsDc })

    # privileged users: effective members of the four administrative groups
    $privDn = @{}
    $schemaGrp = $null
    foreach ($g in @(
        [pscustomobject]@{ Label = 'Administrators';    Sid = 'S-1-5-32-544'; Root = $script:LdapRoot }
        [pscustomobject]@{ Label = 'Domain Admins';     Sid = "$dsid-512";    Root = $script:LdapRoot }
        [pscustomobject]@{ Label = 'Enterprise Admins'; Sid = "$rsid-519";    Root = $script:LdapRootRoot }
        [pscustomobject]@{ Label = 'Schema Admins';     Sid = "$rsid-518";    Root = $script:LdapRootRoot }
    )) {
        $grp = $null
        try { $grp = Get-BlGroupBySid $g.Sid $g.Root } catch { }
        if ($g.Label -eq 'Schema Admins') { $schemaGrp = $grp }
        foreach ($dn in @(Get-BlGroupUserDns $grp $g.Root)) {
            if (-not $privDn.ContainsKey($dn)) { $privDn[$dn] = @() }
            if ($privDn[$dn] -notcontains $g.Label) { $privDn[$dn] += $g.Label }
        }
    }
    $privUsers = @($enUsers | Where-Object { $privDn.ContainsKey($_.DnL) })

    # every group AdminSDHolder protects - for the adminCount check
    $protDn = @{}
    foreach ($k in $privDn.Keys) { $protDn[$k] = $true }
    $opGroups = @()
    foreach ($p in @(
        [pscustomobject]@{ Sid = 'S-1-5-32-548'; Root = $script:LdapRoot;     Op = $true }    # Account Operators
        [pscustomobject]@{ Sid = 'S-1-5-32-549'; Root = $script:LdapRoot;     Op = $true }    # Server Operators
        [pscustomobject]@{ Sid = 'S-1-5-32-550'; Root = $script:LdapRoot;     Op = $true }    # Print Operators
        [pscustomobject]@{ Sid = 'S-1-5-32-551'; Root = $script:LdapRoot;     Op = $true }    # Backup Operators
        [pscustomobject]@{ Sid = 'S-1-5-32-552'; Root = $script:LdapRoot;     Op = $false }   # Replicator
        [pscustomobject]@{ Sid = "$dsid-516";    Root = $script:LdapRoot;     Op = $false }   # Domain Controllers
        [pscustomobject]@{ Sid = "$dsid-521";    Root = $script:LdapRoot;     Op = $false }   # Read-only Domain Controllers
        [pscustomobject]@{ Sid = "$dsid-526";    Root = $script:LdapRoot;     Op = $false }   # Key Admins
        [pscustomobject]@{ Sid = "$rsid-527";    Root = $script:LdapRootRoot; Op = $false }   # Enterprise Key Admins
    )) {
        $grp = $null
        try { $grp = Get-BlGroupBySid $p.Sid $p.Root } catch { }
        if ($null -eq $grp) { continue }
        foreach ($dn in @(Get-BlGroupUserDns $grp $p.Root)) { $protDn[$dn] = $true }
        if ($p.Op) { $opGroups += $grp }
    }
    try {
        $dnsAdm = @(Invoke-LdapSearch -Root $script:LdapRoot -Filter '(&(objectClass=group)(sAMAccountName=DnsAdmins))' -Props @('name', 'distinguishedname', 'member'))
        if ($dnsAdm.Count -gt 0) { $opGroups += $dnsAdm[0] }
    }
    catch { }

    $protectedUsers = @{}
    try {
        $pu = Get-BlGroupBySid "$dsid-525" $script:LdapRoot
        foreach ($dn in @(Get-BlGroupUserDns $pu $script:LdapRoot)) { $protectedUsers[$dn] = $true }
    }
    catch { }

    # ------------------------------------------- authentication and passwords --
    if ($null -ne $dom) {
        try {
            $min = [int](ConvertTo-BlInt (Get-LdapVal $dom 'minpwdlength'))
            $st = if ($min -ge $script:BaselineMinPwdLength) { 'Pass' } elseif ($min -ge $script:BaselineMinPwdLengthFloor) { 'Warn' } else { 'Fail' }
            & $set 'AD-01' $st ('{0} characters (domain password policy)' -f $min) @() 'Directory' $(if ($st -eq 'Warn') { 'NIST SP 800-63B accepts 8 characters where MFA is in use; 15 where the password is the only factor.' } else { '' })
        }
        catch { & $miss 'AD-01' $_ }

        try {
            $mx = ConvertTo-BlInt (Get-LdapVal $dom 'maxpwdage')
            $never = ($null -eq $mx -or $mx -eq 0 -or $mx -eq [int64]::MinValue)
            $mfa = Get-MfaAttestationText
            if ($never) {
                if ($script:MfaAttestation['Attested']) { & $set 'AD-02' 'Pass' ('Passwords never expire; MFA {0}' -f $mfa) @() 'Directory + management attestation' }
                else { & $set 'AD-02' 'Warn' 'Passwords never expire, and MFA has not been attested' @() 'Directory' 'Never-expiring passwords meet the standard once management attests that MFA covers the accounts.' }
            }
            else {
                $days = [int][math]::Floor([math]::Abs([double]$mx) / 864000000000)
                if ($days -ge $script:BaselineMaxPwdAgeDays) { & $set 'AD-02' 'Pass' ('{0} days (domain password policy)' -f $days) }
                else { & $set 'AD-02' 'Info' ('{0} days - more frequent than the standard requires' -f $days) @() 'Directory' 'NIST SP 800-63B advises against forced periodic password changes. Not a shortfall.' }
            }
        }
        catch { & $miss 'AD-02' $_ }

        try {
            $hist = [int](ConvertTo-BlInt (Get-LdapVal $dom 'pwdhistorylength'))
            $st = if ($hist -ge $script:BaselinePwdHistory) { 'Pass' } elseif ($hist -ge 1) { 'Warn' } else { 'Fail' }
            & $set 'AD-03' $st ('{0} passwords remembered' -f $hist)
        }
        catch { & $miss 'AD-03' $_ }

        try {
            $lt = [int](ConvertTo-BlInt (Get-LdapVal $dom 'lockoutthreshold'))
            if ($lt -le 0) { & $set 'AD-04' 'Fail' '0 - account lockout is disabled' }
            elseif ($lt -le $script:BaselineLockoutMax) { & $set 'AD-04' 'Pass' ('{0} invalid attempts' -f $lt) }
            elseif ($lt -le 100) { & $set 'AD-04' 'Warn' ('{0} invalid attempts' -f $lt) }
            else { & $set 'AD-04' 'Fail' ('{0} invalid attempts' -f $lt) }
        }
        catch { & $miss 'AD-04' $_ }

        try {
            $pp = [int](ConvertTo-BlInt (Get-LdapVal $dom 'pwdproperties'))
            $domRev = (($pp -band 16) -ne 0)
            $revAcc = @($enUsers | Where-Object { ($_.Uac -band 0x80) -ne 0 })
            $cur = @()
            $cur += $(if ($domRev) { 'Enabled in the domain password policy' } else { 'Disabled in the domain password policy' })
            $cur += ('{0} enabled account(s) allow it' -f $revAcc.Count)
            & $set 'AD-05' $(if ($domRev -or $revAcc.Count -gt 0) { 'Fail' } else { 'Pass' }) ($cur -join '; ') @($revAcc | ForEach-Object { $_.Sam })
        }
        catch { & $miss 'AD-05' $_ }
    }

    if ($script:MfaAttestation['Attested']) { & $set 'AD-06' 'Pass' (Get-MfaAttestationText) @() 'Management attestation' }
    else { & $set 'AD-06' 'Warn' 'Not attested. MFA is enforced outside Active Directory, so it must be confirmed by management.' @() 'Management attestation' 'Record the attestation in $script:MfaAttestation at the top of the script.' }

    try {
        if ($privUsers.Count -eq 0) { & $set 'AD-07' 'Info' 'No enabled privileged user accounts were found' }
        else {
            $psoMap = Get-ServiceAccountPsoMap -Server $Server -Psos $Psos
            $short = @()
            foreach ($u in $privUsers) {
                $k = $u.Sam.ToLower()
                $len = 0
                if ($psoMap.ContainsKey($k)) { [void][int]::TryParse("$($psoMap[$k].MinLength)", [ref]$len) }
                if ($len -lt $script:BaselineAdminPwdLength) {
                    $short += $(if ($psoMap.ContainsKey($k)) { ('{0} - PSO {1}: {2} characters' -f $u.Sam, $psoMap[$k].Name, $len) } else { ('{0} - domain policy only' -f $u.Sam) })
                }
            }
            & $set 'AD-07' $(if ($short.Count -eq 0) { 'Pass' } else { 'Fail' }) ('{0} of {1} privileged account(s) covered' -f ($privUsers.Count - $short.Count), $privUsers.Count) $short
        }
    }
    catch { & $miss 'AD-07' $_ }

    # ------------------------------------------------------- account hygiene --
    try {
        $x = @($enUsers | Where-Object { ($_.Uac -band 0x20) -ne 0 })
        & $set 'AD-08' $(if ($x.Count -eq 0) { 'Pass' } else { 'Fail' }) ('{0} enabled account(s)' -f $x.Count) @($x | ForEach-Object { $_.Sam })
    }
    catch { & $miss 'AD-08' $_ }
    try {
        $x = @($enUsers | Where-Object { ($_.Uac -band 0x400000) -ne 0 })
        & $set 'AD-09' $(if ($x.Count -eq 0) { 'Pass' } else { 'Fail' }) ('{0} enabled account(s) without pre-authentication' -f $x.Count) @($x | ForEach-Object { $_.Sam })
    }
    catch { & $miss 'AD-09' $_ }
    try {
        $x = @($enUsers | Where-Object { ($_.Uac -band 0x200000) -ne 0 })
        & $set 'AD-10' $(if ($x.Count -eq 0) { 'Pass' } else { 'Fail' }) ('{0} enabled account(s)' -f $x.Count) @($x | ForEach-Object { $_.Sam })
    }
    catch { & $miss 'AD-10' $_ }
    try {
        $kt = @($users | Where-Object { $_.Rid -eq '502' }) | Select-Object -First 1
        if ($null -eq $kt) { & $set 'AD-11' 'NotChecked' 'The krbtgt account was not found' }
        elseif ($null -eq $kt.PwdLastSet) { & $set 'AD-11' 'Fail' 'Password last set date is not recorded' }
        else {
            $age = [int]($now - [datetime]$kt.PwdLastSet).TotalDays
            $st = if ($age -le $script:BaselineKrbtgtMaxDays) { 'Pass' } elseif ($age -le 365) { 'Warn' } else { 'Fail' }
            & $set 'AD-11' $st ('Changed {0} days ago ({1})' -f $age, ([datetime]$kt.PwdLastSet).ToString('yyyy-MM-dd'))
        }
    }
    catch { & $miss 'AD-11' $_ }
    try {
        $gu = @($users | Where-Object { $_.Rid -eq '501' }) | Select-Object -First 1
        if ($null -eq $gu) { & $set 'AD-12' 'Pass' 'No Guest account found' }
        else { & $set 'AD-12' $(if ($gu.Enabled) { 'Fail' } else { 'Pass' }) $(if ($gu.Enabled) { ('{0} is enabled' -f $gu.Sam) } else { ('{0} is disabled' -f $gu.Sam) }) }
    }
    catch { & $miss 'AD-12' $_ }
    if ($Cleanup -and $Cleanup.Checked) {
        $n = @($Cleanup.StaleUsers).Count
        & $set 'AD-13' $(if ($n -eq 0) { 'Pass' } else { 'Fail' }) ('{0} enabled account(s) unused for {1}+ days' -f $n, $StaleDays) @($Cleanup.StaleUsers | ForEach-Object { '{0} - {1} days idle' -f $_.Sam, $_.DaysIdle }) 'Directory (cleanup scan)'
    }

    # ----------------------------------------------------- privileged access --
    try {
        $x = @($privUsers | Where-Object { $_.Spns -gt 0 })
        & $set 'AD-14' $(if ($x.Count -eq 0) { 'Pass' } else { 'Fail' }) ('{0} privileged account(s) with a service principal name' -f $x.Count) @($x | ForEach-Object { '{0} - {1}' -f $_.Sam, (@($privDn[$_.DnL]) -join ', ') })
    }
    catch { & $miss 'AD-14' $_ }
    try {
        $x = @($privUsers | Where-Object { -not $protectedUsers.ContainsKey($_.DnL) -and (($_.Uac -band 0x100000) -eq 0) })
        if ($privUsers.Count -eq 0) { & $set 'AD-15' 'Info' 'No enabled privileged user accounts were found' }
        else { & $set 'AD-15' $(if ($x.Count -eq 0) { 'Pass' } else { 'Fail' }) ('{0} of {1} privileged account(s) protected' -f ($privUsers.Count - $x.Count), $privUsers.Count) @($x | ForEach-Object { $_.Sam }) }
    }
    catch { & $miss 'AD-15' $_ }
    try {
        if ($null -eq $schemaGrp) { & $set 'AD-16' 'NotChecked' 'Schema Admins could not be read' }
        else {
            $mem = @(Get-LdapVals $schemaGrp 'member' | ForEach-Object { Get-DnLeaf $_ })
            & $set 'AD-16' $(if ($mem.Count -eq 0) { 'Pass' } else { 'Fail' }) ('{0} member(s)' -f $mem.Count) $mem
        }
    }
    catch { & $miss 'AD-16' $_ }
    try {
        $x = @()
        foreach ($g in $opGroups) {
            $gn = [string](Get-LdapVal $g 'name')
            foreach ($m in @(Get-LdapVals $g 'member')) { $x += ('{0} - {1}' -f $gn, (Get-DnLeaf $m)) }
        }
        & $set 'AD-17' $(if ($x.Count -eq 0) { 'Pass' } else { 'Warn' }) ('{0} membership(s) to review' -f $x.Count) $x
    }
    catch { & $miss 'AD-17' $_ }
    try {
        $x = @($enUsers | Where-Object { $_.AdminCount -eq 1 -and -not $protDn.ContainsKey($_.DnL) -and $_.Rid -ne '500' -and $_.Rid -ne '502' })
        & $set 'AD-18' $(if ($x.Count -eq 0) { 'Pass' } else { 'Warn' }) ('{0} enabled account(s)' -f $x.Count) @($x | ForEach-Object { $_.Sam })
    }
    catch { & $miss 'AD-18' $_ }
    try {
        $x = @($users | Where-Object { $_.SidHistory } | ForEach-Object { '{0} (user)' -f $_.Sam })
        $x += @($comps | Where-Object { $_.SidHistory } | ForEach-Object { '{0} (computer)' -f $_.Name })
        $x += @(Invoke-LdapSearch -Root $script:LdapRoot -Filter '(&(objectClass=group)(sIDHistory=*))' -Props @('name') | ForEach-Object { '{0} (group)' -f (Get-LdapVal $_ 'name') })
        & $set 'AD-19' $(if ($x.Count -eq 0) { 'Pass' } else { 'Fail' }) ('{0} object(s) with SID history' -f $x.Count) $x
    }
    catch { & $miss 'AD-19' $_ }
    try {
        $x = @($enUsers | Where-Object { ($_.Uac -band 0x80000) -ne 0 } | ForEach-Object { '{0} (user)' -f $_.Sam })
        $x += @($comps | Where-Object { $_.Enabled -and -not $_.IsDc -and (($_.Uac -band 0x80000) -ne 0) } | ForEach-Object { '{0} (computer)' -f $_.Name })
        & $set 'AD-20' $(if ($x.Count -eq 0) { 'Pass' } else { 'Fail' }) ('{0} account(s) other than domain controllers' -f $x.Count) $x
    }
    catch { & $miss 'AD-20' $_ }
    try {
        $ok = @('S-1-5-18', 'S-1-5-9', 'S-1-5-32-544', "$dsid-512", "$dsid-516", "$dsid-521", "$rsid-519", "$rsid-498")
        $bad = Get-BlRiskyAces -Path (Get-BlPath $script:DomainDn) -OkSids $ok -Replication
        $x = @($bad.Keys | Sort-Object | ForEach-Object { '{0} - {1}' -f $_, (@($bad[$_]) -join ', ') })
        $sync = @($bad.Keys | Where-Object { $_ -match 'MSOL_|AAD_|Sync' })
        $st = if ($x.Count -eq 0) { 'Pass' } elseif ($sync.Count -eq $bad.Keys.Count) { 'Warn' } else { 'Fail' }
        & $set 'AD-21' $st $(if ($x.Count -eq 0) { 'Only the default principals' } else { ('{0} additional principal(s)' -f $x.Count) }) $x 'Directory (domain root permissions)' $(if ($sync.Count -gt 0) { 'Entries that look like a Microsoft Entra Connect sync account are expected if that account is current.' } else { '' })
    }
    catch { & $miss 'AD-21' $_ }
    try {
        $ok = @('S-1-5-18', 'S-1-5-32-544', "$dsid-512", "$rsid-519")
        $bad = Get-BlRiskyAces -Path (Get-BlPath ('CN=AdminSDHolder,CN=System,{0}' -f $script:DomainDn)) -OkSids $ok
        $x = @($bad.Keys | Sort-Object | ForEach-Object { '{0} - {1}' -f $_, (@($bad[$_]) -join ', ') })
        & $set 'AD-22' $(if ($x.Count -eq 0) { 'Pass' } else { 'Fail' }) $(if ($x.Count -eq 0) { 'Only the default principals' } else { ('{0} additional principal(s)' -f $x.Count) }) $x 'Directory (AdminSDHolder permissions)'
    }
    catch { & $miss 'AD-22' $_ }
    try {
        $okEd = @('domain admins', 'enterprise admins', 'system')
        $x = @(); $wide = $false
        foreach ($r in @($Records)) {
            foreach ($e in @($r.Scope.Editors)) {
                $leaf = Get-PrincipalLeaf $e
                if (-not $leaf -or $okEd -contains $leaf) { continue }
                if ($script:CatchAllPrincipals -contains $leaf) { $wide = $true }
                $x += ('{0} - {1}' -f $r.Gpo.DisplayName, $e)
            }
        }
        $st = if ($x.Count -eq 0) { 'Pass' } elseif ($wide) { 'Fail' } else { 'Warn' }
        & $set 'AD-23' $st ('{0} additional edit permission(s)' -f $x.Count) $x 'Group Policy permissions'
    }
    catch { & $miss 'AD-23' $_ }
    try {
        $x = @($users | Where-Object { -not $_.Enabled -and $privDn.ContainsKey($_.DnL) })
        & $set 'AD-24' $(if ($x.Count -eq 0) { 'Pass' } else { 'Fail' }) ('{0} disabled account(s) in privileged groups' -f $x.Count) @($x | ForEach-Object { '{0} - {1}' -f $_.Sam, (@($privDn[$_.DnL]) -join ', ') })
    }
    catch { & $miss 'AD-24' $_ }

    # ----------------------------------------------- directory configuration --
    $flName = @{ 0 = '2000'; 1 = '2003 interim'; 2 = '2003'; 3 = '2008'; 4 = '2008 R2'; 5 = '2012'; 6 = '2012 R2'; 7 = '2016'; 10 = '2025' }
    try {
        if ($null -eq $dom) { throw 'The domain object could not be read.' }
        $dfl = [int](ConvertTo-BlInt (Get-LdapVal $dom 'msds-behavior-version'))
        $ffl = $dfl
        if ($script:BlConfigDn) {
            $pt = Get-BlBase -Dn ('CN=Partitions,{0}' -f $script:BlConfigDn) -Props @('msds-behavior-version')
            if ($pt) { $ffl = [int](ConvertTo-BlInt (Get-LdapVal $pt 'msds-behavior-version')) }
        }
        $lo = [math]::Min($dfl, $ffl)
        $st = if ($lo -ge 7) { 'Pass' } elseif ($lo -ge 5) { 'Warn' } else { 'Fail' }
        $nm = { param($v) if ($flName.ContainsKey($v)) { 'Windows Server ' + $flName[$v] } else { "level $v" } }
        & $set 'AD-25' $st ('Domain: {0}; forest: {1}' -f (& $nm $dfl), (& $nm $ffl))
    }
    catch { & $miss 'AD-25' $_ }
    try {
        if ($null -eq $dom) { throw 'The domain object could not be read.' }
        $q = ConvertTo-BlInt (Get-LdapVal $dom 'ms-ds-machineaccountquota')
        if ($null -eq $q) { $q = 10 }
        & $set 'AD-26' $(if ($q -eq 0) { 'Pass' } else { 'Fail' }) ('{0} computer(s) per user' -f $q)
    }
    catch { & $miss 'AD-26' $_ }
    try {
        $g = Get-BlGroupBySid 'S-1-5-32-554' $script:LdapRoot
        if ($null -eq $g) { & $set 'AD-27' 'NotChecked' 'The group could not be read' }
        else {
            $mem = @(Get-LdapVals $g 'member')
            $bad = @()
            if (@($mem | Where-Object { $_ -match '^CN=S-1-1-0,' }).Count -gt 0) { $bad += 'Everyone' }
            if (@($mem | Where-Object { $_ -match '^CN=S-1-5-7,' }).Count -gt 0) { $bad += 'Anonymous Logon' }
            $au = (@($mem | Where-Object { $_ -match '^CN=S-1-5-11,' }).Count -gt 0)
            if ($bad.Count -gt 0) { & $set 'AD-27' 'Fail' ('Contains {0}' -f ($bad -join ' and ')) $bad }
            else { & $set 'AD-27' 'Pass' $(if ($au) { 'Authenticated Users only (the Windows default)' } else { 'Neither Everyone nor Anonymous Logon' }) }
        }
    }
    catch { & $miss 'AD-27' $_ }
    if ($script:BlConfigDn) {
        try {
            $rb = Get-BlBase -Dn ('CN=Recycle Bin Feature,CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,{0}' -f $script:BlConfigDn) -Props @('msds-enabledfeaturebl')
            if ($null -eq $rb) { & $set 'AD-28' 'Fail' 'Not available - the forest predates the Recycle Bin feature' }
            else {
                $on = (@(Get-LdapVals $rb 'msds-enabledfeaturebl').Count -gt 0)
                & $set 'AD-28' $(if ($on) { 'Pass' } else { 'Fail' }) $(if ($on) { 'Enabled' } else { 'Not enabled' })
            }
        }
        catch { & $miss 'AD-28' $_ }
        try {
            $ds = Get-BlBase -Dn ('CN=Directory Service,CN=Windows NT,CN=Services,{0}' -f $script:BlConfigDn) -Props @('tombstonelifetime')
            $tl = ConvertTo-BlInt (Get-LdapVal $ds 'tombstonelifetime')
            $txt = if ($null -eq $tl) { '60 days (not set - the default for forests created before Windows Server 2003 SP1)' } else { ('{0} days' -f $tl) }
            if ($null -eq $tl) { $tl = 60 }
            & $set 'AD-29' $(if ($tl -ge 180) { 'Pass' } else { 'Warn' }) $txt
        }
        catch { & $miss 'AD-29' $_ }
    }
    try {
        $tr = @(Invoke-LdapSearch -Root (Get-BlPath ('CN=System,{0}' -f $script:DomainDn)) -Filter '(objectClass=trustedDomain)' -Props @('name', 'trustattributes', 'trustdirection', 'trusttype'))
        $dirName = @{ 1 = 'inbound'; 2 = 'outbound'; 3 = 'two-way' }
        $x = @(); $all = @()
        foreach ($t in $tr) {
            $nm = [string](Get-LdapVal $t 'name')
            $ta = [int](ConvertTo-BlInt (Get-LdapVal $t 'trustattributes'))
            $td = [int](ConvertTo-BlInt (Get-LdapVal $t 'trustdirection'))
            $tt = [int](ConvertTo-BlInt (Get-LdapVal $t 'trusttype'))
            $dTxt = if ($dirName.ContainsKey($td)) { $dirName[$td] } else { "direction $td" }
            if (($ta -band 0x20) -ne 0 -or $tt -eq 3) { continue }   # inside this forest, or a Kerberos realm
            $all += $nm
            if (($td -band 2) -eq 0) { continue }                    # SID filtering protects the trusting side
            if (($ta -band 0x8) -ne 0) {
                if (($ta -band 0x40) -ne 0) { $x += ('{0} - forest trust, {1}: SID history enabled' -f $nm, $dTxt) }
            }
            elseif (($ta -band 0x4) -eq 0) { $x += ('{0} - external trust, {1}: SID filtering (quarantine) off' -f $nm, $dTxt) }
        }
        $cur = if ($all.Count -eq 0) { 'No external or forest trusts' } else { ('{0} external or forest trust(s): {1}' -f $all.Count, ($all -join ', ')) }
        & $set 'AD-30' $(if ($x.Count -eq 0) { 'Pass' } else { 'Fail' }) $cur $x
    }
    catch { & $miss 'AD-30' $_ }
    try {
        $win = @($comps | Where-Object { $_.Active -and -not $_.IsDc -and $_.Os -match 'Windows' })
        if ($win.Count -eq 0) { & $set 'AD-31' 'Info' ('No active Windows computers (signed in within {0} days) other than domain controllers' -f $ActiveDays) }
        else {
            $no = @($win | Where-Object { -not $_.Laps })
            $pct = [int][math]::Floor(100 * ($win.Count - $no.Count) / $win.Count)
            $st = if ($pct -ge $script:BaselineLapsPassPct) { 'Pass' } elseif ($pct -ge $script:BaselineLapsWarnPct) { 'Warn' } else { 'Fail' }
            & $set 'AD-31' $st ('{0}% - {1} of {2} active Windows computers' -f $pct, ($win.Count - $no.Count), $win.Count) @($no | ForEach-Object { '{0} - {1}' -f $_.Name, $_.Os })
        }
    }
    catch { & $miss 'AD-31' $_ }

    # ------------------------------------------ domain controller hardening --
    $live = @()
    if ($ScanDcs -and $dcs.Count -gt 0) {
        Write-Step ('Reading security settings from {0} domain controller(s)' -f $dcs.Count)
        $live = @(Get-BlDcLiveState -Dcs $dcs)
    }
    $reached = @($live | Where-Object { $_.Reached })

    $dcChecks = @(
        @{ Id = 'AD-32'; Pattern = 'Microsoft network server: Digitally sign communications \(always\)|LanmanServer\\Parameters\\RequireSecuritySignature'; Container = ''
           Gpo  = { param($v) if ($v -match '(?i)^\s*(true|enabled|1)\s*$') { 'Pass' } else { 'Fail' } }
           Live = { param($d) if (-not $d.RegOk) { return $null }
                    [pscustomobject]@{ S = $(if ([int]$d.SmbSign -eq 1) { 'Pass' } else { 'Fail' }); T = ('RequireSecuritySignature = {0}' -f $(if ($null -eq $d.SmbSign) { 'not set' } else { $d.SmbSign })) } }
           Missing = 'Fail'; MissingText = 'No applying GPO requires SMB signing' }
        @{ Id = 'AD-33'; Pattern = 'LDAP server signing requirements|NTDS\\Parameters\\LDAPServerIntegrity'; Container = ''
           Gpo  = { param($v) if ($v -match '(?i)require|^\s*2\s*$') { 'Pass' } else { 'Fail' } }
           Live = { param($d) if (-not $d.RegOk) { return $null }
                    [pscustomobject]@{ S = $(if ([int]$d.LdapSign -eq 2) { 'Pass' } else { 'Fail' }); T = ('LDAPServerIntegrity = {0}' -f $(if ($null -eq $d.LdapSign) { 'not set (1, signing not required)' } else { $d.LdapSign })) } }
           Missing = 'Fail'; MissingText = 'No applying GPO requires LDAP signing' }
        @{ Id = 'AD-34'; Pattern = 'channel binding token requirements|NTDS\\Parameters\\LdapEnforceChannelBinding'; Container = ''
           Gpo  = { param($v) if ($v -match '(?i)always|^\s*2\s*$') { 'Pass' } elseif ($v -match '(?i)when supported|^\s*1\s*$') { 'Warn' } else { 'Fail' } }
           Live = { param($d) if (-not $d.RegOk) { return $null }
                    $n = [int]$d.LdapCbt
                    [pscustomobject]@{ S = $(if ($n -eq 2) { 'Pass' } elseif ($n -eq 1) { 'Warn' } else { 'Fail' }); T = ('LdapEnforceChannelBinding = {0}' -f $(if ($null -eq $d.LdapCbt) { 'not set (0, never)' } else { $d.LdapCbt })) } }
           Missing = 'Fail'; MissingText = 'No applying GPO sets LDAP channel binding' }
        @{ Id = 'AD-35'; Pattern = 'LAN Manager authentication level|Lsa\\LmCompatibilityLevel'; Container = ''
           Gpo  = { param($v) if ($v -match '(?i)refuse LM\s*(&|and)\s*NTLM|^\s*5\s*$') { 'Pass' } elseif ($v -match '(?i)refuse LM|NTLMv2 response only|^\s*[34]\s*$') { 'Warn' } else { 'Fail' } }
           Live = { param($d) if (-not $d.RegOk) { return $null }
                    $n = if ($null -eq $d.LmLevel) { 3 } else { [int]$d.LmLevel }
                    [pscustomobject]@{ S = $(if ($n -ge 5) { 'Pass' } elseif ($n -ge 3) { 'Warn' } else { 'Fail' }); T = ('LmCompatibilityLevel = {0}' -f $(if ($null -eq $d.LmLevel) { 'not set (3)' } else { $d.LmLevel })) } }
           Missing = 'Warn'; MissingText = 'Not set by any applying GPO - the Windows default sends NTLMv2 but still accepts LM and NTLM' }
        @{ Id = 'AD-36'; Pattern = 'Do not store LAN Manager hash|Lsa\\NoLMHash'; Container = ''
           Gpo  = { param($v) if ($v -match '(?i)^\s*(true|enabled|1)\s*$') { 'Pass' } else { 'Fail' } }
           Live = { param($d) if (-not $d.RegOk) { return $null }
                    [pscustomobject]@{ S = $(if ($null -eq $d.NoLmHash -or [int]$d.NoLmHash -eq 1) { 'Pass' } else { 'Fail' }); T = ('NoLMHash = {0}' -f $(if ($null -eq $d.NoLmHash) { 'not set (1, the default)' } else { $d.NoLmHash })) } }
           Missing = 'Pass'; MissingText = 'Not set by any applying GPO - Windows does not store LAN Manager hashes by default' }
        @{ Id = 'AD-37'; Pattern = '^(Spooler|Print Spooler)$'; Container = 'System Services'
           Gpo  = { param($v) if ($v -match '(?i)disabled') { 'Pass' } else { 'Fail' } }
           Live = { param($d) if (-not $d.SpoolerStatus) { return $null }
                    $s = if ($d.SpoolerStatus -eq 'Running') { 'Fail' } elseif ($d.SpoolerStart -eq 'Disabled') { 'Pass' } else { 'Warn' }
                    [pscustomobject]@{ S = $s; T = ('Print Spooler {0}, start type {1}' -f $d.SpoolerStatus.ToLower(), $(if ($d.SpoolerStart) { $d.SpoolerStart } else { 'unknown' })) } }
           Missing = 'Warn'; MissingText = 'Not disabled by any applying GPO - the Print Spooler runs on domain controllers by default' }
    )

    foreach ($dx in $dcChecks) {
        try {
            $rows = @()
            foreach ($d in $reached) {
                $o = & $dx.Live $d
                if ($null -ne $o) { $rows += [pscustomobject]@{ Dc = $d.Name; S = $o.S; T = $o.T } }
            }
            if ($rows.Count -gt 0) {
                $st = Get-BlWorst @($rows | ForEach-Object { $_.S })
                $okN = @($rows | Where-Object { $_.S -eq 'Pass' }).Count
                $note = ''
                $un = @($live | Where-Object { -not $_.Reached })
                if ($un.Count -gt 0) { $note = ('Could not reach: {0}.' -f ((@($un | ForEach-Object { $_.Name })) -join ', ')) }
                & $set $dx.Id $st ('{0} of {1} domain controller(s) meet it' -f $okN, $rows.Count) @($rows | Where-Object { $_.S -ne 'Pass' } | ForEach-Object { '{0} - {1}' -f $_.Dc, $_.T }) 'Domain controllers (live)' $note
                continue
            }
            $hits = @(Get-BlGpoHits -Records $Records -NamePattern $dx.Pattern -ContainerPattern $dx.Container)
            $gpoNote = 'Read from Group Policy. Run with -ScanDomainControllers to confirm the value each domain controller is actually using.'
            if ($hits.Count -eq 0) { & $set $dx.Id $dx.Missing $dx.MissingText @() 'Group Policy' $gpoNote; continue }
            $sts = @($hits | ForEach-Object { & $dx.Gpo $_.Value })
            $cur = (@($hits | ForEach-Object { '{0} ({1})' -f $_.Value, $_.Gpo }) | Select-Object -Unique) -join '; '
            $bad = @()
            for ($i = 0; $i -lt $hits.Count; $i++) { if ($sts[$i] -ne 'Pass') { $bad += ('{0} - {1}' -f $hits[$i].Gpo, $hits[$i].Value) } }
            & $set $dx.Id (Get-BlWorst $sts) $cur $bad 'Group Policy' $gpoNote
        }
        catch { & $miss $dx.Id $_ }
    }

    try {
        if ($dcs.Count -eq 0) { & $set 'AD-38' 'NotChecked' 'No domain controller computer accounts were found' }
        else {
            $x = @(); $sts = @()
            foreach ($d in $dcs) {
                $s = Get-BlOsSupport $d.Os
                if ($s.State -eq 'Unsupported') { $sts += 'Fail'; $x += ('{0} - {1}: {2}' -f $d.Name, $d.Os, $s.Note) }
                elseif ($s.State -eq 'EndingSoon') { $sts += 'Warn'; $x += ('{0} - {1}: {2}' -f $d.Name, $d.Os, $s.Note) }
                else { $sts += 'Pass' }
            }
            & $set 'AD-38' (Get-BlWorst $sts) ((@($dcs | Group-Object Os | Sort-Object Name | ForEach-Object { '{0} x{1}' -f $(if ($_.Name) { $_.Name } else { 'unknown' }), $_.Count })) -join '; ') $x
        }
    }
    catch { & $miss 'AD-38' $_ }

    # ------------------------------------------------------ platform support --
    try {
        $act = @($comps | Where-Object { $_.Active -and -not $_.IsDc })
        $un = @(); $soon = @()
        foreach ($c in $act) {
            $s = Get-BlOsSupport $c.Os
            if ($s.State -eq 'Unsupported') { $un += ('{0} - {1}: {2}' -f $c.Name, $c.Os, $s.Note) }
            elseif ($s.State -eq 'EndingSoon') { $soon += ('{0} - {1}: {2}' -f $c.Name, $c.Os, $s.Note) }
        }
        $st = if ($un.Count -gt 0) { 'Fail' } elseif ($soon.Count -gt 0) { 'Warn' } else { 'Pass' }
        & $set 'AD-39' $st ('{0} unsupported and {1} nearing end of support, of {2} computer(s) active in the last {3} days' -f $un.Count, $soon.Count, $act.Count, $ActiveDays) (@($un) + @($soon))
    }
    catch { & $miss 'AD-39' $_ }

    # --------------------------------------------- resilience and monitoring --
    try {
        $md = Get-BlBase -Dn $script:DomainDn -Props @('msds-replattributemetadata')
        $last = $null
        foreach ($v in @(Get-LdapVals $md 'msds-replattributemetadata')) {
            if ($v -match '<pszAttributeName>dSASignature</pszAttributeName>' -and $v -match '<ftimeLastOriginatingChange>([^<]+)</ftimeLastOriginatingChange>') {
                try { $last = [datetime]::Parse($Matches[1], [System.Globalization.CultureInfo]::InvariantCulture) } catch { }
            }
        }
        if ($null -eq $last -or $last.Year -le 1601) { & $set 'AD-40' 'Fail' 'No Active Directory backup has ever been recorded' @() 'Directory (replication metadata)' 'Read from the backup marker Active Directory updates when a backup uses its VSS writer. Backups that bypass the writer are not recorded here.' }
        else {
            $age = [int][math]::Floor(($now - $last).TotalDays)
            $st = if ($age -le $script:BaselineBackupMaxDays) { 'Pass' } elseif ($age -le 30) { 'Warn' } else { 'Fail' }
            & $set 'AD-40' $st ('Last backup {0} ({1} days ago)' -f $last.ToString('yyyy-MM-dd'), $age) @() 'Directory (replication metadata)' 'Read from the backup marker Active Directory updates when a backup uses its VSS writer.'
        }
    }
    catch { & $miss 'AD-40' $_ }
    try {
        $hits = @($Focus['audit'] | Where-Object { $_.Applying })
        $g = @($hits | Select-Object -ExpandProperty Gpo -Unique)
        & $set 'AD-41' $(if ($hits.Count -gt 0) { 'Pass' } else { 'Fail' }) $(if ($hits.Count -gt 0) { ('{0} setting(s) from {1}' -f $hits.Count, ($g -join ', ')) } else { 'No applying GPO configures audit policy' }) @() 'Group Policy' 'Detail is in focus area C.'
    }
    catch { & $miss 'AD-41' $_ }

    return [pscustomobject]@{
        Results  = @($res.Values)
        Dcs      = @($dcs | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Os = $_.Os } })
        Live     = $live
        LiveScan = [bool]$ScanDcs
    }
}

# ------------------------------------------------------------ run it -------

$baseline = [pscustomobject]@{ Checked = $false; Error = ''; Results = @(); Score = $null; Areas = @(); Dcs = @(); Live = @(); LiveScan = $false }
if ($SkipBaseline) { $baseline.Error = 'Skipped - the report was run with -SkipBaseline.' }
elseif (-not $adAvailable) { $baseline.Error = $script:AdSkipReason }
else {
    Write-Step 'Running the AD security baseline'
    try {
        if (Initialize-BlContext) {
            $blOut = Invoke-AdBaseline -Records $records -Psos $psos -Cleanup $cleanup -Focus $focus -ActiveDays $StaleComputerDays -StaleDays $StaleUserDays -ScanDcs:$ScanDomainControllers
            $baseline.Results  = @($blOut.Results)
            $baseline.Dcs      = @($blOut.Dcs)
            $baseline.Live     = @($blOut.Live)
            $baseline.LiveScan = $blOut.LiveScan
            $baseline.Checked  = $true
        }
        else { $baseline.Error = ('LDAP could not be reached, so the baseline was not run. {0}' -f $(if (Get-Variable -Name 'LdapError' -Scope Script -ErrorAction SilentlyContinue) { $script:LdapError } else { '' })) }
    }
    catch {
        $baseline.Error = ('The baseline did not complete: {0}' -f $_.Exception.Message)
        Write-Warn $baseline.Error
    }
}
if ($baseline.Checked) {
    $baseline.Score = Get-BlScore $baseline.Results
    $baseline.Areas = @(foreach ($ar in $script:BaselineAreas) {
        $rs = @($baseline.Results | Where-Object { $_.Area -eq $ar.Name })
        $sc = Get-BlScore $rs
        [pscustomobject]@{ Name = $ar.Name; Csf = $ar.Csf; Plain = $ar.Plain; Score = $sc.Score; Passed = $sc.Passed; Scored = $sc.Scored
                           Failed = $sc.Failed; Warned = $sc.Warned; Results = $rs }
    })
    Write-Step ('Baseline score: {0}% ({1} of {2} scored checks pass)' -f $baseline.Score.Score, $baseline.Score.Passed, $baseline.Score.Scored)
}

# ------------------------------------------------------------ html builder --

Write-Step 'Building master report'


$css = @'
:root{--bg:#f6f7f9;--card:#fff;--ink:#1b1f24;--mut:#5c6673;--line:#dfe3e8;--accent:__ACCENT__;--onacc:__ONACC__;--warn:#b45309;--bad:#b91c1c;--ok:#15803d;--chip:#eef1f5}
@media print{
  :root{--bg:#fff;--card:#fff;--ink:#111;--mut:#444;--line:#bbb;--chip:#f1f4f8;--accent:#0b5fff;--onacc:#fff}
  nav.side{display:none !important}
  .shell{display:block}
  main{padding:0;max-width:none;min-width:0}
  .toolbar,.tblbar,.noprint,button{display:none !important}
  body{background:#fff;font-size:10.5pt}
  section.view{display:none}
  section.view.on{display:block}
  h1{font-size:16pt}
  h2{font-size:13pt;page-break-after:avoid}
  tr{page-break-inside:avoid}
  .area,.grp,.lhuser,details.grow{page-break-inside:avoid}
  .tbl th{position:static}
  a{color:inherit;text-decoration:none}
}
@media (prefers-color-scheme:dark){:root{--bg:#111418;--card:#181c21;--ink:#e6e9ee;--mut:#98a2b0;--line:#2a3038;--accent:__ACCENT_DARK__;--onacc:__ONACC_DARK__;--warn:#f0b429;--bad:#f87171;--ok:#4ade80;--chip:#232931}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 "Segoe UI",system-ui,-apple-system,sans-serif}
a{color:var(--accent)}
.shell{display:flex;align-items:flex-start;min-height:100vh}
nav.side{width:242px;flex:0 0 242px;background:var(--card);border-right:1px solid var(--line);padding:16px 12px;position:sticky;top:0;height:100vh;overflow:auto}
nav.side .brand{font-weight:700;font-size:15px;padding:0 8px 12px;line-height:1.3}
nav.side .brand small{display:block;font-weight:400;color:var(--mut);font-size:11.5px;margin-top:3px}
nav.side a.brandmark{display:inline-block;margin:0 0 10px 8px;padding:3px 9px;border-radius:4px;background:var(--accent);color:var(--onacc);font-size:11px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;text-decoration:none}
nav.side a.brandmark:hover{opacity:.85}
nav.side span.brandmark{display:inline-block;margin:0 0 10px 8px;padding:3px 9px;border-radius:4px;background:var(--accent);color:var(--onacc);font-size:11px;font-weight:700;letter-spacing:.06em;text-transform:uppercase}
nav.side .brandlogo{display:block;margin:0 0 12px 8px;text-decoration:none}
nav.side .brandlogo img{max-width:190px;max-height:52px;display:block}
nav.side a.nav{display:flex;justify-content:space-between;gap:8px;align-items:center;padding:8px 10px;margin:1px 0;border-radius:6px;color:var(--ink);text-decoration:none;font-size:13.5px;cursor:pointer}
nav.side a.nav:hover{background:var(--chip)}
nav.side a.nav.on{background:var(--accent);color:var(--onacc)}
nav.side a.nav.on .n{color:var(--onacc);opacity:.85}
nav.side .n{color:var(--mut);font-size:11.5px;font-variant-numeric:tabular-nums;white-space:nowrap}
nav.side .grouplbl{color:var(--accent);font-size:11px;text-transform:uppercase;letter-spacing:.06em;padding:0 2px 5px;margin:18px 8px 6px;font-weight:700;border-bottom:1px solid var(--accent)}
nav.side hr{border:none;border-top:1px solid var(--line);margin:12px 4px}
nav.side .navnote{color:var(--mut);font-size:11.5px;padding:4px 10px;line-height:1.45}
main{flex:1 1 auto;min-width:0;padding:20px 26px 60px;max-width:1400px}
section.view{display:none}
section.view.on{display:block}
h1{margin:0 0 10px;padding-bottom:8px;font-size:22px;font-weight:600;color:var(--accent);border-bottom:2px solid var(--accent)}
h2{margin:30px 0 12px;padding-bottom:6px;font-size:17px;font-weight:600;color:var(--accent);border-bottom:1px solid var(--accent)}
section.view>h3{color:var(--accent);padding-bottom:5px;border-bottom:1px solid var(--line)}
.sub{color:var(--mut);font-size:13px}
.toolbar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;position:sticky;top:0;background:var(--bg);padding:12px 0;margin-bottom:6px;z-index:5;border-bottom:1px solid var(--line)}
.toolbar input[type=search]{flex:1 1 300px;min-width:200px;padding:8px 10px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--ink)}
.toolbar select,.toolbar button{padding:7px 10px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--ink);cursor:pointer}
.toolbar label{color:var(--mut);display:flex;gap:5px;align-items:center;cursor:pointer}
.stats{display:flex;flex-wrap:wrap;gap:10px;margin:14px 0 18px}
.stat{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px 14px;min-width:120px}
.stat b{display:block;font-size:20px}
.stat span{color:var(--mut);font-size:12px}
.badge{font:600 11px/1 "Segoe UI",sans-serif;padding:4px 7px;border-radius:999px;background:var(--chip);color:var(--mut);white-space:nowrap}
.badge.warn{color:var(--warn)} .badge.bad{color:var(--bad)} .badge.ok{color:var(--ok)}

/* ---- focus areas: links to GPOs only ---- */
.area{background:var(--card);border:1px solid var(--line);border-radius:8px;margin-bottom:12px;padding:14px 16px}
.area>h3{margin:0;font-size:15px;display:flex;flex-wrap:wrap;gap:9px;align-items:center}
.area .letter{display:inline-flex;align-items:center;justify-content:center;width:24px;height:24px;border-radius:6px;background:var(--accent);color:var(--onacc);font-size:12.5px;font-weight:700;flex:0 0 auto}
.area .hint{color:var(--mut);font-size:12.5px;margin:7px 0 10px 33px}
.gpolist{margin:0 0 0 33px;display:flex;flex-direction:column;gap:6px}
details.grow{border:1px solid var(--line);border-radius:6px;overflow:hidden;background:var(--bg)}
details.grow>summary{display:flex;flex-wrap:wrap;gap:9px;align-items:center;padding:7px 10px;cursor:pointer;list-style:none}
details.grow>summary::-webkit-details-marker{display:none}
details.grow>summary::before{content:"\25B8";color:var(--mut);transition:transform .12s;flex:0 0 auto}
details.grow[open]>summary::before{transform:rotate(90deg)}
details.grow[open]>summary{background:var(--chip)}
details.grow .gname{font-weight:600;color:var(--accent)}
details.grow .jump{margin-left:auto;font-size:11.5px;white-space:nowrap;text-decoration:none}
details.grow .jump:hover{text-decoration:underline}
.where{color:var(--mut);font-size:12px;font-family:Consolas,"Cascadia Mono",monospace}
.fbody{border-top:1px solid var(--line);background:var(--card);padding:10px 12px 4px}
.fsechead{font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:var(--mut);font-weight:700;margin:4px 0 6px}
.fbody .scope{margin:0 0 12px}
.fbody .scope th{width:190px;padding:6px 9px}
table.focustbl{width:100%;border-collapse:collapse;font-size:12.5px;background:var(--card);margin-bottom:8px;border-top:1px solid var(--line)}
table.focustbl td{padding:6px 10px;border-bottom:1px solid var(--line);vertical-align:top}
table.focustbl tr:last-child td{border-bottom:none}
table.focustbl td.k{width:46%}
table.focustbl td.v{font-family:Consolas,"Cascadia Mono",monospace;color:var(--mut);word-break:break-word}
.missing{margin-left:33px;padding:9px 11px;border-radius:6px;background:var(--chip);color:var(--bad);font-weight:600;font-size:12.5px}
.note{margin:9px 0 0 33px;padding:9px 11px;border-radius:6px;background:var(--chip);color:var(--warn);font-weight:600;font-size:12.5px}
.psotbl{width:100%;border-collapse:collapse;font-size:12.5px;margin:10px 0 0 33px;max-width:calc(100% - 33px)}
.psotbl th{text-align:left;padding:5px 8px;color:var(--mut);border-bottom:1px solid var(--line);font-size:11px;text-transform:uppercase;letter-spacing:.03em}
.psotbl td{padding:5px 8px;border-bottom:1px solid var(--line);vertical-align:top}

/* ---- gpo cards ---- */
details.gpo{background:var(--card);border:1px solid var(--line);border-radius:8px;margin-bottom:10px;overflow:hidden}
details.gpo>summary{padding:11px 14px;cursor:pointer;font-weight:600;font-size:15px;display:flex;flex-wrap:wrap;gap:8px;align-items:center;list-style:none}
details.gpo>summary::-webkit-details-marker{display:none}
details.gpo>summary::before{content:"\25B8";color:var(--mut);font-weight:400;display:inline-block;transition:transform .12s}
details.gpo[open]>summary::before{transform:rotate(90deg)}
.gpmc{margin-left:auto;font-weight:400;font-size:12px;white-space:nowrap}
.body{padding:0 14px 14px}
.scope{border:1px solid var(--line);border-radius:6px;margin:4px 0 12px;overflow:hidden}
.scope table{width:100%;border-collapse:collapse;font-size:13px}
.scope th{text-align:left;width:210px;padding:8px 10px;color:var(--ink);font-weight:600;vertical-align:top;background:var(--chip)}
.scope th .hint{font-weight:400;font-size:11px;color:var(--mut);line-height:1.3;margin:0}
.scope td{padding:6px 10px;border-bottom:1px solid var(--line);vertical-align:top}
.links{margin:0;padding-left:18px}
.links li{margin:2px 0}
details.side{margin:0 0 8px;border-left:3px solid var(--accent);padding-left:10px}
details.side>summary{cursor:pointer;font-weight:600;padding:5px 0;color:var(--accent)}
details.cont{margin:2px 0 2px 12px}
details.cont>summary{cursor:pointer;padding:4px 0;color:var(--ink);font-size:13px}
details.cont>summary .path{font-family:Consolas,"Cascadia Mono",monospace;font-size:12.5px}
details.cont>summary .cnt{color:var(--mut);font-size:11.5px;margin-left:6px}
table.settings{width:100%;border-collapse:collapse;margin:4px 0 8px 14px;font-size:13px}
table.settings td{padding:5px 8px;border-bottom:1px solid var(--line);vertical-align:top}
table.settings td.k{width:42%;font-weight:500}
table.settings td.v{color:var(--mut);font-family:Consolas,"Cascadia Mono",monospace;font-size:12.5px;word-break:break-word}
.empty{color:var(--mut);font-style:italic;padding:6px 0}

/* ---- privileged groups ---- */
.grp{border:1px solid var(--line);border-radius:8px;margin-bottom:12px;overflow:hidden;background:var(--card)}
.grp>h3{margin:0;padding:10px 14px;font-size:14px;background:var(--chip);display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.grp table{width:100%;border-collapse:collapse;font-size:12.5px}
.grp th{text-align:left;padding:6px 10px;color:var(--mut);border-bottom:1px solid var(--line);font-size:11px;text-transform:uppercase;letter-spacing:.03em}
.grp td{padding:6px 10px;border-bottom:1px solid var(--line)}
.grp .nested{padding:8px 14px;color:var(--mut);font-size:12.5px}
.mono{font-family:Consolas,"Cascadia Mono",monospace}
.mut{color:var(--mut)}
.verified{margin:12px 0 0;padding:9px 11px;border-radius:6px;background:var(--chip);color:var(--ok);font-weight:600;font-size:12.5px}
th.sortable{cursor:pointer;user-select:none;white-space:nowrap}
th.sortable:hover{color:var(--ink)}
th.sortable::after{content:"\2195";margin-left:5px;opacity:.3;font-weight:400}
th.sortable[data-dir="asc"]::after{content:"\25B2";opacity:.85}
th.sortable[data-dir="desc"]::after{content:"\25BC";opacity:.85}
th.sortable[data-dir]{color:var(--accent)}
details.sugg{margin:10px 0 0 33px;border:1px solid var(--accent);border-radius:7px;overflow:hidden}
details.sugg>summary{cursor:pointer;list-style:none;padding:9px 13px;font-weight:600;font-size:13px;color:var(--onacc);background:var(--accent);display:flex;gap:8px;align-items:center}
details.sugg>summary::-webkit-details-marker{display:none}
details.sugg>summary::before{content:"\25B8";transition:transform .12s}
details.sugg[open]>summary::before{transform:rotate(90deg)}
.suggbody{padding:13px 15px;background:var(--card)}
.suggbody p{margin:0 0 10px;font-size:13px;line-height:1.5}
.suggbody h5{margin:16px 0 6px;font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:var(--mut)}
.suggbody ol{margin:0 0 10px;padding-left:20px;font-size:13px;line-height:1.6}
.suggbody code{font-family:Consolas,"Cascadia Mono",monospace;font-size:12px;background:var(--chip);padding:1px 4px;border-radius:3px}
pre.snippet{background:var(--chip);border:1px solid var(--line);border-radius:6px;padding:11px 13px;margin:0;font:12px/1.5 Consolas,"Cascadia Mono",monospace;white-space:pre-wrap;word-break:break-word;color:var(--ink);max-height:340px;overflow:auto}
.copyrow{display:flex;gap:8px;align-items:center;margin:6px 0 0}
button.btn{padding:5px 11px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--ink);cursor:pointer;font-size:12px}
button.btn:hover{border-color:var(--accent);color:var(--accent)}
.cite{font-size:12px;color:var(--mut);border-left:3px solid var(--line);padding-left:10px;margin:10px 0}
.tbl{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px;font-size:12.5px}
.tbl th{text-align:left;padding:8px 10px;background:var(--chip);color:var(--mut);border-bottom:1px solid var(--line);font-size:11px;text-transform:uppercase;letter-spacing:.03em;position:sticky;top:0}
.tbl td{padding:6px 10px;border-bottom:1px solid var(--line);vertical-align:top}
.tblbar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin:14px 0 12px}
.stat.statf,.stat.statt{cursor:pointer;user-select:none;transition:border-color .12s,box-shadow .12s}
.stat.statf:hover,.stat.statt:hover{border-color:var(--accent)}
.stat.statf:focus-visible,.stat.statt:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.stat.statf.on,.stat.statt.on{border-color:var(--accent);box-shadow:inset 0 0 0 1px var(--accent)}
.stat.statf.on b,.stat.statt.on b{color:var(--accent)}
table.grid{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px;font-size:12.5px;margin:10px 0 6px}
table.grid th{text-align:left;padding:8px 10px;background:var(--chip);color:var(--mut);border-bottom:1px solid var(--line);font-size:11px;text-transform:uppercase;letter-spacing:.03em}
table.grid td{padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top;line-height:1.5}
table.grid tr:last-child td{border-bottom:none}
#view-svcacct .missing{margin-left:0;font-weight:400;line-height:1.55;padding:11px 13px}
#view-svcacct .missing b{font-weight:700}
#view-svcacct td.bad{color:var(--bad)} #view-svcacct td.warn{color:var(--warn)} #view-svcacct td.ok{color:var(--ok)}
.stdbar{display:flex;gap:2px;margin:5px 0 3px}
.stdbar i{width:10px;height:10px;border-radius:2px;background:var(--ok);-webkit-print-color-adjust:exact;print-color-adjust:exact}
.stdbar i.n{background:var(--bad)}
.meter{height:6px;max-width:160px;border-radius:3px;background:var(--chip);overflow:hidden;margin-top:6px;-webkit-print-color-adjust:exact;print-color-adjust:exact}
.meter i{display:block;height:100%;background:var(--ok)}
.stdlist{list-style:none;counter-reset:std;margin:0;padding:0}
.stdlist li{counter-increment:std;position:relative;padding:11px 0 11px 36px;border-bottom:1px solid var(--line);break-inside:avoid}
.stdlist li:last-child{border-bottom:none}
.stdlist li::before{content:counter(std);position:absolute;left:0;top:11px;width:24px;height:24px;border-radius:6px;background:var(--accent);color:var(--onacc);font:700 12.5px/24px "Segoe UI",sans-serif;text-align:center;-webkit-print-color-adjust:exact;print-color-adjust:exact}
.stdlist .t{font-weight:600;font-size:13.5px;display:flex;flex-wrap:wrap;gap:9px;align-items:center}
.stdlist .h{color:var(--mut);font-size:12.5px;margin-top:4px;line-height:1.55}

.tblbar input[type=search]{flex:1 1 280px;min-width:200px;padding:8px 10px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--ink)}
.tblbar select,.tblbar button{padding:8px 10px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--ink);cursor:pointer}
.tblbar button:hover{border-color:var(--accent);color:var(--accent)}
.days{font-variant-numeric:tabular-nums;white-space:nowrap}
.lhuser{background:var(--card);border:1px solid var(--line);border-radius:8px;margin-bottom:10px;padding:12px 14px;display:flex;flex-wrap:wrap;gap:18px}
.lhwho{flex:1 1 300px;min-width:260px}
.lhwho h4{margin:0 0 2px;font-size:14.5px;display:flex;flex-wrap:wrap;gap:7px;align-items:center}
.lhwho .sam{color:var(--mut);font-size:12.5px;font-family:Consolas,"Cascadia Mono",monospace}
.lhmeta{margin-top:8px;font-size:12.5px}
.lhmeta div{margin:3px 0}
.lhmeta b{color:var(--mut);font-weight:600;display:inline-block;min-width:110px;padding-right:8px}
.lhgrid{display:grid;grid-template-columns:34px repeat(24,14px);gap:2px;align-items:center;flex:0 0 auto}
.lhgrid .hr{font-size:10px;color:var(--mut);text-align:center;font-family:Consolas,monospace}
.lhgrid .day{font-size:11px;color:var(--mut);text-align:right;padding-right:4px}
.lhgrid i{display:block;width:14px;height:14px;border-radius:2px;background:var(--chip)}
.lhgrid i.on{background:var(--accent)}
.lhlegend{display:flex;gap:16px;align-items:center;color:var(--mut);font-size:12px;margin:0 0 14px}
.lhlegend i{display:inline-block;width:12px;height:12px;border-radius:2px;vertical-align:-2px;margin-right:5px}
.lhnohours{flex:0 0 auto;align-self:center;color:var(--mut);font-size:12.5px;font-style:italic;padding-right:8px}

/* ---- appendix tables ---- */
.appendix table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px;font-size:13px}
.appendix th{text-align:left;padding:8px 10px;background:var(--chip);color:var(--mut);border-bottom:1px solid var(--line)}
.appendix td{padding:6px 10px;border-bottom:1px solid var(--line);vertical-align:top}
footer{color:var(--mut);font-size:12px;padding:24px 0 0;text-align:center}

/* ---- security baseline ---- */
.blhero{display:flex;flex-wrap:wrap;gap:14px;align-items:stretch;margin:14px 0 6px}
.blscore{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 18px;min-width:230px}
.blscore b{display:block;font-size:34px;line-height:1.1}
.blscore span{color:var(--mut);font-size:12px}
#view-baseline td.Pass{color:var(--ok);font-weight:700} #view-baseline td.Fail{color:var(--bad);font-weight:700} #view-baseline td.Warn{color:var(--warn);font-weight:700}
#view-baseline td.Info,#view-baseline td.NotChecked{color:var(--mut);font-weight:700}
#view-baseline details.obj{margin-top:4px}
#view-baseline details.obj summary{cursor:pointer;color:var(--accent);font-size:11.5px}
#view-baseline details.obj ul{margin:4px 0 0;padding-left:16px;font-size:11.5px;font-family:Consolas,"Cascadia Mono",monospace;max-height:260px;overflow:auto}
.ref{font-size:11px;color:var(--mut);line-height:1.45;min-width:170px}

/* ---- framework analysis ---- */
.fwcards{display:flex;flex-wrap:wrap;gap:12px;margin:12px 0 4px}
.fwcard{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 16px;min-width:200px;flex:1}
.fwcard .fwt{font-weight:700;font-size:13px;margin-bottom:4px}
.fwcard b{font-size:26px;line-height:1.1}
.fwcard>span{color:var(--mut);font-size:12px;margin-left:6px}
.fwsplit{display:flex;gap:10px;font-size:12px;margin-top:6px;font-weight:600}
.fwsplit .ok{color:var(--ok)} .fwsplit .warn{color:var(--warn)} .fwsplit .bad{color:var(--bad)}
details.fw{margin:18px 0 0}
details.fw>summary{cursor:pointer;font-size:16px;padding:6px 0}
tr.fwgrp td{background:var(--chip);color:var(--mut);font-size:11.5px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;padding:5px 10px}
.fwchk{font-size:12px;margin:1px 0}
.fwchk .Pass{color:var(--ok);font-weight:700} .fwchk .Fail{color:var(--bad);font-weight:700} .fwchk .Warn{color:var(--warn);font-weight:700}
.fwchk .Info,.fwchk .NotChecked{color:var(--mut);font-weight:700}
/* ---- framework alignment charts ---- */
.fwc{--c-met:#15803d;--c-part:#d4a017;--c-not:#b91c1c;--c-na:#c3c9d1;margin:10px 0 16px;-webkit-print-color-adjust:exact;print-color-adjust:exact}
.fwc-legend{display:flex;flex-wrap:wrap;gap:16px;font-size:12px;color:var(--mut);margin:0 0 8px}
.fwc-legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px;vertical-align:-1px}
.fwc .met{background:var(--c-met)} .fwc .part{background:var(--c-part)} .fwc .not{background:var(--c-not)} .fwc .na{background:var(--c-na)}
.fwc-row{display:grid;grid-template-columns:210px 1fr 90px;gap:12px;align-items:center;margin:7px 0;font-size:12.5px}
.fwc-lbl{color:var(--ink);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.fwc-stack{display:flex;gap:2px;height:22px}
.fwc-stack span{display:flex;align-items:center;justify-content:center;min-width:3px;font-size:11.5px;font-weight:700;color:#fff;cursor:default}
.fwc-stack span.part,.fwc-stack span.na{color:#1b1f24}
.fwc-stack span:first-child{border-radius:4px 0 0 4px} .fwc-stack span:last-child{border-radius:0 4px 4px 0} .fwc-stack span:only-child{border-radius:4px}
.fwc-end,.fwc-val{color:var(--mut);font-size:12px}
.fwc-bars .fwc-row{grid-template-columns:96px 1fr 46px;margin:5px 0}
.fwc-val{color:var(--ink);font-variant-numeric:tabular-nums}
.fwc-track{height:10px;background:linear-gradient(to right,var(--line) 1px,transparent 1px) 0 0/25% 100% repeat-x;border-right:1px solid var(--line)}
.fwc-track b{display:block;height:100%;border-radius:0 4px 4px 0}
.fwc-axis{margin-top:2px}
.fwc-ticks{display:flex;justify-content:space-between;font-size:10.5px;color:var(--mut)}
@media (prefers-color-scheme:dark){.fwc{--c-met:#2f9e5b;--c-part:#c99412;--c-not:#e5484d;--c-na:#4a525c}}
'@

$js = @'
function norm(s){return (s||'').toLowerCase();}
function show(v){
  document.querySelectorAll('nav.side a.nav').forEach(function(a){ a.classList.toggle('on', a.dataset.view === v); });
  document.querySelectorAll('section.view').forEach(function(s){ s.classList.toggle('on', s.id === 'view-' + v); });
  window.scrollTo(0, 0);
}
function gotoGpo(anchor){
  document.getElementById('q').value = '';
  document.getElementById('fLink').value = 'all';
  document.getElementById('fSet').checked = false;
  applyFilter();
  show('gpos');
  var el = document.getElementById(anchor);
  if (el) { el.open = true; el.scrollIntoView({block:'start'}); }
  return false;
}
function applyFilter(){
  var term = norm(document.getElementById('q').value).trim();
  var onlySet = document.getElementById('fSet').checked;
  var linkMode = document.getElementById('fLink').value;
  var shown = 0;
  document.querySelectorAll('details.gpo').forEach(function(g){
    var nameHit = (term === '') || norm(g.dataset.name).indexOf(term) >= 0;
    var total = 0;
    g.querySelectorAll('details.cont').forEach(function(c){
      var contHit = nameHit || norm(c.dataset.k).indexOf(term) >= 0;
      var vis = 0;
      c.querySelectorAll('tr.setting').forEach(function(r){
        var hit = contHit || norm(r.dataset.k).indexOf(term) >= 0;
        r.style.display = hit ? '' : 'none';
        if (hit) vis++;
      });
      c.style.display = vis > 0 ? '' : 'none';
      if (term && vis > 0) c.open = true;
      total += vis;
    });
    g.querySelectorAll('details.side').forEach(function(s){
      var any = 0;
      s.querySelectorAll('details.cont').forEach(function(c){ if (c.style.display !== 'none') any++; });
      s.style.display = any > 0 ? '' : 'none';
      if (term && any > 0) s.open = true;
    });
    var ok = (term === '') ? true : (nameHit || total > 0);
    if (onlySet && g.dataset.settings === '0') ok = false;
    if (linkMode === 'linked' && g.dataset.linked !== '1') ok = false;
    if (linkMode === 'unlinked' && g.dataset.linked === '1') ok = false;
    g.style.display = ok ? '' : 'none';
    if (ok) shown++;
    if (term && ok && total > 0) g.open = true;
  });
  document.getElementById('shown').textContent = shown;
}
function applyFocusFilter(){
  var inc = document.getElementById('fApply').checked;
  document.querySelectorAll('.area').forEach(function(a){
    var shown = 0, hidden = 0;
    a.querySelectorAll('details.grow').forEach(function(d){
      var ok = inc || d.dataset.applying === '1';
      d.style.display = ok ? '' : 'none';
      if (ok) { shown++; } else { hidden++; d.open = false; }
    });
    var badge = a.querySelector('.cnt');
    if (badge) {
      badge.textContent = shown > 0 ? (shown + ' GPO(s)') : 'Nothing applying';
      badge.className = shown > 0 ? 'badge ok cnt' : 'badge bad cnt';
    }
    var none = a.querySelector('.noneMsg');
    if (none) {
      if (shown > 0) { none.style.display = 'none'; }
      else {
        none.style.display = '';
        none.textContent = hidden > 0
          ? (hidden + ' GPO(s) configure this area but none of them are applying (unlinked, link disabled, or settings disabled). Tick "Include GPOs that are not applying" above to see them.')
          : 'No GPO in this domain configures anything in this area.';
      }
    }
  });
}
function applyLogonFilter(){
  var q = document.getElementById('qLogon');
  if (!q) return;
  var term = norm(q.value).trim();
  var mode = document.getElementById('fLogon').value;
  var incDisabled = document.getElementById('fLogonDis').checked;
  if (mode === 'dis') incDisabled = true;
  var n = 0;
  document.querySelectorAll('#tbl-logon .lhuser').forEach(function(u){
    var ok = (term === '') || norm(u.dataset.k).indexOf(term) >= 0;
    if (ok && !incDisabled && u.dataset.enabled === '0') ok = false;
    if (ok) {
      if (mode === 'restr'   && u.dataset.restr !== '1') ok = false;
      if (mode === 'hours'   && u.dataset.hours !== '1') ok = false;
      if (mode === 'nohours' && u.dataset.hours === '1') ok = false;
      if (mode === 'never'   && u.dataset.never !== '1') ok = false;
      if (mode === 'ws'      && u.dataset.ws    !== '1') ok = false;
      if (mode === 'exp'     && u.dataset.exp   !== '1') ok = false;
      if (mode === 'dis'     && u.dataset.enabled !== '0') ok = false;
    }
    u.style.display = ok ? '' : 'none';
    if (ok) n++;
  });
  document.getElementById('cnt-logon').textContent = n;
  var box = document.getElementById('fLogonDis').checked ? '1' : '0';
  document.querySelectorAll('#view-logon .statf').forEach(function(s){
    s.classList.toggle('on', s.dataset.f === mode && s.dataset.dis === box);
  });
}
function applyMsFilter(){
  var q = document.getElementById('qMs');
  if (!q) return;
  var term = norm(q.value).trim();
  var mode = document.getElementById('fMs').value;
  var kind = document.getElementById('fMsKind').value;
  var n = 0;
  document.querySelectorAll('#tbl-ms .msrow').forEach(function(r){
    var ok = (term === '') || norm(r.dataset.k).indexOf(term) >= 0;
    if (ok && kind !== 'any' && r.dataset.kind !== kind) ok = false;
    if (ok) {
      if (mode === 'open'  && r.dataset.eff === 'Restricted') ok = false;
      if (mode === 'exc'   && r.dataset.eff !== 'Exception')  ok = false;
      if (mode === 'allow' && r.dataset.eff !== 'Allowed')    ok = false;
      if (mode === 'restr' && r.dataset.eff !== 'Restricted') ok = false;
    }
    r.style.display = ok ? '' : 'none';
    if (ok) n++;
  });
  var c = document.getElementById('cnt-ms');
  if (c) c.textContent = n;
  document.querySelectorAll('#view-massstorage .statf').forEach(function(s){
    s.classList.toggle('on', s.dataset.f === mode && s.dataset.k === kind);
  });
}
function setMsFilter(mode, kind){
  var sel = document.getElementById('fMs');
  if (!sel) return;
  sel.value = mode;
  document.getElementById('fMsKind').value = kind || 'any';
  applyMsFilter();
}
function setLogonFilter(mode, dis){
  var sel = document.getElementById('fLogon');
  if (!sel) return;
  sel.value = mode;
  document.getElementById('fLogonDis').checked = (dis === '1');
  applyLogonFilter();
}
function exportVisibleCards(containerId, filename){
  var box = document.getElementById(containerId);
  if (!box) return;
  var lines = [];
  if (box.dataset.csvhead) lines.push(box.dataset.csvhead);
  box.querySelectorAll('[data-csv]').forEach(function(c){
    if (c.style.display === 'none' || c.offsetParent === null) return;
    lines.push(c.dataset.csv);
  });
  downloadCsv(lines, filename);
}
function downloadCsv(lines, filename){
  var blob = new Blob(['\ufeff' + lines.join('\r\n')], { type: 'text/csv;charset=utf-8;' });
  var url = URL.createObjectURL(blob);
  var a = document.createElement('a');
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click(); document.body.removeChild(a);
  setTimeout(function(){ URL.revokeObjectURL(url); }, 1000);
}
function flash(btn, word){
  var o = btn.textContent; btn.textContent = word;
  setTimeout(function(){ btn.textContent = o; }, 1400);
}
function wireTools(){
  document.querySelectorAll('button.btnCsv').forEach(function(b){
    b.addEventListener('click', function(){
      if (b.dataset.cards) exportVisibleCards(b.dataset.cards, b.dataset.file || 'export.csv');
      else exportVisibleRows(b.dataset.table, b.dataset.file || 'export.csv');
      flash(b, 'Exported');
    });
  });
  document.querySelectorAll('button.btnPrint').forEach(function(b){
    b.addEventListener('click', function(){ window.print(); });
  });
}
function csvCell(v){
  v = (v || '').replace(/\s+/g, ' ').trim();
  return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v;
}
function exportVisibleRows(tableId, filename){
  var table = document.getElementById(tableId);
  if (!table) return;
  var head = table.querySelector('tr');
  var cols = [].slice.call(head.children).map(function(th){ return csvCell(th.textContent); });
  var lines = [cols.join(',')];
  [].slice.call(table.rows).forEach(function(r){
    if (r === head) return;
    if (r.offsetParent === null && r.style.display === 'none') return;
    if (r.style.display === 'none') return;
    lines.push([].slice.call(r.cells).map(function(td){ return csvCell(td.textContent); }).join(','));
  });
  downloadCsv(lines, filename);
}
function applyTblFilter(sel){
  var t = document.querySelector(sel);
  if (!t) return;
  var inp = document.querySelector('input.tblq[data-target="' + sel + '"]');
  var term = inp ? norm(inp.value).trim() : '';
  var checks = [].slice.call(document.querySelectorAll('input.tblf[data-filter-target="' + sel + '"]'));
  var n = 0;
  t.querySelectorAll('.row').forEach(function(r){
    var ok = (term === '') || norm(r.dataset.k).indexOf(term) >= 0;
    if (ok) {
      checks.forEach(function(cb){
        if (cb.checked && r.dataset[cb.dataset.attr] !== cb.dataset.val) ok = false;
      });
    }
    if (ok && t.dataset.tattr  && r.dataset[t.dataset.tattr]  !== t.dataset.tval)  ok = false;
    if (ok && t.dataset.tattr2 && r.dataset[t.dataset.tattr2] !== t.dataset.tval2) ok = false;
    r.style.display = ok ? '' : 'none';
    if (ok) n++;
  });
  if (inp && inp.dataset.count) {
    var c = document.getElementById(inp.dataset.count);
    if (c) c.textContent = n;
  }
}
function setTileFilter(tile){
  var sel = tile.dataset.target;
  var t = document.querySelector(sel);
  if (!t) return;
  var slot = tile.dataset.slot || '';
  t.dataset['tattr' + slot] = tile.dataset.attr || '';
  t.dataset['tval' + slot]  = tile.dataset.val  || '';
  document.querySelectorAll('.statt[data-target="' + sel + '"]').forEach(function(s){
    if ((s.dataset.slot || '') === slot) s.classList.toggle('on', s === tile);
  });
  applyTblFilter(sel);
}
function applyInvFilter(){
  var q = document.getElementById('qInv');
  if (!q) return;
  var term = norm(q.value).trim();
  var mode = document.getElementById('fInv').value;
  var n = 0;
  document.querySelectorAll('#tbl-inv .invrow').forEach(function(r){
    var ok = (term === '') || norm(r.dataset.k).indexOf(term) >= 0;
    if (ok) {
      if (mode === 'enabled'  && r.dataset.en    !== '1') ok = false;
      if (mode === 'disabled' && r.dataset.en    !== '0') ok = false;
      if (mode === 'priv'     && r.dataset.priv  !== '1') ok = false;
      if (mode === 'never'    && r.dataset.never !== '1') ok = false;
      if (mode === 'pne'      && r.dataset.pne   !== '1') ok = false;
    }
    r.style.display = ok ? '' : 'none';
    if (ok) n++;
  });
  var c = document.getElementById('cnt-inv');
  if (c) c.textContent = n;
  document.querySelectorAll('#view-allusers .statf').forEach(function(s){
    s.classList.toggle('on', s.dataset.f === mode);
  });
}
function setInvFilter(mode){
  var sel = document.getElementById('fInv');
  if (!sel) return;
  sel.value = mode;
  applyInvFilter();
}
function applySvcFilter(){
  var q = document.getElementById('qSvc');
  if (!q) return;
  var term = norm(q.value).trim();
  var onlyUn = document.getElementById('fSvcUn').checked;
  var gapEl = document.getElementById('fSvcGap');
  var onlyGap = gapEl ? gapEl.checked : false;
  document.querySelectorAll('#tbl-svc .svcrow').forEach(function(r){
    var ok = (term === '') || norm(r.innerText).indexOf(term) >= 0;
    if (ok && onlyUn && r.dataset.un !== '1') ok = false;
    if (ok && onlyGap && r.dataset.gap !== '1') ok = false;
    r.style.display = ok ? '' : 'none';
  });
}
function copyFallback(text, done){
  var ta = document.createElement('textarea');
  ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
  document.body.appendChild(ta); ta.select();
  try { document.execCommand('copy'); done(); } catch (e) { }
  document.body.removeChild(ta);
}
function copyFrom(id, btn){
  var el = document.getElementById(id);
  if (!el) return;
  var text = el.textContent;
  var done = function(){
    var old = btn.textContent;
    btn.textContent = 'Copied';
    setTimeout(function(){ btn.textContent = old; }, 1400);
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(done, function(){ copyFallback(text, done); });
  } else {
    copyFallback(text, done);
  }
}
/* ---- click-to-sort on any table with a header row ---- */
function sortKey(td){
  if (!td) return '';
  if (td.dataset && td.dataset.s !== undefined) return td.dataset.s;
  return (td.textContent || '').trim();
}
function cmpVals(a, b){
  var isoA = /^\d{4}-\d{2}-\d{2}/.test(a), isoB = /^\d{4}-\d{2}-\d{2}/.test(b);
  if (isoA && isoB) {
    var ta = Date.parse(a), tb = Date.parse(b);
    if (!isNaN(ta) && !isNaN(tb)) return ta - tb;
    return a.localeCompare(b);
  }
  if (isoA !== isoB) return isoA ? -1 : 1;
  var na = parseFloat(a), nb = parseFloat(b);
  var numA = /^-?[\d.]/.test(a) && !isNaN(na);
  var numB = /^-?[\d.]/.test(b) && !isNaN(nb);
  if (numA && numB) return na - nb;
  if (numA !== numB) return numA ? -1 : 1;
  return a.toLowerCase().localeCompare(b.toLowerCase());
}
function makeSortable(table){
  var head = table.querySelector('tr');
  if (!head) return;
  var cells = [].slice.call(head.children);
  if (!cells.length || cells[0].tagName !== 'TH') return;
  cells.forEach(function(th, idx){
    th.classList.add('sortable');
    th.addEventListener('click', function(){
      var asc = (th.dataset.dir !== 'asc');
      cells.forEach(function(h){ h.removeAttribute('data-dir'); });
      th.dataset.dir = asc ? 'asc' : 'desc';
      var body = table.tBodies[0];
      if (!body) return;
      var rows = [].slice.call(body.rows).filter(function(r){ return r !== head; });
      rows.sort(function(r1, r2){
        return (asc ? 1 : -1) * cmpVals(sortKey(r1.cells[idx]), sortKey(r2.cells[idx]));
      });
      rows.forEach(function(r){ body.appendChild(r); });
    });
  });
}
function setAll(open){ document.querySelectorAll('#view-gpos details').forEach(function(d){ d.open = open; }); }
document.addEventListener('DOMContentLoaded', function(){
  document.querySelectorAll('nav.side a.nav').forEach(function(a){
    a.addEventListener('click', function(e){ e.preventDefault(); show(a.dataset.view); });
  });
  document.getElementById('q').addEventListener('input', applyFilter);
  document.getElementById('fSet').addEventListener('change', applyFilter);
  document.getElementById('fLink').addEventListener('change', applyFilter);
  document.getElementById('fApply').addEventListener('change', applyFocusFilter);
  if (document.getElementById('qInv')) {
    document.getElementById('qInv').addEventListener('input', applyInvFilter);
    document.getElementById('fInv').addEventListener('change', applyInvFilter);
    var bx = document.getElementById('bInvCsv');
    if (bx) {
      bx.addEventListener('click', function(){
        exportVisibleRows('tbl-inv', bx.dataset.file || 'users.csv');
        var o = bx.textContent; bx.textContent = 'Exported';
        setTimeout(function(){ bx.textContent = o; }, 1400);
      });
    }
    document.querySelectorAll('#view-allusers .statf').forEach(function(s){
      s.addEventListener('click', function(){ setInvFilter(s.dataset.f); });
      s.addEventListener('keydown', function(e){
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setInvFilter(s.dataset.f); }
      });
    });
  }
  if (document.getElementById('qSvc')) {
    document.getElementById('qSvc').addEventListener('input', applySvcFilter);
    document.getElementById('fSvcUn').addEventListener('change', applySvcFilter);
    if (document.getElementById('fSvcGap')) document.getElementById('fSvcGap').addEventListener('change', applySvcFilter);
  }
  if (document.getElementById('qMs')) {
    document.getElementById('qMs').addEventListener('input', applyMsFilter);
    document.getElementById('fMs').addEventListener('change', applyMsFilter);
    document.getElementById('fMsKind').addEventListener('change', applyMsFilter);
    document.querySelectorAll('#view-massstorage .statf').forEach(function(s){
      s.addEventListener('click', function(){ setMsFilter(s.dataset.f, s.dataset.k); });
      s.addEventListener('keydown', function(e){
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setMsFilter(s.dataset.f, s.dataset.k); }
      });
    });
    applyMsFilter();
  }
  if (document.getElementById('qLogon')) {
    document.getElementById('qLogon').addEventListener('input', applyLogonFilter);
    document.getElementById('fLogon').addEventListener('change', applyLogonFilter);
    document.getElementById('fLogonDis').addEventListener('change', applyLogonFilter);
    document.querySelectorAll('#view-logon .statf').forEach(function(s){
      s.addEventListener('click', function(){ setLogonFilter(s.dataset.f, s.dataset.dis); });
      s.addEventListener('keydown', function(e){
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setLogonFilter(s.dataset.f, s.dataset.dis); }
      });
    });
    applyLogonFilter();
  }
  document.querySelectorAll('input.tblq').forEach(function(inp){
    inp.addEventListener('input', function(){ applyTblFilter(inp.dataset.target); });
  });
  document.querySelectorAll('input.tblf').forEach(function(cb){
    cb.addEventListener('change', function(){ applyTblFilter(cb.dataset.filterTarget); });
  });
  document.querySelectorAll('.statt').forEach(function(s){
    s.addEventListener('click', function(){ setTileFilter(s); });
    s.addEventListener('keydown', function(e){
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setTileFilter(s); }
    });
  });
  // a tile that is lit when the page opens is a default filter - apply it
  document.querySelectorAll('.statt.on').forEach(function(s){ if (s.dataset.attr) setTileFilter(s); });
  wireTools();
  document.getElementById('bExpand').addEventListener('click', function(){ setAll(true); });
  document.getElementById('bCollapse').addEventListener('click', function(){ setAll(false); });
  document.querySelectorAll('table.tbl, .grp table, .appendix table, table.psotbl').forEach(makeSortable);
  applyFilter();
  applyFocusFilter();
  show('focus');
});
'@

$sb = New-Object System.Text.StringBuilder
function A { param([string]$Text) [void]$sb.AppendLine($Text) }

function Add-BannerSuggestion {
    <# Offered in focus area F when no applying GPO displays a complete logon banner. #>
    param([switch]$PartiallySet)

    $domainDn = ('DC=' + (($Domain -split '\.') -join ',DC='))
    $regKey   = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System'

    A '<details class="sugg">'
    A ("<summary>Recommendation &ndash; {0}</summary>" -f `
        $(if ($PartiallySet) { 'complete the logon banner' } else { 'implement a logon banner' }))
    A '<div class="suggbody">'

    A '<p>I recommend implementing a standard logon banner across the domain. This supports the FFIEC IT Examination Handbook&rsquo;s guidance under <b>Information Security &ndash; Section II.C.15, Logical Security</b>, which addresses acceptable-use policies and requiring users to acknowledge and agree to those requirements.</p>'
    A '<p>Keeping the wording generic lets the same banner serve as a standard configuration across institutions.</p>'

    if ($PartiallySet) {
        A '<p><b>Note:</b> one half of the banner is already configured. Windows displays nothing unless <i>both</i> the message title and the message text are set, so the missing half needs to be filled in.</p>'
    }

    A '<h5>Suggested banner title</h5>'
    A ("<pre class='snippet' id='bannerTitle'>{0}</pre>" -f (HtmlEnc $script:BannerTitle))
    A '<div class="copyrow"><button class="btn" type="button" onclick="copyFrom(''bannerTitle'', this)">Copy title</button></div>'

    A '<h5>Suggested banner text</h5>'
    A ("<pre class='snippet' id='bannerText'>{0}</pre>" -f (HtmlEnc $script:BannerText))
    A '<div class="copyrow"><button class="btn" type="button" onclick="copyFrom(''bannerText'', this)">Copy banner text</button></div>'

    A '<h5>Where to set it in Group Policy</h5>'
    A '<ol>'
    A '<li>Create or edit a GPO linked at the domain root (or the OU covering the workstations in scope).</li>'
    A '<li>Browse to <code>Computer Configuration &rarr; Policies &rarr; Windows Settings &rarr; Security Settings &rarr; Local Policies &rarr; Security Options</code>.</li>'
    A '<li>Set <code>Interactive logon: Message title for users attempting to log on</code> to the title above.</li>'
    A '<li>Set <code>Interactive logon: Message text for users attempting to log on</code> to the text above.</li>'
    A '<li>Both entries are required &ndash; setting only one displays no banner at all.</li>'
    A '</ol>'

    A '<h5>Or configure it with PowerShell</h5>'
    $ps = @"
# Run on a domain controller with the GroupPolicy module
`$GpoName = 'Corp - Logon Banner'
`$Key     = '$regKey'

`$Banner = @'
$($script:BannerText.TrimEnd())
'@

if (-not (Get-GPO -Name `$GpoName -ErrorAction SilentlyContinue)) { New-GPO -Name `$GpoName | Out-Null }

Set-GPRegistryValue -Name `$GpoName -Key `$Key -ValueName 'legalnoticecaption' -Type String -Value '$($script:BannerTitle)'
Set-GPRegistryValue -Name `$GpoName -Key `$Key -ValueName 'legalnoticetext'    -Type String -Value `$Banner

# Link it (adjust the target if you scope this to an OU instead of the domain)
New-GPLink -Name `$GpoName -Target '$domainDn' -ErrorAction SilentlyContinue | Out-Null

# Verify on a client afterwards:  gpupdate /force  then sign out and back in
"@
    A ("<pre class='snippet' id='bannerPs'>{0}</pre>" -f (HtmlEnc $ps))
    A '<div class="copyrow"><button class="btn" type="button" onclick="copyFrom(''bannerPs'', this)">Copy PowerShell</button></div>'

    A '<div class="cite">Reference: FFIEC IT Examination Handbook, Information Security booklet, Section II.C.15 &ldquo;Logical Security&rdquo;. Have your own legal or compliance function review the wording before deployment &ndash; banner language can carry legal weight in your jurisdiction.</div>'

    A '</div></details>'
}

function Test-Privileged {
    param([string]$Sam)
    $key = "$Sam".ToLower()
    return ($script:PrivMap.Count -gt 0 -and $script:PrivMap.ContainsKey($key))
}

function Get-PrivCell {
    <# Badges naming every privileged group this account lands in, directly or nested. #>
    param([string]$Sam)
    if (-not $script:PrivChecked) { return '<span class="badge warn">not checked</span>' }
    $key = "$Sam".ToLower()
    if (-not $script:PrivMap.ContainsKey($key)) { return '<span class="mut">&ndash;</span>' }
    return ((@($script:PrivMap[$key]) | ForEach-Object { '<span class="badge bad">{0}</span>' -f (HtmlEnc $_) }) -join ' ')
}

function Add-ScopePanel {
    <# Is this GPO applying, where, and to whom. Used by the focus areas and the
       full GPO inventory so both tell the same story. #>
    param($Sc)

    A '<div class="scope"><table>'

    $activeLinks = @($Sc.Links | Where-Object { $_.Enabled -eq 'true' })

    $stateText = ''
    if ($Sc.Status -eq 'AllSettingsDisabled') {
        $stateText = '<span class="badge bad">NOT APPLYING</span> &nbsp;GPO status is All settings disabled.'
    }
    elseif ($Sc.Links.Count -eq 0) {
        $stateText = '<span class="badge bad">NOT APPLYING</span> &nbsp;Not linked to any container.'
    }
    elseif ($activeLinks.Count -eq 0) {
        $stateText = '<span class="badge bad">NOT APPLYING</span> &nbsp;Every link is disabled.'
    }
    else {
        $stateText = '<span class="badge ok">ENABLED</span>'
        switch ($Sc.Status) {
            'ComputerSettingsDisabled' { $stateText += ' &nbsp;Computer half of this GPO is disabled &ndash; only User settings apply.' }
            'UserSettingsDisabled'     { $stateText += ' &nbsp;User half of this GPO is disabled &ndash; only Computer settings apply.' }
            default                    { $stateText += ' &nbsp;All settings enabled.' }
        }
    }
    A ('<tr><th>Enabled?</th><td>{0}</td></tr>' -f $stateText)

    A '<tr><th>Applies to<br><span class="hint">which computers / users<br>(linked containers)</span></th><td>'
    if ($Sc.Links.Count -gt 0) {
        A '<ul class="links">'
        foreach ($l in $Sc.Links) {
            $flags = @()
            if ($l.Enabled -eq 'false') { $flags += 'LINK DISABLED - does not apply here' }
            if ($l.Enforced -eq 'true') { $flags += 'ENFORCED' }
            $suffix = ''
            if ($flags.Count -gt 0) {
                $cls = if ($l.Enabled -eq 'false') { 'bad' } else { 'warn' }
                $suffix = (' <span class="badge {0}">{1}</span>' -f $cls, (HtmlEnc ($flags -join ' / ')))
            }
            A ("<li>{0}{1}</li>" -f (HtmlEnc $l.SOMPath), $suffix)
        }
        A '</ul>'
    }
    else { A '<span class="badge bad">Nothing &ndash; not linked to any site, domain or OU</span>' }
    A '</td></tr>'

    A '<tr><th>Filtered to<br><span class="hint">which users / groups /<br>computers get it applied</span></th><td>'
    if ($Sc.ApplyTo.Count -gt 0) { A (HtmlEnc (($Sc.ApplyTo -join ', '))) }
    else { A '<span class="badge bad">No principal has Apply &ndash; this GPO applies to nobody</span>' }
    A '</td></tr>'

    if ($Sc.DenyApply.Count -gt 0) {
        A ('<tr><th>Excluded<br><span class="hint">explicit Deny Apply</span></th><td>{0}</td></tr>' -f (HtmlEnc (($Sc.DenyApply -join ', '))))
    }
    if ($Sc.WmiFilter) {
        A ('<tr><th>WMI filter<br><span class="hint">further narrows targets</span></th><td>{0}</td></tr>' -f (HtmlEnc $Sc.WmiFilter))
    }

    A '</table></div>'
}

$totalSettings = $flatSettings.Count
$linkedCount   = @($records | Where-Object { $_.Scope.Links.Count -gt 0 }).Count
$unlinkedCount = $records.Count - $linkedCount
$emptyCount    = @($records | Where-Object { ($_.Computer.Count + $_.User.Count) -eq 0 }).Count
$unlinked      = @($records | Where-Object { $_.Scope.Links.Count -eq 0 })

A '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
A '<meta name="viewport" content="width=device-width,initial-scale=1">'
A ("<title>{0} - {1}</title>" -f (HtmlEnc $script:ReportTitle), (HtmlEnc $Domain))
$css = $css.Replace('__ACCENT_DARK__', $script:AccentDark).Replace('__ONACC_DARK__', $script:OnAccentDark)
$css = $css.Replace('__ACCENT__', $script:Accent).Replace('__ONACC__', $script:OnAccent)
A "<style>$css</style></head><body>"

# =============================================================== LEFT NAV ==
A '<div class="shell"><nav class="side">'
$adNote = switch ($script:AdMode) {
    'Module' { 'AD via ActiveDirectory module' }
    'LDAP'   { 'AD via LDAP fallback (ADWS unavailable)' }
    default  { 'AD not reachable' }
}
A (Get-BrandMarkHtml -Class $(if ($script:BrandLogo) { 'brandlogo' } else { 'brandmark' }) -ImgStyle 'max-width:190px;max-height:52px;display:block')
A ("<div class='brand'>{0}<small>Active Directory review<br>{1}<br>{2}</small></div>" -f `
    (HtmlEnc $Domain), (Get-Date -Format 'yyyy-MM-dd HH:mm'), (HtmlEnc $adNote))

A '<div class="grouplbl">Audit</div>'
A ("<a class='nav on' data-view='focus' href='#'>Focus areas (A&ndash;F)<span class='n'>{0}</span></a>" -f $script:FocusAreas.Count)
$blNav = '&ndash;'
if ($baseline.Checked -and $null -ne $baseline.Score.Score) { $blNav = ('{0}%' -f $baseline.Score.Score) }
A ("<a class='nav' data-view='baseline' href='#'>Security baseline<span class='n'>{0}</span></a>" -f $blNav)
A ("<a class='nav' data-view='fw' href='#'>Framework analysis<span class='n'>{0}</span></a>" -f $(if ($baseline.Checked) { 4 } else { '&ndash;' }))
if (-not $SkipPrivilegedGroups) {
    $privTotal = '&ndash;'
    if ($privGroups.Count -gt 0) {
        $privTotal = 0
        foreach ($pg in $privGroups) { $privTotal += @($pg.Members).Count }
    }
    A ("<a class='nav' data-view='priv' href='#'>Privileged groups<span class='n'>{0}</span></a>" -f $privTotal)
}

$svcCount = '&ndash;'
if ($svcReview.Checked) { $svcCount = @($svcReview.Accounts).Count }
A ("<a class='nav' data-view='svcacct' href='#'>Service accounts<span class='n'>{0}</span></a>" -f $svcCount)

$lrCount = if ($logonScan) { $logonScan.Rows.Count } else { '&ndash;' }
A ("<a class='nav' data-view='logon' href='#'>Logon restrictions<span class='n'>{0}</span></a>" -f $lrCount)
A ("<a class='nav' data-view='massstorage' href='#'>Mass storage<span class='n'>{0}</span></a>" -f @($msReview.Rows).Count)

# Domain structure: always present, because "stands alone, no trusts" is itself
# a statement the reviewer needs. The comparison page only exists when there is
# another domain to compare against.
A '<div class="grouplbl">Domain structure</div>'
$navConn = '&ndash;'
if ($domStruct.Checked) {
    $navNames = @()
    foreach ($d in @($domStruct.ForestDomains)) { if (-not $d.IsThis -and $d.Dns -and $navNames -notcontains $d.Dns) { $navNames += $d.Dns } }
    foreach ($t in @($domStruct.Trusts))        { if ($t.Partner -and $navNames -notcontains $t.Partner) { $navNames += $t.Partner } }
    $navConn = $navNames.Count
}
A ("<a class='nav' data-view='structure' href='#'>Forest &amp; trusts<span class='n'>{0}</span></a>" -f $navConn)
A ("<a class='nav' data-view='compare' href='#'>Domain comparison<span class='n'>{0}</span></a>" -f @($domCompare).Count)
A ("<a class='nav' data-view='entra' href='#'>Entra ID &amp; Intune<span class='n'>{0}</span></a>" -f `
    $(if (-not $entra.Checked) { '&ndash;' } elseif ($entra.Connected) { 'Yes' } else { 'No' }))

A '<div class="grouplbl">Inventory</div>'
$invCount = '&ndash;'
if ($userInv.Checked) { $invCount = @($userInv.Rows).Count }
A ("<a class='nav' data-view='allusers' href='#'>All users<span class='n'>{0}</span></a>" -f $invCount)
$compCount = '&ndash;'
if ($compInv.Checked) { $compCount = @($compInv.Rows).Count }
A ("<a class='nav' data-view='allcomputers' href='#'>All computers<span class='n'>{0}</span></a>" -f $compCount)
A ("<a class='nav' data-view='gpos' href='#'>All GPOs<span class='n'>{0}</span></a>" -f $records.Count)
A ("<a class='nav' data-view='scope' href='#'>Scope index<span class='n'>{0}</span></a>" -f @($flatScope | Where-Object { $_.SOMPath -ne '(not linked)' }).Count)
A ("<a class='nav' data-view='unlinked' href='#'>Unlinked GPOs<span class='n'>{0}</span></a>" -f $unlinked.Count)

if (-not $SkipCleanup) {
    A '<div class="grouplbl">Cleanup</div>'
    $cd = if ($cleanup.Checked) { $cleanup.Disabled.Count }       else { '&ndash;' }
    $cu = if ($cleanup.Checked) { $cleanup.StaleUsers.Count }     else { '&ndash;' }
    $cc = if ($cleanup.Checked) { $cleanup.StaleComputers.Count } else { '&ndash;' }
    A ("<a class='nav' data-view='cl-disabled' href='#'>Disabled users<span class='n'>{0}</span></a>" -f $cd)
    A ("<a class='nav' data-view='cl-users' href='#'>Stale users &gt; {0}d<span class='n'>{1}</span></a>" -f $StaleUserDays, $cu)
    A ("<a class='nav' data-view='cl-computers' href='#'>Stale computers &gt; {0}d<span class='n'>{1}</span></a>" -f $StaleComputerDays, $cc)
}

A '<hr>'
A ("<div class='navnote'>{0} configured settings across {1} GPOs.<br>CSV exports are in this folder.</div>" -f $totalSettings, $records.Count)

A '</nav><main>'

# ========================================================= VIEW: FOCUS =====
A '<section class="view on" id="view-focus">'
A '<h1>Auditor focus areas</h1>'
A '<div class="sub">Which GPOs configure each area auditors ask about. Expand a GPO to see the settings it contributes to that area, or open it in the full inventory. GPOs that are not applying &ndash; unlinked, every link disabled, or settings disabled &ndash; are hidden by default.</div>'
A '<div class="tblbar"><label style="color:var(--mut);display:flex;gap:6px;align-items:center;cursor:pointer"><input type="checkbox" id="fApply"> Include GPOs that are not applying</label></div>'

foreach ($fa in $script:FocusAreas) {

    $hits   = @($focus[$fa.Key])
    $groups = @($hits | Group-Object Anchor | Sort-Object { $_.Group[0].Gpo })

    A '<div class="area">'
    A ("<h3><span class='letter'>{0}</span> {1} <span class='badge cnt'></span></h3>" -f $fa.Letter, (HtmlEnc $fa.Title))
    A ("<div class='hint'>{0}</div>" -f (HtmlEnc $fa.Hint))
    A '<div class="missing noneMsg" style="display:none"></div>'

    if ($groups.Count -gt 0) {
        A '<div class="gpolist">'
        foreach ($grp in $groups) {

            $first = $grp.Group[0]
            $where = if ($first.Applying) { (HtmlEnc $first.LinkPaths) } else { '<span class="badge bad">not applying</span>' }

            A ("<details class='grow' data-applying='{0}'>" -f $(if ($first.Applying) { '1' } else { '0' }))
            A ("<summary><span class='gname'>{0}</span><span class='badge'>{1} setting(s)</span><span class='where'>{2}</span><a class='jump' href='#' onclick=""event.stopPropagation();return gotoGpo('{3}')"">open full GPO &#8599;</a></summary>" -f `
                (HtmlEnc $first.Gpo), $grp.Count, $where, $first.Anchor)

            A '<div class="fbody">'

            A '<div class="fsechead">Scope &ndash; who and what this GPO applies to</div>'
            Add-ScopePanel -Sc $first.Scope

            A ("<div class='fsechead'>Settings this GPO contributes to {0}</div>" -f (HtmlEnc $fa.Title))
            A '<table class="focustbl">'
            foreach ($h in ($grp.Group | Sort-Object Container, Name)) {
                A ("<tr><td class='k'>{0}<div class='where'>{1} Config &middot; {2}</div></td><td class='v'>{3}</td></tr>" -f `
                    (HtmlEnc $h.Name), (HtmlEnc $h.Side), (HtmlEnc $h.Container), (HtmlEnc $h.Value))
            }
            A '</table></div></details>'
        }
        A '</div>'
    }

    if ($fa.Key -eq 'banner') {
        $applyingHits = @($hits | Where-Object { $_.Applying })
        $hasText  = @($applyingHits | Where-Object { $_.Name -match 'text|legalnoticetext' }).Count -gt 0
        $hasTitle = @($applyingHits | Where-Object { $_.Name -match 'title|caption' }).Count -gt 0

        if ($applyingHits.Count -gt 0 -and -not ($hasText -and $hasTitle)) {
            A '<div class="note">Only one half of the banner is set by an applying GPO. Windows shows NO banner unless both the message text and the message title are configured.</div>'
        }
        elseif ($applyingHits.Count -eq 0) {
            A '<div class="note">No GPO that is actually applying displays a logon banner.</div>'
        }

        if (-not ($hasText -and $hasTitle)) {
            Add-BannerSuggestion -PartiallySet:($applyingHits.Count -gt 0)
        }
    }

    if ($fa.Key -eq 'pwd') {
        if ($psos.Count -gt 0) {
            A '<div class="hint"><b>Fine-grained password policies (PSOs)</b> &ndash; these override the domain policy for the principals listed.</div>'
            A '<table class="psotbl"><tr><th>PSO</th><th>Applies to</th><th>Min length</th><th>Complexity</th><th>History</th><th>Max password age</th><th>Lockout threshold</th><th>Lockout duration</th></tr>'
            foreach ($ps in ($psos | Sort-Object Precedence)) {
                A ("<tr><td>{0}<div class='where'>precedence {1}</div></td><td class='where'>{2}</td><td>{3} characters</td><td>{4}</td><td>{5}</td><td>{6}</td><td>{7}</td><td>{8}</td></tr>" -f `
                    (HtmlEnc $ps.Name), (HtmlEnc $ps.Precedence), (HtmlEnc $ps.AppliesTo),
                    (HtmlEnc $ps.MinLength), (HtmlEnc $ps.Complexity), (HtmlEnc $ps.History),
                    (HtmlEnc (Format-TimeSpanAsDays $ps.MaxAge)),
                    (HtmlEnc $(if ($ps.LockThresh -le 0) { 'disabled' } else { ('{0} attempts' -f $ps.LockThresh) })),
                    (HtmlEnc (Format-TimeSpanAsHours $ps.LockDuration)))
            }
            A '</table>'
        }
        elseif ($adAvailable) {
            A '<div class="note">No fine-grained password policies are defined &ndash; administrators are subject to the same domain password policy as everyone else.</div>'
        }
        Add-PasswordSuggestion -States $pwdStates
    }

    A '</div>'
}
A '</section>'

# ================================================= VIEW: LOGON RESTRICTIONS ==
A '<section class="view" id="view-logon">'
A '<h1>User logon restrictions</h1>'
A '<div class="sub">When an account may sign in (logonHours), which computers it may sign in from (logonWorkstations), and when the account expires. These are per-USER attributes in Active Directory, not Group Policy settings, so they are read from AD rather than from the GPOs. Every user account was examined and every one is listed here; the view opens on the accounts that carry a restriction, and the tiles below switch it to any other slice &ndash; including the accounts with no time restriction at all.</div>'
A '<div style="height:14px"></div>'

if (-not $adAvailable) {
    A ("<div class='missing' style='margin-left:0'>NOT CHECKED &ndash; {0}</div>" -f (HtmlEnc $script:AdSkipReason))
}
elseif ($null -eq $logonScan) {
    A '<div class="missing" style="margin-left:0">NOT CHECKED &ndash; the query failed. See the console output from this run for the error.</div>'
}
else {

    $lrEvery = @($logonScan.AllRows)
    $lrAll   = @($logonScan.Rows)                                      # restricted only
    $lrLiveAll = @($lrEvery | Where-Object { $_.Enabled })
    $lrDisAll  = @($lrEvery | Where-Object { -not $_.Enabled })
    $lrDis   = @($lrAll | Where-Object { -not $_.Enabled })            # restricted AND disabled
    $lrLive  = @($lrLiveAll | Where-Object { $_.Restricted })
    $lrHours = @($lrLiveAll | Where-Object { $_.HourRestricted })
    $lrNoHrs = @($lrLiveAll | Where-Object { -not $_.HourRestricted })
    $lrNever = @($lrLiveAll | Where-Object { $_.NeverAllowed })
    $lrWs    = @($lrLiveAll | Where-Object { $_.Workstations })
    $lrExp   = @($lrLiveAll | Where-Object { $null -ne $_.Expires })

    A '<div class="stats">'
    if ($lrEvery.Count -gt 0) {
        A '<div class="sub noprint" style="flex-basis:100%;margin:0 0 -4px">Click a tile to filter the list below. Each number is exactly what that tile shows.</div>'
    }
    $lrTiles = @(
        @{ N = $lrEvery.Count;    L = 'Users examined';           F = 'all';     D = '1'; T = 'Show every user account in the domain, including disabled ones' },
        @{ N = $lrLive.Count;     L = 'Restricted &amp; enabled'; F = 'restr';   D = '0'; T = 'Show the enabled accounts that carry a restriction' },
        @{ N = $lrHours.Count;    L = 'Hour restricted';          F = 'hours';   D = '0'; T = 'Show only accounts limited by logon hours' },
        @{ N = $lrNoHrs.Count;    L = 'No time restriction';      F = 'nohours'; D = '0'; T = 'Show the enabled accounts that may sign in at any hour of any day' },
        @{ N = $lrNever.Count;    L = 'Can never sign in';        F = 'never';   D = '0'; T = 'Show only accounts whose schedule denies every hour' },
        @{ N = $lrWs.Count;       L = 'Workstation restricted';   F = 'ws';      D = '0'; T = 'Show only accounts limited to named computers' },
        @{ N = $lrExp.Count;      L = 'Account expires';          F = 'exp';     D = '0'; T = 'Show only accounts with an expiry date' },
        @{ N = $lrDisAll.Count;   L = 'Disabled accounts';        F = 'dis';     D = '1'; T = 'Show only the disabled accounts' }
    )
    foreach ($t in $lrTiles) {
        if ($lrEvery.Count -eq 0) {
            A ("<div class='stat'><b>{0}</b><span>{1}</span></div>" -f $t.N, $t.L)
        }
        else {
            A ("<div class='stat statf' data-f='{2}' data-dis='{3}' role='button' tabindex='0' title='{4}'><b>{0}</b><span>{1}</span></div>" -f `
                $t.N, $t.L, $t.F, $t.D, (HtmlEnc $t.T))
        }
    }
    $lrAllOn = @($logonScan.AllHoursRows)
    if ($lrAllOn.Count -gt 0) {
        A ("<div class='stat' title='Informational. A logon-hour schedule is saved for these accounts but it allows all 168 hours, so it is not a restriction and is not counted in the other tiles.'><b>{0}</b><span>Schedule set, all hours allowed</span></div>" -f $lrAllOn.Count)
    }
    A '</div>'

    if ($lrAll.Count -eq 0) {
        A '<div class="area">'
        A '<h3><span class="badge ok">Checked</span> No logon restrictions in this domain</h3>'
        A ("<div class='hint' style='margin-left:0'>All {0} user accounts were examined. None is limited by logon hours, by workstation, or by an account expiry date &ndash; every account may sign in at any hour, from any computer, indefinitely. Click <b>Users examined</b> or <b>No time restriction</b> above to list them.</div>" -f $logonScan.Total)
        A '</div>'
    }

    if ($lrEvery.Count -gt 0) {
        if ($lrAll.Count -gt 0) {
            A ("<div class='lhlegend'><span><i style='background:var(--accent)'></i>Sign-in allowed</span><span><i style='background:var(--chip)'></i>Sign-in denied</span><span>Each cell is one hour; rows are days, columns run 00:00 &rarr; 23:00 in <b>{0}</b>.</span></div>" -f (HtmlEnc $script:TzLabel))
        }
        if ($lrDis.Count -gt 0) {
            A ("<div class='sub' style='margin:-6px 0 12px'>{0} disabled account(s) also carry restrictions and are hidden below &ndash; tick <b>Include disabled accounts</b> to show them.</div>" -f $lrDis.Count)
        }

        A '<div class="tblbar">'
        A '<input type="search" id="qLogon" placeholder="Filter by name, account, OU, workstation or schedule...">'
        A '<select id="fLogon">'
        A '<option value="restr" selected>Restricted accounts only</option>'
        A '<option value="all">All user accounts</option>'
        A '<option value="hours">Hour restricted</option>'
        A '<option value="nohours">No time restriction</option>'
        A '<option value="never">Can never sign in (every hour denied)</option>'
        A '<option value="ws">Workstation restricted</option>'
        A '<option value="exp">Account expires</option>'
        A '<option value="dis">Disabled accounts only</option>'
        A '</select>'
        A ("<label style='color:var(--mut);display:flex;gap:6px;align-items:center;cursor:pointer'><input type='checkbox' id='fLogonDis'> Include disabled accounts ({0})</label>" -f $lrDisAll.Count)
        A ("<span class='sub'><b id='cnt-logon'>{0}</b> shown</span>" -f $lrLive.Count)
        A ("<button type='button' class='btnCsv noprint' data-cards='tbl-logon' data-file='LogonRestrictions-{0}-{1}.csv'>Export this view to CSV</button>" -f `
            ($Domain -replace '[^\w\.\-]', '_'), (Get-Date -Format 'yyyyMMdd'))
        A '<button type="button" class="btnPrint noprint">Print this view</button></div>'

        A ("<div id=""tbl-logon"" data-csvhead=""{0}"">" -f (HtmlEnc 'Name,Account,Enabled,OU,HourRestricted,NeverAllowed,AllowedHours,Schedule,Workstations,Expires,LastLogon'))
        foreach ($lr in $lrEvery) {

            $k = (@($lr.Name, $lr.Sam, $lr.OU, $lr.Workstations, ($lr.Summary -replace '&middot;', ' ')) -join ' ')

            $lrCsv = (@(
                (Format-CsvField $lr.Name), (Format-CsvField $lr.Sam),
                (Format-CsvField $(if ($lr.Enabled) { 'Enabled' } else { 'Disabled' })),
                (Format-CsvField $lr.OU),
                (Format-CsvField $(if ($lr.HourRestricted) { 'Yes' } else { 'No' })),
                (Format-CsvField $(if ($lr.NeverAllowed) { 'Yes' } else { 'No' })),
                (Format-CsvField $lr.AllowedHours),
                (Format-CsvField ($lr.Summary -replace '&middot;', '|')),
                (Format-CsvField $lr.Workstations),
                (Format-CsvField $(if ($lr.Expires) { ([datetime]$lr.Expires).ToString('yyyy-MM-dd') } else { '' })),
                (Format-CsvField $(if ($lr.LastLogon) { ([datetime]$lr.LastLogon).ToString('yyyy-MM-dd') } else { 'Never' }))
            ) -join ',')

            A ("<div class='lhuser' data-k='{0}' data-hours='{1}' data-never='{2}' data-ws='{3}' data-exp='{4}' data-enabled='{5}' data-restr='{7}' data-csv='{6}'>" -f `
                (HtmlEnc $k),
                $(if ($lr.HourRestricted) { '1' } else { '0' }),
                $(if ($lr.NeverAllowed)   { '1' } else { '0' }),
                $(if ($lr.Workstations)   { '1' } else { '0' }),
                $(if ($null -ne $lr.Expires) { '1' } else { '0' }),
                $(if ($lr.Enabled) { '1' } else { '0' }),
                (HtmlEnc $lrCsv),
                $(if ($lr.Restricted) { '1' } else { '0' }))

            A '<div class="lhwho"><h4>'
            A (HtmlEnc $lr.Name)
            if ($lr.NeverAllowed)        { A '<span class="badge bad" title="Every hour is denied: the domain controller refuses every sign-in by this account - interactive, Remote Desktop, network, service and scheduled task">Can never sign in</span>' }
            elseif ($lr.HourRestricted)  { A ("<span class='badge warn'>{0} of 168 hours</span>" -f $lr.AllowedHours) }
            if ($lr.Workstations)        { A '<span class="badge warn">Workstation limited</span>' }
            if ($null -ne $lr.Expires)   { A '<span class="badge warn">Expires</span>' }
            if (-not $lr.Restricted)     { A '<span class="badge ok">No restriction</span>' }
            if (-not $lr.Enabled)        { A '<span class="badge bad">Disabled</span>' }
            A '</h4>'
            A ("<div class='sam'>{0}</div>" -f (HtmlEnc $lr.Sam))

            A '<div class="lhmeta">'
            A ("<div><b>Allowed hours</b>{0}</div>" -f $lr.Summary)
            if ($lr.NeverAllowed) {
                A '<div><b>Effect</b>No interactive logon &ndash; or any other kind. With every hour denied, the domain controller refuses sign-in at a console, over Remote Desktop, across the network and as a service or scheduled task. An enabled account in this state is in effect disabled.</div>'
            }
            A ("<div><b>Workstations</b>{0}</div>" -f `
                $(if ($lr.Workstations) { (HtmlEnc $lr.Workstations) } else { 'Any computer in the domain' }))
            if ($null -ne $lr.Expires)   { A ("<div><b>Account expires</b>{0:yyyy-MM-dd}</div>" -f $lr.Expires) }
            if ($null -ne $lr.LastLogon) { A ("<div><b>Last logon</b>{0:yyyy-MM-dd}</div>" -f $lr.LastLogon) }
            A ("<div><b>OU</b>{0}</div>" -f (HtmlEnc $lr.OU))
            A '</div></div>'

            if ($lr.HourRestricted) {
                A '<div class="lhgrid">'
                A '<span></span>'
                foreach ($h in 0..23) {
                    $lbl = if (($h % 3) -eq 0) { '{0:00}' -f $h } else { '' }
                    A ("<span class='hr'>{0}</span>" -f $lbl)
                }
                foreach ($d in 0..6) {
                    A ("<span class='day'>{0}</span>" -f $script:DayShort[$d])
                    foreach ($h in 0..23) {
                        $on = $lr.Map[($d * 24) + $h]
                        A ("<i class='{0}' title='{1} {2:00}:00-{3:00}:00 &ndash; {4}'></i>" -f `
                            $(if ($on) { 'on' } else { '' }), $script:DayNames[$d], $h, ($h + 1), $(if ($on) { 'Allowed' } else { 'Denied' }))
                    }
                }
                A '</div>'
            }
            elseif ($lr.ScheduleSet) {
                A '<div class="lhnohours">Schedule saved but every hour allowed &ndash; may sign in at any time</div>'
            }
            else {
                A '<div class="lhnohours">No hour restriction &ndash; may sign in at any time</div>'
            }

            A '</div>'
        }
        A '</div>'
    }

    # ---- informational: a schedule is saved but it allows every hour
    if ($lrAllOn.Count -gt 0) {
        A '<div class="area" id="lh-allon" style="margin-top:14px">'
        A ("<h3><span class='badge'>Informational</span> {0} account(s) have a logon-hour schedule saved that allows every hour</h3>" -f $lrAllOn.Count)
        A '<div class="hint" style="margin-left:0">These accounts are <b>not</b> restricted and are not counted above. Active Directory writes a schedule of all 168 hours when the Logon Hours dialog is saved without changes, or when an earlier restriction is cleared. Tools that print every account with a populated logonHours attribute will list these as restricted; this report does not. No action is needed unless the account was meant to be restricted.</div>'
        A '<details class="grow" style="margin-top:8px"><summary><span class="gname">Show the accounts</span></summary>'
        A '<table class="tbl"><tr><th>Account</th><th>Name</th><th>State</th><th>Last logon</th><th>OU</th></tr>'
        foreach ($x in $lrAllOn) {
            A ("<tr><td class='mono'>{0}</td><td>{1}</td><td>{2}</td><td class='days'>{3}</td><td class='mono'>{4}</td></tr>" -f `
                (HtmlEnc $x.Sam), (HtmlEnc $x.Name), `
                $(if ($x.Enabled) { 'Enabled' } else { '<span class="badge">Disabled</span>' }), `
                $(if ($x.LastLogon) { ([datetime]$x.LastLogon).ToString('yyyy-MM-dd') } else { 'Never' }), `
                (HtmlEnc $x.OU))
        }
        A '</table></details></div>'
    }
}
A '</section>'


# ================================================== VIEW: SERVICE ACCOUNTS =
A '<section class="view" id="view-svcacct">'
A '<h1>Service accounts</h1>'
A '<div class="sub">Accounts that look like they run a service, and whether anything stops them being used to sign in at a console or over Remote Desktop. Active Directory has no attribute that marks an account as a service account, so each row shows the evidence it was matched on &ndash; review the list rather than treating it as definitive.</div>'

if (-not $svcReview.Checked) {
    A ("<div class='missing'><b>NOT CHECKED.</b> {0} Absence below is not evidence that there are no service accounts.</div>" -f (HtmlEnc $svcReview.Error))
}
else {
    $svcAll    = @($svcReview.Accounts)
    $svcUnres  = @($svcAll | Where-Object { $_.Status -eq 'Not restricted' -and $_.Enabled })
    $svcPart   = @($svcAll | Where-Object { $_.Status -eq 'Partly restricted' })
    $svcMgd    = @($svcAll | Where-Object { $_.Kind -ne 'User account' })
    $denyApply = @($svcReview.DenyGpos | Where-Object { $_.Applying })
    $svcLive   = @($svcAll | Where-Object { $_.Enabled })
    $svcMeet   = @($svcLive | Where-Object { @($_.Gaps).Count -eq 0 })
    $stdScored = @($script:ServiceAccountStandard | Where-Object { $_.Scored })
    $stdNum    = @{}
    $i = 0; foreach ($sc in $script:ServiceAccountStandard) { $i++; $stdNum[$sc.Id] = $i }

    A '<div class="stats">'
    A ("<div class='stat'><b>{0}</b><span>Look like service accounts</span></div>" -f $svcAll.Count)
    A ("<div class='stat'><b style='color:{2}'>{0} of {1}</b><span>Enabled accounts meeting the standard</span></div>" -f $svcMeet.Count, $svcLive.Count, $(if ($svcMeet.Count -lt $svcLive.Count) { 'var(--warn)' } else { 'var(--ok)' }))
    A ("<div class='stat'><b style='color:{1}'>{0}</b><span>Not restricted</span></div>" -f $svcUnres.Count, $(if ($svcUnres.Count -gt 0) { 'var(--bad)' } else { 'var(--ok)' }))
    A ("<div class='stat'><b>{0}</b><span>Partly restricted</span></div>" -f $svcPart.Count)
    A ("<div class='stat'><b>{0}</b><span>Managed (gMSA / sMSA)</span></div>" -f $svcMgd.Count)
    A ("<div class='stat'><b>{0}</b><span>GPOs denying interactive logon</span></div>" -f @($denyApply | Select-Object -ExpandProperty Gpo -Unique).Count)
    A '</div>'

    # ---- is there an interactive logon GPO at all
    A '<h2>Interactive logon policy</h2>'
    if (@($svcReview.Rights).Count -eq 0) {
        A '<div class="missing"><b>No Group Policy Object sets any interactive logon right.</b> Nothing in this domain grants or denies "Log on locally" or "Log on through Remote Desktop Services", so the Windows defaults apply &ndash; which means any enabled account can sign in at a console on machines where it has access, including every account below.</div>'
    }
    else {
        A '<div class="sub">Every applying GPO that sets one of the four interactive logon rights, and the principals it names.</div>'
        A '<table class="grid"><thead><tr><th style="width:21%">Right</th><th style="width:9%">Type</th><th style="width:20%">GPO</th><th style="width:9%">Applying</th><th>Principals named</th></tr></thead><tbody>'
        foreach ($rt in @($svcReview.Rights | Sort-Object @{ e = { $_.Kind } }, Label, Gpo)) {
            $mem = if (@($rt.Members).Count -gt 0) { (@($rt.Members) -join '; ') } else { '(no members defined - the right is granted to nobody)' }
            A ("<tr><td><b>{0}</b><div class='mut' style='font-size:11px'>{1}</div></td><td>{2}</td><td><a href='#' onclick=""return gotoGpo('{3}')"">{4}</a></td><td>{5}</td><td>{6}</td></tr>" -f `
                (HtmlEnc $rt.Label), (HtmlEnc $rt.Right), `
                $(if ($rt.Kind -eq 'Deny') { '<span class="badge ok">Deny</span>' } else { '<span class="badge warn">Allow</span>' }), `
                $rt.Anchor, (HtmlEnc $rt.Gpo), `
                $(if ($rt.Applying) { '<span class="badge ok">Yes</span>' } else { '<span class="badge warn">No</span>' }), `
                (HtmlEnc $mem))
        }
        A '</tbody></table>'
        if ($denyApply.Count -eq 0) {
            A '<div class="missing">None of the applying GPOs <b>deny</b> interactive logon. Only grants are configured, so nothing prevents a service account signing in interactively.</div>'
        }
    }

    # ---- the standard, control by control
    if ($svcLive.Count -gt 0) {
        A '<h2>Against the service account standard</h2>'
        A '<div class="sub">How the enabled accounts below measure against each control in the standard. A gMSA or sMSA meets every control by design except privilege. The full standard, with how to apply each control, is at the foot of this view.</div>'
        A '<table class="grid stdcard"><thead><tr><th style="width:5%">#</th><th style="width:30%">Control</th><th style="width:20%">Meeting it</th><th>Not meeting it</th></tr></thead><tbody>'
        foreach ($sc in $stdScored) {
            $miss = @($svcLive | Where-Object { @($_.Gaps) -contains $sc.Id })
            $met  = $svcLive.Count - $miss.Count
            $pct  = [int][math]::Round(100 * $met / [math]::Max(1, $svcLive.Count))
            $who  = '<span class="badge ok">All meet it</span>'
            if ($miss.Count -gt 0) {
                $names = (@($miss | Select-Object -First 8 | ForEach-Object { HtmlEnc $_.Sam }) -join ', ')
                if ($miss.Count -gt 8) { $names += (" <span class='mut'>and {0} more</span>" -f ($miss.Count - 8)) }
                $who = ("<span class='mono' style='font-size:12px'>{0}</span>" -f $names)
            }
            A ("<tr><td class='mut'>{0}</td><td><b>{1}</b><div class='mut' style='font-size:11.5px'>{2}</div></td><td><b>{3} of {4}</b><div class='meter'><i style='width:{5}%'></i></div></td><td>{6}</td></tr>" -f `
                $stdNum[$sc.Id], (HtmlEnc $sc.Short), (HtmlEnc $sc.Title), $met, $svcLive.Count, $pct, $who)
        }
        A '</tbody></table>'
    }

    # ---- the accounts
    A '<h2>Accounts that look like service accounts</h2>'
    if ($svcAll.Count -eq 0) {
        A '<div class="missing">No account matched any of the service-account signals: a registered service principal name, a non-expiring password, a naming pattern, or a description mentioning a service. If you know there are service accounts here, add your naming convention to $script:ServiceAccountNamePatterns near the top of the script.</div>'
    }
    else {
        A '<div class="tblbar"><input type="search" id="qSvc" placeholder="Filter service accounts..."><label style="color:var(--mut);display:flex;gap:6px;align-items:center;cursor:pointer"><input type="checkbox" id="fSvcUn"> Only accounts that are not restricted</label><label style="color:var(--mut);display:flex;gap:6px;align-items:center;cursor:pointer"><input type="checkbox" id="fSvcGap"> Only accounts below the standard</label>'
        A ("<button type='button' class='btnCsv noprint' data-table='tbl-svc' data-file='ServiceAccounts-{0}-{1}.csv'>Export this view to CSV</button>" -f `
            ($Domain -replace '[^\w\.\-]', '_'), (Get-Date -Format 'yyyyMMdd'))
        A '<button type="button" class="btnPrint noprint">Print this view</button></div>'
        A '<table class="tbl" id="tbl-svc"><tr><th>Account</th><th>Name</th><th>Type</th><th>Interactive logon</th><th>Standard</th><th>Why it was flagged</th><th>Privileged</th><th>Password age</th><th>Last logon</th><th>State</th></tr>'
        foreach ($s in $svcAll) {
            $stCls = switch ($s.Status) {
                'Not restricted'    { 'bad' }
                'Partly restricted' { 'warn' }
                default             { 'ok' }
            }
            $stTxt = HtmlEnc $s.Status
            if (@($s.RestrictedBy).Count -gt 0) {
                $stTxt += ("<div class='mut' style='font-size:11px'>{0}</div>" -f (HtmlEnc ((@($s.RestrictedBy) | Select-Object -First 3) -join '; ')))
            }
            $kindCell = if ($s.Kind -eq 'User account') { 'User account' } else { ("<span class='badge ok'>{0}</span>" -f (HtmlEnc $s.Kind)) }
            $pwdCell  = if ($null -ne $s.PwdAgeDays) { ('{0} days' -f $s.PwdAgeDays) } else { 'Unknown' }
            if ($s.Kind -ne 'User account') { $pwdCell += '<div class="mut" style="font-size:11px">rotates automatically</div>' }
            # one square per control, red where it falls short; the gaps spelled out underneath
            $bar = (@($s.Standard | ForEach-Object {
                ("<i class='{0}' title='{1}'></i>" -f $(if ($_.Pass) { 'y' } else { 'n' }), (HtmlEnc ('{0}: {1}' -f $_.Short, $_.Note)))
            }) -join '')
            $gapTxt = (@($s.Standard | Where-Object { -not $_.Pass } | ForEach-Object { $_.Short.ToLower() }) -join ', ')
            $stdCell = ("<b>{0} of {1}</b><div class='stdbar'>{2}</div>" -f $s.StdMet, $s.StdTotal, $bar)
            if ($gapTxt) { $stdCell += ("<div class='mut' style='font-size:11px'>Missing: {0}</div>" -f (HtmlEnc $gapTxt)) }
            $isGap = $(if ($s.Enabled -and @($s.Gaps).Count -gt 0) { '1' } else { '0' })
            A ("<tr class='svcrow' data-un='{8}' data-gap='{12}'><td class='mono'>{0}</td><td>{1}</td><td>{2}</td><td class='{3}'><b>{4}</b></td><td style='min-width:150px'>{11}</td><td style='font-size:12px'>{5}</td><td>{6}</td><td class='days'>{7}</td><td class='days'>{9}</td><td>{10}</td></tr>" -f `
                (HtmlEnc $s.Sam), (HtmlEnc $s.Name), $kindCell, $stCls, $stTxt, `
                (HtmlEnc ((@($s.Evidence)) -join '; ')), `
                $(if ($s.Privileged) { ("<span class='badge bad'>{0}</span>" -f (HtmlEnc $s.Privileged)) } else { '' }), `
                $pwdCell, `
                $(if ($s.Status -eq 'Not restricted' -and $s.Enabled) { '1' } else { '0' }), `
                $(if ($s.LastLogon) { ([datetime]$s.LastLogon).ToString('yyyy-MM-dd') } else { 'Never' }), `
                $(if ($s.Enabled) { 'Enabled' } else { '<span class="mut">Disabled</span>' }), `
                $stdCell, $isGap)
        }
        A '</table>'
    }

    # ---- the standard itself
    A '<h2>The service account standard</h2>'
    A '<div class="sub">What every service account in this domain should meet. Service accounts are often required, so the aim is not to remove them but to make each one usable only for its job, on its own servers, with a known owner and a password nobody can guess. Where an application cannot meet a control, record the exception, the compensating control and the owner&#39;s approval in the exception register.</div>'
    A '<div class="area" style="margin-top:8px"><ol class="stdlist">'
    foreach ($sc in $script:ServiceAccountStandard) {
        $tag = ''
        if ($sc.Scored -and $svcLive.Count -gt 0) {
            $met = @($svcLive | Where-Object { @($_.Gaps) -notcontains $sc.Id }).Count
            $tag = ("<span class='badge {0}'>{1} of {2} meet it</span>" -f $(if ($met -eq $svcLive.Count) { 'ok' } else { 'warn' }), $met, $svcLive.Count)
        }
        elseif ($sc.Id -eq 'gmsa') {
            $tag = ("<span class='badge {0}'>{1} managed account(s) in use</span>" -f $(if ($svcMgd.Count -gt 0) { 'ok' } else { 'warn' }), $svcMgd.Count)
        }
        elseif ($sc.Scored -or $sc.Id -eq 'group') { }
        else { $tag = '<span class="badge">Process</span>' }
        A ("<li><div class='t'>{0}{1}</div><div class='h'>{2}</div></li>" -f (HtmlEnc $sc.Title), $tag, (HtmlEnc $sc.How))
    }
    A '</ol></div>'
}
A '</section>'

# ================================================= VIEW: SECURITY BASELINE =
A '<section class="view" id="view-baseline">'
A '<h1>AD security baseline</h1>'
A '<div class="sub">Active Directory hardening checks anchored on NIST CSF 2.0 and the CRI Profile. The expected value for each check comes from NIST SP 800-53 Rev 5 and NIST SP 800-63B, and each carries its FFIEC and CIS Controls v8 reference. The score weights High checks 3, Medium 2 and Low 1; a check that needs attention counts half. Informational and not-checked items are left out of the score.</div>'

if (-not $baseline.Checked) {
    A ("<div class='missing' style='margin-left:0'><b>NOT CHECKED.</b> {0}</div>" -f (HtmlEnc $baseline.Error))
}
else {
    $bs = $baseline.Score
    $blAll = @($baseline.Results)
    $blNc  = @($blAll | Where-Object { $_.Status -eq 'NotChecked' }).Count
    $blInf = @($blAll | Where-Object { $_.Status -eq 'Info' }).Count

    A '<div class="blhero">'
    A ("<div class='blscore'><b style='color:{1}'>{0}</b><span>Baseline score &ndash; {2} of {3} scored checks pass</span><div class='meter' style='max-width:none'><i style='width:{4}%;background:{1}'></i></div></div>" -f `
        $(if ($null -ne $bs.Score) { '{0}%' -f $bs.Score } else { '&ndash;' }), (Get-BlScoreColor $bs.Score), $bs.Passed, $bs.Scored, $(if ($null -ne $bs.Score) { $bs.Score } else { 0 }))
    A '<div class="stats" style="margin:0">'
    A ("<div class='stat'><b style='color:var(--ok)'>{0}</b><span>Pass</span></div>" -f $bs.Passed)
    A ("<div class='stat'><b style='color:var(--warn)'>{0}</b><span>Need attention</span></div>" -f $bs.Warned)
    A ("<div class='stat'><b style='color:var(--bad)'>{0}</b><span>Fail</span></div>" -f $bs.Failed)
    A ("<div class='stat'><b>{0}</b><span>Informational</span></div>" -f $blInf)
    A ("<div class='stat'><b style='color:{1}'>{0}</b><span>Not checked</span></div>" -f $blNc, $(if ($blNc -gt 0) { 'var(--warn)' } else { 'var(--ink)' }))
    A '</div></div>'

    A ("<div class='sub' style='margin-top:10px'><b>MFA:</b> {0}.</div>" -f (HtmlEnc (Get-MfaAttestationText)))
    if ($baseline.LiveScan) {
        $blReached = @($baseline.Live | Where-Object { $_.Reached })
        A ("<div class='sub'><b>Domain controllers:</b> settings read live from {0} of {1} domain controller(s).</div>" -f $blReached.Count, @($baseline.Live).Count)
        foreach ($lv in @($baseline.Live | Where-Object { $_.Error })) {
            A ("<div class='sub'>&nbsp;&nbsp;{0}: <span class='mut'>{1}</span></div>" -f (HtmlEnc $lv.Name), (HtmlEnc $lv.Error))
        }
    }
    else {
        A '<div class="sub"><b>Domain controllers:</b> hardening checks were read from Group Policy. Run with <span class="mono">-ScanDomainControllers</span> to read the value each domain controller is actually using.</div>'
    }

    # ---- by area
    A '<h2>By area</h2>'
    A '<table class="grid"><thead><tr><th style="width:24%">Area</th><th style="width:28%">What it covers</th><th style="width:12%">NIST CSF / CRI</th><th style="width:16%">Score</th><th>Open</th></tr></thead><tbody>'
    foreach ($ar in $baseline.Areas) {
        $open = @($ar.Results | Where-Object { $_.Status -eq 'Fail' -or $_.Status -eq 'Warn' } | ForEach-Object { HtmlEnc $_.Title })
        $sc = if ($null -ne $ar.Score) { ("<b style='color:{1}'>{0}%</b> <span class='mut'>({2} of {3} pass)</span><div class='meter'><i style='width:{0}%;background:{1}'></i></div>" -f $ar.Score, (Get-BlScoreColor $ar.Score), $ar.Passed, $ar.Scored) } else { '<span class="mut">Not scored</span>' }
        A ("<tr><td><b>{0}</b></td><td class='mut'>{1}</td><td class='mono'>{2}</td><td>{3}</td><td style='font-size:12px'>{4}</td></tr>" -f `
            (HtmlEnc $ar.Name), (HtmlEnc $ar.Plain), (HtmlEnc $ar.Csf), $sc, $(if ($open.Count -gt 0) { $open -join '<br>' } else { '<span class="badge ok">Nothing open</span>' }))
    }
    A '</tbody></table>'

    # ---- every check
    A '<h2>Every check</h2>'
    A '<div class="tblbar"><input type="search" class="tblq" data-target="#tbl-bl" placeholder="Filter checks, accounts or references...">'
    A '<label style="color:var(--mut);display:flex;gap:6px;align-items:center;cursor:pointer"><input type="checkbox" class="tblf" data-filter-target="#tbl-bl" data-attr="open" data-val="1"> Only checks that fail or need attention</label>'
    A ("<button type='button' class='btnCsv noprint' data-table='tbl-bl' data-file='SecurityBaseline-{0}-{1}.csv'>Export this view to CSV</button>" -f `
        ($Domain -replace '[^\w\.\-]', '_'), (Get-Date -Format 'yyyyMMdd'))
    A '<button type="button" class="btnPrint noprint">Print this view</button></div>'
    A '<table class="tbl" id="tbl-bl"><tr><th>ID</th><th>Check</th><th>Severity</th><th>Status</th><th>Found</th><th>Expected</th><th>References</th></tr>'
    $sevRank = @{ 'High' = 1; 'Medium' = 2; 'Low' = 3 }
    $stRank  = @{ 'Fail' = 1; 'Warn' = 2; 'NotChecked' = 3; 'Info' = 4; 'Pass' = 5 }
    foreach ($r in $blAll) {
        $objs = @($r.Objects)
        $found = HtmlEnc $r.Current
        if ($objs.Count -gt 0) {
            $shown = @($objs | Select-Object -First 200 | ForEach-Object { '<li>{0}</li>' -f (HtmlEnc $_) })
            $more = if ($objs.Count -gt 200) { ("<li class='mut'>and {0} more &ndash; see Baseline.csv</li>" -f ($objs.Count - 200)) } else { '' }
            $found += ("<details class='obj'><summary>{0} item(s)</summary><ul>{1}{2}</ul></details>" -f $objs.Count, ($shown -join ''), $more)
        }
        if ($r.Note) { $found += ("<div class='mut' style='font-size:11px;margin-top:3px'>{0}</div>" -f (HtmlEnc $r.Note)) }
        $refs = ("<div class='ref'>NIST CSF 2.0 / CRI {0}<br>NIST SP 800-53 {1}<br>CIS Controls v8 {2}<br>{3}</div>" -f (HtmlEnc $r.Csf), (HtmlEnc $r.Sp), (HtmlEnc $r.Cis), (HtmlEnc $r.Ffiec))
        $key = ('{0} {1} {2} {3} {4} {5} {6}' -f $r.Id, $r.Title, $r.Area, $r.Current, ($objs -join ' '), $r.Csf, $r.Sp)
        $isOpen = $(if ($r.Status -eq 'Fail' -or $r.Status -eq 'Warn') { '1' } else { '0' })
        A ("<tr class='row' data-k='{0}' data-open='{1}'><td class='mono' style='white-space:nowrap'>{2}</td><td><b>{3}</b><div class='mut' style='font-size:11.5px'>{4}</div><div class='mut' style='font-size:11px'>{5}</div></td><td data-s='{6}'>{7}</td><td class='{8}' data-s='{9}'>{10}<div class='mut' style='font-size:11px;font-weight:400'>{11}</div></td><td style='min-width:220px'>{12}</td><td style='font-size:12px'>{13}</td><td>{14}</td></tr>" -f `
            (HtmlEnc $key), $isOpen, (HtmlEnc $r.Id), (HtmlEnc $r.Title), (HtmlEnc $r.Exec), (HtmlEnc $r.Area), `
            $sevRank[$r.Sev], (HtmlEnc $r.Sev), $r.Status, $stRank[$r.Status], (HtmlEnc (Get-BlStatusText $r.Status)), (HtmlEnc $r.Source), `
            $found, (HtmlEnc $r.Expected), $refs)
    }
    A '</table>'
    A '<div class="sub" style="margin-top:10px">Each check that fails or needs attention becomes an open item in the committee review, with the recommendation and a change request. The thresholds are set in the security baseline block near the top of the script.</div>'
}
A '</section>'

# ================================================= VIEW: FRAMEWORK ANALYSIS =
$fwDefs = @(
    [pscustomobject]@{ Key = 'csf';   Title = 'NIST CSF 2.0 / CRI Profile'; Unit = 'subcategories'; Ref = 'Subcategory'
        Note = 'The CRI Profile v2 is built on the CSF 2.0 subcategories, so the same rows serve both. If your institution reports against CRI diagnostic statements, map them from your licensed Profile workbook.' }
    [pscustomobject]@{ Key = 'sp';    Title = 'NIST SP 800-53 Rev 5'; Unit = 'controls'; Ref = 'Control'
        Note = 'Grouped by base control. Enhancements the checks evidence are listed under the control.' }
    [pscustomobject]@{ Key = 'ffiec'; Title = 'FFIEC IT Examination Handbook'; Unit = 'sections'; Ref = 'Section'
        Note = 'Citations are to the current booklets. Edit the FFIEC strings in the security baseline block to match your house citations.' }
    [pscustomobject]@{ Key = 'cis';   Title = 'CIS Controls v8'; Unit = 'safeguards'; Ref = 'Safeguard'
        Note = 'Cited by safeguard number for institutions that report against CIS Controls.' }
)
$fwData = @{}
$fwSupp = @()
if ($baseline.Checked) {
    foreach ($fd in $fwDefs) { $fwData[$fd.Key] = @(Get-FwRows -Results $baseline.Results -Framework $fd.Key) }
    $fwReviewed = [ordered]@{}
    if (-not $SkipPrivilegedGroups) { $fwReviewed['privileged'] = 'Privileged groups' }
    if (-not $SkipCleanup)          { $fwReviewed['stale']      = 'Account and computer cleanup' }
    if ($logonScan)                 { $fwReviewed['logon']      = 'Logon restrictions' }
    if ($svcReview)                 { $fwReviewed['service']    = 'Service accounts' }
    $fwSupp = @(Get-FwSupplementary -Focus $focus -Reviewed $fwReviewed)
}
$fwBadge = @{ 'Met' = 'ok'; 'Partly met' = 'warn'; 'Not met' = 'bad'; 'Not assessed' = '' }

A '<section class="view" id="view-fw">'
A '<h1>Framework analysis</h1>'
A '<div class="sub">How this report&rsquo;s results line up against each framework. Every security baseline check carries a NIST CSF 2.0 / CRI subcategory, NIST SP 800-53 controls, an FFIEC citation and CIS Controls v8 safeguards; this view turns the checks around and shows each framework reference with the checks that evidence it. A reference is <b>met</b> when every scored check mapped to it passes, <b>not met</b> when none passes or needs attention, and <b>partly met</b> otherwise. The score uses the same weighting as the security baseline.</div>'

if (-not $baseline.Checked) {
    A ("<div class='missing' style='margin-left:0'><b>NOT CHECKED.</b> The framework analysis is built from the security baseline, which did not run. {0}</div>" -f (HtmlEnc $baseline.Error))
}
else {
    A '<div class="tblbar">'
    A ("<button type='button' class='btnCsv noprint' data-table='tbl-fw-all' data-file='FrameworkAnalysis-{0}-{1}.csv'>Export this view to CSV</button>" -f `
        ($Domain -replace '[^\w\.\-]', '_'), (Get-Date -Format 'yyyyMMdd'))
    A '<button type="button" class="btnPrint noprint">Print this view</button></div>'

    # ---- one card per framework
    A '<div class="fwcards">'
    foreach ($fd in $fwDefs) {
        $rows = @($fwData[$fd.Key])
        $met = @($rows | Where-Object { $_.Result -eq 'Met' }).Count
        $part = @($rows | Where-Object { $_.Result -eq 'Partly met' }).Count
        $not = @($rows | Where-Object { $_.Result -eq 'Not met' }).Count
        A ("<div class='fwcard'><div class='fwt'>{0}</div><b>{1}</b><span>{2} assessed</span><div class='fwsplit'><span class='ok'>{3} met</span><span class='warn'>{4} partly met</span><span class='bad'>{5} not met</span></div></div>" -f `
            (HtmlEnc $fd.Title), $rows.Count, $fd.Unit, $met, $part, $not)
    }
    A '</div>'

    A '<h2>Alignment by framework</h2>'
    A '<div class="sub">Each bar is one framework, split by how many of its references this report found met, partly met or not met. Hover a segment for the count.</div>'
    A (Get-FwStackHtml -Defs $fwDefs -Data $fwData)

    # ---- CSF functions: what a directory scan can and cannot evidence
    A '<h2>NIST CSF 2.0 functions &ndash; what this report covers</h2>'
    A '<div class="sub">A directory review evidences the Protect function in depth and parts of Identify and Detect. Govern, Respond and Recover are evidenced by documents and testing, so they are shown here as outside the scope of this report rather than left blank.</div>'
    A '<table class="grid"><thead><tr><th style="width:12%">Function</th><th style="width:14%">Coverage</th><th style="width:40%">Categories evidenced in this report</th><th>Notes</th></tr></thead><tbody>'
    foreach ($fn in $script:FwCsfFunctions.Keys) {
        $cats = @{}
        foreach ($r in @($baseline.Results)) { $c = ("$($r.Csf)" -split '-')[0]; if ($c -like "$fn.*") { $cats[$c] = 1 } }
        foreach ($s in $fwSupp) { foreach ($c in $s.Cats) { if ($c -like "$fn.*") { $cats[$c] = 1 } } }
        $lines = @()
        $hasChecks = $false
        foreach ($c in ($cats.Keys | Sort-Object)) {
            $rs = @($baseline.Results | Where-Object { ("$($_.Csf)" -split '-')[0] -eq $c })
            $bits = @()
            if ($rs.Count -gt 0) {
                $sc = Get-BlScore $rs
                if ($sc.Scored -gt 0) { $hasChecks = $true }
                $bits += $(if ($null -ne $sc.Score) { ("<b style='color:{0}'>{1}%</b> <span class='mut'>({2} of {3} baseline checks pass)</span>" -f (Get-BlScoreColor $sc.Score), $sc.Score, $sc.Passed, $sc.Scored) } else { "<span class='mut'>{0} baseline check(s), none scored</span>" -f $rs.Count })
            }
            $sup = @($fwSupp | Where-Object { $_.Cats -contains $c } | ForEach-Object {
                $cls = switch ($_.State) { 'Configured' { 'ok' } 'Not configured' { 'bad' } default { '' } }
                ("{0} <span class='badge {1}'>{2}</span>" -f (HtmlEnc $_.Label), $cls, (HtmlEnc $_.State)) })
            if ($sup.Count -gt 0) { $bits += ("<div style='font-size:12px;margin-top:2px'>{0}</div>" -f ($sup -join ' &middot; ')) }
            $lines += ("<div style='margin-bottom:6px'><span class='mono'>{0}</span> {1}<br>{2}</div>" -f (HtmlEnc $c), (HtmlEnc $script:FwCsfCategories[$c]), ($bits -join ''))
        }
        $cov = if ($hasChecks) { "<span class='badge ok'>Assessed</span>" } elseif ($cats.Count -gt 0) { "<span class='badge warn'>Partly evidenced</span>" } else { "<span class='badge'>Not assessed</span>" }
        A ("<tr><td><b>{0}</b> <span class='mono mut'>{1}</span></td><td>{2}</td><td>{3}</td><td class='mut' style='font-size:12.5px'>{4}</td></tr>" -f `
            (HtmlEnc $script:FwCsfFunctions[$fn].Name), $fn, $cov, $(if ($lines.Count -gt 0) { $lines -join '' } else { '<span class="mut">&ndash;</span>' }), (HtmlEnc $script:FwCsfFunctions[$fn].Note))
    }
    A '</tbody></table>'

    # ---- one table per framework
    $stTxt = @{ 'Pass' = 'Pass'; 'Warn' = 'Needs attention'; 'Fail' = 'Fail'; 'Info' = 'Informational'; 'NotChecked' = 'Not checked' }
    foreach ($fd in $fwDefs) {
        $rows = @($fwData[$fd.Key])
        $met = @($rows | Where-Object { $_.Result -eq 'Met' }).Count
        A ("<details class='fw' open><summary><b>{0}</b> <span class='mut'>&ndash; {1} {2} assessed, {3} met</span></summary>" -f (HtmlEnc $fd.Title), $rows.Count, $fd.Unit, $met)
        A ("<div class='sub' style='margin:6px 0 8px'>{0}</div>" -f (HtmlEnc $fd.Note))
        if ($rows.Count -gt 0) {
            A ("<div class='sub' style='margin:10px 0 0'><b>Score by {0}</b> &ndash; the weighted baseline score of the checks mapped to each {1}. Hover a bar for the detail; the table below lists the checks.</div>" -f $fd.Ref.ToLower(), $fd.Ref.ToLower())
            A (Get-FwBarsHtml -Rows $rows -Label $fd.Ref)
        }
        A ("<table class='grid'><thead><tr><th style='width:13%'>{0}</th><th style='width:30%'>Requirement</th><th style='width:13%'>Result</th><th>Baseline checks</th></tr></thead><tbody>" -f $fd.Ref)
        $lastGroup = $null
        foreach ($row in $rows) {
            if ($row.Group -and $row.Group -ne $lastGroup) {
                A ("<tr class='fwgrp'><td colspan='4'>{0}</td></tr>" -f (HtmlEnc $row.Group))
                $lastGroup = $row.Group
            }
            $sc = $row.Score
            $res = ("<span class='badge {0}'>{1}</span>" -f $fwBadge[$row.Result], (HtmlEnc $row.Result))
            if ($null -ne $sc.Score) { $res += ("<div class='meter' style='margin-top:6px'><i style='width:{0}%;background:{1}'></i></div><span class='mut' style='font-size:11.5px'>{0}% &middot; {2} of {3} pass</span>" -f $sc.Score, (Get-BlScoreColor $sc.Score), $sc.Passed, $sc.Scored) }
            $req = HtmlEnc $row.Name
            if (@($row.Enhancements).Count -gt 0) { $req += ("<div class='mut' style='font-size:11.5px;margin-top:3px'>Enhancements: {0}</div>" -f (HtmlEnc (@($row.Enhancements) -join ', '))) }
            $chk = @($row.Checks | ForEach-Object {
                ("<div class='fwchk'><span class='mono'>{0}</span> {1} <span class='{2}'>{3}</span></div>" -f (HtmlEnc $_.Id), (HtmlEnc $_.Title), $_.Status, (HtmlEnc $stTxt[$_.Status])) })
            A ("<tr><td class='mono' style='white-space:nowrap'><b>{0}</b></td><td style='font-size:12.5px'>{1}</td><td>{2}</td><td>{3}</td></tr>" -f (HtmlEnc $row.Reference), $req, $res, ($chk -join ''))
        }
        A '</tbody></table></details>'
    }

    # ---- flat table, hidden, feeding the CSV button
    A '<table class="tbl" id="tbl-fw-all" style="display:none"><tr><th>Framework</th><th>Reference</th><th>Requirement</th><th>Result</th><th>Score</th><th>Checks</th><th>Pass</th><th>Needs attention</th><th>Fail</th><th>Check IDs</th></tr>'
    foreach ($fd in $fwDefs) {
        foreach ($row in @($fwData[$fd.Key])) {
            A ("<tr class='row' data-k=''><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td><td>{5}</td><td>{6}</td><td>{7}</td><td>{8}</td><td>{9}</td></tr>" -f `
                (HtmlEnc $fd.Title), (HtmlEnc $row.Reference), (HtmlEnc $row.Name), (HtmlEnc $row.Result), $(if ($null -ne $row.Score.Score) { $row.Score.Score } else { '' }), `
                @($row.Checks).Count, $row.Score.Passed, $row.Score.Warned, $row.Score.Failed, (HtmlEnc ((@($row.Checks) | ForEach-Object { '{0} {1}' -f $_.Id, $_.Status }) -join '; ')))
        }
    }
    A '</table>'
    A '<div class="sub" style="margin-top:10px">The mappings are the defaults shipped with the script and are a starting point &ndash; confirm them against your institution&rsquo;s control set and your examiner&rsquo;s expectations. Each check&rsquo;s references are set on the check in the security baseline block near the top of the script. Framework names are used for mapping and identification only; no endorsement, certification or affiliation is implied.</div>'
}
A '</section>'

# ================================================== VIEW: MASS STORAGE =====
A '<section class="view" id="view-massstorage">'
A '<h1>Mass storage restrictions</h1>'
A '<div class="sub">Who removable storage &ndash; USB mass storage, external drives, memory cards, optical and floppy media &ndash; is actually denied to, and who is let off it. A restriction only bites where a Group Policy Object is linked, enabled, and not filtered away, so each row names one target the policy reaches or misses. A target can be a container, a computer, a user, a group, or a WMI filter, and a domain normally has a mix.</div>'
A '<div style="height:14px"></div>'

$msRows = @($msReview.Rows)
$msGpos = @($msReview.Gpos)

if ($msGpos.Count -eq 0) {
    A '<div class="missing" style="margin-left:0"><b>No Group Policy Object in this domain denies or permits removable storage.</b> Nothing denies USB mass storage, external drives or optical media, so every computer and every user may read from and write to removable media. There is no exception list to review because there is no restriction to be excepted from.</div>'
}
else {
    $msRestr = @($msRows | Where-Object { $_.Effect -eq 'Restricted' })
    $msExc   = @($msRows | Where-Object { $_.Effect -eq 'Exception' })
    $msAllow = @($msRows | Where-Object { $_.Effect -eq 'Allowed' })
    $msOpen  = @($msRows | Where-Object { $_.Effect -ne 'Restricted' })
    $msComp  = @($msRows | Where-Object { $_.Type -eq 'Computer' })
    $msUser  = @($msRows | Where-Object { $_.Type -eq 'User' })
    $msGrp   = @($msRows | Where-Object { $_.Type -eq 'Group' })
    $msCont  = @($msRows | Where-Object { $_.Type -eq 'Container' })

    if (-not $msReview.AnyForce) {
        A ("<div class='missing' style='margin-left:0'><b>Removable storage is configured but nothing is enforcing it.</b> {0} GPO(s) carry removable-storage settings, but none of them is both linked and enabled, so no computer or user in the domain is actually denied removable media.</div>" -f $msGpos.Count)
    }

    A '<h2>What the policy targets</h2>'
    A '<div class="stats">'
    A '<div class="sub noprint" style="flex-basis:100%;margin:0 0 -4px">Click a tile to filter the list below. The view opens on the exceptions and allowed usage.</div>'
    $msTiles = @(
        @{ N = $msOpen.Count;  L = 'Exceptions &amp; allowed'; F = 'open';  O = $true;  T = 'Targets that are NOT denied removable storage - explicit exceptions, and policy that is not in force' },
        @{ N = $msExc.Count;   L = 'Explicit exceptions';      F = 'exc';   O = $false; T = 'Targets let off a restriction on purpose, by Deny on Apply group policy or by a WMI filter' },
        @{ N = $msAllow.Count; L = 'Allowed by default';       F = 'allow'; O = $false; T = 'Targets a restriction does not reach because the GPO is unlinked, disabled, or only permits access' },
        @{ N = $msRestr.Count; L = 'Restricted';               F = 'restr'; O = $false; T = 'Targets that an applying GPO actually denies removable storage to' },
        @{ N = $msRows.Count;  L = 'All targets';              F = 'all';   O = $false; T = 'Every row, restricted and not' }
    )
    foreach ($t in $msTiles) {
        A ("<div class='stat statf{5}' data-f='{2}' data-k='any' role='button' tabindex='0' title='{4}'><b>{0}</b><span>{1}</span></div>" -f `
            $t.N, $t.L, $t.F, '', (HtmlEnc $t.T), $(if ($t.O) { ' on' } else { '' }))
    }
    A '</div>'

    A '<div class="stats" style="margin-top:-6px">'
    foreach ($k in @(
            @{ N = $msCont.Count; L = 'Containers'; K = 'Container' },
            @{ N = $msComp.Count; L = 'Computers';  K = 'Computer' },
            @{ N = $msUser.Count; L = 'Users';      K = 'User' },
            @{ N = $msGrp.Count;  L = 'Groups';     K = 'Group' })) {
        A ("<div class='stat statf' data-f='all' data-k='{2}' role='button' tabindex='0' title='{3}'><b>{0}</b><span>{1}</span></div>" -f `
            $k.N, $k.L, $k.K, (HtmlEnc ('Show every row whose target is a ' + $k.L.TrimEnd('s').ToLower())))
    }
    A '</div>'

    A '<div class="tblbar">'
    A '<input type="search" id="qMs" placeholder="Filter by target, GPO, setting or reason...">'
    A '<select id="fMs">'
    A '<option value="open" selected>Exceptions and allowed usage</option>'
    A '<option value="exc">Explicit exceptions only</option>'
    A '<option value="allow">Allowed by default only</option>'
    A '<option value="restr">Restricted usage</option>'
    A '<option value="all">Everything</option>'
    A '</select>'
    A '<select id="fMsKind">'
    A '<option value="any">Any target type</option>'
    A '<option value="Container">Containers</option>'
    A '<option value="Computer">Computers</option>'
    A '<option value="User">Users</option>'
    A '<option value="Group">Groups</option>'
    A '<option value="WMI filter">WMI filters</option>'
    A '</select>'
    A ("<span class='sub'><b id='cnt-ms'>{0}</b> shown</span>" -f $msOpen.Count)
    A ("<button type='button' class='btnCsv noprint' data-table='tbl-ms' data-file='MassStorage-{0}-{1}.csv'>Export this view to CSV</button>" -f `
        ($Domain -replace '[^\w\.\-]', '_'), (Get-Date -Format 'yyyyMMdd'))
    A '<button type="button" class="btnPrint noprint">Print this view</button></div>'

    A '<table class="tbl" id="tbl-ms"><tr><th>Applies to</th><th>Type</th><th>Effect</th><th>Why</th><th>Group Policy Object</th><th>Removable-storage settings</th></tr>'
    foreach ($m in $msRows) {
        $k = (@($m.Target, $m.Type, $m.Effect, $m.Why, $m.Gpo, $m.Settings) -join ' ')
        $eff = switch ($m.Effect) {
            'Restricted' { '<span class="badge ok">Restricted</span>' }
            'Exception'  { '<span class="badge bad">Exception</span>' }
            default      { '<span class="badge warn">Allowed</span>' }
        }
        $setCell = ''
        $parts = @("$($m.Settings)" -split ' \| ' | Where-Object { $_ })
        foreach ($pp in @($parts | Select-Object -First 5)) {
            $setCell += ("<div class='mut' style='font-size:11px'>{0}</div>" -f (HtmlEnc $pp))
        }
        if ($parts.Count -gt 5) {
            $setCell += ("<div class='mut' style='font-size:11px'>+{0} more &ndash; see the GPO</div>" -f ($parts.Count - 5))
        }
        A ("<tr class='msrow' data-k='{0}' data-eff='{1}' data-kind='{2}'><td>{3}</td><td>{4}</td><td>{5}</td><td style='font-size:12px'>{6}</td><td><a href='#' onclick=""return gotoGpo('{7}')"">{8}</a>{9}</td><td>{10}</td></tr>" -f `
            (HtmlEnc $k), (HtmlEnc $m.Effect), (HtmlEnc $m.Type),
            (HtmlEnc $m.Target), (HtmlEnc $m.Type), $eff, (HtmlEnc $m.Why),
            $m.Anchor, (HtmlEnc $m.Gpo),
            $(if ($m.InForce) { '' } else { ' <span class="badge bad">not applying</span>' }),
            $setCell)
    }
    A '</table>'

    A '<h2>How to read this</h2>'
    A '<div class="area" style="margin-top:8px">'
    A '<div class="hint" style="margin-left:0"><b>Restricted</b> means an applying GPO denies removable storage to that target. <b>Exception</b> means someone was deliberately let off: an explicit Deny on "Apply group policy", or a WMI filter that narrows which machines the policy reaches. <b>Allowed</b> means the restriction never arrives &ndash; the GPO is unlinked, its link is disabled, its settings are disabled, or it only permits access.</div>'
    A '<div class="missing" style="margin-left:0;font-weight:400">Exceptions are the list to take to the committee. Each one should have a named owner, a business reason and a review date, because an account or computer on this list can copy data to a USB drive while the written policy says nobody can.</div>'
    A '<div class="hint" style="margin-left:0">This page reads Group Policy only. It does not detect removable-storage controls enforced by an endpoint agent, a DLP product or BitLocker To Go, so a target listed as allowed here may still be blocked by something outside Active Directory. Confirm against the tools in use before reporting it as a gap.</div>'
    A '</div>'
}

if (@($msReview.Related).Count -gt 0) {
    A ("<div class='sub' style='margin-top:14px'>{0} other GPO(s) hold settings about removable media that neither deny nor permit access &ndash; auditing, BitLocker recovery, CD-ROM sharing or who may eject a disk &ndash; and are not counted as restrictions: {1}.</div>" -f `
        @($msReview.Related).Count, (HtmlEnc ((@($msReview.Related | ForEach-Object { $_.Gpo })) -join '; ')))
}

# ---- every user and computer, resolved against the policies above
A '<h2>Who is affected: users and computers</h2>'
if (-not $msAffected.Checked) {
    A ("<div class='missing' style='margin-left:0'>NOT CHECKED &ndash; the user and computer lists were not available. {0}</div>" -f (HtmlEnc $script:AdSkipReason))
}
else {
    $afRows   = @($msAffected.Rows)
    $afDenied = @($afRows | Where-Object { $_.Effect -eq 'Denied' })
    $afExc    = @($afRows | Where-Object { $_.Effect -eq 'Exception' })
    $afFollow = @($afRows | Where-Object { $_.Effect -eq 'Follows the computer' })
    $afOpen   = @($afRows | Where-Object { $_.Effect -eq 'Allowed' -or $_.Effect -eq 'Exception' })
    $afUsers  = @($afRows | Where-Object { $_.Kind -eq 'User' })
    $afComps  = @($afRows | Where-Object { $_.Kind -eq 'Computer' })

    A '<div class="sub">Every user account and every computer account, resolved against the policies above. A deny set under Computer Configuration lands on the computer, whoever signs in to it. A deny set under User Configuration lands on the user, whichever computer they use. An account is an <b>Exception</b> when a restricting GPO is linked above it but the security filtering leaves it out, or explicitly denies it Apply.</div>'

    if ($msAffected.CompSide -eq 0 -and $msAffected.UserSide -eq 0) {
        A '<div class="missing" style="margin-left:0;margin-top:10px"><b>No applying GPO denies removable storage.</b> Every user and every computer below is allowed to use USB mass storage as far as Group Policy is concerned.</div>'
    }
    elseif ($msAffected.UserSide -eq 0) {
        A '<div class="note" style="margin-left:0">Every restriction in force is set under Computer Configuration, so it follows the computer rather than the person. Users are listed as <b>Follows the computer</b>: denied on a computer in the Denied list, allowed on any other. The Computers filter shows where USB storage is blocked.</div>'
    }

    A '<div class="stats">'
    A '<div class="sub noprint" style="flex-basis:100%;margin:0 0 -4px">Click a tile to filter. The first row filters by outcome, the second by account type, and the two combine. The list opens on allowed usage and exceptions.</div>'
    $afTiles = @(
        @{ N = $afOpen.Count;   L = 'Allowed &amp; exceptions'; A = 'open'; V = '1';         O = $true },
        @{ N = $afDenied.Count; L = 'Denied';                   A = 'eff';  V = 'Denied';    O = $false },
        @{ N = $afExc.Count;    L = 'Exceptions';               A = 'eff';  V = 'Exception'; O = $false }
    )
    if ($afFollow.Count -gt 0) { $afTiles += @{ N = $afFollow.Count; L = 'Follows the computer'; A = 'eff'; V = 'Follows'; O = $false } }
    $afTiles += @{ N = $afRows.Count; L = 'Every account'; A = ''; V = ''; O = $false }
    foreach ($t in $afTiles) {
        A ("<div class='stat statt{4}' data-target='#tbl-msaff' data-attr='{2}' data-val='{3}' role='button' tabindex='0'><b>{0}</b><span>{1}</span></div>" -f `
            $t['N'], $t['L'], $t['A'], $t['V'], $(if ($t['O']) { ' on' } else { '' }))
    }
    A '</div>'
    A '<div class="stats" style="margin-top:-6px">'
    foreach ($t in @(
            @{ N = $afRows.Count;  L = 'Users and computers'; A = '';     V = '';         O = $true },
            @{ N = $afUsers.Count; L = 'Users';               A = 'kind'; V = 'User';     O = $false },
            @{ N = $afComps.Count; L = 'Computers';           A = 'kind'; V = 'Computer'; O = $false })) {
        A ("<div class='stat statt{4}' data-target='#tbl-msaff' data-slot='2' data-attr='{2}' data-val='{3}' role='button' tabindex='0'><b>{0}</b><span>{1}</span></div>" -f `
            $t['N'], $t['L'], $t['A'], $t['V'], $(if ($t['O']) { ' on' } else { '' }))
    }
    A '</div>'

    A '<div class="tblbar"><input class="tblq" type="search" data-target="#tbl-msaff" data-count="cnt-msaff" placeholder="Filter by name, account, OU or reason...">'
    A ("<span class='sub'><b id='cnt-msaff'>{0}</b> shown</span>" -f $afOpen.Count)
    A ("<button type='button' class='btnCsv noprint' data-table='tbl-msaff' data-file='MassStorage-Affected-{0}-{1}.csv'>Export this view to CSV</button>" -f `
        ($Domain -replace '[^\w\.\-]', '_'), (Get-Date -Format 'yyyyMMdd'))
    A '<button type="button" class="btnPrint noprint">Print this view</button></div>'

    A '<table class="tbl" id="tbl-msaff"><tr><th>Name</th><th>Account</th><th>Type</th><th>Removable storage</th><th>Why</th><th>State</th><th>OU</th></tr>'
    foreach ($r in $afRows) {
        $k = (@($r.Name, $r.Sam, $r.Kind, $r.Effect, $r.Why, $r.OU, $r.Detail) -join ' ')
        $effKey = $(if ($r.Effect -eq 'Follows the computer') { 'Follows' } else { [string]$r.Effect })
        $eff = switch ($r.Effect) {
            'Denied'    { '<span class="badge ok">Denied</span>' }
            'Exception' { '<span class="badge bad">Exception</span>' }
            'Allowed'   { '<span class="badge warn">Allowed</span>' }
            default     { '<span class="badge">Follows the computer</span>' }
        }
        A ("<tr class='row' data-k='{0}' data-eff='{1}' data-open='{2}' data-kind='{3}'><td>{4}</td><td class='mono'>{5}</td><td>{6}</td><td>{7}</td><td style='font-size:12px'>{8}</td><td>{9}</td><td class='mono'>{10}</td></tr>" -f `
            (HtmlEnc $k), $effKey,
            $(if ($r.Effect -eq 'Allowed' -or $r.Effect -eq 'Exception') { '1' } else { '0' }),
            (HtmlEnc $r.Kind), (HtmlEnc $r.Name), (HtmlEnc $r.Sam), (HtmlEnc $r.Kind), $eff, (HtmlEnc $r.Why),
            $(if ($r.Enabled) { 'Enabled' } else { '<span class="badge">Disabled</span>' }),
            (HtmlEnc $r.OU))
    }
    A '</table>'

    foreach ($n in @($msAffected.Notes)) { A ("<div class='note' style='margin-left:0'>{0}</div>" -f (HtmlEnc $n)) }
    A '<div class="sub" style="margin-top:8px">How this list is worked out: a GPO reaches an account when it is linked to the domain or an OU above the account and its security filtering includes the account, directly or through a group at any depth. Block Inheritance set on an OU is not taken into account, so an account under a blocked OU can show as Denied when the policy does not reach it. Confirm a sample on the machine with gpresult before relying on a single row.</div>'
}
A '</section>'

# ============================================ VIEW: FOREST AND TRUSTS ======

function Get-CompareStateHtml {
    <# Was this other domain covered alongside this report, and from what source? #>
    param([string]$Dns)
    foreach ($dc in @($domCompare)) {
        if ("$($dc.Domain)" -eq "$Dns") {
            if ($dc.Ok) {
                return ("<span class='badge ok'>Compared</span><div class='mut' style='font-size:11px'>{0}, {1}</div>" -f (HtmlEnc $dc.Source), (HtmlEnc $dc.When))
            }
            return "<span class='badge bad'>Not scanned</span><div class='mut' style='font-size:11px'>Needs its own scan</div>"
        }
    }
    return "<span class='badge bad'>Not scanned</span><div class='mut' style='font-size:11px'>Needs its own scan</div>"
}

A '<section class="view" id="view-structure">'
A '<h1>Forest and trusts</h1>'
A '<div class="sub">Where this domain sits, what it is connected to, and what that means for the scope of this report. Group Policy stops at the domain boundary: nothing configured in this domain applies to any other domain, parent or child, and nothing in another domain applies here. What does cross a boundary is sign-in, through a trust or a shared forest, so a connected domain with weaker controls is exposure for this one.</div>'
A '<div style="height:14px"></div>'

if (-not $domStruct.Checked) {
    A ("<div class='missing' style='margin-left:0'>NOT CHECKED &ndash; {0}</div>" -f (HtmlEnc $domStruct.Error))
}
else {
    $stTrusts = @($domStruct.Trusts)
    $stForest = @($domStruct.ForestDomains)
    $stOthers = @($stForest | Where-Object { -not $_.IsThis })
    $stExt    = @($stTrusts | Where-Object { -not $_.WithinForest })
    $stNotCmp = @($domCompare | Where-Object { -not $_.Ok })
    $stLive   = @($otherDomains.Rows | Where-Object { $_.Live -eq 'Yes' })

    A '<div class="stats">'
    A ("<div class='stat'><b>{0}</b><span>Domains in this forest</span></div>" -f $(if ($stForest.Count -gt 0) { $stForest.Count } else { 1 }))
    A ("<div class='stat'><b>{0}</b><span>Trusts outside the forest</span></div>" -f $stExt.Count)
    A ("<div class='stat'><b style='color:{1}'>{0}</b><span>Connected domains not scanned</span></div>" -f $stNotCmp.Count, $(if ($stNotCmp.Count -gt 0) { 'var(--bad)' } else { 'var(--ok)' }))
    A ("<div class='stat'><b style='color:{1}'>{0}</b><span>Outside accounts with privilege here</span></div>" -f @($foreignPriv).Count, $(if (@($foreignPriv).Count -gt 0) { 'var(--bad)' } else { 'var(--ok)' }))
    A ("<div class='stat'><b>{0}</b><span>Unconnected domains indicated</span></div>" -f $stLive.Count)
    A '</div>'

    # ---- where it sits, and what this report does and does not cover
    A '<h2>Where this domain sits</h2>'
    A '<div class="area">'
    A ("<h3><span class='badge ok'>{0}</span> {1}</h3>" -f (HtmlEnc $domStruct.Position), (HtmlEnc $domStruct.ThisDns))
    A ("<div class='hint' style='margin-left:0'><b>{0}</b> is {1}. Forest: <b>{2}</b>.</div>" -f `
        (HtmlEnc $domStruct.ThisDns), (HtmlEnc $domStruct.PositionText), (HtmlEnc $domStruct.ForestRoot))

    $connNames = @()
    foreach ($d in $stOthers) { if ($d.Dns -and $connNames -notcontains $d.Dns) { $connNames += $d.Dns } }
    foreach ($t in $stTrusts) { if ($t.Partner -and $connNames -notcontains $t.Partner) { $connNames += $t.Partner } }

    if ($connNames.Count -eq 0) {
        A '<div class="verified">This domain stands alone: there is no other domain in its forest and it has no trusts. Nothing outside it can sign in here through Active Directory, and this report covers the whole directory.</div>'
    }
    else {
        A ("<div class='missing' style='margin-left:0'>This report covers <b>{0}</b> only. It is connected to {1} other domain(s): <b>{2}</b>. Their Group Policy, password policy, privileged groups and accounts are NOT in this report. Each one needs its own scan before the review of this environment is complete.</div>" -f `
            (HtmlEnc $domStruct.ThisDns), $connNames.Count, (HtmlEnc ($connNames -join ', ')))
    }
    A '</div>'

    if ($stForest.Count -gt 1) {
        A '<h2>Domains in this forest</h2>'
        A '<table class="grid"><thead><tr><th>Domain</th><th>NetBIOS name</th><th>Relationship to this domain</th><th>Covered with this report?</th></tr></thead><tbody>'
        foreach ($d in $stForest) {
            A ("<tr><td><b>{0}</b></td><td class='mono'>{1}</td><td>{2}</td><td>{3}</td></tr>" -f `
                (HtmlEnc $d.Dns), (HtmlEnc $d.NetBios), (HtmlEnc $d.Relation),
                $(if ($d.IsThis) { "<span class='badge ok'>This report</span>" } else { Get-CompareStateHtml $d.Dns }))
        }
        A '</tbody></table>'
    }

    # ---- trusts
    A '<h2>Trusts</h2>'
    if (-not $domStruct.TrustsChecked) {
        A ("<div class='missing' style='margin-left:0'>NOT CHECKED &ndash; the trust objects could not be read: {0}</div>" -f (HtmlEnc $domStruct.TrustsError))
    }
    elseif ($stTrusts.Count -eq 0) {
        A '<div class="verified">No trusts are defined. No account from any other domain can be given access here, and no account from this domain can be given access anywhere else.</div>'
    }
    else {
        A '<div class="sub">A trust decides whose accounts can sign in where. It moves sign-ins, not policy: the trusted domain keeps its own password rules, and an account that is weak there is weak here once it has been granted access.</div>'
        A '<table class="grid"><thead><tr><th style="width:15%">Other domain</th><th style="width:13%">Direction</th><th style="width:30%">What it means</th><th style="width:10%">Type</th><th style="width:11%">SID filtering</th><th style="width:8%">Sign-in scope</th><th style="width:13%">Covered with this report?</th></tr></thead><tbody>'
        foreach ($t in $stTrusts) {
            $sf = if ($t.SidRisk) { ("<span class='badge bad'>{0}</span>" -f (HtmlEnc $t.SidFilter)) } else { (HtmlEnc $t.SidFilter) }
            $au = if ($t.TrustsOut -and -not $t.WithinForest -and -not $t.Selective) { ("{0}<div class='mut' style='font-size:11px'>any account there can be granted access here</div>" -f (HtmlEnc $t.Auth)) } else { (HtmlEnc $t.Auth) }
            $extra = ''
            if ($t.TrustAccount) { $extra += ("<div class='mut' style='font-size:11px'>Trust account in this domain: <span class='mono'>{0}</span></div>" -f (HtmlEnc $t.TrustAccount)) }
            if ($t.Created)      { $extra += ("<div class='mut' style='font-size:11px'>Created {0}{1}</div>" -f (HtmlEnc $t.Created), $(if ($t.Changed -and $t.Changed -ne $t.Created) { ', changed ' + (HtmlEnc $t.Changed) } else { '' })) }
            A ("<tr><td><b>{0}</b><div class='mut' style='font-size:11px'>{1}</div>{2}</td><td>{3}</td><td style='font-size:12px'>{4}</td><td>{5}<div class='mut' style='font-size:11px'>{6}</div></td><td>{7}</td><td>{8}</td><td>{9}</td></tr>" -f `
                (HtmlEnc $t.Partner), (HtmlEnc $t.Flat), $extra,
                (HtmlEnc $t.Direction), (HtmlEnc $t.Meaning),
                (HtmlEnc $t.Kind), (HtmlEnc ('Passes on to further domains: ' + $t.Transitive)),
                $sf, $au, (Get-CompareStateHtml $t.Partner))
        }
        A '</tbody></table>'
        if (@($stTrusts | Where-Object { $_.SidRisk }).Count -gt 0) {
            A '<div class="missing" style="margin-left:0;margin-top:8px">SID filtering is off or relaxed on a trust where this domain is the one doing the trusting. An administrator of the other domain can then present credentials that carry this domain&rsquo;s privileged group identities. Turn SID filtering back on unless a migration that needs SID history is in progress, and record the end date if one is.</div>'
        }
    }

    # ---- what does and does not cross the boundary
    if ($connNames.Count -gt 0) {
        A '<h2>What crosses the domain boundary, and what does not</h2>'
        A '<div class="area">'
        A '<div class="hint" style="margin-left:0"><b>Does not cross:</b> Group Policy Objects, the password and lockout policy, fine-grained password policies, and every setting in the focus areas of this report. A GPO linked in a parent domain is not inherited by a child domain. Each domain has to be configured, and reviewed, on its own.</div>'
        A '<div class="hint" style="margin-left:0"><b>Does cross:</b> sign-ins, in the direction each trust allows. An account from a trusted domain can be placed in a group here or given rights to a server or share here, and it arrives under its home domain&rsquo;s password rules, not this domain&rsquo;s.</div>'
        if ($domStruct.Parent -or $domStruct.Position -eq 'Tree root') {
            A ("<div class='missing' style='margin-left:0;font-weight:400'><b>Administrators above this domain.</b> The Enterprise Admins and Schema Admins groups live in the forest root, <b>{0}</b>, and their members hold administrative rights over this domain. They are not listed in this report&rsquo;s privileged groups because they belong to the other domain. Review that membership in the scan of {0}.</div>" -f (HtmlEnc $domStruct.ForestRoot))
        }
        if ($domStruct.Position -eq 'Forest root' -and $stOthers.Count -gt 0) {
            A ("<div class='missing' style='margin-left:0;font-weight:400'><b>This domain administers the others.</b> Members of Enterprise Admins and Schema Admins here hold administrative rights over every other domain in the forest ({0}). A weakness in this domain&rsquo;s privileged accounts is a weakness in all of them.</div>" -f (HtmlEnc (($stOthers | ForEach-Object { $_.Dns }) -join ', ')))
        }
        if ($stOthers.Count -gt 0) {
            A '<div class="hint" style="margin-left:0"><b>One exception for Group Policy:</b> a GPO linked to an Active Directory <i>site</i>, rather than to a domain or OU, applies to every computer in that site whichever domain it belongs to. Site-linked GPOs are rare; check the Scope index for any link that is a site name rather than a domain path.</div>'
        }
        A '</div>'
    }

    # ---- accounts from elsewhere holding privilege here
    A '<h2>Accounts from other domains with privilege here</h2>'
    if (@($foreignPriv).Count -eq 0) {
        A '<div class="verified">None. Every direct member of the privileged groups in this domain is an account or group that lives in this domain.</div>'
    }
    else {
        A ("<div class='missing' style='margin-left:0'>{0} member(s) of this domain&rsquo;s privileged groups are accounts that live in another domain. They administer this domain but are created, disabled and password-managed somewhere else, under that domain&rsquo;s rules.</div>" -f @($foreignPriv).Count)
        A '<table class="grid"><thead><tr><th>Privileged group</th><th>Member</th><th>Where it comes from</th><th>SID</th></tr></thead><tbody>'
        foreach ($fp in @($foreignPriv)) {
            A ("<tr><td>{0}</td><td class='mono'>{1}</td><td>{2}</td><td class='mono' style='font-size:11px'>{3}</td></tr>" -f `
                (HtmlEnc $fp.Group), (HtmlEnc $fp.Member), (HtmlEnc $fp.Origin), (HtmlEnc $fp.Sid))
        }
        A '</tbody></table>'
    }

    if (@($otherDomains.SidHistory).Count -gt 0) {
        A '<h2>Accounts carrying SID history</h2>'
        A '<div class="sub">SID history is written when an account is migrated from one domain to another, so that it keeps its old access. It should be cleared once the migration is finished; left in place it is standing access tied to a domain that may no longer be managed.</div>'
        A '<table class="grid"><thead><tr><th>Migrated from</th><th>Accounts</th><th>Examples</th><th>Domain SID</th></tr></thead><tbody>'
        foreach ($sh in @($otherDomains.SidHistory)) {
            A ("<tr><td>{0}</td><td>{1}</td><td class='mono'>{2}</td><td class='mono' style='font-size:11px'>{3}</td></tr>" -f `
                (HtmlEnc $sh.Domain), $sh.Count, (HtmlEnc $sh.Examples), (HtmlEnc $sh.DomainSid))
        }
        A '</tbody></table>'
    }

    # ---- evidence of domains that are not connected at all
    A '<h2>Other domains: indicators</h2>'
    A '<div class="sub">A domain with no trust and no forest relationship cannot be listed by Active Directory, because nothing records it. These are the places this domain would carry evidence of one: computers registered under another DNS name, sign-in name suffixes, network paths written into Group Policy, DNS forwarders, SID history, and leftover group member references. Each name is then checked with one DNS lookup for that domain&rsquo;s domain controllers.</div>'
    if (-not $otherDomains.Checked) {
        A '<div class="missing" style="margin-left:0">NOT CHECKED &ndash; the indicator search did not complete. See the console output from this run.</div>'
    }
    elseif (@($otherDomains.Rows).Count -eq 0) {
        A '<div class="verified">No indicators of another Active Directory domain were found in the places checked. This is not proof that none exists: a domain on a separate network that nothing here refers to leaves no trace in this one.</div>'
    }
    else {
        A '<table class="grid"><thead><tr><th style="width:22%">Name</th><th style="width:46%">Evidence</th><th style="width:14%">Answers in DNS as an AD domain?</th><th style="width:18%">Domain controllers named</th></tr></thead><tbody>'
        foreach ($od in @($otherDomains.Rows)) {
            $lv = switch ("$($od.Live)") {
                'Yes'   { "<span class='badge bad'>Yes &ndash; live domain</span>" }
                'No'    { "<span class='badge'>No</span>" }
                default { (HtmlEnc $od.Live) }
            }
            $ev = ''
            foreach ($e in @($od.Evidence)) { $ev += ("<div>{0}</div>" -f (HtmlEnc $e)) }
            A ("<tr><td class='mono'><b>{0}</b></td><td style='font-size:12px'>{1}</td><td>{2}</td><td class='mono' style='font-size:11px'>{3}</td></tr>" -f `
                (HtmlEnc $od.Name), $ev, $lv, (HtmlEnc $od.Dcs))
        }
        A '</tbody></table>'
        if ($stLive.Count -gt 0) {
            A ("<div class='missing' style='margin-left:0;margin-top:8px'>{0} name(s) above answer as a live Active Directory domain that this domain has no trust or forest relationship with. Establish who owns each one and whether the organization&rsquo;s staff or computers use it, and scan it.</div>" -f $stLive.Count)
        }
    }
    foreach ($n in @($otherDomains.Notes)) {
        A ("<div class='note' style='margin-left:0'>{0}</div>" -f (HtmlEnc $n))
    }
    if ($otherDomains.ProbeText) {
        A ("<div class='sub' style='margin-top:8px'>{0}</div>" -f (HtmlEnc $otherDomains.ProbeText))
    }
}
A '</section>'

# ============================================ VIEW: DOMAIN COMPARISON ======
if ($true) {
    A '<section class="view" id="view-compare">'
    A '<h1>Domain comparison</h1>'
    if (@($domCompare).Count -eq 0) {
        if ($SkipDomainStructure) {
            A '<div class="missing" style="margin-left:0">NOT CHECKED &ndash; the report was run with -SkipDomainStructure.</div>'
        }
        elseif (-not $domStruct.Checked) {
            A ("<div class='missing' style='margin-left:0'>NOT CHECKED &ndash; {0}</div>" -f (HtmlEnc $domStruct.Error))
        }
        else {
            A '<div class="verified">Nothing to compare. This domain has no other domain in its forest and no trusts, and no scan of another domain was supplied.</div>'
        }
        A '<h2>Comparing with a domain that is not connected</h2>'
        A '<div class="area">'
        A '<div class="hint" style="margin-left:0">This page lists the accounts that exist in two domains, the computers that exist in two domains, which domain each workstation and server is really joined to, and the password and lockout policy of the two side by side. It fills in by itself for any domain joined to this one by a forest or a trust.</div>'
        A '<div class="hint" style="margin-left:0">For a domain with no such connection, run this same script in that domain, then run it here again and name the other scan:</div>'
        A '<pre class="snippet">.\Export-ADAuditReport.ps1 -CompareSnapshot "C:\path\to\AD-Report-other.domain-YYYYMMDD\ad-snapshot.json"</pre>'
        A '<div class="hint" style="margin-left:0">Copying the other domain&rsquo;s whole report folder into this report&rsquo;s output folder does the same thing without the switch.</div>'
        A '</div>'
    }
    A ("<div class='sub'><b>{0}</b> set against each domain it is connected to. Two things matter here. A person with an account in both domains has two passwords under two sets of rules, and the weaker domain is the easier place to learn a password that is often the same in the other. A computer with an account in both was moved from one to the other, or rebuilt, and the account left behind is a stale object that still exists.</div>" -f (HtmlEnc $domStruct.ThisDns))

    $ci = 0
    foreach ($dc in @($domCompare)) {
        $ci++
        A ("<h2>{0} <span class='badge'>{1}</span></h2>" -f (HtmlEnc $dc.Domain), (HtmlEnc $dc.Relationship))

        if (-not $dc.Ok) {
            A ("<div class='missing' style='margin-left:0'>NOT COMPARED &ndash; {0}</div>" -f (HtmlEnc $dc.Error))
            continue
        }

        A ("<div class='sub'>Source for {0}: {1}, as of {2}.</div>" -f (HtmlEnc $dc.Domain), (HtmlEnc $dc.Source), (HtmlEnc $dc.When))

        $dupU    = @($dc.DupUsers)
        $dupC    = @($dc.DupComputers)
        $dupUOn  = @($dupU | Where-Object { $_.BothEnabled })
        $safeDom = ($dc.Domain -replace '[^\w\.\-]', '_')

        A '<div class="stats">'
        A ("<div class='stat'><b>{0}</b><span>Accounts here</span></div>" -f $dc.UsersHere)
        A ("<div class='stat'><b>{0}</b><span>Accounts in {1}</span></div>" -f $dc.UsersThere, (HtmlEnc $dc.Domain))
        A ("<div class='stat'><b style='color:{1}'>{0}</b><span>Accounts in both</span></div>" -f $dupU.Count, $(if ($dupU.Count -gt 0) { 'var(--bad)' } else { 'var(--ok)' }))
        A ("<div class='stat'><b>{0}</b><span>Enabled in both</span></div>" -f $dupUOn.Count)
        A ("<div class='stat'><b>{0}</b><span>Computers here</span></div>" -f $dc.CompsHere)
        A ("<div class='stat'><b>{0}</b><span>Computers in {1}</span></div>" -f $dc.CompsThere, (HtmlEnc $dc.Domain))
        A ("<div class='stat'><b style='color:{1}'>{0}</b><span>Computers in both</span></div>" -f $dupC.Count, $(if ($dupC.Count -gt 0) { 'var(--bad)' } else { 'var(--ok)' }))
        A ("<div class='stat'><b style='color:{1}'>{0}</b><span>Policy differences</span></div>" -f $dc.PolicyDiff, $(if ($dc.PolicyDiff -gt 0) { 'var(--bad)' } else { 'var(--ok)' }))
        A '</div>'

        # ---- which domain the machines are joined to
        A '<h3 style="margin:18px 0 6px;font-size:14px">Where computers are joined</h3>'
        A ("<table class='grid'><thead><tr><th>Enabled computer accounts</th><th>{0}</th><th>{1}</th></tr></thead><tbody>" -f (HtmlEnc $domStruct.ThisDns), (HtmlEnc $dc.Domain))
        A ("<tr><td><b>Workstations</b><div class='mut' style='font-size:11px'>operating system is not a server edition</div></td><td>{0}</td><td>{1}</td></tr>" -f $dc.WksHere, $dc.WksThere)
        A ("<tr><td><b>Servers</b></td><td>{0}</td><td>{1}</td></tr>" -f $dc.SrvHere, $dc.SrvThere)
        A '</tbody></table>'
        if ($dc.WksHere -gt 0 -and $dc.WksThere -gt 0) {
            A ("<div class='missing' style='margin-left:0;margin-top:8px'>Workstations are joined to both domains: {0} here and {1} in {2}. A workstation takes its Group Policy, password rules and lockout rules from whichever domain it was joined to, so the same organization&rsquo;s PCs are running under two different sets of controls. Decide which domain workstations belong in and document it.</div>" -f `
                $dc.WksHere, $dc.WksThere, (HtmlEnc $dc.Domain))
        }

        # ---- policy side by side
        A '<h3 style="margin:18px 0 6px;font-size:14px">Password and lockout policy, side by side</h3>'
        A ("<table class='grid'><thead><tr><th>Setting</th><th>{0}</th><th>{1}</th><th>Result</th></tr></thead><tbody>" -f (HtmlEnc $domStruct.ThisDns), (HtmlEnc $dc.Domain))
        foreach ($pr in @($dc.Policy)) {
            $st = switch ("$($pr.State)") {
                'Same'      { "<span class='badge ok'>Same</span>" }
                'Different' { "<span class='badge bad'>Different</span>" }
                default     { "<span class='badge'>Cannot compare</span>" }
            }
            A ("<tr><td><b>{0}</b></td><td>{1}</td><td>{2}</td><td>{3}</td></tr>" -f (HtmlEnc $pr.Setting), (HtmlEnc $pr.Here), (HtmlEnc $pr.There), $st)
        }
        A '</tbody></table>'
        if ($dc.PolicyDiff -gt 0) {
            A '<div class="missing" style="margin-left:0;margin-top:8px">The two domains hold their accounts to different standards. Where the same people use both, the weaker policy sets the real level of protection.</div>'
        }

        # ---- every account across both domains
        A '<h3 style="margin:22px 0 6px;font-size:14px">Accounts across both domains</h3>'
        $allU  = @($dc.AllUsers)
        $uHere = @($allU | Where-Object { $_.Where -eq 'Here' })
        $uThere = @($allU | Where-Object { $_.Where -eq 'There' })
        if ($dupU.Count -eq 0) {
            A '<div class="verified">No account name exists in both domains. Built-in accounts such as Administrator, Guest and krbtgt are left out, because every domain has them.</div>'
        }
        else {
            A ("<div class='missing' style='margin-left:0'>{0} sign-in name(s) exist in both domains, {1} of them enabled in both. Each is one person holding two accounts with two passwords under two sets of rules. Matching is by sign-in name, so confirm each pair is the same person before acting on it.</div>" -f $dupU.Count, $dupUOn.Count)
        }
        A '<div class="stats">'
        A '<div class="sub noprint" style="flex-basis:100%;margin:0 0 -4px">Click a tile to filter. The list opens on the accounts that exist in both domains.</div>'
        foreach ($t in @(
                @{ N = $dupU.Count;   L = 'In both domains';                          A = 'where'; V = 'both';  O = $true },
                @{ N = $uHere.Count;  L = ('Only in {0}' -f (HtmlEnc $domStruct.ThisDns)); A = 'where'; V = 'here';  O = $false },
                @{ N = $uThere.Count; L = ('Only in {0}' -f (HtmlEnc $dc.Domain));    A = 'where'; V = 'there'; O = $false },
                @{ N = $allU.Count;   L = 'Every account';                            A = '';      V = '';      O = $false })) {
            A ("<div class='stat statt{5}' data-target='#tbl-cmpu-{6}' data-attr='{2}' data-val='{3}' role='button' tabindex='0'><b>{0}</b><span>{1}</span></div>" -f `
                $t['N'], $t['L'], $t['A'], $t['V'], '', $(if ($t['O']) { ' on' } else { '' }), $ci)
        }
        A '</div>'
        A ("<div class='tblbar'><input class='tblq' type='search' data-target='#tbl-cmpu-{0}' data-count='cnt-cmpu-{0}' placeholder='Filter by account or name...'>" -f $ci)
        A ("<label style='color:var(--mut);display:flex;gap:6px;align-items:center;cursor:pointer'><input type='checkbox' class='tblf' data-filter-target='#tbl-cmpu-{0}' data-attr='both' data-val='1'> Enabled in both</label>" -f $ci)
        A ("<label style='color:var(--mut);display:flex;gap:6px;align-items:center;cursor:pointer'><input type='checkbox' class='tblf' data-filter-target='#tbl-cmpu-{0}' data-attr='priv' data-val='1'> Privileged here</label>" -f $ci)
        A ("<span class='sub'><b id='cnt-cmpu-{0}'>{1}</b> shown</span>" -f $ci, $dupU.Count)
        A ("<button type='button' class='btnCsv noprint' data-table='tbl-cmpu-{0}' data-file='AccountsAcrossDomains-{1}-{2}.csv'>Export this view to CSV</button>" -f `
            $ci, $safeDom, (Get-Date -Format 'yyyyMMdd'))
        A '<button type="button" class="btnPrint noprint">Print this view</button></div>'
        A ("<table class='tbl' id='tbl-cmpu-{0}'><tr><th>Account</th><th>Name</th><th>Found in</th><th>State in {1}</th><th>State in {2}</th><th>Privileged in {1}</th></tr>" -f `
            $ci, (HtmlEnc $domStruct.ThisDns), (HtmlEnc $dc.Domain))
        foreach ($du in $allU) {
            $k = (@($du.Sam, $du.Name, $du.Privileged, $du.Where) -join ' ')
            $found = switch ($du.Where) {
                'Both'  { '<span class="badge bad">Both domains</span>' }
                'Here'  { (HtmlEnc $domStruct.ThisDns) }
                default { (HtmlEnc $dc.Domain) }
            }
            $stH = if ($null -eq $du.EnabledHere)  { '<span class="mut">&ndash;</span>' } elseif ($du.EnabledHere)  { 'Enabled' } else { '<span class="badge">Disabled</span>' }
            $stT = if ($null -eq $du.EnabledThere) { '<span class="mut">&ndash;</span>' } elseif ($du.EnabledThere) { 'Enabled' } else { '<span class="badge">Disabled</span>' }
            A ("<tr class='row' data-k='{0}' data-where='{1}' data-both='{2}' data-priv='{3}'><td class='mono'>{4}</td><td>{5}</td><td>{6}</td><td>{7}</td><td>{8}</td><td>{9}</td></tr>" -f `
                (HtmlEnc $k), "$($du.Where)".ToLower(),
                $(if ($du.EnabledHere -and $du.EnabledThere) { '1' } else { '0' }),
                $(if ($du.Privileged) { '1' } else { '0' }),
                (HtmlEnc $du.Sam), (HtmlEnc $du.Name), $found, $stH, $stT,
                $(if ($du.Privileged) { ("<span class='badge bad'>{0}</span>" -f (HtmlEnc $du.Privileged)) } else { '' }))
        }
        A '</table>'

        # ---- every computer across both domains
        A '<h3 style="margin:26px 0 6px;font-size:14px">Computers across both domains</h3>'
        $allC   = @($dc.AllComputers)
        $cHere  = @($allC | Where-Object { $_.Where -eq 'Here' })
        $cThere = @($allC | Where-Object { $_.Where -eq 'There' })
        $cWks   = @($allC | Where-Object { -not $_.IsServer })
        $cSrv   = @($allC | Where-Object { $_.IsServer })
        if ($dupC.Count -eq 0) {
            A '<div class="verified">No computer name exists in both domains.</div>'
        }
        else {
            A ("<div class='missing' style='margin-left:0'>{0} computer name(s) exist in both domains. A computer is joined to one domain at a time, so one account of each pair is a leftover. The more recent check-in shows which domain the machine is really joined to.</div>" -f $dupC.Count)
        }
        A '<div class="stats">'
        A '<div class="sub noprint" style="flex-basis:100%;margin:0 0 -4px">Click a tile to filter. The first row filters by domain, the second by role, and the two combine. Choose Every computer to see which domain each machine is joined to.</div>'
        foreach ($t in @(
                @{ N = $dupC.Count;   L = 'In both domains';                          A = 'where'; V = 'both';  O = ($dupC.Count -gt 0) },
                @{ N = $cHere.Count;  L = ('Only in {0}' -f (HtmlEnc $domStruct.ThisDns)); A = 'where'; V = 'here';  O = $false },
                @{ N = $cThere.Count; L = ('Only in {0}' -f (HtmlEnc $dc.Domain));    A = 'where'; V = 'there'; O = $false },
                @{ N = $allC.Count;   L = 'Every computer';                           A = '';      V = '';      O = ($dupC.Count -eq 0) })) {
            A ("<div class='stat statt{5}' data-target='#tbl-cmpc-{6}' data-attr='{2}' data-val='{3}' role='button' tabindex='0'><b>{0}</b><span>{1}</span></div>" -f `
                $t['N'], $t['L'], $t['A'], $t['V'], '', $(if ($t['O']) { ' on' } else { '' }), $ci)
        }
        A '</div>'
        A '<div class="stats" style="margin-top:-6px">'
        foreach ($t in @(
                @{ N = $allC.Count; L = 'Workstations and servers'; A = '';    V = '';  O = $true },
                @{ N = $cWks.Count; L = 'Workstations';             A = 'srv'; V = '0'; O = $false },
                @{ N = $cSrv.Count; L = 'Servers';                  A = 'srv'; V = '1'; O = $false })) {
            A ("<div class='stat statt{4}' data-target='#tbl-cmpc-{5}' data-slot='2' data-attr='{2}' data-val='{3}' role='button' tabindex='0'><b>{0}</b><span>{1}</span></div>" -f `
                $t['N'], $t['L'], $t['A'], $t['V'], $(if ($t['O']) { ' on' } else { '' }), $ci)
        }
        A '</div>'
        A ("<div class='tblbar'><input class='tblq' type='search' data-target='#tbl-cmpc-{0}' data-count='cnt-cmpc-{0}' placeholder='Filter by computer or operating system...'>" -f $ci)
        A ("<span class='sub'><b id='cnt-cmpc-{0}'>{1}</b> shown</span>" -f $ci, $(if ($dupC.Count -gt 0) { $dupC.Count } else { $allC.Count }))
        A ("<button type='button' class='btnCsv noprint' data-table='tbl-cmpc-{0}' data-file='ComputersAcrossDomains-{1}-{2}.csv'>Export this view to CSV</button>" -f `
            $ci, $safeDom, (Get-Date -Format 'yyyyMMdd'))
        A '<button type="button" class="btnPrint noprint">Print this view</button></div>'
        A ("<table class='tbl' id='tbl-cmpc-{0}'><tr><th>Computer</th><th>Found in</th><th>Role</th><th>Operating system</th><th>State in {1}</th><th>Last check-in in {1}</th><th>State in {2}</th><th>Last check-in in {2}</th><th>Joined to</th></tr>" -f `
            $ci, (HtmlEnc $domStruct.ThisDns), (HtmlEnc $dc.Domain))
        foreach ($dx in $allC) {
            $k = (@($dx.Name, $dx.OS, $dx.JoinedTo, $dx.Where) -join ' ')
            $found = switch ($dx.Where) {
                'Both'  { '<span class="badge bad">Both domains</span>' }
                'Here'  { (HtmlEnc $domStruct.ThisDns) }
                default { (HtmlEnc $dc.Domain) }
            }
            $stH = if ($null -eq $dx.EnabledHere)  { '<span class="mut">&ndash;</span>' } elseif ($dx.EnabledHere)  { '<span class="badge ok">Enabled</span>' } else { '<span class="badge">Disabled</span>' }
            $stT = if ($null -eq $dx.EnabledThere) { '<span class="mut">&ndash;</span>' } elseif ($dx.EnabledThere) { '<span class="badge ok">Enabled</span>' } else { '<span class="badge">Disabled</span>' }
            A ("<tr class='row' data-k='{0}' data-where='{1}' data-srv='{2}'><td>{3}</td><td>{4}</td><td>{5}</td><td>{6}</td><td>{7}</td><td data-s='{8}'>{9}</td><td>{10}</td><td data-s='{11}'>{12}</td><td>{13}</td></tr>" -f `
                (HtmlEnc $k), "$($dx.Where)".ToLower(), $(if ($dx.IsServer) { '1' } else { '0' }),
                (HtmlEnc $dx.Name), $found, $(if ($dx.IsServer) { 'Server' } else { 'Workstation' }), (HtmlEnc $dx.OS),
                $stH, $(if ($dx.LastHere) { $dx.LastHere } else { '1000-01-01' }), $(if ($dx.LastHere) { (HtmlEnc $dx.LastHere) } else { '<span class="mut">&ndash;</span>' }),
                $stT, $(if ($dx.LastThere) { $dx.LastThere } else { '1000-01-01' }), $(if ($dx.LastThere) { (HtmlEnc $dx.LastThere) } else { '<span class="mut">&ndash;</span>' }),
                (HtmlEnc $dx.JoinedTo))
        }
        A '</table>'
    }
    A '</section>'
}

# ============================================ VIEW: ENTRA ID AND INTUNE ====
A '<section class="view" id="view-entra">'
A '<h1>Entra ID and Intune</h1>'
A '<div class="sub">What this domain&rsquo;s own directory shows about its connection to Microsoft Entra ID and Intune. Active Directory holds the footprints of that connection: the sync account, the hybrid-join pointer, the single sign-on account, the device certificates and the enrollment policy. It does not hold the cloud side. Whether each sync cycle succeeds, which devices Entra ID has registered, and which Intune policies are assigned are all kept in the Microsoft 365 tenant and are not read here.</div>'
A '<div style="height:14px"></div>'

if (-not $entra.Checked) {
    A ("<div class='missing' style='margin-left:0'>NOT CHECKED &ndash; {0}</div>" -f (HtmlEnc $entra.Error))
}
else {
    A '<div class="stats">'
    A ("<div class='stat'><b>{0}</b><span>Sync installations found</span></div>" -f (@($entra.SyncAccounts).Count + @($entra.CloudSyncAgents).Count))
    A ("<div class='stat'><b>{0}</b><span>Accounts with the sync anchor</span></div>" -f $(if ($null -ne $entra.SyncedUsers) { $entra.SyncedUsers } else { '&ndash;' }))
    A ("<div class='stat'><b>{0}</b><span>Computers with a device certificate</span></div>" -f $(if ($null -ne $entra.HybridComputers) { $entra.HybridComputers } else { '&ndash;' }))
    A ("<div class='stat'><b style='font-size:15px;line-height:26px'>{0}</b><span>Hybrid join pointer</span></div>" -f $(if ($entra.Scp.Present) { 'Present' } elseif ($entra.Scp.Checked) { 'Absent' } else { 'Not checked' }))
    A ("<div class='stat'><b style='font-size:15px;line-height:26px'>{0}</b><span>Intune auto-enrollment GPO</span></div>" -f (HtmlEnc $entra.EnrollState))
    A '</div>'

    A '<table class="grid"><thead><tr><th style="width:27%">Question</th><th style="width:17%">Answer</th><th>Evidence in Active Directory</th></tr></thead><tbody>'
    foreach ($er in @($entraRows)) {
        $ans = if ($er.Tone) { ("<span class='badge {0}'>{1}</span>" -f $er.Tone, (HtmlEnc $er.Answer)) } else { ("<span class='badge'>{0}</span>" -f (HtmlEnc $er.Answer)) }
        A ("<tr><td><b>{0}</b></td><td>{1}</td><td style='font-size:12px'>{2}</td></tr>" -f (HtmlEnc $er.Question), $ans, (HtmlEnc $er.Evidence))
    }
    A '</tbody></table>'

    if (@($entra.SyncAccounts).Count -gt 0) {
        A '<h2>Sync installations</h2>'
        A '<div class="sub">Each Entra Connect Sync installation creates one account in the domain and records, in its description, the server it runs on and the tenant it feeds. The account holds directory replication rights, which makes it as sensitive as a domain administrator.</div>'
        A '<table class="grid"><thead><tr><th>Account</th><th>Sync server</th><th>Tenant</th><th>State</th><th>Last sign-in</th><th>Password last set</th></tr></thead><tbody>'
        foreach ($sa in @($entra.SyncAccounts)) {
            A ("<tr><td class='mono'>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td><td>{5}</td></tr>" -f `
                (HtmlEnc $sa.Sam),
                $(if ($sa.Server) { (HtmlEnc $sa.Server) } else { '<span class="mut">not recorded</span>' }),
                $(if ($sa.Tenant) { (HtmlEnc $sa.Tenant) } else { '<span class="mut">not recorded</span>' }),
                $(if ($sa.Enabled) { 'Enabled' } else { '<span class="badge">Disabled</span>' }),
                $(if ($null -eq $sa.DaysIdle) { '<span class="badge bad">never</span>' }
                  elseif ($sa.DaysIdle -gt 30) { ("{0:yyyy-MM-dd} <span class='badge bad'>{1} days ago</span>" -f $sa.LastLogon, $sa.DaysIdle) }
                  else { ("{0:yyyy-MM-dd}" -f $sa.LastLogon) }),
                $(if ($sa.PwdLastSet) { ("{0:yyyy-MM-dd}" -f $sa.PwdLastSet) } else { '<span class="mut">&ndash;</span>' }))
        }
        A '</tbody></table>'
    }

    $entraGpo = @(@($entra.JoinGpo) + @($entra.EnrollGpo))
    A '<h2>Group Policy settings for device registration and enrollment</h2>'
    if ($entraGpo.Count -eq 0) {
        A '<div class="missing" style="margin-left:0">No GPO in this domain registers computers as devices or switches on Intune automatic enrollment.</div>'
    }
    else {
        A '<table class="grid"><thead><tr><th>Purpose</th><th>Group Policy Object</th><th>Applying?</th><th>Linked to</th><th>Setting</th><th>Value</th></tr></thead><tbody>'
        foreach ($eg in $entraGpo) {
            A ("<tr><td>{0}</td><td><a href='#' onclick=""return gotoGpo('{1}')"">{2}</a></td><td>{3}</td><td>{4}</td><td>{5}</td><td>{6}</td></tr>" -f `
                $(if ($eg.What -eq 'Enroll') { 'Intune enrollment' } else { 'Device registration' }),
                $eg.Anchor, (HtmlEnc $eg.Gpo),
                $(if ($eg.Applying) { '<span class="badge ok">Yes</span>' } else { '<span class="badge bad">No</span>' }),
                $(if ($eg.LinkPaths) { (HtmlEnc $eg.LinkPaths) } else { '<span class="mut">not linked</span>' }),
                (HtmlEnc $eg.Name), (HtmlEnc $eg.Value))
        }
        A '</tbody></table>'
    }

    A '<h2>What this page cannot tell you</h2>'
    A '<div class="area">'
    A '<div class="hint" style="margin-left:0">Active Directory does not record whether the sync is healthy, which accounts and devices exist in Entra ID, whether a device finished hybrid join, whether it is enrolled in Intune, or which compliance and configuration policies are assigned to it. A domain can show every footprint on this page and still have no Intune policy reaching a single device.</div>'
    A '<div class="hint" style="margin-left:0">To answer those, read the tenant: the Entra admin center for sync health and device registration, and the Intune admin center for enrollment, policy assignment and compliance.</div>'
    A '</div>'
}
A '</section>'

# ==================================================== VIEW: PRIVILEGED =====
A '<section class="view" id="view-priv">'
A '<h1>Privileged group membership</h1>'
if ($privGroups.Count -gt 0) {
    A '<div class="sub">Effective membership, including users inherited through nested groups. Disabled accounts, non-expiring passwords and stale logons are flagged.</div>'
    if (@($foreignPriv).Count -gt 0) {
        A ("<div class='missing' style='margin-left:0;margin-top:10px'>{0} member(s) of these groups are accounts from ANOTHER domain: {1}. They are managed under that domain&rsquo;s rules, not this one&rsquo;s. See <a href='#' onclick=""show('structure');return false"">Forest &amp; trusts</a>.</div>" -f `
            @($foreignPriv).Count, (HtmlEnc ((@($foreignPriv | ForEach-Object { '{0} in {1}' -f $_.Member, $_.Group }) | Select-Object -First 6) -join '; ')))
    }
    A '<div class="tblbar">'
    A ("<button type='button' class='btnCsv noprint' data-cards='priv-all' data-file='PrivilegedGroups-{0}-{1}.csv'>Export this view to CSV</button>" -f `
        ($Domain -replace '[^\w\.\-]', '_'), (Get-Date -Format 'yyyyMMdd'))
    A '<button type="button" class="btnPrint noprint">Print this view</button></div>'
    A ("<div id=""priv-all"" data-csvhead=""{0}"">" -f (HtmlEnc 'Group,Member,Account,Membership,AccountState,PasswordNeverExpires,PasswordLastSet,LastLogon'))

    foreach ($pg in $privGroups) {

        A '<div class="grp">'
        A '<h3>'
        A (HtmlEnc $(if ($pg.Group) { $pg.Group } else { $pg.Label }))
        A ("<span class='badge'>{0}</span>" -f (HtmlEnc $pg.Label))
        A ("<span class='badge'>{0}</span>" -f (HtmlEnc $pg.Scope))

        if ($pg.Error) {
            A '</h3>'
            A ("<div class='nested'><span class='badge bad'>Could not read</span> {0}</div></div>" -f (HtmlEnc $pg.Error))
            continue
        }

        $mem = @($pg.Members)
        $dis = @($mem | Where-Object { $_.Enabled -eq $false }).Count
        $pne = @($mem | Where-Object { $_.PwdNeverExpires -eq $true }).Count

        A ("<span class='badge'>{0} member(s)</span>" -f $mem.Count)
        if ($dis -gt 0) { A ("<span class='badge bad'>{0} disabled</span>" -f $dis) }
        if ($pne -gt 0) { A ("<span class='badge warn'>{0} password never expires</span>" -f $pne) }
        A '</h3>'

        if ($mem.Count -eq 0) {
            A '<div class="nested">No members.</div>'
        }
        else {
            A '<table><tr><th>Member</th><th>Account</th><th>Membership</th><th>Account state</th><th>Password last set</th><th>Last logon</th></tr>'
            foreach ($m in ($mem | Sort-Object Name)) {

                $state = ''
                if ($m.Enabled -eq $false)        { $state += '<span class="badge bad">Disabled</span> ' }
                elseif ($m.Enabled -eq $true)     { $state += '<span class="badge ok">Enabled</span> ' }
                if ($m.PwdNeverExpires -eq $true) {
                    if (Test-MfaCovered $m.Sam) { $state += '<span class="badge ok">Password never expires &middot; MFA attested</span>' }
                    else { $state += '<span class="badge warn">Password never expires</span>' }
                }

                $ll = '<td data-s="1000-01-01">never</td>'
                if ($null -ne $m.LastLogon) {
                    $days = [int]((Get-Date) - $m.LastLogon).TotalDays
                    $txt = ('{0:yyyy-MM-dd}' -f $m.LastLogon)
                    if ($days -gt 90) { $txt += (' <span class="badge warn">{0} days ago</span>' -f $days) }
                    $ll = ('<td data-s="{0:yyyy-MM-dd}">{1}</td>' -f $m.LastLogon, $txt)
                }
                $pls = if ($null -ne $m.PwdLastSet) { '<td data-s="{0:yyyy-MM-dd}">{0:yyyy-MM-dd}</td>' -f $m.PwdLastSet } else { '<td data-s="1000-01-01"><span class="badge bad">never</span></td>' }

                $mCsv = (@(
                    (Format-CsvField $pg.Label), (Format-CsvField $m.Name), (Format-CsvField $m.Sam),
                    (Format-CsvField $(if ($m.Direct) { 'Direct' } else { 'Nested' })),
                    (Format-CsvField $(if ($m.Enabled -eq $false) { 'Disabled' } elseif ($m.Enabled -eq $true) { 'Enabled' } else { 'Unknown' })),
                    (Format-CsvField $(if ($m.PwdNeverExpires -eq $true) { 'Yes' } else { 'No' })),
                    (Format-CsvField $(if ($null -ne $m.PwdLastSet) { ('{0:yyyy-MM-dd}' -f $m.PwdLastSet) } else { 'Never' })),
                    (Format-CsvField $(if ($null -ne $m.LastLogon) { ('{0:yyyy-MM-dd}' -f $m.LastLogon) } else { 'Never' }))
                ) -join ',')

                A ("<tr data-csv='{6}'><td>{0}</td><td class='mono'>{1}</td><td>{2}</td><td>{3}</td>{4}{5}</tr>" -f `
                    (HtmlEnc $m.Name), (HtmlEnc $m.Sam),
                    $(if ($m.Direct) { 'Direct' } else { '<span class="badge warn">Nested</span>' }),
                    $state, $pls, $ll, (HtmlEnc $mCsv))
            }
            A '</table>'
        }

        if (@($pg.Nested).Count -gt 0) {
            A ("<div class='nested'><b>Nested groups:</b> {0}</div>" -f (HtmlEnc ((@($pg.Nested)) -join ', ')))
        }
        A '</div>'
    }
    A '</div>'
}
elseif ($SkipPrivilegedGroups) {
    A '<div class="sub">Not collected &ndash; this report was run with -SkipPrivilegedGroups.</div>'
}
else {
    A ("<div class='missing' style='margin-left:0'>NOT CHECKED &ndash; {0}</div>" -f (HtmlEnc $script:AdSkipReason))
}
A '</section>'

# ========================================================== VIEW: GPOS =====
A '<section class="view" id="view-gpos">'
A '<h1>All GPOs</h1>'
A '<div class="toolbar">'
A '<input type="search" id="q" placeholder="Search GPO name, container path, setting name or value...">'
A '<select id="fLink"><option value="all">All GPOs</option><option value="linked">Linked only</option><option value="unlinked">Unlinked only</option></select>'
A '<label><input type="checkbox" id="fSet"> Hide GPOs with no settings</label>'
A '<button id="bExpand" type="button">Expand all</button><button id="bCollapse" type="button">Collapse all</button>'
A '<span class="sub"><b id="shown">0</b> shown</span>'
A '</div>'

A '<div class="stats">'
A ("<div class='stat'><b>{0}</b><span>GPOs</span></div>" -f $records.Count)
A ("<div class='stat'><b>{0}</b><span>Configured settings</span></div>" -f $totalSettings)
A ("<div class='stat'><b>{0}</b><span>Linked</span></div>" -f $linkedCount)
A ("<div class='stat'><b>{0}</b><span>Unlinked</span></div>" -f $unlinkedCount)
A ("<div class='stat'><b>{0}</b><span>Empty (no settings)</span></div>" -f $emptyCount)
A '</div>'

foreach ($r in $records) {

    $g     = $r.Gpo
    $sc    = $r.Scope
    $count = $r.Computer.Count + $r.User.Count
    $isLinked = if ($sc.Links.Count -gt 0) { '1' } else { '0' }
    $searchName = ($g.DisplayName + ' ' + $g.Id.ToString())

    A ("<details class='gpo' id='{0}' data-name='{1}' data-linked='{2}' data-settings='{3}'>" -f `
        $r.Anchor, (HtmlEnc $searchName), $isLinked, $count)

    A '<summary>'
    A ("<span class='gname'>{0}</span>" -f (HtmlEnc $g.DisplayName))
    A ("<span class='badge'>{0} settings</span>" -f $count)
    if ($sc.Links.Count -gt 0) {
        A ("<span class='badge ok'>{0} link(s)</span>" -f $sc.Links.Count)
        if (@($sc.Links | Where-Object { $_.Enforced -eq 'true' }).Count -gt 0) { A "<span class='badge warn'>Enforced</span>" }
        if (@($sc.Links | Where-Object { $_.Enabled  -eq 'false' }).Count -gt 0) { A "<span class='badge warn'>Link disabled</span>" }
    }
    else { A "<span class='badge bad'>Unlinked</span>" }
    if ($sc.Status -ne 'AllSettingsEnabled') { A ("<span class='badge warn'>{0}</span>" -f (HtmlEnc $sc.Status)) }
    if ($sc.WmiFilter) { A ("<span class='badge warn'>WMI: {0}</span>" -f (HtmlEnc $sc.WmiFilter)) }
    if ($r.HtmlFile) {
        A ("<a class='gpmc' href='PerGPO/{0}' target='_blank' onclick='event.stopPropagation()'>full GPMC report &#8599;</a>" -f `
            [uri]::EscapeDataString($r.HtmlFile))
    }
    A '</summary>'

    A '<div class="body">'

    # ---- scope panel: is it actually applying, and to what?
    Add-ScopePanel -Sc $sc

    # ---- settings tree
    foreach ($side in @('Computer', 'User')) {

        $set = @(if ($side -eq 'Computer') { $r.Computer } else { $r.User })
        A ("<details class='side'><summary>{0} Configuration ({1} setting(s))</summary>" -f $side, $set.Count)

        if ($set.Count -eq 0) {
            A '<div class="empty">No settings configured.</div>'
        }
        else {
            $groups = $set | Group-Object -Property Container | Sort-Object Name
            foreach ($grp in $groups) {
                $ck = ($grp.Name + ' ' + (($grp.Group | ForEach-Object { $_.Name }) -join ' '))
                A ("<details class='cont' data-k='{0}'><summary><span class='path'>{1}</span><span class='cnt'>({2})</span></summary>" -f `
                    (HtmlEnc $ck), (HtmlEnc $grp.Name), $grp.Count)
                A '<table class="settings">'
                foreach ($s in ($grp.Group | Sort-Object Name)) {
                    $rk = ($s.Name + ' ' + $s.Value)
                    A ("<tr class='setting' data-k='{0}'><td class='k'>{1}</td><td class='v'>{2}</td></tr>" -f `
                        (HtmlEnc $rk), (HtmlEnc $s.Name), (HtmlEnc $s.Value))
                }
                A '</table></details>'
            }
        }
        A '</details>'
    }

    A '</div></details>'
}
A '</section>'

# ========================================================= VIEW: SCOPE =====
A '<section class="view" id="view-scope">'
A '<h1>Scope index &ndash; GPOs by container</h1>'
A '<div class="sub">Every link in the domain, by scope of management.</div><div style="height:14px"></div>'
A '<div class="appendix"><table><tr><th>Container / SOM path</th><th>GPO</th><th>Link enabled</th><th>Enforced</th><th>Settings</th></tr>'
foreach ($row in ($flatScope | Where-Object { $_.SOMPath -ne '(not linked)' } | Sort-Object SOMPath, GPO)) {
    $rec = $records | Where-Object { $_.Gpo.Id -eq $row.GUID } | Select-Object -First 1
    $cnt = if ($rec) { $rec.Computer.Count + $rec.User.Count } else { '' }
    $link = if ($rec) { ("<a href='#' onclick=""return gotoGpo('{0}')"">{1}</a>" -f $rec.Anchor, (HtmlEnc $row.GPO)) } else { (HtmlEnc $row.GPO) }
    A ("<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td></tr>" -f `
        (HtmlEnc $row.SOMPath), $link, (HtmlEnc $row.LinkEnabled), (HtmlEnc $row.Enforced), $cnt)
}
A '</table></div></section>'

# ====================================================== VIEW: UNLINKED =====
A '<section class="view" id="view-unlinked">'
A '<h1>Unlinked GPOs</h1>'
A '<div class="sub">These GPOs are not linked to any site, domain or OU, so nothing they contain is applying.</div><div style="height:14px"></div>'
if ($unlinked.Count -eq 0) {
    A '<div class="sub">None &ndash; every GPO in this domain is linked somewhere.</div>'
}
else {
    A '<div class="appendix"><table><tr><th>GPO</th><th>Settings</th><th>Modified</th></tr>'
    foreach ($u in $unlinked) {
        A ("<tr><td><a href='#' onclick=""return gotoGpo('{0}')"">{1}</a></td><td>{2}</td><td>{3}</td></tr>" -f `
            $u.Anchor, (HtmlEnc $u.Gpo.DisplayName), ($u.Computer.Count + $u.User.Count), (HtmlEnc $u.Gpo.ModificationTime))
    }
    A '</table></div>'
}
A '</section>'

# ======================================================= VIEWS: CLEANUP =====

function Write-DaysCell {
    <# Returns a full <td> so the numeric sort key can ride along. #>
    param($Days)
    if ($null -eq $Days) { return '<td data-s="-1"><span class="badge">unknown</span></td>' }
    $cls = if ($Days -gt 365) { 'bad' } elseif ($Days -gt 180) { 'warn' } else { '' }
    if ($cls) { return ('<td data-s="{0}"><span class="days"><span class="badge {1}">{0} days</span></span></td>' -f $Days, $cls) }
    return ('<td data-s="{0}"><span class="days">{0} days</span></td>' -f $Days)
}

function Write-WhenCell {
    <# Returns a full <td>; 'never' sorts before every real date. #>
    param($When)
    if ($null -eq $When) { return '<td data-s="1000-01-01"><span class="badge bad">never</span></td>' }
    return ('<td data-s="{0:yyyy-MM-dd}">{0:yyyy-MM-dd}</td>' -f $When)
}

# =================================================== VIEW: USER INVENTORY ==
A '<section class="view" id="view-allusers">'
A '<h1>All user accounts</h1>'
if (-not $userInv.Checked) {
    A ("<div class='missing' style='margin-left:0'>NOT CHECKED &ndash; {0}</div>" -f (HtmlEnc $userInv.Error))
}
else {
    $invRowsAll = @($userInv.Rows)
    $invEn   = @($invRowsAll | Where-Object { $_.Enabled })
    $invDis  = @($invRowsAll | Where-Object { -not $_.Enabled })
    $invPriv = @($invRowsAll | Where-Object { $_.Privileged })
    $invNever = @($invRowsAll | Where-Object { -not $_.LastLogon })
    $invPne  = @($invRowsAll | Where-Object { $_.PwdNever })

    A ("<div class='sub'>Every user account in {0}, as read from the directory on {1}. This is the complete inventory auditors ask for &ndash; the Cleanup views list only the exceptions. The same list is in AllUsers.csv in this folder.</div>" -f `
        (HtmlEnc $Domain), (Get-Date -Format 'yyyy-MM-dd HH:mm'))

    # each tile filters the table below it
    A '<div class="stats">'
    A ("<div class='stat statf on' data-f='all' role='button' tabindex='0'><b>{0}</b><span>User accounts</span></div>" -f $invRowsAll.Count)
    A ("<div class='stat statf' data-f='enabled' role='button' tabindex='0'><b>{0}</b><span>Enabled</span></div>" -f $invEn.Count)
    A ("<div class='stat statf' data-f='disabled' role='button' tabindex='0'><b>{0}</b><span>Disabled</span></div>" -f $invDis.Count)
    A ("<div class='stat statf' data-f='priv' role='button' tabindex='0'><b>{0}</b><span>Privileged</span></div>" -f $invPriv.Count)
    A ("<div class='stat statf' data-f='never' role='button' tabindex='0'><b>{0}</b><span>Never signed in</span></div>" -f $invNever.Count)
    A ("<div class='stat statf' data-f='pne' role='button' tabindex='0'><b>{0}</b><span>Password never expires</span></div>" -f $invPne.Count)
    A '</div>'
    A '<div class="sub" style="margin-top:-6px">Click any box to filter the list. Click <b>User accounts</b> to clear it.</div>'

    A '<div class="tblbar">'
    A '<input type="search" id="qInv" placeholder="Filter by account, name, OU or description...">'
    A '<select id="fInv"><option value="all">All accounts</option><option value="enabled">Enabled only</option><option value="disabled">Disabled only</option><option value="priv">Privileged only</option><option value="never">Never signed in</option><option value="pne">Password never expires</option></select>'
    A ("<span class='sub'><b id='cnt-inv'>{0}</b> shown</span>" -f $invRowsAll.Count)
    A ("<button type='button' id='bInvCsv' class='noprint' data-file='AllUsers-{0}-{1}.csv'>Export this view to CSV</button>" -f `
        ($Domain -replace '[^\w\.\-]', '_'), (Get-Date -Format 'yyyyMMdd'))
    A '<button type="button" class="btnPrint noprint">Print this view</button></div>'

    A '<table class="tbl" id="tbl-inv"><tr><th>Account</th><th>Name</th><th>State</th><th>Privileged</th><th>Last logon</th><th>Idle</th><th>Password last set</th><th>Password age</th><th>Expires</th><th>Created</th><th>OU</th><th>Description</th></tr>'
    foreach ($r in $invRowsAll) {
        $k = (@($r.Sam, $r.Name, $r.OU, $r.Description, $r.Privileged) -join ' ')
        $state = if (-not $r.EnabledKnown) { '<span class="mut">Unknown</span>' }
                 elseif ($r.Enabled) { 'Enabled' }
                 else { '<span class="badge">Disabled</span>' }
        $nameCell = (HtmlEnc $r.Name)
        if ($r.PwdNever) { $nameCell += ' <span class="badge warn">Password never expires</span>' }
        if ($r.DenyAllHours) { $nameCell += ' <span class="badge bad" title="Logon hours deny every hour: the domain controller refuses every sign-in by this account, interactive or otherwise">Can never sign in</span>' }
        if ($r.Spns -gt 0) { $nameCell += (' <span class="badge">SPN &times;{0}</span>' -f $r.Spns) }
        $samLow = "$($r.Sam)".ToLower()
        if ($script:TrustAccounts.ContainsKey($samLow)) {
            # not a person: the account a trust uses, named after the domain that trusts this one
            $nameCell += (' <span class="badge bad">Trust account for {0}</span>' -f (HtmlEnc $script:TrustAccounts[$samLow]))
        }
        elseif ($samLow.EndsWith('$')) {
            $nameCell += ' <span class="badge warn">Trust or machine-style account</span>'
        }
        A ("<tr class='invrow' data-k='{0}' data-en='{1}' data-priv='{2}' data-never='{3}' data-pne='{4}'><td class='mono'>{5}</td><td>{6}</td><td>{7}</td><td data-s='{8}'>{9}</td>{10}{11}{12}<td class='days' data-s='{13}'>{14}</td>{15}{16}<td class='mono'>{17}</td><td>{18}</td></tr>" -f `
            (HtmlEnc $k), `
            $(if ($r.Enabled) { '1' } else { '0' }), `
            $(if ($r.Privileged) { '1' } else { '0' }), `
            $(if ($r.LastLogon) { '0' } else { '1' }), `
            $(if ($r.PwdNever) { '1' } else { '0' }), `
            (HtmlEnc $r.Sam), $nameCell, $state, `
            (HtmlEnc $r.Privileged), (Get-PrivCell $r.Sam), `
            (Write-WhenCell $r.LastLogon), (Write-DaysCell $r.DaysIdle), (Write-WhenCell $r.PwdLastSet), `
            $(if ($null -ne $r.PwdAgeDays) { $r.PwdAgeDays } else { 999999 }), `
            $(if ($null -ne $r.PwdAgeDays) { ('{0} d' -f $r.PwdAgeDays) } else { '&ndash;' }), `
            (Write-WhenCell $r.Expires), (Write-WhenCell $r.Created), `
            (HtmlEnc $r.OU), (HtmlEnc $r.Description))
    }
    A '</table>'
}
A '</section>'

# ================================================ VIEW: ALL COMPUTERS ======
A '<section class="view" id="view-allcomputers">'
A '<h1>All computer accounts</h1>'
if (-not $compInv.Checked) {
    A ("<div class='missing' style='margin-left:0'>NOT CHECKED &ndash; {0}</div>" -f (HtmlEnc $compInv.Error))
}
else {
    $ciAll   = @($compInv.Rows)
    $ciEn    = @($ciAll | Where-Object { $_.Enabled })
    $ciDis   = @($ciAll | Where-Object { -not $_.Enabled })
    $ciSrv   = @($ciAll | Where-Object { $_.IsServer })
    $ciWks   = @($ciAll | Where-Object { -not $_.IsServer })
    $ciDc    = @($ciAll | Where-Object { $_.IsDc })
    $ciNever = @($ciAll | Where-Object { -not $_.LastLogon })
    $ciDup   = @($ciAll | Where-Object { $_.InOther })

    A ("<div class='sub'>Every computer account in {0}, as read from the directory on {1}: workstations, servers and domain controllers. This is the list that answers which machines are joined to this domain. The Cleanup view lists only the ones that have stopped checking in. The same list is in AllComputers.csv in this folder.</div>" -f `
        (HtmlEnc $Domain), (Get-Date -Format 'yyyy-MM-dd HH:mm'))

    A '<div class="stats">'
    A '<div class="sub noprint" style="flex-basis:100%;margin:0 0 -4px">Click a tile to filter the list below.</div>'
    $ciTiles = @(
        @{ N = $ciAll.Count;   L = 'Computer accounts';  A = '';      V = '';  O = $true },
        @{ N = $ciEn.Count;    L = 'Enabled';            A = 'en';    V = '1'; O = $false },
        @{ N = $ciDis.Count;   L = 'Disabled';           A = 'en';    V = '0'; O = $false },
        @{ N = $ciWks.Count;   L = 'Workstations';       A = 'srv';   V = '0'; O = $false },
        @{ N = $ciSrv.Count;   L = 'Servers';            A = 'srv';   V = '1'; O = $false },
        @{ N = $ciDc.Count;    L = 'Domain controllers'; A = 'dc';    V = '1'; O = $false },
        @{ N = $ciNever.Count; L = 'Never checked in';   A = 'never'; V = '1'; O = $false }
    )
    if (@($domCompare | Where-Object { $_.Ok }).Count -gt 0) {
        $ciTiles += @{ N = $ciDup.Count; L = 'Also in another domain'; A = 'dup'; V = '1'; O = $false }
    }
    foreach ($t in $ciTiles) {
        A ("<div class='stat statt{5}' data-target='#tbl-comp' data-attr='{2}' data-val='{3}' role='button' tabindex='0'><b>{0}</b><span>{1}</span></div>" -f `
            $t['N'], $t['L'], $t['A'], $t['V'], '', $(if ($t['O']) { ' on' } else { '' }))
    }
    A '</div>'

    A '<div class="tblbar"><input class="tblq" type="search" data-target="#tbl-comp" data-count="cnt-comp" placeholder="Filter by name, operating system, OU or description...">'
    A ("<span class='sub'><b id='cnt-comp'>{0}</b> shown</span>" -f $ciAll.Count)
    A ("<button type='button' class='btnCsv noprint' data-table='tbl-comp' data-file='AllComputers-{0}-{1}.csv'>Export this view to CSV</button>" -f `
        ($Domain -replace '[^\w\.\-]', '_'), (Get-Date -Format 'yyyyMMdd'))
    A '<button type="button" class="btnPrint noprint">Print this view</button></div>'

    if ($ciAll.Count -eq 0) { A '<div class="sub">No computer accounts were returned.</div>' }
    else {
        A '<table class="tbl" id="tbl-comp"><tr><th>Computer</th><th>Operating system</th><th>Role</th><th>State</th><th>Last check-in</th><th>Idle</th><th>Machine password set</th><th>Created</th><th>OU</th><th>Description</th></tr>'
        foreach ($r in $ciAll) {
            $k = (@($r.Name, $r.DnsName, $r.OS, $r.OU, $r.Description, $r.InOther) -join ' ')
            $role = if ($r.IsDc) { 'Domain controller' } elseif ($r.IsServer) { 'Server' } else { 'Workstation' }
            $nameCell = (HtmlEnc $r.Name)
            if ($r.DnsName) { $nameCell += ("<div class='mut' style='font-size:11px'>{0}</div>" -f (HtmlEnc $r.DnsName)) }
            if ($r.InOther) { $nameCell += (" <span class='badge bad'>Also in {0}</span>" -f (HtmlEnc $r.InOther)) }
            A ("<tr class='row' data-k='{0}' data-en='{1}' data-srv='{2}' data-dc='{3}' data-never='{4}' data-dup='{5}'><td>{6}</td><td>{7}</td><td>{8}</td><td>{9}</td>{10}{11}{12}{13}<td class='mono'>{14}</td><td>{15}</td></tr>" -f `
                (HtmlEnc $k),
                $(if ($r.Enabled)   { '1' } else { '0' }),
                $(if ($r.IsServer)  { '1' } else { '0' }),
                $(if ($r.IsDc)      { '1' } else { '0' }),
                $(if ($r.LastLogon) { '0' } else { '1' }),
                $(if ($r.InOther)   { '1' } else { '0' }),
                $nameCell, (HtmlEnc $r.OS), $role,
                $(if ($r.Enabled) { '<span class="badge ok">Enabled</span>' } else { '<span class="badge bad">Disabled</span>' }),
                (Write-WhenCell $r.LastLogon), (Write-DaysCell $r.DaysIdle), (Write-WhenCell $r.PwdLastSet), (Write-WhenCell $r.Created),
                (HtmlEnc $r.OU), (HtmlEnc $r.Description))
        }
        A '</table>'
    }
}
A '</section>'

if (-not $SkipCleanup) {

    # ---------------------------------------------------- disabled users ---
    A '<section class="view" id="view-cl-disabled">'
    A '<h1>Disabled users</h1>'
    if (-not $cleanup.Checked) { A ("<div class='missing' style='margin-left:0'>NOT CHECKED &ndash; {0}</div></section>" -f (HtmlEnc $script:AdSkipReason)) }
    else {
    A ("<div class='sub'>{0} of {1} user accounts in the domain are disabled. Disabled accounts still hold group memberships and permissions until they are removed.</div>" -f `
        $cleanup.Disabled.Count, $cleanup.TotalUsers)

    if ($cleanup.Disabled.Count -gt 0) {
        if ($cleanup.DisabledVerified) {
            A ("<div class='verified'>Verified: every one of the {0} accounts listed below returned Enabled = False from Active Directory. No enabled account appears on this page.</div>" -f $cleanup.Disabled.Count)
        }
        else {
            A '<div class="missing" style="margin-left:0">Validation failed &ndash; at least one account on this list did not report Enabled = False. See the console output from this run.</div>'
        }
        if ($cleanup.UnknownEnabled -gt 0) {
            A ("<div class='note' style='margin-left:0'>{0} account(s) did not return an Enabled value and were treated as ENABLED, so they are not listed here.</div>" -f $cleanup.UnknownEnabled)
        }
        A '<div class="sub" style="margin-top:8px">Built-in accounts such as Guest, DefaultAccount and krbtgt are disabled by design and are expected to appear here.</div>'
    }
    A '<div class="tblbar"><input class="tblq" type="search" data-target="#tbl-disabled" data-count="cnt-disabled" placeholder="Filter by name, account, OU or description...">'
    A '<label style="color:var(--mut);display:flex;gap:6px;align-items:center;cursor:pointer"><input type="checkbox" class="tblf" data-filter-target="#tbl-disabled" data-attr="priv" data-val="1"> Privileged only</label>'
    A ("<span class='sub'><b id='cnt-disabled'>{0}</b> shown</span>" -f $cleanup.Disabled.Count)
    A ("<button type='button' class='btnCsv noprint' data-table='tbl-disabled' data-file='DisabledUsers-{0}-{1}.csv'>Export this view to CSV</button>" -f `
        ($Domain -replace '[^\w\.\-]', '_'), (Get-Date -Format 'yyyyMMdd'))
    A '<button type="button" class="btnPrint noprint">Print this view</button></div>'

    if ($cleanup.Disabled.Count -eq 0) { A '<div class="sub">No disabled user accounts.</div>' }
    else {
        $disRows = @($cleanup.Disabled | Sort-Object @{ e = { -not (Test-Privileged $_.Sam) } }, Name)
        $disPriv = @($disRows | Where-Object { Test-Privileged $_.Sam }).Count
        if ($disPriv -gt 0) {
            A ("<div class='missing' style='margin-left:0;margin-bottom:12px'>{0} disabled account(s) are still members of a privileged group. Disabling an account does not remove its group memberships.</div>" -f $disPriv)
        }
        A '<table class="tbl" id="tbl-disabled"><tr><th>Name</th><th>Account</th><th>Account state</th><th>Privileged</th><th>Last logon</th><th>Idle</th><th>Password last set</th><th>OU</th><th>Description</th></tr>'
        foreach ($d in $disRows) {
            $k = (@($d.Name, $d.Sam, $d.OU, $d.Description, (Get-PrivCell $d.Sam)) -join ' ')
            $state = if ($d.Enabled -eq $false) { '<span class="badge bad">Disabled</span>' } else { '<span class="badge warn">NOT DISABLED</span>' }
            A ("<tr class='row' data-k='{0}' data-priv='{11}'><td>{1}</td><td class='mono'>{2}</td><td>{3}</td><td data-s='{4}'>{5}</td>{6}{7}{8}<td class='mono'>{9}</td><td>{10}</td></tr>" -f `
                (HtmlEnc $k), (HtmlEnc $d.Name), (HtmlEnc $d.Sam), $state,
                (HtmlEnc ((@($script:PrivMap["$($d.Sam)".ToLower()]) -join ' '))), (Get-PrivCell $d.Sam),
                (Write-WhenCell $d.LastLogon), (Write-DaysCell $d.DaysIdle),
                (Write-WhenCell $d.PwdLastSet), (HtmlEnc $d.OU), (HtmlEnc $d.Description),
                $(if (Test-Privileged $d.Sam) { '1' } else { '0' }))
        }
        A '</table>'
    }
    }
    A '</section>'

    # ------------------------------------------------------- stale users ---
    A '<section class="view" id="view-cl-users">'
    A ("<h1>Stale users &ndash; no logon in {0}+ days</h1>" -f $StaleUserDays)
    if (-not $cleanup.Checked) { A ("<div class='missing' style='margin-left:0'>NOT CHECKED &ndash; {0}</div></section>" -f (HtmlEnc $script:AdSkipReason)) }
    else {
    A ("<div class='sub'>{0} enabled user accounts (out of {1} users in the domain) have not logged on in {2} days. Accounts that never logged on appear once they are older than the same threshold, so new hires are not flagged. Last logon comes from lastLogonTimestamp, which replicates with up to a 14-day lag &ndash; treat the day count as approximate.</div>" -f `
        $cleanup.StaleUsers.Count, $cleanup.TotalUsers, $StaleUserDays)
    A '<div class="tblbar"><input class="tblq" type="search" data-target="#tbl-users" data-count="cnt-users" placeholder="Filter by name, account, OU or description...">'
    A '<label style="color:var(--mut);display:flex;gap:6px;align-items:center;cursor:pointer"><input type="checkbox" class="tblf" data-filter-target="#tbl-users" data-attr="priv" data-val="1"> Privileged only</label>'
    A ("<span class='sub'><b id='cnt-users'>{0}</b> shown</span>" -f $cleanup.StaleUsers.Count)
    A ("<button type='button' class='btnCsv noprint' data-table='tbl-users' data-file='StaleUsers-{0}-{1}.csv'>Export this view to CSV</button>" -f `
        ($Domain -replace '[^\w\.\-]', '_'), (Get-Date -Format 'yyyyMMdd'))
    A '<button type="button" class="btnPrint noprint">Print this view</button></div>'

    if ($cleanup.StaleUsers.Count -eq 0) { A '<div class="sub">No stale enabled user accounts.</div>' }
    else {
        $staleRows = @($cleanup.StaleUsers | Sort-Object @{ e = { -not (Test-Privileged $_.Sam) } }, @{ e = { $_.DaysIdle }; Descending = $true })
        $stalePriv = @($staleRows | Where-Object { Test-Privileged $_.Sam }).Count
        if ($stalePriv -gt 0) {
            A ("<div class='missing' style='margin-left:0;margin-bottom:12px'>{0} of these idle accounts hold privileged group membership. An unused admin account is a standing credential nobody is watching.</div>" -f $stalePriv)
        }
        A '<table class="tbl" id="tbl-users"><tr><th>Name</th><th>Account</th><th>Privileged</th><th>Last logon</th><th>Idle</th><th>Password last set</th><th>Created</th><th>OU</th></tr>'
        foreach ($d in $staleRows) {
            $k = (@($d.Name, $d.Sam, $d.OU, $d.Description, (Get-PrivCell $d.Sam)) -join ' ')
            $nm = (HtmlEnc $d.Name)
            if ($d.PwdNever) { $nm += ' <span class="badge warn">Password never expires</span>' }
            A ("<tr class='row' data-k='{0}' data-priv='{10}'><td>{1}</td><td class='mono'>{2}</td><td data-s='{3}'>{4}</td>{5}{6}{7}{8}<td class='mono'>{9}</td></tr>" -f `
                (HtmlEnc $k), $nm, (HtmlEnc $d.Sam),
                (HtmlEnc ((@($script:PrivMap["$($d.Sam)".ToLower()]) -join ' '))), (Get-PrivCell $d.Sam),
                (Write-WhenCell $d.LastLogon), (Write-DaysCell $d.DaysIdle),
                (Write-WhenCell $d.PwdLastSet), (Write-WhenCell $d.Created), (HtmlEnc $d.OU),
                $(if (Test-Privileged $d.Sam) { '1' } else { '0' }))
        }
        A '</table>'
    }
    }
    A '</section>'

    # --------------------------------------------------- stale computers ---
    A '<section class="view" id="view-cl-computers">'
    A ("<h1>Stale computers &ndash; no check-in in {0}+ days</h1>" -f $StaleComputerDays)
    if (-not $cleanup.Checked) { A ("<div class='missing' style='margin-left:0'>NOT CHECKED &ndash; {0}</div></section>" -f (HtmlEnc $script:AdSkipReason)) }
    else {
    A ("<div class='sub'>{0} of {1} computer accounts have not checked in for {2} days. A healthy domain member resets its machine password every 30 days, so a stale password date is the stronger signal that the object is abandoned.</div>" -f `
        $cleanup.StaleComputers.Count, $cleanup.TotalComputers, $StaleComputerDays)
    A '<div class="tblbar"><input class="tblq" type="search" data-target="#tbl-computers" data-count="cnt-computers" placeholder="Filter by name, OS, OU or description...">'
    A ("<span class='sub'><b id='cnt-computers'>{0}</b> shown</span>" -f $cleanup.StaleComputers.Count)
    A ("<button type='button' class='btnCsv noprint' data-table='tbl-computers' data-file='StaleComputers-{0}-{1}.csv'>Export this view to CSV</button>" -f `
        ($Domain -replace '[^\w\.\-]', '_'), (Get-Date -Format 'yyyyMMdd'))
    A '<button type="button" class="btnPrint noprint">Print this view</button></div>'

    if ($cleanup.StaleComputers.Count -eq 0) { A '<div class="sub">No stale computer accounts.</div>' }
    else {
        A '<table class="tbl" id="tbl-computers"><tr><th>Computer</th><th>Operating system</th><th>Last check-in</th><th>Idle</th><th>Machine password set</th><th>State</th><th>OU</th></tr>'
        foreach ($d in $cleanup.StaleComputers) {
            $k = (@($d.Name, $d.OS, $d.OU, $d.Description) -join ' ')
            A ("<tr class='row' data-k='{0}'><td>{1}</td><td>{2}</td>{3}{4}{5}<td>{6}</td><td class='mono'>{7}</td></tr>" -f `
                (HtmlEnc $k), (HtmlEnc $d.Name), (HtmlEnc $d.OS),
                (Write-WhenCell $d.LastLogon), (Write-DaysCell $d.DaysIdle), (Write-WhenCell $d.PwdLastSet),
                $(if ($d.Enabled) { '<span class="badge ok">Enabled</span>' } else { '<span class="badge bad">Disabled</span>' }),
                (HtmlEnc $d.OU))
        }
        A '</table>'
    }
    }
    A '</section>'
}

$footBrand = if ($script:BrandUrl) {
    ("<a href='{0}' target='_blank' rel='noopener'>{1}</a>" -f (HtmlEnc $script:BrandUrl), (HtmlEnc $script:Brand))
} else { HtmlEnc $script:Brand }
$footExtra = Get-FooterBrandHtml
A ("<footer>{0} &middot; {1} v{2} &middot; {3} &middot; {4} GPOs &middot; {5} settings{6}</footer>" -f `
    $footBrand, (HtmlEnc $script:ScriptName), (HtmlEnc $script:ScriptVersion), `
    (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $records.Count, $totalSettings, `
    $(if ($footExtra) { '<br>' + $footExtra } else { '' }))
A '</main></div>'
A "<script>$js</script></body></html>"

$indexPath = Join-Path $reportDir ('{0}.html' -f $script:ReportName)
[System.IO.File]::WriteAllText($indexPath, $sb.ToString(), (New-Object System.Text.UTF8Encoding($true)))

if (-not $NoCsv) {
    Write-Step 'Writing CSV exports'
    $flatSettings | Export-Csv -Path (Join-Path $reportDir 'GPO-Settings.csv') -NoTypeInformation -Encoding UTF8

    if ($compInv.Checked -and @($compInv.Rows).Count -gt 0) {
        $compCsv = @()
        foreach ($r in @($compInv.Rows)) {
            $compCsv += [pscustomobject]@{
                Computer           = $r.Name
                DnsName            = $r.DnsName
                OperatingSystem    = $r.OS
                Role               = $(if ($r.IsDc) { 'Domain controller' } elseif ($r.IsServer) { 'Server' } else { 'Workstation' })
                Enabled            = $r.Enabled
                LastCheckIn        = $r.LastLogon
                DaysIdle           = $r.DaysIdle
                MachinePasswordSet = $r.PwdLastSet
                Created            = $r.Created
                OU                 = $r.OU
                Description        = $r.Description
                AlsoInDomain       = $r.InOther
            }
        }
        $compCsv | Export-Csv -Path (Join-Path $reportDir 'AllComputers.csv') -NoTypeInformation -Encoding UTF8
    }

    if (@($domStruct.Trusts).Count -gt 0) {
        $trustCsv = @()
        foreach ($t in @($domStruct.Trusts)) {
            $trustCsv += [pscustomobject]@{
                OtherDomain   = $t.Partner
                NetBiosName   = $t.Flat
                Direction     = $t.Direction
                Meaning       = $t.Meaning
                Type          = $t.Kind
                Transitive    = $t.Transitive
                SidFiltering  = $t.SidFilter
                SignInScope   = $t.Auth
                TrustAccount  = $t.TrustAccount
                Created       = $t.Created
                Changed       = $t.Changed
                RawAttributes = $t.Attributes
            }
        }
        $trustCsv | Export-Csv -Path (Join-Path $reportDir 'Trusts.csv') -NoTypeInformation -Encoding UTF8
    }

    $xdUsers = @()
    $xdComps = @()
    foreach ($dc in @($domCompare)) {
        foreach ($u in @($dc.DupUsers)) {
            $xdUsers += [pscustomobject]@{
                OtherDomain = $dc.Domain; Account = $u.Sam; NameHere = $u.NameHere; EnabledHere = $u.EnabledHere
                PrivilegedHere = $u.Privileged; NameThere = $u.NameThere; EnabledThere = $u.EnabledThere; Source = $dc.Source
            }
        }
        foreach ($c in @($dc.DupComputers)) {
            $xdComps += [pscustomobject]@{
                OtherDomain = $dc.Domain; Computer = $c.Name; OSHere = $c.OSHere; EnabledHere = $c.EnabledHere; LastCheckInHere = $c.LastHere
                OSThere = $c.OSThere; EnabledThere = $c.EnabledThere; LastCheckInThere = $c.LastThere; ReallyJoinedTo = $c.LiveIn; Source = $dc.Source
            }
        }
    }
    if ($xdUsers.Count -gt 0) { $xdUsers | Export-Csv -Path (Join-Path $reportDir 'CrossDomain-Accounts.csv')  -NoTypeInformation -Encoding UTF8 }
    if ($xdComps.Count -gt 0) { $xdComps | Export-Csv -Path (Join-Path $reportDir 'CrossDomain-Computers.csv') -NoTypeInformation -Encoding UTF8 }

    if (@($otherDomains.Rows).Count -gt 0) {
        $odCsv = @()
        foreach ($o in @($otherDomains.Rows)) {
            $odCsv += [pscustomobject]@{ Name = $o.Name; Evidence = (@($o.Evidence) -join ' | '); AnswersAsAdDomain = $o.Live; DomainControllers = $o.Dcs }
        }
        $odCsv | Export-Csv -Path (Join-Path $reportDir 'OtherDomain-Indicators.csv') -NoTypeInformation -Encoding UTF8
    }

    if (@($entraRows).Count -gt 0) {
        $enCsv = @()
        foreach ($er in @($entraRows)) { $enCsv += [pscustomobject]@{ Question = $er.Question; Answer = $er.Answer; Evidence = $er.Evidence } }
        $enCsv | Export-Csv -Path (Join-Path $reportDir 'EntraIntune.csv') -NoTypeInformation -Encoding UTF8
    }

    if (@($msAffected.Rows).Count -gt 0) {
        $afCsv = @()
        foreach ($r in @($msAffected.Rows)) {
            $afCsv += [pscustomobject]@{ Name = $r.Name; Account = $r.Sam; Type = $r.Kind; RemovableStorage = $r.Effect
                Why = $r.Why; Enabled = $r.Enabled; OU = $r.OU }
        }
        $afCsv | Export-Csv -Path (Join-Path $reportDir 'MassStorage-Affected.csv') -NoTypeInformation -Encoding UTF8
    }

    if (@($msReview.Rows).Count -gt 0) {
        $msReview.Rows |
            Select-Object @{ n = 'AppliesTo'; e = { $_.Target } }, Type, Effect, Why,
                @{ n = 'GPO'; e = { $_.Gpo } },
                @{ n = 'GpoApplying'; e = { if ($_.InForce) { 'Yes' } else { 'No' } } },
                Settings |
            Export-Csv -Path (Join-Path $reportDir 'MassStorage.csv') -NoTypeInformation -Encoding UTF8
    }
    $flatScope    | Export-Csv -Path (Join-Path $reportDir 'GPO-Scope.csv')    -NoTypeInformation -Encoding UTF8

    if ($cleanup.Disabled.Count -gt 0) {
        $cleanup.Disabled | Select-Object Name, Sam, OU,
            @{ n = 'PrivilegedGroups'; e = { (@($script:PrivMap["$($_.Sam)".ToLower()]) -join '; ') } },
            LastLogon, DaysIdle, PwdLastSet, Description |
            Export-Csv -Path (Join-Path $reportDir 'Cleanup-DisabledUsers.csv') -NoTypeInformation -Encoding UTF8
    }
    if ($cleanup.StaleUsers.Count -gt 0) {
        $cleanup.StaleUsers | Select-Object Name, Sam, OU,
            @{ n = 'PrivilegedGroups'; e = { (@($script:PrivMap["$($_.Sam)".ToLower()]) -join '; ') } },
            LastLogon, DaysIdle, PwdLastSet, PwdNever, Created, Description |
            Export-Csv -Path (Join-Path $reportDir 'Cleanup-StaleUsers.csv') -NoTypeInformation -Encoding UTF8
    }
    if ($null -ne $logonScan -and $logonScan.Rows.Count -gt 0) {
        $logonScan.Rows | Select-Object Name, Sam, Enabled, OU, HourRestricted, NeverAllowed, AllowedHours,
            @{ n = 'Schedule'; e = { ($_.Summary -replace '&middot;', '|') } }, Workstations, Expires, LastLogon |
            Export-Csv -Path (Join-Path $reportDir 'LogonRestrictions.csv') -NoTypeInformation -Encoding UTF8
    }
    if ($cleanup.StaleComputers.Count -gt 0) {
        $cleanup.StaleComputers | Select-Object Name, OU, Enabled, OS, LastLogon, DaysIdle, PwdLastSet, Created, Description |
            Export-Csv -Path (Join-Path $reportDir 'Cleanup-StaleComputers.csv') -NoTypeInformation -Encoding UTF8
    }
    if (@($privGroups | Where-Object { -not $_.Error }).Count -gt 0) {
        $pgRows = @()
        foreach ($pg in $privGroups) {
            if ($pg.Error) { continue }
            foreach ($m in @($pg.Members)) {
                $pgRows += [pscustomobject]@{
                    Group = $pg.Label; Member = $m.Name; Account = $m.Sam
                    Membership = $(if ($m.Direct) { 'Direct' } else { 'Nested' })
                    AccountState = $(if ($m.Enabled -eq $false) { 'Disabled' } elseif ($m.Enabled -eq $true) { 'Enabled' } else { 'Unknown' })
                    PasswordNeverExpires = $(if ($m.PwdNeverExpires -eq $true) { 'Yes' } else { 'No' })
                    PasswordLastSet = $(if ($null -ne $m.PwdLastSet) { ('{0:yyyy-MM-dd}' -f $m.PwdLastSet) } else { 'Never' })
                    LastLogon = $(if ($null -ne $m.LastLogon) { ('{0:yyyy-MM-dd}' -f $m.LastLogon) } else { 'Never' })
                }
            }
        }
        if ($pgRows.Count -gt 0) {
            $pgRows | Export-Csv -Path (Join-Path $reportDir 'PrivilegedGroups.csv') -NoTypeInformation -Encoding UTF8
        }
    }
    if ($userInv.Checked -and @($userInv.Rows).Count -gt 0) {
        $userInv.Rows |
            Select-Object @{ n = 'Account'; e = { $_.Sam } }, Name,
                @{ n = 'AccountState';          e = { $(if (-not $_.EnabledKnown) { 'Unknown' } elseif ($_.Enabled) { 'Enabled' } else { 'Disabled' }) } },
                @{ n = 'PrivilegedGroups';      e = { $_.Privileged } },
                @{ n = 'LastLogon';             e = { $(if ($_.LastLogon) { ([datetime]$_.LastLogon).ToString('yyyy-MM-dd') } else { 'Never' }) } },
                @{ n = 'DaysIdle';              e = { $_.DaysIdle } },
                @{ n = 'PasswordLastSet';       e = { $(if ($_.PwdLastSet) { ([datetime]$_.PwdLastSet).ToString('yyyy-MM-dd') } else { 'Never' }) } },
                @{ n = 'PasswordAgeDays';       e = { $_.PwdAgeDays } },
                @{ n = 'PasswordNeverExpires';  e = { $_.PwdNever } },
                @{ n = 'LogonHoursDenyAll';     e = { $_.DenyAllHours } },
                @{ n = 'AccountExpires';        e = { $(if ($_.Expires) { ([datetime]$_.Expires).ToString('yyyy-MM-dd') } else { '' }) } },
                @{ n = 'Created';               e = { $(if ($_.Created) { ([datetime]$_.Created).ToString('yyyy-MM-dd') } else { '' }) } },
                @{ n = 'ServicePrincipalNames'; e = { $_.Spns } },
                OU, Description |
            Export-Csv -Path (Join-Path $reportDir 'AllUsers.csv') -NoTypeInformation -Encoding UTF8
    }
    if ($baseline.Checked) {
        $baseline.Results |
            Select-Object Id, Area, @{ n = 'Check'; e = { $_.Title } }, @{ n = 'Severity'; e = { $_.Sev } },
                @{ n = 'Status'; e = { Get-BlStatusText $_.Status } },
                @{ n = 'Found'; e = { $_.Current } }, Expected,
                @{ n = 'Items'; e = { (@($_.Objects) -join '; ') } }, Source, Note,
                @{ n = 'NistCsf2'; e = { $_.Csf } }, @{ n = 'CriProfile'; e = { $_.Csf } },
                @{ n = 'NistSp80053'; e = { $_.Sp } }, Ffiec, @{ n = 'CisControlsV8'; e = { $_.Cis } },
                @{ n = 'Recommendation'; e = { $_.Fix } } |
            Export-Csv -Path (Join-Path $reportDir 'Baseline.csv') -NoTypeInformation -Encoding UTF8
        $fwCsv = foreach ($fd in $fwDefs) {
            foreach ($row in @($fwData[$fd.Key])) {
                [pscustomobject]@{
                    Framework = $fd.Title; Reference = $row.Reference; Requirement = $row.Name; Result = $row.Result
                    Score = $(if ($null -ne $row.Score.Score) { $row.Score.Score } else { '' }); Checks = @($row.Checks).Count
                    Pass = $row.Score.Passed; NeedsAttention = $row.Score.Warned; Fail = $row.Score.Failed
                    CheckIds = ((@($row.Checks) | ForEach-Object { '{0} {1}' -f $_.Id, $_.Status }) -join '; ')
                }
            }
        }
        @($fwCsv) | Export-Csv -Path (Join-Path $reportDir 'FrameworkAnalysis.csv') -NoTypeInformation -Encoding UTF8
    }
    if ($svcReview.Checked -and @($svcReview.Accounts).Count -gt 0) {
        $svcReview.Accounts |
            Select-Object @{ n = 'Account'; e = { $_.Sam } }, Name,
                @{ n = 'Type';                  e = { $_.Kind } },
                @{ n = 'InteractiveLogon';      e = { $_.Status } },
                @{ n = 'RestrictedBy';          e = { (@($_.RestrictedBy) -join '; ') } },
                @{ n = 'MeetsStandard';         e = { ('{0} of {1}' -f $_.StdMet, $_.StdTotal) } },
                @{ n = 'StandardGaps';          e = { (@($_.Standard | Where-Object { -not $_.Pass } | ForEach-Object { '{0} ({1})' -f $_.Short, $_.Note }) -join '; ') } },
                @{ n = 'LogOnTo';               e = { (@($_.LogonTo) -join ', ') } },
                @{ n = 'Owner';                 e = { $_.Owner } },
                @{ n = 'WhyFlagged';            e = { (@($_.Evidence) -join '; ') } },
                @{ n = 'ServicePrincipalNames'; e = { (@($_.Spns) -join '; ') } },
                @{ n = 'PrivilegedGroups';      e = { $_.Privileged } },
                @{ n = 'PasswordAgeDays';       e = { $_.PwdAgeDays } },
                Enabled, OU, Description |
            Export-Csv -Path (Join-Path $reportDir 'ServiceAccounts.csv') -NoTypeInformation -Encoding UTF8
    }
}


# ====================================================== COMMITTEE REVIEW ====
# A second, separate deliverable aimed at an IT / IT Steering Committee packet:
# cover sheet, executive summary, what changed since the last review, control
# mapping and open items. The detailed report above is untouched.

if (-not $SkipCommitteeReport) {

    Write-Step 'Building committee review'

    # ---------------------------------------------------------- snapshot ----
    $snapFocus = @{}
    foreach ($fa in $script:FocusAreas) {
        $hits    = @($focus[$fa.Key] | Where-Object { $_.Applying })
        $gpoList = @($hits | Select-Object -ExpandProperty Gpo -Unique | Sort-Object)
        $snapFocus[$fa.Key] = [pscustomobject]@{
            Title      = $fa.Title
            Letter     = $fa.Letter
            Settings   = $hits.Count
            Gpos       = $gpoList
            Configured = ($hits.Count -gt 0)
        }
    }

    $snapPriv = @{}
    foreach ($pg in $privGroups) {
        if ($pg.Error) { continue }
        $snapPriv[$pg.Label] = @(@($pg.Members) | ForEach-Object { $_.Sam } | Sort-Object)
    }

    # Every setting inside a reviewed control area, recorded individually so the
    # next run can say exactly which one changed and what it changed to.
    # at = area key, g = GPO, s = side, c = container, n = setting name, v = value
    $snapSettings = @()
    foreach ($fa in $script:FocusAreas) {
        foreach ($h in @($focus[$fa.Key] | Where-Object { $_.Applying })) {
            $snapSettings += [pscustomobject]@{
                at = $fa.Key
                a  = $fa.Key
                g  = [string]$h.Gpo
                s  = [string]$h.Side
                c  = [string]$h.Container
                n  = [string]$h.Name
                v  = [string]$h.Value
            }
        }
    }

    $snapUsers = @()
    $snapComps = @()
    if (-not $SkipUserDrift -and $cleanup.Checked) {
        $snapUsers = @($cleanup.RosterUsers)
        $snapComps = @($cleanup.RosterComputers)
    }

    $snapshot = [pscustomobject]@{
        Generated      = (Get-Date -Format 'o')
        Domain         = $Domain
        Version        = $script:ScriptVersion
        AdMode         = $script:AdMode
        ReportName     = $script:ReportName
        Gpos           = $records.Count
        Settings       = $totalSettings
        Unlinked       = $unlinked.Count
        DriftDays      = $DriftDays
        Focus          = $snapFocus
        Privileged     = $snapPriv
        FocusSettings  = $snapSettings
        Users          = $snapUsers
        Computers      = $snapComps
        UserDrift      = (-not $SkipUserDrift -and $cleanup.Checked)
        CleanupChecked = $cleanup.Checked
        Disabled       = $cleanup.Disabled.Count
        StaleUsers     = $cleanup.StaleUsers.Count
        StaleComputers = $cleanup.StaleComputers.Count
        LogonChecked   = ($null -ne $logonScan)
        LogonRestricted = $(if ($logonScan) { @($logonScan.Rows).Count } else { 0 })
        BaselineChecked = $baseline.Checked
        BaselineScore   = $(if ($baseline.Checked) { $baseline.Score.Score } else { $null })
        Baseline        = $(if ($baseline.Checked) { @($baseline.Results | ForEach-Object { [pscustomobject]@{ i = $_.Id; s = $_.Status } }) } else { @() })
        Policy         = $herePolicy
        Structure      = [pscustomobject]@{
            Checked    = $domStruct.Checked
            ForestRoot = $domStruct.ForestRoot
            Position   = $domStruct.Position
            Domains    = @(@($domStruct.ForestDomains) | ForEach-Object { [string]$_.Dns })
            Trusts     = @(@($domStruct.Trusts) | ForEach-Object { [pscustomobject]@{ p = [string]$_.Partner; d = [string]$_.Direction; k = [string]$_.Kind } })
        }
    }

    # ------------------------------------ baseline: the state N days ago ----
    # Drift is measured against the state as of $DriftDays ago, NOT against the
    # previous run. Pick the newest snapshot that is at least that old. If none
    # is that old yet, fall back to the oldest available and say so plainly, so
    # the committee is never told a 3-day window is a 30-day window.
    $prev         = $null
    $prevWhen     = $null
    $prevFileUsed = $null
    $driftExact   = $true

    try {
        $cutoff  = (Get-Date).AddDays(-$DriftDays)
        $cands   = @()
        $thisDir = (Resolve-Path -LiteralPath $reportDir).Path

        foreach ($d in @(foreach ($sr in $script:SnapshotRoots) { Get-ChildItem -Path $sr -Directory -Filter 'AD-Report-*' -ErrorAction SilentlyContinue })) {
            if ($d.FullName -eq $thisDir) { continue }
            $f = Join-Path $d.FullName 'ad-snapshot.json'
            if (-not (Test-Path -LiteralPath $f)) { continue }
            try {
                $snap = Get-Content -LiteralPath $f -Raw | ConvertFrom-Json
                if ((Get-Prop $snap 'Domain') -ne $Domain) { continue }
                $gen = Get-Prop $snap 'Generated'
                if (-not $gen) { continue }
                $cands += [pscustomobject]@{ File = $f; When = [datetime]$gen; Snap = $snap }
            }
            catch { }
        }

        if ($cands.Count -gt 0) {
            $old = @($cands | Where-Object { $_.When -le $cutoff } | Sort-Object When -Descending)
            if ($old.Count -gt 0) {
                $pick = $old[0]
            }
            else {
                $pick = @($cands | Sort-Object When)[0]
                $driftExact = $false
            }
            $prev         = $pick.Snap
            $prevWhen     = $pick.When
            $prevFileUsed = $pick.File
        }
    }
    catch { Write-Warn ("Could not read a baseline snapshot: {0}" -f $_.Exception.Message) }

    $driftAgeDays = 0
    if ($prevWhen) { $driftAgeDays = [int][math]::Round(((Get-Date) - $prevWhen).TotalDays) }

    # ------------------------------------------------------- the diff -------
    # Item level. Every row below feeds both the HTML tables and Drift-Changes.csv.

    function New-Diff {
        param([string]$Scope, [string]$Item, [string]$Change, [string]$Was, [string]$Now, [string]$Detail = '')
        [pscustomobject]@{ Scope = $Scope; Item = $Item; Change = $Change; Was = $Was; Now = $Now; Detail = $Detail }
    }

    # Change label -> CSS class. Keeps the colouring consistent across the tables.
    function Get-DriftClass {
        param([string]$Change)
        switch -Regex ($Change) {
            '^(Added|Account created|Joined)'          { return 'Added' }
            '^(Removed|Account deleted)'               { return 'Removed' }
            '^(Disabled)'                              { return 'Removed' }
            '^(Re-enabled)'                            { return 'Added' }
            default                                    { return 'Modified' }
        }
    }

    $areaRows = @()   # one row per control area: changed, or confirmed unchanged
    $setRows  = @()   # setting-level added / removed / modified
    $privRows = @()   # privileged group membership movement
    $userRows = @()   # user account movement
    $compRows = @()   # computer account movement
    $blRows   = @()   # security baseline checks whose result changed
    $blComparable = $false

    # the directional headline list, kept for the summary bullets
    $changes = @()
    function Add-Change { param([string]$Dir, [string]$Text) $script:changes += [pscustomobject]@{ Dir = $Dir; Text = $Text } }

    # was the baseline able to report per-account detail?
    $prevUserDrift = $false
    if ($prev) {
        $pud = Get-Prop $prev 'UserDrift'
        $prevUserDrift = ($null -ne $pud -and [bool]$pud)
    }
    $userDriftOn = ((-not $SkipUserDrift) -and $cleanup.Checked -and $prevUserDrift)

    if ($prev) {

        # ---- control areas: one row each, changed or unchanged -------------
        $prevFocus = Get-Prop $prev 'Focus'
        foreach ($fa in $script:FocusAreas) {
            $nowS = $snapFocus[$fa.Key]
            $wasS = Get-Prop $prevFocus $fa.Key

            $nowTxt = $(if ($nowS.Configured) { ('Configured - {0} setting(s)' -f $nowS.Settings) } else { 'Not configured' })
            $wasTxt = 'Not measured'
            if ($null -ne $wasS) {
                $wasTxt = $(if ($wasS.Configured) { ('Configured - {0} setting(s)' -f $wasS.Settings) } else { 'Not configured' })
            }

            $chg = 'No change'
            if ($null -eq $wasS) { $chg = 'First measurement' }
            elseif ($nowS.Configured -and -not $wasS.Configured) {
                $chg = 'Now configured'
                Add-Change 'Better' ("{0}: now configured by an applying GPO (was not configured)" -f $fa.Title)
            }
            elseif (-not $nowS.Configured -and $wasS.Configured) {
                $chg = 'NO LONGER configured'
                Add-Change 'Worse' ("{0}: NO LONGER configured by any applying GPO" -f $fa.Title)
            }
            elseif ($nowS.Settings -ne $wasS.Settings) { $chg = 'Settings changed' }

            $areaRows += [pscustomobject]@{
                Key = $fa.Key; Letter = $fa.Letter; Title = $fa.Title
                Was = $wasTxt; Now = $nowTxt; Change = $chg
            }
        }

        # ---- setting level -------------------------------------------------
        $prevSet = @(Get-Prop $prev 'FocusSettings')
        $setComparable = ($prevSet.Count -gt 0)

        $nowMap = @{}
        foreach ($o in @($snapSettings)) {
            $k = ('{0}|{1}|{2}|{3}|{4}' -f $o.at, $o.g, $o.s, $o.c, $o.n)
            $nowMap[$k] = $o
        }
        $wasMap = @{}
        foreach ($o in $prevSet) {
            $ka = Get-Prop $o 'at'; if (-not $ka) { $ka = Get-Prop $o 'a' }
            $k = ('{0}|{1}|{2}|{3}|{4}' -f $ka, (Get-Prop $o 'g'), (Get-Prop $o 's'), (Get-Prop $o 'c'), (Get-Prop $o 'n'))
            $wasMap[$k] = [pscustomobject]@{
                at = [string]$ka; g = [string](Get-Prop $o 'g'); s = [string](Get-Prop $o 's')
                c  = [string](Get-Prop $o 'c'); n = [string](Get-Prop $o 'n'); v = [string](Get-Prop $o 'v')
            }
        }

        if ($setComparable) {
            foreach ($k in @($nowMap.Keys | Sort-Object)) {
                $n = $nowMap[$k]
                if (-not $wasMap.ContainsKey($k)) {
                    $setRows += New-Diff $n.at $n.n 'Added' '(not set)' $n.v $n.g
                }
                elseif ("$($wasMap[$k].v)" -ne "$($n.v)") {
                    $setRows += New-Diff $n.at $n.n 'Modified' "$($wasMap[$k].v)" "$($n.v)" $n.g
                }
            }
            foreach ($k in @($wasMap.Keys | Sort-Object)) {
                if (-not $nowMap.ContainsKey($k)) {
                    $w = $wasMap[$k]
                    $setRows += New-Diff $w.at $w.n 'Removed' "$($w.v)" '(not set)' $w.g
                }
            }
        }

        # A control area can keep the same number of settings while the values
        # underneath change, so the area row is corrected from the setting diff.
        if ($setComparable) {
            foreach ($ar in $areaRows) {
                $n = @($setRows | Where-Object { $_.Scope -eq $ar.Key }).Count
                if ($n -eq 0) { continue }
                if ($ar.Change -eq 'No change' -or $ar.Change -eq 'Settings changed') {
                    $ar.Change = ('{0} setting(s) changed' -f $n)
                }
            }
        }


        # ---- privileged group membership -----------------------------------
        $prevPriv = Get-Prop $prev 'Privileged'
        foreach ($lbl in @($snapPriv.Keys | Sort-Object)) {
            $nowM = @($snapPriv[$lbl])
            $wasM = @(Get-Prop $prevPriv $lbl)
            $addedM   = @($nowM | Where-Object { $wasM -notcontains $_ } | Sort-Object)
            $removedM = @($wasM | Where-Object { $nowM -notcontains $_ } | Sort-Object)
            foreach ($m in $addedM)   { $privRows += New-Diff $lbl $m 'Added to group'     'Not a member' 'Member' }
            foreach ($m in $removedM) { $privRows += New-Diff $lbl $m 'Removed from group' 'Member'       'Not a member' }
            if ($addedM.Count   -gt 0) { Add-Change 'Worse'  ("{0}: added {1}" -f $lbl, ($addedM -join ', ')) }
            if ($removedM.Count -gt 0) { Add-Change 'Better' ("{0}: removed {1}" -f $lbl, ($removedM -join ', ')) }
        }

        # ---- user accounts -------------------------------------------------
        if ($userDriftOn) {
            $nowU = @{}
            foreach ($u in @($snapUsers)) { if ($u.s) { $nowU["$($u.s)"] = $u } }
            $wasU = @{}
            foreach ($u in @(Get-Prop $prev 'Users')) {
                $s = Get-Prop $u 's'
                if (-not $s) { continue }
                $wasU["$s"] = [pscustomobject]@{
                    s = [string]$s; n = [string](Get-Prop $u 'n')
                    e = [bool](Get-Prop $u 'e'); p = [bool](Get-Prop $u 'p')
                    x = [string](Get-Prop $u 'x'); o = [string](Get-Prop $u 'o')
                }
            }

            foreach ($k in @($nowU.Keys | Sort-Object)) {
                $n = $nowU[$k]
                if (-not $wasU.ContainsKey($k)) {
                    $userRows += New-Diff 'User' $k 'Account created' '(did not exist)' `
                        $(if ($n.e) { 'Enabled' } else { 'Disabled' }) ([string]$n.n)
                    continue
                }
                $w = $wasU[$k]
                if ([bool]$w.e -ne [bool]$n.e) {
                    $userRows += New-Diff 'User' $k $(if ($n.e) { 'Re-enabled' } else { 'Disabled' }) `
                        $(if ($w.e) { 'Enabled' } else { 'Disabled' }) $(if ($n.e) { 'Enabled' } else { 'Disabled' }) ([string]$n.n)
                }
                if ([bool]$w.p -ne [bool]$n.p) {
                    $userRows += New-Diff 'User' $k 'Password never expires' `
                        $(if ($w.p) { 'Yes' } else { 'No' }) $(if ($n.p) { 'Yes' } else { 'No' }) ([string]$n.n)
                }
                if ("$($w.o)" -ne "$($n.o)") {
                    $userRows += New-Diff 'User' $k 'Moved' "$($w.o)" "$($n.o)" ([string]$n.n)
                }
                if ("$($w.x)" -ne "$($n.x)") {
                    $userRows += New-Diff 'User' $k 'Account expiry changed' `
                        $(if ($w.x) { "$($w.x)" } else { 'None' }) $(if ($n.x) { "$($n.x)" } else { 'None' }) ([string]$n.n)
                }
            }
            foreach ($k in @($wasU.Keys | Sort-Object)) {
                if (-not $nowU.ContainsKey($k)) {
                    $w = $wasU[$k]
                    $userRows += New-Diff 'User' $k 'Account deleted' `
                        $(if ($w.e) { 'Enabled' } else { 'Disabled' }) '(no longer present)' ([string]$w.n)
                }
            }

            # ---- computer accounts ----------------------------------------
            $nowC = @{}
            foreach ($c in @($snapComps)) { if ($c.s) { $nowC["$($c.s)"] = $c } }
            $wasC = @{}
            foreach ($c in @(Get-Prop $prev 'Computers')) {
                $s = Get-Prop $c 's'
                if (-not $s) { continue }
                $wasC["$s"] = [pscustomobject]@{
                    s = [string]$s; n = [string](Get-Prop $c 'n')
                    e = [bool](Get-Prop $c 'e'); o = [string](Get-Prop $c 'o')
                }
            }

            foreach ($k in @($nowC.Keys | Sort-Object)) {
                $n = $nowC[$k]
                if (-not $wasC.ContainsKey($k)) {
                    $compRows += New-Diff 'Computer' $k 'Joined the domain' '(did not exist)' `
                        $(if ($n.e) { 'Enabled' } else { 'Disabled' }) ([string]$n.o)
                    continue
                }
                $w = $wasC[$k]
                if ([bool]$w.e -ne [bool]$n.e) {
                    $compRows += New-Diff 'Computer' $k $(if ($n.e) { 'Re-enabled' } else { 'Disabled' }) `
                        $(if ($w.e) { 'Enabled' } else { 'Disabled' }) $(if ($n.e) { 'Enabled' } else { 'Disabled' }) ([string]$n.o)
                }
                if ("$($w.o)" -ne "$($n.o)") {
                    $compRows += New-Diff 'Computer' $k 'Moved' "$($w.o)" "$($n.o)" ([string]$n.o)
                }
            }
            foreach ($k in @($wasC.Keys | Sort-Object)) {
                if (-not $nowC.ContainsKey($k)) {
                    $w = $wasC[$k]
                    $compRows += New-Diff 'Computer' $k 'Removed from the domain' `
                        $(if ($w.e) { 'Enabled' } else { 'Disabled' }) '(no longer present)' ([string]$w.o)
                }
            }
        }

        # ---- directional headlines on the hygiene counts -------------------
        if ($cleanup.Checked -and (Get-Prop $prev 'CleanupChecked')) {
            foreach ($m in @(
                @{ n = 'Disabled accounts';  now = $cleanup.Disabled.Count;       was = [int](Get-Prop $prev 'Disabled') }
                @{ n = 'Stale users';        now = $cleanup.StaleUsers.Count;     was = [int](Get-Prop $prev 'StaleUsers') }
                @{ n = 'Stale computers';    now = $cleanup.StaleComputers.Count; was = [int](Get-Prop $prev 'StaleComputers') }
            )) {
                if ($m.now -ne $m.was) {
                    $dir = $(if ($m.now -lt $m.was) { 'Better' } else { 'Worse' })
                    Add-Change $dir ("{0}: {1} -> {2}" -f $m.n, $m.was, $m.now)
                }
            }
        }

        # ---- security baseline: checks whose result changed ---------------
        $prevBl = @(Get-Prop $prev 'Baseline' | Where-Object { $null -ne $_ })
        $blComparable = ($baseline.Checked -and $prevBl.Count -gt 0)
        if ($blComparable) {
            $wasBl = @{}
            foreach ($o in $prevBl) {
                $bi = Get-Prop $o 'i'
                if ($bi) { $wasBl["$bi"] = [string](Get-Prop $o 's') }
            }
            $blRank = @{ 'Fail' = 0; 'Warn' = 1; 'Pass' = 2 }
            foreach ($r in @($baseline.Results)) {
                if (-not $wasBl.ContainsKey($r.Id)) { continue }
                $w = $wasBl[$r.Id]
                if ($w -eq $r.Status) { continue }
                $blRows += New-Diff 'Baseline' ('{0} {1}' -f $r.Id, $r.Title) 'Result changed' (Get-BlStatusText $w) (Get-BlStatusText $r.Status) $r.Area
                if ($blRank.ContainsKey($w) -and $blRank.ContainsKey($r.Status)) {
                    $dir = $(if ($blRank[$r.Status] -gt $blRank[$w]) { 'Better' } else { 'Worse' })
                    Add-Change $dir ('Security baseline - {0}: {1} -> {2}' -f $r.Title, (Get-BlStatusText $w), (Get-BlStatusText $r.Status))
                }
            }
            $pScore = Get-Prop $prev 'BaselineScore'
            if ($null -ne $pScore -and $null -ne $baseline.Score.Score -and [int]$pScore -ne $baseline.Score.Score) {
                Add-Change $(if ($baseline.Score.Score -gt [int]$pScore) { 'Better' } else { 'Worse' }) ('Security baseline score: {0}% -> {1}%' -f $pScore, $baseline.Score.Score)
            }
        }

        $prevGpos = [int](Get-Prop $prev 'Gpos')
        $prevSetC = [int](Get-Prop $prev 'Settings')
        $prevUnl  = [int](Get-Prop $prev 'Unlinked')
        if ($records.Count -ne $prevGpos)     { Add-Change 'Neutral' ("GPO count: {0} -> {1}" -f $prevGpos, $records.Count) }
        if ($totalSettings -ne $prevSetC)     { Add-Change 'Neutral' ("Configured settings: {0} -> {1}" -f $prevSetC, $totalSettings) }
        if ($unlinked.Count -ne $prevUnl)     {
            $dir = $(if ($unlinked.Count -lt $prevUnl) { 'Better' } else { 'Neutral' })
            Add-Change $dir ("Unlinked GPOs: {0} -> {1}" -f $prevUnl, $unlinked.Count)
        }
    }

    $allDiffs   = @($setRows) + @($privRows) + @($userRows) + @($compRows) + @($blRows)
    $totalDrift = $allDiffs.Count
    $areaChanged = @($areaRows | Where-Object { $_.Change -ne 'No change' }).Count

    # -------------------------------------------------------- findings ------
    $findings = @()
    function Add-Finding { param([string]$Sev, [string]$Title, [string]$Detail, [string]$Ref, [string]$RecKey = '', $Exhibit = $null)
        $rec = ''
        if ($RecKey -and $script:Recommendations.ContainsKey($RecKey)) { $rec = [string]$script:Recommendations[$RecKey] }
        # a settings-type finding gets its exhibit built from the recommended-settings table
        if ($null -eq $Exhibit -and $RecKey -and $script:RecommendedSettings.ContainsKey($RecKey)) {
            $Exhibit = New-SettingsExhibit -Key $RecKey
        }
        $script:findings += [pscustomobject]@{ Sev = $Sev; Title = $Title; Detail = $Detail; Ref = $Ref; Rec = $rec; Exhibit = $Exhibit; RecKey = $RecKey }
    }

    # ---- exhibits: current vs recommended, or the list of accounts to act on
    $areaOfKey = @{ 'lockout-disabled' = 'lockout'; 'banner-partial' = 'banner' }

    function Get-CurrentSetting {
        <# The value this domain's APPLYING GPOs set for one setting, with the GPO it comes from. #>
        param([string]$Area, [string]$Match)
        if ($Match -eq '^$') { return '' }
        if (-not $focus.ContainsKey($Area)) { return 'Not configured' }
        $hits = @($focus[$Area] | Where-Object { $_.Applying -and (('{0} | {1}' -f $_.Container, $_.Name) -match $Match) })
        if ($hits.Count -eq 0) { return 'Not configured' }
        return ((@($hits | ForEach-Object { '{0}  ({1})' -f $_.Value, $_.Gpo }) | Select-Object -Unique) -join "`n")
    }

    function New-SettingsExhibit {
        param([string]$Key)
        $area = if ($areaOfKey.ContainsKey($Key)) { $areaOfKey[$Key] } else { $Key }
        $rows = @()
        foreach ($rs in @($script:RecommendedSettings[$Key])) {
            $rows += [pscustomobject]@{
                Setting     = $rs.Setting
                Current     = (Get-CurrentSetting -Area $area -Match $rs.Match)
                Recommended = $rs.Recommended
                Path        = $rs.Path
            }
        }
        [pscustomobject]@{ Type = 'settings'; Rows = $rows; Wording = $(if ($area -eq 'banner') { $script:BannerText } else { '' }); Columns = @(); Action = ''; Standard = ($Key -like 'svc-*') }
    }

    function New-ListExhibit {
        <#
          Columns: ordered list of property names. Action: the request for every row.
          A row may also carry Steps - lines added under that row in the ticket only.
          -Standard appends the service account standard to the exhibit and ticket.
        #>
        param([string[]]$Columns, $Rows, [string]$Action, [switch]$Standard)
        [pscustomobject]@{ Type = 'list'; Columns = $Columns; Rows = @($Rows); Action = $Action; Wording = ''; Standard = [bool]$Standard }
    }

    function Format-ExDate { param($D) if ($D) { ([datetime]$D).ToString('yyyy-MM-dd') } else { 'Never' } }
    function Get-PrivGroupsText { param([string]$Sam)
        $k = "$Sam".ToLower()
        if ($script:PrivMap.ContainsKey($k)) { return (@($script:PrivMap[$k]) -join ', ') }
        return ''
    }

    foreach ($fa in $script:FocusAreas) {
        if (-not $snapFocus[$fa.Key].Configured) {
            $sev = if ($fa.Key -eq 'banner' -or $fa.Key -eq 'audit') { 'High' } else { 'Medium' }
            Add-Finding $sev ("{0} is not configured" -f $fa.Title) `
                'No Group Policy Object that is currently applying configures anything in this area.' `
                $script:ControlMap[$fa.Key] $fa.Key
        }
    }

    # banner configured but incomplete
    $bHits  = @($focus['banner'] | Where-Object { $_.Applying })
    if ($bHits.Count -gt 0) {
        $hasT = @($bHits | Where-Object { $_.Name -match 'text|legalnoticetext' }).Count -gt 0
        $hasC = @($bHits | Where-Object { $_.Name -match 'title|caption' }).Count -gt 0
        if (-not ($hasT -and $hasC)) {
            Add-Finding 'High' 'Logon banner is only half configured' `
                'Windows displays no banner unless both the message text and the message title are set.' `
                $script:ControlMap['banner'] 'banner-partial'
        }
    }

    # password policy measured against the two profiles
    $pwdBad = @($pwdStates | Where-Object { -not $_.ExaminerOk })
    if ($pwdBad.Count -gt 0 -and @($pwdStates).Count -gt 0) {
        $pwdNistMet = @($pwdBad | Where-Object { $_.NistOk })
        $sev = if (@($pwdBad | Where-Object { -not $_.LengthOk }).Count -gt 0) { 'High' } else { 'Medium' }
        $detail = ("{0} of {1} password policies in this domain do not meet the examiner profile of {2} characters and a maximum age of {3} days or less: {4}." -f `
            $pwdBad.Count, @($pwdStates).Count, $script:PwdMinLength, $script:PwdExaminerMaxAge,
            ((@($pwdBad | ForEach-Object { '{0} ({1}, {2})' -f $_.Scope, $_.LengthText, $_.AgeText }) -join '; ')))
        if ($pwdNistMet.Count -gt 0) {
            $detail += (" {0} of them already meet the NIST profile instead, because passwords do not expire." -f $pwdNistMet.Count)
        }
        Add-Finding $sev 'Password policy does not meet the examiner profile' $detail `
            $script:ControlMap['pwd'] 'pwd-profile' `
            (New-ListExhibit -Columns @('Policy', 'Applies to', 'Minimum length', 'Maximum age', 'Requested action') -Rows @(
                $pwdBad | ForEach-Object { [pscustomobject]@{
                    'Policy' = $_.Scope; 'Applies to' = $_.AppliesTo
                    'Minimum length' = $_.LengthText; 'Maximum age' = $_.AgeText
                    'Requested action' = ('Set minimum length to {0} characters, and maximum age to {1} days (examiner profile) or 0 / never (NIST profile)' -f `
                        $script:PwdMinLength, $script:PwdExaminerMaxAge) } }) `
                -Action ('Bring each policy to {0} characters, then choose one expiry profile for the whole institution: a maximum age of {1} days or less, or no expiry at all with breached-password screening and multi-factor authentication in place.' -f `
                    $script:PwdMinLength, $script:PwdExaminerMaxAge))
    }

    # lockout disabled outright
    # one finding, naming every GPO that does it - not one per GPO
    $lockZero = @($focus['lockout'] | Where-Object { $_.Applying -and $_.Name -eq 'LockoutBadCount' -and $_.Value -like '0 -*' } |
                    Select-Object -ExpandProperty Gpo -Unique | Sort-Object)
    if ($lockZero.Count -gt 0) {
        Add-Finding 'High' 'Account lockout is disabled' `
            ("{0} set{1} the lockout threshold to 0, so accounts never lock out after failed attempts." -f `
                ($lockZero -join ' and '), $(if ($lockZero.Count -eq 1) { 's' } else { '' })) `
            $script:ControlMap['lockout'] 'lockout-disabled'
    }

    if ($cleanup.Checked) {
        $disPriv   = @($cleanup.Disabled   | Where-Object { Test-Privileged $_.Sam })
        $stalePriv = @($cleanup.StaleUsers | Where-Object { Test-Privileged $_.Sam })
        if ($disPriv.Count -gt 0) {
            Add-Finding 'High' ("{0} disabled account(s) remain in privileged groups" -f $disPriv.Count) `
                ("Disabling an account does not remove its group memberships: {0}" -f ((($disPriv | ForEach-Object { $_.Sam }) -join ', '))) `
                $script:ControlMap['privileged'] 'priv-disabled' `
                (New-ListExhibit -Columns @('Account', 'Name', 'Privileged groups', 'Last logon', 'Requested action') -Rows @(
                    $disPriv | ForEach-Object { [pscustomobject]@{ 'Account' = $_.Sam; 'Name' = $_.Name
                        'Privileged groups' = (Get-PrivGroupsText $_.Sam); 'Last logon' = (Format-ExDate $_.LastLogon)
                        'Requested action' = ('Remove from ' + (Get-PrivGroupsText $_.Sam)) } }) `
                    -Action 'Remove each account from the privileged groups listed. The accounts are already disabled - leave them disabled.')
        }
        if ($stalePriv.Count -gt 0) {
            Add-Finding 'High' ("{0} privileged account(s) have not been used in {1}+ days" -f $stalePriv.Count, $StaleUserDays) `
                ("Unused administrative credentials: {0}" -f ((($stalePriv | ForEach-Object { $_.Sam }) -join ', '))) `
                $script:ControlMap['privileged'] 'priv-stale' `
                (New-ListExhibit -Columns @('Account', 'Name', 'Privileged groups', 'Last logon', 'Idle days', 'Requested action') -Rows @(
                    $stalePriv | ForEach-Object { [pscustomobject]@{ 'Account' = $_.Sam; 'Name' = $_.Name
                        'Privileged groups' = (Get-PrivGroupsText $_.Sam); 'Last logon' = (Format-ExDate $_.LastLogon)
                        'Idle days' = $_.DaysIdle; 'Requested action' = 'Confirm business need with owner; disable if not required' } }) `
                    -Action 'Confirm with each account owner whether the privileged access is still required. Disable the account, or remove it from the privileged groups, where it is not.')
        }
        if ($cleanup.StaleUsers.Count -gt 0) {
            Add-Finding 'Medium' ("{0} enabled user account(s) unused for {1}+ days" -f $cleanup.StaleUsers.Count, $StaleUserDays) `
                'Dormant enabled accounts expand the attack surface and should be reviewed for disablement.' `
                $script:ControlMap['stale'] 'stale-users' `
                (New-ListExhibit -Columns @('Account', 'Name', 'OU', 'Last logon', 'Idle days', 'Requested action') -Rows @(
                    $cleanup.StaleUsers | ForEach-Object { [pscustomobject]@{ 'Account' = $_.Sam; 'Name' = $_.Name; 'OU' = $_.OU
                        'Last logon' = (Format-ExDate $_.LastLogon); 'Idle days' = $_.DaysIdle
                        'Requested action' = 'Confirm with manager; disable if no longer needed' } }) `
                    -Action 'Confirm each account with the user''s manager or the account owner. Disable accounts that are no longer needed, per the deprovisioning procedure.')
        }
        if ($cleanup.StaleComputers.Count -gt 0) {
            Add-Finding 'Low' ("{0} computer account(s) have not checked in for {1}+ days" -f $cleanup.StaleComputers.Count, $StaleComputerDays) `
                'Stale computer objects should be verified and removed as part of routine directory hygiene.' `
                $script:ControlMap['stale'] 'stale-computers' `
                (New-ListExhibit -Columns @('Computer', 'Operating system', 'OU', 'Last check-in', 'Idle days', 'Requested action') -Rows @(
                    $cleanup.StaleComputers | ForEach-Object { [pscustomobject]@{ 'Computer' = $_.Name; 'Operating system' = $_.OS; 'OU' = $_.OU
                        'Last check-in' = (Format-ExDate $_.LastLogon); 'Idle days' = $_.DaysIdle
                        'Requested action' = 'Verify retired against asset inventory; disable, then remove' } }) `
                    -Action 'Verify each computer against the hardware asset inventory. Disable accounts for retired equipment, then delete them after the hold period.')
        }
    }

    foreach ($pg in $privGroups) {
        if ($pg.Error) { continue }
        # never-expiring passwords meet the standard where MFA covers the account
        $pne = @(@($pg.Members) | Where-Object { $_.PwdNeverExpires -and -not (Test-MfaCovered $_.Sam) })
        if ($pne.Count -gt 0) {
            Add-Finding 'Medium' ("{0}: {1} member(s) with non-expiring passwords and no attested MFA" -f $pg.Label, $pne.Count) `
                ('Passwords that never expire are acceptable where MFA protects the account, but MFA has not been attested for: {0}' -f (($pne | ForEach-Object { $_.Sam }) -join ', ')) `
                $script:ControlMap['privileged'] 'priv-pne' `
                (New-ListExhibit -Columns @('Account', 'Name', 'Group', 'Password last set', 'Requested action') -Rows @(
                    $pne | ForEach-Object { [pscustomobject]@{ 'Account' = $_.Sam; 'Name' = $_.Name; 'Group' = $pg.Label
                        'Password last set' = (Format-ExDate $_.PwdLastSet)
                        'Requested action' = 'Confirm and attest MFA, or set a maximum password age of 365+ days; gMSA if a service account' } }) `
                    -Action 'For each interactive admin account, confirm MFA is enforced and record it in the MFA attestation, or apply a PSO with a maximum password age of 365 days or longer. For each service account, move it to a group Managed Service Account where the application supports it; otherwise document the exception and rotate the password on a defined schedule.')
        }
    }

    if ($svcReview.Checked) {
        $svcUn = @($svcReview.Accounts | Where-Object { $_.Status -eq 'Not restricted' -and $_.Enabled })
        if ($svcUn.Count -gt 0) {
            $svcPriv = @($svcUn | Where-Object { $_.Privileged })
            $sev = $(if ($svcPriv.Count -gt 0) { 'High' } else { 'Medium' })
            $det = ('These accounts show the characteristics of a service account but nothing prevents them being used to sign in at a console or over Remote Desktop.')
            if ($svcPriv.Count -gt 0) {
                $det += (' {0} of them also hold privileged group membership: {1}.' -f $svcPriv.Count, ((($svcPriv | ForEach-Object { $_.Sam }) -join ', ')))
            }
            Add-Finding $sev ("{0} service account(s) are not restricted from interactive logon" -f $svcUn.Count) `
                $det $script:ControlMap['service'] 'svc-interactive' `
                (New-ListExhibit -Standard -Columns @('Account', 'Name', 'Why it was flagged', 'Privileged', 'Password age', 'Requested action') -Rows @(
                    $svcUn | ForEach-Object { [pscustomobject]@{ 'Account' = $_.Sam; 'Name' = $_.Name
                        'Why it was flagged' = ((@($_.Evidence)) -join '; ')
                        'Privileged' = $(if ($_.Privileged) { $_.Privileged } else { '-' })
                        'Password age' = $(if ($null -ne $_.PwdAgeDays) { ('{0} days' -f $_.PwdAgeDays) } else { 'Unknown' })
                        'Requested action' = 'Deny log on locally and through RDS, or convert to a gMSA' } }) `
                    -Action 'For each account below, either add it to the group that is denied interactive logon, or convert it to a group Managed Service Account. Do not remove "Log on as a service" or "Log on as a batch job".')
        }
        # ---- the rest of the standard. An account with NO interactive logon restriction
        #      is already its own item above, so that one control is left out for it here.
        $stdShort = @{}; foreach ($sc in $script:ServiceAccountStandard) { $stdShort[$sc.Id] = $sc.Short }
        $svcMiss = { param($acct) @($acct.Standard | Where-Object { -not $_.Pass -and -not ($_.Id -eq 'interactive' -and $acct.Status -eq 'Not restricted') }) }
        $svcGap = @($svcReview.Accounts | Where-Object { $_.Enabled -and @(& $svcMiss $_).Count -gt 0 })
        if ($svcGap.Count -gt 0) {
            # gaps an attacker can use directly, without first cracking anything
            $crit = @($svcGap | Where-Object { $_.Privileged -or @($_.Standard | Where-Object { -not $_.Pass -and $_.Note -match 'Unconstrained|Pre-authentication not required' }).Count -gt 0 })
            $sev  = $(if ($crit.Count -gt 0) { 'High' } else { 'Medium' })
            $tally = @{}
            foreach ($g in $svcGap) { foreach ($m in @(& $svcMiss $g)) { $tally[$m.Id] = 1 + [int]$tally[$m.Id] } }
            $common = (@($tally.GetEnumerator() | Sort-Object Value -Descending | ForEach-Object { '{0} ({1})' -f $stdShort[$_.Key].ToLower(), $_.Value }) -join ', ')
            $det = ('Measured against the service account standard, these accounts fall short on: {0}. Accounts with no interactive logon restriction at all are reported as a separate item.' -f $common)
            if ($crit.Count -gt 0) {
                $det += (' {0} of them have a gap that can be used directly - privileged group membership, unconstrained delegation or no Kerberos pre-authentication: {1}.' -f $crit.Count, ((($crit | ForEach-Object { $_.Sam }) -join ', ')))
            }
            Add-Finding $sev ("{0} service account(s) do not meet the service account standard" -f $svcGap.Count) `
                $det $script:ControlMap['service'] 'svc-standard' `
                (New-ListExhibit -Standard -Columns @('Account', 'Name', 'Meets', 'Gaps', 'Requested action') -Rows @(
                    $svcGap | ForEach-Object {
                        $miss = @(& $svcMiss $_)
                        [pscustomobject]@{ 'Account' = $_.Sam; 'Name' = $_.Name
                            'Meets' = ('{0} of {1}' -f $_.StdMet, $_.StdTotal)
                            'Gaps' = (@($miss | ForEach-Object { $_.Short }) -join ', ')
                            'Requested action' = (@($miss | ForEach-Object { $script:SvcStandardFix[$_.Id] }) -join '; ')
                            'Steps' = @($miss | ForEach-Object { '{0}  (now: {1})' -f $script:SvcStandardFix[$_.Id], $_.Note }) } }) `
                    -Action 'Bring each account below up to the service account standard by making the changes listed under it. Where the application cannot meet a control, record the exception, the compensating control and the owner''s approval in the exception register.')
        }
        if (-not $svcReview.AnyDenyPolicy) {
            Add-Finding 'Medium' 'No Group Policy denies interactive logon to service or administrative accounts' `
                'No applying GPO sets "Deny log on locally" or "Deny log on through Remote Desktop Services", so the Windows defaults apply and nothing stops a service or administrative account signing in at a console.' `
                $script:ControlMap['service'] 'svc-nopolicy'
        }
    }

    # ---- domain structure: connected domains, and what a comparison with them found
    if ($domStruct.Checked) {

        $cmpMissing = @($domCompare | Where-Object { -not $_.Ok })
        if ($cmpMissing.Count -gt 0) {
            $missNames = ((@($cmpMissing | ForEach-Object { $_.Domain })) -join ', ')
            Add-Finding 'Medium' ("{0} connected domain(s) are outside this review" -f $cmpMissing.Count) `
                ("{0} is connected to {1} by a trust or a shared forest, and no scan of it was available to this report. Group Policy, password policy and privileged groups are set separately in every domain, so nothing in this report describes {1}." -f `
                    $domStruct.ThisDns, $missNames) `
                $script:ControlMap['structure'] 'structure-unscanned' `
                (New-ListExhibit -Columns @('Domain', 'Relationship', 'Why it was not covered', 'Requested action') -Rows @(
                    $cmpMissing | ForEach-Object { [pscustomobject]@{ 'Domain' = $_.Domain; 'Relationship' = $_.Relationship
                        'Why it was not covered' = $_.Error
                        'Requested action' = 'Run this report in that domain and review it with this one' } }) `
                    -Action 'Run this report in each domain listed and bring the results to the committee together with this one.')
        }

        foreach ($dc in @($domCompare | Where-Object { $_.Ok })) {

            $du   = @($dc.DupUsers)
            $duOn = @($du | Where-Object { $_.BothEnabled })
            if ($du.Count -gt 0) {
                $duPriv = @($du | Where-Object { $_.Privileged })
                $det = ("{0} sign-in name(s) exist in both {1} and {2}, {3} of them enabled in both. Each of these people holds two separate accounts with two separate passwords, under two different sets of rules." -f `
                    $du.Count, $domStruct.ThisDns, $dc.Domain, $duOn.Count)
                if ($duPriv.Count -gt 0) { $det += (" {0} of them hold privileged group membership in {1}." -f $duPriv.Count, $domStruct.ThisDns) }
                Add-Finding $(if ($duPriv.Count -gt 0) { 'High' } else { 'Medium' }) `
                    ("{0} account(s) exist in both {1} and {2}" -f $du.Count, $domStruct.ThisDns, $dc.Domain) `
                    $det $script:ControlMap['structure'] 'structure-dup-accounts' `
                    (New-ListExhibit -Columns @('Account', 'Name', 'State here', 'State in the other domain', 'Privileged here', 'Requested action') -Rows @(
                        $du | ForEach-Object { [pscustomobject]@{ 'Account' = $_.Sam; 'Name' = $_.NameHere
                            'State here' = $(if ($_.EnabledHere) { 'Enabled' } else { 'Disabled' })
                            'State in the other domain' = $(if ($_.EnabledThere) { 'Enabled' } else { 'Disabled' })
                            'Privileged here' = $(if ($_.Privileged) { $_.Privileged } else { '-' })
                            'Requested action' = 'Confirm it is the same person; keep one account, retire the other' } }) `
                        -Action ('For each account, confirm the two are the same person, decide which domain is the home account, and disable the one in the other domain. The other domain is {0}.' -f $dc.Domain))
            }

            if ($dc.WksHere -gt 0 -and $dc.WksThere -gt 0) {
                Add-Finding 'Medium' ("Workstations are joined to two different domains") `
                    ("{0} enabled workstation(s) are joined to {1} and {2} to {3}. A workstation takes its Group Policy, password rules and lockout rules from the domain it is joined to, so the same organization's PCs are running under two different sets of controls." -f `
                        $dc.WksHere, $domStruct.ThisDns, $dc.WksThere, $dc.Domain) `
                    $script:ControlMap['structure'] 'structure-split-computers' `
                    (New-ListExhibit -Columns @('Domain', 'Enabled workstations', 'Enabled servers', 'Requested action') -Rows @(
                        [pscustomobject]@{ 'Domain' = $domStruct.ThisDns; 'Enabled workstations' = $dc.WksHere; 'Enabled servers' = $dc.SrvHere
                            'Requested action' = 'Decide whether workstations belong in this domain' },
                        [pscustomobject]@{ 'Domain' = $dc.Domain; 'Enabled workstations' = $dc.WksThere; 'Enabled servers' = $dc.SrvThere
                            'Requested action' = 'Decide whether workstations belong in this domain' }) `
                        -Action 'Decide which one domain workstations are to be joined to, record the decision, and schedule the move of the workstations that are in the other. The full list for each domain is in its AllComputers.csv.')
            }

            $dcx = @($dc.DupComputers)
            if ($dcx.Count -gt 0) {
                Add-Finding 'Low' ("{0} computer(s) have an account in both {1} and {2}" -f $dcx.Count, $domStruct.ThisDns, $dc.Domain) `
                    'A computer is joined to one domain at a time, so one account of each pair is a leftover from a move or a rebuild. Leftover computer accounts still exist as objects that can be re-used.' `
                    $script:ControlMap['structure'] 'structure-dup-computers' `
                    (New-ListExhibit -Columns @('Computer', 'Last check-in here', 'Last check-in in the other domain', 'Really joined to', 'Requested action') -Rows @(
                        $dcx | ForEach-Object { [pscustomobject]@{ 'Computer' = $_.Name
                            'Last check-in here' = $(if ($_.LastHere) { $_.LastHere } else { 'Never' })
                            'Last check-in in the other domain' = $(if ($_.LastThere) { $_.LastThere } else { 'Not supplied' })
                            'Really joined to' = $_.LiveIn
                            'Requested action' = 'Disable and delete the account in the domain it is not joined to' } }) `
                        -Action ('For each computer, disable and then delete the account in the domain it is NOT joined to. The other domain is {0}.' -f $dc.Domain))
            }

            if ($dc.PolicyDiff -gt 0) {
                Add-Finding 'Medium' ("Password and lockout policy differs between {0} and {1}" -f $domStruct.ThisDns, $dc.Domain) `
                    ("{0} of the three account-policy values compared are different in the two domains. Where the same people use both, or a trust lets accounts from one reach the other, the weaker policy sets the real level of protection." -f $dc.PolicyDiff) `
                    $script:ControlMap['structure'] 'structure-policy-mismatch' `
                    (New-ListExhibit -Columns @('Setting', 'This domain', 'Other domain', 'Result', 'Requested action') -Rows @(
                        @($dc.Policy) | ForEach-Object { [pscustomobject]@{ 'Setting' = $_.Setting; 'This domain' = $_.Here; 'Other domain' = $_.There
                            'Result' = $_.State
                            'Requested action' = $(if ($_.State -eq 'Different') { 'Align both domains to the stricter value' } else { '-' }) } }) `
                        -Action ('Align the account policy of {0} and {1} to the stricter value of each setting, or record the approved reason for the difference.' -f $domStruct.ThisDns, $dc.Domain))
            }
        }

        if (@($foreignPriv).Count -gt 0) {
            Add-Finding 'High' ("{0} account(s) from another domain hold privileged group membership" -f @($foreignPriv).Count) `
                ("Members of this domain's privileged groups that are accounts in another domain: {0}. They administer this domain but are created, disabled and password-managed under another domain's rules." -f `
                    ((@($foreignPriv | ForEach-Object { '{0} in {1}' -f $_.Member, $_.Group })) -join '; ')) `
                $script:ControlMap['privileged'] 'structure-foreign-priv' `
                (New-ListExhibit -Columns @('Account', 'Group', 'Where it comes from', 'Requested action') -Rows @(
                    $foreignPriv | ForEach-Object { [pscustomobject]@{ 'Account' = $_.Member; 'Group' = $_.Group; 'Where it comes from' = $_.Origin
                        'Requested action' = $(if ($_.Resolved) { 'Remove unless a documented need exists' } else { 'Remove - the account behind it cannot be identified' }) } }) `
                    -Action 'Remove each account from the privileged group listed unless there is a documented, approved need for an outside account to administer this domain.')
        }

        $sidRisk = @($domStruct.Trusts | Where-Object { $_.SidRisk })
        if ($sidRisk.Count -gt 0) {
            Add-Finding 'High' ("SID filtering is off on {0} trust(s)" -f $sidRisk.Count) `
                ("This domain trusts {0} without SID filtering in force. An administrator of the trusted domain can then present credentials that carry this domain's privileged group identities." -f `
                    ((@($sidRisk | ForEach-Object { $_.Partner })) -join ', ')) `
                $script:ControlMap['structure'] 'structure-sidfilter' `
                (New-ListExhibit -Columns @('Trusted domain', 'Trust type', 'Direction', 'SID filtering', 'Requested action') -Rows @(
                    $sidRisk | ForEach-Object { [pscustomobject]@{ 'Trusted domain' = $_.Partner; 'Trust type' = $_.Kind; 'Direction' = $_.Direction
                        'SID filtering' = $_.SidFilter; 'Requested action' = 'Turn SID filtering on' } }) `
                    -Action 'Turn SID filtering on for each trust listed. If a migration that needs SID history is in progress, record its end date on this ticket and turn filtering on when it finishes.')
        }

        $odLive = @($otherDomains.Rows | Where-Object { $_.Live -eq 'Yes' })
        if ($odLive.Count -gt 0) {
            Add-Finding 'Low' ("{0} other Active Directory domain(s) are indicated but not connected" -f $odLive.Count) `
                ("This domain holds references to {0}, which answer as live Active Directory domains but have no trust or forest relationship with this one." -f `
                    ((@($odLive | ForEach-Object { $_.Name })) -join ', ')) `
                $script:ControlMap['structure'] 'structure-indicators' `
                (New-ListExhibit -Columns @('Domain', 'Evidence', 'Domain controllers', 'Requested action') -Rows @(
                    $odLive | ForEach-Object { [pscustomobject]@{ 'Domain' = $_.Name; 'Evidence' = ((@($_.Evidence)) -join '; ')
                        'Domain controllers' = $_.Dcs; 'Requested action' = 'Identify the owner and whether it is in use; scan it if so' } }) `
                    -Action 'For each domain listed, identify its owner and whether staff or computers use it. Scan any that is in use and decommission any that is not.')
        }
    }

    if ($unlinked.Count -gt 0) {
        Add-Finding 'Low' ("{0} Group Policy Object(s) are not linked anywhere" -f $unlinked.Count) `
            'Unlinked GPOs apply to nothing. Confirm they are intentional and remove those that are obsolete.' `
            $script:ControlMap['gpo'] 'unlinked' `
            (New-ListExhibit -Columns @('GPO', 'Status', 'Last modified', 'Requested action') -Rows @(
                $unlinked | ForEach-Object { [pscustomobject]@{ 'GPO' = $_.Gpo.DisplayName; 'Status' = "$($_.Gpo.GpoStatus)"
                    'Last modified' = (Format-ExDate $_.Gpo.ModificationTime)
                    'Requested action' = 'Back up, then delete if obsolete; otherwise document why it is kept' } }) `
                -Action 'Back up each GPO, then delete those that are obsolete. For any kept deliberately, record the reason in the GPO description.')
    }

    # ---- the security baseline: one open item per check that fails or needs attention.
    #      A failing check keeps its severity; one that needs attention drops a level.
    #      A check that duplicates an item already raised above is not raised again.
    if ($baseline.Checked) {
        $sevDown = @{ 'High' = 'Medium'; 'Medium' = 'Low'; 'Low' = '' }
        foreach ($r in @($baseline.Results | Where-Object { $_.Status -eq 'Fail' -or $_.Status -eq 'Warn' })) {
            $lk = @("$($r.Linked)" -split '\|' | Where-Object { $_ })
            if ($lk.Count -gt 0 -and @($findings | Where-Object { $lk -contains $_.RecKey }).Count -gt 0) { continue }
            $sev = $(if ($r.Status -eq 'Fail') { $r.Sev } else { $sevDown[$r.Sev] })
            if (-not $sev) { continue }
            $key = 'bl-' + $r.Id
            $script:Recommendations[$key] = $r.Fix
            $firstStep = (($r.Fix -split '(?<=\.)\s+')[0])
            if (@($r.Objects).Count -gt 0) {
                $ex = New-ListExhibit -Columns @('Item', 'Requested action') -Rows @(
                    @($r.Objects) | ForEach-Object { [pscustomobject]@{ 'Item' = [string]$_; 'Requested action' = $firstStep } }) -Action $r.Fix
            }
            else {
                $ex = [pscustomobject]@{ Type = 'settings'; Columns = @(); Action = ''; Wording = ''; Standard = $false
                    Rows = @([pscustomobject]@{ Setting = $r.Title; Current = $r.Current; Recommended = $r.Expected
                                                Path = $(if ($r.Path) { $r.Path } else { 'See the recommendation' }) }) }
            }
            $det = ('{0} Found: {1}.' -f $r.Exec, $r.Current)
            if ($r.Note) { $det += (' ' + $r.Note) }
            $det += (' (Security baseline check {0}, {1}.)' -f $r.Id, $r.Area.ToLower())
            $ttl = ('{0} ({1})' -f $r.Title, $(if ($r.Status -eq 'Fail') { 'fails the baseline' } else { 'needs attention' }))
            Add-Finding $sev $ttl $det (Get-BlRef $r) $key $ex
        }
    }

    $sevOrder = @{ 'High' = 0; 'Medium' = 1; 'Low' = 2 }
    $findings = @($findings | Sort-Object @{ e = { $sevOrder[$_.Sev] } }, Title)
    $hi  = @($findings | Where-Object { $_.Sev -eq 'High' }).Count
    $med = @($findings | Where-Object { $_.Sev -eq 'Medium' }).Count
    $low = @($findings | Where-Object { $_.Sev -eq 'Low' }).Count

    # ------------------------------------------------------------ html ------
    $cb = New-Object System.Text.StringBuilder
    function C { param([string]$Text) [void]$cb.AppendLine($Text) }

    # Control references carry several frameworks separated by '|'. Put each on
    # its own line so the mapping table stays readable in print.
    function Format-Ref {
        param([string]$Ref)
        $parts = @("$Ref".Split('|') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        return (($parts | ForEach-Object { HtmlEnc $_ }) -join '<br>')
    }

    $ccss = @'
:root{--ink:#111;--mut:#555;--line:#d4d9df;--accent:__ACCENT__;--hi:#b91c1c;--med:#b45309;--low:#3f6212;--ok:#15803d;--chip:#f1f4f8}
*{box-sizing:border-box}
body{margin:0;background:#fff;color:var(--ink);font:13.5px/1.55 "Segoe UI",system-ui,-apple-system,sans-serif}
.page{max-width:980px;margin:0 auto;padding:36px 44px 60px}
h1{font-size:23px;margin:0 0 2px}
h2{font-size:15px;margin:30px 0 10px;padding-bottom:5px;color:var(--accent);border-bottom:2px solid var(--accent);text-transform:uppercase;letter-spacing:.05em}
h3{font-size:13.5px;margin:18px 0 6px;padding-bottom:3px;color:var(--accent);border-bottom:1px solid var(--line)}
.sub{color:var(--mut);font-size:12.5px}
table{width:100%;border-collapse:collapse;font-size:12.5px;margin:8px 0 4px}
th{text-align:left;padding:7px 9px;background:var(--chip);border:1px solid var(--line);font-size:11px;text-transform:uppercase;letter-spacing:.04em;color:#333}
td{padding:7px 9px;border:1px solid var(--line);vertical-align:top}
.cover{border:2px solid var(--ink);padding:18px 22px;margin-bottom:6px}
.brandbar{display:flex;align-items:center;gap:10px;margin:0 0 12px;padding-bottom:9px;border-bottom:1px solid var(--line)}
.brandbar .bm{font-size:15px;font-weight:800;letter-spacing:.08em;text-transform:uppercase;text-decoration:none;color:var(--accent)}
.brandbar span{font-size:11px;color:var(--mut)}
.cover .row{display:flex;flex-wrap:wrap;gap:26px;margin-top:12px}
.cover .f{min-width:180px}
.cover .f b{display:block;font-size:10.5px;text-transform:uppercase;letter-spacing:.05em;color:var(--mut)}
.tiles{display:flex;flex-wrap:wrap;gap:10px;margin:12px 0}
.tile{border:1px solid var(--line);border-radius:5px;padding:9px 13px;min-width:112px}
.tile b{display:block;font-size:19px;line-height:1.2}
.tile span{font-size:11px;color:var(--mut)}
.sev{display:inline-block;padding:2px 7px;border-radius:3px;font-size:10.5px;font-weight:700;letter-spacing:.03em;color:#fff;-webkit-print-color-adjust:exact;print-color-adjust:exact}
.sev.High{background:var(--hi)} .sev.Medium{background:var(--med)} .sev.Low{background:var(--low)}
.st{font-weight:700} .st.ok{color:var(--ok)} .st.no{color:var(--hi)}
ul.sum{margin:6px 0 0;padding-left:20px} ul.sum li{margin:5px 0}
.chg{margin:0;padding-left:20px} .chg li{margin:5px 0}
.chg .Better::marker{color:var(--ok)} .chg .Worse::marker{color:var(--hi)}
.tag{font-weight:700;font-size:11px;letter-spacing:.03em}
.tag.Better{color:var(--ok)} .tag.Worse{color:var(--hi)} .tag.Neutral{color:var(--mut)}
.mono{font-family:Consolas,"Courier New",monospace;font-size:11.5px}
.same{color:var(--ok);font-weight:600}
.diff{color:var(--hi);font-weight:700}
.was{color:var(--mut)}
.now{font-weight:600}
.chg-Added{color:var(--hi);font-weight:700}
.chg-Removed{color:var(--ok);font-weight:700}
.chg-Modified{color:var(--med);font-weight:700}
.set-Added{color:var(--ok);font-weight:700}
.set-Removed{color:var(--hi);font-weight:700}
.set-Modified{color:var(--med);font-weight:700}
.same-note{background:#f2f9f4;border-left:3px solid var(--ok);padding:9px 12px;font-size:12px;color:#22402c;margin:8px 0}
.signoff{margin-top:14px;border:1px solid var(--line)}
.signoff td{height:46px}
.note{background:var(--chip);border-left:3px solid var(--accent);padding:9px 12px;font-size:12px;color:#333;margin:10px 0}
footer{margin-top:34px;padding-top:10px;border-top:1px solid var(--line);color:var(--mut);font-size:11px}
a{color:var(--accent)}
/* ---- open items: one card each, with room for a written management response */
.oi{border:1px solid var(--line);border-left:4px solid var(--mut);border-radius:4px;margin:12px 0 16px;break-inside:avoid;page-break-inside:avoid}
.oi.High{border-left-color:var(--hi)} .oi.Medium{border-left-color:var(--med)} .oi.Low{border-left-color:var(--low)}
.oi-head{display:flex;align-items:center;gap:9px;padding:9px 12px;background:var(--chip);border-bottom:1px solid var(--line);-webkit-print-color-adjust:exact;print-color-adjust:exact}
.oi-num{font:700 11.5px/1 Consolas,"Courier New",monospace;color:var(--mut);min-width:36px}
.oi-title{font-weight:700;font-size:13.5px}
.oi-body{display:flex;gap:18px;padding:10px 12px 4px}
.oi-detail{flex:1 1 60%}
.oi-ref{flex:0 0 34%;font-size:11.5px;color:var(--mut)}
.oi-ref b{display:block;font-size:10px;text-transform:uppercase;letter-spacing:.05em;margin-bottom:2px}
.oi-rec{margin:8px 12px 2px;padding:8px 11px;border-left:3px solid var(--accent);background:var(--chip);font-size:12.5px;line-height:1.5;-webkit-print-color-adjust:exact;print-color-adjust:exact}
.oi-rec .oi-lbl{margin:0 0 2px;color:var(--accent)}
.oi-resp{padding:6px 12px 12px}
.oi-exref{margin-top:5px;font-size:12px;font-weight:600}
.oi-exref a{color:var(--accent);text-decoration:none}

/* ---- exhibits at the back of the report */
.exhibits{break-before:page;page-break-before:always}
.ex{border:1px solid var(--line);border-radius:4px;margin:14px 0 20px;padding:0 0 12px}
.ex-head{display:flex;align-items:center;gap:9px;padding:9px 12px;background:var(--chip);border-bottom:1px solid var(--line);margin-bottom:10px;break-after:avoid;-webkit-print-color-adjust:exact;print-color-adjust:exact}
.ex-num{font-weight:800;font-size:12.5px;letter-spacing:.02em;color:var(--accent);white-space:nowrap}
.ex-title{font-weight:700;font-size:13.5px}
.ex > .sub, .ex > .oi-lbl, .ex > .ex-wording, .ex > .ex-ticket{margin-left:12px;margin-right:12px}
.ex-tbl{width:calc(100% - 24px);margin:6px 12px 4px;font-size:12px}
.ex-tbl th{font-size:10px}
.ex-tbl tr{break-inside:avoid;page-break-inside:avoid}
.ex-tbl td{padding:6px 8px}
.ex-miss{color:var(--hi);font-weight:600}
.ex-rec{font-weight:600}
.ex-path{font-size:11px;color:var(--mut)}
.ex-std{margin:2px 12px 6px 32px;padding:0;font-size:11.5px;line-height:1.55;columns:2;column-gap:28px}
.ex-std li{break-inside:avoid;page-break-inside:avoid}
.ex-wording{border:1px solid var(--line);border-radius:3px;padding:10px 12px;font-size:12px;line-height:1.5;background:#fff}
.ex-ticket{position:relative;border:1px dashed #9aa4af;border-radius:3px;background:#fbfcfd}
.ex-tlbl{break-after:avoid;page-break-after:avoid}
.ex-where{margin:0 12px 6px;font-size:11.5px;color:var(--mut)}
.ex-where b{color:var(--ink);font-weight:600}
.ex-ticket pre{margin:0;padding:10px 12px;font:11.5px/1.5 Consolas,"Courier New",monospace;white-space:pre-wrap;word-break:break-word}
.ex-copy{position:absolute;top:6px;right:6px;font:600 11px/1 "Segoe UI",sans-serif;padding:5px 10px;border:1px solid var(--line);border-radius:4px;background:#fff;color:var(--accent);cursor:pointer}
.ex-copy:hover{border-color:var(--accent)}
.oi-lbl{display:block;font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:var(--mut);margin:6px 0 3px}
/* ruled writing area: 6 lines at 28px, and typed text sits on the same lines */
.oi-write{min-height:168px;padding:0 6px;font-size:13px;line-height:28px;border:1px solid var(--line);border-radius:3px;
  background:repeating-linear-gradient(to bottom,transparent 0,transparent 27px,#c9d0d8 27px,#c9d0d8 28px);
  -webkit-print-color-adjust:exact;print-color-adjust:exact;outline:none;white-space:pre-wrap}
.oi-write:focus{border-color:var(--accent)}
.oi-meta{display:flex;flex-wrap:wrap;gap:8px 22px;margin-top:6px;align-items:flex-end}
.oi-f{flex:1 1 150px}
.oi-f.oi-status{flex:2 1 320px}
.oi-line{border-bottom:1px solid #9aa4af;min-height:26px;line-height:26px;font-size:13px;outline:none;padding:0 3px}
.oi-boxes{display:flex;flex-wrap:wrap;gap:4px 16px;font-size:12.5px;padding-top:4px}
/* ---- security baseline */
.bar{height:7px;background:var(--chip);border-radius:3px;overflow:hidden;margin-top:4px;-webkit-print-color-adjust:exact;print-color-adjust:exact}
.bar i{display:block;height:100%;-webkit-print-color-adjust:exact;print-color-adjust:exact}
ul.risk{margin:6px 0 0;padding-left:20px} ul.risk li{margin:7px 0}
/* ---- framework alignment charts ---- */
.fwc{--c-met:#15803d;--c-part:#d4a017;--c-not:#b91c1c;--c-na:#c3c9d1;margin:10px 0 16px;-webkit-print-color-adjust:exact;print-color-adjust:exact}
.fwc-legend{display:flex;flex-wrap:wrap;gap:16px;font-size:12px;color:var(--mut);margin:0 0 8px}
.fwc-legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px;vertical-align:-1px}
.fwc .met{background:var(--c-met)} .fwc .part{background:var(--c-part)} .fwc .not{background:var(--c-not)} .fwc .na{background:var(--c-na)}
.fwc-row{display:grid;grid-template-columns:210px 1fr 90px;gap:12px;align-items:center;margin:7px 0;font-size:12.5px}
.fwc-lbl{color:var(--ink);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.fwc-stack{display:flex;gap:2px;height:22px}
.fwc-stack span{display:flex;align-items:center;justify-content:center;min-width:3px;font-size:11.5px;font-weight:700;color:#fff;cursor:default}
.fwc-stack span.part,.fwc-stack span.na{color:#1b1f24}
.fwc-stack span:first-child{border-radius:4px 0 0 4px} .fwc-stack span:last-child{border-radius:0 4px 4px 0} .fwc-stack span:only-child{border-radius:4px}
.fwc-end,.fwc-val{color:var(--mut);font-size:12px}
.fwc-bars .fwc-row{grid-template-columns:96px 1fr 46px;margin:5px 0}
.fwc-val{color:var(--ink);font-variant-numeric:tabular-nums}
.fwc-track{height:10px;background:linear-gradient(to right,var(--line) 1px,transparent 1px) 0 0/25% 100% repeat-x;border-right:1px solid var(--line)}
.fwc-track b{display:block;height:100%;border-radius:0 4px 4px 0}
.fwc-axis{margin-top:2px}
.fwc-ticks{display:flex;justify-content:space-between;font-size:10.5px;color:var(--mut)}
@media print{
  body{font-size:11pt}
  .page{max-width:none;padding:0}
  h2{page-break-after:avoid}
  table,.cover,.signoff{page-break-inside:avoid}
  .oi{break-inside:avoid;page-break-inside:avoid}
  .oi-write{border-color:#9aa4af}
  .noprint{display:none}
}
'@

    C '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
    C '<meta name="viewport" content="width=device-width,initial-scale=1">'
    C ("<title>{0} - Committee Review - {1}</title>" -f (HtmlEnc $script:ReportTitle), (HtmlEnc $Domain))
    $ccss = $ccss.Replace('__ACCENT__', $script:Accent)
    C "<style>$ccss</style></head><body><div class='page'>"

    # ---- cover
    C '<div class="cover">'
    C ("<div class='brandbar'>{0}<span>{1}</span></div>" -f `
        (Get-BrandMarkHtml -Class 'bm' -ImgStyle 'max-height:40px;max-width:220px;display:block'), (HtmlEnc $script:BrandTag))
    C ("<h1>{0}</h1>" -f (HtmlEnc $script:ReportTitle))
    C ("<div class='sub'>{0}</div>" -f (HtmlEnc $script:ReportSubtitle))
    C '<div class="row">'
    C ("<div class='f'><b>Domain</b>{0}</div>" -f (HtmlEnc $Domain))
    C ("<div class='f'><b>Review date</b>{0}</div>" -f (Get-Date -Format 'MMMM d, yyyy'))
    $who = ('{0}\{1}' -f $env:USERDOMAIN, $env:USERNAME)
    if ($who -eq '\') { $who = '' }
    $prep = @()
    if ($script:PreparedByOrg) { $prep += ('<b style="display:inline;font-size:inherit;text-transform:none;letter-spacing:0;color:var(--ink)">{0}</b>' -f (HtmlEnc $script:PreparedByOrg)) }
    if ($who)                  { $prep += (HtmlEnc $who) }
    C ("<div class='f'><b>Prepared by</b>{0}</div>" -f $(if ($prep.Count) { $prep -join '<br>' } else { '&ndash;' }))
    C ("<div class='f'><b>Collected from</b>{0}</div>" -f (HtmlEnc $env:COMPUTERNAME))
    C ("<div class='f'><b>Period covered</b>{0}</div>" -f `
        $(if ($prevWhen) { ('{0} to {1} ({2} days)' -f $prevWhen.ToString('MMMM d, yyyy'), (Get-Date -Format 'MMMM d, yyyy'), $driftAgeDays) }
          else { 'Baseline - first review' }))
    C ("<div class='f'><b>Source</b>{0} v{1}</div>" -f (HtmlEnc $script:ScriptName), (HtmlEnc $script:ScriptVersion))
    C '</div></div>'

    # ---- executive summary
    C '<h2>Executive summary</h2>'
    C '<div class="tiles">'
    C ("<div class='tile'><b>{0}</b><span>Group Policy Objects</span></div>" -f $records.Count)
    C ("<div class='tile'><b>{0}</b><span>Configured settings</span></div>" -f $totalSettings)
    C ("<div class='tile'><b style='color:var(--hi)'>{0}</b><span>High findings</span></div>" -f $hi)
    C ("<div class='tile'><b style='color:var(--med)'>{0}</b><span>Medium findings</span></div>" -f $med)
    C ("<div class='tile'><b style='color:var(--low)'>{0}</b><span>Low findings</span></div>" -f $low)
    if ($baseline.Checked -and $null -ne $baseline.Score.Score) {
        C ("<div class='tile'><b style='color:{1}'>{0}%</b><span>Security baseline score</span></div>" -f $baseline.Score.Score, (Get-BlScoreColor $baseline.Score.Score -Committee))
    }
    C '</div>'

    C '<ul class="sum">'
    if ($baseline.Checked -and $null -ne $baseline.Score.Score) {
        C ("<li>The Active Directory security baseline scores <b>{0}%</b>: {1} of {2} scored checks pass, {3} need attention and {4} fail. It is summarised by area below and every check is in the detailed report.</li>" -f `
            $baseline.Score.Score, $baseline.Score.Passed, $baseline.Score.Scored, $baseline.Score.Warned, $baseline.Score.Failed)
    }
    $cfgCount = @($script:FocusAreas | Where-Object { $snapFocus[$_.Key].Configured }).Count
    C ("<li>{0} of {1} reviewed control areas are configured by a Group Policy Object that is actively applying.</li>" -f $cfgCount, $script:FocusAreas.Count)
    if ($privGroups.Count -gt 0) {
        $pTotal = 0; foreach ($pg in $privGroups) { $pTotal += @($pg.Members).Count }
        C ("<li>Privileged group membership totals {0} account(s) across Administrators, Domain Admins, Enterprise Admins and Schema Admins.</li>" -f $pTotal)
    }
    if ($userInv.Checked) {
        $invEnC = @($userInv.Rows | Where-Object { $_.Enabled }).Count
        C ("<li>The domain contains {0} user account(s): {1} enabled and {2} disabled. The complete inventory is in the detailed report and in AllUsers.csv.</li>" -f `
            @($userInv.Rows).Count, $invEnC, (@($userInv.Rows).Count - $invEnC))
    }
    if ($cleanup.Checked) {
        C ("<li>Directory hygiene: {0} disabled account(s), {1} enabled account(s) unused for {2}+ days, {3} computer(s) not checked in for {4}+ days.</li>" -f `
            $cleanup.Disabled.Count, $cleanup.StaleUsers.Count, $StaleUserDays, $cleanup.StaleComputers.Count, $StaleComputerDays)
    }
    if ($null -ne $logonScan) {
        $lrNeverC = @($logonScan.Rows | Where-Object { $_.NeverAllowed }).Count
        C ("<li>{0} user account(s) carry a logon-hour, workstation or account-expiry restriction{1}.</li>" -f `
            @($logonScan.Rows).Count, `
            $(if ($lrNeverC -gt 0) { (' &ndash; {0} of them can never sign in because every logon hour is denied' -f $lrNeverC) } else { '' }))
    }
    if ($domStruct.Checked) {
        if (@($connectedNames).Count -eq 0) {
            C '<li>The domain stands alone: there is no other domain in its forest and it has no trusts.</li>'
        }
        else {
            C ("<li>The domain is connected to {0} other domain(s) ({1}); {2} of them could be compared with this one. Group Policy does not cross between domains, so each needs its own review.</li>" -f `
                @($connectedNames).Count, (HtmlEnc (@($connectedNames) -join ', ')), @($domCompare | Where-Object { $_.Ok }).Count)
        }
    }
    if ($entra.Checked) {
        C ("<li>Microsoft Entra ID and Intune, as far as Active Directory shows: directory sync {0}; Entra hybrid join {1}; Intune automatic enrollment by Group Policy is {2}.</li>" -f `
            $(if ((@($entra.SyncAccounts).Count + @($entra.CloudSyncAgents).Count) -gt 0) { 'is set up' } else { 'was not found' }),
            $(if ($entra.Scp.Present) { 'is configured' } else { 'is not configured' }),
            (HtmlEnc "$($entra.EnrollState)".ToLower()))
    }
    if ($hi -eq 0 -and $med -eq 0) { C '<li>No high or medium findings were identified in this review.</li>' }
    else { C ("<li><b>{0} item(s) require management attention</b>, detailed under Open Items below.</li>" -f ($hi + $med)) }
    C '</ul>'

    # ---- the security baseline, for management
    C '<h2>Active Directory security baseline</h2>'
    if (-not $baseline.Checked) {
        C ("<div class='note'>Not checked. {0}</div>" -f (HtmlEnc $baseline.Error))
    }
    else {
        C '<div class="sub">How the directory measures against a hardening baseline anchored on the NIST Cybersecurity Framework 2.0 and the CRI Profile, with each check&rsquo;s expected value taken from NIST SP 800-53 Rev 5 and NIST SP 800-63B. High-severity checks weigh three times a low one; a check that needs attention counts half.</div>'
        C '<table><tr><th style="width:26%">Area</th><th style="width:34%">What it covers</th><th style="width:12%">CSF / CRI</th><th style="width:28%">Score</th></tr>'
        foreach ($ar in $baseline.Areas) {
            $scTxt = if ($null -ne $ar.Score) {
                ("<b style='color:{1}'>{0}%</b> <span class='sub'>{2} of {3} checks pass</span><div class='bar'><i style='width:{0}%;background:{1}'></i></div>" -f $ar.Score, (Get-BlScoreColor $ar.Score -Committee), $ar.Passed, $ar.Scored)
            } else { '<span class="sub">Not scored</span>' }
            C ("<tr><td><b>{0}</b></td><td>{1}</td><td class='mono'>{2}</td><td>{3}</td></tr>" -f (HtmlEnc $ar.Name), (HtmlEnc $ar.Plain), (HtmlEnc $ar.Csf), $scTxt)
        }
        C ("<tr><td><b>Overall</b></td><td>All {0} checks</td><td></td><td><b style='color:{2}'>{1}%</b><div class='bar'><i style='width:{1}%;background:{2}'></i></div></td></tr>" -f `
            @($baseline.Results).Count, $(if ($null -ne $baseline.Score.Score) { $baseline.Score.Score } else { 0 }), (Get-BlScoreColor $baseline.Score.Score -Committee))
        C '</table>'

        if ((Get-Variable -Name 'fwData' -ErrorAction SilentlyContinue) -and $fwData.Count -gt 0) {
            C '<h3>Framework alignment</h3>'
            C '<div class="sub">How many references in each framework the directory meets, partly meets or does not meet, based on the baseline checks mapped to them. The detailed report&rsquo;s Framework analysis view lists every reference and the checks behind it.</div>'
            C (Get-FwStackHtml -Defs $fwDefs -Data $fwData)
            C '<div class="sub" style="margin-top:4px"><b>NIST CSF 2.0 / CRI Profile</b> &ndash; score by subcategory</div>'
            C (Get-FwBarsHtml -Rows $fwData['csf'] -Label 'subcategory')
        }

        $topRisk = @($baseline.Results | Where-Object { $_.Status -eq 'Fail' } |
                     Sort-Object @{ e = { @{ 'High' = 0; 'Medium' = 1; 'Low' = 2 }[$_.Sev] } }, Id | Select-Object -First 5)
        if ($topRisk.Count -gt 0) {
            C '<h3>Top risks</h3>'
            C '<ul class="risk">'
            foreach ($r in $topRisk) {
                C ("<li><span class='sev {0}'>{0}</span> <b>{1}.</b> {2} <span class='sub'>Found: {3}.</span></li>" -f $r.Sev, (HtmlEnc $r.Title), (HtmlEnc $r.Exec), (HtmlEnc $r.Current))
            }
            C '</ul>'
            C '<div class="sub">Every check that fails or needs attention is an open item below, with a recommendation and a change request.</div>'
        }
        else {
            C '<div class="same-note"><b>No baseline check fails.</b> Items that need attention, if any, are listed under Open Items.</div>'
        }
        C ("<div class='note'><b>Multi-factor authentication:</b> {0}. MFA is enforced outside Active Directory, so this report relies on management&rsquo;s attestation rather than reading it.{1}</div>" -f `
            (HtmlEnc (Get-MfaAttestationText)), $(if ($baseline.LiveScan) { ' Domain controller settings were read live from each domain controller.' } else { ' Domain controller settings were read from Group Policy.' }))
    }

    # ---- domain structure and the scope of this review
    C '<h2>Domain structure and scope</h2>'
    if (-not $domStruct.Checked) {
        C ("<div class='note'><b>Not checked.</b> {0} The scope of this review against other domains is therefore not established.</div>" -f (HtmlEnc $domStruct.Error))
    }
    else {
        C ("<div style='margin:6px 0 8px'><b>{0}</b> is {1}. Forest: <b>{2}</b>.</div>" -f `
            (HtmlEnc $domStruct.ThisDns), (HtmlEnc $domStruct.PositionText), (HtmlEnc $domStruct.ForestRoot))

        if (@($connectedNames).Count -eq 0) {
            C '<div class="same-note"><b>Stands alone.</b> There is no other domain in this forest and no trust to any other domain. No account from outside can be given access here through Active Directory, and this review covers the whole directory.</div>'
        }
        else {
            C ("<div class='note'><b>This review covers {0} only.</b> Group Policy does not cross a domain boundary: nothing configured here applies to another domain, and nothing in another domain applies here. What does cross is sign-in, in the direction each trust allows. The domain(s) below are connected to this one and each needs its own review.</div>" -f (HtmlEnc $domStruct.ThisDns))

            C '<table><tr><th style="width:22%">Connected domain</th><th style="width:20%">Relationship</th><th style="width:38%">What it means</th><th style="width:20%">Covered with this review?</th></tr>'
            foreach ($cn in @($connectedNames)) {
                $rel  = ''
                $mean = ''
                foreach ($d in @($domStruct.ForestDomains)) {
                    if ("$($d.Dns)" -eq "$cn") { $rel = ('{0} (same forest)' -f $d.Relation); $mean = 'Shares a forest with this domain. Accounts in either can be given access in the other, and the forest root administers both.' }
                }
                foreach ($t in @($domStruct.Trusts)) {
                    if ("$($t.Partner)" -eq "$cn") {
                        $rel  = ('{0}: {1}' -f $t.Kind, $t.Direction)
                        $mean = $t.Meaning
                        if ($t.SidRisk) { $mean += ' SID filtering is not in force on this trust.' }
                    }
                }
                $cov = '<span class="st no">No &ndash; not scanned</span>'
                foreach ($dc in @($domCompare)) {
                    if ("$($dc.Domain)" -eq "$cn" -and $dc.Ok) { $cov = ('<span class="st ok">Compared</span><div class="sub">{0}, {1}</div>' -f (HtmlEnc $dc.Source), (HtmlEnc $dc.When)) }
                }
                C ("<tr><td><b>{0}</b></td><td>{1}</td><td>{2}</td><td>{3}</td></tr>" -f (HtmlEnc $cn), (HtmlEnc $rel), (HtmlEnc $mean), $cov)
            }
            C '</table>'
        }

        foreach ($dc in @($domCompare | Where-Object { $_.Ok })) {
            C ("<h3>Compared with {0}</h3>" -f (HtmlEnc $dc.Domain))
            C ("<table><tr><th style='width:40%'>Measure</th><th style='width:30%'>{0}</th><th style='width:30%'>{1}</th></tr>" -f (HtmlEnc $domStruct.ThisDns), (HtmlEnc $dc.Domain))
            C ("<tr><td>User accounts</td><td>{0}</td><td>{1}</td></tr>" -f $dc.UsersHere, $dc.UsersThere)
            C ("<tr><td>Enabled workstations</td><td>{0}</td><td>{1}</td></tr>" -f $dc.WksHere, $dc.WksThere)
            C ("<tr><td>Enabled servers</td><td>{0}</td><td>{1}</td></tr>" -f $dc.SrvHere, $dc.SrvThere)
            foreach ($pr in @($dc.Policy)) {
                C ("<tr><td>{0}</td><td class='{3}'>{1}</td><td class='{3}'>{2}</td></tr>" -f `
                    (HtmlEnc $pr.Setting), (HtmlEnc $pr.Here), (HtmlEnc $pr.There), $(if ($pr.State -eq 'Different') { 'diff' } else { '' }))
            }
            C ("<tr><td><b>Accounts that exist in both</b></td><td colspan='2' class='{1}'>{0}, of which {2} are enabled in both</td></tr>" -f `
                @($dc.DupUsers).Count, $(if (@($dc.DupUsers).Count -gt 0) { 'diff' } else { 'same' }), @($dc.DupUsers | Where-Object { $_.BothEnabled }).Count)
            C ("<tr><td><b>Computers with an account in both</b></td><td colspan='2' class='{1}'>{0}</td></tr>" -f `
                @($dc.DupComputers).Count, $(if (@($dc.DupComputers).Count -gt 0) { 'diff' } else { 'same' }))
            C '</table>'
        }

        if (@($foreignPriv).Count -gt 0) {
            C ("<div class='note'><b>{0} account(s) from another domain</b> are members of this domain&rsquo;s privileged groups. See Open Items.</div>" -f @($foreignPriv).Count)
        }
        $odLiveC = @($otherDomains.Rows | Where-Object { $_.Live -eq 'Yes' })
        if ($odLiveC.Count -gt 0) {
            C ("<div class='note'><b>{0} other Active Directory domain(s)</b> are referred to from this domain without any trust or forest relationship: {1}. See Open Items.</div>" -f `
                $odLiveC.Count, (HtmlEnc ((@($odLiveC | ForEach-Object { $_.Name })) -join ', ')))
        }
        elseif ($otherDomains.Checked) {
            C '<div class="sub">No indicators of an unconnected Active Directory domain were found in the places checked. That is not proof that none exists.</div>'
        }
    }

    # ---- the on-premises footprints of Entra ID and Intune
    C '<h3>Microsoft Entra ID and Intune</h3>'
    if (-not $entra.Checked) {
        C ("<div class='note'><b>Not checked.</b> {0}</div>" -f (HtmlEnc $entra.Error))
    }
    else {
        C '<table><tr><th style="width:28%">Question</th><th style="width:18%">Answer</th><th style="width:54%">Evidence in Active Directory</th></tr>'
        foreach ($er in @($entraRows)) {
            $cls = ''
            if     ($er.Tone -eq 'ok')   { $cls = 'st ok' }
            elseif ($er.Tone -eq 'bad')  { $cls = 'st no' }
            elseif ($er.Tone -eq 'warn') { $cls = 'diff' }
            C ("<tr><td><b>{0}</b></td><td class='{1}'>{2}</td><td>{3}</td></tr>" -f (HtmlEnc $er.Question), $cls, (HtmlEnc $er.Answer), (HtmlEnc $er.Evidence))
        }
        C '</table>'
        C '<div class="sub">Read from Active Directory only. Sync health, device registration and Intune policy assignment are held in the Microsoft 365 tenant and are outside this review.</div>'
    }

    # ---- configuration drift over the review window
    C ("<h2>Change over the last {0} days</h2>" -f $(if ($prev) { $driftAgeDays } else { $DriftDays }))

    if (-not $prev) {
        C '<div class="note">No earlier snapshot was found in the output location, so there is nothing to compare against. <b>This report establishes the baseline.</b> Run it again on your review cycle, pointed at the same output folder, and this section will list every item that changed against the state recorded today &ndash; and state plainly which items did not.</div>'
    }
    else {
        if ($driftExact) {
            C ("<div class='sub'>Review window: <b>at least {0} days</b>. Compared against the recorded state of <b>{1}</b>, {2} day(s) ago &ndash; the most recent baseline that is at least {0} days old. Every item below either changed inside that window, or is confirmed unchanged.</div>" -f `
                $DriftDays, $prevWhen.ToString('MMMM d, yyyy'), $driftAgeDays)
        }
        else {
            C ("<div class='note'>No snapshot {0} days old exists yet. This comparison uses the <b>earliest available</b> baseline, {1} &ndash; a window of <b>{2} day(s)</b>, not {0}. The window reaches the full {0} days once the report has been run on this schedule that long.</div>" -f `
                $DriftDays, $prevWhen.ToString('MMMM d, yyyy'), $driftAgeDays)
        }

        C '<div class="tiles">'
        C ("<div class='tile'><b>{0}</b><span>Total changes</span></div>" -f $totalDrift)
        C ("<div class='tile'><b>{0}</b><span>Control areas changed</span></div>" -f $areaChanged)
        C ("<div class='tile'><b>{0}</b><span>Setting changes</span></div>" -f $setRows.Count)
        C ("<div class='tile'><b style='color:{1}'>{0}</b><span>Privileged changes</span></div>" -f `
            $privRows.Count, $(if ($privRows.Count -gt 0) { 'var(--hi)' } else { 'var(--ink)' }))
        C ("<div class='tile'><b>{0}</b><span>User changes</span></div>" -f $userRows.Count)
        C ("<div class='tile'><b>{0}</b><span>Computer changes</span></div>" -f $compRows.Count)
        C ("<div class='tile'><b>{0}</b><span>Baseline changes</span></div>" -f $blRows.Count)
        C '</div>'

        if ($changes.Count -gt 0) {
            C '<h3>Headlines</h3>'
            C '<ul class="chg">'
            foreach ($ch in @($changes | Sort-Object @{ e = { @{ 'Worse' = 0; 'Better' = 1; 'Neutral' = 2 }[$_.Dir] } })) {
                C ("<li class='{0}'><span class='tag {0}'>{1}</span> &nbsp;{2}</li>" -f $ch.Dir, $ch.Dir.ToUpper(), (HtmlEnc $ch.Text))
            }
            C '</ul>'
        }

        # -------------------------------------------- 1. control area status --
        C '<h3>1. Control areas &mdash; changed or unchanged</h3>'
        C ("<table><tr><th style='width:27%'>Control area</th><th style='width:24%'>As of {0}</th><th style='width:24%'>Today</th><th style='width:25%'>Result</th></tr>" -f `
            (HtmlEnc $prevWhen.ToString('MMM d, yyyy')))
        foreach ($r in $areaRows) {
            $cls = $(if ($r.Change -eq 'No change') { 'same' } else { 'diff' })
            C ("<tr><td><b>{0}.</b> {1}</td><td>{2}</td><td>{3}</td><td class='{4}'>{5}</td></tr>" -f `
                $r.Letter, (HtmlEnc $r.Title), (HtmlEnc $r.Was), (HtmlEnc $r.Now), $cls, (HtmlEnc $r.Change))
        }
        C '</table>'
        C ("<div class='sub'>{0} of {1} control areas changed in this window; <b>{2} are unchanged</b>.</div>" -f `
            $areaChanged, $areaRows.Count, ($areaRows.Count - $areaChanged))

        # ------------------------------------------------ 2. setting changes --
        C '<h3>2. Group Policy setting changes</h3>'
        if (-not $setComparable) {
            C '<div class="note">The baseline snapshot predates setting-level tracking, so individual settings cannot be compared against it. Setting-level drift will be reported from the next review onward.</div>'
        }
        elseif ($setRows.Count -eq 0) {
            C '<div class="same-note"><b>No change.</b> No Group Policy setting in any reviewed control area was added, removed or modified in this window.</div>'
        }
        else {
            C '<table><tr><th style="width:13%">Area</th><th style="width:22%">Setting</th><th style="width:10%">Change</th><th style="width:20%">Was</th><th style="width:20%">Now</th><th style="width:15%">GPO</th></tr>'
            $setSorted = @($setRows |
                Sort-Object @{ e = { $(if ($script:AreaTitle.ContainsKey($_.Scope)) { $script:AreaTitle[$_.Scope] } else { $_.Scope }) } }, Item, Detail |
                Select-Object -First $script:DriftRowCap)
            foreach ($r in $setSorted) {
                $at = $script:AreaTitle[$r.Scope]
                if (-not $at) { $at = $r.Scope }
                C ("<tr><td>{0}</td><td>{1}</td><td class='set-{2}'>{2}</td><td class='was'>{3}</td><td class='now'>{4}</td><td class='sub'>{5}</td></tr>" -f `
                    (HtmlEnc $at), (HtmlEnc $r.Item), (HtmlEnc $r.Change), `
                    (HtmlEnc $r.Was), (HtmlEnc $r.Now), (HtmlEnc $r.Detail))
            }
            C '</table>'
            if ($setRows.Count -gt $script:DriftRowCap) {
                C ("<div class='sub'>Showing the first {0} of {1}. The complete list is in Drift-Changes.csv.</div>" -f $script:DriftRowCap, $setRows.Count)
            }
        }

        # ------------------------------------------ 3. privileged membership --
        C '<h3>3. Privileged group membership changes</h3>'
        if ($privRows.Count -eq 0) {
            C '<div class="same-note"><b>No change.</b> No account was added to or removed from Administrators, Domain Admins, Enterprise Admins or Schema Admins in this window.</div>'
        }
        else {
            C '<table><tr><th style="width:28%">Group</th><th style="width:24%">Account</th><th style="width:20%">Change</th><th style="width:14%">Was</th><th style="width:14%">Now</th></tr>'
            foreach ($r in $privRows) {
                C ("<tr><td>{0}</td><td class='mono'>{1}</td><td class='chg-{2}'>{3}</td><td class='was'>{4}</td><td class='now'>{5}</td></tr>" -f `
                    (HtmlEnc $r.Scope), (HtmlEnc $r.Item), `
                    $(if ($r.Change -like 'Added*') { 'Added' } else { 'Removed' }), (HtmlEnc $r.Change), `
                    (HtmlEnc $r.Was), (HtmlEnc $r.Now))
            }
            C '</table>'
            C '<div class="sub">Every addition to a privileged group should have an approved change record behind it.</div>'
        }

        # -------------------------------------------------- 4. user accounts --
        C '<h3>4. User account changes</h3>'
        if (-not $userDriftOn) {
            C ("<div class='note'>Not measured. {0}</div>" -f `
                $(if ($SkipUserDrift) { 'This report was run with -SkipUserDrift.' }
                  elseif (-not $cleanup.Checked) { 'Active Directory account data was not collected on this run, so accounts could not be compared.' }
                  else { 'The baseline snapshot does not contain per-account detail. Account-level drift will be reported from the next review onward.' }))
        }
        elseif ($userRows.Count -eq 0) {
            C '<div class="same-note"><b>No change.</b> No user account was created or deleted, enabled or disabled, moved between organizational units, or had its password-expiry or account-expiry setting changed in this window.</div>'
        }
        else {
            C '<table><tr><th style="width:17%">Account</th><th style="width:19%">Name</th><th style="width:22%">Change</th><th style="width:21%">Was</th><th style="width:21%">Now</th></tr>'
            foreach ($r in @($userRows | Select-Object -First $script:DriftRowCap)) {
                C ("<tr><td class='mono'>{0}</td><td>{1}</td><td class='chg-{2}'>{3}</td><td class='was'>{4}</td><td class='now'>{5}</td></tr>" -f `
                    (HtmlEnc $r.Item), (HtmlEnc $r.Detail), (Get-DriftClass $r.Change), (HtmlEnc $r.Change), `
                    (HtmlEnc $r.Was), (HtmlEnc $r.Now))
            }
            C '</table>'
            if ($userRows.Count -gt $script:DriftRowCap) {
                C ("<div class='sub'>Showing the first {0} of {1}. The complete list is in Drift-Changes.csv.</div>" -f $script:DriftRowCap, $userRows.Count)
            }
        }

        # ---------------------------------------------- 5. computer accounts --
        C '<h3>5. Computer account changes</h3>'
        if (-not $userDriftOn) {
            C '<div class="note">Not measured &ndash; see the note above.</div>'
        }
        elseif ($compRows.Count -eq 0) {
            C '<div class="same-note"><b>No change.</b> No computer account was joined, removed, enabled, disabled or moved in this window.</div>'
        }
        else {
            C '<table><tr><th style="width:22%">Computer</th><th style="width:22%">Change</th><th style="width:19%">Was</th><th style="width:19%">Now</th><th style="width:18%">Organizational unit</th></tr>'
            foreach ($r in @($compRows | Select-Object -First $script:DriftRowCap)) {
                C ("<tr><td class='mono'>{0}</td><td class='chg-{1}'>{2}</td><td class='was'>{3}</td><td class='now'>{4}</td><td class='sub'>{5}</td></tr>" -f `
                    (HtmlEnc $r.Item), (Get-DriftClass $r.Change), (HtmlEnc $r.Change), `
                    (HtmlEnc $r.Was), (HtmlEnc $r.Now), (HtmlEnc $r.Detail))
            }
            C '</table>'
            if ($compRows.Count -gt $script:DriftRowCap) {
                C ("<div class='sub'>Showing the first {0} of {1}. The complete list is in Drift-Changes.csv.</div>" -f $script:DriftRowCap, $compRows.Count)
            }
        }

        # -------------------------------------------- 6. security baseline --
        C '<h3>6. Security baseline changes</h3>'
        if (-not $blComparable) {
            C ("<div class='note'>Not measured. {0}</div>" -f `
                $(if (-not $baseline.Checked) { 'The security baseline did not run on this review.' }
                  else { 'The baseline snapshot predates the security baseline. Changes will be reported from the next review onward.' }))
        }
        elseif ($blRows.Count -eq 0) {
            C '<div class="same-note"><b>No change.</b> Every security baseline check has the same result as at the start of this window.</div>'
        }
        else {
            C '<table><tr><th style="width:36%">Check</th><th style="width:24%">Area</th><th style="width:20%">Was</th><th style="width:20%">Now</th></tr>'
            foreach ($r in $blRows) {
                C ("<tr><td>{0}</td><td class='sub'>{1}</td><td class='was'>{2}</td><td class='now'>{3}</td></tr>" -f (HtmlEnc $r.Item), (HtmlEnc $r.Detail), (HtmlEnc $r.Was), (HtmlEnc $r.Now))
            }
            C '</table>'
        }

        if ($totalDrift -eq 0 -and $areaChanged -eq 0) {
            C ("<div class='same-note' style='margin-top:14px'><b>No configuration drift detected.</b> Every item reviewed above is unchanged from {0}.</div>" -f `
                $prevWhen.ToString('MMMM d, yyyy'))
        }
    }
    # ---- control mapping
    C '<h2>Control review and mapping</h2>'
    C '<table><tr><th style="width:22%">Control area</th><th style="width:9%">Status</th><th style="width:27%">Configured by</th><th style="width:42%">Reference</th></tr>'
    foreach ($fa in $script:FocusAreas) {
        $sf = $snapFocus[$fa.Key]
        $st = if ($sf.Configured) { '<span class="st ok">Configured</span>' } else { '<span class="st no">Not configured</span>' }
        $by = if ($sf.Gpos.Count -gt 0) { (HtmlEnc (($sf.Gpos) -join '; ')) } else { '<span class="sub">No applying GPO</span>' }
        C ("<tr><td><b>{0}.</b> {1}</td><td>{2}</td><td>{3}</td><td>{4}</td></tr>" -f `
            $fa.Letter, (HtmlEnc $fa.Title), $st, $by, (Format-Ref $script:ControlMap[$fa.Key]))
    }
    C ("<tr><td><b>G.</b> Privileged group membership</td><td>{0}</td><td>{1}</td><td>{2}</td></tr>" -f `
        $(if ($privGroups.Count -gt 0) { '<span class="st ok">Reviewed</span>' } else { '<span class="st no">Not checked</span>' }),
        $(if ($privGroups.Count -gt 0) { 'Administrators, Domain Admins, Enterprise Admins, Schema Admins' } else { '<span class="sub">Not collected</span>' }),
        (Format-Ref $script:ControlMap['privileged']))
    C ("<tr><td><b>H.</b> Account provisioning and dormancy</td><td>{0}</td><td>{1}</td><td>{2}</td></tr>" -f `
        $(if ($cleanup.Checked) { '<span class="st ok">Reviewed</span>' } else { '<span class="st no">Not checked</span>' }),
        $(if ($cleanup.Checked) { ("Thresholds: users {0} days, computers {1} days" -f $StaleUserDays, $StaleComputerDays) } else { '<span class="sub">Not collected</span>' }),
        (Format-Ref $script:ControlMap['stale']))
    C ("<tr><td><b>I.</b> User logon restrictions</td><td>{0}</td><td>{1}</td><td>{2}</td></tr>" -f `
        $(if ($null -ne $logonScan) { '<span class="st ok">Reviewed</span>' } else { '<span class="st no">Not checked</span>' }),
        $(if ($null -ne $logonScan) { 'logonHours, logonWorkstations, account expiry' } else { '<span class="sub">Not collected</span>' }),
        (Format-Ref $script:ControlMap['logon']))
    C ("<tr><td><b>J.</b> Domain structure and trusts</td><td>{0}</td><td>{1}</td><td>{2}</td></tr>" -f `
        $(if ($domStruct.Checked) { '<span class="st ok">Reviewed</span>' } else { '<span class="st no">Not checked</span>' }),
        $(if ($domStruct.Checked) { 'Forest position, trusts, accounts and computers shared with connected domains' } else { '<span class="sub">Not collected</span>' }),
        (Format-Ref $script:ControlMap['structure']))
    C ("<tr><td><b>K.</b> Active Directory security baseline</td><td>{0}</td><td>{1}</td><td>{2}</td></tr>" -f `
        $(if ($baseline.Checked) { '<span class="st ok">Reviewed</span>' } else { '<span class="st no">Not checked</span>' }),
        $(if ($baseline.Checked) { ('{0} checks; {1} pass, {2} need attention, {3} fail' -f @($baseline.Results).Count, $baseline.Score.Passed, $baseline.Score.Warned, $baseline.Score.Failed) } else { '<span class="sub">Not collected</span>' }),
        (Format-Ref 'FFIEC IS II.C.7 User Security Controls; II.C.2 Technology Design | NIST CSF 2.0 PR.AA, PR.PS, PR.DS, DE.CM | CRI Profile PR.AA, PR.PS, PR.DS, DE.CM | NIST SP 800-53 Rev 5 AC, IA, CM, SC, SI, CP, AU families | CIS Controls v8 2, 3, 4, 5, 6, 8, 11'))

    C '</table>'
    C '<div class="note"><b>On the references:</b> FFIEC citations are to the current IT Examination Handbook booklets. NIST CSF 2.0 gives the Function and Category. CRI Profile references are to the Cyber Risk Institute Profile v2.x at the <i>Category</i> level; the Profile identifies individual requirements as diagnostic statements in the form <span class="mono">FUNCTION.CATEGORY-##.##</span>, so if your institution reports against specific diagnostic statements, add those numbers from your licensed Profile workbook. CIS Controls v8 safeguards are included for institutions whose hardening standard is the Center for Internet Security Benchmarks. These are the default mappings shipped with the script and are a starting point &ndash; confirm them against your institution&rsquo;s own control set and your examiner&rsquo;s expectations. They are defined in one place at the top of the script ($script:ControlMap) and can be edited to match your house citations. Framework names are used for mapping and identification only; no endorsement, certification or affiliation is implied.</div>'

    # ---- open items
    C '<h2>Open items</h2>'
    if ($findings.Count -eq 0) {
        C '<div class="note">No findings were identified in the areas reviewed.</div>'
    }
    else {
        C ("<div class='sub'>{0} item(s), highest severity first. Each has space for management&rsquo;s response &ndash; write it in on the printed copy, or click into the box and type before printing or saving. Item numbers are stable within this report so the committee minutes can refer to them.</div>" -f $findings.Count)
        $oi = 0
        foreach ($f in $findings) {
            $oi++
            C ("<div class='oi {0}'>" -f $f.Sev)
            C ("<div class='oi-head'><span class='oi-num'>OI-{0}</span><span class='sev {1}'>{1}</span><span class='oi-title'>{2}</span></div>" -f `
                $oi, $f.Sev, (HtmlEnc $f.Title))
            C '<div class="oi-body">'
            C ("<div class='oi-detail'>{0}</div>" -f (HtmlEnc $f.Detail))
            C ("<div class='oi-ref'><b>Reference</b>{0}</div>" -f (Format-Ref $f.Ref))
            C '</div>'
            if ($f.Rec) {
                $exRef = ''
                if ($null -ne $f.Exhibit) {
                    $what = if ($f.Exhibit.Type -eq 'list') { ('the list of {0} item(s) to action' -f @($f.Exhibit.Rows).Count) }
                            else { 'current and recommended settings' }
                    $exRef = ("<div class='oi-exref'>&#8594; <a href='#ex-{0}'>See Exhibit OI-{0}</a> &ndash; {1}, with a ready-to-use change request.</div>" -f $oi, $what)
                }
                C ("<div class='oi-rec'><span class='oi-lbl'>Recommendation</span>{0}{1}</div>" -f (HtmlEnc $f.Rec), $exRef)
            }
            C '<div class="oi-resp">'
            C '<div class="oi-lbl">Management response / action</div>'
            C ("<div class='oi-write' contenteditable='true' spellcheck='true' aria-label='Management response for OI-{0}'></div>" -f $oi)
            C '<div class="oi-meta">'
            C '<div class="oi-f"><span class="oi-lbl">Owner</span><div class="oi-line" contenteditable="true"></div></div>'
            C '<div class="oi-f"><span class="oi-lbl">Target date</span><div class="oi-line" contenteditable="true"></div></div>'
            C '<div class="oi-f oi-status"><span class="oi-lbl">Status</span><span class="oi-boxes"><span>&#9744; Open</span><span>&#9744; In progress</span><span>&#9744; Risk accepted</span><span>&#9744; Closed</span></span></div>'
            C '</div>'
            C '</div>'
            C '</div>'
        }
    }

    # ---- sign-off
    C '<h2>Committee review and sign-off</h2>'
    C '<table class="signoff">'
    C '<tr><th style="width:26%">Reviewed by</th><th style="width:26%">Title</th><th style="width:24%">Signature</th><th style="width:24%">Date</th></tr>'
    C '<tr><td></td><td></td><td></td><td></td></tr>'
    C '<tr><td></td><td></td><td></td><td></td></tr>'
    C '<tr><td></td><td></td><td></td><td></td></tr>'
    C '</table>'
    C '<table class="signoff"><tr><th style="width:50%">Committee meeting date</th><th style="width:50%">Minute / agenda reference</th></tr><tr><td></td><td></td></tr></table>'

    # ---- exhibits: one per open item, kept at the back so the report reads cleanly
    $withEx = @()
    $n = 0
    foreach ($f in $findings) { $n++; if ($null -ne $f.Exhibit) { $withEx += [pscustomobject]@{ N = $n; F = $f } } }
    $exCsv = @()

    if ($withEx.Count -gt 0) {
        C '<div class="exhibits">'
        C '<h2>Exhibits</h2>'
        C '<div class="sub">One exhibit per open item, numbered to match. Each shows either the current and recommended settings or the accounts to act on, followed by a change request written so it can be pasted straight into a ticket.</div>'

        $reviewDate = Get-Date -Format 'MMMM d, yyyy'
        foreach ($we in $withEx) {
            $f = $we.F; $x = $f.Exhibit; $num = $we.N
            $lines = @()

            C ("<div class='ex ex-{1}' id='ex-{0}'>" -f $num, $x.Type)
            C ("<div class='ex-head'><span class='ex-num'>Exhibit OI-{0}</span><span class='sev {1}'>{1}</span><span class='ex-title'>{2}</span></div>" -f `
                $num, $f.Sev, (HtmlEnc $f.Title))

            if ($x.Type -eq 'settings') {
                $paths = @($x.Rows | ForEach-Object { $_.Path } | Select-Object -Unique)
                $onePath = ($paths.Count -eq 1)
                if ($onePath) {
                    C ("<div class='ex-where'><b>Where to set it:</b> {0}</div>" -f (HtmlEnc $paths[0]))
                    C '<table class="ex-tbl"><tr><th style="width:36%">Setting</th><th style="width:34%">Current</th><th style="width:30%">Recommended</th></tr>'
                }
                else {
                    C '<table class="ex-tbl"><tr><th style="width:27%">Setting</th><th style="width:24%">Current</th><th style="width:22%">Recommended</th><th style="width:27%">Where to set it</th></tr>'
                }
                foreach ($r in $x.Rows) {
                    $cur = if ($r.Current) { $r.Current } else { '-' }
                    $curCls = if ($cur -eq 'Not configured') { " class='ex-miss'" } else { '' }
                    $pathCell = if ($onePath) { '' } else { ("<td class='ex-path'>{0}</td>" -f (HtmlEnc $r.Path)) }
                    C ("<tr><td><b>{0}</b></td><td{1}>{2}</td><td class='ex-rec'>{3}</td>{4}</tr>" -f `
                        (HtmlEnc $r.Setting), $curCls, ((HtmlEnc $cur) -replace "`n", '<br>'), (HtmlEnc $r.Recommended), $pathCell)
                    $lines += ('- {0}: set to {1}' -f $r.Setting, $r.Recommended)
                    $lines += ('    Currently: {0}' -f (($cur -split "`n") -join '; '))
                    if (-not $onePath) { $lines += ('    Location:  {0}' -f $r.Path) }
                    # a spreadsheet cannot "see below" - give it the actual banner wording
                    $csvRec = $r.Recommended
                    if ($x.Wording -and $r.Setting -like '*Message text*') { $csvRec = (($x.Wording.Trim() -split "`r?`n") | Where-Object { $_ }) -join ' ' }
                    $exCsv += [pscustomobject]@{ OpenItem = "OI-$num"; Severity = $f.Sev; Finding = $f.Title; Item = $r.Setting
                        Current = (($cur -split "`n") -join '; '); Recommended = $csvRec; Location = $r.Path }
                }
                C '</table>'
                if ($x.Wording) {
                    C '<div class="oi-lbl" style="margin-top:10px">Recommended banner wording</div>'
                    C ("<div class='ex-wording'><b>{0}</b><br><br>{1}</div>" -f (HtmlEnc $script:BannerTitle), ((HtmlEnc $x.Wording.Trim()) -replace "`r?`n", '<br>'))
                    $lines += ''
                    $lines += ('    Title: {0}' -f $script:BannerTitle)
                    $lines += '    Text:'
                    foreach ($wl in ($x.Wording.Trim() -split "`r?`n")) { $lines += ('      ' + $wl) }
                }
                if ($onePath) { $lines = @(('Location: {0}' -f $paths[0]), '') + $lines }
                $intro = 'please make the following Group Policy change(s):'
            }
            else {
                $rows = @($x.Rows)
                $cap = 250
                C ("<div class='sub' style='margin:2px 12px 4px'>{0} item(s). {1}</div>" -f $rows.Count, (HtmlEnc $x.Action))
                C '<table class="ex-tbl"><tr>'
                foreach ($c in $x.Columns) { C ("<th>{0}</th>" -f (HtmlEnc $c)) }
                C '</tr>'
                foreach ($r in @($rows | Select-Object -First $cap)) {
                    C '<tr>'
                    foreach ($c in $x.Columns) {
                        $v = "$($r.$c)"
                        $cls = if ($c -in @('Account', 'Computer')) { " class='mono'" } elseif ($c -eq 'Requested action') { " class='ex-rec'" } else { '' }
                        C ("<td{0}>{1}</td>" -f $cls, (HtmlEnc $v))
                    }
                    C '</tr>'
                }
                C '</table>'
                if ($rows.Count -gt $cap) {
                    C ("<div class='sub'>Showing the first {0} of {1}. The complete list is in Open-Items-Exhibits.csv.</div>" -f $cap, $rows.Count)
                }
                $idCol = $x.Columns[0]
                $lines += $x.Action
                $lines += ''
                foreach ($r in $rows) {
                    $nm = if ($r.PSObject.Properties['Name'] -and $r.Name -and $r.Name -ne $r.$idCol) { ' (' + $r.Name + ')' } else { '' }
                    $extra = ''
                    if ($r.PSObject.Properties['Privileged groups'] -and $r.'Privileged groups') { $extra = ' - ' + $r.'Privileged groups' }
                    elseif ($r.PSObject.Properties['Group'] -and $r.Group) { $extra = ' - ' + $r.Group }
                    $lines += ('- {0}{1}{2}' -f $r.$idCol, $nm, $extra)
                    if ($r.PSObject.Properties['Steps']) { foreach ($st in @($r.Steps)) { $lines += ('    * {0}' -f $st) } }
                    $row = [ordered]@{ OpenItem = "OI-$num"; Severity = $f.Sev; Finding = $f.Title; Item = [string]$r.$idCol
                        Current = ''; Recommended = [string]$r.'Requested action'; Location = '' }
                    $exCsv += [pscustomobject]$row
                }
                $intro = ('please action the following {0} item(s):' -f $rows.Count)
            }

            # ---- service account items carry the standard, in the exhibit and the ticket
            if ($x.PSObject.Properties['Standard'] -and $x.Standard) {
                C '<div class="oi-lbl" style="margin:12px 12px 2px">Service account standard &ndash; apply with this change</div>'
                C '<ol class="ex-std">'
                foreach ($sc in $script:ServiceAccountStandard) { C ("<li>{0}</li>" -f (HtmlEnc $sc.Title)) }
                C '</ol>'
                $lines += ''
                $lines += 'Service account standard - apply it to the accounts above, and to every new service account:'
                $k = 0
                foreach ($sc in $script:ServiceAccountStandard) { $k++; $lines += ('{0,2}. {1}. {2}' -f $k, $sc.Title, $sc.How) }
            }

            # ---- the change request, ready to paste into a ticket
            $subject = ('[OI-{0}] {1} - {2}' -f $num, $f.Title, $Domain)
            $body = @()
            $body += ('Per the {0} for {1} dated {2} (open item OI-{3}, severity {4}), {5}' -f `
                $script:ReportTitle, $Domain, $reviewDate, $num, $f.Sev, $intro)
            $body += ''
            $body += $lines
            $body += ''
            $body += ('Reason: {0}' -f $f.Detail)
            if ($f.Rec) { $body += ('Recommendation: {0}' -f $f.Rec) }
            $body += ('Reference: {0}' -f (($f.Ref -split '\|' | ForEach-Object { $_.Trim() }) -join '; '))
            $body += ''
            $body += 'Please record the change, the date completed and who approved it on this ticket, and update the open item in the committee minutes.'
            $ticket = ("Subject: {0}`n`n{1}" -f $subject, ($body -join "`n"))

            C '<div class="oi-lbl ex-tlbl" style="margin-top:12px">Change request</div>'
            C ("<div class='ex-ticket'><button class='ex-copy noprint' type='button' onclick='exCopy(this)'>Copy</button><pre>{0}</pre></div>" -f (HtmlEnc $ticket))
            C '</div>'
        }
        C '</div>'
        C @'
<script>
function exCopy(btn){
  var t = btn.parentNode.querySelector('pre').innerText;
  function done(){ var o = btn.textContent; btn.textContent = 'Copied'; setTimeout(function(){ btn.textContent = o; }, 1400); }
  if (navigator.clipboard && window.isSecureContext) { navigator.clipboard.writeText(t).then(done, fallback); } else { fallback(); }
  function fallback(){
    var a = document.createElement('textarea'); a.value = t; a.style.position = 'fixed'; a.style.opacity = '0';
    document.body.appendChild(a); a.select();
    try { document.execCommand('copy'); done(); } catch (e) { btn.textContent = 'Select and copy'; }
    document.body.removeChild(a);
  }
}
</script>
'@
    }

    C '<footer>'
    C ("Produced with {4}{5} using {0} v{1} on {2}. Directory data read via {3}." -f `
        (HtmlEnc $script:ScriptName), (HtmlEnc $script:ScriptVersion), (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), `
        $(if ($script:AdMode -eq 'LDAP') { 'LDAP' } elseif ($script:AdMode -eq 'Module') { 'the ActiveDirectory module' } else { 'Group Policy only - Active Directory was not reachable' }), `
        (HtmlEnc $script:Brand), $(if ($script:BrandUrl) { ' (' + (HtmlEnc $script:BrandUrl) + ')' } else { '' }))
    $cf = Get-FooterBrandHtml
    if ($cf) { C ("<br>{0}" -f $cf) }
    C ("<br>Supporting detail: <a class='noprint' href='{0}'>{0}</a><span style='display:none'>{0}</span>" -f (HtmlEnc ('{0}.html' -f $script:ReportName)))
    C '</footer>'
    C '</div></body></html>'

    $committeePath = Join-Path $reportDir ('AD-Committee-Review-{0}-{1}.html' -f ($Domain -replace '[^\w\.\-]', '_'), (Get-Date -Format 'yyyyMMdd'))
    [System.IO.File]::WriteAllText($committeePath, $cb.ToString(), (New-Object System.Text.UTF8Encoding($true)))

    # every exhibit row - settings to change and accounts to action - for bulk ticketing
    if (-not $NoCsv -and $exCsv.Count -gt 0) {
        try {
            $exCsv | Select-Object OpenItem, Severity, Finding, Item, Current, Recommended, Location |
                Export-Csv -Path (Join-Path $reportDir 'Open-Items-Exhibits.csv') -NoTypeInformation -Encoding UTF8
        }
        catch { Write-Warn ("Could not write Open-Items-Exhibits.csv: {0}" -f $_.Exception.Message) }
    }

    # the complete, uncapped change list - the HTML tables are capped for print
    if (-not $NoCsv -and $totalDrift -gt 0) {
        try {
            $allDiffs |
                Select-Object @{ n = 'Category'; e = {
                        if ($_.Scope -eq 'User') { 'User account' }
                        elseif ($_.Scope -eq 'Computer') { 'Computer account' }
                        elseif ($_.Scope -eq 'Baseline') { 'Security baseline' }
                        elseif ($script:AreaTitle.ContainsKey($_.Scope)) { ('GPO setting - ' + $script:AreaTitle[$_.Scope]) }
                        else { 'Privileged group' } } },
                    @{ n = 'Scope'; e = { $_.Scope } }, Item, Change, Was, Now,
                    @{ n = 'Detail'; e = { $_.Detail } },
                    @{ n = 'BaselineDate'; e = { $(if ($prevWhen) { $prevWhen.ToString('yyyy-MM-dd') } else { '' }) } },
                    @{ n = 'ComparedOn'; e = { (Get-Date -Format 'yyyy-MM-dd') } },
                    @{ n = 'WindowDays'; e = { $driftAgeDays } } |
                Export-Csv -Path (Join-Path $reportDir 'Drift-Changes.csv') -NoTypeInformation -Encoding UTF8
        }
        catch { Write-Warn ("Could not write Drift-Changes.csv: {0}" -f $_.Exception.Message) }
    }

    # snapshot for the next run to compare against
    try { $snapshot | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $reportDir 'ad-snapshot.json') -Encoding UTF8 }
    catch { Write-Warn ("Could not write the comparison snapshot: {0}" -f $_.Exception.Message) }
}


Write-Host ''
Write-Host ("Done. {0} GPOs, {1} configured settings." -f $records.Count, $totalSettings) -ForegroundColor Green
Write-Host ("Report file   : {0}" -f $indexPath) -ForegroundColor Green
if (-not $SkipCommitteeReport) { Write-Host ("Committee copy: {0}" -f $committeePath) -ForegroundColor Green }
if (-not $SkipPerGpoHtml) { Write-Host ("Per-GPO HTML  : {0}" -f $perGpoDir) -ForegroundColor Green }

if ($ShowWhenDone) { Start-Process $indexPath }
