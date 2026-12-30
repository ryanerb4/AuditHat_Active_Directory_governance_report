# AuditHat — Active Directory & Group Policy Audit Report for IT Committees

**One PowerShell script. No install, no modules to download, no agent, no database, no cloud service.**
Copy `Export-ADAuditReport.ps1` to a domain controller, run it, and you get a complete Active Directory
and Group Policy audit report plus a print-ready **IT Committee report** — with change tracking,
management response boxes, and control mapping to **FFIEC**, **NIST CSF 2.0**, the **CRI Profile** and
**CIS Controls v8**.

Built for community banks, credit unions and the MSPs that serve them — but it runs against any
Active Directory domain.

| | |
|---|---|
| **What it is** | A single `.ps1` file. Nothing else is needed. |
| **What it does** | Read-only audit of every GPO, every user, privileged groups, service accounts and logon restrictions |
| **What you get** | Two self-contained HTML reports + CSV exports you can hand to an auditor |
| **Change tracking** | Differential tables over a rolling window (default 30 days), not "since last run" |
| **Version** | **3.21.0** — script last updated 2026-12-30. See [Version history](#version-history). |
| **License** | Apache 2.0 |

---

## Why this exists

Every bank and credit union IT examination asks the same questions about Active Directory. Who has
administrative access, and did it change since the last review? Is account lockout turned on? How long
before an idle session locks? Can service accounts log on at a console? Which accounts are stale? Is the
logon banner actually displayed? Examiners from the FFIEC agencies, the NCUA, state regulators and
third-party IT auditors ask for this evidence every cycle, and most institutions rebuild it by hand each
time from GPMC screenshots and ADUC exports.

This script was written to answer those questions in one pass, in the format auditors and examiners
expect, with the control citations they look for already attached. Run it before the exam and hand the
detailed review to the auditor. Run it monthly and the IT Committee report drops straight into the
committee packet, with change tracking and management response boxes ready for the minutes. It saves
hours every review cycle and gives the committee a consistent document to approve.

---

## See it before you run it

Two complete sample reports are in [`samples/`](samples/). Every domain, account, computer and GPO in
them is fictional.

| Sample | Download |
|---|---|
| **Detailed review** — the left-nav application | [`samples/sample-detailed-report.html`](samples/sample-detailed-report.html) |
| **IT Committee report** — the print-ready packet | [`samples/sample-committee-review.html`](samples/sample-committee-review.html) |

> Download the file and open it in any browser. Both samples are fully self-contained — no server,
> no internet connection, no dependencies. They are exactly what the script writes to disk.

### The detailed review

Auditor focus areas — which GPO configures each thing an examiner asks about, and whether it is
actually applying:

![Auditor focus areas](docs/img/01-focus-areas.png)

The complete user inventory auditors ask for, with clickable filter tiles, search, CSV export and a
print button that drops the sidebar:

![All user accounts](docs/img/03-all-users.png)

Per-user logon restrictions — logon hours drawn as a 7×24 grid, workstation limits and account expiry:

![User logon restrictions](docs/img/02-logon-restrictions.png)

Service account review — what looks like a service account, and whether anything actually stops it
signing in at a console or over RDP:

![Service accounts](docs/img/04-service-accounts.png)

### The IT Committee report

A separate, print-ready document for the IT Committee / IT Steering Committee packet:

![Committee cover and executive summary](docs/img/05-committee-cover.png)

**Change tracking** — five differential tables covering control areas, Group Policy settings,
privileged group membership, user accounts and computer accounts. Each one says plainly what changed
**and what did not**:

![Change over the last 30 days](docs/img/06-change-tracking.png)

Every open item carries a recommendation and a ruled **management response / action** box — type into
it in the browser, or print it and write in it:

![Open item with management response box](docs/img/07-open-item.png)

And every open item has an exhibit at the back with current vs recommended settings and a change
request written so it pastes straight into a ticket:

![Exhibit with change request](docs/img/08-exhibit.png)

---

## Step-by-step: running your first report

### 1. Get the script

Download [`Export-ADAuditReport.ps1`](Export-ADAuditReport.ps1) — click the file above, then the
**Download raw file** button. That one file is the whole tool.

### 2. Copy it to a domain controller

Or to any domain-joined machine with **RSAT: Group Policy Management Tools** and **RSAT: Active
Directory module for Windows PowerShell** installed. A domain controller already has both.

Put it somewhere simple, like `C:\Temp\`.

### 3. Open PowerShell as an administrator

Right-click **Windows PowerShell** → **Run as administrator**.

### 4. Unblock the file

Windows marks files downloaded from the internet. Clear that flag once:

```powershell
Unblock-File C:\Temp\Export-ADAuditReport.ps1
```

### 5. Allow the script to run in this session

This changes nothing permanently — it applies only to the PowerShell window you have open:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

### 6. Run it

```powershell
cd C:\Temp
.\Export-ADAuditReport.ps1
```

That is it. No parameters are required — it discovers the domain it is joined to.

### 7. Open the reports

Everything lands in a timestamped folder under `C:\AuditHatReports\`:

```
C:\AuditHatReports\AD-Report-corp.yourbank.local-20261024\
    AD-Report-corp.yourbank.local-20261024.html        <- detailed review (open this first)
    AD-Committee-Review-corp.yourbank.local-20261024.html  <- the committee packet
    PerGPO\<gpo name>.html                             <- native GPMC report for each GPO
    GPO-Settings.csv  GPO-Scope.csv                    <- every setting, every link
    AllUsers.csv                                       <- the full user inventory
    PrivilegedGroups.csv  ServiceAccounts.csv
    Baseline.csv                                       <- every security baseline check and result
    FrameworkAnalysis.csv                              <- every framework reference and the checks behind it
    LogonRestrictions.csv  Cleanup-*.csv
    Drift-Changes.csv                                  <- every change in the window
    ad-snapshot.json                                   <- state for the next run's comparison
```

Double-click either HTML file. They are self-contained — you can email them, drop them on SharePoint,
or print them to PDF for the board packet.

### 8. Run it again next month — same output folder

The first run writes a baseline. Every run after that compares against the state recorded
**`-DriftDays` ago (default 30)** — not against the previous run — and the committee report fills in
with what changed and what stayed the same.

```powershell
.\Export-ADAuditReport.ps1 -OutputPath C:\AuditHatReports -ShowWhenDone
```

Point every run at the same `-OutputPath` so it can find the earlier snapshots. Schedule it monthly
with Task Scheduler and the committee packet writes itself.

---

## What the reports cover

### AD security baseline

41 Active Directory hardening checks anchored on **NIST CSF 2.0** and the **CRI Profile**. Each check's
expected value comes from **NIST SP 800-53 Rev 5** and **NIST SP 800-63B**, and each carries its FFIEC and
CIS Controls v8 reference. The checks are grouped into seven areas, each scored:

| Area | Examples |
|---|---|
| Authentication and passwords | Password length and age, lockout, reversible encryption, MFA (management-attested), admin PSO |
| Account hygiene | Blank-password flag, Kerberos pre-authentication (AS-REP roasting), DES, krbtgt password age, Guest |
| Privileged access | Kerberoastable admins, Protected Users, Schema Admins, operator groups, unconstrained delegation, DCSync rights, AdminSDHolder, GPO editors |
| Directory configuration | Functional level, MachineAccountQuota, Pre-Windows 2000 access, Recycle Bin, tombstone lifetime, trust SID filtering, LAPS coverage |
| Domain controller hardening | SMB signing, LDAP signing and channel binding, NTLM level, LM hashes, Print Spooler, DC operating systems |
| Platform support | Computers on Windows versions past end of support |
| Resilience and monitoring | Age of the last AD backup, audit policy |

The **detailed review** lists every check with what was found, what is expected, the affected accounts
and the references. The **committee review** shows a score per area, the top risks in plain English, and
an open item with a change request for every check that fails or needs attention. Changes in any check's
result appear in the change-tracking section.

Passwords follow current NIST guidance: a maximum password age of **365 days or longer, up to never
expires**, meets the standard; never-expiring passwords need MFA. MFA usually lives outside Active
Directory (Duo, Entra ID), so record management's attestation in `$script:MfaAttestation` near the top
of the script; the reports label it *management-attested*. Thresholds are set in the same block.

Domain controller settings are read from Group Policy by default. Add `-ScanDomainControllers` to read
the value each domain controller is actually using (remote registry and service status, read-only).

### Framework analysis

The same results turned around by framework, for the auditor or examiner who asks "show me PR.AA-05"
or "how do you meet AC-6". The *Framework analysis* view in the detailed review has one table each for
**NIST CSF 2.0 / CRI Profile** (by subcategory), **NIST SP 800-53 Rev 5** (by control, with
enhancements), the **FFIEC IT Examination Handbook** (by section) and **CIS Controls v8** (by
safeguard). Each reference shows the checks that evidence it and whether it is *met*, *partly met* or
*not met*. A CSF function overview states plainly what a directory review covers (Protect in depth,
parts of Identify and Detect) and what it cannot (Govern, Respond, Recover), with the other reviews in
the report (focus areas A–F, privileged groups, cleanup, service accounts) shown against their CSF
categories.

### Auditor focus areas (A–F)

| | Area | What it answers |
|---|---|---|
| **A** | Password policy | Domain policy and fine-grained password policies (PSOs) for administrators |
| **B** | Account lockout | Threshold, duration, reset counter — and whether lockout is disabled entirely |
| **C** | Audit policy and event logs | Basic and advanced audit subcategories, log size and retention |
| **D** | Inactivity | Machine inactivity limit, screen-saver lock, RDP idle session limits |
| **E** | USB and removable storage | Removable Storage Access policy and device installation restrictions |
| **F** | Logon banner | Legal notice text **and** title — Windows shows nothing unless both are set |

### Plus

- **Privileged group membership** — Administrators, Domain Admins, Enterprise Admins, Schema Admins,
  including accounts inherited through nested groups, with disabled accounts, non-expiring passwords
  and stale logons flagged. This is the **administrator change report** examiners ask for.
- **Service account review** — which accounts look like service accounts (SPN, naming convention,
  non-expiring password, description), whether any GPO denies them interactive logon, and a score for
  each account against a written **service account standard**: interactive logon denied, *Log On To*
  limited to named hosts, a named owner, password rotation, a long-password PSO, no privileged groups,
  hardened Kerberos and restricted delegation. gMSA/sMSA accounts meet the standard by design.
- **All users** — the complete user account inventory auditors request, filterable and exportable.
- **User logon restrictions** — logonHours as a 7×24 grid, logonWorkstations, account expiry. Accounts
  whose schedule denies every hour are tagged *Can never sign in* here, in the service account review
  and in the user inventory; a saved schedule that allows every hour is listed as informational, not
  as a restriction.
- **Cleanup** — disabled accounts still holding group membership, stale users, stale computers.
- **Full GPO inventory** — every setting, every link, scope and security filtering, plus the native
  GPMC report per GPO.
- **Unlinked GPOs** — configured but applying to nothing.

Every view has search, filter, **Export this view to CSV** and **Print this view** (which drops the
navigation sidebar). The report distinguishes **"not checked"** from **"none found"** everywhere — so
a blank section never reads as a clean bill of health.

---

## Framework and control mapping

Every control area in the committee report carries citations to the frameworks examiners and auditors
work from:

| Framework | How it is referenced |
|---|---|
| **FFIEC IT Examination Handbook** | Information Security booklet section numbers (II.C.7 User Security Controls, II.C.15 Logical Security, II.C.13 Control of Information), plus the Audit and Architecture/Infrastructure/Operations booklets |
| **NIST CSF 2.0** | Function and Category (PR.AA, PR.PS, PR.DS, DE.CM, ID.AM, PR.AT) |
| **CRI Profile v2.x** (Cyber Risk Institute) | Category level, with a note on adding your licensed workbook's diagnostic statement numbers (`FUNCTION.CATEGORY-##.##`) |
| **CIS Controls v8** (Center for Internet Security) | Safeguard numbers, plus the matching CIS Benchmark settings |

The mappings live in one hashtable (`$script:ControlMap`) near the top of the script. Edit it once to
match your institution's house citations and every report uses yours.

> Framework names are used for mapping and identification only. No endorsement, certification or
> affiliation is implied.

---

## Change tracking that holds up in a committee meeting

"What changed since last time?" is the wrong question when runs are irregular. This reports against a
**fixed window** instead:

- Compares today against the most recent snapshot that is **at least `-DriftDays` old** (default 30).
- If no snapshot is that old yet, it uses the earliest one available and **says so**, including the
  actual number of days covered.
- Reports in five differential tables: control areas, Group Policy settings, privileged group
  membership, user accounts, computer accounts.
- Each table states explicitly when **nothing changed** — "No account was added to or removed from
  Administrators, Domain Admins, Enterprise Admins or Schema Admins in this window" is a finding the
  committee can minute.
- Headlines are tagged **Worse / Better / Neutral** so the direction is obvious at a glance.

---

## Parameters

All optional.

| Parameter | Default | What it does |
|---|---|---|
| `-Domain` | current domain | FQDN of the domain to inventory |
| `-Server` | PDC emulator | Read from a specific domain controller |
| `-OutputPath` | `C:\AuditHatReports` | Root folder; a timestamped subfolder is created inside it. Before 3.18.0 the default was `C:\GPOReports`; snapshots there are still read for the change comparison |
| `-Name` | all | Wildcard filter on GPO display name, e.g. `-Name '*Baseline*'` |
| `-DriftDays` | `30` | Size of the change-tracking window, in days |
| `-StaleUserDays` | `30` | A user with no logon in this many days is listed as stale |
| `-StaleComputerDays` | `60` | A computer with no check-in in this many days is listed as stale |
| `-UtcOffsetHours` | this machine | UTC offset used to draw the logon-hour grids |
| `-SkipPerGpoHtml` | off | Skip the native GPMC reports — much faster on large domains |
| `-SkipPrivilegedGroups` | off | Skip the privileged group section |
| `-SkipServiceAccounts` | off | Skip the service account review |
| `-SkipCleanup` | off | Skip disabled/stale account views |
| `-SkipUserDrift` | off | Skip per-account differential tables (smaller snapshot file) |
| `-SkipCommitteeReport` | off | Detailed review only |
| `-SkipBaseline` | off | Skip the AD security baseline |
| `-ScanDomainControllers` | off | Read each DC's effective SMB, LDAP, NTLM and Print Spooler settings (needs Remote Registry and RPC to each DC) |
| `-CompareSnapshot` | none | Path(s) to another domain's `ad-snapshot.json` (or its folder) for the Domain comparison view, when that domain cannot be read live through a trust |
| `-SkipDomainStructure` | off | Skip the forest, trust and cross-domain sections |
| `-ProbeSubnets` | off | Also look for domain controllers of unconnected domains by testing TCP 389 across this machine's local /24 subnet(s). Read-only, but it is a port sweep and may raise an IDS or SOC alert |
| `-NoCsv` | off | Skip the flat CSV exports |
| `-NoCsv` | off | Skip the CSV exports |
| `-ShowWhenDone` | off | Open the report in your browser when it finishes |

Full help is in the script:

```powershell
Get-Help .\Export-ADAuditReport.ps1 -Full
```

---

## Requirements

- **Windows PowerShell 5.1** (the version that ships with Windows Server — nothing to install)
- The **GroupPolicy** and **ActiveDirectory** modules — present on every domain controller, or via
  RSAT on a domain-joined workstation
- **Read** permission on the GPOs you want reported, and read access to SYSVOL

**It is read-only.** The script never writes to Active Directory, never modifies a GPO, and never
changes a setting. It only reads and produces files.

Active Directory is read through the ActiveDirectory module when ADWS (TCP 9389) is reachable, and
falls back to LDAP (TCP 389) when it is not. If neither works, the Group Policy sections still run and
the AD sections say **NOT CHECKED** rather than quietly showing nothing.

---

## Rebranding it for your firm

MSPs: the constants at the top of the script control the name, link, tagline, logo, accent color,
report titles and footer. Change them once and every report comes out in your branding.

```powershell
$Branding = @{
    Name           = 'Your Firm'
    Url            = 'https://yourfirm.com'
    Tagline        = 'IT governance reporting'
    LogoUrl        = ''          # data: URI keeps the report self-contained and offline
    Accent         = '#0b5fff'
    ReportTitle    = 'Active Directory & Group Policy Review'
    ReportSubtitle = 'Prepared for IT Committee review'
    PreparedByOrg  = 'Your Firm'
    FooterNote     = ''
    ShowPoweredBy  = $true
}
```

---

## Version history

The version number is set near the top of the script (`$script:ScriptVersion`), printed in the console
banner when it runs, and shown in the footer of every report it produces.

| Version | Date | What changed |
|---|---|---|
| **3.21.0** | 2026-12-30 | **Current release.** Combines the two lines of development: the security baseline, framework analysis and alignment graphs (3.18.0, below) with mass storage, domain structure, domain comparison, Entra ID and Intune, and the computer inventory (3.18.0–3.20.1 on GitHub). Details below. |
| 3.18.0 | 2026-12-30 | AD security baseline: 41 hardening checks anchored on NIST CSF 2.0 and the CRI Profile, scored by area, with open items and change tracking, and a framework analysis view. MFA attestation, and the password-expiry standard of 365 days or longer. Details below. |
| 3.17.0 | 2026-11-04 | A written service account standard: every service account is scored against it, the Service accounts view shows the scorecard and the standard, and the committee review gains an open item and change request per account that falls short. Details below. |
| 3.16.0 | 2026-11-04 | Accounts whose logon hours deny every hour are tagged *Can never sign in* across the logon, service-account and inventory views. Saved schedules that allow every hour are listed as informational instead of being silently skipped. |
| 3.15.0 | 2026-10-15 | Service account review, complete user inventory, CSV export and print on every view. |
| 3.10.0 | 2026-09-29 | Branding block so MSPs can put their own name, logo and colors on the reports. Open items in the committee report gained recommendations, management response boxes and exhibits with copy-to-ticket change requests. The password-filter DLL check was removed. |
| 3.6.0 | 2026-09-20 | Change tracking rewritten as five differential tables over a fixed `-DriftDays` window instead of "since last run". Added `-SkipUserDrift` and `Drift-Changes.csv`. |
| 3.3.0 | 2026-09-18 | First public release: focus areas A–F, privileged groups, logon restrictions, GPO inventory, cleanup views and the committee report. |

### New in 3.21.0

This release merges two versions developed in parallel. Everything in both is kept.

- **Mass storage** view: who removable storage is denied to, and the exceptions, resolved down to
  every user and every computer. `MassStorage.csv` and `MassStorage-Affected.csv`.
- **Domain structure:** *Forest & trusts* (where this domain sits in its forest, every trust and its
  direction, accounts from other domains holding privilege here, and evidence of unconnected
  domains), *Domain comparison* (this domain against a connected one, live through a trust or from
  its snapshot via `-CompareSnapshot`), and *Entra ID & Intune* (directory sync, hybrid join, seamless
  SSO and the Intune auto-enrollment GPO, as far as Active Directory records them). The committee
  review gains a Domain structure and scope section, and control area J. The security baseline is
  now control area K.
- **All computers** inventory view and `AllComputers.csv`. Also `EntraIntune.csv`, `Trusts.csv`,
  `CrossDomain-Accounts.csv`, `CrossDomain-Computers.csv` and `OtherDomain-Indicators.csv`.
- **Logon restrictions** lists every user account, with a *No time restriction* tile, and still lists
  separately the accounts whose saved schedule allows every hour.
- New parameters: `-CompareSnapshot`, `-SkipDomainStructure`, `-ProbeSubnets`, `-NoCsv`.

### New in 3.18.0

- **AD security baseline.** A new *Security baseline* view in the detailed review and a new section in
  the committee review: 41 checks in seven areas, each mapped to NIST CSF 2.0, the CRI Profile, NIST
  SP 800-53 Rev 5, FFIEC and CIS Controls v8. The score weights High checks 3, Medium 2 and Low 1; a
  check that needs attention counts half. Checks that cannot be evaluated say *not checked*, never
  *pass*.
- **Open items.** Every check that fails becomes an open item at its own severity; one that needs
  attention drops a level. Where the report already raises an item for the same condition (lockout
  disabled, stale accounts, audit policy), the check does not raise a second one.
- **Change tracking.** The snapshot records each check's result. A sixth differential table lists the
  checks whose result changed, and the headlines report the score movement.
- **Password expiry.** A maximum password age of 365 days or longer, up to never expires, meets the
  standard. Never-expiring passwords need MFA, recorded in the new `$script:MfaAttestation` block. The
  privileged-group open item for non-expiring passwords now covers only accounts without attested MFA,
  and the Privileged groups view marks the others *MFA attested*.
- **`-ScanDomainControllers`** reads SMB signing, LDAP signing and channel binding, the NTLM level, LM
  hash storage and the Print Spooler from each domain controller. **`-SkipBaseline`** turns the
  baseline off.
- **Framework analysis.** A new view in the detailed review: the baseline results by NIST CSF 2.0 /
  CRI subcategory, NIST SP 800-53 control, FFIEC section and CIS Controls v8 safeguard, each marked
  met, partly met or not met, plus a CSF function overview of what the report does and does not cover.
  **Alignment graphs** show each framework split into met, partly met and not met, and a score bar for
  every reference; the committee review carries the framework alignment chart and the CSF / CRI
  subcategory scores.
- **Default output folder is now `C:\AuditHatReports`** (was `C:\GPOReports`). When `-OutputPath`
  is not given, earlier snapshots in `C:\GPOReports` are still used, so change tracking carries over.
- **New CSVs:** `Baseline.csv`, every check with its result, items and references, and
  `FrameworkAnalysis.csv`, every framework reference with its result and checks.
- **Fix:** in LDAP fallback mode (ADWS unreachable) the cleanup views failed with "Get-LdapVals is not
  recognized". They now run.

### New in 3.17.0

Service accounts are usually required, so the report no longer stops at "is it restricted from
interactive logon". It measures each one against a standard for how a required service account
should be held, and the committee packet asks for exactly the changes each account needs.

- **The standard.** Eleven controls, defined once in `$script:ServiceAccountStandard` near the top
  of the script and editable there:
  1. Use a gMSA wherever the application supports it.
  2. Keep service accounts in one OU and one security group (`$script:SvcGroupName`).
  3. Deny interactive and Remote Desktop logon to that group. Leave *Log on as a service* and
     *Log on as a batch job* alone.
  4. Limit each account to its servers with *Log On To*. Logon hours are deliberately **not** used:
     they block the service itself as well as interactive sign-in.
  5. Record a named owner in the *Manager* field.
  6. Change the password at least every `$script:SvcPasswordMaxAgeDays` days (default 365).
  7. Apply a fine-grained password policy of `$script:SvcMinPasswordLength` or more characters
     (default 25).
  8. Keep service accounts out of privileged groups.
  9. Harden Kerberos: pre-authentication required, AES only for accounts with an SPN.
  10. Restrict delegation: sensitive and cannot be delegated, or constrained only.
  11. Monitor interactive sign-ins and review the list quarterly.
- **Scoring.** Controls 3 to 10 are checked for every account. The view gains a stat tile, a
  control-by-control scorecard, a *Standard* column with one square per control and the gaps spelled
  out, an *Only accounts below the standard* filter, and the full standard at the foot of the page.
  `ServiceAccounts.csv` gains `MeetsStandard`, `StandardGaps`, `LogOnTo` and `Owner`.
- **Committee review.** A new open item, *service account(s) do not meet the service account
  standard*, lists each account with its gaps and the fix for each. Its change request carries the
  per-account steps and the current value they replace. It is High when an account is privileged,
  trusted for unconstrained delegation or does not require Kerberos pre-authentication, and Medium
  otherwise. Every service-account change request, including the existing interactive-logon items,
  now ends with the full standard so it can be applied in the same change. The *no GPO denies
  interactive logon* item gains a settings exhibit naming the two user rights to set.
- **New attributes read** (read-only, both the ActiveDirectory module and LDAP paths):
  `manager`, `userAccountControl`, `msDS-SupportedEncryptionTypes` and `msDS-AllowedToDelegateTo`.

### New in 3.16.0

- **Can never sign in.** An account whose logonHours denies all 168 hours cannot authenticate to the
  domain at any time, by any logon type, so it is in effect disabled while still showing as enabled.
  These accounts were already badged in *User logon restrictions*; they are now also tagged in
  *All users* (and as `LogonHoursDenyAll` in `AllUsers.csv`), counted in the committee summary, and
  treated as **Restricted** in the *Service accounts* review, since the deny-all schedule blocks
  interactive logon just as a GPO deny right would.
- **Schedule set, all hours allowed.** Active Directory stores a 168-hour schedule when the Logon
  Hours dialog is saved unchanged or a restriction is later cleared. Other tools list every account
  with a populated logonHours attribute and so show these as restricted. The report still does not
  count them as restrictions, but it now lists them in an informational block with their own stat
  tile, so the numbers can be reconciled against those tools.

### New in 3.15.0

- **Service account review.** A new view that collects evidence for which accounts look like service
  accounts (service principal names, naming convention, non-expiring password, description) and then
  checks whether any applying GPO denies them interactive logon locally or over Remote Desktop. Managed
  service accounts (gMSA/sMSA) are tagged as already handled. Edit `$script:ServiceAccountNamePatterns`
  to match your naming standard. Skip it with the new `-SkipServiceAccounts` switch.
- **Two new committee findings.** Service accounts that are not restricted from interactive logon
  (rated High if any also hold privileged group membership), and no GPO denying interactive logon to
  service or administrative accounts at all. Both carry a recommendation, an exhibit and a change
  request, and both are mapped to FFIEC IS II.C.7, NIST CSF 2.0 PR.AA, CRI Profile PR.AA and CIS
  Controls v8 5.1 and 5.4.
- **All users.** The complete user account inventory auditors request, with search, clickable
  stat-tile filters and sorting.
- **Export this view to CSV** and **Print this view** on every view in the detailed report. Export
  writes what is currently filtered, not the whole table. Print drops the navigation sidebar.
- **Clickable stat tiles** on *All users* and *User logon restrictions* act as filters.
- **New CSV exports:** `AllUsers.csv`, `ServiceAccounts.csv` and `PrivilegedGroups.csv`, with safer
  quoting of fields that contain commas, quotes or line breaks.

---

## Limitations

- Reports **configured** settings only. The GPO XML report does not contain settings left "Not
  Configured," so absence in this report means absence from Group Policy — not that a setting is unset
  on the endpoint.
- `LastLogonDate` derives from `lastLogonTimestamp`, which replicates lazily and can lag by up to 14
  days. Day counts are approximate by design; the thresholds are deliberately loose because of it.
- The change report compares **snapshots**, not the security event log. It tells you an account was
  added to Domain Admins between two dates; it does not tell you who added it or exactly when. Pair it
  with your SIEM or event-log retention for attribution.
- Account-level differential tables need a baseline snapshot that also recorded account detail. A
  baseline written by an older version, or with `-SkipUserDrift`, is reported as *not measured* rather
  than as *no change*.
- Logon hours are stored in UTC and rendered in local time. Generating during daylight saving shifts
  the grid by an hour relative to a schedule authored under standard time. Use `-UtcOffsetHours` to
  pin it.
- Focus areas match on setting names and category paths. A control implemented through an unusual
  custom ADMX or a preference item may not be matched — open an issue with the setting name and it can
  be added.
- The security baseline reads configuration, not effective state on every computer. Domain controller
  checks read Group Policy unless `-ScanDomainControllers` is used. MFA is taken from management's
  attestation, not detected. The AD backup check reads the marker Active Directory updates when a
  backup uses its VSS writer; backups that bypass the writer are not seen.
- This tool reports configuration. **It is not an audit, a risk assessment, or a substitute for
  either.**

---

## Questions, problems or suggestions

Found a bug, want a control area added, or need it to cite your framework instead?

**Visit [audithat.com](https://audithat.com) and fill out the contact form.** Every suggestion gets
read. You can also open an issue here on GitHub.

---

## Contributing

Issues and pull requests are welcome, particularly:

- **Unmatched settings.** If a control in your environment is implemented in a way the focus areas do
  not catch, open an issue with the setting name and container path and it can be added to the matcher.
- **Control mapping.** Corrections to the FFIEC, NIST CSF 2.0, CRI Profile or CIS Controls v8
  references, with a citation.
- **Directory shapes.** Multi-domain forests, unusual OU structures, and non-English domains are where
  edge cases live.

Please do not attach a real report to an issue. Redact it, or reproduce against a lab domain.

---

## If you like this tool, you will love Pulse by AuditHat

This script covers Active Directory and Group Policy. **Pulse by AuditHat** does the same thing —
baseline, drift and committee-ready reporting — across the rest of the environment:

- **Microsoft 365 and Entra ID** — tenant configuration, Conditional Access, admin roles, MFA coverage
- **Exchange Online** — mailbox permissions, forwarding rules, transport rules, mail flow
- **Intune** — device compliance, configuration profiles, enrollment
- **Firewalls** — rule sets, policy changes, configuration drift
- **Threat protection** — EDR and endpoint security posture
- **Software inventory** — installed applications, versions, end-of-life exposure
- **Network devices** — switches, access points and the rest of the fleet

One set of governance reports for the whole stack, on the same monthly cycle, in the same format your
IT Committee already reads. **[audithat.com](https://audithat.com)**

---

## Author

Built by **Ryan Erb** — [erb.one](https://erb.one)

---

## License

Apache License 2.0. See [LICENSE](LICENSE).

---

<sub>Keywords: Active Directory audit report · Group Policy audit report · GPO report PowerShell ·
IT Committee report · IT Steering Committee report · board report · admin change report ·
administrator account review · privileged access review · service account audit · configuration drift
report · change management report · FFIEC IT Examination Handbook · GLBA · NIST CSF 2.0 ·
CRI Profile · Cyber Risk Institute · CIS Controls v8 · CIS Benchmarks · Center for Internet Security ·
community bank IT audit · credit union IT audit · bank examiner · MSP compliance reporting ·
stale account cleanup · logon banner policy · account lockout policy · password policy audit</sub>
