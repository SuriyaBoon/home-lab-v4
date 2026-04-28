# Security Audit Tool v2.0

A comprehensive PowerShell script for auditing the security posture of Windows machines — locally or remotely. It collects data across nine security categories, calculates a security score out of 100, and produces a polished HTML report (plus an optional JSON export).

---

## Requirements

| Requirement | Details |
|---|---|
| PowerShell | 5.1 or later |
| Privileges | Must be run as **Administrator** |
| Remote targets | WinRM must be enabled on target machines |

---

## Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-ComputerName` | `string[]` | Local machine | One or more remote computer names to audit |
| `-ReportPath` | `string` | `C:\Scripts\Security-Audit-Report.html` | Output path for the HTML report |
| `-ExportJson` | `switch` | Off | Also export raw audit data as a JSON file |
| `-JsonPath` | `string` | Same folder as the report | Custom path for the JSON export |

---

## Usage

```powershell
# Audit the local machine (default)
.\Security-Audit.ps1

# Audit one or more remote computers
.\Security-Audit.ps1 -ComputerName Server01, Server02

# Audit locally, save report to a custom path, and also export JSON
.\Security-Audit.ps1 -ExportJson -ReportPath "D:\Reports\audit.html"

# Audit a remote machine with JSON export to a specific path
.\Security-Audit.ps1 -ComputerName DC01 -ExportJson -JsonPath "D:\Reports\DC01-audit.json"
```

When auditing multiple computers, each report is saved as a separate file — e.g. `Security-Audit-Report-Server01.html`, `Security-Audit-Report-Server02.html`.

---

![Progress](screenshots/Progress.png)



## What It Audits

### 1. 🔥 Firewall
Checks each Windows Firewall profile (Domain, Private, Public) for:
- Whether the profile is enabled
- Whether inbound connections are allowed by default (risky)

**Scoring:** +15 points if all three profiles are enabled.

---

### 2. 🛡️ Windows Defender
Checks the status of Windows Defender including:
- Antivirus and real-time protection enabled
- Behavior monitoring and NIS enabled
- Tamper protection source
- Age of antivirus signature definitions (warns if older than 3 days, flags as issue if older than 7 days)

**Scoring:** Up to 20 points based on enabled protections.

---

### 3. 💾 BitLocker
Checks all drives for BitLocker encryption status:
- Whether the system drive (`C:`) is BitLocker-protected
- Any other volumes that are unencrypted

**Scoring:** +15 points if the system drive is protected.

---

### 4. 🔄 Windows Updates
Retrieves the 15 most recently installed hotfixes and checks:
- How many days since the last update was applied
- Warns if > 30 days, flags as issue if > 60 days

**Scoring:** +10 points if updated within 30 days, +5 points if within 60 days.

---

### 5. 👤 User Accounts
Audits local user accounts for:
- Guest account enabled (should be disabled)
- Built-in Administrator account enabled (should be renamed or disabled)
- Accounts with no password required
- Accounts inactive for 90+ days

**Scoring:** +5 points if the Guest account is disabled.

---

### 6. 🔌 Open Ports
Lists up to 30 listening TCP ports and flags potentially risky ones that are exposed on all interfaces (`0.0.0.0`):

| Port | Risk |
|---|---|
| 21 | FTP (unencrypted) |
| 23 | Telnet (unencrypted) |
| 135 | RPC Endpoint Mapper |
| 139 | NetBIOS Session |
| 445 | SMB |
| 3389 | RDP |
| 5985 | WinRM HTTP |
| 5986 | WinRM HTTPS |

**Scoring:** Informational only (no score contribution).

---

### 7. ⚙️ Critical Services
Monitors the running status of key Windows services:

| Service | Notes |
|---|---|
| `MpsSvc` | Windows Firewall |
| `WinDefend` | Windows Defender |
| `BFE` | Base Filtering Engine |
| `EventLog` | Windows Event Log |
| `wuauserv` | Windows Update |
| `Spooler` | Print Spooler |
| `RemoteRegistry` | Flagged if running (recommend disabling) |

**Scoring:** +5 points if Windows Defender service is running.

---

### 8. 🚀 Startup Programs
Enumerates programs configured to run at startup from these registry locations:
- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`

**Scoring:** Informational only (no score contribution).

---

### 9. 🔑 Password Policy
Reads local password policy via `net accounts` and checks:
- Minimum password length (recommends 12+)
- Maximum password age (flags "Unlimited" as an issue)
- Password history length (recommends 5+)

**Scoring:** Up to 10 points based on policy strength.

---

## Security Score

The total score is capped at **100 points**. Scores are rated as follows:

| Score | Rating | Console Color |
|---|---|---|
| 80 – 100 | ✅ Good | Green |
| 55 – 79 | ⚠️ Fair | Yellow |
| 0 – 54 | ❌ At Risk | Red |

---

## Output

### HTML Report
An interactive, tabbed HTML report is generated at the specified `-ReportPath`. It includes:
- A score circle and progress bar at the top
- A consolidated issues panel listing all findings
- A tab for each audit category with a data table and per-category issue list
- A full audit log tab showing timestamped log entries
- Color-coded cells (green = good, red = bad)

### JSON Export *(optional)*
When `-ExportJson` is specified, a JSON file is saved containing:
- Computer name, audit date, total score
- Per-category score, issues list, and raw data

### Console Output
During execution, color-coded log messages are printed to the console:

| Color | Level | Meaning |
|---|---|---|
| Cyan | INFO | General progress |
| Green | OK | Success |
| Yellow | WARN | Warning |
| Red | ERROR | Failure |
| Magenta | SECTION | Audit section header |

A summary of the final score and all detected issues is printed at the end.

---


![Result](screenshots/Result.png)

## Architecture

```
Security-Audit.ps1
├── Write-Log              # Timestamped, color-coded console logging
├── Invoke-SafeRemote      # Runs script blocks locally or via Invoke-Command
├── Get-FirewallAudit
├── Get-DefenderAudit
├── Get-BitLockerAudit
├── Get-UpdatesAudit
├── Get-UserAudit
├── Get-PortsAudit
├── Get-ServicesAudit
├── Get-StartupAudit
├── Get-PasswordPolicyAudit
├── ConvertTo-HtmlTable    # Renders PSObject data as an HTML table
├── ConvertTo-IssueList    # Renders issue strings as a styled HTML list
└── New-HtmlReport         # Assembles the full HTML report string
```

Each audit function returns a hashtable with three keys:
- `Data` — raw collected data
- `Issues` — list of human-readable issue strings
- `Score` — numeric contribution to the total score

---

## Notes

- The script requires **Administrator** privileges (`#Requires -RunAsAdministrator`).
- For remote audits, **WinRM** must be configured and reachable on the target machines.
- The output directory is created automatically if it does not exist.
- After all audits complete, each HTML report is opened automatically in the default browser.
- `$ErrorActionPreference` is set to `Continue` so a failure in one category does not abort the rest of the audit.