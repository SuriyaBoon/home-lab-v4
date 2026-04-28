#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Comprehensive Windows Security Audit Tool v2.0

.DESCRIPTION
    Performs an in-depth security audit of the local system including:
    - Firewall, Defender, BitLocker, Windows Updates
    - User accounts, open ports, critical services
    - Password policy, scheduled tasks, startup programs
    - Remote computer support via -ComputerName parameter
    - JSON export, HTML report, and console summary

.PARAMETER ComputerName
    One or more remote computer names to audit. Defaults to local machine.

.PARAMETER ReportPath
    Path for the HTML report. Defaults to C:\Scripts\Security-Audit-Report.html

.PARAMETER ExportJson
    If specified, also exports raw audit data as JSON.

.PARAMETER JsonPath
    Path for JSON export. Defaults to same folder as report.

.EXAMPLE
    .\Security-Audit.ps1
    .\Security-Audit.ps1 -ComputerName Server01,Server02
    .\Security-Audit.ps1 -ExportJson -ReportPath "D:\Reports\audit.html"

.NOTES
    Requires: PowerShell 5.1+, Admin rights, WinRM for remote targets
#>

[CmdletBinding()]
param(
    [string[]]$ComputerName = @($env:COMPUTERNAME),
    [string]$ReportPath     = "C:\Scripts\Security-Audit-Report.html",
    [switch]$ExportJson,
    [string]$JsonPath       = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

# ─────────────────────────────────────────────
# LOGGING
# ─────────────────────────────────────────────
$logLines = [System.Collections.Generic.List[string]]::new()

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $ts  = Get-Date -Format "HH:mm:ss"
    $line = "[$ts][$Level] $Message"
    $logLines.Add($line)

    $color = switch ($Level) {
        "INFO"    { "Cyan"    }
        "OK"      { "Green"   }
        "WARN"    { "Yellow"  }
        "ERROR"   { "Red"     }
        "SECTION" { "Magenta" }
        default   { "White"   }
    }
    Write-Host $line -ForegroundColor $color
}

# ─────────────────────────────────────────────
# HELPER: Safe remote invoke
# ─────────────────────────────────────────────
function Invoke-SafeRemote {
    param([string]$Computer, [scriptblock]$Block, [string]$Label)
    try {
        if ($Computer -eq $env:COMPUTERNAME) {
            return & $Block
        } else {
            return Invoke-Command -ComputerName $Computer -ScriptBlock $Block -ErrorAction Stop
        }
    } catch {
        Write-Log "[$Computer] Failed to collect '$Label': $_" "ERROR"
        return $null
    }
}

# ─────────────────────────────────────────────
# AUDIT FUNCTIONS
# ─────────────────────────────────────────────

function Get-FirewallAudit($Computer) {
    Write-Log "[$Computer] Checking Firewall..." "INFO"
    $data = Invoke-SafeRemote $Computer {
        Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction
    } "Firewall"

    $issues = @()
    if ($data) {
        $disabled = $data | Where-Object { $_.Enabled -eq $false }
        foreach ($p in $disabled) { $issues += "Profile '$($p.Name)' is DISABLED" }
        $allowInbound = $data | Where-Object { $_.DefaultInboundAction -eq 'Allow' }
        foreach ($p in $allowInbound) { $issues += "Profile '$($p.Name)' allows all inbound by default" }
    }
    return @{ Data = $data; Issues = $issues; Score = if ($data -and ($data | Where-Object {$_.Enabled}).Count -eq 3) { 15 } else { 0 } }
}

function Get-DefenderAudit($Computer) {
    Write-Log "[$Computer] Checking Windows Defender..." "INFO"
    $data = Invoke-SafeRemote $Computer {
        Get-MpComputerStatus | Select-Object `
            AntivirusEnabled, RealTimeProtectionEnabled, IoavProtectionEnabled,
            AntispywareEnabled, AntivirusSignatureLastUpdated, NISEnabled,
            BehaviorMonitorEnabled, TamperProtectionSource
    } "Defender"

    $issues = @()
    $score  = 0
    if ($data) {
        if ($data.AntivirusEnabled)          { $score += 8  } else { $issues += "Antivirus is DISABLED" }
        if ($data.RealTimeProtectionEnabled) { $score += 7  } else { $issues += "Real-Time Protection is OFF" }
        if ($data.BehaviorMonitorEnabled)    { $score += 3  } else { $issues += "Behavior Monitor is OFF" }
        if ($data.TamperProtectionSource -eq 'Signatures') { $score += 2 }

        $sigAge = (Get-Date) - $data.AntivirusSignatureLastUpdated
        if ($sigAge.TotalDays -gt 7)  { $issues += "Signatures are $([int]$sigAge.TotalDays) days old!" }
        if ($sigAge.TotalDays -gt 3)  { Write-Log "[$Computer] Defender signatures may be outdated ($([int]$sigAge.TotalDays)d)" "WARN" }
    } else {
        $issues += "Could not retrieve Defender status"
    }
    return @{ Data = $data; Issues = $issues; Score = $score }
}

function Get-BitLockerAudit($Computer) {
    Write-Log "[$Computer] Checking BitLocker..." "INFO"
    $data = Invoke-SafeRemote $Computer {
        Get-BitLockerVolume -ErrorAction SilentlyContinue |
            Select-Object MountPoint, ProtectionStatus, EncryptionMethod, VolumeStatus, EncryptionPercentage
    } "BitLocker"

    $issues = @()
    $score  = 0
    if ($data) {
        $systemDrive = $data | Where-Object { $_.MountPoint -eq $env:SystemDrive }
        if ($systemDrive -and $systemDrive.ProtectionStatus -eq 'On') {
            $score += 15
        } else {
            $issues += "System drive ($env:SystemDrive) is NOT BitLocker protected"
        }
        $unprotected = $data | Where-Object { $_.ProtectionStatus -ne 'On' }
        foreach ($v in $unprotected) { $issues += "Volume '$($v.MountPoint)' is not encrypted" }
    } else {
        $issues += "BitLocker not available or not configured"
    }
    return @{ Data = $data; Issues = $issues; Score = $score }
}

function Get-UpdatesAudit($Computer) {
    Write-Log "[$Computer] Checking Windows Updates..." "INFO"
    $data = Invoke-SafeRemote $Computer {
        Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 15 HotFixID, Description, InstalledOn
    } "Updates"

    $issues = @()
    $score  = 0
    if ($data -and $data.Count -gt 0) {
        $latest = $data | Select-Object -First 1
        if ($latest.InstalledOn) {
            $daysSince = ((Get-Date) - [datetime]$latest.InstalledOn).TotalDays
            if ($daysSince -le 30)  { $score += 10 }
            elseif ($daysSince -le 60) { $score += 5; $issues += "Last update was $([int]$daysSince) days ago — consider updating" }
            else { $issues += "Last update was $([int]$daysSince) days ago — system may be outdated!" }
        }
    } else {
        $issues += "No hotfixes found or could not query update history"
    }
    return @{ Data = $data; Issues = $issues; Score = $score }
}

function Get-UserAudit($Computer) {
    Write-Log "[$Computer] Checking User Accounts..." "INFO"
    $data = Invoke-SafeRemote $Computer {
        Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordLastSet, PasswordRequired, PasswordExpires
    } "Users"

    $issues = @()
    $score  = 0
    if ($data) {
        $guest = $data | Where-Object { $_.Name -eq 'Guest' -and $_.Enabled }
        if (-not $guest) { $score += 5 } else { $issues += "Guest account is ENABLED — disable it!" }

        $admin = $data | Where-Object { $_.Name -eq 'Administrator' -and $_.Enabled }
        if ($admin) { $issues += "Built-in Administrator account is enabled — rename or disable" }

        $noPassRequired = $data | Where-Object { $_.Enabled -and -not $_.PasswordRequired }
        foreach ($u in $noPassRequired) { $issues += "User '$($u.Name)' has no password required" }

        $stale = $data | Where-Object {
            $_.Enabled -and $_.LastLogon -and ((Get-Date) - $_.LastLogon).TotalDays -gt 90
        }
        foreach ($u in $stale) { $issues += "User '$($u.Name)' hasn't logged in for 90+ days" }
    }
    return @{ Data = $data; Issues = $issues; Score = $score }
}

function Get-PortsAudit($Computer) {
    Write-Log "[$Computer] Checking Open Ports..." "INFO"
    $data = Invoke-SafeRemote $Computer {
        $connections = Get-NetTCPConnection -State Listen |
            Select-Object LocalAddress, LocalPort, OwningProcess

        $connections | ForEach-Object {
            $proc = try { (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Name } catch { "Unknown" }
            [PSCustomObject]@{
                LocalAddress   = $_.LocalAddress
                LocalPort      = $_.LocalPort
                OwningProcess  = $_.OwningProcess
                ProcessName    = $proc
            }
        } | Sort-Object LocalPort | Select-Object -First 30
    } "Ports"

    $riskyPorts = @{
        21   = "FTP (unencrypted)"
        23   = "Telnet (unencrypted)"
        135  = "RPC Endpoint Mapper"
        139  = "NetBIOS Session"
        445  = "SMB - ensure it's firewalled"
        3389 = "RDP - ensure it's firewalled if not needed"
        5985 = "WinRM HTTP"
        5986 = "WinRM HTTPS"
    }

    $issues = @()
    if ($data) {
        foreach ($conn in $data) {
            if ($riskyPorts.ContainsKey([int]$conn.LocalPort) -and $conn.LocalAddress -eq '0.0.0.0') {
                $issues += "Port $($conn.LocalPort) open on all interfaces: $($riskyPorts[[int]$conn.LocalPort])"
            }
        }
    }
    return @{ Data = $data; Issues = $issues; Score = 0 }
}

function Get-ServicesAudit($Computer) {
    Write-Log "[$Computer] Checking Critical Services..." "INFO"
    $data = Invoke-SafeRemote $Computer {
        $critical = @('MpsSvc','WinDefend','BFE','EventLog','wuauserv','Spooler','RemoteRegistry')
        Get-Service -Name $critical -ErrorAction SilentlyContinue |
            Select-Object Name, DisplayName, Status, StartType
    } "Services"

    $issues = @()
    $score  = 0
    if ($data) {
        $winDefend = $data | Where-Object { $_.Name -eq 'WinDefend' -and $_.Status -eq 'Running' }
        if ($winDefend) { $score += 5 }

        $remoteReg = $data | Where-Object { $_.Name -eq 'RemoteRegistry' -and $_.Status -eq 'Running' }
        if ($remoteReg) { $issues += "RemoteRegistry service is RUNNING — consider disabling" }

        $stopped = $data | Where-Object {
            $_.Status -ne 'Running' -and $_.Name -in @('MpsSvc','WinDefend','BFE','EventLog')
        }
        foreach ($s in $stopped) { $issues += "Critical service '$($s.DisplayName)' is NOT running!" }
    }
    return @{ Data = $data; Issues = $issues; Score = $score }
}

function Get-StartupAudit($Computer) {
    Write-Log "[$Computer] Checking Startup Programs..." "INFO"
    $data = Invoke-SafeRemote $Computer {
        $items = @()
        $regPaths = @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
        )
        foreach ($path in $regPaths) {
            if (Test-Path $path) {
                $props = Get-ItemProperty -Path $path
                $props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object {
                    $items += [PSCustomObject]@{
                        Location = $path -replace 'HKLM:\\|HKCU:\\',''
                        Name     = $_.Name
                        Command  = $_.Value
                    }
                }
            }
        }
        $items
    } "Startup"

    return @{ Data = $data; Issues = @(); Score = 0 }
}

function Get-PasswordPolicyAudit($Computer) {
    Write-Log "[$Computer] Checking Password Policy..." "INFO"
    $data = Invoke-SafeRemote $Computer {
        $raw = net accounts 2>&1
        $policy = [ordered]@{}
        foreach ($line in $raw) {
            if ($line -match '^(.+?)\s{2,}(.+)$') {
                $policy[$Matches[1].Trim()] = $Matches[2].Trim()
            }
        }
        $policy
    } "PasswordPolicy"

    $issues = @()
    $score  = 0
    if ($data) {
        $minLen = $data['Minimum password length']
        if ($minLen -and [int]$minLen -ge 12) { $score += 5 }
        elseif ($minLen -and [int]$minLen -gt 0) { $issues += "Minimum password length is $minLen — recommend 12+" }
        else { $issues += "No minimum password length set!" }

        $maxAge = $data['Maximum password age (days)']
        if ($maxAge -and $maxAge -ne 'Unlimited' -and [int]$maxAge -le 90) { $score += 3 }
        elseif ($maxAge -eq 'Unlimited') { $issues += "Password never expires — set a max age policy" }

        $history = $data['Length of password history maintained']
        if ($history -and [int]$history -ge 5) { $score += 2 } else { $issues += "Password history is low — recommend 5+ remembered" }
    }
    return @{ Data = $data; Issues = $issues; Score = $score }
}

# ─────────────────────────────────────────────
# HTML REPORT GENERATOR
# ─────────────────────────────────────────────
function ConvertTo-HtmlTable($data) {
    if (-not $data) { return "<p class='no-data'>No data available</p>" }
    $obj = @($data)
    if ($obj.Count -eq 0) { return "<p class='no-data'>No data available</p>" }

    $props = $obj[0].PSObject.Properties.Name
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.Append("<table><thead><tr>")
    foreach ($p in $props) { [void]$sb.Append("<th>$p</th>") }
    [void]$sb.Append("</tr></thead><tbody>")

    foreach ($row in $obj) {
        [void]$sb.Append("<tr>")
        foreach ($p in $props) {
            $val = $row.$p
            $cellClass = ""
            if ($val -eq $true  -or $val -eq 'Running' -or $val -eq 'On')  { $cellClass = " class='cell-good'" }
            if ($val -eq $false -or $val -eq 'Stopped' -or $val -eq 'Off') { $cellClass = " class='cell-bad'" }
            [void]$sb.Append("<td$cellClass>$val</td>")
        }
        [void]$sb.Append("</tr>")
    }
    [void]$sb.Append("</tbody></table>")
    return $sb.ToString()
}

function ConvertTo-IssueList($issues) {
    if (-not $issues -or $issues.Count -eq 0) {
        return "<p class='no-issues'>&#10003; No issues detected</p>"
    }
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.Append("<ul class='issues'>")
    foreach ($i in $issues) { [void]$sb.Append("<li>&#9888; $i</li>") }
    [void]$sb.Append("</ul>")
    return $sb.ToString()
}

function New-HtmlReport {
    param($Computer, $Results, $Score, $MaxScore, $AuditDate, $LogContent)

    $scoreClass  = if ($Score -ge 80) { "score-good" } elseif ($Score -ge 55) { "score-warn" } else { "score-bad" }
    $scoreLabel  = if ($Score -ge 80) { "Good"       } elseif ($Score -ge 55) { "Fair"       } else { "At Risk"  }
    $allIssues   = $Results.Values | ForEach-Object { $_.Issues } | Where-Object { $_ }
    $issueCount  = ($allIssues | Measure-Object).Count

    return @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Security Audit &mdash; $Computer</title>
<style>
  :root {
    --bg:#f0f2f5; --card:#fff; --text:#1a1a2e; --muted:#6c757d;
    --border:#dee2e6; --green:#1a7a4a; --green-bg:#d4edda;
    --yellow:#856404; --yellow-bg:#fff3cd; --red:#842029; --red-bg:#f8d7da;
    --blue:#0d6efd; --blue-bg:#e7f1ff; --accent:#003366;
  }
  * { box-sizing:border-box; margin:0; padding:0; }
  body { font-family:'Segoe UI',system-ui,sans-serif; background:var(--bg); color:var(--text); font-size:14px; line-height:1.5; }
  a { color:var(--blue); }

  /* Layout */
  .wrapper { max-width:1300px; margin:auto; padding:24px 16px; }
  header { background:var(--accent); color:#fff; padding:20px 28px; border-radius:10px 10px 0 0; display:flex; align-items:center; gap:16px; }
  header h1 { font-size:22px; font-weight:600; }
  header .meta { margin-left:auto; text-align:right; font-size:13px; opacity:.85; }
  .body-grid { background:var(--card); border:1px solid var(--border); border-top:none; border-radius:0 0 10px 10px; }

  /* Score band */
  .score-band { display:flex; align-items:center; gap:20px; padding:20px 28px; border-bottom:1px solid var(--border); }
  .score-circle { width:90px; height:90px; border-radius:50%; display:flex; flex-direction:column; align-items:center; justify-content:center; flex-shrink:0; }
  .score-circle .num  { font-size:26px; font-weight:700; line-height:1; }
  .score-circle .max  { font-size:12px; opacity:.75; }
  .score-good { background:var(--green-bg); color:var(--green); }
  .score-warn { background:var(--yellow-bg); color:var(--yellow); }
  .score-bad  { background:var(--red-bg);   color:var(--red);   }
  .score-bar-wrap { flex:1; }
  .score-bar-wrap h2 { font-size:17px; margin-bottom:6px; }
  .score-bar-outer { height:12px; background:var(--border); border-radius:6px; overflow:hidden; }
  .score-bar-inner { height:100%; border-radius:6px; transition:width 1s ease; }
  .bar-good { background:#1a7a4a; }
  .bar-warn { background:#e6a800; }
  .bar-bad  { background:#c0392b; }

  /* Issues panel */
  .issues-panel { padding:16px 28px; border-bottom:1px solid var(--border); background:#fffdf0; }
  .issues-panel h3 { color:var(--yellow); margin-bottom:8px; font-size:15px; }
  .issues-panel p  { color:var(--muted); font-size:13px; }

  /* Nav tabs */
  .tab-nav { display:flex; flex-wrap:wrap; gap:4px; padding:12px 28px; border-bottom:1px solid var(--border); background:#f8f9fa; }
  .tab-btn { padding:6px 14px; border:1px solid var(--border); background:#fff; border-radius:20px; cursor:pointer; font-size:13px; transition:all .15s; }
  .tab-btn:hover  { background:var(--blue-bg); border-color:var(--blue); }
  .tab-btn.active { background:var(--accent); color:#fff; border-color:var(--accent); }

  /* Sections */
  .sections { padding:20px 28px; }
  .section { display:none; }
  .section.active { display:block; }
  .section h2 { font-size:16px; font-weight:600; color:var(--accent); margin-bottom:12px; border-bottom:2px solid var(--accent); padding-bottom:6px; }

  /* Tables */
  table { width:100%; border-collapse:collapse; font-size:13px; margin-bottom:16px; }
  th { background:var(--accent); color:#fff; padding:9px 12px; text-align:left; font-weight:500; }
  td { padding:8px 12px; border-bottom:1px solid var(--border); }
  tr:hover td { background:#f8f9fa; }
  .cell-good { color:var(--green); font-weight:600; }
  .cell-bad  { color:var(--red);   font-weight:600; }
  .no-data   { color:var(--muted); font-style:italic; padding:10px 0; }

  /* Issues list */
  ul.issues { list-style:none; margin-bottom:12px; }
  ul.issues li { padding:6px 10px; margin-bottom:4px; background:var(--red-bg); border-left:3px solid #c0392b; border-radius:3px; color:var(--red); font-size:13px; }
  .no-issues { color:var(--green); font-weight:600; padding:6px 0; }

  /* Log section */
  .log-box { background:#1a1a2e; color:#a0d8af; font-family:'Consolas',monospace; font-size:12px; padding:16px; border-radius:6px; max-height:300px; overflow-y:auto; white-space:pre-wrap; }

  footer { text-align:center; padding:16px; color:var(--muted); font-size:12px; border-top:1px solid var(--border); }
</style>
</head>
<body>
<div class="wrapper">
  <header>
    <div>&#128272;</div>
    <div>
      <h1>Security Audit Report</h1>
      <div style="font-size:13px;margin-top:4px;opacity:.85;">Computer: <strong>$Computer</strong></div>
    </div>
    <div class="meta">
      Generated: $AuditDate<br>
      Security Audit Tool v2.0
    </div>
  </header>

  <div class="body-grid">
    <!-- Score band -->
    <div class="score-band">
      <div class="score-circle $scoreClass">
        <span class="num">$Score</span>
        <span class="max">/ $MaxScore</span>
      </div>
      <div class="score-bar-wrap">
        <h2>Security Score: $scoreLabel</h2>
        <div class="score-bar-outer">
          <div class="score-bar-inner bar-$(if($Score -ge 80){'good'}elseif($Score -ge 55){'warn'}else{'bad'})"
               style="width:$(($Score / $MaxScore * 100))%"></div>
        </div>
        <p style="margin-top:6px;font-size:13px;color:var(--muted);">$issueCount issue(s) found. Click the tabs below to review each category.</p>
      </div>
    </div>

    <!-- Issues summary -->
    $(if ($issueCount -gt 0) {
      $issueHtml = ($allIssues | ForEach-Object { "<li>&#9888; $_</li>" }) -join ""
      "<div class='issues-panel'><h3>&#9888; Issues Requiring Attention ($issueCount)</h3><ul class='issues'>$issueHtml</ul></div>"
    } else {
      "<div class='issues-panel' style='background:var(--green-bg)'><h3 style='color:var(--green)'>&#10003; No issues found</h3></div>"
    })

    <!-- Navigation tabs -->
    <div class="tab-nav">
      <button class="tab-btn active" onclick="showTab('firewall',this)">&#128274; Firewall</button>
      <button class="tab-btn" onclick="showTab('defender',this)">&#128737; Defender</button>
      <button class="tab-btn" onclick="showTab('bitlocker',this)">&#128190; BitLocker</button>
      <button class="tab-btn" onclick="showTab('updates',this)">&#128260; Updates</button>
      <button class="tab-btn" onclick="showTab('users',this)">&#128100; Users</button>
      <button class="tab-btn" onclick="showTab('ports',this)">&#128268; Ports</button>
      <button class="tab-btn" onclick="showTab('services',this)">&#9881; Services</button>
      <button class="tab-btn" onclick="showTab('startup',this)">&#9654; Startup</button>
      <button class="tab-btn" onclick="showTab('password',this)">&#128273; Password Policy</button>
      <button class="tab-btn" onclick="showTab('log',this)">&#128196; Audit Log</button>
    </div>

    <!-- Sections -->
    <div class="sections">
      <div id="tab-firewall" class="section active">
        <h2>Firewall Status</h2>
        $(ConvertTo-IssueList $Results['Firewall'].Issues)
        $(ConvertTo-HtmlTable $Results['Firewall'].Data)
      </div>

      <div id="tab-defender" class="section">
        <h2>Windows Defender</h2>
        $(ConvertTo-IssueList $Results['Defender'].Issues)
        $(ConvertTo-HtmlTable $Results['Defender'].Data)
      </div>

      <div id="tab-bitlocker" class="section">
        <h2>BitLocker Encryption</h2>
        $(ConvertTo-IssueList $Results['BitLocker'].Issues)
        $(ConvertTo-HtmlTable $Results['BitLocker'].Data)
      </div>

      <div id="tab-updates" class="section">
        <h2>Recent Windows Updates (Last 15)</h2>
        $(ConvertTo-IssueList $Results['Updates'].Issues)
        $(ConvertTo-HtmlTable $Results['Updates'].Data)
      </div>

      <div id="tab-users" class="section">
        <h2>Local User Accounts</h2>
        $(ConvertTo-IssueList $Results['Users'].Issues)
        $(ConvertTo-HtmlTable $Results['Users'].Data)
      </div>

      <div id="tab-ports" class="section">
        <h2>Open Listening Ports (Top 30)</h2>
        $(ConvertTo-IssueList $Results['Ports'].Issues)
        $(ConvertTo-HtmlTable $Results['Ports'].Data)
      </div>

      <div id="tab-services" class="section">
        <h2>Critical Services</h2>
        $(ConvertTo-IssueList $Results['Services'].Issues)
        $(ConvertTo-HtmlTable $Results['Services'].Data)
      </div>

      <div id="tab-startup" class="section">
        <h2>Startup Programs (Registry)</h2>
        $(ConvertTo-HtmlTable $Results['Startup'].Data)
      </div>

      <div id="tab-password" class="section">
        <h2>Password Policy</h2>
        $(ConvertTo-IssueList $Results['PasswordPolicy'].Issues)
        $(if ($Results['PasswordPolicy'].Data) {
          $rows = ($Results['PasswordPolicy'].Data.GetEnumerator() | ForEach-Object { "<tr><td><strong>$($_.Key)</strong></td><td>$($_.Value)</td></tr>" }) -join ""
          "<table><thead><tr><th>Setting</th><th>Value</th></tr></thead><tbody>$rows</tbody></table>"
        })
      </div>

      <div id="tab-log" class="section">
        <h2>Audit Log</h2>
        <div class="log-box">$LogContent</div>
      </div>
    </div>
  </div>
  <footer>Security Audit Tool v2.0 &mdash; Generated $AuditDate</footer>
</div>

<script>
function showTab(id, btn) {
  document.querySelectorAll('.section').forEach(s => s.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.getElementById('tab-' + id).classList.add('active');
  btn.classList.add('active');
}
</script>
</body>
</html>
"@
}

# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────
$maxScore  = 100
$allReports = [System.Collections.Generic.List[string]]::new()

foreach ($computer in $ComputerName) {
    Write-Log "═══════════════════════════════════════" "SECTION"
    Write-Log "Starting audit for: $computer" "SECTION"
    Write-Log "═══════════════════════════════════════" "SECTION"

    $auditDate = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $score     = 0

    $results = [ordered]@{
        Firewall       = Get-FirewallAudit      $computer
        Defender       = Get-DefenderAudit      $computer
        BitLocker      = Get-BitLockerAudit     $computer
        Updates        = Get-UpdatesAudit       $computer
        Users          = Get-UserAudit          $computer
        Ports          = Get-PortsAudit         $computer
        Services       = Get-ServicesAudit      $computer
        Startup        = Get-StartupAudit       $computer
        PasswordPolicy = Get-PasswordPolicyAudit $computer
    }

    foreach ($key in $results.Keys) { $score += $results[$key].Score }
    $score = [Math]::Min($score, $maxScore)

    # Determine report path for this computer
    $ext          = [System.IO.Path]::GetExtension($ReportPath)
    $base         = [System.IO.Path]::GetFileNameWithoutExtension($ReportPath)
    $dir          = [System.IO.Path]::GetDirectoryName($ReportPath)
    $thisReport   = if ($ComputerName.Count -gt 1) { Join-Path $dir "$base-$computer$ext" } else { $ReportPath }

    # Generate HTML
    $logContent = ($logLines -join "`n")
    $html = New-HtmlReport -Computer $computer -Results $results -Score $score `
                            -MaxScore $maxScore -AuditDate $auditDate -LogContent $logContent

    # Ensure output directory exists
    $outDir = [System.IO.Path]::GetDirectoryName($thisReport)
    if (-not (Test-Path $outDir)) {
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null
        Write-Log "Created output directory: $outDir" "INFO"
    }

    $html | Out-File $thisReport -Encoding UTF8
    Write-Log "HTML report saved: $thisReport" "OK"

    # Optional JSON export
    if ($ExportJson) {
        $jsonFile = if ($JsonPath) { $JsonPath } else { $thisReport -replace '\.html$','.json' }
        $export = [ordered]@{
            Computer  = $computer
            AuditDate = $auditDate
            Score     = $score
            MaxScore  = $maxScore
            Results   = $results | ForEach-Object {
                $h = [ordered]@{}
                foreach ($k in $_.Keys) {
                    $h[$k] = @{ Score = $_[$k].Score; Issues = $_[$k].Issues; Data = $_[$k].Data }
                }
                $h
            }
        }
        $export | ConvertTo-Json -Depth 10 | Out-File $jsonFile -Encoding UTF8
        Write-Log "JSON export saved: $jsonFile" "OK"
    }

    $allReports.Add($thisReport)

    # Console summary
    $color = if ($score -ge 80) {"Green"} elseif ($score -ge 55) {"Yellow"} else {"Red"}
    Write-Host "`n  Security Score for $computer`: $score/$maxScore" -ForegroundColor $color
    $allIssues = $results.Values | ForEach-Object { $_.Issues } | Where-Object { $_ }
    if ($allIssues) {
        Write-Host "  Issues found:" -ForegroundColor Yellow
        foreach ($i in $allIssues) { Write-Host "    ⚠ $i" -ForegroundColor Yellow }
    }
}

Write-Log "═══════════════════════════════════════" "SECTION"
Write-Log "All audits complete." "OK"

# Open reports in browser
foreach ($r in $allReports) {
    Start-Process $r
}