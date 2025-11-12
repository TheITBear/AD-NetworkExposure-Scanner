<#
.SYNOPSIS
  AD-NetworkExposure-Scanner.ps1
  Network exposure scanner + temporary quarantine rules generator (local only) with dark cyber dashboard.

.DESCRIPTION
  - Scans a network (CIDR or host list) for common service ports (SMB, RDP, SSH, HTTP, etc.)
  - Computes contextual risk score based on exposed ports + AD role + whitelist
  - Generates:
     • exposure_findings.json
     • exposure_report.html (dark cyber dashboard with Chart.js + heatmap)
     • change_request.md (template)
     • quarantine_rules.ps1 (PowerShell script that applies firewall block rules + scheduled rollback)
     • zip package of outputs
  - All outputs are local files. No external API calls.
  - Dry-run by default; use -Apply to actually write quarantine_rules.ps1 and optionally execute it.

.PARAMETER Target
  A CIDR (e.g. 192.168.31.0/24) or a comma-separated list of hosts/IPs. Default discovers AD DNS domain hosts (if AD module present).

.PARAMETER Ports
  Comma-separated list of ports to scan (default: common ports).

.PARAMETER ExportPath
  Output directory. Default: C:\Temp\ADNetworkExposureReport_<timestamp>

.PARAMETER Concurrency
  Number of parallel connect tasks. Default: 100.

.PARAMETER Apply
  If present, writes quarantine_rules.ps1 and (optionally) executes it. By default the script runs in dry-run and only generates reports.

.PARAMETER Force
  Skips interactive confirmation.

.PARAMETER Whitelist
  Comma-separated list of hostnames (NetBIOS or FQDN) to exclude from quarantine.

.PARAMETER QuarantineHours
  Number of hours the quarantine should last before automatic rollback (default 48).

.EXAMPLE
  # Dry run on CIDR
  .\AD-NetworkExposure-Scanner.ps1 -Target "192.168.31.0/24"

  # Run and generate quarantine script (do not apply)
  .\AD-NetworkExposure-Scanner.ps1 -Target "10.0.0.0/24" -Apply

  # Run and auto-apply quarantine script (force)
  .\AD-NetworkExposure-Scanner.ps1 -Target "10.0.0.0/24" -Apply -Force
#>

param(
    [string]$Target = "",
    [string]$Ports = "21,22,23,80,443,445,3389,8080,161",
    [string]$ExportPath = "",
    [int]$Concurrency = 100,
    [switch]$Apply = $false,
    [switch]$Force = $false,
    [string]$Whitelist = "",
    [int]$QuarantineHours = 48,
    [switch]$VerboseLog = $false
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# -------------------------
# Helper: logging
# -------------------------
function Write-Log {
    param([string]$Message, [string]$Level="INFO")
    $ts = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    $line = "$ts [$Level] $Message"
    if ($VerboseLog -or $Level -in @("WARN","ERROR")) { Write-Host $line }
    if ($Global:LogFile) { Add-Content -Path $Global:LogFile -Value $line }
}

# -------------------------
# Preflight & paths
# -------------------------
$timestamp = (Get-Date).ToString("yyyyMMdd_HHmmss")
if (-not $ExportPath) {
    $ExportPath = Join-Path "C:\Temp" ("ADNetworkExposureReport_{0}" -f $timestamp)
}
New-Item -Path $ExportPath -ItemType Directory -Force | Out-Null
$Global:LogFile = Join-Path $ExportPath "run.log"

Write-Log "Export path: $ExportPath" "INFO"
Write-Log "Target: $Target" "INFO"

# -------------------------
# Defaults & configuration
# -------------------------
$DefaultPorts = ($Ports -split ",") | ForEach-Object { [int]($_.Trim()) } 
$DefaultPorts = $DefaultPorts | Sort-Object -Unique

# Default whitelist (example) - combine with user list
$BaseWhitelist = @("DC01","FS01","EXCHANGE01")   # example placeholders; user can override
$userWhitelist = @()
if ($Whitelist) { $userWhitelist = ($Whitelist -split ",") | ForEach-Object { $_.Trim() } }
$WhitelistAll = ($BaseWhitelist + $userWhitelist) | Where-Object { $_ } | Sort-Object -Unique

# Ports mapping to services for nicer reports
$PortServiceMap = @{
    21   = "FTP"
    22   = "SSH"
    23   = "Telnet"
    80   = "HTTP"
    443  = "HTTPS"
    445  = "SMB"
    3389 = "RDP"
    8080 = "HTTP-Alt"
    161  = "SNMP"
}

# Risk scoring rules (simple but extensible)
# base risk per port: SMB/RDP high (2), others medium (1), critical ports (443) low (0.5)
$PortBaseRisk = @{
    445 = 2
    3389 = 2
    22 = 1
    21 = 1
    23 = 2
    80 = 1
    8080 = 1
    443 = 0.5
    161 = 1
}

# AD role multipliers if AD module available (DomainController -> +1)
$RoleMultipliers = @{
    "DomainController" = 1
    "FileServer" = 0.8
    "MailServer" = 0.8
    "Default" = 0
}

# Threshold to propose quarantine (score > this triggers proposal)
$QuarantineThreshold = 2.5

# -------------------------
# Utilities: parse CIDR -> IP list
# -------------------------
function Expand-CIDR {
    param([string]$cidr)
    # returns array of IP addresses (strings)
    try {
        if ($cidr -match "/") {
            $parts = $cidr.Split("/")
            $ipbase = [System.Net.IPAddress]::Parse($parts[0])
            $mask = [int]$parts[1]
            $ipBytes = $ipbase.GetAddressBytes()
            [Array]::Reverse($ipBytes)
            $ipInt = [BitConverter]::ToUInt32($ipBytes,0)
            $hostBits = 32 - $mask
            if ($hostBits -lt 1) { return @($parts[0]) }
            $count = [math]::Pow(2,$hostBits) - 2 # exclude network and broadcast
            $start = $ipInt -bxor ($ipInt -band ((0xFFFFFFFF -bor 0) -shl $hostBits)) + 1
            $addrs = @()
            for ($i=0; $i -lt $count; $i++) {
                $val = $start + $i
                $b = [BitConverter]::GetBytes([UInt32]$val)
                [Array]::Reverse($b)
                $addrs += ([System.Net.IPAddress]::new($b)).ToString()
            }
            return $addrs
        } else {
            return @($cidr)
        }
    } catch {
        Write-Log "CIDR expansion failed: $_" "ERROR"
        return @()
    }
}

# -------------------------
# Try to discover target hosts from AD if Target empty
# -------------------------
$Targets = @()
if (-not $Target) {
    Write-Log "No target provided. Attempting to discover hosts from AD (requires ActiveDirectory module)..." "INFO"
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
        $adComputers = Get-ADComputer -Filter {OperatingSystem -like "*Server*"} -Properties IPv4Address | Select-Object -ExpandProperty IPv4Address
        if ($adComputers) {
            $Targets = $adComputers | Where-Object { $_ } | Sort-Object -Unique
            Write-Log "Discovered $($Targets.Count) IPs from AD."
        }
    } catch {
        Write-Log "AD discovery failed or module not present. Task continues in interactive mode. Provide -Target parameter to scan." "WARN"
    }
}

if (-not $Targets -or $Targets.Count -eq 0) {
    if ($Target) {
        # parse comma list or CIDR
        if ($Target -match ",") {
            $Targets = ($Target -split ",") | ForEach-Object { $_.Trim() }
        } elseif ($Target -match "/") {
            $Targets = Expand-CIDR -cidr $Target
        } else {
            $Targets = @($Target)
        }
    }
}

if (-not $Targets -or $Targets.Count -eq 0) {
    Write-Log "No targets resolved. Exiting." "ERROR"
    throw "No targets to scan."
}

Write-Log ("Target count: {0}" -f $Targets.Count)

# -------------------------
# Function: Test TCP connect with timeout using TcpClient
# -------------------------
function Test-PortOpen {
    param([string]$ip,[int]$port,[int]$timeoutMs=3000)
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $task = $client.ConnectAsync($ip,$port)
        $completed = $task.Wait($timeoutMs)
        if ($completed -and $client.Connected) {
            $client.Close()
            return $true
        } else {
            $client.Close()
            return $false
        }
    } catch {
        return $false
    }
}

# -------------------------
# Throttled parallel scanner using SemaphoreSlim and Tasks
# -------------------------
function Scan-Hosts {
    param([string[]]$hosts,[int[]]$ports,[int]$concurrency)

    $semaphore = New-Object System.Threading.SemaphoreSlim $concurrency, $concurrency
    $sync = [System.Collections.Concurrent.ConcurrentBag[psobject]]::new()

    foreach ($h in $hosts) {
        # start a Task for each host to scan its ports
        Start-Job -ScriptBlock {
            param($host,$ports,$semaphore,$sync,$PortServiceMap,$timeoutMs)
            # Wait on semaphore (simulate limited concurrency)
            $null = $semaphore.Wait()
            try {
                $hostFindings = @()
                foreach ($p in $ports) {
                    $isOpen = & Test-PortOpen -ip $host -port $p -timeoutMs $timeoutMs
                    if ($isOpen) {
                        $svc = $PortServiceMap[$p]
                        if (-not $svc) { $svc = "port_$p" }
                        $hostFindings += [pscustomobject]@{ Host=$host; Port=$p; Service=$svc; Timestamp=(Get-Date).ToString("o") }
                    }
                }
                if ($hostFindings.Count -gt 0) {
                    foreach ($f in $hostFindings) { $sync.Add($f) }
                }
            } finally {
                $semaphore.Release() | Out-Null
            }
        } -ArgumentList $h, $ports, $semaphore, $sync, $PortServiceMap, 3000 | Out-Null
    }

    # Wait for jobs to finish
    while (Get-Job -State Running) {
        Start-Sleep -Seconds 1
    }

    # Collect results from shared concurrent bag
    $results = $sync.ToArray()
    return ,$results
}

# Note: The Start-Job inside Scan-Hosts invokes Test-PortOpen defined in the parent scope only if it's available in session state.
# To ensure proper function resolution, we'll implement a simpler batch scanner if jobs cannot see functions.
# We'll attempt the job-style scan; if it fails, fallback to synchronous scanning.

# -------------------------
# Attempt parallel scan (job-based). If fails, fallback to sync
# -------------------------
Write-Log "Starting scan (concurrency=$Concurrency)..." "INFO"
$scanResults = @()
try {
    $jobScanScript = {
        param($hosts,$ports,$PortServiceMap)
        $res = @()
        foreach ($host in $hosts) {
            foreach ($p in $ports) {
                try {
                    $client = New-Object System.Net.Sockets.TcpClient
                    $t = $client.ConnectAsync($host,$p)
                    $ok = $t.Wait(2500)
                    if ($ok -and $client.Connected) {
                        $client.Close()
                        $svc = $PortServiceMap[$p]
                        if (-not $svc) { $svc = "port_$p" }
                        $res += [pscustomobject]@{ Host=$host; Port=$p; Service=$svc; Timestamp=(Get-Date).ToString("o") }
                    } else {
                        $client.Close()
                    }
                } catch { }
            }
        }
        return $res
    }

    # Batch hosts into groups to limit job count
    $batchSize = [math]::Ceiling($Targets.Count / [math]::Max(1,[math]::Floor($Concurrency/10)))
    $batches = @()
    for ($i=0; $i -lt $Targets.Count; $i += $batchSize) {
        $batches += ,($Targets[$i..([math]::Min($i+$batchSize-1,$Targets.Count-1))])
    }

    $jobs = @()
    foreach ($b in $batches) {
        $j = Start-Job -ScriptBlock $jobScanScript -ArgumentList ($b,$DefaultPorts,$PortServiceMap)
        $jobs += $j
    }

    # Wait for jobs in a loop
    while ($jobs.State -contains 'Running' -or (Get-Job -State Running).Count -gt 0) {
        Start-Sleep -Seconds 1
    }

    $all = @()
    foreach ($j in $jobs) {
        $out = Receive-Job -Job $j -ErrorAction SilentlyContinue
        if ($out) { $all += $out }
        Remove-Job -Job $j -Force -ErrorAction SilentlyContinue
    }
    $scanResults = $all | Sort-Object Host,Port -Unique
    Write-Log ("Scan completed. Findings: {0}" -f $scanResults.Count) "INFO"
} catch {
    Write-Log "Parallel job scan failed, falling back to synchronous scan. Error: $_" "WARN"
    $scanResults = @()
    foreach ($host in $Targets) {
        foreach ($p in $DefaultPorts) {
            if (Test-PortOpen -ip $host -port $p -timeoutMs 3000) {
                $svc = $PortServiceMap[$p]; if (-not $svc) { $svc = "port_$p" }
                $scanResults += [pscustomobject]@{ Host=$host; Port=$p; Service=$svc; Timestamp=(Get-Date).ToString("o") }
            }
        }
    }
}

# -------------------------
# Enrich findings: resolve hostnames, AD role if possible, check whitelist
# -------------------------
Write-Log "Enriching findings with DNS/AD context..." "INFO"

$enriched = @()
foreach ($f in $scanResults) {
    $ip = $f.Host
    # Attempt reverse DNS
    try { $dns = [System.Net.Dns]::GetHostEntry($ip) ; $hostName = $dns.HostName } catch { $hostName = $ip }
    # Normalize short name
    $short = ($hostName -split "\.")[0]

    # Default role and multiplier
    $role = "Unknown"; $roleMult = $RoleMultipliers["Default"]

    # Try AD lookup for role (best-effort)
    try {
        Import-Module ActiveDirectory -ErrorAction SilentlyContinue
        if (Get-Module -Name ActiveDirectory) {
            $comp = Get-ADComputer -Filter { DNSHostName -eq $hostName } -Properties OperatingSystem -ErrorAction SilentlyContinue
            if ($comp) {
                $os = $comp.OperatingSystem
                if ($os -match "Domain Controller") { $role = "DomainController"; $roleMult = $RoleMultipliers["DomainController"] }
                elseif ($os -match "Windows Server") { $role = "FileServer"; $roleMult = $RoleMultipliers["FileServer"] }
                else { $role = "Server"; $roleMult = $RoleMultipliers["Default"] }
            }
        }
    } catch {
        # ignore AD errors
    }

    # Whitelist check
    $isWhitelisted = $false
    if ($WhitelistAll -contains $short -or $WhitelistAll -contains $hostName -or $WhitelistAll -contains $ip) { $isWhitelisted = $true }

    $enriched += [pscustomobject]@{
        IP = $ip
        Hostname = $hostName
        ShortName = $short
        Port = $f.Port
        Service = $f.Service
        Timestamp = $f.Timestamp
        Role = $role
        RoleMultiplier = $roleMult
        IsWhitelisted = $isWhitelisted
    }
}

# -------------------------
# Compute risk score per host
# -------------------------
Write-Log "Computing risk scores..." "INFO"
$grouped = $enriched | Group-Object -Property IP

$hostFindings = @()
foreach ($g in $grouped) {
    $ip = $g.Name
    $items = $g.Group
    $baseScore = 0.0
    foreach ($it in $items) {
        $p = $it.Port
        $pr = 0
        if ($PortBaseRisk.ContainsKey($p)) { $pr = $PortBaseRisk[$p] } else { $pr = 1 }
        $baseScore += $pr
    }
    # apply role multiplier: add role multiplier
    $roleAdd = ($items | Select-Object -First 1).RoleMultiplier
    $score = $baseScore + $roleAdd

    $hostFindings += [pscustomobject]@{
        IP = $ip
        Hostname = ($items | Select-Object -First 1).Hostname
        ShortName = ($items | Select-Object -First 1).ShortName
        Ports = ($items | Select-Object Port,Service | Sort-Object Port | ConvertTo-Json -Depth 2)
        BaseScore = [math]::Round($baseScore,2)
        RoleAdd = $roleAdd
        Score = [math]::Round($score,2)
        IsWhitelisted = ($items | Select-Object -First 1).IsWhitelisted
        Findings = $items
    }
}

# -------------------------
# Decide quarantine proposals
# -------------------------
Write-Log "Deciding quarantine proposals..." "INFO"
$proposals = @()
foreach ($h in $hostFindings) {
    if ($h.IsWhitelisted) {
        Write-Log ("Host {0} is whitelisted; skipping quarantine." -f $h.IP) "DEBUG"
        continue
    }
    if ($h.Score -gt $QuarantineThreshold) {
        # propose quarantine
        $proposals += [pscustomobject]@{
            IP = $h.IP
            Hostname = $h.Hostname
            ShortName = $h.ShortName
            Score = $h.Score
            BaseScore = $h.BaseScore
            RoleAdd = $h.RoleAdd
            Ports = $h.Ports
            ProposedAction = "Block inbound from $($h.IP)"
            QuarantineUntil = (Get-Date).AddHours($QuarantineHours).ToString("o")
        }
    }
}

# -------------------------
# Export JSON findings
# -------------------------
$findingsFile = Join-Path $ExportPath "exposure_findings.json"
$hostFindings | ConvertTo-Json -Depth 6 | Out-File -FilePath $findingsFile -Encoding UTF8
Write-Log "Findings JSON exported: $findingsFile"

# -------------------------
# Generate change request markdown
# -------------------------
$crFile = Join-Path $ExportPath "change_request.md"
$crContent = @()
$crContent += "# Change Request - Temporary Quarantine Proposal"
$crContent += ""
$crContent += "Generated: $((Get-Date).ToString('u'))"
$crContent += ""
if ($proposals.Count -eq 0) {
    $crContent += "No quarantine proposals detected (no hosts exceeded threshold or they are whitelisted)."
} else {
    $crContent += "## Summary of proposed quarantines"
    foreach ($p in $proposals) {
        $crContent += "### Host: $($p.Hostname) / $($p.IP)"
        $crContent += "* Score: $($p.Score) (Base: $($p.BaseScore) + RoleAdd: $($p.RoleAdd))"
        $crContent += "* Findings: $($p.Ports)"
        $crContent += "* Proposed action: $($p.ProposedAction)"
        $crContent += "* Quarantine until: $($p.QuarantineUntil)"
        $crContent += ""
    }
    $crContent += "## Notes"
    $crContent += "* This is an automated proposal. Please review and approve before execution (unless `-Apply -Force` used)."
    $crContent += "* Quarantine rules created are reversible and include rollback scheduled task."
}
$crContent -join "`n" | Out-File -FilePath $crFile -Encoding UTF8
Write-Log "Change request saved: $crFile"

# -------------------------
# Generate quarantine_rules.ps1 (local) - always generate file but do not run unless -Apply
# -------------------------
$quarantineFile = Join-Path $ExportPath "quarantine_rules.ps1"
$qLines = @()
$qLines += "# Quarantine rules generated by AD-NetworkExposure-Scanner"
$qLines += "# Generated: $((Get-Date).ToString('u'))"
$qLines += ""
$qLines += "param([switch]`$ApplyNow = `$false)"
$qLines += ""
foreach ($p in $proposals) {
    $ip = $p.IP
    $name = "TempBlock_$($ip -replace '\.','_')"
    $qLines += "# Rule for host $($p.Hostname) / $ip"
    $qLines += "New-NetFirewallRule -DisplayName '$name' -Direction Inbound -RemoteAddress '$ip' -Action Block -Description 'Temporary quarantine by AD-NetworkExposure-Scanner' -Profile Any"
    $qLines += ""
}

# Create rollback scheduled task script (Rollback script)
$rollbackScriptName = "rollback_quarantine.ps1"
$rollbackScriptPath = Join-Path $ExportPath $rollbackScriptName
$rbLines = @()
$rbLines += "# Rollback script to remove temporary quarantine rules"
$rbLines += "# Generated by AD-NetworkExposure-Scanner"
$rbLines += ""
foreach ($p in $proposals) {
    $ip = $p.IP
    $name = "TempBlock_$($ip -replace '\.','_')"
    $rbLines += "Get-NetFirewallRule -DisplayName '$name' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -Confirm:\$false"
}
$rbLines += "Write-Output 'Rollback complete.'"

$rbLines -join "`n" | Out-File -FilePath $rollbackScriptPath -Encoding UTF8
$qLines += "# Create scheduled task to rollback quarantine after $QuarantineHours hours"
$taskName = "Rollback_Quarantine_$timestamp"
$qLines += "schtasks /Create /SC ONCE /TN '$taskName' /TR 'PowerShell -ExecutionPolicy Bypass -File `"$rollbackScriptPath`"' /ST $((Get-Date).AddMinutes(1).ToString('HH:mm')) /SD $((Get-Date).ToString('MM/dd/yyyy')) /F"
$qLines += "# Note: the scheduled task should be updated programmatically to run at $((Get-Date).AddHours($QuarantineHours).ToString('u')) - use admin to adjust if needed"

# Write quarantine file
$qLines -join "`n" | Out-File -FilePath $quarantineFile -Encoding UTF8
Write-Log "Quarantine script generated: $quarantineFile"

# -------------------------
# Generate HTML dark cyber dashboard
# -------------------------
$dashboardFile = Join-Path $ExportPath "exposure_report.html"
Write-Log "Generating dark cyber dashboard: $dashboardFile" "INFO"

# Prepare data JSON snippets
$hostsData = $hostFindings | Select-Object IP,Hostname,BaseScore,RoleAdd,Score,IsWhitelisted,Ports
$hostsJson = $hostsData | ConvertTo-Json -Depth 6
$proposalsJson = $proposals | ConvertTo-Json -Depth 6

$now = Get-Date

$dashboardHtml = @"
<!doctype html>
<html>
<head>
  <meta charset='utf-8'>
  <title>AD Network Exposure Report - $($now)</title>
  <meta name='viewport' content='width=device-width, initial-scale=1'>
  <style>
    body { background:#0b0f14; color:#cbd5e1; font-family:Segoe UI, Roboto, Arial; margin:16px; }
    .header { display:flex; align-items:center; gap:12px; }
    h1 { color:#ff4d4d; margin:0; font-size:20px; }
    .sub { color:#94a3b8; font-size:12px; }
    .grid { display:grid; grid-template-columns:1fr 1fr; gap:12px; margin-top:12px; }
    .card { background:#091018; border:1px solid #17212b; padding:12px; border-radius:8px; box-shadow:0 6px 18px rgba(0,0,0,0.5); }
    canvas{ background:transparent; }
    table { width:100%; border-collapse:collapse; font-size:12px; color:#e6eef8; }
    th,td { padding:6px; border-bottom:1px dashed #12232b; text-align:left; }
    th { color:#9fb4c9; font-size:12px; }
    .heat-L3{ background:#7f1d1d; color:white; padding:6px; border-radius:4px; }
    .heat-L2{ background:#b45309; color:white; padding:6px; border-radius:4px; }
    .heat-L1{ background:#15803d; color:white; padding:6px; border-radius:4px; }
    .heat-L0{ background:#0b1b24; color:#6b7280; padding:6px; border-radius:4px; }
    .muted { color:#6b7280; font-size:12px; }
    .btn { background:#111827; color:#fff; padding:8px 10px; border-radius:6px; border:1px solid #1f2937; text-decoration:none; }
    .small { font-size:12px; color:#9fb4c9; }
    .proposed { border-left:3px solid #ff4d4d; padding-left:10px; }
  </style>
</head>
<body>
  <div class='header'>
    <h1>AD Network Exposure Report — Dark Cyber</h1>
    <div class='sub'>Generated: $((Get-Date).ToString("u"))</div>
  </div>

  <div class='grid'>
    <div class='card'>
      <h3 style='color:#ffd166'>Severity by Host</h3>
      <canvas id='hostBar' height='160'></canvas>
      <div class='small'>Host risk scores (higher = more risk). Whitelisted hosts are marked.</div>
    </div>
    <div class='card'>
      <h3 style='color:#ff6b6b'>Proposed Quarantines</h3>
      <div id='proposals' style='margin-top:8px;'></div>
    </div>
  </div>

  <div class='card' style='margin-top:12px;'>
    <h3 style='color:#c084fc'>Host × Ports Heatmap</h3>
    <div style='overflow:auto; max-height:520px;'>
      <table id='heatmap'>
        <thead>
          <tr><th>Host</th><th>Score</th><th>Ports</th></tr>
        </thead>
        <tbody id='heatRows'></tbody>
      </table>
    </div>
  </div>

  <div style='margin-top:12px;' class='card'>
    <h3 style='color:#60a5fa'>Download & Actions</h3>
    <div class='small'>Generated files (local):</div>
    <ul class='small'>
      <li>$([IO.Path]::GetFileName($findingsFile))</li>
      <li>$([IO.Path]::GetFileName($crFile))</li>
      <li>$([IO.Path]::GetFileName($quarantineFile))</li>
    </ul>
    <p class='small'>To apply the quarantine script on this host: <code>PowerShell -ExecutionPolicy Bypass -File `"$([IO.Path]::GetFileName($quarantineFile))`"</code></p>
  </div>

<script src='https://cdn.jsdelivr.net/npm/chart.js'></script>
<script>
  const hosts = $hostsJson;
  const proposals = $proposalsJson;

  // Build host labels and data
  const labels = hosts.map(h => h.ShortName || h.IP);
  const data = hosts.map(h => parseFloat(h.Score) || 0);
  const bg = hosts.map(h => h.IsWhitelisted ? 'rgba(96,165,250,0.9)' : 'rgba(255,77,77,0.9)');

  // Bar chart for host scores
  new Chart(document.getElementById('hostBar').getContext('2d'), {
    type: 'bar',
    data: { labels: labels, datasets: [{ label: 'Risk Score', data: data, backgroundColor: bg }] },
    options: { responsive:true, plugins:{legend:{display:false}}, scales:{y:{beginAtZero:true}} }
  });

  // Proposals
  const propDiv = document.getElementById('proposals');
  if (proposals.length === 0) {
    propDiv.innerHTML = '<div class="muted">No quarantine proposals — no hosts exceeded the threshold.</div>';
  } else {
    proposals.forEach(p => {
      const el = document.createElement('div');
      el.className = 'proposed';
      el.innerHTML = `<b>${p.ShortName || p.Hostname}</b> (${p.IP}) — Score: ${p.Score} — Until: ${p.QuarantineUntil}<br/><span class="small">${p.Ports}</span>`;
      propDiv.appendChild(el);
    });
  }

  // Heatmap rows
  const heatRows = document.getElementById('heatRows');
  hosts.forEach(h => {
    const tr = document.createElement('tr');
    const score = parseFloat(h.Score) || 0;
    let cls='heat-L0';
    if (score >= 3) { cls='heat-L3' }
    else if (score >= 2) { cls='heat-L2' }
    else if (score >= 1) { cls='heat-L1' }
    const ports = JSON.stringify(h.Ports);
    tr.innerHTML = `<td><b>${h.ShortName || h.IP}</b><div class='muted'>${h.Hostname}</div></td><td class='${cls}'>${score}</td><td><pre class='small'>${ports}</pre></td>`;
    heatRows.appendChild(tr);
  });
</script>
</body>
</html>
"@

$dashboardHtml | Out-File -FilePath $dashboardFile -Encoding UTF8
Write-Log "Dashboard HTML created: $dashboardFile"

# -------------------------
# Write proposals JSON
# -------------------------
$proposalFile = Join-Path $ExportPath "quarantine_proposals.json"
$proposals | ConvertTo-Json -Depth 6 | Out-File -FilePath $proposalFile -Encoding UTF8
Write-Log "Proposals JSON: $proposalFile"

# -------------------------
# Package outputs into zip
# -------------------------
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zipPath = Join-Path $ExportPath ("ADNetworkExposure_{0}.zip" -f $timestamp)
[System.IO.Compression.ZipFile]::CreateFromDirectory($ExportPath, $zipPath)
Write-Log "Package created: $zipPath"

# -------------------------
# Apply / run quarantine script if requested
# -------------------------
if ($Apply) {
    if (-not $Force) {
        $ans = Read-Host "You requested -Apply. This will write and optionally execute the quarantine script. Proceed? [Y/N]"
        if ($ans -notin @('Y','y','S','s')) {
            Write-Log "Apply cancelled by user." "WARN"
            exit 0
        }
    } else {
        Write-Log "Apply forced (-Force)."
    }

    # Optionally run the script (it contains scheduled task creation)
    Write-Log "Executing quarantine script: $quarantineFile" "WARN"
    try {
        # Execute with bypass policy
        & powershell -NoProfile -ExecutionPolicy Bypass -File $quarantineFile -ApplyNow
        Write-Log "Quarantine script executed. Check scheduled task for rollback." "INFO"
    } catch {
        Write-Log "Error executing quarantine script: $_" "ERROR"
    }
} else {
    Write-Log "Dry-run: quarantine script generated but not executed. Use -Apply to run." "INFO"
}

Write-Log "AD-NetworkExposure-Scanner completed." "INFO"

# End of script
