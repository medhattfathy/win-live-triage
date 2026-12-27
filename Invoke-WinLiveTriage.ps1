<#
.SYNOPSIS
    Read-only, zero-dependency Windows Live Triage collector for Tier-less SOC & DFIR analysts.

.DESCRIPTION
    Collects high-signal endpoint triage artifacts into a timestamped evidence folder (CSV + JSON + HTML report)
    with SHA-256 chain-of-custody hashing and optional ZIP packaging for MDE Live Response or CrowdStrike RTR.

    All operations are strictly read-only on the target host (writes only inside -OutputDir).

.PARAMETER OutputDir
    Parent folder where the timestamped Triage_<HOST>_<UTC> folder is created. Defaults to .\triage_output.

.PARAMETER HoursBack
    Lookback window in hours for recent files and Windows Event Logs. Defaults to 24.

.PARAMETER MaxEvents
    Maximum events collected per Windows Event Log channel. Defaults to 300.

.PARAMETER MaxFiles
    Maximum recent suspicious-extension files collected across staging folders. Defaults to 500.

.PARAMETER SkipHashing
    Skip SHA-256 file hashing and Authenticode signature checks for faster snapshots on slow endpoints.

.PARAMETER SkipEventLogs
    Skip Windows Event Log collection.

.PARAMETER SkipBrowserHistory
    Skip browser history and downloads collection (Chrome, Edge, Brave, Firefox).

.PARAMETER SkipWebLogs
    Skip automatic web server log collection (IIS, Apache, Nginx, Tomcat).

.PARAMETER CopyBrowserDbs
    Also save raw copies of discovered browser SQLite history databases under browser_artifacts\ for offline tools (e.g., Hindsight, DB Browser).

.PARAMETER IncludeAllTasks
    Include built-in Microsoft scheduled tasks in persistence_tasks.csv.

.PARAMETER Zip
    Compress the collected evidence folder into a .zip archive and write a .sha256 sidecar file.

.PARAMETER Quiet
    Suppress non-essential console banners (useful in remote shells / automation).

.EXAMPLE
    .\Invoke-WinLiveTriage.ps1 -HoursBack 24 -Zip

.EXAMPLE
    .\Invoke-WinLiveTriage.ps1 -OutputDir C:\Temp\Triage -HoursBack 12 -SkipEventLogs -Zip -Quiet

.NOTES
    Author : Medhat Fathy (medhattfathy)
    License: MIT
#>

[CmdletBinding()]
param(
    [string]$OutputDir = ".\triage_output",
    [ValidateRange(1, 720)][int]$HoursBack = 24,
    [ValidateRange(10, 5000)][int]$MaxEvents = 300,
    [ValidateRange(10, 5000)][int]$MaxFiles = 500,
    [switch]$SkipHashing,
    [switch]$SkipEventLogs,
    [switch]$SkipBrowserHistory,
    [switch]$SkipWebLogs,
    [switch]$CopyBrowserDbs,
    [switch]$IncludeAllTasks,
    [switch]$Zip,
    [switch]$Quiet
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

# ---------------------------------------------------------------------------
# Initialization & Helpers
# ---------------------------------------------------------------------------
$ScriptVersion = "1.0.0"
$StartUtc = (Get-Date).ToUniversalTime()
$HostSafe = ($env:COMPUTERNAME -replace '[^A-Za-z0-9\-_]', '_')
$Stamp = $StartUtc.ToString("yyyyMMdd_HHmmssZ")
$SessionName = "Triage_${HostSafe}_${Stamp}"
$ResolvedParent = [System.IO.Path]::GetFullPath($OutputDir)
$SessionDir = Join-Path $ResolvedParent $SessionName

New-Item -ItemType Directory -Path $SessionDir -Force | Out-Null
$LogPath = Join-Path $SessionDir "collection.log"

$HashCache = @{}
$SigCache = @{}
$Highlights = New-Object System.Collections.Generic.List[object]
$CollectorStats = New-Object System.Collections.Generic.List[object]

$WritablePathRegex = '(?i)(\\AppData\\|\\Temp\\|\\Users\\Public\\|\\ProgramData\\|\\Downloads\\|\\PerfLogs\\)'
$ScriptHostRegex   = '(?i)^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin)\.exe$'
$OfficeBrowserRe   = '(?i)^(winword|excel|powerpnt|outlook|msedge|chrome|firefox|brave)\.exe$'
$EncodedArgRegex   = '(?i)(-enc\b|-encodedcommand|-w\s+hidden|-windowstyle\s+hidden|frombase64string|downloadstring|\biex\b|\birm\b)'

function Write-Log {
    param(
        [string]$Message,
        [ValidateSet("INFO", "WARN", "ERROR")][string]$Level = "INFO"
    )
    $ts = (Get-Date).ToUniversalTime().ToString("o")
    $line = "[$ts] [$Level] $Message"
    Add-Content -Path $LogPath -Value $line -Encoding UTF8
    if (-not $Quiet) {
        $color = switch ($Level) { "WARN" { "Yellow" } "ERROR" { "Red" } default { "Cyan" } }
        Write-Host $line -ForegroundColor $color
    }
}

function Test-IsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($id)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Get-CleanPath {
    param([string]$RawPath)
    if ([string]::IsNullOrWhiteSpace($RawPath)) { return "" }
    $p = $RawPath.Trim()
    if ($p.StartsWith('"')) {
        $end = $p.IndexOf('"', 1)
        if ($end -gt 1) { return $p.Substring(1, $end - 1) }
    }
    $exeMatch = [regex]::Match($p, '^([A-Za-z]:\\[^"]+?\.exe)\b', 'IgnoreCase')
    if ($exeMatch.Success) { return $exeMatch.Groups[1].Value }
    return ($p -split '\s+')[0]
}

function Get-FileSha256Cached {
    param([string]$Path)
    if ($SkipHashing -or [string]::IsNullOrWhiteSpace($Path)) { return "" }
    $clean = Get-CleanPath $Path
    if (-not $clean) { return "" }
    if ($HashCache.ContainsKey($clean)) { return $HashCache[$clean] }
    $hash = ""
    try {
        if (Test-Path -LiteralPath $clean -PathType Leaf) {
            $hash = (Get-FileHash -LiteralPath $clean -Algorithm SHA256 -ErrorAction Stop).Hash
        }
    } catch {
        $hash = ""
    }
    $HashCache[$clean] = $hash
    return $hash
}

function Get-SignatureCached {
    param([string]$Path)
    if ($SkipHashing -or [string]::IsNullOrWhiteSpace($Path)) {
        return [pscustomobject]@{ Status = "Skipped"; Signer = "" }
    }
    $clean = Get-CleanPath $Path
    if (-not $clean) { return [pscustomobject]@{ Status = "Unknown"; Signer = "" } }
    if ($SigCache.ContainsKey($clean)) { return $SigCache[$clean] }
    $info = [pscustomobject]@{ Status = "NotFound"; Signer = "" }
    try {
        if (Test-Path -LiteralPath $clean -PathType Leaf) {
            $sig = Get-AuthenticodeSignature -LiteralPath $clean -ErrorAction Stop
            $signer = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { "" }
            $info = [pscustomobject]@{ Status = [string]$sig.Status; Signer = $signer }
        }
    } catch {
        $info = [pscustomobject]@{ Status = "Error"; Signer = "" }
    }
    $SigCache[$clean] = $info
    return $info
}

function Get-IpScope {
    param([string]$Ip)
    if ([string]::IsNullOrWhiteSpace($Ip)) { return "Unknown" }
    if ($Ip -eq "::1" -or $Ip -eq "0.0.0.0" -or $Ip -eq "::" -or $Ip.StartsWith("127.")) { return "Loopback/Local" }
    if ($Ip -match '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|169\.254\.)') { return "Private" }
    if ($Ip -match '^(fe80:|fc|fd)') { return "Private" }
    return "Public"
}

function Add-Highlight {
    param(
        [ValidateSet("HIGH", "MEDIUM", "LOW")][string]$Severity,
        [string]$Category,
        [string]$Finding,
        [string]$Detail
    )
    $Highlights.Add([pscustomobject]@{
        Severity = $Severity
        Category = $Category
        Finding  = $Finding
        Detail   = $Detail
    })
}

function Test-SafePath {
    param([string]$Path, [string]$PathType = "Any")
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    try {
        return [bool](Test-Path -LiteralPath $Path -PathType $PathType -ErrorAction Stop)
    } catch {
        return $false
    }
}

function Export-ArtifactCsv {
    param([string]$FileName, $Data)
    $path = Join-Path $SessionDir $FileName
    $rows = @()
    if ($null -ne $Data) {
        $rows = @($Data | Where-Object { $null -ne $_ })
    }
    if ($rows.Count -gt 0) {
        $rows | Export-Csv -Path $path -NoTypeInformation -Encoding UTF8
    } else {
        Set-Content -Path $path -Value "" -Encoding UTF8
    }
    return [int]$rows.Count
}

function Invoke-Collector {
    param([string]$Name, [scriptblock]$Action)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $status = "OK"
    $count = 0
    $errMsg = ""
    Write-Log "Starting collector: $Name"
    try {
        $result = @(& $Action)
        if ($result.Count -gt 0) {
            $last = $result[$result.Count - 1]
            if ($last -is [int] -or $last -is [long]) { $count = [int]$last }
        }
    } catch {
        $status = "ERROR"
        $errMsg = $_.Exception.Message
        Write-Log "Collector '$Name' failed: $errMsg" "WARN"
    } finally {
        $sw.Stop()
        $CollectorStats.Add([pscustomobject]@{
            Collector  = $Name
            Status     = $status
            Items      = $count
            DurationMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 0)
            Error      = $errMsg
        })
    }
}

function ConvertTo-HtmlSafe {
    param([string]$Text)
    if ($null -eq $Text) { return "" }
    return [System.Net.WebUtility]::HtmlEncode($Text)
}

# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------
$IsAdmin = Test-IsAdmin
Write-Log "win-live-triage v$ScriptVersion started on $env:COMPUTERNAME (Admin=$IsAdmin, HoursBack=$HoursBack)"
if (-not $IsAdmin) {
    Write-Log "Running without Administrator privileges — some Security/Sysmon logs, process paths, and tasks may be restricted." "WARN"
}

$CutoffUtc = $StartUtc.AddHours(-$HoursBack)

# ---------------------------------------------------------------------------
# 1. System & Security Context
# ---------------------------------------------------------------------------
$SystemInfo = $null
Invoke-Collector "SystemInfo" {
    $osCaption = [System.Environment]::OSVersion.VersionString
    $osVersion = [System.Environment]::OSVersion.Version.ToString()
    $osBuild   = [string][System.Environment]::OSVersion.Version.Build
    $domain    = $env:USERDOMAIN
    $mfg = ""; $model = ""; $lastBootUtc = $null; $uptimeHrs = $null

    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $osCaption = $os.Caption
        $osVersion = $os.Version
        $osBuild   = $os.BuildNumber
        if ($os.LastBootUpTime) {
            $lastBootUtc = $os.LastBootUpTime.ToUniversalTime()
            $uptimeHrs = [math]::Round(($StartUtc - $lastBootUtc).TotalHours, 1)
        }
    } catch {
        Write-Log "CIM Win32_OperatingSystem unavailable; using .NET fallback." "WARN"
    }

    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $domain = $cs.Domain
        $mfg    = $cs.Manufacturer
        $model  = $cs.Model
    } catch {}

    $ips = @()
    try {
        $ips = @(Get-NetIPAddress -ErrorAction Stop |
            Where-Object { $_.AddressState -eq "Preferred" -and $_.IPAddress -notmatch '^(127\.|::1)' } |
            ForEach-Object { "$($_.InterfaceAlias): $($_.IPAddress)" })
    } catch {}

    $defender = $null
    try {
        if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
            $mp = Get-MpComputerStatus -ErrorAction Stop
            $defender = [pscustomobject]@{
                AntivirusEnabled       = $mp.AntivirusEnabled
                RealTimeProtection     = $mp.RealTimeProtectionEnabled
                BehaviorMonitorEnabled = $mp.BehaviorMonitorEnabled
                TamperProtection       = $mp.IsTamperProtected
                SignatureLastUpdated   = if ($mp.AntivirusSignatureLastUpdated) { $mp.AntivirusSignatureLastUpdated.ToUniversalTime().ToString("o") } else { "" }
            }
            if (-not $mp.RealTimeProtectionEnabled) {
                Add-Highlight "HIGH" "Defense" "Windows Defender Real-Time Protection is disabled" "Verify whether another EDR manages AV or if tampering occurred."
            }
        }
    } catch {
        $defender = [pscustomobject]@{ Note = "Unavailable or access denied" }
    }

    $script:SystemInfo = [pscustomobject]@{
        TriageVersion   = $ScriptVersion
        CollectedAtUtc  = $StartUtc.ToString("o")
        HostName        = $env:COMPUTERNAME
        Domain          = $domain
        Manufacturer    = $mfg
        Model           = $model
        OS              = $osCaption
        OSVersion       = $osVersion
        OSBuild         = $osBuild
        LastBootUtc     = if ($lastBootUtc) { $lastBootUtc.ToString("o") } else { "" }
        UptimeHours     = $uptimeHrs
        TimeZone        = [System.TimeZoneInfo]::Local.StandardName
        CurrentUser     = "$env:USERDOMAIN\$env:USERNAME"
        IsAdministrator = $IsAdmin
        IPAddresses     = $ips
        DefenderStatus  = $defender
    }
    $script:SystemInfo | ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $SessionDir "system_info.json") -Encoding UTF8
    return 1
}

# ---------------------------------------------------------------------------
# 2. Running Processes (with parent lineage, hash, signature, flags)
# ---------------------------------------------------------------------------
$ProcessMap = @{}
Invoke-Collector "Processes" {
    $rawProcs = @()
    try {
        $rawProcs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)
    } catch {
        Write-Log "CIM Win32_Process unavailable; falling back to Get-Process." "WARN"
        $rows = @(Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
            $exePath = ""
            try { if ($_.Path) { $exePath = $_.Path } } catch {}
            $sha = Get-FileSha256Cached $exePath
            $sig = Get-SignatureCached $exePath
            $ProcessMap[[int]$_.Id] = $_.ProcessName
            [pscustomobject]@{
                PID         = $_.Id
                PPID        = ""
                ParentName  = ""
                Name        = $_.ProcessName
                Path        = $exePath
                CommandLine = ""
                CreationUtc = ""
                SigStatus   = $sig.Status
                Signer      = $sig.Signer
                SHA256      = $sha
                Flags       = ""
            }
        })
        return (Export-ArtifactCsv "processes.csv" $rows)
    }

    foreach ($p in $rawProcs) {
        $ProcessMap[[int]$p.ProcessId] = $p.Name
    }

    $rows = foreach ($p in $rawProcs) {
        $ppid = [int]$p.ParentProcessId
        $parentName = if ($ProcessMap.ContainsKey($ppid)) { $ProcessMap[$ppid] } else { "<exited:$ppid>" }
        $exePath = if ($p.ExecutablePath) { $p.ExecutablePath } else { "" }
        $cmdLine = if ($p.CommandLine) { $p.CommandLine } else { "" }
        $sha = Get-FileSha256Cached $exePath
        $sig = Get-SignatureCached $exePath

        $flags = New-Object System.Collections.Generic.List[string]
        if ($exePath -match $WritablePathRegex) { $flags.Add("WritablePath") }
        if ($exePath -and $sig.Status -notin @("Valid", "Skipped", "Unknown")) { $flags.Add("UnsignedOrInvalid($($sig.Status))") }
        if ($parentName -match $OfficeBrowserRe -and $p.Name -match $ScriptHostRegex) { $flags.Add("SuspiciousParentChild") }
        if ($cmdLine -match $EncodedArgRegex) { $flags.Add("SuspiciousCmdFlags") }

        if ($flags.Contains("SuspiciousParentChild")) {
            Add-Highlight "HIGH" "Process" "Office/Browser spawned script host: $($p.Name)" "PID=$($p.ProcessId) Parent=$parentName Cmd=$cmdLine"
        } elseif ($flags.Contains("SuspiciousCmdFlags")) {
            Add-Highlight "MEDIUM" "Process" "Suspicious script arguments on $($p.Name)" "PID=$($p.ProcessId) Parent=$parentName Cmd=$cmdLine"
        } elseif ($flags.Contains("WritablePath") -and $sig.Status -ne "Valid" -and $sig.Status -ne "Skipped") {
            Add-Highlight "MEDIUM" "Process" "Unsigned process running from writable path: $($p.Name)" "PID=$($p.ProcessId) Path=$exePath"
        }

        [pscustomobject]@{
            PID          = $p.ProcessId
            PPID         = $ppid
            ParentName   = $parentName
            Name         = $p.Name
            Path         = $exePath
            CommandLine  = $cmdLine
            CreationUtc  = if ($p.CreationDate) { $p.CreationDate.ToUniversalTime().ToString("o") } else { "" }
            SigStatus    = $sig.Status
            Signer       = $sig.Signer
            SHA256       = $sha
            Flags        = ($flags -join "; ")
        }
    }
    return (Export-ArtifactCsv "processes.csv" $rows)
}

# ---------------------------------------------------------------------------
# 3. Network Connections & DNS Cache
# ---------------------------------------------------------------------------
Invoke-Collector "NetworkConnections" {
    $tcp = @()
    try {
        $tcp = @(Get-NetTCPConnection -ErrorAction Stop | ForEach-Object {
            $procName = if ($ProcessMap.ContainsKey([int]$_.OwningProcess)) { $ProcessMap[[int]$_.OwningProcess] } else { "" }
            $scope = Get-IpScope $_.RemoteAddress
            if ($_.State -eq "Established" -and $scope -eq "Public" -and $procName -match $ScriptHostRegex) {
                Add-Highlight "HIGH" "Network" "Script host with active public TCP connection: $procName" "PID=$($_.OwningProcess) Remote=$($_.RemoteAddress):$($_.RemotePort)"
            }
            [pscustomobject]@{
                Protocol      = "TCP"
                State         = [string]$_.State
                LocalAddress  = $_.LocalAddress
                LocalPort     = $_.LocalPort
                RemoteAddress = $_.RemoteAddress
                RemotePort    = $_.RemotePort
                RemoteScope   = $scope
                OwningPID     = $_.OwningProcess
                ProcessName   = $procName
            }
        })
    } catch {
        Write-Log "Get-NetTCPConnection unavailable: $($_.Exception.Message)" "WARN"
    }

    $udp = @()
    try {
        $udp = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | ForEach-Object {
            $procName = if ($ProcessMap.ContainsKey([int]$_.OwningProcess)) { $ProcessMap[[int]$_.OwningProcess] } else { "" }
            [pscustomobject]@{
                Protocol      = "UDP"
                State         = "Bound"
                LocalAddress  = $_.LocalAddress
                LocalPort     = $_.LocalPort
                RemoteAddress = ""
                RemotePort    = ""
                RemoteScope   = ""
                OwningPID     = $_.OwningProcess
                ProcessName   = $procName
            }
        })
    } catch {}

    return (Export-ArtifactCsv "network_connections.csv" (@($tcp) + @($udp)))
}

Invoke-Collector "DnsCache" {
    if (-not (Get-Command Get-DnsClientCache -ErrorAction SilentlyContinue)) { return 0 }
    $rows = @(Get-DnsClientCache -ErrorAction SilentlyContinue | ForEach-Object {
        [pscustomobject]@{
            Entry  = $_.Entry
            Name   = $_.Name
            Type   = $_.Type
            Data   = $_.Data
            Status = $_.Status
            TTL    = $_.TimeToLive
        }
    })
    return (Export-ArtifactCsv "dns_cache.csv" $rows)
}

# ---------------------------------------------------------------------------
# 4. Persistence Mechanisms (Read-Only)
# ---------------------------------------------------------------------------
Invoke-Collector "PersistenceRunKeys" {
    $runPaths = @(
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"
    )
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($rk in $runPaths) {
        if (-not (Test-SafePath $rk "Container")) { continue }
        $props = Get-ItemProperty -LiteralPath $rk -ErrorAction SilentlyContinue
        if ($null -eq $props) { continue }
        foreach ($prop in $props.PSObject.Properties) {
            if ($prop.Name -in @("PSPath", "PSParentPath", "PSChildName", "PSDrive", "PSProvider")) { continue }
            $val = [string]$prop.Value
            $sig = Get-SignatureCached $val
            $sha = Get-FileSha256Cached $val
            $flag = if ($val -match $WritablePathRegex -or $val -match $ScriptHostRegex) { "Review" } else { "" }
            if ($flag -eq "Review" -and $sig.Status -ne "Valid") {
                Add-Highlight "MEDIUM" "Persistence" "Suspicious Run key value: $($prop.Name)" "Key=$rk Value=$val"
            }
            $rows.Add([pscustomobject]@{
                RegistryKey = $rk
                ValueName   = $prop.Name
                Data        = $val
                SigStatus   = $sig.Status
                SHA256      = $sha
                Flag        = $flag
            })
        }
    }
    return (Export-ArtifactCsv "persistence_runkeys.csv" $rows.ToArray())
}

Invoke-Collector "PersistenceStartupFolders" {
    $folders = @(
        [Environment]::GetFolderPath("Startup"),
        [Environment]::GetFolderPath("CommonStartup")
    ) | Where-Object { Test-SafePath $_ "Container" }

    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($f in $folders) {
        Get-ChildItem -LiteralPath $f -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_.Name -eq "desktop.ini") { return }
            $sig = Get-SignatureCached $_.FullName
            $sha = Get-FileSha256Cached $_.FullName
            Add-Highlight "LOW" "Persistence" "Startup folder item: $($_.Name)" "Path=$($_.FullName)"
            $rows.Add([pscustomobject]@{
                Folder       = $f
                FileName     = $_.Name
                FullPath     = $_.FullName
                SizeBytes    = $_.Length
                CreatedUtc   = $_.CreationTimeUtc.ToString("o")
                ModifiedUtc  = $_.LastWriteTimeUtc.ToString("o")
                SigStatus    = $sig.Status
                SHA256       = $sha
            })
        }
    }
    return (Export-ArtifactCsv "persistence_startup.csv" $rows.ToArray())
}

Invoke-Collector "PersistenceScheduledTasks" {
    if (-not (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue)) { return 0 }
    $tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue)
    if (-not $IncludeAllTasks) {
        $tasks = @($tasks | Where-Object { $_.TaskPath -notlike "\Microsoft\*" })
    }
    $rows = foreach ($t in $tasks) {
        $actions = @($t.Actions | ForEach-Object {
            $exec = if ($_.PSObject.Properties["Execute"]) { [string]$_.Execute } else { "" }
            $args = if ($_.PSObject.Properties["Arguments"]) { [string]$_.Arguments } else { "" }
            "$exec $args".Trim()
        }) -join " | "
        $flag = if ($actions -match $WritablePathRegex -or $actions -match $ScriptHostRegex) { "Review" } else { "" }
        if ($flag -eq "Review" -and $t.TaskPath -notlike "\Microsoft\*") {
            Add-Highlight "MEDIUM" "Persistence" "Non-Microsoft scheduled task uses script/writable path: $($t.TaskName)" "Path=$($t.TaskPath) Action=$actions"
        }
        [pscustomobject]@{
            TaskPath    = $t.TaskPath
            TaskName    = $t.TaskName
            State       = [string]$t.State
            Author      = $t.Author
            RunAs       = $t.Principal.UserId
            Actions     = $actions
            Flag        = $flag
        }
    }
    return (Export-ArtifactCsv "persistence_tasks.csv" $rows)
}

Invoke-Collector "PersistenceServices" {
    $svcs = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop |
        Where-Object { $_.PathName -and $_.PathName -notmatch '(?i)^"?C:\\Windows\\system32\\svchost\.exe' })
    $rows = foreach ($s in $svcs) {
        $sig = Get-SignatureCached $s.PathName
        $sha = Get-FileSha256Cached $s.PathName
        $flag = if ($s.PathName -match $WritablePathRegex) { "WritablePath" } else { "" }
        if ($flag -eq "WritablePath") {
            Add-Highlight "HIGH" "Persistence" "Service binary located in writable path: $($s.Name)" "Path=$($s.PathName) State=$($s.State)"
        }
        [pscustomobject]@{
            Name        = $s.Name
            DisplayName = $s.DisplayName
            State       = $s.State
            StartMode   = $s.StartMode
            StartName   = $s.StartName
            PathName    = $s.PathName
            SigStatus   = $sig.Status
            SHA256      = $sha
            Flag        = $flag
        }
    }
    return (Export-ArtifactCsv "persistence_services.csv" $rows)
}

Invoke-Collector "PersistenceWmi" {
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($cls in @("__EventFilter", "CommandLineEventConsumer", "ActiveScriptEventConsumer", "__FilterToConsumerBinding")) {
        $items = @(Get-CimInstance -Namespace "root\subscription" -ClassName $cls -ErrorAction SilentlyContinue)
        foreach ($item in $items) {
            $name = if ($item.PSObject.Properties["Name"]) { [string]$item.Name } else { "" }
            $detail = ""
            if ($item.PSObject.Properties["Query"]) { $detail = [string]$item.Query }
            elseif ($item.PSObject.Properties["CommandLineTemplate"]) { $detail = [string]$item.CommandLineTemplate }
            elseif ($item.PSObject.Properties["ScriptText"]) { $detail = [string]$item.ScriptText }
            elseif ($item.PSObject.Properties["Consumer"]) { $detail = "$($item.Filter) -> $($item.Consumer)" }

            if ($name -and $name -notmatch '(?i)BVTFilter|SCM Event Log') {
                Add-Highlight "HIGH" "Persistence" "Custom WMI subscription ($cls): $name" $detail
            }
            $rows.Add([pscustomobject]@{
                Class  = $cls
                Name   = $name
                Detail = $detail
            })
        }
    }
    return (Export-ArtifactCsv "persistence_wmi.csv" $rows.ToArray())
}

# ---------------------------------------------------------------------------
# 5. Local Accounts, Admins & Active Sessions
# ---------------------------------------------------------------------------
Invoke-Collector "LocalAccounts" {
    $users = @()
    try {
        if (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
            $users = @(Get-LocalUser -ErrorAction Stop | Where-Object { $null -ne $_ } | ForEach-Object {
                [pscustomobject]@{
                    Name        = $_.Name
                    Enabled     = $_.Enabled
                    LastLogon   = if ($_.LastLogon) { $_.LastLogon.ToUniversalTime().ToString("o") } else { "" }
                    PasswordSet = if ($_.PasswordLastSet) { $_.PasswordLastSet.ToUniversalTime().ToString("o") } else { "" }
                    Description = $_.Description
                }
            })
        }
    } catch {
        Write-Log "Get-LocalUser unavailable: $($_.Exception.Message)" "WARN"
    }
    $countUsers = Export-ArtifactCsv "local_accounts.csv" $users

    $admins = @()
    try {
        if (Get-Command Get-LocalGroupMember -ErrorAction SilentlyContinue) {
            $admins = @(Get-LocalGroupMember -Group "Administrators" -ErrorAction Stop | Where-Object { $null -ne $_ } | ForEach-Object {
                [pscustomobject]@{
                    Name            = $_.Name
                    ObjectClass     = [string]$_.ObjectClass
                    PrincipalSource = [string]$_.PrincipalSource
                }
            })
        }
    } catch {
        Write-Log "Get-LocalGroupMember unavailable: $($_.Exception.Message)" "WARN"
    }
    $countAdmins = Export-ArtifactCsv "local_admins.csv" $admins

    $sessions = ""
    try {
        if (Get-Command quser -ErrorAction SilentlyContinue) {
            $sessions = (quser 2>&1 | Out-String).Trim()
        }
    } catch {}
    Set-Content -Path (Join-Path $SessionDir "logged_on_sessions.txt") -Value $sessions -Encoding UTF8

    return ($countUsers + $countAdmins)
}

# ---------------------------------------------------------------------------
# 6. Recent Files in User-Writable / Staging Paths + Mark-of-the-Web
# ---------------------------------------------------------------------------
Invoke-Collector "RecentFiles" {
    $targetExt = @(".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".msi", ".lnk", ".iso", ".zip", ".7z", ".rar")
    $roots = @(
        (Join-Path $env:USERPROFILE "Downloads"),
        (Join-Path $env:USERPROFILE "Desktop"),
        $env:TEMP,
        "C:\Users\Public",
        "C:\ProgramData"
    ) | Where-Object { Test-SafePath $_ "Container" }

    $found = New-Object System.Collections.Generic.List[object]
    foreach ($root in $roots) {
        if ($found.Count -ge $MaxFiles) { break }
        $depth = if ($root -eq "C:\ProgramData") { 2 } else { 3 }
        Get-ChildItem -LiteralPath $root -File -Recurse -Depth $depth -Force -ErrorAction SilentlyContinue |
            Where-Object {
                $_.LastWriteTimeUtc -ge $CutoffUtc -and $targetExt -contains $_.Extension.ToLowerInvariant()
            } |
            Select-Object -First ($MaxFiles - $found.Count) |
            ForEach-Object {
                $motw = ""
                try {
                    $zone = Get-Content -LiteralPath "$($_.FullName):Zone.Identifier" -ErrorAction SilentlyContinue
                    if ($zone) { $motw = ($zone -join " | ") }
                } catch {}
                $sig = Get-SignatureCached $_.FullName
                $sha = Get-FileSha256Cached $_.FullName
                $found.Add([pscustomobject]@{
                    FullPath    = $_.FullName
                    Extension   = $_.Extension
                    SizeBytes   = $_.Length
                    CreatedUtc  = $_.CreationTimeUtc.ToString("o")
                    ModifiedUtc = $_.LastWriteTimeUtc.ToString("o")
                    SigStatus   = $sig.Status
                    SHA256      = $sha
                    MotW        = $motw
                })
            }
    }
    return (Export-ArtifactCsv "recent_files.csv" $found)
}

# ---------------------------------------------------------------------------
# 6b. Browser History & Downloads (Chrome, Edge, Brave, Firefox)
# ---------------------------------------------------------------------------
function Copy-LockedFileSafe {
    param([string]$SourcePath, [string]$DestPath)
    $srcStream = $null
    $dstStream = $null
    try {
        $srcStream = [System.IO.File]::Open(
            $SourcePath,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
        )
        $dstStream = [System.IO.File]::Create($DestPath)
        $srcStream.CopyTo($dstStream)
        return $true
    } catch {
        return $false
    } finally {
        if ($dstStream) { $dstStream.Dispose() }
        if ($srcStream) { $srcStream.Dispose() }
    }
}

Invoke-Collector "BrowserHistory" {
    if ($SkipBrowserHistory) {
        Write-Log "Skipping browser history collection (-SkipBrowserHistory set)."
        return 0
    }

    $userRoots = @()
    if ($IsAdmin -and (Test-SafePath "C:\Users" "Container")) {
        $userRoots = @(Get-ChildItem -LiteralPath "C:\Users" -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -notin @("Default", "Default User", "Public", "All Users") } |
            ForEach-Object { $_.FullName })
    } else {
        $userRoots = @($env:USERPROFILE)
    }

    $targets = New-Object System.Collections.Generic.List[object]
    foreach ($uRoot in $userRoots) {
        $userName = Split-Path -Leaf $uRoot
        $chromiumSpecs = @(
            @{ Browser = "Edge";   Base = Join-Path $uRoot "AppData\Local\Microsoft\Edge\User Data" },
            @{ Browser = "Chrome"; Base = Join-Path $uRoot "AppData\Local\Google\Chrome\User Data" },
            @{ Browser = "Brave";  Base = Join-Path $uRoot "AppData\Local\BraveSoftware\Brave-Browser\User Data" }
        )
        foreach ($spec in $chromiumSpecs) {
            if (-not (Test-SafePath $spec.Base "Container")) { continue }
            $profDirs = @(Get-ChildItem -LiteralPath $spec.Base -Directory -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -eq "Default" -or $_.Name -like "Profile *" })
            foreach ($pd in $profDirs) {
                $histFile = Join-Path $pd.FullName "History"
                if (Test-SafePath $histFile "Leaf") {
                    $targets.Add([pscustomobject]@{
                        User    = $userName
                        Browser = $spec.Browser
                        Engine  = "Chromium"
                        Profile = $pd.Name
                        Path    = $histFile
                    })
                }
            }
        }

        $ffBase = Join-Path $uRoot "AppData\Roaming\Mozilla\Firefox\Profiles"
        if (Test-SafePath $ffBase "Container") {
            Get-ChildItem -LiteralPath $ffBase -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                $places = Join-Path $_.FullName "places.sqlite"
                if (Test-SafePath $places "Leaf") {
                    $targets.Add([pscustomobject]@{
                        User    = $userName
                        Browser = "Firefox"
                        Engine  = "Firefox"
                        Profile = $_.Name
                        Path    = $places
                    })
                }
            }
        }
    }

    $pythonCmd = Get-Command python -ErrorAction SilentlyContinue
    if (-not $pythonCmd) { $pythonCmd = Get-Command python3 -ErrorAction SilentlyContinue }

    $historyRows = New-Object System.Collections.Generic.List[object]
    $downloadRows = New-Object System.Collections.Generic.List[object]
    $rawDir = Join-Path $SessionDir "browser_artifacts"
    $tempWork = Join-Path $SessionDir "_tmp_browser"
    New-Item -ItemType Directory -Path $tempWork -Force | Out-Null

    $pyHelper = @'
import datetime, json, sqlite3, sys
engine, db_path, cutoff_iso, limit_str = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
cutoff = datetime.datetime.fromisoformat(cutoff_iso.replace("Z", "+00:00"))
limit = int(limit_str)
def webkit_to_iso(us):
    if not us: return ""
    try:
        dt = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc) + datetime.timedelta(microseconds=int(us))
        return dt.isoformat()
    except Exception:
        return ""
def prtime_to_iso(us):
    if not us: return ""
    try:
        dt = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc) + datetime.timedelta(microseconds=int(us))
        return dt.isoformat()
    except Exception:
        return ""
out = {"history": [], "downloads": []}
con = sqlite3.connect(__import__("pathlib").Path(db_path).as_uri() + "?mode=ro", uri=True)
cur = con.cursor()
if engine == "Chromium":
    for row in cur.execute("SELECT url, title, visit_count, last_visit_time FROM urls ORDER BY last_visit_time DESC LIMIT ?", (limit,)):
        ts = webkit_to_iso(row[3])
        if ts and datetime.datetime.fromisoformat(ts) >= cutoff:
            out["history"].append({"TimeUtc": ts, "Url": row[0] or "", "Title": row[1] or "", "VisitCount": row[2] or 0})
    try:
        for row in cur.execute("SELECT target_path, tab_url, total_bytes, start_time, state, mime_type FROM downloads ORDER BY start_time DESC LIMIT ?", (limit,)):
            ts = webkit_to_iso(row[3])
            if ts and datetime.datetime.fromisoformat(ts) >= cutoff:
                out["downloads"].append({"TimeUtc": ts, "TargetPath": row[0] or "", "SourceUrl": row[1] or "", "Bytes": row[2] or 0, "State": row[4], "MimeType": row[5] or ""})
    except Exception:
        pass
else:
    for row in cur.execute("SELECT url, title, visit_count, last_visit_date FROM moz_places WHERE last_visit_date IS NOT NULL ORDER BY last_visit_date DESC LIMIT ?", (limit,)):
        ts = prtime_to_iso(row[3])
        if ts and datetime.datetime.fromisoformat(ts) >= cutoff:
            out["history"].append({"TimeUtc": ts, "Url": row[0] or "", "Title": row[1] or "", "VisitCount": row[2] or 0})
con.close()
print(json.dumps(out, ensure_ascii=False))
'@
    $pyScriptPath = Join-Path $tempWork "parse_browser.py"
    if ($pythonCmd) {
        Set-Content -Path $pyScriptPath -Value $pyHelper -Encoding UTF8
    }

    $cutoffIso = $CutoffUtc.ToString("o")
    $copiedCount = 0
    try {
        foreach ($t in $targets) {
            $safeBase = ("$($t.User)_$($t.Browser)_$($t.Profile)" -replace '[^A-Za-z0-9\-_]', '_')
            $ext = if ($t.Engine -eq "Firefox") { ".sqlite" } else { ".db" }
            $tmpDb = Join-Path $tempWork "${safeBase}${ext}"
            if (-not (Copy-LockedFileSafe $t.Path $tmpDb)) {
                Write-Log "Could not copy browser DB: $($t.Path)" "WARN"
                continue
            }
            $copiedCount++

            if ($CopyBrowserDbs -or -not $pythonCmd) {
                if (-not (Test-Path -LiteralPath $rawDir)) { New-Item -ItemType Directory -Path $rawDir -Force | Out-Null }
                Copy-Item -LiteralPath $tmpDb -Destination (Join-Path $rawDir "${safeBase}${ext}") -Force
            }

            if ($pythonCmd) {
                try {
                    $jsonOut = & $pythonCmd.Source $pyScriptPath $t.Engine $tmpDb $cutoffIso $MaxEvents 2>$null
                    if ($LASTEXITCODE -eq 0 -and $jsonOut) {
                        $parsed = ($jsonOut -join "`n") | ConvertFrom-Json
                        foreach ($h in @($parsed.history)) {
                            $historyRows.Add([pscustomobject]@{
                                TimeUtc    = $h.TimeUtc
                                User       = $t.User
                                Browser    = $t.Browser
                                Profile    = $t.Profile
                                VisitCount = $h.VisitCount
                                Title      = $h.Title
                                Url        = $h.Url
                            })
                        }
                        foreach ($d in @($parsed.downloads)) {
                            if ($d.TargetPath -match '(?i)\.(exe|msi|ps1|bat|cmd|vbs|js|hta|scr|iso|zip|7z|rar|lnk)$') {
                                Add-Highlight "LOW" "Browser" "$($t.Browser) downloaded executable/archive" "User=$($t.User) File=$($d.TargetPath) Url=$($d.SourceUrl)"
                            }
                            $downloadRows.Add([pscustomobject]@{
                                TimeUtc    = $d.TimeUtc
                                User       = $t.User
                                Browser    = $t.Browser
                                Profile    = $t.Profile
                                TargetPath = $d.TargetPath
                                SourceUrl  = $d.SourceUrl
                                Bytes      = $d.Bytes
                                State      = $d.State
                                MimeType   = $d.MimeType
                            })
                        }
                    }
                } catch {
                    Write-Log "Browser DB parse failed for $($t.Path): $($_.Exception.Message)" "WARN"
                }
            }
        }
    } finally {
        if (Test-Path -LiteralPath $tempWork) {
            Remove-Item -LiteralPath $tempWork -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    $sortedHist = @($historyRows.ToArray() | Sort-Object TimeUtc -Descending)
    $sortedDl   = @($downloadRows.ToArray() | Sort-Object TimeUtc -Descending)
    $c1 = Export-ArtifactCsv "browser_history.csv" $sortedHist
    $c2 = Export-ArtifactCsv "browser_downloads.csv" $sortedDl

    if (-not $pythonCmd -and $copiedCount -gt 0) {
        Write-Log "Python not found on host; saved $copiedCount raw browser DB copy/copies under browser_artifacts\ for offline parsing." "WARN"
    }
    return ($c1 + $c2)
}

# ---------------------------------------------------------------------------
# 6c. PowerShell Console History (PSReadLine)
# ---------------------------------------------------------------------------
Invoke-Collector "PowerShellHistory" {
    $userRoots = @()
    if ($IsAdmin -and (Test-SafePath "C:\Users" "Container")) {
        $userRoots = @(Get-ChildItem -LiteralPath "C:\Users" -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -notin @("Default", "Default User", "Public", "All Users") } |
            ForEach-Object { $_.FullName })
    } else {
        $userRoots = @($env:USERPROFILE)
    }

    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($uRoot in $userRoots) {
        $userName = Split-Path -Leaf $uRoot
        $histPath = Join-Path $uRoot "AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
        if (-not (Test-SafePath $histPath "Leaf")) { continue }
        try {
            $lines = @(Get-Content -LiteralPath $histPath -Tail 300 -ErrorAction Stop)
            $lineNo = 0
            foreach ($line in $lines) {
                $lineNo++
                $trimmed = [string]$line
                if ([string]::IsNullOrWhiteSpace($trimmed)) { continue }
                $flag = if ($trimmed -match $EncodedArgRegex -or $trimmed -match '(?i)(DisableRealtimeMonitoring|Add-MpPreference|Clear-EventLog|lsass|mimikatz|rclone|ntdsutil)') { "Review" } else { "" }
                if ($flag -eq "Review") {
                    Add-Highlight "MEDIUM" "PowerShellHistory" "Suspicious command in PSReadLine history ($userName)" $trimmed
                }
                $rows.Add([pscustomobject]@{
                    User       = $userName
                    SourceFile = $histPath
                    LineNumber = $lineNo
                    Command    = $trimmed
                    Flag       = $flag
                })
            }
        } catch {}
    }
    return (Export-ArtifactCsv "ps_history.csv" $rows.ToArray())
}

# ---------------------------------------------------------------------------
# 6d. Prefetch Metadata Listing (Execution Evidence)
# ---------------------------------------------------------------------------
Invoke-Collector "PrefetchListing" {
    $pfDir = "C:\Windows\Prefetch"
    if (-not (Test-SafePath $pfDir "Container")) { return 0 }
    $rows = @(Get-ChildItem -LiteralPath $pfDir -Filter "*.pf" -File -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTimeUtc -ge $CutoffUtc } |
        Sort-Object LastWriteTimeUtc -Descending |
        ForEach-Object {
            [pscustomobject]@{
                FileName    = $_.Name
                SizeBytes   = $_.Length
                CreatedUtc  = $_.CreationTimeUtc.ToString("o")
                ModifiedUtc = $_.LastWriteTimeUtc.ToString("o")
            }
        })
    return (Export-ArtifactCsv "prefetch_listing.csv" $rows)
}

# ---------------------------------------------------------------------------
# 6e. Hosts File, Proxy Settings & Firewall Profiles
# ---------------------------------------------------------------------------
Invoke-Collector "NetworkHostSecurity" {
    $hostsPath = "C:\Windows\System32\drivers\etc\hosts"
    if (Test-SafePath $hostsPath "Leaf") {
        try {
            $hostsContent = Get-Content -LiteralPath $hostsPath -ErrorAction Stop
            Set-Content -Path (Join-Path $SessionDir "hosts_file.txt") -Value $hostsContent -Encoding UTF8
            $activeEntries = @($hostsContent | Where-Object { $_ -and ($_ -notmatch '^\s*#') })
            if ($activeEntries.Count -gt 0) {
                Add-Highlight "LOW" "Network" "Non-comment entries present in hosts file ($($activeEntries.Count))" ($activeEntries -join " | ")
            }
        } catch {}
    } else {
        Set-Content -Path (Join-Path $SessionDir "hosts_file.txt") -Value "" -Encoding UTF8
    }

    $proxyObj = [ordered]@{}
    foreach ($pk in @(
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    )) {
        if (Test-SafePath $pk "Container") {
            $props = Get-ItemProperty -LiteralPath $pk -ErrorAction SilentlyContinue
            if ($props) {
                $proxyObj[$pk] = [pscustomobject]@{
                    ProxyEnable   = if ($props.PSObject.Properties["ProxyEnable"]) { $props.ProxyEnable } else { $null }
                    ProxyServer   = if ($props.PSObject.Properties["ProxyServer"]) { $props.ProxyServer } else { "" }
                    AutoConfigURL = if ($props.PSObject.Properties["AutoConfigURL"]) { $props.AutoConfigURL } else { "" }
                }
            }
        }
    }
    $proxyObj | ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $SessionDir "proxy_settings.json") -Encoding UTF8

    $fwRows = @()
    try {
        if (Get-Command Get-NetFirewallProfile -ErrorAction SilentlyContinue) {
            $fwRows = @(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {
                if (-not $_.Enabled) {
                    Add-Highlight "HIGH" "Defense" "Windows Firewall profile disabled: $($_.Name)" "DefaultInbound=$($_.DefaultInboundAction) DefaultOutbound=$($_.DefaultOutboundAction)"
                }
                [pscustomobject]@{
                    Name                  = $_.Name
                    Enabled               = $_.Enabled
                    DefaultInboundAction  = [string]$_.DefaultInboundAction
                    DefaultOutboundAction = [string]$_.DefaultOutboundAction
                }
            })
        }
    } catch {
        Write-Log "Get-NetFirewallProfile unavailable: $($_.Exception.Message)" "WARN"
    }
    return (Export-ArtifactCsv "firewall_profiles.csv" $fwRows)
}

# ---------------------------------------------------------------------------
# 6f. USB Storage Device History (USBSTOR)
# ---------------------------------------------------------------------------
Invoke-Collector "UsbDevices" {
    $usbRoot = "HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR"
    $rows = New-Object System.Collections.Generic.List[object]
    if (Test-SafePath $usbRoot "Container") {
        Get-ChildItem -LiteralPath $usbRoot -ErrorAction SilentlyContinue | ForEach-Object {
            $deviceClass = $_.PSChildName
            Get-ChildItem -LiteralPath $_.PSPath -ErrorAction SilentlyContinue | ForEach-Object {
                $props = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
                $friendly = if ($props -and $props.PSObject.Properties["FriendlyName"]) { [string]$props.FriendlyName } else { "" }
                $mfg = if ($props -and $props.PSObject.Properties["Mfg"]) { [string]$props.Mfg } else { "" }
                $rows.Add([pscustomobject]@{
                    DeviceClass  = $deviceClass
                    Serial       = $_.PSChildName
                    FriendlyName = $friendly
                    Manufacturer = $mfg
                })
            }
        }
    }
    return (Export-ArtifactCsv "usb_devices.csv" $rows.ToArray())
}

# ---------------------------------------------------------------------------
# 6g. Web Server Logs (Auto-Detected: IIS, Apache, Nginx, Tomcat)
# ---------------------------------------------------------------------------
Invoke-Collector "WebServerLogs" {
    if ($SkipWebLogs) {
        Write-Log "Skipping web server log collection (-SkipWebLogs set)."
        return 0
    }

    $maxFileBytes = 5MB
    $maxTotalBytes = 25MB
    $collectedBytes = 0
    $webOutRoot = Join-Path $SessionDir "web_logs"
    $invRows = New-Object System.Collections.Generic.List[object]

    $candidateSpecs = @(
        @{ Type = "IIS";    Path = "C:\inetpub\logs\LogFiles"; Pattern = "*.log"; Depth = 2 },
        @{ Type = "Apache"; Path = "C:\Apache24\logs";         Pattern = "*.log"; Depth = 1 },
        @{ Type = "Apache"; Path = "C:\xampp\apache\logs";     Pattern = "*.log"; Depth = 1 },
        @{ Type = "Apache"; Path = "C:\wamp64\logs";           Pattern = "*apache*.log"; Depth = 1 },
        @{ Type = "Nginx";  Path = "C:\nginx\logs";            Pattern = "*.log"; Depth = 1 },
        @{ Type = "Nginx";  Path = "C:\tools\nginx\logs";      Pattern = "*.log"; Depth = 1 }
    )

    # Also auto-discover Tomcat installations dynamically
    foreach ($tcRoot in @("C:\Program Files\Apache Software Foundation", "C:\")) {
        if (Test-SafePath $tcRoot "Container") {
            Get-ChildItem -LiteralPath $tcRoot -Directory -Filter "*Tomcat*" -ErrorAction SilentlyContinue | ForEach-Object {
                $tcLogs = Join-Path $_.FullName "logs"
                if (Test-SafePath $tcLogs "Container") {
                    $candidateSpecs += @{ Type = "Tomcat"; Path = $tcLogs; Pattern = "*"; Depth = 1 }
                }
            }
        }
    }

    foreach ($spec in $candidateSpecs) {
        if (-not (Test-SafePath $spec.Path "Container")) { continue }
        $files = @(Get-ChildItem -LiteralPath $spec.Path -File -Filter $spec.Pattern -Recurse -Depth $spec.Depth -ErrorAction SilentlyContinue |
            Where-Object {
                $_.Extension -in @(".log", ".txt") -and $_.LastWriteTimeUtc -ge $CutoffUtc
            } |
            Sort-Object LastWriteTimeUtc -Descending |
            Select-Object -First 20)

        foreach ($f in $files) {
            $status = "InventoryOnly"
            $note = ""
            if ($collectedBytes -lt $maxTotalBytes) {
                $typeDir = Join-Path $webOutRoot $spec.Type.ToLowerInvariant()
                if (-not (Test-Path -LiteralPath $typeDir)) { New-Item -ItemType Directory -Path $typeDir -Force | Out-Null }
                $safeName = ($f.FullName -replace '^[A-Za-z]:\\', '' -replace '[^A-Za-z0-9\.\-_]', '_')
                $dest = Join-Path $typeDir $safeName

                if ($f.Length -le $maxFileBytes -and ($collectedBytes + $f.Length) -le $maxTotalBytes) {
                    if (Copy-LockedFileSafe $f.FullName $dest) {
                        $collectedBytes += $f.Length
                        $status = "CopiedFull"
                    } else {
                        $status = "CopyFailed"
                    }
                } else {
                    try {
                        $tailLines = Get-Content -LiteralPath $f.FullName -Tail 2000 -ErrorAction Stop
                        Set-Content -Path $dest -Value $tailLines -Encoding UTF8
                        $tailBytes = (Get-Item -LiteralPath $dest).Length
                        $collectedBytes += $tailBytes
                        $status = "CopiedTail2000"
                        $note = "Original exceeded cap; saved last 2000 lines"
                    } catch {
                        $status = "CopyFailed"
                        $note = $_.Exception.Message
                    }
                }
            } else {
                $note = "Skipped copy due to 25MB web log cap"
            }

            $invRows.Add([pscustomobject]@{
                ServerType  = $spec.Type
                SourcePath  = $f.FullName
                SizeBytes   = $f.Length
                ModifiedUtc = $f.LastWriteTimeUtc.ToString("o")
                Collected   = $status
                Note        = $note
            })
        }
    }

    if ($invRows.Count -gt 0) {
        $detectedTypes = (($invRows | Select-Object -ExpandProperty ServerType -Unique) -join ", ")
        Add-Highlight "LOW" "WebServer" "Web server logs detected and collected ($detectedTypes)" "$($invRows.Count) recent log file(s) inventoried under web_logs_inventory.csv"
    }
    return (Export-ArtifactCsv "web_logs_inventory.csv" $invRows.ToArray())
}

# ---------------------------------------------------------------------------
# 7. Windows Event Log Highlights (Targeted & Capped)
# ---------------------------------------------------------------------------
Invoke-Collector "EventLogHighlights" {
    if ($SkipEventLogs) {
        Write-Log "Skipping Event Log collection (-SkipEventLogs set)."
        return 0
    }
    $channels = @(
        @{ LogName = "Security"; Ids = @(4624, 4625, 4688, 4698, 4720, 4732, 1102) },
        @{ LogName = "System"; Ids = @(7045, 104, 6005, 6006) },
        @{ LogName = "Microsoft-Windows-PowerShell/Operational"; Ids = @(4104, 4103) },
        @{ LogName = "Microsoft-Windows-Windows Defender/Operational"; Ids = @(1116, 1117, 5001, 5007) },
        @{ LogName = "Microsoft-Windows-Sysmon/Operational"; Ids = @(1, 3, 7, 8, 10, 11, 13, 22) }
    )
    $allRows = New-Object System.Collections.Generic.List[object]
    foreach ($ch in $channels) {
        try {
            $events = @(Get-WinEvent -FilterHashtable @{
                LogName   = $ch.LogName
                Id        = $ch.Ids
                StartTime = $CutoffUtc.ToLocalTime()
            } -MaxEvents $MaxEvents -ErrorAction Stop)
            foreach ($ev in $events) {
                $msg = if ($ev.Message) { ($ev.Message -replace '\r?\n', ' ').Trim() } else { "" }
                if ($msg.Length -gt 600) { $msg = $msg.Substring(0, 600) + "..." }
                if ($ev.Id -in @(1102, 104, 1116, 5001)) {
                    Add-Highlight "HIGH" "EventLog" "Event ID $($ev.Id) in $($ch.LogName)" "$($ev.TimeCreated.ToUniversalTime().ToString('o')) — $msg"
                }
                $allRows.Add([pscustomobject]@{
                    TimeUtc   = $ev.TimeCreated.ToUniversalTime().ToString("o")
                    LogName   = $ch.LogName
                    EventId   = $ev.Id
                    Level     = $ev.LevelDisplayName
                    Provider  = $ev.ProviderName
                    Message   = $msg
                })
            }
        } catch {
            Write-Log "Channel '$($ch.LogName)' skipped or empty: $($_.Exception.Message)" "WARN"
        }
    }
    $sorted = @($allRows | Sort-Object TimeUtc -Descending)
    return (Export-ArtifactCsv "events_highlights.csv" $sorted)
}

# Ensure every expected CSV placeholder exists even if a CIM collector failed in a restricted host
foreach ($csvName in @(
    "processes.csv", "network_connections.csv", "dns_cache.csv",
    "persistence_runkeys.csv", "persistence_startup.csv", "persistence_tasks.csv",
    "persistence_services.csv", "persistence_wmi.csv",
    "local_accounts.csv", "local_admins.csv", "recent_files.csv",
    "browser_history.csv", "browser_downloads.csv",
    "ps_history.csv", "prefetch_listing.csv", "firewall_profiles.csv", "usb_devices.csv",
    "web_logs_inventory.csv", "events_highlights.csv"
)) {
    $csvPath = Join-Path $SessionDir $csvName
    if (-not (Test-Path -LiteralPath $csvPath)) {
        Set-Content -Path $csvPath -Value "" -Encoding UTF8
    }
}
if (-not (Test-Path -LiteralPath (Join-Path $SessionDir "hosts_file.txt"))) {
    Set-Content -Path (Join-Path $SessionDir "hosts_file.txt") -Value "" -Encoding UTF8
}
if (-not (Test-Path -LiteralPath (Join-Path $SessionDir "proxy_settings.json"))) {
    Set-Content -Path (Join-Path $SessionDir "proxy_settings.json") -Value "{}" -Encoding UTF8
}

# ---------------------------------------------------------------------------
# 8. Self-Contained HTML Triage Report
# ---------------------------------------------------------------------------
$EndUtc = (Get-Date).ToUniversalTime()
$DurationSec = [math]::Round(($EndUtc - $StartUtc).TotalSeconds, 1)

$highCount = @($Highlights | Where-Object { $_.Severity -eq "HIGH" }).Count
$medCount  = @($Highlights | Where-Object { $_.Severity -eq "MEDIUM" }).Count
$lowCount  = @($Highlights | Where-Object { $_.Severity -eq "LOW" }).Count

$highlightRowsHtml = if ($Highlights.Count -gt 0) {
    ($Highlights | Sort-Object @{Expression={ switch ($_.Severity) { "HIGH" { 0 } "MEDIUM" { 1 } default { 2 } } }} | ForEach-Object {
        $cls = $_.Severity.ToLowerInvariant()
        "<tr><td><span class='badge $cls'>$(ConvertTo-HtmlSafe $_.Severity)</span></td><td>$(ConvertTo-HtmlSafe $_.Category)</td><td><strong>$(ConvertTo-HtmlSafe $_.Finding)</strong></td><td class='mono'>$(ConvertTo-HtmlSafe $_.Detail)</td></tr>"
    }) -join "`n"
} else {
    "<tr><td colspan='4' style='text-align:center;color:#94a3b8'>No heuristic highlights triggered in this snapshot. Always review the exported CSV files directly.</td></tr>"
}

$statsRowsHtml = ($CollectorStats | ForEach-Object {
    "<tr><td>$(ConvertTo-HtmlSafe $_.Collector)</td><td>$(ConvertTo-HtmlSafe $_.Status)</td><td style='text-align:right'>$($_.Items)</td><td style='text-align:right'>$($_.DurationMs) ms</td><td>$(ConvertTo-HtmlSafe $_.Error)</td></tr>"
}) -join "`n"

$hostLabel = if ($SystemInfo) { "$($SystemInfo.HostName) ($($SystemInfo.Domain))" } else { $env:COMPUTERNAME }
$osLabel   = if ($SystemInfo) { "$($SystemInfo.OS) Build $($SystemInfo.OSBuild)" } else { "Unknown" }

$html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Live Triage Report — $(ConvertTo-HtmlSafe $env:COMPUTERNAME)</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background:#0f172a; color:#e2e8f0; margin:0; padding:24px; }
  .wrap { max-width: 1200px; margin: 0 auto; }
  h1 { margin:0 0 6px; font-size:24px; }
  .meta { color:#94a3b8; font-size:13px; margin-bottom:20px; }
  .grid { display:grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap:12px; margin-bottom:24px; }
  .card { background:#1e293b; border:1px solid #334155; border-radius:10px; padding:14px 16px; }
  .card .num { font-size:28px; font-weight:700; margin-top:4px; }
  .high { color:#f87171; } .medium { color:#fbbf24; } .low { color:#38bdf8; }
  .card .lbl { color:#94a3b8; font-size:12px; text-transform:uppercase; letter-spacing:.05em; }
  section { background:#1e293b; border:1px solid #334155; border-radius:10px; padding:18px; margin-bottom:18px; }
  h2 { margin:0 0 12px; font-size:16px; color:#f8fafc; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th, td { border-bottom:1px solid #334155; padding:8px 10px; text-align:left; vertical-align:top; }
  th { color:#94a3b8; font-weight:600; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size:12px; word-break:break-word; }
  .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:700; }
  .badge.high { background:#7f1d1d; color:#fecaca; }
  .badge.medium { background:#78350f; color:#fde68a; }
  .badge.low { background:#0c4a6e; color:#bae6fd; }
</style>
</head>
<body>
<div class="wrap">
  <h1>Windows Live Triage Report</h1>
  <div class="meta">Host: <strong>$(ConvertTo-HtmlSafe $hostLabel)</strong> · OS: $(ConvertTo-HtmlSafe $osLabel) · Collected UTC: $($StartUtc.ToString("yyyy-MM-dd HH:mm:ss"))Z · Duration: ${DurationSec}s · Admin: $IsAdmin · Lookback: ${HoursBack}h</div>
  <div class="grid">
    <div class="card"><div class="lbl">High Highlights</div><div class="num high">$highCount</div></div>
    <div class="card"><div class="lbl">Medium Highlights</div><div class="num medium">$medCount</div></div>
    <div class="card"><div class="lbl">Low Highlights</div><div class="num low">$lowCount</div></div>
    <div class="card"><div class="lbl">Collectors Run</div><div class="num">$($CollectorStats.Count)</div></div>
  </div>
  <section>
    <h2>Heuristic Highlights</h2>
    <table>
      <thead><tr><th>Severity</th><th>Category</th><th>Finding</th><th>Detail</th></tr></thead>
      <tbody>$highlightRowsHtml</tbody>
    </table>
  </section>
  <section>
    <h2>Collector Summary</h2>
    <table>
      <thead><tr><th>Collector</th><th>Status</th><th style="text-align:right">Items</th><th style="text-align:right">Duration</th><th>Error</th></tr></thead>
      <tbody>$statsRowsHtml</tbody>
    </table>
  </section>
</div>
</body>
</html>
"@
Set-Content -Path (Join-Path $SessionDir "report.html") -Value $html -Encoding UTF8

# ---------------------------------------------------------------------------
# 9. Chain-of-Custody Manifest & Optional ZIP
# ---------------------------------------------------------------------------
$hashRows = @(Get-ChildItem -LiteralPath $SessionDir -File | Sort-Object Name | ForEach-Object {
    [pscustomobject]@{
        FileName  = $_.Name
        SizeBytes = $_.Length
        SHA256    = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
    }
})
$hashRows | Export-Csv -Path (Join-Path $SessionDir "hashes.csv") -NoTypeInformation -Encoding UTF8

$manifest = [pscustomobject]@{
    Tool          = "win-live-triage"
    Version       = $ScriptVersion
    HostName      = $env:COMPUTERNAME
    StartUtc      = $StartUtc.ToString("o")
    EndUtc        = $EndUtc.ToString("o")
    DurationSec   = $DurationSec
    IsAdmin       = $IsAdmin
    Parameters    = [pscustomobject]@{
        HoursBack       = $HoursBack
        MaxEvents       = $MaxEvents
        MaxFiles        = $MaxFiles
        SkipHashing        = [bool]$SkipHashing
        SkipEventLogs      = [bool]$SkipEventLogs
        SkipBrowserHistory = [bool]$SkipBrowserHistory
        SkipWebLogs        = [bool]$SkipWebLogs
        CopyBrowserDbs     = [bool]$CopyBrowserDbs
        IncludeAllTasks    = [bool]$IncludeAllTasks
    }
    Highlights    = [pscustomobject]@{ High = $highCount; Medium = $medCount; Low = $lowCount }
    Collectors    = $CollectorStats
    ArtifactFiles = $hashRows
}
$manifest | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $SessionDir "manifest.json") -Encoding UTF8

Write-Log "Completed in ${DurationSec}s. Evidence folder: $SessionDir"

if ($Zip) {
    $zipPath = "$SessionDir.zip"
    if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::CreateFromDirectory(
        $SessionDir,
        $zipPath,
        [System.IO.Compression.CompressionLevel]::Optimal,
        $false
    )
    $zipHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash
    "$zipHash  $([System.IO.Path]::GetFileName($zipPath))" | Set-Content -Path "$zipPath.sha256" -Encoding ASCII
    Write-Log "Packaged archive: $zipPath (SHA256=$zipHash)"
}

Write-Output $SessionDir
