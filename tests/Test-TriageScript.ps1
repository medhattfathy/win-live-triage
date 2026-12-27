# Automated syntax & smoke test for Invoke-WinLiveTriage.ps1
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$ScriptPath = Join-Path $RepoRoot "Invoke-WinLiveTriage.ps1"

Write-Host "[1/3] Checking PowerShell AST syntax..." -ForegroundColor Cyan
$tokens = $null
$errors = $null
[System.Management.Automation.Language.Parser]::ParseFile($ScriptPath, [ref]$tokens, [ref]$errors) | Out-Null
if ($errors.Count -gt 0) {
    $errors | ForEach-Object { Write-Error $_.ToString() }
    exit 1
}
Write-Host "  Syntax OK." -ForegroundColor Green

Write-Host "[2/3] Running safe fast smoke test (-SkipHashing -SkipEventLogs -Zip -Quiet)..." -ForegroundColor Cyan
$tempOut = Join-Path ([System.IO.Path]::GetTempPath()) ("wlt_test_" + [guid]::NewGuid().ToString("N"))
try {
    $sessionDir = & $ScriptPath -OutputDir $tempOut -HoursBack 1 -SkipHashing -SkipEventLogs -Zip -Quiet
    if (-not (Test-Path -LiteralPath $sessionDir)) {
        throw "Expected session folder not found: $sessionDir"
    }

    $expectedFiles = @(
        "system_info.json",
        "processes.csv",
        "network_connections.csv",
        "persistence_runkeys.csv",
        "persistence_startup.csv",
        "persistence_tasks.csv",
        "persistence_services.csv",
        "persistence_wmi.csv",
        "local_accounts.csv",
        "local_admins.csv",
        "recent_files.csv",
        "browser_history.csv",
        "browser_downloads.csv",
        "ps_history.csv",
        "prefetch_listing.csv",
        "hosts_file.txt",
        "proxy_settings.json",
        "firewall_profiles.csv",
        "usb_devices.csv",
        "web_logs_inventory.csv",
        "events_highlights.csv",
        "report.html",
        "hashes.csv",
        "manifest.json",
        "collection.log"
    )
    foreach ($f in $expectedFiles) {
        $fp = Join-Path $sessionDir $f
        if (-not (Test-Path -LiteralPath $fp)) {
            throw "Missing expected artifact file: $f"
        }
    }

    $zipPath = "$sessionDir.zip"
    $shaPath = "$zipPath.sha256"
    if (-not (Test-Path -LiteralPath $zipPath) -or -not (Test-Path -LiteralPath $shaPath)) {
        throw "Missing ZIP archive or .sha256 sidecar."
    }

    $manifest = Get-Content -LiteralPath (Join-Path $sessionDir "manifest.json") -Raw | ConvertFrom-Json
    if ($manifest.Tool -ne "win-live-triage") {
        throw "Unexpected manifest.Tool value: $($manifest.Tool)"
    }
    Write-Host "[3/3] Smoke test passed ($($manifest.Collectors.Count) collectors, ZIP + SHA256 verified)." -ForegroundColor Green
} finally {
    if (Test-Path -LiteralPath $tempOut) {
        Remove-Item -LiteralPath $tempOut -Recurse -Force -ErrorAction SilentlyContinue
    }
}
