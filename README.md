# win-live-triage

Zero-dependency, **read-only Windows Live Triage collector** in a single PowerShell script by **Medhat Fathy (`medhattfathy`)** — built for **Tier-less SOC & DFIR** triage locally, via **Microsoft Defender Live Response**, or **CrowdStrike Falcon Real Time Response (RTR)**.

## Key Features

- **Single self-contained script** ([`Invoke-WinLiveTriage.ps1`](Invoke-WinLiveTriage.ps1)) — no external binaries or modules required.
- **Strictly read-only** — writes only inside the specified `-OutputDir`.
- **100% structured output** — CSV + JSON ready for Excel, Timeline Explorer, or automated timeline scripts, plus a self-contained dark-mode **`report.html`**.
- **Chain-of-custody ready** — SHA-256 hashes of every artifact (`hashes.csv`), detailed `manifest.json`, `collection.log`, and optional `.zip` + `.sha256` sidecar.
- **Smart heuristic highlights** — surfaces writable-path unsigned processes, Office/Browser-spawned script hosts, public TCP connections from script hosts, custom WMI subscriptions, non-standard services, disabled Defender real-time protection, and high-signal event IDs.

## Collected Artifacts

| File | Contents |
| --- | --- |
| `system_info.json` | Host, OS build, uptime, IPs, current user/admin flag, Defender status |
| `processes.csv` | PID, PPID, ParentName, Path, CommandLine, SHA-256, Authenticode status, anomaly flags |
| `network_connections.csv` | Active TCP/UDP mapped to owning PID/Process + Public/Private scope |
| `dns_cache.csv` | Local Windows DNS client cache entries |
| `persistence_runkeys.csv` | HKLM/HKCU/WOW6432Node Run & RunOnce persistence entries + signatures |
| `persistence_startup.csv` | Per-user and Common Startup folder items + hashes |
| `persistence_tasks.csv` | Custom (non-Microsoft) scheduled tasks and actions (`-IncludeAllTasks` for all) |
| `persistence_services.csv` | Services outside default `svchost.exe` with path, account, signature, hash |
| `persistence_wmi.csv` | WMI `root\subscription` filters, consumers, and bindings |
| `local_accounts.csv` / `local_admins.csv` | Local users, last logon, and Administrators group members |
| `logged_on_sessions.txt` | Active interactive/RDP sessions (`quser`) |
| `recent_files.csv` | Recent executables/scripts/archives in staging folders + **Mark-of-the-Web** (`Zone.Identifier`) |
| `browser_history.csv` / `browser_downloads.csv` | **Chrome, Edge, Brave, Firefox** history & downloads (locked-DB safe copy; uses Python SQLite if present, otherwise saves raw DB copies under `browser_artifacts\`) |
| `ps_history.csv` | Last 300 lines of `PSReadLine\ConsoleHost_history.txt` per user with suspicious-command flags |
| `prefetch_listing.csv` | Recent `C:\Windows\Prefetch\*.pf` execution metadata (Admin) |
| `hosts_file.txt` / `proxy_settings.json` / `firewall_profiles.csv` | Hosts entries, HKCU/HKLM proxy config, and Windows Firewall profile status |
| `usb_devices.csv` | USB storage history from `USBSTOR` registry enum |
| `web_logs_inventory.csv` + `web_logs\` | Auto-detected **IIS, Apache, Nginx, and Tomcat** logs (locked-file safe, capped at 5 MB/file & 25 MB total; saves tail 2000 lines for oversized logs) |
| `events_highlights.csv` | Targeted recent Security, System, PowerShell, Defender, and Sysmon events |
| `report.html` | Self-contained HTML executive triage dashboard |
| `hashes.csv` / `manifest.json` | SHA-256 integrity hashes & collection metadata |

## Usage Examples

```powershell
# Standard 24h incident triage packaged as ZIP + SHA256
.\Invoke-WinLiveTriage.ps1 -HoursBack 24 -Zip

# Fast snapshot (skip file hashing & event logs)
.\Invoke-WinLiveTriage.ps1 -OutputDir C:\Temp\Triage -SkipHashing -SkipEventLogs -Zip -Quiet

# Full 72h lookback including Microsoft built-in scheduled tasks
.\Invoke-WinLiveTriage.ps1 -HoursBack 72 -IncludeAllTasks -MaxEvents 500 -Zip
```

### Remote Execution Tips (MDE Live Response / CrowdStrike RTR)

- **MDE Live Response:** Upload `Invoke-WinLiveTriage.ps1` to your Library, then run:
  ```text
  run Invoke-WinLiveTriage.ps1 -Parameters "-OutputDir C:\Temp\Triage -HoursBack 24 -Zip -Quiet"
  getfile "C:\Temp\Triage\Triage_<HOST>_<UTC>.zip"
  ```
- **CrowdStrike Falcon RTR:** Upload to Cloud Scripts/Files, then run:
  ```text
  runscript -CloudFile="Invoke-WinLiveTriage.ps1" -CommandLine="-OutputDir C:\Temp\Triage -HoursBack 24 -Zip -Quiet"
  get "C:\Temp\Triage\Triage_<HOST>_<UTC>.zip"
  ```

## Safety & Disclaimer

- Always follow your organization's incident response authorization and evidence-handling procedures.
- Never commit collected `.csv`, `.zip`, `.html`, or host telemetry to Git (already ignored in `.gitignore`).
- For a full Arabic study guide explaining every artifact and how to investigate the output, see [`STUDY_GUIDE_AR.md`](STUDY_GUIDE_AR.md).

## Running Tests

```powershell
.\tests\Test-TriageScript.ps1
```
