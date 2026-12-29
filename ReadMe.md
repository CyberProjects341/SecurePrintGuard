# SecurePrintGuard

![Python](https://img.shields.io/badge/Python-3.11-blue)
![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20%7C%20Server-0078D6)
![License](https://img.shields.io/badge/License-MIT-green)

Repository Structure

SecurePrintGuard/
## Repository Structure

```text
SecurePrintGuard/
├── docs/
│   ├── images/
│   │   ├── monitor_spooler_demo.png
│   │   ├── image_8059e2.png
│   │   ├── image_82bdc8.png
│   │   └── printservice-log-enabled.png
│   └── threat-model.md            # Threat model and attack surface notes
├── logs/
│   └── sample_alerts.json         # Sanitized sample alert fixtures (307, 316, 800)
├── scripts/
│   ├── __init__.py
│   ├── harden_print_gpo.ps1       # Hardening script (Admin guard + -WhatIf)
│   ├── rollback_print_gpo.ps1     # Rollback script (Admin guard + -WhatIf)
│   └── monitor_spooler.py         # Live PrintService/Operational XML monitor
├── tests/
│   └── test_monitor_spooler.py    # Unit tests covering 307, 316, 800 & error handling
├── .gitignore
├── LICENSE
├── README.md
└── requirements.txt
```
**SecurePrintGuard** is a lightweight, local-first Windows Print Spooler hardening and detection project built with PowerShell and Python (`wevtutil` XML polling). It helps defenders reduce Print Spooler attack surface via Group Policy–equivalent registry controls and monitor `Microsoft-Windows-PrintService/Operational` for high-signal print events (**307**, **316**, and **800**).

---

## Who, What, Where, and Why

- **Who:** Built for SOC analysts, blue teamers, system administrators, and cybersecurity students practicing Windows endpoint hardening and local detection workflows.
- **What:**
  - `scripts/harden_print_gpo.ps1` — Enables `Microsoft-Windows-PrintService/Operational` logging and applies Point and Print / RPC restriction policies with `-WhatIf` dry-run support and an Administrator elevation guard.
  - `scripts/rollback_print_gpo.ps1` — Reverts hardening changes cleanly with the same elevation guard and `-WhatIf` support.
  - `scripts/monitor_spooler.py` — Polls `Microsoft-Windows-PrintService/Operational` via `wevtutil` XML queries (avoiding legacy `win32evtlog` channel limitations) and deduplicates alerts by `EventRecordID`.
  - `tests/test_monitor_spooler.py` — Mocked `pytest` unit tests covering Event IDs **307**, **316**, and **800** and error handling.
- **Where:** Hardening and live monitoring run on Windows 10/11 and Windows Server (PowerShell 5.1/7+, Python 3.11+ standard library only). Unit tests run cross-platform using mocked `subprocess.run` calls.
- **Why:** The Windows Print Spooler runs with `SYSTEM` privileges and has historically been targeted for privilege escalation and lateral movement (such as PrintNightmare-class techniques). Many endpoints leave operational print logging disabled by default; SecurePrintGuard pairs preventive controls with detective telemetry.

---

## Challenges & Solutions

1. **Non-elevated VS Code terminals & `Access is denied` errors**
   - _Challenge:_ Standard (non-Administrator) PowerShell terminals cannot modify `HKLM:\SOFTWARE\Policies\...` registry keys or toggle Windows Event Log channels, causing cascading errors.
   - _Solution:_ Added an Administrator role check using `IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)` right after `param(...)`. It exits cleanly with a single warning on normal runs while still allowing `-WhatIf` dry runs without elevation.
2. **Legacy `win32evtlog` API missing `Microsoft-Windows-PrintService/Operational` events**
   - _Challenge:_ Classic `win32evtlog` polling works for legacy logs (`Application`, `System`, `Security`) but failed to pick up new events written to the modern `Microsoft-Windows-PrintService/Operational` channel even when `wevtutil` showed recent **Event ID 307** print jobs.
   - _Solution:_ Replaced `win32evtlog` in `scripts/monitor_spooler.py` with `subprocess.run(["wevtutil", "qe", ...])` XML queries, parsing `EventID`, `EventRecordID`, and `SystemTime` with Python's standard library (`xml.etree.ElementTree`) and deduplicating via a `seen_records` set. This also removed the external `pywin32` dependency.
3. **Python / `pytest` PATH conflicts on Windows**
   - _Challenge:_ Multiple Python installations on Windows caused `pytest` to appear missing when invoked through a different Python shim.
   - _Solution:_ Executed scripts and unit tests explicitly via the Python 3.11 interpreter (`Python311\python.exe`).
4. **Reproducing Event ID `316` safely**
   - _Challenge:_ While Event IDs **307** (printing to **Microsoft Print to PDF**) and **800** (network printer connections) appeared locally, Event ID **316** only fires when a printer driver package is installed, which is risky to force on a daily workstation.
   - _Solution:_ Kept live host testing non-destructive and covered **307**, **316**, and **800** deterministically using sanitized fixtures (`logs/sample_alerts.json`) and mocked `pytest` unit tests (`tests/test_monitor_spooler.py`).
5. **Screenshot hygiene & PII exposure**
   - _Challenge:_ Raw `wevtutil` text output exposes real computer names, usernames, user SIDs, and local file paths.
   - _Solution:_ Standardized documentation screenshots on sanitized alert-line outputs (`docs/images/monitor_spooler_demo.png`) and synthetic JSON fixtures.

---

## Monitored Event IDs & Definitions

| Event ID | Severity | Definition                                                                                                                                                                        | Why Defenders Care                                                                        | MITRE ATT&CK  |
| :------- | :------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :---------------------------------------------------------------------------------------- | :------------ |
| **307**  | `INFO`   | **Document printed successfully** — records job ID, user, client host, printer name, port, byte size, and page count (`"Print Document"` unless job-name logging GPO is enabled). | Establishes print baselines and helps flag bulk/after-hours or PDF/file exfiltration.     | T1005         |
| **316**  | `HIGH`   | **Printer driver added/installed** — records printer driver package installation events.                                                                                          | Critical detection signal for PrintNightmare-style driver abuse and privilege escalation. | T1547 / T1068 |
| **800**  | `MEDIUM` | **New network printer connection** — indicates a new shared or remote printer connection on the host.                                                                             | Helps detect rogue print servers, unexpected shares, and potential lateral movement.      | T1021         |

---

## Screenshots

### Live Monitoring Output (`monitor_spooler.py`)

Shows `Microsoft-Windows-PrintService/Operational` being polled for Event IDs `307`, `316`, and `800`, capturing alternating `[MEDIUM] Event ID 800` and `[INFO] Event ID 307` alerts.

![SecurePrintGuard live monitoring output for Event IDs 307 and 800](docs/images/monitor_spooler_demo.png)

### Safe Privilege Guard (`rollback_print_gpo.ps1`)

When run from a non-elevated terminal without `-WhatIf`, the script exits immediately with a single warning instead of throwing cascading `Access is denied` errors.

![SecurePrintGuard rollback_print_gpo.ps1 elevation guard](docs/images/image_8059e2.png)

### Operational Log Enabled

Confirms `Microsoft-Windows-PrintService/Operational` is enabled to capture Print Spooler telemetry.

![Microsoft-Windows-PrintService/Operational log enabled](docs/images/printservice-log-enabled.png)

---

## Troubleshooting: `Access is denied` in `harden_print_gpo.ps1`

**Symptom:** Running `.\scripts\harden_print_gpo.ps1` in a standard (non-elevated) PowerShell terminal fails on `wevtutil` (`Access is denied.`) and `HKLM:\` writes (`Requested registry access is not allowed.`).

![Non-elevated Access is denied error in harden_print_gpo.ps1](docs/images/image_82bdc8.png)

**Fix:** Declare `[CmdletBinding(SupportsShouldProcess)]`, place the Administrator check immediately after `param(...)`, exit early with `return` when not elevated (unless `-WhatIfPreference` is active), and wrap `wevtutil` in `$PSCmdlet.ShouldProcess(...)`:

```powershell
[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$DisableSpooler,
    [switch]$RestrictFirewall
)

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin -and -not $WhatIfPreference) {
    Write-Warning "Administrator privileges are required to apply changes. Re-run in an elevated PowerShell window, or pass -WhatIf to preview safely."
    return
}
```

Preview hardening safely (no Admin required)

.\scripts\harden_print_gpo.ps1 -WhatIf

Apply or roll back hardening (requires Administrator PowerShell)

Set-Location "C:\Projects\SecurePrintGuard"
.\scripts\harden_print_gpo.ps1

# Rollback:

.\scripts\rollback_print_gpo.ps1 -WhatIf
.\scripts\rollback_print_gpo.ps1

python -u .\scripts\monitor_spooler.py

Start live Print Spooler monitoring

python -u .\scripts\monitor_spooler.py

Run local validation & unit tests

python -m json.tool .\logs\sample_alerts.json > $null
python -m pip install pytest
python -m pytest -v

Security & Privacy Notes
Never commit raw .evtx or .etl event exports, internal hostnames, real usernames, SIDs, or document file paths.

logs/sample_alerts.json contains sanitized synthetic examples only.

Always test -WhatIf first before applying Group Policy–equivalent registry changes to production endpoints.
