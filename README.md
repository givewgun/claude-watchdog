# Claude Desktop Update & Binary Watchdog

Automated update and runtime auditor for Windows MSIX **Claude Desktop** installations. Built in response to the December 2026 *Umber Finch* (`umber-finch.bin`) hidden device-fingerprinting controversy to detect future covert payloads, encrypted binary blobs, native addon spying APIs, runtime-dropped payloads, OS-fingerprinting probes, and suspicious new API endpoints as soon as an update lands.

Zero third-party dependencies — Python 3.10+ stdlib and built-in Windows PowerShell only. Read-only monitoring: runs completely windowless via `pythonw.exe` and never blocks or terminates Claude.

> See [docs/UMBER_FINCH_SIMULATION.md](docs/UMBER_FINCH_SIMULATION.md) for a zero-prior-knowledge hindsight simulation of what alerts, reports, and response steps this watchdog would have produced during the December 2026 *Umber Finch* rollout.

## What It Checks

1. **Known IoCs** — Scans filenames, Electron JS bundles, and `Claude-Data` for known covert-telemetry signatures (`umber-finch`, `device_check_token`, `cai_glistening_summit`, etc.).
2. **New / Encrypted Binaries (Disk + ASAR)** — Parses `app.asar` and `ion-dist.asar` headers directly (without extracting) and tracks SHA-256 hashes of `.bin`, `.wasm`, `.node`, `.exe`, `.dll`, `.dat`, `.enc`, `.ps1`, `.vhdx` files against your last known-good baseline. Any newly added high-entropy blob (≥ 7.5 bits/byte, typical of AES-encrypted payloads even if renamed) triggers a **CRITICAL** alert.
3. **Native Addon PE Import Diffing (`.node`)** — Parses the Windows PE32/PE32+ import table of `claude-native-binding.node` (and any other `.node` addons) in pure Python. Flags newly imported sensitive Windows DLLs (`tbs.dll`, `wlanapi.dll`, `setupapi.dll`, `wbemcomn.dll`, `psapi.dll`, `winhttp.dll`, etc.) or newly added sensitive OS APIs (`Tbsi_*`, `WlanEnum*`, `CreateToolhelp32Snapshot`, `SetWindowsHookEx*`, `GetAsyncKeyState`, `GetSystemFirmwareTable`, `CryptUnprotectData`, etc.) — catching new spying even when compiled directly into an existing native addon with zero new files.
4. **Runtime Payload Monitoring (`%LOCALAPPDATA%\Claude-Data`)** — Checks `Claude-Data` on every scheduled run (even between MSIX updates) for newly dropped `.bin`, `.wasm`, `.node`, `.exe`, `.dll`, or `.enc` payloads (flagging high-entropy encrypted blobs as **CRITICAL**).
5. **New OS-Fingerprinting Probes** — Flags newly added references in `.vite/build/*.js` to antivirus, BitLocker, TPM, BIOS, or machine-GUID probing (`Get-MpComputerStatus`, `AntiVirusProduct`, `Get-BitLockerVolume`, `manage-bde`, `Win32_TPM`, `wmic csproduct`, etc.).
6. **Normalized `/api/...` Endpoint Diff** — Normalizes minified template variables (`${...}` → `{*}`) across Electron main bundles so variable renames between builds don't cause false positives. Any new endpoint matching sensitive patterns (`device_check`, `fingerprint`, `attest`, `fraud`, `hardware_id`, `machine_id`, etc.) triggers a **HIGH** alert; benign new endpoints are logged in `reports/LATEST.md`.

## Requirements

* Windows 10 / 11 with Claude Desktop installed (MSIX package)
* Python 3.10+ on `PATH` (including `pythonw.exe`, bundled with standard Windows Python)

## Install

```powershell
git clone https://github.com/givewgun/claude-watchdog.git
cd claude-watchdog

# 1. Verify all 7 threat classes against a synthetic malicious update
python watchdog.py --self-test

# 2. Scan your current Claude Desktop build and inspect reports\LATEST.md
#    (Optionally compare against a shipped reference baseline instead of trusting day-one local state:
#     python watchdog.py --baseline 20.10192.1.0)
python watchdog.py --force

# 3. Once reviewed, save your current build + runtime state as your local baseline
python watchdog.py --approve

# 4. Register the silent background Scheduled Task (windowless via pythonw.exe)
#    Triggers on Claude AppX Event ID 400 updates + logon + every 15 minutes
powershell -ExecutionPolicy Bypass -File install-task.ps1
```

## Optional Reference Baselines

By default, the watchdog diffs future updates against whatever build you approve on your own machine (`data/baseline.json`). If you want to audit your machine against a specific known-clean reference version (or save/share your own sanitized version snapshot without personal paths or `Claude-Data` files):

```powershell
# List shipped/local reference baselines in baselines/
python watchdog.py --list-baselines

# Compare your currently installed Claude build against a chosen reference version (read-only)
python watchdog.py --baseline 20.10192.1.0

# Or switch your active local baseline (data/baseline.json) to a chosen version even after install
python watchdog.py --use-baseline 20.10192.1.0
python watchdog.py --force

# Or point either flag to any custom baseline JSON file
python watchdog.py --baseline path\to\my-reference.json

# Export a sanitized reference baseline of your currently installed Claude version
python watchdog.py --export-baseline
```

Comparing with `--baseline` is read-only against your local baseline (it will not overwrite `data/baseline.json` unless you also pass `--approve`). Using `--use-baseline` switches your active baseline while preserving your local `Claude-Data` runtime snapshot.

## Update `claude-watchdog` (Even While Installed)

Pull the latest rules, fixes, and reference baselines from GitHub without losing your local `data/` baseline or `reports/`:

```powershell
python watchdog.py --update
# or: powershell -ExecutionPolicy Bypass -File update.ps1
```

This runs a safe `git pull --ff-only` (refuses to overwrite uncommitted tracked edits), automatically refreshes the `ClaudeDesktopWatchdog` Scheduled Task if it is already installed (preserving paused/disabled state), and runs `--self-test` on the updated code.

## Start / Run Now

The watchdog runs as a Windows Scheduled Task (wakes up on Claude updates and every 15 minutes, checks via `winreg` in <1s with zero child processes when unchanged, then exits), so there is no permanently running daemon.

```powershell
# Re-enable background monitoring if previously paused
Enable-ScheduledTask -TaskName "ClaudeDesktopWatchdog"

# Trigger the background task right now (silent)
Start-ScheduledTask -TaskName "ClaudeDesktopWatchdog"

# Run a full manual scan in the terminal (or double-click check-now.cmd)
python watchdog.py --force

# Approve a flagged update (only after reviewing reports\LATEST.md)
python watchdog.py --approve
```

## Stop / Pause Temporarily

Pauses all automatic triggers while keeping the task registration and baseline intact:

```powershell
# Pause all automatic triggers (Event 400, logon, 15-min timer)
Disable-ScheduledTask -TaskName "ClaudeDesktopWatchdog"

# Stop immediately if a scan is currently mid-run
Stop-ScheduledTask -TaskName "ClaudeDesktopWatchdog"
```

## Check Status & Reports

```powershell
Get-ScheduledTask -TaskName "ClaudeDesktopWatchdog" | Select-Object TaskName, State
Get-ScheduledTaskInfo -TaskName "ClaudeDesktopWatchdog" | Select-Object LastRunTime, LastTaskResult, NextRunTime
```

* **Latest audit report:** `reports\LATEST.md`
* **Background log (changes/alerts/errors):** `data\watchdog.log`

## Uninstall

```powershell
# Remove the Scheduled Task from Windows
powershell -ExecutionPolicy Bypass -File install-task.ps1 -Uninstall

# (Optional) Delete the folder and local baselines/reports
cd ..
Remove-Item -Recurse -Force claude-watchdog
```

## How Alerts & Baseline Updates Work

When **Claude Desktop** updates on your machine:

* **Clean update (0 `CRITICAL`/`HIGH` alerts):** Writes a timestamped report to `reports/`, sends a quiet confirmation Windows Toast, and **automatically advances `data/baseline.json`** to the new Claude version — nothing to do.
* **Flagged update or runtime drop (1+ `CRITICAL`/`HIGH` alerts):** Writes a detailed report to `reports/LATEST.md`, sends an urgent Windows Toast (deduplicated per version + alert fingerprint), and **refuses to auto-approve `data/baseline.json`**. After reviewing `reports/LATEST.md`, if you decide the new Claude version is safe, update your local baseline with:
  ```powershell
  python watchdog.py --approve
  ```
* **Exporting the new version as a shareable reference baseline (optional):** If you also want to save a privacy-sanitized snapshot of your newly installed Claude version into `baselines\<version>.json` (no personal paths or `Claude-Data` files):
  ```powershell
  python watchdog.py --export-baseline
  ```
