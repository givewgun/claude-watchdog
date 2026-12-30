# Hindsight Simulation: Detecting *Umber Finch* With Zero Prior Knowledge

What would have happened if **Claude Desktop Watchdog** had been installed *before* the December 2026 *Umber Finch* (`umber-finch.bin`) incident — before anyone knew the codename `"umber-finch"` or the endpoint `"device_check_token"`?

To test this honestly, we ran `watchdog.py` in a sandbox with **all hardcoded IoCs disabled** (`IOC_PATTERNS = []`) against a reconstructed timeline of the real December 2026 Windows MSIX builds (`18.35363.2` → `19.39161.4` → `20.3155.2`).

---

## Simulated Timeline (Dec 18 → Dec 28, 2026)

### 1. Dec 18 (`18.35363.2`) — Clean Baseline Locked In
* `claude-watchdog` is installed with `18.35363.2` approved in `data\baseline.json`.
* Every 15 minutes, the windowless `pythonw.exe` task checks Windows's AppModel registry (`winreg`) and `%LOCALAPPDATA%\Claude-Data` in under a second with zero child processes and zero notifications.

### 2. Dec 20 (`19.39161.4`) — *Umber Finch* Silently Lands
* **T + 0s:** Claude Desktop downloads the MSIX update and Windows registers `Claude_19.39161.4_x64__...`, writing **Event ID 400** (`PackageDisplayName='Claude'`) to `Microsoft-Windows-AppXDeploymentServer/Operational`.
* **T + 5s:** The scheduled task's `MSFT_TaskEventTrigger` (`Delay: PT5S`) wakes up silently via `pythonw.exe`.
* **T + 12–15s:** `watchdog.py` parses `app.asar` and `ion-dist.asar`, hashes binaries, computes Shannon entropy, parses native `.node` PE imports, and diffs normalized `/api/` endpoints against `18.35363.2`.
* Even with **zero prior knowledge** of `"umber-finch"`, two generic detectors fire immediately:
  1. **ASAR binary diff + Shannon entropy:** Flags `app.asar:resources/umber-finch.bin` (~151 KB, `entropy=7.999/8.0`) as **CRITICAL (`LIKELY ENCRYPTED`)** regardless of its filename.
  2. **Normalized `/api/` endpoint diff:** Flags `/api/organizations/{*}/device_check_token` as **HIGH** because it matches the generic `device[-_]?check` pattern (even across minified variable renames).

> **Timing note:** Public reverse-engineering reports noted that Umber Finch waited roughly **30 seconds after sign-in** before calling `device_check_token`. Because the Event ID 400 trigger fires 5 seconds after MSIX registration and completes in ~10 seconds (**~15 seconds total**), the alert arrives ~15 seconds ahead of that timer on a fresh restart.

---

## What You Receive at T + 15s

### 1. Persistent Windows Alarm Toast
```text
SECURITY ALERT: Claude Desktop 19.39161.4
2 alert(s): New binary inside archive: `app.asar:resources/umber-finch.bin`;
New high-risk endpoint: `/api/organizations/{*}/device_check_token`. See LATEST.md
```
*(Uses `scenario="alarm"` so it stays visible in Windows Notification Center, and deduplicates per version + alert fingerprint so it does not spam every 15 minutes.)*

### 2. Generated Audit Report (`reports\LATEST.md`)
```markdown
# Claude Desktop Watchdog Report — `19.39161.4` (ALERT)

- **Scanned at:** 2026-12-20T21:43:15
- **Previous baseline:** `18.35363.2`
- **Install path:** `C:\Program Files\WindowsApps\Claude_19.39161.4_x64__pzs8sxrjxfjjc`
- **Summary:** 2 critical/high alert(s), 1 informational change(s)

## Critical & High Alerts

- **[CRITICAL] (New Binary (ASAR))** New binary inside archive: `app.asar:resources/umber-finch.bin` — Size: 151,552 bytes, unpacked=False, entropy=7.999/8.0 (LIKELY ENCRYPTED)
- **[HIGH] (Suspicious New API Endpoint)** New high-risk endpoint: `/api/organizations/{*}/device_check_token` — Matches device-check / attestation / fingerprinting endpoint pattern.

> **Baseline was NOT auto-updated.** Review the alerts above. If you inspect and accept this build, run:
> `python watchdog.py --approve`

## Informational Changes Since Baseline

- **[INFO] (New API Endpoint)** New endpoint: `/api/organizations/{*}/cowork/remote_devices` — Added in Electron main bundle since baseline.
```

*(If a future update compiled a native TPM, Wi-Fi, or process-enumeration check directly into `claude-native-binding.node` instead of shipping a separate encrypted `.bin` file, the PE import differ would additionally flag e.g. `[HIGH] (New Native DLL Import) claude-native-binding.node newly imports tbs.dll — Tbsi_Context_Create`.)*

---

## Automatic Behavior Under the Hood

* **Baseline lock:** `data\baseline.json` stays pinned to clean `18.35363.2` — it refuses to auto-approve any flagged update.
* **Persistent tracking across dirty releases:** Subsequent unpatched builds (`19.39161.7`, `19.56994.1`, `20.3155.1`) keep diffing against clean `18.35363.2`, firing one deduplicated alert per new version without flooding `reports\` with duplicate files every 15 minutes.
* **Compact log:** `data\watchdog.log` writes a single summary line per version/alert state change.

---

## Recommended Response Playbook

1. **Immediate (T + 15s when the alarm toast pops up):**
   * Quit Claude Desktop right away (tray menu → Quit, or `Stop-Process -Name claude -Force`).
2. **Inspect the evidence (1 minute):**
   * Open `reports\LATEST.md` to confirm what changed (e.g., an unexplained encrypted `.bin` file + `device_check_token`).
3. **Contain until resolved (Dec 20–27):**
   * **Do not run `python watchdog.py --approve`.**
   * Disable Claude Desktop auto-start in Windows Task Manager → Startup apps (or uninstall the desktop app temporarily).
   * Use `claude.ai` in a standard web browser for day-to-day chat (the browser sandbox prevents native OS, registry, antivirus, BitLocker, and TPM probing).
4. **Recovery (Dec 28, `20.3155.2`):**
   * When Anthropic pushes the clean patched build (`20.3155.2`) with `umber-finch.bin` and `device_check_token` removed, `watchdog.py` compares `20.3155.2` against your still-locked clean `18.35363.2` baseline:
     * **Verdict:** `CLEAN` (0 alerts)
     * **Toast:** `Claude Desktop 20.3155.2 Audited Clean`
     * **Baseline:** Automatically advances to `20.3155.2`.

---

## Honest Limitations

* **Read-only by design:** The watchdog never kills or blocks `claude.exe`. If an update installs and relaunches while you are away from your desk, a fast-firing module could still make its initial request before you see the alert.
* **In-memory remote payloads:** Static package and disk checks cannot observe code fetched over HTTPS purely into RAM without touching `WindowsApps` or `Claude-Data`.
* **Innocuous endpoint names:** If telemetry is piggybacked onto an already-existing endpoint (like `/api/bootstrap`) or given a bland name, it will appear only as `INFO` rather than `HIGH`.

For regular chat that does not require local MCP tools or Cowork, running Claude inside a web browser remains the strongest boundary.
