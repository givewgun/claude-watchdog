param(
    [switch]$Uninstall
)

$taskName = "ClaudeDesktopWatchdog"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$watchdogPy = Join-Path $scriptDir "watchdog.py"

if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    Write-Output "Unregistered scheduled task: $taskName"
    exit 0
}

# Resolve real GUI-subsystem pythonw.exe so Windows NEVER flashes a console window
$pythonw = $null
try {
    $resolved = & python -c "import sys, pathlib; p = pathlib.Path(sys.executable).with_name('pythonw.exe'); print(p if p.exists() else '')" 2>$null
    if ($resolved -and (Test-Path $resolved.Trim())) {
        $pythonw = $resolved.Trim()
    }
} catch {}

if (-not $pythonw) {
    $cmd = Get-Command pythonw.exe -ErrorAction SilentlyContinue
    if ($cmd) { $pythonw = $cmd.Source }
}

if (-not $pythonw) {
    Write-Error "Could not locate pythonw.exe on PATH. Install Python 3.10+ for Windows and retry."
    exit 1
}

$action = New-ScheduledTaskAction `
    -Execute $pythonw `
    -Argument "`"$watchdogPy`" --scheduled" `
    -WorkingDirectory $scriptDir

$triggerLogon = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$triggerRepeat = New-ScheduledTaskTrigger `
    -Once `
    -At (Get-Date).AddMinutes(1) `
    -RepetitionInterval (New-TimeSpan -Minutes 15) `
    -RepetitionDuration (New-TimeSpan -Days 3650)

$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 5) `
    -MultipleInstances IgnoreNew

$triggers = @($triggerLogon, $triggerRepeat)
$hasEventTrigger = $false

try {
    $eventTriggerClass = Get-CimClass -ClassName MSFT_TaskEventTrigger -Namespace Root/Microsoft/Windows/TaskScheduler -ErrorAction Stop
    $triggerAppx = New-CimInstance -CimClass $eventTriggerClass -ClientOnly
    $triggerAppx.Enabled = $true
    $triggerAppx.Delay = "PT5S"
    $triggerAppx.Subscription = '<QueryList><Query Id="0" Path="Microsoft-Windows-AppXDeploymentServer/Operational"><Select Path="Microsoft-Windows-AppXDeploymentServer/Operational">*[System[(EventID=400)]] and (*[EventData[Data[@Name=''PackageDisplayName'']=''Claude'']] or *[EventData[Data[@Name=''CallingProcess'']=''claude.exe'']])</Select></Query></QueryList>'

    Register-ScheduledTask `
        -TaskName $taskName `
        -Action $action `
        -Trigger @($triggerLogon, $triggerRepeat, $triggerAppx) `
        -Settings $settings `
        -Description "Audits Claude Desktop MSIX updates immediately on install (Event ID 400) plus logon/15-min runtime-drop checks (windowless via pythonw.exe)." `
        -Force -ErrorAction Stop | Out-Null
    $hasEventTrigger = $true
} catch {
    # Fallback cleanly if non-elevated account cannot attach EventTrigger
    Register-ScheduledTask `
        -TaskName $taskName `
        -Action $action `
        -Trigger $triggers `
        -Settings $settings `
        -Description "Audits Claude Desktop MSIX updates and runtime drops at logon and every 15 minutes (windowless via pythonw.exe)." `
        -Force | Out-Null
}

if ($hasEventTrigger) {
    Write-Output "Registered scheduled task '$taskName' using $pythonw (windowless; instant AppX Event 400 + logon + 15-min check)."
} else {
    Write-Output "Registered scheduled task '$taskName' using $pythonw (windowless; logon + 15-min check)."
}
