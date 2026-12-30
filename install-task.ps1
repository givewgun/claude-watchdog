param(
    [switch]$Uninstall
)

$taskName = "ClaudeDesktopWatchdog"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$runner = Join-Path $scriptDir "run-watchdog.ps1"

if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    Write-Output "Unregistered scheduled task: $taskName"
    exit 0
}

$action = New-ScheduledTaskAction `
    -Execute "powershell.exe" `
    -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$runner`""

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
    $triggerAppx.Subscription = '<QueryList><Query Id="0" Path="Microsoft-Windows-AppXDeploymentServer/Operational"><Select Path="Microsoft-Windows-AppXDeploymentServer/Operational">*[System[(EventID=400)]]</Select></Query></QueryList>'

    Register-ScheduledTask `
        -TaskName $taskName `
        -Action $action `
        -Trigger @($triggerLogon, $triggerRepeat, $triggerAppx) `
        -Settings $settings `
        -Description "Audits Claude Desktop MSIX updates immediately on install (Event ID 400) plus logon/15-min runtime-drop checks." `
        -Force -ErrorAction Stop | Out-Null
    $hasEventTrigger = $true
} catch {
    # Fallback cleanly if non-elevated account cannot attach EventTrigger
    Register-ScheduledTask `
        -TaskName $taskName `
        -Action $action `
        -Trigger $triggers `
        -Settings $settings `
        -Description "Audits Claude Desktop MSIX updates and runtime drops at logon and every 15 minutes." `
        -Force | Out-Null
}

if ($hasEventTrigger) {
    Write-Output "Registered scheduled task '$taskName' (instant AppX Event 400 trigger + logon + 15-min runtime check, hidden)."
} else {
    Write-Output "Registered scheduled task '$taskName' (logon + 15-min check, hidden; run elevated to also attach instant AppX Event 400 trigger)."
}
