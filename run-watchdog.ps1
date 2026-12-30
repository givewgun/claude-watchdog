$ErrorActionPreference = "SilentlyContinue"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$logFile = Join-Path $scriptDir "data\watchdog.log"
New-Item -ItemType Directory -Force -Path (Join-Path $scriptDir "data") | Out-Null

$timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
$python = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $python) { $python = "python" }

$output = & $python (Join-Path $scriptDir "watchdog.py") 2>&1
$exitCode = $LASTEXITCODE

# Only log when something actually changed or errored (keeps watchdog.log compact)
if ($exitCode -ne 0 -or ($output -notmatch "already audited (CLEAN|APPROVED)")) {
    Add-Content -Path $logFile -Value "[$timestamp] (exit=$exitCode) $($output -join ' | ')"
}
exit $exitCode
