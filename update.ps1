$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
& python (Join-Path $scriptDir "watchdog.py") --update
exit $LASTEXITCODE
