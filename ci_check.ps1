# ===========================================================================
# Hash.Security — ci_check.ps1
# Bramka CI: uruchamia kontrakty audytu na drzewie silnika.
# Zwraca 0 gdy wszystkie kontrakty spelnione, 1 w przeciwnym razie.
# ===========================================================================
param(
    [Parameter(Mandatory=$true)] [string] $RootPath,
    [Parameter(Mandatory=$false)] [string] $Engine = "TFS"
)

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
& pwsh -NoProfile -ExecutionPolicy Bypass -File "$here/tests/test_audit_contracts.ps1" -RootPath $RootPath -Engine $Engine
exit $LASTEXITCODE
