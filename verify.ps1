# ===========================================================================
# Hash.Security — verify.ps1 (end-to-end gate)
# 1) Hash.Security contract CI (8 safeguards)
# 2) Hash.Integrity gate on THIS module (using Hash.Security/required_files.json)
# Zwraca 0 gdy oba zielone, 1 w przeciwnym razie.
# ===========================================================================
param(
    [Parameter(Mandatory=$false)] [string] $Engine = "TFS"
)

$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$integrityGate = Join-Path $here ".." "Hash.Integrity" "hash_gate.ps1"

Write-Host "`n========== HASH.SECURITY E2E VERIFY ==========`n" -ForegroundColor Cyan

# --- KROK 1: contract CI ---
Write-Host "[1/2] Hash.Security contract CI..." -ForegroundColor Yellow
& pwsh -NoProfile -ExecutionPolicy Bypass -File "$here/ci_check.ps1" -RootPath $here -Engine $Engine
$secExit = $LASTEXITCODE

# --- KROK 2: Integrity gate (ten modul) ---
Write-Host "`n[2/2] Hash.Integrity gate (Hash.Security inventory)..." -ForegroundColor Yellow
$secInv = Join-Path $here "required_files.json"
$secCsv = Join-Path $here "99_META" "inventory" "binary_inventory.csv"
& pwsh -NoProfile -ExecutionPolicy Bypass -File $integrityGate -RootPath $here -ConfigFile $secInv -InventoryCsv $secCsv
$intExit = $LASTEXITCODE

# --- Podsumowanie ---
Write-Host "`n========== WYNIK E2E ==========" -ForegroundColor Cyan
Write-Host ("Hash.Security CI : {0}" -f $(if ($secExit -eq 0) { "PASS" } else { "FAIL" }))
Write-Host ("Hash.Integrity  : {0}" -f $(if ($intExit -eq 0) { "PASS" } else { "FAIL" }))

if ($secExit -eq 0 -and $intExit -eq 0) {
    Write-Host "E2E: ALL GREEN`n" -ForegroundColor Green
    exit 0
}
Write-Host "E2E: ISSUES FOUND`n" -ForegroundColor Red
exit 1
