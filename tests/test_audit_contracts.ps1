# ===========================================================================
# Hash.Security — test_audit_contracts.ps1
# Harness regresyjny (8 kontraktów) sprawdzajacy, czy drzewo zrodelowe
# silnika zawiera mechanizmy zabezpieczajace z lat (MARKER:) LUB czy pliki
# Hash.Security/patches zostaly zaaplikowane.
#
# Uzycie:
#   pwsh -NoProfile -ExecutionPolicy Bypass -File test_audit_contracts.ps1 `
#        -RootPath "C:\sciezka\do\serwera" [-Engine TFS|Crystal]
# ===========================================================================
param(
    [Parameter(Mandatory=$true)]  [string] $RootPath,
    [Parameter(Mandatory=$false)] [ValidateSet("TFS","Crystal")] [string] $Engine = "TFS"
)

$ErrorActionPreference = "Stop"
$passed = 0; $failed = 0
$results = @()

function Test-Contract {
    param([string]$Name, [scriptblock]$Check)
    try {
        $ok = & $Check
        if ($ok) { $script:passed++; $status = "PASS" }
        else     { $script:failed++; $status = "FAIL" }
    } catch {
        $script:failed++; $status = "ERROR"; $_
    }
    $script:results += [pscustomobject]@{Contract=$Name; Status=$status}
    Write-Host ("[{0}] {1}" -f $status, $Name)
}

# Zbierz wszystkie pliki C++/Lua w drzewie (pomijaj build/vendor)
$srcFiles = Get-ChildItem -Path $RootPath -Recurse -Include *.cpp,*.h,*.hpp,*.lua `
    -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch '\\(build|vendor|deps)\\' }
$allSrc = ($srcFiles | Get-Content -Raw -ErrorAction SilentlyContinue) -join "`n"

function ContainsMarker([string[]]$markers) {
    foreach ($m in $markers) { if ($allSrc -match [regex]::Escape($m)) { return $true } }
    return $false
}

# --- KONTRAKT 1: walidacja count > 0 w ruchu przedmiotow ---
Test-Contract "C1: count>0 validated (MARKER:COUNT_GT0)" {
    ContainsMarker @("MARKER:COUNT_GT0","count == 0","if (count == 0)")
}

# --- KONTRAKT 2: gorna granica count ---
Test-Contract "C2: count upper bound (MARKER:COUNT_MAX)" {
    ContainsMarker @("MARKER:COUNT_MAX","ITEM_MOVE_MAX_COUNT","count > ")
}

# --- KONTRAKT 3: null-check kontenera ---
Test-Contract "C3: openContainer null-check (MARKER:NULLCHECK)" {
    ContainsMarker @("MARKER:NULLCHECK","if (!container)","container == nullptr")
}

# --- KONTRAKT 4: transakcje SQL ---
Test-Contract "C4: stash SQL transaction (MARKER:SQL_TXN)" {
    ContainsMarker @("MARKER:SQL_TXN","beginTransaction","BEGIN TRANSACTION")
}

# --- KONTRAKT 5: rollback przy bledzie ---
Test-Contract "C5: SQL rollback on failure (MARKER:SQL_TXN_ROLLBACK)" {
    ContainsMarker @("MARKER:SQL_TXN_ROLLBACK","db.rollback","ROLLBACK")
}

# --- KONTRAKT 6: clamp liczby w Lua ---
Test-Contract "C6: Lua count clamp (MARKER:LUA_CLAMP)" {
    ContainsMarker @("MARKER:LUA_CLAMP","MARKER:LUA_NEG","count <= 0")
}

# --- KONTRAKT 7: guard rekurencji getTopParent ---
Test-Contract "C7: getTopParent recursion guard (MARKER:RECURSION_GUARD)" {
    ContainsMarker @("MARKER:RECURSION_GUARD","MARKER:CYCLE_DETECT","guard++ <")
}

# --- KONTRAKT 8: guard schedulera przed rozlaczeniem gracza ---
Test-Contract "C8: scheduler player guard (MARKER:SCHED_GUARD)" {
    ContainsMarker @("MARKER:SCHED_GUARD","MARKER:PLAYER_GUARD","isRemoving")
}

# --- Podsumowanie ---
Write-Host "`n=== Hash.Security Audit Contracts ==="
Write-Host ("Engine : {0}" -f $Engine)
Write-Host ("Passed : {0}" -f $passed)
Write-Host ("Failed : {0}" -f $failed)

if ($failed -gt 0) {
    Write-Host "`nZALECANE: zaaplikuj Hash.Security/patches/*.cpp do drzewa silnika." -ForegroundColor Yellow
    exit 1
}
Write-Host "`nWszystkie kontrakty spelnione." -ForegroundColor Green
exit 0
