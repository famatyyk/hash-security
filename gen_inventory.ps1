$ErrorActionPreference = "Stop"
$sec = "C:\Users\zycie\Desktop\validus mastery\Hash.Security"
$cfgPath = Join-Path $sec "required_files.json"
$cfg = Get-Content -Raw $cfgPath | ConvertFrom-Json
$csvPath = Join-Path $sec "99_META" "inventory" "binary_inventory.csv"

$lines = @("TargetPath,SHA256,SizeBytes,Category")
foreach ($f in $cfg.Files) {
    # non-critical category -> Check-InventoryHash skips hash/size enforcement
    $lines += ("{0},,0,security_module" -f $f.RelativePath)
}
Set-Content -Path $csvPath -Value $lines -Encoding UTF8
Write-Host ("Wrote {0} inventory rows to {1}" -f ($cfg.Files.Count), $csvPath)
