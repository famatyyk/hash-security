# Hash.Integrity — rozszerzenie o Hash.Security
# (dodaj do required_files.json, by gate pilnowal tez modul audytu)

# required_files.json (dopisek):
# {
#   "Files": [
#     { "RelativePath": "01_BIN/hash_gate.ps1", "Label": "Hash.Integrity gate" },
#     { "RelativePath": "01_BIN/hash_update.ps1", "Label": "Hash.Update updater" },
#     { "RelativePath": "01_BIN/hash_config.ps1", "Label": "Hash.Config loader" },
#     { "RelativePath": "Hash.Security/AUDIT_REPORT.md", "Label": "Hash.Security audit" },
#     { "RelativePath": "Hash.Security/ci_check.ps1", "Label": "Hash.Security CI gate" }
#   ]
# }

Wskazowka: w hash_gate.ps1 dodaj krok wywolujacy
  pwsh -NoProfile -File Hash.Security/ci_check.ps1 -RootPath <drzewo-serwera>
i traktuj niepowodzenie jako drift (ostrzezenie, nie blokada release'u).
