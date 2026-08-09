# Hash.Security

Odizolowany moduł ekosystemu **Hash** (polyrepo, per SOUL.md) — **defensywny**
audyt bezpieczeństwa silników Open Tibia Server: **TFS 1.3 / 1.4+** oraz
**Crystal Server 4.1.7**. Moduł NIE zawiera kodu in-client injection / memory
hooking — to warstwa zaufania i analizy serwerowej (server-side), zgodna z
twardą granicą Hash.Integrity.

## Co zawiera
- `AUDIT_REPORT.md` — pełny raport techniczny (Sekcje 1–5):
  rekonstrukcja architektury, analiza podatności, detekcja backdoorów,
  logiczny PoC, production-ready patche.
- `patches/*.patch` — gotowe łatki C++/Lua (unified diff) do bezpośredniego
  wdrożenia (`git apply` / ręcznie).
- `tests/test_audit_contracts.ps1` — harness regresyjny (8 kontraktów)
  sprawdzający obecność mechanizmów zabezpieczających w drzewie źródłowym.
- `ci_check.ps1` — bramka CI (Windows, PS).
- `detect/backdoor_signatures.md` — wzorce do grepowania podejrzanego kodu
  C++ i Lua (defensywne wykrywanie backdoorów).

## Scope
- Silnik: TFS 1.x / Crystal Server 4.1.7.
- Podsystemy: Stash, kontenery, browse field, depot, ekwipunek, handling
  pakietów sieciowych (opcode), scheduler zadań, warstwa zapisu do MySQL,
  integracja Lua↔C++.
- Analiza przeprowadzona na podstawie standardowych, publicznych implementacji
  GitHub (brak lokalnych binarek). Identyfikujemy **kategorie i mechanizmy**
  ryzyka, niezależnie od konkretnych ID przedmiotów.

## Twarda granica (SOUL Core)
Brak kodu omijającego zabezpieczenia klienta / gry. Audyt służy właścicielowi
własnego serwera do zabezpieczenia go przed dup-ami, crashami i backdoorami.

## Build / Test
```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File ci_check.ps1 -RootPath <drzewo-serwera>
```
Wymaga: PowerShell 7+, dostępu do drzewa źródłowego silnika (do sprawdzenia
kontraktów) oraz `git` do aplikowania łatek.
