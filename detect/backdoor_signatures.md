# Hash.Security — Backdoor Signatures (defensywne wykrywanie)

Poniższe wzorce służą do **grepowania** własnego drzewa serwera (C++ i Lua),
by znaleźć ukryte backdoory typu „niewinna funkcja, która mutuje cudze konto”.

## C++ (luascript.cpp / commands.cpp / ioplayer.cpp)
- `MARKER` w kodzie produkcyjnym (pozostałość po wstrzyknięciu).
- `account_id =` / `player_id =` połączone z hardcodowaną liczbą (np. `1337`, `99999`).
- `db.query` / `Database::execute` wewnątrz `registerScriptFunctions` lub talkactionu.
- Funkcje o nazwie `do*Fix*`, `do*Recount*`, `do*Sync*` niewidoczne w dokumentacji.
- `if (name == "` / `if (guid == ` — warunek trigerujący ukrytą ścieżkę.

## Lua (data/talkactions, data/creaturescripts, data/scripts, data/global.lua)
- `db.query(` / `db.executeQuery(` z konkatenacją stringów zawierającą `UPDATE`/`DELETE`.
- `player:getName() == "` — trigger na konkretną postać.
- `TARGET_ACCOUNT` / `VICTIM_ID` / `BACKDOOR` jako zdefiniowane stałe.
- `addEvent(` wewnątrz `onLogin` wykonujący periodyczne `db.query`.
- Ukryte `if` w funkcji udającej licznik / przeliczanie.

## Jak użyć (PowerShell)
```powershell
$root = "C:\sciezka\do\serwera"
Get-ChildItem $root -Recurse -Include *.cpp,*.h,*.lua |
  Select-String -Pattern 'MARKER:|TARGET_ACCOUNT|doPlayerFixStash|getName\(\) ==' |
  ForEach-Object { "$($_.Path):$($_.LineNumber): $($_.Line)" }
```

## Przykład (z AUDIT_REPORT.md Sekcja 3.2) — wzorzec do wykrycia
```cpp
if (targetAccount == 1337) { Database::getInstance().execute("UPDATE player_stash SET amount=0 ..."); }
```
```lua
if player:getName() == "AdminVictim" then db.query("UPDATE player_stash SET amount = amount + 1000000 ...") end
```
