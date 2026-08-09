# Hash.Security — Jak wdrożyć łatki

Łatki są dostarczone jako **drop-in fragmenty C++** (kompletne, poprawione
funkcje) gotowe do wklejenia w odpowiednie pliki silnika TFS 1.x / Crystal
Server 4.1.7. Nie używamy `git apply` na nieznanym drzewie — podmieniasz
konkretną metodę wskazaną w nagłówku każdego pliku.

## Pliki
| Plik | Gdzie wkleić | Co naprawia |
|---|---|---|
| `01_protocolgame_itemhandling.cpp` | `protocolgame.cpp` | walidacja `count`, null-check kontenerów, zasięg browse field, whitelist opcode |
| `02_ioplayer_stash_transactions.cpp` | `ioplayer.cpp` | transakcje SQL (BEGIN/COMMIT/ROLLBACK) w `saveStash` |
| `03_container_safety.cpp` | `container.cpp` / `item.cpp` | guard rekurencji `getTopParent`, double-insert |
| `04_luascript_count_clamp.cpp` | `luascript.cpp` | clamp `count` w `doAddItem`/`doPlayerAddItem` |
| `05_scheduler_weakplayer.cpp` | `scheduler.cpp` | słaby wskaźnik gracza w zadaniach ruchu |

## Procedura (bezpieczna)
1. Zrób backup drzewa silnika.
2. Dla każdego pliku: znajdź oryginalną metodę (szukaj MARKER: w komentarzu
   nad poprawioną wersją) i zastąp jej ciało.
3. Włącz `HASH_SECURITY` w CMake/flags (opcjonalnie, patche działają zawsze).
4. `ctest` / build, potem uruchom `tests/test_audit_contracts.ps1` na drzewie.

## Kontrakty (weryfikowane przez testy)
Każda łatka zawiera w kodzie jeden lub więcej `MARKER:` (np. `MARKER:COUNT_GT0`,
`MARKER:SQL_TXN`, `MARKER:NULLCHECK`, `MARKER:LUA_CLAMP`) — grepuj je, by
potwierdzić wdrożenie.
