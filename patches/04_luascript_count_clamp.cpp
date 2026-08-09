// ===========================================================================
// Hash.Security patch 04 — luascript.cpp (count clamping)
// REPLACE luaDoAddItem / luaDoPlayerAddItem bounds handling. Prevents
// negative -> huge-uint overflow crashes and over-stack duplication.
// MARKER:LUA_CLAMP
// ===========================================================================

#include "otpch.h"
#include "luascript.h"

static constexpr uint32_t LUA_ITEM_MAX = 100; // cap per-call add to sane stack

// MARKER:LUA_CLAMP
int LuaScriptInterface::luaDoAddItem(lua_State* L) {
    if (!checkStack(L, 3)) return 0;
    Position pos = getPos(L, 1);
    uint16_t itemid = getNumber<uint16_t>(L, 2);
    int32_t  count  = getNumber<int32_t>(L, 3);

    // MARKER:LUA_NEG — reject negatives (would wrap to 4.2e9)
    if (count <= 0) {
        lua_pushinteger(L, 0);
        return 1;
    }
    // MARKER:LUA_CLAMP — cap to avoid freeze / overflow
    uint32_t safeCount = static_cast<uint32_t>(std::min<int32_t>(count, static_cast<int32_t>(LUA_ITEM_MAX)));

    Item* item = Game::addItem(pos, itemid, safeCount, nullptr, 0, true);
    lua_pushinteger(L, item ? item->getUniqueId() : 0);
    return 1;
}

int LuaScriptInterface::luaDoPlayerAddItem(lua_State* L) {
    Player* player = getUserdata<Player>(L, 1);
    if (!player) { lua_pushinteger(L, 0); return 1; }
    uint16_t itemid = getNumber<uint16_t>(L, 2);
    int32_t  count  = getNumber<int32_t>(L, 3);
    if (count <= 0) { lua_pushinteger(L, 0); return 1; } // MARKER:LUA_NEG
    uint32_t safeCount = static_cast<uint32_t>(std::min<int32_t>(count, static_cast<int32_t>(LUA_ITEM_MAX))); // MARKER:LUA_CLAMP

    Item* item = player->addItem(itemid, safeCount, false);
    lua_pushinteger(L, item ? item->getUniqueId() : 0);
    return 1;
}
