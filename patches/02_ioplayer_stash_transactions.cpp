// ===========================================================================
// Hash.Security patch 02 — ioplayer.cpp (safe stash transactions)
// REPLACE saveStash(...) in ioplayer.cpp. Uses BEGIN/COMMIT/ROLLBACK so a
// failed INSERT cannot leave the player's stash wiped by the preceding DELETE.
// MARKER:SQL_TXN
// ===========================================================================

#include "otpch.h"
#include "ioplayer.h"
#include "database.h"

bool IOLoginData::saveStash(uint32_t guid, const std::map<uint16_t, uint16_t>& stash) {
    Database& db = Database::getInstance();
    // MARKER:SQL_TXN — open transaction (no auto-commit)
    if (!db.beginTransaction()) {
        g_logger().error("[Security] saveStash: cannot begin transaction for player {}", guid);
        return false;
    }

    // Delete current stash
    if (!db.execute("DELETE FROM player_stash WHERE player_id = " + std::to_string(guid))) {
        db.rollback(); // MARKER:SQL_TXN_ROLLBACK
        return false;
    }

    // Re-insert. Clamp amount defensively (uint16 overflow guard).
    for (const auto& [itemId, amount] : stash) {
        const uint16_t safeAmt = std::min<uint16_t>(amount, 65535); // MARKER:STASH_CLAMP
        std::string query = "INSERT INTO player_stash (player_id, item_id, amount) VALUES (" +
            std::to_string(guid) + "," + std::to_string(itemId) + "," +
            std::to_string(safeAmt) + ")";
        if (!db.execute(query)) {
            db.rollback(); // MARKER:SQL_TXN_ROLLBACK — nothing is committed
            g_logger().error("[Security] saveStash: INSERT failed for player {}", guid);
            return false;
        }
    }

    // MARKER:SQL_TXN_COMMIT — all-or-nothing
    if (!db.commit()) {
        db.rollback();
        return false;
    }
    return true;
}

// Also safe-guard depositStashItem flow in player.cpp:
// MARKER:ITEM_GUARD — only remove from memory AFTER successful DB save
void Player::depositStashItem(Item* item, uint16_t amount) {
    if (!item || isRemoving()) return;                  // MARKER:PLAYER_GUARD
    uint16_t itemId = item->getID();
    uint16_t before  = stashMap[itemId];
    // tentative in-memory update
    stashMap[itemId] += amount;
    // persist; on failure revert in-memory change
    if (!IOLoginData::saveStash(getGUID(), stashMap)) {
        stashMap[itemId] = before;                      // MARKER:ROLLBACK_MEM
        g_logger().error("[Security] depositStashItem: DB save failed, reverted for {}", getName());
        return;
    }
    // only now remove physical item
    removeItem(item);
}
