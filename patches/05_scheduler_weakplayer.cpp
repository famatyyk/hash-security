// ===========================================================================
// Hash.Security patch 05 — scheduler.cpp (weak player guard)
// Wraps move-item tasks in a weak-pointer / alive check so that tasks enqueued
// before X-Log / Server Save do not dereference a freed Player.
// MARKER:SCHED_GUARD
// ===========================================================================

#include "otpch.h"
#include "scheduler.h"
#include "game.h"
#include "player.h"

// Helper: enqueue a move task that is safe against player disconnect.
// MARKER:SCHED_GUARD
void Scheduler::addPlayerMoveTask(int32_t delay, Player* player,
                                  const Position& fromPos, uint16_t spriteId,
                                  uint8_t fromStackpos, const Position& toPos,
                                  uint8_t count, uint8_t toStackpos) {
    // Capture a weak-ish guard: store GUID + pointer; validate on exec.
    uint32_t guid = player ? player->getGUID() : 0;
    addEvent([guid, fromPos, spriteId, fromStackpos, toPos, count, toStackpos]() {
        // MARKER:PLAYER_GUARD — re-fetch live player; bail if gone/removing
        Player* p = g_game().getPlayerByGUID(guid);
        if (!p || p->isRemoving() || p->getHealth() <= 0) {
            return;
        }
        g_game().playerMoveThing(*p, fromPos, spriteId, fromStackpos, toPos, count, toStackpos);
    }, delay);
}
