// ===========================================================================
// Hash.Security patch 03 — container.cpp / item.cpp (structural safety)
// Fixes: (a) infinite recursion in getTopParent (self-containing container),
//        (b) double-insert into the same container.
// MARKER:STRUCT_SAFE
// ===========================================================================

// --- item.cpp ---------------------------------------------------------------
Cylinder* Item::getTopParent() {
    Cylinder* c = parent;
    Cylinder* prev = nullptr;
    size_t guard = 0;
    // MARKER:RECURSION_GUARD — hard cap to prevent stack overflow
    while (c && c->getParent() && guard++ < 1024) {
        prev = c;
        c = c->getParent();
    }
    // MARKER:CYCLE_DETECT — if we looped back, return safe top
    if (guard >= 1024) {
        g_logger().warn("[Security] getTopParent: cycle detected, aborting traversal");
        return prev ? prev : this;
    }
    return c ? c : this;
}

// --- container.cpp ----------------------------------------------------------
bool Container::addItem(Item* item) {
    if (!item) return false;
    // MARKER:DOUBLE_INSERT — reject if item already in this container
    if (item->getParent() == static_cast<Cylinder*>(this)) {
        return false;
    }
    if (items.size() >= maxSize) return false;
    items.push_back(item);
    item->setParent(this);
    return true;
}
