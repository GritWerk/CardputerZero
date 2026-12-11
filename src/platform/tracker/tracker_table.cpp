/*
 * SPDX-FileCopyrightText: 2026 Bruce CardputerZero Community
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

#include "tracker_table.h"

#include <algorithm>

namespace platform::tracker {

namespace {

void drop_old_sightings(std::vector<int64_t>& s, int64_t now_wall_s) {
    s.erase(std::remove_if(s.begin(), s.end(),
                           [now_wall_s](int64_t v) { return now_wall_s - v > kSightingWindowS; }),
            s.end());
}

Tier decay_low(const DeviceEntry& e, Tier tier, uint64_t now_mono_ms) {
    if (tier != Tier::Low || now_mono_ms <= e.last_mono_ms) return tier;
    const uint64_t limit = e.cls.apple_kind == AppleKind::AirTag ? kAirTagRunGapMs : kRunGapMs;
    return now_mono_ms - e.last_mono_ms > limit ? Tier::None : tier;
}

template <typename TierOf>
std::vector<const DeviceEntry*> rows_by(const std::map<DeviceKey, DeviceEntry>& entries,
                                        uint64_t now_mono_ms, TierOf tier_of) {
    std::vector<std::pair<const DeviceEntry*, Tier>> rows;
    for (const auto& kv : entries) {
        const DeviceEntry& e = kv.second;
        if (e.cls.network == Network::None) continue;
        const Tier tier = tier_of(e);
        const uint64_t age = now_mono_ms > e.last_mono_ms ? now_mono_ms - e.last_mono_ms : 0;
        if (age > kRowFreshMs && tier == Tier::None) continue;
        rows.emplace_back(&e, tier);
    }
    std::stable_sort(rows.begin(), rows.end(), [](const auto& a, const auto& b) {
        if (a.second != b.second) return a.second > b.second;
        return a.first->last_rssi > b.first->last_rssi;
    });
    std::vector<const DeviceEntry*> out;
    out.reserve(rows.size());
    for (const auto& r : rows) out.push_back(r.first);
    return out;
}

}  // namespace

Tier follow_tier(const DeviceEntry& e, int64_t now_wall_s) {
    if (!raises_tier(e.cls)) return Tier::None;
    size_t count = 0;
    int64_t oldest = 0;
    int64_t newest = 0;
    for (int64_t v : e.sightings) {
        if (now_wall_s - v > kSightingWindowS) continue;
        if (count == 0 || v < oldest) oldest = v;
        if (count == 0 || v > newest) newest = v;
        ++count;
    }
    if (count >= kMediumSightings && newest - oldest >= kMediumSpanS) return Tier::Medium;
    const uint64_t run = e.last_mono_ms > e.run_start_mono_ms ? e.last_mono_ms - e.run_start_mono_ms : 0;
    if (run >= kLowRunMs) return Tier::Low;
    return Tier::None;
}

Tier follow_tier(const DeviceEntry& e, int64_t now_wall_s, uint64_t now_mono_ms) {
    return decay_low(e, follow_tier(e, now_wall_s), now_mono_ms);
}

DeviceEntry* DeviceTable::make_room_and_create(const DeviceKey& key) {
    if (entries_.size() >= kMaxDevices) {
        auto victim = entries_.end();
        for (auto it = entries_.begin(); it != entries_.end(); ++it) {
            if (it->second.cls.network != Network::None) continue;
            if (victim == entries_.end() || it->second.last_mono_ms < victim->second.last_mono_ms) victim = it;
        }
        if (victim == entries_.end()) {
            for (auto it = entries_.begin(); it != entries_.end(); ++it) {
                if (it->second.tier != Tier::None) continue;
                if (victim == entries_.end() || it->second.last_mono_ms < victim->second.last_mono_ms) victim = it;
            }
        }
        if (victim == entries_.end()) return nullptr;
        entries_.erase(victim);
    }
    DeviceEntry& e = entries_[key];
    e.key = key;
    return &e;
}

void DeviceTable::on_report(const Report& r, const Classification& c, int64_t wall_s) {
    const DeviceKey key{r.addr, r.addr_type};
    auto it = entries_.find(key);
    DeviceEntry* e = nullptr;
    if (it == entries_.end()) {
        e = make_room_and_create(key);
        if (e == nullptr) return;
        e->cls = c;
        e->first_mono_ms = r.mono_ms;
        e->last_mono_ms = r.mono_ms;
        e->run_start_mono_ms = r.mono_ms;
    } else {
        e = &it->second;
        if (c.network != Network::None) e->cls = c;
        if (e->reports == 0) {
            e->first_mono_ms = r.mono_ms;
            e->run_start_mono_ms = r.mono_ms;
            e->last_mono_ms = r.mono_ms;
        } else {
            const uint64_t limit = e->cls.apple_kind == AppleKind::AirTag ? kAirTagRunGapMs : kRunGapMs;
            const uint64_t gap = r.mono_ms > e->last_mono_ms ? r.mono_ms - e->last_mono_ms : 0;
            if (gap > limit) e->run_start_mono_ms = r.mono_ms;
            if (r.mono_ms > e->last_mono_ms) e->last_mono_ms = r.mono_ms;
        }
    }
    ++e->reports;
    if (r.rssi != 127) e->last_rssi = r.rssi;
    drop_old_sightings(e->sightings, wall_s);
    if (raises_tier(e->cls) && (e->sightings.empty() || wall_s - e->sightings.back() >= kSightingSpacingS)) {
        e->sightings.push_back(wall_s);
    }
    e->tier = follow_tier(*e, wall_s);
}

void DeviceTable::add_history(const DeviceKey& key, const Classification& c,
                              const std::vector<int64_t>& sightings) {
    auto it = entries_.find(key);
    DeviceEntry* e = it != entries_.end() ? &it->second : make_room_and_create(key);
    if (e == nullptr) return;
    if (c.network != Network::None) e->cls = c;
    e->sightings = sightings;
    std::sort(e->sightings.begin(), e->sightings.end());
}

std::vector<const DeviceEntry*> DeviceTable::tracker_rows(uint64_t now_mono_ms) const {
    return rows_by(entries_, now_mono_ms,
                   [now_mono_ms](const DeviceEntry& e) { return decay_low(e, e.tier, now_mono_ms); });
}

std::vector<const DeviceEntry*> DeviceTable::tracker_rows(uint64_t now_mono_ms, int64_t now_wall_s) const {
    return rows_by(entries_, now_mono_ms, [now_mono_ms, now_wall_s](const DeviceEntry& e) {
        return follow_tier(e, now_wall_s, now_mono_ms);
    });
}

std::vector<const DeviceEntry*> DeviceTable::entries_with_sightings() const {
    std::vector<const DeviceEntry*> out;
    for (const auto& kv : entries_) {
        if (!kv.second.sightings.empty()) out.push_back(&kv.second);
    }
    return out;
}

const DeviceEntry* DeviceTable::find(const DeviceKey& key) const {
    auto it = entries_.find(key);
    return it == entries_.end() ? nullptr : &it->second;
}

size_t DeviceTable::device_count() const { return entries_.size(); }

void DeviceTable::drop_sightings() {
    for (auto it = entries_.begin(); it != entries_.end();) {
        if (it->second.reports == 0) {
            it = entries_.erase(it);
            continue;
        }
        it->second.sightings.clear();
        it->second.tier = follow_tier(it->second, 0);
        ++it;
    }
}

}  // namespace platform::tracker
