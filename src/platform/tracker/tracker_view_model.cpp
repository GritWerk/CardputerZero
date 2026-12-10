/*
 * SPDX-FileCopyrightText: 2026 Bruce CardputerZero Community
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

#include "tracker_view_model.h"

#include "tracker_line.h"

namespace platform::tracker {

std::string age_text(uint64_t now_mono_ms, uint64_t since_mono_ms) {
    const uint64_t s = now_mono_ms > since_mono_ms ? (now_mono_ms - since_mono_ms) / 1000 : 0;
    if (s < 60) return std::to_string(s) + "s";
    if (s < 3600) return std::to_string(s / 60) + "m";
    return std::to_string(s / 3600) + "h";
}

const char* tier_text(Tier t) {
    switch (t) {
        case Tier::Low: return "LOW";
        case Tier::Medium: return "MED";
        default: return "";
    }
}

std::string row_text(const DeviceEntry& e, Tier tier, uint64_t now_mono_ms) {
    std::string out = tier != Tier::None ? "! " : "";
    out += network_label(e.cls);
    const std::string state = state_label(e.cls.state);
    if (!state.empty()) out += "  " + state;
    if (e.last_rssi != 127) out += "  " + std::to_string(e.last_rssi);
    out += "  seen " + age_text(now_mono_ms, e.first_mono_ms);
    if (tier != Tier::None) out += std::string("  ") + tier_text(tier);
    return out;
}

std::string status_text(const std::string& status, size_t trackers, size_t devices) {
    return status + "  " + std::to_string(trackers) + " trackers  " + std::to_string(devices) + " devices";
}

std::string toast_text(const DeviceEntry& e) {
    return std::string("Tracker staying with you: ") + network_label(e.cls) + " " + addr_short(e.key.addr);
}

size_t first_visible_row(size_t selected, size_t first, size_t visible, size_t count) {
    if (visible == 0 || count <= visible) return 0;
    if (selected < first) first = selected;
    else if (selected >= first + visible) first = selected - visible + 1;
    if (first > count - visible) first = count - visible;
    return first;
}

size_t follow_selection(const std::vector<DeviceKey>& keys, const DeviceKey& key, bool has_key,
                        size_t prev_index) {
    if (keys.empty()) return 0;
    if (has_key) {
        for (size_t i = 0; i < keys.size(); ++i) {
            if (keys[i] == key) return i;
        }
    }
    return prev_index < keys.size() ? prev_index : keys.size() - 1;
}

bool TierAlerts::rose(const DeviceEntry& e, Tier tier) {
    if (e.reports == 0) return false;
    if (tier == Tier::None) {
        last_.erase(e.key);
        return false;
    }
    auto it = last_.find(e.key);
    if (it == last_.end()) {
        last_.emplace(e.key, tier);
        return true;
    }
    const bool up = tier > it->second;
    it->second = tier;
    return up;
}

}  // namespace platform::tracker
