/*
 * SPDX-FileCopyrightText: 2026 Bruce CardputerZero Community
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

#pragma once

#include "tracker_classifier.h"
#include "tracker_line.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <vector>

namespace platform::tracker {

constexpr uint64_t kRunGapMs = 180000;
constexpr uint64_t kAirTagRunGapMs = 600000;
constexpr uint64_t kLowRunMs = 600000;
constexpr uint64_t kRowFreshMs = 120000;
constexpr int64_t kSightingSpacingS = 900;
constexpr int64_t kSightingWindowS = 86400;
constexpr int64_t kMediumSpanS = 1800;
constexpr size_t kMediumSightings = 3;

enum class Tier { None, Low, Medium };

struct DeviceKey {
    std::array<uint8_t, 6> addr{};
    uint8_t addr_type = 0;

    bool operator<(const DeviceKey& o) const {
        if (addr != o.addr) return addr < o.addr;
        return addr_type < o.addr_type;
    }
    bool operator==(const DeviceKey& o) const { return addr == o.addr && addr_type == o.addr_type; }
};

struct DeviceEntry {
    DeviceKey key;
    Classification cls;
    uint64_t first_mono_ms = 0;
    uint64_t last_mono_ms = 0;
    uint64_t run_start_mono_ms = 0;
    uint32_t reports = 0;
    int last_rssi = 127;
    std::vector<int64_t> sightings;
    Tier tier = Tier::None;
};

class DeviceTable {
public:
    static constexpr size_t kMaxDevices = 256;

    void on_report(const Report& r, const Classification& c, int64_t wall_s);
    void add_history(const DeviceKey& key, const Classification& c, const std::vector<int64_t>& sightings);
    std::vector<const DeviceEntry*> tracker_rows(uint64_t now_mono_ms) const;
    std::vector<const DeviceEntry*> tracker_rows(uint64_t now_mono_ms, int64_t now_wall_s) const;
    std::vector<const DeviceEntry*> entries_with_sightings() const;
    const DeviceEntry* find(const DeviceKey& key) const;
    size_t device_count() const;
    void drop_sightings();

private:
    DeviceEntry* make_room_and_create(const DeviceKey& key);

    std::map<DeviceKey, DeviceEntry> entries_;
};

Tier follow_tier(const DeviceEntry& e, int64_t now_wall_s);
Tier follow_tier(const DeviceEntry& e, int64_t now_wall_s, uint64_t now_mono_ms);

}  // namespace platform::tracker
