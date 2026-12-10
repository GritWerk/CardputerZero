/*
 * SPDX-FileCopyrightText: 2026 Bruce CardputerZero Community
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

#pragma once

#include "tracker_history.h"
#include "tracker_table.h"

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace platform::tracker {

std::string age_text(uint64_t now_mono_ms, uint64_t since_mono_ms);
const char* tier_text(Tier t);
std::string row_text(const DeviceEntry& e, Tier tier, uint64_t now_mono_ms);
std::string status_text(const std::string& status, size_t trackers, size_t devices);
std::string toast_text(const DeviceEntry& e);

size_t first_visible_row(size_t selected, size_t first, size_t visible, size_t count);
size_t follow_selection(const std::vector<DeviceKey>& keys, const DeviceKey& key, bool has_key,
                        size_t prev_index);

std::vector<const DeviceEntry*> live_tracker_rows(const DeviceTable& table, uint64_t now_mono_ms);

struct TierRow {
    const DeviceEntry* entry;
    Tier tier;
};

class TierAlerts {
public:
    bool rose(const DeviceEntry& e, Tier tier);
    const DeviceEntry* next_rise(const std::vector<TierRow>& rows);

private:
    std::map<DeviceKey, Tier> last_;
};

bool history_wall_valid(int64_t wall_s);
std::string rejected_history_path(const std::string& path);

class HistorySaveGate {
public:
    explicit HistorySaveGate(HistoryLoad load = HistoryLoad::Absent);
    bool needs_set_aside() const;
    void set_aside_result(bool ok);
    bool may_save(int64_t wall_s) const;

private:
    bool refused_ = false;
    bool set_aside_done_ = false;
    bool blocked_ = false;
};

}  // namespace platform::tracker
