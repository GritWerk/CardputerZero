/*
 * SPDX-FileCopyrightText: 2026 Bruce CardputerZero Community
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

#pragma once

#include "tracker_table.h"

#include <cstddef>
#include <cstdint>
#include <string>

namespace platform::tracker {

constexpr int64_t kMinValidWallS = 1767225600;
constexpr int64_t kClockJumpToleranceS = 300;
constexpr size_t kMaxHistorySightings = 96;
constexpr size_t kMaxHistoryLine = 4096;

enum class HistoryLoad { Absent, Loaded, Refused };
enum class HistoryRefusal { None, Structural, Clock };

struct HistoryLoadInfo {
    HistoryLoad result = HistoryLoad::Absent;
    HistoryRefusal refusal = HistoryRefusal::None;
    int64_t header_wall_s = 0;
};

struct HistoryClock {
    int64_t wall_s = 0;
    uint64_t mono_ms = 0;
    std::string boot_id;
};

std::string default_history_path();
HistoryClock system_history_clock();
bool save_history(const std::string& path, const DeviceTable& table, const HistoryClock& now);
size_t load_history(const std::string& path, DeviceTable& table, const HistoryClock& now);
size_t load_history(const std::string& path, DeviceTable& table, const HistoryClock& now,
                    HistoryLoad& result);
size_t load_history(const std::string& path, DeviceTable& table, const HistoryClock& now,
                    HistoryLoadInfo& info);

}  // namespace platform::tracker
