/*
 * SPDX-FileCopyrightText: 2026 Bruce CardputerZero Community
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

namespace platform::tracker {

enum class HuntState { NoData, Live, Aging, Lost, NoSignal };
enum class HuntTrend { Flat, Closer, Farther };

struct HuntReading {
    HuntState state = HuntState::NoData;
    int dbm = 0;
    int peak_dbm = 0;
    int best_dbm = 0;
    int bar_pct = 0;
    HuntTrend trend = HuntTrend::Flat;
    uint32_t interval_ms = 2000;
};

int hunt_bar_pct(int dbm);

class HuntFilter {
public:
    void reset();
    void on_report(uint64_t mono_ms, int rssi);
    HuntReading read(uint64_t now_mono_ms) const;
    const std::vector<std::pair<uint64_t, int>>& history() const;

private:
    struct Entry {
        uint64_t ms;
        int64_t disp_mdb;
        int64_t target_mdb;
    };

    int64_t displayed_mdb_at(size_t index, uint64_t at_ms) const;
    uint32_t interval() const;

    std::vector<Entry> entries_;
    std::vector<std::pair<uint64_t, int>> history_;
    std::vector<int> recent_raw_;
    std::vector<uint64_t> gaps_;
    int best_dbm_ = 0;
    bool has_best_ = false;
};

}  // namespace platform::tracker
