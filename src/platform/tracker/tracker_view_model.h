/*
 * SPDX-FileCopyrightText: 2026 Bruce CardputerZero Community
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

#pragma once

#include "hunt_filter.h"
#include "tracker_history.h"
#include "tracker_table.h"

#include <array>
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
bool unparsed_output_line(const std::string& line);
std::string listener_exit_text(const std::string& listener_line, const std::string& last_unparsed,
                               int exit_code);

size_t first_visible_row(size_t selected, size_t first, size_t visible, size_t count);
size_t follow_selection(const std::vector<DeviceKey>& keys, const DeviceKey& key, bool has_key,
                        size_t prev_index);

std::vector<const DeviceEntry*> live_tracker_rows(const DeviceTable& table, uint64_t now_mono_ms);
std::vector<const DeviceEntry*> live_tracker_rows(const DeviceTable& table, uint64_t now_mono_ms,
                                                  int64_t now_wall_s);

class WallStepWatch {
public:
    bool stepped(int64_t wall_s, uint64_t mono_ms);

private:
    bool have_offset_ = false;
    int64_t offset_ms_ = 0;
};

bool observe_wall_step(DeviceTable& table, WallStepWatch& watch, int64_t wall_s, uint64_t mono_ms);
bool apply_report(DeviceTable& table, WallStepWatch& watch, const Report& r, const Classification& c,
                  int64_t wall_s);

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

struct RowPin {
    DeviceKey key;
    bool set = false;
};

std::vector<TierRow> steady_rows(std::vector<TierRow> rows);
std::vector<TierRow> pinned_rows(const std::vector<TierRow>& steady, const RowPin& pin);
RowPin toggle_pin(const RowPin& pin, const DeviceKey& key);
RowPin live_pin(const RowPin& pin, const std::vector<TierRow>& rows);
bool is_pinned(const RowPin& pin, const DeviceKey& key);
std::string pinned_text(const std::string& text);

struct KeyQuietGate {
    static constexpr uint64_t kQuietMs = 600;
    uint64_t last_ms = 0;
    bool seen = false;
    bool accept(uint64_t now_ms);
};

bool history_wall_valid(int64_t wall_s);
std::string rejected_history_path(const std::string& path);
bool set_aside_succeeded(int rename_rc, int err);

class HistorySaveGate {
public:
    explicit HistorySaveGate(HistoryLoad load = HistoryLoad::Absent);
    explicit HistorySaveGate(const HistoryLoadInfo& info);
    void on_load(const HistoryLoadInfo& info);
    bool held() const;
    bool retry_due(int64_t wall_s, bool stepped) const;
    bool needs_set_aside() const;
    void set_aside_result(bool ok);
    bool may_save(int64_t wall_s) const;

private:
    bool refused_ = false;
    bool set_aside_done_ = false;
    bool blocked_ = false;
    bool held_ = false;
    int64_t header_wall_s_ = 0;
};

struct HistoryRetry {
    bool stepped = false;
    bool attempted = false;
    HistoryLoad result = HistoryLoad::Absent;
};

HistoryRetry retry_held_history(DeviceTable& table, HistorySaveGate& gate, const std::string& path,
                                const HistoryClock& now, bool stepped);
HistoryRetry history_tick(DeviceTable& table, WallStepWatch& watch, HistorySaveGate& gate,
                          const std::string& path, const HistoryClock& now);

constexpr size_t kHuntRingSize = 360;

const char* hunt_state_text(HuntState s, bool listener_stopped);
std::string hunt_number_text(const HuntReading& r);
std::string hunt_peak_text(const HuntReading& r);
const char* hunt_trend_text(HuntTrend t);
bool hunt_reading_dimmed(HuntState s);
int hunt_bar_fill_px(const HuntReading& r, int bar_width);
int hunt_peak_mark_px(const HuntReading& r, int bar_width);
std::string hunt_title_text(const DeviceEntry& e);

class HuntRing {
public:
    void clear();
    void push(const HuntReading& r);
    size_t size() const;
    bool valid(size_t i) const;
    int dbm(size_t i) const;

private:
    size_t slot(size_t i) const;

    std::array<int, kHuntRingSize> dbm_{};
    std::array<bool, kHuntRingSize> valid_{};
    size_t head_ = 0;
    size_t count_ = 0;
};

struct HuntPlotPoint {
    int x;
    int y;
    bool joined;
};

std::vector<HuntPlotPoint> hunt_plot_points(const HuntRing& ring, int width, int height);

}  // namespace platform::tracker
