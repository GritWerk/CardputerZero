/*
 * SPDX-FileCopyrightText: 2026 Bruce CardputerZero Community
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

#include "tracker_view_model.h"

#include "tracker_line.h"

#include <algorithm>
#include <cerrno>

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
    out += "  for " + age_text(now_mono_ms, e.first_mono_ms);
    if (tier != Tier::None) out += std::string("  ") + tier_text(tier);
    return out;
}

std::string status_text(const std::string& status, size_t trackers, size_t devices) {
    return status + "  " + std::to_string(trackers) + (trackers == 1 ? " tracker  " : " trackers  ") +
           std::to_string(devices) + (devices == 1 ? " device" : " devices");
}

std::string toast_text(const DeviceEntry& e) {
    return std::string("Tracker staying with you: ") + network_label(e.cls) + " " + addr_short(e.key.addr);
}

bool unparsed_output_line(const std::string& line) {
    if (line.find_first_not_of(" \t\r") == std::string::npos) return false;
    if (line.rfind("S ready", 0) == 0 || line.rfind("tracker listener:", 0) == 0) return false;
    Report r;
    return !parse_line(line, r);
}

std::string listener_exit_text(const std::string& listener_line, const std::string& last_unparsed,
                               int exit_code) {
    if (!listener_line.empty()) return listener_line;
    std::string out = last_unparsed;
    while (!out.empty() && (out.back() == ' ' || out.back() == '\t' || out.back() == '\r')) out.pop_back();
    if (exit_code > 0) {
        if (!out.empty()) out += "  ";
        out += "exit " + std::to_string(exit_code);
    }
    return out;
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

std::vector<const DeviceEntry*> live_tracker_rows(const DeviceTable& table, uint64_t now_mono_ms) {
    std::vector<const DeviceEntry*> rows = table.tracker_rows(now_mono_ms);
    rows.erase(std::remove_if(rows.begin(), rows.end(),
                              [](const DeviceEntry* e) { return e->reports == 0; }),
               rows.end());
    return rows;
}

std::vector<const DeviceEntry*> live_tracker_rows(const DeviceTable& table, uint64_t now_mono_ms,
                                                  int64_t now_wall_s) {
    std::vector<const DeviceEntry*> rows = table.tracker_rows(now_mono_ms, now_wall_s);
    rows.erase(std::remove_if(rows.begin(), rows.end(),
                              [](const DeviceEntry* e) { return e->reports == 0; }),
               rows.end());
    return rows;
}

bool WallStepWatch::stepped(int64_t wall_s, uint64_t mono_ms) {
    const int64_t offset = wall_s * 1000 - static_cast<int64_t>(mono_ms);
    if (!have_offset_) {
        have_offset_ = true;
        offset_ms_ = offset;
        return false;
    }
    const int64_t drift = offset - offset_ms_;
    if (drift <= kClockJumpToleranceS * 1000 && drift >= -kClockJumpToleranceS * 1000) return false;
    offset_ms_ = offset;
    return true;
}

bool observe_wall_step(DeviceTable& table, WallStepWatch& watch, int64_t wall_s, uint64_t mono_ms) {
    const bool stepped = watch.stepped(wall_s, mono_ms);
    if (stepped) table.drop_sightings();
    return stepped;
}

bool apply_report(DeviceTable& table, WallStepWatch& watch, const Report& r, const Classification& c,
                  int64_t wall_s) {
    const bool stepped = observe_wall_step(table, watch, wall_s, r.mono_ms);
    table.on_report(r, c, wall_s);
    return stepped;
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

const DeviceEntry* TierAlerts::next_rise(const std::vector<TierRow>& rows) {
    const DeviceEntry* picked = nullptr;
    for (const TierRow& row : rows) {
        const DeviceEntry& e = *row.entry;
        if (e.reports == 0) continue;
        auto it = last_.find(e.key);
        if (row.tier == Tier::None) {
            if (it != last_.end()) last_.erase(it);
            continue;
        }
        const bool up = it == last_.end() || row.tier > it->second;
        if (!up) {
            it->second = row.tier;
        } else if (picked == nullptr) {
            picked = &e;
            last_[e.key] = row.tier;
        }
    }
    return picked;
}

std::vector<TierRow> steady_rows(std::vector<TierRow> rows) {
    std::sort(rows.begin(), rows.end(), [](const TierRow& a, const TierRow& b) {
        if (a.tier != b.tier) return a.tier > b.tier;
        if (a.entry->first_mono_ms != b.entry->first_mono_ms) {
            return a.entry->first_mono_ms < b.entry->first_mono_ms;
        }
        return a.entry->key < b.entry->key;
    });
    return rows;
}

std::vector<TierRow> pinned_rows(const std::vector<TierRow>& steady, const RowPin& pin) {
    std::vector<TierRow> out = steady;
    auto it = std::find_if(out.begin(), out.end(),
                           [&pin](const TierRow& r) { return is_pinned(pin, r.entry->key); });
    if (it != out.end()) std::rotate(out.begin(), it, it + 1);
    return out;
}

RowPin toggle_pin(const RowPin& pin, const DeviceKey& key) {
    if (is_pinned(pin, key)) return RowPin{};
    return RowPin{key, true};
}

RowPin live_pin(const RowPin& pin, const std::vector<TierRow>& rows) {
    for (const TierRow& r : rows) {
        if (is_pinned(pin, r.entry->key)) return pin;
    }
    return RowPin{};
}

bool is_pinned(const RowPin& pin, const DeviceKey& key) {
    return pin.set && pin.key == key;
}

std::string pinned_text(const std::string& text) {
    return "* " + text;
}

bool KeyQuietGate::accept(uint64_t now_ms) {
    const bool ok = !seen || (now_ms > last_ms && now_ms - last_ms > kQuietMs);
    seen = true;
    last_ms = now_ms;
    return ok;
}

bool history_wall_valid(int64_t wall_s) {
    return wall_s >= kMinValidWallS;
}

std::string rejected_history_path(const std::string& path) {
    return path + ".rejected";
}

bool set_aside_succeeded(int rename_rc, int err) {
    return rename_rc == 0 || err == ENOENT;
}

HistorySaveGate::HistorySaveGate(HistoryLoad load) : refused_(load == HistoryLoad::Refused) {}

HistorySaveGate::HistorySaveGate(const HistoryLoadInfo& info) {
    on_load(info);
}

void HistorySaveGate::on_load(const HistoryLoadInfo& info) {
    const bool refused = info.result == HistoryLoad::Refused;
    held_ = refused && info.refusal == HistoryRefusal::Clock;
    refused_ = refused && !held_;
    header_wall_s_ = info.header_wall_s;
    set_aside_done_ = false;
    blocked_ = false;
}

bool HistorySaveGate::held() const {
    return held_;
}

bool HistorySaveGate::retry_due(int64_t wall_s, bool stepped) const {
    return held_ && history_wall_valid(wall_s) && (stepped || wall_s >= header_wall_s_);
}

bool HistorySaveGate::needs_set_aside() const {
    return refused_ && !set_aside_done_;
}

void HistorySaveGate::set_aside_result(bool ok) {
    set_aside_done_ = true;
    blocked_ = !ok;
}

bool HistorySaveGate::may_save(int64_t wall_s) const {
    return history_wall_valid(wall_s) && !held_ && !needs_set_aside() && !blocked_;
}

HistoryRetry retry_held_history(DeviceTable& table, HistorySaveGate& gate, const std::string& path,
                                const HistoryClock& now, bool stepped) {
    HistoryRetry r;
    r.stepped = stepped;
    if (path.empty() || !gate.retry_due(now.wall_s, stepped)) return r;
    HistoryLoadInfo info;
    load_history(path, table, now, info);
    gate.on_load(info);
    r.attempted = true;
    r.result = info.result;
    return r;
}

HistoryRetry history_tick(DeviceTable& table, WallStepWatch& watch, HistorySaveGate& gate,
                          const std::string& path, const HistoryClock& now) {
    const bool stepped = observe_wall_step(table, watch, now.wall_s, now.mono_ms);
    return retry_held_history(table, gate, path, now, stepped);
}

const char* hunt_state_text(HuntState s, bool listener_stopped) {
    if (listener_stopped) return "listener stopped";
    switch (s) {
        case HuntState::Live: return "live";
        case HuntState::Aging: return "aging";
        case HuntState::Lost: return "lost";
        case HuntState::NoSignal: return "no signal";
        default: return "waiting";
    }
}

std::string hunt_number_text(const HuntReading& r) {
    if (r.state == HuntState::NoData) return "...";
    return std::to_string(r.dbm) + " dBm";
}

std::string hunt_peak_text(const HuntReading& r) {
    if (r.state == HuntState::NoData) return "peak";
    return "peak " + std::to_string(r.peak_dbm);
}

const char* hunt_trend_text(HuntTrend t) {
    switch (t) {
        case HuntTrend::Closer: return "closer";
        case HuntTrend::Farther: return "farther";
        default: return "";
    }
}

bool hunt_reading_dimmed(HuntState s) {
    return s == HuntState::Lost || s == HuntState::NoSignal;
}

int hunt_bar_fill_px(const HuntReading& r, int bar_width) {
    if (r.state == HuntState::NoData || bar_width <= 0) return 0;
    return std::clamp(r.bar_pct, 0, 100) * bar_width / 100;
}

int hunt_peak_mark_px(const HuntReading& r, int bar_width) {
    if (r.state == HuntState::NoData || bar_width <= 0) return -1;
    return std::min(hunt_bar_pct(r.best_dbm) * bar_width / 100, bar_width - 1);
}

std::string hunt_title_text(const DeviceEntry& e) {
    return std::string("Hunt  ") + network_label(e.cls) + " " + addr_short(e.key.addr);
}

void HuntRing::clear() {
    head_ = 0;
    count_ = 0;
}

void HuntRing::push(const HuntReading& r) {
    valid_[head_] = r.state == HuntState::Live || r.state == HuntState::Aging;
    dbm_[head_] = r.dbm;
    head_ = (head_ + 1) % kHuntRingSize;
    if (count_ < kHuntRingSize) ++count_;
}

size_t HuntRing::size() const {
    return count_;
}

size_t HuntRing::slot(size_t i) const {
    return (head_ + kHuntRingSize - count_ + i) % kHuntRingSize;
}

bool HuntRing::valid(size_t i) const {
    return i < count_ && valid_[slot(i)];
}

int HuntRing::dbm(size_t i) const {
    return i < count_ ? dbm_[slot(i)] : 0;
}

std::vector<HuntPlotPoint> hunt_plot_points(const HuntRing& ring, int width, int height) {
    std::vector<HuntPlotPoint> points;
    if (width <= 0 || height <= 0) return points;
    const size_t n = ring.size();
    const size_t offset = kHuntRingSize - n;
    for (size_t i = 0; i < n; ++i) {
        if (!ring.valid(i)) continue;
        const int x = static_cast<int>((offset + i) * static_cast<size_t>(width - 1) / (kHuntRingSize - 1));
        const int y = (height - 1) - hunt_bar_pct(ring.dbm(i)) * (height - 1) / 100;
        points.push_back({x, y, i > 0 && ring.valid(i - 1)});
    }
    return points;
}

}  // namespace platform::tracker
