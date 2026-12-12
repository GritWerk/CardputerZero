/*
 * SPDX-FileCopyrightText: 2026 Bruce CardputerZero Community
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

#include "hunt_filter.h"

#include <algorithm>

namespace platform::tracker {

namespace {

constexpr uint64_t kHistoryMs = 120000;
constexpr uint64_t kPeakMs = 5000;
constexpr uint64_t kTrendMs = 4000;
constexpr uint64_t kNoSignalMs = 30000;
constexpr size_t kMedianRaw = 3;
constexpr size_t kMaxGaps = 8;
constexpr uint64_t kMinGapMs = 100;
constexpr int64_t kFallMdbPerMs = 2;
constexpr int kTrendDb = 5;

uint64_t elapsed(uint64_t from, uint64_t to) {
    return to > from ? to - from : 0;
}

int to_dbm(int64_t mdb) {
    int64_t q = mdb / 1000;
    if (mdb % 1000 > 0) {
        q += 1;
    }
    return static_cast<int>(q);
}

int median_of(std::vector<int> v) {
    std::sort(v.begin(), v.end());
    return v[(v.size() - 1) / 2];
}

uint64_t median_gap(std::vector<uint64_t> v) {
    std::sort(v.begin(), v.end());
    return v[(v.size() - 1) / 2];
}

}  // namespace

int hunt_bar_pct(int dbm) {
    int pct = (dbm + 90) * 100 / 60;
    return std::clamp(pct, 0, 100);
}

void HuntFilter::reset() {
    entries_.clear();
    history_.clear();
    recent_raw_.clear();
    gaps_.clear();
    best_dbm_ = 0;
    has_best_ = false;
}

int64_t HuntFilter::displayed_mdb_at(size_t index, uint64_t at_ms) const {
    const Entry& e = entries_[index];
    int64_t fall = static_cast<int64_t>(elapsed(e.ms, at_ms)) * kFallMdbPerMs;
    return std::max(e.target_mdb, e.disp_mdb - fall);
}

uint32_t HuntFilter::interval() const {
    if (gaps_.empty()) {
        return 2000;
    }
    uint64_t m = median_gap(gaps_);
    return static_cast<uint32_t>(std::clamp<uint64_t>(m, 2000, 8000));
}

void HuntFilter::on_report(uint64_t mono_ms, int rssi) {
    if (rssi == 127 || rssi > 20) {
        return;
    }
    uint64_t t = mono_ms;
    if (!entries_.empty()) {
        t = std::max(mono_ms, entries_.back().ms);
        const uint64_t gap = elapsed(entries_.back().ms, t);
        if (gap >= kMinGapMs) {
            gaps_.push_back(gap);
            if (gaps_.size() > kMaxGaps) {
                gaps_.erase(gaps_.begin());
            }
        }
    }
    if (!has_best_ || rssi > best_dbm_) {
        best_dbm_ = rssi;
        has_best_ = true;
    }
    recent_raw_.push_back(rssi);
    if (recent_raw_.size() > kMedianRaw) {
        recent_raw_.erase(recent_raw_.begin());
    }
    int64_t target = static_cast<int64_t>(median_of(recent_raw_)) * 1000;
    int64_t disp = target;
    if (!entries_.empty()) {
        const Entry& prev = entries_.back();
        const int64_t fall = static_cast<int64_t>(elapsed(prev.ms, t)) * kFallMdbPerMs;
        disp = std::max(target, prev.disp_mdb - fall);
    }
    entries_.push_back({t, disp, target});
    history_.emplace_back(t, to_dbm(disp));
    while (!entries_.empty() && entries_.front().ms + kHistoryMs < t) {
        entries_.erase(entries_.begin());
        history_.erase(history_.begin());
    }
}

HuntReading HuntFilter::read(uint64_t now) const {
    HuntReading r;
    if (entries_.empty()) {
        return r;
    }
    const size_t last = entries_.size() - 1;
    const uint64_t age = elapsed(entries_[last].ms, now);
    const uint32_t iv = interval();
    r.interval_ms = iv;
    if (age >= kNoSignalMs) {
        r.state = HuntState::NoSignal;
    } else if (age > 3ULL * iv) {
        r.state = HuntState::Lost;
    } else if (age * 2 > 3ULL * iv) {
        r.state = HuntState::Aging;
    } else {
        r.state = HuntState::Live;
    }

    const int64_t now_mdb = displayed_mdb_at(last, now);
    r.dbm = to_dbm(now_mdb);
    r.best_dbm = best_dbm_;
    r.bar_pct = hunt_bar_pct(r.dbm);

    int64_t peak = now_mdb;
    const uint64_t win_start = elapsed(kPeakMs, now);
    for (size_t i = 0; i < entries_.size(); ++i) {
        if (entries_[i].ms >= win_start && entries_[i].ms <= now) {
            peak = std::max(peak, displayed_mdb_at(i, entries_[i].ms));
        }
    }
    if (now >= kPeakMs) {
        for (size_t i = entries_.size(); i-- > 0;) {
            if (entries_[i].ms <= win_start) {
                peak = std::max(peak, displayed_mdb_at(i, win_start));
                break;
            }
        }
    }
    r.peak_dbm = to_dbm(peak);

    if (now >= kTrendMs && entries_.front().ms <= now - kTrendMs) {
        const uint64_t past = now - kTrendMs;
        for (size_t i = entries_.size(); i-- > 0;) {
            if (entries_[i].ms <= past) {
                const int diff = r.dbm - to_dbm(displayed_mdb_at(i, past));
                if (diff >= kTrendDb) {
                    r.trend = HuntTrend::Closer;
                } else if (diff <= -kTrendDb) {
                    r.trend = HuntTrend::Farther;
                }
                break;
            }
        }
    }
    return r;
}

const std::vector<std::pair<uint64_t, int>>& HuntFilter::history() const {
    return history_;
}

}  // namespace platform::tracker
