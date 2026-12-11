/*
 * SPDX-FileCopyrightText: 2026 Bruce CardputerZero Community
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

#include "tracker_history.h"

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <sstream>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace platform::tracker {

namespace {

bool parse_i64(const std::string& s, int64_t& out) {
    if (s.empty() || s.size() > 19) return false;
    size_t i = 0;
    bool neg = false;
    if (s[0] == '-') {
        neg = true;
        i = 1;
        if (s.size() == 1) return false;
    }
    int64_t v = 0;
    for (; i < s.size(); ++i) {
        if (s[i] < '0' || s[i] > '9') return false;
        const int64_t digit = s[i] - '0';
        if (v > (INT64_MAX - digit) / 10) return false;
        v = v * 10 + digit;
    }
    out = neg ? -v : v;
    return true;
}

bool parse_u64(const std::string& s, uint64_t& out) {
    int64_t v = 0;
    if (s.empty() || s[0] == '-' || !parse_i64(s, v)) return false;
    out = static_cast<uint64_t>(v);
    return true;
}

bool parse_enum(const std::string& s, int max, int& out) {
    int64_t v = 0;
    if (!parse_i64(s, v) || v < 0 || v > max) return false;
    out = static_cast<int>(v);
    return true;
}

int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::vector<std::string> split(const std::string& s, char sep) {
    std::vector<std::string> parts;
    size_t start = 0;
    for (;;) {
        const size_t pos = s.find(sep, start);
        if (pos == std::string::npos) {
            parts.push_back(s.substr(start));
            return parts;
        }
        parts.push_back(s.substr(start, pos - start));
        start = pos + 1;
    }
}

bool parse_device_line(const std::string& line, int64_t now_wall_s, DeviceKey& key, Classification& cls,
                       std::vector<int64_t>& sightings) {
    if (line.size() > kMaxHistoryLine) return false;
    const std::vector<std::string> f = split(line, ' ');
    if (f.size() != 7 || f[0] != "D" || f[1].size() != 12) return false;
    for (size_t i = 0; i < 6; ++i) {
        const int hi = hex_val(f[1][i * 2]);
        const int lo = hex_val(f[1][i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        key.addr[i] = static_cast<uint8_t>(hi * 16 + lo);
    }
    int type = 0;
    int network = 0;
    int state = 0;
    int kind = 0;
    if (!parse_enum(f[2], 255, type) || !parse_enum(f[3], static_cast<int>(Network::Dult), network) ||
        !parse_enum(f[4], static_cast<int>(State::Separated), state) ||
        !parse_enum(f[5], static_cast<int>(AppleKind::AirPods), kind)) {
        return false;
    }
    key.addr_type = static_cast<uint8_t>(type);
    cls.network = static_cast<Network>(network);
    cls.state = static_cast<State>(state);
    cls.apple_kind = static_cast<AppleKind>(kind);
    sightings.clear();
    for (const std::string& part : split(f[6], ',')) {
        int64_t v = 0;
        if (!parse_i64(part, v)) return false;
        if (v > now_wall_s || now_wall_s - v > kSightingWindowS) continue;
        sightings.push_back(v);
    }
    std::sort(sightings.begin(), sightings.end());
    if (sightings.size() > kMaxHistorySightings) {
        sightings.erase(sightings.begin(), sightings.end() - static_cast<std::ptrdiff_t>(kMaxHistorySightings));
    }
    return true;
}

HistoryRefusal header_refusal(const std::string& line, const HistoryClock& now, int64_t& header_wall_s) {
    const std::vector<std::string> f = split(line, ' ');
    if (f.size() != 5 || f[0] != "H" || f[1] != "1") return HistoryRefusal::Structural;
    int64_t wall_s = 0;
    uint64_t mono_ms = 0;
    if (!parse_i64(f[3], wall_s) || !parse_u64(f[4], mono_ms)) return HistoryRefusal::Structural;
    header_wall_s = wall_s;
    if (now.wall_s < kMinValidWallS) return HistoryRefusal::Clock;
    if (wall_s > now.wall_s) return HistoryRefusal::Clock;
    if (!f[2].empty() && f[2] == now.boot_id) {
        if (mono_ms > now.mono_ms) return HistoryRefusal::Structural;
        const int64_t wall_delta = now.wall_s - wall_s;
        const int64_t mono_delta = static_cast<int64_t>((now.mono_ms - mono_ms) / 1000);
        const int64_t drift = wall_delta - mono_delta;
        if (drift > kClockJumpToleranceS || drift < -kClockJumpToleranceS) return HistoryRefusal::Structural;
    }
    return HistoryRefusal::None;
}

std::vector<int64_t> merge_sightings(const std::vector<int64_t>& live, const std::vector<int64_t>& file) {
    std::vector<int64_t> out = live;
    for (int64_t v : file) {
        const bool clear = std::all_of(live.begin(), live.end(), [v](int64_t s) {
            return v - s >= kSightingSpacingS || s - v >= kSightingSpacingS;
        });
        if (clear) out.push_back(v);
    }
    std::sort(out.begin(), out.end());
    if (out.size() > kMaxHistorySightings) {
        out.erase(out.begin(), out.end() - static_cast<std::ptrdiff_t>(kMaxHistorySightings));
    }
    return out;
}

}  // namespace

std::string default_history_path() {
    const char* over = std::getenv("BRUCE_TRACKER_HISTORY");
    if (over != nullptr && over[0] != '\0') return over;
    const char* home = std::getenv("HOME");
    if (home == nullptr || home[0] == '\0') return std::string();
    return std::string(home) + "/.bruce/tracker_history.tsv";
}

HistoryClock system_history_clock() {
    HistoryClock c;
    c.wall_s = static_cast<int64_t>(std::time(nullptr));
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        c.mono_ms = static_cast<uint64_t>(ts.tv_sec) * 1000 + static_cast<uint64_t>(ts.tv_nsec) / 1000000;
    }
    std::ifstream in("/proc/sys/kernel/random/boot_id");
    std::string id;
    if (in && std::getline(in, id)) {
        while (!id.empty() && (id.back() == '\n' || id.back() == '\r' || id.back() == ' ')) id.pop_back();
        if (id.find(' ') == std::string::npos) c.boot_id = id;
    }
    return c;
}

bool save_history(const std::string& path, const DeviceTable& table, const HistoryClock& now) {
    static const char kHex[] = "0123456789abcdef";
    std::string boot = now.boot_id;
    if (boot.find_first_of(" \t\r\n") != std::string::npos) boot.clear();
    std::ostringstream body;
    body << "H 1 " << boot << ' ' << now.wall_s << ' ' << now.mono_ms << '\n';
    for (const DeviceEntry* e : table.entries_with_sightings()) {
        std::string addr;
        for (uint8_t b : e->key.addr) {
            addr += kHex[b >> 4];
            addr += kHex[b & 0x0f];
        }
        body << "D " << addr << ' ' << static_cast<int>(e->key.addr_type) << ' '
             << static_cast<int>(e->cls.network) << ' ' << static_cast<int>(e->cls.state) << ' '
             << static_cast<int>(e->cls.apple_kind) << ' ';
        const size_t skip =
            e->sightings.size() > kMaxHistorySightings ? e->sightings.size() - kMaxHistorySightings : 0;
        for (size_t i = skip; i < e->sightings.size(); ++i) {
            if (i > skip) body << ',';
            body << e->sightings[i];
        }
        body << '\n';
    }
    if (path.empty()) return false;
    const size_t slash = path.find_last_of('/');
    if (slash != std::string::npos && slash > 0) {
        const std::string dir = path.substr(0, slash);
        if (::mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST) return false;
    }
    const std::string tmp = path + ".tmp." + std::to_string(::getpid());
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return false;
    if (::fchmod(fd, 0600) != 0) {
        ::close(fd);
        std::remove(tmp.c_str());
        return false;
    }
    FILE* f = ::fdopen(fd, "wb");
    if (f == nullptr) {
        ::close(fd);
        std::remove(tmp.c_str());
        return false;
    }
    const std::string data = body.str();
    const bool wrote = std::fwrite(data.data(), 1, data.size(), f) == data.size();
    const bool synced = wrote && std::fflush(f) == 0 && ::fsync(::fileno(f)) == 0;
    const bool closed = std::fclose(f) == 0;
    if (!synced || !closed || std::rename(tmp.c_str(), path.c_str()) != 0) {
        std::remove(tmp.c_str());
        return false;
    }
    return true;
}

size_t load_history(const std::string& path, DeviceTable& table, const HistoryClock& now) {
    HistoryLoad result = HistoryLoad::Absent;
    return load_history(path, table, now, result);
}

size_t load_history(const std::string& path, DeviceTable& table, const HistoryClock& now,
                    HistoryLoad& result) {
    HistoryLoadInfo info;
    const size_t loaded = load_history(path, table, now, info);
    result = info.result;
    return loaded;
}

size_t load_history(const std::string& path, DeviceTable& table, const HistoryClock& now,
                    HistoryLoadInfo& info) {
    info = HistoryLoadInfo{};
    if (path.empty()) return 0;
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        struct stat st;
        if (::stat(path.c_str(), &st) == 0) {
            info.result = HistoryLoad::Refused;
            info.refusal = HistoryRefusal::Structural;
        }
        return 0;
    }
    std::string line;
    HistoryRefusal refusal = HistoryRefusal::Structural;
    if (std::getline(in, line) && line.size() <= kMaxHistoryLine) {
        refusal = header_refusal(line, now, info.header_wall_s);
    }
    if (refusal != HistoryRefusal::None) {
        info.result = HistoryLoad::Refused;
        info.refusal = refusal;
        return 0;
    }
    info.result = HistoryLoad::Loaded;
    size_t loaded = 0;
    while (std::getline(in, line)) {
        DeviceKey key;
        Classification cls;
        std::vector<int64_t> sightings;
        if (!parse_device_line(line, now.wall_s, key, cls, sightings)) continue;
        if (sightings.empty()) continue;
        if (const DeviceEntry* live = table.find(key); live != nullptr && live->reports > 0) {
            const Classification live_cls = live->cls;
            table.add_history(key, live_cls, merge_sightings(live->sightings, sightings));
            continue;
        }
        const size_t before = table.device_count();
        table.add_history(key, cls, sightings);
        if (table.device_count() > before) ++loaded;
    }
    return loaded;
}

}  // namespace platform::tracker
