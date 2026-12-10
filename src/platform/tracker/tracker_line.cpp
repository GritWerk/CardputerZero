/*
 * SPDX-FileCopyrightText: 2026 Bruce CardputerZero Community
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

#include "tracker_line.h"

#include <cstdio>
#include <utility>

namespace platform::tracker {

namespace {

constexpr size_t kMaxPending = 1024;
constexpr size_t kMaxAdBytes = 255;

int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool is_digit(char c) { return c >= '0' && c <= '9'; }

bool parse_uint(const std::string& s, uint64_t max, uint64_t& out) {
    if (s.empty()) return false;
    uint64_t v = 0;
    for (char c : s) {
        if (!is_digit(c)) return false;
        uint64_t d = static_cast<uint64_t>(c - '0');
        if (v > (max - d) / 10) return false;
        v = v * 10 + d;
    }
    out = v;
    return true;
}

bool parse_rssi(const std::string& s, int& out) {
    bool neg = !s.empty() && s[0] == '-';
    uint64_t mag = 0;
    if (!parse_uint(neg ? s.substr(1) : s, neg ? 128 : 127, mag)) return false;
    out = neg ? -static_cast<int>(mag) : static_cast<int>(mag);
    return true;
}

bool split_fields(const std::string& line, std::vector<std::string>& f) {
    size_t start = 0;
    for (;;) {
        size_t sp = line.find(' ', start);
        if (sp == std::string::npos) {
            f.push_back(line.substr(start));
            return true;
        }
        f.push_back(line.substr(start, sp - start));
        start = sp + 1;
    }
}

}  // namespace

std::string format_line(const Report& r) {
    static const char* digits = "0123456789abcdef";
    std::string s = "R " + std::to_string(r.mono_ms) + " ";
    for (uint8_t b : r.addr) {
        s += digits[b >> 4];
        s += digits[b & 0x0f];
    }
    s += " " + std::to_string(static_cast<unsigned>(r.addr_type)) + " " + std::to_string(r.rssi) + " ";
    if (r.ad.empty()) {
        s += '-';
    } else {
        for (uint8_t b : r.ad) {
            s += digits[b >> 4];
            s += digits[b & 0x0f];
        }
    }
    s += '\n';
    return s;
}

bool parse_line(const std::string& line, Report& out) {
    std::vector<std::string> f;
    split_fields(line, f);
    if (f.size() != 6 || f[0] != "R") return false;

    Report r;
    if (!parse_uint(f[1], UINT64_MAX, r.mono_ms)) return false;

    if (f[2].size() != 12) return false;
    for (size_t i = 0; i < 6; ++i) {
        int hi = hex_value(f[2][2 * i]);
        int lo = hex_value(f[2][2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        r.addr[i] = static_cast<uint8_t>(hi << 4 | lo);
    }

    uint64_t type = 0;
    if (!parse_uint(f[3], 255, type)) return false;
    r.addr_type = static_cast<uint8_t>(type);

    if (!parse_rssi(f[4], r.rssi)) return false;

    if (f[5] != "-") {
        const std::string& hex = f[5];
        if (hex.empty() || hex.size() % 2 != 0 || hex.size() > 2 * kMaxAdBytes) return false;
        for (size_t i = 0; i < hex.size(); i += 2) {
            int hi = hex_value(hex[i]);
            int lo = hex_value(hex[i + 1]);
            if (hi < 0 || lo < 0) return false;
            r.ad.push_back(static_cast<uint8_t>(hi << 4 | lo));
        }
    }

    out = std::move(r);
    return true;
}

void LineSplitter::feed(const std::string& chunk, std::vector<std::string>& out_lines) {
    for (char c : chunk) {
        if (c == '\n') {
            if (!discarding_) {
                if (!pending_.empty() && pending_.back() == '\r') pending_.pop_back();
                if (!pending_.empty()) out_lines.push_back(pending_);
            }
            pending_.clear();
            discarding_ = false;
        } else if (!discarding_) {
            pending_ += c;
            if (pending_.size() > kMaxPending) {
                pending_.clear();
                discarding_ = true;
            }
        }
    }
}

std::string addr_text(const std::array<uint8_t, 6>& addr) {
    char buf[18];
    std::snprintf(buf, sizeof buf, "%02x:%02x:%02x:%02x:%02x:%02x", addr[0], addr[1], addr[2], addr[3],
                  addr[4], addr[5]);
    return buf;
}

std::string addr_short(const std::array<uint8_t, 6>& addr) {
    char buf[8];
    std::snprintf(buf, sizeof buf, "..%02x:%02x", addr[4], addr[5]);
    return buf;
}

}  // namespace platform::tracker
