/*
 * SPDX-FileCopyrightText: 2026 Bruce CardputerZero Community
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace platform::tracker {

struct Report {
    uint64_t mono_ms = 0;
    std::array<uint8_t, 6> addr{};
    uint8_t addr_type = 0;
    int rssi = 127;
    std::vector<uint8_t> ad;
};

std::string format_line(const Report& r);
bool parse_line(const std::string& line, Report& out);

class LineSplitter {
public:
    void feed(const std::string& chunk, std::vector<std::string>& out_lines);

private:
    std::string pending_;
    bool discarding_ = false;
};

std::string addr_text(const std::array<uint8_t, 6>& addr);
std::string addr_short(const std::array<uint8_t, 6>& addr);

}  // namespace platform::tracker
