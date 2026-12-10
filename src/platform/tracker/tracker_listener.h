/*
 * SPDX-FileCopyrightText: 2026 Bruce CardputerZero Community
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

#pragma once

#include "tracker_line.h"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace platform::tracker {

constexpr const char* kHandleFilePath = "/run/bruce-tracker-monitor";

int tracker_listen_main(int argc, char** argv);

std::vector<uint8_t> build_add_monitor_payload();
bool decode_monitor_event(const uint8_t* body, size_t len, uint64_t mono_ms, Report& out);

}  // namespace platform::tracker
