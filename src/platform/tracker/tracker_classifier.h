/*
 * SPDX-FileCopyrightText: 2026 Bruce CardputerZero Community
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

#pragma once

#include <cstddef>
#include <cstdint>

namespace platform::tracker {

enum class Network { None, AppleFindMy, GoogleFindHub, SamsungSmartTag, Tile, Chipolo, Dult };
enum class State { Unknown, NearOwner, Separated };
enum class AppleKind { NotApple, Other, AirTag, ThirdParty, AirPods };

struct Classification {
    Network network = Network::None;
    State state = State::Unknown;
    AppleKind apple_kind = AppleKind::NotApple;
};

Classification classify(const uint8_t* ad, size_t len);
bool raises_tier(const Classification& c);
const char* network_label(const Classification& c);
const char* state_label(State s);

}  // namespace platform::tracker
