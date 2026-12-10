/*
 * SPDX-FileCopyrightText: 2026 Bruce CardputerZero Community
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

#include "tracker_classifier.h"

namespace platform::tracker {

namespace {

constexpr uint8_t kTypeServiceData = 0x16;
constexpr uint8_t kTypeManufacturer = 0xFF;

Classification classify_apple(const uint8_t* d, size_t n) {
    Classification c;
    if (n < 3 || d[0] != 0x4C || d[1] != 0x00 || d[2] != 0x12) return c;
    c.network = Network::AppleFindMy;
    if (n > 3) {
        if (d[3] == 0x19) c.state = State::Separated;
        else if (d[3] == 0x02) c.state = State::NearOwner;
    }
    c.apple_kind = AppleKind::Other;
    if (n > 4) {
        switch ((d[4] & 0x30) >> 4) {
            case 1: c.apple_kind = AppleKind::AirTag; break;
            case 2: c.apple_kind = AppleKind::ThirdParty; break;
            case 3: c.apple_kind = AppleKind::AirPods; break;
            default: break;
        }
    }
    return c;
}

Classification classify_service(const uint8_t* d, size_t n) {
    Classification c;
    if (n < 2) return c;
    const uint8_t lo = d[0];
    const uint8_t hi = d[1];
    if (lo == 0xAA && hi == 0xFE) {
        if (n > 2 && (d[2] == 0x40 || d[2] == 0x41)) {
            c.network = Network::GoogleFindHub;
            c.state = d[2] == 0x41 ? State::Separated : State::NearOwner;
        }
    } else if (lo == 0x5A && hi == 0xFD) {
        c.network = Network::SamsungSmartTag;
        if (n > 2) {
            const uint8_t v = d[2] & 0x07;
            if (v >= 1 && v <= 3) c.state = State::Separated;
            else if (v >= 4 && v <= 6) c.state = State::NearOwner;
        }
    } else if ((lo == 0xED || lo == 0xEC) && hi == 0xFE) {
        c.network = Network::Tile;
    } else if (lo == 0x33 && hi == 0xFE) {
        c.network = Network::Chipolo;
        c.state = State::Separated;
    } else if (lo == 0xB2 && hi == 0xFC) {
        c.network = Network::Dult;
        if (n >= 2 + 15) c.state = (d[2 + 14] & 0x01) ? State::NearOwner : State::Separated;
    }
    return c;
}

}  // namespace

Classification classify(const uint8_t* ad, size_t len) {
    if (ad == nullptr) return {};
    size_t i = 0;
    while (i < len) {
        const size_t field_len = ad[i];
        if (field_len == 0 || i + 1 + field_len > len) break;
        const uint8_t type = ad[i + 1];
        const uint8_t* data = ad + i + 2;
        const size_t data_len = field_len - 1;
        Classification c;
        if (type == kTypeManufacturer) c = classify_apple(data, data_len);
        else if (type == kTypeServiceData) c = classify_service(data, data_len);
        if (c.network != Network::None) return c;
        i += 1 + field_len;
    }
    return {};
}

bool raises_tier(const Classification& c) {
    if (c.state != State::Separated || c.network == Network::Tile) return false;
    if (c.network == Network::AppleFindMy) {
        return c.apple_kind == AppleKind::AirTag || c.apple_kind == AppleKind::ThirdParty;
    }
    return c.network != Network::None;
}

const char* network_label(const Classification& c) {
    switch (c.network) {
        case Network::AppleFindMy:
            if (c.apple_kind == AppleKind::AirTag) return "AirTag";
            if (c.apple_kind == AppleKind::AirPods) return "AirPods";
            return "Find My";
        case Network::GoogleFindHub: return "Find Hub";
        case Network::SamsungSmartTag: return "SmartTag";
        case Network::Tile: return "Tile";
        case Network::Chipolo: return "Chipolo";
        default: return "Tracker";
    }
}

const char* state_label(State s) {
    switch (s) {
        case State::NearOwner: return "near owner";
        case State::Separated: return "separated";
        default: return "";
    }
}

}  // namespace platform::tracker
