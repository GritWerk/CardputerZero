// SPDX-FileCopyrightText: 2026 Bruce CardputerZero Community
//
// SPDX-License-Identifier: AGPL-3.0-only
//
// Standalone self-check for the tracker detection modules. Not part of the
// CMake build. Run manually:
//
//   g++ -std=c++17 -Wall -Wextra -Isrc/platform/tracker src/platform/tracker/*.cpp \
//       tests/tracker_selfcheck.cpp -o /tmp/tracker_check && /tmp/tracker_check

#include "tracker_classifier.h"
#include "tracker_line.h"

#undef NDEBUG
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace platform::tracker;

static void test_classifier() {
    const uint8_t airtag_sep[] = {0x1e, 0xff, 0x4c, 0x00, 0x12, 0x19, 0x10,
                                  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    static_assert(sizeof airtag_sep == 31, "airtag_sep is 31 bytes");
    auto c = classify(airtag_sep, sizeof airtag_sep);
    assert(c.network == Network::AppleFindMy && c.state == State::Separated &&
           c.apple_kind == AppleKind::AirTag && raises_tier(c));
    assert(std::strcmp(network_label(c), "AirTag") == 0);
    assert(std::strcmp(state_label(c.state), "separated") == 0);

    const uint8_t airpods_sep[] = {0x06, 0xff, 0x4c, 0x00, 0x12, 0x19, 0x30};
    assert(classify(airpods_sep, 7).apple_kind == AppleKind::AirPods &&
           !raises_tier(classify(airpods_sep, 7)));
    assert(std::strcmp(network_label(classify(airpods_sep, 7)), "AirPods") == 0);

    const uint8_t third_party[] = {0x06, 0xff, 0x4c, 0x00, 0x12, 0x19, 0x20};
    assert(classify(third_party, 7).apple_kind == AppleKind::ThirdParty &&
           raises_tier(classify(third_party, 7)));
    assert(std::strcmp(network_label(classify(third_party, 7)), "Find My") == 0);

    const uint8_t near[] = {0x02, 0x01, 0x06, 0x07, 0xff, 0x4c, 0x00, 0x12, 0x02, 0x00, 0x00};
    assert(classify(near, sizeof near).state == State::NearOwner &&
           !raises_tier(classify(near, sizeof near)));
    assert(std::strcmp(state_label(State::NearOwner), "near owner") == 0);
    assert(std::strcmp(state_label(State::Unknown), "") == 0);

    const uint8_t apple_nostatus[] = {0x05, 0xff, 0x4c, 0x00, 0x12, 0x19};
    assert(classify(apple_nostatus, 6).apple_kind == AppleKind::Other);

    const uint8_t google_sep[] = {0x04, 0x16, 0xaa, 0xfe, 0x41};
    assert(classify(google_sep, 5).network == Network::GoogleFindHub &&
           raises_tier(classify(google_sep, 5)));
    const uint8_t google_near[] = {0x04, 0x16, 0xaa, 0xfe, 0x40};
    assert(classify(google_near, 5).state == State::NearOwner);
    const uint8_t eddystone_url[] = {0x04, 0x16, 0xaa, 0xfe, 0x10};
    assert(classify(eddystone_url, 5).network == Network::None);

    const uint8_t samsung_lost[] = {0x04, 0x16, 0x5a, 0xfd, 0x12};
    assert(classify(samsung_lost, 5).network == Network::SamsungSmartTag);
    assert(classify(samsung_lost, 5).state == State::Separated);
    const uint8_t samsung_near[] = {0x04, 0x16, 0x5a, 0xfd, 0x05};
    assert(classify(samsung_near, 5).state == State::NearOwner);
    const uint8_t samsung_unk[] = {0x04, 0x16, 0x5a, 0xfd, 0x00};
    assert(classify(samsung_unk, 5).state == State::Unknown);

    const uint8_t tile[] = {0x03, 0x16, 0xed, 0xfe};
    assert(classify(tile, 4).network == Network::Tile && !raises_tier(classify(tile, 4)));
    const uint8_t tile2[] = {0x03, 0x16, 0xec, 0xfe};
    assert(classify(tile2, 4).network == Network::Tile);
    const uint8_t chipolo[] = {0x03, 0x16, 0x33, 0xfe};
    assert(classify(chipolo, 4).network == Network::Chipolo);
    assert(raises_tier(classify(chipolo, 4)));

    const uint8_t overrun[] = {0x1e, 0xff, 0x4c, 0x00, 0x12};
    assert(classify(overrun, 5).network == Network::None);
    const uint8_t zero_len[] = {0x00, 0x00, 0x00};
    assert(classify(zero_len, 3).network == Network::None);
    assert(classify(nullptr, 0).network == Network::None);
    const uint8_t apple_other[] = {0x05, 0xff, 0x4c, 0x00, 0x10, 0x05};
    assert(classify(apple_other, 6).network == Network::None);

    uint8_t dult[20] = {0x12, 0x16, 0xb2, 0xfc};
    dult[3 + 15] = 0x00;
    assert(classify(dult, 19).network == Network::Dult);
    assert(classify(dult, 19).state == State::Separated);
    dult[3 + 15] = 0x01;
    assert(classify(dult, 19).state == State::NearOwner);
    const uint8_t dult_short[] = {0x0d, 0x16, 0xb2, 0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    assert(classify(dult_short, sizeof dult_short).network == Network::Dult);
    assert(classify(dult_short, sizeof dult_short).state == State::Unknown);
    assert(std::strcmp(network_label(classify(dult_short, sizeof dult_short)), "Tracker") == 0);
}

static void test_line() {
    Report r;
    r.mono_ms = 123456;
    r.addr = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    r.addr_type = 2;
    r.rssi = -62;
    r.ad = {0x03, 0x16, 0xed, 0xfe};
    assert(format_line(r) == "R 123456 aabbccddeeff 2 -62 0316edfe\n");
    Report p;
    assert(parse_line("R 123456 aabbccddeeff 2 -62 0316edfe", p) && p.ad == r.ad && p.rssi == -62 &&
           p.addr == r.addr && p.mono_ms == 123456 && p.addr_type == 2);
    assert(parse_line("R 1 aabbccddeeff 1 127 -", p) && p.ad.empty() && p.rssi == 127);
    assert(parse_line("R 1 AABBCCDDEEFF 1 -128 0A", p) && p.addr == r.addr && p.ad.size() == 1);
    assert(!parse_line("sudo: a password is required", p));
    assert(!parse_line("R 1 aabbccddeeff 2 -62 031", p));
    assert(!parse_line("R 1 aabbccddee 2 -62 03", p));
    assert(!parse_line("R x aabbccddeeff 2 -62 03", p));
    assert(!parse_line("", p));
    assert(!parse_line("R 1 aabbccddeeff 2 -62 03 extra", p));
    assert(!parse_line("R  1 aabbccddeeff 2 -62 03", p));
    assert(!parse_line("R 1 aabbccddeeff 256 -62 03", p));
    assert(!parse_line("R 1 aabbccddeeff 2 128 03", p));
    assert(!parse_line("R 1 aabbccddeeff 2 -129 03", p));
    assert(!parse_line("R 1 aabbccddeeff 2 -62 0g", p));
    assert(!parse_line("R 1 aabbccddeeff 2 -62", p));
    assert(!parse_line("R 1 aabbccddeeff 2 -62 03\n", p));
    assert(!parse_line("R -1 aabbccddeeff 2 -62 03", p));
    assert(!parse_line("R 99999999999999999999999 aabbccddeeff 2 -62 03", p));
    assert(parse_line("R 1 aabbccddeeff 2 -62 " + std::string(510, 'a'), p) && p.ad.size() == 255);
    assert(!parse_line("R 1 aabbccddeeff 2 -62 " + std::string(512, 'a'), p));

    Report big;
    big.ad.assign(255, 0x5a);
    assert(parse_line(format_line(big).substr(0, format_line(big).size() - 1), p) && p.ad == big.ad);

    LineSplitter s;
    std::vector<std::string> out;
    s.feed("R 1 aabbccddeeff 2 -6", out);
    assert(out.empty());
    s.feed("2 03\r\nnoise\nR 2 ", out);
    assert(out.size() == 2 && out[0] == "R 1 aabbccddeeff 2 -62 03" && out[1] == "noise");
    assert(addr_short(r.addr) == "..ee:ff");
    assert(addr_text(r.addr) == "aa:bb:cc:dd:ee:ff");

    out.clear();
    s.feed("aabbccddeeff 1 0 -\n\nR 3 aabbccddeeff 1 0 -\n", out);
    assert(out.size() == 2 && out[0] == "R 2 aabbccddeeff 1 0 -" && out[1] == "R 3 aabbccddeeff 1 0 -");

    LineSplitter s2;
    out.clear();
    s2.feed(std::string(1025, 'x'), out);
    assert(out.empty());
    s2.feed("junk\nR 4 aabbccddeeff 1 0 -\n", out);
    assert(out.size() == 1 && out[0] == "R 4 aabbccddeeff 1 0 -");

    LineSplitter s3;
    out.clear();
    s3.feed(std::string(1024, 'y') + "\n", out);
    assert(out.size() == 1 && out[0].size() == 1024);
    out.clear();
    s3.feed(std::string(1025, 'y') + "\n", out);
    assert(out.empty());
}

int main() {
    test_classifier();
    test_line();
    std::printf("tracker selfcheck: ok\n");
    return 0;
}
