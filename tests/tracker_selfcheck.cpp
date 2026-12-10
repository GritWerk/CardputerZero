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
#include "tracker_table.h"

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

namespace {

const uint8_t kAirTagSep[] = {0x1e, 0xff, 0x4c, 0x00, 0x12, 0x19, 0x10,
                              0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                              0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
const uint8_t kAirTagNear[] = {0x06, 0xff, 0x4c, 0x00, 0x12, 0x02, 0x10};
const uint8_t kAirPodsSep[] = {0x06, 0xff, 0x4c, 0x00, 0x12, 0x19, 0x30};
const uint8_t kThirdPartySep[] = {0x06, 0xff, 0x4c, 0x00, 0x12, 0x19, 0x20};
const uint8_t kFindMyNear[] = {0x02, 0x01, 0x06, 0x07, 0xff, 0x4c, 0x00, 0x12, 0x02, 0x00, 0x00};
const uint8_t kTile[] = {0x03, 0x16, 0xed, 0xfe};
const uint8_t kPlain[] = {0x02, 0x01, 0x06};

Report mk(uint16_t id, uint64_t mono_ms, int rssi) {
    Report r;
    r.mono_ms = mono_ms;
    r.addr = {0x11, 0x22, 0x33, 0x44, static_cast<uint8_t>(id >> 8), static_cast<uint8_t>(id & 0xff)};
    r.addr_type = 1;
    r.rssi = rssi;
    return r;
}

DeviceKey key_of(uint16_t id) {
    const Report r = mk(id, 0, 0);
    return DeviceKey{r.addr, r.addr_type};
}

template <size_t N>
Classification cls_of(const uint8_t (&ad)[N]) {
    return classify(ad, N);
}

template <size_t N>
void feed(DeviceTable& t, uint16_t id, const uint8_t (&ad)[N], uint64_t mono_ms, int64_t wall_s,
          int rssi = -60) {
    t.on_report(mk(id, mono_ms, rssi), cls_of(ad), wall_s);
}

void make_low(DeviceTable& t, uint16_t id, uint64_t base_ms, int rssi = -60) {
    for (uint64_t k = 0; k < 5; ++k) feed(t, id, kAirTagSep, base_ms + k * 150000, 0, rssi);
}

}  // namespace

static void test_table() {
    {
        DeviceTable t;
        for (uint64_t ms = 0; ms <= 598000; ms += 2000) feed(t, 1, kAirTagSep, ms, static_cast<int64_t>(ms / 1000));
        assert(t.find(key_of(1))->tier == Tier::None);
        feed(t, 1, kAirTagSep, 600000, 600);
        assert(t.find(key_of(1))->tier == Tier::Low);
        assert(t.find(key_of(1))->sightings.size() == 1);
        assert(t.find(key_of(1))->reports == 301);
    }
    {
        DeviceTable t;
        for (uint64_t ms = 0; ms <= 300000; ms += 2000) feed(t, 1, kAirTagSep, ms, static_cast<int64_t>(ms / 1000));
        for (uint64_t ms = 1000000; ms <= 1100000; ms += 2000) feed(t, 1, kAirTagSep, ms, static_cast<int64_t>(ms / 1000));
        const DeviceEntry* e = t.find(key_of(1));
        assert(e->tier == Tier::None);
        assert(e->run_start_mono_ms == 1000000);
    }
    {
        DeviceTable t;
        make_low(t, 1, 0);
        assert(t.find(key_of(1))->tier == Tier::Low);
        feed(t, 1, kAirTagNear, 750000, 750);
        assert(t.find(key_of(1))->cls.state == State::NearOwner);
        assert(t.find(key_of(1))->tier == Tier::None);
    }
    {
        DeviceTable t;
        feed(t, 1, kAirTagSep, 0, 0);
        feed(t, 1, kAirTagSep, 500000, 500);
        assert(t.find(key_of(1))->run_start_mono_ms == 0);
        feed(t, 2, kThirdPartySep, 0, 0);
        feed(t, 2, kThirdPartySep, 500000, 500);
        assert(t.find(key_of(2))->run_start_mono_ms == 500000);
    }
    {
        DeviceTable t;
        feed(t, 1, kAirTagSep, 0, 0);
        feed(t, 1, kAirTagSep, 900000, 900);
        feed(t, 1, kAirTagSep, 1800000, 1800);
        assert(t.find(key_of(1))->sightings.size() == 3);
        assert(t.find(key_of(1))->tier == Tier::Medium);
        feed(t, 2, kAirTagSep, 0, 0);
        feed(t, 2, kAirTagSep, 900000, 900);
        feed(t, 2, kAirTagSep, 1700000, 1700);
        assert(t.find(key_of(2))->sightings.size() == 2);
        assert(t.find(key_of(2))->tier != Tier::Medium);
        const DeviceEntry* e = t.find(key_of(1));
        assert(follow_tier(*e, 1800) == Tier::Medium);
        assert(follow_tier(*e, 86400) == Tier::Medium);
        assert(follow_tier(*e, 86401) != Tier::Medium);
        assert(follow_tier(*e, 90000) != Tier::Medium);
    }
    {
        DeviceTable t;
        for (uint64_t s = 0; s <= 7200; s += 60) {
            feed(t, 1, kFindMyNear, s * 1000, static_cast<int64_t>(s));
            feed(t, 2, kTile, s * 1000, static_cast<int64_t>(s));
            feed(t, 3, kAirPodsSep, s * 1000, static_cast<int64_t>(s));
        }
        assert(t.find(key_of(1))->tier == Tier::None && t.find(key_of(1))->sightings.empty());
        assert(t.find(key_of(2))->tier == Tier::None && t.find(key_of(2))->sightings.empty());
        assert(t.find(key_of(3))->tier == Tier::None && t.find(key_of(3))->sightings.empty());
        const auto rows = t.tracker_rows(7200000);
        bool airpods = false;
        for (const DeviceEntry* e : rows) airpods = airpods || e->key == key_of(3);
        assert(airpods);
    }
    {
        DeviceTable t;
        feed(t, 1, kAirTagSep, 0, 0, -50);
        feed(t, 1, kAirTagSep, 1000, 1, 127);
        feed(t, 1, kPlain, 2000, 2, -40);
        const DeviceEntry* e = t.find(key_of(1));
        assert(e->reports == 3 && e->last_rssi == -40);
        assert(e->cls.network == Network::AppleFindMy && e->cls.apple_kind == AppleKind::AirTag);
        feed(t, 1, kAirTagSep, 3000, 3, 127);
        assert(t.find(key_of(1))->last_rssi == -40);
    }
    {
        DeviceTable t;
        feed(t, 0, kAirTagSep, 0, 0);
        for (uint16_t i = 1; i <= 300; ++i) feed(t, i, kPlain, 1000u + i, 0);
        assert(t.device_count() == DeviceTable::kMaxDevices);
        assert(t.find(key_of(0)) != nullptr);
        assert(t.find(key_of(300)) != nullptr);
        assert(t.find(key_of(1)) == nullptr);
    }
    {
        DeviceTable t;
        for (uint16_t i = 0; i < 256; ++i) make_low(t, i, i * 1000u);
        assert(t.device_count() == 256);
        feed(t, 1000, kPlain, 5000000, 0);
        feed(t, 1001, kAirTagSep, 5000000, 0);
        assert(t.device_count() == 256);
        assert(t.find(key_of(1000)) == nullptr && t.find(key_of(1001)) == nullptr);
        assert(t.find(key_of(0)) != nullptr && t.find(key_of(0))->tier == Tier::Low);
        t.add_history(key_of(1002), cls_of(kAirTagSep), {0, 900});
        assert(t.device_count() == 256 && t.find(key_of(1002)) == nullptr);
    }
    {
        DeviceTable t;
        for (uint16_t i = 0; i < 255; ++i) make_low(t, i, i * 1000u);
        feed(t, 255, kAirPodsSep, 5000000, 0);
        assert(t.device_count() == 256);
        feed(t, 300, kPlain, 6000000, 0);
        assert(t.device_count() == 256);
        assert(t.find(key_of(255)) == nullptr);
        assert(t.find(key_of(0)) != nullptr && t.find(key_of(300)) != nullptr);
    }
    {
        DeviceTable t;
        for (uint16_t i = 0; i < 252; ++i) make_low(t, i, i * 1000u);
        feed(t, 252, kAirPodsSep, 200, 0);
        feed(t, 253, kAirPodsSep, 100, 0);
        feed(t, 254, kAirPodsSep, 300, 0);
        feed(t, 255, kAirPodsSep, 400, 0);
        assert(t.device_count() == 256);
        feed(t, 300, kAirPodsSep, 6000000, 0);
        assert(t.find(key_of(253)) == nullptr && t.find(key_of(252)) != nullptr);
        feed(t, 301, kAirPodsSep, 6000001, 0);
        assert(t.find(key_of(252)) == nullptr && t.find(key_of(254)) != nullptr);
        assert(t.find(key_of(255)) != nullptr && t.find(key_of(0)) != nullptr);
    }
    {
        DeviceTable t;
        t.add_history(key_of(8), cls_of(kAirTagSep), {});
        feed(t, 8, kAirTagSep, 300000, 0);
        assert(t.find(key_of(8))->first_mono_ms == 300000);
        assert(t.find(key_of(8))->run_start_mono_ms == 300000);
        feed(t, 8, kAirTagSep, 600000, 300);
        assert(t.find(key_of(8))->tier == Tier::None);
        feed(t, 8, kAirTagSep, 900000, 600);
        assert(t.find(key_of(8))->tier == Tier::Low);
    }
    {
        DeviceTable t;
        feed(t, 9, kAirTagSep, 1000000, 0);
        feed(t, 9, kAirTagSep, 500000, 0);
        assert(t.find(key_of(9))->last_mono_ms == 1000000);
        assert(t.find(key_of(9))->tier == Tier::None);
    }
    {
        DeviceTable t;
        t.add_history(key_of(5), cls_of(kAirTagSep), {0, 900});
        const DeviceEntry* h = t.find(key_of(5));
        assert(h->tier == Tier::None && h->reports == 0 && h->last_mono_ms == 0);
        assert(h->sightings.size() == 2);
        feed(t, 5, kAirTagSep, 1800000, 1800);
        assert(t.find(key_of(5))->sightings.size() == 3);
        assert(t.find(key_of(5))->tier == Tier::Medium);
        t.add_history(key_of(6), cls_of(kAirTagSep), {0, 900});
        feed(t, 6, kAirTagSep, 1700000, 1700);
        assert(t.find(key_of(6))->sightings.size() == 2);
        assert(t.find(key_of(6))->tier != Tier::Medium);
    }
    {
        DeviceTable t;
        feed(t, 7, kAirPodsSep, 0, 0, -20);
        feed(t, 1, kAirTagSep, 0, 0, -80);
        feed(t, 1, kAirTagSep, 900000, 900, -80);
        feed(t, 1, kAirTagSep, 1800000, 1800, -80);
        make_low(t, 2, 1000000, -70);
        make_low(t, 5, 1000000, -30);
        feed(t, 3, kAirPodsSep, 1800000, 0, -40);
        feed(t, 4, kAirPodsSep, 1800000, 0, -50);
        feed(t, 6, kPlain, 1800000, 0, -10);
        const auto rows = t.tracker_rows(1800000);
        assert(rows.size() == 5);
        assert(rows[0]->key == key_of(1) && rows[1]->key == key_of(5) && rows[2]->key == key_of(2));
        assert(rows[3]->key == key_of(3) && rows[4]->key == key_of(4));
    }
}

int main() {
    test_classifier();
    test_line();
    test_table();
    std::printf("tracker selfcheck: ok\n");
    return 0;
}
