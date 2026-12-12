// SPDX-FileCopyrightText: 2026 Bruce CardputerZero Community
//
// SPDX-License-Identifier: AGPL-3.0-only
//
// Standalone self-check for the tracker detection modules. Not part of the
// CMake build. Run manually:
//
//   g++ -std=c++17 -Wall -Wextra -Isrc/platform/tracker src/platform/tracker/*.cpp tests/tracker_selfcheck.cpp -o /tmp/tracker_check && /tmp/tracker_check

#include "tracker_classifier.h"
#include "hunt_filter.h"
#include "tracker_history.h"
#include "tracker_line.h"
#include "tracker_listener.h"
#include "tracker_table.h"
#include "tracker_view_model.h"

#undef NDEBUG
#include <algorithm>
#include <array>
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <sys/stat.h>
#include <unistd.h>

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

    uint8_t dult[] = {0x1e, 0x16, 0xb2, 0xfc, 0x01, 0x00, 0xaa, 0x0e, 0xd7, 0xed, 0x4d, 0xb1, 0x6d, 0x75, 0xb6, 0x5f,
                      0x2c, 0x25, 0x4a, 0x3b, 0xad, 0x45, 0x4f, 0x9c, 0x92, 0xe3, 0xed, 0x12, 0x1d, 0x01, 0x0e};
    assert(classify(dult, sizeof dult).network == Network::Dult);
    assert(classify(dult, sizeof dult).state == State::Separated);
    dult[5] = 0x01;
    assert(classify(dult, sizeof dult).state == State::NearOwner);
    const uint8_t dult_min[] = {0x05, 0x16, 0xb2, 0xfc, 0x01, 0x01};
    assert(classify(dult_min, sizeof dult_min).state == State::NearOwner);
    const uint8_t dult_short[] = {0x04, 0x16, 0xb2, 0xfc, 0x01};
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

namespace {

constexpr int64_t kW = 1800000000;

HistoryClock hclock(int64_t wall_s, uint64_t mono_ms, const char* boot) {
    return HistoryClock{wall_s, mono_ms, boot};
}

void write_raw(const std::string& path, const std::string& body) {
    FILE* f = std::fopen(path.c_str(), "wb");
    assert(f != nullptr);
    std::fwrite(body.data(), 1, body.size(), f);
    std::fclose(f);
}

std::string read_raw(const std::string& path) {
    FILE* f = std::fopen(path.c_str(), "rb");
    if (f == nullptr) return "<missing>";
    std::string out;
    char buf[256];
    size_t n;
    while ((n = std::fread(buf, 1, sizeof buf, f)) > 0) out.append(buf, n);
    std::fclose(f);
    return out;
}

DeviceTable seeded_table() {
    DeviceTable t;
    t.add_history(key_of(1), cls_of(kAirTagSep), {kW - 3600, kW - 1800, kW - 100});
    return t;
}

size_t sightings_of(const DeviceTable& t, uint16_t id) {
    const DeviceEntry* e = t.find(key_of(id));
    return e == nullptr ? 0 : e->sightings.size();
}

}  // namespace

static void test_history() {
    char tmpl[] = "/tmp/trkhist.XXXXXX";
    char* made = mkdtemp(tmpl);
    assert(made != nullptr);
    const std::string dir = made;
    const std::string path = dir + "/h.tsv";
    const std::string hdr_a = "H 1 bootA " + std::to_string(kW) + " 1000000\n";
    const std::string addr1 = "112233440001";

    {
        const DeviceTable src = seeded_table();
        assert(save_history(path, src, hclock(kW, 1000000, "bootA")));
        struct stat st;
        assert(::stat(path.c_str(), &st) == 0);
        assert((st.st_mode & 0777) == 0600);
        DeviceTable dst;
        assert(load_history(path, dst, hclock(kW + 100, 1100000, "bootA")) == 1);
        const DeviceEntry* e = dst.find(key_of(1));
        assert(e != nullptr);
        assert((e->sightings == std::vector<int64_t>{kW - 3600, kW - 1800, kW - 100}));
        assert(e->cls.network == cls_of(kAirTagSep).network);
        assert(e->cls.state == cls_of(kAirTagSep).state);
        assert(e->cls.apple_kind == AppleKind::AirTag);
    }
    {
        DeviceTable dst;
        assert(load_history(dir + "/absent.tsv", dst, hclock(kW, 1, "bootA")) == 0);
        assert(dst.device_count() == 0);
    }
    {
        write_raw(path, hdr_a + "D " + addr1 + " 1 1 2 2 4 " + "x\n");
        DeviceTable dst;
        assert(load_history(path, dst, hclock(kW + 100, 1100000, "bootA")) == 0);
    }
    {
        const std::string d = "D " + addr1 + " 1 1 1 2 " + std::to_string(kW - 100) + "\n";
        DeviceTable dst;
        write_raw(path, "H 2 bootA " + std::to_string(kW) + " 1000000\n" + d);
        assert(load_history(path, dst, hclock(kW + 100, 1100000, "bootA")) == 0);
        write_raw(path, "garbage\n" + d);
        assert(load_history(path, dst, hclock(kW + 100, 1100000, "bootA")) == 0);
        write_raw(path, "");
        assert(load_history(path, dst, hclock(kW + 100, 1100000, "bootA")) == 0);
        assert(dst.device_count() == 0);
    }
    {
        constexpr int64_t kFloor = 1767225600;
        DeviceTable src;
        src.add_history(key_of(1), cls_of(kAirTagSep), {kFloor - 600});
        assert(save_history(path, src, hclock(kFloor - 500, 1000000, "bootA")));
        DeviceTable unset;
        assert(load_history(path, unset, hclock(kFloor - 1, 1100000, "bootB")) == 0);
        assert(unset.device_count() == 0);
        DeviceTable at_floor;
        assert(load_history(path, at_floor, hclock(kFloor, 1100000, "bootB")) == 1);
    }
    {
        const DeviceTable src = seeded_table();
        assert(save_history(path, src, hclock(kW, 1000000, "bootA")));
        DeviceTable back;
        assert(load_history(path, back, hclock(kW - 1, 1100000, "bootB")) == 0);
        assert(back.device_count() == 0);
    }
    {
        const DeviceTable src = seeded_table();
        assert(save_history(path, src, hclock(kW, 1000000, "bootA")));
        DeviceTable jump;
        assert(load_history(path, jump, hclock(kW + 3700, 1100000, "bootA")) == 0);
        assert(jump.device_count() == 0);
        DeviceTable jump_back;
        assert(load_history(path, jump_back, hclock(kW + 100, 1500000, "bootA")) == 0);
        DeviceTable edge;
        assert(load_history(path, edge, hclock(kW + 400, 1100000, "bootA")) == 1);
        DeviceTable over;
        assert(load_history(path, over, hclock(kW + 401, 1100000, "bootA")) == 0);
        DeviceTable mono_back;
        assert(load_history(path, mono_back, hclock(kW + 100, 999999, "bootA")) == 0);
        assert(mono_back.device_count() == 0);
        DeviceTable reboot;
        assert(load_history(path, reboot, hclock(kW + 3700, 5000, "bootB")) == 1);
        assert(sightings_of(reboot, 1) == 3);
    }
    {
        DeviceTable src;
        src.add_history(key_of(1), cls_of(kAirTagSep), {kW - 100});
        assert(save_history(path, src, hclock(kW, 1000000, "")));
        DeviceTable a;
        assert(load_history(path, a, hclock(kW + 3700, 1100000, "")) == 1);
        DeviceTable b;
        assert(load_history(path, b, hclock(kW + 3700, 1100000, "bootA")) == 1);
        assert(save_history(path, src, hclock(kW, 1000000, "bootA")));
        DeviceTable c;
        assert(load_history(path, c, hclock(kW + 3700, 1100000, "")) == 1);
    }
    {
        const std::string body = hdr_a + "D " + addr1 + " 1 2 1 2 " + std::to_string(kW - 90000) + "," +
                                 std::to_string(kW - 86301) + "," + std::to_string(kW - 86300) + "," +
                                 std::to_string(kW - 50) + "," + std::to_string(kW + 500) + "\n";
        write_raw(path, body);
        DeviceTable t;
        assert(load_history(path, t, hclock(kW + 100, 1100000, "bootA")) == 1);
        assert((t.find(key_of(1))->sightings ==
                std::vector<int64_t>{kW - 86300, kW - 50}));
    }
    {
        const std::string good = "D 112233440002 1 2 1 2 " + std::to_string(kW - 100) + "\n";
        const std::string t100 = std::to_string(kW - 100);
        const std::string bad[] = {
            "D zz2233440001 1 2 1 2 " + t100,
            "D 1122334400 1 2 1 2 " + t100,
            "D 11223344000101 1 2 1 2 " + t100,
            "D " + addr1 + " 256 2 1 2 " + t100,
            "D " + addr1 + " 1 7 1 2 " + t100,
            "D " + addr1 + " 1 2 3 2 " + t100,
            "D " + addr1 + " 1 2 1 5 " + t100,
            "D " + addr1 + " 1 2 1 2 abc",
            "D " + addr1 + " 1 2 1 2 " + t100 + ",,",
            "D " + addr1 + " 1 2 1 2",
            "D " + addr1 + " 1 2 1 2 " + t100 + " extra",
            "D " + addr1 + " -1 2 1 2 " + t100,
            "X whatever",
        };
        for (const std::string& b : bad) {
            write_raw(path, hdr_a + b + "\n" + good);
            DeviceTable t;
            assert(load_history(path, t, hclock(kW + 100, 1100000, "bootA")) == 1);
            assert(t.find(key_of(2)) != nullptr);
            assert(t.find(key_of(1)) == nullptr);
        }
    }
    {
        std::string big;
        for (int i = 0; i < 400; ++i) big += (i ? "," : "") + std::to_string(kW - 5000 + i);
        const std::string d = "D " + addr1 + " 1 2 1 2 " + big + "\n";
        assert(d.size() > 4096);
        write_raw(path, hdr_a + d);
        DeviceTable t;
        assert(load_history(path, t, hclock(kW + 100, 1100000, "bootA")) == 0);
        assert(t.device_count() == 0);
        const std::string small = "D " + addr1 + " 1 2 1 2 " + std::to_string(kW - 100) + "\n";
        write_raw(path, "H 1 " + std::string(5000, 'b') + " " + std::to_string(kW) + " 1000000\n" + small);
        assert(load_history(path, t, hclock(kW + 100, 1100000, "bootB")) == 0);
        assert(t.device_count() == 0);
        write_raw(path, "H 1 bootA " + std::to_string(kW) + " 1000000\n" + small);
        assert(load_history(path, t, hclock(kW + 100, 1100000, "bootB")) == 1);
    }
    {
        const std::string small = "D " + addr1 + " 1 2 1 2 " + std::to_string(kW - 100) + "\n";
        write_raw(path, hdr_a + "D " + addr1 + " 1 2 1 2 9999999999999999999\n");
        DeviceTable t;
        assert(load_history(path, t, hclock(kW + 100, 1100000, "bootA")) == 0);
        write_raw(path, hdr_a + "D " + addr1 + " 1 2 1 2 " + std::to_string(kW - 100) + ",9999999999999999999\n");
        assert(load_history(path, t, hclock(kW + 100, 1100000, "bootA")) == 0);
        write_raw(path, "H 1 bootA 9999999999999999999 1000000\n" + small);
        assert(load_history(path, t, hclock(kW + 100, 1100000, "bootA")) == 0);
        write_raw(path, "H 1 bootA " + std::to_string(kW) + " 9999999999999999999\n" + small);
        assert(load_history(path, t, hclock(kW + 100, 1100000, "bootB")) == 0);
        assert(t.device_count() == 0);
    }
    {
        const std::string dup = "D " + addr1 + " 1 2 1 2 " + std::to_string(kW - 100) + "\n";
        write_raw(path, hdr_a + dup + dup);
        DeviceTable t;
        assert(load_history(path, t, hclock(kW + 100, 1100000, "bootA")) == 1);
        assert(t.device_count() == 1);
    }
    {
        std::string list;
        for (int i = 0; i < 100; ++i) list += (i ? "," : "") + std::to_string(kW - 5000 + i);
        write_raw(path, hdr_a + "D " + addr1 + " 1 2 1 2 " + list + "\n");
        DeviceTable t;
        assert(load_history(path, t, hclock(kW + 100, 1100000, "bootA")) == 1);
        const DeviceEntry* e = t.find(key_of(1));
        assert(e->sightings.size() == 96);
        assert(e->sightings.front() == kW - 5000 + 4 && e->sightings.back() == kW - 5000 + 99);
    }
    {
        write_raw(path, hdr_a);
        DeviceTable t;
        assert(load_history(path, t, hclock(kW + 100, 1100000, "bootA")) == 0);
        write_raw(path, hdr_a + "D " + addr1 + " 1 2 1 2 " + std::to_string(kW - 90000) + "\n");
        assert(load_history(path, t, hclock(kW + 100, 1100000, "bootA")) == 0);
        assert(t.device_count() == 0);
    }
    {
        const DeviceTable src = seeded_table();
        assert(save_history(path, src, hclock(kW, 1000000, "bootA")));
        const std::string before = read_raw(path);
        DeviceTable unchanged;
        unchanged.add_history(key_of(9), cls_of(kAirTagSep), {kW - 10});
        assert(load_history(path, unchanged, hclock(kW - 5, 1100000, "bootB")) == 0);
        assert(unchanged.device_count() == 1 && sightings_of(unchanged, 9) == 1);
        assert(!save_history(dir + "/nodir/sub/h.tsv", src, hclock(kW, 1, "bootA")));
        assert(read_raw(path) == before);
        assert(!save_history(path + "/inner.tsv", src, hclock(kW, 1, "bootA")));
        assert(read_raw(path) == before);
    }
    {
        const std::string sub = dir + "/sub";
        const std::string p2 = sub + "/h.tsv";
        const DeviceTable src = seeded_table();
        assert(save_history(p2, src, hclock(kW, 1000000, "bootA")));
        struct stat st;
        assert(::stat(sub.c_str(), &st) == 0 && (st.st_mode & 0777) == 0700);
        DeviceTable dst;
        assert(load_history(p2, dst, hclock(kW + 1, 1001000, "bootA")) == 1);
        std::remove(p2.c_str());
        ::rmdir(sub.c_str());
    }
    {
        const std::string text = [&] {
            DeviceTable src;
            src.add_history(key_of(3), cls_of(kPlain), {kW - 10});
            src.add_history(key_of(4), cls_of(kAirTagSep), {});
            assert(save_history(path, src, hclock(kW, 1000000, "bootA")));
            return read_raw(path);
        }();
        assert(text.rfind("H 1 bootA ", 0) == 0);
        assert(text.find("D 112233440003 ") != std::string::npos);
        assert(text.find("112233440004") == std::string::npos);
    }
    {
        setenv("BRUCE_TRACKER_HISTORY", "/x/y.tsv", 1);
        assert(default_history_path() == "/x/y.tsv");
        unsetenv("BRUCE_TRACKER_HISTORY");
        const char* old_home = std::getenv("HOME");
        const std::string saved_home = old_home != nullptr ? old_home : "";
        setenv("HOME", "/home/u", 1);
        assert(default_history_path() == "/home/u/.bruce/tracker_history.tsv");
        setenv("HOME", "", 1);
        assert(default_history_path().empty());
        unsetenv("HOME");
        assert(default_history_path().empty());
        if (old_home != nullptr) setenv("HOME", saved_home.c_str(), 1);
        const DeviceTable src = seeded_table();
        assert(!save_history("", src, hclock(kW, 1, "bootA")));
        DeviceTable none;
        assert(load_history("", none, hclock(kW, 1, "bootA")) == 0);
        const HistoryClock c = system_history_clock();
        assert(c.wall_s > 0);
    }

    std::remove(path.c_str());
    ::rmdir(dir.c_str());
}

static void test_hunt() {
    HuntFilter h;
    assert(h.read(0).state == HuntState::NoData);
    h.on_report(0, -80);
    h.on_report(2000, -80);
    h.on_report(4000, -60);
    assert(h.read(4000).dbm == -80);
    h.on_report(6000, -60);
    assert(h.read(6000).dbm == -60);
    assert(h.read(6000).peak_dbm == -60 && h.read(6000).best_dbm == -60);
    h.on_report(8000, -90);
    h.on_report(10000, -90);
    assert(h.read(10000).dbm <= -60 && h.read(10000).dbm >= -64);
    assert(h.read(12000).dbm == h.read(10000).dbm - 4);
    assert(h.read(60000).dbm == -90);
    assert(h.read(60000).state == HuntState::NoSignal);
    assert(h.read(10000 + 3100).state == HuntState::Aging);
    assert(h.read(10000 + 6100).state == HuntState::Lost);
    assert(h.read(10000 + 3000).state == HuntState::Live);
    assert(h.read(10000 + 6000).state == HuntState::Aging);
    assert(h.read(10000 + 29999).state == HuntState::Lost);
    assert(h.read(10000 + 30000).state == HuntState::NoSignal);
    assert(h.read(10000 + 20000).dbm == -90);
    assert(h.read(10000 + 20000).dbm < h.read(10000).dbm);
    assert(h.read(9000).dbm == -64 && h.read(9000).dbm == h.read(10000).dbm);
    assert(h.read(9000).state == HuntState::Live && h.read(9000).peak_dbm == h.read(10000).peak_dbm);

    HuntFilter first;
    first.on_report(1000, -50);
    assert(first.read(1000).dbm == -50 && first.read(1000).state == HuntState::Live);
    assert(first.read(1000).interval_ms == 2000);

    HuntFilter peak;
    peak.on_report(0, -50);
    peak.on_report(2000, -50);
    peak.on_report(4000, -90);
    peak.on_report(6000, -90);
    peak.on_report(8000, -90);
    assert(peak.read(8000).peak_dbm > peak.read(8000).dbm);
    assert(peak.read(8000).best_dbm == -50);
    assert(peak.read(30000).peak_dbm == -90);

    HuntFilter g;
    g.on_report(0, 127);
    assert(g.read(0).state == HuntState::NoData);
    g.on_report(0, 21);
    assert(g.read(0).state == HuntState::NoData);
    assert(g.history().empty());

    HuntFilter t;
    for (int i = 0; i < 5; i++) {
        t.on_report(i * 2000, -85);
    }
    t.on_report(10000, -70);
    t.on_report(12000, -70);
    assert(t.read(12000).trend == HuntTrend::Closer);
    assert(t.read(2000).trend == HuntTrend::Flat);

    HuntFilter f;
    for (int i = 0; i < 5; i++) {
        f.on_report(i * 2000, -60);
    }
    f.on_report(10000, -85);
    f.on_report(12000, -85);
    f.on_report(14000, -85);
    assert(f.read(14000).trend == HuntTrend::Farther);
    assert(f.read(14000 + 2000).state != HuntState::NoData);

    HuntFilter quiet;
    for (int i = 0; i < 5; i++) {
        quiet.on_report(i * 2000, -60);
    }
    quiet.on_report(10000, -85);
    quiet.on_report(12000, -85);
    assert(quiet.read(40000).trend == HuntTrend::Flat);

    HuntFilter s;
    for (int i = 0; i < 10; i++) {
        s.on_report(i * 14000ULL, -75);
    }
    assert(s.read(9 * 14000ULL).interval_ms == 8000);

    HuntFilter fast;
    for (int i = 0; i < 5; i++) {
        fast.on_report(i * 500ULL, -75);
    }
    assert(fast.read(2000).interval_ms == 2000);

    HuntFilter pairs;
    for (int i = 0; i <= 10; i++) {
        pairs.on_report(i * 4000ULL, -70);
        pairs.on_report(i * 4000ULL, -70);
    }
    assert(pairs.read(40000).interval_ms == 4000);
    assert(pairs.read(45000).state == HuntState::Live);

    assert(HuntFilter().read(0).bar_pct == 0);
    HuntFilter b;
    b.on_report(0, -30);
    assert(b.read(0).bar_pct == 100);
    HuntFilter m;
    m.on_report(0, -60);
    assert(m.read(0).bar_pct == 50);
    HuntFilter lo;
    lo.on_report(0, -100);
    assert(lo.read(0).bar_pct == 0);

    HuntFilter back;
    back.on_report(5000, -70);
    back.on_report(4000, -70);
    assert(back.read(3000).dbm == -70 && back.read(3000).state == HuntState::Live);

    {
        HuntFilter ord;
        ord.on_report(5000, -70);
        ord.on_report(4000, -70);
        assert(ord.history().size() == 2);
        assert(ord.history().back().first == 5000);
        assert(ord.read(5000).dbm == -70 && ord.read(5000).interval_ms == 2000);
        assert(ord.read(5000).state == HuntState::Live);
    }

    {
        HuntFilter p;
        p.on_report(0, -50);
        p.on_report(2000, -50);
        p.on_report(4000, -90);
        p.on_report(6000, -90);
        p.on_report(8000, -90);
        assert(p.read(11000).peak_dbm == -54);
        assert(p.read(11001).peak_dbm == -54);
        assert(p.read(11999).peak_dbm == -55);
        assert(p.read(12000).peak_dbm == -56);
        assert(p.read(11000).dbm == -64);
    }

    {
        HuntFilter a;
        a.on_report(0, -85);
        a.on_report(2000, -60);
        a.on_report(4000, -60);
        assert(a.read(4000).trend == HuntTrend::Closer);
        assert(a.read(3999).trend == HuntTrend::Flat);

        HuntFilter c5;
        c5.on_report(0, -80);
        c5.on_report(2000, -75);
        c5.on_report(4000, -75);
        assert(c5.read(4000).trend == HuntTrend::Closer);
        HuntFilter c4;
        c4.on_report(0, -79);
        c4.on_report(2000, -75);
        c4.on_report(4000, -75);
        assert(c4.read(4000).trend == HuntTrend::Flat);

        HuntFilter f5;
        f5.on_report(0, -70);
        f5.on_report(2000, -75);
        f5.on_report(4000, -75);
        assert(f5.read(4000).trend == HuntTrend::Farther);
        HuntFilter f4;
        f4.on_report(0, -71);
        f4.on_report(2000, -75);
        f4.on_report(4000, -75);
        assert(f4.read(4000).trend == HuntTrend::Flat);
    }

    {
        HuntFilter edge;
        for (int i = 0; i <= 60; i++) {
            edge.on_report(i * 2000ULL, -70);
        }
        assert(edge.history().front().first == 0);
        edge.on_report(122000, -70);
        assert(edge.history().front().first == 2000);
    }

    {
        HuntFilter top;
        top.on_report(0, 20);
        assert(top.read(0).state == HuntState::Live && top.read(0).dbm == 20);
        assert(top.read(0).best_dbm == 20 && top.read(0).bar_pct == 100);
        HuntFilter over;
        over.on_report(0, 21);
        assert(over.read(0).state == HuntState::NoData);
    }

    HuntFilter old;
    for (int i = 0; i < 80; i++) {
        old.on_report(i * 2000ULL, -70);
    }
    assert(old.history().front().first + 120000 >= old.history().back().first);

    h.reset();
    assert(h.read(0).state == HuntState::NoData && h.history().empty());
}

static void test_mgmt_codec() {
    assert(std::strcmp(kHandleFilePath, "/run/bruce-tracker-monitor") == 0);

    auto p = build_add_monitor_payload();
    assert(p.size() == 1 + 7 * 34 && p[0] == 7);
    assert(p[1] == 0xFF && p[2] == 0 && p[3] == 2 && p[4] == 0x4C && p[5] == 0x00 && p[6] == 0);
    assert(p[1 + 34] == 0x16 && p[1 + 34 + 2] == 2 && p[1 + 34 + 3] == 0xAA && p[1 + 34 + 4] == 0xFE);

    const uint8_t patterns[7][3] = {
        {0xFF, 0x4C, 0x00}, {0x16, 0xAA, 0xFE}, {0x16, 0x5A, 0xFD}, {0x16, 0xED, 0xFE},
        {0x16, 0xEC, 0xFE}, {0x16, 0x33, 0xFE}, {0x16, 0xB2, 0xFC},
    };
    for (size_t i = 0; i < 7; i++) {
        const uint8_t* q = p.data() + 1 + i * 34;
        assert(q[0] == patterns[i][0] && q[1] == 0 && q[2] == 2);
        assert(q[3] == patterns[i][1] && q[4] == patterns[i][2]);
        for (size_t j = 5; j < 34; j++) {
            assert(q[j] == 0);
        }
    }

    const uint8_t ev[] = {0x01,0x00, 0xff,0xee,0xdd,0xcc,0xbb,0xaa, 0x02, 0xc2, 0,0,0,0, 0x04,0x00, 0x03,0x16,0xed,0xfe};
    Report r;
    assert(decode_monitor_event(ev, sizeof ev, 77, r));
    assert(r.addr == (std::array<uint8_t,6>{0xaa,0xbb,0xcc,0xdd,0xee,0xff}) && r.addr_type == 2 && r.rssi == -62 && r.mono_ms == 77 && r.ad.size() == 4);
    assert((r.ad == std::vector<uint8_t>{0x03, 0x16, 0xed, 0xfe}));
    assert(!decode_monitor_event(ev, 15, 0, r));
    uint8_t bad[sizeof ev];
    memcpy(bad, ev, sizeof ev);
    bad[14] = 0x40;
    assert(!decode_monitor_event(bad, sizeof bad, 0, r));
    bad[14] = 0x05;
    assert(!decode_monitor_event(bad, sizeof bad, 0, r));
    bad[14] = 0x00;
    bad[15] = 0x01;
    assert(!decode_monitor_event(bad, sizeof bad, 0, r));

    uint8_t empty[16];
    memcpy(empty, ev, 16);
    empty[9] = 0x7f;
    empty[14] = 0;
    empty[15] = 0;
    Report e;
    e.ad = {1, 2, 3};
    assert(decode_monitor_event(empty, sizeof empty, 5, e));
    assert(e.ad.empty() && e.rssi == 127 && e.mono_ms == 5 && e.addr_type == 2);
    assert(e.addr == (std::array<uint8_t,6>{0xaa,0xbb,0xcc,0xdd,0xee,0xff}));

    std::vector<uint8_t> big(16 + 300);
    memcpy(big.data(), ev, 16);
    big[14] = 300 & 0xff;
    big[15] = 300 >> 8;
    for (size_t i = 0; i < 300; i++) {
        big[16 + i] = static_cast<uint8_t>(i);
    }
    Report b;
    assert(decode_monitor_event(big.data(), big.size(), 9, b));
    assert(b.ad.size() == 255 && b.ad.front() == 0 && b.ad.back() == 254);
    assert(!decode_monitor_event(big.data(), big.size() - 1, 9, b));
}

static void test_view_model() {
    assert(age_text(5000, 5000) == "0s");
    assert(age_text(4000, 5000) == "0s");
    assert(age_text(59999, 0) == "59s");
    assert(age_text(60000, 0) == "1m");
    assert(age_text(3599999, 0) == "59m");
    assert(age_text(3600000, 0) == "1h");
    assert(age_text(7200005, 5) == "2h");

    assert(std::strcmp(tier_text(Tier::None), "") == 0);
    assert(std::strcmp(tier_text(Tier::Low), "LOW") == 0);
    assert(std::strcmp(tier_text(Tier::Medium), "MED") == 0);

    {
        DeviceTable t;
        feed(t, 1, kAirTagSep, 10000, 0, -58);
        feed(t, 1, kAirTagSep, 40000, 30, -61);
        const DeviceEntry* e = t.find(key_of(1));
        assert(row_text(*e, Tier::None, 52000) == "AirTag  separated  -61  for 42s");
        assert(row_text(*e, Tier::Low, 52000) == "! AirTag  separated  -61  for 42s  LOW");
        assert(row_text(*e, Tier::Medium, 2530000) == "! AirTag  separated  -61  for 42m  MED");
        assert(row_text(*e, Tier::None, 9000) == "AirTag  separated  -61  for 0s");
        assert(toast_text(*e) == "Tracker staying with you: AirTag ..00:01");

        feed(t, 2, kTile, 0, 0, -80);
        assert(row_text(*t.find(key_of(2)), Tier::None, 120000) == "Tile  -80  for 2m");

        feed(t, 3, kFindMyNear, 1000, 0, 127);
        assert(row_text(*t.find(key_of(3)), Tier::None, 1000) == "Find My  near owner  for 0s");
    }

    assert(status_text("listening", 2, 73) == "listening  2 trackers  73 devices");
    assert(status_text("listener stopped", 0, 0) == "listener stopped  0 trackers  0 devices");
    assert(status_text("listening", 1, 1) == "listening  1 tracker  1 device");
    assert(status_text("listening", 1, 2) == "listening  1 tracker  2 devices");
    assert(status_text("listening", 2, 1) == "listening  2 trackers  1 device");

    {
        DeviceTable t;
        feed(t, 1, kAirTagSep, 0, 0);
        const DeviceEntry* e = t.find(key_of(1));
        TierAlerts a;
        assert(!a.rose(*e, Tier::None));
        assert(a.rose(*e, Tier::Low));
        assert(!a.rose(*e, Tier::Low));
        assert(a.rose(*e, Tier::Medium));
        assert(!a.rose(*e, Tier::Medium));
        assert(!a.rose(*e, Tier::Low));
        assert(a.rose(*e, Tier::Medium));
        assert(!a.rose(*e, Tier::None));
        assert(a.rose(*e, Tier::Low));

        feed(t, 2, kAirTagSep, 0, 0);
        assert(a.rose(*t.find(key_of(2)), Tier::Medium));
        assert(!a.rose(*t.find(key_of(2)), Tier::Medium));
        assert(!a.rose(*t.find(key_of(1)), Tier::Low));
    }
    {
        DeviceTable t;
        t.add_history(key_of(5), cls_of(kAirTagSep), {1000, 2000, 3000});
        const DeviceEntry* e = t.find(key_of(5));
        assert(e->reports == 0 && follow_tier(*e, 3000) == Tier::Medium);
        TierAlerts a;
        assert(!a.rose(*e, follow_tier(*e, 3000)));
        assert(!a.rose(*e, follow_tier(*e, 3000)));
        feed(t, 5, kAirTagSep, 50000, 3100);
        e = t.find(key_of(5));
        assert(e->reports == 1 && follow_tier(*e, 3100) == Tier::Medium);
        assert(a.rose(*e, follow_tier(*e, 3100)));
        assert(!a.rose(*e, follow_tier(*e, 3100)));
    }

    assert(first_visible_row(2, 0, 4, 3) == 0);
    assert(first_visible_row(0, 5, 4, 3) == 0);
    assert(first_visible_row(5, 0, 4, 10) == 2);
    assert(first_visible_row(3, 0, 4, 10) == 0);
    assert(first_visible_row(1, 2, 4, 10) == 1);
    assert(first_visible_row(9, 0, 4, 10) == 6);
    assert(first_visible_row(8, 8, 4, 10) == 6);
    assert(first_visible_row(0, 0, 4, 0) == 0);

    {
        const DeviceKey k1 = key_of(1);
        const DeviceKey k2 = key_of(2);
        const DeviceKey k3 = key_of(3);
        assert(follow_selection({k2, k1, k3}, k1, true, 0) == 1);
        assert(follow_selection({k1, k3, k2}, k1, true, 1) == 0);
        assert(follow_selection({k1, k3, k2}, key_of(4), true, 2) == 2);
        assert(follow_selection({k1, k3, k2}, key_of(4), true, 5) == 2);
        assert(follow_selection({}, k1, true, 3) == 0);
        assert(follow_selection({k1, k3}, k3, false, 0) == 0);
    }

    {
        DeviceTable t;
        feed(t, 1, kAirTagSep, 0, 0, -50);
        feed(t, 2, kAirTagSep, 0, 0, -70);
        t.add_history(key_of(3), cls_of(kAirTagSep), {1000, 2000, 3000});
        const DeviceEntry* a = t.find(key_of(1));
        const DeviceEntry* b = t.find(key_of(2));
        const DeviceEntry* h = t.find(key_of(3));
        TierAlerts al;
        const std::vector<TierRow> both{{a, Tier::Medium}, {b, Tier::Medium}};
        assert(al.next_rise(both) == a);
        assert(al.next_rise(both) == b);
        assert(al.next_rise(both) == nullptr);
        assert(al.next_rise(both) == nullptr);
        assert(al.next_rise({{a, Tier::None}, {b, Tier::Low}}) == nullptr);
        const std::vector<TierRow> again{{a, Tier::Low}, {b, Tier::Medium}};
        assert(al.next_rise(again) == a);
        assert(al.next_rise(again) == b);
        assert(al.next_rise(again) == nullptr);
        assert(al.next_rise({{h, Tier::Medium}}) == nullptr);
        assert(al.next_rise({{h, Tier::Medium}, {a, Tier::Medium}}) == a);
        assert(al.next_rise({{h, Tier::Medium}, {a, Tier::Medium}}) == nullptr);
    }

    {
        DeviceTable t;
        t.add_history(key_of(5), cls_of(kAirTagSep), {kW - 3600, kW - 1800, kW - 100});
        assert(t.tracker_rows(50000).size() == 1);
        assert(live_tracker_rows(t, 50000).empty());
        feed(t, 5, kAirTagSep, 50000, kW);
        const std::vector<const DeviceEntry*> live = live_tracker_rows(t, 60000);
        assert(live.size() == 1 && live[0]->key == key_of(5));
        t.add_history(key_of(6), cls_of(kAirTagSep), {kW - 100});
        feed(t, 2, kTile, 1000, kW);
        assert(t.tracker_rows(60000).size() == 3);
        assert(live_tracker_rows(t, 60000).size() == 2);
    }

    {
        char tmpl[] = "/tmp/trkvm.XXXXXX";
        char* made = mkdtemp(tmpl);
        assert(made != nullptr);
        const std::string dir = made;
        const std::string path = dir + "/h.tsv";
        HistoryLoad r = HistoryLoad::Loaded;
        DeviceTable t;
        assert(load_history(path, t, hclock(kW, 1000, "bootA"), r) == 0 && r == HistoryLoad::Absent);
        r = HistoryLoad::Loaded;
        assert(load_history("", t, hclock(kW, 1000, "bootA"), r) == 0 && r == HistoryLoad::Absent);

        assert(save_history(path, seeded_table(), hclock(kW, 1000000, "bootA")));
        assert(load_history(path, t, hclock(kW + 100, 1100000, "bootA"), r) == 1 && r == HistoryLoad::Loaded);
        DeviceTable t2;
        assert(load_history(path, t2, hclock(kMinValidWallS - 1, 1000, "bootB"), r) == 0 &&
               r == HistoryLoad::Refused);
        assert(load_history(path, t2, hclock(kW - 10, 1000, "bootB"), r) == 0 && r == HistoryLoad::Refused);
        assert(t2.device_count() == 0);
        write_raw(path, "garbage\n");
        assert(load_history(path, t2, hclock(kW, 1000, "bootB"), r) == 0 && r == HistoryLoad::Refused);
        write_raw(path, "");
        assert(load_history(path, t2, hclock(kW, 1000, "bootB"), r) == 0 && r == HistoryLoad::Refused);
        write_raw(path, "H 1 bootA " + std::to_string(kW) + " 1000000\n");
        assert(load_history(path, t2, hclock(kW + 100, 1100000, "bootA"), r) == 0 && r == HistoryLoad::Loaded);
        std::remove(path.c_str());
        ::rmdir(dir.c_str());
    }

    {
        assert(history_wall_valid(kMinValidWallS));
        assert(!history_wall_valid(kMinValidWallS - 1));
        assert(!history_wall_valid(0));
        assert(rejected_history_path("/a/h.tsv") == "/a/h.tsv.rejected");

        for (HistoryLoad load : {HistoryLoad::Absent, HistoryLoad::Loaded}) {
            HistorySaveGate g(load);
            assert(!g.needs_set_aside());
            assert(g.may_save(kW));
            assert(!g.may_save(kMinValidWallS - 1));
        }
        HistorySaveGate refused(HistoryLoad::Refused);
        assert(refused.needs_set_aside());
        assert(!refused.may_save(kW));
        refused.set_aside_result(true);
        assert(!refused.needs_set_aside());
        assert(refused.may_save(kW));
        assert(!refused.may_save(kMinValidWallS - 1));

        HistorySaveGate failed(HistoryLoad::Refused);
        failed.set_aside_result(false);
        assert(!failed.needs_set_aside());
        assert(!failed.may_save(kW));
    }
}

static DeviceEntry pin_entry(uint16_t id, uint64_t first_ms, int rssi) {
    DeviceEntry e;
    e.key = key_of(id);
    e.first_mono_ms = first_ms;
    e.last_rssi = rssi;
    return e;
}

static std::vector<DeviceKey> keys_in(const std::vector<TierRow>& rows) {
    std::vector<DeviceKey> out;
    for (const TierRow& r : rows) out.push_back(r.entry->key);
    return out;
}

static void test_row_pin() {
    DeviceEntry a = pin_entry(1, 3000, -40);
    DeviceEntry b = pin_entry(2, 1000, -80);
    DeviceEntry c = pin_entry(3, 2000, -60);
    DeviceEntry d = pin_entry(4, 5000, -50);
    DeviceEntry e = pin_entry(5, 2000, -70);
    const std::vector<TierRow> rows = {
        {&a, Tier::None}, {&b, Tier::Low}, {&c, Tier::None}, {&d, Tier::Medium}, {&e, Tier::None}};
    const std::vector<DeviceKey> steady = {d.key, b.key, c.key, e.key, a.key};
    assert(keys_in(steady_rows(rows)) == steady);
    assert(keys_in(steady_rows({rows[4], rows[2], rows[0], rows[3], rows[1]})) == steady);

    a.last_rssi = -90;
    b.last_rssi = -30;
    c.last_rssi = 127;
    e.last_rssi = -20;
    assert(keys_in(steady_rows(rows)) == steady);
    assert(keys_in(steady_rows({rows[1], rows[0], rows[3], rows[4], rows[2]})) == steady);

    const std::vector<TierRow> st = steady_rows(rows);
    assert(keys_in(pinned_rows(st, RowPin{})) == steady);

    const RowPin pa = toggle_pin(RowPin{}, a.key);
    assert(pa.set && pa.key == a.key);
    assert(is_pinned(pa, a.key) && !is_pinned(pa, b.key) && !is_pinned(RowPin{a.key, false}, a.key));
    assert(keys_in(pinned_rows(st, RowPin{a.key, false})) == steady);
    assert(keys_in(pinned_rows(st, pa)) == (std::vector<DeviceKey>{a.key, d.key, b.key, c.key, e.key}));
    assert(pinned_rows(st, pa)[0].tier == Tier::None);

    const RowPin off = toggle_pin(pa, a.key);
    assert(!off.set);
    assert(keys_in(pinned_rows(st, off)) == steady);

    const RowPin pc = toggle_pin(pa, c.key);
    assert(pc.set && pc.key == c.key);
    assert(keys_in(pinned_rows(st, pc)) == (std::vector<DeviceKey>{c.key, d.key, b.key, e.key, a.key}));
    assert(keys_in(pinned_rows(st, toggle_pin(RowPin{}, d.key))) == steady);

    assert(live_pin(pa, st).set && live_pin(pa, st).key == a.key);
    const std::vector<TierRow> without_a = {st[0], st[1], st[2], st[3]};
    assert(!live_pin(pa, without_a).set);
    assert(!live_pin(RowPin{}, st).set);
    assert(keys_in(pinned_rows(without_a, pa)) == (std::vector<DeviceKey>{d.key, b.key, c.key, e.key}));

    assert(steady_rows({}).empty());
    assert(pinned_rows({}, pa).empty());
    assert(!live_pin(pa, {}).set);

    const std::vector<TierRow> one = {{&b, Tier::Low}};
    assert(keys_in(steady_rows(one)) == std::vector<DeviceKey>{b.key});
    const RowPin pb = toggle_pin(RowPin{}, b.key);
    assert(keys_in(pinned_rows(one, pb)) == std::vector<DeviceKey>{b.key});
    assert(keys_in(pinned_rows(one, pa)) == std::vector<DeviceKey>{b.key});
    assert(live_pin(pb, one).set && !live_pin(pa, one).set);

    assert(pinned_text("! AirTag  -60  for 2m  LOW") == "* ! AirTag  -60  for 2m  LOW");
    assert(pinned_text(row_text(b, Tier::Low, 61000)).rfind("* ! ", 0) == 0);
    assert(pinned_text(row_text(a, Tier::None, 61000)).rfind("* ", 0) == 0);

    KeyQuietGate tap;
    assert(tap.accept(0));
    assert(!tap.accept(100));
    assert(tap.accept(701));

    KeyQuietGate bounce;
    assert(bounce.accept(5000));
    assert(!bounce.accept(5040));
    assert(!bounce.accept(5150));

    KeyQuietGate hold;
    int hold_accepts = hold.accept(0) ? 1 : 0;
    for (uint64_t t = 400; t <= 1500; t += 100) {
        hold_accepts += hold.accept(t) ? 1 : 0;
    }
    assert(hold_accepts == 1);
    assert(!hold.accept(2100));
    assert(hold.accept(2701));

    KeyQuietGate back;
    assert(back.accept(10000));
    assert(!back.accept(9950));
    assert(!back.accept(9000));
    assert(back.accept(9601));
}

static HuntReading reading(HuntState state, int dbm = 0) {
    HuntReading r;
    r.state = state;
    r.dbm = dbm;
    return r;
}

static void test_hunt_view() {
    assert(std::strcmp(hunt_state_text(HuntState::Live, false), "live") == 0);
    assert(std::strcmp(hunt_state_text(HuntState::Aging, false), "aging") == 0);
    assert(std::strcmp(hunt_state_text(HuntState::Lost, false), "lost") == 0);
    assert(std::strcmp(hunt_state_text(HuntState::NoSignal, false), "no signal") == 0);
    assert(std::strcmp(hunt_state_text(HuntState::NoData, false), "waiting") == 0);
    for (HuntState s : {HuntState::NoData, HuntState::Live, HuntState::Aging, HuntState::Lost,
                        HuntState::NoSignal}) {
        assert(std::strcmp(hunt_state_text(s, true), "listener stopped") == 0);
    }

    assert(hunt_number_text(reading(HuntState::Live, -62)) == "-62 dBm");
    assert(hunt_number_text(reading(HuntState::Aging, -5)) == "-5 dBm");
    assert(hunt_number_text(reading(HuntState::Lost, -70)) == "-70 dBm");
    assert(hunt_number_text(reading(HuntState::NoSignal, -71)) == "-71 dBm");
    assert(hunt_number_text(reading(HuntState::NoData, -62)) == "...");

    {
        HuntReading r = reading(HuntState::Live, -62);
        r.peak_dbm = -55;
        assert(hunt_peak_text(r) == "peak -55");
        r.state = HuntState::Lost;
        assert(hunt_peak_text(r) == "peak -55");
        r.state = HuntState::NoData;
        assert(hunt_peak_text(r) == "peak");
    }

    assert(std::strcmp(hunt_trend_text(HuntTrend::Closer), "closer") == 0);
    assert(std::strcmp(hunt_trend_text(HuntTrend::Farther), "farther") == 0);
    assert(std::strcmp(hunt_trend_text(HuntTrend::Flat), "") == 0);

    assert(!hunt_reading_dimmed(HuntState::NoData));
    assert(!hunt_reading_dimmed(HuntState::Live));
    assert(!hunt_reading_dimmed(HuntState::Aging));
    assert(hunt_reading_dimmed(HuntState::Lost));
    assert(hunt_reading_dimmed(HuntState::NoSignal));

    {
        HuntReading r = reading(HuntState::Live, -60);
        r.bar_pct = 50;
        assert(hunt_bar_fill_px(r, 240) == 120);
        r.bar_pct = 37;
        assert(hunt_bar_fill_px(r, 240) == 88);
        r.bar_pct = 100;
        assert(hunt_bar_fill_px(r, 240) == 240);
        r.bar_pct = 0;
        assert(hunt_bar_fill_px(r, 240) == 0);
        r.bar_pct = 50;
        assert(hunt_bar_fill_px(r, 0) == 0);
        r.state = HuntState::Lost;
        assert(hunt_bar_fill_px(r, 240) == 120);
        r.state = HuntState::NoSignal;
        assert(hunt_bar_fill_px(r, 240) == 120);
        r.state = HuntState::NoData;
        assert(hunt_bar_fill_px(r, 240) == 0);
    }

    {
        HuntReading r = reading(HuntState::Live, -60);
        r.best_dbm = -60;
        assert(hunt_peak_mark_px(r, 240) == 120);
        r.best_dbm = -55;
        assert(hunt_peak_mark_px(r, 240) == 139);
        r.best_dbm = -30;
        assert(hunt_peak_mark_px(r, 240) == 239);
        r.best_dbm = 0;
        assert(hunt_peak_mark_px(r, 240) == 239);
        r.best_dbm = -90;
        assert(hunt_peak_mark_px(r, 240) == 0);
        r.best_dbm = -100;
        assert(hunt_peak_mark_px(r, 240) == 0);
        r.best_dbm = -60;
        assert(hunt_peak_mark_px(r, 0) == -1);
        r.state = HuntState::Lost;
        assert(hunt_peak_mark_px(r, 240) == 120);
        r.state = HuntState::NoData;
        assert(hunt_peak_mark_px(r, 240) == -1);
    }

    {
        DeviceTable t;
        feed(t, 1, kAirTagSep, 10000, 0, -58);
        assert(hunt_title_text(*t.find(key_of(1))) == "Hunt  AirTag ..00:01");
        feed(t, 2, kTile, 0, 0, -80);
        assert(hunt_title_text(*t.find(key_of(2))) == "Hunt  Tile ..00:02");
    }

    {
        assert(kHuntRingSize == 360);
        HuntRing ring;
        assert(ring.size() == 0);
        assert(hunt_plot_points(ring, 240, 45).empty());

        ring.push(reading(HuntState::Live, -60));
        assert(ring.size() == 1);
        std::vector<HuntPlotPoint> p = hunt_plot_points(ring, 240, 45);
        assert(p.size() == 1);
        assert(p[0].x == 239 && p[0].y == 22 && !p[0].joined);

        ring.push(reading(HuntState::Aging, -30));
        ring.push(reading(HuntState::Lost, -40));
        ring.push(reading(HuntState::NoSignal, -40));
        ring.push(reading(HuntState::NoData, 0));
        ring.push(reading(HuntState::Live, -90));
        assert(ring.size() == 6);
        p = hunt_plot_points(ring, 240, 45);
        assert(p.size() == 3);
        assert(p[0].x == 235 && p[0].y == 22 && !p[0].joined);
        assert(p[1].x == 236 && p[1].y == 0 && p[1].joined);
        assert(p[2].x == 239 && p[2].y == 44 && !p[2].joined);

        ring.push(reading(HuntState::Live, -100));
        ring.push(reading(HuntState::Live, 10));
        p = hunt_plot_points(ring, 240, 45);
        assert(p.size() == 5);
        assert(p[3].y == 44 && p[3].joined && p[4].y == 0 && p[4].joined && p[4].x == 239);

        assert(hunt_plot_points(ring, 0, 45).empty());
        assert(hunt_plot_points(ring, 240, 0).empty());

        ring.clear();
        assert(ring.size() == 0);
        assert(hunt_plot_points(ring, 240, 45).empty());

        for (size_t i = 0; i < kHuntRingSize; ++i) {
            ring.push(reading(HuntState::Live, -90));
        }
        for (size_t i = 0; i < 40; ++i) {
            ring.push(reading(HuntState::Live, -30));
        }
        assert(ring.size() == kHuntRingSize);
        p = hunt_plot_points(ring, 240, 45);
        assert(p.size() == kHuntRingSize);
        assert(p.front().x == 0 && !p.front().joined);
        assert(p.back().x == 239 && p.back().joined);
        assert(p[319].y == 44 && p[320].y == 0 && p[320].joined);

        ring.clear();
        ring.push(reading(HuntState::Lost, -50));
        for (size_t i = 0; i < kHuntRingSize; ++i) {
            ring.push(reading(HuntState::Live, -60));
        }
        assert(ring.size() == kHuntRingSize);
        p = hunt_plot_points(ring, 240, 45);
        assert(p.size() == kHuntRingSize && !p.front().joined && p.front().x == 0);

        ring.push(reading(HuntState::NoSignal, -60));
        p = hunt_plot_points(ring, 240, 45);
        assert(p.size() == kHuntRingSize - 1 && p.back().x < 239);
    }

    for (int dbm : {-100, -90, -75, -60, -45, -31, -30, -20}) {
        HuntFilter f;
        f.on_report(10000, dbm);
        f.on_report(11000, dbm);
        f.on_report(12000, dbm);
        const HuntReading r = f.read(12500);
        assert(r.state == HuntState::Live && r.dbm == dbm && r.best_dbm == r.dbm);
        assert(r.bar_pct == hunt_bar_pct(dbm));
        for (int width : {240, 100, 37}) {
            const int fill = hunt_bar_fill_px(r, width);
            assert(hunt_peak_mark_px(r, width) == (fill < width ? fill : width - 1));
        }
    }
    {
        HuntFilter f;
        f.on_report(10000, -30);
        f.on_report(11000, -30);
        f.on_report(12000, -30);
        const HuntReading r = f.read(12500);
        assert(hunt_bar_fill_px(r, 240) == 240 && hunt_peak_mark_px(r, 240) == 239);
        HuntFilter g;
        g.on_report(10000, -90);
        g.on_report(11000, -90);
        g.on_report(12000, -90);
        const HuntReading s = g.read(12500);
        assert(hunt_bar_fill_px(s, 240) == 0 && hunt_peak_mark_px(s, 240) == 0);
    }
}

static void test_wall_step() {
    const Classification tag = cls_of(kAirTagSep);
    {
        DeviceTable t;
        WallStepWatch w;
        apply_report(t, w, mk(1, 0, -60), tag, kW);
        apply_report(t, w, mk(1, 480000, -60), tag, kW + 480 + 1200);
        apply_report(t, w, mk(1, 960000, -60), tag, kW + 960 + 1200);
        const DeviceEntry* e = t.find(key_of(1));
        assert(e->tier != Tier::Medium && follow_tier(*e, kW + 2160) != Tier::Medium);
    }
    {
        DeviceTable t;
        WallStepWatch w;
        const bool s0 = apply_report(t, w, mk(1, 0, -60), tag, kW);
        const bool s1 = apply_report(t, w, mk(1, 60000, -60), tag, kW + 1260);
        const bool s2 = apply_report(t, w, mk(1, 960000, -60), tag, kW + 2160);
        const DeviceEntry* e = t.find(key_of(1));
        assert(e->tier != Tier::Medium && follow_tier(*e, kW + 2160) != Tier::Medium);
        assert(!s0 && s1 && !s2);
        assert((e->sightings == std::vector<int64_t>{kW + 1260, kW + 2160}));
    }
    {
        DeviceTable t;
        WallStepWatch w;
        apply_report(t, w, mk(1, 0, -60), tag, kW + 3600);
        apply_report(t, w, mk(1, 60000, -60), tag, kW + 60);
        const DeviceEntry* e = t.find(key_of(1));
        for (int64_t v : e->sightings) assert(v <= kW + 60);
        assert((e->sightings == std::vector<int64_t>{kW + 60}));
    }
    {
        WallStepWatch w;
        assert(!w.stepped(kW, 0));
        assert(!w.stepped(kW + 400, 100000));
        assert(!w.stepped(kW + 100, 100000));
        assert(w.stepped(kW + 401, 100000));
        assert(!w.stepped(kW + 402, 101000));
        assert(w.stepped(kW + 101, 101000));
    }
    {
        DeviceTable t;
        WallStepWatch w;
        for (uint64_t k = 0; k < 5; ++k) {
            apply_report(t, w, mk(1, k * 150000, -60), tag, kW + static_cast<int64_t>(k * 150));
        }
        assert(t.find(key_of(1))->tier == Tier::Low);
        assert(apply_report(t, w, mk(1, 700000, -60), tag, kW + 700 + 3600));
        assert(t.find(key_of(1))->tier == Tier::Low);
        assert(t.find(key_of(1))->run_start_mono_ms == 0);
    }
    {
        DeviceTable t;
        WallStepWatch w;
        t.add_history(key_of(5), tag, {kW - 3600, kW - 1800});
        apply_report(t, w, mk(3, 0, -60), tag, kW);
        apply_report(t, w, mk(3, 900000, -60), tag, kW + 900);
        apply_report(t, w, mk(3, 1800000, -60), tag, kW + 1800);
        apply_report(t, w, mk(2, 1800500, -60), cls_of(kTile), kW + 1800);
        assert(t.find(key_of(3))->tier == Tier::Medium);
        assert(apply_report(t, w, mk(4, 1801000, -60), tag, kW + 1801 + 3600));
        assert(t.find(key_of(5)) == nullptr);
        assert(t.find(key_of(3)) != nullptr && t.find(key_of(3))->sightings.empty());
        assert(t.find(key_of(3))->tier != Tier::Medium);
        assert(t.find(key_of(2)) != nullptr && t.find(key_of(2))->reports == 1);
        assert((t.find(key_of(4))->sightings == std::vector<int64_t>{kW + 5401}));
    }
}

static void test_low_decay() {
    DeviceTable t;
    make_low(t, 1, 1000000, -60);
    for (uint64_t k = 0; k < 5; ++k) feed(t, 7, kThirdPartySep, 1000000 + k * 150000, 0, -50);
    const DeviceEntry* tag = t.find(key_of(1));
    const DeviceEntry* third = t.find(key_of(7));
    const uint64_t last = 1600000;
    assert(tag->last_mono_ms == last && third->last_mono_ms == last);
    assert(tag->tier == Tier::Low && third->tier == Tier::Low);
    assert(follow_tier(*tag, 0) == Tier::Low && follow_tier(*third, 0) == Tier::Low);

    assert(follow_tier(*tag, 0, last + 660000) == Tier::None);
    assert(follow_tier(*tag, 0, last + 600000) == Tier::Low);
    assert(follow_tier(*tag, 0, last + 300000) == Tier::Low);
    assert(follow_tier(*tag, 0, last) == Tier::Low);
    assert(follow_tier(*third, 0, last + 240000) == Tier::None);
    assert(follow_tier(*third, 0, last + 180000) == Tier::Low);
    assert(follow_tier(*third, 0, last + 120000) == Tier::Low);

    assert(t.tracker_rows(last + 660000, 0).empty());
    assert(t.tracker_rows(last + 660000).empty());
    assert(live_tracker_rows(t, last + 660000, 0).empty());
    for (const std::vector<const DeviceEntry*>& rows :
         {t.tracker_rows(last + 240000, 0), t.tracker_rows(last + 240000), live_tracker_rows(t, last + 240000, 0)}) {
        assert(rows.size() == 1 && rows[0] == tag);
    }
    const std::vector<const DeviceEntry*> both = t.tracker_rows(last + 60000, 0);
    assert(both.size() == 2 && both[0] == third && both[1] == tag);

    feed(t, 9, kAirPodsSep, last + 239000, 0, -20);
    const std::vector<const DeviceEntry*> sorted = t.tracker_rows(last + 240000, 0);
    assert(sorted.size() == 2 && sorted[0] == tag && sorted[1]->key == key_of(9));
    const std::vector<const DeviceEntry*> faded = t.tracker_rows(last + 700000, 0);
    assert(faded.empty());

    const DeviceTable m = seeded_table();
    const DeviceEntry* med = m.find(key_of(1));
    assert(follow_tier(*med, kW, 1000000000) == Tier::Medium);
    assert(follow_tier(*med, kW + 86400 - 3600 + 1, 1000000000) != Tier::Medium);
    assert(m.tracker_rows(1000000000, kW).size() == 1);
}

static void test_history_refusals() {
    char tmpl[] = "/tmp/trkhold.XXXXXX";
    char* made = mkdtemp(tmpl);
    assert(made != nullptr);
    const std::string dir = made;
    const std::string path = dir + "/h.tsv";
    const std::string small = "D 112233440001 1 2 1 2 " + std::to_string(kW - 100) + "\n";

    {
        HistoryLoadInfo info;
        DeviceTable t;
        assert(load_history(path, t, hclock(kW, 1000, "bootA"), info) == 0);
        assert(info.result == HistoryLoad::Absent && info.refusal == HistoryRefusal::None);

        assert(save_history(path, seeded_table(), hclock(kW, 1000000, "bootA")));
        assert(load_history(path, t, hclock(kW + 100, 1100000, "bootA"), info) == 1);
        assert(info.result == HistoryLoad::Loaded && info.refusal == HistoryRefusal::None);

        const HistoryClock clocks[] = {hclock(kMinValidWallS - 1, 1000, "bootB"), hclock(kW - 10, 1000, "bootB"),
                                       hclock(kW - 10, 1100000, "bootA")};
        for (const HistoryClock& c : clocks) {
            DeviceTable c2;
            info = HistoryLoadInfo{};
            assert(load_history(path, c2, c, info) == 0 && c2.device_count() == 0);
            assert(info.result == HistoryLoad::Refused && info.refusal == HistoryRefusal::Clock);
            assert(info.header_wall_s == kW);
            HistoryLoad legacy = HistoryLoad::Absent;
            assert(load_history(path, c2, c, legacy) == 0 && legacy == HistoryLoad::Refused);
        }

        const std::string structural[] = {
            "garbage\n" + small,
            "",
            "H 2 bootA " + std::to_string(kW) + " 1000000\n" + small,
            "H 1 " + std::string(5000, 'b') + " " + std::to_string(kW) + " 1000000\n" + small,
            "H 1 bootA 9999999999999999999 1000000\n" + small,
            "H 1 bootA " + std::to_string(kW) + " 9999999999999999999\n" + small,
            "H 1 bootA " + std::to_string(kW) + "\n" + small,
        };
        for (const std::string& body : structural) {
            write_raw(path, body);
            DeviceTable s2;
            info = HistoryLoadInfo{};
            assert(load_history(path, s2, hclock(kW + 100, 1100000, "bootB"), info) == 0);
            assert(info.result == HistoryLoad::Refused && info.refusal == HistoryRefusal::Structural);
        }

        assert(save_history(path, seeded_table(), hclock(kW, 1000000, "bootA")));
        const HistoryClock same_boot[] = {hclock(kW + 3700, 1100000, "bootA"), hclock(kW + 100, 999999, "bootA")};
        for (const HistoryClock& c : same_boot) {
            DeviceTable s3;
            info = HistoryLoadInfo{};
            assert(load_history(path, s3, c, info) == 0 && s3.device_count() == 0);
            assert(info.result == HistoryLoad::Refused && info.refusal == HistoryRefusal::Structural);
        }
    }

    {
        HistoryLoadInfo clock;
        clock.result = HistoryLoad::Refused;
        clock.refusal = HistoryRefusal::Clock;
        clock.header_wall_s = kW;
        HistorySaveGate g(clock);
        assert(g.held() && !g.needs_set_aside());
        assert(!g.may_save(kW + 10));
        assert(!g.retry_due(kW - 1, false));
        assert(g.retry_due(kW, false) && g.retry_due(kW + 50, false));
        assert(g.retry_due(kW - 1000, true));
        assert(!g.retry_due(kMinValidWallS - 1, true) && !g.retry_due(kMinValidWallS - 1, false));

        g.on_load(clock);
        assert(g.held() && !g.may_save(kW + 10));
        HistoryLoadInfo loaded;
        loaded.result = HistoryLoad::Loaded;
        g.on_load(loaded);
        assert(!g.held() && !g.needs_set_aside() && g.may_save(kW + 10));
        assert(!g.retry_due(kW + 10, true));

        HistorySaveGate h(clock);
        HistoryLoadInfo structural;
        structural.result = HistoryLoad::Refused;
        structural.refusal = HistoryRefusal::Structural;
        h.on_load(structural);
        assert(!h.held() && h.needs_set_aside() && !h.may_save(kW + 10));
        h.set_aside_result(true);
        assert(h.may_save(kW + 10));

        HistorySaveGate s(structural);
        assert(!s.held() && s.needs_set_aside() && !s.retry_due(kW + 10, true));
        HistoryLoadInfo absent;
        HistorySaveGate a(absent);
        assert(!a.held() && !a.needs_set_aside() && a.may_save(kW));
        HistorySaveGate legacy(HistoryLoad::Refused);
        assert(!legacy.held() && legacy.needs_set_aside());
    }

    {
        DeviceTable src;
        src.add_history(key_of(1), cls_of(kAirTagSep), {kW - 7200, kW - 3600, kW - 1000});
        src.add_history(key_of(2), cls_of(kAirTagSep), {kW - 5000});
        src.add_history(key_of(5), cls_of(kAirTagSep), {kW - 100});
        assert(save_history(path, src, hclock(kW, 1000000, "bootA")));

        DeviceTable live;
        feed(live, 1, kAirTagSep, 5000, kW - 600);
        feed(live, 4, kAirTagSep, 6000, kW - 600);
        feed(live, 5, kAirPodsSep, 7000, kW - 600);
        HistoryLoadInfo info;
        assert(load_history(path, live, hclock(kW - 600, 8000, "bootB"), info) == 0);
        HistorySaveGate g(info);
        assert(g.held() && !g.retry_due(kW - 500, false));
        assert((live.find(key_of(1))->sightings == std::vector<int64_t>{kW - 600}));
        assert(live.device_count() == 3);

        assert(g.retry_due(kW + 100, false));
        assert(load_history(path, live, hclock(kW + 100, 708000, "bootB"), info) == 1);
        g.on_load(info);
        assert(!g.held() && g.may_save(kW + 100));
        const DeviceEntry* e1 = live.find(key_of(1));
        assert((e1->sightings == std::vector<int64_t>{kW - 7200, kW - 3600, kW - 600}));
        assert(e1->reports == 1 && e1->last_mono_ms == 5000);
        assert(follow_tier(*e1, kW + 100) == Tier::Medium);
        assert((live.find(key_of(2))->sightings == std::vector<int64_t>{kW - 5000}));
        assert(live.find(key_of(2))->reports == 0);
        assert((live.find(key_of(4))->sightings == std::vector<int64_t>{kW - 600}));
        const DeviceEntry* e5 = live.find(key_of(5));
        assert(e5->reports == 1 && e5->cls.apple_kind == AppleKind::AirPods);
        assert((e5->sightings == std::vector<int64_t>{kW - 100}));
    }

    {
        std::vector<int64_t> file_s;
        for (int64_t i = 0; i < 96; ++i) file_s.push_back(kW - 86000 + i * 800);
        DeviceTable src;
        src.add_history(key_of(1), cls_of(kAirTagSep), file_s);
        assert(save_history(path, src, hclock(kW, 1000000, "bootA")));
        DeviceTable live;
        std::vector<int64_t> live_s;
        for (int64_t k = 0; k < 10; ++k) {
            feed(live, 1, kAirTagSep, static_cast<uint64_t>(k) * 900000, kW - 9000 + k * 900);
            live_s.push_back(kW - 9000 + k * 900);
        }
        assert(live.find(key_of(1))->sightings == live_s);
        HistoryLoadInfo info;
        load_history(path, live, hclock(kW + 100, 9000000, "bootB"), info);
        assert(info.result == HistoryLoad::Loaded);
        const std::vector<int64_t>& got = live.find(key_of(1))->sightings;
        assert(got.size() == kMaxHistorySightings);
        assert(std::is_sorted(got.begin(), got.end()));
        for (int64_t v : live_s) assert(std::find(got.begin(), got.end(), v) != got.end());
        assert(got.front() == kW - 86000 + 10 * 800);
    }

    {
        assert(set_aside_succeeded(0, 0));
        assert(set_aside_succeeded(0, EACCES));
        assert(set_aside_succeeded(-1, ENOENT));
        assert(!set_aside_succeeded(-1, EACCES));
        assert(!set_aside_succeeded(-1, EXDEV));
        const std::string missing = dir + "/missing.tsv";
        errno = 0;
        const int rc = std::rename(missing.c_str(), rejected_history_path(missing).c_str());
        const int err = errno;
        assert(rc != 0 && err == ENOENT && set_aside_succeeded(rc, err));
    }

    std::remove(path.c_str());
    ::rmdir(dir.c_str());
}

static void test_listener_exit_text() {
    const std::string adapter = "tracker listener: no adapter";
    assert(listener_exit_text(adapter, "Traceback", 3) == adapter);
    assert(listener_exit_text("tracker listener: no adapter", "", 0) == "tracker listener: no adapter");
    assert(listener_exit_text("", "ImportError: no module", 1) == "ImportError: no module  exit 1");
    assert(listener_exit_text("", "killed by a signal", 137) == "killed by a signal  exit 137");
    assert(listener_exit_text("", "bye", 0) == "bye");
    assert(listener_exit_text("", "bye", -1) == "bye");
    assert(listener_exit_text("", "bye \r", 2) == "bye  exit 2");
    assert(listener_exit_text("", "", 2) == "exit 2");
    assert(listener_exit_text("", "", 0).empty());
    assert(listener_exit_text("", "", -1).empty());

    assert(unparsed_output_line("Traceback (most recent call last):"));
    assert(unparsed_output_line("R 1 aabbccddeeff 2 -62 031"));
    assert(!unparsed_output_line("R 123456 aabbccddeeff 2 -62 0316edfe"));
    assert(!unparsed_output_line("S ready hci0"));
    assert(!unparsed_output_line("tracker listener: adapter busy"));
    assert(!unparsed_output_line(""));
    assert(!unparsed_output_line("  \r"));

    std::string last;
    for (const char* line : {"[sudo] note", "R 123456 aabbccddeeff 2 -62 0316edfe", "fatal: socket closed", "",
                             "R 123456 aabbccddeeff 2 -62 0316edfe", "   "}) {
        if (unparsed_output_line(line)) last = line;
    }
    assert(listener_exit_text("", last, 4) == "fatal: socket closed  exit 4");
    for (const std::string& text : {listener_exit_text("", last, 4), listener_exit_text("", "", 9)}) {
        assert(text.find("\xe2\x80\x93") == std::string::npos);
        assert(text.find("\xe2\x80\x94") == std::string::npos);
    }
}

static void test_history_tick() {
    char tmpl[] = "/tmp/trktick.XXXXXX";
    char* made = mkdtemp(tmpl);
    assert(made != nullptr);
    const std::string dir = made;
    const std::string path = dir + "/h.tsv";
    const Classification tag = cls_of(kAirTagSep);
    const std::vector<int64_t> file2 = {kW - 7200, kW - 3600, kW - 1000};

    DeviceTable src;
    src.add_history(key_of(1), tag, {kW - 5000});
    src.add_history(key_of(2), tag, file2);
    assert(save_history(path, src, hclock(kW, 1000000, "bootA")));

    const int64_t behind = kW - 40000;
    DeviceTable live;
    WallStepWatch w;
    HistoryLoadInfo info;
    assert(load_history(path, live, hclock(behind, 1000, "bootB"), info) == 0);
    HistorySaveGate g(info);
    assert(g.held());

    assert(!apply_report(live, w, mk(1, 2000, -60), tag, behind + 1));
    HistoryRetry r = history_tick(live, w, g, path, hclock(behind + 2, 3000, "bootB"));
    assert(!r.stepped && !r.attempted && g.held());
    assert(live.find(key_of(2)) == nullptr);

    r = history_tick(live, w, g, path, hclock(kW + 100, 60000, "bootB"));
    assert(r.stepped && r.attempted && r.result == HistoryLoad::Loaded);
    assert(!g.held() && g.may_save(kW + 100));
    assert((live.find(key_of(1))->sightings == std::vector<int64_t>{kW - 5000}));
    assert(live.find(key_of(2))->sightings == file2);

    r = history_tick(live, w, g, path, hclock(kW + 100, 60500, "bootB"));
    assert(!r.stepped && !r.attempted);

    assert(!apply_report(live, w, mk(1, 61000, -60), tag, kW + 101));
    const DeviceEntry* e2 = live.find(key_of(2));
    assert(e2 != nullptr && e2->sightings == file2);
    assert(follow_tier(*e2, kW + 101) == Tier::Medium);
    assert((live.find(key_of(1))->sightings == std::vector<int64_t>{kW - 5000, kW + 101}));

    assert(g.may_save(kW + 101));
    assert(save_history(path, live, hclock(kW + 101, 61000, "bootB")));
    DeviceTable back;
    HistoryLoadInfo again;
    assert(load_history(path, back, hclock(kW + 200, 62000, "bootB"), again) == 2);
    assert(again.result == HistoryLoad::Loaded);
    assert(back.find(key_of(2))->sightings == file2);
    assert((back.find(key_of(1))->sightings == std::vector<int64_t>{kW - 5000, kW + 101}));

    DeviceTable quiet;
    WallStepWatch qw;
    HistoryLoadInfo qinfo;
    assert(load_history(path, quiet, hclock(behind, 1000, "bootC"), qinfo) == 0);
    HistorySaveGate qg(qinfo);
    assert(qg.held());
    r = history_tick(quiet, qw, qg, path, hclock(behind, 1000, "bootC"));
    assert(!r.stepped && !r.attempted);
    r = history_tick(quiet, qw, qg, path, hclock(kW + 200, 1000 + 40200000, "bootC"));
    assert(!r.stepped && r.attempted && r.result == HistoryLoad::Loaded);
    assert(quiet.find(key_of(2)) != nullptr && quiet.find(key_of(2))->sightings == file2);
    assert(!retry_held_history(quiet, qg, path, hclock(kW + 300, 1000 + 40300000, "bootC"), true).attempted);
    HistorySaveGate empty_gate(qinfo);
    assert(!retry_held_history(quiet, empty_gate, "", hclock(kW + 300, 0, "bootC"), true).attempted);

    std::remove(path.c_str());
    ::rmdir(dir.c_str());
}

int main() {
    test_classifier();
    test_line();
    test_table();
    test_history();
    test_hunt();
    test_mgmt_codec();
    test_view_model();
    test_row_pin();
    test_hunt_view();
    test_wall_step();
    test_low_decay();
    test_history_refusals();
    test_listener_exit_text();
    test_history_tick();
    std::printf("tracker selfcheck: ok\n");
    return 0;
}
