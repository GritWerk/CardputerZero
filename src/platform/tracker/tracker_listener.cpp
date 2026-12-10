/*
 * SPDX-FileCopyrightText: 2026 Bruce CardputerZero Community
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

#include "tracker_listener.h"

#include <cstdio>

#ifdef __linux__
#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <string>

#include <fcntl.h>
#include <poll.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#endif

namespace platform::tracker {

namespace {

constexpr size_t kPatternCount = 7;
constexpr size_t kPatternBytes = 34;
constexpr size_t kEventFixedBytes = 16;
constexpr size_t kMaxAdBytes = 255;

struct Pattern {
    uint8_t ad_type;
    uint8_t value0;
    uint8_t value1;
};

constexpr Pattern kPatterns[kPatternCount] = {
    {0xFF, 0x4C, 0x00}, {0x16, 0xAA, 0xFE}, {0x16, 0x5A, 0xFD}, {0x16, 0xED, 0xFE},
    {0x16, 0xEC, 0xFE}, {0x16, 0x33, 0xFE}, {0x16, 0xB2, 0xFC},
};

uint16_t le16(const uint8_t* p) { return static_cast<uint16_t>(p[0] | (p[1] << 8)); }

}  // namespace

std::vector<uint8_t> build_add_monitor_payload() {
    std::vector<uint8_t> p(1 + kPatternCount * kPatternBytes, 0);
    p[0] = static_cast<uint8_t>(kPatternCount);
    for (size_t i = 0; i < kPatternCount; i++) {
        uint8_t* q = p.data() + 1 + i * kPatternBytes;
        q[0] = kPatterns[i].ad_type;
        q[1] = 0;
        q[2] = 2;
        q[3] = kPatterns[i].value0;
        q[4] = kPatterns[i].value1;
    }
    return p;
}

bool decode_monitor_event(const uint8_t* body, size_t len, uint64_t mono_ms, Report& out) {
    if (body == nullptr || len < kEventFixedBytes) return false;
    const size_t ad_len = le16(body + 14);
    if (ad_len > len - kEventFixedBytes) return false;
    out.mono_ms = mono_ms;
    for (size_t i = 0; i < 6; i++) {
        out.addr[i] = body[7 - i];
    }
    out.addr_type = body[8];
    out.rssi = static_cast<int8_t>(body[9]);
    const size_t n = ad_len < kMaxAdBytes ? ad_len : kMaxAdBytes;
    out.ad.assign(body + kEventFixedBytes, body + kEventFixedBytes + n);
    return true;
}

#ifdef __linux__

namespace {

constexpr const char* kLockFilePath = "/run/bruce-tracker-monitor.lock";
constexpr int kAfBluetooth = 31;
constexpr int kBtProtoHci = 1;
constexpr uint16_t kHciDevNone = 0xFFFF;
constexpr uint16_t kHciChannelControl = 3;
constexpr uint16_t kIndexNone = 0xFFFF;
constexpr uint16_t kOpReadIndexList = 0x0003;
constexpr uint16_t kOpReadMonitorFeatures = 0x0051;
constexpr uint16_t kOpAddPatternsMonitor = 0x0052;
constexpr uint16_t kOpRemoveMonitor = 0x0053;
constexpr uint16_t kEvCmdComplete = 0x0001;
constexpr uint16_t kEvCmdStatus = 0x0002;
constexpr uint16_t kEvIndexRemoved = 0x0005;
constexpr uint16_t kEvMonitorRemoved = 0x002C;
constexpr uint16_t kEvMonitorDeviceFound = 0x002F;
constexpr size_t kHeaderBytes = 6;
constexpr size_t kMaxPacketBytes = kHeaderBytes + 0xFFFF;
constexpr int64_t kReplyWaitMs = 2000;
constexpr int64_t kShutdownMs = 3000;
constexpr int64_t kAddGraceMs = 1500;
constexpr int64_t kPollMs = 500;
constexpr int kExitAfterAddFailed = 5;
constexpr int kExitAlreadyRunning = 6;

struct SockaddrHci {
    uint16_t family;
    uint16_t dev;
    uint16_t channel;
};

struct Packet {
    uint16_t code = 0;
    uint16_t index = 0;
    const uint8_t* body = nullptr;
    size_t len = 0;
};

struct Reply {
    uint8_t status = 0;
    std::vector<uint8_t> params;
};

enum class PollResult { Ready, Idle, Error };
enum class ReadResult { Packet, Skip, Error };
enum class WaitResult { Reply, Failed, Stopped };
enum class Listed { Yes, No, Unknown };

volatile sig_atomic_t g_stop = 0;
int64_t g_stop_ms = -1;
sigset_t g_wait_mask;

void on_stop_signal(int) { g_stop = 1; }

int64_t now_ms() {
    timespec ts{};
    ::clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
}

bool stopping() {
    if (g_stop && g_stop_ms < 0) g_stop_ms = now_ms();
    return g_stop != 0;
}

void request_stop() {
    g_stop = 1;
    stopping();
}

int wait_fd(int fd, short events, int64_t timeout_ms, short& revents) {
    pollfd p{fd, events, 0};
    timespec ts{};
    timespec* tsp = nullptr;
    if (timeout_ms >= 0) {
        ts.tv_sec = static_cast<time_t>(timeout_ms / 1000);
        ts.tv_nsec = static_cast<long>((timeout_ms % 1000) * 1000000);
        tsp = &ts;
    }
    const int r = ::ppoll(&p, 1, tsp, &g_wait_mask);
    const int err = errno;
    stopping();
    errno = err;
    revents = p.revents;
    return r;
}

bool write_all(int fd, const void* data, size_t len) {
    const auto* p = static_cast<const uint8_t*>(data);
    while (len > 0) {
        const ssize_t n = ::write(fd, p, len);
        if (n < 0) {
            if (errno == EINTR && !stopping()) continue;
            return false;
        }
        if (n == 0) return false;
        p += n;
        len -= static_cast<size_t>(n);
    }
    return true;
}

bool write_stdout(const std::string& s) {
    const char* p = s.data();
    size_t len = s.size();
    while (len > 0) {
        if (stopping()) return false;
        short revents = 0;
        if (wait_fd(STDOUT_FILENO, POLLOUT, -1, revents) < 0) {
            if (errno == EINTR && !stopping()) continue;
            return false;
        }
        if (revents & (POLLERR | POLLHUP | POLLNVAL)) return false;
        const ssize_t n = ::write(STDOUT_FILENO, p, len);
        if (n < 0) {
            if ((errno == EINTR || errno == EAGAIN) && !stopping()) continue;
            return false;
        }
        if (n == 0) return false;
        p += n;
        len -= static_cast<size_t>(n);
    }
    return true;
}

void put_le16(std::vector<uint8_t>& v, uint16_t x) {
    v.push_back(static_cast<uint8_t>(x & 0xff));
    v.push_back(static_cast<uint8_t>(x >> 8));
}

bool send_command(int fd, uint16_t opcode, uint16_t index, const std::vector<uint8_t>& params) {
    std::vector<uint8_t> pkt;
    pkt.reserve(kHeaderBytes + params.size());
    put_le16(pkt, opcode);
    put_le16(pkt, index);
    put_le16(pkt, static_cast<uint16_t>(params.size()));
    pkt.insert(pkt.end(), params.begin(), params.end());
    for (;;) {
        const ssize_t n = ::write(fd, pkt.data(), pkt.size());
        if (n < 0 && errno == EINTR) continue;
        return n == static_cast<ssize_t>(pkt.size());
    }
}

PollResult poll_in(int fd, int64_t timeout_ms) {
    short revents = 0;
    const int r = wait_fd(fd, POLLIN, timeout_ms, revents);
    if (r < 0) return errno == EINTR ? PollResult::Idle : PollResult::Error;
    if (r == 0) return PollResult::Idle;
    return (revents & POLLIN) ? PollResult::Ready : PollResult::Error;
}

ReadResult read_packet(int fd, std::vector<uint8_t>& buf, Packet& pkt) {
    const ssize_t n = ::read(fd, buf.data(), buf.size());
    if (n < 0) {
        return (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) ? ReadResult::Skip
                                                                         : ReadResult::Error;
    }
    if (static_cast<size_t>(n) < kHeaderBytes) return ReadResult::Skip;
    const size_t param_len = le16(buf.data() + 4);
    if (param_len > static_cast<size_t>(n) - kHeaderBytes) return ReadResult::Skip;
    pkt.code = le16(buf.data());
    pkt.index = le16(buf.data() + 2);
    pkt.body = buf.data() + kHeaderBytes;
    pkt.len = param_len;
    return ReadResult::Packet;
}

WaitResult wait_reply(int fd, std::vector<uint8_t>& buf, uint16_t opcode, uint16_t index, int64_t deadline,
                      Reply& out, bool stop_aware = false) {
    for (;;) {
        if (stop_aware && stopping()) return WaitResult::Stopped;
        const int64_t left = deadline - now_ms();
        if (left <= 0) return WaitResult::Failed;
        const PollResult pr = poll_in(fd, left);
        if (pr == PollResult::Error) return WaitResult::Failed;
        if (pr == PollResult::Idle) continue;
        Packet pkt;
        const ReadResult rr = read_packet(fd, buf, pkt);
        if (rr == ReadResult::Error) return WaitResult::Failed;
        if (rr == ReadResult::Skip) continue;
        if (pkt.code != kEvCmdComplete && pkt.code != kEvCmdStatus) continue;
        if (pkt.index != index || pkt.len < 3 || le16(pkt.body) != opcode) continue;
        out.status = pkt.body[2];
        out.params.assign(pkt.body + 3, pkt.body + pkt.len);
        return WaitResult::Reply;
    }
}

bool command(int fd, std::vector<uint8_t>& buf, uint16_t opcode, uint16_t index,
             const std::vector<uint8_t>& params, int64_t deadline, Reply& out) {
    return send_command(fd, opcode, index, params) &&
           wait_reply(fd, buf, opcode, index, deadline, out) == WaitResult::Reply;
}

bool remove_monitor(int fd, std::vector<uint8_t>& buf, uint16_t index, uint16_t handle, int64_t deadline) {
    if (handle == 0) return false;
    std::vector<uint8_t> params;
    put_le16(params, handle);
    Reply reply;
    return command(fd, buf, kOpRemoveMonitor, index, params, deadline, reply) && reply.status == 0;
}

Listed monitor_listed(int fd, std::vector<uint8_t>& buf, uint16_t index, uint16_t handle, int64_t deadline) {
    Reply reply;
    if (!command(fd, buf, kOpReadMonitorFeatures, index, {}, deadline, reply) || reply.status != 0) {
        return Listed::Unknown;
    }
    const auto& p = reply.params;
    if (p.size() < 13) return Listed::Unknown;
    const size_t count = le16(p.data() + 11);
    if (count * 2 > p.size() - 13) return Listed::Unknown;
    for (size_t i = 0; i < count; i++) {
        if (le16(p.data() + 13 + 2 * i) == handle) return Listed::Yes;
    }
    return Listed::No;
}

bool parse_handle_text(const char* s, size_t len, uint16_t& out) {
    if (len > 0 && s[len - 1] == '\n') len--;
    if (len == 0 || len > 5) return false;
    uint32_t v = 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') return false;
        v = v * 10 + static_cast<uint32_t>(s[i] - '0');
    }
    if (v < 1 || v > 0xFFFF) return false;
    out = static_cast<uint16_t>(v);
    return true;
}

bool read_handle_file(uint16_t& handle) {
    const int fd = ::open(kHandleFilePath, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat st{};
    bool ok = ::fstat(fd, &st) == 0 && S_ISREG(st.st_mode);
    char text[8];
    size_t len = 0;
    while (ok) {
        if (len == sizeof text) {
            ok = false;
            break;
        }
        const ssize_t n = ::read(fd, text + len, sizeof text - len);
        if (n < 0) {
            if (errno == EINTR) continue;
            ok = false;
            break;
        }
        if (n == 0) break;
        len += static_cast<size_t>(n);
    }
    ::close(fd);
    return ok && parse_handle_text(text, len, handle);
}

void clear_stale_monitor(int fd, std::vector<uint8_t>& buf, uint16_t index) {
    struct stat st{};
    if (::lstat(kHandleFilePath, &st) != 0) return;
    uint16_t handle = 0;
    if (read_handle_file(handle)) {
        remove_monitor(fd, buf, index, handle, now_ms() + kReplyWaitMs);
    }
    ::unlink(kHandleFilePath);
}

bool write_handle_file(uint16_t handle) {
    const int fd = ::open(kHandleFilePath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return false;
    const std::string text = std::to_string(handle) + "\n";
    bool ok = ::fchmod(fd, 0600) == 0 && write_all(fd, text.data(), text.size());
    if (::close(fd) != 0) ok = false;
    return ok;
}

int finish(int fd, std::vector<uint8_t>& buf, uint16_t index, uint16_t handle, int code) {
    const int64_t start = now_ms();
    const int64_t deadline = (g_stop_ms >= 0 ? g_stop_ms : start) + kShutdownMs;
    const bool removed = remove_monitor(fd, buf, index, handle, std::min(start + kReplyWaitMs, deadline));
    bool gone = removed;
    const Listed listed = monitor_listed(fd, buf, index, handle, deadline);
    if (listed == Listed::No) {
        gone = true;
    } else if (listed == Listed::Yes && !removed) {
        gone = remove_monitor(fd, buf, index, handle, deadline);
    }
    if (!gone) {
        std::fprintf(stderr, "tracker listener: monitor removal not confirmed\n");
    }
    ::unlink(kHandleFilePath);
    ::close(fd);
    return code;
}

int take_lock() {
    const int fd = ::open(kLockFilePath, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        std::fprintf(stderr, "tracker listener: %s\n", std::strerror(errno));
        return 2;
    }
    int r = 0;
    do {
        r = ::flock(fd, LOCK_EX | LOCK_NB);
    } while (r != 0 && errno == EINTR);
    if (r != 0) {
        const int err = errno;
        ::close(fd);
        if (err == EWOULDBLOCK) {
            std::fprintf(stderr, "tracker listener: already running\n");
            return kExitAlreadyRunning;
        }
        std::fprintf(stderr, "tracker listener: %s\n", std::strerror(err));
        return 2;
    }
    return 0;
}

int listen_linux() {
    g_stop = 0;
    g_stop_ms = -1;
    std::signal(SIGPIPE, SIG_IGN);
    struct sigaction sa{};
    sa.sa_handler = on_stop_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    ::sigaction(SIGTERM, &sa, nullptr);
    ::sigaction(SIGHUP, &sa, nullptr);
    ::sigaction(SIGINT, &sa, nullptr);
    sigset_t stop_set;
    sigemptyset(&stop_set);
    sigaddset(&stop_set, SIGTERM);
    sigaddset(&stop_set, SIGHUP);
    sigaddset(&stop_set, SIGINT);
    ::sigprocmask(SIG_BLOCK, &stop_set, &g_wait_mask);
    sigdelset(&g_wait_mask, SIGTERM);
    sigdelset(&g_wait_mask, SIGHUP);
    sigdelset(&g_wait_mask, SIGINT);
    std::setvbuf(stdout, nullptr, _IOLBF, 0);

    if (const int lock_code = take_lock(); lock_code != 0) {
        return lock_code;
    }

    const int fd = ::socket(kAfBluetooth, SOCK_RAW | SOCK_CLOEXEC, kBtProtoHci);
    if (fd < 0) {
        std::fprintf(stderr, "tracker listener: %s\n", std::strerror(errno));
        return 2;
    }
    const SockaddrHci addr{kAfBluetooth, kHciDevNone, kHciChannelControl};
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof addr) != 0) {
        const int err = errno;
        ::close(fd);
        std::fprintf(stderr, "tracker listener: %s\n", std::strerror(err));
        return 2;
    }
    std::vector<uint8_t> buf(kMaxPacketBytes);

    Reply reply;
    if (!command(fd, buf, kOpReadIndexList, kIndexNone, {}, now_ms() + kReplyWaitMs, reply) ||
        reply.status != 0) {
        ::close(fd);
        std::fprintf(stderr, "tracker listener: controller list unavailable\n");
        return 3;
    }
    const auto& list = reply.params;
    if (list.size() < 2 || list.size() < 2 + 2 * static_cast<size_t>(le16(list.data()))) {
        ::close(fd);
        std::fprintf(stderr, "tracker listener: malformed controller list\n");
        return 3;
    }
    if (le16(list.data()) == 0) {
        ::close(fd);
        std::fprintf(stderr, "tracker listener: no Bluetooth controller\n");
        return 3;
    }
    const uint16_t index = le16(list.data() + 2);

    if (stopping()) {
        ::close(fd);
        return 0;
    }
    clear_stale_monitor(fd, buf, index);
    if (stopping()) {
        ::close(fd);
        return 0;
    }

    WaitResult added = WaitResult::Failed;
    if (send_command(fd, kOpAddPatternsMonitor, index, build_add_monitor_payload())) {
        const int64_t add_deadline = now_ms() + kReplyWaitMs;
        added = wait_reply(fd, buf, kOpAddPatternsMonitor, index, add_deadline, reply, true);
        if (added == WaitResult::Stopped) {
            added = wait_reply(fd, buf, kOpAddPatternsMonitor, index,
                               std::min(add_deadline, g_stop_ms + kAddGraceMs), reply);
        }
    }
    if (added != WaitResult::Reply) {
        ::close(fd);
        std::fprintf(stderr, "tracker listener: no reply to monitor add\n");
        return 4;
    }
    if (reply.status != 0) {
        ::close(fd);
        std::fprintf(stderr, "tracker listener: monitor refused, status 0x%02x\n", reply.status);
        return 4;
    }
    if (reply.params.size() < 2 || le16(reply.params.data()) == 0) {
        ::close(fd);
        std::fprintf(stderr, "tracker listener: bad monitor reply\n");
        return 4;
    }
    const uint16_t handle = le16(reply.params.data());

    if (stopping()) {
        return finish(fd, buf, index, handle, 0);
    }
    if (!write_handle_file(handle)) {
        std::fprintf(stderr, "tracker listener: cannot write %s\n", kHandleFilePath);
        return finish(fd, buf, index, handle, kExitAfterAddFailed);
    }
    if (!write_stdout("S ready " + std::to_string(handle) + "\n")) {
        request_stop();
    }

    int code = 0;
    bool monitor_gone = false;
    while (!stopping()) {
        const PollResult pr = poll_in(fd, kPollMs);
        if (pr == PollResult::Idle) continue;
        if (pr == PollResult::Error) {
            std::fprintf(stderr, "tracker listener: mgmt socket error\n");
            code = kExitAfterAddFailed;
            break;
        }
        Packet pkt;
        const ReadResult rr = read_packet(fd, buf, pkt);
        if (rr == ReadResult::Error) {
            std::fprintf(stderr, "tracker listener: %s\n", std::strerror(errno));
            code = kExitAfterAddFailed;
            break;
        }
        if (rr == ReadResult::Skip) continue;
        if (pkt.code == kEvIndexRemoved && pkt.index == index) {
            std::fprintf(stderr, "tracker listener: Bluetooth controller removed\n");
            code = kExitAfterAddFailed;
            monitor_gone = true;
            break;
        }
        if (pkt.code == kEvMonitorRemoved && pkt.index == index && pkt.len >= 2 && le16(pkt.body) == handle) {
            std::fprintf(stderr, "tracker listener: monitor removed by another client\n");
            code = kExitAfterAddFailed;
            monitor_gone = true;
            break;
        }
        if (pkt.code != kEvMonitorDeviceFound) continue;
        const uint64_t received_ms = static_cast<uint64_t>(now_ms());
        Report r;
        if (!decode_monitor_event(pkt.body, pkt.len, received_ms, r)) continue;
        if (!write_stdout(format_line(r))) {
            request_stop();
        }
    }
    if (monitor_gone) {
        ::unlink(kHandleFilePath);
        ::close(fd);
        return code;
    }
    return finish(fd, buf, index, handle, code);
}

}  // namespace

int tracker_listen_main(int argc, char** argv) {
    (void)argc;
    (void)argv;
    return listen_linux();
}

#else

int tracker_listen_main(int argc, char** argv) {
    (void)argc;
    (void)argv;
    std::fprintf(stderr, "tracker listener: Linux only\n");
    return 1;
}

#endif

}  // namespace platform::tracker
