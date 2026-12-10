/*
 * SPDX-FileCopyrightText: 2026 Bruce CardputerZero Community
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

#include "root_sh.h"

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <initializer_list>

#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

namespace platform {

namespace {

// After a stop request the script's whole process group gets SIGTERM, then
// SIGKILL once this grace is over. Must stay under kTermGraceMs in
// process_runner.cpp so the app is still listening when the tools are gone.
constexpr int kStopGraceMs = 3000;

void ignore_signal(int) {}

long long now_ms() {
    timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

} // namespace

int root_sh_main(int argc, char** argv) {
    if (argc < 1 || !argv[0] || !argv[0][0]) {
        std::fprintf(stderr, "usage: bruce_cardputerzero --root-sh '<script>'\n");
        return 127;
    }
    // sudo relays the app's Stop (SIGTERM) only to this one process, and the
    // app cannot signal root's processes itself. So stay as a supervisor: run
    // the script in its own process group and stop the whole group when asked,
    // or when sudo itself is gone (parent death).
    const pid_t parent = getppid();
    sigset_t watched;
    sigset_t previous;
    sigemptyset(&watched);
    for (int sig : {SIGTERM, SIGINT, SIGHUP, SIGCHLD}) {
        sigaddset(&watched, sig);
    }
    struct sigaction chld {};
    chld.sa_handler = ignore_signal; // a handled SIGCHLD stays pending while blocked
    sigemptyset(&chld.sa_mask);
    sigaction(SIGCHLD, &chld, nullptr);
    sigprocmask(SIG_BLOCK, &watched, &previous);
    prctl(PR_SET_PDEATHSIG, SIGTERM);
    bool stopping = getppid() != parent; // sudo died before the prctl took effect

    const pid_t child = fork();
    if (child < 0) {
        std::fprintf(stderr, "fork failed: %s\n", std::strerror(errno));
        return 127;
    }
    if (child == 0) {
        setpgid(0, 0);
        signal(SIGCHLD, SIG_DFL);
        sigprocmask(SIG_SETMASK, &previous, nullptr);
        execl("/bin/sh", "sh", "-c", argv[0], static_cast<char*>(nullptr));
        std::fprintf(stderr, "exec /bin/sh failed: %s\n", std::strerror(errno));
        _exit(127);
    }
    setpgid(child, child); // also here, so the group exists before any kill()

    int status = 0;
    bool reaped = false;
    bool term_sent = false;
    bool kill_sent = false;
    long long deadline = 0;
    for (;;) {
        if (!reaped) {
            const pid_t done = waitpid(child, &status, WNOHANG);
            if (done == child || (done < 0 && errno != EINTR)) {
                reaped = true;
            }
        }
        if (reaped && !stopping) {
            break; // normal end: leave anything the script backgrounded alone
        }
        if (stopping) {
            if (!term_sent) {
                kill(-child, SIGTERM);
                term_sent = true;
                deadline = now_ms() + kStopGraceMs;
            }
            const bool group_gone = kill(-child, 0) != 0 && errno == ESRCH;
            if (reaped && (group_gone || kill_sent)) {
                break;
            }
            if (!kill_sent && now_ms() >= deadline) {
                kill(-child, SIGKILL);
                kill_sent = true;
            }
        }
        // Sleep until a watched signal arrives; while stopping, poll the group.
        timespec tick{0, 50 * 1000 * 1000};
        const int sig = stopping ? sigtimedwait(&watched, nullptr, &tick)
                                 : sigwaitinfo(&watched, nullptr);
        if (sig == SIGTERM || sig == SIGINT || sig == SIGHUP) {
            stopping = true;
        }
    }

    if (stopping) {
        return 128 + SIGTERM;
    }
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    return WIFSIGNALED(status) ? 128 + WTERMSIG(status) : 127;
}

} // namespace platform
