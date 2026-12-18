#pragma once

#include <cstdint>
#include <string>
#include <string_view>

// Process-level robustness for long unattended field runs:
//  - logging that survives a crash (flushed per line, syslog priorities so
//    journald keeps errors and syncs critical lines to disk immediately),
//  - a terminate handler that records WHY the process died before aborting
//    (abort -> systemd-coredump keeps a core file for gdb),
//  - per-thread heartbeats checked by the main thread, which pets the systemd
//    watchdog only while every worker thread is still making progress. A hung
//    thread therefore gets the process killed (SIGABRT -> core dump) and
//    restarted, instead of sitting alive-but-dead in the field.
namespace core::health
{
    enum class worker : std::uint8_t
    {
        ipc = 0,
        sensor = 1,
        device = 2,
    };

    // Call once, first thing in the process.
    void init_logging();
    void install_crash_handlers();

    // Workers call this once per loop iteration.
    void beat(worker who);

    // Main thread: tells systemd the process is up, then supervises forever.
    [[noreturn]] void supervise();

    // Logs a failing operation once when it starts failing (or when the error
    // text changes) and once when it recovers, instead of on every retry.
    // Not thread-safe: one instance per thread / per loop.
    class failureLog
    {
    public:
        explicit failureLog(std::string where);
        void failed(std::string_view error);
        void ok();

    private:
        std::string where_;
        std::string lastError_;
        std::uint64_t repeats_ {0};
        bool failing_ {false};
    };
}
